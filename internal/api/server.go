package api

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	qrcode "github.com/skip2/go-qrcode"

	"trace-panel/assets"
	"trace-panel/internal/baota"
	"trace-panel/internal/collector"
	"trace-panel/internal/firewall"
	"trace-panel/internal/model"
	"trace-panel/internal/notify"
	"trace-panel/internal/report"
	"trace-panel/internal/security"
	"trace-panel/internal/snippet"
	"trace-panel/internal/storage"
	"trace-panel/internal/updater"
)

const PanelVersion = "2.5.1"

type Server struct {
	store     *storage.Engine
	collector *collector.Manager
	parser    *collector.Parser
	fw        *firewall.Manager
	reporter  *report.Service
	sec       *security.Engine
	webhook   *notify.Dispatcher
	limiter   *loginRateLimiter
	startedAt time.Time
}

func NewServer(
	store *storage.Engine,
	col *collector.Manager,
	parser *collector.Parser,
	fw *firewall.Manager,
	rep *report.Service,
	sec *security.Engine,
	wh *notify.Dispatcher,
) *Server {
	return &Server{
		store:     store,
		collector: col,
		parser:    parser,
		fw:        fw,
		reporter:  rep,
		sec:       sec,
		webhook:   wh,
		limiter:   newLoginRateLimiter(),
		startedAt: time.Now(),
	}
}

func writeJSON(w http.ResponseWriter, code int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func parseTimeRange(r *http.Request) (startTS, endTS int64) {
	q := r.URL.Query()
	now := time.Now()
	if s, err := strconv.ParseInt(q.Get("start"), 10, 64); err == nil && s > 0 {
		startTS = s
	}
	if e, err := strconv.ParseInt(q.Get("end"), 10, 64); err == nil && e > 0 {
		endTS = e
	}
	if startTS > 0 && endTS >= startTS {
		return startTS, endTS
	}

	preset := q.Get("range")
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	switch preset {
	case "realtime", "1h":
		return now.Add(-1 * time.Hour).Unix(), now.Unix()
	case "yesterday":
		yStart := todayStart.AddDate(0, 0, -1)
		return yStart.Unix(), todayStart.Add(-time.Second).Unix()
	case "7d":
		return todayStart.AddDate(0, 0, -6).Unix(), now.Unix()
	case "30d":
		return todayStart.AddDate(0, 0, -29).Unix(), now.Unix()
	default:
		return todayStart.Unix(), now.Unix()
	}
}

func (s *Server) currentAuthUser(r *http.Request) (string, bool) {
	settings := s.store.GetSettings()
	var token string
	if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
	}
	if token == "" {
		if c, err := r.Cookie("trace_token"); err == nil {
			token = c.Value
		} else if c2, err2 := r.Cookie("tl_token"); err2 == nil {
			token = c2.Value
		}
	}
	if token == "" {
		return "", false
	}
	user, err := verifyJWT(token, settings.JWTSecret)
	if err != nil {
		return "", false
	}
	return user, true
}

func (s *Server) hasEntranceAccess(r *http.Request) bool {
	settings := s.store.GetSettings()
	ent := strings.TrimSpace(settings.SecurityEntrance)
	if ent == "" || ent == "/" {
		return true
	}
	if _, ok := s.currentAuthUser(r); ok {
		return true
	}
	expected := computeEntranceToken(ent, settings.JWTSecret)
	if c, err := r.Cookie("trace_entrance"); err == nil && c.Value == expected {
		return true
	}
	if c, err := r.Cookie("tl_entrance"); err == nil && c.Value == expected {
		return true
	}
	return false
}

func isHTTPSRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func extractHostOnly(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(strings.ToLower(host), "[]")
	}
	return strings.Trim(strings.ToLower(h), "[]")
}

func sanitizeDomainInput(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.IndexByte(d, '/'); idx >= 0 {
		d = d[:idx]
	}
	return extractHostOnly(d)
}

func checkCSRF(r *http.Request, panelDomain string) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" && orig != "null" {
		u, err := url.Parse(orig)
		if err != nil {
			return false
		}
		origHost := extractHostOnly(u.Host)
		reqHost := extractHostOnly(r.Host)
		hostMatch := r.Host == "" || strings.EqualFold(u.Host, r.Host) || (origHost != "" && strings.EqualFold(origHost, reqHost))
		domainMatch := panelDomain != "" && origHost != "" && strings.EqualFold(origHost, strings.TrimSpace(panelDomain))
		if !hostMatch && !domainMatch {
			return false
		}
	}
	if r.Header.Get("X-Trace-Requested-With") != "" {
		return true
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "application/x-www-form-urlencoded") ||
		strings.HasPrefix(ct, "multipart/form-data") ||
		strings.HasPrefix(ct, "text/plain") {
		return false
	}
	return true
}

func (s *Server) authRequired(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.currentAuthUser(r); !ok {
			writeError(w, http.StatusUnauthorized, "登录会话已失效，请重新登录")
			return
		}
		if !checkCSRF(r, s.store.GetSettings().PanelDomain) {
			writeError(w, http.StatusForbidden, "安全拦截：跨站请求伪造 (CSRF) 校验未通过")
			return
		}
		next(w, r)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public, Initial Setup Wizard & Auth endpoints
	mux.HandleFunc("GET /api/v1/public/bootstrap", s.handleBootstrap)
	mux.HandleFunc("POST /api/v1/public/setup", s.handleInitialSetup)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("POST /api/v1/auth/password", s.authRequired(s.handleChangePassword))
	mux.HandleFunc("POST /api/v1/auth/2fa/setup", s.authRequired(s.handle2FASetup))
	mux.HandleFunc("POST /api/v1/auth/2fa/enable", s.authRequired(s.handle2FAEnable))
	mux.HandleFunc("POST /api/v1/auth/2fa/disable", s.authRequired(s.handle2FADisable))

	// Remote Multi-Node Agent Ingest endpoint
	mux.HandleFunc("POST /api/v1/agent/ingest", s.handleAgentIngest)

	// Core Monitoring Analytics
	mux.HandleFunc("GET /api/v1/overview", s.authRequired(s.handleOverview))
	mux.HandleFunc("GET /api/v1/sites", s.authRequired(s.handleListSites))
	mux.HandleFunc("POST /api/v1/sites", s.authRequired(s.handleCreateSite))
	mux.HandleFunc("PUT /api/v1/sites/{id}", s.authRequired(s.handleUpdateSite))
	mux.HandleFunc("DELETE /api/v1/sites/{id}", s.authRequired(s.handleDeleteSite))
	mux.HandleFunc("POST /api/v1/sites/scan", s.authRequired(s.handleScanNginxSites))
	mux.HandleFunc("POST /api/v1/sites/sync-filter", s.authRequired(s.handleSyncGlobalFilter))

	mux.HandleFunc("GET /api/v1/spiders", s.authRequired(s.handleSpiders))
	mux.HandleFunc("GET /api/v1/referers", s.authRequired(s.handleReferers))
	mux.HandleFunc("GET /api/v1/clients", s.authRequired(s.handleClients))
	mux.HandleFunc("GET /api/v1/ips", s.authRequired(s.handleIPs))
	mux.HandleFunc("GET /api/v1/uris", s.authRequired(s.handleURIs))
	mux.HandleFunc("GET /api/v1/logs", s.authRequired(s.handleQueryLogs))
	mux.HandleFunc("GET /api/v1/logs/export.csv", s.authRequired(s.handleExportLogsCSV))
	mux.HandleFunc("GET /api/v1/errors", s.authRequired(s.handleErrors))
	mux.HandleFunc("GET /api/v1/snippets", s.authRequired(s.handleSnippets))

	// Security Center: CC/DDoS, Attack Geo Flylines, Forensics, Custom Rules, Whitelist, SSL & Baota Compat
	mux.HandleFunc("GET /api/v1/security/posture", s.authRequired(s.handleSecurityPosture))
	mux.HandleFunc("GET /api/v1/security/events", s.authRequired(s.handleSecurityEvents))
	mux.HandleFunc("GET /api/v1/security/events/{id}", s.authRequired(s.handleSecurityEventDetail))
	mux.HandleFunc("GET /api/v1/security/whitelist", s.authRequired(s.handleListWhitelist))
	mux.HandleFunc("POST /api/v1/security/whitelist", s.authRequired(s.handleAddWhitelist))
	mux.HandleFunc("DELETE /api/v1/security/whitelist", s.authRequired(s.handleRemoveWhitelist))
	mux.HandleFunc("GET /api/v1/security/rules", s.authRequired(s.handleListCustomRules))
	mux.HandleFunc("POST /api/v1/security/rules", s.authRequired(s.handleSaveCustomRule))
	mux.HandleFunc("DELETE /api/v1/security/rules/{id}", s.authRequired(s.handleDeleteCustomRule))
	mux.HandleFunc("GET /api/v1/security/ssl", s.authRequired(s.handleGetSSLStatus))
	mux.HandleFunc("POST /api/v1/security/ssl/scan", s.authRequired(s.handleRunSSLScan))
	mux.HandleFunc("GET /api/v1/security/uptime", s.authRequired(s.handleGetUptimeStatus))
	mux.HandleFunc("POST /api/v1/security/uptime/scan", s.authRequired(s.handleRunUptimeScan))
	mux.HandleFunc("POST /api/v1/security/uptime/toggle", s.authRequired(s.handleToggleUptimeCheck))
	mux.HandleFunc("GET /api/v1/security/cloud-rules", s.authRequired(s.handleGetCloudRules))
	mux.HandleFunc("POST /api/v1/security/cloud-rules/sync", s.authRequired(s.handleSyncCloudRules))
	mux.HandleFunc("POST /api/v1/security/emergency", s.authRequired(s.handleEmergencyToggle))
	mux.HandleFunc("POST /api/v1/security/ssh-policy", s.authRequired(s.handleSSHPolicyUpdate))
	mux.HandleFunc("GET /api/v1/security/webshells", s.authRequired(s.handleListWebshells))
	mux.HandleFunc("POST /api/v1/security/webshells/scan", s.authRequired(s.handleRunWebshellScan))
	mux.HandleFunc("GET /api/v1/security/quarantine", s.authRequired(s.handleListQuarantine))
	mux.HandleFunc("POST /api/v1/security/quarantine/isolate", s.authRequired(s.handleIsolateFile))
	mux.HandleFunc("POST /api/v1/security/quarantine/restore", s.authRequired(s.handleRestoreQuarantine))
	mux.HandleFunc("DELETE /api/v1/security/quarantine", s.authRequired(s.handleDeleteQuarantine))
	mux.HandleFunc("POST /api/v1/security/quarantine/whitelist", s.authRequired(s.handleAddFileWhitelist))
	mux.HandleFunc("DELETE /api/v1/security/quarantine/whitelist", s.authRequired(s.handleRemoveFileWhitelist))
	mux.HandleFunc("GET /api/v1/security/audit-logs", s.authRequired(s.handleListAuditLogs))
	mux.HandleFunc("GET /api/v1/baota/status", s.authRequired(s.handleBaotaStatus))
	mux.HandleFunc("POST /api/v1/baota/cdn-realip", s.authRequired(s.handleBaotaCDNRealIP))
	mux.HandleFunc("POST /api/v1/baota/emergency-limit", s.authRequired(s.handleBaotaEmergencyLimit))
	mux.HandleFunc("POST /api/v1/baota/panel-proxy", s.authRequired(s.handleBaotaPanelProxy))

	// Firewall IP Blocker & Ban History
	mux.HandleFunc("GET /api/v1/firewall/blocks", s.authRequired(s.handleListBlocks))
	mux.HandleFunc("POST /api/v1/firewall/blocks", s.authRequired(s.handleAddBlock))
	mux.HandleFunc("DELETE /api/v1/firewall/blocks", s.authRequired(s.handleRemoveBlock))
	mux.HandleFunc("GET /api/v1/firewall/history", s.authRequired(s.handleBanHistory))
	mux.HandleFunc("GET /api/v1/firewall/history/export.csv", s.authRequired(s.handleExportBanHistoryCSV))
	mux.HandleFunc("POST /api/v1/firewall/history/to-whitelist", s.authRequired(s.handleBanHistoryToWhitelist))

	// Weekly/Monthly Reports & PDF/Email
	mux.HandleFunc("GET /api/v1/reports", s.authRequired(s.handleListReports))
	mux.HandleFunc("POST /api/v1/reports/generate", s.authRequired(s.handleGenerateReport))
	mux.HandleFunc("GET /api/v1/reports/{id}/print", s.authRequired(s.handlePrintReport))
	mux.HandleFunc("POST /api/v1/reports/{id}/email", s.authRequired(s.handleEmailReport))
	mux.HandleFunc("DELETE /api/v1/reports/{id}", s.authRequired(s.handleDeleteReport))

	// System, Settings, Webhook & Storage
	mux.HandleFunc("GET /api/v1/settings", s.authRequired(s.handleGetSettings))
	mux.HandleFunc("PUT /api/v1/settings", s.authRequired(s.handleUpdateSettings))
	mux.HandleFunc("POST /api/v1/settings/tls-selfsign", s.authRequired(s.handleGenerateSelfSignedTLS))
	mux.HandleFunc("POST /api/v1/settings/smtp-test", s.authRequired(s.handleTestSMTP))
	mux.HandleFunc("POST /api/v1/settings/smtp-alert-test", s.authRequired(s.handleTestSMTPAlert))
	mux.HandleFunc("POST /api/v1/settings/webhook-test", s.authRequired(s.handleTestWebhook))
	mux.HandleFunc("GET /api/v1/settings/backup", s.authRequired(s.handleExportBackup))
	mux.HandleFunc("POST /api/v1/settings/restore", s.authRequired(s.handleRestoreBackup))
	mux.HandleFunc("GET /api/v1/system/status", s.authRequired(s.handleSystemStatus))
	mux.HandleFunc("GET /api/v1/system/update/check", s.authRequired(s.handleCheckUpdate))
	mux.HandleFunc("POST /api/v1/system/update/apply", s.authRequired(s.handleApplyUpdate))
	mux.HandleFunc("GET /api/v1/system/update/progress", s.authRequired(s.handleUpdateProgress))
	mux.HandleFunc("POST /api/v1/storage/cleanup", s.authRequired(s.handleStorageCleanup))
	mux.HandleFunc("POST /api/v1/demo/seed", s.authRequired(s.handleSeedDemo))
	mux.HandleFunc("DELETE /api/v1/demo/clear", s.authRequired(s.handleClearDemo))

	subFS, _ := fs.Sub(assets.WebFS, "dist")
	fileServer := http.FileServer(http.FS(subFS))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		settings := s.store.GetSettings()
		ent := strings.TrimSpace(settings.SecurityEntrance)
		clientIP := getRequestClientIP(r)

		if ent != "" && ent != "/" && !strings.HasPrefix(r.URL.Path, "/assets/") {
			if allowed, waitSec := s.limiter.checkAllowed(clientIP); !allowed {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Retry-After", strconv.FormatInt(waitSec, 10))
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("429 Too Many Requests: 请求过于频繁，请稍后再试"))
				return
			}
		}

		if ent != "" && ent != "/" && (r.URL.Path == ent || r.URL.Path == ent+"/") {
			s.limiter.reset(clientIP)
			tok := computeEntranceToken(ent, settings.JWTSecret)
			http.SetCookie(w, &http.Cookie{
				Name:     "trace_entrance",
				Value:    tok,
				Path:     "/",
				HttpOnly: true,
				Secure:   isHTTPSRequest(r),
				SameSite: http.SameSiteLaxMode,
				MaxAge:   86400 * 30,
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		if !strings.HasPrefix(r.URL.Path, "/assets/") && !s.hasEntranceAccess(r) {
			if s.limiter.recordEntranceMiss(clientIP) {
				s.audit(r, "entrance_scan_locked", clientIP, "检测到安全入口路径高频枚举 (1分钟内>=15次无效路径)，已临时锁定 15 分钟", false)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>404 Not Found</title>
<style>body{font-family:'Google Sans',-apple-system,sans-serif;background:#F8F9FA;color:#202124;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#fff;border:1px solid #DADCE0;border-radius:16px;padding:36px 44px;max-width:440px;text-align:center}
.code{font-size:13px;font-weight:600;color:#1A73E8;background:#E8F0FE;display:inline-block;padding:4px 12px;border-radius:999px;margin-bottom:14px}
h2{margin:0 0 10px;font-size:20px;font-weight:600}p{margin:0;color:#5F6368;font-size:14px;line-height:1.6}
code{background:#F1F3F4;padding:2px 6px;border-radius:4px;color:#202124}</style></head>
<body><div class="box"><div class="code">Trace 安全入口保护已开启</div><h2>请使用完整的安全入口地址访问</h2>
<p>当前面板已启用安全入口校验。如遗忘入口路径，请在服务器 SSH 终端执行 <code>trace</code> 命令查看。</p></div></body></html>`))
			return
		}

		cleanPath := strings.TrimPrefix(r.URL.Path, "/")
		if cleanPath != "" {
			if f, err := subFS.Open(cleanPath); err == nil {
				_ = f.Close()
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		indexBytes, err := fs.ReadFile(subFS, "index.html")
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexBytes)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := s.store.GetSettings()
		bound := sanitizeDomainInput(settings.PanelDomain)
		if bound != "" && settings.BlockDirectIP && !strings.HasPrefix(r.URL.Path, "/api/v1/agent/ingest") {
			reqHost := extractHostOnly(r.Host)
			allowed := reqHost == "127.0.0.1" || reqHost == "localhost" || reqHost == "::1" || strings.EqualFold(reqHost, bound)
			if !allowed {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					writeError(w, http.StatusForbidden, "面板已启用域名绑定保护，禁止通过裸 IP 或未授权域名访问（如需应急解除请在 SSH 执行 trace domain-off）")
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>403 Forbidden</title>
<style>body{font-family:'Google Sans',-apple-system,sans-serif;background:#F8F9FA;color:#202124;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#fff;border:1px solid #DADCE0;border-radius:16px;padding:36px 44px;max-width:460px;text-align:center}
.code{font-size:13px;font-weight:600;color:#C5221F;background:#FCE8E6;display:inline-block;padding:4px 12px;border-radius:999px;margin-bottom:14px}
h2{margin:0 0 10px;font-size:20px;font-weight:600}p{margin:0;color:#5F6368;font-size:14px;line-height:1.6}
code{background:#F1F3F4;padding:2px 6px;border-radius:4px;color:#202124}</style></head>
<body><div class="box"><div class="code">域名访问保护已开启</div><h2>请通过已绑定的面板域名访问</h2>
<p>当前面板已禁止裸 IP 直连。如需应急恢复 IP 访问，请在服务器 SSH 执行 <code>trace domain-off</code> 命令。</p></div></body></html>`))
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// ==================== Handlers ====================

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	settings := s.store.GetSettings()
	user, ok := s.currentAuthUser(r)
	var directCDN int64
	if s.sec != nil {
		directCDN = s.sec.DirectCDNHits()
	}
	btEnv := baota.DetectEnv(settings.BaotaCompatMode, directCDN)
	writeJSON(w, http.StatusOK, map[string]any{
		"brand_name":      "Trace",
		"version":         PanelVersion,
		"initialized":     settings.Initialized,
		"authenticated":   ok,
		"username":        user,
		"entrance_passed": s.hasEntranceAccess(r),
		"auto_refresh":    settings.GlobalFilter.AutoRefreshSec,
		"panel_domain":    settings.PanelDomain,
		"block_direct_ip": settings.BlockDirectIP,
		"baota":           btEnv,
	})
}

// handleInitialSetup handles the one-time fresh-install admin account registration wizard.
func (s *Server) handleInitialSetup(w http.ResponseWriter, r *http.Request) {
	if !s.hasEntranceAccess(r) {
		writeError(w, http.StatusForbidden, "请通过终端输出的完整安全入口路径进行首次初始化")
		return
	}
	settings := s.store.GetSettings()
	if settings.Initialized || settings.PasswordHash != "" {
		writeError(w, http.StatusForbidden, "面板已完成管理员注册，初始化入口已永久锁定")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		Username        string `json:"username"`
		Password        string `json:"password"`
		DefendedRegion  string `json:"defended_region"`
		BaotaCompatMode *bool  `json:"baota_compat_mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "提交参数格式有误")
		return
	}
	uname := strings.TrimSpace(req.Username)
	if len(uname) < 2 || len(uname) > 32 {
		writeError(w, http.StatusBadRequest, "管理员用户名长度需在 2 ~ 32 个字符之间")
		return
	}
	if len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "密码长度至少需要 6 位")
		return
	}

	settings.AdminUser = uname
	settings.PasswordHash = storage.HashPassword(req.Password)
	settings.JWTSecret = storage.RandomHex(32)
	settings.Initialized = true
	if strings.TrimSpace(req.DefendedRegion) != "" {
		settings.Security.DefendedRegion = strings.TrimSpace(req.DefendedRegion)
	}
	if req.BaotaCompatMode != nil {
		settings.BaotaCompatMode = *req.BaotaCompatMode
	}
	if err := s.store.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.fw != nil {
		s.fw.ProtectAdminIP(getRequestClientIP(r))
	}

	token := signJWT(settings.AdminUser, settings.JWTSecret, 7*24*time.Hour)
	http.SetCookie(w, &http.Cookie{
		Name:     "trace_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 86400,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": settings.AdminUser,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.hasEntranceAccess(r) {
		writeError(w, http.StatusForbidden, "请先通过安全入口路径访问面板")
		return
	}
	clientIP := getRequestClientIP(r)
	if allowed, waitSec := s.limiter.checkAllowed(clientIP); !allowed {
		writeError(w, http.StatusTooManyRequests, "密码错误次数过多，请 "+strconv.FormatInt(waitSec, 10)+" 秒后再试")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "无效的请求格式")
		return
	}

	settings := s.store.GetSettings()
	pwOK, needsUpgrade := storage.VerifyPassword(req.Password, settings.PasswordHash)
	if strings.TrimSpace(req.Username) != settings.AdminUser || !pwOK {
		s.limiter.recordFail(clientIP)
		s.audit(r, "login_failed", req.Username, "管理员账号或密码校验失败", false)
		writeError(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	if settings.TOTPEnabled && settings.TOTPSecret != "" {
		code := strings.TrimSpace(req.TOTPCode)
		if code == "" {
			writeJSON(w, http.StatusOK, map[string]any{
				"require_2fa": true,
				"username":    settings.AdminUser,
			})
			return
		}
		if !totp.Validate(code, settings.TOTPSecret) {
			s.limiter.recordFail(clientIP)
			s.audit(r, "login_2fa_failed", settings.AdminUser, "2FA 动态口令验证码错误", false)
			writeError(w, http.StatusUnauthorized, "动态口令 (2FA) 验证码错误或已过期")
			return
		}
	}
	if needsUpgrade {
		settings.PasswordHash = storage.HashPassword(req.Password)
		_ = s.store.SaveSettings(settings)
	}
	if s.fw != nil {
		s.fw.ProtectAdminIP(clientIP)
	}

	s.limiter.reset(clientIP)
	s.audit(r, "login_success", settings.AdminUser, "管理员成功登录安全面板", true)
	token := signJWT(settings.AdminUser, settings.JWTSecret, 7*24*time.Hour)
	http.SetCookie(w, &http.Cookie{
		Name:     "trace_token",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 86400,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":    token,
		"username": settings.AdminUser,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	for _, name := range []string{"trace_token", "tl_token"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			MaxAge:   -1,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewUsername string `json:"new_username"`
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	settings := s.store.GetSettings()
	if ok, _ := storage.VerifyPassword(req.OldPassword, settings.PasswordHash); !ok {
		writeError(w, http.StatusBadRequest, "当前原密码不正确")
		return
	}
	if len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "新密码长度不能少于 6 位")
		return
	}
	if strings.TrimSpace(req.NewUsername) != "" {
		settings.AdminUser = strings.TrimSpace(req.NewUsername)
	}
	settings.PasswordHash = storage.HashPassword(req.NewPassword)
	settings.JWTSecret = storage.RandomHex(32)
	if err := s.store.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "password_changed", settings.AdminUser, "管理员修改了面板账号密码并轮换会话密钥", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) audit(r *http.Request, action, target, detail string, ok bool) {
	user, _ := s.currentAuthUser(r)
	if user == "" {
		user = target
	}
	ip := ""
	if r != nil {
		ip = getRequestClientIP(r)
	}
	status := "ok"
	if !ok {
		status = "failed"
	}
	fullDetail := detail
	if target != "" && target != user {
		fullDetail = "[" + target + "] " + detail
	}
	s.store.RecordAdminAudit(user, ip, action, fullDetail, status)
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	settings := s.store.GetSettings()
	acct := settings.AdminUser
	if acct == "" {
		acct = "admin"
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "Trace Security Panel",
		AccountName: acct,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 2FA 密钥失败: "+err.Error())
		return
	}
	pngBytes, err := qrcode.Encode(key.URL(), qrcode.Medium, 220)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成离线二维码失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      key.Secret(),
		"otpauth_url": key.URL(),
		"qr_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
	})
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	secret := strings.TrimSpace(req.Secret)
	code := strings.TrimSpace(req.Code)
	if secret == "" || code == "" {
		writeError(w, http.StatusBadRequest, "请先生成密钥并输入手机验证器显示的 6 位动态口令")
		return
	}
	if !totp.Validate(code, secret) {
		writeError(w, http.StatusBadRequest, "动态口令校验失败，请确认服务器与手机时间同步后重试")
		return
	}
	settings := s.store.GetSettings()
	settings.TOTPEnabled = true
	settings.TOTPSecret = secret
	if err := s.store.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "2fa_enabled", settings.AdminUser, "已开启管理员 TOTP 双因素认证", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": true})
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	settings := s.store.GetSettings()
	if ok, _ := storage.VerifyPassword(req.Password, settings.PasswordHash); !ok {
		writeError(w, http.StatusUnauthorized, "管理员登录密码不正确")
		return
	}
	if settings.TOTPEnabled && settings.TOTPSecret != "" {
		if !totp.Validate(strings.TrimSpace(req.Code), settings.TOTPSecret) {
			writeError(w, http.StatusUnauthorized, "当前动态口令不正确（如遗失手机请在 SSH 执行 trace 2fa-off 紧急解绑）")
			return
		}
	}
	settings.TOTPEnabled = false
	settings.TOTPSecret = ""
	if err := s.store.SaveSettings(settings); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "2fa_disabled", settings.AdminUser, "管理员已关闭 TOTP 双因素认证", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "totp_enabled": false})
}

func (s *Server) handleAgentIngest(w http.ResponseWriter, r *http.Request) {
	token := r.Header.Get("X-Trace-Agent-Token")
	if token == "" {
		token = r.Header.Get("X-TL-Agent-Token")
	}
	if token == "" || token != s.store.GetSettings().AgentToken {
		writeError(w, http.StatusUnauthorized, "invalid agent token")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var entries []model.LogEntry
	if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	for i := range entries {
		ent := entries[i]
		if ent.NodeID == "" {
			ent.NodeID = "remote_node"
		}
		if s.sec != nil {
			s.sec.InspectEntry(&ent)
		}
		s.store.Ingest(&ent)
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": len(entries)})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	ov, err := s.store.GetOverview(q.Get("node_id"), q.Get("site_id"), startTS, endTS, q.Get("compare") != "false")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.sec != nil && ov != nil {
		hm := s.sec.GetHostMetrics()
		ov.HostMetrics = &hm
	}
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	startTS, endTS := parseTimeRange(r)
	sites, err := s.store.ListSitesWithStats(r.URL.Query().Get("node_id"), startTS, endTS)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sites == nil {
		sites = []model.Site{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": sites})
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	var site model.Site
	if err := json.NewDecoder(r.Body).Decode(&site); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	site.Name = strings.TrimSpace(site.Name)
	site.AccessLogPath = strings.TrimSpace(site.AccessLogPath)
	site.ErrorLogPath = strings.TrimSpace(site.ErrorLogPath)
	if site.Name == "" || site.AccessLogPath == "" {
		writeError(w, http.StatusBadRequest, "站点名称与 access.log 日志路径不能为空")
		return
	}
	if err := storage.ValidateSafeLogPath(site.AccessLogPath); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := storage.ValidateSafeLogPath(site.ErrorLogPath); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(site.Domains) == 0 {
		site.Domains = []string{site.Name}
	}
	sum := sha1.Sum([]byte("manual:" + site.Name + ":" + site.AccessLogPath))
	site.ID = "site_" + hex.EncodeToString(sum[:6])
	site.NodeID = "local"
	site.Source = "manual"
	site.Enabled = true
	if err := s.store.SaveSite(site); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	existing, ok := s.store.GetSite(id)
	if !ok {
		writeError(w, http.StatusNotFound, "站点不存在")
		return
	}
	var patch model.Site
	if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	existing.Name = strings.TrimSpace(patch.Name)
	existing.Domains = patch.Domains
	existing.AccessLogPath = strings.TrimSpace(patch.AccessLogPath)
	existing.ErrorLogPath = strings.TrimSpace(patch.ErrorLogPath)
	if err := storage.ValidateSafeLogPath(existing.AccessLogPath); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := storage.ValidateSafeLogPath(existing.ErrorLogPath); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing.Enabled = patch.Enabled
	existing.UseCustomFilter = patch.UseCustomFilter
	existing.CustomFilter = patch.CustomFilter
	if err := s.store.SaveSite(*existing); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	purge := r.URL.Query().Get("purge") == "true"
	if err := s.store.DeleteSite(id, purge); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleScanNginxSites(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ExtraDir string `json:"extra_dir"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	var extra []string
	if strings.TrimSpace(body.ExtraDir) != "" {
		extra = append(extra, strings.TrimSpace(body.ExtraDir))
	}

	discovered := collector.ScanNginxSites(extra...)
	existing, _ := s.store.ListSites()
	existMap := make(map[string]bool)
	for _, es := range existing {
		existMap[es.ID] = true
		existMap[es.AccessLogPath] = true
	}

	added := 0
	for _, ds := range discovered {
		if !existMap[ds.ID] && !existMap[ds.AccessLogPath] {
			if err := s.store.SaveSite(ds); err == nil {
				added++
			}
		}
	}
	s.store.NormalizeLegacySSLSites()
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, map[string]any{
		"scanned": len(discovered),
		"added":   added,
	})
}

func (s *Server) handleSyncGlobalFilter(w http.ResponseWriter, _ *http.Request) {
	if err := s.store.SyncGlobalFilterToAllSites(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSpiders(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	nodeID := q.Get("node_id")
	siteID := q.Get("site_id")
	list, series, buckets := s.store.GetSpiderStats(nodeID, siteID, startTS, endTS)
	if list == nil {
		list = []model.SpiderStat{}
	}
	fakeIPs := s.store.GetFakeSpiderIPsFiltered(nodeID, siteID, startTS, endTS, q.Get("fake_ip"), q.Get("fake_location"), 50)
	var candidates []string
	for _, item := range fakeIPs {
		if item.IsBlocked {
			candidates = append(candidates, item.IP)
		}
	}
	verified := s.verifyWebBlockCandidates(candidates)
	for i := range fakeIPs {
		fakeIPs[i].IsBlocked = verified[fakeIPs[i].IP]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":    list,
		"series":   series,
		"buckets":  buckets,
		"fake_ips": fakeIPs,
	})
}

func (s *Server) handleReferers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	limit, _ := strconv.Atoi(q.Get("limit"))
	items := s.store.GetRefererStatsFiltered(
		q.Get("node_id"), q.Get("site_id"), startTS, endTS,
		q.Get("category"), q.Get("search"), limit,
	)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	writeJSON(w, http.StatusOK, s.store.GetClientStats(q.Get("node_id"), q.Get("site_id"), startTS, endTS))
}

func (s *Server) handleIPs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	nodeID := q.Get("node_id")
	siteID := q.Get("site_id")
	limit, _ := strconv.Atoi(q.Get("limit"))
	showLocal := q.Get("show_local") == "1" || q.Get("show_local") == "true"

	ips := s.store.GetTopIPsFiltered(nodeID, siteID, startTS, endTS, model.IPQueryFilter{
		SortBy:    q.Get("sort"),
		SearchIP:  q.Get("search"),
		Location:  q.Get("location"),
		ISP:       q.Get("isp"),
		Role:      q.Get("role"),
		ShowLocal: showLocal,
		Limit:     limit,
	})
	provinces := s.store.GetGeoStatsWithLocal(nodeID, siteID, startTS, endTS, "province", 34, showLocal)
	countries := s.store.GetGeoStatsWithLocal(nodeID, siteID, startTS, endTS, "country", 20, showLocal)
	isps := s.store.GetGeoStatsWithLocal(nodeID, siteID, startTS, endTS, "isp", 12, showLocal)
	if ips == nil {
		ips = []model.IPStat{}
	}
	var candidates []string
	for _, item := range ips {
		if item.IsBlocked {
			candidates = append(candidates, item.IP)
		}
	}
	verified := s.verifyWebBlockCandidates(candidates)
	filtered := ips[:0]
	for _, item := range ips {
		item.IsBlocked = verified[item.IP]
		if q.Get("role") != "blocked" || item.IsBlocked {
			filtered = append(filtered, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":              filtered,
		"provinces":          provinces,
		"countries":          countries,
		"isps":               isps,
		"hide_local_default": s.store.GetSettings().GlobalFilter.IsHideLocalTraffic(),
	})
}

func (s *Server) verifyWebBlockCandidates(ips []string) map[string]bool {
	verified := make(map[string]bool, len(ips))
	if s.fw == nil || len(ips) == 0 {
		return verified
	}
	var candidates []model.BlockedIP
	for _, ip := range ips {
		if block, err := s.store.FindBlockedIP(ip); err == nil && block.IP != "" && block.SiteID != "ssh_jail" {
			candidates = append(candidates, block)
		}
	}
	s.fw.VerifyBlocks(candidates)
	for _, block := range candidates {
		verified[block.IP] = block.RuleEnforcement.State == "verified"
	}
	return verified
}

func (s *Server) handleURIs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	limit, _ := strconv.Atoi(q.Get("limit"))
	items := s.store.GetTopURIsFiltered(
		q.Get("node_id"), q.Get("site_id"), startTS, endTS,
		q.Get("sort"), q.Get("search"), q.Get("filter"), limit,
	)
	if items == nil {
		items = []model.URIStat{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func parseLogQueryFromRequest(r *http.Request) model.LogQueryFilter {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	page, _ := strconv.Atoi(q.Get("page"))
	if page <= 0 {
		page = 1
	}
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	minLat, _ := strconv.ParseFloat(q.Get("min_latency"), 64)
	return model.LogQueryFilter{
		NodeID:       q.Get("node_id"),
		SiteID:       q.Get("site_id"),
		StartTime:    startTS,
		EndTime:      endTS,
		IP:           strings.TrimSpace(q.Get("ip")),
		Method:       strings.TrimSpace(q.Get("method")),
		Status:       strings.TrimSpace(q.Get("status")),
		URIKeyword:   strings.TrimSpace(q.Get("uri")),
		Domain:       strings.TrimSpace(q.Get("domain")),
		Spider:       strings.TrimSpace(q.Get("spider")),
		UAKeyword:    strings.TrimSpace(q.Get("ua")),
		Referer:      strings.TrimSpace(q.Get("referer")),
		MinLatencyMs: minLat,
		OnlyPostBody: q.Get("only_post") == "true",
		Location:     strings.TrimSpace(q.Get("location")),
		ShowLocal:    q.Get("show_local") == "1" || q.Get("show_local") == "true",
		Page:         page,
		PageSize:     pageSize,
	}
}

func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	f := parseLogQueryFromRequest(r)
	items, total, err := s.store.QueryRawLogs(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      f.Page,
		"page_size": f.PageSize,
	})
}

func (s *Server) handleExportLogsCSV(w http.ResponseWriter, r *http.Request) {
	f := parseLogQueryFromRequest(r)
	filename := "trace_logs_" + time.Now().Format("20060102_150405") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_ = s.store.ExportLogsCSV(w, f, 50000)
}

func (s *Server) handleErrors(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	nodeID := q.Get("node_id")
	siteID := q.Get("site_id")

	ov, _ := s.store.GetOverview(nodeID, siteID, startTS, endTS, false)
	topErrURIs := s.store.GetTopURIs(nodeID, siteID, startTS, endTS, "errors", "", 30)
	topErrIPs := s.store.GetTopIPs(nodeID, siteID, startTS, endTS, "errors", "", 30)

	var errLogPath string
	if siteID != "" && siteID != "all" {
		if st, ok := s.store.GetSite(siteID); ok {
			errLogPath = st.ErrorLogPath
		}
	} else if sites, err := s.store.ListSites(); err == nil {
		for _, st := range sites {
			if st.ErrorLogPath != "" {
				errLogPath = st.ErrorLogPath
				break
			}
		}
	}
	if errLogPath != "" && storage.ValidateSafeLogPath(errLogPath) != nil {
		errLogPath = ""
	}
	errLines, _ := collector.ReadRecentErrorLogs(errLogPath, q.Get("level"), q.Get("keyword"), 150)

	var trend []model.TrendPoint
	var e4, e5 int64
	if ov != nil {
		trend = ov.Trend
		e4 = ov.Error4xx
		e5 = ov.Error5xx
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"error_4xx":      e4,
		"error_5xx":      e5,
		"trend":          trend,
		"top_error_uris": topErrURIs,
		"top_error_ips":  topErrIPs,
		"nginx_errors":   errLines,
		"error_log_path": errLogPath,
	})
}

func (s *Server) handleSnippets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	logPath := q.Get("log_path")
	if siteID := q.Get("site_id"); siteID != "" && siteID != "all" {
		if st, ok := s.store.GetSite(siteID); ok && st.AccessLogPath != "" {
			logPath = st.AccessLogPath
		}
	}
	cfg := s.store.GetSettings().GlobalFilter
	postMode := q.Get("post_mode")
	if postMode == "" {
		postMode = cfg.PostBodyMode
	}
	writeJSON(w, http.StatusOK, snippet.GenerateSnippets(logPath, postMode, cfg.PostBodyMaxBytes))
}

// ==================== Security Center Handlers ====================

func (s *Server) handleSecurityPosture(w http.ResponseWriter, r *http.Request) {
	startTS, endTS := parseTimeRange(r)
	siteID := r.URL.Query().Get("site_id")
	posture := s.store.GetAttackPosture(siteID, startTS, endTS)
	if s.sec != nil {
		posture["network"] = s.sec.GetNetworkTelemetry()
		posture["host_metrics"] = s.sec.GetHostMetrics()
		underAttack, uaReason := s.sec.IsUnderAttackMode()
		posture["under_attack_mode"] = underAttack
		posture["under_attack_reason"] = uaReason
		posture["cloud_rules"] = s.sec.GetCloudRulesStatus()
	}
	qps, bps := s.store.GetRealtimeRate(siteID)
	posture["realtime_qps"] = qps
	posture["realtime_bps"] = bps
	posture["policy"] = s.store.GetSettings().Security
	writeJSON(w, http.StatusOK, posture)
}

func (s *Server) handleSecurityEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	startTS, endTS := parseTimeRange(r)
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	items, total, err := s.store.ListSecurityEventsFiltered(
		q.Get("site_id"), q.Get("category"), q.Get("severity"),
		strings.TrimSpace(q.Get("ip")), strings.TrimSpace(q.Get("location")), strings.TrimSpace(q.Get("ban_status")),
		startTS, endTS, page, pageSize,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) handleSecurityEventDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "无效的安全事件 ID")
		return
	}
	detail, err := s.store.GetSecurityEventForensics(id)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if event, ok := detail["event"].(model.SecurityEvent); ok {
		detail["is_blocked_now"] = false
		if s.fw != nil {
			block, err := s.store.FindBlockedIP(event.SourceIP)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "无法核对内核封禁记录")
				return
			}
			if block.IP != "" && (block.SiteID == "ssh_jail") == (event.Category == "ssh_brute") {
				current := []model.BlockedIP{block}
				s.fw.VerifyBlocks(current)
				state := current[0].RuleEnforcement
				detail["block_enforcement"] = state
				detail["is_blocked_now"] = state.State == "verified"
				detail["has_block_record"] = true
			}
		}
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleListWhitelist(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListWhitelistEntries(r.URL.Query().Get("type"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleAddWhitelist(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req struct {
		Type   string `json:"type"` // "ip" | "uri"
		Value  string `json:"value"`
		Remark string `json:"remark"`
		Source string `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	entry, err := s.store.AddWhitelistEntry(req.Type, req.Value, req.Remark, req.Source)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// If whitelisting an IP that was previously banned, automatically unban it from kernel firewall & reset offense strikes!
	if entry.Type == "ip" {
		if err := s.applyWhitelistUnblock(entry.Value); err != nil {
			writeError(w, http.StatusInternalServerError, "已保存白名单，解封或清零失败："+err.Error())
			return
		}
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) applyWhitelistUnblock(ip string) error {
	if s.fw != nil {
		if err := s.fw.UnblockIPWithReason(ip, "whitelist_unblock", "加入全局白名单自动解封"); err != nil {
			return err
		}
	}
	return s.store.ResetIPOffenseHistory(ip)
}

func (s *Server) handleRemoveWhitelist(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		id = strings.TrimSpace(r.URL.Query().Get("value"))
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少要移除的白名单标识")
		return
	}
	if err := s.store.RemoveWhitelistEntry(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListCustomRules(w http.ResponseWriter, _ *http.Request) {
	items, err := s.store.ListCustomRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleSaveCustomRule(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	var rule model.CustomDefenseRule
	if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
		writeError(w, http.StatusBadRequest, "规则格式错误")
		return
	}
	rule.Name = strings.TrimSpace(rule.Name)
	rule.Pattern = strings.TrimSpace(rule.Pattern)
	if rule.Name == "" || rule.Pattern == "" {
		writeError(w, http.StatusBadRequest, "规则名称与匹配内容不能为空")
		return
	}
	if rule.Operator == "regex" {
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			writeError(w, http.StatusBadRequest, "正则表达式语法无效: "+err.Error())
			return
		}
	}
	saved, err := s.store.SaveCustomRule(rule)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteCustomRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteCustomRule(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBaotaStatus(w http.ResponseWriter, _ *http.Request) {
	settings := s.store.GetSettings()
	var directCDN int64
	if s.sec != nil {
		directCDN = s.sec.DirectCDNHits()
	}
	env := baota.DetectEnv(settings.BaotaCompatMode, directCDN)
	domain := settings.PanelDomain
	if domain == "" {
		domain = "panel.example.com"
	}
	port := settings.Port
	if port <= 0 {
		port = 9098
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"env":                        env,
		"snippet":                    baota.BuildCDNRealIPSnippet(settings.CustomCDNBlocks),
		"apache_cdn_snippet":         baota.BuildApacheCDNRealIPSnippet(settings.CustomCDNBlocks),
		"emergency_limit_snippet":    baota.BuildEmergencyLimitSnippet(40),
		"apache_emergency_snippet":   baota.BuildApacheEmergencyLimitSnippet(),
		"nginx_panel_proxy_snippet":  baota.BuildNginxPanelProxySnippet(domain, port, settings.EnableHTTPS, "", ""),
		"apache_panel_proxy_snippet": baota.BuildApachePanelProxySnippet(domain, port, settings.EnableHTTPS, "", ""),
	})
}

func (s *Server) handleBaotaEmergencyLimit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enable    bool `json:"enable"`
		PerIPConn int  `json:"per_ip_conn"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	if err := baota.ApplyBaotaEmergencyLimit(req.Enable, req.PerIPConn); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "baota_emergency_limit", baota.TraceEmergencyLimitConf, fmt.Sprintf("Web 并发连接护盾: enable=%v per_ip=%d", req.Enable, req.PerIPConn), true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enable})
}

func (s *Server) handleBaotaPanelProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enable  bool   `json:"enable"`
		Domain  string `json:"domain"`
		SSLCert string `json:"ssl_cert"`
		SSLKey  string `json:"ssl_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	cur := s.store.GetSettings()
	domain := sanitizeDomainInput(req.Domain)
	if domain == "" {
		domain = sanitizeDomainInput(cur.PanelDomain)
	}
	port := cur.Port
	if port <= 0 {
		port = 9098
	}
	if err := baota.ApplyPanelDomainProxy(req.Enable, domain, port, cur.EnableHTTPS, req.SSLCert, req.SSLKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Enable && domain != "" {
		cur.PanelDomain = domain
		_ = s.store.SaveSettings(cur)
	}
	s.audit(r, "panel_domain_proxy", domain, fmt.Sprintf("面板域名反向代理: enable=%v", req.Enable), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"enabled": req.Enable,
		"domain":  domain,
	})
}

func (s *Server) handleGetCloudRules(w http.ResponseWriter, _ *http.Request) {
	if s.sec == nil {
		writeJSON(w, http.StatusOK, model.CloudRulesStatus{})
		return
	}
	writeJSON(w, http.StatusOK, s.sec.GetCloudRulesStatus())
}

func (s *Server) handleSyncCloudRules(w http.ResponseWriter, r *http.Request) {
	if s.sec == nil {
		writeError(w, http.StatusInternalServerError, "安全引擎未就绪")
		return
	}
	st, err := s.sec.SyncCloudRulesNow()
	if err != nil {
		s.audit(r, "cloud_rules_sync", "cloud_cve_rules", "同步失败已回退本地基线: "+err.Error(), false)
		writeJSON(w, http.StatusOK, map[string]any{"status": st, "warning": err.Error()})
		return
	}
	s.audit(r, "cloud_rules_sync", st.Version, fmt.Sprintf("热同步 Nuclei %d 条全球 CVE (%d Web高精规则) + OWASP CRS %d 条核心字典特征", st.NucleiCVEs, st.NucleiWebRules, st.CRSDictCount+st.ScannerCount), true)
	writeJSON(w, http.StatusOK, map[string]any{"status": st})
}

func (s *Server) handleEmergencyToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EmergencyMode         *string `json:"emergency_mode"`
		EmergencyPauseAllBans *bool   `json:"emergency_pause_all_bans"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	cur := s.store.GetSettings()
	if req.EmergencyMode != nil {
		mode := strings.TrimSpace(*req.EmergencyMode)
		if mode != "auto" && mode != "forced_on" && mode != "forced_off" {
			mode = "auto"
		}
		cur.Security.EmergencyMode = mode
	}
	if req.EmergencyPauseAllBans != nil {
		cur.Security.EmergencyPauseAllBans = *req.EmergencyPauseAllBans
	}
	if err := s.store.SaveSettings(cur); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "emergency_mode_change", cur.Security.EmergencyMode,
		fmt.Sprintf("战时模式=%s, 紧急暂停全部自动封禁=%v", cur.Security.EmergencyMode, cur.Security.EmergencyPauseAllBans), true)
	underAttack, reason := false, ""
	if s.sec != nil {
		underAttack, reason = s.sec.IsUnderAttackMode()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                       true,
		"emergency_mode":           cur.Security.EmergencyMode,
		"emergency_pause_all_bans": cur.Security.EmergencyPauseAllBans,
		"under_attack_mode":        underAttack,
		"under_attack_reason":      reason,
	})
}

func (s *Server) handleSSHPolicyUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnableSSHGuard *bool `json:"enable_ssh_guard"`
		SSHAutoBan     *bool `json:"ssh_auto_ban"`
		SSHTieredBan   *bool `json:"ssh_tiered_ban"`
		SSHMaxFails    *int  `json:"ssh_max_fails"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	cur := s.store.GetSettings()
	if req.EnableSSHGuard != nil {
		cur.Security.EnableSSHGuard = *req.EnableSSHGuard
	}
	if req.SSHAutoBan != nil {
		cur.Security.SSHAutoBan = *req.SSHAutoBan
		cur.Security.EnableSSHPortBlock = *req.SSHAutoBan
	}
	if req.SSHTieredBan != nil {
		cur.Security.SSHTieredBan = *req.SSHTieredBan
	}
	if req.SSHMaxFails != nil && *req.SSHMaxFails >= 2 && *req.SSHMaxFails <= 50 {
		cur.Security.SSHMaxFails = *req.SSHMaxFails
	}
	if err := s.store.SaveSettings(cur); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "ssh_policy_updated", "sshd",
		fmt.Sprintf("SSH监听=%v, 自动真封=%v, 阶梯封禁=%v, 失败阈值=%d",
			cur.Security.EnableSSHGuard, cur.Security.SSHAutoBan, cur.Security.SSHTieredBan, cur.Security.SSHMaxFails), true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "security": cur.Security})
}

func (s *Server) handleListWebshells(w http.ResponseWriter, _ *http.Request) {
	items := s.store.ListWebshellFindings()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"dirs":    s.store.GetSettings().Security.WebshellDirs,
		"enabled": s.store.GetSettings().Security.EnableWebshellScan,
	})
}

func (s *Server) handleRunWebshellScan(w http.ResponseWriter, r *http.Request) {
	if s.sec == nil {
		writeError(w, http.StatusInternalServerError, "安全引擎未就绪")
		return
	}
	var req struct {
		ExtraDir string `json:"extra_dir"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	var extra []string
	if strings.TrimSpace(req.ExtraDir) != "" {
		extra = append(extra, strings.TrimSpace(req.ExtraDir))
	}
	findings, scanned, err := s.sec.RunWebshellScan(extra...)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "webshell_scan", "webroots", fmt.Sprintf("扫描 %d 个脚本文件，发现 %d 个风险文件", scanned, len(findings)), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":         findings,
		"scanned_files": scanned,
	})
}

func (s *Server) handleListQuarantine(w http.ResponseWriter, _ *http.Request) {
	items := s.store.ListQuarantineRecords()
	wl := s.store.ListFileWhitelist()
	writeJSON(w, http.StatusOK, map[string]any{
		"items":       items,
		"whitelist":   wl,
		"total_bytes": s.store.TotalQuarantineBytes(),
	})
}

func (s *Server) handleIsolateFile(w http.ResponseWriter, r *http.Request) {
	if s.sec == nil {
		writeError(w, http.StatusInternalServerError, "安全引擎未就绪")
		return
	}
	var req struct {
		FilePath string `json:"file_path"`
		RuleName string `json:"rule_name"`
		Severity string `json:"severity"`
		Snippet  string `json:"snippet"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.FilePath) == "" {
		writeError(w, http.StatusBadRequest, "请提供待隔离的文件路径")
		return
	}
	if req.RuleName == "" {
		req.RuleName = "管理员手动隔离"
	}
	if req.Severity == "" {
		req.Severity = "high"
	}
	rec, err := s.sec.QuarantineFile(req.FilePath, req.RuleName, req.Severity, req.Snippet, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "quarantine_isolate", req.FilePath, "手动将风险文件移入服务器隔离库: "+rec.ID, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

func (s *Server) handleRestoreQuarantine(w http.ResponseWriter, r *http.Request) {
	if s.sec == nil {
		writeError(w, http.StatusInternalServerError, "安全引擎未就绪")
		return
	}
	var req struct {
		ID             string `json:"id"`
		TrustWhitelist bool   `json:"trust_whitelist"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeError(w, http.StatusBadRequest, "缺少隔离记录 ID")
		return
	}
	rec, err := s.sec.RestoreQuarantinedFile(req.ID, req.TrustWhitelist)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "quarantine_restore", rec.OrigPath, fmt.Sprintf("从隔离库原位恢复文件 (加白=%v)", req.TrustWhitelist), true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

func (s *Server) handleDeleteQuarantine(w http.ResponseWriter, r *http.Request) {
	if s.sec == nil {
		writeError(w, http.StatusInternalServerError, "安全引擎未就绪")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少隔离记录 ID")
		return
	}
	if err := s.sec.DeleteQuarantinedFile(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "quarantine_delete", id, "彻底删除已隔离木马副本", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAddFileWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MatchType string `json:"match_type"`
		Value     string `json:"value"`
		Remark    string `json:"remark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	entry, err := s.store.AddFileWhitelist(req.MatchType, req.Value, req.Remark)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "file_whitelist_add", entry.Value, "添加木马扫描信任白名单 ("+entry.MatchType+")", true)
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) handleRemoveFileWhitelist(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "缺少文件白名单 ID")
		return
	}
	if err := s.store.RemoveFileWhitelist(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items := s.store.ListAdminAuditLogs(limit)
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleBaotaCDNRealIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enable bool `json:"enable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	settings := s.store.GetSettings()
	if err := baota.ApplyBaotaCDNRealIP(req.Enable, settings.CustomCDNBlocks); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	settings.BaotaCDNRealIPEnabled = req.Enable
	_ = s.store.SaveSettings(settings)
	s.audit(r, "baota_cdn_realip", baota.TraceCDNRealIPConf, fmt.Sprintf("宝塔 CDN real_ip 透传配置: enable=%v", req.Enable), true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enable})
}

func (s *Server) handleGetSSLStatus(w http.ResponseWriter, _ *http.Request) {
	var items []model.SSLCertStatus
	if s.sec != nil {
		items = s.sec.GetSSLCertStatuses()
	}
	if items == nil {
		items = []model.SSLCertStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRunSSLScan(w http.ResponseWriter, _ *http.Request) {
	var items []model.SSLCertStatus
	if s.sec != nil {
		items = s.sec.RunSSLInspection()
	}
	if items == nil {
		items = []model.SSLCertStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGetUptimeStatus(w http.ResponseWriter, _ *http.Request) {
	var items []model.SiteHealthStatus
	if s.sec != nil {
		items = s.sec.GetUptimeStatuses()
	}
	if items == nil {
		items = []model.SiteHealthStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"enabled": s.store.GetSettings().Security.EnableUptimeCheck,
	})
}

func (s *Server) handleRunUptimeScan(w http.ResponseWriter, _ *http.Request) {
	var items []model.SiteHealthStatus
	if s.sec != nil {
		items = s.sec.RunUptimeInspection()
	}
	if items == nil {
		items = []model.SiteHealthStatus{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"enabled": s.store.GetSettings().Security.EnableUptimeCheck,
	})
}

func (s *Server) handleToggleUptimeCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnableUptimeCheck *bool `json:"enable_uptime_check"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.EnableUptimeCheck == nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	cur := s.store.GetSettings()
	cur.Security.EnableUptimeCheck = *req.EnableUptimeCheck
	if err := s.store.SaveSettings(cur); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "uptime_check_toggle", "uptime_monitor", fmt.Sprintf("主动站点可用性探活巡检开关: %v", *req.EnableUptimeCheck), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"enabled": cur.Security.EnableUptimeCheck,
	})
}

func (s *Server) handleListBlocks(w http.ResponseWriter, _ *http.Request) {
	items, err := s.store.ListBlockedIPs()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.fw.VerifyBlocks(items)
	writeJSON(w, http.StatusOK, map[string]any{
		"backend": s.fw.Backend(),
		"items":   items,
	})
}

func (s *Server) handleAddBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP          string `json:"ip"`
		Reason      string `json:"reason"`
		SiteID      string `json:"site_id"`
		DurationSec int64  `json:"duration_sec"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数格式错误")
		return
	}
	adminIP := getRequestClientIP(r)
	rec, err := s.fw.BlockIP(req.IP, req.Reason, req.SiteID, adminIP, req.DurationSec)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleRemoveBlock(w http.ResponseWriter, r *http.Request) {
	ip := r.URL.Query().Get("ip")
	if ip == "" {
		writeError(w, http.StatusBadRequest, "缺少 ip 参数")
		return
	}
	if err := s.fw.UnblockIP(ip); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBanHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	items, total, err := s.store.QueryBanHistory(
		q.Get("status"), q.Get("source_type"), q.Get("location"), q.Get("search"),
		page, pageSize,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.fw != nil {
		var active []model.BlockedIP
		var indexes []int
		for i, item := range items {
			if item.Status != "active" {
				continue
			}
			block, err := s.store.FindBlockedIP(item.IP)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "无法核对封禁历史")
				return
			}
			if block.IP == "" || block.SiteID != item.SiteID || block.CreatedAt != item.CreatedAt {
				items[i].RuleEnforcement = &model.RuleEnforcement{State: "unverified", Note: "未找到对应的当前规则"}
				continue
			}
			active = append(active, block)
			indexes = append(indexes, i)
		}
		s.fw.VerifyBlocks(active)
		for i, index := range indexes {
			items[index].RuleEnforcement = active[i].RuleEnforcement
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
	})
}

func (s *Server) handleExportBanHistoryCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filename := "trace_ban_history_" + time.Now().Format("20060102_150405") + ".csv"
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_ = s.store.ExportBanHistoryCSV(w, q.Get("status"), q.Get("source_type"), q.Get("location"), q.Get("search"))
}

func (s *Server) handleBanHistoryToWhitelist(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		Remark string `json:"remark"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.IP) == "" {
		writeError(w, http.StatusBadRequest, "请提供要转入白名单的 IP 地址")
		return
	}
	ip := strings.TrimSpace(req.IP)
	remark := strings.TrimSpace(req.Remark)
	if remark == "" {
		remark = "从封禁历史转入白名单并清零前科"
	}
	entry, err := s.store.AddWhitelistEntry("ip", ip, remark, "manual")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	if err := s.applyWhitelistUnblock(entry.Value); err != nil {
		writeError(w, http.StatusInternalServerError, "已保存白名单，解封或清零失败："+err.Error())
		return
	}
	s.audit(r, "ban_history_to_whitelist", ip, "从封禁历史转入全局白名单并清零阶梯前科", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entry": entry})
}

func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	items, err := s.store.ListReports(q.Get("period_type"), q.Get("site_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleGenerateReport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PeriodType string `json:"period_type"`
		SiteID     string `json:"site_id"`
		StartTime  int64  `json:"start_time"`
		EndTime    int64  `json:"end_time"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "参数错误")
		return
	}
	now := time.Now()
	if req.EndTime <= 0 {
		req.EndTime = now.Unix()
	}
	if req.StartTime <= 0 {
		if req.PeriodType == "monthly" {
			req.StartTime = now.AddDate(0, 0, -30).Unix()
		} else {
			req.PeriodType = "weekly"
			req.StartTime = now.AddDate(0, 0, -7).Unix()
		}
	}
	rec, err := s.reporter.GenerateReport(req.PeriodType, req.SiteID, req.StartTime, req.EndTime)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handlePrintReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, ok := s.store.GetReport(id)
	if !ok {
		http.Error(w, "报告不存在", http.StatusNotFound)
		return
	}
	autoPrint := r.URL.Query().Get("pdf") == "1"
	htmlOut := s.reporter.RenderPrintableHTML(rec, autoPrint)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(htmlOut))
}

func (s *Server) handleEmailReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.reporter.SendReportEmail(id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteReport(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetSettings()
	var directCDN int64
	if s.sec != nil {
		directCDN = s.sec.DirectCDNHits()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":    cfg,
		"agent_token": cfg.AgentToken,
		"storage":     s.store.GetStorageMetrics(),
		"baota":       baota.DetectEnv(cfg.BaotaCompatMode, directCDN),
	})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	var incoming model.PanelSettings
	if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
		writeError(w, http.StatusBadRequest, "配置参数格式有误")
		return
	}
	cur := s.store.GetSettings()
	prevCDNBlocks := strings.Join(cur.CustomCDNBlocks, ",")
	prevWebBlock := cur.Security.EnableWebServerBlock
	cur.BrandName = "Trace"
	cur.BaotaCompatMode = incoming.BaotaCompatMode
	cur.BindLocalOnly = incoming.BindLocalOnly
	cur.PanelDomain = sanitizeDomainInput(incoming.PanelDomain)
	cur.BlockDirectIP = incoming.BlockDirectIP && cur.PanelDomain != ""
	for i, raw := range incoming.CustomCDNBlocks {
		value := strings.TrimSpace(raw)
		if _, prefix, err := net.ParseCIDR(value); err == nil {
			incoming.CustomCDNBlocks[i] = prefix.String()
		} else if ip := net.ParseIP(value); ip != nil {
			if ip.To4() != nil {
				incoming.CustomCDNBlocks[i] = ip.String() + "/32"
			} else {
				incoming.CustomCDNBlocks[i] = ip.String() + "/128"
			}
		} else {
			writeError(w, http.StatusBadRequest, "自定义 CDN 地址必须是有效 IP 或 CIDR")
			return
		}
	}
	cur.CustomCDNBlocks = incoming.CustomCDNBlocks
	cur.GlobalFilter = incoming.GlobalFilter
	cur.WhitelistIPs = incoming.WhitelistIPs
	cur.TrustedCDN = incoming.TrustedCDN
	cur.SMTP = incoming.SMTP
	incoming.Security.EnableUptimeCheck = cur.Security.EnableUptimeCheck
	cur.Security = incoming.Security
	cur.Webhook = incoming.Webhook
	// Security Hardening: lock Update.Repo to official repo; only allow Token & Proxy from Web UI
	cur.Update.Repo = updater.DefaultRepo
	cur.Update.Token = strings.TrimSpace(incoming.Update.Token)
	cur.Update.Proxy = strings.TrimSpace(incoming.Update.Proxy)
	if cur.Security.DefendedRegion == "" {
		cur.Security.DefendedRegion = "北京"
	}
	if cur.Security.BanScoreThreshold < 3 {
		cur.Security.BanScoreThreshold = 10
	}
	if incoming.Port >= 80 && incoming.Port <= 65535 {
		cur.Port = incoming.Port
	}
	ent := strings.TrimSpace(incoming.SecurityEntrance)
	if ent != "" && ent != "/" && !strings.HasPrefix(ent, "/") {
		ent = "/" + ent
	}
	if ent == "/" {
		ent = ""
	}
	cur.SecurityEntrance = ent
	cur.EnableHTTPS = incoming.EnableHTTPS
	cur.AutoSelfSignedTLS = incoming.AutoSelfSignedTLS
	cur.TLSCertFile = strings.TrimSpace(incoming.TLSCertFile)
	cur.TLSKeyFile = strings.TrimSpace(incoming.TLSKeyFile)
	if cur.EnableHTTPS && cur.AutoSelfSignedTLS && (cur.TLSCertFile == "" || cur.TLSKeyFile == "") {
		if crt, key, err := storage.EnsureSelfSignedTLS(s.store.DataDir()); err == nil {
			cur.TLSCertFile = crt
			cur.TLSKeyFile = key
		}
	}

	if err := s.store.SaveSettings(cur); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cur.SecurityEntrance != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     "trace_entrance",
			Value:    computeEntranceToken(cur.SecurityEntrance, cur.JWTSecret),
			Path:     "/",
			HttpOnly: true,
			Secure:   isHTTPSRequest(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   86400 * 30,
		})
	}
	s.collector.SyncSites()
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	var warnings []string
	// Auto-refresh active 00_trace_cdn_realip.conf whenever CustomCDNBlocks change
	if strings.Join(cur.CustomCDNBlocks, ",") != prevCDNBlocks {
		if cur.BaotaCDNRealIPEnabled || baota.DetectEnv(cur.BaotaCompatMode, 0).CDNRealIPActive {
			if err := baota.ApplyBaotaCDNRealIP(true, cur.CustomCDNBlocks); err != nil {
				warnings = append(warnings, "CDN 真实 IP 配置同步失败："+err.Error())
			}
		}
	}
	// Sync Web-layer 403 blocklist when CDN Web-block toggle changes
	if cur.Security.EnableWebServerBlock != prevWebBlock && s.fw != nil {
		if err := s.fw.SyncWebServerBlocklist(); err != nil {
			warnings = append(warnings, "Web 层封禁同步失败："+err.Error())
		}
	}
	s.audit(r, "settings_updated", "global_settings", "管理员更新了面板全局运行与防御策略", true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": cur, "warnings": warnings})
}

func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	var cfg model.SMTPConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, "SMTP 参数无效")
		return
	}
	htmlBody := `<div style="font-family:'Google Sans',sans-serif;padding:24px;border:1px solid #DADCE0;border-radius:12px;max-width:520px;">
		<h2 style="color:#1A73E8;margin-top:0;">Trace 网站监控与安全分析 — 邮件连通性测试成功</h2>
		<p style="color:#5F6368;font-size:14px;">当你收到这封邮件时，说明 SMTP 服务器配置正确，Trace 将按计划为你投递每周与每月运营安全报表。</p>
	</div>`
	if err := report.SendHTMLEmail(cfg, "[Trace] SMTP 测试邮件", htmlBody); err != nil {
		writeError(w, http.StatusBadRequest, "发送失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestSMTPAlert(w http.ResponseWriter, r *http.Request) {
	var cfg model.SMTPConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, "SMTP 参数无效")
		return
	}
	toList := cfg.AlertToEmails
	if len(toList) == 0 {
		toList = cfg.ToEmails
	}
	if len(toList) == 0 {
		writeError(w, http.StatusBadRequest, "请先填写安全警报收件邮箱或默认收件邮箱")
		return
	}
	htmlBody := notify.BuildSecurityAlertHTML(
		"安全警报邮件通道连通性测试",
		"- 测试状态: 邮件警报推送通道连接正常\n- 覆盖事件: 木马检测与隔离、评分自动封禁、SSH 暴力破解、站点宕机或篡改、SSL 证书到期\n- 防轰炸保护: 同类事件冷却窗口 + 每小时上限限流已启用",
	)
	if err := notify.SendRawHTMLEmail(cfg, toList, "[Trace 安全警报测试] 邮件通知通道正常", htmlBody); err != nil {
		writeError(w, http.StatusBadRequest, "发送失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

type panelConfigBackup struct {
	Version       string                     `json:"version"`
	ExportedAt    string                     `json:"exported_at"`
	Settings      model.PanelSettings        `json:"settings"`
	Sites         []model.Site               `json:"sites"`
	Whitelist     []model.WhitelistEntry     `json:"whitelist"`
	CustomRules   []model.CustomDefenseRule  `json:"custom_rules"`
	FileWhitelist []model.FileWhitelistEntry `json:"file_whitelist"`
}

func (s *Server) handleExportBackup(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetSettings()
	// Strip sensitive credentials from exported backup
	cfg.PasswordHash = ""
	cfg.JWTSecret = ""
	cfg.TOTPSecret = ""
	cfg.AgentToken = ""
	sites, _ := s.store.ListSites()
	wl, _ := s.store.ListWhitelistEntries("")
	rules, _ := s.store.ListCustomRules()
	fwl := s.store.ListFileWhitelist()

	bundle := panelConfigBackup{
		Version:       PanelVersion,
		ExportedAt:    time.Now().Format(time.RFC3339),
		Settings:      cfg,
		Sites:         sites,
		Whitelist:     wl,
		CustomRules:   rules,
		FileWhitelist: fwl,
	}
	s.audit(r, "config_backup_export", "panel_config", "导出了面板配置与防御规则 JSON 备份", true)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"trace-backup-%s.json\"", time.Now().Format("20060102-150405")))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(bundle)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var bundle panelConfigBackup
	if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
		writeError(w, http.StatusBadRequest, "备份文件 JSON 格式无效: "+err.Error())
		return
	}
	if bundle.Version == "" {
		writeError(w, http.StatusBadRequest, "无效的 Trace 备份文件（缺少版本标识）")
		return
	}
	cur := s.store.GetSettings()
	// Restore non-credential settings while preserving admin credentials, JWT/TOTP secrets, and official update repo
	restored := bundle.Settings
	restored.BrandName = "Trace"
	restored.AdminUser = cur.AdminUser
	restored.PasswordHash = cur.PasswordHash
	restored.JWTSecret = cur.JWTSecret
	restored.TOTPSecret = cur.TOTPSecret
	restored.TOTPEnabled = cur.TOTPEnabled
	restored.AgentToken = cur.AgentToken
	restored.Initialized = cur.Initialized
	restored.Update.Repo = updater.DefaultRepo
	if restored.Port < 80 || restored.Port > 65535 {
		restored.Port = cur.Port
	}
	restored.PanelDomain = sanitizeDomainInput(restored.PanelDomain)
	if restored.PanelDomain == "" {
		restored.BlockDirectIP = false
	}
	if err := s.store.SaveSettings(restored); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	restoredSites := 0
	for _, site := range bundle.Sites {
		if site.Name == "" || site.AccessLogPath == "" {
			continue
		}
		if err := storage.ValidateSafeLogPath(site.AccessLogPath); err != nil {
			continue
		}
		if site.ErrorLogPath != "" {
			if err := storage.ValidateSafeLogPath(site.ErrorLogPath); err != nil {
				continue
			}
		}
		if err := s.store.SaveSite(site); err == nil {
			restoredSites++
		}
	}
	restoredWL := 0
	for _, wle := range bundle.Whitelist {
		if _, err := s.store.AddWhitelistEntry(wle.Type, wle.Value, wle.Remark, wle.Source); err == nil {
			restoredWL++
		}
	}
	restoredRules := 0
	for _, rule := range bundle.CustomRules {
		if rule.Name == "" || rule.Pattern == "" {
			continue
		}
		if _, err := s.store.SaveCustomRule(rule); err == nil {
			restoredRules++
		}
	}
	restoredFWL := 0
	for _, f := range bundle.FileWhitelist {
		if _, err := s.store.AddFileWhitelist(f.MatchType, f.Value, f.Remark); err == nil {
			restoredFWL++
		}
	}
	if s.collector != nil {
		s.collector.SyncSites()
	}
	if s.sec != nil {
		s.sec.ReloadRulesAndWhitelist()
	}
	s.audit(r, "config_backup_restore", bundle.Version, fmt.Sprintf("导入恢复配置成功: 站点=%d 白名单=%d 规则=%d 文件白名单=%d", restoredSites, restoredWL, restoredRules, restoredFWL), true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"sites":          restoredSites,
		"whitelist":      restoredWL,
		"custom_rules":   restoredRules,
		"file_whitelist": restoredFWL,
	})
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	var cfg model.WebhookConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeError(w, http.StatusBadRequest, "Webhook 参数无效")
		return
	}
	err := s.webhook.DispatchAll(
		cfg,
		"Trace 安全告警通道连通性测试",
		"- **当前状态**: 机器人推送连接正常\n- **覆盖告警**: CC/DDoS 洪泛、Web 漏洞扫描、5xx 激增、SSL 到期预警、SSH 暴力破解",
	)
	if err != nil {
		writeError(w, http.StatusBadRequest, "发送失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, _ *http.Request) {
	hostname, _ := os.Hostname()
	env := snippet.DetectNginxEnv()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":          PanelVersion,
		"hostname":         hostname,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"uptime_sec":       int64(time.Since(s.startedAt).Seconds()),
		"goroutines":       runtime.NumGoroutine(),
		"memory_alloc_mb":  float64(mem.Alloc) / 1024 / 1024,
		"firewall_backend": s.fw.Backend(),
		"nginx_env":        env,
		"storage":          s.store.GetStorageMetrics(),
		"host_metrics":     s.sec.GetHostMetrics(),
	})
}

func (s *Server) handleGenerateSelfSignedTLS(w http.ResponseWriter, _ *http.Request) {
	crt, key, err := storage.EnsureSelfSignedTLS(s.store.DataDir())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成自签名 HTTPS 证书失败: "+err.Error())
		return
	}
	cur := s.store.GetSettings()
	cur.EnableHTTPS = true
	cur.AutoSelfSignedTLS = true
	cur.TLSCertFile = crt
	cur.TLSKeyFile = key
	if err := s.store.SaveSettings(cur); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"cert_file": crt,
		"key_file":  key,
		"message":   "已生成 10 年期 ECDSA P-256 自签名 HTTPS 证书并启用加密配置（重启 trace-panel 服务后即走 https:// 访问）",
	})
}

func (s *Server) handleCheckUpdate(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetSettings().Update
	repo, token, _ := updater.ResolveCredentials(s.store.DataDir(), cfg.Repo, cfg.Token, cfg.Proxy)
	info, err := updater.CheckLatest(repo, token, PanelVersion)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUpdateProgress(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, updater.GetUpdateProgress())
}

func (s *Server) handleApplyUpdate(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetSettings().Update
	repo, token, proxy := updater.ResolveCredentials(s.store.DataDir(), cfg.Repo, cfg.Token, cfg.Proxy)
	prog, err := updater.StartAsyncSelfUpdate(repo, token, proxy, PanelVersion, func() {
		// Detached restart via systemd, with clean self-exit fallback so systemd Restart=always always spawns the new binary.
		go func() {
			time.Sleep(1200 * time.Millisecond)
			_ = exec.Command("sh", "-c", "systemctl restart trace-panel >/dev/null 2>&1 &").Start()
			time.Sleep(3500 * time.Millisecond)
			os.Exit(0)
		}()
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "self_update_started", PanelVersion, "启动后台异步在线平滑升级", true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"progress": prog,
		"message":  "已启动后台高速下载与校验，请查看下方实时升级进度条",
	})
}

func (s *Server) handleStorageCleanup(w http.ResponseWriter, _ *http.Request) {
	removed := s.store.EnforceRetentionAndDiskGuard()
	writeJSON(w, http.StatusOK, map[string]any{
		"removed_shards": removed,
		"storage":        s.store.GetStorageMetrics(),
	})
}

func (s *Server) handleSeedDemo(w http.ResponseWriter, _ *http.Request) {
	if err := SeedDemoData(s.store, s.parser); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	time.Sleep(1800 * time.Millisecond)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleClearDemo(w http.ResponseWriter, _ *http.Request) {
	sites, _ := s.store.ListSites()
	removed := 0
	for _, st := range sites {
		if st.Source == "demo" {
			_ = s.store.DeleteSite(st.ID, true)
			removed++
		}
	}
	s.collector.SyncSites()
	writeJSON(w, http.StatusOK, map[string]any{"removed": removed})
}
