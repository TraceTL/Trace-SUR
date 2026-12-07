package security

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/libinjection-go"

	"trace-panel/internal/baota"
	"trace-panel/internal/enricher"
	"trace-panel/internal/firewall"
	"trace-panel/internal/model"
	"trace-panel/internal/notify"
	"trace-panel/internal/storage"
)

type crsRule struct {
	id       string
	category string
	severity string
	label    string
	score    int
	keywords []string
}

// OWASP CRS-inspired weighted anomaly rules: single weak tokens score 2-3 (below default threshold 5),
// whereas multi-token syntactic exploit payloads or compound indicators cross threshold >= 5.
var crsRules = []crsRule{
	{
		id: "CRS-932100", category: "rce", severity: "critical", label: "远程命令/代码执行 (RCE)", score: 6,
		keywords: []string{
			"${jndi:", "jndi:ldap", "jndi:rmi", "/bin/sh", "/bin/bash", "cmd.exe /c",
			"php://input", "invokefunction", "call_user_func_array", "eval(base64_decode",
			"runtime.getruntime", "wget http://", "curl http://",
		},
	},
	{
		id: "CRS-942100", category: "sqli", severity: "high", label: "SQL 注入联合查询 (SQLi)", score: 6,
		keywords: []string{
			"union select", "union all select", "information_schema.", "extractvalue(",
			"updatexml(", "' or '1'='1", "\" or \"1\"=\"1", "' or 1=1--", "waitfor delay", "pg_sleep(",
		},
	},
	{
		id: "CRS-942200", category: "sqli", severity: "medium", label: "SQL 盲注与函数探测", score: 3,
		keywords: []string{
			"benchmark(", "sleep(", "load_file(", "group_concat(", "0x3a,0x", "and 1=1", "and 1=2",
		},
	},
	{
		id: "CRS-941100", category: "xss", severity: "high", label: "跨站脚本攻击载荷 (XSS)", score: 5,
		keywords: []string{
			"<script>", "<script ", "javascript:alert", "<svg/onload", "onerror=alert", "document.cookie",
		},
	},
	{
		id: "CRS-941200", category: "xss", severity: "medium", label: "可疑事件注入特征", score: 2,
		keywords: []string{
			"onerror=", "onload=", "onmouseover=", "<iframe",
		},
	},
	{
		id: "CRS-930100", category: "lfi", severity: "high", label: "目录穿越与敏感系统文件读取", score: 6,
		keywords: []string{
			"/etc/passwd", "/etc/shadow", "/proc/self/environ", "windows\\win.ini", "../../..", "..\\..\\",
		},
	},
	{
		id: "CRS-930200", category: "sensitive_probe", severity: "medium", label: "敏感配置文件与源码泄露探测", score: 5,
		keywords: []string{
			"/.env", "/.git/config", "/actuator/env", "/vendor/phpunit", ".sql.gz", "/backup.zip", "/www.zip", "/config.php.bak",
		},
	},
}

var scannerRules = []struct {
	kw    string
	id    string
	score int
}{
	{"sqlmap", "CRS-913100", 7},
	{"nuclei", "CRS-913101", 7},
	{"xray", "CRS-913102", 7},
	{"acunetix", "CRS-913103", 7},
	{"awvs", "CRS-913104", 7},
	{"nikto", "CRS-913105", 6},
	{"masscan", "CRS-913106", 6},
	{"zgrab", "CRS-913107", 6},
	{"nmap", "CRS-913108", 6},
	{"dirbuster", "CRS-913109", 6},
	{"gobuster", "CRS-913110", 6},
	{"wpscan", "CRS-913111", 6},
}

// Verified official search engine crawler prefixes (exempted from CC token-bucket throttling)
var verifiedSpiderCIDRs = []string{
	"220.181.108.0/24", "111.206.198.0/24", "111.206.221.0/24", "180.76.15.0/24", // Baidu
	"66.249.64.0/19", "66.249.80.0/20", // Googlebot
	"157.55.39.0/24", "40.77.167.0/24", "207.46.13.0/24", // Bingbot
	"111.225.148.0/22", // Bytespider
}

// CrowdSec-inspired per-IP token bucket + behavioral window tracker
type ipBehaviorBucket struct {
	tokens       float64
	lastRefillMs int64
	winID        int64
	winReqs      int
	winErrors    int
	lastPath     string
	samePathReqs int
	alertedWinID int64
	wafWinID     int64
	wafHighHits  int
	cveProbeHits int
	riskWinID    int64
	riskScore    int
}

type compiledCustomRule struct {
	rule  model.CustomDefenseRule
	regex *regexp.Regexp
}

type customRuleCounter struct {
	winID int64
	count int
}

type bruteWindow struct {
	winID       int64
	authHits    int
	authAlerted bool
	scanPaths   map[string]struct{}
	scanAlerted bool
}

// Engine coordinates Whitelist Pre-filtering, Custom Defense Rules, CrowdSec Token-Bucket CC Detection,
// OWASP CRS Anomaly Scoring WAF, L3/L4 DDoS telemetry, SSH brute-force guard, and SSL inspection.
type Engine struct {
	store   *storage.Engine
	fw      *firewall.Manager
	locator *enricher.IPLocator
	webhook *notify.Dispatcher

	ruleMu      sync.RWMutex
	wlNets      []*net.IPNet
	wlExactIPs  map[string]bool
	wlURIs      []string
	customRules []compiledCustomRule
	spiderNets  []*net.IPNet

	rateMu       sync.Mutex
	buckets      map[string]*ipBehaviorBucket
	ruleHits     map[string]*customRuleCounter
	bruteTracker map[string]*bruteWindow
	err5xxTs     int64
	err5xxCt     int

	directCDNHits atomic.Int64

	netMu      sync.RWMutex
	latestNet  model.NetworkTelemetry
	netHistory []model.NetHistoryPoint

	sslMu    sync.RWMutex
	sslCache []model.SSLCertStatus

	uptimeMu     sync.RWMutex
	uptimeCache  []model.SiteHealthStatus
	hostMu       sync.RWMutex
	latestHost   model.HostResourceMetrics
	prevCPUIdle  uint64
	prevCPUTotal uint64
	sshLogSource atomic.Value // string: "/var/log/auth.log" | "/var/log/secure" | "systemd-journald" | "inactive"

	cloudMu              sync.RWMutex
	cloudRules           []cloudCVERule
	cloudScanners        []string
	nucleiExact          map[string]nucleiCVERef
	nucleiQuery          map[string]nucleiCVERef
	crsRestrictedExact   map[string]bool
	crsRestrictedDotPref []string
	crsLFIFiles          []string
	crsShellTokens       []string
	crsPHPFuncs          []string
	crsPHPVars           []string
	cloudMalwareLiterals []string
	cloudStatus          model.CloudRulesStatus

	wartimeMu        sync.RWMutex
	wartimeUntil     int64
	wartimeReason    string
	synCookieApplied atomic.Bool

	stopCh chan struct{}
}

func NewEngine(store *storage.Engine, fw *firewall.Manager, locator *enricher.IPLocator, webhook *notify.Dispatcher) *Engine {
	eng := &Engine{
		store:        store,
		fw:           fw,
		locator:      locator,
		webhook:      webhook,
		wlExactIPs:   make(map[string]bool),
		buckets:      make(map[string]*ipBehaviorBucket),
		ruleHits:     make(map[string]*customRuleCounter),
		bruteTracker: make(map[string]*bruteWindow),
		stopCh:       make(chan struct{}),
	}
	eng.sshLogSource.Store("detecting")
	for _, raw := range verifiedSpiderCIDRs {
		if _, n, err := net.ParseCIDR(raw); err == nil {
			eng.spiderNets = append(eng.spiderNets, n)
		}
	}
	eng.ReloadRulesAndWhitelist()
	eng.initCloudRules()
	go eng.networkAndSSHLoop()
	go eng.sslInspectionLoop()
	go eng.uptimeAndHostLoop()
	go eng.cloudRulesSyncLoop()
	go eng.webshellMonitorLoop()
	return eng
}

func (e *Engine) Stop() {
	close(e.stopCh)
}

func (e *Engine) DirectCDNHits() int64 {
	return e.directCDNHits.Load()
}

// IsUnderAttackMode returns whether Peacetime/Wartime adaptive defense is currently in strict Wartime mode.
func (e *Engine) IsUnderAttackMode() (bool, string) {
	sec := e.store.GetSettings().Security
	switch sec.EmergencyMode {
	case "forced_on":
		return true, "管理员手动强制开启战时严防模式"
	case "forced_off":
		return false, ""
	}
	e.wartimeMu.RLock()
	defer e.wartimeMu.RUnlock()
	if time.Now().Unix() < e.wartimeUntil {
		return true, e.wartimeReason
	}
	return false, ""
}

func (e *Engine) ensureLinuxSynCookies() {
	if runtime.GOOS != "linux" || e.synCookieApplied.Load() {
		return
	}
	if prevRaw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_syncookies"); err == nil && e.store != nil {
		baota.RecordPrevSynCookies(e.store.DataDir(), strings.TrimSpace(string(prevRaw)))
	}
	if err := exec.Command("sysctl", "-w", "net.ipv4.tcp_syncookies=1").Run(); err == nil {
		e.synCookieApplied.Store(true)
	}
}

// evaluateWartimeTrigger evaluates host QPS, CPU, 5xx spike and SYN flood telemetry to switch Peacetime <-> Wartime.
func (e *Engine) evaluateWartimeTrigger(settings model.PanelSettings) {
	sec := settings.Security
	if sec.EmergencyMode == "forced_on" {
		e.ensureLinuxSynCookies()
		return
	}
	if sec.EmergencyMode == "forced_off" {
		e.wartimeMu.Lock()
		e.wartimeUntil = 0
		e.wartimeReason = ""
		e.wartimeMu.Unlock()
		return
	}

	now := time.Now().Unix()
	qpsThr := sec.UnderAttackQPS
	if qpsThr <= 0 {
		qpsThr = 150
	}
	cpuThr := sec.UnderAttackCPU
	if cpuThr <= 0 {
		cpuThr = 85
	}

	qps, _ := e.store.GetRealtimeRate("all")
	host := e.GetHostMetrics()
	e.netMu.RLock()
	underSyn := e.latestNet.UnderSYNFlood
	synCnt := e.latestNet.SynRecvCount
	e.netMu.RUnlock()

	e.rateMu.Lock()
	err5xx := 0
	if e.err5xxTs == now/60 {
		err5xx = e.err5xxCt
	}
	e.rateMu.Unlock()

	reason := ""
	switch {
	case underSyn:
		reason = fmt.Sprintf("检测到 SYN 半连接洪泛 (%d)，自动切换战时严防", synCnt)
	case qps >= float64(qpsThr):
		reason = fmt.Sprintf("站点实时 QPS 高达 %.1f (阈值 %.0f)，自动切换战时严防", qps, float64(qpsThr))
	case host.CPUPercent >= float64(cpuThr) && qps >= 20:
		reason = fmt.Sprintf("宿主机 CPU 负载飙升至 %.1f%% 且并发活跃，自动切换战时严防", host.CPUPercent)
	case err5xx >= 25:
		reason = fmt.Sprintf("1 分钟内 5xx 异常激增 (%d 次)，自动切换战时严防", err5xx)
	}

	if reason != "" {
		e.wartimeMu.Lock()
		e.wartimeUntil = now + 300 // Hold Wartime mode for at least 5 minutes
		e.wartimeReason = reason
		e.wartimeMu.Unlock()
		e.ensureLinuxSynCookies()
	}
}

// ReloadRulesAndWhitelist refreshes in-memory whitelist & custom defense rules immediately on config/rule edits.
func (e *Engine) ReloadRulesAndWhitelist() {
	wlEntries, _ := e.store.ListWhitelistEntries("all")
	var nets []*net.IPNet
	exactIPs := make(map[string]bool)
	var uris []string

	for _, it := range wlEntries {
		val := strings.TrimSpace(it.Value)
		if val == "" {
			continue
		}
		if it.Type == "uri" {
			uris = append(uris, val)
		} else {
			if strings.Contains(val, "/") {
				if _, n, err := net.ParseCIDR(val); err == nil {
					nets = append(nets, n)
				}
			} else {
				exactIPs[val] = true
			}
		}
	}

	rawRules, _ := e.store.ListCustomRules()
	var compiled []compiledCustomRule
	for _, r := range rawRules {
		if !r.Enabled {
			continue
		}
		cr := compiledCustomRule{rule: r}
		if r.Operator == "regex" && r.Pattern != "" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				continue
			}
			cr.regex = re
		}
		compiled = append(compiled, cr)
	}

	e.ruleMu.Lock()
	e.wlNets = nets
	e.wlExactIPs = exactIPs
	e.wlURIs = uris
	e.customRules = compiled
	e.ruleMu.Unlock()
}

func (e *Engine) isWhitelisted(ipStr, uriPath string) bool {
	e.ruleMu.RLock()
	defer e.ruleMu.RUnlock()

	if e.wlExactIPs[ipStr] {
		return true
	}
	if parsed := net.ParseIP(ipStr); parsed != nil {
		for _, n := range e.wlNets {
			if n.Contains(parsed) {
				return true
			}
		}
	}
	for _, u := range e.wlURIs {
		if uriPath == u || strings.HasPrefix(uriPath, u) {
			return true
		}
	}
	return false
}

func (e *Engine) isVerifiedSpiderIP(ipStr string) bool {
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return false
	}
	for _, n := range e.spiderNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// InspectEntry evaluates Whitelist -> Custom Rules -> CrowdSec Token-Bucket CC -> OWASP CRS Anomaly Scoring.
func (e *Engine) InspectEntry(ent *model.LogEntry) {
	if ent == nil || ent.RemoteIP == "" || ent.Country == "本地网络" {
		return
	}
	settings := e.store.GetSettings()
	if ent.NodeID != "" && ent.NodeID != "local" {
		// Agent traffic was served on another machine. This host's firewall cannot enforce it.
		settings.Security.AutoMitigate = false
		settings.Security.EmergencyPauseAllBans = true
	}
	sec := settings.Security
	now := time.Now().Unix()

	// Never trigger real-time rate-limiting or firewall bans on historical/replayed log lines (>30s old)
	if ent.Timestamp <= 0 || (now-ent.Timestamp) > 30 || (ent.Timestamp-now) > 30 {
		return
	}

	// Stage 0.A: Only exempt known CDN Edge Node IPs when TrustedCDN is explicitly enabled by user;
	// on direct-origin servers, Cloudflare WARP / proxy exit IPs must NOT trigger false CDN alerts or bypass blocks.
	if settings.TrustedCDN {
		if parsed := net.ParseIP(ent.RemoteIP); parsed != nil && enricher.IsKnownPublicCDN(parsed, settings.CustomCDNBlocks) {
			e.directCDNHits.Add(1)
			return
		}
	}

	// Stage 0.B: Pre-filter against IP/CIDR and URI Whitelist
	if e.isWhitelisted(ent.RemoteIP, ent.Path) {
		return
	}

	// Stage 1: Evaluate User Custom Defense Rules (sorted by Priority; "allow" rules bypass everything)
	if handled := e.evaluateCustomRules(ent, settings); handled {
		return
	}

	// Stage 1.B: Visual GeoIP Access Control (Feature B: block overseas / region blacklist / region allowlist + true spider exemption)
	if e.evaluateGeoAccessControl(ent, settings) {
		return
	}

	// Stage 1.C: Spoofed Fake Spider Detection & Optional Auto-Ban (Feature A)
	if ent.SpiderVerified == -1 {
		e.handleSpoofedSpider(ent, settings)
	}

	// Track 5xx availability spike alerting
	if ent.Status >= 500 {
		e.rateMu.Lock()
		minSlot := now / 60
		if e.err5xxTs != minSlot {
			e.err5xxTs = minSlot
			e.err5xxCt = 0
		}
		e.err5xxCt++
		spike := e.err5xxCt == 25
		e.rateMu.Unlock()
		if spike && settings.Webhook.On5xxSpike {
			e.webhook.NotifyIfAllowed(
				settings.Webhook,
				"5xx_spike_"+ent.SiteID,
				"网站 5xx 服务端异常激增告警",
				fmt.Sprintf("- **站点**: %s\n- **最近 1 分钟 5xx 次数**: >= 25 次\n- **最近触发接口**: `%s` (`%d`)",
					ent.Host, ent.URI, ent.Status),
			)
		}
	}

	// Stage 2: CrowdSec Behavioral Token-Bucket CC Flood Engine
	// Strip static resources & verified official search spiders (NEVER exempt spoofed fake spiders!)
	isTrueSpider := ent.SpiderVerified == 1 || (ent.SpiderName == "" && e.isVerifiedSpiderIP(ent.RemoteIP))
	if sec.EnableCCDetect && (ent.IsPV || ent.SpiderVerified == -1) && !isTrueSpider {
		e.inspectCrowdSecCC(ent, settings)
	}

	// Stage 2.5: Slow Login Credential Stuffing & 404/403 Directory Scan Detector
	if sec.IsLoginBruteDetectEnabled() && !isTrueSpider {
		e.inspectBruteAndDirScan(ent, settings)
	}

	// Stage 3: OWASP CRS Anomaly Scoring + CMS Exclusion Engine
	if sec.EnableWAFDetect {
		e.inspectOWASPAnomalyWAF(ent, settings)
	}
}

func (e *Engine) evaluateCustomRules(ent *model.LogEntry, settings model.PanelSettings) bool {
	e.ruleMu.RLock()
	rules := e.customRules
	e.ruleMu.RUnlock()
	if len(rules) == 0 {
		return false
	}

	queryPart := ""
	if qIdx := strings.IndexByte(ent.URI, '?'); qIdx >= 0 && qIdx+1 < len(ent.URI) {
		queryPart = ent.URI[qIdx+1:]
	}

	for _, cr := range rules {
		r := cr.rule
		var fieldVal string
		switch r.Field {
		case "uri":
			fieldVal = NormalizeAttackInput(ent.Path)
		case "query":
			fieldVal = NormalizeAttackInput(queryPart)
		case "ua":
			fieldVal = ent.UserAgent
		case "ip":
			fieldVal = ent.RemoteIP
		case "referer":
			fieldVal = ent.Referer
		case "method":
			fieldVal = ent.Method
		case "post_body":
			fieldVal = NormalizeAttackInput(ent.PostBody)
		case "country":
			fieldVal = ent.Country
		case "province":
			fieldVal = ent.Province
		default:
			fieldVal = NormalizeAttackInput(ent.URI)
		}

		matched := matchOperator(fieldVal, r.Operator, r.Pattern, cr.regex)
		if !matched {
			continue
		}

		// Check optional frequency window threshold
		if r.WindowSec > 0 && r.Threshold > 1 {
			now := time.Now().Unix()
			winID := now / int64(r.WindowSec)
			key := r.ID + "|" + ent.RemoteIP
			e.rateMu.Lock()
			cnt := e.ruleHits[key]
			if cnt == nil || cnt.winID != winID {
				cnt = &customRuleCounter{winID: winID, count: 0}
				e.ruleHits[key] = cnt
			}
			cnt.count++
			curCnt := cnt.count
			e.rateMu.Unlock()
			if curCnt < r.Threshold {
				continue
			}
		}

		e.store.IncrementCustomRuleHit(r.ID)

		if r.Action == "allow" {
			return true // Bypass all subsequent CC & WAF checks
		}

		banned := false
		if r.Action == "block" && !settings.Security.EmergencyPauseAllBans {
			dur := r.BanDuration
			if dur < 0 {
				dur = settings.Security.AutoBanDurationSec
			}
			if _, err := e.fw.BlockIPWithMeta(ent.RemoteIP, "自定义规则封禁: "+r.Name, ent.SiteID, "", dur, "custom_rule", 0); err == nil {
				banned = true
			}
		}

		_ = e.store.RecordSecurityEvent(model.SecurityEvent{
			Timestamp:      ent.Timestamp,
			NodeID:         ent.NodeID,
			SiteID:         ent.SiteID,
			SiteName:       ent.Host,
			Category:       "custom_rule",
			Severity:       boolStr(r.Action == "block", "critical", "high"),
			AttackLabel:    "自定义策略: " + r.Name,
			RuleID:         r.ID,
			AnomalyScore:   10,
			ScoreBreakdown: fmt.Sprintf("命中自定义规则 [%s] (%s %s %s)", r.Name, r.Field, r.Operator, r.Pattern),
			SourceIP:       ent.RemoteIP,
			Country:        ent.Country,
			Province:       ent.Province,
			City:           ent.City,
			ISP:            ent.ISP,
			Method:         ent.Method,
			TargetURI:      ent.URI,
			UserAgent:      ent.UserAgent,
			PayloadSnippet: truncateStr(fieldVal, 180),
			AutoBanned:     banned,
			HitCount:       1,
		})
		return true
	}
	return false
}

func matchOperator(val, op, pattern string, re *regexp.Regexp) bool {
	if op == "ip" || (strings.Contains(pattern, "/") && net.ParseIP(val) != nil) {
		if _, cidr, err := net.ParseCIDR(pattern); err == nil {
			return cidr.Contains(net.ParseIP(val))
		}
	}
	vLow := strings.ToLower(val)
	pLow := strings.ToLower(pattern)
	switch op {
	case "equals":
		return vLow == pLow
	case "prefix":
		return strings.HasPrefix(vLow, pLow)
	case "not_contains":
		return !strings.Contains(vLow, pLow)
	case "regex":
		if re != nil {
			return re.MatchString(val)
		}
		return false
	default: // "contains"
		return pLow != "" && strings.Contains(vLow, pLow)
	}
}

var phpDeserialRe = regexp.MustCompile(`(?i)\bo:[0-9]{1,3}:"[a-z0-9_\\]{2,64}"`)

// accumulateRiskAndMaybeBan tracks a 10-minute rolling threat score per IP and enforces 4-stage tiered auto-bans
// (15m -> 2h -> 24h -> 7d, never permanent unless manually blocked by admin).
func (e *Engine) accumulateRiskAndMaybeBan(ent *model.LogEntry, settings model.PanelSettings, addScore int, label, sourceType string) (bool, int, string) {
	sec := settings.Security
	if addScore <= 0 {
		return false, 0, ""
	}
	now := time.Now().Unix()
	win10m := now / 600

	e.rateMu.Lock()
	b := e.buckets[ent.RemoteIP]
	if b == nil {
		b = &ipBehaviorBucket{tokens: 60, lastRefillMs: time.Now().UnixMilli(), riskWinID: win10m}
		e.buckets[ent.RemoteIP] = b
	}
	if b.riskWinID != win10m {
		b.riskWinID = win10m
		b.riskScore = 0
	}
	b.riskScore += addScore
	curRisk := b.riskScore

	thr := sec.BanScoreThreshold
	if thr <= 0 {
		thr = 10
	}
	if underAttack, _ := e.IsUnderAttackMode(); underAttack && thr > 5 {
		thr = maxIntVal(5, thr/2)
	}
	shouldBan := sec.AutoMitigate && !sec.EmergencyPauseAllBans && curRisk >= thr
	if shouldBan {
		b.riskScore = 0 // Reset rolling bucket after triggering block
	}
	e.rateMu.Unlock()

	if !shouldBan {
		return false, curRisk, ""
	}

	dur := sec.AutoBanDurationSec
	if dur <= 0 {
		dur = 900
	}
	strike := 0
	strikeNote := ""
	if sec.EnableTieredAutoBan {
		next, tieredDur, err := e.store.PreviewAutoBanStrike(ent.RemoteIP)
		if err != nil {
			return false, curRisk, " · 无法核对阶梯记录，封禁未执行"
		}
		strike = next
		dur = tieredDur
		strikeNote = fmt.Sprintf(" (第%d次阶梯封禁 %s)", strike, formatDurationLabel(dur))
	}
	if sourceType == "" {
		sourceType = "score_auto"
	}
	reason := fmt.Sprintf("威胁评分达标自动封禁: %s (10分钟累计 %d/%d 分)%s", label, curRisk, thr, strikeNote)
	if _, err := e.fw.BlockIPWithMeta(ent.RemoteIP, reason, ent.SiteID, "", dur, sourceType, strike); err != nil {
		return false, curRisk, " · IP 封禁未生效：" + err.Error()
	}

	mailBody := fmt.Sprintf("- **受攻站点**: %s\n- **封禁 IP**: `%s` (%s %s)\n- **触发原因**: %s\n- **目标路径**: `%s %s`\n- **阶梯时长**: %s（到期自动解封）",
		ent.Host, ent.RemoteIP, ent.Country, ent.Province, reason, ent.Method, truncateStr(ent.URI, 140), formatDurationLabel(dur))
	e.webhook.NotifySecurityEmail(settings.SMTP, "auto_ban", "email_ban_"+ent.RemoteIP, "攻击 IP 达到评分阈值已自动封禁", mailBody)
	return true, curRisk, strikeNote
}

func formatDurationLabel(sec int64) string {
	switch {
	case sec >= 86400:
		return fmt.Sprintf("%d 天", sec/86400)
	case sec >= 3600:
		return fmt.Sprintf("%d 小时", sec/3600)
	default:
		return fmt.Sprintf("%d 分钟", maxIntVal(1, int(sec/60)))
	}
}

func (e *Engine) inspectCrowdSecCC(ent *model.LogEntry, settings model.PanelSettings) {
	sec := settings.Security
	burst, refillQPS := resolveCCParams(sec)
	if underAttack, _ := e.IsUnderAttackMode(); underAttack {
		burst = maxIntVal(15, burst/2)
		refillQPS = refillQPS * 0.6
	}
	winSec := int64(sec.CCWindowSec)
	if winSec <= 0 {
		winSec = 10
	}
	nowMs := time.Now().UnixMilli()
	winID := (nowMs / 1000) / winSec

	e.rateMu.Lock()
	if len(e.buckets) > 80000 {
		e.buckets = make(map[string]*ipBehaviorBucket)
	}
	b := e.buckets[ent.RemoteIP]
	if b == nil {
		b = &ipBehaviorBucket{
			tokens:       float64(burst),
			lastRefillMs: nowMs,
			winID:        winID,
		}
		e.buckets[ent.RemoteIP] = b
	}

	// Refill tokens proportional to elapsed milliseconds
	elapsedSec := float64(nowMs-b.lastRefillMs) / 1000.0
	if elapsedSec > 0 {
		b.tokens += elapsedSec * refillQPS
		if b.tokens > float64(burst) {
			b.tokens = float64(burst)
		}
		b.lastRefillMs = nowMs
	}
	b.tokens -= 1.0

	if b.winID != winID {
		b.winID = winID
		b.winReqs = 0
		b.winErrors = 0
		b.samePathReqs = 0
		b.lastPath = ent.Path
	}
	b.winReqs++
	if ent.Status >= 400 {
		b.winErrors++
	}
	if ent.Path == b.lastPath {
		b.samePathReqs++
	} else if b.samePathReqs <= 1 {
		b.lastPath = ent.Path
		b.samePathReqs = 1
	}

	exhausted := b.tokens <= 0
	alreadyAlerted := b.alertedWinID == winID
	winReqs := b.winReqs
	winErrors := b.winErrors
	samePath := b.samePathReqs
	if exhausted && !alreadyAlerted {
		// Require behavioral confirmation to prevent false positives on heavy SPA users
		sameRatio := float64(samePath) / float64(maxIntVal(1, winReqs))
		errRatio := float64(winErrors) / float64(maxIntVal(1, winReqs))
		isScriptBot := ent.DeviceType == "Bot" || ent.UserAgent == ""
		extremeFlood := float64(winReqs)/float64(winSec) > refillQPS*2.2

		confirmed := sec.SensitivityLevel == "strict" || sameRatio >= 0.70 || errRatio >= 0.35 || isScriptBot || extremeFlood
		if confirmed {
			b.alertedWinID = winID
			e.rateMu.Unlock()

			banThr := sec.BanScoreThreshold
			if banThr <= 0 {
				banThr = 10
			}
			autoBanned, _, strikeNote := e.accumulateRiskAndMaybeBan(ent, settings, maxIntVal(10, banThr), fmt.Sprintf("CC 洪泛 (%ds内 %d 请求)", winSec, winReqs), "cc_flood")
			qps := float64(winReqs) / float64(winSec)
			reason := fmt.Sprintf("令牌桶耗尽(容量%d) · %ds内 %d 次动态请求(%.1f QPS) · 单接口集中度 %.0f%% · 异常状态率 %.0f%%%s",
				burst, winSec, winReqs, qps, sameRatio*100, errRatio*100, strikeNote)

			_ = e.store.RecordSecurityEvent(model.SecurityEvent{
				Timestamp:      ent.Timestamp,
				NodeID:         ent.NodeID,
				SiteID:         ent.SiteID,
				SiteName:       ent.Host,
				Category:       "cc_flood",
				Severity:       "critical",
				AttackLabel:    "CC 应用层高频洪泛",
				RuleID:         "CROWDSEC-HTTP-FLOOD",
				AnomalyScore:   10,
				ScoreBreakdown: reason,
				SourceIP:       ent.RemoteIP,
				Country:        ent.Country,
				Province:       ent.Province,
				City:           ent.City,
				ISP:            ent.ISP,
				Method:         ent.Method,
				TargetURI:      ent.URI,
				UserAgent:      ent.UserAgent,
				PayloadSnippet: reason,
				AutoBanned:     autoBanned,
				HitCount:       int64(winReqs),
			})

			if settings.Webhook.OnCCAttack {
				e.webhook.NotifyIfAllowed(
					settings.Webhook,
					"cc_"+ent.RemoteIP,
					"检测到 CC 应用层高频洪泛攻击",
					fmt.Sprintf("- **受攻站点**: %s\n- **攻击源 IP**: `%s` (%s %s %s)\n- **判定依据**: %s\n- **目标接口**: `%s`\n- **自动处置**: %s",
						ent.Host, ent.RemoteIP, ent.Country, ent.Province, ent.ISP, reason, ent.URI,
						boolStr(autoBanned, "已由内核防火墙自动拦截(80/443)", "仅记录告警")),
				)
			}
			return
		}
	}
	e.rateMu.Unlock()
}

func (e *Engine) inspectOWASPAnomalyWAF(ent *model.LogEntry, settings model.PanelSettings) {
	sec := settings.Security

	// Built-in CMS admin editor exclusions (prevents false positives when editing posts/SQL in WordPress, Halo, Typecho, phpMyAdmin)
	if sec.EnableCMSExclusions && ent.Status >= 200 && ent.Status < 400 {
		pLow := strings.ToLower(ent.Path)
		if strings.HasPrefix(pLow, "/wp-admin/") || strings.HasPrefix(pLow, "/wp-json/wp/") ||
			strings.HasPrefix(pLow, "/apis/api.console.halo.run/") || strings.HasPrefix(pLow, "/admin/write-") ||
			(strings.HasPrefix(pLow, "/phpmyadmin/") && ent.Method == "POST") {
			return
		}
	}

	verdict := e.evaluateWAF(ent, sec)
	if verdict == nil {
		return
	}
	e.recordWAFAlert(ent, settings, *verdict)
}

type wafVerdict struct {
	score                                                 int
	category, severity, label, ruleID, snippet, breakdown string
}

func (v wafVerdict) event(ent *model.LogEntry, summary string) model.SecurityEvent {
	return model.SecurityEvent{
		Timestamp: ent.Timestamp, NodeID: ent.NodeID, SiteID: ent.SiteID, SiteName: ent.Host,
		Category: v.category, Severity: v.severity, AttackLabel: v.label, RuleID: v.ruleID,
		AnomalyScore: v.score, ScoreBreakdown: summary, SourceIP: ent.RemoteIP,
		Country: ent.Country, Province: ent.Province, City: ent.City, ISP: ent.ISP,
		Method: ent.Method, TargetURI: ent.URI, UserAgent: ent.UserAgent, PayloadSnippet: v.snippet, HitCount: 1,
	}
}

func (e *Engine) evaluateWAF(ent *model.LogEntry, sec model.SecurityPolicy) *wafVerdict {
	threshold := resolveWAFThreshold(sec)
	totalScore := 0
	var breakdowns []string
	topCat := ""
	topSev := "medium"
	topLabel := ""
	topRuleID := ""
	topSnippet := ""

	uaLower := strings.ToLower(ent.UserAgent)
	scannerMatched := false
	for _, sr := range scannerRules {
		if strings.Contains(uaLower, sr.kw) {
			totalScore += sr.score
			breakdowns = append(breakdowns, fmt.Sprintf("%s(扫描器:%s +%d分)", sr.id, sr.kw, sr.score))
			topCat = "scanner"
			topSev = "high"
			topLabel = "自动化漏洞扫描器探测"
			topRuleID = sr.id
			topSnippet = "UA: " + truncateStr(ent.UserAgent, 140)
			scannerMatched = true
			break
		}
	}
	if !scannerMatched && uaLower != "" {
		e.cloudMu.RLock()
		cloudScanners := e.cloudScanners
		e.cloudMu.RUnlock()
		for _, kw := range cloudScanners {
			if strings.Contains(uaLower, kw) {
				totalScore += 6
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-CLOUD-SCANNER(OWASP云端扫描器:%s +6分)", kw))
				topCat = "scanner"
				topSev = "high"
				topLabel = "自动化漏洞扫描器探测 (OWASP CRS)"
				topRuleID = "CRS-CLOUD-SCANNER"
				topSnippet = "UA: " + truncateStr(ent.UserAgent, 140)
				break
			}
		}
	}

	normURI := NormalizeAttackInput(ent.URI)
	normRef := NormalizeAttackInput(ent.Referer)
	normBody := NormalizeAttackInput(ent.PostBody)
	combined := normURI + " " + normRef + " " + normBody

	// Stage 3.A: OWASP libinjection-go AST lexical SQLi & XSS engine (on decoded query string & POST body)
	normQuery := ""
	if qIdx := strings.IndexByte(ent.URI, '?'); qIdx >= 0 && qIdx+1 < len(ent.URI) {
		normQuery = NormalizeAttackInput(ent.URI[qIdx+1:])
	}
	checkLibInj := func(labelSrc, val string) {
		if len(val) < 3 {
			return
		}
		if isSQLi, fp := libinjection.IsSQLi(val); isSQLi {
			totalScore += 6
			breakdowns = append(breakdowns, fmt.Sprintf("CRS-LIBINJ-SQLI(词法AST:%s fp=%s +6分)", labelSrc, string(fp)))
			if topCat == "" || topCat == "scanner" || topSev != "critical" {
				topCat = "sqli"
				topSev = "critical"
				topLabel = "SQL 注入攻击 (OWASP libinjection AST)"
				topRuleID = "CRS-LIBINJ-SQLI"
				topSnippet = fmt.Sprintf("[AST fp:%s] %s", string(fp), truncateStr(val, 160))
			}
		}
		if len(val) >= 4 && libinjection.IsXSS(val) {
			totalScore += 6
			breakdowns = append(breakdowns, fmt.Sprintf("CRS-LIBINJ-XSS(词法XSS:%s +6分)", labelSrc))
			if topCat == "" || topCat == "scanner" {
				topCat = "xss"
				topSev = "high"
				topLabel = "跨站脚本攻击 (OWASP libinjection XSS)"
				topRuleID = "CRS-LIBINJ-XSS"
				topSnippet = fmt.Sprintf("[AST XSS] %s", truncateStr(val, 160))
			}
		}
	}
	checkLibInj("query", normQuery)
	checkLibInj("body", normBody)

	// Stage 3.B: Built-in OWASP CRS weighted signature rules
	for _, rule := range crsRules {
		for _, kw := range rule.keywords {
			if strings.Contains(combined, kw) {
				totalScore += rule.score
				breakdowns = append(breakdowns, fmt.Sprintf("%s(特征:%s +%d分)", rule.id, kw, rule.score))
				if topCat == "" || rule.score >= 6 {
					topCat = rule.category
					topSev = rule.severity
					topLabel = rule.label
					topRuleID = rule.id
					sample := normURI
					if normBody != "" && strings.Contains(normBody, kw) {
						sample = "POST: " + normBody
					}
					topSnippet = fmt.Sprintf("[%s] %s", kw, truncateStr(sample, 160))
				}
				break // Count at most once per CRS rule group
			}
		}
	}

	// Stage 3.C: Embedded Baseline + Custom Cloud Web CVE Rules (Header/Body/URI exploits)
	e.cloudMu.RLock()
	cRules := e.cloudRules
	nExact := e.nucleiExact
	nQuery := e.nucleiQuery
	rExact := e.crsRestrictedExact
	rDotPref := e.crsRestrictedDotPref
	lfiList := e.crsLFIFiles
	shellList := e.crsShellTokens
	phpFuncs := e.crsPHPFuncs
	phpVars := e.crsPHPVars
	e.cloudMu.RUnlock()
	for _, cr := range cRules {
		hitPattern := ""
		for _, tgt := range cr.Targets {
			var hay string
			switch tgt {
			case "ua":
				hay = uaLower
			case "referer":
				hay = normRef
			case "body":
				hay = normBody
			default: // "uri"
				hay = normURI
			}
			if hay == "" {
				continue
			}
			for _, pat := range cr.Patterns {
				if pat != "" && strings.Contains(hay, pat) {
					hitPattern = pat
					break
				}
			}
			if hitPattern != "" {
				break
			}
		}
		if hitPattern != "" {
			totalScore += cr.Score
			breakdowns = append(breakdowns, fmt.Sprintf("%s(云端漏洞库:%s +%d分)", cr.ID, hitPattern, cr.Score))
			if topCat == "" || cr.Score >= 6 {
				topCat = cr.Category
				topSev = cr.Severity
				topLabel = cr.Label
				topRuleID = cr.ID
				topSnippet = fmt.Sprintf("[%s] %s", hitPattern, truncateStr(normURI, 160))
			}
		}
	}

	// Stage 3.D: ProjectDiscovery nuclei-templates (13.5k★) O(1) Live Web CVE Engine
	pLow := strings.ToLower(ent.Path)
	var matchedNuclei *nucleiCVERef
	if len(nExact) > 0 && pLow != "" {
		if ref, ok := nExact[pLow]; ok {
			rCopy := ref
			matchedNuclei = &rCopy
		}
	}
	if matchedNuclei == nil && len(nQuery) > 0 && normQuery != "" && strings.Contains(normQuery, "option=com_") {
		for qk, ref := range nQuery {
			if strings.Contains(normQuery, qk) {
				rCopy := ref
				matchedNuclei = &rCopy
				break
			}
		}
	}
	if matchedNuclei != nil {
		nowSec := time.Now().Unix()
		winID5m := nowSec / 300
		e.rateMu.Lock()
		b := e.buckets[ent.RemoteIP]
		if b == nil {
			b = &ipBehaviorBucket{tokens: 60, lastRefillMs: time.Now().UnixMilli(), wafWinID: winID5m}
			e.buckets[ent.RemoteIP] = b
		}
		if b.wafWinID != winID5m {
			b.wafWinID = winID5m
			b.wafHighHits = 0
			b.cveProbeHits = 0
		}
		b.cveProbeHits++
		probes := b.cveProbeHits
		e.rateMu.Unlock()

		if matchedNuclei.HighConf || ent.Status >= 400 || probes >= 2 {
			totalScore += 6
			breakdowns = append(breakdowns, fmt.Sprintf("%s(Nuclei实时CVE库 +6分)", matchedNuclei.ID))
			if topCat == "" || topCat == "scanner" || topSev != "critical" {
				topCat = "cve_exploit"
				topSev = "critical"
				topLabel = fmt.Sprintf("云端新 CVE 漏洞利用 (%s)", matchedNuclei.ID)
				topRuleID = matchedNuclei.ID
				topSnippet = fmt.Sprintf("[%s] %s (%s)", matchedNuclei.ID, matchedNuclei.Name, truncateStr(ent.URI, 120))
			}
		} else {
			// Zero-FP guard: 200 OK on non-vendor path only adds weak score (2 < threshold 5)
			totalScore += 2
			breakdowns = append(breakdowns, fmt.Sprintf("%s(Nuclei弱路径提示 +2分)", matchedNuclei.ID))
		}
	}

	// Stage 3.E: OWASP Core Rule Set (3.4k★) Live Dictionaries (Restricted Files, LFI OS Files, Unix Shell RCE)
	if pLow != "" && (len(rDotPref) > 0 || len(rExact) > 0) {
		restrictedHit := ""
		isDotFile := false
		for _, pref := range rDotPref {
			if strings.HasPrefix(pLow, pref) || strings.Contains(pLow, pref) {
				restrictedHit = pref
				isDotFile = true
				break
			}
		}
		if restrictedHit == "" && len(rExact) > 0 {
			if rExact[pLow] {
				restrictedHit = pLow
			} else if slashIdx := strings.LastIndexByte(pLow, '/'); slashIdx >= 0 {
				seg := pLow[slashIdx:]
				if rExact[seg] {
					restrictedHit = seg
				}
			}
			if strings.HasPrefix(restrictedHit, "/.") {
				isDotFile = true
			}
		}
		if restrictedHit != "" {
			if isDotFile || ent.Status >= 400 {
				totalScore += 6
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-930130(OWASP敏感文件:%s +6分)", restrictedHit))
				if topCat == "" || topCat == "scanner" {
					topCat = "sensitive_probe"
					topSev = "high"
					topLabel = "OWASP CRS 敏感配置/凭据探测"
					topRuleID = "CRS-930130"
					topSnippet = fmt.Sprintf("[%s] %s", restrictedHit, truncateStr(ent.URI, 150))
				}
			} else {
				totalScore += 2
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-930130(敏感文件名弱提示:%s +2分)", restrictedHit))
			}
		}
	}

	if normQuery != "" || normBody != "" || strings.Contains(normURI, "..") {
		payloadHay := normQuery + " " + normBody
		if strings.Contains(normURI, "..") {
			payloadHay = normURI + " " + payloadHay
		}
		for _, lfiTok := range lfiList {
			if strings.Contains(payloadHay, lfiTok) {
				totalScore += 6
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-930120(OWASP系统文件LFI:%s +6分)", lfiTok))
				if topCat == "" || topCat == "scanner" {
					topCat = "lfi"
					topSev = "high"
					topLabel = "OWASP CRS 系统敏感文件读取 (LFI)"
					topRuleID = "CRS-930120"
					topSnippet = fmt.Sprintf("[%s] %s", lfiTok, truncateStr(payloadHay, 150))
				}
				break
			}
		}
	}

	if normQuery != "" || normBody != "" {
		shellHay := normQuery + " " + normBody
		for _, shTok := range shellList {
			if strings.Contains(shellHay, shTok) {
				totalScore += 6
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-932160(OWASP Shell命令注入:%s +6分)", shTok))
				if topCat == "" || topCat == "scanner" || topSev != "critical" {
					topCat = "rce"
					topSev = "critical"
					topLabel = "OWASP CRS 远程 Shell 命令注入 (RCE)"
					topRuleID = "CRS-932160"
					topSnippet = fmt.Sprintf("[%s] %s", shTok, truncateStr(shellHay, 150))
				}
				break
			}
		}
	}

	// Stage 3.F: HTTP-Layer PHP Injection & Malicious PHP Upload Protection (OWASP CRS 933xxx)
	if sec.EnablePHPProtection {
		phpHay := normURI + " " + normBody
		// 1. PHP stream wrappers & ini/CGI injection (note: NormalizeAttackInput collapses "//" to "/")
		phpWrappers := []string{
			"php:/filter", "php:/input", "phar:/", "expect:/", "data:/text/",
			"allow_url_include", "auto_prepend_file", "auto_append_file",
		}
		for _, w := range phpWrappers {
			if strings.Contains(phpHay, w) {
				totalScore += 8
				breakdowns = append(breakdowns, fmt.Sprintf("CRS-933100(PHP伪协议/配置注入:%s +8分)", w))
				topCat = "php_injection"
				topSev = "critical"
				topLabel = "PHP 注入与伪协议利用"
				topRuleID = "CRS-933100"
				topSnippet = fmt.Sprintf("[%s] %s", w, truncateStr(phpHay, 150))
				break
			}
		}
		// 2. Malicious PHP executable / .user.ini upload attempts
		if (ent.Method == "POST" || ent.Method == "PUT") && (strings.HasSuffix(pLow, ".phtml") ||
			strings.HasSuffix(pLow, ".phar") || strings.HasSuffix(pLow, ".php5") ||
			strings.HasSuffix(pLow, ".php7") || strings.HasSuffix(pLow, "/.user.ini")) {
			totalScore += 8
			breakdowns = append(breakdowns, fmt.Sprintf("CRS-933110(高危PHP脚本上传/配置篡改:%s +8分)", pLow))
			topCat = "php_injection"
			topSev = "critical"
			topLabel = "高危 PHP 脚本上传探测"
			topRuleID = "CRS-933110"
			topSnippet = fmt.Sprintf("[%s %s]", ent.Method, truncateStr(ent.URI, 150))
		}
		// 3. PHP Object Deserialization payload in query/body
		if (normQuery != "" || normBody != "") && phpDeserialRe.MatchString(normQuery+" "+normBody) {
			totalScore += 7
			breakdowns = append(breakdowns, "CRS-933170(PHP对象反序列化载荷 +7分)")
			if topCat == "" || topCat == "scanner" {
				topCat = "php_injection"
				topSev = "high"
				topLabel = "PHP 反序列化攻击载荷"
				topRuleID = "CRS-933170"
				topSnippet = truncateStr(normQuery+" "+normBody, 150)
			}
		}
		// 4. Synced OWASP CRS PHP dangerous function + superglobal variable injection in query/body
		if normQuery != "" || normBody != "" {
			qb := normQuery + " " + normBody
			hasPHPVar := false
			for _, pv := range phpVars {
				if strings.Contains(qb, pv) {
					hasPHPVar = true
					break
				}
			}
			if hasPHPVar {
				for _, pf := range phpFuncs {
					if strings.Contains(qb, pf) {
						totalScore += 7
						breakdowns = append(breakdowns, fmt.Sprintf("CRS-933150(PHP高危函数注入:%s +7分)", pf))
						topCat = "php_injection"
						topSev = "critical"
						topLabel = "PHP 代码执行函数注入"
						topRuleID = "CRS-933150"
						topSnippet = fmt.Sprintf("[%s] %s", pf, truncateStr(qb, 150))
						break
					}
				}
			}
		}
	}

	if totalScore < threshold || topCat == "" {
		return nil
	}

	if totalScore >= 8 {
		topSev = "critical"
	}

	return &wafVerdict{score: totalScore, category: topCat, severity: topSev, label: topLabel,
		ruleID: topRuleID, snippet: topSnippet, breakdown: strings.Join(breakdowns, " + ")}
}

func (e *Engine) recordWAFAlert(ent *model.LogEntry, settings model.PanelSettings, verdict wafVerdict) {
	autoBanned, rollingRisk, strikeNote := e.accumulateRiskAndMaybeBan(ent, settings, verdict.score, verdict.label, "score_auto")
	scoreSummary := fmt.Sprintf("本次 %d 分 (10分钟累计 %d 分): %s%s", verdict.score, rollingRisk, verdict.breakdown, strikeNote)
	event := verdict.event(ent, scoreSummary)
	event.AutoBanned = autoBanned
	_ = e.store.RecordSecurityEvent(event)

	if (verdict.severity == "critical" || autoBanned) && settings.Webhook.OnWebVuln {
		e.webhook.NotifyIfAllowed(
			settings.Webhook,
			"waf_"+verdict.category+"_"+ent.RemoteIP,
			"高危 Web 漏洞利用攻击告警",
			fmt.Sprintf("- **攻击类型**: %s (`%s`)\n- **异常评分**: %s\n- **目标站点**: %s\n- **攻击源 IP**: `%s` (%s %s)\n- **请求路径**: `%s %s`\n- **自动处置**: %s",
				verdict.label, verdict.ruleID, scoreSummary, ent.Host, ent.RemoteIP, ent.Country, ent.Province, ent.Method, ent.URI,
				boolStr(autoBanned, "Web IP 封禁已执行", "已审计记录")),
		)
	}
}

func resolveCCParams(sec model.SecurityPolicy) (burst int, refillQPS float64) {
	burst = sec.CCBurstCapacity
	refillQPS = sec.CCSustainedQPS
	switch sec.SensitivityLevel {
	case "relaxed":
		if burst <= 0 {
			burst = 100
		}
		if refillQPS <= 0 {
			refillQPS = 22.0
		}
	case "strict":
		if burst <= 0 {
			burst = 35
		}
		if refillQPS <= 0 {
			refillQPS = 7.0
		}
	default: // "balanced"
		if burst <= 0 {
			burst = 60
		}
		if refillQPS <= 0 {
			refillQPS = 12.0
		}
	}
	return
}

func resolveWAFThreshold(sec model.SecurityPolicy) int {
	if sec.WAFScoreThreshold > 0 {
		return sec.WAFScoreThreshold
	}
	switch sec.SensitivityLevel {
	case "relaxed":
		return 8
	case "strict":
		return 3
	default:
		return 5
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func boolStr(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}

func maxIntVal(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func normalizeGeoToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	alias := map[string]string{
		"cn": "中国", "china": "中国", "中国大陆": "中国", "内地": "中国",
		"us": "美国", "usa": "美国", "united states": "美国",
		"ru": "俄罗斯", "russia": "俄罗斯",
		"jp": "日本", "japan": "日本",
		"kr": "韩国", "korea": "韩国",
		"sg": "新加坡", "singapore": "新加坡",
		"de": "德国", "germany": "德国",
		"nl": "荷兰", "netherlands": "荷兰",
		"gb": "英国", "uk": "英国",
		"fr": "法国", "france": "法国",
		"in": "印度", "india": "印度",
		"vn": "越南", "vietnam": "越南",
		"ua": "乌克兰", "ukraine": "乌克兰",
		"中国香港": "香港", "hk": "香港",
		"中国澳门": "澳门", "mo": "澳门",
		"中国台湾": "台湾", "tw": "台湾",
	}
	if mapped, ok := alias[strings.ToLower(s)]; ok {
		return mapped
	}
	for _, sfx := range []string{"壮族自治区", "维吾尔自治区", "回族自治区", "特别行政区", "自治区", "省", "市"} {
		if len([]rune(s)) > len([]rune(sfx))+1 && strings.HasSuffix(s, sfx) {
			s = strings.TrimSuffix(s, sfx)
			break
		}
	}
	return s
}

// evaluateGeoAccessControl enforces SafeLine-style GeoIP regional blocking while optionally sparing verified SEO spiders.
func (e *Engine) evaluateGeoAccessControl(ent *model.LogEntry, settings model.PanelSettings) bool {
	sec := settings.Security
	mode := strings.TrimSpace(sec.GeoBlockMode)
	if mode == "" || mode == "off" {
		return false
	}
	if ent.Country == "" || ent.Country == "本地网络" || ent.Country == "内网" {
		return false
	}
	// Auto-exempt verified genuine search spiders (Googlebot/Bingbot/Baiduspider) so overseas block never hurts SEO!
	if sec.GeoAllowSpiders && (ent.SpiderVerified == 1 || e.isVerifiedSpiderIP(ent.RemoteIP)) {
		return false
	}

	entCountry := normalizeGeoToken(ent.Country)
	entProvince := normalizeGeoToken(ent.Province)

	var cleanTargets []string
	for _, raw := range sec.GeoCountries {
		if norm := normalizeGeoToken(raw); norm != "" {
			cleanTargets = append(cleanTargets, norm)
		}
	}

	shouldBlock := false
	reasonDetail := ""

	switch mode {
	case "block_overseas":
		if entCountry != "中国" && entProvince != "香港" && entProvince != "澳门" && entProvince != "台湾" {
			shouldBlock = true
			reasonDetail = fmt.Sprintf("地域访问控制: 拦截境外访问来源 (%s)", ent.Country)
		}
	case "block_list":
		for _, loc := range cleanTargets {
			if entCountry == loc || entProvince == loc {
				shouldBlock = true
				reasonDetail = fmt.Sprintf("地域黑名单命中: %s", loc)
				break
			}
		}
	case "allow_list":
		// Safety guard: never enforce an empty allow_list (prevents accidental 100% traffic block)
		if len(cleanTargets) > 0 {
			allowed := false
			for _, loc := range cleanTargets {
				if entCountry == loc || entProvince == loc {
					allowed = true
					break
				}
			}
			if !allowed {
				shouldBlock = true
				reasonDetail = fmt.Sprintf("地域白名单拦截: 非授权地区 (%s %s)", ent.Country, ent.Province)
			}
		}
	}

	if !shouldBlock {
		return false
	}

	banThr := sec.BanScoreThreshold
	if banThr <= 0 {
		banThr = 10
	}
	banned, _, _ := e.accumulateRiskAndMaybeBan(ent, settings, banThr, reasonDetail, "geo_block")

	_ = e.store.RecordSecurityEvent(model.SecurityEvent{
		Timestamp:      ent.Timestamp,
		NodeID:         ent.NodeID,
		SiteID:         ent.SiteID,
		SiteName:       ent.Host,
		Category:       "geo_block",
		Severity:       "medium",
		AttackLabel:    "地域访问控制拦截",
		RuleID:         "GEO-ACCESS-CTRL",
		AnomalyScore:   5,
		ScoreBreakdown: reasonDetail,
		SourceIP:       ent.RemoteIP,
		Country:        ent.Country,
		Province:       ent.Province,
		City:           ent.City,
		ISP:            ent.ISP,
		Method:         ent.Method,
		TargetURI:      ent.URI,
		UserAgent:      ent.UserAgent,
		PayloadSnippet: fmt.Sprintf("[%s · %s] %s %s", ent.Country, ent.Province, ent.Method, truncateStr(ent.URI, 120)),
		AutoBanned:     banned,
		HitCount:       1,
	})
	return true
}

// handleSpoofedSpider logs impersonated search engine bots and optionally blocks them on 80/443.
func (e *Engine) handleSpoofedSpider(ent *model.LogEntry, settings model.PanelSettings) {
	sec := settings.Security
	banned := false
	if sec.AutoBlockFakeSpider {
		banned, _, _ = e.accumulateRiskAndMaybeBan(ent, settings, 5, "冒充搜索引擎假蜘蛛: "+ent.SpiderLabel, "score_auto")
	}
	if sec.AutoBlockFakeSpider {
		_ = e.store.RecordSecurityEvent(model.SecurityEvent{
			Timestamp:      ent.Timestamp,
			NodeID:         ent.NodeID,
			SiteID:         ent.SiteID,
			SiteName:       ent.Host,
			Category:       "scanner",
			Severity:       "medium",
			AttackLabel:    "冒充搜索引擎假蜘蛛 (" + ent.SpiderLabel + ")",
			RuleID:         "SPIDER-SPOOF-DETECT",
			AnomalyScore:   5,
			ScoreBreakdown: fmt.Sprintf("UA 宣称 %s，但来源 IP %s 未通过官方 CIDR 与 FCrDNS 反向解析核验", ent.SpiderName, ent.RemoteIP),
			SourceIP:       ent.RemoteIP,
			Country:        ent.Country,
			Province:       ent.Province,
			City:           ent.City,
			ISP:            ent.ISP,
			Method:         ent.Method,
			TargetURI:      ent.URI,
			UserAgent:      ent.UserAgent,
			PayloadSnippet: "Fake UA: " + truncateStr(ent.UserAgent, 140),
			AutoBanned:     banned,
			HitCount:       1,
		})
	}
}

func isAuthEndpoint(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" {
		return false
	}
	authTokens := []string{
		"/wp-login.php", "/xmlrpc.php", "/admin/login", "/user/login",
		"/api/login", "/api/auth", "/oauth/token", "/login", "/signin",
	}
	for _, tok := range authTokens {
		if p == tok || strings.HasPrefix(p, tok+"/") || strings.HasSuffix(p, tok) {
			return true
		}
	}
	return false
}

func isStaticScanIgnored(path string) bool {
	p := strings.ToLower(path)
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// inspectBruteAndDirScan counts authentication failures and throttled authentication requests
// and automated 404/403 directory enumeration (>= 25 distinct non-static paths in 60s).
func (e *Engine) inspectBruteAndDirScan(ent *model.LogEntry, settings model.PanelSettings) {
	isAuthHit := isAuthEndpoint(ent.Path) && (ent.Status == 401 || ent.Status == 403 || ent.Status == 429)
	isScanHit := (ent.Status == 404 || ent.Status == 403) && !isStaticScanIgnored(ent.Path)
	if !isAuthHit && !isScanHit {
		return
	}

	winID := time.Now().Unix() / 60
	var authTrigger, scanTrigger bool
	var authCount, scanDistinct int

	e.rateMu.Lock()
	if len(e.bruteTracker) > 50000 {
		e.bruteTracker = make(map[string]*bruteWindow)
	}
	bw := e.bruteTracker[ent.RemoteIP]
	if bw == nil || bw.winID != winID {
		bw = &bruteWindow{
			winID:     winID,
			scanPaths: make(map[string]struct{}),
		}
		e.bruteTracker[ent.RemoteIP] = bw
	}
	if isAuthHit {
		bw.authHits++
		if bw.authHits >= 12 && !bw.authAlerted {
			bw.authAlerted = true
			authTrigger = true
			authCount = bw.authHits
		}
	}
	if isScanHit {
		if len(bw.scanPaths) < 100 {
			bw.scanPaths[strings.ToLower(ent.Path)] = struct{}{}
		}
		if len(bw.scanPaths) >= 25 && !bw.scanAlerted {
			bw.scanAlerted = true
			scanTrigger = true
			scanDistinct = len(bw.scanPaths)
		}
	}
	e.rateMu.Unlock()

	banThr := settings.Security.BanScoreThreshold
	if banThr <= 0 {
		banThr = 10
	}

	if authTrigger {
		autoBanned, _, strikeNote := e.accumulateRiskAndMaybeBan(ent, settings, maxIntVal(10, banThr),
			fmt.Sprintf("慢速登录撞库爆破 (60s内 %d 次认证尝试)", authCount), "brute_scan")
		detail := fmt.Sprintf("60秒内针对登录/认证接口 `%s` 发起 %d 次撞库尝试%s", ent.Path, authCount, strikeNote)
		_ = e.store.RecordSecurityEvent(model.SecurityEvent{
			Timestamp:      ent.Timestamp,
			NodeID:         ent.NodeID,
			SiteID:         ent.SiteID,
			SiteName:       ent.Host,
			Category:       "brute_scan",
			Severity:       "high",
			AttackLabel:    "网站登录接口撞库爆破",
			RuleID:         "BEHAV-AUTH-BRUTE",
			AnomalyScore:   maxIntVal(10, banThr),
			ScoreBreakdown: detail,
			SourceIP:       ent.RemoteIP,
			Country:        ent.Country,
			Province:       ent.Province,
			City:           ent.City,
			ISP:            ent.ISP,
			Method:         ent.Method,
			TargetURI:      ent.URI,
			UserAgent:      ent.UserAgent,
			PayloadSnippet: detail,
			AutoBanned:     autoBanned,
			HitCount:       int64(authCount),
		})
	}

	if scanTrigger {
		autoBanned, _, strikeNote := e.accumulateRiskAndMaybeBan(ent, settings, maxIntVal(10, banThr),
			fmt.Sprintf("高频 404/403 目录扫描 (60s内 %d 个不同路径)", scanDistinct), "brute_scan")
		detail := fmt.Sprintf("60秒内连续触发 %d 个不同不存在/受限路径的 404/403 探测 (最新: `%s`)%s", scanDistinct, ent.Path, strikeNote)
		_ = e.store.RecordSecurityEvent(model.SecurityEvent{
			Timestamp:      ent.Timestamp,
			NodeID:         ent.NodeID,
			SiteID:         ent.SiteID,
			SiteName:       ent.Host,
			Category:       "brute_scan",
			Severity:       "high",
			AttackLabel:    "自动化 404/403 目录路径爆破扫描",
			RuleID:         "BEHAV-DIR-SCAN",
			AnomalyScore:   maxIntVal(10, banThr),
			ScoreBreakdown: detail,
			SourceIP:       ent.RemoteIP,
			Country:        ent.Country,
			Province:       ent.Province,
			City:           ent.City,
			ISP:            ent.ISP,
			Method:         ent.Method,
			TargetURI:      ent.URI,
			UserAgent:      ent.UserAgent,
			PayloadSnippet: detail,
			AutoBanned:     autoBanned,
			HitCount:       int64(scanDistinct),
		})
	}
}
