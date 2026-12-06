package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"trace-panel/assets"
	"trace-panel/internal/collector"
	"trace-panel/internal/enricher"
	"trace-panel/internal/firewall"
	"trace-panel/internal/notify"
	"trace-panel/internal/report"
	"trace-panel/internal/security"
	"trace-panel/internal/storage"
)

func TestFreshInstallSetupWizardAndLock(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TRACE_INIT_PASSWORD", "")
	t.Setenv("TRACE_INIT_ENTRANCE", "/init_gate99")

	store, err := storage.NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer store.Close()

	if store.GetSettings().Initialized {
		t.Fatalf("expected fresh install Initialized=false when TRACE_INIT_PASSWORD is empty")
	}

	locator := enricher.NewIPLocator(assets.IP2RegionXDB)
	parser := collector.NewParser(locator)
	fw := firewall.NewManager(store)
	defer fw.Stop()
	wh := notify.NewDispatcher()
	sec := security.NewEngine(store, fw, locator, wh)
	defer sec.Stop()
	col := collector.NewManager(store, parser, sec.InspectEntry)
	defer col.Stop()
	rep := report.NewService(store)
	defer rep.Stop()

	srv := NewServer(store, col, parser, fw, rep, sec, wh)
	handler := srv.Handler()

	// 1. Setup without entrance cookie is rejected
	wNoEnt := httptest.NewRecorder()
	handler.ServeHTTP(wNoEnt, httptest.NewRequest("POST", "/api/v1/public/setup", strings.NewReader(`{"username":"boss","password":"Secret888"}`)))
	if wNoEnt.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without security entrance cookie, got %d", wNoEnt.Code)
	}

	// 2. Pass security entrance
	wEnt := httptest.NewRecorder()
	handler.ServeHTTP(wEnt, httptest.NewRequest("GET", "/init_gate99", nil))
	entCookies := wEnt.Result().Cookies()

	// 3. Check bootstrap reports initialized=false
	reqBoot := httptest.NewRequest("GET", "/api/v1/public/bootstrap", nil)
	for _, c := range entCookies {
		reqBoot.AddCookie(c)
	}
	wBoot := httptest.NewRecorder()
	handler.ServeHTTP(wBoot, reqBoot)
	var bootData map[string]any
	_ = json.Unmarshal(wBoot.Body.Bytes(), &bootData)
	if bootData["initialized"] != false {
		t.Fatalf("expected bootstrap initialized=false, got %v", bootData["initialized"])
	}

	// 4. Register admin account via Setup Wizard
	reqSetup := httptest.NewRequest("POST", "/api/v1/public/setup", strings.NewReader(`{"username":"boss","password":"Secret888","defended_region":"广东","baota_compat_mode":true}`))
	for _, c := range entCookies {
		reqSetup.AddCookie(c)
	}
	wSetup := httptest.NewRecorder()
	handler.ServeHTTP(wSetup, reqSetup)
	if wSetup.Code != http.StatusOK {
		t.Fatalf("setup failed (%d): %s", wSetup.Code, wSetup.Body.String())
	}

	// 5. Second call to /api/v1/public/setup must be permanently locked (403)
	reqSetup2 := httptest.NewRequest("POST", "/api/v1/public/setup", strings.NewReader(`{"username":"hacker","password":"Secret888"}`))
	for _, c := range entCookies {
		reqSetup2.AddCookie(c)
	}
	wSetup2 := httptest.NewRecorder()
	handler.ServeHTTP(wSetup2, reqSetup2)
	if wSetup2.Code != http.StatusForbidden {
		t.Fatalf("expected second setup attempt to return 403, got %d", wSetup2.Code)
	}
}

func TestFullTracePanelEndToEnd(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TRACE_INIT_PASSWORD", "AdminPass2026")
	t.Setenv("TRACE_INIT_ENTRANCE", "/trace_sec88")

	store, err := storage.NewEngine(tmpDir)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	defer store.Close()

	if len(assets.IP2RegionXDB) < 1024*1024 {
		t.Fatalf("expected embedded ip2region.xdb > 1MB, got %d bytes", len(assets.IP2RegionXDB))
	}
	locator := enricher.NewIPLocator(assets.IP2RegionXDB)
	parser := collector.NewParser(locator)

	fw := firewall.NewManager(store)
	defer fw.Stop()
	wh := notify.NewDispatcher()
	sec := security.NewEngine(store, fw, locator, wh)
	defer sec.Stop()

	if err := SeedDemoData(store, parser); err != nil {
		t.Fatalf("SeedDemoData failed: %v", err)
	}
	time.Sleep(2200 * time.Millisecond)

	col := collector.NewManager(store, parser, sec.InspectEntry)
	defer col.Stop()
	rep := report.NewService(store)
	defer rep.Stop()

	srv := NewServer(store, col, parser, fw, rep, sec, wh)
	handler := srv.Handler()

	// 1. Security Entrance blocks unauthorized root access
	wRoot := httptest.NewRecorder()
	handler.ServeHTTP(wRoot, httptest.NewRequest("GET", "/", nil))
	if wRoot.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before security entrance, got %d", wRoot.Code)
	}

	// 2. Hitting /trace_sec88 grants cookie
	wEnt := httptest.NewRecorder()
	handler.ServeHTTP(wEnt, httptest.NewRequest("GET", "/trace_sec88", nil))
	if wEnt.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect on security entrance, got %d", wEnt.Code)
	}
	cookies := wEnt.Result().Cookies()

	// 3. Root serves embedded Trace SPA index.html
	reqSPA := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		reqSPA.AddCookie(c)
	}
	wSPA := httptest.NewRecorder()
	handler.ServeHTTP(wSPA, reqSPA)
	if wSPA.Code != http.StatusOK || !strings.Contains(wSPA.Body.String(), "Trace") {
		t.Fatalf("expected embedded Trace SPA HTML, got code=%d", wSPA.Code)
	}

	// 4. Login
	loginReq := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"AdminPass2026"}`))
	loginReq.RemoteAddr = "198.51.100.10:51234"
	for _, c := range cookies {
		loginReq.AddCookie(c)
	}
	wLogin := httptest.NewRecorder()
	handler.ServeHTTP(wLogin, loginReq)
	if wLogin.Code != http.StatusOK {
		t.Fatalf("login failed (%d): %s", wLogin.Code, wLogin.Body.String())
	}
	authCookies := append(cookies, wLogin.Result().Cookies()...)

	authedReq := func(method, path, body string) *httptest.ResponseRecorder {
		var r *http.Request
		if body != "" {
			r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.RemoteAddr = "198.51.100.10:51234"
		for _, c := range authCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 5. Verify all Core + v2.1 Security/Whitelist/CustomRules/Baota endpoints
	for _, ep := range []string{
		"/api/v1/overview?range=7d&site_id=all&compare=true",
		"/api/v1/sites?range=7d",
		"/api/v1/spiders?range=7d&site_id=all",
		"/api/v1/clients?range=7d&site_id=all",
		"/api/v1/ips?range=7d&site_id=all",
		"/api/v1/uris?range=7d&site_id=all&sort=latency",
		"/api/v1/errors?range=7d&site_id=all",
		"/api/v1/snippets?post_mode=all",
		"/api/v1/security/posture?range=7d&site_id=all",
		"/api/v1/security/events?range=7d&site_id=all",
		"/api/v1/security/whitelist",
		"/api/v1/security/rules",
		"/api/v1/security/ssl",
		"/api/v1/baota/status",
	} {
		w := authedReq("GET", ep, "")
		if w.Code != http.StatusOK {
			t.Fatalf("endpoint %s returned %d: %s", ep, w.Code, w.Body.String())
		}
	}

	// 6. Verify CDN Real-IP right-to-left hop stripping & anti-CDN-ban (#4)
	spoofIP := enricher.ExtractRealIP("198.51.100.77", "1.1.1.1", "1.1.1.1", "1.1.1.1", true)
	if spoofIP != "198.51.100.77" {
		t.Fatalf("anti-spoofing failed: untrusted direct IP spoofed XFF got %s", spoofIP)
	}
	cfRealIP := enricher.ExtractRealIP("104.21.56.88", "203.0.113.55, 172.67.10.22", "", "", true)
	if cfRealIP != "203.0.113.55" {
		t.Fatalf("expected right-to-left Cloudflare hop strip to yield 203.0.113.55, got %s", cfRealIP)
	}
	if _, err := fw.BlockIP("104.21.56.88", "test cdn ban", "all", "", 600); err == nil {
		t.Fatalf("expected firewall to refuse banning Cloudflare CDN edge IP 104.21.56.88")
	}

	// 7. Verify OWASP CRS Anti-False-Positive vs Real Attack (#3)
	rule := storage.DefaultFilterRule()
	nowStr := strconv.FormatInt(time.Now().Unix(), 10)
	// Weak single word "select " in normal query should NOT trigger false positive
	benignLine := `{"ts":` + nowStr + `.0,"ip":"203.0.113.99","port":50111,"host":"www.trace-cloud.cn","method":"GET","uri":"/shop?title=how%20to%20select%20a%20laptop","status":200,"bytes":1200,"rt":0.02,"ua":"Mozilla/5.0 Chrome/131.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", benignLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wBenign := authedReq("GET", "/api/v1/security/events?range=30d&ip=203.0.113.99", "")
	if strings.Contains(wBenign.Body.String(), "203.0.113.99") {
		t.Fatalf("unexpected false positive on benign query: %s", wBenign.Body.String())
	}

	// High-confidence SQLi + sqlmap scores >= 5 and generates forensic event
	sqliLine := `{"ts":` + nowStr + `.0,"ip":"45.155.205.77","port":44112,"host":"www.trace-cloud.cn","method":"GET","uri":"/item?id=1%20UNION%20SELECT%20username,password%20FROM%20users","status":403,"bytes":210,"rt":0.01,"ua":"Mozilla/5.0 (compatible; sqlmap/1.8)"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", sqliLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wEv := authedReq("GET", "/api/v1/security/events?range=30d&ip=45.155.205.77", "")
	var evList struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	_ = json.Unmarshal(wEv.Body.Bytes(), &evList)
	if len(evList.Items) == 0 {
		t.Fatalf("expected OWASP CRS WAF event for 45.155.205.77, got: %s", wEv.Body.String())
	}

	// 8. Verify Single Attack Forensic Detail + Add & Cancel Whitelist (#10)
	evID := strconv.FormatInt(evList.Items[0].ID, 10)
	wForensic := authedReq("GET", "/api/v1/security/events/"+evID, "")
	if wForensic.Code != http.StatusOK || !strings.Contains(wForensic.Body.String(), "45.155.205.77") {
		t.Fatalf("forensic detail endpoint failed (%d): %s", wForensic.Code, wForensic.Body.String())
	}

	wAddWL := authedReq("POST", "/api/v1/security/whitelist", `{"type":"ip","value":"45.155.205.77","remark":"test false positive","source":"security_event"}`)
	if wAddWL.Code != http.StatusOK {
		t.Fatalf("add whitelist failed (%d): %s", wAddWL.Code, wAddWL.Body.String())
	}
	wDelWL := authedReq("DELETE", "/api/v1/security/whitelist?value=45.155.205.77", "")
	if wDelWL.Code != http.StatusOK {
		t.Fatalf("remove whitelist failed (%d): %s", wDelWL.Code, wDelWL.Body.String())
	}

	// 9. Verify Custom Defense Rule Builder (#5)
	wRule := authedReq("POST", "/api/v1/security/rules", `{"name":"Block Evil Bot","enabled":true,"priority":10,"field":"ua","operator":"contains","pattern":"EvilScraperBot","window_sec":0,"threshold":1,"action":"alert"}`)
	if wRule.Code != http.StatusOK {
		t.Fatalf("create custom rule failed (%d): %s", wRule.Code, wRule.Body.String())
	}
	customHitLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.200","port":41000,"host":"www.trace-cloud.cn","method":"GET","uri":"/products","status":200,"bytes":500,"rt":0.01,"ua":"EvilScraperBot/2.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", customHitLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wCustomEv := authedReq("GET", "/api/v1/security/events?range=30d&ip=198.51.100.200", "")
	if !strings.Contains(wCustomEv.Body.String(), "Block Evil Bot") {
		t.Fatalf("expected custom rule event for 198.51.100.200, got: %s", wCustomEv.Body.String())
	}

	// 10. Verify Zstd POST body decompression & Weekly PDF Report
	wLogs := authedReq("GET", "/api/v1/logs?range=7d&site_id=all&only_post=true", "")
	if !strings.Contains(wLogs.Body.String(), "order_id") {
		t.Fatalf("expected Zstd decompressed 500 POST body")
	}
	wRep := authedReq("POST", "/api/v1/reports/generate", `{"period_type":"weekly","site_id":"all"}`)
	if wRep.Code != http.StatusOK {
		t.Fatalf("report generation failed: %s", wRep.Body.String())
	}

	// 11. v2.2 Security Hardening: Dynamic Logged-in Admin IP Protection, CSRF, Path Sandbox, Locked Repo & Self-Signed TLS
	// (a) Admin IP 198.51.100.10 logged in at step 4 -> must be shielded by 24h anti-lockout pool even when adminClientIP == ""
	if _, err := fw.BlockIP("198.51.100.10", "accidental cc trigger", "all", "", 3600); err == nil {
		t.Fatalf("expected 24h dynamic admin anti-lockout pool to refuse banning logged-in admin IP 198.51.100.10")
	}
	// (b) SSH Jail time-cap enforcement: permanent (0s) or 99999s must be capped <= 3600s
	sshRec, err := fw.BlockSSH("203.0.113.199", "ssh brute test", 22, 0)
	if err != nil {
		t.Fatalf("BlockSSH failed: %v", err)
	}
	if sshRec.ExpiresAt == 0 || (sshRec.ExpiresAt-sshRec.CreatedAt) > 3600 {
		t.Fatalf("expected SSH jail ban to be strictly time-capped <= 3600s, got %+v", sshRec)
	}

	// (c) CSRF Cross-Origin Forged Request Rejection
	csrfReq := httptest.NewRequest("POST", "/api/v1/firewall/blocks", strings.NewReader(`{"ip":"203.0.113.123"}`))
	csrfReq.Host = "panel.local:9098"
	csrfReq.Header.Set("Origin", "https://evil-attacker.example")
	for _, c := range authCookies {
		csrfReq.AddCookie(c)
	}
	wCSRF := httptest.NewRecorder()
	handler.ServeHTTP(wCSRF, csrfReq)
	if wCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected cross-origin forged POST to be rejected with 403, got %d", wCSRF.Code)
	}

	// (d) Log Path Sandbox rejecting sensitive system files & traversal
	wBadSite := authedReq("POST", "/api/v1/sites", `{"name":"hack.com","access_log_path":"/etc/shadow"}`)
	if wBadSite.Code != http.StatusBadRequest {
		t.Fatalf("expected /etc/shadow log path to be blocked by sandbox, got %d", wBadSite.Code)
	}
	wTravSite := authedReq("POST", "/api/v1/sites", `{"name":"hack2.com","access_log_path":"/www/wwwlogs/../../etc/passwd.log"}`)
	if wTravSite.Code != http.StatusBadRequest {
		t.Fatalf("expected .. traversal log path to be blocked by sandbox, got %d", wTravSite.Code)
	}

	// (e) Locked Update.Repo cannot be hijacked from Web UI + 1-click Self-Signed TLS generation
	curSettings := store.GetSettings()
	curSettings.Update.Repo = "evil-hacker/trojan-repo"
	curSettings.Security.GeoBlockMode = "block_overseas"
	curSettings.Security.GeoAllowSpiders = true
	setJSON, _ := json.Marshal(curSettings)
	wUpdSet := authedReq("PUT", "/api/v1/settings", string(setJSON))
	if wUpdSet.Code != http.StatusOK {
		t.Fatalf("PUT settings failed: %s", wUpdSet.Body.String())
	}
	if store.GetSettings().Update.Repo != "TraceTL/Trace-SUR" {
		t.Fatalf("security failure: update.repo was hijacked to %s", store.GetSettings().Update.Repo)
	}
	wTLS := authedReq("POST", "/api/v1/settings/tls-selfsign", `{}`)
	if wTLS.Code != http.StatusOK || !store.GetSettings().EnableHTTPS {
		t.Fatalf("1-click self-signed TLS failed (%d): %s", wTLS.Code, wTLS.Body.String())
	}

	// 12. v2.2 Mainstream Features A, B, C, D, F Verification
	// (A) True vs Fake Spider Verification
	if enricher.VerifySpider("Baiduspider", "220.181.108.95") != 1 {
		t.Fatalf("expected official Baidu CIDR 220.181.108.95 to verify as true spider (1)")
	}
	if enricher.VerifySpider("Baiduspider", "198.51.100.188") != -1 {
		t.Fatalf("expected random IP 198.51.100.188 claiming Baiduspider to be flagged as fake spider (-1)")
	}
	fakeSpLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.188","port":51000,"host":"www.trace-cloud.cn","method":"GET","uri":"/article/1","status":200,"bytes":4200,"rt":0.01,"ua":"Mozilla/5.0 (compatible; Baiduspider/2.0)"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", fakeSpLine, rule, true); ok {
		store.Ingest(ent)
	}

	// (B) GeoIP Overseas Block: Verified Googlebot (66.249.66.1, US) is EXEMPTED, while random US visitor (8.8.4.4) is BLOCKED!
	gbotLine := `{"ts":` + nowStr + `.0,"ip":"66.249.66.1","port":52001,"host":"www.trace-cloud.cn","method":"GET","uri":"/sitemap.xml","status":200,"bytes":1800,"rt":0.01,"ua":"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", gbotLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wGbotEv := authedReq("GET", "/api/v1/security/events?range=30d&ip=66.249.66.1", "")
	if strings.Contains(wGbotEv.Body.String(), "66.249.66.1") {
		t.Fatalf("expected verified Googlebot 66.249.66.1 to be exempted from GeoIP overseas block!")
	}
	overseasLine := `{"ts":` + nowStr + `.0,"ip":"64.233.191.255","port":52002,"host":"www.trace-cloud.cn","method":"GET","uri":"/login","status":200,"bytes":900,"rt":0.02,"ua":"Mozilla/5.0 Chrome/131.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", overseasLine, rule, true); ok {
		// Force non-China country check for deterministic test
		ent.Country = "美国"
		sec.InspectEntry(ent)
	}
	wGeoEv := authedReq("GET", "/api/v1/security/events?range=30d&category=geo_block", "")
	if !strings.Contains(wGeoEv.Body.String(), "64.233.191.255") {
		t.Fatalf("expected GeoIP overseas block event for 64.233.191.255, got: %s", wGeoEv.Body.String())
	}

	// Reset GeoBlockMode to "off" so we test (C) Multi-Layer Anti-Evasion Decoder cleanly
	curSettings = store.GetSettings()
	curSettings.Security.GeoBlockMode = "off"
	_ = store.SaveSettings(curSettings)

	// (C) Double URL-encoded LFI (%252e%252e%252fetc/passwd) + SQL inline comment evasion (UN/**/ION /*!50000SELECT*/)
	evasionLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.222","port":53000,"host":"www.trace-cloud.cn","method":"GET","uri":"/dl?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd&q=1%20UN/**/ION%20/*!50000SELECT*/%20password%20FROM%20users","status":403,"bytes":180,"rt":0.01,"ua":"Mozilla/5.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", evasionLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wEvasion := authedReq("GET", "/api/v1/security/events?range=30d&ip=198.51.100.222", "")
	if !strings.Contains(wEvasion.Body.String(), "198.51.100.222") {
		t.Fatalf("expected multi-layer anti-evasion decoder to catch obfuscated LFI+SQLi from 198.51.100.222, got: %s", wEvasion.Body.String())
	}

	// (F) Referer & Static Bandwidth Hotlink Detection
	for i := 0; i < 6; i++ {
		hlLine := `{"ts":` + nowStr + `.0,"ip":"203.0.113.88","port":54000,"host":"www.trace-cloud.cn","method":"GET","uri":"/uploads/banner.png","status":200,"bytes":204800,"rt":0.01,"referer":"https://steal-bandwidth.org/post.html","ua":"Mozilla/5.0"}`
		if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", hlLine, rule, true); ok {
			store.Ingest(ent)
		}
	}
	time.Sleep(1800 * time.Millisecond)

	wRef := authedReq("GET", "/api/v1/referers?range=7d&site_id=all", "")
	if wRef.Code != http.StatusOK || !strings.Contains(wRef.Body.String(), "steal-bandwidth.org") || !strings.Contains(wRef.Body.String(), `"is_hotlink_suspect":true`) {
		t.Fatalf("expected referers endpoint to flag steal-bandwidth.org as hotlink suspect, got: %s", wRef.Body.String())
	}
	wSpidersV22 := authedReq("GET", "/api/v1/spiders?range=7d&site_id=all", "")
	if !strings.Contains(wSpidersV22.Body.String(), "198.51.100.188") {
		t.Fatalf("expected /api/v1/spiders fake_ips to report spoofed spider 198.51.100.188, got: %s", wSpidersV22.Body.String())
	}
	wUptime := authedReq("GET", "/api/v1/security/uptime", "")
	if wUptime.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/security/uptime 200 OK, got %d", wUptime.Code)
	}
}
