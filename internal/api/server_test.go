package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"trace-panel/assets"
	"trace-panel/internal/collector"
	"trace-panel/internal/enricher"
	"trace-panel/internal/firewall"
	"trace-panel/internal/model"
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
	// Keep the API test off the host firewall. Packet enforcement has a separate Linux namespace test.
	t.Setenv("PATH", tmpDir)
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
	// Enable TrustedCDN explicitly to verify CDN edge IP anti-ban protection
	sCDN := store.GetSettings()
	sCDN.TrustedCDN = true
	_ = store.SaveSettings(sCDN)
	if _, err := fw.BlockIP("104.21.56.88", "test cdn ban", "all", "", 600); err == nil {
		t.Fatalf("expected firewall to refuse banning Cloudflare CDN edge IP 104.21.56.88 when TrustedCDN=true")
	}
	sCDN.TrustedCDN = false
	_ = store.SaveSettings(sCDN)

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
	if sshRec, err := fw.BlockSSH("203.0.113.199", "ssh block test", 22, 0); err == nil || sshRec != nil {
		t.Fatalf("simulated host reported a real SSH block: %+v, %v", sshRec, err)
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
	for deadline := time.Now().Add(6 * time.Second); ; {
		wRef := authedReq("GET", "/api/v1/referers?range=7d&site_id=all&category=hotlink&search=steal-bandwidth.org", "")
		if wRef.Code == http.StatusOK && strings.Contains(wRef.Body.String(), "steal-bandwidth.org") && strings.Contains(wRef.Body.String(), `"is_hotlink_suspect":true`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected referers endpoint to flag steal-bandwidth.org as hotlink suspect: %s", wRef.Body.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	wSpidersV22 := authedReq("GET", "/api/v1/spiders?range=7d&site_id=all", "")
	if !strings.Contains(wSpidersV22.Body.String(), "198.51.100.188") {
		t.Fatalf("expected /api/v1/spiders fake_ips to report spoofed spider 198.51.100.188, got: %s", wSpidersV22.Body.String())
	}
	wUptime := authedReq("GET", "/api/v1/security/uptime", "")
	if wUptime.Code != http.StatusOK {
		t.Fatalf("expected /api/v1/security/uptime 200 OK, got %d", wUptime.Code)
	}

	// 13. v2.3.0 Verification: OWASP libinjection-go AST, Cloud CVE, Tiered SSH, Wartime Emergency, 2FA TOTP, Audit Logs, Read-Only WebShell
	// (a) OWASP libinjection-go AST SQLi detection on novel syntax + Cloud CVE rule hit
	astSQLiLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.231","port":55001,"host":"www.trace-cloud.cn","method":"GET","uri":"/search?id=1'%20AND%201=1--","status":200,"bytes":512,"rt":0.01,"ua":"Mozilla/5.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", astSQLiLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wAstEv := authedReq("GET", "/api/v1/security/events?range=30d&ip=198.51.100.231", "")
	if !strings.Contains(wAstEv.Body.String(), "CRS-LIBINJ-SQLI") {
		t.Fatalf("expected OWASP libinjection-go AST engine to flag 198.51.100.231 with CRS-LIBINJ-SQLI, got: %s", wAstEv.Body.String())
	}

	cveLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.232","port":55002,"host":"www.trace-cloud.cn","method":"POST","uri":"/cgi-bin/php-cgi.exe?%ADd+allow_url_include%3d1","status":404,"bytes":128,"rt":0.01,"ua":"Mozilla/5.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", cveLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wCveEv := authedReq("GET", "/api/v1/security/events?range=30d&ip=198.51.100.232", "")
	if !strings.Contains(wCveEv.Body.String(), "CVE-2024-4577") {
		t.Fatalf("expected Cloud CVE rule CVE-2024-4577 to trigger for 198.51.100.232, got: %s", wCveEv.Body.String())
	}

	// (b) Tiered SSH Recidive Ban Strikes (15m -> 2h -> 24h) + Dedicated SSH Policy API
	s1, d1 := store.NextSSHBanStrike("198.51.100.240")
	s2, d2 := store.NextSSHBanStrike("198.51.100.240")
	s3, d3 := store.NextSSHBanStrike("198.51.100.240")
	if s1 != 1 || d1 != 900 || s2 != 2 || d2 != 7200 || s3 != 3 || d3 != 86400 {
		t.Fatalf("expected tiered SSH strikes (1,900),(2,7200),(3,86400), got (%d,%d),(%d,%d),(%d,%d)", s1, d1, s2, d2, s3, d3)
	}
	wSSHPol := authedReq("POST", "/api/v1/security/ssh-policy", `{"enable_ssh_guard":true,"ssh_auto_ban":true,"ssh_tiered_ban":true,"ssh_max_fails":6}`)
	if wSSHPol.Code != http.StatusOK || store.GetSettings().Security.SSHMaxFails != 6 {
		t.Fatalf("POST /api/v1/security/ssh-policy failed (%d): %s", wSSHPol.Code, wSSHPol.Body.String())
	}

	// (c) Emergency Peacetime/Wartime Mode & Pause-All-Bans Kill Switch
	wEmOn := authedReq("POST", "/api/v1/security/emergency", `{"emergency_mode":"forced_on","emergency_pause_all_bans":true}`)
	if wEmOn.Code != http.StatusOK || !strings.Contains(wEmOn.Body.String(), `"under_attack_mode":true`) || !strings.Contains(wEmOn.Body.String(), `"emergency_pause_all_bans":true`) {
		t.Fatalf("emergency forced_on failed (%d): %s", wEmOn.Code, wEmOn.Body.String())
	}
	wEmOff := authedReq("POST", "/api/v1/security/emergency", `{"emergency_mode":"forced_off","emergency_pause_all_bans":false}`)
	if wEmOff.Code != http.StatusOK || !strings.Contains(wEmOff.Body.String(), `"under_attack_mode":false`) {
		t.Fatalf("emergency forced_off failed (%d): %s", wEmOff.Code, wEmOff.Body.String())
	}
	_ = authedReq("POST", "/api/v1/security/emergency", `{"emergency_mode":"auto","emergency_pause_all_bans":false}`)

	// (d) 2FA TOTP Setup -> Enable -> Login 2-Step -> Disable + Admin Audit Logs
	w2FASetup := authedReq("POST", "/api/v1/auth/2fa/setup", `{}`)
	if w2FASetup.Code != http.StatusOK || !strings.Contains(w2FASetup.Body.String(), "data:image/png;base64,") {
		t.Fatalf("2FA setup failed (%d): %s", w2FASetup.Code, w2FASetup.Body.String())
	}
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(w2FASetup.Body.Bytes(), &setupResp)
	validCode, err := totp.GenerateCode(setupResp.Secret, time.Now())
	if err != nil {
		t.Fatalf("totp.GenerateCode failed: %v", err)
	}
	w2FAEnable := authedReq("POST", "/api/v1/auth/2fa/enable", `{"secret":"`+setupResp.Secret+`","code":"`+validCode+`"}`)
	if w2FAEnable.Code != http.StatusOK {
		t.Fatalf("2FA enable failed (%d): %s", w2FAEnable.Code, w2FAEnable.Body.String())
	}
	// Step 1 login without TOTP code returns require_2fa: true
	reqLoginStep1 := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"AdminPass2026"}`))
	reqLoginStep1.RemoteAddr = "198.51.100.10:51235"
	for _, c := range cookies {
		reqLoginStep1.AddCookie(c)
	}
	wL1 := httptest.NewRecorder()
	handler.ServeHTTP(wL1, reqLoginStep1)
	if wL1.Code != http.StatusOK || !strings.Contains(wL1.Body.String(), `"require_2fa":true`) {
		t.Fatalf("expected require_2fa:true on step-1 login, got (%d): %s", wL1.Code, wL1.Body.String())
	}
	// Step 2 login with valid TOTP code succeeds
	validCode2, _ := totp.GenerateCode(setupResp.Secret, time.Now())
	reqLoginStep2 := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"admin","password":"AdminPass2026","totp_code":"`+validCode2+`"}`))
	reqLoginStep2.RemoteAddr = "198.51.100.10:51236"
	for _, c := range cookies {
		reqLoginStep2.AddCookie(c)
	}
	wL2 := httptest.NewRecorder()
	handler.ServeHTTP(wL2, reqLoginStep2)
	if wL2.Code != http.StatusOK || !strings.Contains(wL2.Body.String(), `"token"`) {
		t.Fatalf("expected 2FA step-2 login to succeed, got (%d): %s", wL2.Code, wL2.Body.String())
	}
	// Disable 2FA
	w2FADisable := authedReq("POST", "/api/v1/auth/2fa/disable", `{"password":"AdminPass2026","code":"`+validCode2+`"}`)
	if w2FADisable.Code != http.StatusOK || store.GetSettings().TOTPEnabled {
		t.Fatalf("2FA disable failed (%d): %s", w2FADisable.Code, w2FADisable.Body.String())
	}
	// Verify Admin Audit Logs captured events
	wAudit := authedReq("GET", "/api/v1/security/audit-logs?limit=20", "")
	if wAudit.Code != http.StatusOK || !strings.Contains(wAudit.Body.String(), "2fa_enabled") {
		t.Fatalf("expected admin audit logs to contain 2fa_enabled, got (%d): %s", wAudit.Code, wAudit.Body.String())
	}

	// (e) Graded WebShell Quarantine Vault: critical backdoor auto-quarantines & restores; high obfuscation alerts only
	wsDir := t.TempDir()
	benignFile := filepath.Join(wsDir, "index.php")
	evilFile := filepath.Join(wsDir, "shell_backdoor.php")
	obfFile := filepath.Join(wsDir, "encoded_plugin.php")
	_ = os.WriteFile(benignFile, []byte("<?php echo 'Welcome to Trace'; ?>"), 0644)
	_ = os.WriteFile(evilFile, []byte("<?php @eval($_POST['x']); ?>"), 0644)
	_ = os.WriteFile(obfFile, []byte("<?php eval(gzinflate(base64_decode('eJxLTEoGAAJNASc='))); ?>"), 0644)

	wsPayload, _ := json.Marshal(map[string]string{"extra_dir": wsDir})
	wWS := authedReq("POST", "/api/v1/security/webshells/scan", string(wsPayload))
	if wWS.Code != http.StatusOK || !strings.Contains(wWS.Body.String(), "shell_backdoor.php") || !strings.Contains(wWS.Body.String(), "encoded_plugin.php") || strings.Contains(wWS.Body.String(), "index.php") {
		t.Fatalf("expected graded webshell scan to detect shell_backdoor.php & encoded_plugin.php only, got (%d): %s", wWS.Code, wWS.Body.String())
	}
	// Critical backdoor MUST have been moved out of webroot into quarantine vault
	if _, err := os.Stat(evilFile); !os.IsNotExist(err) {
		t.Fatalf("expected critical shell_backdoor.php to be auto-quarantined out of webroot")
	}
	// High suspicious obfuscation MUST remain untouched (alert-only)
	if _, err := os.Stat(obfFile); err != nil {
		t.Fatalf("high-severity obfuscation file must NOT be auto-quarantined: %v", err)
	}
	// Verify quarantine list & 1-click original-path restore
	wQList := authedReq("GET", "/api/v1/security/quarantine", "")
	if wQList.Code != http.StatusOK || !strings.Contains(wQList.Body.String(), "shell_backdoor.php") {
		t.Fatalf("expected GET /api/v1/security/quarantine to contain shell_backdoor.php, got (%d): %s", wQList.Code, wQList.Body.String())
	}
	var qResp struct {
		Items []struct {
			ID       string `json:"id"`
			OrigPath string `json:"orig_path"`
		} `json:"items"`
	}
	_ = json.Unmarshal(wQList.Body.Bytes(), &qResp)
	if len(qResp.Items) == 0 {
		t.Fatalf("expected at least 1 quarantine record")
	}
	restoreBody, _ := json.Marshal(map[string]any{"id": qResp.Items[0].ID, "trust_whitelist": false})
	wRestore := authedReq("POST", "/api/v1/security/quarantine/restore", string(restoreBody))
	if wRestore.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/security/quarantine/restore failed (%d): %s", wRestore.Code, wRestore.Body.String())
	}
	restoredBytes, err := os.ReadFile(evilFile)
	if err != nil || !strings.Contains(string(restoredBytes), "@eval($_POST['x'])") {
		t.Fatalf("expected restored file at %s to match original content, err=%v", evilFile, err)
	}

	// 14. v2.3.1 Verification: ProjectDiscovery nuclei-templates (13.5k★) + OWASP CRS (3.4k★) Core Dictionaries & Zero-FP Guard
	syntheticNuclei := strings.Join([]string{
		`{"ID":"CVE-2026-55040","Info":{"Name":"Microsoft SharePoint Server - JWT Auth Bypass","Severity":"critical","Description":"Freely retrievable from /_layouts/15/metadata/json/1 without auth."},"file_path":"javascript/cves/2026/CVE-2026-55040.yaml"}`,
		`{"ID":"CVE-2026-99001","Info":{"Name":"Vendor Auto Login Bypass","Severity":"high","Description":"Unauthenticated access at /api/v1/auto_login allows bypass."},"file_path":"http/cves/2026/CVE-2026-99001.yaml"}`,
		`{"ID":"CVE-2026-99002","Info":{"Name":"Generic Dashboard Auth","Severity":"high","Description":"Affects /dashboard/auth/login endpoint."},"file_path":"http/cves/2026/CVE-2026-99002.yaml"}`,
	}, "\n")
	nTotal, nRules := sec.IngestNucleiJSONL(strings.NewReader(syntheticNuclei))
	if nTotal != 3 || nRules < 2 {
		t.Fatalf("expected IngestNucleiJSONL to parse 3 CVEs and >=2 high-precision rules, got total=%d rules=%d", nTotal, nRules)
	}
	crsCnt := sec.IngestOWASPCRSData(
		"arachni\ncommix\nmozilla\n",
		".aws/\n.git/\nconfig.json\nconfig_prod.json\n",
		"/etc/passwd\n.bash_history\n",
		"${IFS}\n/bin/sh\npython\nsort\n",
	)
	if crsCnt < 5 {
		t.Fatalf("expected IngestOWASPCRSData to load >=5 safe tokens, got %d", crsCnt)
	}

	// (a) Must CATCH: CVE-2026-55040 high-conf vendor path, /api/v1/auto_login on 404, /.aws/credentials, and ${IFS} RCE
	mustCatch := []struct {
		ip, uri, want string
		status        int
	}{
		{"198.51.100.241", "/_layouts/15/metadata/json/1", "CVE-2026-55040", 200},
		{"198.51.100.242", "/api/v1/auto_login", "CVE-2026-99001", 404},
		{"198.51.100.243", "/.aws/credentials", "CRS-930130", 404},
		{"198.51.100.244", "/run?cmd=${IFS}/bin/sh", "CRS-932160", 200},
	}
	for _, tc := range mustCatch {
		ln := `{"ts":` + nowStr + `.0,"ip":"` + tc.ip + `","port":56000,"host":"www.trace-cloud.cn","method":"GET","uri":"` + tc.uri + `","status":` + strconv.Itoa(tc.status) + `,"bytes":128,"rt":0.01,"ua":"Mozilla/5.0"}`
		if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", ln, rule, true); ok {
			sec.InspectEntry(ent)
		}
		wCheck := authedReq("GET", "/api/v1/security/events?range=30d&ip="+tc.ip, "")
		if !strings.Contains(wCheck.Body.String(), tc.want) {
			t.Fatalf("expected %s to trigger %s, got: %s", tc.uri, tc.want, wCheck.Body.String())
		}
	}

	// (b) Must NEVER false-positive on normal 200 OK routes (/dashboard/auth/login, /config.json, /blog/python-guide, /api/v1/auto_login 200)
	mustAllow := []struct {
		ip, uri string
	}{
		{"198.51.100.245", "/dashboard/auth/login"},
		{"198.51.100.246", "/config.json"},
		{"198.51.100.247", "/blog/python-guide?sort=desc"},
		{"198.51.100.248", "/api/v1/auto_login"},
	}
	for _, tc := range mustAllow {
		ln := `{"ts":` + nowStr + `.0,"ip":"` + tc.ip + `","port":56001,"host":"www.trace-cloud.cn","method":"GET","uri":"` + tc.uri + `","status":200,"bytes":1024,"rt":0.01,"ua":"Mozilla/5.0 Chrome/131.0"}`
		if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", ln, rule, true); ok {
			sec.InspectEntry(ent)
		}
		wCheck := authedReq("GET", "/api/v1/security/events?range=30d&ip="+tc.ip, "")
		if strings.Contains(wCheck.Body.String(), tc.ip) {
			t.Fatalf("ZERO-FP VIOLATION: benign 200 OK path %s triggered false positive: %s", tc.uri, wCheck.Body.String())
		}
	}

	// (c) Verify live upstream sync endpoint returns 200 OK (and populates Nuclei + OWASP CRS counts when online)
	wSync := authedReq("POST", "/api/v1/security/cloud-rules/sync", `{}`)
	if wSync.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/security/cloud-rules/sync failed (%d): %s", wSync.Code, wSync.Body.String())
	}
	var syncResp struct {
		Status struct {
			NucleiCVEs   int `json:"nuclei_cves"`
			CRSDictCount int `json:"crs_dict_count"`
		} `json:"status"`
		Warning string `json:"warning"`
	}
	if err := json.Unmarshal(wSync.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Warning != "" && os.Getenv("TRACE_TEST_REQUIRE_CLOUD") != "1" {
		if syncResp.Status.NucleiCVEs == 0 || syncResp.Status.CRSDictCount == 0 {
			t.Fatalf("离线规则库未加载: %s", wSync.Body.String())
		}
		t.Log("云端规则不可达，已验证离线规则库")
	} else if syncResp.Status.NucleiCVEs < 1000 || syncResp.Status.CRSDictCount < 500 {
		t.Fatalf("expected live sync to fetch >1000 Nuclei CVEs and >500 OWASP CRS entries, got nuclei=%d crs=%d (body=%s)",
			syncResp.Status.NucleiCVEs, syncResp.Status.CRSDictCount, wSync.Body.String())
	}

	// 2.5.0: check the authenticated settings and ban history workflow using a documentation IP.
	wToggleUptime := authedReq("POST", "/api/v1/security/uptime/toggle", `{"enable_uptime_check":false}`)
	if wToggleUptime.Code != http.StatusOK || store.GetSettings().Security.EnableUptimeCheck {
		t.Fatalf("failed to disable scheduled uptime checks: %d %s", wToggleUptime.Code, wToggleUptime.Body.String())
	}
	const historyIP = "192.0.2.53"
	wBan := authedReq("POST", "/api/v1/firewall/blocks", `{"ip":"`+historyIP+`","reason":"history regression","duration_sec":900}`)
	if wBan.Code == http.StatusOK || store.GetBlockedIPSet()[historyIP] {
		t.Fatalf("simulated host reported a real Web block: %d %s", wBan.Code, wBan.Body.String())
	}
	created := time.Now().Unix()
	if err := store.SaveBan(model.BlockedIP{IP: historyIP, Backend: "simulated (80/443)", CreatedAt: created, ExpiresAt: created + 900},
		model.BanHistoryRecord{IP: historyIP, SourceType: "manual", CreatedAt: created, ExpiresAt: created + 900}); err != nil {
		t.Fatal(err)
	}
	wHistory := authedReq("GET", "/api/v1/firewall/history?status=active&source_type=manual&search="+historyIP, "")
	if wHistory.Code != http.StatusOK || !strings.Contains(wHistory.Body.String(), historyIP) {
		t.Fatalf("active test ban missing: %d %s", wHistory.Code, wHistory.Body.String())
	}
	wWhitelist := authedReq("POST", "/api/v1/firewall/history/to-whitelist", `{"ip":"`+historyIP+`"}`)
	if wWhitelist.Code != http.StatusOK || !store.IsIPWhitelisted(historyIP) || store.GetBlockedIPSet()[historyIP] {
		t.Fatalf("whitelist transfer failed: %d %s", wWhitelist.Code, wWhitelist.Body.String())
	}
	wExport := authedReq("GET", "/api/v1/firewall/history/export.csv?status=whitelist_unblock&search="+historyIP, "")
	if wExport.Code != http.StatusOK || !strings.Contains(wExport.Body.String(), historyIP) {
		t.Fatalf("closed test ban missing from CSV: %d %s", wExport.Code, wExport.Body.String())
	}

	// (d) Verify v2.3.2 async update progress endpoint
	wUpdProg := authedReq("GET", "/api/v1/system/update/progress", "")
	if wUpdProg.Code != http.StatusOK || !strings.Contains(wUpdProg.Body.String(), `"phase"`) {
		t.Fatalf("GET /api/v1/system/update/progress failed (%d): %s", wUpdProg.Code, wUpdProg.Body.String())
	}

	// 15. v2.4.0 Verification: PHP Injection Defense, 10-Min Threat Score + 4-Stage Tiered Auto-Ban,
	//     Panel Domain Lock, Config Backup/Restore, and Email Alert Cooldown & Cap
	// (a) HTTP PHP injection defense (php://filter stream wrapper)
	phpInjLine := `{"ts":` + nowStr + `.0,"ip":"198.51.100.250","port":57001,"host":"www.trace-cloud.cn","method":"GET","uri":"/index.php?page=php://filter/convert.base64-encode/resource=config.php","status":200,"bytes":256,"rt":0.01,"ua":"Mozilla/5.0"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", phpInjLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wPHP := authedReq("GET", "/api/v1/security/events?range=30d&ip=198.51.100.250", "")
	if !strings.Contains(wPHP.Body.String(), "php_injection") {
		t.Fatalf("expected php://filter payload to trigger php_injection, got: %s", wPHP.Body.String())
	}

	// (b) 4-Stage Tiered Auto-Ban ladder (15m -> 2h -> 24h -> 7d, NEVER permanent 0) + 10-min rolling score auto-ban
	st1, du1 := store.NextAutoBanStrike("198.51.100.251")
	st2, du2 := store.NextAutoBanStrike("198.51.100.251")
	st3, du3 := store.NextAutoBanStrike("198.51.100.251")
	st4, du4 := store.NextAutoBanStrike("198.51.100.251")
	st5, du5 := store.NextAutoBanStrike("198.51.100.251")
	if st1 != 1 || du1 != 900 || st2 != 2 || du2 != 7200 || st3 != 3 || du3 != 86400 || st4 != 4 || du4 != 604800 || st5 != 5 || du5 != 604800 {
		t.Fatalf("expected 4-stage ladder (900,7200,86400,604800,604800), got (%d,%d),(%d,%d),(%d,%d),(%d,%d),(%d,%d)",
			st1, du1, st2, du2, st3, du3, st4, du4, st5, du5)
	}
	// Trigger rolling threat score >= 10 pts with two PHP injection requests from 198.51.100.252 (auto_mitigate enabled)
	curCfg := store.GetSettings()
	curCfg.Security.AutoMitigate = true
	curCfg.Security.BanScoreThreshold = 10
	curCfg.Security.EnableTieredAutoBan = true
	_ = store.SaveSettings(curCfg)
	for i := 0; i < 2; i++ {
		ln := `{"ts":` + nowStr + `.0,"ip":"198.51.100.252","port":57002,"host":"www.trace-cloud.cn","method":"GET","uri":"/api.php?f=php://input&a=allow_url_include=1","status":200,"bytes":128,"rt":0.01,"ua":"Mozilla/5.0"}`
		if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", ln, rule, true); ok {
			sec.InspectEntry(ent)
		}
	}
	if store.GetBlockedIPSet()["198.51.100.252"] {
		t.Fatal("rolling threat score reported a ban without a kernel firewall")
	}

	// (c) Panel Domain Lock (BlockDirectIP) middleware
	domCfg := store.GetSettings()
	domCfg.PanelDomain = "panel.trace-test.local"
	domCfg.BlockDirectIP = true
	_ = store.SaveSettings(domCfg)

	reqRawIP := httptest.NewRequest("GET", "/api/v1/public/bootstrap", nil)
	reqRawIP.Host = "198.51.100.88:9098"
	wRawIP := httptest.NewRecorder()
	handler.ServeHTTP(wRawIP, reqRawIP)
	if wRawIP.Code != http.StatusForbidden {
		t.Fatalf("expected direct IP host to be rejected with 403 when BlockDirectIP=true, got %d", wRawIP.Code)
	}

	reqBoundDom := httptest.NewRequest("GET", "/api/v1/public/bootstrap", nil)
	reqBoundDom.Host = "panel.trace-test.local"
	wBoundDom := httptest.NewRecorder()
	handler.ServeHTTP(wBoundDom, reqBoundDom)
	if wBoundDom.Code != http.StatusOK {
		t.Fatalf("expected bound domain host to be allowed (200), got %d", wBoundDom.Code)
	}

	reqLoop := httptest.NewRequest("GET", "/api/v1/public/bootstrap", nil)
	reqLoop.Host = "127.0.0.1:9098"
	wLoop := httptest.NewRecorder()
	handler.ServeHTTP(wLoop, reqLoop)
	if wLoop.Code != http.StatusOK {
		t.Fatalf("expected loopback host to remain allowed (200), got %d", wLoop.Code)
	}

	// Reset BlockDirectIP before running backup/restore test
	domCfg.BlockDirectIP = false
	_ = store.SaveSettings(domCfg)

	// (d) Config Backup Export & Import Restore round-trip
	wBackup := authedReq("GET", "/api/v1/settings/backup", "")
	if wBackup.Code != http.StatusOK || !strings.Contains(wBackup.Body.String(), `"version": "`+PanelVersion+`"`) {
		t.Fatalf("GET /api/v1/settings/backup failed (%d): %s", wBackup.Code, wBackup.Body.String())
	}
	if strings.Contains(wBackup.Body.String(), store.GetSettings().JWTSecret) {
		t.Fatalf("backup export MUST strip sensitive JWTSecret")
	}
	wRest := authedReq("POST", "/api/v1/settings/restore", wBackup.Body.String())
	if wRest.Code != http.StatusOK || !strings.Contains(wRest.Body.String(), `"ok":true`) {
		t.Fatalf("POST /api/v1/settings/restore failed (%d): %s", wRest.Code, wRest.Body.String())
	}

	// (e) Real-Time Email Security Alert cooldown & hourly cap verification
	mailCfg := model.SMTPConfig{
		Host:             "127.0.0.1",
		Port:             1,
		AlertEnabled:     true,
		AlertToEmails:    []string{"sec@example.com"},
		AlertCooldownSec: 600,
		AlertMaxPerHour:  2,
		AlertOnMalware:   true,
	}
	d := notify.NewDispatcher()
	if !d.NotifySecurityEmail(mailCfg, "malware", "file_a", "Malware A", "- path: /a.php") {
		t.Fatalf("expected first alert email to be allowed")
	}
	if d.NotifySecurityEmail(mailCfg, "malware", "file_a", "Malware A dup", "- path: /a.php") {
		t.Fatalf("expected duplicate alert within 10-min cooldown to be suppressed")
	}
	if !d.NotifySecurityEmail(mailCfg, "malware", "file_b", "Malware B", "- path: /b.php") {
		t.Fatalf("expected second distinct alert within hourly cap=2 to be allowed")
	}
	if d.NotifySecurityEmail(mailCfg, "malware", "file_c", "Malware C", "- path: /c.php") {
		t.Fatalf("expected third alert exceeding hourly cap=2 to be suppressed")
	}
}
