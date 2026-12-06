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
}
