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
	sec.SimulateAttackDrill()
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

	authedGet := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "198.51.100.10:51234"
		for _, c := range authCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	authedPost := func(path string, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, bytes.NewBufferString(body))
		r.RemoteAddr = "198.51.100.10:51234"
		r.Header.Set("Content-Type", "application/json")
		for _, c := range authCookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 5. Verify all Core + New Security/CC/DDoS/AttackMap/SSL endpoints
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
		"/api/v1/security/ssl",
	} {
		w := authedGet(ep)
		if w.Code != http.StatusOK {
			t.Fatalf("endpoint %s returned %d: %s", ep, w.Code, w.Body.String())
		}
	}

	// 6. Check Attack Map flylines & attack totals from SimulateAttackDrill
	wPosture := authedGet("/api/v1/security/posture?range=7d&site_id=all")
	var posture map[string]any
	_ = json.Unmarshal(wPosture.Body.Bytes(), &posture)
	if int(posture["total_hits"].(float64)) < 500 {
		t.Fatalf("expected >=500 attack drill hits, got %v", posture["total_hits"])
	}

	// 7. Verify Passive WAF detects live SQLi & RCE via parser + InspectEntry
	rule := storage.DefaultFilterRule()
	sqliLine := `{"ts":` + strconv.FormatInt(time.Now().Unix(), 10) + `.0,"ip":"45.155.205.77","port":44112,"host":"www.trace-cloud.cn","method":"GET","uri":"/item?id=1%20UNION%20SELECT%20username,password%20FROM%20users","status":403,"bytes":210,"rt":0.01,"ua":"Mozilla/5.0 (compatible; sqlmap/1.8)"}`
	if ent, ok := parser.ParseAccessLine("local", "site_demo_portal", "www.trace-cloud.cn", sqliLine, rule, true); ok {
		sec.InspectEntry(ent)
	}
	wEv := authedGet("/api/v1/security/events?range=30d&ip=45.155.205.77")
	if !strings.Contains(wEv.Body.String(), "45.155.205.77") {
		t.Fatalf("expected passive WAF scanner event for 45.155.205.77, got: %s", wEv.Body.String())
	}

	// 8. Verify Zstd POST body decompression & Weekly PDF Report
	wLogs := authedGet("/api/v1/logs?range=7d&site_id=all&only_post=true")
	if !strings.Contains(wLogs.Body.String(), "order_id") {
		t.Fatalf("expected Zstd decompressed 500 POST body")
	}
	wRep := authedPost("/api/v1/reports/generate", `{"period_type":"weekly","site_id":"all"}`)
	if wRep.Code != http.StatusOK {
		t.Fatalf("report generation failed: %s", wRep.Body.String())
	}
}
