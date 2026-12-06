package collector

import (
	"os"
	"path/filepath"
	"testing"

	"trace-panel/internal/enricher"
	"trace-panel/internal/storage"
)

func TestDualModeParserAndEnricher(t *testing.T) {
	loc := enricher.NewIPLocator(nil)
	p := NewParser(loc)
	rule := storage.DefaultFilterRule()

	// 1. Test standard Nginx combined log line (Baidu Spider)
	combined := `220.181.108.95 - - [05/Dec/2026:20:15:02 +0800] "GET /articles/seo-guide.html HTTP/1.1" 200 14520 "https://www.baidu.com/" "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)"`
	ent1, ok := p.ParseAccessLine("local", "site_1", "example.com", combined, rule, true)
	if !ok || ent1 == nil {
		t.Fatalf("expected combined log line to parse")
	}
	if ent1.SpiderName != "Baiduspider" || ent1.DeviceType != "Spider" {
		t.Fatalf("expected Baiduspider, got %s / %s", ent1.SpiderName, ent1.DeviceType)
	}
	if ent1.IsPV {
		t.Fatalf("spider traffic must not count as human PV")
	}

	// 2. Test enhanced JSON log line with source port, XFF chain, latency, and 500 POST body
	jsonLine := `{"ts":1796473000.125,"ip":"172.68.10.2","port":54321,"xff":"113.68.22.19, 172.68.10.2","cf_ip":"","real_ip":"","host":"api.example.com","method":"POST","uri":"/v1/order/create?src=app","proto":"HTTP/2.0","status":500,"bytes":512,"rt":0.345,"referer":"https://app.example.com/","ua":"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1","body":"{\"sku\":\"PRO-1\",\"qty\":2}"}`
	ent2, ok := p.ParseAccessLine("local", "site_1", "example.com", jsonLine, rule, true)
	if !ok || ent2 == nil {
		t.Fatalf("expected enhanced JSON log line to parse")
	}
	if ent2.RemoteIP != "113.68.22.19" {
		t.Fatalf("expected real client IP 113.68.22.19 from XFF, got %s", ent2.RemoteIP)
	}
	if ent2.RemotePort != 54321 {
		t.Fatalf("expected client port 54321, got %d", ent2.RemotePort)
	}
	if ent2.Province != "广东" {
		t.Fatalf("expected province 广东, got %s", ent2.Province)
	}
	if ent2.DeviceType != "Mobile" || ent2.OS != "iOS" {
		t.Fatalf("expected Mobile/iOS, got %s/%s", ent2.DeviceType, ent2.OS)
	}
	if !ent2.HasPostBody || ent2.PostBody != `{"sku":"PRO-1","qty":2}` {
		t.Fatalf("expected 500 POST body to be preserved, got %q", ent2.PostBody)
	}

	// 3. Test 200 POST body stripped when PostBodyMode == "500_only"
	json200 := `{"ts":1796473002.0,"ip":"113.68.22.19","port":54322,"method":"POST","uri":"/v1/login","status":200,"bytes":128,"rt":0.02,"ua":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0","body":"{\"pw\":\"secret\"}"}`
	ent3, ok := p.ParseAccessLine("local", "site_1", "example.com", json200, rule, true)
	if !ok || ent3.PostBody != "" {
		t.Fatalf("expected 200 POST body to be filtered out in 500_only mode")
	}

	// 4. Test IP exclusion rule
	ruleWithExcl := rule
	ruleWithExcl.ExcludeIPs = []string{"113.68.0.0/16"}
	if _, keep := p.ParseAccessLine("local", "site_1", "example.com", json200, ruleWithExcl, true); keep {
		t.Fatalf("expected CIDR excluded IP to be skipped")
	}

	// 5. Test Apache Combined log with %D microsecond latency (2500us -> 2.5ms)
	apacheCombined := `113.68.22.19 - - [07/Dec/2026:01:20:00 +0800] "GET /shop/index.php HTTP/1.1" 200 4096 "https://example.com/" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0" 2500`
	entApache, ok := p.ParseAccessLine("local", "site_apache", "apache.example.com", apacheCombined, rule, true)
	if !ok || entApache == nil {
		t.Fatalf("expected Apache combined line with %%D latency to parse")
	}
	if entApache.RequestTimeMs < 2.4 || entApache.RequestTimeMs > 2.6 {
		t.Fatalf("expected Apache %%D 2500us to parse as ~2.5ms, got %.2f", entApache.RequestTimeMs)
	}

	// 6. Test Apache 2.4 error log format
	apacheErrLine := `[Mon Dec 07 01:25:10.123456 2026] [php:error] [pid 12345:tid 1400] [client 203.0.113.55:54321] PHP Fatal error: Uncaught Error in /var/www/html/index.php:12`
	errRec := ParseErrorLogLine(apacheErrLine)
	if errRec == nil {
		t.Fatalf("expected Apache 2.4 error log line to parse")
	}
	if errRec.ClientIP != "203.0.113.55" || errRec.Level != "error" {
		t.Fatalf("expected Apache error client 203.0.113.55 level error, got ip=%q level=%q", errRec.ClientIP, errRec.Level)
	}
}

func TestApacheVirtualHostDiscovery(t *testing.T) {
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "apache_access.log")
	errPath := filepath.Join(tmp, "apache_error.log")
	webRoot := filepath.Join(tmp, "public_html")
	_ = os.MkdirAll(webRoot, 0755)
	_ = os.WriteFile(logPath, []byte(""), 0644)
	_ = os.WriteFile(errPath, []byte(""), 0644)

	confPath := filepath.Join(tmp, "shop.example.com.conf")
	confContent := `<VirtualHost *:80>
    ServerName shop.example.com
    ServerAlias www.shop.example.com
    DocumentRoot "` + webRoot + `"
    CustomLog "` + logPath + `" combined
    ErrorLog "` + errPath + `"
</VirtualHost>
`
	if err := os.WriteFile(confPath, []byte(confContent), 0644); err != nil {
		t.Fatalf("write apache conf failed: %v", err)
	}

	sites := ScanNginxSites(tmp)
	found := false
	for _, s := range sites {
		if s.Name == "shop.example.com" {
			found = true
			if s.ServerType != "apache" {
				t.Fatalf("expected ServerType=apache, got %q", s.ServerType)
			}
			if s.RootDir != webRoot {
				t.Fatalf("expected RootDir=%q, got %q", webRoot, s.RootDir)
			}
			if s.AccessLogPath != logPath {
				t.Fatalf("expected AccessLogPath=%q, got %q", logPath, s.AccessLogPath)
			}
		}
	}
	if !found {
		t.Fatalf("expected ScanNginxSites to discover Apache VirtualHost shop.example.com, got: %+v", sites)
	}
}
