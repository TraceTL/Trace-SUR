package collector

import (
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
}
