package api

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"trace-panel/internal/collector"
	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

// SeedDemoData creates realistic sample websites and synthetic 7-day multi-dimensional traffic
// (including SEO spiders, client OS/browsers, geographic IPs, slow APIs, and 500 POST payloads)
// so users can immediately inspect every report module on fresh/empty environments.
func SeedDemoData(store *storage.Engine, parser *collector.Parser) error {
	now := time.Now()
	demoErrDir := filepath.Join(store.DataDir(), "demo_logs")
	_ = os.MkdirAll(demoErrDir, 0755)
	errLogPath := filepath.Join(demoErrDir, "demo.error.log")

	// Write realistic sample Nginx error.log lines
	sampleErrLines := fmt.Sprintf(
		"%s [error] 2418#0: *98121 connect() failed (111: Connection refused) while connecting to upstream, client: 183.14.29.108, server: www.trace-cloud.cn, request: \"POST /api/v2/checkout/pay HTTP/2.0\", upstream: \"http://127.0.0.1:8081/api/v2/checkout/pay\"\n"+
			"%s [crit] 2418#0: *98155 SSL_do_handshake() failed (SSL: error:14209102:SSL routines:tls_early_post_process_client_hello:unsupported protocol), client: 47.92.105.33, server: 0.0.0.0:443\n"+
			"%s [error] 2419#0: *98204 open() \"/www/wwwroot/trace-cloud/wp-login.php\" failed (2: No such file or directory), client: 104.21.56.88, server: www.trace-cloud.cn, request: \"GET /wp-login.php HTTP/1.1\"\n"+
			"%s [warn] 2419#0: *98310 an upstream response is buffered to a temporary file /var/cache/nginx/proxy_temp/1/02/0000000021, client: 114.242.18.92, server: api.trace-cloud.cn, request: \"GET /v1/export/dataset HTTP/2.0\", upstream: \"http://127.0.0.1:9000/v1/export/dataset\"\n",
		now.Add(-45*time.Minute).Format("2006/01/02 15:04:05"),
		now.Add(-32*time.Minute).Format("2006/01/02 15:04:05"),
		now.Add(-18*time.Minute).Format("2006/01/02 15:04:05"),
		now.Add(-5*time.Minute).Format("2006/01/02 15:04:05"),
	)
	_ = os.WriteFile(errLogPath, []byte(sampleErrLines), 0644)

	demoSites := []model.Site{
		{
			ID:            "site_demo_portal",
			NodeID:        "local",
			Name:          "www.trace-cloud.cn",
			Domains:       []string{"www.trace-cloud.cn", "trace-cloud.cn"},
			AccessLogPath: filepath.Join(demoErrDir, "portal.access.log"),
			ErrorLogPath:  errLogPath,
			ListenPorts:   "80, 443 ssl",
			SSL:           true,
			Source:        "demo",
			Enabled:       true,
		},
		{
			ID:            "site_demo_api",
			NodeID:        "local",
			Name:          "api.trace-cloud.cn",
			Domains:       []string{"api.trace-cloud.cn"},
			AccessLogPath: filepath.Join(demoErrDir, "api.access.log"),
			ErrorLogPath:  errLogPath,
			ListenPorts:   "443 ssl",
			SSL:           true,
			Source:        "demo",
			Enabled:       true,
		},
		{
			ID:            "site_demo_docs",
			NodeID:        "local",
			Name:          "docs.trace-cloud.cn",
			Domains:       []string{"docs.trace-cloud.cn"},
			AccessLogPath: filepath.Join(demoErrDir, "docs.access.log"),
			ErrorLogPath:  errLogPath,
			ListenPorts:   "443 ssl",
			SSL:           true,
			Source:        "demo",
			Enabled:       true,
		},
	}

	for _, s := range demoSites {
		if err := store.SaveSite(s); err != nil {
			return err
		}
	}

	ips := []string{
		"113.68.42.19", "14.21.88.102", "120.197.14.66", // 广东
		"36.110.52.18", "114.242.99.21", "223.72.44.80", // 北京
		"101.82.19.205", "180.153.21.9",                 // 上海
		"115.193.80.14", "60.177.12.73",                 // 浙江
		"180.97.45.110", "171.210.33.58", "58.49.18.90", "27.193.64.11",
		"220.181.108.92", "66.249.66.12", "157.55.39.88", "111.225.149.15", "104.21.56.88",
	}
	uris := []string{
		"/", "/products/analytics", "/pricing", "/docs/quickstart", "/blog/high-concurrency-nginx",
		"/api/v2/metrics/realtime", "/api/v2/user/profile", "/api/v2/checkout/pay", "/static/app.bundle.js",
		"/wp-login.php", "/.env", "/sitemap.xml",
	}
	uas := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (Linux; Android 14; HarmonyOS; ALN-AL00) AppleWebKit/537.36 (KHTML, like Gecko) MicroMessenger/8.0.50",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
		"Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Bytespider",
		"Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)",
		"Mozilla/5.0 (compatible; 360Spider)",
	}
	referers := []string{
		"https://www.google.com/", "https://www.baidu.com/s?wd=tl+monitor",
		"https://github.com/", "", "https://www.tl-cloud.cn/",
	}

	rng := rand.New(rand.NewSource(now.UnixNano()))
	rule := store.GetSettings().GlobalFilter
	rule.PostBodyMode = "500_only"

	// Generate 2,400 realistic entries spanning the past 7 days + heavier weight on today
	for i := 0; i < 2400; i++ {
		site := demoSites[rng.Intn(len(demoSites))]
		var ts time.Time
		if i < 900 {
			// Today across hours
			ts = now.Add(-time.Duration(rng.Intn(int(maxInt64(3600, int64(now.Hour()+1)*3600)))) * time.Second)
		} else {
			// Previous 7 days
			ts = now.Add(-time.Duration(rng.Intn(7*86400)) * time.Second)
		}

		ip := ips[rng.Intn(len(ips))]
		ua := uas[rng.Intn(len(uas))]
		uri := uris[rng.Intn(len(uris))]
		method := "GET"
		status := 200
		rt := 0.012 + rng.Float64()*0.085
		body := ""
		bytesSent := int64(1800 + rng.Intn(42000))

		if ip == "220.181.108.92" {
			ua = uas[6] // Baiduspider
		} else if ip == "66.249.66.12" {
			ua = uas[7] // Googlebot
		} else if ip == "157.55.39.88" {
			ua = uas[8] // Bingbot
		} else if ip == "111.225.149.15" {
			ua = uas[9] // Bytespider
		}

		if uri == "/wp-login.php" || uri == "/.env" {
			status = 404
			bytesSent = 548
		} else if uri == "/api/v2/checkout/pay" {
			method = "POST"
			rt = 0.240 + rng.Float64()*0.950
			if rng.Intn(5) == 0 {
				status = 500
				body = fmt.Sprintf(`{"order_id":"ORD-%d","amount":29900,"channel":"wechat_pay","coupon":"VIP2026","client_ver":"4.2.1"}`, 100000+i)
			}
		} else if rng.Intn(40) == 0 {
			status = 502
			rt = 1.520
		}

		port := 20000 + rng.Intn(42000)
		xff := ip + ", 172.68.10.12"
		rawJSON := fmt.Sprintf(`{"ts":%.3f,"ip":"172.68.10.12","port":%d,"xff":%q,"cf_ip":%q,"real_ip":%q,"host":%q,"method":%q,"uri":%q,"proto":"HTTP/2.0","status":%d,"bytes":%d,"rt":%.4f,"referer":%q,"ua":%q,"body":%q}`,
			float64(ts.UnixMilli())/1000.0, port, xff, ip, ip, site.Name, method, uri, status, bytesSent, rt, referers[rng.Intn(len(referers))], ua, body)

		if ent, ok := parser.ParseAccessLine("local", site.ID, site.Name, rawJSON, rule, true); ok {
			store.Ingest(ent)
		}
	}

	return nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
