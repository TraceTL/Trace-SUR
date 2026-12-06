package security

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/model"
)

func (e *Engine) uptimeAndHostLoop() {
	// Initial host sample & delayed site probe
	e.sampleHostResources()
	go func() {
		select {
		case <-e.stopCh:
			return
		case <-time.After(4 * time.Second):
			if e.store.GetSettings().Security.EnableUptimeCheck {
				e.RunUptimeInspection()
			}
		}
	}()

	hostTicker := time.NewTicker(5 * time.Second)
	uptimeTicker := time.NewTicker(3 * time.Minute)
	defer hostTicker.Stop()
	defer uptimeTicker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-hostTicker.C:
			e.sampleHostResources()
		case <-uptimeTicker.C:
			if e.store.GetSettings().Security.EnableUptimeCheck {
				e.RunUptimeInspection()
			}
		}
	}
}

func (e *Engine) GetHostMetrics() model.HostResourceMetrics {
	e.hostMu.RLock()
	m := e.latestHost
	e.hostMu.RUnlock()
	if src, ok := e.sshLogSource.Load().(string); ok {
		m.SSHLogSource = src
	}
	return m
}

func (e *Engine) GetUptimeStatuses() []model.SiteHealthStatus {
	e.uptimeMu.RLock()
	defer e.uptimeMu.RUnlock()
	out := make([]model.SiteHealthStatus, len(e.uptimeCache))
	copy(out, e.uptimeCache)
	return out
}

func (e *Engine) sampleHostResources() {
	var m model.HostResourceMetrics

	if runtime.GOOS == "linux" {
		// 1. CPU delta from /proc/stat
		if idle, total, ok := readProcCPUStat(); ok {
			if e.prevCPUTotal > 0 && total > e.prevCPUTotal {
				dTotal := float64(total - e.prevCPUTotal)
				dIdle := float64(idle - e.prevCPUIdle)
				pct := (1.0 - dIdle/dTotal) * 100.0
				if pct < 0 {
					pct = 0
				} else if pct > 100 {
					pct = 100
				}
				m.CPUPercent = pct
			}
			e.prevCPUIdle = idle
			e.prevCPUTotal = total
		}

		// 2. Memory from /proc/meminfo
		if totalKB, availKB, ok := readProcMemInfo(); ok && totalKB > 0 {
			usedKB := totalKB - availKB
			m.MemTotalMB = totalKB / 1024
			m.MemUsedMB = usedKB / 1024
			m.MemPercent = float64(usedKB) * 100.0 / float64(totalKB)
		}

		// 3. Load average from /proc/loadavg
		if b, err := os.ReadFile("/proc/loadavg"); err == nil {
			fields := strings.Fields(string(b))
			if len(fields) >= 3 {
				m.Load1, _ = strconv.ParseFloat(fields[0], 64)
				m.Load5, _ = strconv.ParseFloat(fields[1], 64)
				m.Load15, _ = strconv.ParseFloat(fields[2], 64)
			}
		}
	} else {
		// Cross-platform fallback for Windows dev/testing
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		m.MemUsedMB = ms.Sys / 1024 / 1024
		m.MemTotalMB = 16384
		m.MemPercent = float64(m.MemUsedMB) * 100.0 / float64(m.MemTotalMB)
	}

	if sm := e.store.GetStorageMetrics(); sm != nil {
		if totalB, ok1 := sm["disk_total_bytes"].(uint64); ok1 && totalB > 0 {
			if freeB, ok2 := sm["disk_free_bytes"].(uint64); ok2 && totalB >= freeB {
				m.DiskUsedPct = float64(totalB-freeB) * 100.0 / float64(totalB)
			}
		}
	}

	e.hostMu.Lock()
	e.latestHost = m
	e.hostMu.Unlock()
}

func readProcCPUStat() (idle, total uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				return 0, 0, false
			}
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle + iowait
					idle += v
				}
			}
			return idle, total, true
		}
	}
	return 0, 0, false
}

func readProcMemInfo() (totalKB, availKB uint64, ok bool) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	var freeKB, bufKB, cacheKB uint64
	hasAvail := false
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
			hasAvail = true
		case "MemFree:":
			freeKB = val
		case "Buffers:":
			bufKB = val
		case "Cached:":
			cacheKB = val
		}
	}
	if !hasAvail {
		availKB = freeKB + bufKB + cacheKB
	}
	return totalKB, availKB, totalKB > 0
}

// RunUptimeInspection probes all enabled real sites for HTTP availability, TTFB latency, and homepage dark-link tampering.
func (e *Engine) RunUptimeInspection() []model.SiteHealthStatus {
	sites, err := e.store.ListSites()
	if err != nil {
		return []model.SiteHealthStatus{}
	}
	settings := e.store.GetSettings()
	keywords := settings.Security.TamperKeywords

	var results []model.SiteHealthStatus
	for _, s := range sites {
		if !s.Enabled || s.Source == "demo" {
			continue
		}
		domain := strings.TrimSpace(s.Name)
		if len(s.Domains) > 0 && strings.TrimSpace(s.Domains[0]) != "" {
			domain = strings.TrimSpace(strings.TrimPrefix(s.Domains[0], "*."))
		}
		if domain == "" || domain == "_" || domain == "localhost" {
			continue
		}
		st := probeSiteHealth(s.ID, s.Name, domain, s.SSL, keywords)
		results = append(results, st)

		if !st.Reachable {
			downBody := fmt.Sprintf("- **站点域名**: `%s`\n- **探测地址**: `%s`\n- **HTTP 状态**: `%d`\n- **异常原因**: %s",
				domain, st.ProbeURL, st.StatusCode, st.Error)
			if settings.Webhook.On5xxSpike {
				e.webhook.NotifyIfAllowed(settings.Webhook, "uptime_down_"+domain, "托管网站可用性巡检异常告警", downBody)
			}
			e.webhook.NotifySecurityEmail(settings.SMTP, "uptime_tamper", "email_down_"+domain, "站点可用性异常告警", downBody)
		}
		if st.TamperDetected {
			_ = e.store.RecordSecurityEvent(model.SecurityEvent{
				Timestamp:      time.Now().Unix(),
				NodeID:         "local",
				SiteID:         s.ID,
				SiteName:       domain,
				Category:       "tamper",
				Severity:       "critical",
				AttackLabel:    "疑似网页被篡改 / 植入违规暗链",
				RuleID:         "WEB-TAMPER-GUARD",
				AnomalyScore:   10,
				ScoreBreakdown: fmt.Sprintf("站点主动巡检在首页 HTML 中捕获违规敏感词 [%s]", st.TamperKeyword),
				SourceIP:       "127.0.0.1",
				Country:        "本机巡检",
				Province:       "站点健康检查",
				Method:         "GET",
				TargetURI:      st.ProbeURL,
				PayloadSnippet: fmt.Sprintf("检测到首页存在敏感/暗链特征词: [%s]，请立即排查网站源码！", st.TamperKeyword),
				HitCount:       1,
			})
			tamperBody := fmt.Sprintf("- **站点域名**: `%s`\n- **命中暗链/敏感词**: `%s`\n- **建议处置**: 请立即登录服务器检查站点首页及模板文件",
				domain, st.TamperKeyword)
			if settings.Webhook.OnWebVuln {
				e.webhook.NotifyIfAllowed(settings.Webhook, "tamper_"+domain, "高危告警：疑似网站首页被篡改植入暗链", tamperBody)
			}
			e.webhook.NotifySecurityEmail(settings.SMTP, "uptime_tamper", "email_tamper_"+domain, "首页暗链篡改告警", tamperBody)
		}
	}

	if results == nil {
		results = []model.SiteHealthStatus{}
	}
	e.uptimeMu.Lock()
	e.uptimeCache = results
	e.uptimeMu.Unlock()
	return results
}

func probeSiteHealth(siteID, siteName, domain string, preferSSL bool, tamperKeywords []string) model.SiteHealthStatus {
	scheme := "http"
	targetPort := "80"
	if preferSSL {
		scheme = "https"
		targetPort = "443"
	}
	probeURL := fmt.Sprintf("%s://%s/", scheme, domain)
	res := model.SiteHealthStatus{
		SiteID:    siteID,
		SiteName:  siteName,
		ProbeURL:  probeURL,
		CheckedAt: time.Now().Unix(),
	}

	// Probe local Nginx loopback first so CDN challenges don't interfere with origin health check
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			ServerName:         domain,
			InsecureSkipVerify: true,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: 3 * time.Second}
			if conn, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+targetPort); err == nil {
				return conn, nil
			}
			return d.DialContext(ctx, network, addr)
		},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}

	req, err := http.NewRequest("GET", probeURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Host = domain
	req.Header.Set("User-Agent", "TraceHealthMonitor/2.2")

	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		res.Reachable = false
		res.Error = "连接超时或源站未响应"
		return res
	}
	defer resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.Reachable = resp.StatusCode > 0 && resp.StatusCode < 502
	if !res.Reachable {
		res.Error = fmt.Sprintf("源站返回异常状态码 HTTP %d", resp.StatusCode)
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyText := string(bodyBytes)
	for _, kw := range tamperKeywords {
		kw = strings.TrimSpace(kw)
		if kw != "" && strings.Contains(bodyText, kw) {
			res.TamperDetected = true
			res.TamperKeyword = kw
			break
		}
	}
	return res
}
