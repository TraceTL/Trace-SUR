package security

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/baota"
	"trace-panel/internal/model"
)

func (e *Engine) GetNetworkTelemetry() model.NetworkTelemetry {
	e.netMu.RLock()
	defer e.netMu.RUnlock()
	out := e.latestNet
	out.RecentNetPoints = append([]model.NetHistoryPoint{}, e.netHistory...)
	return out
}

func (e *Engine) GetSSLCertStatuses() []model.SSLCertStatus {
	e.sslMu.RLock()
	defer e.sslMu.RUnlock()
	if e.sslCache == nil {
		return []model.SSLCertStatus{}
	}
	return append([]model.SSLCertStatus{}, e.sslCache...)
}

func (e *Engine) networkAndSSHLoop() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	var prevRxBytes, prevTxBytes uint64
	var prevRxPkts, prevTxPkts uint64
	var prevSample time.Time

	if runtime.GOOS == "linux" {
		go e.watchSSHAuthLog()
	}

	for {
		select {
		case <-e.stopCh:
			return
		case now := <-ticker.C:
			settings := e.store.GetSettings()
			sec := settings.Security

			// Compute active CC hosts & peak IP count from sliding window
			winSec := int64(sec.CCWindowSec)
			if winSec <= 0 {
				winSec = 10
			}
			curWin := now.Unix() / winSec
			activeCC := 0
			peakIPCount := 0

			e.rateMu.Lock()
			for _, slot := range e.buckets {
				if slot.winID == curWin {
					if slot.winReqs > peakIPCount {
						peakIPCount = slot.winReqs
					}
					if slot.alertedWinID == curWin {
						activeCC++
					}
				}
			}
			e.rateMu.Unlock()

			var rxMbps, txMbps float64
			var rxPPS, txPPS int64
			var synRecv, est, tw int
			var topSynIPs []string

			if runtime.GOOS == "linux" {
				curRxB, curTxB, curRxP, curTxP := readLinuxProcNetDev()
				if !prevSample.IsZero() {
					dt := now.Sub(prevSample).Seconds()
					if dt > 0 && curRxB >= prevRxBytes && curTxB >= prevTxBytes {
						rxMbps = float64(curRxB-prevRxBytes) * 8.0 / dt / 1e6
						txMbps = float64(curTxB-prevTxBytes) * 8.0 / dt / 1e6
						rxPPS = int64(float64(curRxP-prevRxPkts) / dt)
						txPPS = int64(float64(curTxP-prevTxPkts) / dt)
					}
				}
				prevRxBytes, prevTxBytes = curRxB, curTxB
				prevRxPkts, prevTxPkts = curRxP, curTxP
				prevSample = now

				synRecv, est, tw, topSynIPs = readLinuxTCPStates()
			} else {
				// On non-Linux dev hosts, derive live bandwidth estimate from HTTP traffic ring
				_, bps := e.store.GetRealtimeRate("all")
				txMbps = (bps * 8.0) / 1e6
				rxMbps = txMbps * 0.25
			}

			underSyn := sec.SYNFloodThreshold > 0 && synRecv >= sec.SYNFloodThreshold
			if underSyn && len(topSynIPs) > 0 {
				topIP := topSynIPs[0]
				geo := e.locator.Lookup(topIP)
				banned := false
				if sec.AutoMitigate && !sec.EmergencyPauseAllBans {
					if _, err := e.fw.BlockIPWithMeta(topIP, fmt.Sprintf("自动防御: SYN Flood 半连接积压 (%d)", synRecv), "host", "", sec.AutoBanDurationSec, "cc_flood", 0); err == nil {
						banned = true
					}
				}
				_ = e.store.RecordSecurityEvent(model.SecurityEvent{
					Timestamp:      now.Unix(),
					NodeID:         "local",
					SiteID:         "host",
					SiteName:       "宿主机网络层",
					Category:       "ddos_net",
					Severity:       "critical",
					AttackLabel:    "TCP SYN 半连接洪泛 (DDoS)",
					SourceIP:       topIP,
					Country:        geo.Country,
					Province:       geo.Province,
					City:           geo.City,
					ISP:            geo.ISP,
					Method:         "SYN",
					TargetURI:      "kernel://tcp_syn_recv",
					PayloadSnippet: fmt.Sprintf("SYN_RECV 队列高达 %d，入站带宽 %.2f Mbps (%d PPS)", synRecv, rxMbps, rxPPS),
					AutoBanned:     banned,
					HitCount:       int64(synRecv),
				})
			}

			pt := model.NetHistoryPoint{
				Time:     now.Format("15:04:05"),
				RxMbps:   rxMbps,
				TxMbps:   txMbps,
				SynRecv:  synRecv,
				CCPeakIP: peakIPCount,
			}

			e.netMu.Lock()
			e.netHistory = append(e.netHistory, pt)
			if len(e.netHistory) > 40 {
				e.netHistory = e.netHistory[len(e.netHistory)-40:]
			}
			e.latestNet = model.NetworkTelemetry{
				Timestamp:        now.Unix(),
				RxMbps:           rxMbps,
				TxMbps:           txMbps,
				RxPPS:            rxPPS,
				TxPPS:            txPPS,
				SynRecvCount:     synRecv,
				EstablishedCount: est,
				TimeWaitCount:    tw,
				ActiveCCHosts:    activeCC,
				UnderSYNFlood:    underSyn,
				UnderCCAttack:    activeCC > 0,
				TopSynIPs:        topSynIPs,
			}
			e.netMu.Unlock()

			// Evaluate Peacetime <-> Wartime adaptive threshold transitions
			e.evaluateWartimeTrigger(settings)
		}
	}
}

func readLinuxProcNetDev() (rxBytes, txBytes, rxPkts, txPkts uint64) {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) >= 10 {
			rb, _ := strconv.ParseUint(fields[0], 10, 64)
			rp, _ := strconv.ParseUint(fields[1], 10, 64)
			tb, _ := strconv.ParseUint(fields[8], 10, 64)
			tp, _ := strconv.ParseUint(fields[9], 10, 64)
			rxBytes += rb
			rxPkts += rp
			txBytes += tb
			txPkts += tp
		}
	}
	return
}

func readLinuxTCPStates() (synRecv, est, timeWait int, topSynIPs []string) {
	synByIP := make(map[string]int)
	for _, procFile := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(procFile)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		first := true
		for scanner.Scan() {
			if first {
				first = false
				continue
			}
			fields := strings.Fields(scanner.Text())
			if len(fields) < 4 {
				continue
			}
			switch fields[3] {
			case "01":
				est++
			case "03":
				synRecv++
				if ip := parseProcHexIPv4(fields[2]); ip != "" {
					synByIP[ip]++
				}
			case "06":
				timeWait++
			}
		}
		_ = f.Close()
	}

	type kv struct {
		ip  string
		cnt int
	}
	var pairs []kv
	for k, v := range synByIP {
		pairs = append(pairs, kv{k, v})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].cnt > pairs[j].cnt })
	for i := 0; i < len(pairs) && i < 5; i++ {
		topSynIPs = append(topSynIPs, pairs[i].ip)
	}
	return
}

func parseProcHexIPv4(remAddr string) string {
	colon := strings.IndexByte(remAddr, ':')
	if colon != 8 {
		return ""
	}
	b, err := hex.DecodeString(remAddr[:8])
	if err != nil || len(b) != 4 {
		return ""
	}
	ip := net.IPv4(b[3], b[2], b[1], b[0])
	if ip.IsLoopback() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

var sshFailRegex = regexp.MustCompile(`(?:Failed password for (?:invalid user )?|Invalid user )(\S+) from ([0-9a-fA-F\.:]+)`)

func (e *Engine) watchSSHAuthLog() {
	candidates := []string{"/var/log/auth.log", "/var/log/secure"}
	var logPath string
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			logPath = c
			break
		}
	}

	// Modern Debian 12 / Ubuntu 24.04+ fallback: stream systemd-journald when rsyslog flat files are absent
	if logPath == "" {
		if runtime.GOOS == "linux" {
			if jBin, err := exec.LookPath("journalctl"); err == nil && jBin != "" {
				e.watchSSHJournald(jBin)
				return
			}
		}
		e.sshLogSource.Store("inactive")
		return
	}

	f, err := os.Open(logPath)
	if err != nil {
		e.sshLogSource.Store("inactive")
		return
	}
	defer f.Close()
	e.sshLogSource.Store(logPath)
	_, _ = f.Seek(0, io.SeekEnd)
	reader := bufio.NewReader(f)

	failCounts := make(map[string]int)
	var windowSlot int64

	for {
		select {
		case <-e.stopCh:
			return
		default:
			line, readErr := reader.ReadString('\n')
			if len(line) > 0 {
				e.processSSHLogLine(line, failCounts, &windowSlot)
			}
			if readErr != nil {
				time.Sleep(1 * time.Second)
			}
		}
	}
}

func (e *Engine) watchSSHJournald(journalBin string) {
	e.sshLogSource.Store("systemd-journald")
	failCounts := make(map[string]int)
	var windowSlot int64

	for {
		select {
		case <-e.stopCh:
			return
		default:
		}
		cmd := exec.Command(journalBin, "-f", "-n", "0", "-u", "ssh", "-u", "sshd", "-o", "cat")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			time.Sleep(5 * time.Second)
			continue
		}
		if err := cmd.Start(); err != nil {
			time.Sleep(5 * time.Second)
			continue
		}

		doneCh := make(chan struct{})
		go func() {
			select {
			case <-e.stopCh:
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			case <-doneCh:
			}
		}()

		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			e.processSSHLogLine(sc.Text(), failCounts, &windowSlot)
		}
		close(doneCh)
		_ = cmd.Wait()
		time.Sleep(2 * time.Second)
	}
}

func (e *Engine) processSSHLogLine(line string, failCounts map[string]int, windowSlot *int64) {
	settings := e.store.GetSettings()
	if !settings.Security.EnableSSHGuard {
		return
	}
	m := sshFailRegex.FindStringSubmatch(line)
	if len(m) != 3 {
		return
	}
	user := m[1]
	ip := m[2]
	if e.isWhitelisted(ip, "") {
		return
	}
	now := time.Now().Unix()
	curWin := now / 300
	if *windowSlot != curWin {
		*windowSlot = curWin
		for k := range failCounts {
			delete(failCounts, k)
		}
	}
	failCounts[ip]++
	cnt := failCounts[ip]

	geo := e.locator.Lookup(ip)
	maxFails := settings.Security.SSHMaxFails
	if maxFails <= 0 {
		maxFails = 5
	}
	banned := false
	actionNote := "仅审计告警"
	// SSH auto-ban runs independently of Web AutoMitigate so SSH brute force is always stopped in time,
	// while still honoring the global EmergencyPauseAllBans kill-switch.
	shouldAutoBan := (settings.Security.SSHAutoBan || settings.Security.EnableSSHPortBlock) && !settings.Security.EmergencyPauseAllBans
	if shouldAutoBan && cnt >= maxFails {
		dur := settings.Security.AutoBanDurationSec
		strike := 0
		strikeNote := ""
		if settings.Security.SSHTieredBan {
			var tieredDur int64
			strike, tieredDur = e.store.NextSSHBanStrike(ip)
			dur = tieredDur
			strikeNote = fmt.Sprintf(" (24h第%d次违犯·阶梯封禁%d分钟)", strike, dur/60)
		}
		reason := fmt.Sprintf("自动防御: SSH 暴力破解 (%s 失败 %d 次)%s", user, cnt, strikeNote)
		btEnv := baota.DetectEnv(settings.BaotaCompatMode, 0)
		if _, bErr := e.fw.BlockSSHWithStrike(ip, reason, btEnv.SSHPort, dur, strike); bErr == nil {
			banned = true
			actionNote = fmt.Sprintf("已由独立 SSH 监狱限时封禁端口 %d%s", btEnv.SSHPort, strikeNote)
		}
	}

	_ = e.store.RecordSecurityEvent(model.SecurityEvent{
		Timestamp:      now,
		NodeID:         "local",
		SiteID:         "host",
		SiteName:       "宿主机 SSH",
		Category:       "ssh_brute",
		Severity:       "high",
		AttackLabel:    "SSH 暴力破解猜解",
		RuleID:         "SSH-BRUTE-GUARD",
		AnomalyScore:   cnt * 2,
		ScoreBreakdown: fmt.Sprintf("监听系统安全日志 (%v): 账号 [%s] 5分钟内连续密码校验失败 %d 次 · %s", e.sshLogSource.Load(), user, cnt, actionNote),
		SourceIP:       ip,
		Country:        geo.Country,
		Province:       geo.Province,
		City:           geo.City,
		ISP:            geo.ISP,
		Method:         "SSH",
		TargetURI:      "sshd://login",
		PayloadSnippet: fmt.Sprintf("尝试登录账号 [%s] 失败 (5分钟内第 %d 次)", user, cnt),
		AutoBanned:     banned,
		HitCount:       1,
	})

	if banned {
		sshBody := fmt.Sprintf("- **攻击源 IP**: `%s` (%s %s %s)\n- **尝试爆破账号**: `%s`\n- **累计失败次数**: %d 次\n- **处置动作**: %s",
			ip, geo.Country, geo.Province, geo.ISP, user, cnt, actionNote)
		if settings.Webhook.OnSSHBrute {
			e.webhook.NotifyIfAllowed(settings.Webhook, "ssh_"+ip, "服务器 SSH 暴力破解已自动联动拦截", sshBody)
		}
		e.webhook.NotifySecurityEmail(settings.SMTP, "ssh_brute", "email_ssh_"+ip, "SSH 暴力破解自动封禁告警", sshBody)
	}
}

// ==================== SSL Certificate Expiry & Health Inspection ====================

func (e *Engine) sslInspectionLoop() {
	// Initial delayed check after startup, then every 6 hours
	select {
	case <-e.stopCh:
		return
	case <-time.After(5 * time.Second):
		e.RunSSLInspection()
	}

	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.RunSSLInspection()
		}
	}
}

func (e *Engine) RunSSLInspection() []model.SSLCertStatus {
	sites, err := e.store.ListSites()
	if err != nil {
		return nil
	}
	settings := e.store.GetSettings()
	warnDays := settings.Security.SSLWarnDays
	if warnDays <= 0 {
		warnDays = 14
	}

	var results []model.SSLCertStatus
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		domain := strings.TrimSpace(s.Name)
		if len(s.Domains) > 0 && s.Domains[0] != "" {
			domain = strings.TrimSpace(s.Domains[0])
		}
		if domain == "" || strings.Contains(domain, "_") {
			continue
		}
		status := inspectDomainTLS(s.ID, s.Name, domain, warnDays)
		results = append(results, status)

		if status.Valid && status.DaysRemaining <= warnDays {
			sslBody := fmt.Sprintf("- **域名**: `%s`\n- **签发机构**: %s\n- **剩余有效天数**: **%d 天**\n- **到期时间**: %s",
				domain, status.Issuer, status.DaysRemaining, time.Unix(status.NotAfter, 0).Format("2006-01-02 15:04"))
			if settings.Webhook.OnSSLExpiry {
				e.webhook.NotifyIfAllowed(settings.Webhook, "ssl_"+domain, "网站 SSL 证书即将到期预警", sslBody)
			}
			e.webhook.NotifySecurityEmail(settings.SMTP, "ssl_expiry", "email_ssl_"+domain, "SSL 证书临期预警", sslBody)
		}
	}

	e.sslMu.Lock()
	e.sslCache = results
	e.sslMu.Unlock()
	return results
}

func inspectDomainTLS(siteID, siteName, domain string, warnDays int) model.SSLCertStatus {
	now := time.Now()
	res := model.SSLCertStatus{
		SiteID:    siteID,
		SiteName:  siteName,
		Domain:    domain,
		CheckedAt: now.Unix(),
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(domain, "443"), &tls.Config{
		ServerName:         domain,
		InsecureSkipVerify: true, // Allow inspecting expired or self-signed certs accurately
	})
	if err != nil {
		res.Valid = false
		res.StatusLevel = "error"
		res.Error = "未开放 443 端口或无法建立 TLS 连接"
		return res
	}
	defer conn.Close()

	state := conn.ConnectionState()
	switch state.Version {
	case tls.VersionTLS13:
		res.Protocol = "TLS 1.3"
	case tls.VersionTLS12:
		res.Protocol = "TLS 1.2"
	default:
		res.Protocol = "TLS 1.0/1.1"
	}

	certs := state.PeerCertificates
	if len(certs) == 0 {
		res.StatusLevel = "error"
		res.Error = "未获取到服务端证书链"
		return res
	}

	leaf := certs[0]
	res.Issuer = leaf.Issuer.CommonName
	if res.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		res.Issuer = leaf.Issuer.Organization[0]
	}
	res.Subject = leaf.Subject.CommonName
	res.NotBefore = leaf.NotBefore.Unix()
	res.NotAfter = leaf.NotAfter.Unix()
	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	res.DaysRemaining = days
	res.Valid = days >= 0

	switch {
	case days <= 3:
		res.StatusLevel = "critical"
	case days <= warnDays:
		res.StatusLevel = "warning"
	default:
		res.StatusLevel = "healthy"
	}
	return res
}
