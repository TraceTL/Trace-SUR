package report

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"html"
	"log"
	"math"
	"net"
	"net/smtp"
	"strings"
	"time"

	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

type Service struct {
	store  *storage.Engine
	stopCh chan struct{}
}

func NewService(store *storage.Engine) *Service {
	s := &Service{
		store:  store,
		stopCh: make(chan struct{}),
	}
	go s.schedulerLoop()
	return s
}

func (s *Service) Stop() {
	close(s.stopCh)
}

func (s *Service) schedulerLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	var lastRunKey string
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			// Daily retention & disk guard check every 15 minutes
			if now.Minute()%15 == 0 {
				s.store.EnforceRetentionAndDiskGuard()
			}

			key := now.Format("200601021504")
			if key == lastRunKey {
				continue
			}

			// Every Monday 00:05 -> Generate last week's report
			if now.Weekday() == time.Monday && now.Hour() == 0 && now.Minute() == 5 {
				lastRunKey = key
				s.generateScheduledPeriod("weekly", now)
			}

			// Every 1st of month 00:10 -> Generate last month's report
			if now.Day() == 1 && now.Hour() == 0 && now.Minute() == 10 {
				lastRunKey = key
				s.generateScheduledPeriod("monthly", now)
			}
		}
	}
}

func (s *Service) generateScheduledPeriod(periodType string, now time.Time) {
	var startT, endT time.Time
	loc := now.Location()
	if periodType == "weekly" {
		// Last Monday 00:00:00 to Last Sunday 23:59:59
		todayMidnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
		startT = todayMidnight.AddDate(0, 0, -7)
		endT = todayMidnight.Add(-time.Second)
	} else {
		firstOfThisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, loc)
		startT = firstOfThisMonth.AddDate(0, -1, 0)
		endT = firstOfThisMonth.Add(-time.Second)
	}

	settings := s.store.GetSettings()
	shouldMail := settings.SMTP.Enabled && ((periodType == "weekly" && settings.SMTP.SendWeekly) || (periodType == "monthly" && settings.SMTP.SendMonthly))

	// 1. Global summary report
	if rec, err := s.GenerateReport(periodType, "all", startT.Unix(), endT.Unix()); err == nil && shouldMail {
		_ = s.SendReportEmail(rec.ID)
	}

	// 2. Per-site reports (matching Baota's ~66 annual reports per site)
	if sites, err := s.store.ListSites(); err == nil {
		for _, site := range sites {
			if site.Enabled {
				_, _ = s.GenerateReport(periodType, site.ID, startT.Unix(), endT.Unix())
			}
		}
	}
}

// GenerateReport builds and persists a structured weekly/monthly/custom monitoring report.
func (s *Service) GenerateReport(periodType, siteID string, startTS, endTS int64) (*model.ReportRecord, error) {
	if siteID == "" {
		siteID = "all"
	}
	siteName := "全部站点汇总"
	if siteID != "all" {
		if st, ok := s.store.GetSite(siteID); ok {
			siteName = st.Name
		}
	}

	startT := time.Unix(startTS, 0)
	endT := time.Unix(endTS, 0)
	var label string
	switch periodType {
	case "weekly":
		yr, wk := startT.ISOWeek()
		label = fmt.Sprintf("%d年第%02d周 (%s ~ %s)", yr, wk, startT.Format("01.02"), endT.Format("01.02"))
	case "monthly":
		label = fmt.Sprintf("%s 月度监控报告", startT.Format("2006年01月"))
	default:
		periodType = "custom"
		label = fmt.Sprintf("自定义报表 (%s ~ %s)", startT.Format("2006.01.02"), endT.Format("2006.01.02"))
	}

	ov, err := s.store.GetOverview("all", siteID, startTS, endTS, true)
	if err != nil {
		return nil, err
	}
	spiders, _, _ := s.store.GetSpiderStats("all", siteID, startTS, endTS)
	if len(spiders) > 8 {
		spiders = spiders[:8]
	}
	topURIs := s.store.GetTopURIs("all", siteID, startTS, endTS, "requests", "", 10)
	topErrURIs := s.store.GetTopURIs("all", siteID, startTS, endTS, "errors", "", 8)
	topRegions := s.store.GetGeoStats("all", siteID, startTS, endTS, "province", 10)

	var peakBucket string
	var peakReq int64
	for _, pt := range ov.Trend {
		if pt.Requests > peakReq {
			peakReq = pt.Requests
			peakBucket = pt.TimeBucket
		}
	}

	calcQoQ := func(cur, prev int64) float64 {
		if prev <= 0 {
			if cur > 0 {
				return 100.0
			}
			return 0
		}
		return math.Round(float64(cur-prev)*1000.0/float64(prev)) / 10.0
	}

	// Calculate site operational health score (0-100)
	health := 100
	if ov.Requests > 0 {
		err5Rate := float64(ov.Error5xx) * 100.0 / float64(ov.Requests)
		err4Rate := float64(ov.Error4xx) * 100.0 / float64(ov.Requests)
		if err5Rate > 5 {
			health -= 30
		} else if err5Rate > 1 {
			health -= 15
		} else if err5Rate > 0.1 {
			health -= 5
		}
		if err4Rate > 15 {
			health -= 15
		} else if err4Rate > 5 {
			health -= 6
		}
		if ov.AvgLatencyMs > 1000 {
			health -= 15
		} else if ov.AvgLatencyMs > 400 {
			health -= 5
		}
	}
	if health < 20 {
		health = 20
	}

	reportID := fmt.Sprintf("rep_%s_%s_%s", periodType, siteID, startT.Format("20060102"))
	if periodType == "custom" {
		reportID = fmt.Sprintf("rep_custom_%s_%d", siteID, time.Now().Unix())
	}

	rec := model.ReportRecord{
		ID:          reportID,
		PeriodType:  periodType,
		PeriodLabel: label,
		SiteID:      siteID,
		SiteName:    siteName,
		StartTime:   startTS,
		EndTime:     endTS,
		CreatedAt:   time.Now().Unix(),
		Data: model.ReportSummary{
			Requests:       ov.Requests,
			PV:             ov.PV,
			UV:             ov.UV,
			IPCount:        ov.IPCount,
			BytesSent:      ov.BytesSent,
			Error4xx:       ov.Error4xx,
			Error5xx:       ov.Error5xx,
			SpiderRequests: ov.SpiderRequests,
			AvgLatencyMs:   ov.AvgLatencyMs,
			QoQRequestsPct: calcQoQ(ov.Requests, ov.PrevRequests),
			QoQPVPct:       calcQoQ(ov.PV, ov.PrevPV),
			QoQUVPct:       calcQoQ(ov.UV, ov.PrevUV),
			QoQBytesPct:    calcQoQ(ov.BytesSent, ov.PrevBytesSent),
			HealthScore:    health,
			PeakBucket:     peakBucket,
			PeakRequests:   peakReq,
			DailyTrend:     ov.Trend,
			TopURIs:        topURIs,
			TopSpiders:     spiders,
			TopRegions:     topRegions,
			TopErrorURIs:   topErrURIs,
		},
	}

	if err := s.store.SaveReport(rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// RenderPrintableHTML generates a standalone Google-styled executive report page
// ready for HTML email delivery and crisp 1-click browser/print PDF export with full CJK typography.
func (s *Service) RenderPrintableHTML(rec *model.ReportRecord, autoPrint bool) string {
	d := rec.Data
	fmtBytes := func(b int64) string {
		const unit = 1024
		if b < unit {
			return fmt.Sprintf("%d B", b)
		}
		div, exp := int64(unit), 0
		for n := b / unit; n >= unit; n /= unit {
			div *= unit
			exp++
		}
		return fmt.Sprintf("%.2f %cB", float64(b)/float64(div), "KMGTPE"[exp])
	}
	fmtDelta := func(v float64) string {
		if v > 0 {
			return fmt.Sprintf(`<span style="color:#1E8E3E;">▲ +%.1f%%</span>`, v)
		}
		if v < 0 {
			return fmt.Sprintf(`<span style="color:#D93025;">▼ %.1f%%</span>`, v)
		}
		return `<span style="color:#5F6368;">0.0%</span>`
	}

	var uriRows strings.Builder
	for i, u := range d.TopURIs {
		uriRows.WriteString(fmt.Sprintf(`<tr>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;color:#5F6368;">%d</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;font-family:monospace;word-break:break-all;">%s</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;font-weight:600;">%d</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;">%s</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;">%.1f ms</td>
		</tr>`, i+1, html.EscapeString(u.URI), u.Requests, fmtBytes(u.BytesSent), u.AvgLatencyMs))
	}
	if len(d.TopURIs) == 0 {
		uriRows.WriteString(`<tr><td colspan="5" style="padding:16px;text-align:center;color:#5F6368;">周期内暂无受访 URL 记录</td></tr>`)
	}

	var spiderRows strings.Builder
	for _, sp := range d.TopSpiders {
		spiderRows.WriteString(fmt.Sprintf(`<tr>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;font-weight:500;">%s (%s)</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;">%d</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;">%.1f%%</td>
			<td style="padding:10px 12px;border-bottom:1px solid #E8EAED;text-align:right;">%s</td>
		</tr>`, html.EscapeString(sp.SpiderLabel), html.EscapeString(sp.SpiderName), sp.Requests, sp.Percentage, fmtBytes(sp.BytesSent)))
	}
	if len(d.TopSpiders) == 0 {
		spiderRows.WriteString(`<tr><td colspan="4" style="padding:16px;text-align:center;color:#5F6368;">周期内暂无搜索引擎蜘蛛抓取记录</td></tr>`)
	}

	printScript := ""
	if autoPrint {
		printScript = `<script>window.onload=function(){setTimeout(function(){window.print();},350);};</script>`
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<title>Trace 网站监控报表 - %s - %s</title>
<style>
  @page { size: A4; margin: 14mm; }
  body { font-family: 'Google Sans', 'Inter', -apple-system, 'PingFang SC', 'Microsoft YaHei', sans-serif; background:#F8F9FA; color:#202124; margin:0; padding:24px; }
  .sheet { max-width:900px; margin:0 auto; background:#FFFFFF; border:1px solid #DADCE0; border-radius:16px; padding:36px 40px; }
  .header { display:flex; justify-content:space-between; align-items:flex-start; border-bottom:1px solid #E8EAED; padding-bottom:20px; margin-bottom:24px; }
  .brand { display:inline-flex; align-items:center; gap:10px; font-size:22px; font-weight:700; color:#1A73E8; }
  .badge { background:#E8F0FE; color:#1A73E8; padding:4px 12px; border-radius:999px; font-size:12px; font-weight:600; }
  .kpi-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:14px; margin-bottom:28px; }
  .kpi { border:1px solid #E8EAED; border-radius:12px; padding:16px; background:#FCFDFE; }
  .kpi-label { font-size:12px; color:#5F6368; margin-bottom:6px; }
  .kpi-val { font-size:24px; font-weight:700; color:#202124; font-variant-numeric:tabular-nums; }
  .kpi-sub { font-size:12px; margin-top:6px; }
  h3 { font-size:15px; font-weight:600; color:#202124; margin:24px 0 12px; }
  table { width:100%%; border-collapse:collapse; font-size:13px; font-variant-numeric:tabular-nums; }
  th { text-align:left; padding:10px 12px; background:#F8F9FA; color:#5F6368; font-weight:600; border-bottom:1px solid #DADCE0; }
  .no-print { text-align:right; max-width:900px; margin:0 auto 12px; }
  .btn { background:#1A73E8; color:#fff; border:none; border-radius:999px; padding:8px 20px; font-size:13px; font-weight:500; cursor:pointer; }
  @media print { body { background:#fff; padding:0; } .sheet { border:none; padding:0; } .no-print { display:none; } }
</style>
</head>
<body>
<div class="no-print"><button class="btn" onclick="window.print()">导出 / 打印为 PDF</button></div>
<div class="sheet">
  <div class="header">
    <div>
      <div class="brand">Trace 网站监控报表 <span class="badge">%s</span></div>
      <div style="font-size:18px;font-weight:600;margin-top:10px;">监控对象：%s</div>
      <div style="font-size:12px;color:#5F6368;margin-top:4px;">统计区间：%s 至 %s</div>
    </div>
    <div style="text-align:right;">
      <div style="font-size:12px;color:#5F6368;">站点健康评分</div>
      <div style="font-size:34px;font-weight:700;color:#1E8E3E;">%d<span style="font-size:14px;color:#5F6368;"> / 100</span></div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">页面浏览量 (PV)</div><div class="kpi-val">%d</div><div class="kpi-sub">环比 %s</div></div>
    <div class="kpi"><div class="kpi-label">独立访客 (UV)</div><div class="kpi-val">%d</div><div class="kpi-sub">环比 %s</div></div>
    <div class="kpi"><div class="kpi-label">独立 IP 数</div><div class="kpi-val">%d</div><div class="kpi-sub">总请求 %d (%s)</div></div>
    <div class="kpi"><div class="kpi-label">总响应流量</div><div class="kpi-val">%s</div><div class="kpi-sub">环比 %s</div></div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">蜘蛛总抓取</div><div class="kpi-val">%d</div><div class="kpi-sub">SEO 爬虫活跃度</div></div>
    <div class="kpi"><div class="kpi-label">4xx 客户端错误</div><div class="kpi-val">%d</div><div class="kpi-sub">死链或扫描探测</div></div>
    <div class="kpi"><div class="kpi-label">5xx 服务端异常</div><div class="kpi-val" style="color:%s;">%d</div><div class="kpi-sub">后端接口稳定性</div></div>
    <div class="kpi"><div class="kpi-label">平均响应耗时</div><div class="kpi-val">%.1f ms</div><div class="kpi-sub">峰值时段: %s</div></div>
  </div>

  <h3>热门受访 URL Top 10</h3>
  <table>
    <thead><tr><th style="width:48px;">#</th><th>URL 路径</th><th style="text-align:right;">请求数</th><th style="text-align:right;">消耗流量</th><th style="text-align:right;">平均耗时</th></tr></thead>
    <tbody>%s</tbody>
  </table>

  <h3>搜索引擎蜘蛛抓取统计</h3>
  <table>
    <thead><tr><th>搜索引擎蜘蛛</th><th style="text-align:right;">抓取次数</th><th style="text-align:right;">占比</th><th style="text-align:right;">抓取流量</th></tr></thead>
    <tbody>%s</tbody>
  </table>

  <div style="margin-top:28px;padding-top:16px;border-top:1px solid #E8EAED;font-size:12px;color:#5F6368;display:flex;justify-content:space-between;">
    <span>由 Trace 网站监控报表面板自动生成</span>
    <span>生成时间：%s</span>
  </div>
</div>
%s
</body>
</html>`,
		html.EscapeString(rec.SiteName), html.EscapeString(rec.PeriodLabel),
		html.EscapeString(rec.PeriodLabel),
		html.EscapeString(rec.SiteName),
		time.Unix(rec.StartTime, 0).Format("2006-01-02 15:04"),
		time.Unix(rec.EndTime, 0).Format("2006-01-02 15:04"),
		d.HealthScore,
		d.PV, fmtDelta(d.QoQPVPct),
		d.UV, fmtDelta(d.QoQUVPct),
		d.IPCount, d.Requests, fmtDelta(d.QoQRequestsPct),
		fmtBytes(d.BytesSent), fmtDelta(d.QoQBytesPct),
		d.SpiderRequests,
		d.Error4xx,
		func() string {
			if d.Error5xx > 0 {
				return "#D93025"
			}
			return "#202124"
		}(), d.Error5xx,
		d.AvgLatencyMs, html.EscapeString(d.PeakBucket),
		uriRows.String(),
		spiderRows.String(),
		time.Unix(rec.CreatedAt, 0).Format("2006-01-02 15:04:05"),
		printScript,
	)
}

func (s *Service) SendReportEmail(reportID string) error {
	rec, ok := s.store.GetReport(reportID)
	if !ok {
		return fmt.Errorf("未找到指定报告: %s", reportID)
	}
	cfg := s.store.GetSettings().SMTP
	if cfg.Host == "" || len(cfg.ToEmails) == 0 {
		return fmt.Errorf("请先完善 SMTP 邮件服务器与收件人配置")
	}
	subject := fmt.Sprintf("[Trace 网站监控报表] %s - %s", rec.SiteName, rec.PeriodLabel)
	bodyHTML := s.RenderPrintableHTML(rec, false)
	if err := SendHTMLEmail(cfg, subject, bodyHTML); err != nil {
		return err
	}
	rec.EmailedAt = time.Now().Unix()
	_ = s.store.SaveReport(*rec)
	log.Printf("[report] sent email report %s to %v", reportID, cfg.ToEmails)
	return nil
}

func SendHTMLEmail(cfg model.SMTPConfig, subject, htmlBody string) error {
	from := cfg.FromEmail
	if from == "" {
		from = cfg.Username
	}
	if cfg.Port <= 0 {
		cfg.Port = 465
	}
	addr := fmt.Sprintf("%s:%d", cfg.Host, cfg.Port)

	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: Trace Monitor <%s>\r\n", from))
	msg.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(cfg.ToEmails, ", ")))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n")
	msg.WriteString(htmlBody)

	var auth smtp.Auth
	if cfg.Username != "" && cfg.Password != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}

	tlsCfg := &tls.Config{ServerName: cfg.Host}

	// Port 465 uses implicit SSL/TLS
	if cfg.Port == 465 || (cfg.UseTLS && cfg.Port != 587 && cfg.Port != 25) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 12 * time.Second}, "tcp", addr, tlsCfg)
		if err != nil {
			return err
		}
		client, err := smtp.NewClient(conn, cfg.Host)
		if err != nil {
			_ = conn.Close()
			return err
		}
		defer client.Close()
		if auth != nil {
			if err := client.Auth(auth); err != nil {
				return err
			}
		}
		if err := client.Mail(from); err != nil {
			return err
		}
		for _, rcpt := range cfg.ToEmails {
			rcpt = strings.TrimSpace(rcpt)
			if rcpt != "" {
				if err := client.Rcpt(rcpt); err != nil {
					return err
				}
			}
		}
		wc, err := client.Data()
		if err != nil {
			return err
		}
		_, err = wc.Write(msg.Bytes())
		_ = wc.Close()
		_ = client.Quit()
		return err
	}

	// Port 587 / 25 STARTTLS or plain
	conn, err := net.DialTimeout("tcp", addr, 12*time.Second)
	if err != nil {
		return err
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer client.Close()
	if cfg.UseTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return err
			}
		}
	}
	if auth != nil {
		if err := client.Auth(auth); err != nil {
			return err
		}
	}
	if err := client.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range cfg.ToEmails {
		rcpt = strings.TrimSpace(rcpt)
		if rcpt != "" {
			if err := client.Rcpt(rcpt); err != nil {
				return err
			}
		}
	}
	wc, err := client.Data()
	if err != nil {
		return err
	}
	_, err = wc.Write(msg.Bytes())
	_ = wc.Close()
	_ = client.Quit()
	return err
}
