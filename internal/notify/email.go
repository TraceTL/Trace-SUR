package notify

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"html"
	"net"
	"net/smtp"
	"strings"
	"time"

	"trace-panel/internal/model"
)

// SendRawHTMLEmail delivers an HTML email via SMTP (supports SSL/465, STARTTLS/587, or plain).
func SendRawHTMLEmail(cfg model.SMTPConfig, toList []string, subject, htmlBody string) error {
	if strings.TrimSpace(cfg.Host) == "" {
		return fmt.Errorf("未配置 SMTP 服务器地址")
	}
	var cleanTo []string
	for _, r := range toList {
		r = strings.TrimSpace(r)
		if r != "" {
			cleanTo = append(cleanTo, r)
		}
	}
	if len(cleanTo) == 0 {
		return fmt.Errorf("请至少填写一个收件人邮箱")
	}

	from := strings.TrimSpace(cfg.FromEmail)
	if from == "" {
		from = strings.TrimSpace(cfg.Username)
	}
	port := cfg.Port
	if port <= 0 {
		port = 465
	}
	addr := fmt.Sprintf("%s:%d", strings.TrimSpace(cfg.Host), port)

	var msg bytes.Buffer
	msg.WriteString(fmt.Sprintf("From: Trace Security <%s>\r\n", from))
	msg.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(cleanTo, ", ")))
	msg.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n\r\n")
	msg.WriteString(htmlBody)

	var auth smtp.Auth
	if cfg.Username != "" && cfg.Password != "" {
		auth = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
	}
	tlsCfg := &tls.Config{ServerName: cfg.Host}

	if port == 465 || (cfg.UseTLS && port != 587 && port != 25) {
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
		for _, rcpt := range cleanTo {
			if err := client.Rcpt(rcpt); err != nil {
				return err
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
	for _, rcpt := range cleanTo {
		if err := client.Rcpt(rcpt); err != nil {
			return err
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

func resolveAlertRecipients(cfg model.SMTPConfig) []string {
	if len(cfg.AlertToEmails) > 0 {
		return cfg.AlertToEmails
	}
	return cfg.ToEmails
}

func (d *Dispatcher) allowSecurityEmail(cfg model.SMTPConfig, eventType, dedupKey string) bool {
	if !cfg.AlertEnabled || strings.TrimSpace(cfg.Host) == "" || len(resolveAlertRecipients(cfg)) == 0 {
		return false
	}
	switch eventType {
	case "malware":
		if !cfg.AlertOnMalware {
			return false
		}
	case "auto_ban":
		if !cfg.AlertOnAutoBan {
			return false
		}
	case "ssh_brute":
		if !cfg.AlertOnSSHBrute {
			return false
		}
	case "uptime_tamper":
		if !cfg.AlertOnUptimeTamper {
			return false
		}
	case "ssl_expiry":
		if !cfg.AlertOnSSLExpiry {
			return false
		}
	}

	cooldown := int64(cfg.AlertCooldownSec)
	if cooldown <= 0 {
		cooldown = 600 // Default 10 minutes per dedupKey
	}
	maxPerHour := cfg.AlertMaxPerHour
	if maxPerHour <= 0 {
		maxPerHour = 12 // Default 12 emails/hour anti-spam protection
	}
	now := time.Now().Unix()

	d.mu.Lock()
	defer d.mu.Unlock()

	if prev, ok := d.emailLastSentAt[dedupKey]; ok && now-prev < cooldown {
		return false
	}
	// Prune hourly sliding timestamps older than 3600s
	cutoff := now - 3600
	kept := d.emailHourLog[:0]
	for _, ts := range d.emailHourLog {
		if ts >= cutoff {
			kept = append(kept, ts)
		}
	}
	d.emailHourLog = kept
	if len(d.emailHourLog) >= maxPerHour {
		return false
	}
	d.emailLastSentAt[dedupKey] = now
	d.emailHourLog = append(d.emailHourLog, now)
	return true
}

// NotifySecurityEmail sends a rate-limited HTML security alert email asynchronously.
func (d *Dispatcher) NotifySecurityEmail(cfg model.SMTPConfig, eventType, dedupKey, title, bodyLines string) bool {
	if !d.allowSecurityEmail(cfg, eventType, dedupKey) {
		return false
	}
	toList := resolveAlertRecipients(cfg)
	htmlBody := BuildSecurityAlertHTML(title, bodyLines)
	go func() {
		_ = SendRawHTMLEmail(cfg, toList, "[Trace 安全警报] "+title, htmlBody)
	}()
	return true
}

func BuildSecurityAlertHTML(title, bodyLines string) string {
	var items strings.Builder
	for _, ln := range strings.Split(bodyLines, "\n") {
		ln = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "-"))
		if ln == "" {
			continue
		}
		ln = strings.ReplaceAll(ln, "**", "")
		ln = strings.ReplaceAll(ln, "`", "")
		items.WriteString(fmt.Sprintf(`<li style="margin:6px 0;color:#202124;font-size:13px;line-height:1.6;">%s</li>`, html.EscapeString(ln)))
	}
	return fmt.Sprintf(`<div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;max-width:580px;margin:0 auto;border:1px solid #DADCE0;border-radius:14px;overflow:hidden;background:#FFFFFF;">
  <div style="background:#D93025;color:#FFFFFF;padding:16px 22px;">
    <div style="font-size:12px;opacity:0.9;">Trace 安全防御警报</div>
    <div style="font-size:17px;font-weight:600;margin-top:4px;">%s</div>
  </div>
  <div style="padding:18px 22px;">
    <ul style="padding-left:18px;margin:0;">%s</ul>
    <div style="margin-top:16px;padding-top:12px;border-top:1px solid #E8EAED;font-size:11px;color:#5F6368;">
      触发时间：%s · 由 Trace 面板自动发出（已启用防刷屏冷却与小时限流保护）
    </div>
  </div>
</div>`, html.EscapeString(title), items.String(), time.Now().Format("2006-01-02 15:04:05"))
}
