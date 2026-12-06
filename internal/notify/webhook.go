package notify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"trace-panel/internal/model"
)

// Dispatcher delivers real-time security & availability alerts to Telegram, WeCom, DingTalk, and Feishu
// with built-in per-topic cooldown deduplication to prevent alert storms.
type Dispatcher struct {
	client          *http.Client
	mu              sync.Mutex
	lastSentAt      map[string]int64
	emailLastSentAt map[string]int64
	emailHourLog    []int64
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{
		client:          &http.Client{Timeout: 10 * time.Second},
		lastSentAt:      make(map[string]int64),
		emailLastSentAt: make(map[string]int64),
	}
}

func (d *Dispatcher) NotifyIfAllowed(cfg model.WebhookConfig, dedupKey, title, markdownBody string) {
	if !cfg.Enabled {
		return
	}
	cooldown := int64(cfg.CooldownSec)
	if cooldown <= 0 {
		cooldown = 300
	}
	now := time.Now().Unix()

	d.mu.Lock()
	if prev, ok := d.lastSentAt[dedupKey]; ok && now-prev < cooldown {
		d.mu.Unlock()
		return
	}
	d.lastSentAt[dedupKey] = now
	d.mu.Unlock()

	go func() {
		_ = d.DispatchAll(cfg, title, markdownBody)
	}()
}

func (d *Dispatcher) DispatchAll(cfg model.WebhookConfig, title, body string) error {
	var errs []string
	sentAny := false

	if strings.TrimSpace(cfg.TelegramBotToken) != "" && strings.TrimSpace(cfg.TelegramChatID) != "" {
		sentAny = true
		if err := d.sendTelegram(cfg, title, body); err != nil {
			errs = append(errs, "Telegram: "+err.Error())
		}
	}
	if strings.TrimSpace(cfg.WeComWebhook) != "" {
		sentAny = true
		if err := d.sendWeCom(cfg.WeComWebhook, title, body); err != nil {
			errs = append(errs, "企业微信: "+err.Error())
		}
	}
	if strings.TrimSpace(cfg.DingTalkWebhook) != "" {
		sentAny = true
		if err := d.sendDingTalk(cfg.DingTalkWebhook, cfg.DingTalkSecret, title, body); err != nil {
			errs = append(errs, "钉钉: "+err.Error())
		}
	}
	if strings.TrimSpace(cfg.FeishuWebhook) != "" {
		sentAny = true
		if err := d.sendFeishu(cfg.FeishuWebhook, cfg.FeishuSecret, title, body); err != nil {
			errs = append(errs, "飞书: "+err.Error())
		}
	}

	if !sentAny {
		return fmt.Errorf("请至少填写一个机器人通道配置 (Telegram / 企业微信 / 钉钉 / 飞书)")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (d *Dispatcher) sendTelegram(cfg model.WebhookConfig, title, body string) error {
	base := strings.TrimRight(strings.TrimSpace(cfg.TelegramAPIBase), "/")
	if base == "" {
		base = "https://api.telegram.org"
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", base, strings.TrimSpace(cfg.TelegramBotToken))
	payload := map[string]any{
		"chat_id": strings.TrimSpace(cfg.TelegramChatID),
		"text":    fmt.Sprintf("🚨 *%s*\n\n%s", title, body),
	}
	return d.postJSON(endpoint, payload)
}

func (d *Dispatcher) sendWeCom(webhookURL, title, body string) error {
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"content": fmt.Sprintf("### 🚨 %s\n%s", title, body),
		},
	}
	return d.postJSON(strings.TrimSpace(webhookURL), payload)
}

func (d *Dispatcher) sendDingTalk(webhookURL, secret, title, body string) error {
	targetURL := strings.TrimSpace(webhookURL)
	if strings.TrimSpace(secret) != "" {
		ts := time.Now().UnixMilli()
		strToSign := fmt.Sprintf("%d\n%s", ts, strings.TrimSpace(secret))
		mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
		mac.Write([]byte(strToSign))
		sign := url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		sep := "&"
		if !strings.Contains(targetURL, "?") {
			sep = "?"
		}
		targetURL = fmt.Sprintf("%s%stimestamp=%d&sign=%s", targetURL, sep, ts, sign)
	}
	payload := map[string]any{
		"msgtype": "markdown",
		"markdown": map[string]string{
			"title": title,
			"text":  fmt.Sprintf("### 🚨 %s\n\n%s", title, body),
		},
	}
	return d.postJSON(targetURL, payload)
}

func (d *Dispatcher) sendFeishu(webhookURL, secret, title, body string) error {
	payload := map[string]any{
		"msg_type": "text",
		"content": map[string]string{
			"text": fmt.Sprintf("🚨 【%s】\n%s", title, body),
		},
	}
	if strings.TrimSpace(secret) != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		strToSign := ts + "\n" + strings.TrimSpace(secret)
		mac := hmac.New(sha256.New, []byte(strToSign))
		sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		payload["timestamp"] = ts
		payload["sign"] = sign
	}
	return d.postJSON(strings.TrimSpace(webhookURL), payload)
}

func (d *Dispatcher) postJSON(endpoint string, payload any) error {
	b, _ := json.Marshal(payload)
	resp, err := d.client.Post(endpoint, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
