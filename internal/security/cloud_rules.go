package security

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trace-panel/assets"
	"trace-panel/internal/model"
)

type cloudCVERule struct {
	ID       string   `json:"id"`
	Category string   `json:"category"`
	Severity string   `json:"severity"`
	Label    string   `json:"label"`
	Score    int      `json:"score"`
	Targets  []string `json:"targets"`
	Patterns []string `json:"patterns"`
}

type cloudRuleBundle struct {
	Version   string         `json:"version"`
	UpdatedAt string         `json:"updated_at"`
	Source    string         `json:"source"`
	Rules     []cloudCVERule `json:"rules"`
}

var defaultCloudRuleMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/TraceTL/Trace-SUR@main/rules/cloud_cve_rules.json",
	"https://fastly.jsdelivr.net/gh/TraceTL/Trace-SUR@main/rules/cloud_cve_rules.json",
	"https://raw.githubusercontent.com/TraceTL/Trace-SUR/main/rules/cloud_cve_rules.json",
}

var owaspScannerFeedMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.8.0/rules/scanners-user-agents.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@v4.8.0/rules/scanners-user-agents.data",
}

func (e *Engine) initCloudRules() {
	// 1. Always load embedded baseline first (100% offline fallback guarantee)
	_ = e.loadCloudBundleBytes(assets.EmbeddedCloudCVERules, "内置基线库 (Offline Baseline)")

	// 2. Override if a newer local cached copy exists on disk
	if e.store != nil && e.store.DataDir() != "" {
		cachePath := filepath.Join(e.store.DataDir(), "cloud_cve_rules.json")
		if b, err := os.ReadFile(cachePath); err == nil && len(b) > 100 {
			_ = e.loadCloudBundleBytes(b, "本地云端缓存库")
		}
		scPath := filepath.Join(e.store.DataDir(), "owasp_scanners.data")
		if b, err := os.ReadFile(scPath); err == nil && len(b) > 50 {
			e.loadOWASPScannerData(string(b))
		}
	}
}

func (e *Engine) loadCloudBundleBytes(raw []byte, sourceLabel string) error {
	var bundle cloudRuleBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return err
	}
	if len(bundle.Rules) == 0 {
		return fmt.Errorf("规则包为空")
	}
	for i := range bundle.Rules {
		if bundle.Rules[i].Score <= 0 {
			bundle.Rules[i].Score = 6
		}
		for j := range bundle.Rules[i].Patterns {
			bundle.Rules[i].Patterns[j] = strings.ToLower(strings.TrimSpace(bundle.Rules[i].Patterns[j]))
		}
	}

	e.cloudMu.Lock()
	e.cloudRules = bundle.Rules
	e.cloudStatus.Version = bundle.Version
	e.cloudStatus.RuleCount = len(bundle.Rules)
	e.cloudStatus.Source = sourceLabel
	if bundle.Source != "" && strings.Contains(sourceLabel, "云端") {
		e.cloudStatus.Source = sourceLabel
	}
	if e.cloudStatus.LastSyncAt == 0 {
		e.cloudStatus.LastSyncAt = time.Now().Unix()
	}
	e.cloudMu.Unlock()
	return nil
}

func (e *Engine) loadOWASPScannerData(text string) int {
	var scanners []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || len(line) < 4 {
			continue
		}
		low := strings.ToLower(line)
		// Avoid ultra-short generic strings that could ever cause false positives
		if len(low) < 5 || low == "mozilla" || low == "chrome" || low == "safari" || low == "python" {
			continue
		}
		if !seen[low] {
			seen[low] = true
			scanners = append(scanners, low)
		}
	}
	if len(scanners) > 0 {
		e.cloudMu.Lock()
		e.cloudScanners = scanners
		e.cloudStatus.ScannerCount = len(scanners)
		e.cloudMu.Unlock()
	}
	return len(scanners)
}

func (e *Engine) GetCloudRulesStatus() model.CloudRulesStatus {
	e.cloudMu.RLock()
	defer e.cloudMu.RUnlock()
	return e.cloudStatus
}

func (e *Engine) cloudRulesSyncLoop() {
	// Wait 20 seconds after boot before first background sync so startup stays instantaneous
	select {
	case <-e.stopCh:
		return
	case <-time.After(20 * time.Second):
		if e.store.GetSettings().Security.EnableCloudRules {
			_, _ = e.SyncCloudRulesNow()
		}
	}

	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			if e.store.GetSettings().Security.EnableCloudRules {
				_, _ = e.SyncCloudRulesNow()
			}
		}
	}
}

// SyncCloudRulesNow pulls latest Web CVE & OWASP CRS scanner feeds from domestic-friendly mirrors with hot-reload.
func (e *Engine) SyncCloudRulesNow() (model.CloudRulesStatus, error) {
	settings := e.store.GetSettings()
	var mirrors []string
	if custom := strings.TrimSpace(settings.Security.CloudRuleFeedURL); custom != "" {
		mirrors = append(mirrors, custom)
	}
	mirrors = append(mirrors, defaultCloudRuleMirrors...)

	client := &http.Client{Timeout: 10 * time.Second}
	var lastErr error
	syncedCVE := false

	for _, u := range mirrors {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "TraceCloudRulesSync/2.3")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, u)
			continue
		}
		if err := e.loadCloudBundleBytes(body, "云端镜像热同步 ("+shortHost(u)+")"); err != nil {
			lastErr = err
			continue
		}
		if e.store != nil && e.store.DataDir() != "" {
			_ = os.WriteFile(filepath.Join(e.store.DataDir(), "cloud_cve_rules.json"), body, 0600)
		}
		syncedCVE = true
		break
	}

	// Also sync official OWASP CRS scanner UA signature list via jsDelivr
	syncedOWASP := false
	for _, u := range owaspScannerFeedMirrors {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		_ = resp.Body.Close()
		if readErr == nil && resp.StatusCode == http.StatusOK && len(body) > 100 {
			if e.loadOWASPScannerData(string(body)) > 0 {
				if e.store != nil && e.store.DataDir() != "" {
					_ = os.WriteFile(filepath.Join(e.store.DataDir(), "owasp_scanners.data"), body, 0600)
				}
				syncedOWASP = true
				break
			}
		}
	}

	e.cloudMu.Lock()
	if syncedCVE || syncedOWASP {
		e.cloudStatus.LastSyncAt = time.Now().Unix()
		e.cloudStatus.LastError = ""
		if !syncedCVE && syncedOWASP {
			e.cloudStatus.Source = "内置 CVE 基线 + OWASP CRS 4.8 线上同步"
		}
	} else if lastErr != nil {
		e.cloudStatus.LastError = "云端拉取暂不可达，已自动使用本地内置规则库兜底 (" + lastErr.Error() + ")"
	}
	st := e.cloudStatus
	e.cloudMu.Unlock()

	if !syncedCVE && !syncedOWASP && lastErr != nil {
		return st, lastErr
	}
	return st, nil
}

func shortHost(rawURL string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		return s[:idx]
	}
	return s
}
