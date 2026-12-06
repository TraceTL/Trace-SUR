package security

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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

// nucleiCVERef stores an extracted high-precision Web CVE signature from ProjectDiscovery nuclei-templates.
type nucleiCVERef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	HighConf bool   `json:"high_conf"` // true: vendor/CMS exploit endpoint; false: requires HTTP >=400 or multi-CVE burst
}

// upstreamCacheSnapshot persists parsed Nuclei + OWASP CRS dictionaries compactly on disk (<150 KB) for instant boot.
type upstreamCacheSnapshot struct {
	LatestCVE             string                  `json:"latest_cve"`
	NucleiTotalCVEs       int                     `json:"nuclei_total_cves"`
	NucleiExact           map[string]nucleiCVERef `json:"nuclei_exact"`
	NucleiQuery           map[string]nucleiCVERef `json:"nuclei_query"`
	Scanners              []string                `json:"scanners"`
	RestrictedExact       map[string]bool         `json:"restricted_exact"`
	RestrictedDotPrefixes []string                `json:"restricted_dot_prefixes"`
	LFIFiles              []string                `json:"lfi_files"`
	ShellTokens           []string                `json:"shell_tokens"`
	PHPFuncs              []string                `json:"php_funcs"`
	PHPVars               []string                `json:"php_vars"`
	MalwareLiterals       []string                `json:"malware_literals"`
	UpdatedAt             int64                   `json:"updated_at"`
	Source                string                  `json:"source"`
}

var nucleiCVEMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/projectdiscovery/nuclei-templates@main/cves.json",
	"https://fastly.jsdelivr.net/gh/projectdiscovery/nuclei-templates@main/cves.json",
	"https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json",
}

var owaspScannerFeedMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.12.0/rules/scanners-user-agents.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@v4.12.0/rules/scanners-user-agents.data",
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.8.0/rules/scanners-user-agents.data",
}

var owaspRestrictedFeedMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/restricted-files.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/restricted-files.data",
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.12.0/rules/restricted-files.data",
}

var owaspLFIFeedMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/lfi-os-files.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/lfi-os-files.data",
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.12.0/rules/lfi-os-files.data",
}

var owaspUnixShellFeedMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/unix-shell.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/unix-shell.data",
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@v4.12.0/rules/unix-shell.data",
}

var owaspPHPFuncMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/php-function-names-933150.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/php-function-names-933150.data",
}

var owaspPHPVarMirrors = []string{
	"https://testingcf.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/php-variables.data",
	"https://fastly.jsdelivr.net/gh/coreruleset/coreruleset@main/rules/php-variables.data",
}

var malwareFeedMirrors = [][]string{
	{
		"https://testingcf.jsdelivr.net/gh/Neo23x0/signature-base@master/yara/gen_webshells.yar",
		"https://fastly.jsdelivr.net/gh/Neo23x0/signature-base@master/yara/gen_webshells.yar",
	},
	{
		"https://testingcf.jsdelivr.net/gh/Yara-Rules/rules@master/webshells/WShell_THOR_Webshells.yar",
		"https://fastly.jsdelivr.net/gh/Yara-Rules/rules@master/webshells/WShell_THOR_Webshells.yar",
	},
	{
		"https://testingcf.jsdelivr.net/gh/scr34m/php-malware-scanner@master/definitions/patterns_raw.txt",
		"https://fastly.jsdelivr.net/gh/scr34m/php-malware-scanner@master/definitions/patterns_raw.txt",
	},
}

var yaraLiteralRe = regexp.MustCompile(`\$[a-zA-Z0-9_]+\s*=\s*"([^"\r\n]{14,120})"`)

var (
	nucleiPathRe   = regexp.MustCompile(`(?:^|[\s"'` + "`" + `(])(/[a-zA-Z0-9_\-\.]+/[a-zA-Z0-9_\-\./]{4,96})`)
	nucleiJoomlaRe = regexp.MustCompile(`(?i)option=(com_[a-z0-9_]{4,40})`)
)

// Common benign public web files that must NEVER be flagged as restricted-file probes.
var publicSafeFiles = map[string]bool{
	"robots.txt": true, "sitemap.xml": true, "manifest.json": true, "package.json": true,
	"config.json": true, "config.xml": true, "config.txt": true, "favicon.ico": true,
	"ads.txt": true, "app-ads.txt": true, "security.txt": true, "humans.txt": true,
	"crossdomain.xml": true, "browserconfig.xml": true, "apple-app-site-association": true,
	"assetlinks.json": true,
}

var nucleiHighConfMarkers = []string{
	"/wp-content/plugins/", "/wp-content/themes/", "/wp-json/", "/_layouts/",
	"/cgi-bin/", "/geoserver/", "/dana-na/", "/sslvpn/", "/actuator/",
	"/solr/", "/druid/", "/nacos/", "/xxl-job", "/weaver/", "/seeyon/", "/jeecg",
	".jsp", ".jspx", ".ashx", ".cfc", ".do", ".action",
}

var nucleiRejectPrefixes = []string{
	"/etc/", "/bin/", "/usr/", "/var/", "/tmp/", "/dev/", "/proc/", "/opt/", "/root/", "/home/", "/lib/", "//",
}

var nucleiRejectExts = []string{
	".png", ".jpg", ".jpeg", ".gif", ".css", ".svg", ".woff", ".woff2", ".ico", ".map", ".js",
}

var nucleiGenericSegments = map[string]bool{
	"login": true, "logout": true, "register": true, "signup": true, "signin": true,
	"status": true, "health": true, "ping": true, "metrics": true, "info": true,
	"search": true, "list": true, "create": true, "update": true, "delete": true,
	"index": true, "home": true, "main": true, "assets": true, "static": true,
	"public": true, "uploads": true, "auth": true, "dashboard": true, "user": true,
	"users": true, "admin": true, "config": true, "version": true, "connect": true, "view": true,
}

func (e *Engine) initCloudRules() {
	// 1. Always load embedded baseline first (100% offline air-gapped fallback guarantee)
	_ = e.loadCloudBundleBytes(assets.EmbeddedCloudCVERules, "内置基线库 (Offline Baseline)")

	// 2. Restore compact upstream Nuclei + OWASP CRS disk cache if present (<2ms startup)
	if e.store != nil && e.store.DataDir() != "" {
		if b, err := os.ReadFile(filepath.Join(e.store.DataDir(), "cloud_cve_rules.json")); err == nil && len(b) > 100 {
			_ = e.loadCloudBundleBytes(b, "本地云端缓存库")
		}
		if b, err := os.ReadFile(filepath.Join(e.store.DataDir(), "upstream_vuln_cache.json")); err == nil && len(b) > 50 {
			var snap upstreamCacheSnapshot
			if json.Unmarshal(b, &snap) == nil && (snap.NucleiTotalCVEs > 0 || len(snap.RestrictedExact) > 0 || len(snap.Scanners) > 0) {
				e.applyUpstreamSnapshot(&snap)
			}
		} else if b, err := os.ReadFile(filepath.Join(e.store.DataDir(), "owasp_scanners.data")); err == nil && len(b) > 50 {
			e.applyOWASPScanners(parseOWASPScannerData(string(b)))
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
	if e.cloudStatus.NucleiCVEs == 0 {
		e.cloudStatus.Version = bundle.Version
		e.cloudStatus.Source = sourceLabel
	}
	e.recomputeCloudStatusLocked()
	if e.cloudStatus.LastSyncAt == 0 {
		e.cloudStatus.LastSyncAt = time.Now().Unix()
	}
	e.cloudMu.Unlock()
	return nil
}

func (e *Engine) applyUpstreamSnapshot(snap *upstreamCacheSnapshot) {
	if snap == nil {
		return
	}
	e.cloudMu.Lock()
	if snap.NucleiTotalCVEs > 0 {
		e.nucleiExact = snap.NucleiExact
		e.nucleiQuery = snap.NucleiQuery
		e.cloudStatus.NucleiCVEs = snap.NucleiTotalCVEs
		e.cloudStatus.NucleiWebRules = len(snap.NucleiExact) + len(snap.NucleiQuery)
	}
	if len(snap.Scanners) > 0 {
		e.cloudScanners = snap.Scanners
		e.cloudStatus.ScannerCount = len(snap.Scanners)
	}
	if len(snap.RestrictedExact) > 0 || len(snap.RestrictedDotPrefixes) > 0 {
		e.crsRestrictedExact = snap.RestrictedExact
		e.crsRestrictedDotPref = snap.RestrictedDotPrefixes
	}
	if len(snap.LFIFiles) > 0 {
		e.crsLFIFiles = snap.LFIFiles
	}
	if len(snap.ShellTokens) > 0 {
		e.crsShellTokens = snap.ShellTokens
	}
	if len(snap.PHPFuncs) > 0 {
		e.crsPHPFuncs = snap.PHPFuncs
	}
	if len(snap.PHPVars) > 0 {
		e.crsPHPVars = snap.PHPVars
	}
	if len(snap.MalwareLiterals) > 0 {
		e.cloudMalwareLiterals = snap.MalwareLiterals
	}
	if snap.LatestCVE != "" {
		e.cloudStatus.Version = fmt.Sprintf("Nuclei %s + OWASP CRS", snap.LatestCVE)
	}
	if snap.Source != "" {
		e.cloudStatus.Source = snap.Source
	}
	if snap.UpdatedAt > 0 {
		e.cloudStatus.LastSyncAt = snap.UpdatedAt
	}
	e.recomputeCloudStatusLocked()
	e.cloudMu.Unlock()
}

func (e *Engine) applyOWASPScanners(scanners []string) {
	if len(scanners) == 0 {
		return
	}
	e.cloudMu.Lock()
	e.cloudScanners = scanners
	e.cloudStatus.ScannerCount = len(scanners)
	e.recomputeCloudStatusLocked()
	e.cloudMu.Unlock()
}

func (e *Engine) recomputeCloudStatusLocked() {
	e.cloudStatus.NucleiWebRules = len(e.nucleiExact) + len(e.nucleiQuery)
	e.cloudStatus.RuleCount = len(e.cloudRules) + e.cloudStatus.NucleiWebRules
	e.cloudStatus.ScannerCount = len(e.cloudScanners)
	e.cloudStatus.PHPRules = len(e.crsPHPFuncs) + len(e.crsPHPVars)
	e.cloudStatus.MalwareSigs = len(e.cloudMalwareLiterals) + len(webshellSignatures)
	e.cloudStatus.CRSDictCount = len(e.crsRestrictedExact) + len(e.crsRestrictedDotPref) + len(e.crsLFIFiles) + len(e.crsShellTokens) + e.cloudStatus.PHPRules
}

// IngestNucleiJSONL parses a ProjectDiscovery nuclei-templates cves.json stream into memory (exported for testing & sync).
func (e *Engine) IngestNucleiJSONL(r io.Reader) (totalCVEs int, webRules int) {
	total, latest, exact, query := parseNucleiCVEsJSONL(r)
	if total == 0 {
		return 0, 0
	}
	e.cloudMu.Lock()
	e.nucleiExact = exact
	e.nucleiQuery = query
	e.cloudStatus.NucleiCVEs = total
	if latest != "" {
		e.cloudStatus.Version = fmt.Sprintf("Nuclei %s + OWASP CRS v4", latest)
	}
	e.recomputeCloudStatusLocked()
	wr := e.cloudStatus.NucleiWebRules
	e.cloudMu.Unlock()
	return total, wr
}

// IngestOWASPCRSData parses OWASP CRS .data contents directly into memory (exported for testing & sync).
func (e *Engine) IngestOWASPCRSData(scannersTxt, restrictedTxt, lfiTxt, shellTxt string) int {
	scanners := parseOWASPScannerData(scannersTxt)
	rExact, rDot := parseOWASPRestrictedFiles(restrictedTxt)
	lfi := parseOWASPLFIFiles(lfiTxt)
	shells := parseOWASPUnixShell(shellTxt)

	e.cloudMu.Lock()
	if len(scanners) > 0 {
		e.cloudScanners = scanners
	}
	if len(rExact) > 0 || len(rDot) > 0 {
		e.crsRestrictedExact = rExact
		e.crsRestrictedDotPref = rDot
	}
	if len(lfi) > 0 {
		e.crsLFIFiles = lfi
	}
	if len(shells) > 0 {
		e.crsShellTokens = shells
	}
	e.recomputeCloudStatusLocked()
	cnt := e.cloudStatus.CRSDictCount + e.cloudStatus.ScannerCount
	e.cloudMu.Unlock()
	return cnt
}

func parseNucleiCVEsJSONL(r io.Reader) (total int, latestCVE string, exact map[string]nucleiCVERef, query map[string]nucleiCVERef) {
	exact = make(map[string]nucleiCVERef)
	query = make(map[string]nucleiCVERef)

	type nucleiLine struct {
		ID       string `json:"ID"`
		FilePath string `json:"file_path"`
		Info     struct {
			Name        string `json:"Name"`
			Severity    string `json:"Severity"`
			Description string `json:"Description"`
		} `json:"Info"`
	}

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if len(line) < 10 || line[0] != '{' {
			continue
		}
		var item nucleiLine
		if json.Unmarshal([]byte(line), &item) != nil || item.ID == "" {
			continue
		}
		total++
		if strings.HasPrefix(item.ID, "CVE-") && item.ID > latestCVE {
			latestCVE = item.ID
		}

		sev := strings.ToLower(strings.TrimSpace(item.Info.Severity))
		if sev != "critical" && sev != "high" {
			continue
		}
		fpLow := strings.ToLower(item.FilePath)
		if !strings.HasPrefix(fpLow, "http/cves/") && !strings.HasPrefix(fpLow, "javascript/cves/") {
			continue
		}
		desc := item.Info.Description
		if desc == "" {
			continue
		}

		// Extract Joomla component exploit query parameters (e.g. option=com_splms)
		if jm := nucleiJoomlaRe.FindStringSubmatch(desc); len(jm) == 2 {
			qk := "option=" + strings.ToLower(jm[1])
			if _, exists := query[qk]; !exists {
				query[qk] = nucleiCVERef{
					ID:       item.ID,
					Name:     truncateStr(item.Info.Name, 96),
					Severity: sev,
					HighConf: true,
				}
			}
		}

		// Extract explicit Web URI exploit endpoints with strict zero-FP filtering
		matches := nucleiPathRe.FindAllStringSubmatch(desc, 4)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			rawP := strings.TrimRight(m[1], ".,);:'\"`")
			if qIdx := strings.IndexByte(rawP, '?'); qIdx > 0 {
				rawP = rawP[:qIdx]
			}
			pLow := strings.ToLower(rawP)
			if len(pLow) < 10 || !strings.HasPrefix(pLow, "/") {
				continue
			}
			if hasAnyPrefix(pLow, nucleiRejectPrefixes) || hasAnySuffix(pLow, nucleiRejectExts) {
				continue
			}

			highConf := containsAnySubstr(pLow, nucleiHighConfMarkers)
			if !highConf {
				segs := splitNonEmptyPathSegs(pLow)
				if len(segs) < 3 {
					continue // Reject generic 2-segment paths like /api/create or /config/runtime
				}
				hasGeneric := false
				for _, seg := range segs {
					if nucleiGenericSegments[seg] {
						hasGeneric = true
						break
					}
				}
				if hasGeneric {
					continue // Reject /dashboard/auth/login, /api/v1/users, etc.
				}
			}

			if _, exists := exact[pLow]; !exists {
				exact[pLow] = nucleiCVERef{
					ID:       item.ID,
					Name:     truncateStr(item.Info.Name, 96),
					Severity: sev,
					HighConf: highConf,
				}
			}
		}
	}
	return total, latestCVE, exact, query
}

func parseOWASPScannerData(text string) []string {
	var scanners []string
	seen := make(map[string]bool)
	skip := map[string]bool{
		"mozilla": true, "chrome": true, "safari": true, "python": true,
		"java": true, "curl": true, "wget": true, "webkit": true,
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		if len(low) < 5 || skip[low] {
			continue
		}
		if !seen[low] {
			seen[low] = true
			scanners = append(scanners, low)
		}
	}
	return scanners
}

func parseOWASPRestrictedFiles(text string) (exact map[string]bool, dotPrefixes []string) {
	exact = make(map[string]bool)
	seenPref := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		bare := strings.TrimPrefix(low, "/")
		if len(bare) < 4 || publicSafeFiles[bare] {
			continue
		}
		if strings.HasPrefix(bare, ".") && strings.HasSuffix(bare, "/") {
			pref := "/" + bare
			if !seenPref[pref] {
				seenPref[pref] = true
				dotPrefixes = append(dotPrefixes, pref)
			}
			continue
		}
		norm := "/" + bare
		exact[norm] = true
	}
	return exact, dotPrefixes
}

func parseOWASPLFIFiles(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(strings.ReplaceAll(line, "\\", "/"))
		if len(low) < 6 {
			continue
		}
		// Keep unambiguous OS/system file indicators to prevent benign text matches
		if strings.Contains(low, "/etc/") || strings.Contains(low, "/proc/") ||
			strings.Contains(low, "/var/log/") || strings.Contains(low, "win.ini") ||
			strings.Contains(low, "boot.ini") || strings.Contains(low, ".bash_history") ||
			strings.Contains(low, ".ssh/id_") || strings.Contains(low, "etc/passwd") ||
			strings.Contains(low, "etc/shadow") || strings.Contains(low, "web.config") ||
			strings.Contains(low, "php.ini") || strings.Contains(low, "system32/") {
			if !seen[low] {
				seen[low] = true
				out = append(out, low)
			}
		}
	}
	return out
}

func parseOWASPUnixShell(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)
		if len(low) < 6 {
			continue
		}
		// Strictly keep shell-variable expansions & absolute binary paths (never bare words like "python" or "sort")
		if strings.HasPrefix(low, "${") || strings.HasPrefix(low, "/bin/") ||
			strings.HasPrefix(low, "/usr/bin/") || strings.HasPrefix(low, "/sbin/") ||
			strings.HasPrefix(low, "/dev/tcp") || strings.HasPrefix(low, "/dev/udp") {
			if !seen[low] {
				seen[low] = true
				out = append(out, low)
			}
		}
	}
	return out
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

func fetchFirstOK(client *http.Client, urls []string, maxBytes int64) ([]byte, string, error) {
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "TraceCloudRulesSync/2.3.1")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK || len(body) < 32 {
			lastErr = fmt.Errorf("HTTP %d from %s", resp.StatusCode, shortHost(u))
			continue
		}
		return body, u, nil
	}
	return nil, "", lastErr
}

// SyncCloudRulesNow pulls ProjectDiscovery nuclei-templates (13.5k★) live CVEs and OWASP CRS (3.4k★) dictionaries
// from domestic-friendly jsDelivr mirrors, with automatic offline baseline fallback.
func (e *Engine) SyncCloudRulesNow() (model.CloudRulesStatus, error) {
	settings := e.store.GetSettings()
	client := &http.Client{Timeout: 18 * time.Second}

	var errs []string
	snap := upstreamCacheSnapshot{UpdatedAt: time.Now().Unix()}

	// Optional custom user CVE JSON feed if explicitly configured
	if custom := strings.TrimSpace(settings.Security.CloudRuleFeedURL); custom != "" {
		if body, u, err := fetchFirstOK(client, []string{custom}, 4<<20); err == nil {
			if e.loadCloudBundleBytes(body, "自定义规则源 ("+shortHost(u)+")") == nil && e.store != nil && e.store.DataDir() != "" {
				_ = os.WriteFile(filepath.Join(e.store.DataDir(), "cloud_cve_rules.json"), body, 0600)
			}
		}
	}

	// 1. Sync ProjectDiscovery nuclei-templates@main/cves.json (13.5k★, updated daily)
	syncedNuclei := false
	nucleiHost := ""
	if body, u, err := fetchFirstOK(client, nucleiCVEMirrors, 12<<20); err == nil {
		total, latest, exact, query := parseNucleiCVEsJSONL(strings.NewReader(string(body)))
		if total > 0 {
			snap.NucleiTotalCVEs = total
			snap.LatestCVE = latest
			snap.NucleiExact = exact
			snap.NucleiQuery = query
			syncedNuclei = true
			nucleiHost = shortHost(u)
		}
	} else if err != nil {
		errs = append(errs, "Nuclei: "+err.Error())
	}

	// 2. Sync Official OWASP Core Rule Set (3.4k★) 4 Core Dictionaries
	syncedCRS := false
	if b, _, err := fetchFirstOK(client, owaspScannerFeedMirrors, 2<<20); err == nil {
		snap.Scanners = parseOWASPScannerData(string(b))
		if len(snap.Scanners) > 0 {
			syncedCRS = true
		}
	}
	if b, _, err := fetchFirstOK(client, owaspRestrictedFeedMirrors, 2<<20); err == nil {
		snap.RestrictedExact, snap.RestrictedDotPrefixes = parseOWASPRestrictedFiles(string(b))
		if len(snap.RestrictedExact) > 0 || len(snap.RestrictedDotPrefixes) > 0 {
			syncedCRS = true
		}
	}
	if b, _, err := fetchFirstOK(client, owaspLFIFeedMirrors, 2<<20); err == nil {
		snap.LFIFiles = parseOWASPLFIFiles(string(b))
		if len(snap.LFIFiles) > 0 {
			syncedCRS = true
		}
	}
	if b, _, err := fetchFirstOK(client, owaspUnixShellFeedMirrors, 2<<20); err == nil {
		snap.ShellTokens = parseOWASPUnixShell(string(b))
		if len(snap.ShellTokens) > 0 {
			syncedCRS = true
		}
	}
	if b, _, err := fetchFirstOK(client, owaspPHPFuncMirrors, 2<<20); err == nil {
		snap.PHPFuncs = parseOWASPPHPFuncs(string(b))
		if len(snap.PHPFuncs) > 0 {
			syncedCRS = true
		}
	}
	if b, _, err := fetchFirstOK(client, owaspPHPVarMirrors, 2<<20); err == nil {
		snap.PHPVars = parseOWASPPHPVars(string(b))
		if len(snap.PHPVars) > 0 {
			syncedCRS = true
		}
	}

	// 3. Sync Open-Source PHP & WebShell Malware Signatures (Neo23x0/signature-base, Yara-Rules, php-malware-scanner)
	var malLits []string
	seenMal := make(map[string]bool)
	for _, group := range malwareFeedMirrors {
		if b, _, err := fetchFirstOK(client, group, 2<<20); err == nil {
			for _, lit := range parseMalwareLiterals(string(b)) {
				if !seenMal[lit] {
					seenMal[lit] = true
					malLits = append(malLits, lit)
				}
			}
		}
	}
	if len(malLits) > 0 {
		snap.MalwareLiterals = malLits
		syncedCRS = true
	}

	if syncedNuclei && syncedCRS {
		snap.Source = fmt.Sprintf("Nuclei + OWASP CRS + 开源木马特征库 (%s)", nucleiHost)
	} else if syncedNuclei {
		snap.Source = fmt.Sprintf("Nuclei (%s) + 内置基线", nucleiHost)
	} else if syncedCRS {
		snap.Source = "OWASP CRS + 开源木马特征库"
	}

	if syncedNuclei || syncedCRS {
		e.applyUpstreamSnapshot(&snap)
		e.cloudMu.Lock()
		e.cloudStatus.LastError = ""
		e.cloudStatus.LastSyncAt = snap.UpdatedAt
		// Persist merged compact snapshot on disk for instant startup
		merged := upstreamCacheSnapshot{
			LatestCVE:             snap.LatestCVE,
			NucleiTotalCVEs:       e.cloudStatus.NucleiCVEs,
			NucleiExact:           e.nucleiExact,
			NucleiQuery:           e.nucleiQuery,
			Scanners:              e.cloudScanners,
			RestrictedExact:       e.crsRestrictedExact,
			RestrictedDotPrefixes: e.crsRestrictedDotPref,
			LFIFiles:              e.crsLFIFiles,
			ShellTokens:           e.crsShellTokens,
			PHPFuncs:              e.crsPHPFuncs,
			PHPVars:               e.crsPHPVars,
			MalwareLiterals:       e.cloudMalwareLiterals,
			UpdatedAt:             snap.UpdatedAt,
			Source:                e.cloudStatus.Source,
		}
		st := e.cloudStatus
		e.cloudMu.Unlock()

		if e.store != nil && e.store.DataDir() != "" {
			if rawSnap, mErr := json.Marshal(merged); mErr == nil {
				_ = os.WriteFile(filepath.Join(e.store.DataDir(), "upstream_vuln_cache.json"), rawSnap, 0600)
			}
		}
		return st, nil
	}

	e.cloudMu.Lock()
	errMsg := "云端镜像暂不可达，已自动使用本地内置规则库兜底"
	if len(errs) > 0 {
		errMsg += " (" + strings.Join(errs, "; ") + ")"
	}
	e.cloudStatus.LastError = errMsg
	st := e.cloudStatus
	e.cloudMu.Unlock()
	return st, fmt.Errorf("%s", errMsg)
}

func shortHost(rawURL string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		return s[:idx]
	}
	return s
}

func hasAnyPrefix(s string, prefs []string) bool {
	for _, p := range prefs {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasAnySuffix(s string, sfxs []string) bool {
	for _, x := range sfxs {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

func containsAnySubstr(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func splitNonEmptyPathSegs(p string) []string {
	var segs []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

// High-risk PHP execution/reflection functions extracted from OWASP CRS 933150 for HTTP injection defense.
var dangerousPHPFuncAllow = map[string]bool{
	"eval": true, "assert": true, "system": true, "passthru": true, "shell_exec": true,
	"proc_open": true, "popen": true, "pcntl_exec": true, "create_function": true,
	"call_user_func": true, "call_user_func_array": true, "preg_replace": true,
	"base64_decode": true, "gzinflate": true, "gzuncompress": true, "str_rot13": true,
	"file_put_contents": true, "move_uploaded_file": true, "include": true, "require": true,
	"unserialize": true, "putenv": true, "ini_set": true, "dl": true, "exec": true,
}

func parseOWASPPHPFuncs(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if dangerousPHPFuncAllow[line] && !seen[line] {
			seen[line] = true
			out = append(out, line+"(")
		}
	}
	return out
}

func parseOWASPPHPVars(text string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "$_") || line == "$globals" {
			if !seen[line] {
				seen[line] = true
				out = append(out, line)
			}
		}
	}
	return out
}

// parseMalwareLiterals extracts high-specificity WebShell / PHP backdoor signatures from YARA & php-malware-scanner feeds.
func parseMalwareLiterals(text string) []string {
	var out []string
	seen := make(map[string]bool)
	shellHints := []string{
		"filesman", "c99shell", "r57shell", "b374k", "weevely", "indoxploit", "phpspy",
		"wso ", "wscript.shell", "alfa_data", "mini_shell", "shell_exec($_", "eval($_",
		"assert($_", "passthru($_", "system($_", "base64_decode($_", "php://input",
		"cmd.exe /c", "antword", "godzilla", "behinder", "chopper", "kacak",
	}

	addIfSafe := func(raw string) {
		low := strings.ToLower(strings.TrimSpace(raw))
		if len(low) < 12 || len(low) > 120 || seen[low] {
			return
		}
		for _, h := range shellHints {
			if strings.Contains(low, h) {
				seen[low] = true
				out = append(out, low)
				return
			}
		}
	}

	// Extract YARA string literals ($s = "...")
	for _, m := range yaraLiteralRe.FindAllStringSubmatch(text, 2000) {
		if len(m) >= 2 {
			addIfSafe(m[1])
		}
	}
	// Also parse raw line-by-line definitions (php-malware-scanner patterns_raw.txt)
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") || strings.HasPrefix(ln, "rule ") {
			continue
		}
		addIfSafe(ln)
	}
	if len(out) > 400 {
		out = out[:400]
	}
	return out
}
