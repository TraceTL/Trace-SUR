package security

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"

	"trace-panel/internal/model"
)

type webshellSignature struct {
	name     string
	severity string // "critical" = deterministic backdoor (auto-quarantine eligible); "high" = suspicious obfuscation (alert only)
	re       *regexp.Regexp
}

// Tiered WebShell & PHP Malware Signatures:
// - "critical": deterministic remote backdoors (safe to auto-quarantine into vault)
// - "high": suspicious obfuscation that may appear in commercial encrypted plugins (alert only, never auto-moved)
var webshellSignatures = []webshellSignature{
	{
		name:     "PHP 一句话木马 (直接执行外部请求参数)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:eval|assert|create_function)\s*\(\s*(?:@?\s*)?(?:\$_(?:POST|GET|REQUEST|COOKIE)\s*\[|base64_decode\s*\(\s*\$_(?:POST|GET|REQUEST))`),
	},
	{
		name:     "冰蝎 / 哥斯拉 PHP 加密通道后门",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:openssl_decrypt\s*\([^)]*\$_SESSION|file_get_contents\s*\(\s*['"]php://input['"]\s*\).*?(?:eval|assert)|md5\s*\(\s*\$pass\s*\.\s*\$key\s*\))`),
	},
	{
		name:     "PHP 命令执行后门 (system/shell_exec 接收请求参数)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:system|passthru|shell_exec|popen|proc_open)\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE)\s*\[`),
	},
	{
		name:     "蚁剑 / PHP 动态回调执行外部参数后门",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)call_user_func(?:_array)?\s*\(\s*\$_(?:POST|GET|REQUEST)`),
	},
	{
		name:     "已知 WebShell 家族特征 (WSO / FilesMan / c99 / r57 / b374k)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:FilesMan|c99shell|r57shell|b374k|IndoXploit|WSO\s+2\.|phpSpy)`),
	},
	{
		name:     "JSP 远程命令执行木马 (Runtime.exec / ProcessBuilder)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter|new\s+ProcessBuilder\s*\([^)]*request\.getParameter|javax\.crypto\.Cipher.*?request\.getReader)`),
	},
	{
		name:     "ASP / ASPX 一句话后门 (eval/execute Request)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:eval|execute)\s*\(?\s*request\s*\(`),
	},
	{
		name:     "疑似加密混淆 PHP 代码 (eval + gzinflate/base64，待人工确认)",
		severity: "high",
		re:       regexp.MustCompile(`(?is)(?:eval|assert)\s*\(\s*(?:gzinflate|gzuncompress|str_rot13)\s*\(\s*base64_decode\s*\(`),
	},
	{
		name:     "疑似隐藏报错动态执行脚本 (待人工确认)",
		severity: "high",
		re:       regexp.MustCompile(`(?is)@?ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]0['"]\s*\).*?(?:eval|system|passthru|shell_exec)\s*\(`),
	},
}

var webshellExtSet = map[string]bool{
	".php": true, ".phtml": true, ".php5": true, ".php7": true, ".phar": true,
	".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".ashx": true,
}

const (
	maxQuarantineSingleFileBytes = 10 * 1024 * 1024  // 10 MB max per quarantined file
	maxQuarantineVaultTotalBytes = 500 * 1024 * 1024 // 500 MB vault disk cap
)

func (e *Engine) resolveWebshellScanDirs(extraDirs ...string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || seen[d] {
			return
		}
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range extraDirs {
		add(d)
	}
	// If caller passed explicit extraDirs (e.g. scoped manual/test scan), prioritize them alongside configured dirs
	if len(extraDirs) == 0 {
		for _, d := range e.store.GetSettings().Security.WebshellDirs {
			add(d)
		}
		// Automatically include discovered Nginx & Apache Site.RootDir (supports non-Baota servers seamlessly!)
		if sites, err := e.store.ListSites(); err == nil {
			for _, s := range sites {
				if s.RootDir != "" {
					add(s.RootDir)
				}
			}
		}
		// Standard non-Baota Linux webroots fallback
		for _, stdDir := range []string{"/www/wwwroot", "/var/www", "/usr/share/nginx/html", "/home/wwwroot"} {
			add(stdDir)
		}
	}
	return out
}

func (e *Engine) webshellMonitorLoop() {
	go e.watchWebshellFS()

	select {
	case <-e.stopCh:
		return
	case <-time.After(15 * time.Second):
		if e.store.GetSettings().Security.EnableWebshellScan {
			_, _, _ = e.RunWebshellScan()
		}
	}

	ticker := time.NewTicker(30 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			if e.store.GetSettings().Security.EnableWebshellScan {
				_, _, _ = e.RunWebshellScan()
			}
		}
	}
}

func (e *Engine) watchWebshellFS() {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return
	}
	defer watcher.Close()

	dirs := e.resolveWebshellScanDirs()
	watched := 0
	for _, root := range dirs {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == ".cache" || base == "cache" || base == "quarantine" {
				return filepath.SkipDir
			}
			if watched >= 256 {
				return filepath.SkipDir
			}
			if watcher.Add(p) == nil {
				watched++
			}
			return nil
		})
	}
	if watched == 0 {
		return
	}

	for {
		select {
		case <-e.stopCh:
			return
		case ev, ok := <-watcher.Events:
			if !ok {
				return
			}
			if !e.store.GetSettings().Security.EnableWebshellScan {
				continue
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write) != 0 {
				if f, hit := e.inspectFileForWebshell(ev.Name); hit {
					e.handleDetectedWebshell(&f)
				}
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return
			}
		}
	}
}

// RunWebshellScan scans configured & discovered webroot directories. Critical backdoors are auto-quarantined into the
// server vault (never deleted) when AutoQuarantineWebshell is enabled; high/medium suspicious files only trigger alerts.
func (e *Engine) RunWebshellScan(extraDirs ...string) ([]model.WebshellFinding, int, error) {
	dirs := e.resolveWebshellScanDirs(extraDirs...)

	var findings []model.WebshellFinding
	scannedFiles := 0

	for _, root := range dirs {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				base := d.Name()
				if base == ".git" || base == "node_modules" || base == ".svn" || base == "__pycache__" || base == "quarantine" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if !webshellExtSet[ext] {
				return nil
			}
			scannedFiles++
			if f, hit := e.inspectFileForWebshell(p); hit {
				e.handleDetectedWebshell(&f)
				findings = append(findings, f)
			}
			return nil
		})
	}

	if findings == nil {
		findings = []model.WebshellFinding{}
	}
	e.store.ReplaceWebshellFindings(findings)
	return findings, scannedFiles, nil
}

func (e *Engine) handleDetectedWebshell(f *model.WebshellFinding) {
	settings := e.store.GetSettings()
	if f.Severity == "critical" && settings.Security.AutoQuarantineWebshell {
		if qRec, err := e.QuarantineFile(f.FilePath, f.RuleName, f.Severity, f.Snippet, true); err == nil {
			f.Status = "quarantined"
			f.QuarantineID = qRec.ID
		}
	}
	_ = e.store.SaveWebshellFinding(*f)
	e.alertWebshellFinding(*f)
}

func (e *Engine) inspectFileForWebshell(path string) (model.WebshellFinding, bool) {
	ext := strings.ToLower(filepath.Ext(path))
	if !webshellExtSet[ext] {
		return model.WebshellFinding{}, false
	}
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() == 0 || fi.Size() > 2*1024*1024 {
		return model.WebshellFinding{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return model.WebshellFinding{}, false
	}

	sum := sha256.Sum256(b)
	shaHex := hex.EncodeToString(sum[:])
	cleanPath := filepath.ToSlash(path)

	// Respect trusted file whitelist (by path or SHA256 digest)
	if e.store != nil && e.store.IsFileWhitelisted(cleanPath, shaHex) {
		return model.WebshellFinding{}, false
	}

	content := string(b)
	for _, sig := range webshellSignatures {
		loc := sig.re.FindStringIndex(content)
		if loc != nil {
			return buildFinding(cleanPath, shaHex, sig.name, sig.severity, content, loc[0], loc[1], fi), true
		}
	}

	// Check synced open-source malware literals (Neo23x0 / Yara-Rules / php-malware-scanner) -> "high" alert (non-auto-move)
	e.cloudMu.RLock()
	lits := e.cloudMalwareLiterals
	e.cloudMu.RUnlock()
	if len(lits) > 0 {
		lowContent := strings.ToLower(content)
		for _, lit := range lits {
			if idx := strings.Index(lowContent, lit); idx >= 0 {
				return buildFinding(cleanPath, shaHex, "开源木马特征库命中 ("+truncateStr(lit, 36)+")", "high", content, idx, idx+len(lit), fi), true
			}
		}
	}

	return model.WebshellFinding{}, false
}

func buildFinding(cleanPath, shaHex, ruleName, severity, content string, locStart, locEnd int, fi os.FileInfo) model.WebshellFinding {
	start := locStart - 24
	if start < 0 {
		start = 0
	}
	end := locEnd + 40
	if end > len(content) {
		end = len(content)
	}
	snippet := strings.ReplaceAll(strings.TrimSpace(content[start:end]), "\n", " ")
	if len(snippet) > 180 {
		snippet = snippet[:180] + "..."
	}
	h := sha1.Sum([]byte(cleanPath))
	return model.WebshellFinding{
		ID:         "ws_" + hex.EncodeToString(h[:6]),
		FilePath:   cleanPath,
		RuleName:   ruleName,
		Severity:   severity,
		Snippet:    snippet,
		SHA256:     shaHex,
		Status:     "active",
		ModTime:    fi.ModTime().Unix(),
		SizeBytes:  fi.Size(),
		DetectedAt: time.Now().Unix(),
	}
}

// QuarantineFile isolates a suspicious script into the locked server quarantine vault without deleting it.
func (e *Engine) QuarantineFile(origPath, ruleName, severity, snippet string, autoAction bool) (*model.QuarantineRecord, error) {
	origPath = filepath.Clean(origPath)
	fi, err := os.Stat(origPath)
	if err != nil {
		return nil, fmt.Errorf("目标文件不存在或无法读取: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("不允许隔离目录")
	}
	if fi.Size() > maxQuarantineSingleFileBytes {
		return nil, fmt.Errorf("文件超过单文件 10MB 隔离上限")
	}
	if e.store.TotalQuarantineBytes()+fi.Size() > maxQuarantineVaultTotalBytes {
		return nil, fmt.Errorf("服务器隔离区空间已达 500MB 上限，请先清理历史隔离记录")
	}

	raw, err := os.ReadFile(origPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])

	vaultDir := filepath.Join(e.store.DataDir(), "quarantine")
	if err := os.MkdirAll(vaultDir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(vaultDir, 0700)

	now := time.Now().Unix()
	idHash := sha1.Sum([]byte(fmt.Sprintf("%s:%d:%s", origPath, now, shaHex)))
	qID := "qr_" + hex.EncodeToString(idHash[:6])
	vaultPath := filepath.Join(vaultDir, qID+".qbin")

	// Move file safely into vault (rename first, fallback to copy+sync+remove across mountpoints)
	if err := os.Rename(origPath, vaultPath); err != nil {
		if cpErr := copyAndRemoveFile(origPath, vaultPath); cpErr != nil {
			return nil, fmt.Errorf("移入隔离库失败: %w", cpErr)
		}
	}
	// Strip all execute & write bits so isolated script can never execute
	_ = os.Chmod(vaultPath, 0400)

	rec := model.QuarantineRecord{
		ID:            qID,
		OrigPath:      filepath.ToSlash(origPath),
		VaultPath:     filepath.ToSlash(vaultPath),
		SHA256:        shaHex,
		FileMode:      uint32(fi.Mode().Perm()),
		SizeBytes:     fi.Size(),
		RuleName:      ruleName,
		Severity:      severity,
		Snippet:       snippet,
		QuarantinedAt: now,
		Status:        "quarantined",
		AutoAction:    autoAction,
	}
	if err := e.store.SaveQuarantineRecord(rec); err != nil {
		// Rollback move if DB persistence fails
		_ = os.Chmod(vaultPath, fi.Mode().Perm())
		_ = os.Rename(vaultPath, origPath)
		return nil, err
	}
	return &rec, nil
}

// RestoreQuarantinedFile restores an isolated file back to its exact original location & permissions.
func (e *Engine) RestoreQuarantinedFile(id string, trustWhitelist bool) (*model.QuarantineRecord, error) {
	rec, ok := e.store.GetQuarantineRecord(id)
	if !ok {
		return nil, fmt.Errorf("未找到该隔离记录")
	}
	if rec.Status == "restored" {
		return rec, nil
	}
	vaultPath := filepath.FromSlash(rec.VaultPath)
	origPath := filepath.FromSlash(rec.OrigPath)
	if _, err := os.Stat(vaultPath); err != nil {
		return nil, fmt.Errorf("隔离库样本文件已不存在: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(origPath), 0755); err != nil {
		return nil, err
	}
	mode := os.FileMode(rec.FileMode)
	if mode == 0 {
		mode = 0644
	}
	_ = os.Chmod(vaultPath, 0600)
	if err := os.Rename(vaultPath, origPath); err != nil {
		if cpErr := copyAndRemoveFile(vaultPath, origPath); cpErr != nil {
			return nil, fmt.Errorf("原位恢复文件失败: %w", cpErr)
		}
	}
	_ = os.Chmod(origPath, mode)

	_ = e.store.UpdateQuarantineStatus(id, "restored")
	rec.Status = "restored"
	e.store.RemoveWebshellFindingByPath(rec.OrigPath)

	if trustWhitelist {
		_, _ = e.store.AddFileWhitelist("sha256", rec.SHA256, "从隔离库恢复并信任: "+filepath.Base(rec.OrigPath))
		_, _ = e.store.AddFileWhitelist("path", rec.OrigPath, "从隔离库恢复并信任")
	}
	return rec, nil
}

// DeleteQuarantinedFile permanently deletes an already-isolated sample from the vault (explicit admin action only).
func (e *Engine) DeleteQuarantinedFile(id string) error {
	rec, ok := e.store.GetQuarantineRecord(id)
	if !ok {
		return fmt.Errorf("未找到该隔离记录")
	}
	vaultPath := filepath.FromSlash(rec.VaultPath)
	_ = os.Chmod(vaultPath, 0600)
	_ = os.Remove(vaultPath)
	e.store.RemoveWebshellFindingByPath(rec.OrigPath)
	return e.store.DeleteQuarantineRecord(id)
}

func copyAndRemoveFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		_ = in.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = in.Close()
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	_ = out.Sync()
	_ = in.Close()
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return os.Remove(src)
}

func (e *Engine) alertWebshellFinding(f model.WebshellFinding) {
	settings := e.store.GetSettings()
	actionDesc := "仅告警待人工确认（未移动文件）"
	if f.Status == "quarantined" {
		actionDesc = "高危木马已自动移入服务器隔离区，可在面板一键原位恢复"
	}
	_ = e.store.RecordSecurityEvent(model.SecurityEvent{
		Timestamp:      f.DetectedAt,
		NodeID:         "local",
		SiteID:         "host",
		SiteName:       "网站目录监控",
		Category:       "webshell",
		Severity:       f.Severity,
		AttackLabel:    f.RuleName,
		RuleID:         "WEBSHELL-FS-GUARD",
		AnomalyScore:   10,
		ScoreBreakdown: fmt.Sprintf("目录木马巡检: %s (%s)", f.FilePath, actionDesc),
		SourceIP:       "127.0.0.1",
		Country:        "本机巡检",
		Province:       "目录监控",
		Method:         "FS",
		TargetURI:      f.FilePath,
		PayloadSnippet: f.Snippet,
		HitCount:       1,
	})
	body := fmt.Sprintf("- **可疑文件路径**: `%s`\n- **命中规则**: %s (%s)\n- **处置状态**: %s\n- **代码片段**: `%s`",
		f.FilePath, f.RuleName, strings.ToUpper(f.Severity), actionDesc, f.Snippet)
	if settings.Webhook.OnWebVuln {
		e.webhook.NotifyIfAllowed(settings.Webhook, "webshell_"+f.ID, "网站目录发现可疑木马脚本", body)
	}
	e.webhook.NotifySecurityEmail(settings.SMTP, "malware", "email_webshell_"+f.ID, "网站目录木马告警", body)
}
