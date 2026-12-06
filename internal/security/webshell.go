package security

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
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
	severity string
	re       *regexp.Regexp
}

// High-precision read-only WebShell signatures (PHP one-liners, Behinder, Godzilla, AntSword, JSP/ASP backdoors).
var webshellSignatures = []webshellSignature{
	{
		name:     "PHP 一句话木马 (eval/assert 直接执行外部输入)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:eval|assert|create_function)\s*\(\s*(?:@?\s*)?(?:\$_(?:POST|GET|REQUEST|COOKIE)\s*\[|base64_decode\s*\(\s*\$_(?:POST|GET|REQUEST))`),
	},
	{
		name:     "PHP 加密混淆后门 (gzinflate/str_rot13 + base64_decode)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:eval|assert)\s*\(\s*(?:gzinflate|gzuncompress|str_rot13)\s*\(\s*base64_decode\s*\(`),
	},
	{
		name:     "冰蝎 / 哥斯拉 PHP 内存马与加密通道特征",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:openssl_decrypt\s*\([^)]*\$_SESSION|file_get_contents\s*\(\s*['"]php://input['"]\s*\).*?(?:eval|assert)|md5\s*\(\s*\$pass\s*\.\s*\$key\s*\))`),
	},
	{
		name:     "蚁剑 / PHP 动态变量函数执行后门",
		severity: "high",
		re:       regexp.MustCompile(`(?is)(?:@?ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]0['"]\s*\).*?(?:eval|system|passthru|shell_exec)|call_user_func(?:_array)?\s*\(\s*\$_(?:POST|GET|REQUEST))`),
	},
	{
		name:     "PHP 命令执行后门 (system/shell_exec 接收请求参数)",
		severity: "critical",
		re:       regexp.MustCompile(`(?is)(?:system|passthru|shell_exec|popen|proc_open)\s*\(\s*@?\$_(?:POST|GET|REQUEST|COOKIE)\s*\[`),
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
}

var webshellExtSet = map[string]bool{
	".php": true, ".phtml": true, ".php5": true, ".php7": true, ".phar": true,
	".jsp": true, ".jspx": true, ".asp": true, ".aspx": true, ".ashx": true,
}

func (e *Engine) webshellMonitorLoop() {
	// Start lightweight fsnotify real-time watcher on configured webroot directories (non-blocking)
	go e.watchWebshellFS()

	// Delayed initial scan after startup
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

	dirs := e.store.GetSettings().Security.WebshellDirs
	if len(dirs) == 0 {
		dirs = []string{"/www/wwwroot"}
	}
	watched := 0
	for _, root := range dirs {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			base := d.Name()
			if base == ".git" || base == "node_modules" || base == ".cache" || base == "cache" {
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
				if f, hit := inspectFileForWebshell(ev.Name); hit {
					_ = e.store.SaveWebshellFinding(f)
					e.alertWebshellFinding(f)
				}
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return
			}
		}
	}
}

// RunWebshellScan performs a pure read-only scan of configured webroot directories (never modifies or deletes user files).
func (e *Engine) RunWebshellScan(extraDirs ...string) ([]model.WebshellFinding, int, error) {
	dirs := append([]string{}, e.store.GetSettings().Security.WebshellDirs...)
	dirs = append(dirs, extraDirs...)
	if len(dirs) == 0 {
		dirs = []string{"/www/wwwroot"}
	}

	var findings []model.WebshellFinding
	scannedFiles := 0
	seenDirs := make(map[string]bool)

	for _, root := range dirs {
		root = strings.TrimSpace(root)
		if root == "" || seenDirs[root] {
			continue
		}
		seenDirs[root] = true
		fi, err := os.Stat(root)
		if err != nil || !fi.IsDir() {
			continue
		}
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				base := d.Name()
				if base == ".git" || base == "node_modules" || base == ".svn" || base == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			ext := strings.ToLower(filepath.Ext(d.Name()))
			if !webshellExtSet[ext] {
				return nil
			}
			scannedFiles++
			if f, hit := inspectFileForWebshell(p); hit {
				findings = append(findings, f)
			}
			return nil
		})
	}

	if findings == nil {
		findings = []model.WebshellFinding{}
	}
	e.store.ReplaceWebshellFindings(findings)
	for _, f := range findings {
		e.alertWebshellFinding(f)
	}
	return findings, scannedFiles, nil
}

func inspectFileForWebshell(path string) (model.WebshellFinding, bool) {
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
	content := string(b)
	for _, sig := range webshellSignatures {
		loc := sig.re.FindStringIndex(content)
		if loc != nil {
			start := loc[0] - 24
			if start < 0 {
				start = 0
			}
			end := loc[1] + 40
			if end > len(content) {
				end = len(content)
			}
			snippet := strings.ReplaceAll(strings.TrimSpace(content[start:end]), "\n", " ")
			if len(snippet) > 180 {
				snippet = snippet[:180] + "..."
			}
			h := sha1.Sum([]byte(path))
			return model.WebshellFinding{
				ID:         "ws_" + hex.EncodeToString(h[:6]),
				FilePath:   filepath.ToSlash(path),
				RuleName:   sig.name,
				Severity:   sig.severity,
				Snippet:    snippet,
				ModTime:    fi.ModTime().Unix(),
				SizeBytes:  fi.Size(),
				DetectedAt: time.Now().Unix(),
			}, true
		}
	}
	return model.WebshellFinding{}, false
}

func (e *Engine) alertWebshellFinding(f model.WebshellFinding) {
	settings := e.store.GetSettings()
	_ = e.store.RecordSecurityEvent(model.SecurityEvent{
		Timestamp:      f.DetectedAt,
		NodeID:         "local",
		SiteID:         "host",
		SiteName:       "宿主机网站目录",
		Category:       "webshell",
		Severity:       f.Severity,
		AttackLabel:    f.RuleName,
		RuleID:         "WEBSHELL-FS-GUARD",
		AnomalyScore:   10,
		ScoreBreakdown: fmt.Sprintf("只读目录木马巡检发现高危后门脚本: %s (大小 %d B)", f.FilePath, f.SizeBytes),
		SourceIP:       "127.0.0.1",
		Country:        "本机巡检",
		Province:       "目录后门监控",
		Method:         "FS",
		TargetURI:      f.FilePath,
		PayloadSnippet: f.Snippet,
		HitCount:       1,
	})
	if settings.Webhook.OnWebVuln {
		e.webhook.NotifyIfAllowed(
			settings.Webhook,
			"webshell_"+f.ID,
			"🚨 高危告警：网站目录发现疑似 WebShell 木马文件",
			fmt.Sprintf("- **可疑文件路径**: `%s`\n- **命中木马特征**: %s\n- **代码片段**: `%s`\n- **安全提示**: 面板仅作只读告警不删文件，请立即核查清理！",
				f.FilePath, f.RuleName, f.Snippet),
		)
	}
}
