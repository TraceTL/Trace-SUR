package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// DefaultRepo is locked to the official Trace release repository to prevent Web UI supply-chain hijacking.
const DefaultRepo = "TraceTL/Trace-SUR"

type UpdateInfo struct {
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version"`
	HasUpdate      bool   `json:"has_update"`
	ReleaseName    string `json:"release_name"`
	ReleaseNotes   string `json:"release_notes"`
	PublishedAt    string `json:"published_at"`
	AssetName      string `json:"asset_name"`
	AssetAPIURL    string `json:"-"`
	ChecksumAPIURL string `json:"-"`
}

// UpdateProgress reports real-time asynchronous self-update status to the Web UI so updates never appear frozen.
type UpdateProgress struct {
	Running       bool    `json:"running"`
	Phase         string  `json:"phase"` // "idle"|"checking"|"downloading"|"verifying"|"replacing"|"restarting"|"done"|"error"
	Percent       int     `json:"percent"`
	DownloadedMB  float64 `json:"downloaded_mb"`
	TotalMB       float64 `json:"total_mb"`
	SourceHost    string  `json:"source_host"`
	TargetVersion string  `json:"target_version"`
	Message       string  `json:"message"`
	Error         string  `json:"error,omitempty"`
	UpdatedAt     int64   `json:"updated_at"`
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"assets"`
}

var (
	updateMu  sync.Mutex
	progMu    sync.RWMutex
	curProg   = UpdateProgress{Phase: "idle"}
	relTagRe  = regexp.MustCompile(`default:\s*['"](v[0-9]+\.[0-9]+\.[0-9]+)['"]`)
	newPidSfx = regexp.MustCompile(`\.new\.[0-9]+$`)
)

func setProgress(p UpdateProgress) {
	p.UpdatedAt = time.Now().Unix()
	progMu.Lock()
	curProg = p
	progMu.Unlock()
}

func updateProgressFields(fn func(*UpdateProgress)) {
	progMu.Lock()
	fn(&curProg)
	curProg.UpdatedAt = time.Now().Unix()
	progMu.Unlock()
}

func GetUpdateProgress() UpdateProgress {
	progMu.RLock()
	defer progMu.RUnlock()
	return curProg
}

func newFastHTTPClient(headerTimeout time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   8 * time.Second,
				KeepAlive: 15 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: headerTimeout,
			IdleConnTimeout:       30 * time.Second,
		},
	}
}

// ResolveCredentials reads update credentials strictly from root-owned update.conf / env vars,
// ignoring untrusted repo overrides to eliminate privilege escalation vectors.
func ResolveCredentials(dataDir, _ignoredWebRepo, token, proxy string) (string, string, string) {
	repo := ""
	if dataDir != "" {
		if b, err := os.ReadFile(filepath.Join(dataDir, "update.conf")); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "REPO=") && repo == "" {
					repo = strings.Trim(strings.TrimPrefix(line, "REPO="), "\"'")
				}
				if strings.HasPrefix(line, "TOKEN=") && token == "" {
					token = strings.Trim(strings.TrimPrefix(line, "TOKEN="), "\"'")
				}
				if strings.HasPrefix(line, "PROXY=") && proxy == "" {
					proxy = strings.Trim(strings.TrimPrefix(line, "PROXY="), "\"'")
				}
			}
		}
	}
	if repo == "" {
		repo = os.Getenv("TRACE_GITHUB_REPO")
	}
	if repo == "" {
		repo = DefaultRepo
	}
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token == "" {
		token = os.Getenv("TRACE_GITHUB_TOKEN")
	}
	if proxy == "" {
		proxy = os.Getenv("TRACE_PROXY")
	}
	return strings.TrimSpace(repo), strings.TrimSpace(token), strings.TrimSpace(proxy)
}

func CheckLatest(repo, token, currentVersion string) (*UpdateInfo, error) {
	if repo == "" {
		repo = DefaultRepo
	}
	wantAsset := fmt.Sprintf("trace-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	curNorm := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")

	// 1. Primary: Official GitHub Releases API (short 8s header timeout so domestic servers don't hang)
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequest("GET", apiURL, nil)
	if err == nil {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "TraceUpdater/2.3.2")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		client := newFastHTTPClient(8 * time.Second)
		client.Timeout = 12 * time.Second
		if resp, doErr := client.Do(req); doErr == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var rel ghRelease
				if json.NewDecoder(resp.Body).Decode(&rel) == nil && rel.TagName != "" {
					var assetURL, sumURL string
					for _, a := range rel.Assets {
						if a.Name == wantAsset {
							assetURL = a.URL
						}
						if a.Name == "SHA256SUMS" {
							sumURL = a.URL
						}
					}
					latNorm := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
					return &UpdateInfo{
						CurrentVersion: "v" + curNorm,
						LatestVersion:  rel.TagName,
						HasUpdate:      latNorm != "" && latNorm != curNorm,
						ReleaseName:    rel.Name,
						ReleaseNotes:   rel.Body,
						PublishedAt:    rel.PublishedAt,
						AssetName:      wantAsset,
						AssetAPIURL:    assetURL,
						ChecksumAPIURL: sumURL,
					}, nil
				}
			} else if token != "" && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized) {
				return nil, fmt.Errorf("未找到可用 Release 或仓库鉴权失败 (HTTP %d)，请确认仓库 %s 已发布 Release 或 Token 有效", resp.StatusCode, repo)
			}
		}
	}

	// 2. Domestic Fallback for public repo: discover latest tag via jsDelivr mirror of release.yml (<1s in China)
	if token == "" {
		tagMirrors := []string{
			fmt.Sprintf("https://testingcf.jsdelivr.net/gh/%s@main/.github/workflows/release.yml", repo),
			fmt.Sprintf("https://fastly.jsdelivr.net/gh/%s@main/.github/workflows/release.yml", repo),
		}
		client := newFastHTTPClient(8 * time.Second)
		client.Timeout = 10 * time.Second
		for _, u := range tagMirrors {
			resp, err := client.Get(u)
			if err != nil {
				continue
			}
			b, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				if m := relTagRe.FindSubmatch(b); len(m) == 2 {
					tag := string(m[1])
					latNorm := strings.TrimPrefix(tag, "v")
					return &UpdateInfo{
						CurrentVersion: "v" + curNorm,
						LatestVersion:  tag,
						HasUpdate:      latNorm != "" && latNorm != curNorm,
						ReleaseName:    "Trace " + tag,
						AssetName:      wantAsset,
						AssetAPIURL:    fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, wantAsset),
						ChecksumAPIURL: fmt.Sprintf("https://github.com/%s/releases/download/%s/SHA256SUMS", repo, tag),
					}, nil
				}
			}
		}
	}

	return nil, fmt.Errorf("连接 GitHub 检查版本超时，可在下方填写加速代理前缀或在 SSH 执行 trace update 重试")
}

// readWithStallTimeout reads all bytes up to maxBytes, aborting immediately if the stream produces 0 bytes for stallTimeout.
func readWithStallTimeout(ctx context.Context, body io.ReadCloser, maxBytes int64, stallTimeout time.Duration, onProgress func(readBytes int64)) ([]byte, error) {
	if stallTimeout <= 0 {
		stallTimeout = 15 * time.Second
	}
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	var total int64

	type readRes struct {
		n   int
		err error
	}
	resCh := make(chan readRes, 1)
	timer := time.NewTimer(stallTimeout)
	defer timer.Stop()

	for {
		go func() {
			n, err := body.Read(chunk)
			resCh <- readRes{n: n, err: err}
		}()

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(stallTimeout)

		select {
		case <-ctx.Done():
			_ = body.Close()
			return nil, ctx.Err()
		case <-timer.C:
			_ = body.Close()
			return nil, fmt.Errorf("下载线路持续 %v 无数据响应（已自动切断防卡死）", stallTimeout)
		case r := <-resCh:
			if r.n > 0 {
				if total+int64(r.n) > maxBytes {
					_ = body.Close()
					return nil, fmt.Errorf("下载文件超出最大安全体积限制 (%d MB)", maxBytes/(1024*1024))
				}
				buf.Write(chunk[:r.n])
				total += int64(r.n)
				if onProgress != nil {
					onProgress(total)
				}
			}
			if r.err == io.EOF {
				return buf.Bytes(), nil
			}
			if r.err != nil {
				return nil, r.err
			}
		}
	}
}

func buildDownloadCandidates(repo, tag, fileName, apiAssetURL, token, proxy string) []string {
	var list []string
	seen := make(map[string]bool)
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			list = append(list, u)
		}
	}

	directGitHub := ""
	if repo != "" && tag != "" && fileName != "" {
		directGitHub = fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, tag, fileName)
	}

	// Private repo with token MUST go through apiAssetURL (with optional user proxy)
	if token != "" {
		if proxy != "" && apiAssetURL != "" {
			add(strings.TrimRight(proxy, "/") + "/" + apiAssetURL)
		}
		add(apiAssetURL)
		return list
	}

	// Public repo: user proxy -> domestic fast accelerator -> direct GitHub -> API asset URL
	if proxy != "" {
		if directGitHub != "" {
			add(strings.TrimRight(proxy, "/") + "/" + directGitHub)
		} else if apiAssetURL != "" {
			add(strings.TrimRight(proxy, "/") + "/" + apiAssetURL)
		}
	}
	if directGitHub != "" {
		add("https://ghfast.top/" + directGitHub)
		add(directGitHub)
	}
	add(apiAssetURL)
	return list
}

func downloadCandidate(rawURL, token string, maxBytes int64, headerTimeout, stallTimeout, totalTimeout time.Duration, onProgress func(readBytes, totalBytes int64)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "TraceUpdater/2.3.2")
	if strings.Contains(rawURL, "api.github.com/") {
		req.Header.Set("Accept", "application/octet-stream")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := newFastHTTPClient(headerTimeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	contentLen := resp.ContentLength
	return readWithStallTimeout(ctx, resp.Body, maxBytes, stallTimeout, func(readBytes int64) {
		if onProgress != nil {
			onProgress(readBytes, contentLen)
		}
	})
}

func verifySHA256Manifest(manifestText, assetName, actualHex string) error {
	for _, line := range strings.Split(manifestText, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 2 {
			fname := strings.TrimPrefix(fields[1], "*")
			fname = filepath.Base(fname)
			if fname == assetName {
				if strings.EqualFold(fields[0], actualHex) {
					return nil
				}
				return fmt.Errorf("SHA256 哈希校验不匹配！期望 %s，实际 %s，已中止更新防止篡改", fields[0], actualHex)
			}
		}
	}
	return fmt.Errorf("SHA256SUMS 清单中未找到 %s 的签名记录", assetName)
}

// cleanExecutablePath strips Linux /proc/self/exe artifacts like " (deleted)", ".bak", ".new.1234", ".old".
func cleanExecutablePath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.TrimSuffix(p, " (deleted)")
	for {
		prev := p
		p = strings.TrimSuffix(p, ".bak")
		p = strings.TrimSuffix(p, ".new")
		p = strings.TrimSuffix(p, ".old")
		p = newPidSfx.ReplaceAllString(p, "")
		if p == prev {
			break
		}
	}
	return p
}

// resolveInstallBinaryPath deterministically resolves the real install binary path on Linux,
// immune to /proc/self/exe turning into "/opt/trace/trace.bak (deleted)".
func resolveInstallBinaryPath() string {
	if runtime.GOOS == "linux" {
		if fi, err := os.Stat("/opt/trace/trace"); err == nil && !fi.IsDir() {
			return "/opt/trace/trace"
		}
	}
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "/opt/trace/trace"
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	cleaned := cleanExecutablePath(exe)
	if runtime.GOOS == "linux" && filepath.Dir(cleaned) == "/opt/trace" {
		return "/opt/trace/trace"
	}
	if cleaned == "" {
		return "/opt/trace/trace"
	}
	return cleaned
}

func shortHost(rawURL string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		return s[:idx]
	}
	return s
}

// StartAsyncSelfUpdate launches ApplySelfUpdate in the background with live progress polling (never blocks HTTP handlers).
func StartAsyncSelfUpdate(repo, token, proxy, currentVersion string, onSuccessRestart func()) (UpdateProgress, error) {
	if runtime.GOOS != "linux" {
		return UpdateProgress{}, errors.New("一键热更新仅在 Linux 服务器生产环境生效")
	}
	progMu.RLock()
	alreadyRunning := curProg.Running
	snapshot := curProg
	progMu.RUnlock()
	if alreadyRunning {
		return snapshot, nil
	}

	setProgress(UpdateProgress{
		Running: true,
		Phase:   "checking",
		Percent: 5,
		Message: "正在检查最新版本并获取 SHA256 官方签名清单...",
	})

	go func() {
		info, err := ApplySelfUpdate(repo, token, proxy, currentVersion)
		if err != nil {
			updateProgressFields(func(p *UpdateProgress) {
				p.Running = false
				p.Phase = "error"
				p.Error = err.Error()
				p.Message = "升级中止: " + err.Error()
			})
			return
		}
		ver := ""
		if info != nil {
			ver = info.LatestVersion
		}
		setProgress(UpdateProgress{
			Running:       false,
			Phase:         "restarting",
			Percent:       100,
			TargetVersion: ver,
			Message:       fmt.Sprintf("新版本 %s 已通过 SHA256 校验并原子替换完成，正在平滑重启面板服务...", ver),
		})
		if onSuccessRestart != nil {
			onSuccessRestart()
		}
	}()

	return GetUpdateProgress(), nil
}

// ApplySelfUpdate downloads the release tarball with multi-mirror stall failover, strictly verifies SHA256SUMS,
// self-checks the binary, and performs a single-syscall POSIX atomic rename on Linux (zero .bak.bak race!).
func ApplySelfUpdate(repo, token, proxy, currentVersion string) (*UpdateInfo, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("一键热更新仅在 Linux 服务器生产环境生效")
	}
	if !updateMu.TryLock() {
		return nil, errors.New("后台正在执行升级任务，请稍候查看进度，无需重复点击")
	}
	defer updateMu.Unlock()

	if repo == "" {
		repo = DefaultRepo
	}

	setProgress(UpdateProgress{
		Running: true,
		Phase:   "checking",
		Percent: 6,
		Message: "正在获取最新版本元信息...",
	})

	info, err := CheckLatest(repo, token, currentVersion)
	if err != nil {
		return nil, err
	}
	if info.LatestVersion == "" {
		return info, errors.New("未能解析到有效的 Release 版本号")
	}

	updateProgressFields(func(p *UpdateProgress) {
		p.TargetVersion = info.LatestVersion
		p.Percent = 12
		p.Message = fmt.Sprintf("正在下载 %s 官方 SHA256SUMS 签名校验文件...", info.LatestVersion)
	})

	// 1. Download SHA256SUMS with multi-source failover
	sumCandidates := buildDownloadCandidates(repo, info.LatestVersion, "SHA256SUMS", info.ChecksumAPIURL, token, proxy)
	if len(sumCandidates) == 0 {
		return info, errors.New("安全拦截：该 Release 缺少 SHA256SUMS 完整性签名文件，已拒绝自动替换")
	}
	var sumBytes []byte
	var sumErr error
	for _, u := range sumCandidates {
		b, dErr := downloadCandidate(u, token, 256*1024, 10*time.Second, 10*time.Second, 20*time.Second, nil)
		if dErr == nil && len(b) >= 32 && strings.Contains(string(b), info.AssetName) {
			sumBytes = b
			sumErr = nil
			break
		}
		if dErr != nil {
			sumErr = fmt.Errorf("%s: %w", shortHost(u), dErr)
		} else {
			sumErr = fmt.Errorf("%s: 签名文件格式无效", shortHost(u))
		}
	}
	if len(sumBytes) == 0 {
		return info, fmt.Errorf("下载 SHA256SUMS 校验文件失败: %v", sumErr)
	}

	// 2. Download release tarball with stall watchdog & automatic mirror failover + cryptographic SHA256 verification
	pkgCandidates := buildDownloadCandidates(repo, info.LatestVersion, info.AssetName, info.AssetAPIURL, token, proxy)
	if len(pkgCandidates) == 0 {
		return info, fmt.Errorf("最新版本 %s 中未找到适配当前架构的发行包 (%s)", info.LatestVersion, info.AssetName)
	}

	var pkgBytes []byte
	var pkgErrs []string
	for idx, u := range pkgCandidates {
		host := shortHost(u)
		updateProgressFields(func(p *UpdateProgress) {
			p.Phase = "downloading"
			p.SourceHost = host
			p.DownloadedMB = 0
			p.TotalMB = 0
			p.Percent = 15
			p.Message = fmt.Sprintf("正在通过线路 %d/%d (%s) 高速下载 %s ...", idx+1, len(pkgCandidates), host, info.AssetName)
		})

		b, dErr := downloadCandidate(u, token, 128<<20, 12*time.Second, 15*time.Second, 75*time.Second, func(readBytes, totalBytes int64) {
			dlMB := float64(readBytes) / (1024 * 1024)
			totMB := float64(totalBytes) / (1024 * 1024)
			pct := 15
			if totalBytes > 0 {
				pct = 15 + int(float64(readBytes)*70.0/float64(totalBytes))
				if pct > 85 {
					pct = 85
				}
			} else {
				pct = 15 + int(dlMB*5)
				if pct > 80 {
					pct = 80
				}
			}
			updateProgressFields(func(p *UpdateProgress) {
				p.Phase = "downloading"
				p.SourceHost = host
				p.DownloadedMB = dlMB
				p.TotalMB = totMB
				p.Percent = pct
				if totalBytes > 0 {
					p.Message = fmt.Sprintf("正在下载 %s (%.1f / %.1f MB · %s)", info.AssetName, dlMB, totMB, host)
				} else {
					p.Message = fmt.Sprintf("正在下载 %s (已接收 %.1f MB · %s)", info.AssetName, dlMB, host)
				}
			})
		})
		if dErr != nil {
			pkgErrs = append(pkgErrs, fmt.Sprintf("%s(%v)", host, dErr))
			continue
		}

		// Cryptographic SHA256 verification before trusting any mirror payload!
		digest := sha256.Sum256(b)
		actualHex := hex.EncodeToString(digest[:])
		if vErr := verifySHA256Manifest(string(sumBytes), info.AssetName, actualHex); vErr != nil {
			pkgErrs = append(pkgErrs, fmt.Sprintf("%s(%v)", host, vErr))
			continue
		}
		pkgBytes = b
		break
	}
	if len(pkgBytes) == 0 {
		return info, fmt.Errorf("所有下载线路均失败或超时，请稍后重试或配置代理前缀: %s", strings.Join(pkgErrs, "; "))
	}

	// 3. Unpack & Self-Test new binary
	updateProgressFields(func(p *UpdateProgress) {
		p.Phase = "verifying"
		p.Percent = 90
		p.Message = "SHA256 校验通过，正在解压并执行新程序完整性自检..."
	})

	tmpDir, err := os.MkdirTemp("", "trace-update-*")
	if err != nil {
		return info, err
	}
	defer os.RemoveAll(tmpDir)

	newBinPath := filepath.Join(tmpDir, "trace")
	if err := extractTraceBinaryFromTarGz(bytes.NewReader(pkgBytes), newBinPath); err != nil {
		return info, fmt.Errorf("解压更新包失败: %w", err)
	}
	if err := os.Chmod(newBinPath, 0755); err != nil {
		return info, err
	}
	if out, err := exec.Command(newBinPath, "version").CombinedOutput(); err != nil {
		return info, fmt.Errorf("新版本二进制自检失败: %v (%s)", err, string(out))
	}

	// 4. Single-syscall POSIX atomic replace (NEVER rename running binary to .bak on Linux!)
	updateProgressFields(func(p *UpdateProgress) {
		p.Phase = "replacing"
		p.Percent = 96
		p.Message = "自检通过，正在原子替换核心程序..."
	})

	targetPath := resolveInstallBinaryPath()
	stagedNext := fmt.Sprintf("%s.new.%d", targetPath, os.Getpid())

	if err := copyFileSync(newBinPath, stagedNext, 0755); err != nil {
		_ = os.Remove(stagedNext)
		return info, fmt.Errorf("写入暂存更新文件失败: %w", err)
	}
	if err := os.Rename(stagedNext, targetPath); err != nil {
		_ = os.Remove(stagedNext)
		return info, fmt.Errorf("原子替换程序失败: %w", err)
	}
	// Clean up any legacy leftover .bak file from older versions
	_ = os.Remove(targetPath + ".bak")

	updateProgressFields(func(p *UpdateProgress) {
		p.Phase = "done"
		p.Percent = 100
		p.Running = false
		p.Message = fmt.Sprintf("新版本 %s 替换完成", info.LatestVersion)
	})
	return info, nil
}

func extractTraceBinaryFromTarGz(r io.Reader, destPath string) error {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "trace" {
			f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if err != nil {
				return err
			}
			_, cpErr := io.Copy(f, tr)
			syncErr := f.Sync()
			closeErr := f.Close()
			if cpErr != nil {
				return cpErr
			}
			if syncErr != nil {
				return syncErr
			}
			return closeErr
		}
	}
	return errors.New("压缩包中未包含 trace 可执行文件")
}

func copyFileSync(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
