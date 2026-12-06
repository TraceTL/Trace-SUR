package updater

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, err := http.NewRequest("GET", apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 GitHub API 失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("未找到可用 Release 或仓库鉴权失败 (HTTP %d)，请确认仓库 %s 已发布 Release（若是私有仓库请填写只读 GitHub Token）", resp.StatusCode, repo)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API 返回异常状态: HTTP %d", resp.StatusCode)
	}

	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}

	wantAsset := fmt.Sprintf("trace-%s-%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	var assetURL, sumURL string
	for _, a := range rel.Assets {
		if a.Name == wantAsset {
			assetURL = a.URL
		}
		if a.Name == "SHA256SUMS" {
			sumURL = a.URL
		}
	}

	curNorm := strings.TrimPrefix(strings.TrimSpace(currentVersion), "v")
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

func downloadAssetBytes(rawURL, token, proxy string, timeout time.Duration) ([]byte, error) {
	u := rawURL
	if proxy != "" {
		u = strings.TrimRight(proxy, "/") + "/" + u
	}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 128<<20))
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

// ApplySelfUpdate downloads the release tarball, strictly verifies SHA256SUMS, checks the binary, and atomically replaces the executable.
func ApplySelfUpdate(repo, token, proxy, currentVersion string) (*UpdateInfo, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("一键热更新仅在 Linux 服务器生产环境生效")
	}
	info, err := CheckLatest(repo, token, currentVersion)
	if err != nil {
		return nil, err
	}
	if info.AssetAPIURL == "" {
		return info, fmt.Errorf("最新版本 %s 中未找到适配当前架构的发行包 (%s)", info.LatestVersion, info.AssetName)
	}
	if info.ChecksumAPIURL == "" {
		return info, errors.New("安全拦截：该 Release 缺少 SHA256SUMS 完整性签名文件，已拒绝自动替换")
	}

	sumBytes, err := downloadAssetBytes(info.ChecksumAPIURL, token, proxy, 30*time.Second)
	if err != nil {
		return info, fmt.Errorf("下载 SHA256SUMS 校验文件失败: %w", err)
	}

	pkgBytes, err := downloadAssetBytes(info.AssetAPIURL, token, proxy, 180*time.Second)
	if err != nil {
		return info, fmt.Errorf("下载更新包失败: %w", err)
	}

	digest := sha256.Sum256(pkgBytes)
	actualHex := hex.EncodeToString(digest[:])
	if err := verifySHA256Manifest(string(sumBytes), info.AssetName, actualHex); err != nil {
		return info, err
	}

	tmpDir, err := os.MkdirTemp("", "trace-update-*")
	if err != nil {
		return info, err
	}
	defer os.RemoveAll(tmpDir)

	pkgPath := filepath.Join(tmpDir, info.AssetName)
	if err := os.WriteFile(pkgPath, pkgBytes, 0600); err != nil {
		return info, err
	}
	pkgFile, err := os.Open(pkgPath)
	if err != nil {
		return info, err
	}
	newBinPath := filepath.Join(tmpDir, "trace")
	extErr := extractTraceBinaryFromTarGz(pkgFile, newBinPath)
	_ = pkgFile.Close()
	if extErr != nil {
		return info, fmt.Errorf("解压更新包失败: %w", extErr)
	}
	if err := os.Chmod(newBinPath, 0755); err != nil {
		return info, err
	}

	if out, err := exec.Command(newBinPath, "version").CombinedOutput(); err != nil {
		return info, fmt.Errorf("新版本二进制自检失败: %v (%s)", err, string(out))
	}

	targetPath, err := os.Executable()
	if err != nil {
		targetPath = "/opt/trace/trace"
	}
	if resolved, err := filepath.EvalSymlinks(targetPath); err == nil {
		targetPath = resolved
	}

	stagedNext := targetPath + ".new"
	backupOld := targetPath + ".bak"

	if err := copyFile(newBinPath, stagedNext, 0755); err != nil {
		return info, fmt.Errorf("写入临时目标文件失败: %w", err)
	}
	_ = os.Remove(backupOld)
	if err := os.Rename(targetPath, backupOld); err != nil {
		_ = os.Remove(stagedNext)
		return info, fmt.Errorf("备份旧程序失败: %w", err)
	}
	if err := os.Rename(stagedNext, targetPath); err != nil {
		_ = os.Rename(backupOld, targetPath)
		return info, fmt.Errorf("原子替换失败，已自动回滚: %w", err)
	}
	_ = os.Remove(backupOld)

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
			_ = f.Close()
			return cpErr
		}
	}
	return errors.New("压缩包中未包含 trace 可执行文件")
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}
