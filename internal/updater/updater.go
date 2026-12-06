package updater

import (
	"archive/tar"
	"compress/gzip"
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

// ResolveCredentials merges explicit params, saved settings, update.conf (written by install.sh), and env vars.
func ResolveCredentials(dataDir, repo, token, proxy string) (string, string, string) {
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
	var assetURL string
	for _, a := range rel.Assets {
		if a.Name == wantAsset {
			assetURL = a.URL
			break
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
	}, nil
}

// ApplySelfUpdate downloads the private release tarball, verifies the binary, and atomically replaces the executable.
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

	downloadURL := info.AssetAPIURL
	if proxy != "" {
		downloadURL = strings.TrimRight(proxy, "/") + "/" + downloadURL
	}

	req, err := http.NewRequest("GET", downloadURL, nil)
	if err != nil {
		return info, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 180 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return info, fmt.Errorf("下载更新包失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info, fmt.Errorf("下载私有资产失败: HTTP %d", resp.StatusCode)
	}

	tmpDir, err := os.MkdirTemp("", "trace-update-*")
	if err != nil {
		return info, err
	}
	defer os.RemoveAll(tmpDir)

	newBinPath := filepath.Join(tmpDir, "trace")
	if err := extractTraceBinaryFromTarGz(resp.Body, newBinPath); err != nil {
		return info, fmt.Errorf("解压更新包失败: %w", err)
	}
	if err := os.Chmod(newBinPath, 0755); err != nil {
		return info, err
	}

	// Integrity check: verify new binary actually runs `version` before touching production executable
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

	// Copy to same filesystem as targetPath for atomic os.Rename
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
