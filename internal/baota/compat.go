package baota

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"trace-panel/internal/enricher"
	"trace-panel/internal/model"
)

const (
	BaotaPanelDir           = "/www/server/panel"
	BaotaVhostNginxDir      = "/www/server/panel/vhost/nginx"
	BaotaLogsDir            = "/www/wwwlogs"
	TraceCDNRealIPConf      = "/www/server/panel/vhost/nginx/00_trace_cdn_realip.conf"
	TraceEmergencyLimitConf = "/www/server/panel/vhost/nginx/00_trace_emergency_limit.conf"
)

// DetectEnv inspects Baota Panel installation, panel port, SSH port, CDN real_ip, and emergency limit shield state.
func DetectEnv(compatEnabled bool, directCDNHits int64) model.BaotaEnvStatus {
	st := model.BaotaEnvStatus{
		CompatEnabled:          compatEnabled,
		PanelDir:               BaotaPanelDir,
		PanelPort:              8888,
		SSHPort:                detectSSHPort(),
		VhostDir:               BaotaVhostNginxDir,
		LogsDir:                BaotaLogsDir,
		CDNRealIPConfPath:      TraceCDNRealIPConf,
		EmergencyLimitConfPath: TraceEmergencyLimitConf,
		DirectCDNHits:          directCDNHits,
	}
	if info, err := os.Stat(BaotaPanelDir); err == nil && info.IsDir() {
		st.Detected = true
	} else if _, err2 := os.Stat("/etc/init.d/bt"); err2 == nil {
		st.Detected = true
	}

	if b, err := os.ReadFile("/www/server/panel/data/port.pl"); err == nil {
		if p, convErr := strconv.Atoi(strings.TrimSpace(string(b))); convErr == nil && p > 0 {
			st.PanelPort = p
		}
	}
	if _, err := os.Stat(TraceCDNRealIPConf); err == nil {
		st.CDNRealIPActive = true
	}
	if _, err := os.Stat(TraceEmergencyLimitConf); err == nil {
		st.EmergencyLimitActive = true
	}
	return st
}

func detectSSHPort() int {
	if runtime.GOOS != "linux" {
		return 22
	}
	b, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return 22
	}
	re := regexp.MustCompile(`(?m)^\s*Port\s+(\d+)`)
	if m := re.FindStringSubmatch(string(b)); len(m) == 2 {
		if p, err := strconv.Atoi(m[1]); err == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 22
}

// BuildCDNRealIPSnippet generates the standalone Nginx real_ip configuration file content.
func BuildCDNRealIPSnippet(customCIDRs []string) string {
	var sb strings.Builder
	sb.WriteString("# Managed by Trace Website Monitor Panel (Baota CDN Real-IP Helper)\n")
	sb.WriteString("# Safe standalone include; can be removed in 1 click from Trace Settings.\n\n")
	for _, cidr := range enricher.BuiltinTrustedCDNCIDRs {
		sb.WriteString(fmt.Sprintf("set_real_ip_from %s;\n", cidr))
	}
	for _, cidr := range customCIDRs {
		cidr = strings.TrimSpace(cidr)
		if cidr != "" {
			sb.WriteString(fmt.Sprintf("set_real_ip_from %s;\n", cidr))
		}
	}
	sb.WriteString("\nreal_ip_header X-Forwarded-For;\n")
	sb.WriteString("real_ip_recursive on;\n")
	return sb.String()
}

// ApplyBaotaCDNRealIP writes or removes 00_trace_cdn_realip.conf with strict `nginx -t` rollback protection.
func ApplyBaotaCDNRealIP(enable bool, customCIDRs []string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("当前非 Linux 环境，仅供预览配置片段")
	}
	if _, err := os.Stat(BaotaVhostNginxDir); err != nil {
		return fmt.Errorf("未检测到宝塔 Nginx vhost 目录 (%s)", BaotaVhostNginxDir)
	}

	nginxBin := findNginxBinary()
	if nginxBin == "" {
		return fmt.Errorf("未找到 Nginx 可执行文件，无法执行安全语法校验")
	}

	if !enable {
		_ = os.Remove(TraceCDNRealIPConf)
		if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
			return fmt.Errorf("移除后 nginx -t 校验异常: %s", string(out))
		}
		_ = exec.Command(nginxBin, "-s", "reload").Run()
		return nil
	}

	content := BuildCDNRealIPSnippet(customCIDRs)
	if err := os.WriteFile(TraceCDNRealIPConf, []byte(content), 0644); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}

	// Mandatory safety validation before reload!
	if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
		// Rollback immediately so Nginx is never left with invalid config!
		_ = os.Remove(TraceCDNRealIPConf)
		return fmt.Errorf("nginx -t 语法校验未通过（可能未编译 http_realip_module），已自动无痕回滚: %s", string(out))
	}

	if out, err := exec.Command(nginxBin, "-s", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("Nginx 平滑重载失败: %s", string(out))
	}
	return nil
}

// BuildEmergencyLimitSnippet generates a standalone http-level Nginx per-IP connection shield against Slowloris & floods.
func BuildEmergencyLimitSnippet(perIPConn int) string {
	if perIPConn < 16 {
		perIPConn = 64
	}
	return fmt.Sprintf(`# Managed by Trace Security Panel (Standalone Baota Per-IP Connection Shield)
# Zero-intrusion include; never touches existing site .conf files.
limit_conn_zone $binary_remote_addr zone=trace_perip_conn:10m;
limit_conn trace_perip_conn %d;
limit_conn_status 429;
client_body_timeout 12s;
client_header_timeout 12s;
`, perIPConn)
}

// ApplyBaotaEmergencyLimit writes or removes 00_trace_emergency_limit.conf with mandatory nginx -t rollback safety.
func ApplyBaotaEmergencyLimit(enable bool, perIPConn int) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("当前非 Linux 环境，仅供预览护盾配置片段")
	}
	if _, err := os.Stat(BaotaVhostNginxDir); err != nil {
		return fmt.Errorf("未检测到宝塔 Nginx vhost 目录 (%s)", BaotaVhostNginxDir)
	}
	nginxBin := findNginxBinary()
	if nginxBin == "" {
		return fmt.Errorf("未找到 Nginx 可执行文件，无法执行语法预检")
	}

	if !enable {
		_ = os.Remove(TraceEmergencyLimitConf)
		if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
			return fmt.Errorf("移除后 nginx -t 异常: %s", string(out))
		}
		_ = exec.Command(nginxBin, "-s", "reload").Run()
		return nil
	}

	content := BuildEmergencyLimitSnippet(perIPConn)
	if err := os.WriteFile(TraceEmergencyLimitConf, []byte(content), 0644); err != nil {
		return fmt.Errorf("写入并发护盾配置失败: %w", err)
	}
	if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
		_ = os.Remove(TraceEmergencyLimitConf)
		return fmt.Errorf("nginx -t 语法预检未通过，已自动无痕回滚删除: %s", string(out))
	}
	if out, err := exec.Command(nginxBin, "-s", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("Nginx 平滑重载失败: %s", string(out))
	}
	return nil
}

func findNginxBinary() string {
	for _, c := range []string{
		"/www/server/nginx/sbin/nginx",
		"nginx",
		"/usr/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/openresty/nginx/sbin/nginx",
	} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
