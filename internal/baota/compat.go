package baota

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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
	BaotaVhostApacheDir     = "/www/server/panel/vhost/apache"
	BaotaLogsDir            = "/www/wwwlogs"
	TraceCDNRealIPFile      = "00_trace_cdn_realip.conf"
	TraceEmergencyLimitFile = "00_trace_emergency_limit.conf"
	TracePanelProxyFile     = "00_trace_panel_proxy.conf"

	// Legacy exported path constants retained for compatibility
	TraceCDNRealIPConf      = "/www/server/panel/vhost/nginx/00_trace_cdn_realip.conf"
	TraceEmergencyLimitConf = "/www/server/panel/vhost/nginx/00_trace_emergency_limit.conf"
)

// DetectEnv inspects both Baota Panel AND non-Baota native Linux Nginx / Apache environments.
func DetectEnv(compatEnabled bool, directCDNHits int64) model.BaotaEnvStatus {
	nginxBin := findNginxBinary()
	apacheBin := findApacheBinary()
	nginxDir := detectNginxConfDir()
	apacheDir := detectApacheConfDir()
	apacheVhostDir := detectApacheVhostDir()

	nginxOK := nginxBin != "" || nginxDir != ""
	apacheOK := apacheBin != "" || apacheDir != ""

	webSrv := "none"
	if nginxOK && apacheOK {
		webSrv = "both"
	} else if nginxOK {
		webSrv = "nginx"
	} else if apacheOK {
		webSrv = "apache"
	}

	primaryVhost := nginxDir
	if primaryVhost == "" {
		primaryVhost = apacheVhostDir
	}
	if primaryVhost == "" {
		primaryVhost = BaotaVhostNginxDir
	}

	cdnPath := filepath.Join(primaryVhost, TraceCDNRealIPFile)
	limPath := filepath.Join(primaryVhost, TraceEmergencyLimitFile)
	proxyDir := nginxDir
	if proxyDir == "" {
		proxyDir = apacheVhostDir
	}
	proxyPath := ""
	if proxyDir != "" {
		proxyPath = filepath.Join(proxyDir, TracePanelProxyFile)
	}

	st := model.BaotaEnvStatus{
		CompatEnabled:          compatEnabled,
		PanelDir:               BaotaPanelDir,
		PanelPort:              8888,
		SSHPort:                detectSSHPort(),
		VhostDir:               primaryVhost,
		LogsDir:                detectLogsDir(),
		CDNRealIPConfPath:      cdnPath,
		EmergencyLimitConfPath: limPath,
		DirectCDNHits:          directCDNHits,
		WebServer:              webSrv,
		NginxDetected:          nginxOK,
		ApacheDetected:         apacheOK,
		NginxConfDir:           nginxDir,
		ApacheConfDir:          apacheDir,
		PanelProxyConfPath:     proxyPath,
	}

	if info, err := os.Stat(BaotaPanelDir); err == nil && info.IsDir() {
		st.Detected = true
	} else if _, err2 := os.Stat("/etc/init.d/bt"); err2 == nil {
		st.Detected = true
	}
	if st.Detected {
		if b, err := os.ReadFile("/www/server/panel/data/port.pl"); err == nil {
			if p, convErr := strconv.Atoi(strings.TrimSpace(string(b))); convErr == nil && p > 0 {
				st.PanelPort = p
			}
		}
	}

	if fileExists(nginxDir, TraceCDNRealIPFile) || fileExists(apacheDir, TraceCDNRealIPFile) {
		st.CDNRealIPActive = true
	}
	if fileExists(nginxDir, TraceEmergencyLimitFile) || fileExists(apacheDir, TraceEmergencyLimitFile) {
		st.EmergencyLimitActive = true
	}
	if fileExists(nginxDir, TracePanelProxyFile) || fileExists(apacheVhostDir, TracePanelProxyFile) {
		st.PanelProxyActive = true
	}
	return st
}

func fileExists(dir, name string) bool {
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func detectLogsDir() string {
	for _, d := range []string{BaotaLogsDir, "/var/log/nginx", "/var/log/apache2", "/var/log/httpd"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return BaotaLogsDir
}

func detectNginxConfDir() string {
	for _, d := range []string{
		BaotaVhostNginxDir,
		"/etc/nginx/conf.d",
		"/usr/local/nginx/conf/vhost",
		"/usr/local/openresty/nginx/conf/conf.d",
		"/opt/1panel/apps/openresty/openresty/conf/conf.d",
	} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return ""
}

func detectApacheConfDir() string {
	for _, d := range []string{
		BaotaVhostApacheDir,
		"/etc/apache2/conf-enabled",
		"/etc/httpd/conf.d",
		"/usr/local/apache/conf/vhost",
		"/www/server/apache/conf/vhost",
	} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return ""
}

func detectApacheVhostDir() string {
	for _, d := range []string{
		BaotaVhostApacheDir,
		"/etc/apache2/sites-enabled",
		"/etc/httpd/conf.d",
		"/usr/local/apache/conf/vhost",
		"/www/server/apache/conf/vhost",
	} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return ""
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

// ==================== CDN Real-IP (Nginx + Apache, Baota + Native Linux) ====================

func BuildCDNRealIPSnippet(customCIDRs []string) string {
	var sb strings.Builder
	sb.WriteString("# Managed by Trace Panel (Nginx CDN Real-IP Helper)\n")
	sb.WriteString("# Standalone include; safe to remove anytime.\n\n")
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

func BuildApacheCDNRealIPSnippet(customCIDRs []string) string {
	var sb strings.Builder
	sb.WriteString("# Managed by Trace Panel (Apache mod_remoteip CDN Real-IP Helper)\n")
	sb.WriteString("<IfModule mod_remoteip.c>\n")
	sb.WriteString("    RemoteIPHeader X-Forwarded-For\n")
	for _, cidr := range enricher.BuiltinTrustedCDNCIDRs {
		sb.WriteString(fmt.Sprintf("    RemoteIPTrustedProxy %s\n", cidr))
	}
	for _, cidr := range customCIDRs {
		cidr = strings.TrimSpace(cidr)
		if cidr != "" {
			sb.WriteString(fmt.Sprintf("    RemoteIPTrustedProxy %s\n", cidr))
		}
	}
	sb.WriteString("</IfModule>\n")
	return sb.String()
}

// ApplyBaotaCDNRealIP writes or removes standalone CDN real_ip files for Nginx and/or Apache (Baota & non-Baota).
func ApplyBaotaCDNRealIP(enable bool, customCIDRs []string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("当前非 Linux 环境，仅供预览配置片段")
	}
	applied := 0
	var errs []string

	if nginxDir := detectNginxConfDir(); nginxDir != "" {
		if nginxBin := findNginxBinary(); nginxBin != "" {
			applied++
			confPath := filepath.Join(nginxDir, TraceCDNRealIPFile)
			if err := applyNginxStandalone(nginxBin, confPath, enable, BuildCDNRealIPSnippet(customCIDRs)); err != nil {
				errs = append(errs, "Nginx: "+err.Error())
			}
		}
	}
	if apacheDir := detectApacheConfDir(); apacheDir != "" {
		if apacheBin := findApacheBinary(); apacheBin != "" {
			applied++
			confPath := filepath.Join(apacheDir, TraceCDNRealIPFile)
			if err := applyApacheStandalone(apacheBin, confPath, enable, BuildApacheCDNRealIPSnippet(customCIDRs)); err != nil {
				errs = append(errs, "Apache: "+err.Error())
			}
		}
	}

	if applied == 0 {
		return fmt.Errorf("未检测到可用的 Nginx 或 Apache 配置目录，请复制下方片段手动添加")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// ==================== Emergency Connection & Slowloris Shield (Nginx + Apache) ====================

func BuildEmergencyLimitSnippet(perIPConn int) string {
	if perIPConn < 16 {
		perIPConn = 40
	}
	return fmt.Sprintf(`# Managed by Trace Panel (Nginx Per-IP Connection Shield)
limit_conn_zone $binary_remote_addr zone=trace_perip_conn:10m;
limit_conn trace_perip_conn %d;
limit_conn_status 429;
client_body_timeout 12s;
client_header_timeout 12s;
`, perIPConn)
}

func BuildApacheEmergencyLimitSnippet() string {
	return `# Managed by Trace Panel (Apache Slowloris & Timeout Shield)
<IfModule mod_reqtimeout.c>
    RequestReadTimeout header=12-20,MinRate=500 body=12,MinRate=500
</IfModule>
Timeout 30
`
}

func ApplyBaotaEmergencyLimit(enable bool, perIPConn int) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("当前非 Linux 环境，仅供预览配置片段")
	}
	applied := 0
	var errs []string

	if nginxDir := detectNginxConfDir(); nginxDir != "" {
		if nginxBin := findNginxBinary(); nginxBin != "" {
			applied++
			confPath := filepath.Join(nginxDir, TraceEmergencyLimitFile)
			if err := applyNginxStandalone(nginxBin, confPath, enable, BuildEmergencyLimitSnippet(perIPConn)); err != nil {
				errs = append(errs, "Nginx: "+err.Error())
			}
		}
	}
	if apacheDir := detectApacheConfDir(); apacheDir != "" {
		if apacheBin := findApacheBinary(); apacheBin != "" {
			applied++
			confPath := filepath.Join(apacheDir, TraceEmergencyLimitFile)
			if err := applyApacheStandalone(apacheBin, confPath, enable, BuildApacheEmergencyLimitSnippet()); err != nil {
				errs = append(errs, "Apache: "+err.Error())
			}
		}
	}

	if applied == 0 {
		return fmt.Errorf("未检测到可用的 Nginx 或 Apache 配置目录")
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// ==================== Panel Domain Reverse Proxy (Nginx + Apache, Baota + Native Linux) ====================

func resolveDomainCert(domain, sslCert, sslKey string) (string, string) {
	sslCert = strings.TrimSpace(sslCert)
	sslKey = strings.TrimSpace(sslKey)
	if sslCert != "" && sslKey != "" {
		return sslCert, sslKey
	}
	candidates := [][2]string{
		{filepath.Join("/www/server/panel/vhost/cert", domain, "fullchain.pem"), filepath.Join("/www/server/panel/vhost/cert", domain, "privkey.pem")},
		{filepath.Join("/etc/letsencrypt/live", domain, "fullchain.pem"), filepath.Join("/etc/letsencrypt/live", domain, "privkey.pem")},
	}
	for _, pair := range candidates {
		if _, err1 := os.Stat(pair[0]); err1 == nil {
			if _, err2 := os.Stat(pair[1]); err2 == nil {
				return pair[0], pair[1]
			}
		}
	}
	return "", ""
}

func BuildNginxPanelProxySnippet(domain string, panelPort int, panelHTTPS bool, sslCert, sslKey string) string {
	if domain == "" {
		domain = "panel.example.com"
	}
	if panelPort <= 0 {
		panelPort = 9098
	}
	scheme := "http"
	if panelHTTPS {
		scheme = "https"
	}
	cert, key := resolveDomainCert(domain, sslCert, sslKey)
	if cert != "" && key != "" {
		return fmt.Sprintf(`# Managed by Trace Panel (Nginx HTTPS Domain Reverse Proxy)
server {
    listen 80;
    server_name %s;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name %s;
    ssl_certificate %s;
    ssl_certificate_key %s;
    ssl_protocols TLSv1.2 TLSv1.3;

    location / {
        proxy_pass %s://127.0.0.1:%d;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}
`, domain, domain, cert, key, scheme, panelPort)
	}
	return fmt.Sprintf(`# Managed by Trace Panel (Nginx HTTP Domain Reverse Proxy)
server {
    listen 80;
    server_name %s;

    location / {
        proxy_pass %s://127.0.0.1:%d;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}
`, domain, scheme, panelPort)
}

func BuildApachePanelProxySnippet(domain string, panelPort int, panelHTTPS bool, sslCert, sslKey string) string {
	if domain == "" {
		domain = "panel.example.com"
	}
	if panelPort <= 0 {
		panelPort = 9098
	}
	scheme := "http"
	if panelHTTPS {
		scheme = "https"
	}
	cert, key := resolveDomainCert(domain, sslCert, sslKey)
	if cert != "" && key != "" {
		return fmt.Sprintf(`# Managed by Trace Panel (Apache HTTPS Domain Reverse Proxy)
<VirtualHost *:80>
    ServerName %s
    Redirect permanent / https://%s/
</VirtualHost>

<VirtualHost *:443>
    ServerName %s
    SSLEngine on
    SSLCertificateFile %s
    SSLCertificateKeyFile %s
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"
    RequestHeader set X-Real-IP "%%{REMOTE_ADDR}s"
    ProxyPass / %s://127.0.0.1:%d/
    ProxyPassReverse / %s://127.0.0.1:%d/
</VirtualHost>
`, domain, domain, domain, cert, key, scheme, panelPort, scheme, panelPort)
	}
	return fmt.Sprintf(`# Managed by Trace Panel (Apache HTTP Domain Reverse Proxy)
<VirtualHost *:80>
    ServerName %s
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "http"
    RequestHeader set X-Real-IP "%%{REMOTE_ADDR}s"
    ProxyPass / %s://127.0.0.1:%d/
    ProxyPassReverse / %s://127.0.0.1:%d/
</VirtualHost>
`, domain, scheme, panelPort, scheme, panelPort)
}

// ApplyPanelDomainProxy writes or removes 00_trace_panel_proxy.conf on Nginx or Apache with mandatory syntax rollback.
func ApplyPanelDomainProxy(enable bool, domain string, panelPort int, panelHTTPS bool, sslCert, sslKey string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("当前非 Linux 环境，仅供预览配置片段")
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if enable {
		if domain == "" || strings.ContainsAny(domain, " /;\"'\r\n") {
			return fmt.Errorf("请输入合法的面板访问域名（如 panel.example.com）")
		}
	}

	nginxDir := detectNginxConfDir()
	nginxBin := findNginxBinary()
	if nginxDir != "" && nginxBin != "" {
		confPath := filepath.Join(nginxDir, TracePanelProxyFile)
		return applyNginxStandalone(nginxBin, confPath, enable, BuildNginxPanelProxySnippet(domain, panelPort, panelHTTPS, sslCert, sslKey))
	}

	apacheDir := detectApacheVhostDir()
	apacheBin := findApacheBinary()
	if apacheDir != "" && apacheBin != "" {
		confPath := filepath.Join(apacheDir, TracePanelProxyFile)
		return applyApacheStandalone(apacheBin, confPath, enable, BuildApachePanelProxySnippet(domain, panelPort, panelHTTPS, sslCert, sslKey))
	}

	return fmt.Errorf("未检测到可用的 Nginx 或 Apache 服务，请手动配置反向代理")
}

// CleanupPanelDomainProxyFiles removes any generated panel proxy conf files (used by `trace domain-off` and uninstall).
func CleanupPanelDomainProxyFiles() {
	if d := detectNginxConfDir(); d != "" {
		p := filepath.Join(d, TracePanelProxyFile)
		if _, err := os.Stat(p); err == nil {
			_ = os.Remove(p)
			if bin := findNginxBinary(); bin != "" {
				_ = exec.Command(bin, "-s", "reload").Run()
			}
		}
	}
	if d := detectApacheVhostDir(); d != "" {
		p := filepath.Join(d, TracePanelProxyFile)
		if _, err := os.Stat(p); err == nil {
			_ = os.Remove(p)
			if bin := findApacheBinary(); bin != "" {
				_ = reloadApache(bin)
			}
		}
	}
}

func applyNginxStandalone(nginxBin, confPath string, enable bool, content string) error {
	if !enable {
		_ = os.Remove(confPath)
		if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
			return fmt.Errorf("移除后 nginx -t 异常: %s", string(out))
		}
		_ = exec.Command(nginxBin, "-s", "reload").Run()
		return nil
	}
	if err := os.WriteFile(confPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	if out, err := exec.Command(nginxBin, "-t").CombinedOutput(); err != nil {
		_ = os.Remove(confPath)
		return fmt.Errorf("nginx -t 语法校验未通过，已自动回滚删除: %s", string(out))
	}
	if out, err := exec.Command(nginxBin, "-s", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("Nginx 重载失败: %s", string(out))
	}
	return nil
}

func applyApacheStandalone(apacheBin, confPath string, enable bool, content string) error {
	if !enable {
		_ = os.Remove(confPath)
		if out, err := exec.Command(apacheBin, "-t").CombinedOutput(); err != nil {
			return fmt.Errorf("移除后 Apache 语法校验异常: %s", string(out))
		}
		_ = reloadApache(apacheBin)
		return nil
	}
	if err := os.WriteFile(confPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	if out, err := exec.Command(apacheBin, "-t").CombinedOutput(); err != nil {
		_ = os.Remove(confPath)
		return fmt.Errorf("Apache 语法校验未通过，已自动回滚删除: %s", string(out))
	}
	if err := reloadApache(apacheBin); err != nil {
		return fmt.Errorf("Apache 平滑重载失败: %w", err)
	}
	return nil
}

func reloadApache(apacheBin string) error {
	base := filepath.Base(apacheBin)
	if strings.Contains(base, "ctl") {
		return exec.Command(apacheBin, "graceful").Run()
	}
	return exec.Command(apacheBin, "-k", "graceful").Run()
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

func findApacheBinary() string {
	for _, c := range []string{
		"/www/server/apache/bin/apachectl",
		"/www/server/apache/bin/httpd",
		"apache2ctl",
		"apachectl",
		"httpd",
		"/usr/sbin/apache2ctl",
		"/usr/sbin/httpd",
	} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
