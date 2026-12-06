package snippet

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

type NginxEnvInfo struct {
	Detected       bool   `json:"detected"`
	BinaryPath     string `json:"binary_path"`
	Version        string `json:"version"`
	HasLuaModule   bool   `json:"has_lua_module"`
	HasJSONEscape  bool   `json:"has_json_escape"`
	ApacheDetected bool   `json:"apache_detected"`
	ApacheVersion  string `json:"apache_version"`
	RecommendedTab string `json:"recommended_tab"` // "json_native" | "openresty_lua" | "apache_json"
}

type GeneratedSnippets struct {
	Env              NginxEnvInfo `json:"env"`
	NativeJSONHttp   string       `json:"native_json_http"`
	NativeJSONServer string       `json:"native_json_server"`
	OpenRestyHttp    string       `json:"openresty_http"`
	OpenRestyServer  string       `json:"openresty_server"`
	ApacheJSONGlobal string       `json:"apache_json_global"`
	ApacheJSONVhost  string       `json:"apache_json_vhost"`
}

// DetectNginxEnv inspects local Nginx/OpenResty and Apache binaries in read-only mode.
func DetectNginxEnv() NginxEnvInfo {
	info := NginxEnvInfo{
		HasJSONEscape:  true,
		RecommendedTab: "json_native",
	}
	if runtime.GOOS == "windows" {
		return info
	}

	for _, bin := range []string{
		"/www/server/nginx/sbin/nginx",
		"nginx",
		"/usr/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/openresty/nginx/sbin/nginx",
	} {
		path, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		out, _ := exec.Command(path, "-V").CombinedOutput()
		text := string(out)
		if strings.Contains(text, "nginx version:") {
			info.Detected = true
			info.BinaryPath = path
			for _, line := range strings.Split(text, "\n") {
				if strings.Contains(line, "nginx version:") {
					info.Version = strings.TrimSpace(strings.TrimPrefix(line, "nginx version:"))
				}
			}
			lower := strings.ToLower(text)
			if strings.Contains(lower, "lua") || strings.Contains(lower, "openresty") {
				info.HasLuaModule = true
				info.RecommendedTab = "openresty_lua"
			}
			break
		}
	}

	for _, bin := range []string{
		"/www/server/apache/bin/httpd",
		"/www/server/apache/bin/apachectl",
		"apache2",
		"httpd",
		"/usr/sbin/apache2",
		"/usr/sbin/httpd",
	} {
		path, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		out, _ := exec.Command(path, "-v").CombinedOutput()
		text := string(out)
		if strings.Contains(strings.ToLower(text), "apache") {
			info.ApacheDetected = true
			for _, line := range strings.Split(text, "\n") {
				if strings.Contains(line, "Server version:") {
					info.ApacheVersion = strings.TrimSpace(strings.TrimPrefix(line, "Server version:"))
					break
				}
			}
			if !info.Detected {
				info.RecommendedTab = "apache_json"
			}
			break
		}
	}
	return info
}

// GenerateSnippets builds ready-to-copy zero-intrusion Nginx and Apache enhanced log config snippets.
func GenerateSnippets(accessLogPath string, postMode string, maxBodyBytes int) GeneratedSnippets {
	if accessLogPath == "" {
		accessLogPath = "/www/wwwlogs/example.com.log"
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = 16384
	}
	maxKB := maxBodyBytes / 1024
	if maxKB < 4 {
		maxKB = 16
	}

	env := DetectNginxEnv()

	nativeHttp := `# [Trace - 原生 Nginx 增强日志格式]
# 粘贴至 nginx.conf 的 http { ... } 块内（只需配置一次）
log_format trace_enhanced_json escape=json
    '{'
        '"ts":$msec,'
        '"ip":"$remote_addr",'
        '"port":$remote_port,'
        '"xff":"$http_x_forwarded_for",'
        '"cf_ip":"$http_cf_connecting_ip",'
        '"real_ip":"$http_x_real_ip",'
        '"host":"$host",'
        '"method":"$request_method",'
        '"uri":"$request_uri",'
        '"proto":"$server_protocol",'
        '"status":$status,'
        '"bytes":$body_bytes_sent,'
        '"rt":$request_time,'
        '"referer":"$http_referer",'
        '"ua":"$http_user_agent",'
        '"body":"$request_body"'
    '}';`

	nativeServer := fmt.Sprintf(`# 粘贴至对应网站 server { ... } 块中替换原 access_log 行：
access_log %s trace_enhanced_json;

# (可选) 反向代理站点如需捕获 POST 原文，可在 location 中开启：
# client_body_in_single_buffer on;
# client_body_buffer_size %dk;`, accessLogPath, maxKB)

	luaCond := `ngx.req.get_method() == "POST" and tonumber(ngx.var.status) >= 500`
	if postMode == "all" {
		luaCond = `ngx.req.get_method() == "POST" or ngx.req.get_method() == "PUT" or ngx.req.get_method() == "PATCH"`
	} else if postMode == "off" {
		luaCond = `false`
	}

	openrestyHttp := `# [Trace - OpenResty / Nginx Lua 增强日志格式]
# 1. 粘贴至 nginx.conf 的 http { ... } 块内：
log_format trace_lua_json escape=json
    '{'
        '"ts":$msec,'
        '"ip":"$remote_addr",'
        '"port":$remote_port,'
        '"xff":"$http_x_forwarded_for",'
        '"cf_ip":"$http_cf_connecting_ip",'
        '"real_ip":"$http_x_real_ip",'
        '"host":"$host",'
        '"method":"$request_method",'
        '"uri":"$request_uri",'
        '"proto":"$server_protocol",'
        '"status":$status,'
        '"bytes":$body_bytes_sent,'
        '"rt":$request_time,'
        '"referer":"$http_referer",'
        '"ua":"$http_user_agent",'
        '"body":"$trace_post_body"'
    '}';`

	openrestyServer := fmt.Sprintf(`# 2. 粘贴至对应网站 server { ... } 块内：
set $trace_post_body "";
lua_need_request_body on;
client_body_buffer_size %dk;

log_by_lua_block {
    if %s then
        local data = ngx.req.get_body_data()
        if data then
            if #data > %d then
                ngx.var.trace_post_body = string.sub(data, 1, %d) .. "...[truncated]"
            else
                ngx.var.trace_post_body = data
            end
        end
    end
}

access_log %s trace_lua_json;`, maxKB, luaCond, maxBodyBytes, maxBodyBytes, accessLogPath)

	apacheGlobal := `# [Trace - Apache 2.4 原生 JSON 增强日志格式]
# 粘贴至 httpd.conf / apache2.conf 全局配置区（只需添加一次）
LogFormat "{\"ts\":%{sec}t,\"ip\":\"%a\",\"port\":%{remote}p,\"xff\":\"%{X-Forwarded-For}i\",\"cf_ip\":\"%{CF-Connecting-IP}i\",\"real_ip\":\"%{X-Real-IP}i\",\"host\":\"%v\",\"method\":\"%m\",\"uri\":\"%U%q\",\"proto\":\"%H\",\"status\":%>s,\"bytes\":%B,\"rt_ms\":%{ms}T,\"referer\":\"%{Referer}i\",\"ua\":\"%{User-Agent}i\"}" trace_apache_json`

	apacheLog := accessLogPath
	if strings.HasSuffix(apacheLog, ".log") && !strings.Contains(apacheLog, "access") {
		apacheLog = strings.TrimSuffix(apacheLog, ".log") + "-access_log"
	}
	apacheVhost := fmt.Sprintf(`# 粘贴至对应网站 <VirtualHost> 块中替换原 CustomLog 行：
CustomLog "%s" trace_apache_json

# 说明：Apache 原生 LogFormat 完整记录毫秒耗时、客户端端口与所有转发头，不支持在访问日志直接输出 POST 正文。`, apacheLog)

	return GeneratedSnippets{
		Env:              env,
		NativeJSONHttp:   nativeHttp,
		NativeJSONServer: nativeServer,
		OpenRestyHttp:    openrestyHttp,
		OpenRestyServer:  openrestyServer,
		ApacheJSONGlobal: apacheGlobal,
		ApacheJSONVhost:  apacheVhost,
	}
}
