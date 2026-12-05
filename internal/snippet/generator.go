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
	RecommendedTab string `json:"recommended_tab"` // "json_native" | "openresty_lua"
}

type GeneratedSnippets struct {
	Env              NginxEnvInfo `json:"env"`
	NativeJSONHttp   string       `json:"native_json_http"`
	NativeJSONServer string       `json:"native_json_server"`
	OpenRestyHttp    string       `json:"openresty_http"`
	OpenRestyServer  string       `json:"openresty_server"`
}

// DetectNginxEnv inspects local nginx/openresty binary in read-only mode (`nginx -V`).
func DetectNginxEnv() NginxEnvInfo {
	info := NginxEnvInfo{
		HasJSONEscape:  true,
		RecommendedTab: "json_native",
	}
	if runtime.GOOS == "windows" {
		return info
	}

	candidates := []string{
		"nginx",
		"/www/server/nginx/sbin/nginx",
		"/usr/sbin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/openresty/nginx/sbin/nginx",
	}
	for _, bin := range candidates {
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
	return info
}

// GenerateSnippets builds ready-to-copy zero-intrusion Nginx config snippets for enhanced logging.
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

	nativeHttp := `# [Trace 监控报表 - 原生 Nginx 增强日志格式]
# 请粘贴至 nginx.conf 的 http { ... } 块内（只需配置一次，所有站点共用）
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

	nativeServer := fmt.Sprintf(`# 粘贴至对应网站配置 server { ... } 块中替换原 access_log 行：
access_log %s trace_enhanced_json;

# (可选) 如需让原生 Nginx 对反向代理站点捕获 POST 请求体，可在对应 location 中开启：
# client_body_in_single_buffer on;
# client_body_buffer_size %dk;`, accessLogPath, maxKB)

	luaCond := `ngx.req.get_method() == "POST" and tonumber(ngx.var.status) >= 500`
	if postMode == "all" {
		luaCond = `ngx.req.get_method() == "POST" or ngx.req.get_method() == "PUT" or ngx.req.get_method() == "PATCH"`
	} else if postMode == "off" {
		luaCond = `false`
	}

	openrestyHttp := `# [Trace 监控报表 - OpenResty / 宝塔 Nginx Lua 深度增强格式]
# 1. 请粘贴至 nginx.conf 的 http { ... } 块内：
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

	openrestyServer := fmt.Sprintf(`# 2. 粘贴至对应网站 server { ... } 块内（支持智能截断与按条件记录 POST 原文，防大文件撑爆内存）：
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

	return GeneratedSnippets{
		Env:              env,
		NativeJSONHttp:   nativeHttp,
		NativeJSONServer: nativeServer,
		OpenRestyHttp:    openrestyHttp,
		OpenRestyServer:  openrestyServer,
	}
}
