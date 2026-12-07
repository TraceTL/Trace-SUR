package security

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/model"
)

var wafHostname = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$`)

func parseInlineWAFTarget(route string, listener net.Addr) (string, *url.URL, error) {
	host, raw, ok := strings.Cut(route, "=")
	host = strings.ToLower(host)
	target, err := url.Parse(raw)
	if !ok || !wafHostname.MatchString(host) || strings.Contains(host, "..") || err != nil || target.Scheme != "http" || target.User != nil || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return "", nil, errors.New("使用 --waf-route 域名=http://回环IP:端口")
	}
	ip, ipErr := netip.ParseAddr(target.Hostname())
	port, portErr := strconv.ParseUint(target.Port(), 10, 16)
	if ipErr != nil || !ip.IsLoopback() || portErr != nil || port == 0 {
		return "", nil, errors.New("WAF 上游须使用带端口的本机回环 HTTP 地址")
	}
	if addr, ok := listener.(*net.TCPAddr); ok && addr.Port == int(port) {
		return "", nil, errors.New("WAF 上游与网关监听端口重复")
	}
	return host, target, nil
}

// NewInlineWAF builds a fixed-route reverse proxy. Requests reaching this listener are
// screened before the upstream receives any headers or body bytes.
func (e *Engine) NewInlineWAF(listener net.Addr, routes []string, maxBody int64) (http.Handler, error) {
	if maxBody < 1 || maxBody > 16<<20 || len(routes) == 0 {
		return nil, errors.New("在线 WAF 需要至少一个站点路由，单个请求体上限须为 1 字节至 16 MiB")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	handlers := make(map[string]http.Handler, len(routes))
	for _, route := range routes {
		host, target, err := parseInlineWAFTarget(route, listener)
		if err != nil {
			return nil, err
		}
		if _, exists := handlers[host]; exists {
			return nil, fmt.Errorf("在线 WAF 路由重复: %s", host)
		}
		handlers[host] = &httputil.ReverseProxy{
			Transport: transport,
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				pr.Out.Host = host
				pr.Out.Header.Del("X-Trace-Client-IP")
				pr.Out.Header.Del("X-Trace-Client-Proto")
				pr.SetXForwarded()
				if ip := wafClientIP(pr.In); ip != "" {
					pr.Out.Header.Set("X-Forwarded-For", ip)
				}
				if values := pr.In.Header.Values("X-Trace-Client-Proto"); len(values) == 1 && wafPeerIP(pr.In).IsLoopback() {
					if values[0] == "http" || values[0] == "https" {
						pr.Out.Header.Set("X-Forwarded-Proto", values[0])
					}
				}
			},
		}
	}
	return inlineWAFHandler(handlers, maxBody, e.inspectInlineRequest), nil
}

func inlineWAFHandler(routes map[string]http.Handler, maxBody int64, deny func(*model.LogEntry) bool) http.Handler {
	inflight := make(chan struct{}, 24)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		upstream := routes[host]
		if upstream == nil {
			http.Error(w, "Site not routed", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodConnect || r.Header.Get("Upgrade") != "" || r.URL.IsAbs() || len(r.Trailer) != 0 {
			http.Error(w, "Unsupported proxy request", http.StatusBadRequest)
			return
		}
		select {
		case inflight <- struct{}{}:
			defer func() { <-inflight }()
		default:
			http.Error(w, "WAF busy", http.StatusServiceUnavailable)
			return
		}
		for _, value := range r.Header.Values("Content-Encoding") {
			if !strings.EqualFold(strings.TrimSpace(value), "identity") {
				http.Error(w, "Unsupported content encoding", http.StatusUnsupportedMediaType)
				return
			}
		}
		if r.ContentLength > maxBody {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		var body []byte
		if r.Body != nil && r.Body != http.NoBody {
			original := http.MaxBytesReader(w, r.Body, maxBody)
			var err error
			body, err = io.ReadAll(original)
			_ = original.Close()
			if err != nil {
				var limit *http.MaxBytesError
				if errors.As(err, &limit) {
					http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				} else {
					http.Error(w, "Incomplete request body", http.StatusBadRequest)
				}
				return
			}
			if len(r.Trailer) != 0 {
				http.Error(w, "Unsupported request trailers", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil
		}
		entry := &model.LogEntry{Host: host, NodeID: "local", SiteID: "waf:" + host, Timestamp: time.Now().Unix(),
			RemoteIP: wafClientIP(r), URI: r.URL.RequestURI(), Path: r.URL.Path, Method: r.Method,
			UserAgent: r.UserAgent(), Referer: r.Referer(), PostBody: string(body)}
		if deny(entry) {
			http.Error(w, "Request blocked by Trace WAF", http.StatusForbidden)
			return
		}
		upstream.ServeHTTP(w, r)
	})
}

func wafPeerIP(r *http.Request) netip.Addr {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	ip, _ := netip.ParseAddr(peer)
	return ip.Unmap()
}

func wafClientIP(r *http.Request) string {
	ip := wafPeerIP(r)
	if !ip.IsValid() {
		return ""
	}
	if ip.IsLoopback() {
		if v := r.Header.Values("X-Trace-Client-IP"); len(v) == 1 {
			if client, err := netip.ParseAddr(strings.TrimSpace(v[0])); err == nil && client.Zone() == "" {
				return client.Unmap().String()
			}
		}
	}
	return ip.String()
}

func (e *Engine) inspectInlineRequest(ent *model.LogEntry) bool {
	settings := e.store.GetSettings().Security
	verdict := e.evaluateWAF(ent, settings)
	if verdict == nil {
		return false
	}
	event := verdict.event(ent, "在线 WAF 已在转发前返回 HTTP 403 · "+verdict.breakdown)
	event.TargetURI = ent.Path
	event.PayloadSnippet = ""
	event.UserAgent = ""
	event.RequestBlocked = true
	if err := e.store.RecordSecurityEvent(event); err != nil {
		log.Printf("[waf] 无法记录已阻断的请求: %v", err)
	}
	return true
}
