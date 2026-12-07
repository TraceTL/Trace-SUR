package collector

import (
	"crypto/sha1"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trace-panel/internal/model"
)

// DefaultNginxConfDirs lists common Linux Nginx/OpenResty/Baota/LNMP/1Panel config directories.
var DefaultNginxConfDirs = []string{
	"/www/server/panel/vhost/nginx",
	"/www/server/nginx/conf",
	"/etc/nginx",
	"/usr/local/nginx/conf",
	"/usr/local/openresty/nginx/conf",
	"/opt/1panel/apps/openresty/openresty/conf",
}

// DefaultApacheConfDirs lists common Linux Apache/httpd/Baota/Debian/CentOS config directories.
var DefaultApacheConfDirs = []string{
	"/www/server/panel/vhost/apache",
	"/www/server/apache/conf/vhost",
	"/etc/apache2/sites-enabled",
	"/etc/httpd/conf.d",
	"/usr/local/apache/conf/vhost",
}

// ScanNginxSites performs a strictly read-only scan of both Nginx and Apache configuration directories
// to discover virtual hosts, their webroots, and their access/error log paths.
func ScanNginxSites(extraDirs ...string) []model.Site {
	dirs := append([]string{}, DefaultNginxConfDirs...)
	dirs = append(dirs, DefaultApacheConfDirs...)
	dirs = append(dirs, extraDirs...)

	visitedFiles := make(map[string]bool)
	mergedIdx := make(map[string]int)
	var discovered []model.Site

	mergeIntoDiscovered := func(s model.Site) {
		nameKey := "name:" + strings.ToLower(s.Name)
		logKey := "log:" + s.AccessLogPath
		idx, ok := mergedIdx[nameKey]
		if !ok && s.AccessLogPath != "" {
			idx, ok = mergedIdx[logKey]
		}
		if !ok {
			idx = len(discovered)
			discovered = append(discovered, s)
			mergedIdx[nameKey] = idx
			if s.AccessLogPath != "" {
				mergedIdx[logKey] = idx
			}
			return
		}
		// Merge 80 & 443 VirtualHost/server blocks for the same site into one clean entry
		cur := &discovered[idx]
		cur.SSL = cur.SSL || s.SSL
		if cur.RootDir == "" && s.RootDir != "" {
			cur.RootDir = s.RootDir
		}
		if cur.ErrorLogPath == "" && s.ErrorLogPath != "" {
			cur.ErrorLogPath = s.ErrorLogPath
		}
		seenD := make(map[string]bool)
		for _, d := range cur.Domains {
			seenD[strings.ToLower(d)] = true
		}
		for _, d := range s.Domains {
			if !seenD[strings.ToLower(d)] {
				cur.Domains = append(cur.Domains, d)
				seenD[strings.ToLower(d)] = true
			}
		}
		if s.ListenPorts != "" && !strings.Contains(cur.ListenPorts, s.ListenPorts) {
			if cur.ListenPorts == "" {
				cur.ListenPorts = s.ListenPorts
			} else {
				cur.ListenPorts += ", " + s.ListenPorts
			}
		}
	}

	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		isApacheDir := strings.Contains(strings.ToLower(dir), "apache") || strings.Contains(strings.ToLower(dir), "httpd")
		_ = filepath.Walk(dir, func(path string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil || fi.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			base := filepath.Dir(path)
			fileName := strings.ToLower(filepath.Base(path))
			// Skip internal / non-business vhosts (0.default.conf, phpmyadmin.conf, trace helpers)
			if fileName == "0.default.conf" || fileName == "phpmyadmin.conf" || strings.HasPrefix(fileName, "00_trace_") || strings.HasPrefix(fileName, "panel") {
				return nil
			}
			if ext == ".conf" || strings.HasSuffix(base, "sites-enabled") {
				var sites []model.Site
				if isApacheDir {
					sites = parseApacheConfFile(path, dir, visitedFiles)
				} else {
					sites = parseConfFile(path, dir, visitedFiles)
					if len(sites) == 0 {
						// Fallback if an extraDir contains Apache <VirtualHost> configs
						sites = parseApacheConfFile(path, dir, visitedFiles)
					}
				}
				for _, s := range sites {
					mergeIntoDiscovered(s)
				}
			}
			return nil
		})
	}
	return discovered
}

// stripBaotaSSLPrefix removes Baota Apache's synthetic "SSL." placeholder prefix (e.g. "SSL.example.com" -> "example.com").
func stripBaotaSSLPrefix(raw string) (string, bool) {
	d := strings.TrimSpace(raw)
	if strings.HasPrefix(d, "SSL.") && strings.Contains(d[4:], ".") {
		return d[4:], true
	}
	return d, false
}

func normalizeDiscoveredDomains(rawList []string, stripPlaceholder bool) (clean []string, hadSSLPlaceholder bool) {
	seen := make(map[string]bool)
	var realFirst []string
	var strippedFallback []string
	for _, raw := range rawList {
		d := strings.TrimSpace(raw)
		dl := strings.ToLower(d)
		if d == "" || d == "_" || dl == "localhost" || dl == "phpmyadmin" || dl == "default" || d == "127.0.0.1" || strings.HasPrefix(d, "0.") {
			continue
		}
		if stripped, wasSSL := stripBaotaSSLPrefix(d); stripPlaceholder && wasSSL {
			hadSSLPlaceholder = true
			strippedFallback = append(strippedFallback, stripped)
		} else {
			realFirst = append(realFirst, d)
		}
	}
	for _, d := range append(realFirst, strippedFallback...) {
		dl := strings.ToLower(d)
		if !seen[dl] {
			seen[dl] = true
			clean = append(clean, d)
		}
	}
	return clean, hadSSLPlaceholder
}

func parseConfFile(confPath, rootDir string, visited map[string]bool) []model.Site {
	absPath, err := filepath.Abs(confPath)
	if err != nil {
		absPath = confPath
	}
	if visited[absPath] {
		return nil
	}
	visited[absPath] = true

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}

	var out []model.Site
	lines := strings.Split(string(data), "\n")

	inServer := false
	serverDepth := 0
	braceDepth := 0

	var serverNames []string
	var listens []string
	var accessLog string
	var errorLog string
	var rootPath string
	hasSSL := false

	resetServer := func() {
		serverNames = nil
		listens = nil
		accessLog = ""
		errorLog = ""
		rootPath = ""
		hasSSL = false
	}

	flushServer := func() {
		if len(serverNames) == 0 || accessLog == "off" {
			resetServer()
			return
		}
		cleanDomains, _ := normalizeDiscoveredDomains(serverNames, false)
		if len(cleanDomains) == 0 {
			resetServer()
			return
		}
		primary := cleanDomains[0]
		if accessLog == "" {
			// Infer common Baota / standard log path if omitted inside vhost
			candidates := []string{
				"/www/wwwlogs/" + primary + ".log",
				"/var/log/nginx/" + primary + ".access.log",
				"/var/log/nginx/access.log",
			}
			for _, c := range candidates {
				if _, err := os.Stat(c); err == nil {
					accessLog = c
					break
				}
			}
		}
		if errorLog == "" {
			candidates := []string{
				"/www/wwwlogs/" + primary + ".error.log",
				"/var/log/nginx/" + primary + ".error.log",
				"/var/log/nginx/error.log",
			}
			for _, c := range candidates {
				if _, err := os.Stat(c); err == nil {
					errorLog = c
					break
				}
			}
		}
		if accessLog == "" {
			resetServer()
			return
		}

		now := time.Now().Unix()
		idHash := sha1.Sum([]byte("local:" + primary + ":" + accessLog))
		siteID := "site_" + hex.EncodeToString(idHash[:6])

		out = append(out, model.Site{
			ID:            siteID,
			NodeID:        "local",
			Name:          primary,
			Domains:       cleanDomains,
			AccessLogPath: accessLog,
			ErrorLogPath:  errorLog,
			ConfFilePath:  absPath,
			RootDir:       rootPath,
			ServerType:    "nginx",
			ListenPorts:   strings.Join(listens, ", "),
			SSL:           hasSSL,
			Source:        "auto_nginx",
			Enabled:       true,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
		resetServer()
	}

	for _, rawLine := range lines {
		// Strip comments
		if hashIdx := strings.IndexByte(rawLine, '#'); hashIdx >= 0 {
			rawLine = rawLine[:hashIdx]
		}
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Handle top-level includes recursively
		if !inServer && strings.HasPrefix(line, "include ") {
			pattern := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "include "), ";"))
			pattern = strings.Trim(pattern, "\"'")
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(rootDir, pattern)
			}
			if matches, err := filepath.Glob(pattern); err == nil {
				for _, m := range matches {
					out = append(out, parseConfFile(m, rootDir, visited)...)
				}
			}
		}

		// Detect server { block start
		if !inServer && (strings.HasPrefix(line, "server{") || strings.HasPrefix(line, "server ") || line == "server") {
			if strings.Contains(line, "{") {
				inServer = true
				serverDepth = braceDepth
			}
		}

		openCount := strings.Count(line, "{")
		closeCount := strings.Count(line, "}")

		if inServer {
			// Parse directives inside server block
			stmt := strings.TrimSuffix(line, ";")
			stmt = strings.TrimSpace(strings.TrimSuffix(stmt, "{"))
			tokens := strings.Fields(stmt)
			if len(tokens) >= 2 {
				switch tokens[0] {
				case "server_name":
					serverNames = append(serverNames, tokens[1:]...)
				case "listen":
					portToken := tokens[1]
					listens = append(listens, portToken)
					for _, t := range tokens[1:] {
						if t == "ssl" || strings.Contains(t, "443") {
							hasSSL = true
						}
					}
				case "access_log":
					logArg := strings.Trim(tokens[1], "\"'")
					if logArg == "off" {
						accessLog = "off"
					} else if !strings.HasPrefix(logArg, "syslog:") {
						if !filepath.IsAbs(logArg) {
							logArg = filepath.Join(rootDir, logArg)
						}
						accessLog = logArg
					}
				case "error_log":
					errArg := strings.Trim(tokens[1], "\"'")
					if errArg != "off" && errArg != "/dev/null" && !strings.HasPrefix(errArg, "syslog:") {
						if !filepath.IsAbs(errArg) {
							errArg = filepath.Join(rootDir, errArg)
						}
						errorLog = errArg
					}
				case "ssl_certificate":
					hasSSL = true
				case "root":
					r := strings.Trim(tokens[1], "\"'")
					if filepath.IsAbs(r) {
						rootPath = r
					}
				}
			}
		} else if strings.HasPrefix(line, "server") && openCount == 0 {
			// Handle "server\n{" style on next line
			inServer = true
			serverDepth = braceDepth
		}

		braceDepth += openCount - closeCount
		if inServer && braceDepth <= serverDepth && closeCount > 0 {
			inServer = false
			flushServer()
		}
	}

	return out
}

// parseApacheConfFile parses Apache <VirtualHost> configuration blocks (Baota, Debian/Ubuntu apache2, CentOS/RHEL httpd).
func parseApacheConfFile(confPath, rootDir string, visited map[string]bool) []model.Site {
	absPath, err := filepath.Abs(confPath)
	if err != nil {
		absPath = confPath
	}
	if visited["apache:"+absPath] {
		return nil
	}
	visited["apache:"+absPath] = true

	data, err := os.ReadFile(absPath)
	if err != nil {
		return nil
	}

	var out []model.Site
	lines := strings.Split(string(data), "\n")

	inVhost := false
	var serverNames []string
	var listens []string
	var accessLog string
	var errorLog string
	var docRoot string
	hasSSL := false

	resetVhost := func() {
		serverNames = nil
		listens = nil
		accessLog = ""
		errorLog = ""
		docRoot = ""
		hasSSL = false
	}

	resolveApacheLogPath := func(raw string) string {
		raw = strings.Trim(raw, "\"'")
		if raw == "" || raw == "/dev/null" || strings.HasPrefix(raw, "|") || strings.HasPrefix(raw, "syslog:") {
			return ""
		}
		if strings.Contains(raw, "${APACHE_LOG_DIR}") {
			for _, d := range []string{"/var/log/apache2", "/var/log/httpd", "/www/wwwlogs"} {
				if fi, err := os.Stat(d); err == nil && fi.IsDir() {
					raw = strings.ReplaceAll(raw, "${APACHE_LOG_DIR}", d)
					break
				}
			}
			raw = strings.ReplaceAll(raw, "${APACHE_LOG_DIR}", "/var/log/apache2")
		}
		if !filepath.IsAbs(raw) {
			raw = filepath.Join(rootDir, raw)
		}
		return raw
	}

	flushVhost := func() {
		if len(serverNames) == 0 {
			resetVhost()
			return
		}
		cleanDomains, hadSSLPlaceholder := normalizeDiscoveredDomains(serverNames, hasSSL)
		if hadSSLPlaceholder {
			hasSSL = true
		}
		if len(cleanDomains) == 0 {
			resetVhost()
			return
		}
		primary := cleanDomains[0]
		if accessLog == "" {
			for _, c := range []string{
				"/www/wwwlogs/" + primary + "-access_log",
				"/www/wwwlogs/" + primary + ".log",
				"/var/log/apache2/" + primary + "-access.log",
				"/var/log/apache2/access.log",
				"/var/log/httpd/" + primary + "-access_log",
				"/var/log/httpd/access_log",
			} {
				if _, err := os.Stat(c); err == nil {
					accessLog = c
					break
				}
			}
		}
		if errorLog == "" {
			for _, c := range []string{
				"/www/wwwlogs/" + primary + "-error_log",
				"/www/wwwlogs/" + primary + ".error.log",
				"/var/log/apache2/" + primary + "-error.log",
				"/var/log/apache2/error.log",
				"/var/log/httpd/" + primary + "-error_log",
				"/var/log/httpd/error_log",
			} {
				if _, err := os.Stat(c); err == nil {
					errorLog = c
					break
				}
			}
		}
		if accessLog == "" {
			resetVhost()
			return
		}

		now := time.Now().Unix()
		idHash := sha1.Sum([]byte("local:" + primary + ":" + accessLog))
		siteID := "site_" + hex.EncodeToString(idHash[:6])

		out = append(out, model.Site{
			ID:            siteID,
			NodeID:        "local",
			Name:          primary,
			Domains:       cleanDomains,
			AccessLogPath: accessLog,
			ErrorLogPath:  errorLog,
			ConfFilePath:  absPath,
			RootDir:       docRoot,
			ServerType:    "apache",
			ListenPorts:   strings.Join(listens, ", "),
			SSL:           hasSSL,
			Source:        "auto_apache",
			Enabled:       true,
			CreatedAt:     now,
			UpdatedAt:     now,
		})
		resetVhost()
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		low := strings.ToLower(line)

		if strings.HasPrefix(low, "<virtualhost") {
			inVhost = true
			if strings.Contains(line, ":443") {
				hasSSL = true
				listens = append(listens, "443")
			} else if strings.Contains(line, ":80") {
				listens = append(listens, "80")
			}
			continue
		}
		if strings.HasPrefix(low, "</virtualhost>") {
			if inVhost {
				inVhost = false
				flushVhost()
			}
			continue
		}
		if !inVhost && (strings.HasPrefix(low, "include ") || strings.HasPrefix(low, "includeoptional ")) {
			tokens := strings.Fields(line)
			if len(tokens) >= 2 {
				pat := strings.Trim(tokens[1], "\"'")
				if !filepath.IsAbs(pat) {
					pat = filepath.Join(rootDir, pat)
				}
				if matches, err := filepath.Glob(pat); err == nil {
					for _, m := range matches {
						out = append(out, parseApacheConfFile(m, rootDir, visited)...)
					}
				}
			}
			continue
		}
		if !inVhost {
			continue
		}

		tokens := strings.Fields(line)
		if len(tokens) < 2 {
			continue
		}
		switch strings.ToLower(tokens[0]) {
		case "servername", "serveralias":
			serverNames = append(serverNames, tokens[1:]...)
		case "documentroot":
			r := strings.Trim(tokens[1], "\"'")
			if filepath.IsAbs(r) {
				docRoot = r
			}
		case "customlog":
			if p := resolveApacheLogPath(tokens[1]); p != "" {
				accessLog = p
			}
		case "errorlog":
			if p := resolveApacheLogPath(tokens[1]); p != "" {
				errorLog = p
			}
		case "sslengine":
			if strings.EqualFold(tokens[1], "on") {
				hasSSL = true
			}
		case "sslcertificatefile":
			hasSSL = true
		}
	}

	return out
}
