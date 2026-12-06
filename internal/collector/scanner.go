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

// ScanNginxSites performs a strictly read-only scan of Nginx configuration directories
// to discover server blocks and their access_log / error_log paths.
func ScanNginxSites(extraDirs ...string) []model.Site {
	dirs := append([]string{}, DefaultNginxConfDirs...)
	dirs = append(dirs, extraDirs...)

	visitedFiles := make(map[string]bool)
	seenSites := make(map[string]bool)
	var discovered []model.Site

	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		_ = filepath.Walk(dir, func(path string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil || fi.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(path))
			base := filepath.Dir(path)
			fileName := strings.ToLower(filepath.Base(path))
			// Skip Baota internal / non-business vhosts (0.default.conf, phpmyadmin.conf, trace realip helper)
			if fileName == "0.default.conf" || fileName == "phpmyadmin.conf" || strings.HasPrefix(fileName, "00_trace_") || strings.HasPrefix(fileName, "panel") {
				return nil
			}
			if ext == ".conf" || strings.HasSuffix(base, "sites-enabled") {
				sites := parseConfFile(path, dir, visitedFiles)
				for _, s := range sites {
					key := s.Name + "|" + s.AccessLogPath
					if !seenSites[key] {
						seenSites[key] = true
						discovered = append(discovered, s)
					}
				}
			}
			return nil
		})
	}
	return discovered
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
	hasSSL := false

	resetServer := func() {
		serverNames = nil
		listens = nil
		accessLog = ""
		errorLog = ""
		hasSSL = false
	}

	flushServer := func() {
		if len(serverNames) == 0 || accessLog == "off" {
			resetServer()
			return
		}
		var cleanDomains []string
		for _, d := range serverNames {
			d = strings.TrimSpace(d)
			dl := strings.ToLower(d)
			if d != "" && d != "_" && dl != "localhost" && dl != "phpmyadmin" && dl != "default" && d != "127.0.0.1" && !strings.HasPrefix(d, "0.") {
				cleanDomains = append(cleanDomains, d)
			}
		}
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
