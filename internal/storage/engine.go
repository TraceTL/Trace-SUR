package storage

import (
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"modernc.org/sqlite"

	"trace-panel/internal/enricher"
	"trace-panel/internal/model"
)

func init() {
	sqlite.MustRegisterScalarFunction("trace_is_local_ip", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		ip, _ := args[0].(string)
		if enricher.IsLocalOrSelfTraffic(ip, "") {
			return int64(1), nil
		}
		return int64(0), nil
	})
}

type Engine struct {
	dataDir string
	logsDir string
	statsDB *sql.DB
	shardMu sync.Mutex
	shards  map[string]*sql.DB
	zstdEnc *zstd.Encoder
	zstdDec *zstd.Decoder

	cfgMu    sync.RWMutex
	settings model.PanelSettings

	ingestCh chan *model.LogEntry
	stopCh   chan struct{}
	wg       sync.WaitGroup

	// Real-time 60-second sliding counter per site ("_all" for global)
	rtMu      sync.Mutex
	rtBuckets map[string]*realtimeRing

	// Daily UV deduplication cache (dayStr -> siteID -> set of UVHash)
	uvMu    sync.Mutex
	uvDay   string
	uvSeen  map[string]map[uint64]struct{}
	ipHour  int64
	ipSeenH map[string]map[string]struct{}
}

type realtimeRing struct {
	sec  [60]int64
	reqs [60]int64
	bps  [60]int64
}

func (r *realtimeRing) add(nowSec int64, bytes int64) {
	idx := int(nowSec % 60)
	if r.sec[idx] != nowSec {
		r.sec[idx] = nowSec
		r.reqs[idx] = 0
		r.bps[idx] = 0
	}
	r.reqs[idx]++
	r.bps[idx] += bytes
}

func (r *realtimeRing) rate(nowSec int64) (qps float64, bps float64) {
	const window = 10 // 10-second smooth real-time rate
	var totalReq, totalBytes int64
	for i := int64(0); i < window; i++ {
		ts := nowSec - i
		idx := int(ts % 60)
		if idx < 0 {
			idx += 60
		}
		if r.sec[idx] == ts {
			totalReq += r.reqs[idx]
			totalBytes += r.bps[idx]
		}
	}
	return float64(totalReq) / float64(window), float64(totalBytes) / float64(window)
}

func NewEngine(dataDir string) (*Engine, error) {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(dataDir, 0700)
	logsDir := filepath.Join(dataDir, "logs")
	if err := os.MkdirAll(logsDir, 0700); err != nil {
		return nil, err
	}
	_ = os.Chmod(logsDir, 0700)

	statsPath := filepath.Join(dataDir, "stats.db")
	dsn := sqliteDSN(statsPath, 32000)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)

	enc, _ := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	dec, _ := zstd.NewReader(nil)

	e := &Engine{
		dataDir:   dataDir,
		logsDir:   logsDir,
		statsDB:   db,
		shards:    make(map[string]*sql.DB),
		zstdEnc:   enc,
		zstdDec:   dec,
		ingestCh:  make(chan *model.LogEntry, 65536),
		stopCh:    make(chan struct{}),
		rtBuckets: make(map[string]*realtimeRing),
		uvSeen:    make(map[string]map[uint64]struct{}),
		ipSeenH:   make(map[string]map[string]struct{}),
	}

	if err := e.initStatsSchema(); err != nil {
		return nil, err
	}
	for _, sfx := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(statsPath+sfx, 0600)
	}
	if err := e.loadOrInitSettings(); err != nil {
		return nil, err
	}
	e.NormalizeLegacySSLSites()

	e.wg.Add(1)
	go e.ingestWorker()

	return e, nil
}

func sqliteDSN(path string, cacheKB int) string {
	path = filepath.ToSlash(path)
	if filepath.VolumeName(path) != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	uri := url.URL{Scheme: "file", Path: path}
	return fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(8000)&_pragma=cache_size(-%d)", uri.String(), cacheKB)
}

// NormalizeLegacySSLSites strips Baota Apache's internal "SSL." prefix from existing site records
// and seamlessly merges duplicate SSL.xxx.com + xxx.com rows without losing historical metrics.
func (e *Engine) NormalizeLegacySSLSites() {
	sites, err := e.ListSites()
	if err != nil || len(sites) == 0 {
		return
	}
	stripSSL := func(d string) (string, bool) {
		d = strings.TrimSpace(d)
		if strings.HasPrefix(d, "SSL.") && strings.Contains(d[4:], ".") {
			return d[4:], true
		}
		return d, false
	}

	byName := make(map[string]model.Site)
	for _, s := range sites {
		if _, isSSL := stripSSL(s.Name); !isSSL && s.Source == "auto_apache" {
			byName[s.NodeID+"/"+strings.ToLower(s.Name)] = s
		}
	}

	for _, s := range sites {
		cleanName, wasSSL := stripSSL(s.Name)
		if !wasSSL || s.Source != "auto_apache" {
			continue
		}
		// Clean domains slice
		var cleanDoms []string
		seenDom := make(map[string]bool)
		addDom := func(d string) {
			d, _ = stripSSL(d)
			dl := strings.ToLower(strings.TrimSpace(d))
			if dl != "" && !seenDom[dl] {
				seenDom[dl] = true
				cleanDoms = append(cleanDoms, d)
			}
		}
		addDom(cleanName)
		for _, d := range s.Domains {
			addDom(d)
		}

		key := s.NodeID + "/" + strings.ToLower(cleanName)
		target, hasTarget := byName[key]
		if hasTarget && target.ID != s.ID {
			target.SSL = true
			if target.RootDir == "" && s.RootDir != "" {
				target.RootDir = s.RootDir
			}
			if target.ErrorLogPath == "" && s.ErrorLogPath != "" {
				target.ErrorLogPath = s.ErrorLogPath
			}
			tSeen := make(map[string]bool)
			for _, d := range target.Domains {
				tSeen[strings.ToLower(d)] = true
			}
			for _, d := range cleanDoms {
				if !tSeen[strings.ToLower(d)] {
					target.Domains = append(target.Domains, d)
					tSeen[strings.ToLower(d)] = true
				}
			}
			if err := e.mergeLegacySSLSite(target, s.ID); err != nil {
				log.Printf("[storage] 合并 Apache HTTPS 站点 %s: %v", s.ID, err)
			} else {
				byName[key] = target
			}
			continue
		}

		// Rename in place
		s.Name = cleanName
		s.Domains = cleanDoms
		s.SSL = true
		if err := e.SaveSite(s); err != nil {
			log.Printf("[storage] 修正 Apache HTTPS 站点 %s: %v", s.ID, err)
		} else {
			byName[key] = s
		}
	}
}

func (e *Engine) mergeLegacySSLSite(target model.Site, oldID string) error {
	target.UpdatedAt = time.Now().Unix()
	payload, err := json.Marshal(target)
	if err != nil {
		return err
	}
	tx, err := e.statsDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sites SET payload = ?, updated_at = ? WHERE id = ?`, string(payload), target.UpdatedAt, target.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO site_history_aliases (old_id, site_id) VALUES (?, ?)`, oldID, target.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO file_checkpoints (site_id, file_path, inode, offset, updated_at)
		SELECT ?, file_path, inode, offset, updated_at FROM file_checkpoints WHERE site_id = ?
		ON CONFLICT(site_id, file_path) DO UPDATE SET offset = MAX(file_checkpoints.offset, excluded.offset)
		WHERE file_checkpoints.inode = excluded.inode`, target.ID, oldID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sites WHERE id = ?`, oldID); err != nil {
		return err
	}
	return tx.Commit()
}

func (e *Engine) initStatsSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS kv_store (
	k TEXT PRIMARY KEY,
	v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sites (
	id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	payload TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS site_history_aliases (
	old_id TEXT PRIMARY KEY,
	site_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_site_history_aliases_site ON site_history_aliases(site_id);

CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	payload TEXT NOT NULL,
	last_seen INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS file_checkpoints (
	site_id TEXT NOT NULL,
	file_path TEXT NOT NULL,
	inode TEXT NOT NULL,
	offset INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	PRIMARY KEY (site_id, file_path)
);

CREATE TABLE IF NOT EXISTS blocked_ips (
	ip TEXT PRIMARY KEY,
	reason TEXT NOT NULL,
	site_id TEXT NOT NULL,
	backend TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL,
	created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
	id TEXT PRIMARY KEY,
	period_type TEXT NOT NULL,
	period_label TEXT NOT NULL,
	site_id TEXT NOT NULL,
	start_time INTEGER NOT NULL,
	end_time INTEGER NOT NULL,
	payload TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	emailed_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hourly_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	hour_ts INTEGER NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	pv INTEGER NOT NULL DEFAULT 0,
	uv INTEGER NOT NULL DEFAULT 0,
	ip_count INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	s2xx INTEGER NOT NULL DEFAULT 0,
	s3xx INTEGER NOT NULL DEFAULT 0,
	s4xx INTEGER NOT NULL DEFAULT 0,
	s5xx INTEGER NOT NULL DEFAULT 0,
	spider_count INTEGER NOT NULL DEFAULT 0,
	latency_sum_ms REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, hour_ts)
);
CREATE INDEX IF NOT EXISTS idx_hourly_ts ON hourly_stats(hour_ts);

CREATE TABLE IF NOT EXISTS daily_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	pv INTEGER NOT NULL DEFAULT 0,
	uv INTEGER NOT NULL DEFAULT 0,
	ip_count INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	s2xx INTEGER NOT NULL DEFAULT 0,
	s3xx INTEGER NOT NULL DEFAULT 0,
	s4xx INTEGER NOT NULL DEFAULT 0,
	s5xx INTEGER NOT NULL DEFAULT 0,
	spider_count INTEGER NOT NULL DEFAULT 0,
	latency_sum_ms REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str)
);

CREATE TABLE IF NOT EXISTS daily_ip_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	ip TEXT NOT NULL,
	country TEXT NOT NULL,
	province TEXT NOT NULL,
	city TEXT NOT NULL,
	isp TEXT NOT NULL,
	spider_name TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	pv INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	error_count INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, ip)
);
CREATE INDEX IF NOT EXISTS idx_daily_ip_day ON daily_ip_stats(day_str, site_id);

CREATE TABLE IF NOT EXISTS daily_uri_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	uri TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	pv INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	error_4xx INTEGER NOT NULL DEFAULT 0,
	error_5xx INTEGER NOT NULL DEFAULT 0,
	latency_sum_ms REAL NOT NULL DEFAULT 0,
	max_latency_ms REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, uri)
);
CREATE INDEX IF NOT EXISTS idx_daily_uri_day ON daily_uri_stats(day_str, site_id);

CREATE TABLE IF NOT EXISTS daily_spider_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	spider_name TEXT NOT NULL,
	spider_label TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	s2xx INTEGER NOT NULL DEFAULT 0,
	s3xx INTEGER NOT NULL DEFAULT 0,
	s4xx INTEGER NOT NULL DEFAULT 0,
	s5xx INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, spider_name)
);

CREATE TABLE IF NOT EXISTS hourly_spider_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	hour_ts INTEGER NOT NULL,
	spider_name TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, hour_ts, spider_name)
);

CREATE TABLE IF NOT EXISTS daily_client_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	category TEXT NOT NULL,
	name TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, category, name)
);

CREATE TABLE IF NOT EXISTS security_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	site_name TEXT NOT NULL,
	category TEXT NOT NULL,
	severity TEXT NOT NULL,
	attack_label TEXT NOT NULL,
	rule_id TEXT NOT NULL DEFAULT '',
	anomaly_score INTEGER NOT NULL DEFAULT 0,
	score_breakdown TEXT NOT NULL DEFAULT '',
	source_ip TEXT NOT NULL,
	country TEXT NOT NULL,
	province TEXT NOT NULL,
	city TEXT NOT NULL,
	isp TEXT NOT NULL,
	method TEXT NOT NULL,
	target_uri TEXT NOT NULL,
	user_agent TEXT NOT NULL DEFAULT '',
	payload_snippet TEXT NOT NULL,
	auto_banned INTEGER NOT NULL DEFAULT 0,
	hit_count INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_sec_ts ON security_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_sec_cat_ts ON security_events(category, ts DESC);
CREATE INDEX IF NOT EXISTS idx_sec_ip_ts ON security_events(source_ip, ts DESC);

CREATE TABLE IF NOT EXISTS custom_rules (
	id TEXT PRIMARY KEY,
	priority INTEGER NOT NULL DEFAULT 100,
	payload TEXT NOT NULL,
	hit_count INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist_entries (
	id TEXT PRIMARY KEY,
	w_type TEXT NOT NULL,
	val TEXT NOT NULL UNIQUE,
	remark TEXT NOT NULL,
	source TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_fake_spiders (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	ip TEXT NOT NULL,
	claimed_name TEXT NOT NULL,
	country TEXT NOT NULL,
	province TEXT NOT NULL,
	isp TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	last_seen INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, ip)
);

CREATE TABLE IF NOT EXISTS daily_referer_stats (
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	day_str TEXT NOT NULL,
	ref_domain TEXT NOT NULL,
	requests INTEGER NOT NULL DEFAULT 0,
	bytes_sent INTEGER NOT NULL DEFAULT 0,
	static_requests INTEGER NOT NULL DEFAULT 0,
	static_bytes INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, site_id, day_str, ref_domain)
);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	username TEXT NOT NULL,
	ip TEXT NOT NULL,
	action TEXT NOT NULL,
	detail TEXT NOT NULL,
	status TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON admin_audit_logs(ts DESC);

CREATE TABLE IF NOT EXISTS ssh_offense_history (
	ip TEXT PRIMARY KEY,
	strikes INTEGER NOT NULL DEFAULT 0,
	last_ts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS webshell_findings (
	id TEXT PRIMARY KEY,
	file_path TEXT NOT NULL UNIQUE,
	rule_name TEXT NOT NULL,
	severity TEXT NOT NULL,
	snippet TEXT NOT NULL,
	sha256 TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'active',
	quarantine_id TEXT NOT NULL DEFAULT '',
	mod_time INTEGER NOT NULL,
	size_bytes INTEGER NOT NULL,
	detected_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_offense_history (
	ip TEXT PRIMARY KEY,
	strikes INTEGER NOT NULL DEFAULT 0,
	last_ts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS quarantine_files (
	id TEXT PRIMARY KEY,
	orig_path TEXT NOT NULL,
	vault_path TEXT NOT NULL,
	sha256 TEXT NOT NULL,
	file_mode INTEGER NOT NULL DEFAULT 420,
	size_bytes INTEGER NOT NULL DEFAULT 0,
	rule_name TEXT NOT NULL,
	severity TEXT NOT NULL,
	snippet TEXT NOT NULL,
	quarantined_at INTEGER NOT NULL,
	status TEXT NOT NULL DEFAULT 'quarantined',
	auto_action INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_quarantine_ts ON quarantine_files(quarantined_at DESC);

CREATE TABLE IF NOT EXISTS webshell_whitelist (
	id TEXT PRIMARY KEY,
	match_type TEXT NOT NULL,
	value TEXT NOT NULL UNIQUE,
	remark TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ban_history (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ip TEXT NOT NULL,
	country TEXT NOT NULL DEFAULT '',
	province TEXT NOT NULL DEFAULT '',
	city TEXT NOT NULL DEFAULT '',
	isp TEXT NOT NULL DEFAULT '',
	source_type TEXT NOT NULL DEFAULT 'manual',
	reason TEXT NOT NULL DEFAULT '',
	site_id TEXT NOT NULL DEFAULT '',
	backend TEXT NOT NULL DEFAULT '',
	strike_count INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL DEFAULT 0,
	unblocked_at INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	unblock_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ban_hist_ip ON ban_history(ip);
CREATE INDEX IF NOT EXISTS idx_ban_hist_created ON ban_history(created_at DESC);
`
	if _, err := e.statsDB.Exec(schema); err != nil {
		return err
	}
	// Migrate existing tables safely on upgrade from v2.0.x / v2.1.x / v2.3.x
	for _, colDDL := range []string{
		`ALTER TABLE security_events ADD COLUMN rule_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_events ADD COLUMN anomaly_score INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE security_events ADD COLUMN score_breakdown TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_events ADD COLUMN user_agent TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE security_events ADD COLUMN request_blocked INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE daily_spider_stats ADD COLUMN verified_requests INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE daily_spider_stats ADD COLUMN fake_requests INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE webshell_findings ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE webshell_findings ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`,
		`ALTER TABLE webshell_findings ADD COLUMN quarantine_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE blocked_ips ADD COLUMN kernel_driver TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE blocked_ips ADD COLUMN kernel_ports TEXT NOT NULL DEFAULT '[]'`,
	} {
		_, _ = e.statsDB.Exec(colDDL)
	}
	// One-time cleanup of legacy v2.0.0 fake Attack Drill rows so production is 100% real data
	e.purgeLegacyDrillRowsOnce()
	// Backfill any currently active blocked_ips that do not yet have an active row in ban_history
	_, _ = e.statsDB.Exec(`
		INSERT INTO ban_history (ip, source_type, reason, site_id, backend, created_at, expires_at, status)
		SELECT b.ip,
		       CASE WHEN b.created_by = 'ssh_guard' THEN 'ssh_brute' ELSE 'manual' END,
		       b.reason, b.site_id, b.backend, b.created_at, b.expires_at, 'active'
		FROM blocked_ips b
		WHERE NOT EXISTS (SELECT 1 FROM ban_history h WHERE h.ip = b.ip AND h.status = 'active')`)
	return nil
}

func (e *Engine) purgeLegacyDrillRowsOnce() {
	var done string
	if err := e.statsDB.QueryRow(`SELECT v FROM kv_store WHERE k = 'migrated_purge_drill_v21'`).Scan(&done); err == nil && done == "1" {
		return
	}
	drillIPs := []string{
		"185.220.101.42", "45.155.205.91", "104.21.56.88", "113.68.91.204",
		"180.97.88.35", "115.193.112.64", "171.210.55.120", "58.49.102.77",
		"27.193.81.44", "101.82.140.19", "114.242.66.15", "157.55.39.201",
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(drillIPs)), ",")
	args := make([]any, len(drillIPs))
	for i, ip := range drillIPs {
		args[i] = ip
	}
	_, _ = e.statsDB.Exec(`DELETE FROM security_events WHERE source_ip IN (`+placeholders+`) AND rule_id = ''`, args...)
	_, _ = e.statsDB.Exec(`INSERT INTO kv_store(k,v) VALUES('migrated_purge_drill_v21','1') ON CONFLICT(k) DO UPDATE SET v='1'`)
}

func boolPtr(v bool) *bool { return &v }

func DefaultSecurityPolicy() model.SecurityPolicy {
	return model.SecurityPolicy{
		EnableWAFDetect:        true,
		EnableCCDetect:         true,
		SensitivityLevel:       "balanced",
		CCWindowSec:            10,
		CCThresholdReqs:        120,
		CCBurstCapacity:        60,
		CCSustainedQPS:         12.0,
		WAFScoreThreshold:      5,
		EnableCMSExclusions:    true,
		SYNFloodThreshold:      128,
		AutoMitigate:           false,
		AutoBanDurationSec:     3600,
		WAFAutoBanHits:         5,
		EnableSSHGuard:         true,
		EnableSSHPortBlock:     true,
		SSHAutoBan:             true,
		SSHTieredBan:           true,
		SSHMaxFails:            5,
		SSLWarnDays:            14,
		DefendedRegion:         "北京",
		GeoBlockMode:           "off",
		GeoCountries:           []string{},
		GeoAllowSpiders:        true,
		AutoBlockFakeSpider:    false,
		EnableUptimeCheck:      true,
		TamperKeywords:         []string{"澳门新葡京", "博彩", "六合彩", "时时彩", "真人荷官", "黄色视频"},
		EmergencyMode:          "auto",
		EmergencyPauseAllBans:  false,
		UnderAttackQPS:         150.0,
		UnderAttackCPU:         85.0,
		EnableCloudRules:       true,
		EnableWebshellScan:     true,
		WebshellDirs:           []string{"/www/wwwroot"},
		BanScoreThreshold:      10,
		EnableTieredAutoBan:    true,
		EnablePHPProtection:    true,
		AutoQuarantineWebshell: true,
		EnableWebServerBlock:   false,
		EnableLoginBruteDetect: boolPtr(true),
	}
}

func DefaultWebhookConfig() model.WebhookConfig {
	return model.WebhookConfig{
		Enabled:     false,
		CooldownSec: 300,
		OnCCAttack:  true,
		OnWebVuln:   true,
		On5xxSpike:  true,
		OnSSLExpiry: true,
		OnSSHBrute:  true,
	}
}

func DefaultFilterRule() model.FilterRule {
	return model.FilterRule{
		MonitorEnabled:     true,
		CountBotTraffic:    true,
		ExcludeExtensions:  []string{"js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp"},
		SkipStaticLog:      false,
		ExcludeStatusCodes: []int{},
		ExcludeURLPrefixes: []string{"/favicon.ico"},
		ExcludeIPs:         []string{},
		PostBodyMode:       "500_only",
		PostBodyMaxBytes:   16384,
		RetentionDays:      30,
		DiskMinFreeGB:      5,
		DiskMinFreePct:     10,
		TopRankingLimit:    100,
		AutoRefreshSec:     10,
		HideLocalTraffic:   boolPtr(true),
	}
}

func extractRefererDomain(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "-" {
		return "(direct)"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		if !strings.Contains(raw, "://") {
			if u2, err2 := url.Parse("http://" + raw); err2 == nil && u2.Host != "" {
				return strings.ToLower(strings.Split(u2.Host, ":")[0])
			}
		}
		return "(direct)"
	}
	return strings.ToLower(strings.Split(u.Host, ":")[0])
}

func RandomHex(bytesLen int) string {
	b := make([]byte, bytesLen)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomHex(bytesLen int) string {
	return RandomHex(bytesLen)
}

func (e *Engine) loadOrInitSettings() error {
	var raw string
	err := e.statsDB.QueryRow(`SELECT v FROM kv_store WHERE k = 'panel_settings'`).Scan(&raw)
	if err == nil && raw != "" {
		var s model.PanelSettings
		if jsonErr := json.Unmarshal([]byte(raw), &s); jsonErr == nil {
			// Also load secret fields stored alongside
			var pwHash, jwtSec, totpSec string
			_ = e.statsDB.QueryRow(`SELECT v FROM kv_store WHERE k = 'admin_password_hash'`).Scan(&pwHash)
			_ = e.statsDB.QueryRow(`SELECT v FROM kv_store WHERE k = 'jwt_secret'`).Scan(&jwtSec)
			_ = e.statsDB.QueryRow(`SELECT v FROM kv_store WHERE k = 'admin_totp_secret'`).Scan(&totpSec)
			s.PasswordHash = pwHash
			s.JWTSecret = jwtSec
			s.TOTPSecret = totpSec
			if s.TOTPSecret == "" {
				s.TOTPEnabled = false
			}
			if s.PasswordHash != "" {
				s.Initialized = true
			}
			if s.BrandName == "" || s.BrandName == "TL" {
				s.BrandName = "Trace"
			}
			if s.Security.CCWindowSec <= 0 {
				s.Security = DefaultSecurityPolicy()
			}
			if s.Security.SensitivityLevel == "" {
				s.Security.SensitivityLevel = "balanced"
				s.Security.CCBurstCapacity = 60
				s.Security.CCSustainedQPS = 12.0
				s.Security.WAFScoreThreshold = 5
				s.Security.EnableCMSExclusions = true
			}
			if s.Security.GeoBlockMode == "" {
				s.Security.GeoBlockMode = "off"
				s.Security.GeoAllowSpiders = true
				s.Security.EnableUptimeCheck = true
			}
			if len(s.Security.TamperKeywords) == 0 {
				s.Security.TamperKeywords = []string{"澳门新葡京", "博彩", "六合彩", "时时彩", "真人荷官", "黄色视频"}
			}
			if s.Security.EmergencyMode == "" {
				s.Security.EmergencyMode = "auto"
				s.Security.UnderAttackQPS = 150.0
				s.Security.UnderAttackCPU = 85.0
				s.Security.SSHAutoBan = true
				s.Security.SSHTieredBan = true
				s.Security.EnableSSHPortBlock = true
				s.Security.EnableCloudRules = true
				s.Security.EnableWebshellScan = true
				s.Security.WebshellDirs = []string{"/www/wwwroot"}
			}
			if s.Security.BanScoreThreshold <= 0 {
				s.Security.BanScoreThreshold = 10
				s.Security.EnableTieredAutoBan = true
				s.Security.EnablePHPProtection = true
				s.Security.AutoQuarantineWebshell = true
			}
			if s.SMTP.AlertCooldownSec <= 0 {
				s.SMTP.AlertCooldownSec = 600
				s.SMTP.AlertMaxPerHour = 12
				s.SMTP.AlertOnMalware = true
				s.SMTP.AlertOnAutoBan = true
				s.SMTP.AlertOnSSHBrute = true
				s.SMTP.AlertOnUptimeTamper = true
				s.SMTP.AlertOnSSLExpiry = true
			}
			if s.GlobalFilter.HideLocalTraffic == nil {
				s.GlobalFilter.HideLocalTraffic = boolPtr(true)
			}
			if s.Security.EnableLoginBruteDetect == nil {
				s.Security.EnableLoginBruteDetect = boolPtr(true)
			}
			s.Update.Repo = "TraceTL/Trace-SUR"
			e.syncLegacyWhitelistIPs(s.WhitelistIPs)
			e.cfgMu.Lock()
			e.settings = s
			e.cfgMu.Unlock()
			return nil
		}
	}

	initPass := os.Getenv("TRACE_INIT_PASSWORD")
	if initPass == "" {
		initPass = os.Getenv("TL_INIT_PASSWORD")
	}
	initEntrance := os.Getenv("TRACE_INIT_ENTRANCE")
	if initEntrance == "" {
		initEntrance = os.Getenv("TL_INIT_ENTRANCE")
	}
	if initEntrance == "" {
		initEntrance = "/" + randomHex(4)
	} else if initEntrance == "/" || initEntrance == "off" {
		initEntrance = ""
	} else if !strings.HasPrefix(initEntrance, "/") {
		initEntrance = "/" + initEntrance
	}

	_, hasBaota := os.Stat("/www/server/panel")
	btDetected := hasBaota == nil

	port := 9098
	initialized := false
	adminUser := ""
	pwHash := ""
	if initPass != "" {
		// Explicit env var override (used in automated tests or headless CI provisioning)
		initialized = true
		adminUser = "admin"
		pwHash = HashPassword(initPass)
	}

	s := model.PanelSettings{
		BrandName:        "Trace",
		Initialized:      initialized,
		BaotaCompatMode:  btDetected,
		ListenAddr:       "0.0.0.0",
		Port:             port,
		SecurityEntrance: initEntrance,
		AdminUser:        adminUser,
		PasswordHash:     pwHash,
		JWTSecret:        randomHex(32),
		AgentToken:       "trace_agent_" + randomHex(16),
		GlobalFilter:     DefaultFilterRule(),
		WhitelistIPs:     []string{"127.0.0.1", "::1"},
		TrustedCDN:       false,
		SMTP: model.SMTPConfig{
			Port:                465,
			UseTLS:              true,
			SendWeekly:          true,
			SendMonthly:         true,
			AlertCooldownSec:    600,
			AlertMaxPerHour:     12,
			AlertOnMalware:      true,
			AlertOnAutoBan:      true,
			AlertOnSSHBrute:     true,
			AlertOnUptimeTamper: true,
			AlertOnSSLExpiry:    true,
		},
		Security: DefaultSecurityPolicy(),
		Webhook:  DefaultWebhookConfig(),
		Update: model.UpdateConfig{
			Repo: "TraceTL/Trace-SUR",
		},
	}
	e.syncLegacyWhitelistIPs(s.WhitelistIPs)
	return e.SaveSettings(s)
}

func (e *Engine) GetSettings() model.PanelSettings {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.settings
}

func (e *Engine) SaveSettings(s model.PanelSettings) error {
	e.cfgMu.Lock()
	if s.PasswordHash == "" {
		s.PasswordHash = e.settings.PasswordHash
	}
	if s.JWTSecret == "" {
		s.JWTSecret = e.settings.JWTSecret
	}
	if s.AgentToken == "" {
		s.AgentToken = e.settings.AgentToken
	}
	if s.TOTPEnabled && s.TOTPSecret == "" {
		s.TOTPSecret = e.settings.TOTPSecret
	}
	if !s.TOTPEnabled {
		s.TOTPSecret = ""
	}
	e.settings = s
	e.cfgMu.Unlock()

	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tx, err := e.statsDB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, _ = tx.Exec(`INSERT INTO kv_store(k, v) VALUES('panel_settings', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, string(b))
	_, _ = tx.Exec(`INSERT INTO kv_store(k, v) VALUES('admin_password_hash', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, s.PasswordHash)
	_, _ = tx.Exec(`INSERT INTO kv_store(k, v) VALUES('jwt_secret', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, s.JWTSecret)
	_, _ = tx.Exec(`INSERT INTO kv_store(k, v) VALUES('admin_totp_secret', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, s.TOTPSecret)
	return tx.Commit()
}

func (e *Engine) DataDir() string {
	return e.dataDir
}

// Ingest enqueues a parsed LogEntry into the high-throughput asynchronous pipeline.
func (e *Engine) Ingest(entry *model.LogEntry) {
	if entry == nil {
		return
	}
	hideLocal := e.GetSettings().GlobalFilter.IsHideLocalTraffic()
	if !(hideLocal && enricher.IsLocalOrSelfTraffic(entry.RemoteIP, entry.UserAgent)) {
		nowSec := time.Now().Unix()
		e.rtMu.Lock()
		allRing := e.rtBuckets["_all"]
		if allRing == nil {
			allRing = &realtimeRing{}
			e.rtBuckets["_all"] = allRing
		}
		allRing.add(nowSec, entry.BytesSent)

		siteRing := e.rtBuckets[entry.SiteID]
		if siteRing == nil {
			siteRing = &realtimeRing{}
			e.rtBuckets[entry.SiteID] = siteRing
		}
		siteRing.add(nowSec, entry.BytesSent)
		e.rtMu.Unlock()
	}

	select {
	case e.ingestCh <- entry:
	default:
		// Channel full under extreme burst (>65k queued): drop raw only after safety threshold
	}
}

func (e *Engine) GetRealtimeRate(siteID string) (qps float64, bps float64) {
	nowSec := time.Now().Unix()
	key := "_all"
	if siteID != "" && siteID != "all" {
		key = siteID
	}
	e.rtMu.Lock()
	defer e.rtMu.Unlock()
	if ring, ok := e.rtBuckets[key]; ok {
		return ring.rate(nowSec)
	}
	return 0, 0
}

func (e *Engine) getShardDB(dayStr string) (*sql.DB, error) {
	e.shardMu.Lock()
	defer e.shardMu.Unlock()

	if db, ok := e.shards[dayStr]; ok {
		return db, nil
	}

	// Keep at most 5 open daily shards in pool; close older idle handles
	if len(e.shards) >= 5 {
		var keys []string
		for k := range e.shards {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		oldest := keys[0]
		_ = e.shards[oldest].Close()
		delete(e.shards, oldest)
	}

	shardPath := filepath.Join(e.logsDir, fmt.Sprintf("logs_%s.db", dayStr))
	dsn := sqliteDSN(shardPath, 16000)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)

	shardSchema := `
CREATE TABLE IF NOT EXISTS access_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node_id TEXT NOT NULL,
	site_id TEXT NOT NULL,
	ts INTEGER NOT NULL,
	ts_ms INTEGER NOT NULL,
	ip TEXT NOT NULL,
	port INTEGER NOT NULL,
	xff TEXT NOT NULL,
	direct_ip TEXT NOT NULL,
	host TEXT NOT NULL,
	method TEXT NOT NULL,
	uri TEXT NOT NULL,
	proto TEXT NOT NULL,
	status INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	rt_ms REAL NOT NULL,
	referer TEXT NOT NULL,
	ua TEXT NOT NULL,
	post_zstd BLOB,
	has_post INTEGER NOT NULL DEFAULT 0,
	country TEXT NOT NULL,
	province TEXT NOT NULL,
	city TEXT NOT NULL,
	isp TEXT NOT NULL,
	spider TEXT NOT NULL,
	spider_label TEXT NOT NULL,
	device TEXT NOT NULL,
	os TEXT NOT NULL,
	browser TEXT NOT NULL,
	is_pv INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_logs_site_ts ON access_logs(site_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_status_ts ON access_logs(status, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON access_logs(ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_logs_spider_ts ON access_logs(spider, ts DESC);
`
	if _, err := db.Exec(shardSchema); err != nil {
		_ = db.Close()
		return nil, err
	}
	for _, sfx := range []string{"", "-wal", "-shm"} {
		_ = os.Chmod(shardPath+sfx, 0600)
	}
	e.shards[dayStr] = db
	return db, nil
}

func (e *Engine) ingestWorker() {
	defer e.wg.Done()

	batch := make([]*model.LogEntry, 0, 2000)
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	flush := func() {
		if len(batch) == 0 {
			return
		}
		e.flushBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-e.stopCh:
			// Drain remaining queued entries on graceful shutdown
			for {
				select {
				case item := <-e.ingestCh:
					batch = append(batch, item)
					if len(batch) >= 2000 {
						flush()
					}
				default:
					flush()
					return
				}
			}
		case item := <-e.ingestCh:
			batch = append(batch, item)
			if len(batch) >= 2000 {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (e *Engine) checkNewUVAndHourIP(entry *model.LogEntry, dayStr string, hourTS int64) (isNewDailyUV bool, isNewHourIP bool) {
	e.uvMu.Lock()
	defer e.uvMu.Unlock()

	if e.uvDay != dayStr {
		e.uvDay = dayStr
		e.uvSeen = make(map[string]map[uint64]struct{})
	}
	if entry.UVHash != 0 {
		set := e.uvSeen[entry.SiteID]
		if set == nil {
			set = make(map[uint64]struct{})
			e.uvSeen[entry.SiteID] = set
		}
		// Bound daily in-memory set at 500k per site (~8MB RAM max)
		if len(set) < 500000 {
			if _, exists := set[entry.UVHash]; !exists {
				set[entry.UVHash] = struct{}{}
				isNewDailyUV = true
			}
		}
	}

	if e.ipHour != hourTS {
		e.ipHour = hourTS
		e.ipSeenH = make(map[string]map[string]struct{})
	}
	ipSet := e.ipSeenH[entry.SiteID]
	if ipSet == nil {
		ipSet = make(map[string]struct{})
		e.ipSeenH[entry.SiteID] = ipSet
	}
	if len(ipSet) < 300000 {
		if _, exists := ipSet[entry.RemoteIP]; !exists {
			ipSet[entry.RemoteIP] = struct{}{}
			isNewHourIP = true
		}
	}
	return
}

func (e *Engine) flushBatch(entries []*model.LogEntry) {
	// 1. Group raw entries by day shard
	byDay := make(map[string][]*model.LogEntry)
	for _, ent := range entries {
		dayStr := time.Unix(ent.Timestamp, 0).Format("20060102")
		byDay[dayStr] = append(byDay[dayStr], ent)
	}

	for dayStr, list := range byDay {
		shardDB, err := e.getShardDB(dayStr)
		if err != nil {
			log.Printf("[storage] open shard %s error: %v", dayStr, err)
			continue
		}
		tx, err := shardDB.Begin()
		if err != nil {
			continue
		}
		stmt, err := tx.Prepare(`INSERT INTO access_logs (
			node_id, site_id, ts, ts_ms, ip, port, xff, direct_ip, host, method, uri, proto,
			status, bytes, rt_ms, referer, ua, post_zstd, has_post,
			country, province, city, isp, spider, spider_label, device, os, browser, is_pv
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err == nil {
			for _, ent := range list {
				var postBlob []byte
				hasPost := 0
				if ent.PostBody != "" {
					postBlob = e.zstdEnc.EncodeAll([]byte(ent.PostBody), nil)
					hasPost = 1
				}
				isPV := 0
				if ent.IsPV {
					isPV = 1
				}
				_, _ = stmt.Exec(
					ent.NodeID, ent.SiteID, ent.Timestamp, ent.TimestampMs,
					ent.RemoteIP, ent.RemotePort, ent.XForwardedFor, ent.DirectIP,
					ent.Host, ent.Method, ent.URI, ent.Protocol,
					ent.Status, ent.BytesSent, ent.RequestTimeMs, ent.Referer, ent.UserAgent,
					postBlob, hasPost,
					ent.Country, ent.Province, ent.City, ent.ISP,
					ent.SpiderName, ent.SpiderLabel, ent.DeviceType, ent.OS, ent.Browser, isPV,
				)
			}
			_ = stmt.Close()
		}
		_ = tx.Commit()
	}

	// 2. Pre-aggregate rollups in memory before single-transaction UPSERT into stats.db
	type bucketKey struct {
		nodeID string
		siteID string
		hourTS int64
		dayStr string
	}
	type statAgg struct {
		req, pv, uv, ipH, bytes, s2, s3, s4, s5, spider int64
		latSum                                          float64
	}
	hourlyMap := make(map[bucketKey]*statAgg)
	dailyMap := make(map[bucketKey]*statAgg)

	type ipKey struct{ nodeID, siteID, dayStr, ip string }
	type ipAgg struct {
		country, province, city, isp, spider string
		req, pv, bytes, errCnt, lastSeen     int64
	}
	ipMap := make(map[ipKey]*ipAgg)

	type uriKey struct{ nodeID, siteID, dayStr, uri string }
	type uriAgg struct {
		req, pv, bytes, e4, e5 int64
		latSum, maxLat         float64
	}
	uriMap := make(map[uriKey]*uriAgg)

	type spKey struct{ nodeID, siteID, dayStr, name string }
	type spAgg struct {
		label                       string
		req, verReq, fakeReq, bytes int64
		s2, s3, s4, s5              int64
	}
	spMap := make(map[spKey]*spAgg)

	type fakeSpKey struct{ nodeID, siteID, dayStr, ip string }
	type fakeSpAgg struct {
		claimed, country, province, isp string
		req, lastSeen                   int64
	}
	fakeSpMap := make(map[fakeSpKey]*fakeSpAgg)

	type refKey struct{ nodeID, siteID, dayStr, domain string }
	type refAgg struct {
		req, bytes, staticReq, staticBytes int64
	}
	refMap := make(map[refKey]*refAgg)

	type hSpKey struct {
		nodeID, siteID string
		hourTS         int64
		name           string
	}
	hSpMap := make(map[hSpKey]int64)

	type clKey struct{ nodeID, siteID, dayStr, cat, name string }
	clMap := make(map[clKey]int64)

	hideLocal := e.GetSettings().GlobalFilter.IsHideLocalTraffic()
	for _, ent := range entries {
		t := time.Unix(ent.Timestamp, 0)
		dayStr := t.Format("20060102")
		hourTS := (ent.Timestamp / 3600) * 3600

		// Always keep daily_ip_stats so "临时显示本机/内网请求" in IPs page works on demand,
		// while excluding local/self-IP traffic from Overview PV/UV/QPS and URI/Client/Referer rankings when HideLocalTraffic is ON.
		isHiddenLocal := hideLocal && enricher.IsLocalOrSelfTraffic(ent.RemoteIP, ent.UserAgent)

		// IP rollup
		ik := ipKey{ent.NodeID, ent.SiteID, dayStr, ent.RemoteIP}
		ia := ipMap[ik]
		if ia == nil {
			ia = &ipAgg{
				country: ent.Country, province: ent.Province, city: ent.City,
				isp: ent.ISP, spider: ent.SpiderLabel,
			}
			ipMap[ik] = ia
		}
		ia.req++
		if ent.IsPV {
			ia.pv++
		}
		ia.bytes += ent.BytesSent
		if ent.Status >= 400 {
			ia.errCnt++
		}
		if ent.Timestamp > ia.lastSeen {
			ia.lastSeen = ent.Timestamp
		}

		if isHiddenLocal {
			continue
		}

		newUV, newHourIP := e.checkNewUVAndHourIP(ent, dayStr, hourTS)

		hk := bucketKey{nodeID: ent.NodeID, siteID: ent.SiteID, hourTS: hourTS}
		ha := hourlyMap[hk]
		if ha == nil {
			ha = &statAgg{}
			hourlyMap[hk] = ha
		}
		dk := bucketKey{nodeID: ent.NodeID, siteID: ent.SiteID, dayStr: dayStr}
		da := dailyMap[dk]
		if da == nil {
			da = &statAgg{}
			dailyMap[dk] = da
		}

		for idx, agg := range []*statAgg{ha, da} {
			agg.req++
			if ent.IsPV {
				agg.pv++
			}
			if newUV {
				agg.uv++
			}
			if idx == 0 && newHourIP {
				agg.ipH++
			}
			agg.bytes += ent.BytesSent
			agg.latSum += ent.RequestTimeMs
			switch {
			case ent.Status >= 200 && ent.Status < 300:
				agg.s2++
			case ent.Status >= 300 && ent.Status < 400:
				agg.s3++
			case ent.Status >= 400 && ent.Status < 500:
				agg.s4++
			case ent.Status >= 500:
				agg.s5++
			}
			if ent.SpiderName != "" {
				agg.spider++
			}
		}

		// URI rollup (normalize path up to 256 chars)
		uPath := ent.Path
		if len(uPath) > 256 {
			uPath = uPath[:256]
		}
		uk := uriKey{ent.NodeID, ent.SiteID, dayStr, uPath}
		ua := uriMap[uk]
		if ua == nil {
			ua = &uriAgg{}
			uriMap[uk] = ua
		}
		ua.req++
		if ent.IsPV {
			ua.pv++
		}
		ua.bytes += ent.BytesSent
		if ent.Status >= 400 && ent.Status < 500 {
			ua.e4++
		} else if ent.Status >= 500 {
			ua.e5++
		}
		ua.latSum += ent.RequestTimeMs
		if ent.RequestTimeMs > ua.maxLat {
			ua.maxLat = ent.RequestTimeMs
		}

		// Spider rollup (with true vs fake spider accounting)
		if ent.SpiderName != "" {
			sk := spKey{ent.NodeID, ent.SiteID, dayStr, ent.SpiderName}
			sa := spMap[sk]
			if sa == nil {
				sa = &spAgg{label: ent.SpiderLabel}
				spMap[sk] = sa
			}
			sa.req++
			if ent.SpiderVerified == -1 {
				sa.fakeReq++
				fk := fakeSpKey{ent.NodeID, ent.SiteID, dayStr, ent.RemoteIP}
				fa := fakeSpMap[fk]
				if fa == nil {
					fa = &fakeSpAgg{
						claimed: ent.SpiderLabel, country: ent.Country,
						province: ent.Province, isp: ent.ISP,
					}
					fakeSpMap[fk] = fa
				}
				fa.req++
				if ent.Timestamp > fa.lastSeen {
					fa.lastSeen = ent.Timestamp
				}
			} else {
				sa.verReq++
			}
			sa.bytes += ent.BytesSent
			switch {
			case ent.Status >= 200 && ent.Status < 300:
				sa.s2++
			case ent.Status >= 300 && ent.Status < 400:
				sa.s3++
			case ent.Status >= 400 && ent.Status < 500:
				sa.s4++
			case ent.Status >= 500:
				sa.s5++
			}
			hSpMap[hSpKey{ent.NodeID, ent.SiteID, hourTS, ent.SpiderName}]++
		}

		// Referer & Hotlink rollup
		refDom := extractRefererDomain(ent.Referer)
		rk := refKey{ent.NodeID, ent.SiteID, dayStr, refDom}
		ra := refMap[rk]
		if ra == nil {
			ra = &refAgg{}
			refMap[rk] = ra
		}
		ra.req++
		ra.bytes += ent.BytesSent
		if !ent.IsPV {
			ra.staticReq++
			ra.staticBytes += ent.BytesSent
		}

		// Client rollup (Device, OS, Browser)
		clMap[clKey{ent.NodeID, ent.SiteID, dayStr, "device", ent.DeviceType}]++
		if ent.DeviceType == "PC" || ent.DeviceType == "Mobile" {
			clMap[clKey{ent.NodeID, ent.SiteID, dayStr, "os", ent.OS}]++
			clMap[clKey{ent.NodeID, ent.SiteID, dayStr, "browser", ent.Browser}]++
		}
	}

	tx, err := e.statsDB.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()

	for k, a := range hourlyMap {
		_, _ = tx.Exec(`INSERT INTO hourly_stats (
			node_id, site_id, hour_ts, requests, pv, uv, ip_count, bytes_sent, s2xx, s3xx, s4xx, s5xx, spider_count, latency_sum_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, hour_ts) DO UPDATE SET
			requests=requests+excluded.requests, pv=pv+excluded.pv, uv=uv+excluded.uv,
			ip_count=ip_count+excluded.ip_count, bytes_sent=bytes_sent+excluded.bytes_sent,
			s2xx=s2xx+excluded.s2xx, s3xx=s3xx+excluded.s3xx, s4xx=s4xx+excluded.s4xx, s5xx=s5xx+excluded.s5xx,
			spider_count=spider_count+excluded.spider_count, latency_sum_ms=latency_sum_ms+excluded.latency_sum_ms`,
			k.nodeID, k.siteID, k.hourTS, a.req, a.pv, a.uv, a.ipH, a.bytes, a.s2, a.s3, a.s4, a.s5, a.spider, a.latSum)
	}

	for k, a := range dailyMap {
		_, _ = tx.Exec(`INSERT INTO daily_stats (
			node_id, site_id, day_str, requests, pv, uv, ip_count, bytes_sent, s2xx, s3xx, s4xx, s5xx, spider_count, latency_sum_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str) DO UPDATE SET
			requests=requests+excluded.requests, pv=pv+excluded.pv, uv=uv+excluded.uv,
			bytes_sent=bytes_sent+excluded.bytes_sent,
			s2xx=s2xx+excluded.s2xx, s3xx=s3xx+excluded.s3xx, s4xx=s4xx+excluded.s4xx, s5xx=s5xx+excluded.s5xx,
			spider_count=spider_count+excluded.spider_count, latency_sum_ms=latency_sum_ms+excluded.latency_sum_ms`,
			k.nodeID, k.siteID, k.dayStr, a.req, a.pv, a.uv, 0, a.bytes, a.s2, a.s3, a.s4, a.s5, a.spider, a.latSum)
	}

	for k, a := range ipMap {
		_, _ = tx.Exec(`INSERT INTO daily_ip_stats (
			node_id, site_id, day_str, ip, country, province, city, isp, spider_name, requests, pv, bytes_sent, error_count, last_seen
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str, ip) DO UPDATE SET
			requests=requests+excluded.requests, pv=pv+excluded.pv, bytes_sent=bytes_sent+excluded.bytes_sent,
			error_count=error_count+excluded.error_count,
			last_seen=CASE WHEN excluded.last_seen > last_seen THEN excluded.last_seen ELSE last_seen END`,
			k.nodeID, k.siteID, k.dayStr, k.ip, a.country, a.province, a.city, a.isp, a.spider, a.req, a.pv, a.bytes, a.errCnt, a.lastSeen)
	}

	for k, a := range uriMap {
		_, _ = tx.Exec(`INSERT INTO daily_uri_stats (
			node_id, site_id, day_str, uri, requests, pv, bytes_sent, error_4xx, error_5xx, latency_sum_ms, max_latency_ms
		) VALUES (?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str, uri) DO UPDATE SET
			requests=requests+excluded.requests, pv=pv+excluded.pv, bytes_sent=bytes_sent+excluded.bytes_sent,
			error_4xx=error_4xx+excluded.error_4xx, error_5xx=error_5xx+excluded.error_5xx,
			latency_sum_ms=latency_sum_ms+excluded.latency_sum_ms,
			max_latency_ms=CASE WHEN excluded.max_latency_ms > max_latency_ms THEN excluded.max_latency_ms ELSE max_latency_ms END`,
			k.nodeID, k.siteID, k.dayStr, k.uri, a.req, a.pv, a.bytes, a.e4, a.e5, a.latSum, a.maxLat)
	}

	for k, a := range spMap {
		_, _ = tx.Exec(`INSERT INTO daily_spider_stats (
			node_id, site_id, day_str, spider_name, spider_label, requests, verified_requests, fake_requests, bytes_sent, s2xx, s3xx, s4xx, s5xx
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str, spider_name) DO UPDATE SET
			requests=requests+excluded.requests,
			verified_requests=verified_requests+excluded.verified_requests,
			fake_requests=fake_requests+excluded.fake_requests,
			bytes_sent=bytes_sent+excluded.bytes_sent,
			s2xx=s2xx+excluded.s2xx, s3xx=s3xx+excluded.s3xx, s4xx=s4xx+excluded.s4xx, s5xx=s5xx+excluded.s5xx`,
			k.nodeID, k.siteID, k.dayStr, k.name, a.label, a.req, a.verReq, a.fakeReq, a.bytes, a.s2, a.s3, a.s4, a.s5)
	}

	for k, a := range fakeSpMap {
		_, _ = tx.Exec(`INSERT INTO daily_fake_spiders (
			node_id, site_id, day_str, ip, claimed_name, country, province, isp, requests, last_seen
		) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str, ip) DO UPDATE SET
			requests=requests+excluded.requests,
			last_seen=CASE WHEN excluded.last_seen > last_seen THEN excluded.last_seen ELSE last_seen END`,
			k.nodeID, k.siteID, k.dayStr, k.ip, a.claimed, a.country, a.province, a.isp, a.req, a.lastSeen)
	}

	for k, a := range refMap {
		_, _ = tx.Exec(`INSERT INTO daily_referer_stats (
			node_id, site_id, day_str, ref_domain, requests, bytes_sent, static_requests, static_bytes
		) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(node_id, site_id, day_str, ref_domain) DO UPDATE SET
			requests=requests+excluded.requests, bytes_sent=bytes_sent+excluded.bytes_sent,
			static_requests=static_requests+excluded.static_requests, static_bytes=static_bytes+excluded.static_bytes`,
			k.nodeID, k.siteID, k.dayStr, k.domain, a.req, a.bytes, a.staticReq, a.staticBytes)
	}

	for k, cnt := range hSpMap {
		_, _ = tx.Exec(`INSERT INTO hourly_spider_stats (node_id, site_id, hour_ts, spider_name, requests)
		VALUES (?,?,?,?,?) ON CONFLICT(node_id, site_id, hour_ts, spider_name) DO UPDATE SET requests=requests+excluded.requests`,
			k.nodeID, k.siteID, k.hourTS, k.name, cnt)
	}

	for k, cnt := range clMap {
		_, _ = tx.Exec(`INSERT INTO daily_client_stats (node_id, site_id, day_str, category, name, requests)
		VALUES (?,?,?,?,?,?) ON CONFLICT(node_id, site_id, day_str, category, name) DO UPDATE SET requests=requests+excluded.requests`,
			k.nodeID, k.siteID, k.dayStr, k.cat, k.name, cnt)
	}

	// Refresh exact daily_stats.ip_count from daily_ip_stats for touched days
	for dk := range dailyMap {
		_, _ = tx.Exec(`UPDATE daily_stats SET ip_count = (
			SELECT COUNT(*) FROM daily_ip_stats WHERE node_id=? AND site_id=? AND day_str=?
		) WHERE node_id=? AND site_id=? AND day_str=?`,
			dk.nodeID, dk.siteID, dk.dayStr, dk.nodeID, dk.siteID, dk.dayStr)
	}

	_ = tx.Commit()
}

// EnforceRetentionAndDiskGuard deletes expired daily shards and triggers emergency disk watermark cleanup.
func (e *Engine) EnforceRetentionAndDiskGuard() (removedShards []string) {
	settings := e.GetSettings()
	retDays := settings.GlobalFilter.RetentionDays
	if retDays <= 0 {
		retDays = 30
	}
	cutoffDay := time.Now().AddDate(0, 0, -retDays).Format("20060102")
	todayStr := time.Now().Format("20060102")

	entries, err := os.ReadDir(e.logsDir)
	if err != nil {
		return nil
	}

	var shardDays []string
	for _, de := range entries {
		name := de.Name()
		if strings.HasPrefix(name, "logs_") && strings.HasSuffix(name, ".db") && len(name) == 16 {
			day := name[5:13]
			shardDays = append(shardDays, day)
		}
	}
	sort.Strings(shardDays)

	removeDay := func(day string) {
		e.shardMu.Lock()
		if db, ok := e.shards[day]; ok {
			_ = db.Close()
			delete(e.shards, day)
		}
		e.shardMu.Unlock()

		base := filepath.Join(e.logsDir, fmt.Sprintf("logs_%s.db", day))
		_ = os.Remove(base)
		_ = os.Remove(base + "-wal")
		_ = os.Remove(base + "-shm")
		removedShards = append(removedShards, day)
	}

	// 1. Delete shards older than RetentionDays
	var remaining []string
	for _, day := range shardDays {
		if day < cutoffDay && day != todayStr {
			removeDay(day)
		} else {
			remaining = append(remaining, day)
		}
	}

	// Also clean up old rollup metrics older than max(RetentionDays, 180) days
	rollupCutoff := time.Now().AddDate(0, 0, -maxInt(retDays, 180))
	rollupDay := rollupCutoff.Format("20060102")
	rollupTS := rollupCutoff.Unix()
	_, _ = e.statsDB.Exec(`DELETE FROM hourly_stats WHERE hour_ts < ?`, rollupTS)
	_, _ = e.statsDB.Exec(`DELETE FROM hourly_spider_stats WHERE hour_ts < ?`, rollupTS)
	_, _ = e.statsDB.Exec(`DELETE FROM daily_ip_stats WHERE day_str < ?`, rollupDay)
	_, _ = e.statsDB.Exec(`DELETE FROM daily_uri_stats WHERE day_str < ?`, rollupDay)
	_, _ = e.statsDB.Exec(`DELETE FROM security_events WHERE ts < ?`, rollupTS)

	// 2. Disk watermark circuit breaker: auto-remove oldest shard if disk gets critically low
	minFreeBytes := uint64(settings.GlobalFilter.DiskMinFreeGB) * 1024 * 1024 * 1024
	minFreePct := float64(settings.GlobalFilter.DiskMinFreePct)

	for _, day := range remaining {
		if day == todayStr {
			break // Never delete today's active shard
		}
		total, free, err := GetDiskUsage(e.dataDir)
		if err != nil || total == 0 {
			break
		}
		freePct := float64(free) * 100.0 / float64(total)
		if (minFreeBytes > 0 && free < minFreeBytes) || (minFreePct > 0 && freePct < minFreePct) {
			log.Printf("[disk-guard] low disk space (free %.2f GB / %.1f%%), purging shard %s", float64(free)/1e9, freePct, day)
			removeDay(day)
		} else {
			break
		}
	}
	return removedShards
}

func (e *Engine) Close() {
	close(e.stopCh)
	e.wg.Wait()

	e.shardMu.Lock()
	for _, db := range e.shards {
		_ = db.Close()
	}
	e.shards = make(map[string]*sql.DB)
	e.shardMu.Unlock()

	if e.statsDB != nil {
		_ = e.statsDB.Close()
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
