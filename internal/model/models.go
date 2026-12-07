package model

import "time"

// PanelSettings stores panel-level security, network, alerting, and global monitoring configurations.
type PanelSettings struct {
	BrandName             string         `json:"brand_name"`
	Initialized           bool           `json:"initialized"`
	BaotaCompatMode       bool           `json:"baota_compat_mode"`
	BaotaCDNRealIPEnabled bool           `json:"baota_cdn_realip_enabled"`
	CustomCDNBlocks       []string       `json:"custom_cdn_blocks"`
	ListenAddr            string         `json:"listen_addr"`
	BindLocalOnly         bool           `json:"bind_local_only"` // 127.0.0.1 only (for Nginx/Apache reverse proxy)
	Port                  int            `json:"port"`
	PanelDomain           string         `json:"panel_domain"`    // Optional bound domain (empty = IP:Port access)
	BlockDirectIP         bool           `json:"block_direct_ip"` // Reject raw public IP Host access when PanelDomain is set
	SecurityEntrance      string         `json:"security_entrance"`
	AdminUser             string         `json:"admin_user"`
	PasswordHash          string         `json:"-"`
	JWTSecret             string         `json:"-"`
	TOTPEnabled           bool           `json:"totp_enabled"`
	TOTPSecret            string         `json:"-"`
	EnableHTTPS           bool           `json:"enable_https"`
	AutoSelfSignedTLS     bool           `json:"auto_self_signed_tls"`
	TLSCertFile           string         `json:"tls_cert_file"`
	TLSKeyFile            string         `json:"tls_key_file"`
	AgentToken            string         `json:"agent_token"`
	GlobalFilter          FilterRule     `json:"global_filter"`
	WhitelistIPs          []string       `json:"whitelist_ips"`
	TrustedCDN            bool           `json:"trusted_cdn"`
	SMTP                  SMTPConfig     `json:"smtp"`
	Security              SecurityPolicy `json:"security"`
	Webhook               WebhookConfig  `json:"webhook"`
	Update                UpdateConfig   `json:"update"`
}

// UpdateConfig stores private GitHub Release repository and read-only token for 1-click self-update.
type UpdateConfig struct {
	Repo  string `json:"repo"`  // Default "TraceTL/Trace-SUR"
	Token string `json:"token"` // Fine-grained Read-only GitHub PAT
	Proxy string `json:"proxy"` // Optional private reverse proxy prefix
}

// SecurityPolicy configures L3/L4/L7 CC & DDoS detection, passive WAF, SSH guard, SSL checks, and auto-mitigation.
type SecurityPolicy struct {
	EnableWAFDetect        bool     `json:"enable_waf_detect"`
	EnableCCDetect         bool     `json:"enable_cc_detect"`
	SensitivityLevel       string   `json:"sensitivity_level"`     // "relaxed" | "balanced" | "strict"
	CCWindowSec            int      `json:"cc_window_sec"`         // Default 10s
	CCThresholdReqs        int      `json:"cc_threshold_reqs"`     // Default 120
	CCBurstCapacity        int      `json:"cc_burst_capacity"`     // CrowdSec token-bucket burst allowance (default 60)
	CCSustainedQPS         float64  `json:"cc_sustained_qps"`      // Sustained refill rate per IP (default 12.0 req/s)
	WAFScoreThreshold      int      `json:"waf_score_threshold"`   // OWASP CRS anomaly score threshold (default 5)
	EnableCMSExclusions    bool     `json:"enable_cms_exclusions"` // WordPress / phpMyAdmin / Halo / Typecho exclusions
	SYNFloodThreshold      int      `json:"syn_flood_threshold"`   // Default 128 SYN_RECV sockets
	AutoMitigate           bool     `json:"auto_mitigate"`         // Auto-ban via kernel firewall on threshold breach
	AutoBanDurationSec     int64    `json:"auto_ban_duration_sec"` // Default 3600s
	WAFAutoBanHits         int      `json:"waf_auto_ban_hits"`     // Default 5 high-risk WAF payloads -> auto-ban
	EnableSSHGuard         bool     `json:"enable_ssh_guard"`      // Monitor /var/log/auth.log, /var/log/secure & journald
	EnableSSHPortBlock     bool     `json:"enable_ssh_port_block"` // Legacy alias (synced with SSHAutoBan)
	SSHAutoBan             bool     `json:"ssh_auto_ban"`          // Independent SSH brute-force auto-ban (default true)
	SSHTieredBan           bool     `json:"ssh_tiered_ban"`        // Progressive recidive ban: 15m -> 2h -> 24h (default true)
	SSHMaxFails            int      `json:"ssh_max_fails"`         // Default 5 failed logins -> auto-ban
	SSLWarnDays            int      `json:"ssl_warn_days"`         // Default 14 days
	DefendedRegion         string   `json:"defended_region"`       // Map flyline destination
	GeoBlockMode           string   `json:"geo_block_mode"`        // "off" | "block_overseas" | "block_list" | "allow_list"
	GeoCountries           []string `json:"geo_countries"`         // Target countries/provinces
	GeoAllowSpiders        bool     `json:"geo_allow_spiders"`     // Auto-exempt verified Googlebot/Bingbot from Geo block
	AutoBlockFakeSpider    bool     `json:"auto_block_fake_spider"`
	EnableUptimeCheck      bool     `json:"enable_uptime_check"`
	TamperKeywords         []string `json:"tamper_keywords"`
	EmergencyMode          string   `json:"emergency_mode"` // "auto" | "forced_on" | "forced_off"
	EmergencyPauseAllBans  bool     `json:"emergency_pause_all_bans"`
	UnderAttackQPS         float64  `json:"under_attack_qps"`                    // Default 150 req/s
	UnderAttackCPU         float64  `json:"under_attack_cpu"`                    // Default 85%
	EnableCloudRules       bool     `json:"enable_cloud_rules"`                  // Auto hot-update Cloud CVE & OWASP CRS feed
	CloudRuleFeedURL       string   `json:"cloud_rule_feed_url"`                 // Optional custom mirror URL
	EnableWebshellScan     bool     `json:"enable_webshell_scan"`                // Webroot webshell monitor
	WebshellDirs           []string `json:"webshell_dirs"`                       // Monitored directories (auto-includes site roots)
	BanScoreThreshold      int      `json:"ban_score_threshold"`                 // 10-min rolling risk score threshold (default 10)
	EnableTieredAutoBan    bool     `json:"enable_tiered_auto_ban"`              // 15m -> 2h -> 24h -> 7d progressive auto-ban
	EnablePHPProtection    bool     `json:"enable_php_protection"`               // HTTP-layer PHP injection & upload protection
	AutoQuarantineWebshell bool     `json:"auto_quarantine_webshell"`            // Auto-quarantine critical backdoors into vault
	EnableWebServerBlock   bool     `json:"enable_web_server_block"`             // Sync active bans to Nginx/Apache 00_trace_waf_block.conf (for CDN real-IP 403)
	EnableLoginBruteDetect *bool    `json:"enable_login_brute_detect,omitempty"` // Detect slow auth stuffing & 404 dir scans (default true)
}

func (s SecurityPolicy) IsLoginBruteDetectEnabled() bool {
	return s.EnableLoginBruteDetect == nil || *s.EnableLoginBruteDetect
}

// WebhookConfig configures instant push alerts across Telegram, WeCom, DingTalk, and Feishu.
type WebhookConfig struct {
	Enabled          bool   `json:"enabled"`
	CooldownSec      int    `json:"cooldown_sec"`
	TelegramBotToken string `json:"telegram_bot_token"`
	TelegramChatID   string `json:"telegram_chat_id"`
	TelegramAPIBase  string `json:"telegram_api_base"`
	WeComWebhook     string `json:"wecom_webhook"`
	DingTalkWebhook  string `json:"dingtalk_webhook"`
	DingTalkSecret   string `json:"dingtalk_secret"`
	FeishuWebhook    string `json:"feishu_webhook"`
	FeishuSecret     string `json:"feishu_secret"`
	OnCCAttack       bool   `json:"on_cc_attack"`
	OnWebVuln        bool   `json:"on_web_vuln"`
	On5xxSpike       bool   `json:"on_5xx_spike"`
	OnSSLExpiry      bool   `json:"on_ssl_expiry"`
	OnSSHBrute       bool   `json:"on_ssh_brute"`
}

// SecurityEvent represents a detected CC/DDoS flood, passive WAF exploit attempt, or SSH brute-force attack.
type SecurityEvent struct {
	ID             int64  `json:"id"`
	Timestamp      int64  `json:"timestamp"`
	NodeID         string `json:"node_id"`
	SiteID         string `json:"site_id"`
	SiteName       string `json:"site_name"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	AttackLabel    string `json:"attack_label"`
	RuleID         string `json:"rule_id"`
	AnomalyScore   int    `json:"anomaly_score"`
	ScoreBreakdown string `json:"score_breakdown"`
	SourceIP       string `json:"source_ip"`
	Country        string `json:"country"`
	Province       string `json:"province"`
	City           string `json:"city"`
	ISP            string `json:"isp"`
	Method         string `json:"method"`
	TargetURI      string `json:"target_uri"`
	UserAgent      string `json:"user_agent"`
	PayloadSnippet string `json:"payload_snippet"`
	AutoBanned     bool   `json:"auto_banned"`
	RequestBlocked bool   `json:"request_blocked,omitempty"`
	HitCount       int64  `json:"hit_count"`
}

// CustomDefenseRule represents a user-defined multi-condition allow/alert/block defense rule.
type CustomDefenseRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
	Field       string `json:"field"`    // "uri"|"query"|"ua"|"ip"|"referer"|"method"|"post_body"|"country"|"province"
	Operator    string `json:"operator"` // "contains"|"not_contains"|"equals"|"prefix"|"regex"
	Pattern     string `json:"pattern"`
	WindowSec   int    `json:"window_sec"`   // 0 = immediate; >0 = sliding rate window
	Threshold   int    `json:"threshold"`    // >=1 hits in WindowSec
	Action      string `json:"action"`       // "allow" | "alert" | "block"
	BanDuration int64  `json:"ban_duration"` // seconds (0 = permanent)
	HitCount    int64  `json:"hit_count"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// WhitelistEntry manages IP/CIDR and URL path exemptions with full audit metadata and 1-click removal.
type WhitelistEntry struct {
	ID        string `json:"id"`
	Type      string `json:"type"`  // "ip" | "uri"
	Value     string `json:"value"` // e.g. "203.0.113.8" or "203.0.113.0/24" or "/api/webhook/notify"
	Remark    string `json:"remark"`
	Source    string `json:"source"` // "manual" | "security_event" | "system"
	CreatedAt int64  `json:"created_at"`
}

// BaotaEnvStatus describes host Baota Panel compatibility state and CDN real_ip integration.
type BaotaEnvStatus struct {
	Detected               bool   `json:"detected"`
	CompatEnabled          bool   `json:"compat_enabled"`
	PanelDir               string `json:"panel_dir"`
	PanelPort              int    `json:"panel_port"`
	SSHPort                int    `json:"ssh_port"`
	VhostDir               string `json:"vhost_dir"`
	LogsDir                string `json:"logs_dir"`
	CDNRealIPConfPath      string `json:"cdn_realip_conf_path"`
	CDNRealIPActive        bool   `json:"cdn_realip_active"`
	EmergencyLimitConfPath string `json:"emergency_limit_conf_path"`
	EmergencyLimitActive   bool   `json:"emergency_limit_active"`
	DirectCDNHits          int64  `json:"direct_cdn_hits"`
	WebServer              string `json:"web_server"` // "nginx" | "apache" | "both" | "none"
	NginxDetected          bool   `json:"nginx_detected"`
	ApacheDetected         bool   `json:"apache_detected"`
	NginxConfDir           string `json:"nginx_conf_dir"`
	ApacheConfDir          string `json:"apache_conf_dir"`
	PanelProxyConfPath     string `json:"panel_proxy_conf_path"`
	PanelProxyActive       bool   `json:"panel_proxy_active"`
	WAFBlockConfPath       string `json:"waf_block_conf_path"`
	WAFBlockActive         bool   `json:"waf_block_active"`
}

// AdminAuditEntry records panel logins, 2FA events, emergency toggles, and configuration changes.
type AdminAuditEntry struct {
	ID        int64  `json:"id"`
	Timestamp int64  `json:"timestamp"`
	Username  string `json:"username"`
	IP        string `json:"ip"`
	Action    string `json:"action"`
	Detail    string `json:"detail"`
	Status    string `json:"status"` // "ok" | "fail" | "warn"
}

// WebshellFinding records a detected suspicious script under webroot directories.
type WebshellFinding struct {
	ID           string `json:"id"`
	FilePath     string `json:"file_path"`
	RuleName     string `json:"rule_name"`
	Severity     string `json:"severity"`
	Snippet      string `json:"snippet"`
	SHA256       string `json:"sha256,omitempty"`
	Status       string `json:"status"` // "active" | "quarantined" | "restored" | "whitelisted"
	QuarantineID string `json:"quarantine_id,omitempty"`
	ModTime      int64  `json:"mod_time"`
	SizeBytes    int64  `json:"size_bytes"`
	DetectedAt   int64  `json:"detected_at"`
}

// QuarantineRecord stores metadata of a file isolated into the server quarantine vault (never deleted without admin action).
type QuarantineRecord struct {
	ID            string `json:"id"`
	OrigPath      string `json:"orig_path"`
	VaultPath     string `json:"vault_path"`
	SHA256        string `json:"sha256"`
	FileMode      uint32 `json:"file_mode"`
	SizeBytes     int64  `json:"size_bytes"`
	RuleName      string `json:"rule_name"`
	Severity      string `json:"severity"`
	Snippet       string `json:"snippet"`
	QuarantinedAt int64  `json:"quarantined_at"`
	Status        string `json:"status"` // "quarantined" | "restored"
	AutoAction    bool   `json:"auto_action"`
}

// FileWhitelistEntry exempts a trusted file path or SHA256 digest from malware scanning and quarantine.
type FileWhitelistEntry struct {
	ID        string `json:"id"`
	MatchType string `json:"match_type"` // "path" | "sha256"
	Value     string `json:"value"`
	Remark    string `json:"remark"`
	CreatedAt int64  `json:"created_at"`
}

// CloudRulesStatus describes the live ProjectDiscovery Nuclei + OWASP CRS + Malware signature rule engine state.
type CloudRulesStatus struct {
	Version        string `json:"version"`
	RuleCount      int    `json:"rule_count"`
	ScannerCount   int    `json:"scanner_count"`
	NucleiCVEs     int    `json:"nuclei_cves"`
	NucleiWebRules int    `json:"nuclei_web_rules"`
	CRSDictCount   int    `json:"crs_dict_count"`
	MalwareSigs    int    `json:"malware_sigs"`
	PHPRules       int    `json:"php_rules"`
	LastSyncAt     int64  `json:"last_sync_at"`
	Source         string `json:"source"`
	LastError      string `json:"last_error,omitempty"`
}

// NetworkTelemetry holds real-time L3/L4 host NIC throughput and TCP state metrics for DDoS detection.
type NetworkTelemetry struct {
	Timestamp        int64             `json:"timestamp"`
	RxMbps           float64           `json:"rx_mbps"`
	TxMbps           float64           `json:"tx_mbps"`
	RxPPS            int64             `json:"rx_pps"`
	TxPPS            int64             `json:"tx_pps"`
	SynRecvCount     int               `json:"syn_recv_count"`
	EstablishedCount int               `json:"established_count"`
	TimeWaitCount    int               `json:"time_wait_count"`
	ActiveCCHosts    int               `json:"active_cc_hosts"`
	UnderSYNFlood    bool              `json:"under_syn_flood"`
	UnderCCAttack    bool              `json:"under_cc_attack"`
	TopSynIPs        []string          `json:"top_syn_ips"`
	RecentNetPoints  []NetHistoryPoint `json:"recent_net_points"`
}

type NetHistoryPoint struct {
	Time     string  `json:"time"`
	RxMbps   float64 `json:"rx_mbps"`
	TxMbps   float64 `json:"tx_mbps"`
	SynRecv  int     `json:"syn_recv"`
	CCPeakIP int     `json:"cc_peak_ip"`
}

// SSLCertStatus tracks TLS certificate validity and remaining days for monitored HTTPS sites.
type SSLCertStatus struct {
	SiteID        string `json:"site_id"`
	SiteName      string `json:"site_name"`
	Domain        string `json:"domain"`
	Valid         bool   `json:"valid"`
	Issuer        string `json:"issuer"`
	Subject       string `json:"subject"`
	NotBefore     int64  `json:"not_before"`
	NotAfter      int64  `json:"not_after"`
	DaysRemaining int    `json:"days_remaining"`
	Protocol      string `json:"protocol"`
	StatusLevel   string `json:"status_level"` // "healthy" | "warning" | "critical" | "error"
	Error         string `json:"error,omitempty"`
	CheckedAt     int64  `json:"checked_at"`
}

// FilterRule defines traffic filtering, exclusion, POST capture, and storage retention rules.
type FilterRule struct {
	MonitorEnabled     bool     `json:"monitor_enabled"`
	CountBotTraffic    bool     `json:"count_bot_traffic"`
	ExcludeExtensions  []string `json:"exclude_extensions"`
	SkipStaticLog      bool     `json:"skip_static_log"`
	ExcludeStatusCodes []int    `json:"exclude_status_codes"`
	ExcludeURLPrefixes []string `json:"exclude_url_prefixes"`
	ExcludeIPs         []string `json:"exclude_ips"`
	PostBodyMode       string   `json:"post_body_mode"`
	PostBodyMaxBytes   int      `json:"post_body_max_bytes"`
	RetentionDays      int      `json:"retention_days"`
	DiskMinFreeGB      int      `json:"disk_min_free_gb"`
	DiskMinFreePct     int      `json:"disk_min_free_pct"`
	TopRankingLimit    int      `json:"top_ranking_limit"`
	AutoRefreshSec     int      `json:"auto_refresh_sec"`
	HideLocalTraffic   *bool    `json:"hide_local_traffic,omitempty"` // Default true: hide 127.0.0.1, host self-IP, and TraceHealthMonitor probes
}

func (f FilterRule) IsHideLocalTraffic() bool {
	return f.HideLocalTraffic == nil || *f.HideLocalTraffic
}

// SMTPConfig holds email notification settings for weekly/monthly reports and real-time security alerts.
type SMTPConfig struct {
	Enabled             bool     `json:"enabled"`
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	Username            string   `json:"username"`
	Password            string   `json:"password"`
	FromEmail           string   `json:"from_email"`
	ToEmails            []string `json:"to_emails"`
	UseTLS              bool     `json:"use_tls"`
	SendWeekly          bool     `json:"send_weekly"`
	SendMonthly         bool     `json:"send_monthly"`
	AlertEnabled        bool     `json:"alert_enabled"`
	AlertToEmails       []string `json:"alert_to_emails"`
	AlertCooldownSec    int      `json:"alert_cooldown_sec"`
	AlertMaxPerHour     int      `json:"alert_max_per_hour"`
	AlertOnMalware      bool     `json:"alert_on_malware"`
	AlertOnAutoBan      bool     `json:"alert_on_auto_ban"`
	AlertOnSSHBrute     bool     `json:"alert_on_ssh_brute"`
	AlertOnUptimeTamper bool     `json:"alert_on_uptime_tamper"`
	AlertOnSSLExpiry    bool     `json:"alert_on_ssl_expiry"`
}

// NodeInfo represents a monitored server node.
type NodeInfo struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Hostname       string    `json:"hostname"`
	IP             string    `json:"ip"`
	OS             string    `json:"os"`
	Arch           string    `json:"arch"`
	Version        string    `json:"version"`
	Mode           string    `json:"mode"`
	NginxDetected  bool      `json:"nginx_detected"`
	HasLuaSupport  bool      `json:"has_lua_support"`
	NginxVersion   string    `json:"nginx_version"`
	FirewallDriver string    `json:"firewall_driver"`
	DiskTotalBytes uint64    `json:"disk_total_bytes"`
	DiskFreeBytes  uint64    `json:"disk_free_bytes"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// Site represents a monitored website discovered from Nginx or added manually.
type Site struct {
	ID              string      `json:"id"`
	NodeID          string      `json:"node_id"`
	Name            string      `json:"name"`
	Domains         []string    `json:"domains"`
	AccessLogPath   string      `json:"access_log_path"`
	ErrorLogPath    string      `json:"error_log_path"`
	ConfFilePath    string      `json:"conf_file_path"`
	RootDir         string      `json:"root_dir,omitempty"`
	ServerType      string      `json:"server_type,omitempty"` // "nginx" | "apache"
	ListenPorts     string      `json:"listen_ports"`
	SSL             bool        `json:"ssl"`
	Source          string      `json:"source"`
	Enabled         bool        `json:"enabled"`
	UseCustomFilter bool        `json:"use_custom_filter"`
	CustomFilter    *FilterRule `json:"custom_filter,omitempty"`
	CreatedAt       int64       `json:"created_at"`
	UpdatedAt       int64       `json:"updated_at"`

	Requests     int64   `json:"requests"`
	PV           int64   `json:"pv"`
	UV           int64   `json:"uv"`
	IPCount      int64   `json:"ip_count"`
	BytesSent    int64   `json:"bytes_sent"`
	Error4xx     int64   `json:"error_4xx"`
	Error5xx     int64   `json:"error_5xx"`
	SpiderCount  int64   `json:"spider_count"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	RealtimeQPS  float64 `json:"realtime_qps"`
	RealtimeBPS  float64 `json:"realtime_bps"`
}

// LogEntry represents a parsed and enriched HTTP access log record.
type LogEntry struct {
	ID             int64   `json:"id"`
	NodeID         string  `json:"node_id"`
	SiteID         string  `json:"site_id"`
	SiteName       string  `json:"site_name,omitempty"`
	Timestamp      int64   `json:"timestamp"`
	TimestampMs    int64   `json:"timestamp_ms"`
	RemoteIP       string  `json:"remote_ip"`
	RemotePort     int     `json:"remote_port"`
	XForwardedFor  string  `json:"x_forwarded_for"`
	DirectIP       string  `json:"direct_ip"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	URI            string  `json:"uri"`
	Path           string  `json:"path"`
	Protocol       string  `json:"protocol"`
	Status         int     `json:"status"`
	BytesSent      int64   `json:"bytes_sent"`
	RequestTimeMs  float64 `json:"request_time_ms"`
	Referer        string  `json:"referer"`
	UserAgent      string  `json:"user_agent"`
	PostBody       string  `json:"post_body,omitempty"`
	HasPostBody    bool    `json:"has_post_body"`
	Country        string  `json:"country"`
	Province       string  `json:"province"`
	City           string  `json:"city"`
	ISP            string  `json:"isp"`
	SpiderName     string  `json:"spider_name"`
	SpiderLabel    string  `json:"spider_label"`
	SpiderVerified int     `json:"spider_verified"` // 1 = verified true spider, -1 = spoofed fake spider, 0 = normal/unverified
	DeviceType     string  `json:"device_type"`
	OS             string  `json:"os"`
	Browser        string  `json:"browser"`
	IsPV           bool    `json:"is_pv"`
	IsLocalSelf    bool    `json:"is_local_self,omitempty"`
	UVHash         uint64  `json:"-"`
}

// OverviewStats holds top-level dashboard KPI metrics.
type OverviewStats struct {
	Requests        int64                `json:"requests"`
	PV              int64                `json:"pv"`
	UV              int64                `json:"uv"`
	IPCount         int64                `json:"ip_count"`
	BytesSent       int64                `json:"bytes_sent"`
	Error4xx        int64                `json:"error_4xx"`
	Error5xx        int64                `json:"error_5xx"`
	SpiderRequests  int64                `json:"spider_requests"`
	AvgLatencyMs    float64              `json:"avg_latency_ms"`
	RealtimeQPS     float64              `json:"realtime_qps"`
	RealtimeBPS     float64              `json:"realtime_bps"`
	PrevRequests    int64                `json:"prev_requests"`
	PrevPV          int64                `json:"prev_pv"`
	PrevUV          int64                `json:"prev_uv"`
	PrevIPCount     int64                `json:"prev_ip_count"`
	PrevBytesSent   int64                `json:"prev_bytes_sent"`
	StatusBreakdown map[string]int64     `json:"status_breakdown"`
	Trend           []TrendPoint         `json:"trend"`
	PrevTrend       []TrendPoint         `json:"prev_trend,omitempty"`
	TopProvinces    []GeoStat            `json:"top_provinces"`
	TopCountries    []GeoStat            `json:"top_countries"`
	HostMetrics     *HostResourceMetrics `json:"host_metrics,omitempty"`
}

type TrendPoint struct {
	TimeBucket   string  `json:"time_bucket"`
	Requests     int64   `json:"requests"`
	PV           int64   `json:"pv"`
	UV           int64   `json:"uv"`
	IPCount      int64   `json:"ip_count"`
	BytesSent    int64   `json:"bytes_sent"`
	Error4xx     int64   `json:"error_4xx"`
	Error5xx     int64   `json:"error_5xx"`
	SpiderCount  int64   `json:"spider_count"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
}

type SpiderStat struct {
	SpiderName       string  `json:"spider_name"`
	SpiderLabel      string  `json:"spider_label"`
	Requests         int64   `json:"requests"`
	VerifiedRequests int64   `json:"verified_requests"`
	FakeRequests     int64   `json:"fake_requests"`
	BytesSent        int64   `json:"bytes_sent"`
	Status2xx        int64   `json:"status_2xx"`
	Status3xx        int64   `json:"status_3xx"`
	Status4xx        int64   `json:"status_4xx"`
	Status5xx        int64   `json:"status_5xx"`
	Percentage       float64 `json:"percentage"`
}

type FakeSpiderRecord struct {
	IP          string `json:"ip"`
	ClaimedName string `json:"claimed_name"`
	Country     string `json:"country"`
	Province    string `json:"province"`
	ISP         string `json:"isp"`
	Requests    int64  `json:"requests"`
	LastSeen    int64  `json:"last_seen"`
	IsBlocked   bool   `json:"is_blocked"`
}

type SiteHealthStatus struct {
	SiteID         string  `json:"site_id"`
	SiteName       string  `json:"site_name"`
	ProbeURL       string  `json:"probe_url"`
	Reachable      bool    `json:"reachable"`
	StatusCode     int     `json:"status_code"`
	LatencyMs      float64 `json:"latency_ms"`
	TamperDetected bool    `json:"tamper_detected"`
	TamperKeyword  string  `json:"tamper_keyword,omitempty"`
	Error          string  `json:"error,omitempty"`
	CheckedAt      int64   `json:"checked_at"`
}

type HostResourceMetrics struct {
	CPUPercent   float64 `json:"cpu_percent"`
	MemUsedMB    uint64  `json:"mem_used_mb"`
	MemTotalMB   uint64  `json:"mem_total_mb"`
	MemPercent   float64 `json:"mem_percent"`
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
	DiskUsedPct  float64 `json:"disk_used_pct"`
	SSHLogSource string  `json:"ssh_log_source,omitempty"`
}

type RefererStat struct {
	Domain           string  `json:"domain"`
	Category         string  `json:"category"` // "direct" | "search" | "social" | "external"
	Requests         int64   `json:"requests"`
	BytesSent        int64   `json:"bytes_sent"`
	StaticRequests   int64   `json:"static_requests"`
	StaticBytes      int64   `json:"static_bytes"`
	IsHotlinkSuspect bool    `json:"is_hotlink_suspect"`
	Percentage       float64 `json:"percentage"`
}

type ClientStat struct {
	Category   string  `json:"category"`
	Name       string  `json:"name"`
	Requests   int64   `json:"requests"`
	Percentage float64 `json:"percentage"`
}

type GeoStat struct {
	Name       string  `json:"name"`
	Requests   int64   `json:"requests"`
	IPCount    int64   `json:"ip_count"`
	BytesSent  int64   `json:"bytes_sent"`
	Percentage float64 `json:"percentage"`
}

type IPStat struct {
	IP          string  `json:"ip"`
	Country     string  `json:"country"`
	Province    string  `json:"province"`
	City        string  `json:"city"`
	ISP         string  `json:"isp"`
	Requests    int64   `json:"requests"`
	PV          int64   `json:"pv"`
	BytesSent   int64   `json:"bytes_sent"`
	ErrorCount  int64   `json:"error_count"`
	SpiderName  string  `json:"spider_name"`
	LastSeen    int64   `json:"last_seen"`
	IsBlocked   bool    `json:"is_blocked"`
	IsLocalSelf bool    `json:"is_local_self"`
	Percentage  float64 `json:"percentage"`
}

type URIStat struct {
	URI          string  `json:"uri"`
	Requests     int64   `json:"requests"`
	PV           int64   `json:"pv"`
	BytesSent    int64   `json:"bytes_sent"`
	Error4xx     int64   `json:"error_4xx"`
	Error5xx     int64   `json:"error_5xx"`
	AvgLatencyMs float64 `json:"avg_latency_ms"`
	MaxLatencyMs float64 `json:"max_latency_ms"`
	Percentage   float64 `json:"percentage"`
}

type LogQueryFilter struct {
	NodeID       string  `json:"node_id"`
	SiteID       string  `json:"site_id"`
	StartTime    int64   `json:"start_time"`
	EndTime      int64   `json:"end_time"`
	IP           string  `json:"ip"`
	Method       string  `json:"method"`
	Status       string  `json:"status"`
	URIKeyword   string  `json:"uri_keyword"`
	Domain       string  `json:"domain"`
	Spider       string  `json:"spider"`
	UAKeyword    string  `json:"ua_keyword"`
	Referer      string  `json:"referer"`
	MinLatencyMs float64 `json:"min_latency_ms"`
	OnlyPostBody bool    `json:"only_post_body"`
	Location     string  `json:"location"`
	ShowLocal    bool    `json:"show_local"`
	Page         int     `json:"page"`
	PageSize     int     `json:"page_size"`
}

// IPQueryFilter configures multi-dimensional filtering for Top IPs & Geo queries.
type IPQueryFilter struct {
	SortBy    string
	SearchIP  string
	Location  string
	ISP       string
	Role      string // "all" | "human" | "spider" | "blocked"
	ShowLocal bool
	Limit     int
}

type BlockedIP struct {
	IP              string           `json:"ip"`
	Reason          string           `json:"reason"`
	SiteID          string           `json:"site_id"`
	Backend         string           `json:"backend"`
	CreatedAt       int64            `json:"created_at"`
	ExpiresAt       int64            `json:"expires_at"`
	CreatedBy       string           `json:"created_by"`
	KernelDriver    string           `json:"kernel_driver,omitempty"`
	KernelPorts     []int            `json:"kernel_ports,omitempty"`
	RuleEnforcement *RuleEnforcement `json:"enforcement,omitempty"`
}

type RuleEnforcement struct {
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
}

// BanHistoryRecord preserves the full lifecycle of every automatic or manual IP ban.
type BanHistoryRecord struct {
	ID              int64            `json:"id"`
	IP              string           `json:"ip"`
	Country         string           `json:"country"`
	Province        string           `json:"province"`
	City            string           `json:"city"`
	ISP             string           `json:"isp"`
	SourceType      string           `json:"source_type"` // "score_auto"|"cc_flood"|"ssh_brute"|"geo_block"|"brute_scan"|"custom_rule"|"manual"
	Reason          string           `json:"reason"`
	SiteID          string           `json:"site_id"`
	Backend         string           `json:"backend"`
	StrikeCount     int              `json:"strike_count"`
	TotalBanCount   int              `json:"total_ban_count"`
	CreatedAt       int64            `json:"created_at"`
	ExpiresAt       int64            `json:"expires_at"`
	UnblockedAt     int64            `json:"unblocked_at"`
	Status          string           `json:"status"` // "active"|"expired"|"manual_unblock"|"whitelist_unblock"
	UnblockNote     string           `json:"unblock_note"`
	RuleEnforcement *RuleEnforcement `json:"enforcement,omitempty"`
}

// SystemChangeLedger records every host-level modification Trace made so uninstall can restore cleanly.
type SystemChangeLedger struct {
	OpenedFirewallPorts []string `json:"opened_firewall_ports"`
	WebConfFiles        []string `json:"web_conf_files"`
	PrevTCPSynCookies   string   `json:"prev_tcp_syncookies,omitempty"`
}

type ErrorLogLine struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	ClientIP  string `json:"client_ip"`
	Server    string `json:"server"`
	Request   string `json:"request"`
	Upstream  string `json:"upstream"`
	Message   string `json:"message"`
	Raw       string `json:"raw"`
}

type ReportRecord struct {
	ID          string        `json:"id"`
	PeriodType  string        `json:"period_type"`
	PeriodLabel string        `json:"period_label"`
	SiteID      string        `json:"site_id"`
	SiteName    string        `json:"site_name"`
	StartTime   int64         `json:"start_time"`
	EndTime     int64         `json:"end_time"`
	Data        ReportSummary `json:"data"`
	CreatedAt   int64         `json:"created_at"`
	EmailedAt   int64         `json:"emailed_at"`
}

type ReportSummary struct {
	Requests       int64        `json:"requests"`
	PV             int64        `json:"pv"`
	UV             int64        `json:"uv"`
	IPCount        int64        `json:"ip_count"`
	BytesSent      int64        `json:"bytes_sent"`
	Error4xx       int64        `json:"error_4xx"`
	Error5xx       int64        `json:"error_5xx"`
	SpiderRequests int64        `json:"spider_requests"`
	AvgLatencyMs   float64      `json:"avg_latency_ms"`
	QoQRequestsPct float64      `json:"qoq_requests_pct"`
	QoQPVPct       float64      `json:"qoq_pv_pct"`
	QoQUVPct       float64      `json:"qoq_uv_pct"`
	QoQBytesPct    float64      `json:"qoq_bytes_pct"`
	HealthScore    int          `json:"health_score"`
	PeakBucket     string       `json:"peak_bucket"`
	PeakRequests   int64        `json:"peak_requests"`
	DailyTrend     []TrendPoint `json:"daily_trend"`
	TopURIs        []URIStat    `json:"top_uris"`
	TopSpiders     []SpiderStat `json:"top_spiders"`
	TopRegions     []GeoStat    `json:"top_regions"`
	TopErrorURIs   []URIStat    `json:"top_error_uris"`
}
