package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"trace-panel/internal/baota"
	"trace-panel/internal/enricher"
	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

// Manager manages zero-Nginx-intrusion IP/CIDR blocking via Linux kernel firewalls
// with 4-layer anti-lockout guarantees:
//  1. All 5 backends (ipset, nftables, iptables, ufw, firewalld) strictly scope Web drops to TCP 80/443;
//  2. Top-priority allow-set & 24h dynamic logged-in admin IP protection;
//  3. Full Whitelist DB + CDN edge node immunity;
//  4. Physically isolated, strictly time-capped SSH brute-force jail (trace_ssh_drop).
type Manager struct {
	store          *storage.Engine
	locator        *enricher.IPLocator
	mu             sync.Mutex
	backend        string // "ipset" | "nftables" | "iptables" | "ufw" | "firewalld" | "simulated"
	adminProtected map[string]int64
	sshJailPort    int
	webSyncTimer   *time.Timer
	webSyncMu      sync.Mutex
	stopCh         chan struct{}
}

func (m *Manager) SetLocator(l *enricher.IPLocator) {
	m.mu.Lock()
	m.locator = l
	m.mu.Unlock()
}

func NewManager(store *storage.Engine) *Manager {
	m := &Manager{
		store:          store,
		backend:        detectFirewallBackend(),
		adminProtected: make(map[string]int64),
		stopCh:         make(chan struct{}),
	}
	m.loadInstallBootAdminIP()
	m.initChainOrSet()
	m.restorePersistedRules()
	m.scheduleWebBlockSync()
	go m.reaperLoop()
	return m
}

func detectFirewallBackend() string {
	if runtime.GOOS != "linux" {
		return "simulated"
	}
	// If ufw or firewalld is actively managing the host, prefer their native port-scoped rules or ipset/nftables
	if _, err := exec.LookPath("ipset"); err == nil {
		if _, err2 := exec.LookPath("iptables"); err2 == nil {
			return "ipset"
		}
	}
	if _, err := exec.LookPath("nft"); err == nil {
		if _, err2 := exec.Command("nft", "list", "tables").CombinedOutput(); err2 == nil {
			return "nftables"
		}
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		if out, err2 := exec.Command("ufw", "status").CombinedOutput(); err2 == nil && strings.Contains(string(out), "Status: active") {
			return "ufw"
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if exec.Command("systemctl", "is-active", "--quiet", "firewalld").Run() == nil {
			return "firewalld"
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return "iptables"
	}
	return "simulated"
}

func (m *Manager) Backend() string {
	return m.backend
}

// loadInstallBootAdminIP auto-whitelists the SSH client IP captured during install.sh execution.
func (m *Manager) loadInstallBootAdminIP() {
	if m.store == nil || m.store.DataDir() == "" {
		return
	}
	f := filepath.Join(m.store.DataDir(), "install_admin_ip")
	b, err := os.ReadFile(f)
	if err != nil {
		return
	}
	ip := strings.TrimSpace(string(b))
	if parsed := net.ParseIP(ip); parsed != nil && !parsed.IsLoopback() {
		_, _ = m.store.AddWhitelistEntry("ip", parsed.String(), "安装面板时的 SSH 管理员连接 IP (防锁死自动保护)", "system")
		m.ProtectAdminIP(parsed.String())
	}
}

// ProtectAdminIP places an authenticated administrator's current dynamic IP into a 24-hour anti-lockout shield
// and immediately removes any existing firewall block on that IP.
func (m *Manager) ProtectAdminIP(ip string) {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.IsLoopback() {
		return
	}
	norm := parsed.String()
	m.mu.Lock()
	m.adminProtected[norm] = time.Now().Add(24 * time.Hour).Unix()
	_ = m.applyKernelAllow(norm)
	_ = m.removeKernelBlock(norm, 0)
	m.mu.Unlock()
	if m.store != nil {
		_ = m.store.RemoveBlockedIP(norm)
	}
}

func (m *Manager) isAdminProtectedLocked(norm string) bool {
	if _, network, err := net.ParseCIDR(norm); err == nil {
		for ip, expiresAt := range m.adminProtected {
			if expiresAt >= time.Now().Unix() && network.Contains(net.ParseIP(ip)) {
				return true
			}
		}
		return false
	}
	exp, ok := m.adminProtected[norm]
	if !ok {
		return false
	}
	if time.Now().Unix() > exp {
		delete(m.adminProtected, norm)
		return false
	}
	return true
}

func (m *Manager) initChainOrSet() {
	switch m.backend {
	case "ipset":
		_ = exec.Command("ipset", "create", "trace_allow", "hash:net", "-exist").Run()
		_ = exec.Command("ipset", "create", "trace_allow6", "hash:net", "family", "inet6", "-exist").Run()
		_ = exec.Command("ipset", "create", "trace_drop", "hash:net", "-exist").Run()
		_ = exec.Command("ipset", "create", "trace_drop6", "hash:net", "family", "inet6", "-exist").Run()

		// Purge any legacy v2.0 all-port INPUT drop rules first
		_ = exec.Command("iptables", "-D", "INPUT", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()

		// Drop rule ONLY on TCP 80, 443
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		}
		if exec.Command("ip6tables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run() != nil {
			_ = exec.Command("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()
		}
		// Top-priority Allow set inserted at position 1 ABOVE trace_drop (CSF / OPNsense First-Match-Wins Anti-Lockout)
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_allow", "src", "-j", "ACCEPT").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_allow", "src", "-j", "ACCEPT").Run()
		}
		if exec.Command("ip6tables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_allow6", "src", "-j", "ACCEPT").Run() != nil {
			_ = exec.Command("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_allow6", "src", "-j", "ACCEPT").Run()
		}

	case "nftables":
		_ = exec.Command("nft", "add", "table", "inet", "trace_filter").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_allow", "{ type ipv4_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_allow6", "{ type ipv6_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_drop", "{ type ipv4_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_drop6", "{ type ipv6_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "chain", "inet", "trace_filter", "input", "{ type filter hook input priority -10; policy accept; }").Run()
		out, _ := exec.Command("nft", "list", "chain", "inet", "trace_filter", "input").CombinedOutput()
		text := string(out)
		if !strings.Contains(text, "@trace_allow") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "ip", "saddr", "@trace_allow", "accept").Run()
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "ip6", "saddr", "@trace_allow6", "accept").Run()
		}
		if !strings.Contains(text, "@trace_drop ") && !strings.Contains(text, "@trace_drop\n") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "tcp", "dport", "{ 80, 443 }", "ip", "saddr", "@trace_drop", "drop").Run()
		}
		if !strings.Contains(text, "@trace_drop6") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "tcp", "dport", "{ 80, 443 }", "ip6", "saddr", "@trace_drop6", "drop").Run()
		}

	case "iptables":
		// Remove legacy all-port TRACE_DROP hook if present!
		_ = exec.Command("iptables", "-D", "INPUT", "-j", "TRACE_DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-j", "TRACE_DROP").Run()

		// Create strictly Web-port-scoped TRACE_WEB_DROP chain (80, 443 ONLY)
		_ = exec.Command("iptables", "-N", "TRACE_WEB_DROP").Run()
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run()
		}
		_ = exec.Command("ip6tables", "-N", "TRACE_WEB_DROP").Run()
		if exec.Command("ip6tables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run() != nil {
			_ = exec.Command("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run()
		}
	}

	// Host NIC & public egress IP anti-lockout immunity
	for _, selfIP := range enricher.GetHostSelfIPs() {
		_ = m.applyKernelAllow(selfIP)
	}
}

func (m *Manager) ensureSSHJailLocked(sshPort int) {
	if sshPort <= 0 || sshPort > 65535 || sshPort == 80 || sshPort == 443 {
		return
	}
	m.sshJailPort = sshPort
	portStr := strconv.Itoa(sshPort)
	switch m.backend {
	case "ipset":
		_ = exec.Command("ipset", "create", "trace_ssh_drop", "hash:net", "-exist").Run()
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "--dport", portStr, "-m", "set", "--match-set", "trace_ssh_drop", "src", "-j", "DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", portStr, "-m", "set", "--match-set", "trace_ssh_drop", "src", "-j", "DROP").Run()
		}
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "--dport", portStr, "-m", "set", "--match-set", "trace_allow", "src", "-j", "ACCEPT").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", portStr, "-m", "set", "--match-set", "trace_allow", "src", "-j", "ACCEPT").Run()
		}
	case "nftables":
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_ssh_drop", "{ type ipv4_addr; flags interval; }").Run()
		out, _ := exec.Command("nft", "list", "chain", "inet", "trace_filter", "input").CombinedOutput()
		if !strings.Contains(string(out), "@trace_ssh_drop") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "tcp", "dport", portStr, "ip", "saddr", "@trace_ssh_drop", "drop").Run()
		}
	case "iptables":
		_ = exec.Command("iptables", "-N", "TRACE_SSH_DROP").Run()
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "--dport", portStr, "-j", "TRACE_SSH_DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "--dport", portStr, "-j", "TRACE_SSH_DROP").Run()
		}
	}
}

func (m *Manager) restorePersistedRules() {
	list, err := m.store.ListBlockedIPs()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, item := range list {
		if item.ExpiresAt > 0 && item.ExpiresAt <= now {
			_ = m.UnblockIPWithReason(item.IP, "expired", "到期自动解封")
			continue
		}
		if item.SiteID == "ssh_jail" {
			continue // Never re-apply stale SSH port blocks across restarts for extra anti-lockout safety
		}
		_ = m.applyKernelBlock(item.IP)
	}
}

func normalizeIPOrCIDR(target string) (string, error) {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "/") {
		_, ipNet, err := net.ParseCIDR(target)
		if err != nil {
			return "", errors.New("无效的 CIDR 网段格式")
		}
		return ipNet.String(), nil
	}
	parsed := net.ParseIP(target)
	if parsed == nil {
		return "", errors.New("无效的 IP 地址格式")
	}
	return parsed.String(), nil
}

func (m *Manager) checkBlockSafety(norm, adminClientIP string) error {
	settings := m.store.GetSettings()
	if _, network, err := net.ParseCIDR(norm); err == nil {
		protected := append(enricher.GetHostSelfIPs(), adminClientIP)
		protected = append(protected, settings.WhitelistIPs...)
		for _, value := range protected {
			if ip := net.ParseIP(value); ip != nil && network.Contains(ip) {
				return fmt.Errorf("安全保护：网段 %s 包含受保护地址 %s", norm, value)
			}
		}
	}
	if parsed := net.ParseIP(norm); parsed != nil {
		if parsed.IsLoopback() {
			return errors.New("禁止封禁本地回环地址 (127.0.0.1)")
		}
		if enricher.IsHostSelfIP(norm) {
			return fmt.Errorf("安全保护：禁止封禁服务器本机网卡或公网出口 IP (%s)", norm)
		}
		if adminClientIP != "" && norm == adminClientIP {
			return fmt.Errorf("安全保护：禁止封禁你当前登录面板的 IP (%s)", adminClientIP)
		}
		if settings.TrustedCDN && enricher.IsKnownPublicCDN(parsed, settings.CustomCDNBlocks) {
			return fmt.Errorf("安全保护：%s 属于 CDN 边缘回源节点，封禁将导致正常访客无法访问网站", norm)
		}
	}
	if m.store.IsIPWhitelisted(norm) {
		return fmt.Errorf("该 IP 位于全局防误封白名单中 (%s)，已阻止封禁", norm)
	}
	return nil
}

// BlockIP blocks target IP/CIDR strictly on Web ports (80, 443) across ALL 5 firewall drivers.
func (m *Manager) BlockIP(target, reason, siteID, adminClientIP string, durationSec int64) (*model.BlockedIP, error) {
	return m.BlockIPWithMeta(target, reason, siteID, adminClientIP, durationSec, "manual", 0)
}

// BlockIPWithMeta blocks target IP/CIDR on Web ports (80/443) and records full lifecycle metadata into ban_history.
func (m *Manager) BlockIPWithMeta(target, reason, siteID, adminClientIP string, durationSec int64, sourceType string, strikeCount int) (*model.BlockedIP, error) {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkBlockSafety(norm, adminClientIP); err != nil {
		return nil, err
	}
	if m.isAdminProtectedLocked(norm) {
		return nil, fmt.Errorf("防锁死保护：%s 属于最近 24 小时登录过面板的管理员动态 IP，已自动豁免", norm)
	}
	prior, err := m.store.FindBlockedIP(norm)
	if err != nil {
		return nil, err
	}
	if prior.SiteID == "ssh_jail" {
		return nil, fmt.Errorf("%s 已有独立 SSH 封禁，须先解除该记录", norm)
	}
	if err := m.applyKernelBlock(norm); err != nil {
		return nil, fmt.Errorf("防火墙未能封禁 %s (%s): %w", norm, m.backend, err)
	}
	loc := m.locator

	now := time.Now().Unix()
	exp := int64(0)
	if durationSec > 0 {
		exp = now + durationSec
	}
	if reason == "" {
		reason = "手动拉黑异常访问 (80/443)"
	}
	if sourceType == "" {
		sourceType = "manual"
	}
	createdBy := "admin"
	if sourceType != "manual" {
		createdBy = sourceType
	}
	rec := model.BlockedIP{
		IP:        norm,
		Reason:    reason,
		SiteID:    siteID,
		Backend:   m.backend + " (80/443)",
		CreatedAt: now,
		ExpiresAt: exp,
		CreatedBy: createdBy,
	}
	hist := model.BanHistoryRecord{
		IP:          norm,
		SourceType:  sourceType,
		Reason:      reason,
		SiteID:      siteID,
		Backend:     rec.Backend,
		StrikeCount: strikeCount,
		CreatedAt:   now,
		ExpiresAt:   exp,
		Status:      "active",
	}
	if loc != nil {
		geo := loc.Lookup(strings.Split(norm, "/")[0])
		hist.Country = geo.Country
		hist.Province = geo.Province
		hist.City = geo.City
		hist.ISP = geo.ISP
	}
	if err := m.store.SaveBan(rec, hist); err != nil {
		if prior.IP == "" {
			return nil, errors.Join(err, m.removeKernelBlock(norm, 0))
		}
		return nil, err
	}
	m.scheduleWebBlockSyncLocked()
	return &rec, nil
}

// BlockSSH blocks an SSH brute-forcer in a physically isolated temporary jail ONLY on sshPort.
func (m *Manager) BlockSSH(target, reason string, sshPort int, durationSec int64) (*model.BlockedIP, error) {
	return m.BlockSSHWithStrike(target, reason, sshPort, durationSec, 0)
}

func (m *Manager) BlockSSHWithStrike(target, reason string, sshPort int, durationSec int64, strike int) (*model.BlockedIP, error) {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		return nil, err
	}
	if isIPv6Target(norm) {
		return nil, errors.New("SSH 独立临时监狱当前仅对 IPv4 生效")
	}
	if sshPort <= 0 {
		sshPort = 22
	}
	settings := m.store.GetSettings()
	if sshPort == settings.Port {
		return nil, errors.New("安全保护：禁止将面板端口设为 SSH 封禁端口")
	}
	// Mandatory anti-lockout time cap: 15 min ~ 7 days max (supports 15m -> 2h -> 24h -> 7d tiered recidive bans, never permanent)
	if durationSec <= 0 || durationSec > 7*86400 {
		durationSec = 900
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkBlockSafety(norm, ""); err != nil {
		return nil, err
	}
	if m.isAdminProtectedLocked(norm) {
		return nil, fmt.Errorf("防锁死保护：管理员活跃 IP (%s) 不允许被 SSH 监狱封禁", norm)
	}
	prior, err := m.store.FindBlockedIP(norm)
	if err != nil {
		return nil, err
	}
	if prior.IP != "" && prior.SiteID != "ssh_jail" {
		return nil, fmt.Errorf("%s 已有 Web 封禁，须先解除该记录", norm)
	}
	m.ensureSSHJailLocked(sshPort)
	if err := m.applySSHBlockLocked(norm, sshPort); err != nil {
		return nil, fmt.Errorf("SSH 防火墙未能封禁 %s: %w", norm, err)
	}
	loc := m.locator

	now := time.Now().Unix()
	rec := model.BlockedIP{
		IP:        norm,
		Reason:    reason,
		SiteID:    "ssh_jail",
		Backend:   fmt.Sprintf("%s (SSH:%d 限时)", m.backend, sshPort),
		CreatedAt: now,
		ExpiresAt: now + durationSec,
		CreatedBy: "ssh_guard",
	}
	hist := model.BanHistoryRecord{
		IP:          norm,
		SourceType:  "ssh_brute",
		Reason:      reason,
		SiteID:      "ssh_jail",
		Backend:     rec.Backend,
		StrikeCount: strike,
		CreatedAt:   now,
		ExpiresAt:   rec.ExpiresAt,
		Status:      "active",
	}
	if loc != nil {
		geo := loc.Lookup(norm)
		hist.Country = geo.Country
		hist.Province = geo.Province
		hist.City = geo.City
		hist.ISP = geo.ISP
	}
	if err := m.store.SaveBan(rec, hist); err != nil {
		if prior.IP == "" {
			return nil, errors.Join(err, m.removeKernelBlock(norm, sshPort))
		}
		return nil, err
	}
	return &rec, nil
}

func (m *Manager) UnblockIP(target string) error {
	return m.UnblockIPWithReason(target, "manual_unblock", "管理员手动解封")
}

func (m *Manager) UnblockIPWithReason(target, status, note string) error {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current, err := m.store.FindBlockedIP(norm)
	if err != nil {
		return err
	}
	if current.IP == "" || status == "expired" && (current.ExpiresAt == 0 || current.ExpiresAt > time.Now().Unix()) {
		return nil
	}
	sshPort := m.sshJailPort
	if current.SiteID == "ssh_jail" {
		_, _ = fmt.Sscanf(current.Backend, m.backend+" (SSH:%d", &sshPort)
	}
	if err := m.removeKernelBlock(norm, sshPort); err != nil {
		return err
	}
	if err := m.store.CloseBanHistory(norm, status, note); err != nil {
		return err
	}
	m.scheduleWebBlockSyncLocked()
	return nil
}

func (m *Manager) scheduleWebBlockSync() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scheduleWebBlockSyncLocked()
}

func (m *Manager) scheduleWebBlockSyncLocked() {
	if m.store == nil || !m.store.GetSettings().Security.EnableWebServerBlock {
		return
	}
	if m.webSyncTimer != nil {
		return
	}
	m.webSyncTimer = time.AfterFunc(2*time.Second, func() {
		m.mu.Lock()
		m.webSyncTimer = nil
		m.mu.Unlock()
		if err := m.SyncWebServerBlocklist(); err != nil {
			log.Printf("[firewall] Web 封禁同步失败: %v", err)
		}
	})
}

// SyncWebServerBlocklist writes or removes 00_trace_waf_block.conf for CDN real-IP Web-layer 403 enforcement.
func (m *Manager) SyncWebServerBlocklist() error {
	m.webSyncMu.Lock()
	defer m.webSyncMu.Unlock()
	if m.store == nil {
		return nil
	}
	settings := m.store.GetSettings()
	if !settings.Security.EnableWebServerBlock {
		return baota.ApplyWebServerBlocklist(m.store.DataDir(), false, nil)
	}
	list, err := m.store.ListBlockedIPs()
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	var ips []string
	for _, it := range list {
		if it.SiteID == "ssh_jail" {
			continue
		}
		if it.ExpiresAt > 0 && it.ExpiresAt <= now {
			continue
		}
		ips = append(ips, it.IP)
	}
	return baota.ApplyWebServerBlocklist(m.store.DataDir(), true, ips)
}

func isIPv6Target(norm string) bool {
	return strings.Contains(norm, ":")
}

func (m *Manager) applyKernelAllow(norm string) error {
	v6 := isIPv6Target(norm)
	switch m.backend {
	case "ipset":
		setName := "trace_allow"
		if v6 {
			setName = "trace_allow6"
		}
		return exec.Command("ipset", "add", setName, norm, "-exist").Run()
	case "nftables":
		setName := "trace_allow"
		if v6 {
			setName = "trace_allow6"
		}
		return exec.Command("nft", "add", "element", "inet", "trace_filter", setName, "{ "+norm+" }").Run()
	}
	return nil
}

func (m *Manager) applyKernelBlock(norm string) error {
	v6 := isIPv6Target(norm)
	switch m.backend {
	case "ipset":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		return exec.Command("ipset", "add", setName, norm, "-exist").Run()
	case "nftables":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		return exec.Command("nft", "add", "element", "inet", "trace_filter", setName, "{ "+norm+" }").Run()
	case "iptables":
		bin := "iptables"
		if v6 {
			bin = "ip6tables"
		}
		if exec.Command(bin, "-C", "TRACE_WEB_DROP", "-s", norm, "-j", "DROP").Run() != nil {
			return exec.Command(bin, "-A", "TRACE_WEB_DROP", "-s", norm, "-j", "DROP").Run()
		}
		return nil
	case "ufw":
		// Strictly scoped ONLY to TCP 80,443 — never touches SSH or panel ports!
		return exec.Command("ufw", "insert", "1", "deny", "proto", "tcp", "from", norm, "to", "any", "port", "80,443").Run()
	case "firewalld":
		fam := "ipv4"
		if v6 {
			fam = "ipv6"
		}
		var added []string
		for _, p := range []string{"80", "443"} {
			rule := fmt.Sprintf("rule family=\"%s\" source address=\"%s\" port port=\"%s\" protocol=\"tcp\" drop", fam, norm, p)
			if exec.Command("firewall-cmd", "--query-rich-rule="+rule).Run() == nil {
				continue
			}
			if err := exec.Command("firewall-cmd", "--add-rich-rule="+rule).Run(); err != nil {
				for _, prior := range added {
					_ = exec.Command("firewall-cmd", "--remove-rich-rule="+prior).Run()
				}
				return err
			}
			added = append(added, rule)
		}
		return nil
	default:
		return nil
	}
}

func (m *Manager) applySSHBlockLocked(norm string, sshPort int) error {
	portStr := strconv.Itoa(sshPort)
	switch m.backend {
	case "ipset":
		return exec.Command("ipset", "add", "trace_ssh_drop", norm, "-exist").Run()
	case "nftables":
		return exec.Command("nft", "add", "element", "inet", "trace_filter", "trace_ssh_drop", "{ "+norm+" }").Run()
	case "iptables":
		if exec.Command("iptables", "-C", "TRACE_SSH_DROP", "-s", norm, "-j", "DROP").Run() != nil {
			return exec.Command("iptables", "-A", "TRACE_SSH_DROP", "-s", norm, "-j", "DROP").Run()
		}
	case "ufw":
		return exec.Command("ufw", "insert", "1", "deny", "proto", "tcp", "from", norm, "to", "any", "port", portStr).Run()
	case "firewalld":
		rule := fmt.Sprintf("rule family=\"ipv4\" source address=\"%s\" port port=\"%s\" protocol=\"tcp\" drop", norm, portStr)
		return exec.Command("firewall-cmd", "--add-rich-rule="+rule).Run()
	}
	return nil
}

func (m *Manager) removeKernelBlock(norm string, sshPort int) error {
	v6 := isIPv6Target(norm)
	switch m.backend {
	case "ipset":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		_ = exec.Command("ipset", "del", setName, norm, "-exist").Run()
		if !v6 {
			_ = exec.Command("ipset", "del", "trace_ssh_drop", norm, "-exist").Run()
		}
		return nil
	case "nftables":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		_ = exec.Command("nft", "delete", "element", "inet", "trace_filter", setName, "{ "+norm+" }").Run()
		if !v6 {
			_ = exec.Command("nft", "delete", "element", "inet", "trace_filter", "trace_ssh_drop", "{ "+norm+" }").Run()
		}
		return nil
	case "iptables":
		bin := "iptables"
		if v6 {
			bin = "ip6tables"
		}
		_ = exec.Command(bin, "-D", "TRACE_WEB_DROP", "-s", norm, "-j", "DROP").Run()
		_ = exec.Command(bin, "-D", "TRACE_DROP", "-s", norm, "-j", "DROP").Run()
		if !v6 {
			_ = exec.Command("iptables", "-D", "TRACE_SSH_DROP", "-s", norm, "-j", "DROP").Run()
		}
		return nil
	case "ufw":
		_ = exec.Command("ufw", "delete", "deny", "proto", "tcp", "from", norm, "to", "any", "port", "80,443").Run()
		if sshPort > 0 {
			_ = exec.Command("ufw", "delete", "deny", "proto", "tcp", "from", norm, "to", "any", "port", strconv.Itoa(sshPort)).Run()
		}
		return nil
	case "firewalld":
		fam := "ipv4"
		if v6 {
			fam = "ipv6"
		}
		ports := []string{"80", "443"}
		if sshPort > 0 {
			ports = append(ports, strconv.Itoa(sshPort))
		}
		for _, p := range ports {
			rule := fmt.Sprintf("rule family=\"%s\" source address=\"%s\" port port=\"%s\" protocol=\"tcp\" drop", fam, norm, p)
			_ = exec.Command("firewall-cmd", "--remove-rich-rule="+rule).Run()
		}
		return nil
	default:
		return nil
	}
}

// CleanupAll cleanly removes only Trace's dedicated chains/sets during panel uninstall or emergency reset.
func (m *Manager) CleanupAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.backend {
	case "ipset":
		for _, p := range []string{"80,443", strconv.Itoa(m.sshJailPort)} {
			if p == "0" {
				continue
			}
			_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", p, "-m", "set", "--match-set", "trace_allow", "src", "-j", "ACCEPT").Run()
			_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", p, "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
			_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "--dport", p, "-m", "set", "--match-set", "trace_ssh_drop", "src", "-j", "DROP").Run()
		}
		_ = exec.Command("iptables", "-D", "INPUT", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_allow6", "src", "-j", "ACCEPT").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()
		for _, set := range []string{"trace_allow", "trace_allow6", "trace_drop", "trace_drop6", "trace_ssh_drop"} {
			_ = exec.Command("ipset", "destroy", set).Run()
		}
	case "nftables":
		_ = exec.Command("nft", "delete", "table", "inet", "trace_filter").Run()
	case "iptables":
		_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run()
		_ = exec.Command("iptables", "-F", "TRACE_WEB_DROP").Run()
		_ = exec.Command("iptables", "-X", "TRACE_WEB_DROP").Run()
		if m.sshJailPort > 0 {
			_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "--dport", strconv.Itoa(m.sshJailPort), "-j", "TRACE_SSH_DROP").Run()
		}
		_ = exec.Command("iptables", "-F", "TRACE_SSH_DROP").Run()
		_ = exec.Command("iptables", "-X", "TRACE_SSH_DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-j", "TRACE_WEB_DROP").Run()
		_ = exec.Command("ip6tables", "-F", "TRACE_WEB_DROP").Run()
		_ = exec.Command("ip6tables", "-X", "TRACE_WEB_DROP").Run()
	case "ufw", "firewalld":
		if m.store != nil {
			if list, err := m.store.ListBlockedIPs(); err == nil {
				for _, it := range list {
					_ = m.removeKernelBlock(it.IP, m.sshJailPort)
				}
			}
		}
	}
	if m.store != nil {
		_ = baota.ApplyWebServerBlocklist(m.store.DataDir(), false, nil)
	}
}

// CleanupHostRules cleans an stopped installation without reapplying saved bans.
func CleanupHostRules(store *storage.Engine) error {
	blocks, err := store.ListBlockedIPs()
	if err != nil {
		return err
	}
	m := &Manager{store: store, backend: detectFirewallBackend()}
	for _, block := range blocks {
		if block.SiteID == "ssh_jail" {
			_, _ = fmt.Sscanf(block.Backend, m.backend+" (SSH:%d", &m.sshJailPort)
			if m.sshJailPort > 0 {
				break
			}
		}
	}
	m.CleanupAll()
	return nil
}

func (m *Manager) reaperLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			list, err := m.store.ListBlockedIPs()
			if err != nil {
				continue
			}
			now := time.Now().Unix()
			for _, item := range list {
				if item.ExpiresAt > 0 && item.ExpiresAt <= now {
					_ = m.UnblockIPWithReason(item.IP, "expired", "到期自动解封")
				}
			}
		}
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	if m.webSyncTimer != nil {
		m.webSyncTimer.Stop()
	}
	m.mu.Unlock()
	close(m.stopCh)
}
