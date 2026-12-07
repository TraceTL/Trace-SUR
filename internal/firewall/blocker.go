package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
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
	sshRun         sshCommand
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
	m.mu.Unlock()
	if m.store != nil {
		if err := m.UnblockIPWithReason(norm, "whitelist_unblock", "已登录管理员地址豁免"); err != nil {
			log.Printf("[firewall] 管理员 IP 解封失败: %v", err)
		}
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
			if item.KernelDriver == "" {
				if err := m.UnblockIPWithReason(item.IP, "invalidated", "升级后撤销未验证来源的旧 SSH 封禁"); err != nil {
					log.Printf("[firewall] 无法撤销旧 SSH 封禁 %s: %v", item.IP, err)
				}
			}
			continue
		}
		if err := m.restoreWebBlock(item); err != nil {
			log.Printf("[firewall] Web 封禁未能恢复 %s: %v", item.IP, err)
		}
	}
}

func (m *Manager) restoreWebBlock(item model.BlockedIP) error {
	if err := m.checkBlockSafety(item.IP, ""); err != nil {
		return m.UnblockIPWithReason(item.IP, "whitelist_unblock", err.Error())
	}
	prior := item
	if item.KernelDriver == "" {
		driver, err := m.kernelDriver(item.IP)
		if err != nil {
			return err
		}
		item.KernelDriver = driver
		item.KernelPorts = []int{80, 443}
		item.Backend = driver + " (80/443)"
	}
	rollback, err := m.installKernelBlock(item)
	if err != nil {
		return err
	}
	if prior.KernelDriver == "" {
		if err := m.removeTrackedBlock(prior); err != nil {
			return errors.Join(err, rollback())
		}
		if err := m.store.SaveBlockedIP(item); err != nil {
			return errors.Join(err, rollback())
		}
	}
	return nil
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
		if settings.TrustedCDN {
			protected = append(protected, enricher.BuiltinTrustedCDNCIDRs...)
			protected = append(protected, settings.CustomCDNBlocks...)
		}
		for _, value := range protected {
			if ip := net.ParseIP(value); ip != nil && network.Contains(ip) {
				return fmt.Errorf("安全保护：网段 %s 包含受保护地址 %s", norm, value)
			}
			if prefix, err := netip.ParsePrefix(value); err == nil {
				requested, _ := netip.ParsePrefix(norm)
				if requested.Overlaps(prefix) {
					return fmt.Errorf("安全保护：网段 %s 与受保护网段 %s 重叠", norm, value)
				}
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
	if port := m.store.GetSettings().Port; port == 80 || port == 443 {
		return nil, fmt.Errorf("面板监听 %d 端口，无法安全启用宿主机 80/443 端口封禁", port)
	}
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
	if siteID == "ssh_jail" {
		return nil, errors.New("SSH 保留标识不能用于 Web 封禁")
	}
	driver, err := m.kernelDriver(norm)
	if err != nil {
		return nil, err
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
		IP:           norm,
		Reason:       reason,
		SiteID:       siteID,
		Backend:      driver + " (80/443)",
		CreatedAt:    now,
		ExpiresAt:    exp,
		CreatedBy:    createdBy,
		KernelDriver: driver,
		KernelPorts:  []int{80, 443},
	}
	rollback, err := m.installKernelBlock(rec)
	if err != nil {
		return nil, fmt.Errorf("Web 端口封禁未得到内核确认: %w", err)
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
	if prior.IP != "" && prior.KernelDriver != driver {
		if err := m.removeTrackedBlock(prior); err != nil {
			return nil, errors.Join(fmt.Errorf("无法移除旧 Web 规则: %w", err), rollback())
		}
	}
	if err := m.store.SaveBan(rec, hist); err != nil {
		return nil, errors.Join(err, rollback())
	}
	m.scheduleWebBlockSyncLocked()
	return &rec, nil
}

// BlockSSH blocks an SSH brute-forcer in a physically isolated temporary jail ONLY on sshPort.
func (m *Manager) BlockSSH(target, reason string, sshPort int, durationSec int64) (*model.BlockedIP, error) {
	return m.blockSSH(target, reason, sshPort, durationSec, false)
}

func (m *Manager) BlockSSHAuto(target, reason string, durationSec int64, tiered bool) (*model.BlockedIP, error) {
	return m.blockSSH(target, reason, 0, durationSec, tiered)
}

func (m *Manager) blockSSH(target, reason string, sshPort int, durationSec int64, tiered bool) (*model.BlockedIP, error) {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		return nil, err
	}
	if isIPv6Target(norm) || strings.Contains(norm, "/") {
		return nil, errors.New("SSH 独立临时监狱当前仅对 IPv4 生效")
	}
	settings := m.store.GetSettings()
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
	driver, err := m.kernelDriver(norm)
	if err != nil {
		return nil, err
	}
	ports, err := m.sshListeningPorts()
	if err != nil {
		return nil, err
	}
	if sshPort != 0 && !slices.Contains(ports, sshPort) {
		return nil, fmt.Errorf("端口 %d 未被确认为 SSH 监听端口", sshPort)
	}
	for _, port := range ports {
		if port == settings.Port || port == 80 || port == 443 {
			return nil, fmt.Errorf("SSH 监听端口 %d 与面板或 Web 端口范围冲突", port)
		}
	}
	if prior.IP != "" && (prior.KernelDriver != driver || !slices.Equal(prior.KernelPorts, ports)) {
		if err := m.removeTrackedBlock(prior); err != nil {
			return nil, fmt.Errorf("无法撤销原 SSH 规则: %w", err)
		}
	}
	strike := 0
	if tiered {
		strike, durationSec, err = m.store.PreviewSSHBanStrike(norm)
		if err != nil {
			return nil, err
		}
	}
	loc := m.locator

	now := time.Now().Unix()
	rec := model.BlockedIP{
		IP:           norm,
		Reason:       reason,
		SiteID:       "ssh_jail",
		Backend:      fmt.Sprintf("%s (SSH:%s 限时)", driver, kernelPortList(ports)),
		CreatedAt:    now,
		ExpiresAt:    now + durationSec,
		CreatedBy:    "ssh_guard",
		KernelDriver: driver,
		KernelPorts:  ports,
	}
	rollback, err := m.installKernelBlock(rec)
	if err != nil {
		return nil, fmt.Errorf("SSH 防火墙未能封禁 %s: %w", norm, err)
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
		return nil, errors.Join(err, rollback())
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
	if err := m.removeTrackedBlock(current); err != nil {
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

// CleanupAll cleanly removes only Trace's dedicated chains/sets during panel uninstall or emergency reset.
func (m *Manager) CleanupAll() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.store != nil {
		blocks, err := m.store.ListBlockedIPs()
		if err != nil {
			return err
		}
		for _, block := range blocks {
			if err := m.removeTrackedBlock(block); err != nil {
				return fmt.Errorf("无法核对释放 %s: %w", block.IP, err)
			}
			if err := m.store.CloseBanHistory(block.IP, "invalidated", "已清理 Trace 防火墙规则"); err != nil {
				return err
			}
		}
	}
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

	}
	if m.store != nil {
		return baota.ApplyWebServerBlocklist(m.store.DataDir(), false, nil)
	}
	return nil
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
	return m.CleanupAll()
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
					if err := m.UnblockIPWithReason(item.IP, "expired", "到期自动解封"); err != nil {
						log.Printf("[firewall] 到期规则 %s 解封未得到确认: %v", item.IP, err)
					}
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
