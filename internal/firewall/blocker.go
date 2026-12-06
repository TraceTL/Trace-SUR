package firewall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"trace-panel/internal/enricher"
	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

// Manager manages zero-Nginx-intrusion IP/CIDR blocking via Linux kernel firewalls
// (nftables -> ipset+iptables -> iptables -> ufw -> firewalld) with dedicated chains/sets.
type Manager struct {
	store   *storage.Engine
	mu      sync.Mutex
	backend string // "nftables" | "ipset" | "iptables" | "ufw" | "firewalld" | "simulated"
	stopCh  chan struct{}
}

func NewManager(store *storage.Engine) *Manager {
	m := &Manager{
		store:   store,
		backend: detectFirewallBackend(),
		stopCh:  make(chan struct{}),
	}
	m.initChainOrSet()
	m.restorePersistedRules()
	go m.reaperLoop()
	return m
}

func detectFirewallBackend() string {
	if runtime.GOOS != "linux" {
		return "simulated"
	}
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
	if _, err := exec.LookPath("iptables"); err == nil {
		return "iptables"
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		return "ufw"
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		return "firewalld"
	}
	return "simulated"
}

func (m *Manager) Backend() string {
	return m.backend
}

func (m *Manager) initChainOrSet() {
	switch m.backend {
	case "ipset":
		_ = exec.Command("ipset", "create", "trace_drop", "hash:net", "-exist").Run()
		_ = exec.Command("ipset", "create", "trace_drop6", "hash:net", "family", "inet6", "-exist").Run()
		// Only drop Web ports (80, 443) to prevent accidental SSH / Panel admin lockout
		if exec.Command("iptables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		}
		if exec.Command("ip6tables", "-C", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run() != nil {
			_ = exec.Command("ip6tables", "-I", "INPUT", "1", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()
		}
	case "nftables":
		_ = exec.Command("nft", "add", "table", "inet", "trace_filter").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_drop", "{ type ipv4_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "set", "inet", "trace_filter", "trace_drop6", "{ type ipv6_addr; flags interval; }").Run()
		_ = exec.Command("nft", "add", "chain", "inet", "trace_filter", "input", "{ type filter hook input priority -10; policy accept; }").Run()
		out, _ := exec.Command("nft", "list", "chain", "inet", "trace_filter", "input").CombinedOutput()
		if !strings.Contains(string(out), "@trace_drop ") && !strings.Contains(string(out), "@trace_drop\n") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "tcp", "dport", "{ 80, 443 }", "ip", "saddr", "@trace_drop", "drop").Run()
		}
		if !strings.Contains(string(out), "@trace_drop6") {
			_ = exec.Command("nft", "add", "rule", "inet", "trace_filter", "input", "tcp", "dport", "{ 80, 443 }", "ip6", "saddr", "@trace_drop6", "drop").Run()
		}
	case "iptables":
		_ = exec.Command("iptables", "-N", "TRACE_DROP").Run()
		if exec.Command("iptables", "-C", "INPUT", "-j", "TRACE_DROP").Run() != nil {
			_ = exec.Command("iptables", "-I", "INPUT", "1", "-j", "TRACE_DROP").Run()
		}
		_ = exec.Command("ip6tables", "-N", "TRACE_DROP").Run()
		if exec.Command("ip6tables", "-C", "INPUT", "-j", "TRACE_DROP").Run() != nil {
			_ = exec.Command("ip6tables", "-I", "INPUT", "1", "-j", "TRACE_DROP").Run()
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
			_ = m.store.RemoveBlockedIP(item.IP)
			continue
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

// BlockIP validates whitelist/admin-IP safety and blocks target IP/CIDR at the OS firewall level.
func (m *Manager) BlockIP(target, reason, siteID, adminClientIP string, durationSec int64) (*model.BlockedIP, error) {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		return nil, err
	}

	settings := m.store.GetSettings()
	if parsed := net.ParseIP(norm); parsed != nil {
		if parsed.IsLoopback() {
			return nil, errors.New("禁止封禁本地回环地址 (127.0.0.1)")
		}
		if adminClientIP != "" && norm == adminClientIP {
			return nil, fmt.Errorf("安全保护：禁止封禁你当前登录面板的 IP (%s)", adminClientIP)
		}
		if enricher.IsKnownPublicCDN(parsed, settings.CustomCDNBlocks) {
			return nil, fmt.Errorf("安全保护：%s 属于 CDN 边缘回源节点，封禁将导致正常访客无法访问网站", norm)
		}
	}
	for _, wl := range settings.WhitelistIPs {
		wl = strings.TrimSpace(wl)
		if wl == norm {
			return nil, fmt.Errorf("该 IP 位于系统白名单中 (%s)，已阻止误封", wl)
		}
		if strings.Contains(wl, "/") {
			if _, cidr, err := net.ParseCIDR(wl); err == nil {
				if p := net.ParseIP(norm); p != nil && cidr.Contains(p) {
					return nil, fmt.Errorf("该 IP 属于白名单网段 (%s)，已阻止误封", wl)
				}
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.applyKernelBlock(norm); err != nil {
		log.Printf("[firewall] kernel command warn (%s): %v", m.backend, err)
	}

	now := time.Now().Unix()
	exp := int64(0)
	if durationSec > 0 {
		exp = now + durationSec
	}
	if reason == "" {
		reason = "手动拉黑异常访问"
	}
	rec := model.BlockedIP{
		IP:        norm,
		Reason:    reason,
		SiteID:    siteID,
		Backend:   m.backend,
		CreatedAt: now,
		ExpiresAt: exp,
		CreatedBy: "admin",
	}
	if err := m.store.SaveBlockedIP(rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (m *Manager) UnblockIP(target string) error {
	norm, err := normalizeIPOrCIDR(target)
	if err != nil {
		norm = strings.TrimSpace(target)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	_ = m.removeKernelBlock(norm)
	return m.store.RemoveBlockedIP(norm)
}

func isIPv6Target(norm string) bool {
	return strings.Contains(norm, ":")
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
		if exec.Command(bin, "-C", "TRACE_DROP", "-s", norm, "-j", "DROP").Run() != nil {
			return exec.Command(bin, "-A", "TRACE_DROP", "-s", norm, "-j", "DROP").Run()
		}
		return nil
	case "ufw":
		return exec.Command("ufw", "insert", "1", "deny", "from", norm, "to", "any").Run()
	case "firewalld":
		fam := "ipv4"
		if v6 {
			fam = "ipv6"
		}
		rule := fmt.Sprintf("rule family=\"%s\" source address=\"%s\" drop", fam, norm)
		return exec.Command("firewall-cmd", "--add-rich-rule="+rule).Run()
	default:
		return nil
	}
}

func (m *Manager) removeKernelBlock(norm string) error {
	v6 := isIPv6Target(norm)
	switch m.backend {
	case "ipset":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		return exec.Command("ipset", "del", setName, norm, "-exist").Run()
	case "nftables":
		setName := "trace_drop"
		if v6 {
			setName = "trace_drop6"
		}
		return exec.Command("nft", "delete", "element", "inet", "trace_filter", setName, "{ "+norm+" }").Run()
	case "iptables":
		bin := "iptables"
		if v6 {
			bin = "ip6tables"
		}
		return exec.Command(bin, "-D", "TRACE_DROP", "-s", norm, "-j", "DROP").Run()
	case "ufw":
		return exec.Command("ufw", "delete", "deny", "from", norm, "to", "any").Run()
	case "firewalld":
		fam := "ipv4"
		if v6 {
			fam = "ipv6"
		}
		rule := fmt.Sprintf("rule family=\"%s\" source address=\"%s\" drop", fam, norm)
		return exec.Command("firewall-cmd", "--remove-rich-rule="+rule).Run()
	default:
		return nil
	}
}

// CleanupAll cleanly removes only TL's dedicated chain/set during panel uninstall.
func (m *Manager) CleanupAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.backend {
	case "ipset":
		_ = exec.Command("iptables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		_ = exec.Command("iptables", "-D", "INPUT", "-m", "set", "--match-set", "trace_drop", "src", "-j", "DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-p", "tcp", "-m", "multiport", "--dports", "80,443", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-m", "set", "--match-set", "trace_drop6", "src", "-j", "DROP").Run()
		_ = exec.Command("ipset", "destroy", "trace_drop").Run()
		_ = exec.Command("ipset", "destroy", "trace_drop6").Run()
	case "nftables":
		_ = exec.Command("nft", "delete", "table", "inet", "trace_filter").Run()
	case "iptables":
		_ = exec.Command("iptables", "-D", "INPUT", "-j", "TRACE_DROP").Run()
		_ = exec.Command("iptables", "-F", "TRACE_DROP").Run()
		_ = exec.Command("iptables", "-X", "TRACE_DROP").Run()
		_ = exec.Command("ip6tables", "-D", "INPUT", "-j", "TRACE_DROP").Run()
		_ = exec.Command("ip6tables", "-F", "TRACE_DROP").Run()
		_ = exec.Command("ip6tables", "-X", "TRACE_DROP").Run()
	}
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
					_ = m.UnblockIP(item.IP)
				}
			}
		}
	}
}

func (m *Manager) Stop() {
	close(m.stopCh)
}
