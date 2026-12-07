package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"trace-panel/internal/model"
)

const (
	sshRuleTag    = "trace-ssh-guard"
	webRuleTag    = "trace-web-guard"
	traceNFTTable = "trace_guard"
)

type sshCommand func(name string, args ...string) (string, error)

func runSSHCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return string(out), err
}

func (m *Manager) sshCommand(name string, args ...string) (string, error) {
	if m.sshRun != nil {
		return m.sshRun(name, args...)
	}
	return runSSHCommand(name, args...)
}

var (
	sshdOwner      = regexp.MustCompile(`\("(?:sshd|sshd-session|sshd-auth)",pid=[0-9]+,`)
	ssSystemdOwner = regexp.MustCompile(`\("systemd",pid=1,`)
	ssSocket       = regexp.MustCompile(`(?:\[[-0-9a-fA-F:.%]+\]|[0-9.]+|\*):([0-9]+) \(Stream\)`)
)

func (m *Manager) sshListeningPorts() ([]int, error) {
	out, err := m.sshCommand("ss", "-H", "-ltnp")
	if err != nil {
		return nil, fmt.Errorf("无法检查 SSH 监听端口: %w", err)
	}
	ports := map[int]bool{}
	activated := map[int]bool{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != "LISTEN" {
			continue
		}
		_, value, err := net.SplitHostPort(fields[3])
		if err != nil {
			continue
		}
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		owners := strings.Join(fields[5:], " ")
		if sshdOwner.MatchString(owners) {
			ports[int(port)] = true
		} else if ssSystemdOwner.MatchString(owners) {
			activated[int(port)] = true
		}
	}
	if len(activated) != 0 {
		for _, unit := range []string{"ssh.socket", "sshd.socket"} {
			if _, err := m.sshCommand("systemctl", "is-active", "--quiet", unit); err != nil {
				continue
			}
			out, err := m.sshCommand("systemctl", "show", "--property=Listen", "--value", unit)
			if err != nil {
				return nil, fmt.Errorf("无法读取 %s 的监听端口: %w", unit, err)
			}
			for _, match := range ssSocket.FindAllStringSubmatch(out, -1) {
				port, _ := strconv.Atoi(match[1])
				if activated[port] {
					ports[port] = true
				}
			}
		}
	}
	if len(ports) == 0 {
		return nil, errors.New("系统未报告可验证的 SSH 监听端口")
	}
	result := make([]int, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	slices.Sort(result)
	return result, nil
}

func (m *Manager) kernelDriver(ip string) (string, error) {
	if m.backend == "simulated" {
		return "", errors.New("当前环境没有可验证的内核防火墙")
	}
	if m.backend == "nftables" || m.backend == "firewalld" {
		if _, err := m.sshCommand("nft", "list", "tables"); err == nil {
			return "nft", nil
		}
	}
	driver := "iptables"
	if isIPv6Target(ip) {
		driver = "ip6tables"
	}
	if _, err := m.sshCommand(driver, "-w", "2", "-S", "INPUT"); err != nil {
		return "", fmt.Errorf("无法读取 %s 的内核 INPUT 链: %w", driver, err)
	}
	return driver, nil
}

type kernelRuleKey struct {
	ip   string
	port int
	web  bool
}

type kernelRuleState struct {
	handle   string
	verified bool
}

type kernelRuleSnapshot struct {
	rules        map[kernelRuleKey]kernelRuleState
	chainMissing bool
}

var (
	sshIPTablesRule = regexp.MustCompile(`^-A INPUT -s ([0-9A-Fa-f:./]+) -p tcp -m tcp --dport ([0-9]+) -m comment --comment "?(trace-ssh-guard|trace-web-guard)"? -j DROP$`)
	sshNFTRule      = regexp.MustCompile(`^ip6? saddr ([0-9A-Fa-f:./]+) tcp dport ([0-9]+) drop comment "(trace-ssh-guard|trace-web-guard)" # handle ([0-9]+)$`)
)

func (m *Manager) readKernelRules(driver string) (kernelRuleSnapshot, error) {
	snapshot := kernelRuleSnapshot{rules: make(map[kernelRuleKey]kernelRuleState)}
	var out string
	var err error
	switch driver {
	case "iptables", "ip6tables":
		out, err = m.sshCommand(driver, "-w", "2", "-S", "INPUT")
	case "nft":
		out, err = m.sshCommand("nft", "-a", "-y", "list", "table", "inet", traceNFTTable)
		if err != nil && strings.Contains(out, "No such file or directory") {
			snapshot.chainMissing = true
			return snapshot, nil
		}
	default:
		return snapshot, fmt.Errorf("无法验证 SSH 防火墙驱动 %q", driver)
	}
	if err != nil {
		return snapshot, err
	}
	acceptCanPrecede := false
	baseChain := driver != "nft"
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		var match []string
		if driver != "nft" {
			if !strings.HasPrefix(line, "-A INPUT ") {
				continue
			}
			match = sshIPTablesRule.FindStringSubmatch(line)
		} else {
			switch {
			case strings.HasPrefix(line, "type filter hook input priority -20; policy accept;"):
				baseChain = true
				continue
			case line == "", line == "}", strings.HasPrefix(line, "table inet "), strings.HasPrefix(line, "chain input {"):
				continue
			}
			match = sshNFTRule.FindStringSubmatch(line)
		}
		if match == nil {
			acceptCanPrecede = true
			continue
		}
		port, _ := strconv.Atoi(match[2])
		ip, err := normalizeFirewallAddress(match[1])
		if err != nil {
			acceptCanPrecede = true
			continue
		}
		key := kernelRuleKey{ip: ip, port: port, web: match[3] == webRuleTag}
		if _, exists := snapshot.rules[key]; !exists {
			state := kernelRuleState{verified: baseChain && !acceptCanPrecede}
			if driver == "nft" {
				state.handle = match[4]
			}
			snapshot.rules[key] = state
		}
	}
	if driver == "nft" && !baseChain {
		return snapshot, errors.New("无法确认 Trace SSH 基链挂载在内核 INPUT 路径")
	}
	if driver != "nft" && !strings.Contains(out, "-P INPUT ") {
		return snapshot, errors.New("内核 INPUT 链回读结果不完整")
	}
	return snapshot, nil
}

func normalizeFirewallAddress(value string) (string, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Bits() == prefix.Addr().BitLen() {
		value = prefix.Addr().String()
	}
	return normalizeIPOrCIDR(value)
}

func (key kernelRuleKey) tag() string {
	if key.web {
		return webRuleTag
	}
	return sshRuleTag
}

func iptablesSSHRule(op string, key kernelRuleKey) []string {
	return []string{"-w", "2", op, "INPUT", "-s", key.ip, "-p", "tcp", "-m", "tcp", "--dport", strconv.Itoa(key.port), "-m", "comment", "--comment", key.tag(), "-j", "DROP"}
}

func (m *Manager) addKernelRule(driver string, key kernelRuleKey) error {
	if driver == "nft" {
		family := "ip"
		if isIPv6Target(key.ip) {
			family = "ip6"
		}
		_, err := m.sshCommand("nft", "insert", "rule", "inet", traceNFTTable, "input", family, "saddr", key.ip, "tcp", "dport", strconv.Itoa(key.port), "drop", "comment", `"`+key.tag()+`"`)
		return err
	}
	_, err := m.sshCommand(driver, iptablesSSHRule("-I", key)...)
	return err
}

func (m *Manager) deleteKernelRule(driver string, key kernelRuleKey) error {
	snapshot, err := m.readKernelRules(driver)
	if err != nil {
		return err
	}
	rule, present := snapshot.rules[key]
	if !present {
		return nil
	}
	if driver == "nft" {
		_, err = m.sshCommand("nft", "delete", "rule", "inet", traceNFTTable, "input", "handle", rule.handle)
	} else {
		_, err = m.sshCommand(driver, iptablesSSHRule("-D", key)...)
	}
	if err != nil {
		return err
	}
	after, err := m.readKernelRules(driver)
	if err != nil {
		return err
	}
	if _, stillPresent := after.rules[key]; stillPresent {
		return fmt.Errorf("SSH %s:%d 的规则仍存在", key.ip, key.port)
	}
	return nil
}

func (m *Manager) installKernelBlock(block model.BlockedIP) (func() error, error) {
	driver := block.KernelDriver
	ip, err := normalizeFirewallAddress(block.IP)
	if err != nil {
		return nil, err
	}
	snapshot, err := m.readKernelRules(driver)
	if err != nil {
		return nil, err
	}
	if driver == "nft" && snapshot.chainMissing {
		if _, err := m.sshCommand("nft", "add table inet "+traceNFTTable+"; add chain inet "+traceNFTTable+" input { type filter hook input priority -20; policy accept; }"); err != nil {
			return nil, err
		}
	}
	var added []kernelRuleKey
	rollback := func() error {
		var failed error
		for _, key := range added {
			failed = errors.Join(failed, m.deleteKernelRule(driver, key))
		}
		return failed
	}
	for _, port := range block.KernelPorts {
		key := kernelRuleKey{ip: ip, port: port, web: block.SiteID != "ssh_jail"}
		if prior, exists := snapshot.rules[key]; exists {
			if !prior.verified {
				return nil, errors.Join(fmt.Errorf("TCP %d 端口存在优先级无法确认的规则", port), rollback())
			}
			continue
		}
		if err := m.addKernelRule(driver, key); err != nil {
			return nil, errors.Join(err, rollback())
		}
		added = append(added, key)
	}
	after, err := m.readKernelRules(driver)
	if err != nil {
		return nil, errors.Join(err, rollback())
	}
	for _, port := range block.KernelPorts {
		if !after.rules[kernelRuleKey{ip: ip, port: port, web: block.SiteID != "ssh_jail"}].verified {
			return nil, errors.Join(fmt.Errorf("内核未确认来源 IP 在 TCP %d 端口上的拦截规则", port), rollback())
		}
	}
	return rollback, nil
}

func kernelPortList(ports []int) string {
	str := make([]string, 0, len(ports))
	for _, port := range ports {
		str = append(str, strconv.Itoa(port))
	}
	return strings.Join(str, ", ")
}

// VerifyBlocks reads each kernel table once and annotates current Web and SSH records.
func (m *Manager) VerifyBlocks(blocks []model.BlockedIP) {
	m.mu.Lock()
	defer m.mu.Unlock()
	byDriver := map[string]kernelRuleSnapshot{}
	driverErrors := map[string]error{}
	var listening []int
	var listenErr error
	for i := range blocks {
		block := &blocks[i]
		ssh := block.SiteID == "ssh_jail"
		switch {
		case block.ExpiresAt > 0 && block.ExpiresAt <= time.Now().Unix():
			block.RuleEnforcement = &model.RuleEnforcement{State: "expired"}
			continue
		case block.KernelDriver == "" || len(block.KernelPorts) == 0:
			block.RuleEnforcement = &model.RuleEnforcement{State: "unverified", Note: "旧版本仅保留封禁记录，缺少内核规则凭据"}
			continue
		}
		if ssh && listening == nil && listenErr == nil {
			listening, listenErr = m.sshListeningPorts()
		}
		if _, ok := byDriver[block.KernelDriver]; !ok {
			byDriver[block.KernelDriver], driverErrors[block.KernelDriver] = m.readKernelRules(block.KernelDriver)
		}
		if err := driverErrors[block.KernelDriver]; err != nil {
			block.RuleEnforcement = &model.RuleEnforcement{State: "unverified", Note: err.Error()}
			continue
		}
		if ssh && (listenErr != nil || !slices.Equal(block.KernelPorts, listening)) {
			block.RuleEnforcement = &model.RuleEnforcement{State: "unverified", Note: "记录端口与当前 SSH 监听端口不一致"}
			continue
		}
		state := &model.RuleEnforcement{State: "verified", Note: "已核对 TCP 端口 " + kernelPortList(block.KernelPorts) + " 的内核规则"}
		ip, err := normalizeFirewallAddress(block.IP)
		if err != nil {
			block.RuleEnforcement = &model.RuleEnforcement{State: "unverified", Note: "封禁记录的地址无效"}
			continue
		}
		for _, port := range block.KernelPorts {
			if !byDriver[block.KernelDriver].rules[kernelRuleKey{ip: ip, port: port, web: !ssh}].verified {
				state = &model.RuleEnforcement{State: "unverified", Note: fmt.Sprintf("无法确认 TCP %d 端口的 IP 拦截及优先级", port)}
				break
			}
		}
		block.RuleEnforcement = state
	}
}

func (m *Manager) removeTrackedBlock(block model.BlockedIP) error {
	ip, err := normalizeFirewallAddress(block.IP)
	if err != nil {
		return err
	}
	if block.KernelDriver == "" {
		if block.SiteID == "ssh_jail" {
			return m.removeLegacySSHBlock(block)
		}
		return m.removeLegacyWebBlock(block, ip)
	}
	var result error
	for _, port := range block.KernelPorts {
		result = errors.Join(result, m.deleteKernelRule(block.KernelDriver, kernelRuleKey{ip: ip, port: port, web: block.SiteID != "ssh_jail"}))
	}
	return result
}

func (m *Manager) removeLegacySSHBlock(block model.BlockedIP) error {
	var driver string
	var port int
	driver, backendNotes, _ := strings.Cut(block.Backend, " ")
	if _, err := fmt.Sscanf(backendNotes, "(SSH:%d", &port); err != nil || port < 1 || port > 65535 {
		return errors.New("无法识别旧版 SSH 封禁记录的端口")
	}
	switch driver {
	case "ipset":
		sets, err := m.sshCommand("ipset", "list", "-n")
		if err != nil || !slices.Contains(strings.Fields(sets), "trace_ssh_drop") {
			return err
		}
		_, err = m.sshCommand("ipset", "del", "trace_ssh_drop", block.IP, "-exist")
		return err
	case "nftables":
		args := []string{"element", "inet", "trace_filter", "trace_ssh_drop", "{ " + block.IP + " }"}
		return m.removeIfPresent("nft", append([]string{"get"}, args...), append([]string{"delete"}, args...), "No such file or directory")
	case "iptables":
		out, err := m.sshCommand("iptables", "-w", "2", "-S")
		if err != nil || !slices.Contains(strings.Split(strings.TrimSpace(out), "\n"), "-A TRACE_SSH_DROP -s "+block.IP+"/32 -j DROP") {
			return err
		}
		_, err = m.sshCommand("iptables", "-w", "2", "-D", "TRACE_SSH_DROP", "-s", block.IP+"/32", "-j", "DROP")
		return err
	case "ufw":
		return m.removeLegacyUFWBlock(block.IP, strconv.Itoa(port))
	case "firewalld":
		rule := fmt.Sprintf(`rule family="ipv4" source address="%s" port port="%d" protocol="tcp" drop`, block.IP, port)
		return m.removeIfPresent("firewall-cmd", []string{"--query-rich-rule=" + rule}, []string{"--remove-rich-rule=" + rule}, "no")
	case "simulated":
		return nil
	default:
		return fmt.Errorf("无法确认旧版 SSH 驱动 %q 的规则状态", driver)
	}
}

func (m *Manager) removeLegacyWebBlock(block model.BlockedIP, ip string) error {
	driver, _, _ := strings.Cut(block.Backend, " ")
	bin, set, family := "iptables", "trace_drop", "ipv4"
	if isIPv6Target(ip) {
		bin, set, family = "ip6tables", "trace_drop6", "ipv6"
	}
	spec := ip
	if addr, err := netip.ParseAddr(ip); err == nil {
		spec += "/" + strconv.Itoa(addr.BitLen())
	}
	switch driver {
	case "simulated":
		return nil
	case "ipset":
		sets, err := m.sshCommand("ipset", "list", "-n")
		if err != nil || !slices.Contains(strings.Fields(sets), set) {
			return err
		}
		if _, err := m.sshCommand("ipset", "del", set, ip, "-exist"); err != nil {
			return err
		}
		out, err := m.sshCommand("ipset", "save", set)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(out, "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 3 && parts[0] == "add" && parts[1] == set && (parts[2] == ip || parts[2] == spec) {
				return fmt.Errorf("旧 Web 集合 %s 仍包含 %s", set, ip)
			}
		}
		return nil
	case "nftables":
		args := []string{"element", "inet", "trace_filter", set, "{ " + ip + " }"}
		return m.removeIfPresent("nft", append([]string{"get"}, args...), append([]string{"delete"}, args...), "No such file or directory")
	case "iptables":
		for _, chain := range []string{"TRACE_WEB_DROP", "TRACE_DROP"} {
			out, err := m.sshCommand(bin, "-w", "2", "-S")
			if err != nil {
				return err
			}
			line := "-A " + chain + " -s " + spec + " -j DROP"
			if !slices.Contains(strings.Split(strings.TrimSpace(out), "\n"), line) {
				continue
			}
			if _, err = m.sshCommand(bin, "-w", "2", "-D", chain, "-s", spec, "-j", "DROP"); err != nil {
				return err
			}
			out, err = m.sshCommand(bin, "-w", "2", "-S")
			if err != nil {
				return err
			}
			if slices.Contains(strings.Split(strings.TrimSpace(out), "\n"), line) {
				return fmt.Errorf("旧 Web 规则仍在 %s 中", chain)
			}
		}
		return nil
	case "ufw":
		return m.removeLegacyUFWBlock(ip, "80,443")
	case "firewalld":
		for _, port := range []int{80, 443} {
			rule := fmt.Sprintf(`rule family="%s" source address="%s" port port="%d" protocol="tcp" drop`, family, ip, port)
			if err := m.removeIfPresent("firewall-cmd", []string{"--query-rich-rule=" + rule}, []string{"--remove-rich-rule=" + rule}, "no"); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("无法确认旧版 Web 驱动 %q 的规则状态", driver)
	}
}

func (m *Manager) removeLegacyUFWBlock(ip, port string) error {
	hasRule := func(out string) bool {
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if line == "ufw deny proto tcp from "+ip+" to any port "+port || line == "ufw deny from "+ip+" to any port "+port+" proto tcp" {
				return true
			}
		}
		return false
	}
	out, err := m.sshCommand("ufw", "show", "added")
	if err != nil || !hasRule(out) {
		return err
	}
	if _, err = m.sshCommand("ufw", "delete", "deny", "proto", "tcp", "from", ip, "to", "any", "port", port); err != nil {
		return err
	}
	out, err = m.sshCommand("ufw", "show", "added")
	if err == nil && hasRule(out) {
		return fmt.Errorf("旧 UFW 规则仍包含 %s 的端口 %s", ip, port)
	}
	return err
}

func (m *Manager) removeIfPresent(name string, query, remove []string, missing string) error {
	out, err := m.sshCommand(name, query...)
	if err != nil {
		if strings.TrimSpace(out) == missing || missing != "no" && strings.Contains(out, missing) {
			return nil
		}
		return err
	}
	if _, err := m.sshCommand(name, remove...); err != nil {
		return err
	}
	out, err = m.sshCommand(name, query...)
	if err == nil {
		return errors.New("旧版 SSH 规则在移除后仍然存在")
	}
	if strings.TrimSpace(out) == missing || missing != "no" && strings.Contains(out, missing) {
		return nil
	}
	return err
}
