package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"trace-panel/internal/model"
	"trace-panel/internal/storage"
)

type firewallFixture struct {
	rules []string
	skip  string
}

func (f *firewallFixture) command(name string, args ...string) (string, error) {
	if name == "ss" {
		return `LISTEN 0 128 0.0.0.0:2208 0.0.0.0:* users:(("sshd",pid=100,fd=3))`, nil
	}
	if name != "iptables" || len(args) < 4 {
		return "", fmt.Errorf("unexpected test command: %s %v", name, args)
	}
	if args[2] == "-S" {
		return "-P INPUT ACCEPT\n" + strings.Join(f.rules, "\n"), nil
	}
	rule := append([]string{"-A"}, args[3:]...)
	if ip, err := netip.ParseAddr(rule[3]); err == nil {
		rule[3] += fmt.Sprintf("/%d", ip.BitLen())
	}
	line := strings.Join(rule, " ")
	switch args[2] {
	case "-I":
		if f.skip == "" || !strings.Contains(line, "--dport "+f.skip+" ") {
			f.rules = append([]string{line}, f.rules...)
		}
	case "-D":
		idx := slices.Index(f.rules, line)
		if idx < 0 {
			return "", fmt.Errorf("test rule missing: %s", line)
		}
		f.rules = slices.Delete(f.rules, idx, idx+1)
	default:
		return "", fmt.Errorf("unexpected firewall operation: %v", args)
	}
	return "", nil
}

func TestKernelBlockRequiresEveryRuleAndCurrentReadback(t *testing.T) {
	store, err := storage.NewEngine(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	fixture := &firewallFixture{skip: "443"}
	mgr := &Manager{store: store, backend: "iptables", sshRun: fixture.command}
	ip := "192.0.2.70"
	if _, err := mgr.BlockIP(ip, "web test", "site", "", 600); err == nil || len(fixture.rules) != 0 {
		t.Fatalf("partial Web insertion must fail and roll back, rules %v, error %v", fixture.rules, err)
	}
	if active, err := store.FindBlockedIP(ip); err != nil || active.IP != "" {
		t.Fatalf("failed Web block was recorded: %+v, %v", active, err)
	}
	fixture.skip = ""
	block, err := mgr.BlockSSH(ip, "SSH test", 0, 0)
	if err != nil || !slices.Equal(block.KernelPorts, []int{2208}) || block.ExpiresAt-block.CreatedAt != 900 {
		t.Fatalf("SSH block did not use actual port and a time cap: %+v, %v", block, err)
	}
	current := []model.BlockedIP{*block}
	mgr.VerifyBlocks(current)
	if current[0].RuleEnforcement.State != "verified" {
		t.Fatalf("expected kernel verification: %+v", current[0].RuleEnforcement)
	}
	fixture.rules = append([]string{"-A INPUT -j ACCEPT"}, fixture.rules...)
	mgr.VerifyBlocks(current)
	if current[0].RuleEnforcement.State == "verified" {
		t.Fatal("an earlier unrestricted ACCEPT must invalidate reachability")
	}
	fixture.rules = nil
	mgr.VerifyBlocks(current)
	if current[0].RuleEnforcement.State == "verified" || block.ExpiresAt <= time.Now().Unix() {
		t.Fatal("a still-current DB record must not hide an externally removed rule")
	}
	if err := mgr.UnblockIP(ip); err != nil {
		t.Fatal(err)
	}
}
