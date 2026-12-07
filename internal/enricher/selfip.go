package enricher

import (
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	selfIPMu      sync.RWMutex
	hostSelfIPSet = map[string]bool{
		"127.0.0.1": true,
		"::1":       true,
	}
	egressProbeOnce sync.Once
)

func init() {
	refreshLocalInterfaceIPs()
}

func StartPublicEgressDiscovery() {
	if runtime.GOOS == "linux" {
		egressProbeOnce.Do(func() {
			go detectPublicEgressIP()
		})
	}
}

func refreshLocalInterfaceIPs() {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	selfIPMu.Lock()
	defer selfIPMu.Unlock()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil {
			hostSelfIPSet[ipnet.IP.String()] = true
		}
	}
}

func detectPublicEgressIP() {
	client := &http.Client{Timeout: 3 * time.Second}
	endpoints := []string{
		"https://4.ipw.cn",
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
	}
	for _, ep := range endpoints {
		req, err := http.NewRequest("GET", ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "TraceSelfIP/2.5")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		cand := strings.TrimSpace(string(raw))
		if parsed := net.ParseIP(cand); parsed != nil && !parsed.IsLoopback() && !parsed.IsPrivate() {
			RegisterSelfIP(parsed.String())
			return
		}
	}
}

// RegisterSelfIP records an IP address belonging to this host into the permanent self-IP set.
func RegisterSelfIP(ipStr string) {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return
	}
	selfIPMu.Lock()
	hostSelfIPSet[parsed.String()] = true
	selfIPMu.Unlock()
}

// GetHostSelfIPs returns all known local NIC, loopback, and public egress IPs of this server.
func GetHostSelfIPs() []string {
	selfIPMu.RLock()
	defer selfIPMu.RUnlock()
	out := make([]string, 0, len(hostSelfIPSet))
	for ip := range hostSelfIPSet {
		out = append(out, ip)
	}
	return out
}

// IsHostSelfIP returns true if ipStr is loopback or an interface/public IP of this server itself.
func IsHostSelfIP(ipStr string) bool {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" {
		return false
	}
	if parsed := net.ParseIP(ipStr); parsed != nil {
		if parsed.IsLoopback() {
			return true
		}
		ipStr = parsed.String()
	}
	selfIPMu.RLock()
	ok := hostSelfIPSet[ipStr]
	selfIPMu.RUnlock()
	return ok
}

// IsLocalOrSelfTraffic returns true for TraceHealthMonitor probes, loopback, RFC1918 private IPs, and host self-IPs.
func IsLocalOrSelfTraffic(ipStr, ua string) bool {
	if strings.Contains(ua, "TraceHealthMonitor") {
		return true
	}
	if IsHostSelfIP(ipStr) {
		return true
	}
	if parsed := net.ParseIP(strings.TrimSpace(ipStr)); parsed != nil {
		if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}
