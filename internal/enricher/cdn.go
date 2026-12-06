package enricher

import (
	"net"
	"strings"
	"sync"
)

// BuiltinTrustedCDNCIDRs contains official Cloudflare IPv4/IPv6 edge blocks and common cloud proxy CIDRs.
var BuiltinTrustedCDNCIDRs = []string{
	// Cloudflare IPv4
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	// Cloudflare IPv6
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	// Fastly & CloudFront common edge ranges
	"151.101.0.0/16", "199.232.0.0/16", "13.32.0.0/15", "13.224.0.0/14", "54.230.0.0/16",
}

var (
	cdnOnce sync.Once
	cdnNets []*net.IPNet
)

func initBuiltinCDNNets() {
	cdnOnce.Do(func() {
		for _, raw := range BuiltinTrustedCDNCIDRs {
			if _, ipNet, err := net.ParseCIDR(raw); err == nil {
				cdnNets = append(cdnNets, ipNet)
			}
		}
	})
}

// IsTrustedCDNOrProxy returns true if ip belongs to loopback, private LAN, built-in CDN edges, or customCDNs.
func IsTrustedCDNOrProxy(ipStr string, customCDNs []string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil {
		return false
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return true
	}
	return IsKnownPublicCDN(parsed, customCDNs)
}

// IsKnownPublicCDN checks strictly against public CDN edge IP ranges (never ban these IPs in firewall!).
func IsKnownPublicCDN(parsed net.IP, customCDNs []string) bool {
	if parsed == nil {
		return false
	}
	initBuiltinCDNNets()
	for _, n := range cdnNets {
		if n.Contains(parsed) {
			return true
		}
	}
	for _, raw := range customCDNs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if _, n, err := net.ParseCIDR(raw); err == nil && n.Contains(parsed) {
				return true
			}
		} else if raw == parsed.String() {
			return true
		}
	}
	return false
}
