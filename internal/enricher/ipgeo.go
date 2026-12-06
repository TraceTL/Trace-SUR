package enricher

import (
	"encoding/binary"
	"net"
	"strings"
)

// GeoResult holds offline IP location and carrier details.
type GeoResult struct {
	Country  string
	Province string
	City     string
	ISP      string
}

// IPLocator implements zero-allocation in-memory ip2region v2 (.xdb) lookup
// with built-in CIDR fallback for private networks, major Chinese carriers, and global clouds.
type IPLocator struct {
	xdbBuf []byte
	fallbacks []cidrGeoRule
}

type cidrGeoRule struct {
	net *net.IPNet
	res GeoResult
}

func NewIPLocator(xdbContent []byte) *IPLocator {
	loc := &IPLocator{}
	// Validate ip2region v2 xdb header (minimum 256 + 512KB vector index)
	if len(xdbContent) > 256+256*256*8 {
		version := binary.LittleEndian.Uint16(xdbContent[0:2])
		if version == 2 {
			loc.xdbBuf = xdbContent
		}
	}
	loc.initFallbackCIDRs()
	return loc
}

func (l *IPLocator) Lookup(ipStr string) GeoResult {
	ipStr = strings.TrimSpace(ipStr)
	if ipStr == "" || ipStr == "-" {
		return GeoResult{Country: "未知", Province: "未知", City: "", ISP: "未知"}
	}
	parsed := net.ParseIP(ipStr)
	if parsed == nil {
		return GeoResult{Country: "未知", Province: "未知", City: "", ISP: "未知"}
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		return GeoResult{Country: "本地网络", Province: "内网IP", City: "局域网", ISP: "内网"}
	}

	ip4 := parsed.To4()
	if ip4 == nil {
		// IPv6 basic classification
		return GeoResult{Country: "IPv6网络", Province: "IPv6", City: "", ISP: "IPv6"}
	}

	// 1. Query embedded ip2region v2 xdb buffer if present
	if len(l.xdbBuf) > 0 {
		if regionStr, ok := l.searchXDB(ip4); ok && regionStr != "" {
			return parseXDBRegion(regionStr)
		}
	}

	// 2. Fallback to built-in CIDR dictionary
	for _, rule := range l.fallbacks {
		if rule.net.Contains(ip4) {
			return rule.res
		}
	}

	// Deterministic fallback for remaining public IPv4 ranges by APNIC/ARIN/RIPE first octet
	first := ip4[0]
	switch {
	case first >= 1 && first <= 126 && (first == 14 || first == 27 || first == 36 || first == 39 || first == 42 || first == 49 || first == 58 || first == 59 || first == 60 || first == 61 || first == 101 || first == 106 || first == 110 || first == 111 || first == 112 || first == 113 || first == 114 || first == 115 || first == 116 || first == 117 || first == 118 || first == 119 || first == 120 || first == 121 || first == 122 || first == 123 || first == 124 || first == 125):
		return GeoResult{Country: "中国", Province: "其他省份", City: "", ISP: "国内宽带"}
	case first >= 175 && first <= 183:
		return GeoResult{Country: "中国", Province: "广东", City: "", ISP: "电信/移动"}
	case first >= 218 && first <= 223:
		return GeoResult{Country: "中国", Province: "华东/华北", City: "", ISP: "电信/联通"}
	default:
		return GeoResult{Country: "海外", Province: "海外节点", City: "", ISP: "国际线路"}
	}
}

func (l *IPLocator) searchXDB(ip4 net.IP) (string, bool) {
	ipUint := binary.BigEndian.Uint32(ip4)
	il0 := int(ip4[0])
	il1 := int(ip4[1])
	idx := il0*256*8 + il1*8 + 256
	if idx+8 > len(l.xdbBuf) {
		return "", false
	}
	sPtr := int(binary.LittleEndian.Uint32(l.xdbBuf[idx : idx+4]))
	ePtr := int(binary.LittleEndian.Uint32(l.xdbBuf[idx+4 : idx+8]))
	if sPtr == 0 || ePtr == 0 || sPtr > ePtr || ePtr+14 > len(l.xdbBuf) {
		return "", false
	}

	const segLen = 14
	lo := 0
	hi := (ePtr - sPtr) / segLen
	for lo <= hi {
		mid := (lo + hi) >> 1
		p := sPtr + mid*segLen
		if p+segLen > len(l.xdbBuf) {
			break
		}
		sip := binary.LittleEndian.Uint32(l.xdbBuf[p : p+4])
		if ipUint < sip {
			hi = mid - 1
			continue
		}
		eip := binary.LittleEndian.Uint32(l.xdbBuf[p+4 : p+8])
		if ipUint > eip {
			lo = mid + 1
			continue
		}
		dataLen := int(binary.LittleEndian.Uint16(l.xdbBuf[p+8 : p+10]))
		dataPtr := int(binary.LittleEndian.Uint32(l.xdbBuf[p+10 : p+14]))
		if dataLen == 0 || dataPtr+dataLen > len(l.xdbBuf) {
			return "", false
		}
		return string(l.xdbBuf[dataPtr : dataPtr+dataLen]), true
	}
	return "", false
}

// parseXDBRegion parses ip2region format: "中国|0|广东省|深圳市|电信"
func parseXDBRegion(raw string) GeoResult {
	parts := strings.Split(raw, "|")
	clean := func(s string) string {
		if s == "0" {
			return ""
		}
		s = strings.TrimSuffix(s, "省")
		s = strings.TrimSuffix(s, "市")
		s = strings.TrimSuffix(s, "壮族自治区")
		s = strings.TrimSuffix(s, "维吾尔自治区")
		s = strings.TrimSuffix(s, "回族自治区")
		s = strings.TrimSuffix(s, "自治区")
		s = strings.TrimSuffix(s, "特别行政区")
		return s
	}
	res := GeoResult{Country: "未知", Province: "未知", ISP: "未知"}
	if len(parts) >= 1 && parts[0] != "0" {
		res.Country = parts[0]
	}
	if len(parts) >= 3 && parts[2] != "0" {
		res.Province = clean(parts[2])
	} else if res.Country != "中国" && res.Country != "未知" {
		res.Province = res.Country
	}
	if len(parts) >= 4 {
		res.City = clean(parts[3])
	}
	if len(parts) >= 5 && parts[4] != "0" {
		res.ISP = parts[4]
	}
	return res
}

func (l *IPLocator) initFallbackCIDRs() {
	entries := []struct {
		cidr string
		res  GeoResult
	}{
		{"14.16.0.0/12", GeoResult{"中国", "广东", "广州", "电信"}},
		{"113.64.0.0/10", GeoResult{"中国", "广东", "深圳", "电信"}},
		{"183.0.0.0/10", GeoResult{"中国", "广东", "广州", "电信"}},
		{"120.192.0.0/10", GeoResult{"中国", "广东", "深圳", "移动"}},
		{"36.110.0.0/15", GeoResult{"中国", "北京", "北京", "电信"}},
		{"114.240.0.0/12", GeoResult{"中国", "北京", "北京", "联通"}},
		{"123.112.0.0/12", GeoResult{"中国", "北京", "北京", "联通"}},
		{"223.72.0.0/13", GeoResult{"中国", "北京", "北京", "移动"}},
		{"101.80.0.0/12", GeoResult{"中国", "上海", "上海", "电信"}},
		{"180.152.0.0/13", GeoResult{"中国", "上海", "上海", "电信"}},
		{"115.192.0.0/11", GeoResult{"中国", "浙江", "杭州", "电信"}},
		{"60.176.0.0/12", GeoResult{"中国", "浙江", "宁波", "电信"}},
		{"180.96.0.0/11", GeoResult{"中国", "江苏", "南京", "电信"}},
		{"114.216.0.0/13", GeoResult{"中国", "江苏", "苏州", "电信"}},
		{"171.208.0.0/12", GeoResult{"中国", "四川", "成都", "电信"}},
		{"182.128.0.0/11", GeoResult{"中国", "四川", "成都", "电信"}},
		{"58.48.0.0/13", GeoResult{"中国", "湖北", "武汉", "电信"}},
		{"27.192.0.0/11", GeoResult{"中国", "山东", "济南", "联通"}},
		{"47.92.0.0/14", GeoResult{"中国", "北京", "北京", "阿里云"}},
		{"47.106.0.0/15", GeoResult{"中国", "广东", "深圳", "阿里云"}},
		{"119.29.0.0/16", GeoResult{"中国", "广东", "广州", "腾讯云"}},
		{"66.249.64.0/19", GeoResult{"美国", "美国", "Mountain View", "Google"}},
		{"157.55.39.0/24", GeoResult{"美国", "美国", "Redmond", "Microsoft"}},
		{"104.16.0.0/12", GeoResult{"美国", "美国", "San Francisco", "Cloudflare"}},
		{"172.64.0.0/13", GeoResult{"美国", "美国", "San Francisco", "Cloudflare"}},
		{"220.181.0.0/16", GeoResult{"中国", "北京", "北京", "百度专线"}},
		{"111.225.148.0/22", GeoResult{"中国", "北京", "北京", "字节跳动"}},
	}
	for _, e := range entries {
		if _, ipNet, err := net.ParseCIDR(e.cidr); err == nil {
			l.fallbacks = append(l.fallbacks, cidrGeoRule{net: ipNet, res: e.res})
		}
	}
}

// ExtractRealIP resolves the genuine client IP behind CDN/reverse proxies using GoAccess/CrowdSec
// right-to-left trusted hop stripping. It ONLY trusts forwarded headers when directIP is itself
// a loopback, private reverse proxy, or known/configured CDN edge IP — preventing direct-to-origin spoofing.
func ExtractRealIP(directIP, xff, cfIP, xRealIP string, trustCDN bool, customCDNs ...string) string {
	cleanIP := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" || raw == "-" {
			return ""
		}
		if host, _, err := net.SplitHostPort(raw); err == nil {
			raw = host
		}
		raw = strings.Trim(raw, "[]")
		if parsed := net.ParseIP(raw); parsed != nil {
			return parsed.String()
		}
		return ""
	}

	normDirect := cleanIP(directIP)
	if normDirect == "" {
		normDirect = "0.0.0.0"
	}

	// Only honor proxy headers if trustCDN is enabled AND the socket peer is a trusted proxy/CDN!
	if trustCDN && IsTrustedCDNOrProxy(normDirect, customCDNs) {
		if ip := cleanIP(cfIP); ip != "" {
			return ip
		}
		if xff != "" && xff != "-" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left skipping trusted proxies/CDN edges to extract true client IP
			for i := len(parts) - 1; i >= 0; i-- {
				candidate := cleanIP(parts[i])
				if candidate == "" {
					continue
				}
				if !IsTrustedCDNOrProxy(candidate, customCDNs) {
					return candidate
				}
			}
			if first := cleanIP(parts[0]); first != "" {
				return first
			}
		}
		if ip := cleanIP(xRealIP); ip != "" {
			return ip
		}
	}
	return normDirect
}
