package enricher

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

type spiderAuthSpec struct {
	cidrs       []*net.IPNet
	ptrSuffixes []string
}

type fcrdnsCacheItem struct {
	verified int // 1 = true spider, -1 = spoofed fake spider
	expUnix  int64
}

var (
	spiderVerifyOnce sync.Once
	spiderSpecs      map[string]*spiderAuthSpec

	fcrdnsMu    sync.RWMutex
	fcrdnsCache = make(map[string]fcrdnsCacheItem)
	dnsSem      = make(chan struct{}, 4) // Bounded non-blocking background DNS workers
)

func initSpiderSpecs() {
	rawSpecs := map[string]struct {
		cidrs    []string
		suffixes []string
	}{
		"Baiduspider": {
			cidrs: []string{
				"116.179.32.0/20", "123.125.71.0/24", "180.76.0.0/16",
				"220.181.38.0/24", "220.181.51.0/24", "220.181.108.0/24",
				"111.206.198.0/24", "111.206.221.0/24",
			},
			suffixes: []string{".baidu.com", ".baidu.jp"},
		},
		"Googlebot": {
			cidrs: []string{
				"66.249.64.0/19", "64.233.160.0/19", "66.102.0.0/20",
				"72.14.192.0/18", "209.85.128.0/17", "216.239.32.0/19",
				"2001:4860:4801::/48",
			},
			suffixes: []string{".googlebot.com", ".google.com", ".googleusercontent.com"},
		},
		"Bingbot": {
			cidrs: []string{
				"40.77.167.0/24", "157.55.39.0/24", "207.46.13.0/24",
				"52.167.144.0/24", "13.66.139.0/24", "20.15.133.0/24",
			},
			suffixes: []string{".search.msn.com"},
		},
		"Bytespider": {
			cidrs: []string{
				"110.249.201.0/24", "110.249.202.0/24", "111.225.148.0/22",
				"220.243.135.0/24", "220.243.136.0/24", "220.243.188.0/24",
			},
			suffixes: []string{".bytedance.com"},
		},
		"SogouSpider": {
			cidrs: []string{
				"220.181.125.0/24", "123.126.113.0/24", "123.126.68.0/24",
				"106.120.173.0/24", "49.7.20.0/24", "49.7.21.0/24",
			},
			suffixes: []string{".crawl.sogou.com"},
		},
		"360Spider": {
			cidrs: []string{
				"180.153.232.0/24", "180.153.234.0/24", "180.153.236.0/24",
				"42.236.10.0/23", "42.236.46.0/24", "42.236.50.0/24",
			},
			suffixes: []string{".360.cn"},
		},
		"YisouSpider": {
			cidrs: []string{
				"106.11.152.0/21", "112.125.90.0/24", "42.120.160.0/24",
			},
			suffixes: []string{".sm.cn", ".alibaba.com"},
		},
		"Applebot": {
			cidrs: []string{
				"17.241.219.0/24", "17.241.227.0/24", "17.22.237.0/24", "17.0.0.0/8",
			},
			suffixes: []string{".applebot.apple.com"},
		},
		"YandexBot": {
			cidrs: []string{
				"5.255.253.0/24", "77.88.5.0/24", "87.250.224.0/19",
				"95.108.128.0/17", "213.180.203.0/24",
			},
			suffixes: []string{".yandex.ru", ".yandex.net", ".yandex.com"},
		},
		"PetalBot": {
			cidrs: []string{
				"114.119.128.0/18",
			},
			suffixes: []string{".petalsearch.com"},
		},
	}

	spiderSpecs = make(map[string]*spiderAuthSpec, len(rawSpecs))
	for name, cfg := range rawSpecs {
		spec := &spiderAuthSpec{ptrSuffixes: cfg.suffixes}
		for _, c := range cfg.cidrs {
			if _, ipNet, err := net.ParseCIDR(c); err == nil {
				spec.cidrs = append(spec.cidrs, ipNet)
			}
		}
		spiderSpecs[name] = spec
	}
}

// VerifySpider checks whether an HTTP request claiming a search engine SpiderName actually comes
// from that search engine's official IP blocks or verified Forward-Confirmed Reverse DNS (FCrDNS).
// Returns:
//
//	 1 : Verified genuine spider
//	-1 : Spoofed fake spider (impersonating Baidu/Google/Bing/etc. from unauthorized IP)
//	 0 : Not a verifiable major spider (or normal browser)
func VerifySpider(spiderName, ipStr string) int {
	if spiderName == "" {
		return 0
	}
	spiderVerifyOnce.Do(initSpiderSpecs)

	spec, hasSpec := spiderSpecs[spiderName]
	if !hasSpec {
		// Minor/generic bots (Ahrefs, GPTBot, OtherSpider) without strict spoofing checks
		return 1
	}

	parsed := net.ParseIP(strings.TrimSpace(ipStr))
	if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
		return -1
	}

	// Stage 1: Zero-latency offline official CIDR check
	for _, n := range spec.cidrs {
		if n.Contains(parsed) {
			return 1
		}
	}

	// Stage 2: Check FCrDNS verification cache
	cacheKey := spiderName + "|" + parsed.String()
	now := time.Now().Unix()
	fcrdnsMu.RLock()
	cached, ok := fcrdnsCache[cacheKey]
	fcrdnsMu.RUnlock()
	if ok && cached.expUnix > now {
		return cached.verified
	}

	// Stage 3: Trigger non-blocking background FCrDNS check (PTR -> suffix check -> forward A/AAAA match)
	if len(spec.ptrSuffixes) > 0 {
		select {
		case dnsSem <- struct{}{}:
			go func(ip string, suffixes []string, key string) {
				defer func() { <-dnsSem }()
				ver := runFCrDNS(ip, suffixes)
				fcrdnsMu.Lock()
				if len(fcrdnsCache) > 20000 {
					fcrdnsCache = make(map[string]fcrdnsCacheItem)
				}
				fcrdnsCache[key] = fcrdnsCacheItem{
					verified: ver,
					expUnix:  time.Now().Add(24 * time.Hour).Unix(),
				}
				fcrdnsMu.Unlock()
			}(parsed.String(), spec.ptrSuffixes, cacheKey)
		default:
		}
	}

	return -1
}

func runFCrDNS(ip string, allowedSuffixes []string) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return -1
	}
	for _, host := range names {
		cleanHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		matchedSuffix := false
		for _, sfx := range allowedSuffixes {
			if strings.HasSuffix(cleanHost, sfx) {
				matchedSuffix = true
				break
			}
		}
		if !matchedSuffix {
			continue
		}
		// Forward-confirm: resolve hostname back to IP and confirm match!
		fwdAddrs, err := net.DefaultResolver.LookupHost(ctx, cleanHost)
		if err != nil {
			continue
		}
		for _, fwd := range fwdAddrs {
			if fwd == ip {
				return 1
			}
		}
	}
	return -1
}
