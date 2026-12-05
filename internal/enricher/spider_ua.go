package enricher

import "strings"

type SpiderRule struct {
	Keyword string
	Name    string
	Label   string
}

var spiderRules = []SpiderRule{
	{Keyword: "baiduspider", Name: "Baiduspider", Label: "百度蜘蛛"},
	{Keyword: "googlebot", Name: "Googlebot", Label: "谷歌蜘蛛"},
	{Keyword: "adsbot-google", Name: "Googlebot", Label: "谷歌蜘蛛"},
	{Keyword: "mediapartners-google", Name: "Googlebot", Label: "谷歌蜘蛛"},
	{Keyword: "bingbot", Name: "Bingbot", Label: "必应蜘蛛"},
	{Keyword: "msnbot", Name: "Bingbot", Label: "必应蜘蛛"},
	{Keyword: "bytespider", Name: "Bytespider", Label: "字节/头条蜘蛛"},
	{Keyword: "sogou", Name: "SogouSpider", Label: "搜狗蜘蛛"},
	{Keyword: "360spider", Name: "360Spider", Label: "360蜘蛛"},
	{Keyword: "haosouspider", Name: "360Spider", Label: "360蜘蛛"},
	{Keyword: "yisouspider", Name: "YisouSpider", Label: "神马蜘蛛"},
	{Keyword: "petalbot", Name: "PetalBot", Label: "华为花瓣蜘蛛"},
	{Keyword: "yandexbot", Name: "YandexBot", Label: "Yandex蜘蛛"},
	{Keyword: "applebot", Name: "Applebot", Label: "Apple蜘蛛"},
	{Keyword: "duckduckbot", Name: "DuckDuckBot", Label: "DuckDuckGo"},
	{Keyword: "ahrefsbot", Name: "AhrefsBot", Label: "Ahrefs爬虫"},
	{Keyword: "semrushbot", Name: "SemrushBot", Label: "Semrush爬虫"},
	{Keyword: "mj12bot", Name: "MJ12bot", Label: "MJ12爬虫"},
	{Keyword: "dotbot", Name: "DotBot", Label: "DotBot爬虫"},
	{Keyword: "facebookexternalhit", Name: "FacebookBot", Label: "Facebook抓取"},
	{Keyword: "twitterbot", Name: "Twitterbot", Label: "Twitter抓取"},
	{Keyword: "gptbot", Name: "GPTBot", Label: "OpenAI爬虫"},
	{Keyword: "claudebot", Name: "ClaudeBot", Label: "Claude爬虫"},
}

var cliBotKeywords = []string{
	"curl/", "wget/", "python-requests", "python-urllib", "go-http-client",
	"java/", "okhttp", "axios/", "node-fetch", "postmanruntime", "scrapy",
	"headlesschrome", "phantomjs", "playwright", "puppeteer", "zgrab", "masscan", "nmap",
}

// ParseUserAgent extracts SpiderName, SpiderLabel, DeviceType, OS, and Browser with zero regex overhead.
func ParseUserAgent(ua string) (spiderName, spiderLabel, deviceType, osName, browser string) {
	if ua == "" || ua == "-" {
		return "", "", "Bot", "Unknown", "Empty UA"
	}
	lower := strings.ToLower(ua)

	// 1. Check known SEO spiders first
	for _, r := range spiderRules {
		if strings.Contains(lower, r.Keyword) {
			return r.Name, r.Label, "Spider", "Spider", r.Label
		}
	}
	if strings.Contains(lower, "spider") || strings.Contains(lower, "crawler") || strings.Contains(lower, "bot/") || strings.HasSuffix(lower, "bot") {
		return "OtherSpider", "其他爬虫", "Spider", "Spider", "其他爬虫"
	}

	// 2. Check automated CLI / script HTTP clients
	for _, kw := range cliBotKeywords {
		if strings.Contains(lower, kw) {
			return "", "", "Bot", detectOS(lower), "自动化脚本/工具"
		}
	}

	// 3. Detect OS
	osName = detectOS(lower)

	// 4. Detect Device Type
	if strings.Contains(lower, "mobile") || strings.Contains(lower, "android") ||
		strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") ||
		strings.Contains(lower, "ipod") || strings.Contains(lower, "harmonyos") {
		deviceType = "Mobile"
	} else {
		deviceType = "PC"
	}

	// 5. Detect Browser
	browser = detectBrowser(lower)
	return "", "", deviceType, osName, browser
}

func detectOS(lower string) string {
	switch {
	case strings.Contains(lower, "harmonyos"):
		return "HarmonyOS"
	case strings.Contains(lower, "android"):
		return "Android"
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") || strings.Contains(lower, "cpu os"):
		return "iOS"
	case strings.Contains(lower, "windows nt 10.0"):
		return "Windows 10/11"
	case strings.Contains(lower, "windows nt 6."):
		return "Windows 7/8"
	case strings.Contains(lower, "windows"):
		return "Windows"
	case strings.Contains(lower, "mac os x") || strings.Contains(lower, "macintosh"):
		return "macOS"
	case strings.Contains(lower, "cros"):
		return "ChromeOS"
	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") || strings.Contains(lower, "x11"):
		return "Linux"
	default:
		return "Other"
	}
}

func detectBrowser(lower string) string {
	switch {
	case strings.Contains(lower, "micromessenger"):
		return "微信浏览器"
	case strings.Contains(lower, "bytedancewebview") || strings.Contains(lower, "aweme"):
		return "抖音/头条内置"
	case strings.Contains(lower, "edg/") || strings.Contains(lower, "edgios") || strings.Contains(lower, "edga"):
		return "Edge"
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera"):
		return "Opera"
	case strings.Contains(lower, "ucbrowser"):
		return "UC Browser"
	case strings.Contains(lower, "qqbrowser"):
		return "QQ浏览器"
	case strings.Contains(lower, "firefox/") || strings.Contains(lower, "fxios"):
		return "Firefox"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "crios"):
		return "Chrome"
	case strings.Contains(lower, "safari/") && !strings.Contains(lower, "chrome"):
		return "Safari"
	case strings.Contains(lower, "trident/") || strings.Contains(lower, "msie"):
		return "IE"
	default:
		return "Other"
	}
}
