package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"trace-panel/assets"
	"trace-panel/internal/api"
	"trace-panel/internal/baota"
	"trace-panel/internal/collector"
	"trace-panel/internal/enricher"
	"trace-panel/internal/firewall"
	"trace-panel/internal/model"
	"trace-panel/internal/notify"
	"trace-panel/internal/report"
	"trace-panel/internal/security"
	"trace-panel/internal/storage"
	"trace-panel/internal/updater"
)

func defaultDataDir() string {
	if env := os.Getenv("TRACE_DATA_DIR"); env != "" {
		return env
	}
	if runtime.GOOS == "windows" {
		exe, err := os.Executable()
		if err == nil {
			return filepath.Join(filepath.Dir(exe), "data")
		}
		return "./data"
	}
	return "/opt/trace/data"
}

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "server":
			runServerCmd(os.Args[2:])
			return
		case "agent":
			runAgentCmd(os.Args[2:])
			return
		case "version", "-v", "--version":
			fmt.Printf("Trace Website Monitor & Security Panel v%s (%s/%s)\n", api.PanelVersion, runtime.GOOS, runtime.GOARCH)
			return
		case "status", "info":
			printPanelInfo(defaultDataDir())
			return
		case "password":
			resetPasswordCLI(defaultDataDir(), os.Args[2:])
			return
		case "port":
			changePortCLI(defaultDataDir(), os.Args[2:])
			return
		case "entrance":
			changeEntranceCLI(defaultDataDir(), os.Args[2:])
			return
		case "update", "upgrade":
			runUpdateCLI(defaultDataDir(), os.Args[2:])
			return
		case "cleanup-firewall":
			cleanupFirewallCLI(defaultDataDir())
			return
		case "2fa-off":
			disable2FACLI(defaultDataDir())
			return
		case "domain-off":
			disableDomainCLI(defaultDataDir())
			return
		case "record-fw-port":
			if len(os.Args) >= 3 {
				baota.RecordFirewallPort(defaultDataDir(), os.Args[2])
			}
			return
		case "uninstall":
			flags := flag.NewFlagSet("uninstall", flag.ExitOnError)
			keepData := flags.Bool("keep-data", false, "保留 Trace 数据")
			purgeData := flags.Bool("purge-data", false, "删除默认 Trace 数据目录（隔离库非空时保留）")
			_ = flags.Parse(os.Args[2:])
			if flags.NArg() != 0 || *keepData && *purgeData {
				flags.Usage()
				os.Exit(2)
			}
			if !uninstallCLI(defaultDataDir(), *purgeData, isInteractiveTTY()) {
				os.Exit(1)
			}
			return
		}
	}

	if os.Getenv("TRACE_MODE") == "server" {
		runServerCmd(nil)
		return
	}
	if runtime.GOOS == "linux" && isInteractiveTTY() {
		runInteractiveCLI(defaultDataDir())
		return
	}
	runServerCmd(nil)
}

func isInteractiveTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func runServerCmd(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	dataDir := fs.String("data", defaultDataDir(), "Data storage directory")
	portOverride := fs.Int("port", 0, "Override HTTP listen port")
	autoSeed := fs.Bool("seed-demo", false, "Seed initial demo sites and traffic")
	wafListen := fs.String("waf-listen", "", "Inline WAF loopback listener, e.g. 127.0.0.1:9180")
	wafMaxBody := fs.Int64("waf-max-body", 1<<20, "Largest request body inspected by the inline WAF, in bytes")
	var wafRoutes []string
	fs.Func("waf-route", "Domain=http://loopback:port (repeat for each protected site)", func(route string) error {
		wafRoutes = append(wafRoutes, route)
		return nil
	})
	_ = fs.Parse(args)
	enricher.StartPublicEgressDiscovery()

	store, err := storage.NewEngine(*dataDir)
	if err != nil {
		log.Fatalf("[trace] failed to initialize storage engine: %v", err)
	}
	defer store.Close()

	xdbBytes := assets.IP2RegionXDB
	extXDB := filepath.Join(*dataDir, "ip2region.xdb")
	if b, err := os.ReadFile(extXDB); err == nil && len(b) > 512*1024 {
		xdbBytes = b
	}
	locator := enricher.NewIPLocator(xdbBytes)
	parser := collector.NewParser(locator)

	fwMgr := firewall.NewManager(store)
	fwMgr.SetLocator(locator)
	defer fwMgr.Stop()

	whDisp := notify.NewDispatcher()
	secEng := security.NewEngine(store, fwMgr, locator, whDisp)
	defer secEng.Stop()

	existingSites, _ := store.ListSites()
	// Clean up any legacy auto-scanned Baota internal phpmyadmin pseudo-sites
	for _, es := range existingSites {
		if strings.EqualFold(es.Name, "phpmyadmin") && es.Source == "auto_nginx" {
			_ = store.DeleteSite(es.ID, false)
		}
	}
	existingSites, _ = store.ListSites()
	if len(existingSites) == 0 {
		discovered := collector.ScanNginxSites()
		for _, ds := range discovered {
			_ = store.SaveSite(ds)
		}
		if len(discovered) > 0 {
			log.Printf("[trace] auto-discovered %d Nginx sites (zero-intrusion read-only mode)", len(discovered))
		} else if *autoSeed {
			_ = api.SeedDemoData(store, parser)
			log.Printf("[trace] seeded sample websites and 7-day analytics")
		}
	}

	colMgr := collector.NewManager(store, parser, secEng.InspectEntry)
	colMgr.Start()
	defer colMgr.Stop()

	repSvc := report.NewService(store)
	defer repSvc.Stop()

	settings := store.GetSettings()
	if *portOverride > 0 {
		settings.Port = *portOverride
		_ = store.SaveSettings(settings)
	}
	if settings.EnableHTTPS && settings.AutoSelfSignedTLS && (settings.TLSCertFile == "" || settings.TLSKeyFile == "") {
		if crt, key, err := storage.EnsureSelfSignedTLS(*dataDir); err == nil {
			settings.TLSCertFile = crt
			settings.TLSKeyFile = key
			_ = store.SaveSettings(settings)
		}
	}

	srvHandler := api.NewServer(store, colMgr, parser, fwMgr, repSvc, secEng, whDisp)
	bindHost := settings.ListenAddr
	if settings.BindLocalOnly {
		bindHost = "127.0.0.1"
	} else if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	listenAddr := fmt.Sprintf("%s:%d", bindHost, settings.Port)
	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srvHandler.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	proto := "http"
	if settings.EnableHTTPS && settings.TLSCertFile != "" && settings.TLSKeyFile != "" {
		proto = "https"
	}
	initStatus := "已完成管理员注册 (遗忘密码可执行 trace password 重置)"
	if !settings.Initialized {
		initStatus = "未初始化 — 请首次打开安全入口地址注册创建管理员账号"
	}

	log.Printf("========================================================")
	log.Printf("  Trace 网站监控与安全分析面板 v%s 已启动", api.PanelVersion)
	log.Printf("  本机访问地址: %s://localhost:%d%s", proto, settings.Port, settings.SecurityEntrance)
	log.Printf("  局域网/外网:  %s://%s:%d%s", proto, detectLocalIP(), settings.Port, settings.SecurityEntrance)
	if settings.Initialized {
		log.Printf("  管理员账号:   %s", settings.AdminUser)
	}
	log.Printf("  账号初始化:   %s", initStatus)
	if settings.BaotaCompatMode {
		log.Printf("  宝塔兼容模式: 已自动开启 (0历史回放 / 80·443隔离保护)")
	}
	log.Printf("  数据存储目录: %s", *dataDir)
	log.Printf("========================================================")

	var wafSrv *http.Server
	if *wafListen != "" || len(wafRoutes) != 0 {
		host, port, err := net.SplitHostPort(*wafListen)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() || port == "0" {
			log.Fatal("[trace] inline WAF requires a loopback listener with an explicit port")
		}
		listener, err := net.Listen("tcp", *wafListen)
		if err != nil {
			log.Fatalf("[trace] WAF listener: %v", err)
		}
		handler, err := secEng.NewInlineWAF(listener.Addr(), wafRoutes, *wafMaxBody)
		if err != nil {
			_ = listener.Close()
			log.Fatalf("[trace] WAF configuration: %v", err)
		}
		wafSrv = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 25 * time.Second,
			IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
		log.Printf("[trace] 在线 WAF 正在监听 %s，已配置 %d 个站点路由", listener.Addr(), len(wafRoutes))
		go func() {
			if err := wafSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
				log.Fatalf("[trace] WAF listener stopped: %v", err)
			}
		}()
	}

	go func() {
		var serveErr error
		if proto == "https" {
			serveErr = httpSrv.ListenAndServeTLS(settings.TLSCertFile, settings.TLSKeyFile)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("[trace] server listen error: %v", serveErr)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("[trace] shutting down gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if wafSrv != nil {
		_ = wafSrv.Shutdown(ctx)
	}
	_ = httpSrv.Shutdown(ctx)
}

func runAgentCmd(args []string) {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	masterURL := fs.String("server", "", "Master Trace panel URL (e.g. http://1.2.3.4:9098)")
	token := fs.String("token", "", "Agent authentication token")
	nodeID := fs.String("node", "", "Unique node identifier")
	_ = fs.Parse(args)

	if *masterURL == "" || *token == "" {
		log.Fatalf("Usage: trace agent --server http://MASTER_IP:9098 --token trace_agent_xxx [--node node-01]")
	}
	if *nodeID == "" {
		h, _ := os.Hostname()
		*nodeID = h
	}
	endpoint := strings.TrimRight(*masterURL, "/") + "/api/v1/agent/ingest"
	log.Printf("[trace-agent] node=%s forwarding Nginx logs to %s", *nodeID, endpoint)

	locator := enricher.NewIPLocator(assets.IP2RegionXDB)
	parser := collector.NewParser(locator)
	sites := collector.ScanNginxSites()
	log.Printf("[trace-agent] discovered %d local Nginx sites", len(sites))

	client := &http.Client{Timeout: 10 * time.Second}
	batchCh := make(chan model.LogEntry, 8192)

	for _, site := range sites {
		s := site
		go func() {
			f, err := os.Open(s.AccessLogPath)
			if err != nil {
				return
			}
			_, _ = f.Seek(0, 2)
			r := bufio.NewReader(f)
			rule := storage.DefaultFilterRule()
			for {
				line, err := r.ReadString('\n')
				if len(line) > 0 {
					if ent, ok := parser.ParseAccessLine(*nodeID, s.ID, s.Name, line, rule, true); ok {
						batchCh <- *ent
					}
				}
				if err != nil {
					time.Sleep(500 * time.Millisecond)
				}
			}
		}()
	}

	ticker := time.NewTicker(2 * time.Second)
	var buf []model.LogEntry
	for {
		select {
		case item := <-batchCh:
			buf = append(buf, item)
			if len(buf) >= 500 {
				sendAgentBatch(client, endpoint, *token, buf)
				buf = buf[:0]
			}
		case <-ticker.C:
			if len(buf) > 0 {
				sendAgentBatch(client, endpoint, *token, buf)
				buf = buf[:0]
			}
		}
	}
}

func sendAgentBatch(client *http.Client, url, token string, batch []model.LogEntry) {
	b, _ := json.Marshal(batch)
	req, err := http.NewRequest("POST", url, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Trace-Agent-Token", token)
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
}

// ==================== Interactive SSH Management CLI (`trace`) ====================

func runInteractiveCLI(dataDir string) {
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Println("\n========================================================")
		fmt.Printf("       Trace 网站监控与安全面板 命令行管理工具 v%s\n", api.PanelVersion)
		fmt.Println("========================================================")
		fmt.Println("  (1) 查看面板访问地址与初始账号信息")
		fmt.Println("  (2) 重置管理员密码")
		fmt.Println("  (3) 修改面板监听端口")
		fmt.Println("  (4) 修改或关闭安全入口路径 (Security Entrance)")
		fmt.Println("  (5) 重启 Trace 面板服务")
		fmt.Println("  (6) 停止 / 启动 Trace 面板服务")
		fmt.Println("  (7) 查看面板实时运行日志 (journalctl)")
		fmt.Println("  (8) 一键检查并在线更新 Trace 到最新版本")
		fmt.Println("  (9) 一键卸载 Trace 面板")
		fmt.Println("  (10) 紧急关闭面板 2FA 手机动态口令 (trace 2fa-off)")
		fmt.Println("  (11) 紧急解除面板域名绑定与恢复 IP 访问 (trace domain-off)")
		fmt.Println("  (0) 退出菜单")
		fmt.Println("========================================================")
		fmt.Print("请输入功能编号 [0-11]: ")

		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(choice)
		switch choice {
		case "1":
			printPanelInfo(dataDir)
		case "2":
			fmt.Print("请输入新的管理员密码 (至少6位): ")
			pw, _ := reader.ReadString('\n')
			resetPasswordCLI(dataDir, []string{strings.TrimSpace(pw)})
			restartSystemdQuiet()
		case "3":
			fmt.Print("请输入新的面板监听端口 [80-65535]: ")
			pStr, _ := reader.ReadString('\n')
			changePortCLI(dataDir, []string{strings.TrimSpace(pStr)})
			restartSystemdQuiet()
		case "4":
			fmt.Print("请输入新的安全入口 (如 /trace_admin，输入 off 关闭安全入口): ")
			ent, _ := reader.ReadString('\n')
			changeEntranceCLI(dataDir, []string{strings.TrimSpace(ent)})
			restartSystemdQuiet()
		case "5":
			_ = exec.Command("systemctl", "restart", "trace-panel").Run()
			fmt.Println("✅ Trace 面板服务已重启")
		case "6":
			if exec.Command("systemctl", "is-active", "--quiet", "trace-panel").Run() == nil {
				_ = exec.Command("systemctl", "stop", "trace-panel").Run()
				fmt.Println("⏹️ Trace 面板服务已停止")
			} else {
				_ = exec.Command("systemctl", "start", "trace-panel").Run()
				fmt.Println("▶️ Trace 面板服务已启动")
			}
		case "7":
			cmd := exec.Command("journalctl", "-u", "trace-panel", "-n", "50", "--no-pager")
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			_ = cmd.Run()
		case "8":
			runUpdateCLI(dataDir, nil)
		case "9":
			fmt.Print("确认卸载 Trace 面板并还原服务器系统设置？(输入 yes 确认卸载): ")
			confirm, _ := reader.ReadString('\n')
			if strings.TrimSpace(confirm) == "yes" {
				fmt.Print("是否同时删除所有历史监控统计数据库？(y/N): ")
				delData, _ := reader.ReadString('\n')
				uninstallCLI(dataDir, strings.EqualFold(strings.TrimSpace(delData), "y"), true)
				return
			}
		case "10":
			disable2FACLI(dataDir)
			restartSystemdQuiet()
		case "11":
			disableDomainCLI(dataDir)
			restartSystemdQuiet()
		case "0", "q", "exit":
			return
		default:
			fmt.Println("无效选项，请重新输入。")
		}
	}
}

func printPanelInfo(dataDir string) {
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("无法读取数据目录 (%s): %v\n", dataDir, err)
		return
	}
	defer store.Close()

	s := store.GetSettings()
	proto := "http"
	if s.EnableHTTPS {
		proto = "https"
	}
	ip := detectLocalIP()
	accountDisplay := s.AdminUser
	statusHint := "已完成注册 (遗忘密码可通过 `trace password 新密码` 重置)"
	if !s.Initialized {
		accountDisplay = "(待首次访问网页向导注册创建)"
		statusHint = "请直接打开上方带安全入口的网址完成管理员注册"
	}

	fmt.Println("\n--------------------------------------------------------")
	fmt.Printf("  面板品牌:        Trace 网站监控与安全分析 (v%s)\n", api.PanelVersion)
	fmt.Printf("  外网/局域网地址: %s://%s:%d%s\n", proto, ip, s.Port, s.SecurityEntrance)
	fmt.Printf("  本机访问地址:    %s://localhost:%d%s\n", proto, s.Port, s.SecurityEntrance)
	fmt.Printf("  管理员账号:      %s\n", accountDisplay)
	fmt.Printf("  初始化状态:      %s\n", statusHint)
	fmt.Printf("  宝塔兼容模式:    %v\n", s.BaotaCompatMode)
	fmt.Printf("  Agent 接入令牌:  %s\n", s.AgentToken)
	fmt.Println("--------------------------------------------------------")
}

func resetPasswordCLI(dataDir string, args []string) {
	if len(args) == 0 || len(args[0]) < 6 {
		fmt.Println("❌ 密码长度至少为 6 位。用法: trace password <新密码>")
		return
	}
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("错误: %v\n", err)
		return
	}
	defer store.Close()
	s := store.GetSettings()
	if s.AdminUser == "" {
		s.AdminUser = "admin"
	}
	s.Initialized = true
	s.PasswordHash = storage.HashPassword(args[0])
	if err := store.SaveSettings(s); err != nil {
		fmt.Printf("保存失败: %v\n", err)
		return
	}
	_ = os.Remove(filepath.Join(dataDir, "initial_credentials.json"))
	fmt.Printf("✅ 管理员 (%s) 密码已成功重置！\n", s.AdminUser)
}

func changePortCLI(dataDir string, args []string) {
	if len(args) == 0 {
		fmt.Println("用法: trace port <端口号>")
		return
	}
	p, err := strconv.Atoi(args[0])
	if err != nil || p < 80 || p > 65535 {
		fmt.Println("❌ 端口号必须在 80 ~ 65535 之间")
		return
	}
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("错误: %v\n", err)
		return
	}
	defer store.Close()
	s := store.GetSettings()
	s.Port = p
	_ = store.SaveSettings(s)
	fmt.Printf("✅ 面板端口已修改为 %d\n", p)
}

func changeEntranceCLI(dataDir string, args []string) {
	if len(args) == 0 {
		fmt.Println("用法: trace entrance </安全路径 | off>")
		return
	}
	ent := strings.TrimSpace(args[0])
	if ent == "off" || ent == "/" {
		ent = ""
	} else if !strings.HasPrefix(ent, "/") {
		ent = "/" + ent
	}
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("错误: %v\n", err)
		return
	}
	defer store.Close()
	s := store.GetSettings()
	s.SecurityEntrance = ent
	_ = store.SaveSettings(s)
	fmt.Printf("✅ 安全入口已更新为: %s\n", func() string {
		if ent == "" {
			return "(已关闭)"
		}
		return ent
	}())
}

func runUpdateCLI(dataDir string, args []string) {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	repoFlag := fs.String("repo", "", "GitHub private repo (default TraceTL/Trace-SUR)")
	tokenFlag := fs.String("token", "", "GitHub read-only token")
	proxyFlag := fs.String("proxy", "", "Optional proxy prefix")
	_ = fs.Parse(args)

	var savedRepo, savedToken, savedProxy string
	if store, err := storage.NewEngine(dataDir); err == nil {
		u := store.GetSettings().Update
		savedRepo, savedToken, savedProxy = u.Repo, u.Token, u.Proxy
		store.Close()
	}

	repo := *repoFlag
	if repo == "" {
		repo = savedRepo
	}
	token := *tokenFlag
	if token == "" {
		token = savedToken
	}
	proxy := *proxyFlag
	if proxy == "" {
		proxy = savedProxy
	}
	repo, token, proxy = updater.ResolveCredentials(dataDir, repo, token, proxy)

	fmt.Printf("正在检查私有仓库 (%s) 最新版本 (当前版本: v%s)...\n", repo, api.PanelVersion)
	info, err := updater.CheckLatest(repo, token, api.PanelVersion)
	if err != nil {
		fmt.Printf("❌ 检查更新失败: %v\n", err)
		fmt.Println("提示: 可通过 `GITHUB_TOKEN=github_pat_xxx trace update` 或在网页后台设置只读 Token。")
		return
	}
	if !info.HasUpdate {
		fmt.Printf("✅ 当前已是最新版本 (%s)，无需更新。\n", info.LatestVersion)
		return
	}
	fmt.Printf("发现新版本 %s，正在下载并校验更新包 (%s)...\n", info.LatestVersion, info.AssetName)
	if _, err := updater.ApplySelfUpdate(repo, token, proxy, api.PanelVersion); err != nil {
		fmt.Printf("❌ 在线更新失败: %v\n", err)
		return
	}
	restartSystemdQuiet()
	fmt.Printf("🎉 Trace 已平滑升级至 %s 并重启服务（全部历史数据已完整保留）！\n", info.LatestVersion)
}

func cleanupFirewallCLI(dataDir string) {
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		return
	}
	defer store.Close()
	fw := firewall.NewManager(store)
	if err := fw.CleanupAll(); err != nil {
		fmt.Printf("清理防火墙规则失败: %v\n", err)
		return
	}
	fw.Stop()
}

func disable2FACLI(dataDir string) {
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("错误: %v\n", err)
		return
	}
	defer store.Close()
	s := store.GetSettings()
	s.TOTPEnabled = false
	s.TOTPSecret = ""
	if err := store.SaveSettings(s); err != nil {
		fmt.Printf("保存失败: %v\n", err)
		return
	}
	fmt.Println("✅ 面板 2FA 手机动态口令已紧急关闭（现可仅凭账号密码登录，重启服务后立即生效）。")
}

func disableDomainCLI(dataDir string) {
	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("错误: %v\n", err)
		return
	}
	defer store.Close()
	s := store.GetSettings()
	s.PanelDomain = ""
	s.BlockDirectIP = false
	s.BindLocalOnly = false
	if err := store.SaveSettings(s); err != nil {
		fmt.Printf("保存失败: %v\n", err)
		return
	}
	baota.CleanupPanelDomainProxyFiles()
	fmt.Println("✅ 已解除面板域名绑定、恢复公网 IP:端口访问并清理独立反代文件（重启服务后立即生效）。")
}

func uninstallCLI(dataDir string, removeData bool, interactive bool) bool {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		fmt.Println("卸载需要在 Linux 上以 root 运行。")
		return false
	}
	if removeData && filepath.Clean(dataDir) != baota.DefaultDataDir {
		fmt.Println("仅支持删除默认 Trace 数据目录 /opt/trace/data。")
		return false
	}
	fmt.Println("正在停止 Trace 服务并按安装前状态逐项还原服务器设置...")
	_ = exec.Command("systemctl", "stop", "trace-panel").Run()

	store, err := storage.NewEngine(dataDir)
	if err != nil {
		fmt.Printf("读取本机 Trace 数据失败，已保留安装目录以便重试: %v\n", err)
		return false
	}
	hasQuarantine, err := store.HasQuarantinedFiles()
	if err != nil {
		store.Close()
		fmt.Printf("无法读取隔离库状态: %v\n", err)
		return false
	}
	if hasQuarantine {
		removeData = false
		fmt.Printf("隔离库仍有文件，保留 %s。\n", dataDir)
	}
	for _, rec := range store.ListQuarantineRecords() {
		if rec.Status == "quarantined" {
			if interactive {
				fmt.Printf("保留隔离记录与样本: %q\n", rec.OrigPath)
			}
		}
	}
	cleanupErr := firewall.CleanupHostRules(store)
	store.Close()
	if cleanupErr != nil {
		fmt.Printf("防火墙清理未完成，已保留安装目录以便重试: %v\n", cleanupErr)
		return false
	}

	// 3. Revert Trace-opened firewall panel ports & sysctl changes recorded in system_changes.json
	ledger := baota.LoadLedger(dataDir)
	if runtime.GOOS == "linux" {
		for _, entry := range ledger.OpenedFirewallPorts {
			if strings.HasPrefix(entry, "ufw:") {
				portSpec := strings.TrimPrefix(entry, "ufw:")
				if out, err := exec.Command("ufw", "delete", "allow", portSpec).CombinedOutput(); err != nil {
					fmt.Printf("撤销端口 %s 失败: %s (%v)\n", portSpec, out, err)
					return false
				}
			} else {
				backend, portSpec, _ := strings.Cut(entry, ":")
				for _, scope := range []string{"runtime", "permanent"} {
					if backend != "firewalld" && backend != "firewalld-"+scope {
						continue
					}
					args := []string{}
					if scope == "permanent" {
						args = append(args, "--permanent")
					}
					if exec.Command("firewall-cmd", append(args, "--query-port="+portSpec)...).Run() == nil {
						if out, err := exec.Command("firewall-cmd", append(args, "--remove-port="+portSpec)...).CombinedOutput(); err != nil {
							fmt.Printf("撤销端口 %s 失败: %s (%v)\n", portSpec, out, err)
							return false
						}
					}
				}
			}
		}
		if ledger.PrevTCPSynCookies != "" {
			if err := exec.Command("sysctl", "-w", "net.ipv4.tcp_syncookies="+ledger.PrevTCPSynCookies).Run(); err != nil {
				fmt.Printf("恢复 tcp_syncookies 失败: %v\n", err)
				return false
			}
			fmt.Printf("  ↩ 已恢复内核 tcp_syncookies=%s\n", ledger.PrevTCPSynCookies)
		}
	}

	// 4. Clean all standalone 00_trace_*.conf files across Baota & native Linux Nginx/Apache and reload safely
	removedConfs, err := baota.CleanupAllTraceWebConfigs(dataDir)
	if err != nil {
		fmt.Printf("Web 配置清理未完成，已保留安装目录以便重试: %v\n", err)
		return false
	}
	for _, p := range removedConfs {
		fmt.Printf("  ↩ 已清理独立 Web 配置并重载服务: %s\n", p)
	}

	// 5. Remove systemd service & trace CLI links
	_ = exec.Command("systemctl", "disable", "trace-panel").Run()
	_ = os.Remove("/etc/systemd/system/trace-panel.service")
	_ = exec.Command("systemctl", "daemon-reload").Run()
	for _, path := range []string{"/usr/local/bin/trace", "/usr/bin/trace"} {
		if target, err := os.Readlink(path); err == nil && target == "/opt/trace/trace" {
			_ = os.Remove(path)
		}
	}
	if removeData {
		if err := os.RemoveAll(dataDir); err != nil {
			fmt.Printf("清理 Trace 数据目录失败: %v\n", err)
			return false
		}
		_ = os.Remove("/opt/trace/trace")
		_ = os.Remove("/opt/trace")
		fmt.Println("Trace 面板、数据和已登记的主机配置已清理。")
	} else {
		_ = os.Remove("/opt/trace/trace")
		fmt.Printf("✅ Trace 面板程序已卸载并还原服务器配置（监控历史库保留在 %s）。\n", dataDir)
	}
	return true
}

func restartSystemdQuiet() {
	if runtime.GOOS == "linux" {
		_ = exec.Command("systemctl", "restart", "trace-panel").Run()
	}
}

func detectLocalIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		var fallback string
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil {
				continue
			}
			if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
				continue
			}
			if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
				if fallback == "" {
					fallback = ip4.String()
				}
				continue
			}
			return ip4.String()
		}
		if fallback != "" {
			return fallback
		}
	}
	return "127.0.0.1"
}
