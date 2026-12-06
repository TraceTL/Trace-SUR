# Trace 网站监控与安全分析面板 (`v2.2.0` · `TraceTL/Trace-SUR`)

**Trace** 是一款独立、零外部依赖、与 **宝塔面板 (`bt.cn`) 100% 零冲突共生**、面向中高并发生产环境打造的服务器网站日志实时监控、流量分析与主动安全防御面板。采用 **Google Material Design 3 + Framer Motion** 流体界面，内嵌离线 `ip2region` 归属地库、**CrowdSec 双速令牌桶 + OWASP CRS 多层解码防误判引擎**以及全球/中国双视图矢量飞线攻击地图。

---

## ✨ v2.2.0 全功能与安全加固亮点

### 🛡️ 五大核心安全底座加固
1. **四重物理防锁死防火墙**：`ipset` / `nftables` / `iptables` / `ufw` / `firewalld` 全部 5 大驱动统一将 Web 封禁锁死在 `TCP 80, 443`；置顶 `trace_allow` 优先放行链；安装时的 SSH 客户端 IP 与每次登录面板的动态宽带 IP 自动获得 **24 小时防锁死免死保护**；SSH 爆破封禁采用独立限时监狱（最长 1 小时自动解封），100% 杜绝锁死服务器。
2. **供应链防篡改在线更新**：网页端锁死官方发布源，升级过程强制校验 Release `SHA256SUMS` 哈希签名与新二进制自检通过后才原子替换。
3. **高强度慢哈希与 `0600` 库权限**：管理员密码采用 `PBKDF2-HMAC-SHA256`（21 万次迭代 + 独立随机盐，支持旧库无感升级），数据目录与 `.db` 文件强制 `0700 / 0600` 仅 root 可读。
4. **日志路径安全沙箱 & CSRF 防护**：严格限制站点日志路径范围（拦截目录穿越、软链接指向系统敏感文件），全写接口启用同源 `Origin` 与自定义头防跨站校验。
5. **一键自签名 HTTPS & `127.0.0.1` 反代隐藏**：零 OpenSSL 依赖一键签发 10 年期 ECDSA P-256 加密证书，或切换仅本机监听配合宝塔 Nginx HTTPS 反代实现公网零端口暴露。

### 🚀 六大主流标杆能力集成
- **A. 真假蜘蛛双重核验（SEO 防污染）**：内置百度、Google、必应、头条、搜狗等官方蜘蛛网段 + 异步反向 DNS（FCrDNS）核验，自动揪出伪造蜘蛛 UA 的恶意爬虫并支持一键拉黑。
- **B. 可视化 GeoIP 地域封禁**：支持一键拦截中国境外访问或自定义地区黑白名单，同时**自动豁免已核验的 Googlebot / Bingbot 真蜘蛛**，兼顾安全与海外 SEO。
- **C. 多层反绕过载荷解码（Anti-Evasion）**：检测前自动执行三重 URL 解码、HTML 实体解码、Unicode/Hex 还原与 SQL `/*!...*/` / `/**/` 注释剥离，精准拦截编码混淆攻击。
- **D. 站点主动探活 + 暗链篡改巡检 + 宿主机资源负载**：后台定时拨测源站存活状态、TTFB 响应耗时并扫描首页博彩/色情暗链篡改，首页同屏展示宿主机 CPU、物理内存、Load 负载与磁盘占用。
- **E. 全发行版 SSH 双通道守护**：同时兼容传统 `/var/log/auth.log`、`/var/log/secure` 与 Debian 12 / Ubuntu 24.04+ 纯 `systemd-journald` 认证流。
- **F. 来路域名分析与防盗链中心**：自动归类直接访问、自然搜索、社交引流，智能标记高占比偷跑静态资源带宽的外部盗链域名，支持一键生成防盗链封禁规则。

---

## 🚀 服务器一键安装（`TraceTL/Trace-SUR`）

### 方式一：一键在线安装（公开仓库免令牌）
```bash
curl -fsSL https://raw.githubusercontent.com/TraceTL/Trace-SUR/main/scripts/install.sh | sudo bash
```

### 方式二：离线安装包上传一键安装（推荐宝塔文件直接上传）
将 `dist/trace-linux-amd64.tar.gz`（ARM64 用 `trace-linux-arm64.tar.gz`）上传至服务器 `/root` 后执行：

```bash
cd /root && tar -xzf trace-linux-amd64.tar.gz && cd trace-linux-amd64 && sudo bash install.sh --offline
```

---

## 🛠️ SSH 终端管理命令 (`trace`)

```bash
trace                        # 打开交互式运维管理菜单
trace update                 # 从 GitHub Release 一键校验 SHA256 在线平滑升级
trace info                   # 查看面板访问地址、随机安全入口与初始化状态
trace password <新密码>       # 重置管理员密码
trace port <新端口号>         # 修改面板监听端口
trace entrance </路径|off>   # 修改或关闭安全入口路径
trace cleanup-firewall       # 一键清空所有 Trace 防火墙规则链（应急恢复）
```
