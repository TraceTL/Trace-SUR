# Trace 网站监控与安全分析面板 (`v2.5.2` · `TraceTL/Trace-SUR`)

**Trace** 是一款独立、零外部依赖的服务器网站日志实时监控、流量分析与主动安全防御面板。完整适配 **Nginx 与 Apache**，同时兼容 **宝塔面板 (`bt.cn`)** 与 **无宝塔的原生 Linux 环境**（Ubuntu / Debian / CentOS / Rocky / AlmaLinux），内置离线 `ip2region` 归属地库、语义检测引擎、云端规则热同步与服务器文件隔离库。

---

## v2.5.2 构建修复

- 修复「Linux firewall verification」在全新检出上编译失败，进而跳过发布任务的问题：`//go:embed all:dist` 需要 `assets/dist` 存在，而该目录此前只由前端构建生成。仓库现在跟踪 `assets/dist/.gitkeep`，工作流在编译前也会补建该目录。
- 功能与 v2.5.1 一致，仅版本号与构建流程调整。

## v2.5.1 安全修复

- SSH 自动封禁只采信通过来源核对和完整格式校验的 `sshd` journald 记录。传统文本日志仍记录事件。升级时会尝试撤销旧版无法确认来源的 SSH 封禁，保留历史。
- 手动与自动 Web IP 封禁以及 SSH 封禁共用内核规则回读。SSH 使用系统实际监听端口，Web 范围是 TCP 80/443。面板根据当前规则显示状态。套用 CDN 时，宿主机内核匹配的是连接对端，访客请求需要由可见请求内容的 Web 层处理。
- 在线 WAF 可以在向应用转发前检查请求。命中规则立即返回 `403`，安全事件标记为「已阻断请求」。这项功能需要网站流量接入在线 WAF 网关。

### 接入在线 WAF

在现有 `trace server` 启动参数后追加以下选项。将 `example.com` 替换成站点域名，`8081` 替换成站点在本机的 HTTP 上游端口。多个站点可重复使用 `--waf-route`。

```text
--waf-listen 127.0.0.1:9180 --waf-route example.com=http://127.0.0.1:8081
```

在该域名的 Nginx 公开入口保留现有 TLS 配置，将需要保护的应用请求转发到网关。上游应用通过本机端口提供服务，公开入口应统一经过网关。

```nginx
location / {
    proxy_pass http://127.0.0.1:9180;
    proxy_set_header Host $host;
    proxy_set_header X-Trace-Client-IP $remote_addr;
    proxy_set_header X-Trace-Client-Proto $scheme;
}
```

网关检查请求路径、查询参数和请求体。默认完整读取不超过 1 MiB 的请求体，可用 `--waf-max-body` 调整上限，超限返回 `413`。当前支持普通 HTTP 代理流量，压缩请求体返回 `415`，协议升级请求返回 `400`。

## v2.5.0 更新

- 支持独立启停站点定时探活。日志和 IP 统计可临时显示默认隐藏的本机与内网记录。
- 访问日志、IP、URL、来路、假蜘蛛和安全事件支持更多组合筛选。封禁历史记录支持 CSV 导出、Web 重新封禁与转入白名单。
- 修正宝塔 Apache `SSL.` 占位名称，归并站点后可继续查询旧站点的统计和分片日志。
- Web 层封禁可在正确配置 CDN 真实 IP 后启用。卸载按账本清理 Trace 配置；隔离库仍有文件时保留数据目录和原路径记录。

## 核心功能亮点

1. **Nginx 与 Apache 全面同等支持 + 无宝塔原生 Linux 适配**
   - 自动识别宝塔站点目录以及原生 Linux 下的 `/etc/nginx/conf.d`、`/etc/apache2/sites-enabled`、`/etc/httpd/conf.d` 等配置，自动解析 Nginx `server {}` 与 Apache `<VirtualHost>` 站点、日志路径及网站根目录。
   - 完整支持 Nginx 标准/JSON 增强日志、Apache Combined（含 `%D` 微秒耗时）、Apache JSON 增强日志与 Apache 2.4 错误日志。
   - 一键注入独立的 CDN 真实 IP 透传（Nginx `real_ip` / Apache `mod_remoteip`）、并发/慢连接护盾与面板域名反代配置，均内置 `nginx -t` / `apachectl -t` 语法预检与失败自动回滚。

2. **PHP 深度防注入 + 开源木马特征同步 + 服务器文件隔离库**
   - **HTTP 层 PHP 防护**：基于 OWASP CRS PHP 函数/变量字典与内置规则，实时拦截 `php://filter` / `php://input` / `phar://` 伪协议、`allow_url_include` / `auto_prepend_file` 注入、PHP 反序列化及 `.phtml`/`.phar`/`.user.ini` 危险上传。
   - **多源规则自动同步**：每 12 小时自动热同步 Nuclei CVE、OWASP CRS 核心字典、PHP 规则及开源木马特征库（`Neo23x0/signature-base`、`Yara-Rules/rules`、`scr34m/php-malware-scanner`），断网自动回退本地基线。
   - **分级安全隔离（绝不自动删除文件）**：
     - 确凿高危木马（`eval($_POST)`、冰蝎、哥斯拉、蚁剑、JSP/ASP 后门）自动移入 `/opt/trace/data/quarantine/`（`0400` 不可执行权限，500MB 上限保护）。
     - 疑似混淆加密脚本（如商业加密插件）仅记录告警，不自动移动。
     - 面板支持随时一键 **原位恢复**、**恢复并加白**、**手动隔离** 或 **彻底删除**。

3. **简洁防护界面 + 10 分钟滚动威胁评分阶梯封禁**
   - 防御设置划分为 **核心防护设置** 与可折叠的 **更多高级参数**，上手直观。
   - 单 IP 在 10 分钟窗口内累计威胁评分达到阈值（默认 `10` 分，可自定义）即自动触发四阶梯封禁：**`15 分钟 → 2 小时 → 24 小时 → 7 天`**（7 天无违规自动清零；**自动封禁永不永久拉黑**，仅手动封禁允许永久拉黑）。
   - 同时保留平时/战时自适应切换、一键紧急暂停自动封禁、独立 SSH 防爆破与四重防锁死防火墙（Web 封禁锁死 TCP 80/443，管理员 IP 自动豁免）。

4. **实时邮件安全警报（防轰炸保护）**
   - 复用已有 SMTP 通道，支持按事件类型独立勾选通知：木马检测与隔离、评分/CC 自动封禁、SSH 爆破、站点宕机/暗链篡改、SSL 证书到期。
   - 内置同类事件 **10 分钟冷却** + **每小时 12 封硬上限**，防止攻击高峰期导致发信邮箱被封禁。

5. **面板上线域名绑定 + 生产运维加固**
   - 新装保持开箱即用的 `IP:端口` 访问；正式上线后可在设置中绑定面板域名、一键生成 Nginx / Apache HTTPS 反向代理，并可开启 **禁止裸 IP 直连**（应急恢复命令 `trace domain-off`）。
   - 支持 **配置、站点、白名单与自定义规则一键 JSON 导出备份与导入恢复**（导出自动剔除密码与 2FA 密钥）。
   - 内置 2FA 双因素认证、管理员操作审计日志、异步多线路防卡死在线更新（SHA256 校验 + 单步原子替换）。

---

## 服务器一键安装

### 在线安装
```bash
curl -fsSL https://raw.githubusercontent.com/TraceTL/Trace-SUR/main/scripts/install.sh | sudo bash
```

### 离线安装
将 `dist/trace-linux-amd64.tar.gz`（ARM64 使用 `trace-linux-arm64.tar.gz`）上传至服务器 `/root` 后执行：

```bash
cd /root && tar -xzf trace-linux-amd64.tar.gz && cd trace-linux-amd64 && sudo bash install.sh --offline
```

---

## SSH 终端管理命令 (`trace`)

```bash
trace                        # 打开交互式运维管理菜单
trace update                 # 从 GitHub Release 校验 SHA256 在线平滑升级
trace info                   # 查看面板访问地址、绑定域名与安全入口
trace password <新密码>       # 重置管理员密码
trace port <新端口号>         # 修改面板监听端口
trace entrance </路径|off>   # 修改或关闭安全入口路径
trace domain-off             # 应急解除面板域名访问限制（恢复 IP 访问）
trace 2fa-off                # 手机遗失时紧急关闭 2FA 双因素认证
trace cleanup-firewall       # 清空所有 Trace 防火墙规则链（应急恢复）
trace uninstall              # 卸载程序并保留数据
trace uninstall --purge-data # 同时清理默认数据目录，隔离库非空时保留数据
```
