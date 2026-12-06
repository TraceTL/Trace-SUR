# Trace 网站监控与安全分析面板 (`v2.1.0` · `TraceTL/Trace-SUR`)

**Trace** 是一款独立、零外部依赖、与 **宝塔面板 (`bt.cn`) 100% 零冲突共生**、面向中高并发生产环境打造的服务器网站日志实时监控、流量分析与主动安全防御面板。采用 **Google Material Design 3 + Framer Motion** 流体界面，内嵌离线 `ip2region` 归属地库、**CrowdSec 双速令牌桶 + OWASP CRS 累积评分防误判引擎**以及全球/中国双视图矢量飞线攻击地图。

---

## ✨ v2.1.0 核心升级特性

- **宝塔面板深度兼容模式**：安装与运行期自动识别宝塔环境，避让宝塔端口与 SSH 端口，过滤 `0.default.conf` / `phpmyadmin` 内部站点，首次挂载 **0 历史日志回放**（多站服务器 0% CPU 抖动），内核防火墙严格限定仅作用于 `80 / 443` Web 端口，永不锁死服务器。
- **首次安装管理员注册向导**：移除默认硬编码密码，新装服务器首次通过安全入口访问时引导创建唯一管理员账号，注册完成后初始化接口自动永久锁定。
- **CrowdSec + OWASP CRS 防误判引擎**：自动剥离静态资源与搜索引擎蜘蛛，支持「宽松防误报 / 平衡推荐 / 高敏严格」三档切换与 WordPress/Halo/Typecho 后台豁免。
- **CDN 真实访客 IP 精准溯源 & 防误封 CDN**：内置 Cloudflare IPv4/IPv6 与主流 CDN 网段右起逐跳可信剥离（防伪造 `X-Forwarded-For`），永不封禁 CDN 边缘节点，支持一键为宝塔安全注入 `00_trace_cdn_realip.conf`（带 `nginx -t` 预检与自动回滚）。
- **可视化自定义防御规则 & 攻击取证加白闭环**：支持多字段/正则/滑动窗口自定义放行或拉黑规则；点击任意安全事件即可展开取证抽屉查看载荷与关联日志，一键加入/取消 IP 或 URL 白名单；所有设置变更均配备二次确认与影响评估弹窗。

---

## 🚀 服务器一键安装（`TraceTL/Trace-SUR`）

### 方式一：一键在线安装（公开仓库免令牌）
```bash
curl -fsSL https://raw.githubusercontent.com/TraceTL/Trace-SUR/main/scripts/install.sh | sudo bash
```
安装完成后，复制终端输出的带安全入口链接在浏览器打开，即可进入 **新管理员注册向导**。

### 方式二：离线安装包上传一键安装
从 Release 或本地 `dist/` 上传 `trace-linux-amd64.tar.gz`（ARM64 服务器用 `trace-linux-arm64.tar.gz`）后执行：

```bash
tar -xzf trace-linux-amd64.tar.gz && cd trace-linux-amd64 && sudo bash install.sh --offline
```

---

## 🔄 一键在线平滑更新（100% 保留历史数据库与配置）

1. **SSH 终端一键更新**：直接输入 **`trace update`**（或输入 `trace` 选择菜单 `8`）。
2. **网页后台一键升级**：进入「全局策略与告警设置 -> 面板安全、白名单与更新」点击 **「检查新版本」 -> 「一键在线升级」**。

---

## 🛠️ SSH 终端管理命令 (`trace`)

```bash
trace                        # 打开交互式运维管理菜单
trace update                 # 从 GitHub Release 一键在线平滑更新到最新版本
trace info                   # 查看面板访问地址、随机安全入口与初始化状态
trace password <新密码>       # 重置管理员密码
trace port <新端口号>         # 修改面板监听端口
trace entrance </路径|off>   # 修改或关闭安全入口路径
```
