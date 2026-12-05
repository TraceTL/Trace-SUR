# Trace 网站监控与安全分析面板 (`TraceTL/Trace-SUR`)

**Trace** 是一款独立、零外部依赖、面向中高并发生产环境（单机日均 100 万～1000 万请求）打造的服务器网站日志实时监控、流量分析与主动安全防御面板。采用 **Google Material Design 3 + Framer Motion 流体弹簧动效**，内嵌离线 `ip2region` 归属地库与全球/中国双视图矢量飞线攻击地图。

---

## 🚀 服务器一键安装（私有仓库 `TraceTL/Trace-SUR`）

### 方式一：私有 GitHub 一键在线安装（生产推荐）
请先在 GitHub 生成一个仅限 `TraceTL/Trace-SUR` 仓库 **`Contents: Read-only`** 权限的 Fine-grained Token（`github_pat_xxx`），在 Linux 服务器执行：

```bash
export GITHUB_TOKEN="github_pat_你的只读令牌"
curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" \
  -H "Accept: application/vnd.github.raw" \
  "https://api.github.com/repos/TraceTL/Trace-SUR/contents/scripts/install.sh" \
  | sudo -E bash
```

*(安装脚本已默认绑定 `TraceTL/Trace-SUR`，并将只读更新凭证以 `0600` 权限安全写入 `/opt/trace/data/update.conf`，后续升级无需再次输入令牌。)*

### 方式二：离线安装包上传一键安装
从 Release 或本地 `dist/` 上传 `trace-linux-amd64.tar.gz`（ARM64 服务器用 `trace-linux-arm64.tar.gz`）后执行：

```bash
tar -xzf trace-linux-amd64.tar.gz && cd trace-linux-amd64 && sudo bash install.sh --offline
```

---

## 🔄 一键在线平滑更新（100% 保留历史数据库与配置）

推送新版本标签（如 `git tag v2.0.1 && git push origin v2.0.1`）后，GitHub Actions 会自动编译双架构发行包到私有 Release。服务器支持两种一键升级方式：
1. **SSH 终端一键更新**：直接输入 **`trace update`**（或输入 `trace` 选择菜单 `8`）。
2. **网页后台一键升级**：进入「全局策略与告警设置 -> 面板安全与多节点预留」点击 **「检查新版本」 -> 「一键在线升级」**。

---

## 🛠️ SSH 终端管理命令 (`trace`)

```bash
trace                        # 打开交互式运维管理菜单
trace update                 # 从私有仓库一键在线平滑更新到最新版本
trace info                   # 查看面板访问地址、随机安全入口与初始密码
trace password <新密码>       # 重置管理员密码
trace port <新端口号>         # 修改面板监听端口
trace entrance </路径|off>   # 修改或关闭安全入口路径
```
