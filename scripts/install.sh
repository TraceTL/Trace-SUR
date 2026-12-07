#!/usr/bin/env bash
# ==============================================================================
# Trace 网站监控与安全分析面板 — 私有化在线 + 离线双模一键安装脚本
# 支持系统: Ubuntu / Debian / CentOS / Rocky / AlmaLinux / OpenCloudOS / Arch
# 支持架构: x86_64 (amd64) / aarch64 (arm64)
# ==============================================================================
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

INSTALL_DIR="/opt/trace"
DATA_DIR="/opt/trace/data"
SERVICE_FILE="/etc/systemd/system/trace-panel.service"

MODE="auto"         # auto | online | offline
GITHUB_REPO="${TRACE_GITHUB_REPO:-TraceTL/Trace-SUR}"
GITHUB_TOKEN="${GITHUB_TOKEN:-${TRACE_GITHUB_TOKEN:-}}"
RELEASE_TAG="${TRACE_VERSION:-latest}"
GITHUB_API_BASE="${TRACE_GITHUB_API:-https://api.github.com}"
PANEL_PORT="${TRACE_PORT:-9098}"
PROXY_PREFIX="${TRACE_PROXY:-}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --offline)
      MODE="offline"
      shift
      ;;
    --repo)
      GITHUB_REPO="$2"
      shift 2
      ;;
    --token)
      GITHUB_TOKEN="$2"
      shift 2
      ;;
    --version)
      RELEASE_TAG="$2"
      shift 2
      ;;
    --port)
      PANEL_PORT="$2"
      shift 2
      ;;
    --proxy)
      PROXY_PREFIX="$2"
      shift 2
      ;;
    *)
      echo -e "${RED}未知参数: $1${NC}"
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo -e "${RED}[错误] 请使用 root 权限运行安装脚本 (例如: sudo -E bash install.sh ...)${NC}"
  exit 1
fi

ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo -e "${RED}[错误] 暂不支持当前 CPU 架构: ${ARCH_RAW} (仅支持 x86_64 / arm64)${NC}"
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$MODE" == "auto" ]]; then
  if [[ -f "${SCRIPT_DIR}/trace" ]]; then
    MODE="offline"
  else
    MODE="online"
  fi
fi

echo -e "${BLUE}============================================================${NC}"
echo -e "${BLUE}      正在安装 Trace 网站监控与安全分析面板 (linux/${ARCH})     ${NC}"
echo -e "${BLUE}============================================================${NC}"

mkdir -p "${INSTALL_DIR}" "${DATA_DIR}"
chmod 700 "${DATA_DIR}"

# 自动记录安装时的当前 SSH 管理员客户端 IP，写入免死白名单防止误锁死自己
if [[ -n "${SSH_CLIENT:-}" ]]; then
  ADMIN_BOOT_IP="${SSH_CLIENT%% *}"
  if [[ -n "${ADMIN_BOOT_IP}" ]]; then
    echo "${ADMIN_BOOT_IP}" > "${DATA_DIR}/install_admin_ip"
    chmod 600 "${DATA_DIR}/install_admin_ip"
  fi
fi

# 若系统既无 ipset 也无 nft，静默尝试补齐 ipset 提升万级黑名单吞吐效率（离线失败不中断）
if ! command -v ipset >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get install -y -qq ipset >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q ipset >/dev/null 2>&1 || true
  fi
fi

# 自动检测服务器是否装有宝塔面板 (Baota Panel Compatibility Detection)
BT_DETECTED="0"
BT_PORT="8888"
if [[ -d "/www/server/panel" ]] || [[ -f "/etc/init.d/bt" ]]; then
  BT_DETECTED="1"
  if [[ -f "/www/server/panel/data/port.pl" ]]; then
    BT_PORT="$(tr -d '[:space:]' < /www/server/panel/data/port.pl || echo 8888)"
  fi
  if [[ "${PANEL_PORT}" == "${BT_PORT}" ]]; then
    PANEL_PORT="9099"
  fi
  echo -e "${YELLOW}[宝塔兼容] 检测到服务器已安装宝塔面板 (端口: ${BT_PORT})，已自动开启宝塔零冲突兼容模式！${NC}"
else
  echo -e "${BLUE}[环境识别] 未检测到宝塔面板，已自动启用原生 Linux (Nginx / Apache) 适配模式${NC}"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

if [[ "$MODE" == "offline" ]]; then
  echo -e "${GREEN}[1/4] 检测到离线安装模式，正在校验本地安装包...${NC}"
  if [[ -f "${SCRIPT_DIR}/trace" ]]; then
    SRC_BIN="${SCRIPT_DIR}/trace"
  elif [[ -f "./trace" ]]; then
    SRC_BIN="./trace"
  else
    echo -e "${RED}[错误] 离线模式下未找到同目录中的 trace 二进制文件！${NC}"
    exit 1
  fi
  cp -f "${SRC_BIN}" "${TMP_DIR}/trace"
else
  echo -e "${GREEN}[1/4] 正在从 GitHub 仓库 (${GITHUB_REPO}) 拉取最新发行包...${NC}"
  if [[ -z "${GITHUB_REPO}" ]]; then
    echo -e "${RED}[错误] 请指定仓库名: --repo 你的用户名/仓库名${NC}"
    exit 1
  fi

  if [[ "${RELEASE_TAG}" == "latest" ]]; then
    REL_API="${GITHUB_API_BASE}/repos/${GITHUB_REPO}/releases/latest"
  else
    REL_API="${GITHUB_API_BASE}/repos/${GITHUB_REPO}/releases/tags/${RELEASE_TAG}"
  fi

  ASSET_NAME="trace-linux-${ARCH}.tar.gz"
  REL_JSON="${TMP_DIR}/release.json"

  AUTH_ARGS=()
  if [[ -n "${GITHUB_TOKEN}" ]]; then
    AUTH_ARGS=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  HTTP_CODE=$(curl -sSL -w "%{http_code}" -o "${REL_JSON}" \
    ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "${REL_API}")

  if [[ "${HTTP_CODE}" != "200" ]]; then
    echo -e "${RED}[错误] 获取 GitHub Release 失败 (HTTP ${HTTP_CODE})！请确认仓库 (${GITHUB_REPO}) 已存在对应 Release；若是私有仓库请传入 GITHUB_TOKEN。${NC}"
    exit 1
  fi

  ASSET_API_URL=$(awk -v target="\"name\": \"${ASSET_NAME}\"" '
    $0 ~ /"url": "https:\/\/api\.github\.com\/repos\/.*\/releases\/assets\/[0-9]+"/ {
      match($0, /https:\/\/api\.github\.com\/repos\/[^"]+/)
      last_url = substr($0, RSTART, RLENGTH)
    }
    $0 ~ target {
      print last_url
      exit
    }
  ' "${REL_JSON}")

  if [[ -z "${ASSET_API_URL}" ]]; then
    echo -e "${RED}[错误] 未在 Release 中找到构建产物: ${ASSET_NAME}${NC}"
    exit 1
  fi

  if [[ -n "${PROXY_PREFIX}" ]]; then
    ASSET_API_URL="${PROXY_PREFIX%/}/${ASSET_API_URL}"
  fi

  echo -e "${GREEN}      正在下载 ${ASSET_NAME} ...${NC}"
  curl -fSL --progress-bar \
    ${AUTH_ARGS[@]+"${AUTH_ARGS[@]}"} \
    -H "Accept: application/octet-stream" \
    -o "${TMP_DIR}/${ASSET_NAME}" \
    "${ASSET_API_URL}"

  tar -xzf "${TMP_DIR}/${ASSET_NAME}" -C "${TMP_DIR}"
  if [[ -f "${TMP_DIR}/trace-linux-${ARCH}/trace" ]]; then
    mv "${TMP_DIR}/trace-linux-${ARCH}/trace" "${TMP_DIR}/trace"
  fi
  chmod +x "${TMP_DIR}/trace"
  if ! "${TMP_DIR}/trace" version >/dev/null 2>&1; then
    echo -e "${RED}[错误] 下载的 trace 程序自检失败，已中止覆盖以保护现有服务！${NC}"
    exit 1
  fi

  # 写入私有更新凭证 (仅 root 可读 0600)，支持后续直接执行 `trace update` 一键升级
  cat > "${DATA_DIR}/update.conf" <<UEOF
REPO=${GITHUB_REPO}
TOKEN=${GITHUB_TOKEN}
PROXY=${PROXY_PREFIX}
UEOF
  chmod 600 "${DATA_DIR}/update.conf"
fi

echo -e "${GREEN}[2/4] 正在部署零依赖单二进制核心与终端管理命令 (trace)...${NC}"
if systemctl is-active --quiet trace-panel 2>/dev/null; then
  systemctl stop trace-panel
fi

install -m 0755 "${TMP_DIR}/trace" "${INSTALL_DIR}/trace"
ln -sf "${INSTALL_DIR}/trace" /usr/local/bin/trace
ln -sf "${INSTALL_DIR}/trace" /usr/bin/trace

echo -e "${GREEN}[3/4] 正在配置 systemd 守护服务与开机自启...${NC}"
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Trace Website Monitor & Security Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
Environment="TRACE_MODE=server"
Environment="TRACE_DATA_DIR=${DATA_DIR}"
ExecStart=${INSTALL_DIR}/trace server --data ${DATA_DIR}
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

if [[ ! -f "${DATA_DIR}/stats.db" && "${PANEL_PORT}" != "9098" ]]; then
  "${INSTALL_DIR}/trace" port "${PANEL_PORT}" >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable trace-panel >/dev/null 2>&1
systemctl restart trace-panel

sleep 1.5

echo -e "${GREEN}[4/4] 正在检测系统防火墙面板端口放行状态...${NC}"
ACTUAL_PORT="${PANEL_PORT}"
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  if ! ufw status | grep -qw "${ACTUAL_PORT}/tcp" && ufw allow "${ACTUAL_PORT}/tcp" >/dev/null; then
    "${INSTALL_DIR}/trace" record-fw-port "ufw:${ACTUAL_PORT}/tcp"
  fi
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  for scope in runtime permanent; do
    rule_args=()
    if [[ "${scope}" == "permanent" ]]; then rule_args+=(--permanent); fi
    if ! firewall-cmd "${rule_args[@]}" --query-port="${ACTUAL_PORT}/tcp" >/dev/null 2>&1 &&
       firewall-cmd "${rule_args[@]}" --add-port="${ACTUAL_PORT}/tcp" >/dev/null; then
      "${INSTALL_DIR}/trace" record-fw-port "firewalld-${scope}:${ACTUAL_PORT}/tcp"
    fi
  done
fi

echo ""
echo -e "${GREEN}🎉 恭喜！Trace 网站监控与安全分析面板安装并启动成功！${NC}"
"${INSTALL_DIR}/trace" info
echo -e "${YELLOW}💡 运维提示:${NC}"
if [[ "${BT_DETECTED}" == "1" ]]; then
  echo -e "   - ${GREEN}[宝塔兼容模式已激活]${NC} 请在「宝塔面板 -> 安全」及云厂商安全组放行 TCP 端口: ${GREEN}${ACTUAL_PORT}${NC}"
else
  echo -e "   - ${GREEN}[原生 Linux 模式]${NC} 已自动适配本机 Nginx / Apache 环境，请在云厂商安全组放行 TCP 端口: ${GREEN}${ACTUAL_PORT}${NC}"
fi
echo -e "   - 首次安装请使用浏览器打开上方「安全入口地址」，按页面向导创建你的管理员账号与密码"
echo -e "   - 在 SSH 终端任意位置输入 ${GREEN}trace${NC} 打开面板管理菜单，输入 ${GREEN}trace update${NC} 一键在线平滑升级"
echo ""
