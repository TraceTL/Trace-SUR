#!/usr/bin/env bash
# ==============================================================================
# Trace 网站监控与安全分析面板 — 完整还原卸载脚本
# 清理 Trace 防火墙规则与面板端口、移除独立 Web 配置并平滑重载。含隔离样本时保留数据目录。
# ==============================================================================
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[错误] 请使用 root 权限运行卸载脚本 (sudo bash uninstall.sh)"
  exit 1
fi

if [[ -x "/opt/trace/trace" ]]; then
  exec /opt/trace/trace uninstall "$@"
fi

echo "未找到 /opt/trace/trace，无法按账本执行清理。请使用同版本安装包中的 trace 二进制运行卸载。" >&2
exit 1
