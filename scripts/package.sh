#!/usr/bin/env bash
# 本地一键构建并打包 Trace Linux 离线安装包
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "==> [1/3] 构建前端静态资源 (web -> assets/dist)..."
cd web
npm install
npm run build
cd "${ROOT_DIR}"

echo "==> [2/3] 交叉编译零依赖静态 Linux 单二进制 (amd64 & arm64)..."
rm -rf dist
mkdir -p dist

for ARCH in amd64 arm64; do
  STAGE="dist/trace-linux-${ARCH}"
  mkdir -p "${STAGE}"
  CGO_ENABLED=0 GOOS=linux GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o "${STAGE}/trace" ./cmd/trace
  cp scripts/install.sh scripts/uninstall.sh "${STAGE}/"
  chmod +x "${STAGE}/trace" "${STAGE}/install.sh" "${STAGE}/uninstall.sh"
  tar -czf "dist/trace-linux-${ARCH}.tar.gz" -C dist "trace-linux-${ARCH}"
  rm -rf "${STAGE}"
  echo "    已生成: dist/trace-linux-${ARCH}.tar.gz"
done

(cd dist && sha256sum trace-linux-*.tar.gz > SHA256SUMS)

echo "==> [3/3] 打包完成！可将 dist/trace-linux-amd64.tar.gz 上传服务器一键安装。"
