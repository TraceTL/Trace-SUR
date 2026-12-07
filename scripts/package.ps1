# Windows PowerShell 本地一键交叉打包 Trace Linux 离线安装包脚本
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$GoBin = "go"
if (-not (Get-Command "go" -ErrorAction SilentlyContinue)) {
    Write-Error "未在 PATH 中找到 Go 编译器，请先安装 Go 1.22+。"
}

Write-Host "==> [1/3] 构建 Google 风格前端静态资源..." -ForegroundColor Cyan
Set-Location "$Root\web"
npm.cmd install
npm.cmd run build
Set-Location $Root

Write-Host "==> [2/3] 交叉编译 Linux 静态单二进制并封装离线 tar.gz..." -ForegroundColor Cyan
if (Test-Path "$Root\dist") { Remove-Item -Recurse -Force "$Root\dist" }
New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null

foreach ($Arch in @("amd64", "arm64")) {
    $Stage = "$Root\dist\trace-linux-$Arch"
    New-Item -ItemType Directory -Force -Path $Stage | Out-Null
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = $Arch
    & $GoBin build -trimpath -ldflags="-s -w" -o "$Stage\trace" ./cmd/trace
    if ($LASTEXITCODE -ne 0) { throw "Go build failed for $Arch" }
    Copy-Item "$Root\scripts\install.sh" "$Stage\install.sh"
    Copy-Item "$Root\scripts\uninstall.sh" "$Stage\uninstall.sh"
    tar.exe -czf "$Root\dist\trace-linux-$Arch.tar.gz" -C "$Root\dist" "trace-linux-$Arch"
    if ($LASTEXITCODE -ne 0) { throw "Packaging failed for $Arch" }
    Remove-Item -Recurse -Force $Stage
    Write-Host "    已生成离线安装包: dist\trace-linux-$Arch.tar.gz" -ForegroundColor Green
}

Get-ChildItem -LiteralPath "$Root\dist" -Filter 'trace-linux-*.tar.gz' | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
} | Set-Content -LiteralPath "$Root\dist\SHA256SUMS" -Encoding ascii

$env:GOOS = ""
$env:GOARCH = ""
Write-Host "==> [3/3] 全部构建完成！" -ForegroundColor Green
