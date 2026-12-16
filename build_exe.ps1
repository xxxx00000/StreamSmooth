$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

Write-Host "Generating Liquid Glass icons..." -ForegroundColor Cyan
python assets\generate_icon.py
if ($LASTEXITCODE -ne 0) {
  Write-Error "Icon generation failed with exit code $LASTEXITCODE"
  exit $LASTEXITCODE
}

Write-Host "Building StreamSmooth.exe via PyInstaller..." -ForegroundColor Cyan

pyinstaller `
  --noconfirm `
  --clean `
  --onefile `
  --windowed `
  --name "StreamSmooth" `
  --icon "assets\app_icon.ico" `
  --add-data "ui;ui" `
  --add-data "assets;assets" `
  --collect-all webview `
  --collect-all pythonnet `
  --collect-all clr_loader `
  main.py

if ($LASTEXITCODE -ne 0) {
  Write-Error "PyInstaller build failed with exit code $LASTEXITCODE"
  exit $LASTEXITCODE
}

$exe = Join-Path $ProjectRoot "dist\StreamSmooth.exe"
if (-not (Test-Path $exe)) {
  Write-Error "Expected output EXE not found: $exe"
  exit 1
}

$sizeMB = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "Build succeeded: $exe ($sizeMB MB)" -ForegroundColor Green
