param(
  [string]$OutputName = "StreamSmooth"
)

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

Write-Host "Generating Liquid Glass icons..." -ForegroundColor Cyan
python assets\generate_icon.py
if ($LASTEXITCODE -ne 0) {
  Write-Error "Icon generation failed with exit code $LASTEXITCODE"
  exit $LASTEXITCODE
}

$TargetName = $OutputName
$DefaultExe = Join-Path $ProjectRoot "dist\$OutputName.exe"
if (Test-Path $DefaultExe) {
  try {
    $fs = [System.IO.File]::Open($DefaultExe, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $fs.Close()
  } catch {
    $TargetName = "$OutputName-v1.0.4"
    Write-Warning "$DefaultExe is currently locked by a running process; building to dist\$TargetName.exe instead."
  }
}

Write-Host "Building $TargetName.exe via PyInstaller..." -ForegroundColor Cyan

pyinstaller `
  --noconfirm `
  --clean `
  --onefile `
  --windowed `
  --name "$TargetName" `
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

$exe = Join-Path $ProjectRoot "dist\$TargetName.exe"
if (-not (Test-Path $exe)) {
  Write-Error "Expected output EXE not found: $exe"
  exit 1
}

$sizeMB = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "Build succeeded: $exe ($sizeMB MB)" -ForegroundColor Green
