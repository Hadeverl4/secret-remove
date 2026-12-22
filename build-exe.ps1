# Đóng gói giao diện thành SecretRemove.exe (cần Rust + Visual Studio Build Tools)
param([switch]$Offline)
$ErrorActionPreference = 'Stop'
$env:CARGO_TARGET_DIR = Join-Path $env:TEMP 'secret-remove-build'
Push-Location (Join-Path $PSScriptRoot 'desktop')   # để cargo đọc desktop\.cargo\config.toml
try {
    if ($Offline) { cargo build --release --offline } else { cargo build --release }
    if ($LASTEXITCODE -ne 0) { throw 'Build thất bại' }
} finally { Pop-Location }
Copy-Item (Join-Path $env:CARGO_TARGET_DIR 'release\secret-remove.exe') (Join-Path $PSScriptRoot 'SecretRemove.exe') -Force
Write-Host 'Xong: SecretRemove.exe'
