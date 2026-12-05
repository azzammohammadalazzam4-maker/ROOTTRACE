$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $env:TEMP 'roottrace-target' }
$env:CARGO_TARGET_DIR = $target

Write-Host "ROOTTRACE WASM build"
Write-Host "  target dir: $target"

Push-Location $root
try {
    cargo build -p roottrace-core --bin rt-wasm --target wasm32-wasip1 --no-default-features --features portable --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }

    $wasm = Join-Path $target 'wasm32-wasip1\release\rt-wasm.wasm'
    if (-not (Test-Path $wasm)) { throw "WASM output not found: $wasm" }

    $dest = Join-Path $root 'runtime\rt-wasm.wasm'
    Copy-Item $wasm $dest -Force
    Write-Host "Updated $dest"
} finally {
    Pop-Location
}
