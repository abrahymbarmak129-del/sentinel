# One-time setup for the Sentinel endpoint client on Windows.
#
#   powershell -ExecutionPolicy Bypass -File setup.ps1
#
# It does two things and nothing else:
#   1. downloads the official embeddable CPython 3.11 into runtime\python, so the
#      agent runs on a machine with no Python installed;
#   2. creates config.json from config.example.json if it does not exist yet.
#
# Nothing is installed system wide, no registry key is written, and no service
# is registered. Deleting this folder removes the client completely (the data
# it keeps lives in %LOCALAPPDATA%\Thertix).

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Sentinel endpoint client - setup"
Write-Host "folder: $root"

$runtime = Join-Path $root "runtime\python\python.exe"
if (Test-Path $runtime) {
    Write-Host "[1/2] bundled Python already present"
} else {
    Write-Host "[1/2] downloading the embeddable Python runtime (about 11 MB)..."
    & (Join-Path $root "tools\fetch_runtime.ps1")
    if (-not (Test-Path $runtime)) {
        Write-Host "The runtime was not created. Check your internet connection, or install Python 3.10+ and run run-thertix-agent.bat (it falls back to the Python on PATH)."
        exit 1
    }
}

$config = Join-Path $root "config.json"
if (Test-Path $config) {
    Write-Host "[2/2] config.json already exists, left as it is"
} else {
    Copy-Item (Join-Path $root "config.example.json") $config
    Write-Host "[2/2] config.json created from config.example.json"
}

Write-Host ""
Write-Host "Next: double-click run-thertix-agent.bat"
Write-Host "Then in the local page: Settings -> Dashboard reporting, paste the ingest key, press Test dashboard."
Write-Host "Arabic steps: HOW-TO-RUN-AR.md"
