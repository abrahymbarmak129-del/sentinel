# Downloads the official embeddable CPython 3.11 (Windows x64) into runtime\python
# so the agent runs on a machine with no Python installed.
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
$dest = Join-Path $root "runtime\python"
$zip = Join-Path $env:TEMP "python-3.11.9-embed-amd64.zip"
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip" -OutFile $zip
Expand-Archive -Path $zip -DestinationPath $dest -Force
# let the interpreter find the agent package two folders up
@"
python311.zip
.
..\..\
import site
"@ | Set-Content -Encoding ASCII (Join-Path $dest "python311._pth")
Write-Host "Runtime ready: $dest"
