@echo off
rem Ransomware guard demo. Nothing here is real: the encryptor is a demo script
rem that XORs 200 dummy files in Documents\sentinel-demo. The agent must already
rem be running (run-thertix-agent.bat) and watching Documents.
setlocal
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
set "DEMO=%USERPROFILE%\Documents\sentinel-demo"

echo [1/2] creating 200 dummy files in %DEMO%
"%PY%" tools\ransomware_demo.py --setup "%DEMO%" --files 200
echo.
echo [2/2] starting the demo encryptor in 5 seconds.
echo       Watch the "Ransomware guard" tab in the agent window.
echo       Press Ctrl-C here to stop it.
timeout /t 5 /nobreak >nul
"%PY%" tools\ransomware_demo.py --target "%DEMO%" --delay 0.05
echo.
echo Done. In the agent: Ransomware guard -^> Restore every saved file.
pause
