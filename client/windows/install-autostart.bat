@echo off
rem Put a shortcut to the agent in the user's Startup folder.
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Startup')+'\Thertix Agent.lnk'); $s.TargetPath='%~dp0run-thertix-agent.bat'; $s.WorkingDirectory='%~dp0'; $s.WindowStyle=7; $s.Save(); Write-Host 'Startup shortcut created.'"
pause
