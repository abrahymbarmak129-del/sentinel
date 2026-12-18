@echo off
rem Sentinel endpoint client launcher.
rem Uses the bundled Python runtime, so nothing has to be installed.
rem First run: run setup.ps1 once to fetch the runtime and create config.json.
rem Arabic steps: HOW-TO-RUN-AR.md
setlocal
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" (
  echo Bundled runtime not found - run setup.ps1 once, or install Python 3.10+.
  echo Falling back to the Python on PATH.
  set "PY=python"
)
"%PY%" -m thertix_agent %*
if errorlevel 1 pause
