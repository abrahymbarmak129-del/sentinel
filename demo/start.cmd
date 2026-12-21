@echo off
setlocal
title Sentinel - real attack lab
where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo Node.js is not installed, or it is not on PATH.
  echo Install Node 18 or newer from https://nodejs.org, then double-click this file again.
  echo.
  pause
  exit /b 1
)
node "%~dp0start.mjs" %*
set RC=%ERRORLEVEL%
if not "%RC%"=="0" if not "%RC%"=="-1073741510" pause
exit /b %RC%
