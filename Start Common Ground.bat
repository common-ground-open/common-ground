@echo off
setlocal
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo Node.js 18+ not found - opening offline browser edition instead...
  start "" "%~dp0app\common-ground-portable.html"
  exit /b 0
)

node "%~dp0app\server.mjs" --open
