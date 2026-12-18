@echo off
setlocal
pushd "%~dp0"

where node >nul 2>nul
if errorlevel 1 goto :offline
node -e "process.exit(parseInt(process.versions.node,10)>=18?0:1)" >nul 2>nul
if errorlevel 1 goto :offline

node "%~dp0app\server.mjs" --open --app
if errorlevel 1 (
  echo.
  echo Common Ground exited with an error. Press any key to close...
  pause >nul
)
popd
exit /b 0

:offline
echo Node.js 18+ not found - opening offline browser edition instead...
start "" "%~dp0app\common-ground-portable.html"
popd
exit /b 0
