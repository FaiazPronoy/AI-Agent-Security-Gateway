@echo off
rem Sets up AgentGW, runs the finance demo, and opens the local dashboard.
rem Usage: Run-AgentGW.bat          full run, ending with the dashboard
rem        Run-AgentGW.bat check    stop after the demo
setlocal
cd /d "%~dp0"

rem Keep caches off C: when D: exists. This applies to this window only.
if exist D:\ (
  set "CACHE=D:\DevCache"
) else (
  set "CACHE=%~dp0.cache"
)
for %%d in (tmp pip npm) do if not exist "%CACHE%\%%d" mkdir "%CACHE%\%%d"
set "TEMP=%CACHE%\tmp"
set "TMP=%CACHE%\tmp"
set "PIP_CACHE_DIR=%CACHE%\pip"
set "npm_config_cache=%CACHE%\npm"
set "PYTHONUTF8=1"

if not exist .venv\Scripts\python.exe (
  echo Creating the Python environment...
  py -3.12 -m venv .venv || goto :failed
)
.venv\Scripts\python.exe -c "import agentgw, fastapi, typer" 2>nul
if errorlevel 1 (
  echo Installing Python dependencies...
  .venv\Scripts\python.exe -m pip install -q -e . || goto :failed
)

if not exist web\dist\index.html (
  echo Building the dashboard...
  pushd web
  call npm ci --no-audit --no-fund || (popd & goto :failed)
  call npm run build || (popd & goto :failed)
  popd
)

.venv\Scripts\agentgw.exe demo || goto :failed
if /i "%~1"=="check" exit /b 0

echo.
echo Open the Dashboard link below. Press Ctrl+C to stop.
.venv\Scripts\agentgw.exe serve
exit /b %errorlevel%

:failed
echo.
echo AgentGW setup failed. Read the error above, then run this file again.
exit /b 1
