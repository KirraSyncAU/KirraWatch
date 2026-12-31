@echo off
rem KirraWatch Agent portable - no install, no registry, NO login.
rem Starts tray icon + local portal http://127.0.0.1:8782/ in browser.
rem Uses KirraWatchAgent.exe beside this file when present (Build-All
rem portable ZIP); otherwise falls back to Python + agent modules.
setlocal
cd /d "%~dp0"
echo KirraWatch Agent portable 0.6.1 - starting tray + portal...
if exist "%~dp0KirraWatchAgent.exe" (
  powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0KirraWatchAgentTray.ps1" -InstallDir "%~dp0" -Open
  echo Tray icon started. Portal: http://127.0.0.1:8782/
  echo If the browser did not open, double-click the tray icon near the clock.
  pause
  exit /b 0
)
echo KirraWatchAgent.exe not in this folder - trying Python fallback...
set "PYTHON="
for %%D in ("%LOCALAPPDATA%\Programs\Python\Python312" "%LOCALAPPDATA%\Programs\Python\Python311" "%ProgramFiles%\Python312" "%ProgramFiles%\Python311") do if not defined PYTHON if exist "%%~D\python.exe" set "PYTHON=%%~D\python.exe"
if not defined PYTHON for /f "delims=" %%I in ('where python.exe 2^>nul ^| findstr /v /i /c:"WindowsApps"') do if not defined PYTHON set "PYTHON=%%I"
if not defined PYTHON (
  echo ERROR: KirraWatchAgent.exe missing and Python not found.
  echo Easiest: run Build-All.cmd from the BuildKit - it auto-installs
  echo Python/PyInstaller and builds downloads\KirraWatchAgent-Portable.exe
  echo plus this portable ZIP with the EXE inside. Or install Python 3.12
  echo from python.org / winget, then run this again.
  pause
  exit /b 1
)
echo Python: %PYTHON%
start "KirraWatch Agent portal" /min "%PYTHON%" "%~dp0agent\kirrawatch_agent.py" --portal
powershell -NoProfile -Command "for($i=0;$i -lt 60;$i++){ try { Invoke-WebRequest -Uri 'http://127.0.0.1:8782/health' -UseBasicParsing -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep -Milliseconds 500 } }; Start-Process 'http://127.0.0.1:8782/'"
echo Portal: http://127.0.0.1:8782/  (no login, this PC only)
pause
