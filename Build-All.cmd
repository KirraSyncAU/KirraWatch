@echo off
rem KirraWatch BuildKit 0.5.0 - build Agent + Server EXE/MSI in one go.
rem Standalone kit: app.py + assets sit beside agent\ and windows-server\.
rem Dependencies auto-install via winget (Python 3.12, Inno Setup 6,
rem .NET SDK 8, WiX 5.0.2 pinned). Normal (non-admin) window is fine.
rem No token or password is in this script - never add one.
setlocal
cd /d "%~dp0"
set KIRRA_NO_PAUSE=1
echo ============================================================
echo  KirraWatch BuildKit 0.5.0 - Agent + Server EXE + MSI
echo  Dependencies install automatically via winget if missing.
echo ============================================================
if not exist "%~dp0app.py" (
  echo BUILD FAILED: app.py missing beside Build-All.cmd - unzip the FULL kit.
  pause
  exit /b 1
)
echo.
echo [1/2] KirraWatch Agent 0.5.0 ...
call "%~dp0agent\windows-installer\Build-KirraWatchAgent.cmd"
if errorlevel 1 (
  echo AGENT BUILD FAILED - read message above, fix that one thing, run Build-All again.
  pause
  exit /b 1
)
echo.
echo [2/2] KirraWatch Server 0.5.0 ...
call "%~dp0windows-server\Build-KirraWatchServer.cmd"
if errorlevel 1 (
  echo SERVER BUILD FAILED - read message above, fix that one thing, run Build-All again.
  pause
  exit /b 1
)
echo.
echo ============================================================
echo  BUILD ALL OK - 4 installers:
echo    agent\windows-installer\Output\KirraWatchAgent-Setup-0.5.0.exe
echo    agent\windows-installer\Output\KirraWatchAgent-0.5.0.msi
echo    windows-server\Output\KirraWatchServer-Setup-0.5.0.exe
echo    windows-server\Output\KirraWatchServer-0.5.0.msi
echo  SmartScreen may warn (unsigned): More info -^> Run anyway,
echo  only for this trusted build you just made.
echo ============================================================
pause
exit /b 0
