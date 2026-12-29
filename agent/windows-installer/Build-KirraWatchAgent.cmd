@echo off
rem KirraWatch Agent - one-command desktop build (EXE + MSI, version 0.5.3)
rem Double-click this file, or run it from a normal (non-admin) window.
rem It checks/installs dependencies via winget (Python 3.12, Inno Setup 6,
rem .NET SDK 8, WiX 5.0.2 pinned), then builds and verifies both installers.
rem No token or password is in this script - never add one.
setlocal
cd /d "%~dp0"
echo ============================================================
echo  KirraWatch Agent build - EXE + MSI (0.5.3)
echo  Dependencies install automatically via winget if missing.
echo  This can take a few minutes the first time.
echo ============================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1" %*
set RC=%ERRORLEVEL%
echo.
if %RC% NEQ 0 (
  echo BUILD FAILED ^(exit %RC%^). Read the message above, fix that one thing, run again.
  echo Common fixes:
  echo   - Execution policy: this wrapper already uses Bypass for this run only.
  echo   - winget missing: install "App Installer" from Microsoft Store, run again.
  echo   - WiX: must be 5.0.2 pinned ^(WiX 7 has a fee EULA^) - script handles it.
) else (
  echo BUILD OK. Installers are in: %~dp0Output\
  echo   KirraWatchAgent-Setup-0.5.3.exe
  echo   KirraWatchAgent-0.5.3.msi
  echo SmartScreen may warn because the build is unsigned:
  echo   More info -^> Run anyway ^(only for this trusted build you just made^).
)
echo.
if not defined KIRRA_NO_PAUSE pause
exit /b %RC%
