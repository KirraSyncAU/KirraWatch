@echo off
rem KirraWatch Server for Windows - one-command desktop build (EXE + MSI, 0.5.3)
rem Native Windows service installer sample: no Docker, no WSL for end users.
rem Double-click, or run from a normal (non-admin) window in the full repo.
rem Dependencies install via winget if missing (Python 3.12, Inno Setup 6,
rem .NET SDK 8, WiX 5.0.2 pinned). No token/password in this script.
setlocal
cd /d "%~dp0"
echo ============================================================
echo  KirraWatch Server build - EXE + MSI (0.5.3)
echo  Dependencies install automatically via winget if missing.
echo  This can take a few minutes the first time.
echo ============================================================
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows-server.ps1" %*
set RC=%ERRORLEVEL%
echo.
if %RC% NEQ 0 (
  echo BUILD FAILED ^(exit %RC%^). Read the message above, fix that one thing, run again.
  echo   - winget missing: install "App Installer" from Microsoft Store, run again.
  echo   - WiX: must be 5.0.2 pinned ^(WiX 7 has a fee EULA^) - script handles it.
  echo   - Build from the full repo: windows-server folder with ..\app.py present.
) else (
  echo BUILD OK. Installers are in: %~dp0Output\
  echo   KirraWatchServer-Setup-0.5.3.exe
  echo   KirraWatchServer-0.5.3.msi
  echo SmartScreen may warn because the build is unsigned:
  echo   More info -^> Run anyway ^(only for this trusted build you just made^).
)
echo.
if not defined KIRRA_NO_PAUSE pause
exit /b %RC%
