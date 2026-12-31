@echo off
rem Build only KirraWatchAgent.exe + KirraWatchAgent-Portable.exe.
rem Auto-elevates; auto-installs PyInstaller if missing (Python needed:
rem run Build-All.cmd first if Python is missing - it installs all).
net session >nul 2>nul
if %errorlevel% neq 0 (
  echo Requesting Administrator rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-PortableExe.ps1"
if errorlevel 1 (echo. & echo PORTABLE EXE BUILD FAILED - read error above. & pause & exit /b 1)
echo.
echo SUCCESS: downloads\KirraWatchAgent-Portable.exe
pause
