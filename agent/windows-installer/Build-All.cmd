@echo off
rem Auto-elevate to Administrator (machine-scope tool installs need it).
rem Rasel standard 30 Dec 2026: build auto-installs ALL missing tools/dependencies, no manual step.
net session >nul 2>nul
if %errorlevel% neq 0 (
  echo Requesting Administrator rights to auto-install missing build tools...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
rem KirraWatch Agent Windows build - run on Windows desktop (Rasel test build).
rem Produces downloads\KirraWatchAgent-Setup-0.6.1.exe,
rem downloads\KirraWatchAgent-0.6.1.msi,
rem downloads\KirraWatchAgent-Portable-0.6.1.zip and
rem downloads\KirraWatchAgent-Portable.exe (UAC once, tray + portal,
rem NO login). User download = Setup EXE / MSI / Portable only,
rem never this build kit.
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
rem Kit-root copy support: if run from the extracted kit root (where
rem LICENSE/VERSION sit beside this file), move into the real installer
rem folder so ..\..\LICENSE etc. resolve inside the kit, not outside it.
if not exist "KirraWatchAgent.iss" if exist "agent\windows-installer\KirraWatchAgent.iss" cd /d "%~dp0agent\windows-installer"
set "ROOT=%CD%\..\.."
set "DOWNLOADS=%ROOT%\downloads"
if not exist "%DOWNLOADS%" mkdir "%DOWNLOADS%"
set "LOG=%DOWNLOADS%\build.log"
echo KirraWatch Agent build 0.6.1 started %DATE% %TIME% > "%LOG%"
echo Log file: %LOG%
echo.
echo === Checking source files ===
for %%F in ("..\..\LICENSE" "..\..\VERSION" "..\..\postinstall.py" "..\..\preinstall.py" "..\..\preinstall_essential8.py" "..\..\preinstall_kirraapps.py" "..\..\preinstall_kirrasecure.py" "..\kirrawatch_agent.py" "..\agent_portal.py" "..\portable_exe.py" "KirraWatchAgentTray.ps1" "kirrawatch.ico" "kirrawatch.png" "KirraWatchAgent.iss" "KirraWatchAgent.wxs" "KirraWatchAgent.spec" "KirraWatchAgent-Portable.spec" "KirraWatchAgent-Portable.manifest" "Build-Portable.ps1" "Build-PortableExe.ps1" "Build-PortableExe.cmd" "portable\Start-KirraWatchAgent.cmd" "portable\README.txt" "portable\portable.flag") do (
  if not exist %%F (echo ERROR: missing source file %%F & echo ERROR: missing source file %%F>>"%LOG%" & goto :fail)
)
set /p FILEVERSION=<"..\..\VERSION"
if not "%FILEVERSION%"=="0.6.1" (echo ERROR: VERSION_MISMATCH file=%FILEVERSION% script=0.6.1 - update Build-All/ISS/WXS together & goto :fail)
echo All source files present.
echo All source files present.>>"%LOG%"
echo.
echo === Auto-installing all missing build tools/dependencies ===
echo [1/6] Checking winget ^(auto-installs if missing^)...
where winget >nul 2>nul
if errorlevel 1 call :bootstrap_winget
where winget >nul 2>nul
if errorlevel 1 if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe" set "PATH=%LOCALAPPDATA%\Microsoft\WindowsApps;%PATH%"
where winget >nul 2>nul
if errorlevel 1 (echo ERROR: winget could not be auto-installed. See %LOG% & echo ERROR: winget bootstrap failed>>"%LOG%" & goto :fail)
echo winget OK.
winget source reset --force >>"%LOG%" 2>&1
winget source update >>"%LOG%" 2>&1
call :refresh_path

echo [2/6] Python...
rem ---------- Python ----------
call :find_python
if defined PYTHON goto :have_python
echo Installing Python via winget ^(machine scope^)...
winget install -e --id Python.Python.3.12 --scope machine --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget Python machine-scope exit code: !WINGET_RC!
echo winget Python machine-scope exit code: !WINGET_RC!>>"%LOG%"
call :refresh_path
call :find_python
if defined PYTHON goto :have_python
echo Installing Python via winget ^(user scope fallback^)...
winget install -e --id Python.Python.3.12 --scope user --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget Python user-scope exit code: !WINGET_RC!
echo winget Python user-scope exit code: !WINGET_RC!>>"%LOG%"
call :refresh_path
call :find_python
if not defined PYTHON (echo ERROR: python.exe still not found after winget install. See %LOG% & echo ERROR: python not found>>"%LOG%" & goto :fail)
:have_python
echo Python: %PYTHON%
echo Python: %PYTHON%>>"%LOG%"

echo [3/6] Inno Setup...
rem ---------- Inno Setup / ISCC ----------
call :find_iscc
if defined ISCC goto :have_iscc
echo Installing Inno Setup via winget ^(machine scope^)...
winget install -e --id JRSoftware.InnoSetup --scope machine --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget Inno Setup machine-scope exit code: !WINGET_RC!
echo winget Inno Setup machine-scope exit code: !WINGET_RC!>>"%LOG%"
call :refresh_path
call :find_iscc
if defined ISCC goto :have_iscc
echo Inno Setup not found yet - trying winget user scope fallback...
winget install -e --id JRSoftware.InnoSetup --scope user --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget Inno Setup user-scope exit code: !WINGET_RC!
echo winget Inno Setup user-scope exit code: !WINGET_RC!>>"%LOG%"
call :refresh_path
call :find_iscc
if not defined ISCC (echo ERROR: ISCC.exe still not found after winget install ^(machine + user scope^). Searched Program Files, Program Files ^(x86^), %%LOCALAPPDATA%%\Programs, registry and PATH. See %LOG% & echo ERROR: ISCC not found>>"%LOG%" & goto :fail)
:have_iscc
echo Inno Setup ISCC: %ISCC%
echo Inno Setup ISCC: %ISCC%>>"%LOG%"

echo [4/6] .NET SDK + WiX...
rem ---------- .NET + WiX ----------
call :find_dotnet
call :find_wix
if defined WIX goto :have_wix
if defined DOTNET goto :install_wix
echo Installing .NET SDK via winget ^(machine scope^)...
winget install -e --id Microsoft.DotNet.SDK.8 --scope machine --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget .NET machine-scope exit code: !WINGET_RC!
call :refresh_path
call :find_dotnet
if defined DOTNET goto :install_wix
echo Installing .NET SDK via winget ^(user scope fallback^)...
winget install -e --id Microsoft.DotNet.SDK.8 --scope user --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
set "WINGET_RC=!ERRORLEVEL!"
echo winget .NET user-scope exit code: !WINGET_RC!
call :refresh_path
call :find_dotnet
if not defined DOTNET (echo ERROR: dotnet.exe still not found after winget install. See %LOG% & goto :fail)
:install_wix
echo .NET: %DOTNET%
echo Installing WiX via dotnet tool...
"%DOTNET%" tool install --global wix --version 5.0.2 >>"%LOG%" 2>&1
if errorlevel 1 "%DOTNET%" tool update --global wix --version 5.0.2 >>"%LOG%" 2>&1
set "TOOL_RC=!ERRORLEVEL!"
echo dotnet tool install wix exit code: !TOOL_RC!
call :refresh_path
call :find_wix
if not defined WIX (echo ERROR: wix.exe still not found after dotnet tool install. See %LOG% & goto :fail)
:have_wix
echo WiX: %WIX%
echo WiX: %WIX%>>"%LOG%"

echo [5/6] Git + VC++ runtime ^(auto-install if missing^)...
call :ensure_git_vcredist
echo [6/6] Building agent EXE + Setup EXE + MSI + Portable ZIP + Portable EXE...
echo.
echo === Building KirraWatchAgent.exe + KirraWatchAgent-Portable.exe (PyInstaller, auto-installs if missing) ===
if exist "%DOWNLOADS%\KirraWatchAgent-Portable.exe" del /q "%DOWNLOADS%\KirraWatchAgent-Portable.exe"
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\Build-PortableExe.ps1" -Version 0.6.1 -Python "%PYTHON%" >>"%LOG%" 2>&1
set "BUILD_RC=!ERRORLEVEL!"
if not "!BUILD_RC!"=="0" (echo. & echo ERROR: Agent/Portable EXE build FAILED exit code !BUILD_RC! & echo Last log lines: & powershell -NoProfile -Command "Get-Content '%LOG%' -Tail 80" & echo Full log: %LOG% & goto :fail)
if not exist "%ROOT%\build-agent\KirraWatchAgent.exe" (echo ERROR: Agent EXE not created: %ROOT%\build-agent\KirraWatchAgent.exe & goto :fail)
if not exist "%DOWNLOADS%\KirraWatchAgent-Portable.exe" (echo ERROR: Portable EXE not created: %DOWNLOADS%\KirraWatchAgent-Portable.exe & powershell -NoProfile -Command "Get-Content '%LOG%' -Tail 80" & goto :fail)
for %%F in ("%DOWNLOADS%\KirraWatchAgent-Portable.exe") do set "PEXE_SIZE=%%~zF"
if !PEXE_SIZE! LSS 1000000 (echo ERROR: Portable EXE too small ^(!PEXE_SIZE! bytes^) - build incomplete, see %LOG% & goto :fail)
echo Agent EXE OK: %ROOT%\build-agent\KirraWatchAgent.exe
echo Portable EXE OK: %DOWNLOADS%\KirraWatchAgent-Portable.exe ^(!PEXE_SIZE! bytes^)
echo.
echo === Building Setup EXE ===
"%ISCC%" KirraWatchAgent.iss >>"%LOG%" 2>&1
set "BUILD_RC=!ERRORLEVEL!"
if not "!BUILD_RC!"=="0" (echo ERROR: Inno Setup build FAILED exit code !BUILD_RC! - see %LOG% & type "%LOG%" & goto :fail)
if not exist "%DOWNLOADS%\KirraWatchAgent-Setup-0.6.1.exe" (echo ERROR: EXE not created: %DOWNLOADS%\KirraWatchAgent-Setup-0.6.1.exe & goto :fail)
echo EXE OK: %DOWNLOADS%\KirraWatchAgent-Setup-0.6.1.exe
echo.
echo === Building MSI ===
"%WIX%" build KirraWatchAgent.wxs -o "%DOWNLOADS%\KirraWatchAgent-0.6.1.msi" >>"%LOG%" 2>&1
set "BUILD_RC=!ERRORLEVEL!"
if not "!BUILD_RC!"=="0" (echo ERROR: WiX MSI build FAILED exit code !BUILD_RC! - see %LOG% & type "%LOG%" & goto :fail)
if not exist "%DOWNLOADS%\KirraWatchAgent-0.6.1.msi" (echo ERROR: MSI not created: %DOWNLOADS%\KirraWatchAgent-0.6.1.msi & goto :fail)
echo MSI OK: %DOWNLOADS%\KirraWatchAgent-0.6.1.msi
echo.
echo === Building Portable ZIP (no install, no registry, NO login) ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%CD%\Build-Portable.ps1" -Version 0.6.1 >>"%LOG%" 2>&1
set "BUILD_RC=!ERRORLEVEL!"
if not "!BUILD_RC!"=="0" (echo ERROR: Portable ZIP build FAILED exit code !BUILD_RC! - see %LOG% & type "%LOG%" & goto :fail)
if not exist "%DOWNLOADS%\KirraWatchAgent-Portable-0.6.1.zip" (echo ERROR: Portable ZIP not created: %DOWNLOADS%\KirraWatchAgent-Portable-0.6.1.zip & goto :fail)
echo Portable OK: %DOWNLOADS%\KirraWatchAgent-Portable-0.6.1.zip
echo.
echo SHA-256 checksums...
powershell -NoProfile -Command "Get-ChildItem '%DOWNLOADS%\KirraWatchAgent-*' -File | Where-Object { $_.Extension -in '.exe','.msi','.zip' } | ForEach-Object { (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower() + '  ' + $_.Name } | Set-Content '%DOWNLOADS%\SHA256SUMS-0.6.1.txt'; Get-Content '%DOWNLOADS%\SHA256SUMS-0.6.1.txt'"
echo.
echo === DONE - output files ===
dir "%DOWNLOADS%"
echo Done %DATE% %TIME%>>"%LOG%"
echo.
echo SUCCESS. Install: downloads\KirraWatchAgent-Setup-0.6.1.exe or MSI, or downloads\KirraWatchAgent-Portable.exe (UAC once, tray+browser, NO login), or unzip downloads\KirraWatchAgent-Portable-0.6.1.zip and run Start-KirraWatchAgent.cmd
pause
exit /b 0
:fail
echo.
echo BUILD FAILED. Read the error above and in: %LOG%
echo BUILD FAILED %DATE% %TIME%>>"%LOG%"
pause
exit /b 1

rem ================= subroutines =================
:refresh_path
rem Refresh PATH from registry (Machine + User) so winget installs are visible without reopening cmd.
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')" 2^>nul`) do set "PATH=%%P;%USERPROFILE%\.dotnet\tools;%ProgramFiles%\dotnet;%LOCALAPPDATA%\Microsoft\dotnet;%LOCALAPPDATA%\Programs\Inno Setup 6;%LOCALAPPDATA%\Programs\Inno Setup 7"
goto :eof

:find_iscc
set "ISCC="
for %%D in ("%ProgramFiles(x86)%\Inno Setup 6" "%ProgramFiles(x86)%\Inno Setup 7" "%ProgramFiles%\Inno Setup 6" "%ProgramFiles%\Inno Setup 7" "%LOCALAPPDATA%\Programs\Inno Setup 6" "%LOCALAPPDATA%\Programs\Inno Setup 7") do if not defined ISCC if exist "%%~D\ISCC.exe" set "ISCC=%%~D\ISCC.exe"
if defined ISCC goto :eof
for /f "delims=" %%I in ('where ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%I"
if defined ISCC goto :eof
rem Registry uninstall InstallLocation (machine + user, 32/64-bit views)
for /f "usebackq delims=" %%I in (`powershell -NoProfile -Command "$roots=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'); foreach($r in $roots){ Get-ItemProperty $r -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'Inno Setup*' -and $_.InstallLocation } | ForEach-Object { Join-Path $_.InstallLocation 'ISCC.exe' } }" 2^>nul`) do if not defined ISCC if exist "%%I" set "ISCC=%%I"
if defined ISCC goto :eof
rem Recursive search under the known install roots (last resort, may take a minute)
echo Searching install folders recursively for ISCC.exe...
for %%D in ("%ProgramFiles(x86)%" "%ProgramFiles%" "%LOCALAPPDATA%\Programs") do if not defined ISCC if exist "%%~D" for /f "delims=" %%I in ('where /r "%%~D" ISCC.exe 2^>nul') do if not defined ISCC set "ISCC=%%I"
goto :eof

:find_python
set "PYTHON="
for %%D in ("%LOCALAPPDATA%\Programs\Python\Python312" "%LOCALAPPDATA%\Programs\Python\Python311" "%ProgramFiles%\Python312" "%ProgramFiles%\Python311" "%ProgramFiles(x86)%\Python312") do if not defined PYTHON if exist "%%~D\python.exe" set "PYTHON=%%~D\python.exe"
if defined PYTHON goto :eof
for /f "delims=" %%I in ('where python.exe 2^>nul ^| findstr /v /i /c:"WindowsApps"') do if not defined PYTHON set "PYTHON=%%I"
if defined PYTHON goto :eof
if not defined PYTHON if exist "%LOCALAPPDATA%\Programs\Python" for /f "delims=" %%I in ('where /r "%LOCALAPPDATA%\Programs\Python" python.exe 2^>nul') do if not defined PYTHON set "PYTHON=%%I"
goto :eof

:find_dotnet
set "DOTNET="
for %%D in ("%ProgramFiles%\dotnet" "%LOCALAPPDATA%\Microsoft\dotnet" "%ProgramFiles(x86)%\dotnet") do if not defined DOTNET if exist "%%~D\dotnet.exe" set "DOTNET=%%~D\dotnet.exe"
if defined DOTNET goto :eof
for /f "delims=" %%I in ('where dotnet.exe 2^>nul') do if not defined DOTNET set "DOTNET=%%I"
goto :eof

:find_wix
set "WIX="
if exist "%USERPROFILE%\.dotnet\tools\wix.exe" set "WIX=%USERPROFILE%\.dotnet\tools\wix.exe"
if defined WIX goto :eof
for /f "delims=" %%I in ('where wix.exe 2^>nul') do if not defined WIX set "WIX=%%I"
if defined WIX goto :eof
if exist "%USERPROFILE%\.dotnet\tools" for /f "delims=" %%I in ('where /r "%USERPROFILE%\.dotnet\tools" wix.exe 2^>nul') do if not defined WIX set "WIX=%%I"
goto :eof

:bootstrap_winget
echo winget missing - auto-installing App Installer / winget...
echo winget bootstrap started>>"%LOG%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { $ProgressPreference='SilentlyContinue'; Invoke-WebRequest -Uri 'https://aka.ms/getwinget' -OutFile \"$env:TEMP\Microsoft.DesktopAppInstaller.msixbundle\"; Add-AppxPackage -Path \"$env:TEMP\Microsoft.DesktopAppInstaller.msixbundle\" -ForceApplicationShutdown } catch { Write-Host $_; exit 1 }" >>"%LOG%" 2>&1
set "BOOT_RC=!ERRORLEVEL!"
echo winget bootstrap exit code: !BOOT_RC!
echo winget bootstrap exit code: !BOOT_RC!>>"%LOG%"
call :refresh_path
goto :eof

:ensure_git_vcredist
where git >nul 2>nul
if errorlevel 1 (
  echo Installing Git via winget...
  winget install -e --id Git.Git --scope machine --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
  echo winget Git exit code: !ERRORLEVEL!
  call :refresh_path
)
where git >nul 2>nul
if errorlevel 1 (echo WARNING: Git still not found - not required to build, continuing. & echo WARNING: Git missing>>"%LOG%") else (echo Git OK.)
reg query "HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64" /v Installed >nul 2>nul
if errorlevel 1 (
  echo Installing VC++ runtime via winget...
  winget install -e --id Microsoft.VCRedist.2015+.x64 --scope machine --accept-source-agreements --accept-package-agreements --silent --disable-interactivity >>"%LOG%" 2>&1
  echo winget VC++ exit code: !ERRORLEVEL!
  call :refresh_path
) else (echo VC++ runtime OK.)
goto :eof
