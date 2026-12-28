# Build KirraWatch Agent EXE + Inno Setup EXE installer + WiX MSI on Windows.
#
# Dependencies are installed automatically with winget when missing:
#   Python 3.12        (Python.Python.3.12)
#   Inno Setup 6       (JRSoftware.InnoSetup)   - for the EXE installer
#   .NET SDK 8         (Microsoft.DotNet.SDK.8) - needed by WiX
#   WiX 5.0.2 pinned   (dotnet tool install --global wix --version 5.0.2)
#                      - for the MSI. WiX 6/7 is NOT used: v7 requires
#                      accepting the Open Source Maintenance Fee (OSMF)
#                      EULA (error WIX7015). WiX 5 has no such fee/EULA.
# Source/package agreements are accepted automatically. PATH is refreshed
# in this window after each install, so no terminal restart is needed.
#
# Run from a NORMAL (non-admin) PowerShell window if you can: PyInstaller
# warns against running as admin. Inno Setup may pop a UAC prompt to install.
# If script execution is blocked, run:
#   powershell -ExecutionPolicy Bypass -File .\build-windows.ps1
# Options:
#   -SkipDependencies   do not install anything, use what is already present
# Signing (optional): set $env:KIRRA_SIGN_CERT = path to .pfx,
#   $env:KIRRA_SIGN_PASS = password, or use Azure Trusted Signing.
param([switch]$SkipDependencies, [string]$Version = "0.5.0")
$ErrorActionPreference = "Stop"; Set-Location $PSScriptRoot
# Native tools (python/pip/wix/iscc) report via exit codes we check
# ourselves; do not let pwsh turn their stderr into terminating errors.
$PSNativeCommandUseErrorActionPreference = $false
Write-Host "Build host: PowerShell $($PSVersionTable.PSVersion), OS $([Environment]::OSVersion.VersionString)"
if (-not (Test-Path ..\kirrawatch_agent.py) -and -not (Test-Path .\kirrawatch_agent.py)) { throw "kirrawatch_agent.py not found - unzip the full kit so kirrawatch_agent.py sits beside the windows-installer folder" }

function Refresh-Path {
  $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
  $user = [Environment]::GetEnvironmentVariable("Path", "User")
  $extra = @(
    "$env:USERPROFILE\.dotnet\tools",
    "$env:LOCALAPPDATA\Programs\Python\Python312",
    "$env:LOCALAPPDATA\Programs\Python\Python312\Scripts",
    "$env:LOCALAPPDATA\Programs\Python\Python313",
    "$env:LOCALAPPDATA\Programs\Python\Python313\Scripts",
    "$env:ProgramFiles\Python312", "$env:ProgramFiles\Python312\Scripts",
    "${env:ProgramFiles(x86)}\Inno Setup 6",
    "$env:ProgramFiles\Inno Setup 6",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6",
    "$env:ProgramFiles\dotnet"
  )
  # Keep the current PATH first: CI (actions/setup-python) and other
  # launchers add tools via the process PATH, not the registry, and
  # rebuilding from Machine+User alone would lose Python there.
  $parts = @($env:Path, $machine, $user) + $extra
  $env:Path = (($parts -join ";") -split ";" | Where-Object { $_ } |
    Select-Object -Unique) -join ";"
}

function Test-Winget {
  return [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)
}

function Install-WingetPackage($Id, $Label) {
  if ($SkipDependencies) { Write-Warning "Skipping dependency install (-SkipDependencies): $Label"; return $false }
  if (-not (Test-Winget)) {
    Write-Warning "winget not found - cannot auto-install $Label. Install 'App Installer' from the Microsoft Store, or install $Label manually."
    return $false
  }
  Write-Host "Installing $Label via winget ($Id) - this can take a few minutes..." -ForegroundColor Cyan
  & winget.exe install --id $Id --exact --silent --disable-interactivity `
      --accept-source-agreements --accept-package-agreements
  $code = $LASTEXITCODE
  Refresh-Path
  if ($code -ne 0) {
    # winget returns non-zero when the package is already installed /
    # no upgrade applies; the caller re-checks for the tool itself.
    Write-Warning "winget exit code $code for $Id (may already be installed) - checking for the tool."
  }
  return $true
}

function Find-Python {
  # Returns @{ Exe = ...; Args = @(...) } or $null. Rejects the Microsoft
  # Store stub (WindowsApps\python.exe with no real Python behind it).
  foreach ($name in @("python.exe", "python", "py.exe", "py")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) { continue }
    Write-Host "Python candidate: $($cmd.Source)"
    if ($cmd.Source -like "*\WindowsApps\*") { continue }
    $argList = @()
    if ($name -like "py*") { $argList = @("-3") }
    try {
      $ver = & $cmd.Source @argList --version 2>&1
      if ($LASTEXITCODE -eq 0 -and "$ver" -match "Python 3\.(9|10|11|12|13|14)") {
        return @{ Exe = $cmd.Source; Args = $argList; Version = "$ver".Trim() }
      }
    } catch { }
  }
  # GitHub Actions setup-python + hosted toolcache (PATH may not carry it
  # into this script after Refresh-Path on some runners).
  $extraDirs = @()
  if ($env:pythonLocation) { $extraDirs += $env:pythonLocation }
  if ($env:RUNNER_TOOL_CACHE) {
    $extraDirs += @(Get-ChildItem "$env:RUNNER_TOOL_CACHE\Python" -Directory -ErrorAction SilentlyContinue |
      ForEach-Object { Join-Path $_.FullName "x64" })
  }
  foreach ($dir in $extraDirs) {
    $exe = Join-Path $dir "python.exe"
    if (Test-Path $exe) {
      $ver = & $exe --version 2>&1
      if ($LASTEXITCODE -eq 0 -and "$ver" -match "Python 3\.") {
        return @{ Exe = $exe; Args = @(); Version = "$ver".Trim() }
      }
    }
  }
  foreach ($dir in @("$env:LOCALAPPDATA\Programs\Python\Python312",
                     "$env:LOCALAPPDATA\Programs\Python\Python313",
                     "$env:ProgramFiles\Python312")) {
    $exe = Join-Path $dir "python.exe"
    if (Test-Path $exe) {
      $ver = & $exe --version 2>&1
      if ($LASTEXITCODE -eq 0) { return @{ Exe = $exe; Args = @(); Version = "$ver".Trim() } }
    }
  }
  return $null
}

function Find-Iscc {
  $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  foreach ($dir in @("${env:ProgramFiles(x86)}\Inno Setup 6",
                     "$env:ProgramFiles\Inno Setup 6",
                     "$env:LOCALAPPDATA\Programs\Inno Setup 6")) {
    $exe = Join-Path $dir "ISCC.exe"
    if (Test-Path $exe) { return $exe }
  }
  return $null
}

function Find-Wix {
  $cmd = Get-Command wix.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $exe = "$env:USERPROFILE\.dotnet\tools\wix.exe"
  if (Test-Path $exe) { return $exe }
  return $null
}

$WixPinnedVersion = "5.0.2"
$WixUiExtension = "WixToolset.UI.wixext/5.0.2"

function Get-WixVersion($WixExe) {
  try {
    $out = & $WixExe --version 2>&1
    if ("$out" -match "(\d+)\.(\d+)\.(\d+)") { return $Matches[0] }
  } catch { }
  return $null
}

function Find-DotnetSdk {
  $cmd = Get-Command dotnet.exe -ErrorAction SilentlyContinue
  if (-not $cmd) { return $null }
  try {
    $sdks = & $cmd.Source --list-sdks 2>&1
    if ($LASTEXITCODE -eq 0 -and "$sdks" -match "\d+\.\d+\.\d+") { return $cmd.Source }
  } catch { }
  return $null
}

# --- Dependencies -----------------------------------------------------------
Refresh-Path

$python = Find-Python
if (-not $python) {
  Install-WingetPackage "Python.Python.3.12" "Python 3.12" | Out-Null
  Refresh-Path
  $python = Find-Python
}
if (-not $python) { throw "Python 3 not found and winget install did not provide it. Install Python 3.12 from python.org (tick 'Add python.exe to PATH'), open a new PowerShell window, and run this script again." }
Write-Host "Python: $($python.Version) ($($python.Exe))" -ForegroundColor Green
$pyExe = $python.Exe; $pyArgs = $python.Args

$iscc = Find-Iscc
if (-not $iscc) {
  Install-WingetPackage "JRSoftware.InnoSetup" "Inno Setup 6" | Out-Null
  Refresh-Path
  $iscc = Find-Iscc
}

$wix = Find-Wix
$wixVersion = if ($wix) { Get-WixVersion $wix } else { $null }
if ($wixVersion) { Write-Host "WiX found: $wixVersion ($wix)" -ForegroundColor Green }
if ($wixVersion -ne $WixPinnedVersion) {
  # Missing, or wrong version (e.g. WiX 7 with the OSMF EULA, WIX7015).
  # Replace with pinned WiX 5.0.2 - no fee/EULA acceptance needed.
  $dotnet = Find-DotnetSdk
  if (-not $dotnet) {
    Install-WingetPackage "Microsoft.DotNet.SDK.8" ".NET SDK 8" | Out-Null
    Refresh-Path
    $dotnet = Find-DotnetSdk
  }
  if ($dotnet -and -not $SkipDependencies) {
    if ($wix) {
      Write-Host "Replacing WiX $wixVersion with pinned WiX $WixPinnedVersion (avoids WiX 7 OSMF EULA)..." -ForegroundColor Cyan
      & $dotnet tool uninstall --global wix
    } else {
      Write-Host "Installing WiX $WixPinnedVersion via dotnet tool..." -ForegroundColor Cyan
    }
    & $dotnet tool install --global wix --version $WixPinnedVersion
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "WiX $WixPinnedVersion install failed (exit $LASTEXITCODE) - MSI will be skipped, EXE installer still builds."
      $wix = $null
    } else {
      Refresh-Path
      $wix = Find-Wix
      $wixVersion = if ($wix) { Get-WixVersion $wix } else { $null }
      Write-Host "WiX now: $wixVersion" -ForegroundColor Green
    }
  } elseif ($wixVersion -and $wixVersion -notlike "5.*") {
    Write-Warning "WiX $wixVersion found but pinned $WixPinnedVersion could not be installed - MSI skipped to avoid the WiX 7 OSMF EULA. Manual fix: dotnet tool uninstall --global wix; dotnet tool install --global wix --version $WixPinnedVersion"
    $wix = $null
  }
}

# --- Build ------------------------------------------------------------------
& $pyExe @pyArgs -m pip install --upgrade pyinstaller
if ($LASTEXITCODE -ne 0) { throw "pip install pyinstaller failed (exit $LASTEXITCODE)" }
& $pyExe @pyArgs -m PyInstaller --noconfirm --clean kirrawatch-agent.spec
if ($LASTEXITCODE -ne 0 -or -not (Test-Path dist\KirraWatchAgent.exe)) { throw "PyInstaller failed" }
New-Item -ItemType Directory -Force Output | Out-Null

function Sign-File($Path) {
  if (-not (Test-Path $Path)) { Write-Warning "Sign skipped, file missing: $Path"; return }
  if ($env:KIRRA_SIGN_CERT) {
    & signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
      /f $env:KIRRA_SIGN_CERT /p $env:KIRRA_SIGN_PASS $Path
    & signtool verify /pa $Path
  } else { Write-Warning "UNSIGNED: $Path - SmartScreen will warn users. See README signing section." }
}
Sign-File dist\KirraWatchAgent.exe; Sign-File dist\KirraWatchAgentSetup.exe

if ($iscc) {
  & $iscc KirraWatchAgent.iss
  if ($LASTEXITCODE -ne 0) { throw "Inno Setup compile failed (exit $LASTEXITCODE)" }
  Sign-File Output\KirraWatchAgent-Setup-$Version.exe
} else { Write-Warning "Inno Setup not found - EXE installer skipped. Manual install: winget install JRSoftware.InnoSetup" }

if ($wix) {
  # UI extension must match the pinned WiX version, or build fails with
  # WIX0144 (extension could not be found). Install globally, pinned.
  $extList = & $wix extension list -g 2>&1
  if ("$extList" -notmatch "WixToolset\.UI\.wixext") {
    Write-Host "Installing WiX UI extension $WixUiExtension ..." -ForegroundColor Cyan
    & $wix extension add -g $WixUiExtension
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "WiX UI extension install failed (exit $LASTEXITCODE). Manual fix: wix extension add -g $WixUiExtension"
    }
  }
  $wixOut = & $wix build KirraWatchAgent.wxs -ext WixToolset.UI.wixext -o Output\KirraWatchAgent-$Version.msi 2>&1
  $wixOut | ForEach-Object { Write-Host $_ }
  if ($LASTEXITCODE -ne 0) { Write-Host "::error::WiX build failed: $(($wixOut | Select-Object -Last 5) -join ' | ')" }
  if ($LASTEXITCODE -ne 0) {
    # Do not throw: the EXE installer above already succeeded and should
    # still be listed below. MSI failure is reported as a warning.
    Write-Warning "WiX MSI build failed (exit $LASTEXITCODE) - EXE installer in Output is still usable. Check WiX version is $WixPinnedVersion (wix --version) and extension is installed (wix extension list -g)."
  } else {
    Sign-File Output\KirraWatchAgent-$Version.msi
  }
} else { Write-Warning "WiX $WixPinnedVersion not available - MSI skipped (EXE installer still built). Manual install: winget install Microsoft.DotNet.SDK.8, then dotnet tool install --global wix --version $WixPinnedVersion, then wix extension add -g $WixUiExtension" }

Write-Host ""
$expected = @("Output\KirraWatchAgent-Setup-$Version.exe", "Output\KirraWatchAgent-$Version.msi")
$missing = @($expected | Where-Object { -not (Test-Path $_) })
if ($missing.Count -gt 0) {
  Write-Warning "BUILD INCOMPLETE - missing: $($missing -join ', ')"
  Write-Warning "Check messages above (Inno Setup / WiX 5.0.2). Re-run: .\build-windows.ps1"
  throw "Missing installer output(s): $($missing -join ', ')"
}
Write-Host "Build finished. Installers (version $Version):" -ForegroundColor Green
foreach ($f in $expected) {
  $item = Get-Item $f
  Write-Host ("  {0}  {1:N0} bytes  SHA256 {2}" -f $item.FullName, $item.Length, (Get-FileHash $item.FullName).Hash)
}
Write-Host ""
Write-Host "Next steps (test on HomeHUB or a test PC first):" -ForegroundColor Cyan
Write-Host "  1. Install/upgrade: run KirraWatchAgent-Setup-$Version.exe (or the .msi)."
Write-Host "     Upgrade keeps your existing server + token - no need to paste the token again."
Write-Host "  2. SmartScreen may warn because the build is unsigned: More info -> Run anyway"
Write-Host "     (only for this trusted KirraWatch build you just made)."
Write-Host "  3. Verify: portal Overview shows KirraWatch Agent - <hostname> reporting;"
Write-Host "     scheduled tasks 'KirraWatch Agent' + 'KirraWatch Patch Executor' exist."
Write-Host "  4. Uninstall test: Settings -> Apps -> KirraWatch Agent -> Uninstall;"
Write-Host "     choose Yes to delete settings/token (complete removal) or No to keep for reinstall."
Write-Host "     MSI silent complete removal: msiexec /x KirraWatchAgent-$Version.msi /qn KIRRA_DELETE_DATA=1"
