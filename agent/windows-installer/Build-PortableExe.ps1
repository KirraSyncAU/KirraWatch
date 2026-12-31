# KirraWatch Agent EXE builder (PyInstaller onefile).
# Called by Build-All.cmd; also runnable alone (Build-PortableExe.cmd).
# Outputs: build-agent\KirraWatchAgent.exe (installed/portable-ZIP payload)
# and downloads\KirraWatchAgent-Portable.exe (+ .sha256, UAC once, tray +
# portal, NO login). Auto-installs PyInstaller if missing - no manual
# step. Fails loud (exit 1) on any error.
# Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
# Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
param([string]$Version = "", [string]$Python = "")
# IMPORTANT: do NOT use ErrorActionPreference=Stop around native
# commands. Windows PowerShell 5.1 turns redirected native stderr
# (e.g. "No module named PyInstaller") into a terminating
# NativeCommandError, which killed the Rescue portable build before
# pip install could run. Detect PyInstaller via importlib instead.
$ErrorActionPreference = "Continue"
function Fail([string]$Msg) { Write-Host "ERROR: $Msg"; exit 1 }
$Here = Split-Path $PSCommandPath -Parent
$Root = (Resolve-Path (Join-Path $Here "..\..")).Path
if (-not $Version) { $Version = (Get-Content (Join-Path $Root "VERSION") -Raw).Trim() }
$Downloads = Join-Path $Root "downloads"
$Stage = Join-Path $Root "build-agent"
New-Item -ItemType Directory -Force $Downloads | Out-Null
New-Item -ItemType Directory -Force $Stage | Out-Null
if (-not $Python -or -not (Test-Path $Python)) {
  $Python = ""
  foreach ($cand in @("$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
                      "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
                      "$env:ProgramFiles\Python312\python.exe",
                      "$env:ProgramFiles\Python311\python.exe")) {
    if (Test-Path $cand) { $Python = $cand; break } }
  if (-not $Python) { $c = Get-Command python -ErrorAction SilentlyContinue
    if ($c -and $c.Source -notlike "*WindowsApps*") { $Python = $c.Source } }
}
if (-not $Python) { Fail "Python 3.12 not found - run Build-All.cmd (auto-installs Python + PyInstaller)" }
Write-Host "Building KirraWatch Agent EXEs v$Version with $Python ..."
& $Python --version
if ($LASTEXITCODE -ne 0) { Fail "Python does not run: $Python" }

function Test-PyInstaller {
  & $Python -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)" 2>$null
  return ($LASTEXITCODE -eq 0)
}
if (-not (Test-PyInstaller)) {
  Write-Host "PyInstaller missing - auto-installing (ensurepip + pip)..."
  & $Python -m ensurepip --upgrade
  & $Python -m pip --version
  if ($LASTEXITCODE -ne 0) { Fail "pip missing and ensurepip failed for $Python" }
  & $Python -m pip install --upgrade pyinstaller
  if (-not (Test-PyInstaller)) {
    Write-Host "Machine pip install did not provide PyInstaller - trying user scope..."
    & $Python -m pip install --user --upgrade pyinstaller
  }
  if (-not (Test-PyInstaller)) { Fail "pip install pyinstaller failed - see log above (network/proxy?)" }
}
& $Python -m PyInstaller --version
if ($LASTEXITCODE -ne 0) { Fail "PyInstaller installed but does not run" }

function Build-Exe([string]$Spec, [string]$Dist, [string]$ExeName, [string]$Label) {
  $Exe = Join-Path $Dist $ExeName
  if (Test-Path $Exe) { Remove-Item $Exe -Force }
  $Work = Join-Path $env:TEMP ("kirrawatch-agent-" + $ExeName + "-build")
  Write-Host "Running PyInstaller ($Label) -> $Exe"
  & $Python -m PyInstaller --noconfirm --clean `
    --distpath $Dist --workpath $Work (Join-Path $Here $Spec)
  if ($LASTEXITCODE -ne 0) { Fail "PyInstaller $Label build failed exit code $LASTEXITCODE" }
  if (-not (Test-Path $Exe)) { Fail "$Label EXE not created: $Exe" }
  $Size = (Get-Item $Exe).Length
  if ($Size -lt 1000000) { Fail "$Label EXE too small ($Size bytes): $Exe" }
  $Hash = (Get-FileHash $Exe -Algorithm SHA256).Hash.ToLower()
  Set-Content "$Exe.sha256" "$Hash  $ExeName"
  Write-Host "$Label EXE OK: $Exe ($Size bytes)"
  Write-Host "sha256: $Hash"
}

Build-Exe "KirraWatchAgent.spec" $Stage "KirraWatchAgent.exe" "Agent"
& (Join-Path $Stage "KirraWatchAgent.exe") --version
if ($LASTEXITCODE -ne 0) { Fail "KirraWatchAgent.exe --version failed" }
Build-Exe "KirraWatchAgent-Portable.spec" $Downloads "KirraWatchAgent-Portable.exe" "Portable"
Write-Host "Double-click downloads\KirraWatchAgent-Portable.exe: UAC once, tray + browser, NO login."
exit 0
