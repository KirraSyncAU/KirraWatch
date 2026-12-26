# Build KirraWatch Agent EXE + Inno Setup EXE installer + WiX MSI on Windows.
# Prerequisites: Python 3.11+, Inno Setup 6 (ISCC.exe), WiX v4/v5 (wix.exe) - each optional, skipped with warning.
# Signing (optional): set $env:KIRRA_SIGN_CERT = path to .pfx, $env:KIRRA_SIGN_PASS = password
#   or use Azure Trusted Signing / signtool with a cert in the Windows store.
$ErrorActionPreference = "Stop"; Set-Location $PSScriptRoot
if (-not (Test-Path ..\kirrawatch_agent.py) -and -not (Test-Path .\kirrawatch_agent.py)) { throw "kirrawatch_agent.py not found - unzip the full kit so kirrawatch_agent.py sits beside the windows-installer folder" }
python -m pip install --upgrade pyinstaller
python -m PyInstaller --noconfirm --clean kirrawatch-agent.spec
if (-not (Test-Path dist\KirraWatchAgent.exe)) { throw "PyInstaller failed" }
New-Item -ItemType Directory -Force Output | Out-Null

function Sign-File($Path) {
  if ($env:KIRRA_SIGN_CERT) {
    & signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
      /f $env:KIRRA_SIGN_CERT /p $env:KIRRA_SIGN_PASS $Path
    & signtool verify /pa $Path
  } else { Write-Warning "UNSIGNED: $Path - SmartScreen will warn users. See README signing section." }
}
Sign-File dist\KirraWatchAgent.exe; Sign-File dist\KirraWatchAgentSetup.exe

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) { & $iscc.Source KirraWatchAgent.iss; Sign-File Output\KirraWatchAgent-Setup-0.1.0.exe }
else { Write-Warning "Inno Setup not found - EXE installer skipped. Install: winget install JRSoftware.InnoSetup" }

$wix = Get-Command wix.exe -ErrorAction SilentlyContinue
if ($wix) {
  & $wix.Source extension add -g WixToolset.UI.wixext 2>$null
  & $wix.Source build KirraWatchAgent.wxs -ext WixToolset.UI.wixext -o Output\KirraWatchAgent-0.1.0.msi
  Sign-File Output\KirraWatchAgent-0.1.0.msi
} else { Write-Warning "WiX not found - MSI skipped. Install: dotnet tool install --global wix" }

Get-ChildItem Output | ForEach-Object {
  "{0}  {1:N0} bytes  SHA256 {2}" -f $_.Name, $_.Length, (Get-FileHash $_.FullName).Hash }
