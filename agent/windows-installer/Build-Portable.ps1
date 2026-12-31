# KirraWatch Agent PORTABLE zip builder.
# Stages KirraWatchAgent-Portable-<version>\ with KirraWatchAgent.exe
# (from build-agent\, built by Build-PortableExe.ps1), tray script,
# icon, Start-KirraWatchAgent.cmd, README, LICENSE, VERSION and agent
# modules (Python fallback). No installation, no registry, NO login.
# Zips to downloads\KirraWatchAgent-Portable-<version>.zip + .sha256.
# Called by Build-All.cmd; also runnable alone on Windows.
# Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
# Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
param([string]$Version = "")
$ErrorActionPreference = "Stop"
$Here = Split-Path $PSCommandPath -Parent
$Root = (Resolve-Path (Join-Path $Here "..\..")).Path
if (-not $Version) { $Version = (Get-Content (Join-Path $Root "VERSION") -Raw).Trim() }
$Downloads = Join-Path $Root "downloads"
New-Item -ItemType Directory -Force $Downloads | Out-Null
$FolderName = "KirraWatchAgent-Portable-$Version"
$StageRoot = Join-Path $env:TEMP "kirrawatch-agent-portable-stage"
$Stage = Join-Path $StageRoot $FolderName
if (Test-Path $StageRoot) { Remove-Item $StageRoot -Recurse -Force }
New-Item -ItemType Directory -Force (Join-Path $Stage "agent") | Out-Null

$Exe = Join-Path $Root "build-agent\KirraWatchAgent.exe"
if (-not (Test-Path $Exe)) {
  throw "Missing $Exe - run Build-PortableExe.ps1 / Build-All.cmd first (auto-installs PyInstaller)"
}
Copy-Item $Exe $Stage
Copy-Item (Join-Path $Here "KirraWatchAgentTray.ps1") $Stage
Copy-Item (Join-Path $Here "kirrawatch.ico") $Stage
Copy-Item (Join-Path $Here "kirrawatch.png") $Stage
Copy-Item (Join-Path $Here "portable\Start-KirraWatchAgent.cmd") $Stage
Copy-Item (Join-Path $Here "portable\README.txt") $Stage
Copy-Item (Join-Path $Here "portable\portable.flag") $Stage
Copy-Item (Join-Path $Root "LICENSE") $Stage
Copy-Item (Join-Path $Root "VERSION") $Stage
foreach ($m in @("kirrawatch_agent.py", "agent_portal.py", "portable_exe.py")) {
  Copy-Item (Join-Path $Root "agent\$m") (Join-Path $Stage "agent")
}
foreach ($m in @("postinstall.py", "preinstall.py", "preinstall_essential8.py",
                 "preinstall_kirraapps.py", "preinstall_kirrasecure.py")) {
  Copy-Item (Join-Path $Root $m) $Stage
}

# Portable audit: required files present, Start script opens tray +
# portal, and no install/registry commands anywhere in it.
$Required = @("KirraWatchAgent.exe", "Start-KirraWatchAgent.cmd", "README.txt",
              "KirraWatchAgentTray.ps1", "kirrawatch.ico", "LICENSE",
              "VERSION", "portable.flag", "agent\kirrawatch_agent.py",
              "agent\agent_portal.py", "postinstall.py")
foreach ($rel in $Required) {
  if (-not (Test-Path (Join-Path $Stage $rel))) { throw "Portable audit missing: $rel" }
}
$StartText = Get-Content (Join-Path $Stage "Start-KirraWatchAgent.cmd") -Raw
foreach ($needle in @("KirraWatchAgent.exe", "KirraWatchAgentTray.ps1", "8782", "-Open")) {
  if ($StartText -notmatch [regex]::Escape($needle)) {
    throw "Portable audit: Start-KirraWatchAgent.cmd missing $needle wiring" }
}
foreach ($bad in @("reg add", "msiexec", "New-Service", "sc.exe create", "schtasks /create")) {
  if ($StartText -match [regex]::Escape($bad)) {
    throw "Portable audit: forbidden install/registry command in Start script: $bad" }
}
$StagedVersion = (Get-Content (Join-Path $Stage "VERSION") -Raw).Trim()
if ($StagedVersion -ne $Version) { throw "Portable audit: VERSION $StagedVersion != $Version" }

$sums = Get-ChildItem $Stage -Recurse -File | ForEach-Object {
  $rel = $_.FullName.Substring($Stage.Length + 1).Replace("\", "/")
  "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $rel"
}
Set-Content -Path (Join-Path $Stage "SHA256SUMS.txt") -Value $sums

$Zip = Join-Path $Downloads "$FolderName.zip"
if (Test-Path $Zip) { Remove-Item $Zip -Force }
Compress-Archive -Path $Stage -DestinationPath $Zip -CompressionLevel Optimal
$Hash = (Get-FileHash $Zip -Algorithm SHA256).Hash.ToLower()
Set-Content -Path "$Zip.sha256" -Value "$Hash  $FolderName.zip"
Remove-Item $StageRoot -Recurse -Force
Write-Host "PORTABLE OK: $Zip"
Write-Host "sha256: $Hash"
Write-Host "Unzip anywhere, double-click Start-KirraWatchAgent.cmd - tray + portal, no install, NO login."
