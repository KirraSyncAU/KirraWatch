# KirraWatch Agent tray icon - native Windows, KirraWatch logo, no extra deps.
# Menu: Status / Open portal / Pause-Resume logs / Apps inventory now /
#       Update check / Restart agent task / Logs / Uninstall / Exit tray.
# Auto-start at logon (HKLM Run + common Startup shortcut, set by
# installer; checked by default after install). Agent itself
# runs as scheduled task "KirraWatch Agent" - exiting tray does not stop it.
param(
  [string]$InstallDir = "",
  [string]$DataDir = "$env:ProgramData\KirraWatchAgent",
  [string]$Config = ""
)
# Same proven pattern as KirraBackup tray (works for Rasel): ASCII-only
# script (Windows PowerShell 5.1 misreads UTF-8 without BOM), icon beside
# this script (never an assumed Program Files path), periodic re-assert.
if (-not $InstallDir) { $InstallDir = Split-Path $PSCommandPath -Parent }
# Config/state/pause in ProgramData (writable); Program Files is read-only
# for standard users. Legacy Program Files config read as fallback.
New-Item -ItemType Directory -Force $DataDir | Out-Null
$logFile = Join-Path $DataDir "kirrawatch-agent-tray.log"
trap { "$(Get-Date -Format o) $_" | Add-Content $logFile; continue }
# Single instance: a second launch just exits (icon already visible).
$script:mutex = New-Object System.Threading.Mutex($false, "KirraWatchAgentTray")
if (-not $script:mutex.WaitOne(0)) {
  "$(Get-Date -Format o) tray already running, second launch exits user=$env:USERNAME" | Add-Content $logFile
  exit 0
}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
if (-not $Config) {
  $Config = Join-Path $DataDir "kirrawatch-agent.json"
  if (-not (Test-Path $Config)) {
    $legacy = Join-Path $InstallDir "kirrawatch-agent.json"
    if (Test-Path $legacy) { $Config = $legacy }
  }
}
$exe = Join-Path $InstallDir "KirraWatchAgent.exe"
$pauseFile = Join-Path $DataDir "kirrawatch-agent-paused.json"
$iconPath = Join-Path $InstallDir "kirrawatch.ico"
function Get-Portal {
  try { $c = Get-Content $Config -Raw | ConvertFrom-Json; if ($c.server) { return $c.server } } catch {}
  return "http://127.0.0.1:8767/"
}
function Test-Paused { return (Test-Path $pauseFile) }
function Get-KirraIcon {
  try {
    if (Test-Path $iconPath) { return New-Object System.Drawing.Icon($iconPath) }
  } catch {
    "$(Get-Date -Format o) icon load failed $iconPath : $_" | Add-Content $logFile
  }
  return [System.Drawing.SystemIcons]::Shield
}
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = Get-KirraIcon
$notify.Text = "KirraWatch Agent"
$notify.Visible = $true
function Show-Msg($title, $text) {
  $notify.BalloonTipTitle = $title; $notify.BalloonTipText = $text
  $notify.ShowBalloonTip(6000)
}
function Get-Status {
  $portal = Get-Portal
  $paused = if (Test-Paused) { "PAUSED (logs not sending)" } else { "sending" }
  try { $r = Invoke-WebRequest -Uri $portal -UseBasicParsing -TimeoutSec 5
        return "Agent $paused. Portal $portal answering (HTTP $($r.StatusCode))." }
  catch { return "Agent $paused. Portal $portal not answering: $($_.Exception.Message)" }
}
function Show-About {
  $v = try { & $exe --version } catch { "0.5.3" }
  if (-not $v) { $v = "0.5.3" }
  $text = "KirraWatch Agent $v`nBuild: $v`n`nConcept, idea and project management - Rasel Mahmud (founder).`nDevelopers: Ashi and Arizrah.`nMIT (c) Rasel Mahmud. Copyright contact: KirraSyncAU@gmail.com`n`nGitHub: https://github.com/KirraSyncAU/KirraWatch`nKirraSyncAU: https://github.com/KirraSyncAU`nReleases / updates: https://github.com/KirraSyncAU/KirraWatch/releases`nChangelog: https://github.com/KirraSyncAU/KirraWatch/blob/main/CHANGELOG.md`nReport an issue: https://github.com/KirraSyncAU/KirraWatch/issues"
  [System.Windows.Forms.MessageBox]::Show($text, "About KirraWatch Agent") | Out-Null
}
function Copy-SysInfo {
  $v = try { & $exe --version } catch { "0.5.3" }
  if (-not $v) { $v = "0.5.3" }
  $info = "KirraWatch Agent $v`nBuild: $v`nComputer: $env:COMPUTERNAME`nWindows: $([System.Environment]::OSVersion.VersionString)`n(no passwords, tokens or secrets included)"
  [System.Windows.Forms.Clipboard]::SetText($info)
  Show-Msg "KirraWatch Agent" "System info copied (no passwords, tokens or secrets)."
}
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$add = { param($label, $action) $i = $menu.Items.Add($label); $i.Add_Click($action); return $i }
& $add "Status" { Show-Msg "KirraWatch Agent status" (Get-Status) } | Out-Null
& $add "Open KirraWatch portal" { Start-Process (Get-Portal) } | Out-Null
$pauseItem = & $add "Pause logs" {
  if (Test-Paused) {
    Remove-Item $pauseFile -Force -ErrorAction SilentlyContinue
    Show-Msg "KirraWatch Agent" "Logs resumed - agent will send again."
  } else {
    @{paused=$true; at=(Get-Date).ToString("o")} | ConvertTo-Json | Set-Content $pauseFile
    Show-Msg "KirraWatch Agent" "Logs paused. Heartbeat/OS logs/apps will not send until you resume."
  }
  $pauseItem.Text = if (Test-Paused) { "Resume logs" } else { "Pause logs" }
}
if (Test-Paused) { $pauseItem.Text = "Resume logs" }
& $add "Apps inventory now" {
  Start-Process $exe -ArgumentList "--config `"$Config`" --apps-once" -WindowStyle Hidden
  Show-Msg "KirraWatch Agent" "Installed-apps inventory sending to portal (suggestions only, never uninstalls)."
} | Out-Null
& $add "Update check" {
  $v = try { & $exe --version } catch { "unknown" }
  Show-Msg "KirraWatch Agent update" "Installed: $v. Check GitHub KirraSyncAU/KirraWatch releases; run newer Setup to upgrade - config/token are kept."
  Start-Process "https://github.com/KirraSyncAU/KirraWatch/releases"
} | Out-Null
& $add "Restart agent" {
  Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -Command schtasks.exe /End /TN 'KirraWatch Agent'; schtasks.exe /Run /TN 'KirraWatch Agent'"
  Show-Msg "KirraWatch Agent" "Restart requested (admin prompt)."
} | Out-Null
& $add "Logs" {
  if (Test-Path $logFile) { Start-Process notepad $logFile }
  else { Start-Process explorer.exe $DataDir }
} | Out-Null
& $add "Uninstall KirraWatch Agent" {
  Start-Process "appwiz.cpl"
  Show-Msg "KirraWatch Agent" "Choose KirraWatch Agent in Programs and Features to uninstall. Config is kept unless you choose delete-data."
} | Out-Null
& $add "About KirraWatch Agent" { Show-About } | Out-Null
& $add "Copy system info" { Copy-SysInfo } | Out-Null
& $add "Exit tray (agent keeps running)" {
  $notify.Visible = $false; $notify.Dispose()
  try { $script:mutex.ReleaseMutex() } catch {}
  [System.Windows.Forms.Application]::Exit()
} | Out-Null
$notify.ContextMenuStrip = $menu
$notify.Add_DoubleClick({ Start-Process (Get-Portal) })
"$(Get-Date -Format o) tray started pid=$PID user=$env:USERNAME script=$PSCommandPath icon=$iconPath" | Add-Content $logFile
Show-Msg "KirraWatch Agent" "Tray icon running. If hidden, click the ^ arrow near the clock and drag KirraWatch Agent out."
# Re-assert like KirraBackup timer: if tray started before Explorer/taskbar
# was ready at logon (or Explorer restarted), icon is re-added within 15s.
$timer = New-Object System.Windows.Forms.Timer; $timer.Interval = 15000
$timer.Add_Tick({
  try { $notify.Icon = Get-KirraIcon; $notify.Visible = $true } catch {}
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
