# KirraWatch tray app - native Windows, no Docker/WSL.
# Menu: Open KirraWatch / Status / Restart service / Logs / Update / Backup / Exit.
# Installed to Program Files\KirraWatch, auto-start at logon (Run key, per-user).
param(
  [string]$InstallDir = "",
  [string]$DataDir = "$env:ProgramData\KirraWatch",
  [string]$Portal = "http://127.0.0.1:8767/"
)
# Same proven pattern as KirraBackup tray: ASCII-only script (PowerShell
# 5.1 misreads UTF-8 without BOM), icon beside this script, re-assert timer.
if (-not $InstallDir) { $InstallDir = Split-Path $PSCommandPath -Parent }
New-Item -ItemType Directory -Force $DataDir | Out-Null
$logFile = Join-Path $DataDir "kirrawatch-tray.log"
trap { "$(Get-Date -Format o) $_" | Add-Content $logFile; continue }
$script:mutex = New-Object System.Threading.Mutex($false, "KirraWatchServerTray")
if (-not $script:mutex.WaitOne(0)) {
  "$(Get-Date -Format o) tray already running, second launch exits user=$env:USERNAME" | Add-Content $logFile
  exit 0
}
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$exe = Join-Path $InstallDir "KirraWatchServer.exe"
$iconPath = Join-Path $InstallDir "kirrawatch.ico"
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
$notify.Text = "KirraWatch Server"
$notify.Visible = $true

function Show-Msg($title, $text) {
  $notify.BalloonTipTitle = $title; $notify.BalloonTipText = $text
  $notify.ShowBalloonTip(6000)
}
function Health {
  try { $r = Invoke-WebRequest -Uri $Portal -UseBasicParsing -TimeoutSec 5
        return "KirraWatch portal is answering ($Portal, HTTP $($r.StatusCode))." }
  catch { return "KirraWatch portal is not answering yet: $($_.Exception.Message). Check service KirraWatchServer, then Logs." }
}
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$add = { param($label, $action) $i = $menu.Items.Add($label); $i.Add_Click($action) }
& $add "Open KirraWatch" { Start-Process $Portal }
& $add "Status" { Show-Msg "KirraWatch status" (Health) }
& $add "Restart service" {
  Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -Command Restart-Service KirraWatchServer -Force"
  Show-Msg "KirraWatch" "Restart requested (admin prompt). Portal should answer within a minute." }
& $add "Logs" {
  $log = Join-Path $DataDir "kirrawatch.log"
  if (Test-Path $log) { Start-Process notepad $log }
  else { Start-Process eventvwr.msc } }
& $add "Update (run newer Setup - data is kept)" {
  Show-Msg "KirraWatch update" "Download/build the newer KirraWatchServer-Setup and run it. Upgrade keeps $DataDir (config, database, certificates)." }
& $add "Backup now" {
  & $exe --backup --data $DataDir | Out-Null
  Show-Msg "KirraWatch backup" "Backup zip written to $DataDir\backups." }
& $add "Exit tray (service keeps running)" {
  $notify.Visible = $false; $notify.Dispose()
  try { $script:mutex.ReleaseMutex() } catch {}
  [System.Windows.Forms.Application]::Exit()
}
$notify.ContextMenuStrip = $menu
$notify.Add_DoubleClick({ Start-Process $Portal })
"$(Get-Date -Format o) tray started pid=$PID user=$env:USERNAME script=$PSCommandPath icon=$iconPath" | Add-Content $logFile
Show-Msg "KirraWatch" "Tray icon running. If hidden, click the ^ arrow near the clock and drag KirraWatch out."
$timer = New-Object System.Windows.Forms.Timer; $timer.Interval = 15000
$timer.Add_Tick({
  try { $notify.Icon = Get-KirraIcon; $notify.Visible = $true } catch {}
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
