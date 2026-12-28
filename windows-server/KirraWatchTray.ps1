# KirraWatch tray app — native Windows, no Docker/WSL.
# Menu: Open KirraWatch / Status / Restart service / Logs / Update / Backup / Exit.
# Installed to Program Files\KirraWatch, auto-start at logon (Run key, per-user).
param(
  [string]$InstallDir = "$env:ProgramFiles\KirraWatch",
  [string]$DataDir = "$env:ProgramData\KirraWatch",
  [string]$Portal = "http://127.0.0.1:8767/"
)
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$exe = Join-Path $InstallDir "KirraWatchServer.exe"
$iconPath = Join-Path $InstallDir "kirrawatch.ico"
$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Text = "KirraWatch Server"
if (Test-Path $iconPath) { $notify.Icon = New-Object System.Drawing.Icon($iconPath) }
else { $notify.Icon = [System.Drawing.SystemIcons]::Shield }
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
& $add "Update (run newer Setup — data is kept)" {
  Show-Msg "KirraWatch update" "Download/build the newer KirraWatchServer-Setup and run it. Upgrade keeps $DataDir (config, database, certificates)." }
& $add "Backup now" {
  & $exe --backup --data $DataDir | Out-Null
  Show-Msg "KirraWatch backup" "Backup zip written to $DataDir\backups." }
& $add "Exit tray (service keeps running)" { $notify.Visible = $false; [System.Windows.Forms.Application]::Exit() }
$notify.ContextMenuStrip = $menu
$notify.Add_DoubleClick({ Start-Process $Portal })
Show-Msg "KirraWatch" (Health)
[System.Windows.Forms.Application]::Run()
