# KirraWatch Agent tray icon - native Windows, KirraWatch logo, no extra deps.
# Menu: Status / Open Watch Agent portal (this PC - 127.0.0.1:8782) /
#       Open KirraWatch server portal (configured server) /
#       Post-Install-Patch / Pause-Resume logs / Apps inventory now /
#       Update check / Restart agent task / Logs / Uninstall / About /
#       Copy system info / Exit tray.
# Auto-start at logon (HKLM Run + common Startup shortcut, set by
# installer; checked by default after install). Agent itself
# runs as scheduled task "KirraWatch Agent" - exiting tray does not stop it.
param(
  [string]$InstallDir = "",
  [string]$DataDir = "$env:ProgramData\KirraWatchAgent",
  [string]$Config = "",
  [switch]$Open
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
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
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
function Test-PortalHealth {
  try { Invoke-WebRequest -Uri "http://127.0.0.1:8782/health" -UseBasicParsing -TimeoutSec 2 | Out-Null; return $true }
  catch { return $false }
}
function Open-LocalPortal {
  $url = "http://127.0.0.1:8782/"
  if (Test-PortalHealth) { Start-Process $url; return }
  # Portal not answering: start it, wait for /health, retry once, log
  # every step, and only open the browser when healthy - never send
  # the user to a refused-connection page (Rasel 31 Dec 2026).
  $portalLog = Join-Path $DataDir "kirra-agent-portal.log"
  for ($attempt=1; $attempt -le 2; $attempt++) {
    "$(Get-Date -Format o) portal start attempt $attempt exe=$exe config=$Config" | Add-Content $logFile
    if (-not (Test-Path $exe)) {
      "$(Get-Date -Format o) portal exe missing: $exe" | Add-Content $logFile
      break
    }
    try {
      $proc = Start-Process $exe -ArgumentList "--config `"$Config`" --portal" -WindowStyle Hidden -PassThru -RedirectStandardOutput $portalLog -RedirectStandardError "$portalLog.err"
    } catch {
      "$(Get-Date -Format o) portal start failed: $_" | Add-Content $logFile
      continue
    }
    for ($i=0; $i -lt 40; $i++) {
      Start-Sleep -Milliseconds 500
      if (Test-PortalHealth) {
        "$(Get-Date -Format o) portal healthy attempt $attempt pid=$($proc.Id)" | Add-Content $logFile
        Start-Process $url; return
      }
      if ($proc.HasExited) {
        "$(Get-Date -Format o) portal exited code=$($proc.ExitCode) attempt $attempt - see $portalLog.err" | Add-Content $logFile
        break
      }
    }
  }
  "$(Get-Date -Format o) portal did not become healthy - not opening browser" | Add-Content $logFile
  try {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show("Kirra Agent portal could not start on this PC (127.0.0.1:8782).`n`nLogs:`n$portalLog`n$portalLog.err`n$logFile`n`nTry tray -> Restart agent, then Open Watch Agent portal again. If it still fails, send the log tail to Arizrah.", "Kirra Agent portal") | Out-Null
  } catch {}
}
# Single instance: a second launch exits (icon already visible), but
# -Open (shortcut / portable / installer) still opens the portal first,
# starting it and waiting for /health - never a silent no-op.
$script:mutex = New-Object System.Threading.Mutex($false, "KirraWatchAgentTray")
if (-not $script:mutex.WaitOne(0)) {
  "$(Get-Date -Format o) tray already running, second launch exits user=$env:USERNAME open=$Open" | Add-Content $logFile
  if ($Open) { Open-LocalPortal }
  exit 0
}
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
$notify.Text = "KirraWatch Agent v0.6.2"
$notify.Visible = $true
function Show-Msg($title, $text) {
  $notify.BalloonTipTitle = $title; $notify.BalloonTipText = $text
  $notify.ShowBalloonTip(6000)
}
function Get-Status {
  $portal = Get-Portal
  $paused = if (Test-Paused) { "PAUSED (logs not sending)" } else { "sending" }
  try { $r = Invoke-WebRequest -Uri $portal -UseBasicParsing -TimeoutSec 5
        return "Agent $paused. Watch Agent portal (this PC): http://127.0.0.1:8782/ KirraWatch server portal: $portal answering (HTTP $($r.StatusCode))." }
  catch { return "Agent $paused. Watch Agent portal (this PC): http://127.0.0.1:8782/ KirraWatch server portal: $portal not answering: $($_.Exception.Message)" }
}
function Show-About {
  $v = try { & $exe --version } catch { "0.6.2" }
  if (-not $v) { $v = "0.6.2" }
  $text = "KirraWatch Agent $v`nBuild: $v`n`nConcept, idea and project management - Rasel Mahmud (founder).`nDevelopers: Ashi and Arizrah.`nMIT (c) Rasel Mahmud. Copyright contact: KirraSyncAU@gmail.com`n`nGitHub: https://github.com/KirraSyncAU/KirraWatch`nKirraSyncAU: https://github.com/KirraSyncAU`nReleases / updates: https://github.com/KirraSyncAU/KirraWatch/releases`nChangelog: https://github.com/KirraSyncAU/KirraWatch/blob/main/CHANGELOG.md`nReport an issue: https://github.com/KirraSyncAU/KirraWatch/issues"
  [System.Windows.Forms.MessageBox]::Show($text, "About KirraWatch Agent") | Out-Null
}
function Copy-SysInfo {
  $v = try { & $exe --version } catch { "0.6.2" }
  if (-not $v) { $v = "0.6.2" }
  $info = "KirraWatch Agent $v`nBuild: $v`nComputer: $env:COMPUTERNAME`nWindows: $([System.Environment]::OSVersion.VersionString)`n(no passwords, tokens or secrets included)"
  [System.Windows.Forms.Clipboard]::SetText($info)
  Show-Msg "KirraWatch Agent" "System info copied (no passwords, tokens or secrets)."
}
$menu = New-Object System.Windows.Forms.ContextMenuStrip
$add = { param($label, $action) $i = $menu.Items.Add($label); $i.Add_Click($action); return $i }
$verItem = $menu.Items.Add("KirraWatch Agent v0.6.2"); $verItem.Enabled = $false
$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
& $add "Status" { Show-Msg "KirraWatch Agent status" (Get-Status) } | Out-Null
# Two different portals, labelled with where each one goes (Rasel):
# 1) Watch Agent portal = this PC only, local, no login, port 8782.
# 2) KirraWatch server portal = the configured KirraWatch server.
$agentPortalItem = & $add "Open Watch Agent portal (this PC - 127.0.0.1:8782)" { Open-LocalPortal }
$serverPortalItem = & $add "Open KirraWatch server portal" { Start-Process (Get-Portal) }
& $add "Configuration - Watch / NAS / token (this PC)" { Open-LocalPortal } | Out-Null
& $add "Post-Install / Patch / Remove Apps (this PC)" { Open-LocalPortal } | Out-Null
$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
# Show the actual server address in the label, refreshed every time the
# menu opens so a config change is reflected without restarting the tray.
$menu.Add_Opening({
  $serverPortalItem.Text = "Open KirraWatch server portal ($(Get-Portal))"
  $agentPortalItem.Text = "Open Watch Agent portal (this PC - 127.0.0.1:8782)"
})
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
$notify.Add_DoubleClick({ Open-LocalPortal })
"$(Get-Date -Format o) tray started pid=$PID user=$env:USERNAME script=$PSCommandPath icon=$iconPath" | Add-Content $logFile
Show-Msg "KirraWatch Agent" "Tray icon running. If hidden, click the ^ arrow near the clock and drag KirraWatch Agent out."
if ($Open) { Open-LocalPortal }
# Re-assert like KirraBackup timer: if tray started before Explorer/taskbar
# was ready at logon (or Explorer restarted), icon is re-added within 15s.
$timer = New-Object System.Windows.Forms.Timer; $timer.Interval = 15000
$script:lastNotify = 0
$timer.Interval = 5000
$timer.Add_Tick({
  try { $notify.Icon = Get-KirraIcon; $notify.Visible = $true } catch {}
  # Command popups: agent writes notifications file on patch/install/
  # remove start, done/failed, reboot-needed - show tray balloon.
  try {
    $nf = Join-Path $DataDir "kirra-agent-notifications.jsonl"
    if (Test-Path $nf) {
      $lines = @(Get-Content $nf -Tail 20)
      if ($script:lastNotify -eq 0) { $script:lastNotify = $lines.Count }
      elseif ($lines.Count -gt $script:lastNotify) {
        foreach ($line in $lines[$script:lastNotify..($lines.Count-1)]) {
          try { $n = $line | ConvertFrom-Json; Show-Msg $n.title $n.plain } catch {}
        }
        $script:lastNotify = $lines.Count
      }
    }
  } catch {}
})
$timer.Start()
[System.Windows.Forms.Application]::Run()
