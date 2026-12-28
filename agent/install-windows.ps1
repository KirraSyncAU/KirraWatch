# Sample installer - KirraWatch Agent on Windows (Scheduled Task). Run as Administrator.
# Usage: .\install-windows.ps1 -Server https://HOST:8767 -Token TOKEN
param([Parameter(Mandatory=$true)][string]$Server,[Parameter(Mandatory=$true)][string]$Token)
$Dir = "$env:ProgramFiles\KirraWatchAgent"; New-Item -ItemType Directory -Force $Dir | Out-Null
# Config in ProgramData (writable by setup GUI/tray), not Program Files.
$Data = "$env:ProgramData\KirraWatchAgent"; New-Item -ItemType Directory -Force $Data | Out-Null
icacls $Data /grant "*S-1-5-32-545:(OI)(CI)M" /T | Out-Null
Copy-Item "$PSScriptRoot\kirrawatch_agent.py" $Dir
@{server=$Server;token=$Token;interval_minutes=5;watch_files=@("C:\Windows\System32\drivers\etc\hosts")} |
  ConvertTo-Json | Set-Content "$Data\kirrawatch-agent.json"
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { throw "Python 3 not found - install from python.org first (sample installer requirement)." }
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$Dir\kirrawatch_agent.py`" --config `"$Data\kirrawatch-agent.json`" --loop"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "KirraWatch Agent" -Action $action -Trigger $trigger -Force | Out-Null
Start-ScheduledTask -TaskName "KirraWatch Agent"
Write-Host "KirraWatch Agent installed. Tray/status GUI: python `"$Dir\kirrawatch_agent.py`" --tray"
