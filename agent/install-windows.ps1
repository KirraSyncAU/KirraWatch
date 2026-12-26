# Sample installer - KirraWatch Agent on Windows (Scheduled Task). Run as Administrator.
# Usage: .\install-windows.ps1 -Server https://HOST:8767 -Token TOKEN
param([Parameter(Mandatory=$true)][string]$Server,[Parameter(Mandatory=$true)][string]$Token)
$Dir = "$env:ProgramFiles\KirraWatchAgent"; New-Item -ItemType Directory -Force $Dir | Out-Null
Copy-Item "$PSScriptRoot\kirrawatch_agent.py" $Dir
@{server=$Server;token=$Token;interval_minutes=5;watch_files=@("C:\Windows\System32\drivers\etc\hosts")} |
  ConvertTo-Json | Set-Content "$Dir\kirrawatch-agent.json"
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { throw "Python 3 not found - install from python.org first (sample installer requirement)." }
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$Dir\kirrawatch_agent.py`" --config `"$Dir\kirrawatch-agent.json`" --loop"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName "KirraWatch Agent" -Action $action -Trigger $trigger -Force | Out-Null
Start-ScheduledTask -TaskName "KirraWatch Agent"
Write-Host "KirraWatch Agent installed. Tray/status GUI: python `"$Dir\kirrawatch_agent.py`" --tray"
