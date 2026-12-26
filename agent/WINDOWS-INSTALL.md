# KirraWatch Agent — Windows install (for Rasel)

You install this on the Windows host. It sends heartbeat/inventory, patch,
Defender/firewall, login and watched-file evidence directly to KirraWatch.

1. Install Python 3 from python.org (tick "Add python.exe to PATH").
2. In KirraWatch portal http://192.168.11.9:8767/ → Integrations →
   KirraWatch Agent → **Generate agent token**. Copy it (shown once).
   Note: generating a new token replaces the old one — VM agents would need
   the new token. If agents already run, ask Ashi for the existing token
   file instead of generating a new one.
3. Unzip `kirrawatch-agent-windows.zip`, open PowerShell **as Administrator**
   in that folder, run:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install-windows.ps1 -Server http://192.168.11.9:8767 -Token PASTE-TOKEN-HERE
```
4. Test once:
```powershell
python "$env:ProgramFiles\KirraWatchAgent\kirrawatch_agent.py" --config "$env:ProgramFiles\KirraWatchAgent\kirrawatch-agent.json" --once
```
5. Tray/status GUI:
```powershell
python "$env:ProgramFiles\KirraWatchAgent\kirrawatch_agent.py" --config "$env:ProgramFiles\KirraWatchAgent\kirrawatch-agent.json" --tray
```
6. Verify: KirraWatch Overview → KirraWatch Agent source card, device =
   your Windows hostname; Asset inventory shows friendly name first.

Notes: http is trusted-LAN only (agent warns); use https via KirraNAS/TLS
for off-LAN. Sample installer, not a signed MSI yet. Uninstall:
`Unregister-ScheduledTask -TaskName "KirraWatch Agent"` and delete
`C:\Program Files\KirraWatchAgent`.
