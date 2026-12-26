# KirraWatch Agent — Windows install (for Rasel)

You install this on the Windows host. It sends heartbeat/inventory, patch,
Defender/firewall, login and watched-file evidence directly to KirraWatch.

1. Install Python 3 from python.org (tick "Add python.exe to PATH").
2. Find the existing token in the KirraWatch portal
   http://192.168.11.29:8767/ → sign in as admin → **Integrations** →
   **KirraWatch Agent — direct data** (expanded by default) → type the admin password →
   **Show existing agent token** → **Copy token** → paste it into the
   installer → **Hide**. It auto-hides after 60 seconds.
   Do **not** click **Generate NEW agent token** for a normal install:
   generating replaces the old token and every installed agent stops
   reporting until updated. Never share the token in chat/email/screenshots.
![Show existing agent token — sample screenshot, token masked](../docs/screenshot-agent-token-help.png)

![Windows EXE/MSI install — sample screenshot, token masked](../docs/screenshot-windows-agent-install.png)

EXE/MSI install: run `KirraWatchAgent-Setup-0.1.0.exe` or
`KirraWatchAgent-0.1.0.msi`; SmartScreen unsigned warning → **More info →
Run anyway** only for your trusted build; server
`http://192.168.11.29:8767`; paste existing token; **Next → Install →
Finish**; verify Windows hostname in KirraWatch Overview + Assets.

3. Unzip `kirrawatch-agent-windows.zip`, open PowerShell **as Administrator**
   in that folder, run:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\install-windows.ps1 -Server http://192.168.11.29:8767 -Token PASTE-TOKEN-HERE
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
