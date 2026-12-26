# KirraWatch Agent — Windows MSI / EXE installer

Yes, Rasel — MSI and EXE are both possible. This folder is the complete
installer kit. **Honest status: the actual .exe/.msi binaries are not built
yet** — they must be built on Windows (PyInstaller/Inno/WiX don't cross-build
from this Linux VM, no Wine here). Two ways to get them:

1. **GitHub Actions (easiest, no Windows build machine):** push this repo,
   run workflow *Build KirraWatch Windows Agent (EXE + MSI)* → download
   artifact `KirraWatchAgent-windows` with both installers.
2. **On your Windows host:** just run the build script — it installs any
   missing dependencies itself with winget (Python 3.12, Inno Setup 6,
   .NET SDK 8, then WiX via `dotnet tool`), accepts the winget agreements,
   and refreshes PATH in the same window:
   ```powershell
   cd windows-installer
   powershell -ExecutionPolicy Bypass -File .\build-windows.ps1
   ```
   Run it from a normal (non-admin) PowerShell window if you can —
   PyInstaller warns against admin; Inno Setup may pop one UAC prompt.
   Use `-SkipDependencies` to build with only what is already installed.
   Output EXE/MSI land in `windows-installer\Output\`.

## Options compared
| Route | Output | Best for |
|---|---|---|
| PyInstaller | `KirraWatchAgent.exe` + `KirraWatchAgentSetup.exe` (no Python needed on target) | the agent itself |
| Inno Setup | `KirraWatchAgent-Setup-0.1.0.exe` branded wizard, server/token page | home / small installs, double-click |
| WiX | `KirraWatchAgent-0.1.0.msi` | business: Group Policy, Intune, SCCM, silent fleet rollout |

Both installers: install to `C:\Program Files\KirraWatchAgent`, KirraWatch/
KirraSync AU branding + icon, GUI setup for server/token, register scheduled
task **"KirraWatch Agent"** (SYSTEM, at startup, highest privileges — chosen
over a Windows service for v0.1: simpler, no service-wrapper dependency;
service via NSSM/WinSW is the roadmap option), Start-menu shortcuts,
clean uninstall (removes task + config/token + state).

## Install
- Double-click EXE or MSI → wizard asks server + token. Find the token:
  portal → sign in as admin → Integrations → KirraWatch Agent (expanded by default) →
  type admin password → **Show existing agent token** → **Copy token** →
  paste into wizard → **Hide**. Don't generate a new one if agents already
  use the existing token. Leave blank → configure later via
  Start menu → KirraWatch Agent Setup (GUI, test-connection button).
- Silent EXE: `KirraWatchAgent-Setup-0.1.0.exe /VERYSILENT /SERVER=http://192.168.11.9:8767 /TOKEN=xxxx`
- Silent MSI: `msiexec /i KirraWatchAgent-0.1.0.msi /qn SERVER=http://192.168.11.9:8767 TOKEN=xxxx`
- Uninstall: Settings → Apps → KirraWatch Agent, or `msiexec /x KirraWatchAgent-0.1.0.msi /qn`

## Code signing — important
Unsigned builds trigger **Windows SmartScreen "Unknown publisher"** warnings
and some antivirus false positives (common for PyInstaller). For Rasel's own
machines: More info → Run anyway. For customers/board: sign with an OV/EV
code-signing certificate or Azure Trusted Signing (~US$10/month, Microsoft
identity validation), timestamped SHA256 — `build-windows.ps1` signs
automatically when `KIRRA_SIGN_CERT`/`KIRRA_SIGN_PASS` are set; in GitHub
Actions store them as secrets (never commit a .pfx). EV/Azure signing builds
SmartScreen reputation fastest.

## Files
`kirrawatch-agent.spec` PyInstaller · `kirrawatch_setup.py` GUI setup ·
`KirraWatchAgent.iss` Inno · `KirraWatchAgent.wxs` WiX MSI ·
`build-windows.ps1` one-command build · `assets/` icon + branded banners ·
`version.txt` exe metadata (KirraSync AU, credit Rasel Mahmud).
