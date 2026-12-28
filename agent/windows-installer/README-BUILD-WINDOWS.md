# Build KirraWatch Agent EXE + MSI on your Windows desktop (0.5.0)

One command. No token or password in any build script — never add one.

![Sample screenshot: desktop build window showing dependency checks, EXE+MSI outputs with sizes and SHA256, next steps](../../docs/screenshots/14-build-windows.png)

## The one command

Unzip the kit (or clone the repo), open the `agent\windows-installer`
folder, then either **double-click `Build-KirraWatchAgent.cmd`** or run in
PowerShell:

```powershell
cd agent\windows-installer
.\Build-KirraWatchAgent.cmd
```

That is all. The wrapper runs `build-windows.ps1` with
`-ExecutionPolicy Bypass` **for that run only** (it does not change your
system policy).

## What it does automatically

1. Checks for, and installs via **winget** if missing:
   Python 3.12, Inno Setup 6, .NET SDK 8, **WiX 5.0.2 pinned**
   (WiX 7 is avoided — it has an Open Source Maintenance Fee EULA).
   PATH is refreshed in the window, keeping the current PATH first
   (CI `setup-python` tools are not lost).
2. Builds `KirraWatchAgent.exe` + `KirraWatchAgentSetup.exe` (PyInstaller).
3. Builds the installers and **verifies both exist**, printing full path,
   size in bytes and SHA256 for each:
   - `Output\KirraWatchAgent-Setup-0.5.0.exe`
   - `Output\KirraWatchAgent-0.5.0.msi`
4. Prints install / upgrade / uninstall test steps. If either installer
   is missing it fails loudly and says which dependency to fix.

First run can take a few minutes (downloads). Later runs are fast.
Run from a **normal (non-admin)** window if you can; Inno Setup may pop
a UAC prompt to install itself.

## Install / upgrade / uninstall test

![Sample screenshot: Windows patch dry-run KB list with disk precheck warning and restore point note](../../docs/screenshots/13-windows-patch.png)

1. **Install/upgrade:** run `KirraWatchAgent-Setup-0.5.0.exe` (or the MSI).
   Upgrading **keeps your existing server + token** — no need to paste
   the token again. Fresh install asks for server + token (portal →
   Integrations → KirraWatch Agent → Show existing agent token).
2. **SmartScreen:** the build is unsigned, so Windows may warn
   "Windows protected your PC". For this trusted build you just made:
   **More info → Run anyway**. Never do that for a file from elsewhere.
3. **Verify:** portal Overview shows `KirraWatch Agent — <hostname>`
   reporting; Task Scheduler has **KirraWatch Agent** (reporter) and
   **KirraWatch Patch Executor** (SYSTEM, signed allowlisted jobs only;
   sample plan mode — patches nothing until a named test device enables it).
4. **Uninstall:** Settings → Apps → KirraWatch Agent → Uninstall.
   It asks whether to delete settings/token: **Yes** = complete removal,
   **No** = keep for clean reinstall/upgrade.
   MSI silent complete removal:
   `msiexec /x KirraWatchAgent-0.5.0.msi /qn KIRRA_DELETE_DATA=1`
   Silent install: `msiexec /i KirraWatchAgent-0.5.0.msi /qn SERVER=http://192.168.11.29:8767 TOKEN=<paste-token>`

## If the build fails

- **Execution policy blocked:** use the `.cmd` wrapper (Bypass for that
  run only), or `powershell -ExecutionPolicy Bypass -File .\build-windows.ps1`.
- **winget not found:** install **App Installer** from the Microsoft Store.
- **WiX wrong version / WIX7015:** the script replaces it with pinned
  5.0.2; manual fix is printed in the build output.
- **Python Store stub:** the script rejects `WindowsApps\python.exe` and
  installs real Python 3.12 via winget.

## GitHub Actions alternative

The same build runs in CI: **Actions → Build KirraWatch Windows Agent →
Run workflow** (manual), or push a `v*` tag. It verifies both installers
and uploads them as the `KirraWatchAgent-windows-0.5.0` artifact with
SHA256 in the run summary.
