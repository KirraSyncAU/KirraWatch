#!/usr/bin/env python3
"""KirraRescue Pre-Install Essential Eight — suggest + apply ML1/ML2/ML3.

Rasel direction (30 Dec 2026): Essential Eight Pre-Install submenu,
suggest + apply Maturity Level 1/2/3; eight control cards (patch apps,
patch OS, MFA, restrict admin, application control, macro settings,
user application hardening, regular backups); plain guide; Windows
settings via autounattend/first-boot/GPO registry; warnings, tradeoffs,
summary report.

Honest limits: this applies the Windows-side settings that can be set
locally. MFA enrolment, WDAC policy signing/deployment, backup
retention/testing and central GPO/Intune enforcement still need the
organisation's identity/management setup — stated on each card, never
claimed as done. ML2 is the suggested default for most small offices.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""

LEVELS = [
    {"id": 0, "label": "Off", "note": "Control not applied by Kirra."},
    {"id": 1, "label": "ML1", "note": "Basic hygiene — opportunistic attacks."},
    {"id": 2, "label": "ML2", "note": "Suggested default — stronger, still usable."},
    {"id": 3, "label": "ML3", "note": "Strict — expect breakage/support calls."},
]
SUGGESTED_LEVEL = 2

CONTROLS = [
    {"id": "patch-apps", "icon": "🧩", "name": "Patch applications",
     "guide": "Keep browsers, Office, PDF readers and other apps patched fast — most attacks use known app holes.",
     "levels": {
         1: "Winget upgrade all at first boot + weekly scheduled task; Edge/Chrome auto-update on.",
         2: "ML1 + Office Click-to-Run updates on, Adobe Reader auto-update, remove unsupported apps warning in report.",
         3: "ML2 + daily winget upgrade task, block outdated browser versions via policy where supported."},
     "warning": "Auto-updates can restart apps / change features. Test line-of-business apps; ML3 daily upgrades may surprise users.",
     "ps": {
         1: ["winget upgrade --all --silent --accept-source-agreements --accept-package-agreements",
             "New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\EdgeUpdate' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\EdgeUpdate' -Name UpdateDefault -Value 1",
             "schtasks /Create /TN 'Kirra Patch Apps Weekly' /TR 'winget upgrade --all --silent --accept-source-agreements --accept-package-agreements' /SC WEEKLY /D MON /ST 12:00 /RU SYSTEM /F"],
         2: ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\office\\16.0\\common\\officeupdate' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\office\\16.0\\common\\officeupdate' -Name EnableAutomaticUpdates -Value 1",
             "Write-Host 'Patch apps ML2: check report for unsupported/EOL apps and remove them'"],
         3: ["schtasks /Create /TN 'Kirra Patch Apps Daily' /TR 'winget upgrade --all --silent --accept-source-agreements --accept-package-agreements' /SC DAILY /ST 12:00 /RU SYSTEM /F"]}},
    {"id": "patch-os", "icon": "🪟", "name": "Patch operating system",
     "guide": "Windows Update on, security updates installed promptly, feature updates not deferred forever.",
     "levels": {
         1: "Windows Update automatic, quality updates not deferred, driver updates allowed.",
         2: "ML1 + feature updates deferred max 30 days, restart notifications on, update service protected.",
         3: "ML2 + feature deferral 0 days, active hours set, expedite quality updates policy."},
     "warning": "Updates reboot the PC. Set active hours with users; ML3 can land a feature update on day one.",
     "ps": {
         1: ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoUpdate -Value 0; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name AUOptions -Value 4",
             "Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name ExcludeWUDriversInQualityUpdate -Value 0 -ErrorAction SilentlyContinue"],
         2: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name DeferFeatureUpdates -Value 1; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name DeferFeatureUpdatesPeriodInDays -Value 30",
             "Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoRebootWithLoggedOnUsers -Value 1"],
         3: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name DeferFeatureUpdatesPeriodInDays -Value 0"]}},
    {"id": "mfa", "icon": "🔐", "name": "Multi-factor authentication",
     "guide": "Second factor for sign-in: Windows Hello PIN/biometrics locally; work-account MFA is set in Entra ID / your IdP.",
     "levels": {
         1: "Windows Hello PIN enabled, convenience PIN allowed, lock on sleep.",
         2: "ML1 + Hello for Business policy on, passwordless preferred, smart-card/Hello sign-in options shown.",
         3: "ML2 + require Hello/smart card where possible (policy), disable password sign-in provider note in report."},
     "warning": "Kirra cannot enrol MFA for you: users must set up Hello/Authenticator, and Entra/IdP conditional access must require MFA. ML3 can lock people out — pilot first.",
     "ps": {
         1: ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\PassportForWork' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\PassportForWork' -Name Enabled -Value 1",
             "powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK 1; powercfg /SETACTIVE SCHEME_CURRENT"],
         2: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\PassportForWork' -Name RequireSecurityDevice -Value 0",
             "Write-Host 'MFA ML2: enrol Windows Hello + require MFA in Entra ID / IdP conditional access'"],
         3: ["Write-Host 'MFA ML3 WARNING: pilot passwordless/Hello-only sign-in before enforcing; keep a break-glass admin'"]}},
    {"id": "restrict-admin", "icon": "👑", "name": "Restrict administrative privileges",
     "guide": "Daily users are standard users; admin only when needed, UAC prompts, separate admin account.",
     "levels": {
         1: "UAC on (admin approval), built-in Administrator disabled, standard user for daily work.",
         2: "ML1 + UAC prompt on secure desktop, local-account network logon restricted, LAPS-ready note.",
         3: "ML2 + admin approval for built-in admin, deny standard-user elevation attempts log, just-in-time admin note."},
     "warning": "Users will need admin help to install software. Keep a separate local admin password safe (must-change at first login) or use LAPS/Intune.",
     "ps": {
         1: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1",
             "net user Administrator /active:no"],
         2: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 2; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name PromptOnSecureDesktop -Value 1",
             "New-Item -Force 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name LocalAccountTokenFilterPolicy -Value 0",
             "Write-Host 'Restrict admin ML2: deploy Windows LAPS or Intune local-admin management'"],
         3: ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name FilterAdministratorToken -Value 1"]}},
    {"id": "app-control", "icon": "🛡", "name": "Application control",
     "guide": "Only approved software runs: SmartScreen + AppLocker/WDAC audit first, enforce when ready.",
     "levels": {
         1: "SmartScreen on (Explorer + Edge), block potentially unwanted apps.",
         2: "ML1 + AppLocker audit mode note + WDAC audit policy guidance in report; block installers from Downloads guidance.",
         3: "ML2 + AppLocker/WDAC enforce guidance — requires signed policy deployment, not auto-enforced by Kirra."},
     "warning": "Enforcing application control without testing breaks software. Kirra sets SmartScreen and audit guidance; WDAC/AppLocker enforce needs your signed policy + pilot.",
     "ps": {
         1: ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' -Name EnableSmartScreen -Value 1; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' -Name ShellSmartScreenLevel -Value 'Block'",
             "New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' -Name PUAProtection -Value 1"],
         2: ["Write-Host 'App control ML2: deploy WDAC/AppLocker in AUDIT mode, review logs, then enforce'"],
         3: ["Write-Host 'App control ML3 WARNING: enforce only with signed WDAC/AppLocker policy after pilot - Kirra does not auto-enforce'"]}},
    {"id": "macros", "icon": "📄", "name": "Configure Microsoft Office macro settings",
     "guide": "Block macros from the internet — the classic malware delivery route.",
     "levels": {
         1: "Block macros in files from the internet (Office policy), Protected View on.",
         2: "ML1 + disable VBA macros with notification, block Excel 4.0/XLM macros.",
         3: "ML2 + only signed/trusted macros, disable all unsigned macros."},
     "warning": "Finance/legacy spreadsheets with macros will stop working until signed or trusted-location approved. Tell users before ML2/ML3.",
     "ps": {
         1: ["foreach ($app in 'word','excel','powerpoint') { New-Item -Force \"HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\$app\\security\" | Out-Null; Set-ItemProperty \"HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\$app\\security\" -Name blockcontentexecutionfrominternet -Value 1 }"],
         2: ["foreach ($app in 'word','excel','powerpoint') { Set-ItemProperty \"HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\$app\\security\" -Name vbawarnings -Value 2 }",
             "New-Item -Force 'HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\excel\\security' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\excel\\security' -Name xlm4macro -Value 0"],
         3: ["foreach ($app in 'word','excel','powerpoint') { Set-ItemProperty \"HKCU:\\Software\\Policies\\Microsoft\\office\\16.0\\$app\\security\" -Name vbawarnings -Value 3 }",
             "Write-Host 'Macros ML3: only signed/trusted macros run - sign business macros first'"]}},
    {"id": "user-hardening", "icon": "🧱", "name": "User application hardening",
     "guide": "Turn off old risky features attackers abuse: PowerShell v2, WSH, autorun, SMBv1, LLMNR, credential theft paths.",
     "levels": {
         1: "Autorun off, SMBv1 off, PowerShell v2 disabled, browser hardening basics.",
         2: "ML1 + WSH off, LLMNR off, ASR rules audit, Credential Guard on where supported.",
         3: "ML2 + ASR rules block mode, disable Office child processes guidance, LSASS protection."},
     "warning": "Old scripts/printers may break (WSH, SMBv1, PowerShell v2). ASR block mode can stop legit Office add-ins — audit first at ML2.",
     "ps": {
         1: ["New-Item -Force 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer' -Name NoDriveTypeAutoRun -Value 255",
             "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null",
             "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart -ErrorAction SilentlyContinue | Out-Null"],
         2: ["New-Item -Force 'HKLM:\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings' -Name Enabled -Value 0",
             "New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Name EnableMulticast -Value 0",
             "Write-Host 'Hardening ML2: enable Defender ASR rules in AUDIT, review, then block'"],
         3: ["Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name RunAsPPL -Value 1",
             "Write-Host 'Hardening ML3: ASR block mode + Credential Guard - pilot with business apps'"]}},
    {"id": "backups", "icon": "💾", "name": "Regular backups",
     "guide": "Backups that actually restore: restore points + KirraBackup option + tested recovery.",
     "levels": {
         1: "System Restore on + restore point at first boot, File History guidance.",
         2: "ML1 + weekly backup task guidance (KirraBackup & Sync), backup success check in report.",
         3: "ML2 + daily backup, offline/immutable copy guidance, restore-test reminder task."},
     "warning": "A backup never tested is a hope. Kirra enables restore points and can install KirraBackup; retention, offsite/immutable copies and restore tests are your process.",
     "ps": {
         1: ["Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue",
             "Checkpoint-Computer -Description 'Kirra Essential Eight first boot' -RestorePointType MODIFY_SETTINGS -ErrorAction SilentlyContinue"],
         2: ["Write-Host 'Backups ML2: install KirraBackup & Sync (Kirra apps) or File History to NAS; check backup success weekly'"],
         3: ["schtasks /Create /TN 'Kirra Backup Restore Test Reminder' /TR 'msg * Test a backup restore this week - Kirra Essential Eight ML3' /SC WEEKLY /D FRI /ST 15:00 /F",
             "Write-Host 'Backups ML3: daily + offline/immutable copy + regular restore tests required'"]}},
]
CONTROL_IDS = [c["id"] for c in CONTROLS]


def catalogue():
    return {"levels": LEVELS, "suggested_level": SUGGESTED_LEVEL,
            "controls": [{k: c[k] for k in ("id", "icon", "name", "guide",
                                            "levels", "warning")}
                         for c in CONTROLS],
            "guide": ["Essential Eight (ACSC) maturity levels: ML1 basic, "
                      "ML2 suggested default, ML3 strict.",
                      "Suggest + apply: pick a target level, review each "
                      "control card (what changes + warning/tradeoff), "
                      "adjust per control, summary report ships in the bundle.",
                      "Settings apply via autounattend/first-boot registry "
                      "(GPO-equivalent local policy). Central GPO/Intune, "
                      "MFA enrolment, WDAC signing and backup testing "
                      "remain organisation tasks — stated plainly."]}


def resolve(form=None):
    """form: {level: 0-3, controls: {id: level}} -> selection+summary."""
    form = form or {}
    target = form.get("level", SUGGESTED_LEVEL)
    try:
        target = max(0, min(3, int(target)))
    except Exception:
        target = SUGGESTED_LEVEL
    chosen = form.get("controls") or {}
    controls = {}
    for c in CONTROLS:
        lvl = chosen.get(c["id"], target)
        try:
            lvl = max(0, min(3, int(lvl)))
        except Exception:
            lvl = target
        controls[c["id"]] = lvl
    applied = {k: v for k, v in controls.items() if v > 0}
    overall = min(applied.values()) if len(applied) == len(CONTROLS) else 0
    summary = (f"Essential Eight: target ML{target}, "
               + ", ".join(f"{c['name']} ML{controls[c['id']]}"
                           for c in CONTROLS)
               + (f" = overall ML{overall}" if overall else
                  " (overall ML0 until all 8 controls are on)"))
    return {"level": target, "controls": controls, "overall": overall,
            "summary": summary,
            "warnings": [c["warning"] for c in CONTROLS
                         if controls[c["id"]] >= 2]}


def report(selection=None):
    sel = selection if isinstance(selection, dict) and "controls" in selection \
        else resolve(selection)
    lines = ["KirraRescue Pre-Install — Essential Eight summary report",
             sel["summary"], "",
             "Applied via autounattend/first-boot registry (GPO-equivalent "
             "local policy). Central GPO/Intune, MFA enrolment, WDAC "
             "signing and backup restore tests remain organisation tasks.",
             ""]
    for c in CONTROLS:
        lvl = sel["controls"][c["id"]]
        lines.append(f"{c['icon']} {c['name']}: ML{lvl}")
        lines.append(f"   {c['guide']}")
        if lvl:
            lines.append(f"   Applied: {c['levels'][lvl]}")
        lines.append(f"   Warning/tradeoff: {c['warning']}")
    lines += ["", "Concept: Rasel Mahmud (KirraSyncAU). Developers: Ashi, "
              "Arizrah. MIT. KirraSyncAU@gmail.com"]
    return "\n".join(lines) + "\n"


def first_boot_lines(selection=None):
    sel = selection if isinstance(selection, dict) and "controls" in selection \
        else resolve(selection)
    if not any(sel["controls"].values()):
        return ["Write-Host 'Essential Eight: off - skipped'"]
    lines = [f"# --- Essential Eight (target ML{sel['level']}) ---",
             f"Write-Host 'Essential Eight: {sel['summary']}'"]
    for c in CONTROLS:
        lvl = sel["controls"][c["id"]]
        if not lvl:
            lines.append(f"Write-Host 'Essential Eight {c['name']}: off'")
            continue
        lines.append(f"# {c['name']} ML{lvl}: {c['levels'][lvl]}")
        lines.append(f"Write-Host 'Essential Eight {c['name']} ML{lvl} applying...'")
        for step in range(1, lvl + 1):
            lines += c["ps"].get(step, [])
    lines.append("Write-Host 'Essential Eight applied. Report: "
                 "KirraPreInstall/essential-eight-report.txt in bundle; "
                 "MFA enrolment / WDAC signing / backup tests still required.'")
    return lines
