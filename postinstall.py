#!/usr/bin/env python3
"""KirraRescue Post-Install — portable, any PC, no install.

Rasel direction (31 Dec 2026): portable Rescue on any PC for debloat /
pre-install features / Intune enrol, plus a Post-Install mode to
uninstall applications. Same selections as Pre-Install (debloat,
customise, Essential Eight, KirraSecure, KirraWatch) applied to the
Windows already running on this PC, with a restore point first,
progress + log, and config/data beside the portable folder.
Also pushed as a KirraWatch agent action / policy: the server sends
this same policy JSON, the agent runs the generated script and
reports progress/log back. No backdoor; admin elevation is the
user's own UAC prompt.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""
import json, os, re

try:
    import preinstall as _pre
except Exception:
    _pre = None
try:
    import preinstall_essential8 as _e8
except Exception:
    _e8 = None
try:
    import preinstall_kirrasecure as _ks
except Exception:
    _ks = None
try:
    import preinstall_kirraapps as _kapp
except Exception:
    _kapp = None

GUIDE = [
    "Portable: unzip KirraRescue-Portable anywhere (USB/Downloads), "
    "double-click Start-KirraRescue.cmd — no install, config in data\\ beside it.",
    "Post-Install applies to the Windows on THIS PC: debloat, customise, "
    "Essential Eight, KirraSecure/KirraWatch, uninstall apps, Intune.",
    "A restore point is created first (ticked by default). Preview the plan, "
    "then Apply — admin (UAC) is asked once. Progress + log show every step.",
    "Uninstall: tick apps from the detected list (registry + Store/Appx + winget). "
    "System/protected apps are marked and refused.",
    "Intune: capture hardware hash CSV for Autopilot, or enrol this PC now via "
    "Settings > Accounts > Access work or school / Company Portal (guide below).",
    "KirraWatch: the same policy can be pushed from the KirraWatch server as an "
    "agent action — agent runs it and reports progress/log back.",
]

INTUNE_GUIDE = [
    "Already-installed PC, enrol now: Settings > Accounts > Access work or "
    "school > Connect > sign in with work account (Entra join + Intune enrol).",
    "Or install Company Portal (winget Microsoft.CompanyPortal), sign in, "
    "follow enrolment prompts. Check with: dsregcmd /status",
    "Autopilot for next reset/reinstall: capture hardware hash here, download "
    "CSV, import in Intune admin centre > Devices > Windows > Autopilot, "
    "assign profile, sync — OOBE then enrols automatically.",
    "Hash capture needs admin + internet for the Get-WindowsAutopilotInfo script; "
    "offline, the CSV is saved beside the portable folder to import later.",
    "Skip is always fine — Post-Install finishes without Intune.",
]

# Apps never offered for uninstall (Windows core / security).
PROTECTED = ("microsoft.windows", "microsoft.microsoftedge", "windows defender",
             "microsoft.net", "microsoft visual c++", "microsoft.windowsstore",
             "microsoft.storepurchaseapp", "microsoft.desktopappinstaller")

CATEGORIES = [
    ("bloat", "Bloat / trialware", ("candy", "spotify", "tiktok", "disney", "xbox",
     "solitaire", "clipchamp", "teams chat", "copilot", "news", "weather",
     "mcafee", "norton", "trial", "booking", "pinterest", "instagram")),
    ("browser", "Browsers", ("chrome", "firefox", "opera", "brave", "edge")),
    ("office", "Office / PDF", ("office", "word", "excel", "acrobat", "adobe", "libre")),
    ("media", "Media", ("vlc", "itunes", "media player", "photos", "movies")),
    ("games", "Games", ("steam", "epic", "game", "minecraft", "roblox")),
    ("security", "Security", ("antivirus", "security", "vpn", "password")),
    ("dev", "Developer", ("visual studio", "python", "git", "node", "docker")),
    ("other", "Other", ()),
]

def categorise(name):
    n = (name or "").lower()
    for cid, _label, keys in CATEGORIES:
        if any(k in n for k in keys):
            return cid
    return "other"

def is_protected(name, app_id=""):
    blob = ((name or "") + " " + (app_id or "")).lower()
    return any(p in blob for p in PROTECTED)

def parse_winget_list(text):
    """Parse `winget list` table -> [{name,id,version,source}]. Pure."""
    apps, lines = [], (text or "").splitlines()
    start = None
    for i, l in enumerate(lines):
        if l.strip().lower().startswith("name") and "id" in l.lower():
            start = i + 2
            break
    if start is None:
        return apps
    for l in lines[start:]:
        if not l.strip():
            continue
        parts = re.split(r"\s{2,}", l.strip())
        if len(parts) < 2:
            continue
        name, app_id = parts[0], parts[1]
        apps.append({"name": name, "id": app_id,
                     "version": parts[2] if len(parts) > 2 else "",
                     "source": "winget", "category": categorise(name),
                     "protected": is_protected(name, app_id)})
    return apps

def parse_registry_uninstall(rows):
    """Rows from registry uninstall keys (dicts) -> app list. Pure."""
    apps = []
    for r in rows or []:
        name = (r.get("DisplayName") or "").strip()
        if not name or r.get("SystemComponent") in (1, "1", True):
            continue
        apps.append({"name": name, "id": r.get("PSChildName") or name,
                     "version": r.get("DisplayVersion") or "",
                     "publisher": r.get("Publisher") or "",
                     "uninstall": r.get("QuietUninstallString") or r.get("UninstallString") or "",
                     "source": "registry", "category": categorise(name),
                     "protected": is_protected(name, r.get("PSChildName") or "")})
    return apps

def parse_appx(rows):
    apps = []
    for r in rows or []:
        name = (r.get("Name") or "").strip()
        if not name:
            continue
        apps.append({"name": name, "id": name, "version": r.get("Version") or "",
                     "source": "appx", "category": categorise(name),
                     "protected": is_protected(name, name) or bool(r.get("NonRemovable"))})
    return apps

def _norm_name(name):
    """Normalise for dedupe: 'Microsoft.BingWeather' == 'Bing Weather' ==
    'Microsoft Bing Weather'. Pure."""
    n = (name or "").lower()
    n = re.sub(r"^(microsoft|spotifyab|google|mozilla)\.", "", n)
    n = re.sub(r"[^a-z0-9]+", "", n)
    n = re.sub(r"^(microsoft|windows)", "", n)
    if len(n) % 2 == 0 and n[:len(n)//2] == n[len(n)//2:]:
        n = n[:len(n)//2]  # Clipchamp.Clipchamp -> clipchamp
    return n

def merge_apps(*lists):
    """Dedupe same app across registry/Appx/winget into ONE entry
    (Rasel 31 Dec 2026: 417 cards with Clipchamp/Brave/Edge x3).
    Merged entry keeps sources[], best human name, winget id for
    uninstall/patch, appx id, registry uninstall string; protected
    if ANY source is protected."""
    by_key, out = {}, []
    for lst in lists:
        for a in lst or []:
            key = _norm_name(a.get("name")) or (a.get("id") or "").lower()
            if key not in by_key:
                m = dict(a)
                m["sources"] = [a.get("source", "")]
                by_key[key] = m; out.append(m)
                continue
            m = by_key[key]
            src = a.get("source", "")
            if src and src not in m["sources"]:
                m["sources"].append(src)
            m["protected"] = bool(m.get("protected") or a.get("protected"))
            # human name beats dotted appx name
            if "." in m["name"] and "." not in a["name"]:
                m["name"] = a["name"]
            if src == "winget" and a.get("id"):
                m["winget_id"] = a["id"]
            if src == "appx" and a.get("id"):
                m["appx_id"] = a["id"]
            if a.get("uninstall") and not m.get("uninstall"):
                m["uninstall"] = a["uninstall"]
            if a.get("version") and not m.get("version"):
                m["version"] = a["version"]
            if a.get("publisher") and not m.get("publisher"):
                m["publisher"] = a["publisher"]
    for m in out:
        if m.get("source") == "winget" and m.get("id"):
            m.setdefault("winget_id", m["id"])
        if m.get("source") == "appx" and m.get("id"):
            m.setdefault("appx_id", m["id"])
        # primary source for uninstall: winget > appx > registry
        for pref in ("winget", "appx", "registry"):
            if pref in m["sources"]:
                m["source"] = pref; break
        if m.get("winget_id"):
            m["id"] = m["winget_id"]
        elif m.get("appx_id"):
            m["id"] = m["appx_id"]
    return sorted(out, key=lambda a: (a.get("protected", False),
                                      a["category"], a["name"].lower()))

def installed_apps(runner=None):
    """Detect installed apps on this PC. Windows: registry+Appx+winget.
    Elsewhere: honest empty + note (LXC/NAS preview)."""
    if os.name != "nt":
        return {"windows": False, "apps": [],
                "note": "Installed-app detection runs on the Windows PC (portable mode). "
                        "On NAS/LXC this is a preview — plan/script download still works."}
    import subprocess
    def run(cmd, timeout=60):
        if runner:
            return runner(cmd)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
            return r.stdout or ""
        except Exception:
            return ""
    reg = run(["powershell", "-NoProfile", "-Command",
               "$p='HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
               "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
               "'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';"
               "Get-ItemProperty $p -ErrorAction SilentlyContinue | "
               "Select-Object DisplayName,DisplayVersion,Publisher,UninstallString,"
               "QuietUninstallString,SystemComponent,PSChildName | ConvertTo-Json -Compress"])
    appx = run(["powershell", "-NoProfile", "-Command",
                "Get-AppxPackage | Select-Object Name,Version,NonRemovable | ConvertTo-Json -Compress"])
    wing = run(["winget", "list", "--accept-source-agreements"])
    def jload(t):
        try:
            d = json.loads(t or "[]")
            return d if isinstance(d, list) else [d]
        except Exception:
            return []
    apps = merge_apps(parse_registry_uninstall(jload(reg)),
                      parse_appx(jload(appx)), parse_winget_list(wing))
    return {"windows": True, "apps": apps,
            "note": f"{len(apps)} apps detected (registry + Store/Appx + winget)."}

def _ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"

def uninstall_lines(apps):
    lines = []
    for a in apps or []:
        name = a.get("name", "?")
        if a.get("protected") or is_protected(name, a.get("id", "")):
            lines.append(f"Write-Host 'REFUSED protected app: {name}'")
            continue
        lines.append(f"Write-Host 'Uninstalling: {name}'")
        if (a.get("winget_id") or a.get("source") == "winget") and (a.get("winget_id") or a.get("id")):
            lines.append(f"winget uninstall --id {_ps_quote(a.get('winget_id') or a['id'])} --exact --silent "
                         "--accept-source-agreements")
        elif a.get("appx_id") or a.get("source") == "appx":
            lines.append(f"Get-AppxPackage -AllUsers {_ps_quote(a.get('appx_id') or a['id'])} | "
                         "Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue")
            lines.append(f"Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq "
                         f"{_ps_quote(a.get('appx_id') or a['id'])} | Remove-AppxProvisionedPackage -Online "
                         "-ErrorAction SilentlyContinue | Out-Null")
        elif a.get("uninstall"):
            cmd = a["uninstall"]
            if "msiexec" in cmd.lower() and "/x" in cmd.lower():
                cmd = re.sub(r"(?i)/i(?=\{)", "/X", cmd) + " /qn /norestart"
            lines.append(f"Start-Process cmd.exe -ArgumentList '/c', {_ps_quote(cmd)} "
                         "-Wait -NoNewWindow -ErrorAction SilentlyContinue")
        else:
            lines.append(f"winget uninstall --name {_ps_quote(name)} --silent "
                         "--accept-source-agreements")
        lines.append(f"Write-Host 'Done (or already gone): {name}'")
    return lines

# Allowed install list (winget ids) - pick list, tick to install/patch.
ALLOWED_APPS = [
    ("Microsoft.PowerToys", "PowerToys", "Productivity", True),
    ("Notepad++.Notepad++", "Notepad++", "Productivity", True),
    ("Microsoft.PCManager", "Microsoft PC Manager", "Productivity", True),
    ("Google.Chrome", "Google Chrome", "Browsers", False),
    ("Mozilla.Firefox", "Mozilla Firefox", "Browsers", False),
    ("VideoLAN.VLC", "VLC media player", "Media", False),
    ("7zip.7zip", "7-Zip", "Utilities", False),
    ("Adobe.Acrobat.Reader.64-bit", "Adobe Acrobat Reader", "Office / PDF", False),
    ("Microsoft.CompanyPortal", "Company Portal (Intune)", "Business", False),
    ("Microsoft.Teams", "Microsoft Teams", "Business", False),
    ("Zoom.Zoom", "Zoom", "Business", False),
    ("Git.Git", "Git", "Developer", False),
    ("Microsoft.VisualStudioCode", "Visual Studio Code", "Developer", False),
    ("Python.Python.3.12", "Python 3.12", "Developer", False),
]

def allowed_apps():
    return [{"id": i, "name": n, "category": c, "default": d}
            for i, n, c, d in ALLOWED_APPS]

def install_lines(apps):
    lines = []
    for a in apps or []:
        wid = a.get("id", "") if isinstance(a, dict) else str(a)
        name = a.get("name", wid) if isinstance(a, dict) else wid
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$", wid or ""):
            lines.append(f"Write-Host 'REFUSED invalid winget id: {wid}'")
            continue
        lines.append(f"Write-Host 'Installing allowed app: {name} ({wid})'")
        lines.append(f"winget install --id {_ps_quote(wid)} --exact --silent "
                     "--accept-source-agreements --accept-package-agreements")
        lines.append(f"Write-Host 'Done (or already installed): {name}'")
    return lines

def parse_winget_upgrade(text):
    """Parse `winget upgrade` table -> patchable list. Pure.
    Columns: Name  Id  Version  Available  Source"""
    apps, lines = [], (text or "").splitlines()
    start = None
    for i, l in enumerate(lines):
        low = l.strip().lower()
        if low.startswith("name") and "available" in low:
            start = i + 2
            break
    if start is None:
        return apps
    for l in lines[start:]:
        if not l.strip() or "upgrade available" in l.lower() or \
                "no installed package" in l.lower():
            continue
        parts = re.split(r"\s{2,}", l.strip())
        if len(parts) < 4:
            continue
        name, app_id, version, available = parts[0], parts[1], parts[2], parts[3]
        apps.append({"name": name, "id": app_id, "version": version,
                     "available": available,
                     "source": parts[4] if len(parts) > 4 else "winget",
                     "category": categorise(name),
                     "protected": is_protected(name, app_id)})
    return apps

def patchable_apps(runner=None):
    """Apps with updates available on this PC (winget upgrade)."""
    if os.name != "nt":
        return {"windows": False, "apps": [],
                "note": "Patch list runs on the Windows PC (portable mode): "
                        "winget upgrade shows apps with updates to pick from. "
                        "On NAS/LXC this is a preview."}
    import subprocess
    if runner:
        out = runner(["winget", "upgrade", "--accept-source-agreements"])
    else:
        try:
            r = subprocess.run(["winget", "upgrade", "--accept-source-agreements"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
            out = r.stdout or ""
        except Exception:
            out = ""
    apps = parse_winget_upgrade(out)
    return {"windows": True, "apps": apps,
            "note": f"{len(apps)} app update(s) available (winget upgrade)."}

def _valid_winget_id(wid):
    return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$", wid or ""))

def patch_lines(patch, pick=None, schedule=None):
    """Patch picked apps (or all), write patch report, optional schedule."""
    if not patch and not pick and not (schedule and schedule.get("enabled")):
        return []
    lines = ["Write-Host 'Patching applications (winget upgrade)...'",
             "$patchReport = @()"]
    if pick:
        for a in pick:
            wid = a.get("id", "") if isinstance(a, dict) else str(a)
            name = a.get("name", wid) if isinstance(a, dict) else wid
            if not _valid_winget_id(wid):
                lines.append(f"Write-Host 'REFUSED invalid winget id: {wid}'")
                lines.append(f"$patchReport += [pscustomobject]@{{name={_ps_quote(name)};id={_ps_quote(wid)};result='refused'}}")
                continue
            lines.append(f"Write-Host 'Patching: {name} ({wid})'")
            lines.append(f"winget upgrade --id {_ps_quote(wid)} --exact --silent "
                         "--accept-source-agreements --accept-package-agreements")
            lines.append(f"$patchReport += [pscustomobject]@{{name={_ps_quote(name)};id={_ps_quote(wid)};"
                         "result=if ($LASTEXITCODE -eq 0) {'patched'} else {'failed-or-current'}}")
    elif patch:
        lines.append("winget upgrade --all --silent --accept-source-agreements "
                     "--accept-package-agreements --include-unknown")
        lines.append("$patchReport += [pscustomobject]@{name='All apps';id='*';"
                     "result=if ($LASTEXITCODE -eq 0) {'patched'} else {'failed-or-current'}}")
    lines += [
        "$patched = @($patchReport | Where-Object result -eq 'patched').Count",
        "$failed = @($patchReport | Where-Object result -ne 'patched').Count",
        'Write-Host "KIRRA-PATCH-REPORT patched=$patched failed-or-current=$failed total=$($patchReport.Count)"',
        "$patchReport | ConvertTo-Json | Set-Content (Join-Path $logDir 'patch-report.json')",
        "$patchReport | Format-Table -AutoSize | Out-String | Set-Content (Join-Path $logDir 'patch-report.txt')",
        "Write-Host 'Patch report saved: logs\\patch-report.json + patch-report.txt'",
        "Write-Host 'Windows Update: Settings > Windows Update (drivers + OS patches; KirraWatch reports status).'"]
    if schedule and schedule.get("enabled"):
        freq = schedule.get("frequency") if schedule.get("frequency") in ("daily", "weekly") else "weekly"
        day = schedule.get("day") if schedule.get("day") in \
            ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday") else "Sunday"
        tm = schedule.get("time") if re.match(r"^([01]\d|2[0-3]):[0-5]\d$", schedule.get("time") or "") else "03:00"
        trigger = (f"New-ScheduledTaskTrigger -Daily -At {tm}" if freq == "daily"
                   else f"New-ScheduledTaskTrigger -Weekly -DaysOfWeek {day} -At {tm}")
        lines += [
            "Write-Host 'Scheduling automatic app patching...'",
            "$patchScript = Join-Path $PSScriptRoot 'patch-apps.ps1'",
            "@'",
            "# KirraRescue scheduled app patching (generated).",
            "winget upgrade --all --silent --accept-source-agreements --accept-package-agreements --include-unknown",
            "'@ | Set-Content $patchScript",
            "$patchAction = New-ScheduledTaskAction -Execute 'powershell.exe' "
            '-Argument "-NoProfile -ExecutionPolicy Bypass -File `"$patchScript`""',
            f"$patchTrigger = {trigger}",
            "Register-ScheduledTask -TaskName 'KirraRescue-PatchApps' -Action $patchAction "
            "-Trigger $patchTrigger -RunLevel Highest -Force | Out-Null",
            f"Write-Host 'Scheduled: KirraRescue-PatchApps {freq} {day if freq=='weekly' else ''} {tm} (Task Scheduler).'"]
    return lines

def intune_lines(choice="skip", group_tag="KirraDeploy"):
    if choice == "hash":
        return ["Write-Host 'Intune: capturing Autopilot hardware hash...'",
                "Install-Script -Name Get-WindowsAutopilotInfo -Force -Scope CurrentUser "
                "-ErrorAction SilentlyContinue",
                f"Get-WindowsAutopilotInfo -GroupTag {_ps_quote(group_tag)} "
                "-OutputFile \"$PSScriptRoot\\autopilot-hash.csv\" -ErrorAction SilentlyContinue",
                "Write-Host 'Hash CSV saved beside KirraRescue: autopilot-hash.csv - "
                "import in Intune > Autopilot, assign profile, sync.'"]
    if choice == "enrol":
        return ["Write-Host 'Intune enrol: installing Company Portal + opening enrolment...'",
                "winget install --id Microsoft.CompanyPortal --exact --silent "
                "--accept-source-agreements --accept-package-agreements",
                "Start-Process 'ms-settings:workplace'",
                "Write-Host 'Sign in with work account in Settings > Access work or school. "
                "Verify: dsregcmd /status'"]
    return ["Write-Host 'Intune: skipped (enrol later if wanted).'"]

def build_policy(form=None):
    """Normalise Post-Install form / KirraWatch policy push. Pure."""
    form = form or {}
    # Section-only apply (Rasel 31 Dec 2026): Patch tab applies patch
    # only, Remove tab removes only — other ticked sections never leak.
    scope = form.get("scope") if form.get("scope") in ("install", "patch", "remove") else ""
    if scope == "install":
        form = {k: form.get(k) for k in
                ("restore_point", "install", "essential8", "intune", "source")}
    elif scope == "patch":
        form = {k: form.get(k) for k in
                ("restore_point", "patch_apps", "patch_pick",
                 "patch_schedule", "source")}
    elif scope == "remove":
        form = {k: form.get(k) for k in
                ("restore_point", "uninstall", "source")}
    if scope and form.get("restore_point") is None:
        form["restore_point"] = True
    uninstall = [a for a in (form.get("uninstall") or [])
                 if isinstance(a, dict) and a.get("name")]
    refused = [a["name"] for a in uninstall
               if a.get("protected") or is_protected(a["name"], a.get("id", ""))]
    policy = {
        "kind": "kirra-postinstall", "version": 1,
        "restore_point": bool(form.get("restore_point", True)),
        "debloat": _pre.resolve_debloat(form.get("debloat")) if _pre else {"enabled": False},
        "customize": _pre.resolve_customize(form.get("customize")) if _pre else {},
        "essential8": _e8.resolve(form.get("essential8")) if _e8 else {},
        "kirrasecure": _ks.resolve(form.get("kirrasecure")) if _ks else {},
        "kirraapps": _kapp.resolve_selection(form.get("kirraapps")) if _kapp else {},
        "uninstall": uninstall, "refused_protected": refused,
        "install": [a for a in (form.get("install") or [])
                    if isinstance(a, dict) and a.get("id")],
        "patch_apps": bool(form.get("patch_apps")),
        "patch_pick": [a for a in (form.get("patch_pick") or [])
                       if isinstance(a, dict) and a.get("id")],
        "patch_schedule": {
            "enabled": bool((form.get("patch_schedule") or {}).get("enabled")),
            "frequency": (form.get("patch_schedule") or {}).get("frequency")
                         if (form.get("patch_schedule") or {}).get("frequency")
                         in ("daily", "weekly") else "weekly",
            "day": str((form.get("patch_schedule") or {}).get("day") or "Sunday"),
            "time": str((form.get("patch_schedule") or {}).get("time") or "03:00")},
        "intune": {"choice": form.get("intune") if form.get("intune") in
                   ("skip", "hash", "enrol") else "skip",
                   "group_tag": str(form.get("group_tag") or "KirraDeploy")},
        "scope": scope,
        "source": form.get("source") or "portable",  # portable | kirrawatch-policy
    }
    if scope:  # resolvers default-enable; scoped apply must not leak
        policy.update({"debloat": {"enabled": False}, "customize": {},
                       "kirrasecure": {}, "kirraapps": {}})
        if scope != "install":
            policy.update({"essential8": {}, "install": []})
        if scope != "patch":
            policy.update({"patch_apps": False, "patch_pick": [],
                           "patch_schedule": {"enabled": False,
                                              "frequency": "weekly",
                                              "day": "Sunday", "time": "03:00"}})
        if scope != "remove":
            policy["uninstall"] = []
            policy["refused_protected"] = []
    if policy["source"] == "kirrawatch-policy":
        # Rasel 31 Dec 2026: Watch server portal is Install/Patch/Remove
        # only. Debloat/Customise/KirraSecure stay in Rescue/Deploy/
        # agent-local Post-Install, never pushed from Watch server.
        policy.update({"debloat": {"enabled": False}, "customize": {},
                       "kirrasecure": {}})
    steps = []
    if policy["restore_point"]:
        steps.append("Restore point first")
    if policy["debloat"].get("enabled"):
        steps.append(policy["debloat"]["summary"])
    if policy["customize"].get("summary"):
        steps.append(policy["customize"]["summary"])
    if policy["essential8"].get("summary"):
        steps.append(policy["essential8"]["summary"])
    if policy["kirrasecure"].get("summary"):
        steps.append(policy["kirrasecure"]["summary"])
    if policy["kirraapps"].get("summary"):
        steps.append(policy["kirraapps"]["summary"])
    if policy["install"]:
        steps.append(f"Install {len(policy['install'])} allowed app(s): " +
                     ", ".join(a.get("name", a["id"]) for a in policy["install"][:12]))
    if policy["patch_pick"]:
        steps.append(f"Patch {len(policy['patch_pick'])} picked app(s): " +
                     ", ".join(a.get("name", a["id"]) for a in policy["patch_pick"][:12]))
    elif policy["patch_apps"]:
        steps.append("Patch installed apps (winget upgrade --all)")
    if policy["patch_schedule"]["enabled"]:
        ps = policy["patch_schedule"]
        steps.append(f"Schedule patching {ps['frequency']} {ps['day']} {ps['time']} + patch report")
    if policy["uninstall"]:
        steps.append(f"Uninstall {len(policy['uninstall'])} app(s): " +
                     ", ".join(a["name"] for a in policy["uninstall"][:12]))
    if scope in ("", "install"):
        steps.append("Intune: " + policy["intune"]["choice"])
    policy["steps"] = steps
    policy["summary"] = " · ".join(steps)
    return policy

def script(policy=None, log_dir=""):
    """Generated post-install.ps1 with progress markers + transcript."""
    p = policy if (policy and policy.get("kind") == "kirra-postinstall") \
        else build_policy(policy)
    sections = []
    if p["restore_point"]:
        sections.append(("Restore point", [
            "Enable-ComputerRestore -Drive $env:SystemDrive -ErrorAction SilentlyContinue",
            "Checkpoint-Computer -Description 'KirraRescue Post-Install' "
            "-RestorePointType MODIFY_SETTINGS -ErrorAction SilentlyContinue",
            "Write-Host 'Restore point created (or System Protection off - logged).'"]))
    if _pre and p["debloat"].get("enabled"):
        sections.append(("Debloat", _pre.debloat_script_lines(p["debloat"])))
    if _pre and p["customize"]:
        sections.append(("Customise", _pre.customize_script_lines(p["customize"])))
    if _e8 and p["essential8"]:
        sections.append(("Essential Eight", _e8.first_boot_lines(p["essential8"])))
    if _ks and p["kirrasecure"]:
        sections.append(("KirraSecure", _ks.first_boot_lines(p["kirrasecure"])))
    if _kapp and p["kirraapps"]:
        sections.append(("Kirra apps / KirraWatch",
                         _kapp.first_boot_kirra_lines(p["kirraapps"])))
    if p.get("install"):
        sections.append(("Install allowed apps", install_lines(p["install"])))
    if p.get("patch_apps") or p.get("patch_pick") or \
            (p.get("patch_schedule") or {}).get("enabled"):
        sections.append(("Patch apps", patch_lines(
            p.get("patch_apps"), p.get("patch_pick"), p.get("patch_schedule"))))
    if p["uninstall"]:
        sections.append(("Uninstall apps", uninstall_lines(p["uninstall"])))
    if p.get("scope") in ("", "install"):
        sections.append(("Intune", intune_lines(p["intune"]["choice"],
                                                p["intune"]["group_tag"])))
    total = len(sections)
    lines = ["# KirraRescue Post-Install (generated) - portable, any PC.",
             "# Concept: Rasel Mahmud (KirraSyncAU). No install; log beside folder.",
             f"# Source: {p['source']}  Summary: {p['summary']}",
             "$ErrorActionPreference = 'Continue'",
             "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()",
             "$OutputEncoding = [System.Text.UTF8Encoding]::new()",
             "$logDir = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'logs' } else { 'C:\\KirraRescue\\logs' }",
             "New-Item -ItemType Directory -Force -Path $logDir | Out-Null",
             "Start-Transcript -Path (Join-Path $logDir 'post-install.log') -Append | Out-Null",
             "$admin = ([Security.Principal.WindowsPrincipal]"
             "[Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("
             "[Security.Principal.WindowsBuiltInRole]::Administrator)",
             "if (-not $admin) { Write-Host 'ERROR: run as Administrator (UAC) - nothing changed.'; "
             "Stop-Transcript | Out-Null; exit 2 }"]
    for i, (label, body) in enumerate(sections, 1):
        pct = round(100 * (i - 1) / total) if total else 100
        lines.append(f"Write-Host 'KIRRA-PROGRESS {pct} [{i}/{total}] {label}'")
        lines.append(f"Write-Progress -Activity 'KirraRescue Post-Install' "
                     f"-Status '{label}' -PercentComplete {pct}")
        lines += body
    lines += ["Write-Host 'KIRRA-PROGRESS 100 Post-Install done - restart if asked.'",
              "Write-Progress -Activity 'KirraRescue Post-Install' -Completed",
              "Stop-Transcript | Out-Null"]
    return "\r\n".join(lines) + "\r\n"

def catalogue():
    return {"ok": True, "guide": GUIDE, "intune_guide": INTUNE_GUIDE,
            "categories": [{"id": c[0], "label": c[1]} for c in CATEGORIES],
            "allowed_apps": allowed_apps(),
            "scopes": [{"id": "install", "label": "⬇ Install Apps — apply install only"},
                       {"id": "patch", "label": "🩹 Patch Applications — apply patch only"},
                       {"id": "remove", "label": "🗑 Remove Apps — apply remove only"}],
            "windows": os.name == "nt",
            "portable": "Unzip anywhere, Start-KirraRescue.cmd, data\\ beside folder. "
                        "Admin only on Apply (UAC).",
            "kirrawatch": "Push this policy from KirraWatch Agent Actions: server sends "
                          "kind=kirra-postinstall JSON, agent runs post-install.ps1, "
                          "reports KIRRA-PROGRESS + log back."}
