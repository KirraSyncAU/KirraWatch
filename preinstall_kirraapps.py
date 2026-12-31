#!/usr/bin/env python3
"""KirraRescue Pre-Install Apps — optional Kirra apps at first boot.

Rasel direction (30 Dec 2026): install KirraWatch agent option — upload
latest MSI (browse/drag-drop) or default pull from GitHub
KirraSyncAU/KirraWatch releases; server URL/token masked; first-boot
install with progress/log. Similarly optional Kirra apps
(Backup/Rescue/Deploy/NVR).

Token rule (same as local admin password): masked in UI, never stored
in profile/log/share/manifest; it only goes into the generated
first-boot script at Generate/Build time — keep that USB/ISO private.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""
import hashlib, json, pathlib, re, shutil, time, urllib.request

MAX_INSTALLER_BYTES = 500 * 1024 * 1024
ACCEPT_EXTS = (".msi", ".exe", ".zip")
KIRRA_APPS = [
    {"id": "kirrawatch", "name": "KirraWatch agent", "repo": "KirraSyncAU/KirraWatch",
     "kind": "agent", "default": True,
     "note": "Monitoring agent. Server URL + token below (masked)."},
    {"id": "kirrasecure", "name": "KirraSecure firewall agent", "repo": "KirraSyncAU/KirraSecure",
     "kind": "agent", "default": True, "note": "Firewall + DNS filtering/ad blocker agent. Optional — ticked by default, untick to skip. Categories/policy in KirraSecure Firewall section."},
    {"id": "kirrabackup", "name": "KirraBackup & Sync", "repo": "KirraSyncAU/KirraBackup",
     "kind": "app", "default": False, "note": "Backup/sync app + Windows agent."},
    {"id": "kirrarescue", "name": "KirraRescue", "repo": "KirraSyncAU/KirraRescue",
     "kind": "app", "default": False, "note": "Storage rescue desktop app/tray."},
    {"id": "kirradeploy", "name": "KirraDeploy", "repo": "KirraSyncAU/KirraDeploy",
     "kind": "app", "default": False, "note": "Deployment app/agent."},
    {"id": "kirranvr", "name": "KirraNVR", "repo": "KirraSyncAU/KirraNVR",
     "kind": "app", "default": False, "note": "NVR desktop agent/app."},
]
APP_IDS = [a["id"] for a in KIRRA_APPS]
GUIDE = [
    "KirraWatch agent and KirraSecure firewall are OPTIONAL — ticked by default in Pre-Install, untick either to skip it. Nothing is forced. Other Kirra apps are unticked by default.",
    "Installer source per app: upload/browse/drag-drop the latest MSI/EXE/ZIP, or leave on default — pull latest from GitHub KirraSyncAU releases (server downloads it now into the bundle; if offline at build time, first boot downloads it instead).",
    "KirraWatch server URL + token: token is masked, never stored in the profile/log/share — it only goes into the generated first-boot script at Generate/Build time, so keep that USB/ISO private and clear the field after.",
    "First boot installs each app silently (MSI /qn, EXE silent switches) with progress + log to C:\\KirraDeploy\\logs\\kirra-apps.log, writes the KirraWatch agent config (ProgramData + registry + MSI properties), and continues on failure — setup never blocks.",
]


def apps_dir(data_dir):
    return pathlib.Path(data_dir) / "preinstall-kirraapps"


def _manifest_path(data_dir):
    return apps_dir(data_dir) / "manifest.json"


def _load_manifest(data_dir):
    try:
        return json.loads(_manifest_path(data_dir).read_text())
    except Exception:
        return {"apps": {}}


def _save_manifest(data_dir, manifest):
    d = apps_dir(data_dir)
    d.mkdir(parents=True, exist_ok=True)
    _manifest_path(data_dir).write_text(json.dumps(manifest, indent=2))


def catalogue():
    return [{"id": a["id"], "name": a["name"], "repo": a["repo"],
             "kind": a["kind"], "default": a["default"], "note": a["note"],
             "releases_url": f"https://github.com/{a['repo']}/releases/latest"}
            for a in KIRRA_APPS]


def validate_installer(name, data):
    ext = pathlib.PurePath(name or "").suffix.lower()
    if ext not in ACCEPT_EXTS:
        raise ValueError(f"{name}: expected a Kirra installer .msi/.exe/.zip.")
    if not data:
        raise ValueError("No installer received — pick or drop the MSI first.")
    if len(data) > MAX_INSTALLER_BYTES:
        raise ValueError(f"{name} is over {MAX_INSTALLER_BYTES // 1048576} MB.")
    if ext in (".msi", ".exe") and data[:2] != b"MZ" and \
            data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError(f"{name} does not look like a Windows installer "
                         "(no MZ/OLE header) — download it again from GitHub releases.")
    if ext == ".zip" and data[:2] != b"PK":
        raise ValueError(f"{name} is not a readable .zip.")
    return ext


def save_installer(data_dir, app_id, name, data, origin="this computer",
                   version=""):
    if app_id not in APP_IDS:
        raise ValueError("Unknown Kirra app: " + str(app_id))
    validate_installer(name, data)
    safe = re.sub(r"[^A-Za-z0-9._+ -]", "_", pathlib.Path(name).name)
    d = apps_dir(data_dir) / app_id
    if d.exists():
        shutil.rmtree(d)
    d.mkdir(parents=True)
    (d / safe).write_bytes(data)
    manifest = _load_manifest(data_dir)
    manifest["apps"][app_id] = {
        "set": True, "source": "github" if origin.startswith("github") else "upload",
        "file_name": safe, "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "origin": origin, "version": version, "updated": int(time.time())}
    _save_manifest(data_dir, manifest)
    return status(data_dir)


def clear_installer(data_dir, app_id):
    if app_id not in APP_IDS:
        raise ValueError("Unknown Kirra app: " + str(app_id))
    d = apps_dir(data_dir) / app_id
    if d.exists():
        shutil.rmtree(d)
    manifest = _load_manifest(data_dir)
    manifest["apps"].pop(app_id, None)
    _save_manifest(data_dir, manifest)
    return status(data_dir)


def status(data_dir):
    manifest = _load_manifest(data_dir)
    apps = {}
    for a in KIRRA_APPS:
        meta = dict(manifest["apps"].get(a["id"]) or {})
        f = apps_dir(data_dir) / a["id"] / meta.get("file_name", "")
        apps[a["id"]] = {**a, "releases_url":
                         f"https://github.com/{a['repo']}/releases/latest",
                         "set": bool(meta.get("file_name") and f.exists()),
                         "source": meta.get("source", "github"),
                         "file_name": meta.get("file_name", ""),
                         "size": meta.get("size", 0),
                         "version": meta.get("version", ""),
                         "origin": meta.get("origin", ""),
                         "updated": meta.get("updated", 0)}
    return {"ok": True, "apps": apps, "guide": GUIDE,
            "accept": list(ACCEPT_EXTS)}


def pick_release_asset(assets):
    """Prefer MSI, then EXE, then ZIP; skip checksums/source archives."""
    def score(asset):
        name = (asset.get("name") or "").lower()
        if any(x in name for x in ("sha256", "checksum", ".txt", "source")):
            return 99
        if name.endswith(".msi"):
            return 0
        if name.endswith(".exe"):
            return 1
        if name.endswith(".zip"):
            return 2
        return 99
    ranked = sorted(assets or [], key=score)
    return ranked[0] if ranked and score(ranked[0]) < 99 else None


def github_latest(app_id, opener=None, progress=None):
    """Fetch latest release installer bytes from GitHub. Returns
    (name, data, version). Plain error when offline/no release asset —
    first-boot script then downloads it after installation instead."""
    app = next((a for a in KIRRA_APPS if a["id"] == app_id), None)
    if not app:
        raise ValueError("Unknown Kirra app: " + str(app_id))
    open_url = opener or (lambda url: urllib.request.urlopen(
        urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "KirraRescue-PreInstall"}), timeout=60))
    api = f"https://api.github.com/repos/{app['repo']}/releases/latest"
    if progress:
        progress(10, f"Checking GitHub {app['repo']} latest release…")
    try:
        with open_url(api) as resp:
            release = json.loads(resp.read().decode())
    except Exception as e:
        raise ValueError(f"Could not reach GitHub releases for {app['name']} "
                         f"({e}). Upload the MSI instead, or first boot will "
                         "download it after installation.")
    asset = pick_release_asset(release.get("assets"))
    if not asset:
        raise ValueError(f"No MSI/EXE/ZIP asset in the latest {app['name']} "
                         f"release ({release.get('tag_name', '?')}) — upload "
                         "the installer instead.")
    url = asset.get("browser_download_url") or ""
    if progress:
        progress(30, f"Downloading {asset['name']} "
                     f"({release.get('tag_name', '')}) from GitHub…")
    try:
        with open_url(url) as resp:
            data = resp.read(MAX_INSTALLER_BYTES + 1)
    except Exception as e:
        raise ValueError(f"GitHub download failed for {asset['name']} ({e}).")
    validate_installer(asset["name"], data)
    if progress:
        progress(90, "Installer downloaded")
    return asset["name"], data, release.get("tag_name", "")


def bundle_files(data_dir, enabled=None):
    """KirraApps/<app>/<installer> + C:\\KirraDeploy\\kirra-apps copy."""
    manifest = _load_manifest(data_dir)
    out = {}
    for app_id, meta in (manifest.get("apps") or {}).items():
        if enabled is not None and app_id not in enabled:
            continue
        f = apps_dir(data_dir) / app_id / meta.get("file_name", "")
        if meta.get("file_name") and f.exists():
            blob = f.read_bytes()
            out[f"KirraApps/{app_id}/{meta['file_name']}"] = blob
            out[f"sources/$OEM$/$1/KirraDeploy/kirra-apps/{app_id}/{meta['file_name']}"] = blob
    return out


def resolve_selection(form=None):
    form = form or {}
    # absent = defaults (KirraWatch + KirraSecure ticked); explicit list
    # (even empty / unticked) is honoured — never re-tick for the user.
    enabled = [a for a in (form["enabled"] if "enabled" in form
                           else ["kirrawatch", "kirrasecure"])
               if a in APP_IDS]
    server_url = str(form.get("server_url") or "").strip()
    summary = ("Kirra apps at first boot: " +
               (", ".join(next(a["name"] for a in KIRRA_APPS if a["id"] == e)
                          for e in enabled) if enabled else "none") +
               (f"; KirraWatch server {server_url}" if server_url else "") +
               "; token masked, build-time only" if "kirrawatch" in enabled
               else "")
    return {"enabled": enabled, "server_url": server_url,
            "token_set": bool(form.get("token_set")), "summary": summary}


def first_boot_kirra_lines(selection=None, token=""):
    """PowerShell: install enabled Kirra apps (bundled installer first,
    else GitHub latest download), KirraWatch config, progress/log.
    Token is transient build-time only (never in profile/log/share)."""
    sel = selection if isinstance(selection, dict) and "enabled" in selection \
        else resolve_selection(selection)
    if not sel["enabled"]:
        return ["Write-Host 'Kirra apps: none ticked - skipped (optional)'"]
    if sel["enabled"] == ["kirrasecure"]:
        return ["Write-Host 'KirraSecure handled in KirraSecure Firewall section - no duplicate install'"]
    lines = [
        "# --- Kirra apps (KirraWatch agent / Backup / Rescue / Deploy / NVR) ---",
        "New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\logs' | Out-Null",
        "Start-Transcript -Path 'C:\\KirraDeploy\\logs\\kirra-apps.log' -Append | Out-Null",
        "$kirraAppsRoot = $null",
        "foreach ($cand in @('C:\\KirraDeploy\\kirra-apps', 'C:\\KirraApps')) { "
        "if (Test-Path $cand) { $kirraAppsRoot = $cand; break } }",
        "if (-not $kirraAppsRoot) { foreach ($drv in Get-PSDrive -PSProvider FileSystem) { "
        "$cand = Join-Path $drv.Root 'KirraApps'; "
        "if (Test-Path $cand) { $kirraAppsRoot = $cand; break } } }",
        "function Install-KirraApp($id, $name, $repo) {",
        "  Write-Host \"Kirra app: $name - looking for bundled installer...\"",
        "  $installer = $null",
        "  if ($kirraAppsRoot) { $installer = Get-ChildItem (Join-Path $kirraAppsRoot $id) "
        "-Include *.msi,*.exe,*.zip -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 }",
        "  if (-not $installer) {",
        "    try { Write-Host \"Downloading latest $name from GitHub $repo releases...\"",
        "      $rel = Invoke-RestMethod \"https://api.github.com/repos/$repo/releases/latest\" "
        "-Headers @{ 'User-Agent' = 'KirraRescue-PreInstall' }",
        "      $asset = $rel.assets | Where-Object { $_.name -match '\\.(msi|exe|zip)$' } | "
        "Sort-Object { if ($_.name -like '*.msi') { 0 } elseif ($_.name -like '*.exe') { 1 } else { 2 } } | Select-Object -First 1",
        "      if ($asset) { $dl = Join-Path $env:TEMP $asset.name; "
        "Invoke-WebRequest $asset.browser_download_url -OutFile $dl; "
        "$installer = Get-Item $dl; Write-Host \"Downloaded $($asset.name) $($rel.tag_name)\" }",
        "    } catch { Write-Host \"GitHub download failed for $name (offline?): $_\" }",
        "  }",
        "  if (-not $installer) { Write-Host \"FAILED (logged, continuing): no installer for $name\"; return }",
        "  if ($installer.Extension -eq '.zip') { $out = Join-Path $env:TEMP (\"kirra-\" + $id); "
        "Expand-Archive $installer.FullName -DestinationPath $out -Force; "
        "$installer = Get-ChildItem $out -Include *.msi,*.exe -Recurse | Select-Object -First 1; "
        "if (-not $installer) { Write-Host \"ZIP for $name has no MSI/EXE inside\"; return } }",
        "  Write-Host \"Installing $name from $($installer.Name) (silent)...\"",
        "  if ($installer.Extension -eq '.msi') {",
        "    $args = \"/i `\"$($installer.FullName)`\" /qn /norestart\"",
        "    if ($id -eq 'kirrawatch' -and $script:KirraWatchServer) { "
        "$args += \" SERVERURL=`\"$script:KirraWatchServer`\"\" }",
        "    if ($id -eq 'kirrawatch' -and $script:KirraWatchToken) { "
        "$args += \" TOKEN=`\"$script:KirraWatchToken`\"\" }",
        "    $p = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru",
        "  } else {",
        "    $p = Start-Process $installer.FullName -ArgumentList '/S','/silent','/quiet','/norestart' -Wait -PassThru -ErrorAction SilentlyContinue",
        "  }",
        "  Write-Host \"$name install exit code: $($p.ExitCode) (0/3010 = success)\"",
        "}",
    ]
    if "kirrawatch" in sel["enabled"]:
        server = sel.get("server_url", "").replace("'", "''")
        tok = str(token or "").replace("'", "''")
        lines += [
            f"$script:KirraWatchServer = '{server}'",
            f"$script:KirraWatchToken = '{tok}'",
            "New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\KirraWatch' | Out-Null",
            "@{ server_url = $script:KirraWatchServer; token = $script:KirraWatchToken; "
            "computer_name = $env:COMPUTERNAME } | ConvertTo-Json | "
            "Set-Content 'C:\\ProgramData\\KirraWatch\\agent-config.json'",
            "New-Item -Force 'HKLM:\\SOFTWARE\\KirraSyncAU\\KirraWatch' | Out-Null",
            "Set-ItemProperty 'HKLM:\\SOFTWARE\\KirraSyncAU\\KirraWatch' -Name ServerUrl -Value $script:KirraWatchServer",
            "if ($script:KirraWatchToken) { Set-ItemProperty 'HKLM:\\SOFTWARE\\KirraSyncAU\\KirraWatch' -Name Token -Value $script:KirraWatchToken }",
            "Write-Host \"KirraWatch agent config written (server $script:KirraWatchServer, token masked)\"",
        ]
    for app_id in sel["enabled"]:
        if app_id == "kirrasecure":
            lines.append("Write-Host 'KirraSecure handled in KirraSecure Firewall section - no duplicate install'")
            continue
        app = next(a for a in KIRRA_APPS if a["id"] == app_id)
        lines.append(f"Install-KirraApp '{app_id}' '{app['name']}' '{app['repo']}'")
    lines += ["Write-Host 'Kirra apps done (log: C:\\KirraDeploy\\logs\\kirra-apps.log)'",
              "Stop-Transcript | Out-Null"]
    return lines
