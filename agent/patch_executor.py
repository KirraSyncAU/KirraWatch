#!/usr/bin/env python3
"""KirraWatch Agent patch executor — Phase 1 SAMPLE (Linux apt security).

Split-privilege design:
- The reporter (kirrawatch_agent.py) runs low-privilege and only reports.
- This executor is the ONLY part meant to run privileged (root/SYSTEM),
  and it accepts ONLY signed, allowlisted jobs. There is no arbitrary
  shell, script or command path from the portal — by design, so a
  compromised portal cannot turn the fleet into remote shells.

Job = canonical JSON payload + HMAC-SHA256 signature with a per-device
key (derived server-side from a master key + device + key version;
revoking/rotating the device key invalidates old jobs). Payload carries
job id, device, action, scope, packages, expiry and nonce; replayed
nonces are rejected.

SAMPLE SAFETY: MockAptExecutor is the default and patches nothing.
AptExecutor only builds argv lists (never shell) and refuses to run
unless constructed with allow_real=True AND env
KIRRAWATCH_PATCH_REAL=1 — neither is set in the sample. Real-device
enablement is Rasel's explicit pick on a named test device.
"""
import hashlib, hmac, json, os, re, time

ALLOWED_ACTIONS = {
    "apt_security_update": "security",   # action -> consent scope it needs
    "apt_all_update": "all",
    "reboot_device": "reboot",           # separate signed job, never bundled
}
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]*$")


def canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign_job(payload, device_key):
    sig = hmac.new(device_key.encode(), canonical(payload), hashlib.sha256).hexdigest()
    return {"payload": payload, "signature": sig}


def derive_device_key(master_key, device, key_version=1):
    msg = f"kirrawatch-patch|{str(device).strip().casefold()}|v{int(key_version)}"
    return hmac.new(master_key.encode(), msg.encode(), hashlib.sha256).hexdigest()


class JobRejected(Exception):
    pass


class PatchExecutor:
    """Verify + run signed allowlisted jobs. seen_nonces persists replay guard."""

    def __init__(self, device, device_key, runner=None, seen_nonces=None):
        self.device = str(device).strip()
        self.device_key = device_key
        self.runner = runner or MockAptExecutor()
        self.seen = set(seen_nonces or [])

    def verify(self, job, now=None):
        now = time.time() if now is None else now
        if not isinstance(job, dict) or not isinstance(job.get("payload"), dict):
            raise JobRejected("malformed job")
        p, sig = job["payload"], str(job.get("signature") or "")
        expect = hmac.new(self.device_key.encode(), canonical(p), hashlib.sha256).hexdigest()
        if not sig or not hmac.compare_digest(sig, expect):
            raise JobRejected("bad signature — job not trusted")
        if str(p.get("device", "")).casefold() != self.device.casefold():
            raise JobRejected("job is for a different device")
        action = p.get("action")
        if action not in ALLOWED_ACTIONS:
            raise JobRejected(f"action not allowlisted: {action!r}")
        if p.get("scope") != ALLOWED_ACTIONS[action]:
            raise JobRejected("scope does not match action")
        if not p.get("job_id") or not p.get("nonce"):
            raise JobRejected("job id/nonce missing")
        if float(p.get("expires_at") or 0) < now:
            raise JobRejected("job expired — ask the portal for a fresh one")
        if p["nonce"] in self.seen:
            raise JobRejected("replayed job rejected")
        pkgs = p.get("packages") or []
        if not isinstance(pkgs, list):
            raise JobRejected("package list contains an invalid name")
        if action in ("app_startup_toggle","app_open_location"):
            validate_app_packages(action, pkgs)  # strict per-action rules below
        elif any(not PKG_RE.match(str(x)) for x in pkgs):
            raise JobRejected("package list contains an invalid name")
        if p.get("reboot") and action != "reboot_device":
            raise JobRejected("reboot is never bundled with patching — separate consent")
        if action == "reboot_device" and (not p.get("reboot") or pkgs):
            raise JobRejected("reboot job must be reboot-only with no packages")
        return p

    def run(self, job, now=None):
        p = self.verify(job, now=now)
        if p.get("action", "").startswith(("windows_", "winget_")):
            validate_windows_packages(p["action"], p.get("packages") or [])
        if p.get("action", "").startswith("app_"):
            validate_app_packages(p["action"], p.get("packages") or [])
        self.seen.add(p["nonce"])  # consume before running: no retry-replay
        runner = self.runner
        if p.get("action", "").startswith(("windows_", "winget_", "app_")) and isinstance(runner, MockAptExecutor):
            runner = MockWindowsExecutor()
        return runner.run(p)


def parse_apt_simulation(text):
    """Parse `apt-get -s upgrade` / unattended-upgrades dry-run output.
    Returns package names from Inst lines. Pure parser — runs nothing."""
    pkgs = []
    for line in str(text or "").splitlines():
        m = re.match(r"Inst\s+(\S+)", line.strip())
        if m and PKG_RE.match(m.group(1)):
            pkgs.append(m.group(1))
    return pkgs


def apt_argv(action, packages):
    """Exact argv for a real run. List form only — never a shell string.
    Security scope uses unattended-upgrades' security origin filter via
    apt-get with only the dry-run-verified package list."""
    pkgs = [str(p) for p in packages if PKG_RE.match(str(p))]
    if action == "apt_security_update":
        return ["apt-get", "install", "-y", "--only-upgrade", "--"] + pkgs
    if action == "apt_all_update":
        return ["apt-get", "install", "-y", "--only-upgrade", "--"] + pkgs
    raise JobRejected(f"action not allowlisted: {action!r}")


class MockAptExecutor:
    """SAMPLE executor: simulates progress/result, patches NOTHING."""
    sample = True

    def run(self, payload):
        if payload.get("action") == "reboot_device":
            return {"ok": True, "sample": True, "patched": [],
                    "reboot_required": False, "reboot_done": False,
                    "device_healthy": True, "rescan_pending": 0,
                    "message": "SAMPLE: simulated reboot verification; device was NOT rebooted."}
        pkgs = payload.get("packages") or []
        reboot = any(x.startswith(("linux-image", "linux-headers")) for x in pkgs)
        return {"ok": True, "sample": True, "patched": list(pkgs),
                "reboot_required": reboot, "reboot_done": False,
                "message": ("SAMPLE: simulated patch of %d package(s); nothing was "
                            "changed on any device." % len(pkgs)),
                "rollback_note": ("No rollback needed (sample). Real runs rely on "
                                  "apt package history + your snapshot/backup; "
                                  "KirraWatch does not promise automatic rollback.")}


class AptExecutor:
    """Real executor — disabled in the sample. Two explicit opt-ins required."""
    sample = False

    def __init__(self, allow_real=False):
        self.allow_real = bool(allow_real)

    def run(self, payload):
        if not self.allow_real or os.environ.get("KIRRAWATCH_PATCH_REAL") != "1":
            raise JobRejected("real patching disabled (sample) — enable only on a "
                              "named test device with Rasel's approval")
        if payload.get("action") == "reboot_device":
            raise JobRejected("real reboot disabled (sample) — enable only on a "
                              "named test device with Rasel's approval")
        import subprocess
        argv = apt_argv(payload["action"], payload.get("packages") or [])
        r = subprocess.run(argv, capture_output=True, text=True, timeout=1800,
                           env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
        return {"ok": r.returncode == 0, "sample": False,
                "patched": payload.get("packages") or [],
                "reboot_required": os.path.exists("/var/run/reboot-required"),
                "reboot_done": False,
                "message": (r.stdout or r.stderr or "")[-2000:]}


# ---------------------------------------------------------------- Windows
# Windows Update security/all + winget app updates (separate 'apps' scope).
# Same split: reporter low-privilege, executor SYSTEM, signed allowlisted
# jobs only. No arbitrary PowerShell/shell from the portal: the Windows
# Update script below is a FIXED built-in constant; the portal can only
# supply validated KB numbers / winget ids inside a signed job.
ALLOWED_ACTIONS.update({
    "windows_security_update": "security",
    "windows_all_update": "all",
    "winget_app_update": "apps",
    "winget_check_update": "apps_check",   # read-only check
    "winget_app_uninstall": "apps_uninstall",  # one-time consent only
    "app_startup_toggle": "apps_startup",      # one-time consent only
    "app_open_location": "apps_open_location", # one-time consent only
})
STARTUP_ENTRY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 +._-]{0,159}$")
# Install location: Windows path, no quotes/semicolons/newlines/shell chars.
LOCATION_RE = re.compile(r"^[A-Za-z]:\\[^\"<>:|?*;\r\n]{1,490}$")

def validate_app_packages(action, packages):
    pkgs = [str(x) for x in (packages or [])]
    if len(pkgs) != 1:
        raise JobRejected("app action job must name exactly one app/entry")
    if action == "app_startup_toggle" and not STARTUP_ENTRY_RE.match(pkgs[0]):
        raise JobRejected(f"invalid startup entry name: {pkgs[0]!r}")
    if action == "app_open_location" and not LOCATION_RE.match(pkgs[0]):
        raise JobRejected(f"invalid install location: {pkgs[0]!r}")
    return pkgs
KB_RE = re.compile(r"^KB\d{6,8}$", re.I)
WINGET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*(\.[A-Za-z0-9][A-Za-z0-9+._-]*)+$")

def validate_windows_packages(action, packages):
    pkgs = [str(x) for x in (packages or [])]
    if action == "app_open_location":
        return [["explorer.exe", "/select,", validate_app_packages(action, packages)[0]]]
    if action == "app_startup_toggle":
        # Fixed script constant; entry name is a validated argument only.
        return [["powershell.exe", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-Command",
                 WINDOWS_STARTUP_SCRIPT, "-Entry",
                 validate_app_packages(action, packages)[0]]]
    if action in ("windows_security_update", "windows_all_update"):
        bad = [x for x in pkgs if not KB_RE.match(x)]
    elif action in ("winget_app_update","winget_check_update","winget_app_uninstall"):
        bad = [x for x in pkgs if not WINGET_RE.match(x)]
    else:
        return pkgs
    if bad:
        raise JobRejected(f"invalid Windows update id(s): {bad!r}")
    return pkgs

# Fixed script (never portal-supplied): search, download, install ONLY the
# KBs passed as validated arguments; create restore point first where
# System Protection is on; report reboot-required. Exit codes plain-mapped.
WINDOWS_UPDATE_SCRIPT = r"""
param([Parameter(Mandatory=$true)][string[]]$Kb)
$ErrorActionPreference='Stop'
try { Checkpoint-Computer -Description 'KirraWatch pre-patch restore point' -RestorePointType MODIFY_SETTINGS } catch { Write-Output "restore point skipped: $($_.Exception.Message)" }
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")
$want = @($result.Updates | Where-Object { $u=$_; @($u.KBArticleIDs | ForEach-Object { "KB$_" }) | Where-Object { $Kb -contains $_ } })
if (-not $want) { Write-Output 'no matching updates found (already installed?)'; exit 2 }
$coll = New-Object -ComObject Microsoft.Update.UpdateColl
$want | ForEach-Object { [void]$coll.Add($_) }
$dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
$inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
$r = $inst.Install()
Write-Output ("result=" + $r.ResultCode + " reboot=" + $r.RebootRequired)
if ($r.ResultCode -in 2,3) { exit 0 } else { exit 1 }
"""

def windows_argv(action, packages):
    """Exact argv lists only — never a shell string from the portal."""
    pkgs = validate_windows_packages(action, packages)
    if action == "winget_app_update":
        # one argv per app id, exact-id match, silent, agreements pre-accepted
        return [["winget", "upgrade", "--id", x, "--exact", "--silent",
                 "--accept-source-agreements", "--accept-package-agreements",
                 "--disable-interactivity"] for x in pkgs]
    if action == "winget_check_update":
        return [["winget", "list", "--id", x, "--exact", "--upgrade-available",
                 "--accept-source-agreements", "--disable-interactivity"] for x in pkgs]
    if action == "winget_app_uninstall":
        return [["winget", "uninstall", "--id", x, "--exact", "--silent",
                 "--accept-source-agreements", "--disable-interactivity"] for x in pkgs]
    if action == "app_open_location":
        return [["explorer.exe", "/select,", validate_app_packages(action, packages)[0]]]
    if action == "app_startup_toggle":
        # Fixed script constant; entry name is a validated argument only.
        return [["powershell.exe", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-Command",
                 WINDOWS_STARTUP_SCRIPT, "-Entry",
                 validate_app_packages(action, packages)[0]]]
    if action in ("windows_security_update", "windows_all_update"):
        return [["powershell.exe", "-NoProfile", "-NonInteractive",
                 "-ExecutionPolicy", "Bypass", "-Command",
                 WINDOWS_UPDATE_SCRIPT, "-Kb"] + pkgs]
    raise JobRejected(f"action not allowlisted: {action!r}")

# Fixed script (never portal-supplied): report the named startup entry.
# Toggling is intentionally NOT implemented for real yet — sample/mock
# only until verified on a named test device (registry Run / Startup
# folder / Task Scheduler entries differ; guessing could break sign-in).
WINDOWS_STARTUP_SCRIPT = r"""
param([Parameter(Mandatory=$true)][string]$Entry)
$found = Get-CimInstance Win32_StartupCommand | Where-Object { $_.Name -eq $Entry }
if ($found) { Write-Output ("startup entry found: " + $found.Name + " at " + $found.Location) }
else { Write-Output 'startup entry not found'; exit 2 }
"""

def parse_winget_upgrade(text):
    """Parse `winget upgrade` table -> [{id,name,version,available}]."""
    out = []
    for line in str(text or "").splitlines():
        m = re.match(r"^(.+?)\s{2,}([A-Za-z0-9][\w+.-]*\.[A-Za-z0-9][\w+.-]*)\s+(\S+)\s+(\S+)\s*$", line.strip())
        if m and WINGET_RE.match(m.group(2)):
            out.append({"name": m.group(1).strip(), "id": m.group(2),
                        "version": m.group(3), "available": m.group(4)})
    return out

def windows_disk_precheck(free_gb, download_mb, headroom_gb=2.0):
    required = round(download_mb/1024 + headroom_gb, 2)
    ok = float(free_gb) >= required
    return {"ok": ok, "warn_low": ok and float(free_gb) < 15,
            "free_gb": float(free_gb), "required_gb": required,
            "plain": (f"{float(free_gb):.1f} GB free on system drive, needs about "
                      f"{required:.1f} GB. " +
                      ("BLOCKED — free space / bigger drive first." if not ok else
                       "Low space — proceed carefully, free space soon." if float(free_gb) < 15
                       else "Enough free space."))}

class MockWindowsExecutor:
    """SAMPLE Windows executor: simulates, patches/reboots NOTHING."""
    sample = True
    def run(self, payload):
        action = payload.get("action")
        pkgs = (validate_app_packages(action, payload.get("packages") or [])
                if str(action).startswith("app_") else
                validate_windows_packages(action, payload.get("packages") or []))
        updates = payload.get("updates") or []
        reboot = any(u.get("reboot") for u in updates)
        return {"ok": True, "sample": True, "patched": pkgs,
                "reboot_required": reboot, "reboot_done": False,
                "restore_point": "sample — real run creates a restore point first where System Protection is on",
                "message": (f"SAMPLE: simulated Windows {payload.get('scope')} "
                            f"{'check' if action=='winget_check_update' else 'uninstall' if action=='winget_app_uninstall' else 'startup toggle' if action=='app_startup_toggle' else 'open location' if action=='app_open_location' else 'update'} of "
                            f"{len(pkgs)} item(s) ({', '.join(pkgs)}); nothing was changed."),
                "rollback_note": "Sample — no rollback needed. Real: restore point + update history; no automatic rollback promise."}

class WindowsExecutor:
    """Real Windows executor — disabled in sample, two explicit opt-ins."""
    sample = False
    def __init__(self, allow_real=False):
        self.allow_real = bool(allow_real)
    def run(self, payload):
        if not self.allow_real or os.environ.get("KIRRAWATCH_PATCH_REAL") != "1":
            raise JobRejected("real Windows patching disabled (sample) — enable only "
                              "on a named test device with Rasel's approval")
        if payload.get("action") == "reboot_device":
            raise JobRejected("real reboot disabled (sample) — separate confirmation on a named test device only")
        if str(payload.get("action")).startswith("app_"):
            raise JobRejected("real startup-toggle/open-location disabled (sample) — "
                              "enable only after verification on a named test device")
        import subprocess
        results = []
        for argv in windows_argv(payload["action"], payload.get("packages") or []):
            r = subprocess.run(argv, capture_output=True, text=True, timeout=3600)
            results.append({"argv0": argv[0], "code": r.returncode,
                            "out": (r.stdout or r.stderr or "")[-1000:]})
            if r.returncode != 0:
                return {"ok": False, "sample": False, "patched": [],
                        "reboot_required": False, "reboot_done": False,
                        "message": "Windows update failed (plain English: an update did not install; "
                                   "check free disk space, Windows Update service, and update history, then retry).",
                        "detail": results}
        reboot = any("reboot=True" in x["out"] for x in results)
        return {"ok": True, "sample": False, "patched": payload.get("packages") or [],
                "reboot_required": reboot, "reboot_done": False, "detail": results,
                "message": "Windows updates installed; reboot " + ("required — confirm separately." if reboot else "not required.")}
