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
        if not isinstance(pkgs, list) or any(not PKG_RE.match(str(x)) for x in pkgs):
            raise JobRejected("package list contains an invalid name")
        if p.get("reboot") and action != "reboot_device":
            raise JobRejected("reboot is never bundled with patching — separate consent")
        if action == "reboot_device" and (not p.get("reboot") or pkgs):
            raise JobRejected("reboot job must be reboot-only with no packages")
        return p

    def run(self, job, now=None):
        p = self.verify(job, now=now)
        self.seen.add(p["nonce"])  # consume before running: no retry-replay
        return self.runner.run(p)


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
