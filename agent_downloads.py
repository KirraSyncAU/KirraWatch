#!/usr/bin/env python3
"""KirraWatch agent download standard (Rasel, 30 Dec 2026).

One place that says which Windows agent files exist, their version,
where to build/get them, and -- only when a real file has been placed
on this server -- its size and SHA-256.

Honesty rule: no EXE/MSI/BuildKit binary is committed to GitHub and
none is invented here. Until Rasel builds on Windows (BuildKit) or
publishes a release, ``available`` is False, ``sha256`` is None and
the portal shows the BuildKit/source route instead of a fake
download. When a built file is copied into the download folder
(``agent-downloads/`` beside app.py, or $KIRRAWATCH_AGENT_DOWNLOAD_DIR,
e.g. the Final Apps share mounted there), the portal serves exactly
that file and reports the hash computed from its real bytes.

Concept, idea and project management -- Rasel Mahmud (founder).
Developers: Ashi and Arizrah. Copyright contact: KirraSyncAU@gmail.com
"""
import hashlib
import os
from pathlib import Path

APP = "KirraWatch"
AGENT_VERSION = "0.5.3"
REPO = "https://github.com/KirraSyncAU/KirraWatch"
ENV_DIR = "KIRRAWATCH_AGENT_DOWNLOAD_DIR"

FILES = [
    {"name": "KirraWatchAgent-Setup-0.5.3.exe", "kind": "exe",
     "label": "Windows agent installer (EXE)",
     "note": "Run as admin on each Windows PC to monitor; paste the "
             "Agent URL + existing token from Integrations."},
    {"name": "KirraWatchAgent-0.5.3.msi", "kind": "msi",
     "label": "Windows agent installer (MSI)",
     "note": "Same agent as the EXE, for managed/silent deployment."},
    {"name": "KirraWatch-BuildKit-0.5.3.zip", "kind": "buildkit",
     "label": "BuildKit (build the EXE/MSI yourself on Windows)",
     "note": "Unzip whole, double-click Build-All.cmd; winget "
             "auto-installs Python 3.12, Inno Setup 6, .NET SDK 8, "
             "WiX 5.0.2. See README-BUILD-KIT.md in the repo."},
    {"name": "SHA256SUMS.txt", "kind": "checksums",
     "label": "SHA-256 checksums",
     "note": "Produced with the built files; verify before installing."},
]

SOURCE_LINKS = [
    {"label": "BuildKit guide (README-BUILD-KIT.md)",
     "url": REPO + "/blob/main/README-BUILD-KIT.md"},
    {"label": "Build-All.cmd (one double-click build)",
     "url": REPO + "/blob/main/Build-All.cmd"},
    {"label": "Agent source + Windows install guide",
     "url": REPO + "/blob/main/agent/WINDOWS-INSTALL.md"},
    {"label": "Make the BuildKit zip (make-build-kit.sh)",
     "url": REPO + "/blob/main/make-build-kit.sh"},
    {"label": "GitHub releases",
     "url": REPO + "/releases"},
]

STEPS = [
    "Download the agent EXE or MSI above when this server has the "
    "built file, or build it from the BuildKit/source (no binary is "
    "committed to GitHub).",
    "Check the SHA-256 shown here (or in SHA256SUMS.txt) matches the "
    "file you downloaded before running it.",
    "Run the installer as admin on the Windows PC. Unsigned build: "
    "SmartScreen -> More info -> Run anyway, only for a build you "
    "made or received from your own share.",
    "Paste the Agent URL and the EXISTING agent token from "
    "Integrations (do not generate a new token for another agent).",
    "Confirm the PC appears under Agents / agent status with a fresh "
    "heartbeat, and the tray icon is present at logon.",
]


def download_dir():
    env = os.environ.get(ENV_DIR, "").strip()
    if env:
        return Path(env)
    return Path(__file__).resolve().parent / "agent-downloads"


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest(base=None):
    """Download manifest with live availability/size/hash per file."""
    folder = Path(base) if base else download_dir()
    files = []
    for spec in FILES:
        path = folder / spec["name"]
        available = path.is_file()
        files.append({
            **spec,
            "version": AGENT_VERSION,
            "available": available,
            "size": path.stat().st_size if available else None,
            "sha256": _sha256(path) if available else None,
            "download_url": ("/api/agent-downloads/" + spec["name"]
                             if available else None),
        })
    return {
        "app": APP,
        "agent_version": AGENT_VERSION,
        "download_folder": str(folder),
        "files": files,
        "source_links": SOURCE_LINKS,
        "steps": STEPS,
        "note": ("No EXE/MSI binary is committed to GitHub. A file is "
                 "only downloadable here when the real built file has "
                 "been placed in the download folder; its SHA-256 is "
                 "computed from that file. Otherwise use the "
                 "BuildKit/source links."),
    }


def resolve(name, base=None):
    """Return the Path for an allowlisted download, else None.

    Only exact manifest filenames are served -- no directory
    traversal, no arbitrary file read.
    """
    if name not in {f["name"] for f in FILES}:
        return None
    folder = Path(base) if base else download_dir()
    path = folder / name
    return path if path.is_file() else None
