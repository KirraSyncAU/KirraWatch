#!/usr/bin/env python3
"""KirraWatch Windows downloads -- EXE and MSI only (Rasel, 30 Dec 2026).

The download panel offers exactly four files: the Windows agent
Setup EXE + MSI and the Windows server Setup EXE + MSI. No BuildKit,
no kit zip and no other download option is offered.

Honesty rule: no EXE/MSI binary is committed to GitHub and none is
invented here. A file is downloadable only when the real built file
has been placed in the app downloads folder (``agent-downloads/``
beside app.py, or $KIRRAWATCH_AGENT_DOWNLOAD_DIR); the panel then
serves exactly that file and reports the version, size and SHA-256
computed from its real bytes. When a file is not hosted on this
server the panel says so plainly and tells the admin which exact
filename to place in the downloads folder.

Concept, idea and project management -- Rasel Mahmud (founder).
Developers: Ashi and Arizrah. Copyright contact: KirraSyncAU@gmail.com
"""
import hashlib
import os
from pathlib import Path

APP = "KirraWatch"
VERSION = "0.5.3"
AGENT_VERSION = VERSION
ENV_DIR = "KIRRAWATCH_AGENT_DOWNLOAD_DIR"

FILES = [
    {"name": "KirraWatchAgent-Setup-0.5.3.exe", "kind": "exe",
     "component": "agent",
     "label": "Windows agent installer (EXE)",
     "note": "Run as admin on each Windows PC to monitor; paste the "
             "Agent URL + existing token from Integrations."},
    {"name": "KirraWatchAgent-0.5.3.msi", "kind": "msi",
     "component": "agent",
     "label": "Windows agent installer (MSI)",
     "note": "Same agent as the EXE, for managed/silent deployment."},
    {"name": "KirraWatchServer-Setup-0.5.3.exe", "kind": "exe",
     "component": "server",
     "label": "Windows server installer (EXE)",
     "note": "Run as admin on the Windows PC/server that will run "
             "KirraWatch itself (native service, no Docker/WSL)."},
    {"name": "KirraWatchServer-0.5.3.msi", "kind": "msi",
     "component": "server",
     "label": "Windows server installer (MSI)",
     "note": "Same server as the EXE, for managed/silent deployment."},
]

STEPS = [
    "Download the agent or server EXE/MSI above. If a file says it "
    "is not hosted on this server yet, an admin must first place "
    "that exact file in the downloads folder shown below.",
    "Check the SHA-256 shown here matches the file you downloaded "
    "before running it.",
    "Run the installer as admin on the Windows PC. Unsigned build: "
    "SmartScreen -> More info -> Run anyway, only for a build you "
    "received from your own share.",
    "Agent only: paste the Agent URL and the EXISTING agent token "
    "from Integrations (do not generate a new token for another "
    "agent).",
    "Confirm the PC appears under Agents / agent status with a fresh "
    "heartbeat, and the tray icon is present at logon. Server only: "
    "confirm the portal opens and /health shows this version.",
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
    """Download manifest with live availability/size/hash per file.

    EXE/MSI only: every entry is an .exe or .msi installer for the
    Windows agent or the Windows server.
    """
    folder = Path(base) if base else download_dir()
    files = []
    for spec in FILES:
        path = folder / spec["name"]
        available = path.is_file()
        files.append({
            **spec,
            "version": VERSION,
            "available": available,
            "size": path.stat().st_size if available else None,
            "sha256": _sha256(path) if available else None,
            "download_url": ("/api/agent-downloads/" + spec["name"]
                             if available else None),
            "not_hosted_message": (
                None if available else
                "Not hosted on this server yet. Admin: place "
                + spec["name"] + " in " + str(folder)
                + " and reload this page."),
        })
    return {
        "app": APP,
        "version": VERSION,
        "agent_version": VERSION,
        "download_folder": str(folder),
        "files": files,
        "steps": STEPS,
        "admin_instructions": (
            "Admin: to host these downloads, copy the four EXE/MSI "
            "files listed here (exact filenames) into "
            + str(folder)
            + " on this server (or set $" + ENV_DIR
            + " to the folder holding them) and reload. No other "
            "file is served."),
        "note": ("EXE and MSI only. No EXE/MSI binary is committed to "
                 "GitHub. A file is only downloadable here when the "
                 "real built file has been placed in the downloads "
                 "folder; its size and SHA-256 are computed from "
                 "that file."),
    }


def resolve(name, base=None):
    """Return the Path for an allowlisted download, else None.

    Only the four exact EXE/MSI manifest filenames are served -- no
    directory traversal, no zip, no arbitrary file read.
    """
    if name not in {f["name"] for f in FILES}:
        return None
    folder = Path(base) if base else download_dir()
    path = folder / name
    return path if path.is_file() else None
