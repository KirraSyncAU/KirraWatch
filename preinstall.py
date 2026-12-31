#!/usr/bin/env python3
"""KirraDeploy/KirraRescue Pre-Install Checklist engine.

Before Windows installs: detect device (brand/model/serial), computer name
BRAND-SERIAL by default, brand support agent, Autopilot hardware hash +
Intune add-or-skip guide, first-boot winget apps/packs, summary, then start.
Clean-room. Concept/founder/project management: Rasel Mahmud.
Developers: Ashi, Arizrah. MIT. KirraSyncAU@gmail.com
Hash CSV is inventory-sensitive: store on USB/NAS/Deploy host only, never
publish it. No tenant credentials are ever stored.
"""
import csv, io, json, os, pathlib, platform, re, subprocess

# --------------------------------------------------------------- brand/agent
BRAND_MAP = [
    (r"hewlett|\bhp\b", "HP"), (r"dell", "DELL"), (r"lenovo", "LENOVO"),
    (r"acer", "ACER"), (r"asus", "ASUS"), (r"micro-star|\bmsi\b", "MSI"),
    (r"microsoft", "SURFACE"), (r"samsung", "SAMSUNG"),
    (r"toshiba|dynabook", "DYNABOOK"), (r"fujitsu", "FUJITSU"),
    (r"gigabyte", "GIGABYTE"), (r"intel", "INTEL"), (r"apple", "APPLE"),
    (r"lg electronics|\blg\b", "LG"), (r"huawei", "HUAWEI"),
]
# winget ids are best-effort catalogue entries: the first-boot script verifies
# with `winget search` and logs/continues plainly if an id is unavailable in
# that region/store. Installers are never bundled/redistributed by Kirra.
BRAND_AGENTS = {
    "HP": {"name": "HP Support Assistant", "winget_id": "HP.HPSupportAssistant",
           "official": "https://support.hp.com/au-en/help/hp-support-assistant"},
    "DELL": {"name": "Dell SupportAssist", "winget_id": "Dell.SupportAssist",
             "official": "https://www.dell.com/support/home/en-au/product-support/product/supportassist"},
    "LENOVO": {"name": "Lenovo Vantage + System Update", "winget_id": "Lenovo.SystemUpdate",
               "official": "https://support.lenovo.com/au/en/solutions/ht003029"},
    "ACER": {"name": "Acer Care Center", "winget_id": "Acer.AcerCareCenter",
             "official": "https://www.acer.com/au-en/support"},
    "ASUS": {"name": "MyASUS", "winget_id": "ASUSTeK.MyASUS",
             "official": "https://www.asus.com/au/support/"},
    "MSI": {"name": "MSI Center", "winget_id": "MSI.MSICenter",
            "official": "https://www.msi.com/support"},
    "SURFACE": {"name": "Surface app", "winget_id": "Microsoft.Surface",
                "official": "https://support.microsoft.com/en-au/surface"},
    "SAMSUNG": {"name": "Samsung Update", "winget_id": "Samsung.SamsungUpdate",
                "official": "https://www.samsung.com/au/support/"},
    "DYNABOOK": {"name": "dynabook support tools", "winget_id": "",
                 "official": "https://support.dynabook.com/"},
    "FUJITSU": {"name": "Fujitsu DeskUpdate", "winget_id": "",
                "official": "https://support.ts.fujitsu.com/"},
    "GIGABYTE": {"name": "GIGABYTE Control Center", "winget_id": "",
                 "official": "https://www.gigabyte.com/Support"},
    "INTEL": {"name": "Intel Driver & Support Assistant", "winget_id": "Intel.IntelDriverAndSupportAssistant",
              "official": "https://www.intel.com/content/www/us/en/support/detect.html"},
}
def brand_short(manufacturer):
    m = str(manufacturer or "").strip()
    for pat, short in BRAND_MAP:
        if re.search(pat, m, re.I):
            return short
    word = re.sub(r"[^A-Za-z0-9]", "", m.split()[0]) if m.split() else ""
    return word.upper()[:8] or "PC"

def brand_agent(brand):
    a = BRAND_AGENTS.get(brand)
    if not a:
        return {"brand": brand, "name": "", "winget_id": "", "official": "",
                "available": False,
                "message": f"No default support agent known for {brand} — install the maker's support app from their official site if wanted. Installation continues either way."}
    return {"brand": brand, **a, "available": bool(a["winget_id"]),
            "message": (f"{a['name']} installs at first boot via winget ({a['winget_id']}); "
                        "if winget cannot find it, the script logs it and continues — "
                        f"official page: {a['official']}")}

# --------------------------------------------------------------- naming
def sanitise_name(raw, maxlen=15):
    s = re.sub(r"[^A-Za-z0-9-]", "-", str(raw or "").upper())
    s = re.sub(r"-+", "-", s).strip("-")
    if len(s) > maxlen:  # keep brand prefix + tail of serial (unique part)
        head, _, tail = s.partition("-")
        keep = maxlen - len(head) - 1
        s = (head + "-" + tail[-keep:]) if keep > 0 else s[:maxlen]
        s = s.strip("-")
    return s or "PC"

def computer_name(device, fmt="brand-serial", prefix="", manual=""):
    brand = brand_short(device.get("manufacturer") or device.get("brand"))
    serial = re.sub(r"[^A-Za-z0-9]", "", str(device.get("serial") or "")).upper()
    model = re.sub(r"[^A-Za-z0-9]", "", str(device.get("model") or "")).upper()
    if fmt == "manual" and manual.strip():
        return sanitise_name(manual)
    if fmt == "brand-model-serial":
        # fit 15 chars keeping brand + model start + serial tail
        budget = 15 - len(brand) - 2
        m = model[:max(0, budget // 2)]
        raw = "-".join(x for x in (brand, m, serial[-(budget - len(m)):]) if x)
    elif fmt == "prefix-serial":
        raw = "-".join(x for x in (sanitise_name(prefix, 8), serial) if x)
    else:  # brand-serial default, e.g. HP-5DXXXXXX
        raw = "-".join(x for x in (brand, serial) if x)
    return sanitise_name(raw)

NAMING_FORMATS = [
    {"id": "brand-serial", "label": "Brand-Serial (default, e.g. HP-5DXXXXXX)"},
    {"id": "brand-model-serial", "label": "Brand-Model-Serial"},
    {"id": "prefix-serial", "label": "Custom prefix-Serial (e.g. office/site code)"},
    {"id": "manual", "label": "Manual name"},
]

# --------------------------------------------------------------- detection
def _clean(v):
    v = str(v or "").strip()
    return "" if v.lower() in ("", "none", "to be filled by o.e.m.", "default string",
                               "not specified", "system serial number", "0") else v

def parse_wmi(data):
    """Windows WMI/CIM JSON fixture -> device dict."""
    if isinstance(data, str):
        data = json.loads(data or "{}")
    cs = data.get("computer_system") or data.get("ComputerSystem") or {}
    bios = data.get("bios") or data.get("BIOS") or {}
    base = data.get("baseboard") or data.get("BaseBoard") or {}
    tpm = data.get("tpm") or data.get("TPM") or {}
    nics = data.get("nics") or data.get("NICs") or []
    macs = [n.get("MACAddress") or n.get("mac") for n in nics if isinstance(n, dict)]
    return {"manufacturer": _clean(cs.get("Manufacturer")),
            "model": _clean(cs.get("Model")),
            "serial": _clean(bios.get("SerialNumber") or base.get("SerialNumber")),
            "sku": _clean(cs.get("SystemSKUNumber")),
            "uuid": _clean(data.get("uuid") or (data.get("csp") or {}).get("UUID")),
            "tpm": bool(tpm.get("IsEnabled_InitialValue") or tpm.get("enabled")),
            "tpm_version": _clean(tpm.get("SpecVersion") or tpm.get("version")),
            "macs": [m for m in macs if m],
            "source": "windows-wmi"}

def parse_dmidecode(text):
    out, section = {}, ""
    for line in str(text or "").splitlines():
        if line and not line[0].isspace():
            section = line.strip().lower()
        elif ":" in line:
            k, v = line.split(":", 1)
            out[(section, k.strip().lower())] = v.strip()
    def g(sec, key):
        return _clean(out.get((sec, key), ""))
    return {"manufacturer": g("system information", "manufacturer"),
            "model": g("system information", "product name"),
            "serial": g("system information", "serial number") or g("base board information", "serial number"),
            "sku": g("system information", "sku number"),
            "uuid": g("system information", "uuid"),
            "tpm": None, "tpm_version": "", "macs": [], "source": "dmidecode"}

def parse_sys_dmi(values):
    """Linux /sys/class/dmi/id values dict -> device."""
    return {"manufacturer": _clean(values.get("sys_vendor")),
            "model": _clean(values.get("product_name")),
            "serial": _clean(values.get("product_serial") or values.get("board_serial")),
            "sku": _clean(values.get("product_sku")),
            "uuid": _clean(values.get("product_uuid")),
            "tpm": values.get("tpm"), "tpm_version": _clean(values.get("tpm_version")),
            "macs": values.get("macs") or [], "source": "sys-dmi"}

def detect_device(runner=None):
    """Best-effort live detection. Never raises; unknown fields stay blank."""
    runner = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout)
    try:
        if os.name == "nt":
            ps = ("$cs=Get-CimInstance Win32_ComputerSystem; $b=Get-CimInstance Win32_BIOS;"
                  "$bb=Get-CimInstance Win32_BaseBoard; $csp=Get-CimInstance Win32_ComputerSystemProduct;"
                  "$tpm=Get-CimInstance -Namespace root\\cimv2\\Security\\MicrosoftTpm -Class Win32_Tpm -ErrorAction SilentlyContinue;"
                  "$nics=Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True';"
                  "[pscustomobject]@{computer_system=$cs;bios=$b;baseboard=$bb;uuid=$csp.UUID;"
                  "tpm=$tpm;nics=@($nics)} | ConvertTo-Json -Depth 4")
            dev = parse_wmi(runner(["powershell", "-NoProfile", "-Command", ps]))
        else:
            base = pathlib.Path("/sys/class/dmi/id")
            if base.exists():
                vals = {}
                for name in ("sys_vendor", "product_name", "product_serial", "board_serial",
                             "product_sku", "product_uuid"):
                    try: vals[name] = (base / name).read_text().strip()
                    except Exception: vals[name] = ""
                vals["tpm"] = pathlib.Path("/sys/class/tpm/tpm0").exists()
                macs = []
                for nic in sorted(pathlib.Path("/sys/class/net").glob("*")):
                    if nic.name == "lo": continue
                    try: macs.append((nic / "address").read_text().strip())
                    except Exception: pass
                vals["macs"] = [m for m in macs if m and m != "00:00:00:00:00:00"]
                dev = parse_sys_dmi(vals)
            else:
                dev = parse_dmidecode(runner(["dmidecode", "-t", "system", "-t", "baseboard"]))
    except Exception as e:
        dev = {"manufacturer": "", "model": "", "serial": "", "sku": "", "uuid": "",
               "tpm": None, "tpm_version": "", "macs": [], "source": "unavailable",
               "error": f"Detection unavailable here ({e}) — type brand/model/serial manually."}
    dev["brand"] = brand_short(dev.get("manufacturer"))
    dev["computer_name"] = computer_name(dev)
    dev["agent"] = brand_agent(dev["brand"])
    return dev

# --------------------------------------------------------------- apps/packs
# Photo Viewer is a legacy Windows feature enable, not a winget package.
APPS = [
    {"id": "Microsoft.PowerToys", "name": "Microsoft PowerToys", "default": True, "pack": "productivity"},
    {"id": "Notepad++.Notepad++", "name": "Notepad++", "default": True, "pack": "productivity"},
    {"id": "Microsoft.PCManager", "name": "Microsoft PC Manager", "default": True, "pack": "productivity",
     "note": "Store/winget availability varies by region — script logs and continues if not found."},
    {"id": "kirra.photo-viewer", "name": "Windows Photo Viewer (legacy)", "default": True,
     "pack": "productivity", "kind": "legacy-feature",
     "note": "Enables the legacy Photo Viewer file associations; not a winget package."},
    {"id": "7zip.7zip", "name": "7-Zip", "pack": "productivity"},
    {"id": "Google.Chrome", "name": "Google Chrome", "pack": "browser"},
    {"id": "Mozilla.Firefox", "name": "Mozilla Firefox", "pack": "browser"},
    {"id": "Microsoft.Edge", "name": "Microsoft Edge", "pack": "browser"},
    {"id": "VideoLAN.VLC", "name": "VLC media player", "pack": "media"},
    {"id": "OBSProject.OBSStudio", "name": "OBS Studio", "pack": "media"},
    {"id": "Spotify.Spotify", "name": "Spotify", "pack": "media"},
    {"id": "Microsoft.VisualStudioCode", "name": "VS Code", "pack": "dev"},
    {"id": "Git.Git", "name": "Git", "pack": "dev"},
    {"id": "Python.Python.3.12", "name": "Python 3.12", "pack": "dev"},
    {"id": "Microsoft.WindowsTerminal", "name": "Windows Terminal", "pack": "it"},
    {"id": "PuTTY.PuTTY", "name": "PuTTY", "pack": "it"},
    {"id": "WinSCP.WinSCP", "name": "WinSCP", "pack": "it"},
    {"id": "WiresharkFoundation.Wireshark", "name": "Wireshark", "pack": "it"},
    {"id": "Microsoft.Teams", "name": "Microsoft Teams", "pack": "business"},
    {"id": "Zoom.Zoom", "name": "Zoom", "pack": "business"},
    {"id": "Adobe.Acrobat.Reader.64-bit", "name": "Adobe Acrobat Reader", "pack": "business"},
    {"id": "Microsoft.OneDrive", "name": "Microsoft OneDrive", "pack": "business"},
    {"id": "GeoGebra.Classic", "name": "GeoGebra Classic", "pack": "school"},
    {"id": "Scratch.Scratch", "name": "Scratch", "pack": "school"},
    {"id": "Audacity.Audacity", "name": "Audacity", "pack": "school"},
]
PACKS = [
    {"id": "productivity", "label": "Office / Productivity"},
    {"id": "browser", "label": "Browsers"},
    {"id": "media", "label": "Media"},
    {"id": "it", "label": "IT Tools"},
    {"id": "dev", "label": "Developer"},
    {"id": "school", "label": "School"},
    {"id": "business", "label": "Business"},
]
def default_apps():
    return [a["id"] for a in APPS if a.get("default")]
def apps_for_packs(pack_ids):
    return [a["id"] for a in APPS if a["pack"] in set(pack_ids or [])]
def resolve_apps(selected=None, packs=None):
    chosen = list(selected) if selected is not None else default_apps()
    for aid in apps_for_packs(packs):
        if aid not in chosen: chosen.append(aid)
    known = {a["id"]: a for a in APPS}
    return [known[a] for a in chosen if a in known]

# --------------------------------------------------------------- debloat
# Prominent Pre-Install step (Rasel 30 Dec 2026: "didn't see debloat
# option"). Tick lists: built-in apps, Windows capabilities, privacy/AI
# toggles, services. Recommended items ticked by default. Applied at
# first boot (script in first-boot.ps1 + standalone debloat.ps1 in the
# bundle/custom ISO); autounattend first-logon runs it. Nothing is
# removed at ISO-build time and install.wim is not serviced unless
# DISM/wimlib is used separately — stated plainly in UI/docs. Every
# removal logs and continues; apps can be reinstalled from the Store.
DEBLOAT_APPS = [
    {"id": "Microsoft.BingNews", "name": "Microsoft Start / Bing News", "recommended": True},
    {"id": "Microsoft.BingWeather", "name": "MSN Weather", "recommended": True},
    {"id": "Microsoft.BingSearch", "name": "Bing Search app", "recommended": True},
    {"id": "Microsoft.GetHelp", "name": "Get Help", "recommended": True},
    {"id": "Microsoft.Getstarted", "name": "Get Started / Tips", "recommended": True},
    {"id": "Microsoft.MicrosoftSolitaireCollection", "name": "Solitaire Collection", "recommended": True},
    {"id": "Microsoft.People", "name": "People", "recommended": True},
    {"id": "Microsoft.Todos", "name": "Microsoft To Do", "recommended": False},
    {"id": "Microsoft.WindowsFeedbackHub", "name": "Feedback Hub", "recommended": True},
    {"id": "Microsoft.XboxApp", "name": "Xbox app", "recommended": True},
    {"id": "Microsoft.XboxGamingOverlay", "name": "Xbox Game Bar overlay", "recommended": False},
    {"id": "Microsoft.ZuneMusic", "name": "Media Player (Zune Music)", "recommended": False},
    {"id": "Microsoft.ZuneVideo", "name": "Movies & TV (Zune Video)", "recommended": True},
    {"id": "Clipchamp.Clipchamp", "name": "Clipchamp", "recommended": True},
    {"id": "MicrosoftTeams", "name": "Teams (consumer chat)", "recommended": True},
    {"id": "Microsoft.549981C3F5F10", "name": "Cortana", "recommended": True},
    {"id": "Microsoft.MicrosoftOfficeHub", "name": "Office Hub / Microsoft 365 app", "recommended": False},
    {"id": "Microsoft.SkypeApp", "name": "Skype", "recommended": True},
    {"id": "Microsoft.WindowsMaps", "name": "Windows Maps", "recommended": True},
    {"id": "Microsoft.YourPhone", "name": "Phone Link", "recommended": False},
    {"id": "MicrosoftCorporationII.QuickAssist", "name": "Quick Assist app", "recommended": False},
    {"id": "Microsoft.OutlookForWindows", "name": "New Outlook (consumer)", "recommended": False},
    {"id": "Microsoft.Copilot", "name": "Copilot app", "recommended": True},
    {"id": "Microsoft.Windows.DevHome", "name": "Dev Home", "recommended": False},
]
DEBLOAT_CAPABILITIES = [
    {"id": "Browser.InternetExplorer", "name": "Internet Explorer mode capability", "recommended": True},
    {"id": "Media.WindowsMediaPlayer", "name": "Windows Media Player (legacy)", "recommended": False},
    {"id": "Print.Fax.Scan", "name": "Windows Fax and Scan", "recommended": True},
    {"id": "MathRecognizer", "name": "Math Recognizer", "recommended": True},
    {"id": "App.Support.QuickAssist", "name": "Quick Assist capability", "recommended": False},
    {"id": "XPS.Viewer", "name": "XPS Viewer", "recommended": True},
    {"id": "Microsoft.Windows.WordPad", "name": "WordPad", "recommended": True},
    {"id": "Language.Handwriting", "name": "Handwriting recognition (all languages)", "recommended": False},
    {"id": "Hello.Face.18967", "name": "Windows Hello Face (keep if camera sign-in used)", "recommended": False},
    {"id": "OpenSSH.Client", "name": "OpenSSH Client (keep for IT use)", "recommended": False},
]
DEBLOAT_PRIVACY = [
    {"id": "copilot-off", "name": "Turn off Windows Copilot", "recommended": True},
    {"id": "recall-off", "name": "Turn off Recall snapshots (AI)", "recommended": True},
    {"id": "advertising-id-off", "name": "Advertising ID off", "recommended": True},
    {"id": "tailored-experiences-off", "name": "Tailored experiences / tips & suggestions off", "recommended": True},
    {"id": "activity-history-off", "name": "Activity history off", "recommended": True},
    {"id": "telemetry-basic", "name": "Diagnostic data to minimum (policy)", "recommended": True},
    {"id": "web-search-off", "name": "Bing web results in Start search off", "recommended": True},
    {"id": "widgets-off", "name": "Widgets / News feed off", "recommended": True},
    {"id": "consumer-features-off", "name": "Consumer features / suggested apps off (policy)", "recommended": True},
    {"id": "location-off", "name": "Location tracking off (device)", "recommended": False},
    {"id": "camera-mic-deny", "name": "Camera + microphone denied for apps by default", "recommended": False},
    {"id": "edge-copilot-off", "name": "Edge Copilot / sidebar off", "recommended": True},
]
DEBLOAT_SERVICES = [
    {"id": "DiagTrack", "name": "Connected User Experiences and Telemetry (DiagTrack)", "recommended": True, "action": "disabled"},
    {"id": "dmwappushservice", "name": "WAP Push Message Routing (telemetry)", "recommended": True, "action": "disabled"},
    {"id": "SysMain", "name": "SysMain / Superfetch (SSD systems)", "recommended": False, "action": "disabled"},
    {"id": "WSearch", "name": "Windows Search indexing (manual)", "recommended": False, "action": "manual"},
    {"id": "Fax", "name": "Fax service", "recommended": True, "action": "disabled"},
    {"id": "MapsBroker", "name": "Downloaded Maps Manager", "recommended": True, "action": "disabled"},
    {"id": "RetailDemo", "name": "Retail Demo service", "recommended": True, "action": "disabled"},
    {"id": "RemoteRegistry", "name": "Remote Registry", "recommended": True, "action": "disabled"},
    {"id": "XboxGipSvc", "name": "Xbox Accessory Management", "recommended": True, "action": "disabled"},
    {"id": "XblAuthManager", "name": "Xbox Live Auth Manager", "recommended": True, "action": "disabled"},
    {"id": "PrintSpooler", "name": "Print Spooler (only if no printing)", "recommended": False, "action": "manual"},
]
DEBLOAT_GROUPS = [("apps", "Built-in apps to remove", DEBLOAT_APPS),
                  ("capabilities", "Windows capabilities to remove", DEBLOAT_CAPABILITIES),
                  ("privacy", "Privacy / AI settings", DEBLOAT_PRIVACY),
                  ("services", "Services to disable / set manual", DEBLOAT_SERVICES)]
def debloat_catalogue():
    return {"groups": [{"id": gid, "label": label, "items": items}
                       for gid, label, items in DEBLOAT_GROUPS],
            "guide": ["Recommended items are ticked. Untick anything you use — "
                      "removed apps can be reinstalled from Microsoft Store.",
                      "Applied at first boot from the checklist (autounattend first-logon "
                      "runs first-boot.ps1, which includes debloat; debloat.ps1 also "
                      "ships in the bundle / custom ISO).",
                      "This does not service install.wim itself — removing components "
                      "inside the image needs DISM (Windows) / wimlib, stated plainly."]}
def default_debloat():
    return {gid: [i["id"] for i in items if i.get("recommended")]
            for gid, _label, items in DEBLOAT_GROUPS}
def resolve_debloat(form=None):
    """Normalise debloat form -> selection + counts + summary. Pure.
    form: None/True = recommended defaults; False/{enabled:False} = off;
    dict with apps/capabilities/privacy/services id lists = exact ticks."""
    if form is False:
        form = {"enabled": False}
    form = form or {}
    enabled = bool(form.get("enabled", True))
    defaults = default_debloat()
    sel = {}
    for gid, _label, items in DEBLOAT_GROUPS:
        known = {i["id"] for i in items}
        chosen = form.get(gid)
        sel[gid] = [x for x in (defaults[gid] if chosen is None else chosen) if x in known]
    counts = {gid: len(sel[gid]) for gid, _l, _i in DEBLOAT_GROUPS}
    total = sum(counts.values()) if enabled else 0
    summary = (f"Debloat ON: {counts['apps']} built-in apps, "
               f"{counts['capabilities']} capabilities, {counts['privacy']} privacy/AI, "
               f"{counts['services']} services = {total} changes at first boot"
               if enabled else "Debloat OFF: Windows installs with built-in apps as-is")
    return {"enabled": enabled, **sel, "counts": counts, "total": total,
            "summary": summary}

_PRIVACY_PS = {
    "copilot-off": ["Set-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot' -Name TurnOffWindowsCopilot -Value 1 -ErrorAction SilentlyContinue",
                    "New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot' -Name TurnOffWindowsCopilot -Value 1"],
    "recall-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -Name DisableAIDataAnalysis -Value 1",
                   "Disable-WindowsOptionalFeature -Online -FeatureName Recall -NoRestart -ErrorAction SilentlyContinue | Out-Null"],
    "advertising-id-off": ["New-Item -Force 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo' -Name Enabled -Value 0"],
    "tailored-experiences-off": ["New-Item -Force 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\CloudContent' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\CloudContent' -Name DisableTailoredExperiencesWithDiagnosticData -Value 1",
                                 "Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' -Name SubscribedContent-338393Enabled -Value 0 -ErrorAction SilentlyContinue"],
    "activity-history-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' -Name PublishUserActivities -Value 0; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' -Name UploadUserActivities -Value 0"],
    "telemetry-basic": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection' -Name AllowTelemetry -Value 1"],
    "web-search-off": ["New-Item -Force 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\Explorer' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\Explorer' -Name DisableSearchBoxSuggestions -Value 1"],
    "widgets-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh' -Name AllowNewsAndInterests -Value 0"],
    "consumer-features-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent' -Name DisableWindowsConsumerFeatures -Value 1"],
    "location-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\LocationAndSensors' -Name SensorPermissionState -Value 0"],
    "camera-mic-deny": ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam' -Name Value -Value Deny -ErrorAction SilentlyContinue",
                        "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone' -Name Value -Value Deny -ErrorAction SilentlyContinue"],
    "edge-copilot-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Name HubsSidebarEnabled -Value 0; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -Name EdgeCopilotEnabled -Value 0 -ErrorAction SilentlyContinue"],
}
def debloat_script_lines(selection):
    """PowerShell lines applying a resolved debloat selection."""
    sel = resolve_debloat(selection) if not (isinstance(selection, dict)
                                             and "counts" in selection) else selection
    if not sel["enabled"] or not sel["total"]:
        return ["Write-Host 'Debloat off / nothing ticked - skipped.'"]
    lines = [f"Write-Host 'Debloat: {sel['summary']}'"]
    for aid in sel["apps"]:
        lines.append(f"Get-AppxPackage -AllUsers '{aid}' | Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue")
        lines.append(f"Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq '{aid}' | "
                     "Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null")
        lines.append(f"Write-Host 'Debloat app removed or not present: {aid}'")
    for cap in sel["capabilities"]:
        lines.append(f"Get-WindowsCapability -Online -Name '{cap}*' -ErrorAction SilentlyContinue | "
                     "Where-Object State -eq Installed | ForEach-Object { "
                     "Remove-WindowsCapability -Online -Name $_.Name -ErrorAction SilentlyContinue | Out-Null; "
                     "Write-Host \"Debloat capability removed: $($_.Name)\" }")
    for pid in sel["privacy"]:
        lines.append(f"# Privacy/AI: {pid}")
        lines += _PRIVACY_PS.get(pid, [])
    svc = {s["id"]: s for s in DEBLOAT_SERVICES}
    for sid in sel["services"]:
        action = svc.get(sid, {}).get("action", "disabled")
        startup = "Manual" if action == "manual" else "Disabled"
        lines.append(f"Set-Service -Name '{sid}' -StartupType {startup} -ErrorAction SilentlyContinue; "
                     f"Write-Host 'Debloat service {sid} -> {startup}'")
    lines.append("Write-Host 'Debloat done. Removed apps can be reinstalled from Microsoft Store.'")
    return lines
def debloat_script(selection=None):
    """Standalone debloat.ps1 (bundle / custom ISO / Windows tab)."""
    sel = resolve_debloat(selection) if not (isinstance(selection, dict)
                                             and "counts" in selection) else selection
    lines = ["# KirraRescue/KirraDeploy debloat - first boot (generated).",
             f"# {sel['summary']}",
             "# Concept: Rasel Mahmud (KirraSyncAU). Log: C:\\KirraDeploy\\logs\\debloat.log",
             "$ErrorActionPreference = 'Continue'",
             "New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\logs' | Out-Null",
             "Start-Transcript -Path 'C:\\KirraDeploy\\logs\\debloat.log' -Append | Out-Null"]
    lines += debloat_script_lines(sel)
    lines.append("Stop-Transcript | Out-Null")
    return "\r\n".join(lines) + "\r\n"


# --------------------------------------------------------------- customize
# Windows customisation submenus (Rasel 30 Dec 2026): Debloat,
# Privacy/AI, Optimize/Performance/Power/Update, Customize
# Theme/Taskbar/Start/Explorer/Wallpaper-Lock-Logon, Region/Locale,
# Accounts/OOBE, Apps/WinGet, Drivers, Branding. Left submenu SOP:
# each section is its own visual card with toggles, recommended ticks
# and a live summary count. Applied at first boot (first-boot.ps1 +
# customize.ps1 in bundle/custom ISO); region/accounts/branding also
# land in autounattend.xml. Debloat/Privacy selections live in
# resolve_debloat(); this catalogue covers the remaining sections.
CUSTOMIZE_SECTIONS = [
    {"id": "optimize", "label": "⚡ Optimize — Performance / Power / Update", "items": [
        {"id": "visual-effects-performance", "name": "Visual effects: performance-leaning", "recommended": False},
        {"id": "startup-delay-off", "name": "Startup app delay off", "recommended": True},
        {"id": "background-apps-off", "name": "Background apps off (battery)", "recommended": False},
        {"id": "game-mode-on", "name": "Game Mode on", "recommended": False},
        {"id": "hibernation-off", "name": "Hibernation off (frees disk space)", "recommended": False},
        {"id": "power-high-performance", "name": "Power plan: High performance", "recommended": False},
        {"id": "power-balanced", "name": "Power plan: Balanced (recommended laptops)", "recommended": True},
        {"id": "usb-suspend-off", "name": "USB selective suspend off (docks/printers)", "recommended": True},
        {"id": "update-defer-feature", "name": "Defer feature updates 30 days (policy)", "recommended": True},
        {"id": "update-drivers-off", "name": "No driver updates via Windows Update", "recommended": False},
        {"id": "update-restart-notify", "name": "Update restart notifications on", "recommended": True},
        {"id": "delivery-optimization-off", "name": "Delivery Optimization peer sharing off", "recommended": True},
    ]},
    {"id": "appearance", "label": "🎨 Customize — Theme / Taskbar / Start / Explorer / Wallpaper-Lock-Logon", "items": [
        {"id": "dark-mode", "name": "Dark theme (apps + system)", "recommended": False},
        {"id": "taskbar-align-left", "name": "Taskbar icons aligned left", "recommended": False},
        {"id": "taskbar-search-icon", "name": "Taskbar search: icon only", "recommended": True},
        {"id": "taskbar-taskview-off", "name": "Taskbar Task View button off", "recommended": True},
        {"id": "taskbar-chat-off", "name": "Taskbar Chat/Teams button off", "recommended": True},
        {"id": "start-recommendations-off", "name": "Start recommendations off", "recommended": True},
        {"id": "start-more-pins", "name": "Start: more pins, fewer recommendations", "recommended": True},
        {"id": "explorer-extensions", "name": "Explorer: show file extensions", "recommended": True},
        {"id": "explorer-hidden", "name": "Explorer: show hidden files", "recommended": False},
        {"id": "explorer-thispc", "name": "Explorer opens to This PC", "recommended": True},
        {"id": "classic-context-menu", "name": "Classic right-click context menu", "recommended": False},
        {"id": "wallpaper-kirra", "name": "Wallpaper image from KirraPreInstall/assets/wallpaper.jpg (browse below)", "recommended": True},
        {"id": "lockscreen-kirra", "name": "Lock/logon image from KirraPreInstall/assets/lockscreen.jpg + registry policy", "recommended": True},
        {"id": "lock-tips-off", "name": "Lock screen tips/ads off", "recommended": True},
        {"id": "screensaver-custom", "name": "Screensaver: custom .scr or lock-image slideshow + timeout (below)", "recommended": True},
        {"id": "usericon-custom", "name": "Login user icon from KirraPreInstall/assets/usericon.png (below)", "recommended": True},
        {"id": "logon-verbose", "name": "Verbose logon status messages", "recommended": True},
        {"id": "numlock-on", "name": "NumLock on at logon", "recommended": True},
    ]},
    {"id": "region", "label": "🌏 Region / Locale", "items": [
        {"id": "metric", "name": "Metric measurement system", "recommended": True},
        {"id": "clock-24h", "name": "24-hour clock", "recommended": False},
        {"id": "week-monday", "name": "Week starts Monday", "recommended": True},
        {"id": "date-dmy", "name": "Date format dd/MM/yyyy", "recommended": True},
    ]},
    {"id": "accounts", "label": "👤 Accounts / OOBE", "items": [
        {"id": "oobe-privacy-hide", "name": "Hide OOBE privacy questions (answer file)", "recommended": True},
        {"id": "local-account", "name": "Create local admin account (name below)", "recommended": False},
        {"id": "uac-on", "name": "UAC on (recommended security)", "recommended": True},
        {"id": "rdp-off", "name": "Remote Desktop off", "recommended": True},
        {"id": "password-never-expires", "name": "Local account password never expires", "recommended": False},
        {"id": "ctrl-alt-del", "name": "Require Ctrl+Alt+Del at logon", "recommended": False},
    ]},
    {"id": "drivers", "label": "🧩 Drivers", "items": [
        {"id": "driver-folder", "name": "Include KirraDrivers folder in ISO/bundle (drag-drop below)", "recommended": True},
        {"id": "pnputil-firstboot", "name": "First boot: pnputil install INF drivers + CAB/EXE/MSI installers", "recommended": True},
        {"id": "windows-update-drivers", "name": "After installation: Windows Update driver search + install", "recommended": True},
        {"id": "brand-agent-drivers", "name": "Brand support agent + winget keep drivers updated", "recommended": True},
        {"id": "missing-driver-report", "name": "Missing/unknown driver report (C:\\KirraDeploy\\logs\\missing-drivers.txt)", "recommended": True},
        {"id": "dism-inject", "name": "Inject drivers into ISO WIM with DISM where available (commands in bundle)", "recommended": True},
        {"id": "export-drivers-backup", "name": "First boot: export installed drivers backup (pnputil)", "recommended": True},
    ]},
    {"id": "branding", "label": "🏷 Branding", "items": [
        {"id": "oem-info", "name": "OEM info in Settings (manufacturer/support below)", "recommended": True},
        {"id": "branding-files", "name": "KirraBranding files in ISO/bundle", "recommended": True},
        {"id": "lock-branding", "name": "Lock screen image from KirraPreInstall/assets/lockscreen.jpg (OEM backgroundDefault.jpg)", "recommended": False},
    ]},
]
LOCALES = ["en-AU", "en-NZ", "en-GB", "en-US", "bn-BD"]
TIMEZONES = ["AUS Eastern Standard Time", "AUS Central Standard Time",
             "W. Australia Standard Time", "New Zealand Standard Time",
             "GMT Standard Time", "Bangladesh Standard Time", "UTC"]
def customize_catalogue():
    return {"sections": CUSTOMIZE_SECTIONS, "locales": LOCALES,
            "timezones": TIMEZONES,
            "guide": ["Each submenu section is a card: tick what you want, "
                      "recommended items are pre-ticked, summary count updates live.",
                      "Applied at first boot; Region/Accounts/Branding also go "
                      "into autounattend.xml. Nothing here services install.wim."]}
def default_customize():
    return {s["id"]: [i["id"] for i in s["items"] if i.get("recommended")]
            for s in CUSTOMIZE_SECTIONS}
def resolve_customize(form=None):
    form = form or {}
    defaults = default_customize()
    sel, counts = {}, {}
    for s in CUSTOMIZE_SECTIONS:
        known = {i["id"] for i in s["items"]}
        chosen = form.get(s["id"])
        sel[s["id"]] = [x for x in (defaults[s["id"]] if chosen is None else chosen)
                        if x in known]
        counts[s["id"]] = len(sel[s["id"]])
    region = {"locale": form.get("locale") or "en-AU",
              "timezone": form.get("timezone") or "AUS Eastern Standard Time",
              "keyboard": form.get("keyboard") or form.get("locale") or "en-AU"}
    accounts = {"local_account": str(form.get("local_account") or "").strip(),
                "must_change_first_login": bool(form.get("must_change_first_login", True)),
                "password_guide": "Local admin: set username + temporary password HERE, before Windows installs. Sign in with it at first login; 'must change at first login' is ON by default so Windows asks for a new password then. Password is never stored in the profile, log or share — it only goes into autounattend.xml at Generate/Build time, so keep that USB/ISO private and clear the field after."}
    branding = {"manufacturer": str(form.get("oem_manufacturer") or "KirraSyncAU").strip(),
                "model": str(form.get("oem_model") or "").strip(),
                "support_url": str(form.get("oem_support_url") or
                                   "https://github.com/KirraSyncAU").strip(),
                "support_email": str(form.get("oem_support_email") or "KirraSyncAU@gmail.com").strip(),
                "support_phone": str(form.get("oem_support_phone") or "").strip()}
    _scr = form.get("screensaver") or {}
    screensaver = {"mode": _scr.get("mode") if _scr.get("mode") in
                   ("custom-scr", "lock-slideshow", "off") else "off",
                   "timeout_min": max(1, min(120, int(_scr.get("timeout_min") or 10)))}
    total = sum(counts.values())
    labels = {s["id"]: s["label"].split("—")[0].strip() for s in CUSTOMIZE_SECTIONS}
    summary = "Customise: " + ", ".join(f"{labels[k]} {v}" for k, v in counts.items()) \
        + f" = {total} settings; region {region['locale']} / {region['timezone']}"
    return {**sel, "counts": counts, "total": total, "region": region,
            "accounts": accounts, "branding": branding,
            "screensaver": screensaver, "summary": summary}

_CUSTOMIZE_PS = {
    "visual-effects-performance": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VisualEffects' -Name VisualFXSetting -Value 2 -ErrorAction SilentlyContinue"],
    "startup-delay-off": ["New-Item -Force 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Serialize' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Serialize' -Name StartupDelayInMSec -Value 0"],
    "background-apps-off": ["New-Item -Force 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications' -Name GlobalUserDisabled -Value 1"],
    "game-mode-on": ["New-Item -Force 'HKCU:\\Software\\Microsoft\\GameBar' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\GameBar' -Name AutoGameModeEnabled -Value 1"],
    "hibernation-off": ["powercfg /hibernate off"],
    "power-high-performance": ["powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"],
    "power-balanced": ["powercfg /setactive 381b4222-f694-41f0-9685-ff5bb260df2e"],
    "usb-suspend-off": ["powercfg /SETACVALUEINDEX SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0; powercfg /SETACTIVE SCHEME_CURRENT"],
    "update-defer-feature": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name DeferFeatureUpdates -Value 1; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name DeferFeatureUpdatesPeriodInDays -Value 30"],
    "update-drivers-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate' -Name ExcludeWUDriversInQualityUpdate -Value 1"],
    "update-restart-notify": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU' -Name NoAutoRebootWithLoggedOnUsers -Value 1"],
    "delivery-optimization-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -Value 0"],
    "dark-mode": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' -Name AppsUseLightTheme -Value 0; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize' -Name SystemUsesLightTheme -Value 0"],
    "taskbar-align-left": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name TaskbarAl -Value 0"],
    "taskbar-search-icon": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Search' -Name SearchboxTaskbarMode -Value 1 -ErrorAction SilentlyContinue"],
    "taskbar-taskview-off": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name ShowTaskViewButton -Value 0"],
    "taskbar-chat-off": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name TaskbarMn -Value 0"],
    "start-recommendations-off": ["New-Item -Force 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Explorer' -Name HideRecommendedSection -Value 1"],
    "start-more-pins": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name Start_Layout -Value 1 -ErrorAction SilentlyContinue"],
    "explorer-extensions": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name HideFileExt -Value 0"],
    "explorer-hidden": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name Hidden -Value 1"],
    "explorer-thispc": ["Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced' -Name LaunchTo -Value 1"],
    "classic-context-menu": ["New-Item -Force 'HKCU:\\Software\\Classes\\CLSID\\{86ca1aa0-34aa-4e8b-a509-50c905ba2a2d}\\InprocServer32' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Classes\\CLSID\\{86ca1aa0-34aa-4e8b-a509-50c905ba2a2d}\\InprocServer32' -Name '(default)' -Value ''"],
    "wallpaper-kirra": ["Write-Host 'Wallpaper image: KirraPreInstall/assets/wallpaper.jpg (applied below)'"],
    "lock-tips-off": ["New-Item -Force 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' | Out-Null; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' -Name RotatingLockScreenOverlayEnabled -Value 0; Set-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager' -Name SubscribedContent-338387Enabled -Value 0"],
    "logon-verbose": ["New-Item -Force 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Out-Null; Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name VerboseStatus -Value 1"],
    "numlock-on": ["Set-ItemProperty 'HKCU:\\Control Panel\\Keyboard' -Name InitialKeyboardIndicators -Value 2"],
    "metric": ["Set-ItemProperty 'HKCU:\\Control Panel\\International' -Name iMeasure -Value 0"],
    "clock-24h": ["Set-ItemProperty 'HKCU:\\Control Panel\\International' -Name sShortTime -Value 'HH:mm'; Set-ItemProperty 'HKCU:\\Control Panel\\International' -Name sTimeFormat -Value 'HH:mm:ss'"],
    "week-monday": ["Set-ItemProperty 'HKCU:\\Control Panel\\International' -Name iFirstDayOfWeek -Value 0"],
    "date-dmy": ["Set-ItemProperty 'HKCU:\\Control Panel\\International' -Name sShortDate -Value 'dd/MM/yyyy'"],
    "oobe-privacy-hide": ["Write-Host 'OOBE privacy pages hidden by autounattend.xml (HideEULAPage/ProtectYourPC)'"],
    "local-account": ["Write-Host 'Local admin account created by autounattend.xml if a name was entered'"],
    "uac-on": ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1"],
    "rdp-off": ["Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1"],
    "password-never-expires": ["Write-Host 'Set per-account: Set-LocalUser -Name <account> -PasswordNeverExpires $true (run for the created local account)'"],
    "ctrl-alt-del": ["Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name DisableCAD -Value 0"],
    "driver-folder": ["Write-Host 'Drivers: KirraDrivers folder ships in bundle/ISO (applied below)'"],
    "pnputil-firstboot": ["Write-Host 'Drivers: pnputil + installers at first boot (below)'"],
    "windows-update-drivers": ["Write-Host 'Drivers: Windows Update driver search after installation (below)'"],
    "missing-driver-report": ["Write-Host 'Drivers: missing-driver report to C:\\KirraDeploy\\logs\\missing-drivers.txt (below)'"],
    "dism-inject": ["Write-Host 'Drivers: DISM injection commands in KirraDrivers/inject-drivers-dism.cmd; folder+pnputil when DISM/wimlib unavailable'"],
    "screensaver-custom": ["Write-Host 'Screensaver: custom .scr / lock-image slideshow (applied below)'"],
    "usericon-custom": ["Write-Host 'Login user icon: account pictures (applied below)'"],
    "export-drivers-backup": ["New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\drivers-backup' | Out-Null; pnputil /export-driver * 'C:\\KirraDeploy\\drivers-backup' | Out-Null; Write-Host 'Installed drivers exported to C:\\KirraDeploy\\drivers-backup'"],
    "brand-agent-drivers": ["Write-Host 'Brand support agent (checklist step) handles maker driver updates'"],
    "oem-info": ["Write-Host 'OEM info written by autounattend.xml specialize pass'"],
    "branding-files": ["Write-Host 'KirraBranding files ship in bundle/ISO'"],
    "lock-branding": ["Write-Host 'Lock image: KirraPreInstall/assets/lockscreen.jpg (applied below)'"],
}
def customize_script_lines(selection):
    sel = selection if isinstance(selection, dict) and "counts" in selection \
        else resolve_customize(selection)
    lines = [f"Write-Host 'Customise: {sel['summary']}'"]
    for s in CUSTOMIZE_SECTIONS:
        for item_id in sel[s["id"]]:
            lines.append(f"# {s['label']}: {item_id}")
            lines += _CUSTOMIZE_PS.get(item_id, [f"Write-Host 'Customise {item_id}'"])
    ticked = set()
    for sec in CUSTOMIZE_SECTIONS:
        ticked.update(sel[sec["id"]])
    if ticked & {"wallpaper-kirra", "lockscreen-kirra", "lock-branding"}:
        try:
            import preinstall_images as _pimg
            lines += _pimg.first_boot_image_lines()
        except Exception:
            lines.append("Write-Host 'preinstall_images module missing - wallpaper/lock images not applied'")
    if ticked & {"screensaver-custom", "usericon-custom"}:
        try:
            import preinstall_images as _pimg
            lines += _pimg.first_boot_extra_lines(sel.get("screensaver"))
        except Exception:
            lines.append("Write-Host 'preinstall_images module missing - screensaver/user icon not applied'")
    if ticked & {"driver-folder", "pnputil-firstboot",
                 "windows-update-drivers", "missing-driver-report"}:
        try:
            import preinstall_drivers as _pdrv
            lines += _pdrv.first_boot_driver_lines()
        except Exception:
            lines.append("Write-Host 'preinstall_drivers module missing - driver automation not applied'")
    lines.append("Write-Host 'Customise done (some settings apply after sign-out/restart).'")
    return lines
def customize_script(selection=None):
    sel = selection if isinstance(selection, dict) and "counts" in selection \
        else resolve_customize(selection)
    lines = ["# KirraRescue/KirraDeploy Windows customisation - first boot (generated).",
             f"# {sel['summary']}",
             "# Concept: Rasel Mahmud (KirraSyncAU). Log: C:\\KirraDeploy\\logs\\customize.log",
             "$ErrorActionPreference = 'Continue'",
             "New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\logs' | Out-Null",
             "Start-Transcript -Path 'C:\\KirraDeploy\\logs\\customize.log' -Append | Out-Null"]
    lines += customize_script_lines(sel)
    lines.append("Stop-Transcript | Out-Null")
    return "\r\n".join(lines) + "\r\n"

# --------------------------------------------------------------- Intune/hash
HASH_HEADER = ["Device Serial Number", "Windows Product ID", "Hardware Hash", "Group Tag"]
def hash_csv(serial, product_id="", hardware_hash="", group_tag=""):
    """Autopilot import CSV (capture-only). Hash is sensitive inventory data."""
    if not str(serial or "").strip():
        raise ValueError("serial number required for Autopilot CSV")
    buf = io.StringIO(); w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(HASH_HEADER)
    w.writerow([serial, product_id or "", hardware_hash or "", group_tag or ""])
    return buf.getvalue()

def hash_capture_scripts():
    return {
        "oobe_powershell": (
            "# Run in OOBE (Shift+F10) or on installed Windows, admin PowerShell.\n"
            "# Saves Autopilot hash CSV to USB — treat the file as sensitive inventory.\n"
            "Set-ExecutionPolicy -Scope Process Bypass -Force\n"
            "Install-Script -Name Get-WindowsAutopilotInfo -Force\n"
            "Get-WindowsAutopilotInfo.ps1 -OutputFile D:\\AutopilotHWID.csv -GroupTag \"KirraDeploy\"\n"
            "# D: = your USB drive letter. Then import the CSV in Intune (guide step 3)."),
        "winpe_oa3": (
            "WinPE route (before Windows exists): OA3Tool.exe from the Windows ADK\n"
            "(Deployment Tools) captures the hardware hash in WinPE:\n"
            "  oa3tool.exe /Report /ConfigFile=OA3.cfg /NoKeyCheck\n"
            "Then convert the OA3 XML hardware hash to the Autopilot CSV columns\n"
            "(Device Serial Number, Windows Product ID, Hardware Hash, Group Tag).\n"
            "ADK is a Microsoft download you install — Kirra never bundles it."),
        "notes": ["Autopilot v1 (hash import) is the classic route; Autopilot device "
                  "preparation (v2) needs no hash but needs Entra/Intune setup first.",
                  "Direct Microsoft Graph upload is optional and only with your own "
                  "tenant admin sign-in at that moment — Kirra stores no credentials.",
                  "Skip is always allowed: installation continues and finishes normally; "
                  "the device can be enrolled later."],
    }

INTUNE_GUIDE = [
    "1. Capture the hash CSV (OOBE PowerShell script or WinPE OA3Tool) and save it to USB/NAS/Deploy host.",
    "2. On another PC open Intune admin center (intune.microsoft.com) with your tenant admin account.",
    "3. Devices → Windows → Windows enrollment → Devices (Windows Autopilot) → Import → choose the CSV.",
    "4. Wait for import, click Sync, then assign the Autopilot deployment profile (and Group Tag if used).",
    "5. Only then start/continue Windows setup on the device and connect it to the internet at OOBE — it enrols automatically.",
    "6. Or choose Skip: installation continues and finishes; enrol later from Settings → Accounts → Access work or school.",
]

NAMING_GUIDE = [
    "Default name is BRAND-SERIAL from the device itself, e.g. HP-5DXXXXXX — unique, support-friendly, no typing.",
    "Names are NetBIOS-safe: uppercase letters/numbers/hyphens, max 15 characters; long serials keep the unique tail.",
    "The name is written into autounattend.xml (specialize pass) and verified/renamed by the first-boot script, which logs the result.",
    "Check the live preview before starting — renaming after Intune enrolment is extra work.",
]

# --------------------------------------------------------------- checklist
STEPS = ["device", "name", "agent", "debloat", "privacy", "optimize", "appearance", "region", "accounts", "intune", "apps", "drivers", "branding", "windows-iso", "summary", "start"]
def _resolve_images(form=None):
    """Wallpaper/lock slot metadata from the form (no image bytes/paths
    beyond bundle names). Actual files live server-side in
    preinstall-assets and ship via boot_bundle(image_assets=...)."""
    form = form or {}
    out = {"same_image": bool(form.get("same_image"))}
    for slot in ("wallpaper", "lockscreen"):
        meta = form.get(slot) or {}
        src = meta.get("source") or {}
        out[slot] = {"set": bool(meta.get("set")),
                     "source_name": str(src.get("name") or meta.get("source_name") or ""),
                     "origin": str(meta.get("origin") or ""),
                     "bundle_path": f"KirraPreInstall/assets/{slot}.jpg"}
    if out["same_image"] and (out["wallpaper"]["set"] or out["lockscreen"]["set"]):
        out["wallpaper"]["set"] = out["lockscreen"]["set"] = True
    _scr = form.get("screensaver") or {}
    out["screensaver"] = {"mode": _scr.get("mode") or "off",
                          "timeout_min": int(_scr.get("timeout_min") or 10),
                          "set": bool(_scr.get("set"))}
    out["usericon"] = {"set": bool((form.get("usericon") or {}).get("set"))}
    out["summary"] = (
        "Wallpaper/lock images: " +
        ("same image for wallpaper + lock/logon (1920x1080 JPG+PNG in "
         "KirraPreInstall/assets, OEM backgroundDefault.jpg + lock registry policy)"
         if out["same_image"] and out["wallpaper"]["set"] else
         ", ".join(f"{slot} {'set (' + (out[slot]['source_name'] or 'stored') + ')' if out[slot]['set'] else 'not set'}"
                   for slot in ("wallpaper", "lockscreen"))))
    out["summary"] += ("; screensaver " + out["screensaver"]["mode"] +
                       f" ({out['screensaver']['timeout_min']} min)" +
                       "; login user icon " +
                       ("set" if out["usericon"]["set"] else "not set"))
    return out
def _resolve_drivers(form=None):
    form = form or {}
    out = {"set": bool(form.get("set")),
           "file_count": int(form.get("file_count") or 0),
           "inf_count": int(form.get("inf_count") or 0),
           "total_mb": form.get("total_mb") or 0}
    out["summary"] = (f"Drivers: {out['file_count']} files ({out['inf_count']} INF, "
                      f"{out['total_mb']} MB) in KirraDrivers - pnputil + installers, "
                      "Windows Update drivers, brand agent/winget, missing-driver report"
                      if out["set"] else
                      "Drivers: none dropped in - Windows Update + brand agent/winget "
                      "after installation, missing-driver report still runs")
    return out

def _resolve_kirraapps(form=None):
    try:
        import preinstall_kirraapps as _kapp
        return _kapp.resolve_selection(form)
    except Exception:
        return {"enabled": [], "server_url": "", "token_set": False,
                "summary": "Kirra apps: module missing"}

def _resolve_essential8(form=None):
    try:
        import preinstall_essential8 as _e8
        return _e8.resolve(form)
    except Exception:
        return {"level": 0, "controls": {}, "overall": 0,
                "summary": "Essential Eight: module missing", "warnings": []}

def _resolve_kirrasecure(form=None):
    try:
        import preinstall_kirrasecure as _ks
        return _ks.resolve(form)
    except Exception:
        return {"categories": [], "dns": "keep", "schedule": "weekly",
                "summary": "KirraSecure firewall: module missing"}

def build_checklist(form):
    """Validate/normalise checklist form -> saved profile + summary. Pure."""
    form = form or {}
    device = dict(form.get("device") or {})
    for k in ("manufacturer", "model", "serial", "sku", "uuid"):
        device[k] = _clean(device.get(k))
    device["brand"] = brand_short(device.get("manufacturer") or device.get("brand"))
    fmt = form.get("naming_format") or "brand-serial"
    if fmt not in {f["id"] for f in NAMING_FORMATS}:
        raise ValueError("unknown naming format")
    name = computer_name(device, fmt, form.get("prefix", ""), form.get("manual_name", ""))
    agent = brand_agent(device["brand"])
    agent_on = bool(form.get("brand_agent", True)) and agent["available"]
    intune_choice = form.get("intune") or "skip"
    if intune_choice not in ("add", "skip"):
        raise ValueError("Intune choice must be add or skip")
    apps = resolve_apps(form.get("apps"), form.get("packs"))
    debloat = resolve_debloat(form.get("debloat"))
    customize = resolve_customize(form.get("customize"))
    checklist = {
        "device": device, "naming_format": fmt, "prefix": form.get("prefix", ""),
        "computer_name": name,
        "brand_agent": {"enabled": agent_on, **agent},
        "intune": {"choice": intune_choice, "group_tag": str(form.get("group_tag") or "KirraDeploy"),
                   "hash_csv_saved": bool(form.get("hash_csv_saved")),
                   "guide": INTUNE_GUIDE},
        "apps": [a["id"] for a in apps], "packs": form.get("packs") or [],
        "debloat": debloat, "customize": customize,
        "images": _resolve_images(form.get("images")),
        "drivers": _resolve_drivers(form.get("drivers")),
        "kirraapps": _resolve_kirraapps(form.get("kirraapps")),
        "essential8": _resolve_essential8(form.get("essential8")),
        "kirrasecure": _resolve_kirrasecure(form.get("kirrasecure") or form.get("endpoint")),
        "debloat_profile": form.get("debloat_profile") or "",
        "target_disk": form.get("target_disk") or "",
    }
    _ks_form = form.get("kirrasecure") or {}
    _ka_form = form.get("kirraapps") or {}
    if _ks_form.get("enabled") is False or ("enabled" in _ka_form and "kirrasecure" not in (_ka_form.get("enabled") or [])):
        checklist["kirrasecure"] = {**checklist["kirrasecure"], "enabled": False,
            "summary": "KirraSecure firewall: OFF (unticked in Pre-Install — optional, not installed)"}
        checklist["kirraapps"] = {**checklist["kirraapps"],
            "enabled": [a for a in checklist["kirraapps"].get("enabled", []) if a != "kirrasecure"]}
    checklist["summary"] = [
        f"Device: {device['manufacturer'] or device['brand']} {device['model']} serial {device['serial'] or '(unknown)'}",
        f"Computer name: {name} ({fmt})",
        f"Brand support agent: {agent['name'] if agent_on else 'off / unavailable — ' + agent['message']}",
        ("Intune: ADD — import hash CSV + assign profile before OOBE" if intune_choice == "add"
         else "Intune: SKIP — installation continues and finishes; enrol later if wanted"),
        debloat["summary"], customize["summary"],
        checklist["images"]["summary"], checklist["drivers"]["summary"],
        checklist["kirraapps"]["summary"], checklist["essential8"]["summary"],
        checklist["kirrasecure"]["summary"],
        f"First-boot apps ({len(apps)}): " + ", ".join(a["name"] for a in apps),
        ("Local admin: " + (((checklist.get("customize") or {}).get("accounts") or checklist.get("accounts") or {}).get("local_account") or ((checklist.get("accounts") or {}).get("user_name") or "(none — OOBE asks)")) + " — temporary password set at Generate/Build only, never stored; must change at first login: " + str((((checklist.get("customize") or {}).get("accounts") or checklist.get("accounts") or {}).get("must_change_first_login", True)))),
        "Then: summary → Start installation.",
    ]
    return checklist

def first_boot_script(checklist, kirrawatch_token=""):
    """PowerShell run at first boot/logon: rename verify, agent, winget apps.
    Progress + log + retry; offline = log and continue, never block setup."""
    name = checklist["computer_name"]
    lines = ["# KirraDeploy pre-install checklist — first boot (generated).",
             "# Concept: Rasel Mahmud (KirraSyncAU). Log: C:\\KirraDeploy\\logs\\first-boot.log",
             "$ErrorActionPreference = 'Continue'",
             "New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\logs' | Out-Null",
             "Start-Transcript -Path 'C:\\KirraDeploy\\logs\\first-boot.log' -Append | Out-Null",
             f"$desired = '{name}'",
             "if ($env:COMPUTERNAME -ne $desired) { Rename-Computer -NewName $desired -Force -ErrorAction SilentlyContinue; "
             "Write-Host \"Computer renamed to $desired (takes effect after restart)\" } else { Write-Host \"Computer name already $desired\" }"]
    agent = checklist.get("brand_agent") or {}
    winget_ids = []
    if agent.get("enabled") and agent.get("winget_id"):
        winget_ids.append((agent["winget_id"], agent["name"]))
    known = {a["id"]: a for a in APPS}
    for aid in checklist.get("apps") or []:
        a = known.get(aid)
        if not a: continue
        if a.get("kind") == "legacy-feature":
            lines += ["# Windows Photo Viewer (legacy) file associations",
                      "New-Item -Force 'HKLM:\\SOFTWARE\\Microsoft\\Windows Photo Viewer\\Capabilities\\FileAssociations' | Out-Null",
                      "foreach ($ext in '.jpg','.jpeg','.png','.bmp','.gif','.tif','.tiff') { "
                      "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows Photo Viewer\\Capabilities\\FileAssociations' -Name $ext -Value 'PhotoViewer.FileAssoc.Tiff' }"]
        else:
            winget_ids.append((aid, a["name"]))
    lines += ["$winget = Get-Command winget -ErrorAction SilentlyContinue",
              "if (-not $winget) { Write-Host 'winget not found (offline/old build) — apps skipped, install later from KirraDeploy checklist.' } else {"]
    for wid, label in winget_ids:
        lines.append(f"  # {label}")
        lines.append(f"  for ($try=1; $try -le 3; $try++) {{ winget install --id {wid} --exact --silent "
                     "--accept-source-agreements --accept-package-agreements; "
                     "if ($LASTEXITCODE -eq 0) { break }; Start-Sleep -Seconds 20 }")
        lines.append(f"  if ($LASTEXITCODE -ne 0) {{ Write-Host 'FAILED (logged, continuing): {label} ({wid}) — check winget search / region availability.' }}")
    lines += ["}", "# --- Debloat (Pre-Install step) ---"]
    lines += debloat_script_lines(checklist.get("debloat") or {"enabled": False})
    lines += ["# --- Windows customisation submenus ---"]
    lines += customize_script_lines(checklist.get("customize") or {})
    lines += ["# --- Essential Eight ---"]
    try:
        import preinstall_essential8 as _e8
        lines += _e8.first_boot_lines(checklist.get("essential8"))
    except Exception:
        lines.append("Write-Host 'preinstall_essential8 module missing'")
    lines += ["# --- KirraSecure firewall ---"]
    try:
        import preinstall_kirrasecure as _ks
        lines += _ks.first_boot_lines(
            checklist.get("kirrasecure"),
            server_url=(checklist.get("kirraapps") or {}).get("server_url", ""),
            token=kirrawatch_token)
    except Exception:
        lines.append("Write-Host 'preinstall_kirrasecure module missing'")
    lines += ["# --- Kirra apps (KirraWatch agent etc) ---"]
    try:
        import preinstall_kirraapps as _kapp
        lines += _kapp.first_boot_kirra_lines(checklist.get("kirraapps"),
                                              token=kirrawatch_token)
    except Exception:
        lines.append("Write-Host 'preinstall_kirraapps module missing - Kirra apps not installed'")
    lines += ["Stop-Transcript | Out-Null"]
    return "\r\n".join(lines) + "\r\n"

BOOT_GUIDE = []
INTUNE_TIMING = []
INTUNE_STEPS = []
def catalogue():
    return {"ok": True, "steps": STEPS, "naming_formats": NAMING_FORMATS,
            "naming_guide": NAMING_GUIDE, "intune_guide": INTUNE_GUIDE,
            "hash_scripts": hash_capture_scripts(), "apps": APPS, "packs": PACKS,
            "default_apps": default_apps(), "brand_agents": BRAND_AGENTS,
            "debloat": debloat_catalogue(), "debloat_default": resolve_debloat(),
            "customize": customize_catalogue(), "customize_default": resolve_customize(),
            "boot_guide": BOOT_GUIDE, "intune_timing": INTUNE_TIMING, "intune_steps": INTUNE_STEPS, "boot_mode": os.environ.get("KIRRA_BOOT_MODE", "")}

# --------------------------------------------------------------- boot ISO flow
# Boot Kirra ISO/USB/PXE -> checklist BEFORE Windows Setup -> autounattend +
# first-boot script -> save to Deploy/USB -> select Windows ISO -> Setup.
# Offline works; profile queues and syncs to Deploy when network returns.
import hashlib, time
from xml.sax.saxutils import escape as _xml

BOOT_GUIDE = [
    "1. Boot the KirraRescue/KirraDeploy ISO, KirraBoot USB or PXE — Pre-Install opens first, before Windows.",
    "2. Device is detected (brand/model/serial). Complete name, brand agent, Intune add-or-skip, apps/packs, debloat profile.",
    "3. Summary generates autounattend.xml + first-boot script and saves profile (+ hash CSV if captured) to this USB and/or the Deploy server. Offline is fine — it syncs later.",
    "4. Select the Windows ISO: KirraBoot USB /ISO folder, Deploy Image Library, or export autounattend.xml to a USB root for manual Setup.",
    "5. Start Windows Setup with the answer file. Intune add: import hash + assign profile BEFORE OOBE. Skip: installation finishes normally.",
    "Secure Boot: Kirra boot media is not Microsoft-signed yet — disable Secure Boot or enrol the key (MOK) if the PC refuses to boot. Windows ISO boot via PXE uses the wimboot route; where unavailable, export to USB and run Setup manually. Windows ISO is never bundled — use your official ISO.",
]

def autounattend_xml(checklist, locale=None, timezone=None,
                     keyboard=None, edition="", local_account="", local_password="", must_change_first_login=True):
    _cust = checklist.get("customize") or {}
    _region = _cust.get("region") or {}
    locale = locale or _region.get("locale") or "en-AU"
    timezone = timezone or _region.get("timezone") or "AUS Eastern Standard Time"
    keyboard = keyboard or _region.get("keyboard") or locale
    local_account = local_account or (_cust.get("accounts") or {}).get("local_account", "")
    _brand = _cust.get("branding") or {}
    """autounattend.xml; local_password transient build-time only, never in profile/log/share."""
    name = _xml(checklist["computer_name"])
    loc, tz, kb = _xml(locale), _xml(timezone), _xml(keyboard)
    edition_xml = (f"<InstallFrom><MetaData wcm:action=\"add\"><Key>/IMAGE/NAME</Key>"
                   f"<Value>{_xml(edition)}</Value></MetaData></InstallFrom>") if edition else ""
    _acct = (checklist.get("customize") or {}).get("accounts") or checklist.get("accounts") or {}
    local_account = local_account or _acct.get("local_account") or _acct.get("user_name") or ""
    if must_change_first_login is None:
        must_change_first_login = _acct.get("must_change_first_login", True)
    _pw_xml = (f"<Password><Value>{_xml(local_password)}</Value><PlainText>true</PlainText></Password>" if local_password else "")
    account_xml = ""
    if local_account:
        account_xml = (f"<UserAccounts><LocalAccounts><LocalAccount wcm:action=\"add\">"
                       f"<Name>{_xml(local_account)}</Name><Group>Administrators</Group>{_pw_xml}"
                       f"</LocalAccount></LocalAccounts></UserAccounts>")
    _must_xml = ""
    if local_account and must_change_first_login:
        _must_xml = ("<FirstLogonCommands><SynchronousCommand wcm:action=\"add\"><Order>1</Order>"
                     f"<CommandLine>net user \"{_xml(local_account)}\" /logonpasswordchg:yes</CommandLine>"
                     "<Description>Local admin must change temporary password at first login</Description>"
                     "</SynchronousCommand></FirstLogonCommands>")
    deb = checklist.get("debloat") or {}
    return f"""<?xml version="1.0" encoding="utf-8"?>
<!-- KirraDeploy/KirraRescue Pre-Install answer file. Concept: Rasel Mahmud (KirraSyncAU).
     {deb.get("summary", "Debloat not selected")} - applied at first logon by first-boot.ps1 (debloat.ps1 ships alongside).
     Wallpaper/lock: KirraPreInstall/assets/wallpaper.jpg + lockscreen.jpg (1920x1080);
     ISO bundle $OEM$ lands C:\\Windows\\Web\\Wallpaper\\Kirra + System32\\oobe\\info\\backgrounds\\backgroundDefault.jpg;
     first-boot sets desktop wallpaper + HKLM Personalization LockScreenImage policy. -->
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="windowsPE">
  <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <SetupUILanguage><UILanguage>{loc}</UILanguage></SetupUILanguage>
   <InputLocale>{kb}</InputLocale><SystemLocale>{loc}</SystemLocale>
   <UILanguage>{loc}</UILanguage><UserLocale>{loc}</UserLocale>
  </component>
  <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <ImageInstall><OSImage>{edition_xml}<InstallToAvailablePartition>false</InstallToAvailablePartition></OSImage></ImageInstall>
   <UserData><AcceptEula>true</AcceptEula></UserData>
  </component>
 </settings>
 <settings pass="specialize">
  <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <ComputerName>{name}</ComputerName><TimeZone>{tz}</TimeZone>
   <OEMInformation><Manufacturer>{_xml(_brand.get("manufacturer", "KirraSyncAU"))}</Manufacturer><Model>{_xml(_brand.get("model", ""))}</Model><SupportURL>{_xml(_brand.get("support_url", "https://github.com/KirraSyncAU"))}</SupportURL><SupportPhone>{_xml(_brand.get("support_phone", ""))}</SupportPhone><Logo>C:\\Windows\\System32\\oem-logo.bmp</Logo></OEMInformation>
  </component>
 </settings>
 <settings pass="oobeSystem">
  <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS">
   <OOBE><HideEULAPage>true</HideEULAPage><ProtectYourPC>3</ProtectYourPC></OOBE>
   {account_xml}
   {_must_xml}<FirstLogonCommands><SynchronousCommand wcm:action="add"><Order>2</Order>
    <CommandLine>powershell -NoProfile -ExecutionPolicy Bypass -File C:\\KirraDeploy\\first-boot.ps1</CommandLine>
    <Description>KirraDeploy first boot: name verify, brand agent, debloat, winget apps</Description>
   </SynchronousCommand></FirstLogonCommands>
  </component>
 </settings>
</unattend>
"""

def boot_bundle(checklist, windows_iso="", iso_source="", hardware_hash="",
                locale=None, edition="", local_account="", local_password="", must_change_first_login=True,
                image_assets=None, driver_assets=None, kirra_assets=None,
                kirrawatch_token=""):
    """All files + launch routes for starting Windows Setup from boot media."""
    profile = {k: v for k, v in dict(checklist).items() if "password" not in k.lower()}
    profile["windows_iso"] = windows_iso
    profile["iso_source"] = iso_source or ("kirraboot" if windows_iso else "manual-export")
    profile["created"] = int(time.time())
    files = {
        "autounattend.xml": autounattend_xml(checklist, locale=locale, edition=edition,
                                             local_account=local_account, local_password=local_password,
                                             must_change_first_login=must_change_first_login),
        "KirraPreInstall/first-boot.ps1": first_boot_script(
            checklist, kirrawatch_token=kirrawatch_token),
        "KirraPreInstall/preinstall-profile.json": json.dumps(profile, indent=2),
        "KirraPreInstall/README.txt": "\n".join(BOOT_GUIDE) + "\n\nSummary:\n" +
            "\n".join(checklist.get("summary") or []) + "\n",
    }
    if (checklist.get("debloat") or {}).get("enabled"):
        files["KirraPreInstall/debloat.ps1"] = debloat_script(checklist["debloat"])
    if (checklist.get("customize") or {}).get("total"):
        files["KirraPreInstall/customize.ps1"] = customize_script(checklist["customize"])
    try:
        import preinstall_essential8 as _e8
        files["KirraPreInstall/essential-eight-report.txt"] = _e8.report(
            checklist.get("essential8"))
        import preinstall_kirrasecure as _ks
        files["KirraPreInstall/kirrasecure-plan.txt"] = _ks.report(
            checklist.get("kirrasecure"))
    except Exception:
        pass
    if hardware_hash and checklist["device"].get("serial"):
        files["KirraPreInstall/AutopilotHWID.csv"] = hash_csv(
            checklist["device"]["serial"], "", hardware_hash,
            checklist["intune"].get("group_tag", "KirraDeploy"))
    binary_files = dict(image_assets or {})
    binary_files.update(driver_assets or {})
    binary_files.update(kirra_assets or {})
    if driver_assets:
        try:
            import preinstall_drivers as _pdrv
            files["KirraDrivers/inject-drivers-dism.cmd"] = "\r\n".join(
                _pdrv.dism_inject_commands()) + "\r\n"
            files["KirraDrivers/README.txt"] = (
                "Drivers collected by the user from the brand website "
                "(HP/Dell/Lenovo/...). Expected .inf/.sys/.cat + "
                ".exe/.msi/.cab installers. First boot: pnputil install, "
                "installers, Windows Update drivers, brand agent/winget, "
                "missing-driver report. DISM injection: "
                "inject-drivers-dism.cmd. Vendor drivers are never "
                "bundled/redistributed by Kirra.\n")
        except Exception:
            pass
    if binary_files:
        profile["image_files"] = sorted(binary_files)
    if driver_assets:
        profile["driver_files"] = sorted(driver_assets)
    if kirra_assets:
        profile["kirra_app_files"] = sorted(kirra_assets)
    # token rule: never in profile (only in first-boot.ps1 at build time)
    if isinstance(profile.get("kirraapps"), dict):
        profile["kirraapps"] = {k: v for k, v in profile["kirraapps"].items()
                                if "token" not in k or k == "token_set"}
    iso_name = pathlib.PurePath(windows_iso.replace("\\", "/")).name if windows_iso else "Windows.iso"
    return {"files": files, "binary_files": binary_files,
            "profile": profile, "guide": BOOT_GUIDE,
            "sha256": {**{k: hashlib.sha256(v.encode()).hexdigest() for k, v in files.items()},
                       **{k: hashlib.sha256(v).hexdigest() for k, v in binary_files.items()}},
            "launch": {
                "winpe": ("In WinPE with the Windows ISO mounted/extracted: "
                          "setup.exe /unattend:X:\\autounattend.xml  (X: = answer-file drive). "
                          "Copy KirraPreInstall\\first-boot.ps1 to C:\\KirraDeploy\\ during Setup via $OEM$ or first logon."),
                "pxe_wimboot": ("PXE: iPXE wimboot loads boot.wim + BCD + boot.sdi from the Deploy server; "
                                "answer file served at /preinstall/autounattend.xml. Secure Boot needs signed shim/MOK or disable."),
                "manual_usb": ("Export autounattend.xml to the root of a USB stick, boot official Windows media, "
                               "Setup picks the answer file up automatically."),
                "kirraboot_iso": f"KirraBoot /ISO/{iso_name} selected in boot menu; answer file on KIRRA_ISOS root.",
            },
            "offline": "Profile + hash CSV saved on USB now; syncs to Deploy server when network is available. No credentials stored."}

def export_bundle(bundle, dest_dir):
    """Write bundle to USB root / folder. Returns written paths. Never formats."""
    dest = pathlib.Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    written = []
    for rel, content in bundle["files"].items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        written.append(str(p))
    for rel, content in (bundle.get("binary_files") or {}).items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        written.append(str(p))
    return written

def find_windows_isos(roots):
    """Scan KirraBoot /ISO folders + Deploy library paths for Windows ISOs."""
    found = []
    for root in roots or []:
        base = pathlib.Path(root)
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.iso")):
            found.append({"name": p.name, "path": str(p), "size": p.stat().st_size,
                          "source": "kirraboot" if "ISO" in p.parts else "library"})
    return found

def sync_payload(checklist, hardware_hash=""):
    """Offline queue item to POST to Deploy /api/preinstall when online."""
    return {"action": "submit", "checklist": checklist, "hardware_hash": hardware_hash,
            "queued_at": int(time.time()), "source": "boot-iso"}

# --------------------------------------------------------------- Intune timing
# WHEN: hash capture + import/Graph push happens BEFORE Windows installation
# (boot wizard). Actual Intune ENROLMENT cannot happen before install — there
# is no Windows OS yet. Enrolment happens during OOBE at first work sign-in
# after Windows installs; the Autopilot profile assigned to the hash applies
# then. Hash not imported before OOBE = normal install, manual enrol after.
INTUNE_TIMING = [
    "Before installation (boot wizard): capture hash, Connect Intune, Push hash, wait sync + profile assigned = Ready.",
    "During OOBE after Windows installs: user signs in with work account — device enrols in Intune automatically, Autopilot profile applies.",
    "Cannot enrol before installation: no Windows OS exists yet to enrol. Pre-registering the hash is what makes OOBE enrolment automatic.",
    "Hash not imported before OOBE: normal Windows install finishes, then enrol manually Settings > Accounts > Access work or school.",
]
INTUNE_STEPS = ["connect", "push-hash", "waiting-sync-profile", "ready", "start-installation", "oobe-enrolment"]

def intune_flow_state(choice="skip", connected=False, pushed=False, synced=False, profile_assigned=False):
    if choice == "skip":
        return {"choice": "skip", "step": "start-installation", "ready": True,
                "message": "Skip Intune: start Windows installation now, finishes normally, enrol manually later if wanted."}
    if not connected:
        step, msg = "connect", "Connect Intune: admin device-code sign-in (no credentials stored by Kirra)."
    elif not pushed:
        step, msg = "push-hash", "Connected. Push hash to Intune with Group Tag."
    elif not (synced and profile_assigned):
        step, msg = "waiting-sync-profile", "Hash pushed. Waiting for Intune sync + Autopilot profile assigned — check status, do not start OOBE yet."
    else:
        step, msg = "ready", "Ready: hash imported, synced, profile assigned. Start Windows installation; enrolment happens at OOBE work sign-in."
    return {"choice": "add", "step": step, "ready": step == "ready", "message": msg,
            "steps": INTUNE_STEPS, "timing": INTUNE_TIMING}

def graph_device_code_request(tenant="common", client_id=""):
    """Microsoft identity device-code sign-in request (admin signs in on phone/PC).
    client_id = tenant's app registration with DeviceManagementServiceConfig
    permissions; Kirra stores no credentials, token lives in memory only."""
    if not client_id:
        return {"ok": False, "error": "Intune app (client) ID required — create app registration with "
                "DeviceManagementServiceConfig.ReadWrite.All + DeviceManagementManagedDevices.ReadWrite.All, "
                "or use CSV import guide instead. No credentials are stored."}
    return {"ok": True, "method": "POST",
            "url": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode",
            "form": {"client_id": client_id,
                     "scope": "https://graph.microsoft.com/DeviceManagementServiceConfig.ReadWrite.All "
                              "https://graph.microsoft.com/DeviceManagementManagedDevices.ReadWrite.All offline_access"},
            "guide": "Open microsoft.com/devicelogin, enter the code, sign in as Intune admin, approve. Then Push hash."}

def graph_push_hash_payload(serial, hardware_hash, group_tag="KirraDeploy"):
    if not serial or not hardware_hash:
        raise ValueError("serial + hardware hash required to push to Intune")
    return {"method": "POST",
            "url": "https://graph.microsoft.com/v1.0/deviceManagement/importedWindowsAutopilotDeviceIdentities",
            "body": {"@odata.type": "#microsoft.graph.importedWindowsAutopilotDeviceIdentity",
                     "serialNumber": serial, "hardwareIdentifier": hardware_hash,
                     "groupTag": group_tag, "state": {"deviceImportStatus": "pending"}}}

def graph_status_request(serial):
    return {"method": "GET",
            "url": "https://graph.microsoft.com/v1.0/deviceManagement/windowsAutopilotDeviceIdentities"
                   f"?$filter=contains(serialNumber,'{serial}')",
            "ready_when": "device found + deploymentProfileAssignmentStatus = assigned"}
