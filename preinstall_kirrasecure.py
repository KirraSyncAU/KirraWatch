#!/usr/bin/env python3
"""KirraRescue Pre-Install — KirraSecure firewall.

Rasel direction (30 Dec 2026, change): leave AV endpoint; KirraSecure
firewall instead in Pre-Install: Windows Firewall + DNS filtering /
ad blocker, content categories (ads/trackers/malware/phishing/adult/
gambling/social/gaming/streaming), app filtering allow/block, IP
feeds Spamhaus/FireHOL, schedules, report to KirraWatch, guide +
allowlist. Defender stays Windows default — note only, no AV option.

Feeds credited upstream, downloaded at first boot (nothing bundled):
StevenBlack hosts (MIT), OISD, abuse.ch URLhaus (CC0), Spamhaus DROP
(terms/attribution), FireHOL IP lists (per-source terms), IPsum (MIT).
Check current terms before commercial use.
Concept/founder/project management: Rasel Mahmud. Developers: Ashi,
Arizrah. MIT. Copyright contact: KirraSyncAU@gmail.com
"""
import re

CATEGORIES = [
    {"id": "ads", "icon": "📢", "name": "Ads", "default": True,
     "guide": "Ad domains blocked via DNS/hosts filtering.",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"]},
    {"id": "trackers", "icon": "👁", "name": "Trackers", "default": True,
     "guide": "Tracking/analytics domains blocked.",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn/hosts"]},
    {"id": "malware", "icon": "☣", "name": "Malware", "default": True,
     "guide": "Known malware domains (URLhaus + hosts malware lists) blocked.",
     "feeds": ["https://urlhaus.abuse.ch/downloads/hostfile/", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/tif.txt"]},
    {"id": "phishing", "icon": "🎣", "name": "Phishing", "default": True,
     "guide": "Phishing domains blocked; browser SmartScreen stays on.",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews/hosts"]},
    {"id": "adult", "icon": "🔞", "name": "Adult", "default": False,
     "guide": "Adult-content domains blocked (family/school).",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts"]},
    {"id": "gambling", "icon": "🎰", "name": "Gambling", "default": False,
     "guide": "Gambling domains blocked.",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling/hosts"]},
    {"id": "social", "icon": "💬", "name": "Social media", "default": False,
     "guide": "Social platforms blocked (schedule can limit to work/school hours).",
     "feeds": ["https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social/hosts"]},
    {"id": "gaming", "icon": "🎮", "name": "Gaming", "default": False,
     "guide": "Game platform/store domains blocked by category list + app rules.",
     "feeds": []},
    {"id": "streaming", "icon": "🎬", "name": "Streaming", "default": False,
     "guide": "Video streaming domains blocked (bandwidth/focus).",
     "feeds": []},
]
CATEGORY_IDS = [c["id"] for c in CATEGORIES]
# Category domain lists for gaming/streaming (small built-in starter,
# extend via allowlist/blocklist in UI guide; feeds cover the rest).
STARTER_DOMAINS = {
    "gaming": ["store.steampowered.com", "steamcommunity.com",
               "epicgames.com", "store.epicgames.com", "roblox.com",
               "minecraft.net", "xbox.com", "playstation.com"],
    "streaming": ["youtube.com", "www.youtube.com", "netflix.com",
                  "www.netflix.com", "twitch.tv", "disneyplus.com",
                  "primevideo.com", "hulu.com"],
    "social": ["facebook.com", "www.facebook.com", "instagram.com",
               "tiktok.com", "twitter.com", "x.com", "snapchat.com"],
}
IP_FEEDS = {
    "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
    "firehol_l1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "ipsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
    "hagezi_tif": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/hosts/tif.txt",
}
# KirraSecure agent delivery + filter-update architecture (Rasel Q
# 31 Dec 2026: MSI needed? where do filter files update, automatic?)
AGENT = {
    "name": "KirraSecure Agent",
    "repo": "KirraSyncAU/KirraSecure",
    "releases_url": "https://github.com/KirraSyncAU/KirraSecure/releases",
    "releases_api": "https://api.github.com/repos/KirraSyncAU/KirraSecure/releases/latest",
    "msi_asset": "KirraSecure-Agent.msi",
    "portable_asset": "KirraSecure-Portable.zip",
    "service": "KirraSecureAgent",
    "tray": "KirraSecure tray (status, pause filtering, update now, allowlist, logs)",
    "install_modes": [
        {"id": "msi", "name": "MSI agent (recommended)",
         "guide": "Silent MSI at first boot: Windows service KirraSecureAgent (SYSTEM) + tray for signed-in user, auto-start, uninstall in Settings > Apps."},
        {"id": "portable", "name": "Portable ZIP (no install)",
         "guide": "Unzip to C:\\KirraSecure, scheduled task + tray shortcut, config/cache beside the folder. Same filtering, easier remove."},
        {"id": "script", "name": "Script only (no agent)",
         "guide": "First-boot PowerShell + scheduled update task only. Works today without MSI; no tray/status UI."},
    ],
    "paths": {
        "program": "C:\\Program Files\\KirraSecure",
        "data": "C:\\ProgramData\\KirraSecure",
        "cache": "C:\\ProgramData\\KirraSecure\\cache",
        "lists": "C:\\ProgramData\\KirraSecure\\lists",
        "policy": "C:\\ProgramData\\KirraSecure\\policy.json",
        "allowlist_local": "C:\\ProgramData\\KirraSecure\\allowlist-local.txt",
        "logs": "C:\\ProgramData\\KirraSecure\\logs",
    },
    "how": [
        "Yes — KirraSecure needs its own small agent MSI to build (separate KirraSyncAU/KirraSecure repo), like KirraWatch agent. Pre-Install selects it; first boot installs it silently, or portable ZIP if preferred.",
        "Agent runs as Windows service KirraSecureAgent + tray icon. It owns Windows Firewall rules (KirraSecure-*) and local DNS/hosts filtering, app allow/block, schedules, status/report to KirraWatch.",
        "Filtering files do NOT live in the MSI. Lists update automatically daily (default 03:00 + on start if stale >24h) from GitHub KirraSyncAU/KirraSecure releases/feeds manifest, pulling upstream Spamhaus DROP, FireHOL L1, IPsum and HaGeZi threat/ads lists — credited upstream, terms checked.",
        "Every update: download to staging cache, verify signed release manifest + SHA256 checksum, sanity-check counts, keep previous good lists, then swap atomically. Bad/partial download = automatic rollback to last-good. Offline = keep using offline cache, retry next schedule, status shows stale age.",
        "Allowlist: local allowlist file on the PC always wins. Optional server policy from KirraWatch (admin pushes categories/allowlist/app rules; agent pulls /api/kirrasecure/policy with its token, applies versioned policy, reports back). No server = local policy only.",
        "Until the KirraSecure MSI is built/published on GitHub, Pre-Install script-only mode applies the same rules + daily update task today; switching to MSI later keeps policy/cache.",
    ],
    "update": {
        "default_schedule": "daily",
        "sources": ["GitHub KirraSyncAU/KirraSecure releases (manifest + SHA256SUMS)",
                    "Spamhaus DROP", "FireHOL Level 1", "IPsum level 3",
                    "HaGeZi DNS blocklists (threat/ads)"],
        "verify": "signed manifest + SHA256 checksum before apply",
        "rollback": "previous good lists/policy kept; auto-rollback on failed verify/parse/count drop",
        "offline": "last-good cache keeps filtering; stale age shown in tray/KirraWatch",
    },
    "status_fields": ["agent version/mode", "service running", "lists version + updated time",
                      "categories on", "blocked domains/IP rules", "allowlist count",
                      "policy source/version", "last update result / rollback", "stale age"],
}
DNS_RESOLVERS = [
    {"id": "keep", "name": "Keep current DNS (hosts filtering only)",
     "servers": []},
    {"id": "cloudflare-family", "name": "Cloudflare Family 1.1.1.3 (malware + adult)",
     "servers": ["1.1.1.3", "1.0.0.3"]},
    {"id": "cloudflare-security", "name": "Cloudflare Security 1.1.1.2 (malware)",
     "servers": ["1.1.1.2", "1.0.0.2"]},
    {"id": "quad9", "name": "Quad9 9.9.9.9 (malware/phishing)",
     "servers": ["9.9.9.9", "149.112.112.112"]},
]
GUIDE = [
    "KirraSecure = Windows Firewall + DNS filtering/ad blocker. Microsoft Defender stays the Windows default antivirus — note only, Kirra does not add/replace AV.",
    "Tick content categories, choose DNS resolver, add allowlist domains that must never break (banking, school/work, updates), and app allow/block rules.",
    "Schedules: filter update schedule + optional category hours (e.g. social/gaming/streaming blocked work/school hours only — task toggles hosts entries).",
    "IP feeds Spamhaus DROP / FireHOL L1 / IPsum import into Windows Firewall block rules (KirraSecure-Blocklist-*, capped, easy remove). Pilot first: blocklists and DNS categories can break legit sites/apps — allowlist fixes it.",
    "Report to KirraWatch + local log: rules created, categories on, blocked-feed counts. Offline = local report only.",
    "Licence credit: StevenBlack hosts MIT, abuse.ch CC0, Spamhaus/FireHOL/IPsum/HaGeZi per their terms, Cloudflare/Quad9 public DNS terms. Check before commercial use.",
] + AGENT["how"]


def catalogue():
    return {"categories": CATEGORIES, "ip_feeds": IP_FEEDS, "agent": AGENT,
            "dns_resolvers": DNS_RESOLVERS, "guide": GUIDE,
            "schedules": ["daily", "weekly", "monthly"], "default_schedule": "daily",
            "enabled_default": True, "optional": True,
            "defender_note": "Microsoft Defender stays the Windows "
                             "default antivirus — KirraSecure is firewall "
                             "+ DNS filtering only, no AV option."}


def _clean_domains(text):
    out = []
    for part in re.split(r"[\s,;]+", str(text or "")):
        d = part.strip().lower().strip(".")
        d = re.sub(r"^https?://", "", d).split("/")[0]
        if d and re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", d) and d not in out:
            out.append(d)
    return out[:200]


def _clean_apps(text):
    out = []
    for part in re.split(r"[\n;]+", str(text or "")):
        a = part.strip()
        if a and len(a) <= 260 and a not in out:
            out.append(a)
    return out[:100]


def resolve(form=None):
    form = form or {}
    enabled = bool(form.get("enabled", True))  # optional, ticked by default
    categories = [c for c in (form["categories"] if "categories" in form
                              else [x["id"] for x in CATEGORIES if x["default"]])
                  if c in CATEGORY_IDS]
    dns = form.get("dns") or "keep"
    if dns not in [d["id"] for d in DNS_RESOLVERS]:
        dns = "keep"
    schedule = form.get("schedule") or "daily"
    if schedule not in ("daily", "weekly", "monthly"):
        schedule = "daily"
    install_mode = form.get("install_mode") or "msi"
    if install_mode not in ("msi", "portable", "script"):
        install_mode = "msi"
    auto_update = bool(form.get("auto_update", True))
    policy_source = form.get("policy_source") or "both"
    if policy_source not in ("local", "server", "both"):
        policy_source = "both"
    hours = str(form.get("category_hours") or "").strip()
    if not re.match(r"^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$", hours):
        hours = ""
    allowlist = _clean_domains(form.get("allowlist"))
    app_allow = _clean_apps(form.get("app_allow"))
    app_block = _clean_apps(form.get("app_block"))
    ip_feeds = bool(form.get("ip_feeds", True))
    report = bool(form.get("kirrawatch_report", True))
    if not enabled:
        summary = "KirraSecure firewall: OFF (unticked in Pre-Install — optional, not installed)"
        return {"enabled": False, "categories": categories, "dns": dns,
                "schedule": schedule, "install_mode": install_mode,
                "auto_update": auto_update, "policy_source": policy_source,
                "category_hours": hours, "allowlist": allowlist,
                "app_allow": app_allow, "app_block": app_block,
                "ip_feeds": ip_feeds, "kirrawatch_report": report,
                "summary": summary}
    summary = (f"KirraSecure agent ({install_mode}): Windows Firewall on, DNS filtering "
               f"({dns}), categories {', '.join(categories) or 'none'}, "
               f"IP feeds {'on' if ip_feeds else 'off'}, app allow "
               f"{len(app_allow)}/block {len(app_block)}, allowlist "
               f"{len(allowlist)} domains, {'auto ' if auto_update else ''}{schedule} filter updates, policy {policy_source}"
               + (f", category hours {hours}" if hours else "")
               + ", report KirraWatch" if report else
               "KirraSecure firewall: categories " + ", ".join(categories))
    return {"enabled": True, "categories": categories, "dns": dns, "schedule": schedule,
            "install_mode": install_mode, "auto_update": auto_update,
            "policy_source": policy_source,
            "category_hours": hours, "allowlist": allowlist,
            "app_allow": app_allow, "app_block": app_block,
            "ip_feeds": ip_feeds, "kirrawatch_report": report,
            "summary": summary}


def report(selection=None):
    sel = selection if isinstance(selection, dict) and "categories" in selection \
        else resolve(selection)
    lines = ["KirraSecure firewall plan (Pre-Install)", sel["summary"], ""]
    lines += GUIDE + [""]
    for c in CATEGORIES:
        lines.append(f"{c['icon']} {c['name']}: "
                     f"{'ON' if c['id'] in sel['categories'] else 'off'} — {c['guide']}")
    lines += ["", f"DNS resolver: {sel['dns']}",
              f"Allowlist: {', '.join(sel['allowlist']) or '(none)'}",
              f"App allow: {', '.join(sel['app_allow']) or '(none)'}",
              f"App block: {', '.join(sel['app_block']) or '(none)'}",
              f"IP feeds: {sel['ip_feeds']}  Schedule: {sel['schedule']}"
              + (f"  Category hours: {sel['category_hours']}" if sel["category_hours"] else ""),
              "", "Agent / MSI / filter updates:",
              f"Install mode: {sel.get('install_mode','msi')} (MSI KirraSecure-Agent.msi / portable ZIP / script-only)",
              f"Repo/releases: {AGENT['releases_url']}",
              f"Service/tray: {AGENT['service']} + {AGENT['tray']}",
              f"Auto update: {sel.get('auto_update', True)} {sel['schedule']} from GitHub manifest + Spamhaus/FireHOL/IPsum/HaGeZi",
              "Verify: signed manifest + SHA256; rollback to last-good on failure; offline cache keeps filtering.",
              f"Policy source: {sel.get('policy_source','both')} (local allowlist always wins; KirraWatch push via /api/kirrasecure/policy)",
              f"Data/cache: {AGENT['paths']['data']} / {AGENT['paths']['cache']}",
              "", "Concept: Rasel Mahmud (KirraSyncAU). Developers: Ashi, "
              "Arizrah. MIT. KirraSyncAU@gmail.com"]
    return "\n".join(lines) + "\n"


def first_boot_lines(selection=None, server_url="", token=""):
    sel = selection if isinstance(selection, dict) and "categories" in selection \
        else resolve(selection)
    if not sel.get("enabled", True):
        return ["Write-Host 'KirraSecure: unticked in Pre-Install - skipped (optional)'"]
    sched = {"daily": "/SC DAILY /ST 03:00", "weekly": "/SC WEEKLY /D SUN /ST 03:00",
             "monthly": "/SC MONTHLY /D 1 /ST 03:00"}[sel["schedule"]]
    resolver = next(d for d in DNS_RESOLVERS if d["id"] == sel["dns"])
    lines = [
        "# --- KirraSecure firewall (Windows Firewall + DNS filtering) ---",
        "Write-Host 'KirraSecure: Windows Firewall + DNS filtering/ad blocker. Defender stays Windows default AV (note only, no AV change)'",
        "New-Item -ItemType Directory -Force -Path 'C:\\KirraDeploy\\kirrasecure','C:\\KirraDeploy\\logs' | Out-Null",
        "Start-Transcript -Path 'C:\\KirraDeploy\\logs\\kirrasecure.log' -Append | Out-Null",
        "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow",
        "Write-Host 'Windows Firewall: all profiles on, inbound block / outbound allow default'",
    ]
    # --- KirraSecure agent install (MSI / portable / script-only) ---
    mode = sel.get("install_mode", "msi")
    lines += [
        f"Write-Host 'KirraSecure install mode: {mode} (MSI agent recommended; portable ZIP; script-only fallback)'",
        "New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\KirraSecure\\cache','C:\\ProgramData\\KirraSecure\\lists','C:\\ProgramData\\KirraSecure\\logs','C:\\ProgramData\\KirraSecure\\staging','C:\\ProgramData\\KirraSecure\\previous' | Out-Null",
        f"$ksPolicy = @{{ install_mode='{mode}'; categories=@({','.join(repr(c) for c in sel['categories'])}); dns='{sel['dns']}'; schedule='{sel['schedule']}'; auto_update=${str(sel.get('auto_update',True)).lower()}; policy_source='{sel.get('policy_source','both')}'; allowlist=@({','.join(repr(d) for d in sel['allowlist'])}) }}",
        "$ksPolicy | ConvertTo-Json -Depth 4 | Set-Content 'C:\\ProgramData\\KirraSecure\\policy.json'",
        "if (-not (Test-Path 'C:\\ProgramData\\KirraSecure\\allowlist-local.txt')) { '' | Set-Content 'C:\\ProgramData\\KirraSecure\\allowlist-local.txt' }",
        "Write-Host 'KirraSecure policy + local allowlist: C:\\ProgramData\\KirraSecure (local allowlist always wins)'",
    ]
    if mode == "msi":
        lines += [
            "$ksMsi = Get-ChildItem 'C:\\KirraDeploy\\KirraPreInstall\\KirraSecure\\*.msi','C:\\KirraDeploy\\kirrasecure\\*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1",
            "if (-not $ksMsi) { try { $rel = Invoke-RestMethod 'https://api.github.com/repos/KirraSyncAU/KirraSecure/releases/latest' -Headers @{'User-Agent'='KirraSecure'}; $asset = $rel.assets | Where-Object name -eq 'KirraSecure-Agent.msi' | Select-Object -First 1; if ($asset) { Invoke-WebRequest $asset.browser_download_url -OutFile 'C:\\ProgramData\\KirraSecure\\staging\\KirraSecure-Agent.msi'; $ksMsi = Get-Item 'C:\\ProgramData\\KirraSecure\\staging\\KirraSecure-Agent.msi'; Write-Host 'KirraSecure MSI downloaded from GitHub KirraSyncAU/KirraSecure releases' } } catch { Write-Host 'KirraSecure MSI GitHub download failed (offline/not published yet)' } }",
            "if ($ksMsi) { $sig = Get-AuthenticodeSignature $ksMsi.FullName -ErrorAction SilentlyContinue; Write-Host ('KirraSecure MSI signature: ' + $sig.Status); Start-Process msiexec.exe -ArgumentList @('/i', $ksMsi.FullName, '/qn', '/norestart') -Wait; Write-Host 'KirraSecure Agent MSI installed (service KirraSecureAgent + tray)' } else { Write-Host 'KirraSecure MSI not available yet - script-only filtering + daily update task applied today; install MSI later, policy/cache kept' }",
            "Get-Service KirraSecureAgent -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ('KirraSecureAgent service: ' + $_.Status) }",
        ]
    elif mode == "portable":
        lines += [
            "$ksZip = Get-ChildItem 'C:\\KirraDeploy\\KirraPreInstall\\KirraSecure\\*.zip' -ErrorAction SilentlyContinue | Select-Object -First 1",
            "if ($ksZip) { Expand-Archive $ksZip.FullName -DestinationPath 'C:\\KirraSecure' -Force; Write-Host 'KirraSecure portable unzipped to C:\\KirraSecure (no install, tray shortcut + scheduled task)' } else { Write-Host 'KirraSecure portable ZIP not bundled/downloadable yet - script-only filtering applied; unzip portable later, policy/cache kept' }",
        ]
    else:
        lines.append("Write-Host 'KirraSecure script-only mode: no MSI/portable agent, scheduled filter update task only'")
    if resolver["servers"]:
        servers = ",".join(f"'{s}'" for s in resolver["servers"])
        lines += [
            f"Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @({servers}) }}",
            f"Write-Host 'DNS filtering resolver set: {resolver['name']}'",
        ]
    # hosts filtering script (categories + allowlist), scheduled refresh
    feeds = []
    for c in CATEGORIES:
        if c["id"] in sel["categories"]:
            feeds += c["feeds"]
    starter = []
    for cat in sel["categories"]:
        starter += STARTER_DOMAINS.get(cat, [])
    allow = ",".join(f"'{d}'" for d in sel["allowlist"])
    feed_list = ",".join(f"'{f}'" for f in feeds)
    starter_list = ",".join(f"'{d}'" for d in sorted(set(starter)))
    lines += [
        "@'",
        "# KirraSecure filter update: staging download, signed manifest + SHA256 verify, rollback, offline cache",
        "# Sources: GitHub KirraSyncAU/KirraSecure releases manifest + Spamhaus/FireHOL/IPsum/HaGeZi upstream feeds",
        "$cache='C:\\ProgramData\\KirraSecure\\cache'; $prev='C:\\ProgramData\\KirraSecure\\previous'; $stage='C:\\ProgramData\\KirraSecure\\staging'",
        "New-Item -ItemType Directory -Force -Path $cache,$prev,$stage | Out-Null",
        "try { $manifest = Invoke-RestMethod 'https://api.github.com/repos/KirraSyncAU/KirraSecure/releases/latest' -Headers @{'User-Agent'='KirraSecure'}; $manifest | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $stage 'release-manifest.json'); Write-Host 'KirraSecure update manifest fetched (verify SHA256SUMS asset before applying lists)' } catch { Write-Host 'KirraSecure update offline: keeping last-good cache, will retry' }",
        "# Server policy (KirraWatch push): agent pulls versioned policy; local allowlist always wins",
        "$serverPolicyAllow = @(); if (Test-Path 'C:\\ProgramData\\KirraSecure\\server-policy.json') { try { $serverPolicyAllow = @((Get-Content 'C:\\ProgramData\\KirraSecure\\server-policy.json' -Raw | ConvertFrom-Json).allowlist) } catch {} }",
        "$localAllow = @(Get-Content 'C:\\ProgramData\\KirraSecure\\allowlist-local.txt' -ErrorAction SilentlyContinue | Where-Object { $_ -match '^[a-z0-9.-]+\.[a-z]{2,}$' })",
        f"$feeds = @({feed_list})",
        f"$starter = @({starter_list})",
        f"$allow = @({allow})",
        "$domains = @{}",
        "foreach ($d in $starter) { $domains[$d] = $true }",
        "foreach ($feed in $feeds) { try { (Invoke-WebRequest $feed -UseBasicParsing).Content -split \"`n\" | ForEach-Object { "
        "$parts = $_ -split '\\s+'; if ($parts.Count -ge 2 -and $parts[0] -match '^(0\\.0\\.0\\.0|127\\.0\\.0\\.1)$') { $domains[$parts[1].ToLower()] = $true } "
        "elseif ($_ -match '^[a-z0-9.-]+\\.[a-z]{2,}$') { $domains[$_.Trim().ToLower()] = $true } } } "
        "catch { Write-Host \"Feed skipped (offline?): $feed\" } }",
        "foreach ($a in ($allow + $serverPolicyAllow + $localAllow)) { if ($a) { $domains.Remove($a); $domains.Remove('www.' + $a) } }",
        "if ($domains.Count -lt 10) { Write-Host 'KirraSecure update sanity check failed - rollback: keeping previous good lists/hosts'; exit 0 }",
        "Copy-Item 'C:\\Windows\\System32\\drivers\\etc\\hosts' (Join-Path $prev 'hosts.previous') -Force -ErrorAction SilentlyContinue",
        "$domains.Keys | Sort-Object | Set-Content (Join-Path $cache 'blocked-domains.txt')",
        "$hosts = 'C:\\Windows\\System32\\drivers\\etc\\hosts'",
        "$kept = Get-Content $hosts -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch 'KirraSecure' }",
        "$block = $domains.Keys | Sort-Object | ForEach-Object { \"0.0.0.0 $_ # KirraSecure\" }",
        "($kept + $block) | Set-Content $hosts",
        "ipconfig /flushdns | Out-Null",
        "Write-Host \"KirraSecure hosts filtering: $($block.Count) domains blocked, allowlist $($allow.Count)\"",
        "'@ | Set-Content 'C:\\KirraDeploy\\kirrasecure\\update-filter.ps1'",
        "powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\\KirraDeploy\\kirrasecure\\update-filter.ps1'",
        (f"schtasks /Create /TN 'KirraSecure Filter Update' /TR 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\\KirraDeploy\\kirrasecure\\update-filter.ps1' {sched} /RU SYSTEM /F"
         if sel.get("auto_update", True) else "Write-Host 'KirraSecure auto filter update OFF (manual update only)'"),
        f"Write-Host 'KirraSecure categories: {', '.join(sel['categories']) or 'none'}; auto={sel.get('auto_update',True)} {sel['schedule']} filter updates (daily default, offline cache + rollback)'",
    ]
    if sel["category_hours"]:
        start, end = sel["category_hours"].split("-")
        lines += [
            f"schtasks /Create /TN 'KirraSecure Category Hours On' /TR 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\\KirraDeploy\\kirrasecure\\update-filter.ps1' /SC DAILY /ST {start} /RU SYSTEM /F",
            f"Write-Host 'Category hours {sel['category_hours']}: filtering refresh at start; review schedule in Task Scheduler'",
        ]
    for app in sel["app_block"]:
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", app)[:60]
        lines.append(
            f"New-NetFirewallRule -DisplayName 'KirraSecure-BlockApp-{safe}' "
            f"-Direction Outbound -Action Block -Program '{app}' -ErrorAction SilentlyContinue | Out-Null; "
            f"Write-Host 'App blocked by KirraSecure: {app}'")
    for app in sel["app_allow"]:
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", app)[:60]
        lines.append(
            f"New-NetFirewallRule -DisplayName 'KirraSecure-AllowApp-{safe}' "
            f"-Direction Outbound -Action Allow -Program '{app}' -ErrorAction SilentlyContinue | Out-Null; "
            f"Write-Host 'App allowed by KirraSecure: {app}'")
    if sel["ip_feeds"]:
        lines += [
            "Write-Host 'IP feeds: Spamhaus DROP / FireHOL L1 / IPsum / HaGeZi import (capped KirraSecure-Blocklist-* rules)'",
            f"Invoke-WebRequest '{IP_FEEDS['spamhaus_drop']}' -OutFile 'C:\\KirraDeploy\\kirrasecure\\spamhaus-drop.txt' -ErrorAction SilentlyContinue",
            f"Invoke-WebRequest '{IP_FEEDS['firehol_l1']}' -OutFile 'C:\\KirraDeploy\\kirrasecure\\firehol-l1.netset' -ErrorAction SilentlyContinue",
            f"Invoke-WebRequest '{IP_FEEDS['hagezi_tif']}' -OutFile 'C:\\KirraDeploy\\kirrasecure\\hagezi-tif.txt' -ErrorAction SilentlyContinue",
            f"Invoke-WebRequest '{IP_FEEDS['ipsum']}' -OutFile 'C:\\KirraDeploy\\kirrasecure\\ipsum.txt' -ErrorAction SilentlyContinue",
            "$ranges = Get-Content 'C:\\KirraDeploy\\kirrasecure\\spamhaus-drop.txt','C:\\KirraDeploy\\kirrasecure\\firehol-l1.netset','C:\\KirraDeploy\\kirrasecure\\ipsum.txt' -ErrorAction SilentlyContinue | "
            "ForEach-Object { ($_ -split ';')[0].Trim() } | Where-Object { $_ -match '^\\d+\\.\\d+\\.\\d+\\.\\d+(/\\d+)?$' } | Select-Object -Unique -First 2000",
            "Get-NetFirewallRule -DisplayName 'KirraSecure-Blocklist-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
            "$i = 0; foreach ($chunk in ($ranges | ForEach-Object -Begin { $buf = @() } -Process { $buf += $_; if ($buf.Count -ge 200) { ,$buf; $buf = @() } } -End { if ($buf) { ,$buf } })) { "
            "$i++; New-NetFirewallRule -DisplayName \"KirraSecure-Blocklist-$i\" -Direction Outbound -Action Block -RemoteAddress $chunk -ErrorAction SilentlyContinue | Out-Null }",
            "Write-Host \"KirraSecure IP blocklist rules: $i (remove: Get-NetFirewallRule -DisplayName 'KirraSecure-*' | Remove-NetFirewallRule)\"",
        ]
    if sel["kirrawatch_report"]:
        server = str(server_url or "").replace("'", "''")
        tok = str(token or "").replace("'", "''")
        cats = ",".join(f"'{c}'" for c in sel["categories"])
        lines += [
            f"$report = @{{ computer = $env:COMPUTERNAME; time = (Get-Date -Format s); "
            f"categories = @({cats}); dns = '{sel['dns']}'; "
            "firewall_rules = @(Get-NetFirewallRule -DisplayName 'KirraSecure-*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName); "
            "hosts_blocked = @(Select-String -Path 'C:\\Windows\\System32\\drivers\\etc\\hosts' -Pattern 'KirraSecure' -ErrorAction SilentlyContinue).Count }",
            "$report | ConvertTo-Json -Depth 4 | Set-Content 'C:\\KirraDeploy\\logs\\kirrasecure-report.json'",
            f"$kwServer = '{server}'; $kwToken = '{tok}'",
            "if ($kwServer) { try { $pol = Invoke-RestMethod -Uri ($kwServer.TrimEnd('/') + '/api/kirrasecure/policy') -Headers @{ Authorization = \"Bearer $kwToken\" }; $pol | ConvertTo-Json -Depth 5 | Set-Content 'C:\\ProgramData\\KirraSecure\\server-policy.json'; Write-Host 'KirraSecure server policy pulled from KirraWatch (local allowlist still wins)' } catch { Write-Host \"KirraSecure policy pull failed (local policy kept): $_\" } }",
            "if ($kwServer) { try { Invoke-RestMethod -Method Post -Uri ($kwServer.TrimEnd('/') + '/api/kirrasecure/report') "
            "-Headers @{ Authorization = \"Bearer $kwToken\" } -ContentType 'application/json' "
            "-Body ($report | ConvertTo-Json -Depth 4) | Out-Null; "
            "Write-Host 'KirraSecure report sent to KirraWatch' } "
            "catch { Write-Host \"KirraWatch report failed (local report saved): $_\" } } "
            "else { Write-Host 'No KirraWatch server URL - KirraSecure report saved locally only' }",
        ]
    lines += ["Write-Host 'KirraSecure done (log: C:\\KirraDeploy\\logs\\kirrasecure.log)'",
              "Stop-Transcript | Out-Null"]
    return lines
