#!/usr/bin/env python3
"""Render SAMPLE portal screenshots for Help/docs (mock data only).

No browser is available in the build sandbox, so these are faithful
renderings of the real portal markup/colours/text with sample data,
labelled SAMPLE on every image. No real passwords, tokens or hosts:
device is the LAN sample name ashi-VM-mint (192.168.11.9).
Re-run: python3 docs/generate_screenshots.py
"""
import os, textwrap
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")
os.makedirs(OUT, exist_ok=True)
W, H = 1240, 800
BG, CARD, INK, MUTED, GOLD, PURPLE, RED, GREEN, AMBER = (
    "#17102b", "#241a45", "#f4f1ff", "#b9aede", "#f2c14e", "#57439a",
    "#e5484d", "#3ddc84", "#b8860b")
F = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
FB = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

def font(size, bold=False):
    return ImageFont.truetype(FB if bold else F, size)

class Shot:
    def __init__(self, title, subtitle):
        self.img = Image.new("RGB", (W, H), BG)
        self.d = ImageDraw.Draw(self.img)
        self.d.rectangle([0, 0, W, 86], fill="#2d1f57")
        self.d.rectangle([0, 86, W, 89], fill=GOLD)
        self.d.rounded_rectangle([28, 18, 78, 68], 12, fill=PURPLE)
        self.d.text((53, 43), "K", font=font(30, True), fill=GOLD, anchor="mm")
        self.d.text((96, 20), "KirraWatch", font=font(30, True), fill=GOLD)
        self.d.text((96, 56), "Enterprise-grade SIEM / SOC, simplified", font=font(15), fill=MUTED)
        self.d.text((W - 28, 24), title, font=font(24, True), fill=INK, anchor="ra")
        self.d.text((W - 28, 56), subtitle, font=font(15), fill=MUTED, anchor="ra")
        self.y = 116
    def card(self, x, y, w, h, title=None):
        self.d.rounded_rectangle([x, y, x + w, y + h], 14, fill=CARD, outline="#3a2d66", width=2)
        if title:
            self.d.text((x + 20, y + 16), title, font=font(21, True), fill=INK)
        return y + (54 if title else 20)
    def text(self, x, y, s, size=17, bold=False, color=INK, width=72, leading=24):
        for line in textwrap.wrap(s, width) or [""]:
            self.d.text((x, y), line, font=font(size, bold), fill=color)
            y += leading
        return y
    def badge(self, x, y, s, color=PURPLE):
        w = int(self.d.textlength(s, font=font(14, True))) + 24
        self.d.rounded_rectangle([x, y, x + w, y + 28], 14, fill=color)
        self.d.text((x + w / 2, y + 14), s, font=font(14, True), fill="#ffffff", anchor="mm")
        return x + w + 10
    def button(self, x, y, s, primary=False):
        w = int(self.d.textlength(s, font=font(16, primary))) + 34
        self.d.rounded_rectangle([x, y, x + w, y + 42], 10,
                                 fill=GOLD if primary else "#2d1f57",
                                 outline=PURPLE, width=2)
        self.d.text((x + w / 2, y + 21), s, font=font(16, primary),
                    fill="#241a45" if primary else INK, anchor="mm")
        return x + w + 12
    def callout(self, n, x, y):
        self.d.ellipse([x - 17, y - 17, x + 17, y + 17], fill=RED, outline="#ffffff", width=3)
        self.d.text((x, y), str(n), font=font(18, True), fill="#ffffff", anchor="mm")
    def check(self, x, y, s, done=True):
        self.d.rounded_rectangle([x, y, x + 24, y + 24], 5, outline=GOLD, width=2,
                                 fill=GREEN if done else CARD)
        if done:
            self.d.text((x + 12, y + 12), "✓", font=font(17, True), fill="#10240f", anchor="mm")
        self.d.text((x + 36, y + 1), s, font=font(16), fill=INK)
        return y + 38
    def save(self, name, caption):
        self.d.rectangle([0, H - 46, W, H], fill="#0f0a20")
        self.d.text((24, H - 32), "SAMPLE screenshot — mock data only · " + caption,
                    font=font(15, True), fill=GOLD)
        path = os.path.join(OUT, name)
        self.img.save(path, optimize=True)
        print(path)

AGENT = "KirraWatch Agent — ashi-VM-mint (192.168.11.9)"

# 1 warning
s = Shot("Overview", "Warnings in plain English")
y = s.card(40, 116, 1160, 150, "Protected — please review")
s.d.ellipse([64, y + 4, 92, y + 32], fill=GOLD)
y = s.text(108, y, "Action needed? YES — review amber warnings below, not an emergency.", 18, True)
y = s.text(64, y + 8, "Most events came from device ashi-VM-mint. Blocked = stopped by firewall (good).", 16, False, MUTED, 92)
y = s.card(40, 292, 1160, 300, "Warnings — click Investigate")
x = s.badge(64, y, "AMBER", AMBER); s.d.text((x, y + 3), "Serious vulnerabilities need patching", font=font(20, True), fill=INK)
y = s.text(64, y + 48, f"12 high/critical vulnerability event(s) (CVE/patch) in 24h, mostly {AGENT}.", 17, False, INK, 94)
y = s.text(64, y + 8, "Suggested action: Patch/update the named device first (Investigate > Patch now), then re-check.", 16, False, MUTED, 94)
s.button(64, y + 16, "Investigate — devices, IPs, timeline, evidence", True)
s.callout(1, 64, 292); s.callout(2, 64, y + 16)
s.text(40, 624, "1  Read the warning: which device agent, what happened, suggested action.   2  Click Investigate — no manual hunting.", 16, True, GOLD, 110)
s.save("01-warning.png", "warning names the device agent")

# 2 investigate
s = Shot("Investigate", "Devices, IPs, timeline, evidence")
y = s.card(40, 116, 1160, 470, "Investigation — Serious vulnerabilities need patching")
y = s.text(64, y, "Verdict: Review named device(s); expected activity = close, unknown = block + scan.", 17, True, INK, 94)
x = 64
for b in ["12 events / 24h", "0 blocked", "12 allowed", "max severity 9"]:
    x = s.badge(x, y + 8, b)
y += 58
y = s.text(64, y, "Devices involved (agent named by device, IP underneath in evidence)", 18, True, GOLD)
y = s.text(64, y + 6, f"{AGENT} · 12 events · max sev 9 · first/last seen today", 17)
y = s.text(64, y + 10, "Evidence: openssl, linux-image-generic, curl updates pending (sample). Timeline shows bursts per hour.", 16, False, MUTED, 94)
x = 64; y += 26
x = s.button(x, y, "Open in Events / Hunt"); x = s.button(x, y, "Create Case from this")
s.button(x, y, "Patch now (sample)", True)
s.callout(1, 64, 116); s.callout(2, x, y)
s.text(40, 624, "1  Confirm the device agent + evidence.   2  Patch now, or Create Case if a human must follow up first.", 16, True, GOLD, 110)
s.save("02-investigate.png", "investigation evidence before patching")

# 3 patch consent
s = Shot("Cases", "Auto-patch with consent (sample)")
y = s.card(40, 116, 1160, 500, "Auto-patch (Phase 1 SAMPLE) — Patch now with consent")
x = s.badge(64, y, "SAMPLE — patches nothing on any real device yet", AMBER); y += 48
y = s.text(64, y, AGENT, 19, True, GOLD)
y = s.text(64, y + 8, "Consent for this device only. Re-confirm every 90 days. Revoke anytime.", 16, False, MUTED)
for label, on in [("Patch this once", True), ("Always security updates", False), ("Always all updates", False)]:
    s.d.ellipse([64, y + 2, 86, y + 24], outline=GOLD, width=2, fill=GOLD if on else CARD)
    s.d.text((100, y), label, font=font(18, on), fill=INK); y += 42
y = s.check(64, y + 6, "Ask before reboot (always separate)", True)
y = s.text(64, y + 8, "Maintenance window (optional): Sun 2–4am", 16, False, MUTED)
s.button(64, y + 18, "Save consent & Patch now (sample)", True)
s.callout(1, 64, 116); s.callout(2, 64, y + 18)
s.text(40, 648, "1  Choose once vs always for THIS device.   2  Save consent — step-up confirmation is next.", 16, True, GOLD, 110)
s.save("03-patch-consent.png", "consent choices per device")

# 4 confirm it's you
s = Shot("Cases", "Confirm it's you")
y = s.card(220, 150, 800, 430, "Confirm it's you — privileged task")
y = s.text(256, y, f"Patching by {AGENT} needs your confirmation. No separate master password.", 17, False, INK, 62)
for label in ["KirraWatch password  ••••••••", "Authenticator code (if 2FA on)  ••••••"]:
    s.d.rounded_rectangle([256, y + 14, 900, y + 62], 9, fill=BG, outline=PURPLE, width=2)
    s.d.text((274, y + 27), label, font=font(17), fill=MUTED); y += 78
y = s.text(256, y + 16, "Elevation lasts 5 minutes and is audit-logged. Never approve a prompt you did not start.", 16, True, GOLD, 62)
s.button(256, y + 18, "Confirm & continue", True)
s.callout(1, 220, 150); s.callout(2, 256, y + 18)
s.text(40, 648, "1  Ladder: passkey if enrolled, else password + TOTP, else full login credentials (next screenshot).   2  Continue only if you started this patch.", 16, True, GOLD, 110)
s.save("04-confirm-its-you.png", "step-up confirmation, password masked")

# 5 dry-run
s = Shot("Cases", "Dry-run — exact packages first")
y = s.card(40, 116, 1160, 430, "Check packages (dry-run)")
y = s.text(64, y, f"{AGENT} — exact packages (dry-run, sample):", 18, True, GOLD, 94)
x = 64; y += 18
for p in ["openssl", "linux-image-generic", "curl"]:
    x = s.badge(x, y, p)
y += 62
y = s.text(64, y, "These example packages would come from the device's own apt simulation before you confirm. Nothing is patched in a dry-run.", 17, False, INK, 94)
y = s.text(64, y + 10, "linux-image-generic means a reboot will be needed afterwards — separate confirmation, never automatic.", 16, True, GOLD, 94)
s.button(64, y + 22, "Patch now (sample)", True); s.button(360, y + 22, "Cancel")
s.callout(1, 64, 116); s.callout(2, 64, y + 22)
s.text(40, 624, "1  Read the exact package list.   2  Patch only if the list and device are expected.", 16, True, GOLD, 110)
s.save("05-dry-run.png", "dry-run package list before confirm")

# 6 case checklist
s = Shot("Cases", "Patch case checklist")
y = s.card(40, 116, 1160, 540, f"Case #7 — Patch security updates — {AGENT}")
x = s.badge(64, y, "waiting_reboot", AMBER); x = s.badge(x, y, "high", RED); y += 52
for label, done in [
    ("Consent confirmed for this device", True),
    ("Dry-run packages checked — exact list shown", True),
    ("Patching completed by the device agent", True),
    ("Re-scan verified: 0 security updates pending", True),
    ("Reboot completed if required (separate confirmation)", False),
    ("Device healthy and reporting after patching", False),
    ("Close only when verified; reopen if updates return", False)]:
    y = s.check(64, y, label, done)
y = s.text(64, y + 8, "Auto-closes only when every guard passes. Failure/reboot waiting keeps the case open.", 16, True, GOLD, 94)
s.callout(1, 40, 116)
s.text(40, 688, "1  Ticked = done by agent/verified. Unticked reboot = your confirmation is still needed.", 16, True, GOLD, 110)
s.save("06-case-checklist.png", "normalised patch checklist")

# 7 agent actions
s = Shot("Cases", "Agent Actions log")
y = s.card(40, 116, 1160, 500, "Agent Actions log — every patch/action by agents")
y = s.text(64, y, "This week: 3 packages patched on 1 device, 0 auto-closed, 1 reboot waiting (sample).", 17, True, INK, 94)
rows = [
    ("completed_reboot_pending", f"{AGENT}: Patched 3 security update(s), reboot needed — approved by Rasel"),
    ("consent_granted", f"{AGENT}: Patch consent always security (approved by Rasel)"),
    ("blocked", f"{AGENT}: Patch blocked — consent covers security only"),
]
y += 16
for status, headline in rows:
    s.badge(64, y, status, AMBER if "pending" in status else PURPLE)
    y = s.text(64, y + 40, headline, 16, False, INK, 96)
    y = s.text(64, y + 2, "Expand for job, consent, who confirmed, packages, result, reboot, case.", 14, False, MUTED, 96)
    y += 18
s.callout(1, 40, 116)
s.text(40, 648, "1  Plain-English headline first; expand any row for full detail. Failed/blocked are logged too.", 16, True, GOLD, 110)
s.save("07-agent-actions.png", "every agent action logged")

# 8 reboot popup
s = Shot("Overview", "Reboot confirmation popup")
s.d.rounded_rectangle([240, 140, 1000, 650], 18, fill=CARD, outline=GOLD, width=3)
y = s.text(280, 176, "Reboot confirmation needed", 26, True, GOLD, 60)
y = s.text(280, y + 8, f"{AGENT} patched 3 package(s) (openssl, linux-image-generic, curl) and needs a reboot to finish. Nothing reboots until you confirm.", 17, False, INK, 62)
y = s.text(280, y + 10, "Waiting: 2.0 hour(s) · Case #7 · Sample — confirming does not reboot a real device.", 16, False, MUTED, 62)
for label in ["Confirm it's you: KirraWatch password  ••••••••", "Authenticator code (if 2FA on)  ••••••"]:
    s.d.rounded_rectangle([280, y + 12, 940, y + 58], 9, fill=BG, outline=PURPLE, width=2)
    s.d.text((296, y + 24), label, font=font(16), fill=MUTED); y += 66
x = 280; y += 22
x = s.button(x, y, "Reboot now (sample)", True); x = s.button(x, y, "Snooze 1h")
x = s.button(x, y, "Tonight"); s.button(x, y + 58, "Later"); s.button(430, y + 58, "Open Case")
s.callout(1, 240, 140); s.callout(2, 280, y)
s.text(40, 688, "1  Check device + why.   2  Reboot now needs Confirm it's you; snooze keeps Action Needed open.", 16, True, GOLD, 110)
s.save("08-reboot-popup.png", "reboot popup choices")

# 9 action needed
s = Shot("Overview", "Action Needed list")
y = s.card(40, 116, 1160, 470, "Action Needed — confirmations waiting  [1]")
s.d.rounded_rectangle([64, y + 6, 1136, y + 230], 12, fill="#1d1438", outline=RED, width=2)
yy = s.text(88, y + 24, AGENT, 19, True, GOLD, 88)
x = s.badge(88, yy + 4, "waiting 2.0 hour(s)", AMBER); s.badge(x, yy + 4, "Case #7")
yy = s.text(88, yy + 48, "Needs a reboot to finish patching. Nothing reboots until you confirm.", 17, False, INK, 88)
s.button(88, yy + 16, "Confirm reboot…", True); s.button(360, yy + 16, "Open Case")
y = s.text(64, y + 262, "Badge count also shows on the Cases tab. Snoozed items stay listed; age keeps counting.", 16, False, MUTED, 94)
s.callout(1, 40, 116)
s.text(40, 648, "1  Work the list oldest first. Age escalates in the weekly report until resolved.", 16, True, GOLD, 110)
s.save("09-action-needed.png", "persistent pending list with age")

# 10 weekly report
s = Shot("Report", "Weekly report")
y = s.card(40, 116, 1160, 520, "Weekly Security Report — Agent actions (7 days)")
y = s.text(64, y, "Plain English: Agents did 5 logged action(s): 3 package(s) patched across 1 device, 0 patch case(s) auto-closed, 1 reboot waiting approval (sample).", 17, True, INK, 94)
y += 14
for line in [
    f"Patches per device: {AGENT}: 3",
    "Auto-closed verified: 0 · Failures/blocked: 1 · Consent changes: 1",
    f"Action Needed: {AGENT} reboot waiting 2.0 hour(s), Case #7",
    "Essential Eight patching evidence: consent, signed job, re-scan, reboot decision, audit.",
]:
    y = s.text(64, y, "•  " + line, 16, False, INK, 94); y += 8
s.button(64, y + 18, "Download PDF", True); s.button(300, y + 18, "Text report")
s.callout(1, 40, 116)
s.text(40, 688, "1  Review weekly: pending reboots, failures, auto-closed cases, consent changes.", 16, True, GOLD, 110)
s.save("10-weekly-report.png", "weekly agent actions section")

# 11 no-MFA fallback
s = Shot("Cases", "Confirm it's you — no TOTP/passkey yet")
y = s.card(180, 130, 880, 500, "Confirm it's you — re-enter login credentials")
s.d.rounded_rectangle([216, y + 4, 1024, y + 118], 12, fill="#45351c", outline=AMBER, width=2)
yy = s.text(240, y + 18, "Warning: No TOTP or passkey is set up yet. Re-enter your full login credentials to confirm. Please set up TOTP or a passkey in Settings > Security — strongly recommended before always-consent or rebooting.", 16, True, INK, 72)
y = yy + 26
for label in ["Username (not case-sensitive)  Rasel", "Password (case-sensitive)  \u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022"]:
    s.d.rounded_rectangle([216, y + 8, 1024, y + 56], 9, fill=BG, outline=PURPLE, width=2)
    s.d.text((234, y + 21), label, font=font(17), fill=MUTED); y += 72
y = s.text(216, y + 10, "No separate master password. Failed tries lock out like login (5 in 15 minutes). Elevation 5 minutes; audit records method: credentials fallback.", 16, False, GOLD, 74)
y = s.text(216, y + 8, "Policy 'Require MFA for privileged actions' ON: always-consent + Reboot now blocked until MFA enrolled; one-time patch still works this way.", 16, False, MUTED, 74)
s.button(216, y + 16, "Confirm & continue", True); s.button(520, y + 16, "Set up TOTP / passkey")
s.callout(1, 180, 130); s.callout(2, 216, y + 16)
s.text(40, 688, "1  Type username + password fresh (sample, masked).   2  Then set up MFA so next time is passkey or password + code.", 16, True, GOLD, 110)
s.save("11-no-mfa-fallback.png", "no-MFA credential re-entry fallback with setup warning")

# 12 floating menu dock
s = Shot("Overview", "Floating menu — from anywhere")
y = s.card(40, 116, 760, 190, "Protected — please review")
y = s.text(64, y, "Amber warning: patching needed on the named device agent.", 17, True, INK, 58)
y = s.text(64, y + 8, "Scroll down any page — the dock stays bottom-right.", 16, False, MUTED, 58)
y = s.card(40, 336, 760, 300, "Warnings — click Investigate")
y = s.text(64, y, f"12 vulnerability event(s), mostly {AGENT}.", 16, False, INK, 58)
s.button(64, y + 16, "Investigate", True)
# menu panel
mx, my, mw = 836, 116, 364
s.d.rounded_rectangle([mx, my, mx + mw, my + 420], 16, fill="#241a45", outline=PURPLE, width=2)
s.d.text((mx + 20, my + 16), "Menu", font=font(21, True), fill=GOLD)
s.d.text((mx + mw - 20, my + 14), "×", font=font(24, True), fill=INK, anchor="ra")
items = [("⚠  Action Needed (1)", False, True), ("Overview", True, False),
         ("Events / Hunt", False, False), ("Cases", False, False),
         ("Agent Actions", False, False), ("Report", False, False),
         ("Integrations", False, False), ("Settings", False, False), ("Help ?", False, False)]
yy = my + 58
for label, on, badge in items:
    if on:
        s.d.rounded_rectangle([mx + 10, yy, mx + mw - 10, yy + 40], 10, fill=GOLD)
    s.d.text((mx + 22, yy + 9), label, font=font(17, on or badge),
             fill="#241a45" if on else INK)
    if badge:
        s.d.ellipse([mx + mw - 52, yy + 8, mx + mw - 24, yy + 36], fill=RED)
        s.d.text((mx + mw - 38, yy + 22), "1", font=font(15, True), fill="#ffffff", anchor="mm")
    yy += 40
# dock buttons bottom-right, stacked vertically like the real dock
for i, label in enumerate(["⚠ Action  [1]", "↑ Top", "☰ Menu"]):
    by = 548 + i * 46
    s.d.rounded_rectangle([1048, by, 1200, by + 40], 20, fill="#2d1f57", outline=PURPLE, width=2)
    s.d.text((1124, by + 20), label, font=font(14, True), fill=INK, anchor="mm")
s.callout(1, mx, my); s.callout(2, 1048, 548); s.callout(3, 1048, 594)
s.text(40, 688, "1  Action Needed first in menu, count badge (greyed at 0).   2  Action button jumps to pending list.   3  Top after scrolling; Menu from anywhere, Esc/outside closes.", 15, True, GOLD, 112)
s.save("12-floating-menu.png", "floating dock menu, Action Needed first")

# 13 windows patch dry-run
s = Shot("Cases", "Windows patch — dry-run first (sample)")
y = s.card(40, 116, 1160, 520, "Auto-patch — KirraWatch Agent — HomeHUB (192.168.11.160)")
x = s.badge(64, y, "SAMPLE — patches nothing yet", AMBER)
x = s.badge(x, y, "Windows Update security"); y += 52
for kb, title, size, reboot in [
    ("KB5034441", "2026-01 Cumulative Update for Windows 11 (security)", "420 MB", "reboot"),
    ("KB5034123", "Security Update for Microsoft Defender Antivirus", "180 MB", "no reboot")]:
    y = s.text(64, y, f"{kb} — {title} · {size} · {reboot}", 17, True, INK, 94); y += 6
y = s.text(64, y + 6, "Disk precheck: 7.2 GB free on C:, needs about 2.6 GB. Low free space — patch can proceed, free space soon / bigger drive recommended. Below the limit it BLOCKS.", 16, True, GOLD, 94)
y = s.text(64, y + 8, "Restore point created first where System Protection is on. Consent: once / always security / always all; winget app updates are a separate consent. Signed allowlisted job only — no arbitrary PowerShell from the portal. SYSTEM executor split from reporter.", 16, False, MUTED, 94)
x = 64; y += 16
x = s.button(x, y, "Save consent & Patch now (sample)", True); s.button(x, y, "Cancel")
s.callout(1, 40, 116); s.callout(2, 64, y)
s.text(40, 688, "1  Check KB list + disk warning for THIS device.   2  Confirm it's you, then patch; reboot stays separate in Action Needed.", 15, True, GOLD, 112)
s.save("13-windows-patch.png", "Windows KB dry-run, disk precheck, restore point")

# 14 desktop build
s = Shot("Build", "Build-KirraWatchAgent.cmd — one command")
y = s.card(40, 116, 1160, 520, "PowerShell — agent\\windows-installer")
lines = [
    (".\\Build-KirraWatchAgent.cmd", True, GOLD),
    ("Python: Python 3.12.x  ·  Inno Setup 6  ·  WiX 5.0.2 (pinned)", False, INK),
    ("Building KirraWatchAgent.exe + KirraWatchAgentSetup.exe ...", False, MUTED),
    ("Build finished. Installers (version 0.2.0):", True, INK),
    ("  Output\\KirraWatchAgent-Setup-0.2.0.exe  25,xxx,xxx bytes  SHA256 AB12...", False, INK),
    ("  Output\\KirraWatchAgent-0.2.0.msi        24,xxx,xxx bytes  SHA256 CD34...", False, INK),
    ("Next: install/upgrade (keeps server+token), verify in portal,", False, MUTED),
    ("SmartScreen unsigned: More info -> Run anyway (trusted build only).", False, GOLD),
]
for text, bold, color in lines:
    y = s.text(64, y, text, 17, bold, color, 96); y += 10
s.callout(1, 40, 116)
s.text(40, 688, "1  One command installs deps via winget, builds EXE+MSI, verifies sizes + SHA256. No token/password in script.", 15, True, GOLD, 112)
s.save("14-build-windows.png", "one-command desktop EXE+MSI build")

# 15 notifications
s = Shot("Settings", "Notifications — email, Telegram, webhook")
y = s.card(40, 116, 1160, 520, "Notifications — email, Telegram, webhook")
y = s.text(64, y, "Email (SMTP wizard): Gmail preset smtp.gmail.com:587 STARTTLS · App Password •••••••• (saved, encrypted) · recipients you@example.com", 16, True, INK, 96)
x = 64; y += 10; x = s.button(x, y, "Send test email", True); y += 58
y = s.text(64, y, "Telegram: bot token •••••••• (saved, encrypted) · chat ID 123456789 · weekly report arrives as PDF document", 16, True, INK, 96)
x = 64; y += 10; x = s.button(x, y, "Send Telegram test"); y += 58
y = s.text(64, y, "Webhook: Discord/Slack/Teams/n8n URL · optional HMAC signing secret •••••••• · WhatsApp planned official Business API only", 16, False, MUTED, 96)
y += 8
for label in ["Critical alert", "Action Needed", "Case created/closed", "Patch done/failed", "Weekly report Mon 08:00 — Email PDF + Telegram PDF + Webhook link"]:
    y = s.check(64, y, label, True)
y = s.text(64, y + 2, "Queue retries; dedupe + rate-limit stop spam. Sends/failures in Agent Actions.", 15, True, GOLD, 96)
s.callout(1, 40, 116); s.callout(2, 64, 230)
s.text(40, 700, "1  Pick channels + events.   2  Test each channel; secrets masked/encrypted.", 15, True, GOLD, 112)
s.save("15-notifications.png", "notifications settings, secrets masked")

# 16 universal logs
s = Shot("Integrations", "Universal log receiver — any device log")
y = s.card(40, 116, 1160, 520, "Monitor any firewall, router or server log in plain English")
y = s.text(64, y, "Investigate · Cases · Agent Actions · Auto-patch · Weekly report — same for every source.", 18, True, GOLD, 94)
rows = [
    ("Syslog UDP/TCP 5514", "RFC3164 + RFC5424 · CEF · LEEF · key=value · JSON · XML · CSV auto-detect"),
    ("Flow UDP 2055 / 6343", "NetFlow v5/v9 + IPFIX · sFlow sampled (estimate)"),
    ("SNMP traps UDP 1162", "Link/hardware status · community string never stored"),
    ("API / file import", "POST /api/ingest — JSON, NDJSON, CSV, XML, plain lines + token"),
]
y += 10
for title, detail in rows:
    x = s.badge(64, y, title, PURPLE)
    y = s.text(64, y + 38, detail, 16, False, INK, 96)
    y += 12
y = s.text(64, y + 4, "Normalised: device · user · source/destination · action · category (DNS/DHCP/VPN/RADIUS/web/email/EDR) · severity · plain explanation. Unknown format kept raw + searchable — never dropped.", 16, True, GOLD, 96)
s.callout(1, 40, 116)
s.text(40, 688, "1  Point any device at KirraWatch — no brand to pick. LAN only, allowlist + rate limit available.", 15, True, GOLD, 112)
s.save("16-universal-logs.png", "universal log receiver, sample data")


# 17 OS logs + ticketing
s = Shot("OS Logs", "Every device timeline in plain English")
y = s.card(40, 116, 1160, 520, "OS Logs — Windows · Linux · macOS live · Android/iOS import")
y = s.text(64, y, "Weekly: 1,248 OS events · Windows 612 · Linux 501 · macOS 120 · Android 15 · 3 serious. Top: authentication, service, patch.", 16, True, GOLD, 96)
rows = [
    ("demo-office-pc · Windows", "Security · Event 4625 — Failed logon, user rasel. Check whether expected.  [Investigate] [Create Case]"),
    ("demo-server · Linux", "sshd — Failed SSH password for admin. Repeated failures need a Case."),
    ("demo-mac · macOS", "Unified Log authd — authentication event. Apple may redact private values."),
    ("demo-phone · Android", "Imported logcat — app crashed (fatal exception). Import/health only, no live stream."),
]
y += 8
for title, detail in rows:
    x = s.badge(64, y, title, PURPLE)
    y = s.text(64, y + 38, detail, 16, False, INK, 96); y += 10
y = s.text(64, y + 2, "Ticketing: job complete / case created+closed / critical / weekly OS logs -> your ticketing email or webhook, PDF/CSV attach, queue+retry, Agent Actions log.", 16, True, GOLD, 96)
s.callout(1, 40, 116)
s.text(40, 688, "1  Filter OS/device, search user or Event ID, Investigate or Create Case from any row.", 15, True, GOLD, 112)
s.save("17-os-logs.png", "OS Logs timeline + ticketing, sample data")

# 18 ISO first-boot shell branding
s = Shot("ISO first boot", "Shell branding — logo, version, hostname, portal IP")
y = s.card(40, 116, 1160, 520, "KirraWatch ISO (sample scaffold — no ISO published yet)")
lines = [
 "        .-========-.",
 "       /  KirraWatch \\        KirraWatch 0.3.0",
 "      |   (o)  eye   |       Monitor any firewall, router or",
 "       \\  \\__/  / /        server log in plain English",
 "  ============================================================",
 "   Hostname   : kirrawatch-demo",
 "   Web portal : http://192.0.2.29:8767/  (HTTPS kirrawatch.local:9443)",
 "   Syslog/flow: 5514 / NetFlow 2055 / sFlow 6343 / SNMP 1162",
 "   First open : create admin (no default password), TOTP/passkey",
 "   Agent enrol: Integrations > KirraWatch Agent > token",
 "   Optional   : Wazuh / KirraNAS / Backup / Gate / NVR (user choice)",
]
for ln in lines:
    y = s.text(64, y, ln, 17, False, INK, 110, 30)
y = s.text(64, y + 4, "Same Debian live-build base as KirraNAS. amd64 first; i386 KirraWatch-only lite. SHA256 + VM test before any release claim.", 16, True, GOLD, 96)
s.callout(1, 40, 116)
s.text(40, 688, "1  Boot ISO, read banner IP, open portal, setup wizard. Sample only — ISO not built yet.", 15, True, GOLD, 112)
s.save("18-iso-first-boot.png", "ISO first-boot shell banner, sample data")

# 20 apps + alert decisions + log forwarder
s = Shot("Apps", "Unused/rubbish suggestions - you confirm")
y = s.card(40, 116, 1160, 520, "Installed Apps - suggestions only, never auto-uninstall")
y = s.text(64, y, "214 apps, 48,210 MB total. 9 likely unused/rubbish; about 6,340 MB reclaimable if you confirm removal.", 16, True, GOLD, 96)
rows = [
    ("92  Old Toolbar Helper", "demo-office-pc - 840 MB - not used 410 days - starts at logon - bundled toolbar name  [Keep] [Ignore] [Review later] [Remove confirmed]"),
    ("71  Trial Registry Cleaner", "demo-office-pc - 1,250 MB - publisher unknown - trial/cleaner  [Keep] [Ignore] [Review later] [Remove confirmed]"),
    ("18  Office Suite", "demo-office-pc - used yesterday - looks in use  [Keep]"),
]
y += 8
for title, detail in rows:
    x = s.badge(64, y, title, RED if title.startswith("92") else AMBER if title.startswith("71") else GREEN)
    y = s.text(64, y + 38, detail, 15, False, INK, 100); y += 8
y = s.text(64, y + 2, "Alert decision: Confirm / False alarm / Ignore-suppress (scope device+category, 30 days) / Resolve / Reopen - audited, events stay searchable.", 16, True, INK, 96)
y = s.text(64, y + 4, "Log Forwarder: gateway one SIEM destination -> KirraWatch once -> fan-out CEF/UDP, JSON/HTTPS webhook, syslog/TLS. Queue+retry, test, Agent Actions.", 16, True, GOLD, 96)
s.callout(1, 40, 116)
s.text(40, 688, "1  Work the list before imaging: confirm each app, uninstall in the OS, re-run inventory.", 15, True, GOLD, 112)
s.save("20-apps-alerts-forwarder.png", "apps suggestions, alert decisions, log forwarder")

# 24 grouped searchable dropdowns
s = Shot("Dropdowns", "Grouped searchable fields - type or pick")
y = s.card(40, 116, 1160, 520, "OS Logs - Device: type or pick (counts from live data)")
y = s.text(64, y, "Device [ demo-office-pc                    ] [star]   Category [ authentication ]   Search user/Event ID [ 4625 ]", 16, True, GOLD, 100)
rows = [
    ("All devices (3)", "clear filter - show every device"),
    ("STAR Favourites / Recent", "demo-office-pc - saved in this browser only"),
    ("Windows - reporting", "demo-office-pc (1,248 events) - demo-laptop (312)"),
    ("Linux - reporting", "demo-server (986) - demo-nas (540)"),
    ("Other / unknown - stale", "old-printer (12) - last seen over 7 days ago"),
    ("Category: Security", "authentication (492) - malware (18) - vulnerability (44)"),
]
y += 8
for title, detail in rows:
    x = s.badge(64, y, title, PURPLE)
    y = s.text(64, y + 38, detail, 15, False, INK, 100); y += 6
y = s.text(64, y + 2, "Same grouped combobox in Apps status/score, Agent Actions device/action/status, Patching device/platform/scope. Free text allowed; options auto-build from live data - no manual list.", 16, True, GOLD, 96)
s.callout(1, 40, 116)
s.text(40, 688, "1  Type to search, pick a grouped suggestion or All, star favourites. New devices appear on their own.", 15, True, GOLD, 112)
s.save("24-dropdowns.png", "grouped searchable dropdowns, sample data")


print("done", len(os.listdir(OUT)))
