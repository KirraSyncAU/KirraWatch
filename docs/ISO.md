# KirraWatch ISO — sample scaffold (same base as KirraNAS)

![Sample screenshot: ISO first-boot shell banner](screenshots/18-iso-first-boot.png)

**Status: installer config/scripts built; no ISO exists yet.** The build
host used on 28 Dec 2026 had no Debian `live-build` (`lb`) and no QEMU,
and the current KirraNAS 0.3.5 base lives with Arizrah (local copy here is
stale 0.2.1 scaffold) — so this is the honest sample scaffold on the same
Debian live-build base, ready to build on a Debian host / with Arizrah's
base. Do not claim an ISO is published until build + SHA256 + VM test pass.

## Design

- **Base:** Debian 12 bookworm live-build, iso-hybrid, non-free firmware —
  same approach as KirraNAS ISO.
- **Default main app: KirraWatch** (`/opt/kirrawatch`, `kirrawatch.service`,
  portal 8767 → HTTPS 9443, syslog 5514, NetFlow/IPFIX 2055, sFlow 6343,
  SNMP traps 1162).
- **Optional apps, user choice only** (`iso/apps.conf`): Wazuh, KirraNAS,
  KirraBackup, KirraGate, KirraNVR. Not baked as heavy images; selecting
  one adds Docker packages and first-boot offers its installer.
- **Shell branding (KirraNAS style):** `iso/kirrawatch-banner.sh` — logo,
  name, version, hostname, portal IP, syslog/flow ports, first-open steps.
  Installed as login MOTD (`/etc/update-motd.d/99-kirrawatch`), pre-login
  `/etc/issue`, interactive shell (`/etc/profile.d/kirrawatch-banner.sh`)
  and first-boot tty banner.
- **First boot:** banner shows portal IP → setup wizard creates YOUR admin
  (no default password, no baked tokens) → Settings → Security enable
  TOTP 2FA and/or passkey → point syslog/flow senders → Integrations →
  KirraWatch Agent token → enrol Windows/Linux/macOS agents (OS Logs).
- **amd64 first.** i386 feasibility: Debian bookworm live-build can build
  i386 and KirraWatch (Python stdlib) runs there, but Docker/Wazuh and most
  optional apps are amd64-only and RAM is tight — i386 is a KirraWatch-only
  lite image if demand appears, not the first release.

## Build / test

```bash
./build-iso.sh --dry-run        # print config/steps, create nothing
./build-iso.sh --config-only    # write live-build config tree only
sudo apt-get install -y live-build   # Debian build host
sudo ./build-iso.sh             # amd64 ISO + .sha256
iso/vm-test.sh kirrawatch-0.3.0-amd64.iso <sha256>
```

VM test checklist: banner IP → portal HTTPS + CA → setup wizard admin →
TOTP/passkey → syslog test event → flow listening → agent enrol + OS Logs
row → ticketing test. Record SHA256 with the release; verify before USB.

## Safety

LAN only, never port-forward; no default credentials/tokens in the image;
installer never formats a disk without explicit confirmation naming the
disk; optional apps off unless the user selects them.
