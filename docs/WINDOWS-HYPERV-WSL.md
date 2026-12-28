# Kirra on Windows — Hyper-V and WSL

Concept, idea and project management — Rasel Mahmud. MIT © Rasel Mahmud.

Windows users have three honest choices. Pick by job, not by habit:

| Route | KirraWatch | KirraNAS | Best for |
|---|---|---|---|
| Native Windows installer | ✅ Recommended | ❌ Not a NAS OS route | KirraWatch server/agent on a Windows PC |
| **Hyper-V virtual machine** | ✅ Full Linux VM | ✅ **Recommended Windows trial route** | Real test, LAN-visible, separate virtual disks |
| **WSL2** | ⚠️ Trial / small LAN test | ❌ Not for storage pools or production NAS | Quick look, learning, development |

> LAN only. Never port-forward Kirra ports from the internet.

## 1. Hyper-V (recommended for KirraNAS, full KirraWatch)

Requirements: Windows 10/11 Pro, Enterprise or Education (Hyper-V is not
in Windows Home), virtualisation enabled in BIOS/UEFI, enough RAM/disk
(KirraWatch VM: 2 vCPU / 4 GB / 40 GB; KirraNAS trial VM: 2–4 vCPU /
4–8 GB / 60 GB+ plus separate virtual data disks).

1. Turn Hyper-V on: **Settings → Apps → Optional features → More Windows
   features → Hyper-V** (all boxes), restart. Or PowerShell as admin:
   `Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`
2. Open **Hyper-V Manager → Virtual Switch Manager → New virtual network
   switch → External**, pick the physical network card, allow management
   OS to share it. An External switch gives the VM its own LAN IP, so
   firewalls/routers/agents can send logs to it and other PCs can open
   the portal. (Default Switch = NAT, fine for a private look, not for
   receiving LAN syslog/flow.)
3. **New → Virtual Machine**: Generation 2 for current KirraNAS amd64 ISO
   (Generation 1 if an image will not boot), assign memory/CPU above,
   connect the External switch, create a virtual hard disk (VHDX).
   - KirraNAS: attach the KirraNAS ISO, add extra VHDX data disks
     (one per pool member you want to test), boot and follow the
     on-screen install wizard. The wizard erases only the disk you pick.
   - KirraWatch: attach a Debian/Ubuntu Server ISO (or the KirraWatch
     ISO when released), install Linux, then install KirraWatch inside
     the VM using the Linux instructions in the README.
4. Give the VM a fixed/reserved LAN IP in your router (DHCP reservation
   by MAC address) so log senders and bookmarks keep working.
5. Open the portal from any LAN PC:
   KirraWatch `http://<vm-ip>:8767/` (redirects to HTTPS 9443),
   KirraNAS `http://<vm-ip>:8768/` (or the address its console shows).
6. Start with Windows: VM **Settings → Automatic Start Action → Always
   start**; Automatic Stop Action → **Shut down the guest**.
7. Checkpoints are **not backups**. Back up Kirra data/config to another
   disk/NAS. Do not run a production NAS pool on a single VHDX on the
   same physical disk and call it redundant.

Honest limits: Hyper-V performance depends on the host disk; USB disk
pass-through is limited (use VHDX or iSCSI/SMB targets instead);
suspending/sleeping the Windows host stops the VM and log receiving.

## 2. WSL2 (trial only)

Requirements: Windows 10 2004+ / Windows 11, virtualisation enabled.

1. PowerShell as admin: `wsl --install -d Ubuntu`, restart, create the
   Linux user when Ubuntu first opens.
2. Inside Ubuntu, follow the Linux install instructions in the README
   (KirraWatch), or run the KirraNAS portal in demo/trial mode only.
3. Open `http://localhost:8767/` on the same PC.
4. LAN access: WSL2 is NAT by default, so other devices and syslog
   senders cannot reach it directly. Windows 11 supports mirrored
   networking (`networkingMode=mirrored` in `%UserProfile%\.wslconfig`,
   then `wsl --shutdown`) which shares the host network; otherwise use
   `netsh interface portproxy` for TCP ports only — UDP syslog/flow
   (5514/2055/6343/1162) does not port-proxy cleanly. For real log
   receiving from the LAN, use Hyper-V External switch or native Windows.
5. WSL stops when Windows sleeps/shuts down and may stop when idle;
   systemd support varies by distro/version — check the service is
   actually running before trusting alerts.

Honest limits: **do not use WSL for KirraNAS storage pools, ZFS/Btrfs
redundancy, disk pass-through or production file serving.** It is a
trial/learning route. KirraNAS on Windows = Hyper-V VM (above) or
dedicated hardware.

## Which should I choose?

- Just want KirraWatch on this Windows PC → native Windows installer.
- Want KirraNAS, or KirraWatch receiving real LAN logs in a VM →
  Hyper-V with External switch.
- Quick look / learning on one PC → WSL2, knowing the limits above.
