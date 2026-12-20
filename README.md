# KirraWatch

![KirraWatch icon](assets/icon.webp)

Lightweight open-source SIEM dashboard for system and network admins.
Point your firewall syslog at it and get visibility without a paid SOC:
blocked vs allowed, top talkers, threat events, countries, ports, search,
and simple alert rules.

Part of the Kirra family (KirraEncode, KirraBackup, KirraWatch) by
Rasel Mahmud / Kirra Sync AU. Python standard library only — no dependencies.

## Features

- Syslog listener, UDP + TCP (default port **5514**, configurable)
- Parsers: **UniFi UDM** (iptables/CEF-style), **Sophos XG/XGS**
  (key=value), generic syslog fallback
- SQLite storage with retention pruning (default 30 days)
- Dashboard on port **8767**: events/blocked/allowed/threats (24h),
  top source IPs, top destination ports, top countries, hourly timeline,
  recent events with text/action/vendor search
- Alert rules v1: block-rate spike, possible port scan (many distinct
  destination ports from one IP), repeated authentication failures —
  shown in the dashboard, optional webhook POST
- Demo mode with realistic sample UDM + Sophos events

## Quick start

```bash
python3 app.py --demo     # try it with sample data
python3 app.py            # real use; copy config.example.json to config.json first
```

Open `http://<host>:8767/`.

## Point your firewall at it

Use the KirraWatch host's LAN IP and port 5514 (or 514 if you set
`syslog_port: 514` and run with permission to bind low ports).

- **UniFi UDM:** Settings → System → Advanced → Remote Logging / Syslog:
  enable, server = KirraWatch IP, port = 5514. Enable traffic/threat
  logging categories you want.
- **Sophos XG/XGS:** System services → Log settings → Syslog servers:
  add KirraWatch IP, port 5514, UDP; select Firewall, IPS, Authentication
  and other log types to forward.

## Docker

```bash
cp config.example.json config.json
docker compose up -d --build
```

## Proxmox LXC

On the Proxmox host: `lxc/create-proxmox-lxc.sh` (CT 122 by default),
copy this repo into the container, then run `lxc/install-in-lxc.sh` inside.

## Configuration

See `config.example.json`: web/syslog ports, UDP/TCP toggles, database
path, retention days, webhook URL, alert thresholds.

## API

- `GET /api/stats` — 24h counts, top lists, timeline, current alerts
- `GET /api/events?q=&action=&vendor=&limit=` — search events

## Security

**LAN only.** v1 has no login: anyone who can reach port 8767 can see
your firewall logs. Do not port-forward it. Add a reverse proxy with
authentication before any wider exposure. Syslog is unauthenticated by
nature — only accept it from your own network.

## Roadmap

pfSense/OPNsense parser, file import, email alerts, login, geo lookup
for IPs without country fields, saved searches.

## License

MIT © Rasel Mahmud
