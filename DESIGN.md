# KirraWatch design (Rasel, 20 Dec 2026)
Enterprise-grade SIEM / SOC, simplified — open-source security operations platform: ingest firewall logs (UniFi UDM, Sophos XG/XGS, pfSense/OPNsense, generic syslog), parse, store, dashboard.
- Ingest: syslog UDP/TCP 514 listener, file import; parsers per vendor.
- Dashboard: top talkers, blocked/allowed, threat/IPS events, geo, ports, clients, timeline charts, search/filter, alert rules (port scan, brute force, new country, high block rate) with email/webhook.
- Storage: SQLite v1, retention setting. Docker + LXC, LAN-only, login before exposure.
- Kirra family: purple/gold icon, MIT, KirraSyncAU org.
