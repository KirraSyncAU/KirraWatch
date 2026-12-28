# KirraWatch design (Rasel, 20 Dec 2026)
Monitor any firewall, router or server log in plain English — enterprise-grade SIEM / SOC, simplified: universal ingestion (syslog/flow/traps/API/file, format auto-detect, unknown raw kept), Investigate, Cases, Agent Actions, auto-patch, weekly report.
- Ingest: syslog UDP/TCP 5514, NetFlow/IPFIX 2055, sFlow 6343, SNMP traps 1162, API/webhook/file import; format auto-detect, one normalised schema, brand parsers internal only.
- Dashboard: top talkers, blocked/allowed, threat/IPS events, geo, ports, clients, timeline charts, search/filter, alert rules (port scan, brute force, new country, high block rate) with email/webhook.
- Storage: SQLite v1, retention setting. Docker + LXC, LAN-only, login before exposure.
- Kirra family: purple/gold icon, MIT, KirraSyncAU org.
