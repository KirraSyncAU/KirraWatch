# KirraWatch feature matrix (research sample, 27 Dec 2026)

Concept/idea/project management — Rasel Mahmud. KirraWatch is the light,
visual, enterprise-grade SIEM / SOC, simplified for modern networks. It does not try
to clone heavy platforms; it integrates with them.

| Capability | Wazuh | Security Onion | Graylog | Elastic/Splunk | Velociraptor | TheHive/Cortex | MISP | Suricata/Zeek | KirraWatch |
|---|---|---|---|---|---|---|---|---|---|
| Log/syslog ingest | agents+syslog | bundled | pipelines | agents/HEC | endpoint | alerts in | no | sensors | **universal: syslog 5514, flow 2055/6343, traps 1162, API/file** |
| Parsers | decoders | Elastic | extractors | ingest pipelines | VQL | analysers | feeds | EVE/conn logs | **auto-detect CEF/LEEF/kv/JSON/XML/CSV + categories; unknown raw kept** |
| Dashboard/visual | yes | SOC/Kibana | yes | Kibana/Splunk | hunts | cases | intel | via SIEM | **cards, donut, timeline, bars, MITRE, severity** |
| Detection rules | 3000+ MITRE | Suricata/Sigma | alerts | EQL/KQL/SPL | Sigma/VQL | responders | correlation | signatures/metadata | **scan, brute force, block spike, intel, beacon, risky ports** |
| MITRE ATT&CK | yes | partial | no | yes | partial | tags | galaxies | no | **mapped category/technique per event** |
| Threat intel | CDB/VT | STIX/MISP | lookup | TI module | no | Cortex | **core** | reputation | **IP/CIDR list GUI, MISP link config** |
| Cases/incidents | no | SOC cases | no | cases | no | **core** | events | no | **built-in cases + Confirm/False alarm/Ignore-suppress disposition** |
| Log forwarding/relay | syslog out | pipelines | outputs | HEC/syslog | no | no | no | no | **receive once, fan-out syslog/CEF/JSON/webhook, filters/queue/retry/test** |
| Installed-apps cleanup | inventory | osquery | no | inventory | DFIR | no | no | no | **agent inventory + unused/rubbish score/reasons, user confirms, never auto-uninstall** |
| Endpoint/FIM/vuln | **core** | osquery | no | agent | **DFIR core** | no | no | no | **KirraWatch Agent + endpoint-manager forward** |
| Network IDS/NSM | no | **core** | no | packetbeat | no | no | no | **core** | **intrusion/connection JSON parsers (receive, not sensor)** |
| Config GUI | dashboard | SOC | yes | yes | yes | yes | yes | rules files | **settings/intel/integrations GUI** |
| Login/SSO | yes | yes | yes | yes | yes | yes | yes | n/a | **password-hash login; KirraNAS SSO/OIDC roadmap** |
| Install | heavy 4GB+ | heavy | medium | heavy | medium | medium | medium | sensor | **native systemd / Docker / KirraNAS app-store, stdlib only** |

Honest limits: KirraWatch receives and explains logs — it is not a packet
capture sensor, vulnerability scanner, UEBA/ML engine or formal compliance
audit. SNMP is trap-receive only (no polling yet); cloud/SaaS logs use
API/webhook/file import (no native cloud connectors yet); syslog TLS
planned. Demo data is labelled sample; real mode only shows logs actually
received. LAN only, never port-forward receiver ports.
