# KirraWatch feature matrix (research sample, 27 Dec 2026)

Concept/idea/project management — Rasel Mahmud. KirraWatch is the light,
visual, enterprise-grade SIEM / SOC, simplified for modern networks. It does not try
to clone heavy platforms; it integrates with them.

| Capability | Wazuh | Security Onion | Graylog | Elastic/Splunk | Velociraptor | TheHive/Cortex | MISP | Suricata/Zeek | KirraWatch |
|---|---|---|---|---|---|---|---|---|---|
| Log/syslog ingest | agents+syslog | bundled | pipelines | agents/HEC | endpoint | alerts in | no | sensors | **built-in UDP/TCP 5514** |
| Parsers | decoders | Elastic | extractors | ingest pipelines | VQL | analysers | feeds | EVE/conn logs | **UDM, Sophos, pfSense/OPNsense, Suricata EVE, Zeek JSON, generic** |
| Dashboard/visual | yes | SOC/Kibana | yes | Kibana/Splunk | hunts | cases | intel | via SIEM | **cards, donut, timeline, bars, MITRE, severity** |
| Detection rules | 3000+ MITRE | Suricata/Sigma | alerts | EQL/KQL/SPL | Sigma/VQL | responders | correlation | signatures/metadata | **scan, brute force, block spike, intel, beacon, risky ports** |
| MITRE ATT&CK | yes | partial | no | yes | partial | tags | galaxies | no | **mapped category/technique per event** |
| Threat intel | CDB/VT | STIX/MISP | lookup | TI module | no | Cortex | **core** | reputation | **IP/CIDR list GUI, MISP link config** |
| Cases/incidents | no | SOC cases | no | cases | no | **core** | events | no | **built-in cases** |
| Endpoint/FIM/vuln | **core** | osquery | no | agent | **DFIR core** | no | no | no | via **Wazuh one-click + CEF forward** |
| Network IDS/NSM | no | **core** | no | packetbeat | no | no | no | **core** | **Suricata/Zeek parsers** |
| Config GUI | dashboard | SOC | yes | yes | yes | yes | yes | rules files | **settings/intel/integrations GUI** |
| Login/SSO | yes | yes | yes | yes | yes | yes | yes | n/a | **password-hash login; KirraNAS SSO/OIDC roadmap** |
| Install | heavy 4GB+ | heavy | medium | heavy | medium | medium | medium | sensor | **native systemd / Docker / KirraNAS app-store, stdlib only** |

Honest limits: no endpoint agent, FIM, vulnerability scan, packet capture,
UEBA/ML, or compliance reporting built in — use Wazuh/Security Onion/
Velociraptor integrations for those. Demo data is labelled demo; real mode
only shows syslog actually received. LAN only, never port-forward 8767/5514.
