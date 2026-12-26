# Wazuh + KirraWatch Agent — receiving endpoint data

## Plain English answer
Yes, KirraWatch can receive Wazuh client (agent) data — **through the Wazuh
manager**. Wazuh agents send encrypted events to the manager (1514, enrol
1515). KirraWatch does not speak that agent protocol, so the manager
forwards alerts to KirraWatch, which explains them in plain English with a
Wazuh source card (device/agent name, data type, last received).

```
Wazuh agent (PC) -> Wazuh manager -> KirraWatch webhook/syslog -> Overview
KirraWatch Agent (PC) ------------> KirraWatch direct heartbeat -> Overview
```

## Option A: manager webhook (recommended)
1. KirraWatch → Integrations → Receive Wazuh client data → Generate webhook token.
2. On the manager, download the integrator script from KirraWatch
   (`/api/wazuh/integrator.py`) to `/var/ossec/integrations/custom-kirrawatch`,
   `chmod 750`, owner `root:wazuh`.
3. Add to manager `ossec.conf` (GUI shows your exact host):
```xml
<integration>
  <name>custom-kirrawatch</name>
  <hook_url>http://KIRRAWATCH-HOST:8767/api/wazuh/webhook</hook_url>
  <api_key>YOUR-WEBHOOK-TOKEN</api_key>
  <alert_format>json</alert_format>
</integration>
```
4. Restart `wazuh-manager`. Click **Send test alert** in KirraWatch first to
   prove the receiver; then trigger a real agent event (e.g. failed login).

Accepted payloads: single alert JSON, list, `{"alerts":[...]}`, NDJSON,
syslog text, CEF. Parsed: rule level/groups/description, agent name/IP,
FIM syscheck path/event, vulnerability CVE/package/severity, auth
srcip/srcuser, MITRE tactic/technique. Categories: vulnerability,
file-integrity, authentication, malware, policy, intrusion, endpoint.

## Option B: manager syslog output
```xml
<syslog_output>
  <server>KIRRAWATCH-HOST</server>
  <port>5514</port>
  <format>json</format>
</syslog_output>
```
CEF and ossec syslog text on 5514 UDP/TCP are also parsed.

## Option C: KirraWatch Agent direct (no manager)
See `agent/README.md`: Windows/Linux/macOS, heartbeat inventory, patch,
antivirus, firewall, login, FIM, token + TLS, tray/status GUI, sample
installers. Generate its token in Integrations.

## Security notes
- Tokens are shared secrets: shown once, stored in KirraWatch `config.json`
  (chmod 600). Rotate if leaked. Until a token is set, receivers accept on
  the trusted LAN and warn in the response — set one.
- Never port-forward 8767/5514 to the internet. Use KirraNAS login/TLS or
  VPN/Tailscale for remote access; agent URL should be https off-LAN.
