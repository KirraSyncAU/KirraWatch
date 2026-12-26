# Kirra Security Standard — Essential Eight (all Kirra apps)

Direction (Rasel Mahmud, 27 Dec 2026): **every Kirra app is security-minded,
Essential Eight aligned** — a security portal/app must not defeat its own
security. This is the shared standard for KirraNAS, KirraWatch, KirraDisk,
KirraBackup/Sync, KirraEncode, KirraGate, KirraRMM, KirraNVR, KirraOffice,
KirraPhotos, KirraPlay Suite and future apps. Honest status only:
Implemented / Partial / Roadmap — never claim a formal ASD audit or
maturity level from self-assessment.

## Non-negotiable baseline (every app)

| Area | Standard |
|---|---|
| Transport | HTTPS with own CA, CA download + fingerprint shown, HTTP redirects browsers; ingest/API tokens over HTTPS where possible; LAN-only, never port-forward admin |
| Login | KirraNAS landing SSO (gatekeeper signed headers/OIDC) handles login when installed in KirraNAS; local app login fallback with password hash, lockout, expiring Secure session |
| MFA | TOTP 2FA + recovery codes (hashed, one-time) and WebAuthn passkey (hostname + HTTPS); admin actions re-confirm password |
| Least privilege | Non-root service user, config/secrets `chmod 600`, tokens shown once / admin re-auth to reveal, no secrets in git/chat/logs |
| Audit | Every login, config change, destructive action and token event audit-logged with user/time/source; logs exportable |
| Patching | Version shown, update check, signed/versioned releases, dependencies pinned/minimal (stdlib preferred), CVE/pending-patch visibility |
| Backup | Config + data in KirraNAS/PBS backup scope, restore tested, export config; backups themselves access-controlled |
| Hardening | Security headers, same-origin POST/CSRF guard, input validation, no default passwords, setup wizard creates first admin |
| Help | **?** help per topic, plain-English security SOP, screenshots |

## ASD Essential Eight mapping

| # | Control | How Kirra apps meet it | KirraWatch status |
|---|---|---|---|
| 1 | Application control | Allow-listed installers/agents, signed EXE/MSI roadmap, KirraNAS app store only, no arbitrary code upload | Partial — installer kit built, code-signing cert roadmap |
| 2 | Patch applications | Version/update visibility, agent reports pending patches/CVEs, Wazuh vuln feed | Implemented (reporting) |
| 3 | Configure macro settings | No macros executed; Office docs via KirraOffice/OnlyOffice with macros disabled by default; uploads never auto-run | Implemented by design |
| 4 | User application hardening | Browser hardening guidance, CSP/security headers, no Flash/Java/plugins, PDF/report generated server-side | Partial |
| 5 | Restrict administrative privileges | Admin vs viewer roles, least-privilege service, admin re-auth for token/destructive actions, SSO group mapping | Implemented |
| 6 | Patch operating systems | Agent/host patch reporting (apt pending, Windows hotfix), PBS snapshot before upgrade | Implemented (reporting) |
| 7 | Multi-factor authentication | TOTP + passkey local login; KirraNAS SSO landing login with its MFA | Implemented |
| 8 | Regular backups | PBS daily (LXC), config/DB backup, restore guidance, weekly report evidence | Implemented |

## KirraWatch specifics
- HTTPS `https://kirrawatch.local:9443/`, own CA download
  `/kirrawatch-ca.crt`, fingerprint in portal/docs; syslog 5514 and
  NetFlow 2055 stay LAN ingest (not browser login).
- Settings → Security: TOTP, recovery codes, passkey. Integrations →
  KirraWatch Agent: show existing token needs admin password, auto-hide.
- KirraNAS SSO design/implementation: `docs/SECURITY-SSO.md` (gatekeeper
  signed headers, HMAC, fresh timestamp, admin group, local fallback).
- Essential Eight panel + weekly PDF report evidence in portal.

## Checklist before any Kirra app release
- [ ] HTTPS + CA + fingerprint, HTTP redirect, LAN-only warning
- [ ] KirraNAS SSO + local fallback, TOTP + passkey, lockout
- [ ] Roles/least privilege, secrets 600, no default password
- [ ] Audit log, security headers, CSRF/same-origin guard
- [ ] Version, update path, pinned deps, patch reporting
- [ ] Backup/restore tested, config export
- [ ] ? help + security SOP + screenshots, honest status table

Credit: Concept, idea and project management — Rasel Mahmud.
Developers: Ashi and Arizrah, KirraSync AU team. MIT.
