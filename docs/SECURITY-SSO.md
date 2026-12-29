# KirraWatch security — HTTPS CA, 2FA, passkey, KirraNAS SSO

Concept, idea and project management — Rasel Mahmud. KirraWatch by KirraSyncAU.

A security portal must not itself be the weak door. KirraWatch therefore has
its own login hardening standalone, and single sign-on when installed in
KirraNAS.

## 1. HTTPS with KirraWatch's own CA (self-signed, done properly)

On first start KirraWatch creates, beside `config.json`:

```
tls/ca.crt       KirraWatch CA certificate  -> download + trust once per device
tls/ca.key       CA private key             -> 0600, never share
tls/server.crt   portal certificate (SANs: hostname, localhost, LAN IPs)
tls/server.key   portal private key         -> 0600, never share
```

- Portal: `https://kirrawatch.local:9443/` (config `tls.hostname`,
  `tls.https_port`, `tls.extra_sans` for more names/IPs).
- HTTP `8767` redirects browsers to HTTPS. Agent/Wazuh machine ingest on
  8767 keeps working during migration; move agents to HTTPS + CA bundle
  (below) when ready. Syslog 5514 / NetFlow 2055 are unchanged.
- CA download (before login, public certificate only):
  `http://<kirrawatch-ip>:8767/kirrawatch-ca.crt`
  or Settings → Security → **Download KirraWatch CA certificate**.
  Check the SHA-256 fingerprint in Settings → Security matches before trusting.

Trust the CA once per device:

- **Windows:** double-click `kirrawatch-ca.crt` → Install Certificate →
  Local Machine → Place in **Trusted Root Certification Authorities**.
- **macOS:** open in Keychain Access → System → KirraWatch CA → Trust →
  Always Trust.
- **Android:** Settings → Security → Encryption & credentials → Install a
  certificate → CA certificate.
- **iPhone/iPad:** open the file → install profile → Settings → General →
  About → Certificate Trust Settings → enable KirraWatch CA.
- **Linux:** copy to `/usr/local/share/ca-certificates/kirrawatch-ca.crt`,
  run `sudo update-ca-certificates`.

Hostname (0.5.3): `kirrawatch.local` is included by default — always in
the cert SANs (server cert regenerates under the same CA if hostname/IP
SANs change), installer writes it to the server `/etc/hosts` and
installs/enables avahi-daemon (mDNS) when available. If a client still
cannot resolve it, add `kirrawatch.local` (or your chosen name, e.g.
`kirrawatch.mahmud.au`) in your router/DNS / local DNS / hosts file pointing to the
KirraWatch IP. **Passkeys require a hostname over HTTPS — browsers reject
passkeys on IP addresses.** That is a browser/WebAuthn rule, not KirraWatch.

Agent HTTPS: set agent `server` to `https://kirrawatch.local:9443`, keep
`verify_tls: true`, and either trust the CA in the OS store or set
`ca_bundle` in agent config to the downloaded `kirrawatch-ca.crt` path.
Never set `verify_tls: false` outside a quick test.

## 2. Local login: password + TOTP 2FA + passkey

- Username is **not case-sensitive** in KirraWatch or any Kirra app
  (`Rasel` = `rasel` = `RASEL`, spaces trimmed): a username is an
  identifier, not a secret, so case adds no security — it only locks
  people out. The stored/display username is preserved and is what
  sessions/audit show; accounts differing only by case cannot be created;
  lockout is shared across cases so changing case cannot bypass it.
  **Passwords remain fully case-sensitive** and are never normalised.
- Password: PBKDF2 hash, login lockout after 5 failures / 15 minutes,
  session cookie HttpOnly + SameSite=Lax (+ Secure on HTTPS), 12 h expiry
  (`security.session_hours`).
- **TOTP 2FA:** Settings → Security → admin password → Set up 2FA → add the
  secret to an authenticator app → enter 6-digit code → Enable 2FA.
  Eight one-time recovery codes are shown once — save offline. Login then
  needs password + 6-digit code (or a recovery code).
- **Passkey (WebAuthn, ES256):** on the HTTPS hostname, Settings → Security
  → admin password → Register passkey. Login page → **Login with passkey**.
  Challenge, origin, RP-ID hash, user-presence, signature and sign-counter
  are verified server-side (pure stdlib). Attestation `none`/`packed`,
  ES256 authenticators (Windows Hello, Touch ID, Android, security keys).
- Admin-only actions (agent token reveal, 2FA/passkey changes) still require
  an admin session; token reveal/generation also re-checks the password.

## 3. KirraNAS integration: landing page handles login, app keeps fallback

When KirraWatch is installed from the KirraNAS app store:

1. User opens KirraNAS landing page and logs in there — KirraNAS owns the
   user account, its 2FA and its passkey.
2. User clicks KirraWatch. KirraNAS gatekeeper reverse-proxies to KirraWatch
   and, only after that login, adds signed identity headers.
3. KirraWatch verifies: source is a configured trusted proxy, timestamp is
   fresh (±5 min), and HMAC-SHA256 signature matches the shared secret.
   Only then is the user signed in — no second password.
4. Admin group (or matching username) gets KirraWatch admin rights.
5. Direct access still works with KirraWatch local login + 2FA/passkey —
   the app login fallback if KirraNAS is down. Set
   `kirranas_sso.require_sso` only if you want to disable fallback later
   (not enforced yet; keep fallback for recovery).

Headers KirraNAS gatekeeper must send (strip any client-supplied copies first):

```
X-KirraNAS-User: rasel
X-KirraNAS-Groups: admin,family
X-KirraNAS-Timestamp: 1766790000
X-KirraNAS-Signature: hex(HMAC_SHA256(shared_secret, "<ts>.<user>.<groups>"))
X-Forwarded-Proto: https
```

KirraWatch `config.json`:

```json
"kirranas_sso": {
  "enabled": true,
  "trusted_proxies": ["127.0.0.1"],
  "shared_secret": "long-random-secret-generated-by-kirranas",
  "user_header": "X-KirraNAS-User",
  "groups_header": "X-KirraNAS-Groups",
  "admin_groups": ["admin", "admins"],
  "login_url": "https://kirranas.local/login",
  "require_sso": false
}
```

Security rules: shared secret is generated/stored by KirraNAS secret store,
never pasted in chat; KirraWatch port must not be reachable except via
KirraNAS gatekeeper or trusted LAN when SSO is on (otherwise a LAN client
could try to spoof headers — signature + trusted-proxy check blocks it, but
defence in depth: firewall direct access); rotate secret if a host is rebuilt.

Roadmap: native OIDC client (authorization code + PKCE) once KirraNAS exposes
an OIDC issuer, replacing header SSO for multi-host installs. Header SSO is
the correct pattern for same-host app-store/gatekeeper installs today.

## 4. SOP

- Weekly: Settings → Security shows HTTPS/2FA/passkey/SSO status; confirm CA
  fingerprint unchanged; review passkey list, remove lost devices.
- New device: trust CA → open HTTPS hostname → register its passkey.
- Lost phone: login with recovery code → disable/re-enrol 2FA → remove its
  passkey → generate new recovery codes.
- Rebuild/CA rotation: new CA must be re-trusted on every device and agents
  updated; announce fingerprint change in a Case/change note first.


Public health (0.5.3): `GET /health` / `HEAD /health` need no login and
return only status/version/uptime/checks (200 ok / 503 not ok) — no
secrets, users or log data. It answers on HTTP 8767 before the HTTPS
redirect so KirraNAS and LAN probes can check liveness; keep it LAN-only
like every KirraWatch port, never port-forward it.
