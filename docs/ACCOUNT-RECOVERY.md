# Account & password recovery — KirraWatch

Password recovery is built into KirraWatch. There is **no backdoor and no default/master password** — recovery only works through something you set up or physical access to your own machine.

## Set it up before you need it

- At first setup, save the **10 one-use recovery codes** shown once in the in-app modal: copy, download or print them, store them securely, and tick “I have saved these recovery codes” to continue.
- Turn on **two-factor authentication (TOTP)** in Settings → Account security and save the backup codes.
- Every password field has show/hide (👁), a live strength meter, and Essential Eight guidance: use a long, unique passphrase.

## If you forget the admin password

1. **Recovery code** — sign-in screen → **Forgot password** → enter a recovery code → set a new password. New recovery codes are issued and the old set stops working.
2. **2FA / backup code** — a valid TOTP or backup code can reset the password; a lost phone is covered by backup codes, then set up 2FA again.
3. **KirraNAS SSO admin reset** — if this app is connected to KirraNAS, a NAS admin can reset it from the NAS portal (temporary password, must change at next sign-in).
4. **Local console / SSH reset** — with console or SSH access to your own machine, use the app's `--reset-admin` console command (see Help → Account security in the app).
5. **USB / share reset file** — from the console, create a timed (15-minute), one-use reset file on a USB drive or share you control, then use it at the sign-in screen.
6. **Nothing set up and no physical access = no reset, by design.** That is what stops anyone else getting in.

## Protection

- Failed sign-ins trigger lockout (cooling-off that grows with repeated failures).
- Resets clear existing sessions and are audit-logged in the Log Viewer (who, when, which method — never the password or codes).
- Never share recovery codes in chat, screenshots or email. If codes are ever shown to anyone, regenerate them immediately in Settings → Account security.

*Security first: KirraWatch follows the KirraSyncAU Build SOP, aligned with the ACSC Essential Eight — secure sign-in, MFA, restricted admin privileges, patching, backups and audit logging (design standard, not formal ACSC certification).*
