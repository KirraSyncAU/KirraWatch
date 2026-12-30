"""Password health standard (Rasel, 30 Dec 2026) — same pattern as
KirraNAS / KirraBackup & Sync / KirraNVR.

KirraWatch sets a password in exactly one place today: the first-run
setup wizard creating the single own admin (no user create/edit/reset
or change-password UI exists yet — any future one must reuse this
block). There a live local strength meter (bar + Weak/Fair/Strong/
Excellent + score, length/mix/common/username/repeat-sequence issues),
Essential Eight tips, confirm-match and show/hide eye apply. Very weak
passwords are blocked client + server with a plain reason (<8, common
incl. leet/trailing variants, = username, all same character, Weak
overall); Fair is warned but allowed. Checking is local only — never
sent anywhere, never logged/stored in plaintext. Login, current-
password (step-up/token reveal) and token/secret fields get no meter.
"""
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app

SRC = Path(app.__file__).read_text()


class TestServerRules(unittest.TestCase):
    def err(self, pw, user="alice"):
        return app._password_error(pw, required=True, username=user)

    def test_blocked_very_weak(self):
        self.assertIn("at least 8", self.err("short"))
        self.assertIn("common/weak", self.err("password123"))
        self.assertIn("common/weak", self.err("Password1!"))
        self.assertIn("common/weak", self.err("KirraWatch2026!"))
        self.assertIn("common/weak", self.err("Kirra2026!"))
        self.assertIn("common/weak", self.err("Sunshine2024!"))
        self.assertIn("same as the username", self.err("Alice", "alice"))
        self.assertIn("all the same character", self.err("zzzzzzzz"))
        self.assertIn("required", self.err(""))
        self.assertIsNone(app._password_error("", username="alice"))

    def test_blocked_leet_and_trailing_variants(self):
        for pw in ("P@ssw0rd2026!", "W3lcome2026", "p@ssword99",
                   "welcome123!"):
            self.assertIn("common/weak", self.err(pw, "rasel"), pw)

    def test_blocked_weak_overall(self):
        self.assertEqual(app.password_health("zxcv1234", "bob")["label"],
                         "Weak")
        self.assertIn("too weak", self.err("zxcv1234", "bob"))

    def test_fair_warned_but_allowed(self):
        health = app.password_health("longenough1", "admin")
        self.assertEqual(health["label"], "Fair")
        self.assertIsNone(self.err("longenough1", "admin"))

    def test_strong_and_excellent(self):
        self.assertIn(app.password_health(
            "correct horse battery staple", "rasel")["label"],
            ("Strong", "Excellent"))
        self.assertEqual(app.password_health("Tr7!kQ9#mZ2$xW", "rasel")
                         ["label"], "Excellent")
        self.assertIsNone(self.err("Tr7!kQ9#mZ2$xW", "rasel"))

    def test_issues_cover_mix_username_repeat_sequence(self):
        issues = " ".join(app.password_health("alicealice", "alice")
                          ["issues"])
        self.assertIn("username", issues)
        issues = " ".join(app.password_health("abcd1234!x", "bob")
                          ["issues"])
        self.assertIn("sequences", issues)
        issues = " ".join(app.password_health("aaaBBB111", "bob")
                          ["issues"])
        self.assertIn("repeated", issues)
        issues = " ".join(app.password_health("alllowercase", "bob")
                          ["issues"])
        self.assertIn("Mix character types", issues)


class TestSetupWizardEnforces(unittest.TestCase):
    def test_blocks_very_weak_and_mismatch(self):
        for pw in ("short", "password123", "P@ssw0rd2026!",
                   "KirraWatch2026!", "zzzzzzzz", "zxcv1234"):
            cfg = {}
            r = app.create_own_admin(cfg, None, "rasel", pw, pw)
            self.assertFalse(r["ok"], pw)
            self.assertTrue(r["error"], pw)
            self.assertNotIn("admin", cfg)
        cfg = {}
        r = app.create_own_admin(cfg, None, "rasel", "BlueRiverStone9!",
                                 "BlueRiverStone9?")
        self.assertFalse(r["ok"])
        self.assertIn("do not match", r["error"])
        self.assertNotIn("admin", cfg)

    def test_username_equals_password_blocked_case_insensitive(self):
        r = app.create_own_admin({}, None, "Rasel", "raselrasel",
                                 "raselrasel")
        # contains-username only warns via score; exact match blocks:
        r2 = app.create_own_admin({}, None, "raselrasel", "RaselRasel",
                                  "RaselRasel")
        self.assertFalse(r2["ok"])
        self.assertIn("same as the username", r2["error"])

    def test_fair_allowed_hash_only_and_login_works(self):
        cfg = {}
        r = app.create_own_admin(cfg, None, "rasel", "longenough1",
                                 "longenough1")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["health"], "Fair")
        self.assertIn("Fair", r["message"])
        self.assertNotIn("longenough1", str(cfg["admin"]))  # hash only
        self.assertTrue(app._check_pw("longenough1", cfg["admin"]))
        self.assertFalse(app._check_pw("Longenough1", cfg["admin"]))


class TestMeterUi(unittest.TestCase):
    def test_meter_on_setup_not_login_or_portal(self):
        setup = app.auth_page("Setup wizard", setup=True)
        self.assertEqual(setup.count("window.kirraPwHealth=function"), 1)
        for needle in ("Password strength:", "Weak", "Fair", "Strong",
                       "Excellent", "Essential Eight password tips",
                       "14+ characters recommended", "never reuse",
                       "MFA / passkey", "password manager",
                       "Never share", "Passwords match",
                       "do not match yet", "kirraPwHealthError",
                       "addEventListener('input',upd)",
                       "Show/hide password"):
            self.assertIn(needle, setup, needle)
        login = app.auth_page("Sign in with your KirraWatch account.")
        self.assertNotIn("kirraPwHealth", login)
        self.assertNotIn("Password strength", login)
        # Portal PAGE has no set/change-password field, so no meter JS.
        self.assertNotIn("kirraPwHealth", app.PAGE)

    def test_setup_fields_marked_excluded_fields_not(self):
        self.assertIn("id=setupPw name=password", SRC)
        self.assertIn("data-pw-health data-pw-username-field=setupUser",
                      SRC)
        self.assertIn("id=setupPw2 name=confirm", SRC)
        self.assertIn("data-pw-confirm-for=setupPw", SRC)
        # Excluded: login/current-password, email app password, bot
        # token, webhook secret, step-up passwords — none metered.
        for fid in ("id=ntPass", "id=ntTgToken", "id=ntWhSecret",
                    "id=ntStepPw", "id=appStepPass"):
            line = [ln for ln in SRC.splitlines() if fid in ln][0]
            self.assertNotIn("data-pw-health", line, fid)
        # Attach is explicit opt-in only, never autocomplete-based, so
        # token/secret fields using autocomplete=new-password to stop
        # autofill cannot pick up a meter.
        self.assertIn("querySelectorAll('input[data-pw-health]')", SRC)
        self.assertNotIn('input[autocomplete="new-password"]', SRC)

    def test_local_only_no_network_in_meter(self):
        js = app.PASSWORD_HEALTH_JS
        for banned in ("fetch(", "XMLHttpRequest", "sendBeacon",
                       "WebSocket"):
            self.assertNotIn(banned, js)

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_js_mirror_matches_python(self):
        cases = [("password123", "rasel"), ("P@ssw0rd2026!", "rasel"),
                 ("longenough1", "admin"),
                 ("correct horse battery staple", "rasel"),
                 ("Tr7!kQ9#mZ2$xW", "rasel"), ("zzzzzzzz", "bob"),
                 ("zxcv1234", "bob"), ("abcd1234!x", "bob"),
                 ("Alice", "alice"), ("KirraWatch2026!", "rasel")]
        stub = ("global.window=global;global.document={head:{appendChild(){}},"
                "documentElement:{},addEventListener(){},createElement:()=>({style:{},setAttribute(){}}),"
                "querySelectorAll:()=>[],readyState:'complete'};"
                "global.MutationObserver=class{observe(){}};\n")
        script = stub + app.PASSWORD_HEALTH_JS + "\nconsole.log(JSON.stringify(" \
            + json.dumps(cases) + ".map(c=>[kirraPwHealth(c[0],c[1]).score," \
            "kirraPwHealth(c[0],c[1]).label,!!kirraPwHealthError(c[0],c[1])])));"
        out = subprocess.run(["node", "-e", script], capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        for (pw, user), (score, label, blocked) in zip(
                cases, json.loads(out.stdout)):
            health = app.password_health(pw, user)
            self.assertEqual((score, label),
                             (health["score"], health["label"]), pw)
            self.assertEqual(blocked, bool(app._password_error(
                pw, required=True, username=user)), pw)


if __name__ == "__main__":
    unittest.main()
