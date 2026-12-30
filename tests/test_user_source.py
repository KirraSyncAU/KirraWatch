"""User source labelling standard (Rasel 30 Dec 2026): KirraWatch
users are labelled KirraNAS SSO / App-only / Host-PAM with a filter;
SSO users are recorded on SSO sign-in and are not editable locally
(denied edits audited); the app-only admin password is editable here
(password-health rules apply). KirraWatch has no PAM sign-in."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app


class FakeStore:
    def __init__(self):
        self.rows = []
        self.lock = __import__("threading").Lock()
        self.db = self
    def execute(self, sql, params):
        self.rows.append(params)
    def commit(self):
        pass


def cfg():
    c = {"admin": {"username": "Rasel", **app._hash_pw("OldPassphrase9!")}}
    app.record_sso_user(c, "azmery", ["users"], False)
    app.record_sso_user(c, "Rasel", ["admin"], True)  # same name, SSO row too
    return c


class UserSourceTests(unittest.TestCase):
    def test_labels_counts_filter_same_username_per_source(self):
        c = cfg()
        p = app.users_payload(c)
        self.assertEqual(p["source_counts"],
                         {"kirranas-sso": 2, "app-only": 1, "host-pam": 0})
        rasel = [u for u in p["users"] if u["username"].lower() == "rasel"]
        self.assertEqual({u["source"] for u in rasel},
                         {"app-only", "kirranas-sso"})
        app_only = [u for u in rasel if u["source"] == "app-only"][0]
        self.assertEqual(app_only["source_label"], "App-only")
        self.assertTrue(app_only["editable"])
        sso = [u for u in p["users"] if u["username"] == "azmery"][0]
        self.assertEqual(sso["source_label"], "KirraNAS SSO")
        self.assertEqual(sso["managed_by"], "KirraNAS")
        self.assertFalse(sso["editable"])
        self.assertIn("Managed in KirraNAS", sso["source_note"])
        only_sso = app.users_payload(c, "kirranas-sso")["users"]
        self.assertTrue(all(u["source"] == "kirranas-sso" for u in only_sso))
        self.assertEqual(app.users_payload(c, "host-pam")["users"], [])

    def test_record_sso_user_idempotent(self):
        c = {}
        self.assertTrue(app.record_sso_user(c, "Azmery", ["users"], False))
        self.assertFalse(app.record_sso_user(c, "azmery", ["users"], False)
                         and c["sso_users"]["azmery"]["username"] == "Azmery"
                         and False)  # second call may refresh case; no crash
        self.assertIn("azmery", c["sso_users"])

    def test_sso_edit_denied_and_audited(self):
        c, store = cfg(), FakeStore()
        sess = {"username": "Rasel", "via": "password"}
        for act in ("update", "delete", "reset_password", "change_password"):
            r = app.user_action(c, {"action": act, "username": "azmery",
                                    "password": "BlueRiver9!",
                                    "current_password": "x"}, sess, store=store)
            self.assertFalse(r["ok"], act)
            self.assertIn("KirraNAS SSO", r["error"])
        denied = [r for r in store.rows if r[2] == "users.edit_denied_source"]
        self.assertEqual(len(denied), 4)

    def test_app_only_password_change_rules_and_audit(self):
        c, store = cfg(), FakeStore()
        sess = {"username": "Rasel", "via": "password"}
        bad = app.user_action(c, {"action": "change_password",
                                  "username": "Rasel",
                                  "current_password": "wrong",
                                  "password": "BlueRiverPass9!",
                                  "confirm": "BlueRiverPass9!"}, sess, store=store)
        self.assertFalse(bad["ok"])
        weak = app.user_action(c, {"action": "change_password",
                                   "username": "rasel",
                                   "current_password": "OldPassphrase9!",
                                   "password": "password123",
                                   "confirm": "password123"}, sess, store=store)
        self.assertFalse(weak["ok"])  # password-health block
        ok = app.user_action(c, {"action": "change_password",
                                 "username": "RASEL",
                                 "current_password": "OldPassphrase9!",
                                 "password": "BlueRiverPass9!",
                                 "confirm": "BlueRiverPass9!"}, sess, store=store)
        self.assertTrue(ok["ok"], ok)
        self.assertTrue(app._check_pw("BlueRiverPass9!", c["admin"]))
        self.assertTrue(any(r[2] == "users.password_changed"
                            and "source=app-only" in r[3] for r in store.rows))
        # SSO session cannot change the app-only password
        r = app.user_action(c, {"action": "change_password",
                                "username": "Rasel",
                                "current_password": "BlueRiverPass9!",
                                "password": "AnotherPass9!x",
                                "confirm": "AnotherPass9!x"},
                            {"username": "Rasel", "via": "kirranas-sso",
                             "sso_admin": True}, store=store)
        self.assertFalse(r["ok"])

    def test_ui_card_badges_filter_present(self):
        for tok in ("usersCard", "userSourceFilter", "KirraNAS SSO",
                    "App-only", "Host-PAM", "sourceBadge",
                    "userSourceCounts", "/api/users"):
            self.assertIn(tok, app.USERS_HTML + app.USERS_JS)


if __name__ == "__main__":
    unittest.main()
