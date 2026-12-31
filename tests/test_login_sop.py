"""Kirra Build SOP login standard (Rasel approved 31 Dec 2026)."""
import pathlib, re
ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ""
for rel in ['app.py']:
    p = ROOT / rel
    if p.exists():
        SRC += p.read_text(encoding="utf-8", errors="ignore") + "\n"
def test_login_sop_markers():
    for marker in ["pwEyes", "Show/hide password", "Password strength",
                   "Essential Eight recommendation", "status colours stay the same in every theme",
                   "Forgot password?", "Continue with KirraNAS", "themesel",
                   "kirraRecoveryModal", "I have saved these recovery codes",
                   "Download .txt", "Confirm password"]:
        assert marker in SRC, marker
def test_no_browser_popups():
    assert not re.search(r"(?<![\w.])alert\s*\(", SRC)
    assert "window.confirm" not in SRC and "window.prompt" not in SRC
