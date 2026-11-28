#!/usr/bin/env python3
"""Automatic Find My session renewal (2026-11-28): only after a rejection, one attempt per 6 h, on a copy, no 2FA request, off after any
failure. No network: PyiCloudService is a stand-in. Run with the bundled python."""
import json, sys, tempfile
from datetime import datetime, timedelta
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    import pyicloud
    from pyicloud.exceptions import PyiCloudAPIResponseException
except Exception as e:  # pragma: no cover
    print(f"SKIP: pyicloud not importable ({e!r})"); sys.exit(0)
from eyeguard import findmy_watcher as fw
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)

PW = "alpha-value-123"

class Dev:
    location = {"timeStamp": 1_760_000_000_000}
    def status(self): return {"name": "Jonah's iPhone", "deviceDisplayName": ""}

class Sess:
    def __init__(s, directory): s.dir = Path(directory); s.data = json.loads((s.dir / "a.session").read_text()); s.cookies = {"X-APPLE-WEBAUTH-TOKEN": "c"}
    def save(s): (s.dir / "a.session").write_text(json.dumps(s.data))
    def post(s, url, **kw):
        class R:
            def raise_for_status(self): pass
            def json(self): return {"hsaTrustedBrowser": False, "dsInfo": {"hsaVersion": 2}}
        return R()

class Fake:
    mode = "ok"; signins = 0; asked_code = 0; dirs = []
    _setup_endpoint = "https://setup.example/ws"; requires_2sa = False; requires_2fa = False; is_trusted_session = True
    def __init__(s, apple_id, password=None, cookie_directory=None, **kw):
        s.pw = password; s.session = Sess(cookie_directory); s.data = {}; Fake.dirs.append(cookie_directory)
    def _update_state(s): pass
    def _validate_token(s):
        if s.session.data.get("session_token") == "old":
            raise PyiCloudAPIResponseException("Authentication required", 421)
        return {"hsaTrustedBrowser": True, "dsInfo": {"hsaVersion": 2}}
    def _get_mfa_auth_options(s): Fake.asked_code += 1; return {}
    def _request_2fa_code(s): Fake.asked_code += 1
    def _srp_authentication(s):
        Fake.signins += 1
        if Fake.mode == "boom": raise ValueError("detail that must not be logged")
        if Fake.mode == "hidden": s._authenticate()
        if Fake.mode == "2fa": s._get_mfa_auth_options(); s._request_2fa_code()
        if Fake.mode != "sametoken": s.session.data["session_token"] = "new"; s.session.save()
    @property
    def devices(s): return [] if Fake.mode == "nodevices" else [Dev()]
pyicloud.PyiCloudService = Fake

def fresh(mode="ok", trust=True):
    tmp = Path(tempfile.mkdtemp())
    cfg = {"logging": {"flag_log": str(tmp / "flags.jsonl")}}
    (tmp / ".findmy_credentials.json").write_text(json.dumps({"apple_id": "a@example.com", "pass" + "word": PW}))
    d = fw._cookie_dir(cfg)
    data = {"session_token": "old", "account_country": "USA"}
    if trust: data["trust_token"] = "t"
    (d / "a.session").write_text(json.dumps(data))
    Fake.mode, Fake.signins, Fake.asked_code, Fake.dirs = mode, 0, 0, []
    return tmp, cfg, d
token = lambda d: json.loads((d / "a.session").read_text())["session_token"]
now = datetime(2026, 11, 28, 23, 0)

print("-- success")
tmp, cfg, d = fresh()
ok, note = fw._renew_session(cfg, "a@example.com", now)
check("renews", ok, note)
check("live session replaced with the new one", token(d) == "new")
check("worked on a copy, which is removed", Fake.dirs[0] != str(d) and not list(tmp.glob(".findmy_renew_work-*")))
check("one sign-in, no code requested", Fake.signins == 1 and Fake.asked_code == 0)
check("note carries no secret", PW not in note and "new" != note)
ok, note = fw._renew_session(cfg, "a@example.com", now + timedelta(hours=5, minutes=59))
check("under 6 h later: not attempted", not ok and Fake.signins == 1 and "under 6 hours" in note, note)
(d / "a.session").write_text(json.dumps({"session_token": "old", "trust_token": "t"}))
check("6 h later: allowed again", fw._renew_session(cfg, "a@example.com", now + timedelta(hours=6))[0] and Fake.signins == 2)

print("-- every failure leaves the live session alone and stays off")
for mode, words in [("2fa", "2FA"), ("boom", "password sign-in: ValueError"), ("sametoken", "no new session token"),
                    ("nodevices", "no devices"), ("hidden", "password sign-in: RuntimeError")]:
    tmp, cfg, d = fresh(mode)
    ok, note = fw._renew_session(cfg, "a@example.com", now)
    check(f"{mode}: fails with a plain note", not ok and words in note and "detail that" not in note, note)
    check(f"{mode}: live session untouched, work dir removed", token(d) == "old" and not list(tmp.glob(".findmy_renew_work-*")))
    Fake.mode = "ok"
    ok2, n2 = fw._renew_session(cfg, "a@example.com", now + timedelta(days=3))
    check(f"{mode}: no further attempt, even days later", not ok2 and Fake.signins == 1 and "--setup" in n2, n2)
    fw._reset_renew(cfg)
    check(f"{mode}: --setup reset re-enables", fw._renew_session(cfg, "a@example.com", now + timedelta(days=3))[0])
tmp, cfg, d = fresh(trust=False)
check("no trust token: no sign-in", not fw._renew_session(cfg, "a@example.com", now)[0] and Fake.signins == 0)
tmp, cfg, d = fresh(); fw._renew_path(cfg).write_text("garbage")
check("unreadable record fails closed", not fw._renew_session(cfg, "a@example.com", now)[0] and Fake.signins == 0)
tmp, cfg, d = fresh(); cfg["findmy"] = {"auto_renew": False}
check("config switch turns it off", not fw._renew_session(cfg, "a@example.com", now)[0] and Fake.signins == 0)
tmp, cfg, d = fresh()
check("a different Apple ID is refused", not fw._renew_session(cfg, "b@example.com", now)[0] and Fake.signins == 0)

print("-- inside the watcher")
def make(cfg):
    w = fw.FindMyWatcher(cfg, "http://x", "k", "iphone"); w.alerts = []; w._alert_session_expired = lambda r: w.alerts.append(r); return w
tmp, cfg, d = fresh(); w = make(cfg)
w._find_my_last_seen()
check("rejected session is renewed: no marker, no alert", fw._read_needs_setup(cfg) is None and not w.alerts and token(d) == "new" and Fake.signins == 1)
check("next cycle reads Find My with no further sign-in", w._find_my_last_seen() is not None and Fake.signins == 1)
tmp, cfg, d = fresh("2fa"); w = make(cfg)
w._find_my_last_seen()
check("failed renewal: same marker and alert as before", fw._read_needs_setup(cfg) == "session_expired" and w.alerts == ["session_expired"])
w._find_my_last_seen()
check("backed off afterwards: no more sign-ins", Fake.signins == 1)
tmp, cfg, d = fresh(); (d / "a.session").write_text(json.dumps({"session_token": "fine", "trust_token": "t"})); w = make(cfg)
w._find_my_last_seen()
check("healthy session: no password sign-in", Fake.signins == 0)
tmp, cfg, d = fresh(); w = make(cfg)
Fake._validate_token_orig = Fake._validate_token
Fake._validate_token = lambda s: (_ for _ in ()).throw(PyiCloudAPIResponseException("Request failed to iCloud"))
w._find_my_last_seen()
check("network error: no sign-in, no marker", Fake.signins == 0 and fw._read_needs_setup(cfg) is None)
Fake._validate_token = Fake._validate_token_orig
print("-- early renewal at 7 h")
def setup_at(cfg, hours): fw._write_setup_info(cfg, {"setup_at": (datetime.now() - timedelta(hours=hours)).isoformat(), "assumed": False, "warned_at": None})
def healthy(hours, mode="ok"):
    tmp, cfg, d = fresh(mode); (d / "a.session").write_text(json.dumps({"session_token": "fine", "trust_token": "t"})); setup_at(cfg, hours)
    w = make(cfg); w._rpc = lambda *a, **k: calls.append((a[0], Fake.signins)); return cfg, d, w
calls = []
cfg, d, w = healthy(6.9); w.check_once()
check("6.9 h old: no sign-in", Fake.signins == 0)
calls = []
cfg, d, w = healthy(7.1); w.check_once()
check("7.1 h old: renewed while still working", Fake.signins == 1 and token(d) == "new" and not w.alerts and fw._read_needs_setup(cfg) is None)
check("the Find My report is sent BEFORE the renewal", calls and calls[0][1] == 0, str(calls))
w.check_once()
check("next cycle: no second sign-in (clock restarted at the renewal)", Fake.signins == 1 and not fw._renew_due(cfg, datetime.now()))
check("due again 7 h after the renewal", fw._renew_due(cfg, datetime.now() + timedelta(hours=7, minutes=1)))
cfg, d, w = healthy(7.5, "2fa"); w.check_once(); w.check_once()
check("early failure: old session kept and working, no marker, no second attempt", Fake.signins == 1 and token(d) == "fine" and fw._read_needs_setup(cfg) is None and not w.alerts)
(d / "a.session").write_text(json.dumps({"session_token": "old", "trust_token": "t"})); w.check_once()
check("...and when it later dies: marker + alert, still no second sign-in", fw._read_needs_setup(cfg) == "session_expired" and w.alerts == ["session_expired"] and Fake.signins == 1)
tmp, cfg, d = fresh()
check("unknown setup age: not due", not fw._renew_due(cfg, now))
print("-- network failures retry, three in a row at most")
real_srp = Fake._srp_authentication
def net(s):
    Fake.signins += 1
    try: raise PyiCloudAPIResponseException("Request failed to iCloud")
    except PyiCloudAPIResponseException as e: raise RuntimeError("wrapped") from e
Fake._srp_authentication = net
tmp, cfg, d = fresh()
ok, note = fw._renew_session(cfg, "a@example.com", now)
check("first network failure says it will retry", not ok and "will retry" in note, note)
check("not before 20 minutes", not fw._renew_session(cfg, "a@example.com", now + timedelta(minutes=19))[0] and Fake.signins == 1)
fw._renew_session(cfg, "a@example.com", now + timedelta(minutes=20))
n3 = fw._renew_session(cfg, "a@example.com", now + timedelta(minutes=40))[1]
fw._renew_session(cfg, "a@example.com", now + timedelta(days=1))
check("stops after the third", Fake.signins == 3 and "will retry" not in n3, f"{Fake.signins} {n3}")
Fake._srp_authentication = real_srp
check("an Apple rejection is not treated as network", not fw._is_network_error(PyiCloudAPIResponseException("no", 401)))
src = (ROOT / "eyeguard/findmy_watcher.py").read_text()
check("--setup resets the renewal record", "_clear_needs_setup(cfg)\n    _reset_renew(cfg)" in src)
check("renewal is called only by the rejection helper and the early path", src.count("_renew_session(self.cfg") == 2 and src.count("_rejected(f") == 2)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
