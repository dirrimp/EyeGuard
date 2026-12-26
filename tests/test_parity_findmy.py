#!/usr/bin/env python3
"""Parity: eyeguard/findmy_watcher.py against the version it replaces, with a FAKE Apple service (no network, no
pyicloud needed): same Apple calls, server requests, log lines and data files. Skips without the base revision."""
import contextlib, importlib.util, io, json, os, random, subprocess, sys, tempfile, types, urllib.request
from datetime import datetime, timedelta
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:eyeguard/findmy_watcher.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)
import eyeguard.findmy_watcher as v2   # noqa: E402
spec = importlib.util.spec_from_file_location("eyeguard._v1_fm", tmp / "v1.py")
v1 = importlib.util.module_from_spec(spec); spec.loader.exec_module(v1)

exc = types.ModuleType("pyicloud.exceptions")
class APIError(Exception):
    def __init__(self, msg, code=None):
        super().__init__(msg); self.code = code
exc.PyiCloudAPIResponseException = APIError
for n in ("PyiCloudFailedLoginException", "PyiCloud2FARequiredException", "PyiCloudAuthRequiredException",
          "PyiCloudAcceptTermsException"):
    setattr(exc, n, type(n, (Exception,), {}))


class Device:
    def __init__(self, name, stamp, seen):
        self.name, self.stamp, self.seen = name, stamp, seen
    def status(self):
        return {"name": self.name, "deviceDisplayName": "iPhone"}
    @property
    def location(self):
        self.seen.append(("locate", self.name))
        return {"timeStamp": self.stamp} if self.stamp else None


def fake_service(rng, seen):
    def maybe(*choices):
        return rng.choice(choices)

    def fail(where):
        kind = maybe(*[None] * 9, "net", "500", "421", "terms", "auth", "login", "2fa", "os")
        seen.append((where, kind))
        if kind == "net": raise APIError("x", None)
        if kind == "500": raise APIError("x", 503)
        if kind == "421": raise APIError("x", 421)
        if kind == "terms": raise exc.PyiCloudAcceptTermsException("terms")
        if kind == "auth": raise exc.PyiCloudAuthRequiredException("auth")
        if kind == "login": raise exc.PyiCloudFailedLoginException("login")
        if kind == "2fa": raise exc.PyiCloud2FARequiredException("2fa")
        if kind == "os": raise ConnectionError("os")

    class Session:
        def __init__(self, path):
            self.session_path = str(path)
            self.data = json.loads(path.read_text()) if path.exists() else {}
            self.cookies = {"X-APPLE-WEBAUTH-TOKEN": "c"} if maybe(*[1] * 9, 0) else {}
        def post(self, url, json=None):
            seen.append(("post", url, json)); fail("accountLogin")
            return types.SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"ok": 1})

    class Service:
        _setup_endpoint = "https://setup.invalid"
        def __init__(self, apple_id, password, cookie_directory, authenticate=True):
            seen.append(("service", apple_id, password, authenticate))
            self.path = Path(cookie_directory) / "s.session"
            self.session = Session(self.path)
            self.requires_2fa = maybe(*[False] * 15, True); self.requires_2sa = False
            self.is_trusted_session = maybe(*[True] * 15, False)
        def _validate_token(self):
            fail("validate"); return {}
        def _update_state(self):
            seen.append("update")
        def _srp_authentication(self):
            fail("srp")
            if maybe(0, 0, 0, 0, 0, 1):
                self._request_2fa_code()
            if maybe(*[1] * 7, 0):
                self.session.data["session_token"] = "new%d" % rng.randint(0, 9)
                self.path.write_text(json.dumps(self.session.data))
        @property
        def devices(self):
            fail("devices")
            names = ["Jonah iPhone", "Jonah old iPhone", "Jonah Dirrim iPhone 16", "Dad iPhone"]
            return [Device(n, maybe(None, 1792000000000, 1792000500000), seen) for n in rng.sample(names, rng.randint(0, 4))]

    pkg = types.ModuleType("pyicloud"); pkg.PyiCloudService = Service; pkg.exceptions = exc
    return pkg


def run(mod, seed):
    rng = random.Random(seed); seen = []; log = []; d = Path(tempfile.mkdtemp())
    clock = [datetime(2026, 12, 1, 12, 0, 0)]

    class Now(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0] if tz is None else clock[0].replace(tzinfo=tz)

    class Opener:
        def open(self, req, timeout):
            seen.append(("web", req.full_url, sorted(req.headers.items()),
                         json.loads(req.data), timeout))
            if rng.random() < 0.1:
                raise OSError("down")
            return io.BytesIO(b"")

    cfg = {"logging": {"flag_log": str(d / "f.log")}, "findmy": {"auto_renew": rng.random() < 0.9}}
    if rng.random() < 0.95:
        (d / ".findmy_credentials.json").write_text(json.dumps({"apple_id": "a@example.com", "password": "p"}))
    if rng.random() < 0.9:
        at = clock[0] - timedelta(hours=rng.choice([1, 8, 30, 600]))
        (d / ".findmy_setup_info.json").write_text(json.dumps({"setup_at": at.isoformat(), "assumed": False, "warned_at": None}))
    (d / ".findmy_session").mkdir()
    if rng.random() < 0.9:
        (d / ".findmy_session" / "s.session").write_text(json.dumps(
            {"session_token": "tok", "trust_token": rng.choice(["t", "t", "t", ""])}))
    pkg = fake_service(rng, seen)

    def sysctl(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 0, stdout="{ sec = 1796100000, usec = 1 }")

    with mock.patch.dict(sys.modules, {"pyicloud": pkg, "pyicloud.exceptions": exc}), \
         mock.patch.object(mod, "datetime", Now), mock.patch.object(mod, "_opener", Opener()), \
         mock.patch.object(mod, "_hardened_dns", contextlib.nullcontext), \
         mock.patch.object(mod, "print", lambda *a, **k: log.append(" ".join(map(str, a)).replace(str(d), "D")), create=True), \
         mock.patch("subprocess.run", sysctl), mock.patch("time.time", lambda: 1796200000.0):
        w = mod.FindMyWatcher(cfg, "https://x.invalid/", "anon", "jonah", extra_phones={"jada": ["dirrim", "iphone 16"]})
        w.shadow = rng.random() < 0.05
        for _ in range(8):
            w.check_once()
            clock[0] += timedelta(minutes=rng.choice([10, 25, 200, 480]))
    files = {str(p.relative_to(d)): p.read_text() for p in sorted(d.rglob("*")) if p.is_file() and p.name != ".findmy_watcher.lock"}
    return seen, log, files


hits = {}
for seed in range(1500):
    a, b = run(v1, seed), run(v2, seed)
    if a != b:
        print(f"FAILED seed {seed}: {[n for n, x, y in zip(('calls', 'log', 'files'), a, b) if x != y]} differ")
        for x, y in zip(a[0] + a[1], b[0] + b[1]):
            if x != y:
                print("  v1", str(x)[:240], "\n  v2", str(y)[:240]); break
        sys.exit(1)
    for key in ("renewal renewed", "early renewal", "death trace", "cycle ok", "TIMED OUT", "picked the freshest",
                "network; will retry", "session is", "accept the updated"):
        hits[key] = hits.get(key, 0) + any(key in ln for ln in a[1])
print("paths reached:", hits)
print("PASSED: Find My parity over 1500 scripted runs")
