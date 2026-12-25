#!/usr/bin/env python3
"""Parity: g11/eg_report.py against the version it replaces: same request bytes and same result for every
server answer. No network. Skips without the base revision."""
import importlib.util, io, os, subprocess, sys, tempfile, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:g11/eg_report.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


class Resp(io.BytesIO):
    status = 200


ANSWERS = [200, 204, 400, 401, 403, 404, 422, 429, 500, "timeout"]
CONF = {"supabase_url": "https://x.invalid", "anon_key": "a", "device_token": "t" * 64}


def run(m, answer):
    seen = []
    def urlopen(req, timeout):
        seen.append((req.full_url, req.get_method(), sorted(req.headers.items()), req.data))
        if answer == "timeout":
            raise TimeoutError()
        if answer >= 400:
            raise urllib.error.HTTPError(req.full_url, answer, "x", {}, None)
        r = Resp(b'{"ok":true}'); r.status = answer
        return r
    m.urllib.request.urlopen = urlopen
    out = [m.post(CONF, {"type": "app_installed", "bundle_id": "a"}), m.post(CONF, {"type": "app_snapshot", "apps": []}),
           m.heartbeat(CONF, {"n": 1}), m.rpc_once(CONF, "eg_mdm_sync", {})]
    return out, seen


v1, v2 = load("v1", tmp / "v1.py"), load("v2", ROOT / "g11" / "eg_report.py")
real = urllib.request.urlopen
bad = [a for a in ANSWERS if run(v1, a) != run(v2, a)]
urllib.request.urlopen = real
print("PASSED: reporter parity" if not bad else f"FAILED for answers {bad}: {run(v1, bad[0])[0]} != {run(v2, bad[0])[0]}")
sys.exit(1 if bad else 0)
