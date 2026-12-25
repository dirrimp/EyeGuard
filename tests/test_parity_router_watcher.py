#!/usr/bin/env python3
"""Parity: the rewritten router watcher against the one it replaces (read from git). Every combination of manifest
contents and component health, over several cycles: same return value, same flags. No network. Skips without the base."""
import importlib.util, itertools, json, os, random, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:router/eyeguard-router-watcher.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)
(tmp / "c.json").write_text(json.dumps({"api_key": "k", "supabase_url": "https://x.invalid"}))
os.environ["EG_PHONE_CONF"] = str(tmp / "c.json")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.log_lines = []
    return m


v1, v2 = load("v1", tmp / "v1.py"), load("v2", ROOT / "router" / "eyeguard-router-watcher.py")
NAMES = ["eyeguard-phone.py", "connlog.sh", "connlog.init", "eyeguard-phone-jada.init", "eyeguard-dnsnet.py", "eyeguard-dnsnet.init"]
PATHS = ["/usr/bin/eyeguard-phone.py", "/usr/bin/connlog.sh", "/etc/init.d/connlog", "/etc/init.d/eyeguard-phone-jada",
         "/usr/bin/eyeguard-dnsnet.py", "/etc/init.d/eyeguard-dnsnet"]
rng = random.Random(3)
fails = 0
for trial in range(4000):
    for m in (v1, v2):
        for n in ("_CONNLOG_BAD", "_JADA_BAD", "_DNSNET_BAD"):
            if hasattr(m, n): getattr(m, n)[0] = 0
        for n in ("_CONNLOG_ALERTED", "_JADA_ALERTED", "_DNSNET_ALERTED"):
            if hasattr(m, n): getattr(m, n)[0] = False
        if hasattr(m, "_STATE"): m._STATE.clear()
    cycles = []
    for _ in range(5):
        cycles.append(dict(
            manifest=None if rng.random() < 0.1 else {n: "good" for n in NAMES if rng.random() < 0.8},
            files={p: rng.choice(["good", "good", "good", "bad", None]) for p in PATHS},
            ps=rng.choice([None, "", "x /usr/bin/eyeguard-phone.py", "x eyeguard-phone.py --conf /etc/eyeguard/phone-jada.json",
                           "conntrack -E\nconnlog.sh\neyeguard-dnsnet.py\neyeguard-phone.py\neyeguard-phone.py --conf /etc/eyeguard/phone-jada.json"]),
            connlog=(rng.choice([True, True, False, None]), rng.choice([5, 301, None]), rng.random() < 0.9, rng.choice([None, 100, 9999])),
            dnsnet=(rng.choice([True, False, None]), rng.random() < 0.9, rng.choice([None, 5, 301]), rng.choice([None, 1, 4]), rng.choice([None, 4]), rng.choice([None, 100, 9999])),
            enabled=rng.random() < 0.9, uptime_ok=rng.random() < 0.9, post_ok=rng.random() < 0.8))
    out = []
    for m in (v1, v2):
        got = []
        for c in cycles:
            posts = []
            m._fetch_manifest = lambda: c["manifest"]
            m._file_hash = lambda p: c["files"].get(p)
            m._script_hash = lambda: c["files"]["/usr/bin/eyeguard-phone.py"]
            m._ps = lambda: c["ps"]
            m._connlog_inputs = lambda: c["connlog"]
            m._dnsnet_inputs = lambda: c["dnsnet"]
            m._post_flag = lambda detail, what="router connection log", title="Router connection log": (posts.append((detail, what, title)) or c["post_ok"])
            m.glob.glob = lambda pat: ["x"] if c["enabled"] else []
            m.open = lambda path, *a, **k: __import__("io").StringIO("99999 1" if c["uptime_ok"] else "50 1")
            got.append((m._check_once(), posts))
        out.append(got)
    if out[0] != out[1]:
        fails += 1
        if fails < 3:
            print("DIFF", trial, out[0], out[1], sep="\n")
import contextlib
print("PASSED: router watcher parity (4000 random 5-cycle runs)" if not fails else f"FAILED: {fails} runs differ")
sys.exit(1 if fails else 0)
