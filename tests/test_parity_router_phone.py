#!/usr/bin/env python3
"""Parity: the rewritten router/eyeguard-phone.py against the one it replaces (read from git), same inputs, and
every server write must be identical. No network, no docker. Run: python3 tests/test_parity_router_phone.py
The base revision is EG_PARITY_BASE (default origin/main); skips if it is not available."""
import importlib.util, json, os, random, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
old_src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:router/eyeguard-phone.py"],
                         capture_output=True, text=True)
if old_src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)

tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(old_src.stdout)
conf = {"api_key": "k", "supabase_url": "https://x.invalid", "home_ip": "192.168.8.9", "wg_ip": "10.1.0.9",
        "wg_interface": "wg", "wg_peer": "PEER", "explicit_terms": ["porn", "xxx"], "noise_domains": ["apple", "telemetry"],
        "app_map": {"youtube": "YouTube", "reddit": "Reddit"}, "reason_prefix": "", "green_repeat_seconds": 900,
        "router_baseline_file": str(tmp / "base.json"), "connlog_devices": {"phone": ["192.168.8.9", "10.1.0.5"]}}
(tmp / "c.json").write_text(json.dumps(conf))
os.environ["EG_PHONE_CONF"] = str(tmp / "c.json")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    m.now_iso = lambda: "T"
    m.sent = []
    m.sb_post = lambda p, row, prefer="": m.sent.append((p, row)) or True
    m.sb_rpc = lambda n, p: m.sent.append((n, p)) or True
    return m


v1 = load("v1", tmp / "v1.py")
v2 = load("v2", ROOT / "router" / "eyeguard-phone.py")
fails = []


def same(label, a, b):
    ok = a == b
    print(f"  [{'ok  ' if ok else 'FAIL'}] {label}")
    if not ok:
        fails.append(label); print(f"        v1={str(a)[:400]}\n        v2={str(b)[:400]}")


names = ["pornhub.com", "www.xxx.net", "youtube.com", "i.reddit.com.", "apple.com", "x.local", "local", "a.invalid",
         "Example.ORG", "", "sussex.ac.uk", "my-porn.site", "telemetry.vendor.io", "1.0.0.in-addr.arpa", "xxx.example.com"]
same("classify", [v1.classify(n) for n in names], [v2.classify(n) for n in names])
for m in (v1, v2):
    for n in names * 2:
        m._handle_query(n)
    for ip in ("1.1.1.1", "1.1.1.1", "8.8.8.8"):
        m._handle_doh_attempt(ip); m._handle_tor_attempt(ip)
    m._router_tamper_flag("x"); m._querylog_flag("y")
same("rows for queries, DoH, Tor, router and log-health flags", v1.sent, v2.sent)

# liveness: long random sequences, same decisions and same state every step
rng = random.Random(7)
for run in range(300):
    base = {"last_activity": 0.0, "last_home_seen": 0.0, "last_wg_seen": 0.0, "last_rx": -1, "dark_alerted": False,
            "transition_grace_logged": False, "last_poke": 0.0, "poked_at": 0.0}
    a, b, t, rx, bad = dict(base), dict(base), 0.0, 0, None
    for step in range(120):
        t += rng.choice([20, 20, 20, 60, 200])
        rx += rng.choice([0, 0, 92])
        ping, r = rng.random() < 0.2, rng.choice([rx, rx, None])
        ra = v1._evaluate_liveness(a, t, ping, r, 150, 40)
        rb = v2._evaluate_liveness(b, t, ping, r, 150, 40)
        pa = (v1._poke_followup(a, t), v1._should_poke(a, t, ra[1], 75, 45))
        pb = (v2._poke_followup(b, t), v2._should_poke(b, t, rb[1], 75, 45))
        if (ra, a, pa) != (rb, b, pb):
            bad = (run, step, ra, rb, pa, pb); break
    if bad:
        break
same("36,000 random liveness steps: identical decisions, logs and state", None, bad)


class Stop(Exception):
    pass


def heartbeat(m, verdict):
    """Drive the real loop through: alive, silent long enough to go dark, alive again."""
    clock = [1000.0]
    real_time, real_sleep = m.time.time, m.time.sleep
    m.sent.clear(); m.DARK_VERDICT = verdict
    m._STATE.update(last_activity=1000.0, last_home_seen=1000.0, last_wg_seen=1000.0, last_rx=-1, dark_alerted=False)
    m._LAST_REPORT.update(active=None, at=0.0)
    beats = [0]

    def sleep(_):
        clock[0] += 20; beats[0] += 1
        if beats[0] >= 40:
            raise Stop
    m.time.time, m.time.sleep = (lambda: clock[0]), sleep
    m.wg_rx_bytes = lambda: 500 if beats[0] >= 30 else 100
    m.home_ping_alive = lambda: False
    m._dark_probe = lambda: "p"
    try:
        m.heartbeat_loop()
    except Stop:
        pass
    finally:
        m.time.time, m.time.sleep = real_time, real_sleep
    return list(m.sent)


for verdict in ("flagged", "alert", "clear"):
    same(f"heartbeat loop writes, dark_verdict={verdict}", heartbeat(v1, verdict), heartbeat(v2, verdict))

# router check: drift, recovery, peer changes
snaps = [None, {"wan_input_policy": "ACCEPT"}, {}, {"block_dot_ok": False, "wg_peers": ["A" * 20, "C" * 20]}]
good = {k: exp for k, exp, _ in v1._ROUTER_INVARIANTS}
good["wg_peers"] = ["A" * 20, "B" * 20]
same("router invariants table", v1._ROUTER_INVARIANTS, v2._ROUTER_INVARIANTS)


def router(m):
    (tmp / "base.json").write_text(json.dumps(good)); m.sent.clear()
    seq = [dict(good, **(s or {})) for s in snaps]
    real_sleep = m.time.sleep

    def sleep(_):
        if not seq:
            raise Stop
    m.router_snapshot = lambda: seq.pop(0); m.time.sleep = sleep
    try:
        m.router_check_loop()
    except (Stop, IndexError):
        pass
    finally:
        m.time.sleep = real_sleep
    return sorted(json.dumps(x, sort_keys=True) for x in m.sent)


same("router drift rows", router(v1), router(v2))
same("capture and bypass constants", (v1.DOH_IPS, v1.QUERY_RE.pattern, v1.SYN_DST_RE.pattern, v1._CAPTURE_SHAPES),
     (v2.DOH_IPS, v2.QUERY_RE.pattern, v2.SYN_DST_RE.pattern, v2._CAPTURE_SHAPES))
same("connlog allow-list", (v1.CONNLOG_IPMAP, v1._CONNLOG_DROPPED), (v2.CONNLOG_IPMAP, v2._CONNLOG_DROPPED))


def threads(m):
    """What main() starts, with the real loops replaced by names."""
    started = []

    class T:
        def __init__(self, target, args=(), daemon=True):
            started.append((target.__name__, tuple(args)))

        def start(self):
            pass
    real = m.threading.Thread
    m.threading.Thread = T
    m.reap_orphan_captures = lambda: []
    m.heartbeat_loop = lambda: None
    m.signal.signal = lambda *a: None
    out = {}
    try:
        for secondary, token in ((False, "t"), (False, ""), (True, "t")):
            started.clear(); m.SECONDARY, m.SLEEP_RELAY_TOKEN = secondary, token
            m.main(); out[(secondary, token)] = sorted(started)
    finally:
        m.threading.Thread = real
    return out


same("main() starts the same jobs (primary, no relay, secondary)", threads(v1), threads(v2))
print()
if fails:
    print(f"FAILED: {fails}"); sys.exit(1)
print("PASSED: router phone monitor parity")
