#!/usr/bin/env python3
"""Parity: router/eyeguard-dnsnet.py against the version it replaces (read from git). The same random tcpdump lines
through every capture handler must produce identical flag rows and statistics. No network. Skips without the base."""
import importlib.util, json, os, random, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:router/eyeguard-dnsnet.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)
(tmp / "c.json").write_text(json.dumps({"api_key": "k", "supabase_url": "https://x.invalid", "explicit_terms": ["porn"],
    "noise_domains": ["telemetry"], "dnsnet_expected_tunnels": [{"src": "192.168.8.231", "dst": "203.0.113.0/24", "port": 51820}]}))
os.environ["EG_PHONE_CONF"] = str(tmp / "c.json")


class Stop(BaseException):
    pass


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def drive(m, loop, lines):
    """Run one real capture loop over fixed lines, then stop it at its restart sleep."""
    class P:
        stdout = lines
        def wait(self): pass
        def poll(self): return None
    m._spawn = lambda *a, **k: P()
    real = m.time.sleep
    def stop(_): raise Stop
    m.time.sleep = stop
    try:
        getattr(m, loop)("br-lan")
    except Stop:
        pass
    finally:
        m.time.sleep = real


rng = random.Random(11)
SRC = ["192.168.8.50", "192.168.8.231", "10.1.0.3", "8.8.4.4", "192.168.8.1"]
DST = ["1.1.1.1", "8.8.8.8", "192.168.8.1", "203.0.113.9", "198.18.0.7", "93.184.216.34", "192.168.8.231"]
NAMES = ["porn.example", "a.porn.com", "nordvpn.com", "x.torproject.org", "mask.icloud.com", "mask-api.icloud.com",
         "dns.google", "apple.com", "telemetry.x.com", "q" * 60 + ".evil.example"]
PORTS = [53, 443, 853, 1194, 1723, 1701, 51820, 500, 4500, 1080, 9050, 8080]


def dns_line():
    return (f"12:00:00.0 IP {rng.choice(SRC)}.5000 > {rng.choice(DST)}.53: {rng.randint(1,9999)}+ "
            f"{rng.choice(['A?', 'TXT?', 'HTTPS?'])} {rng.choice(NAMES)}. (40)\n")


def flow_line():
    return f"12:00:00.0 IP {rng.choice(SRC)}.5000 > {rng.choice(DST)}.{rng.choice(PORTS)}: {rng.choice(['Flags [S],', 'UDP, length 148'])}\n"


def hello(sni):
    name = sni.encode()
    ext = (0).to_bytes(2, "big") + (len(name) + 5).to_bytes(2, "big") + (len(name) + 3).to_bytes(2, "big") + b"\0" + len(name).to_bytes(2, "big") + name
    body = b"\x03\x03" + b"r" * 32 + b"\0" + b"\0\2\x13\x01" + b"\1\0" + len(ext).to_bytes(2, "big") + ext
    tls = b"\x16\x03\x01" + (len(body) + 4).to_bytes(2, "big") + b"\x01" + len(body).to_bytes(3, "big") + body
    tcp = (5000).to_bytes(2, "big") + (443).to_bytes(2, "big") + b"\0" * 8 + b"\x50\x18" + b"\0" * 6
    total = 20 + len(tcp) + len(tls)
    ip = b"\x45\0" + total.to_bytes(2, "big") + b"\0" * 5 + b"\x06\0\0" + bytes(map(int, rng.choice(SRC).split("."))) + bytes(map(int, rng.choice(DST).split(".")))
    pkt = ip + tcp + tls
    out = ["12:00:00.0 IP x > y: Flags [P.]\n"]
    for i in range(0, len(pkt), 16):
        h = pkt[i:i + 16].hex()
        out.append(f"\t0x{i:04x}:  " + " ".join(h[j:j + 4] for j in range(0, len(h), 4)) + "\n")
    return out


feeds = {"dns_loop": [dns_line() for _ in range(3000)], "flow_loop": [flow_line() for _ in range(2000)],
         "udp_loop": [flow_line() for _ in range(1000)], "wg_loop": [flow_line() for _ in range(500)],
         "sni_loop": [l for _ in range(500) for l in hello(rng.choice(NAMES))]}
def compare(local):
    results = []
    for name, path in (("v1", tmp / "v1.py"), ("v2", ROOT / "router" / "eyeguard-dnsnet.py")):
        m = load(name, path)
        rows = []
        clock = [1_000_000.0]
        def tick():
            clock[0] += 0.5
            return clock[0]
        m.time.time, real_time = tick, m.time.time
        m._emit = rows.append
        m.now_iso = lambda: "T"
        m.local_ips = lambda *a, **k: set(local)
        m.device_label = lambda ip: ip
        m.identify = lambda ip: {"name": ip}
        m.excluded_by_mac = lambda *a: set()
        m.covered_by_live_monitor = lambda ip, cls, now=None: False
        m._VPN.update(starts=[m._ip2int("198.18.0.0")], ends=[m._ip2int("198.18.0.255")])
        m._TOR["all"] = {"93.184.216.34"}
        for loop, lines in feeds.items():
            drive(m, loop, lines)
        m.sweep_pending(clock[0] + 100)
        m.time.time = real_time
        stats = {k: v for k, v in m._STATS.items() if k != "since"}
        results.append((rows, stats, m._PENDING))
    (r1, s1, p1), (r2, s2, p2) = results
    ok = r1 == r2 and s1 == s2 and p1 == p2
    print(f"v1 rows={len(r1)} v2 rows={len(r2)} stats equal={s1 == s2}")
    if not ok:
        for a, b in zip(r1, r2):
            if a != b:
                print(a, b, sep="\n"); break
        print({k: (s1.get(k), s2.get(k)) for k in set(s1) | set(s2) if s1.get(k) != s2.get(k)})
    return ok and len(r1) > 100


# the second case: the router's address lookup returned nothing; every event must still be reported
ok = all([compare({"192.168.8.1", "127.0.0.1"}), compare(set())])
print("PASSED: network monitor parity" if ok else "FAILED")
sys.exit(0 if ok else 1)
