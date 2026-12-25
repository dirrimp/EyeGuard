#!/usr/bin/env python3
"""Parity: eyeguard/uploader.py against the version it replaces. Same scripted day, same web requests, same
queue file and same log lines. No network. Skips without the base revision."""
import importlib.util, io, json, os, subprocess, sys, tempfile, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:eyeguard/uploader.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)

import eyeguard.net, eyeguard.uploader as v2   # noqa: E402

spec = importlib.util.spec_from_file_location("eyeguard._v1_uploader", tmp / "v1.py")
v1 = importlib.util.module_from_spec(spec); spec.loader.exec_module(v1)


class Clock:
    now = 1_000_000.0
    def time(self):
        return self.now


def run(mod, answers):
    """One scripted day. `answers` is the server's reply to each request in turn."""
    d = Path(tempfile.mkdtemp()); seen = []; clock = Clock(); replies = iter(answers)

    class Opener:
        def open(self, req, timeout):
            seen.append((req.full_url, req.get_method(), sorted(req.headers.items()), req.data, timeout))
            a = next(replies, 200)
            if a == "net":
                raise urllib.error.URLError("down")
            if a >= 400:
                raise urllib.error.HTTPError(req.full_url, a, "x", {}, None)
            return io.BytesIO(b"true")

    mod._opener = Opener(); mod.time = clock
    mod.print = lambda *a, **k: None
    eyeguard.net.general_internet_reachable = lambda: False
    u = mod.SupabaseUploader("https://x.invalid/", "anon", str(d / "pending.jsonl"))
    u._stop.wait = lambda s: False
    status = {"screen_ok": False, "frames_analyzed": 3, "detector_ok": True}
    u.set_status_provider(lambda: status)
    frame = d / "f.jpg"; frame.write_bytes(b"jpeg")
    for r in ({"verdict": "clear", "timestamp": "t1", "reason": "activity"},
              {"verdict": "flagged", "timestamp": "t2", "reason": "clip-red:0.9", "saved_frame": str(frame)},
              {"verdict": "flagged", "timestamp": "t3", "reason": "x", "saved_frame": str(d / "gone.jpg")},
              {"verdict": "clear", "timestamp": "t1", "reason": "activity"}):
        u.enqueue(r)
    with (d / "pending.jsonl").open("a") as f:
        f.write("not json\n")
    out = []
    def beat():
        try:
            u._heartbeat_with_fast_retry(); u._heartbeat_ok(); out.append("ok")
        except Exception as e:
            u._heartbeat_failed(e, "worker loop"); out.append(type(e).__name__)
    beat(); u._flush(); clock.now += 400; beat(); beat()
    u.note_screen_asleep(); beat(); u.note_screen_resumed(); beat(); clock.now += 200; beat()
    u.note_drm_playing(); beat(); u.note_drm_cleared(); beat()
    u.suspend(); beat(); u.resume(); u._flush()
    try:
        out.append(u.authorized_stop("pw"))
    except Exception as e:
        out.append(type(e).__name__)
    q = (d / "pending.jsonl").read_text().replace(str(d), "D")
    log = (d / "agent_diagnostic.log").read_text() if (d / "agent_diagnostic.log").exists() else ""
    return seen, out, q, [ln.split(" ", 1)[1] for ln in log.splitlines()], (d / "pending_network_gap.json").exists()


import random   # noqa: E402
rng = random.Random(7)
scripts = [[], ["net"] * 12, [404] * 6, [503] * 3, [200, 200, 409, 200], [200, 500, 500, 500, 500, 409, 401]]
scripts += [[rng.choice([200] * 6 + ["net", 404, 409, 500, 503]) for _ in range(40)] for _ in range(600)]
for i, s in enumerate(scripts):
    a, b = run(v1, s), run(v2, s)
    if a != b:
        which = [n for n, x, y in zip(("requests", "results", "queue", "log", "gapfile"), a, b) if x != y]
        print(f"FAILED script {i} {s[:12]}: {which} differ"); sys.exit(1)
print(f"PASSED: uploader parity over {len(scripts)} scripted days")
