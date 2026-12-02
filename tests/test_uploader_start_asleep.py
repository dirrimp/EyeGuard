#!/usr/bin/env python3
"""2026-12-02: a monitor process that STARTS while the Mac is in a real sleep (a deploy raced the lid close by 4 s) stays suspended: it beacons the
clean sleep state, never 'alive', until a wake. Fakes only; nothing is contacted. Run: python3 tests/test_uploader_start_asleep.py"""
import sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
from eyeguard import sleep_marker as sm
from eyeguard.uploader import SupabaseUploader
tmp = Path(tempfile.mkdtemp()); sm.MARKER = tmp / "asleep"; sm.boot_epoch = lambda: None

def make(idle=None):
    u = SupabaseUploader("https://x.invalid", "k", str(tmp / "pending.jsonl"))
    u.sent = []
    u.send_heartbeat = lambda: u.sent.append("alive")
    u._send_suspend_beacon = lambda: u.sent.append("beacon")
    u._flush = lambda: None
    u._log_diag = lambda m: u.sent.append("log:" + m.split(" (")[0][:30])
    u._seconds_since_input = lambda: idle
    return u
def run_worker(u, cycles=1):
    n = {"i": 0}
    def wait(_):
        n["i"] += 1
        if n["i"] >= cycles: u._stop.set()
    u._wake.wait = wait; u._worker()
def sent(u): return [x for x in u.sent if not x.startswith("log:")]

print("A. startup")
sm.clear_asleep(); u = make(); run_worker(u)
check("no marker: starts normally and sends 'alive' (unchanged behaviour)", sent(u) == ["alive", "alive"] and not u._suspended, str(sent(u)))
sm.mark_asleep(); u = make(idle=100000); run_worker(u, 3)
check("marker set: never sends 'alive', only the clean sleep beacon", "alive" not in sent(u) and sent(u).count("beacon") >= 3 and u._suspended, str(sent(u)))
sm.mark_asleep(now=time.time() - 25 * 3600); u = make(); run_worker(u)
check("a marker older than 24 h is ignored", sent(u)[0] == "alive" and not u._suspended)
sm.mark_asleep(); sm.boot_epoch = lambda: time.time() + 5; u = make(); run_worker(u)
check("a marker from before the last boot is ignored", sent(u)[0] == "alive")
sm.boot_epoch = lambda: None
sm.MARKER.write_text("garbage"); u = make(); run_worker(u)
check("a malformed marker means awake", sent(u)[0] == "alive")

print("B. waking up")
sm.mark_asleep(now=time.time() - 3600); u = make(idle=100000); u._start_suspended_if_asleep()
u._end_marker_suspend_if_awake()
check("still asleep, no input: stays suspended", u._suspended and sent(u) == [])
sm.clear_asleep(); u._end_marker_suspend_if_awake()
check("marker cleared by the real wake: resumes with an 'alive' heartbeat", not u._suspended and not u._marker_suspended and sent(u) == ["alive"], str(sent(u)))
sm.mark_asleep(now=time.time() - 3600); u = make(idle=10); u._start_suspended_if_asleep(); u._end_marker_suspend_if_awake()
check("marker stuck but the keyboard/trackpad was touched after the sleep began: resumes", not u._suspended and sent(u) == ["alive"], str(sent(u)))
sm.mark_asleep(now=time.time() - 3600); u = make(idle=7200); u._start_suspended_if_asleep(); u._end_marker_suspend_if_awake()
check("last input was BEFORE the sleep began: stays suspended", u._suspended)
sm.mark_asleep(); u = make(idle=None); u._start_suspended_if_asleep(); u._end_marker_suspend_if_awake()
check("input cannot be read: the marker alone decides (stays suspended until it clears)", u._suspended)
sm.mark_asleep(); u = make(idle=100000); u._start_suspended_if_asleep(); u.resume()
check("the normal wake event (resume) also ends it", not u._suspended and not u._marker_suspended and sent(u) == ["alive"])
sm.mark_asleep(); u = make(idle=100000); u._start_suspended_if_asleep(); u.suspend()
check("a real sleep event takes over from the marker state", u._suspended and not u._marker_suspended)

print("C. the race that happened")
src = (ROOT / "eyeguard/uploader.py").read_text()
check("the startup pulse is chosen after the marker check", src.index("self._start_suspended_if_asleep()\n        # Pulse") > 0)
check("the check also runs every cycle before the heartbeat", src.index("self._end_marker_suspend_if_awake()\n            if self.heartbeat") > 0)
check("the module never writes or clears the marker (only session_watcher does)", "mark_asleep" not in src and "clear_asleep" not in src)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
