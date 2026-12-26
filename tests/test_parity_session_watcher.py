#!/usr/bin/env python3
"""Parity: eyeguard/session_watcher.py against the version it replaces. macOS calls are faked, so it runs
anywhere: same commands, web requests, sleep-marker calls, baseline file and log lines. Skips without the base."""
import ctypes, importlib.util, io, json, os, random, re, subprocess, sys, tempfile, urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:eyeguard/session_watcher.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)
tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)

with mock.patch.object(ctypes, "CDLL", lambda *a, **k: mock.MagicMock()), \
     mock.patch.object(ctypes.c_void_p, "in_dll", create=True, new=lambda *a: ctypes.c_void_p()):
    spec = importlib.util.spec_from_file_location("eyeguard._v1_sw", tmp / "v1.py")
    v1 = importlib.util.module_from_spec(spec); spec.loader.exec_module(v1)
    sys.modules.pop("eyeguard.session_watcher", None)
    import eyeguard.session_watcher as v2

LIBS = ["r-x/r-x SM=COW  /usr/lib/a.dylib", "r--/rwx SM=COW  /Users/x/data.loctable",
        "r-x/rwx SM=PRV  /tmp/evil lib.dylib", "r-x/r-x SM=COW  /Applications/EyeGuard.app/Contents/py"]


def run(mod, seed):
    rng = random.Random(seed); seen = []; d = Path(tempfile.mkdtemp())

    def sub(cmd, **kw):
        seen.append(("cmd", tuple(cmd), kw.get("timeout")))
        if rng.random() < 0.08:
            raise OSError("x")
        name = os.path.basename(cmd[0])
        out = {"dscl": rng.choice(["root 0\njonah 501\n", "jonah 501\nnew 502\nbad x\n", ""]),
               "stat": rng.choice(["jonah\n", "root\n", "other\n", ""]),
               "pgrep": rng.choice(["4242\n99\n", "", "zz\n"]),
               "vmmap": "\n".join(rng.sample(LIBS, rng.randint(0, len(LIBS)))),
               "sysctl": rng.choice(["{ sec = 1792374535, usec = 98 } x", "junk"]),
               "last": rng.choice(["reboot ~ a\nshutdown ~ b\n", "reboot ~ a\nreboot ~ b\n", "reboot ~\n"])}[name]
        return subprocess.CompletedProcess(cmd, 0, stdout=out)

    class Opener:
        def open(self, req, timeout):
            seen.append(("web", req.full_url, sorted(req.headers.items()), req.data, timeout))
            a = rng.choice([200] * 5 + ["net", 404, 503])
            if a == "net":
                raise urllib.error.URLError("down")
            if a != 200:
                raise urllib.error.HTTPError(req.full_url, a, "x", {}, None)
            return io.BytesIO(b"")

    libc = mock.MagicMock()
    libc.csops.side_effect = lambda *a: rng.choice([0, 1])
    libc.sysctl.side_effect = lambda *a: rng.choice([0, 0, 1])
    iokit = mock.MagicMock()
    iokit.IOAllowPowerChange.side_effect = lambda *a: seen.append(("allow", a))
    marker = mock.MagicMock()
    marker.mark_asleep.side_effect = lambda: seen.append("mark")
    marker.clear_asleep.side_effect = lambda: seen.append("clear")
    log = []

    def fake_print(*a, **k):
        log.append(re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+ ", "", " ".join(map(str, a))))

    sock = mock.MagicMock()
    sock.return_value.sendto.side_effect = lambda data, to: seen.append(("udp", data, to))
    with mock.patch.object(mod.subprocess, "run", sub), mock.patch.object(mod, "_opener", Opener()), \
         mock.patch.object(mod, "_libc", libc), mock.patch.object(mod, "_IOKit", iokit), \
         mock.patch.object(mod, "sleep_marker", marker), mock.patch.object(mod, "print", fake_print, create=True), \
         mock.patch.object(mod, "_BASELINE_PATH", d / "base.json"), mock.patch.object(mod.time, "sleep", lambda s: None), \
         mock.patch.object(mod.ssh_watch, "collect", lambda: {"k": 1}), \
         mock.patch.object(mod.agent_build, "monitor_pid", lambda: 1), \
         mock.patch.object(mod.agent_build, "cdhash", lambda p: rng.choice(["abc", None])), \
         mock.patch("socket.socket", sock):
        w = mod.SessionWatcher("https://x.invalid/", "anon", "jonah", sleep_relay_router_ip="192.0.2.1",
                               sleep_relay_token="t")
        s = mod.SleepWatcher(w)
        kinds = [mod._K_CAN_SLEEP, mod._K_WILL_SLEEP, mod._K_WILL_NOT_SLEEP, mod._K_HAS_POWERED_ON,
                 mod._K_WILL_POWER_OFF, mod._K_WILL_RESTART, 0]
        for _ in range(6):
            w._check_and_heartbeat(); w._report_build(); w._report_ssh()
            s._handle(None, 0, rng.choice(kinds), 5)
        base = (d / "base.json").read_text() if (d / "base.json").exists() else ""
    return seen, log, base


for seed in range(800):
    a, b = run(v1, seed), run(v2, seed)
    if a != b:
        which = [n for n, x, y in zip(("calls", "log", "baseline"), a, b) if x != y]
        print(f"FAILED seed {seed}: {which} differ")
        for x, y in zip(a[0] + a[1], b[0] + b[1]):
            if x != y:
                print("  v1", str(x)[:200], "\n  v2", str(y)[:200]); break
        sys.exit(1)
print("PASSED: session watcher parity over 800 scripted runs")
