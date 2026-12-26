#!/usr/bin/env python3
"""Parity: eyeguard/menubar.py's detection loop against the version it replaces. Screen, model, logger, uploader
and clock are all FAKES, so it runs anywhere: same flags, uploads, log lines, menu text. Skips without the base."""
import enum, importlib.util, json, os, random, subprocess, sys, tempfile, types
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
BASE = os.environ.get("EG_PARITY_BASE", "origin/main")
src = subprocess.run(["git", "-C", str(ROOT), "show", f"{BASE}:eyeguard/menubar.py"], capture_output=True, text=True)
if src.returncode:
    print(f"[skip] {BASE} not available"); sys.exit(0)

Verdict = enum.Enum("Verdict", {"SAFE": "safe", "ALERT": "alert", "FLAGGED": "flagged", "REVIEW": "review"})
rumps = types.ModuleType("rumps")
class App:
    def __init__(self, *a, **k): pass
rumps.App = App
rumps.MenuItem = lambda title: types.SimpleNamespace(title=title)
rumps.Timer = lambda fn, n: types.SimpleNamespace(start=lambda: None)
fakes = {"rumps": rumps}
for name, attrs in {"capture": ["ScreenCapturer"], "capture_permission": ["PermissionWatch", "screen_capture_permitted"],
                    "context": ["capture_context", "frontmost_is_self", "is_ignored"],
                    "extensions": ["scan", "is_questionable"], "vm_monitor": ["scan"], "integrity": ["IntegrityWatcher"],
                    "risk": ["assess", "pattern_hits"], "detector": [], "logger": ["FlagLogger"],
                    "main": ["build_detector", "load_config"], "uploader": ["SupabaseUploader"],
                    "textscan": ["ocr", "match_terms"], "retention": ["prune"]}.items():
    m = types.ModuleType("eyeguard." + name)
    for a in attrs:
        setattr(m, a, mock.MagicMock())
    fakes["eyeguard." + name] = m
fakes["eyeguard.detector"].Verdict = Verdict
sys.modules.update(fakes)

tmp = Path(tempfile.mkdtemp())
(tmp / "v1.py").write_text(src.stdout)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


v1 = load("eyeguard._v1_menubar", tmp / "v1.py")
v2 = load("eyeguard._v2_menubar", ROOT / "eyeguard" / "menubar.py")

CTX = [{"app": "Safari", "url": "https://a.invalid/x", "window_title": "term one"}, {"app": "Safari", "url": None, "window_title": None},
       {"app": "Safari", "url": None, "window_title": "Netflix show"}, {"app": "Claude", "url": None, "window_title": "code"},
       {"app": "Mail", "url": None, "window_title": "hello"}, {"app": None}]


def run(mod, seed):
    rng = random.Random(seed); out = []; d = Path(tempfile.mkdtemp())
    clock = [1_000_000.0]; steps = [0]
    log, frames = d / "flags.jsonl", d / "frames"
    frames.mkdir()

    def chance(p):
        return rng.random() < p

    def note(*a, **_k):
        out.append(" ".join(map(str, a)).replace(str(d), "D"))

    def meddle():
        clock[0] += rng.choice([1, 3, 9, 20, 70, 400, 2000])
        k = rng.random()
        if k < 0.25:
            with log.open("a") as f: f.write(f"line{steps[0]}\n")
            (frames / f"{rng.randint(0, 3)}.jpg").write_text(str(steps[0]))
        elif k < 0.30 and log.exists():
            log.write_text("edited\n" + log.read_text()[5:])
        elif k < 0.33 and log.exists():
            log.unlink()
        elif k < 0.36:
            for p in list(frames.iterdir())[:1]: p.unlink()

    class Capturer:
        frames_captured = 0
        def __init__(self, **k): pass
        def capture(self, skip_unchanged):
            meddle()
            if chance(0.05): raise RuntimeError("capture broke")
            for i in range(rng.choice([0, 0, 1, 2])):
                if chance(0.8): self.frames_captured += 1
                yield types.SimpleNamespace(image=f"img{steps[0]}-{i}", display_index=i)

    class Detector:
        def analyze(self, image):
            v = rng.choice([Verdict.SAFE] * 4 + [Verdict.ALERT, Verdict.FLAGGED, Verdict.REVIEW])
            return types.SimpleNamespace(verdict=v, reason=rng.choice(["nudenet=0.9", "clip-red:0.8"]), top_score=0.5)

    class Logger:
        flag_log, flagged_frames_dir = log, frames
        def __init__(self, **k): pass
        def __getattr__(self, name):
            def f(*a, **k):
                rec = (name, [x.verdict.value if hasattr(x, "verdict") else x for x in a], sorted((kk, str(v)) for kk, v in k.items()))
                note("logger", rec); return {"r": str(rec)}
            return f

    class Uploader:
        def __init__(self, **k): note("uploader", sorted(k))
        def __getattr__(self, name):
            return lambda *a: note("up", name, *[x for x in a if not callable(x)])

    class Stop:
        def is_set(self): return steps[0] >= 25
        def wait(self, n): steps[0] += 1; note("wait", n)

    class Thread:
        def __init__(self, target=None, daemon=None): self.target = target
        def start(self): pass

    class Now(datetime):
        @classmethod
        def now(cls, tz=None): return datetime.fromtimestamp(clock[0])

    on = lambda: chance(0.8)
    cfg = {"logging": {"flag_log": str(log)}, "capture": {"displays": "all", "max_width": 1, "change_threshold": 1, "interval_seconds": 2},
           "ignore": {"window_title_contains": []}, "context_risk": {"enabled": on(), "suppress": ["Claude"]},
           "activity_logging": {"enabled": on()}, "drm": {"enabled": on(), "services": ["Netflix"]},
           "extensions": {"enabled": on()}, "vm_monitor": {"enabled": on()},
           "text": {"ocr_enabled": on(), "signals_enabled": on(), "terms": ["term"]},
           "memory_guard": {"enabled": on()}, "supabase": {"enabled": on(), "url": "u", "api_key": "k"}}
    exts, vms = {}, {}

    def scan_ext():
        if chance(0.1): raise OSError()
        if chance(0.3): exts[("Safari", rng.randint(0, 9))] = rng.choice(["vpn", "notes"])
        return dict(exts)

    def scan_vm():
        if chance(0.3): vms[rng.choice(["utm", "qemu", "vbox"])] = "/p"
        return dict(vms)

    perm = types.SimpleNamespace(update=lambda x: chance(0.05))
    patches = dict(load_config=lambda p: cfg, ScreenCapturer=Capturer, build_detector=lambda *a, **k: Detector(),
                   FlagLogger=Logger, SupabaseUploader=Uploader, IntegrityWatcher=mock.MagicMock(),
                   PermissionWatch=lambda: perm, screen_capture_permitted=lambda: True,
                   capture_context=lambda: dict(rng.choice(CTX)), frontmost_is_self=lambda: chance(0.05),
                   is_ignored=lambda c, i: c.get("app") == "Claude",
                   assess=lambda *a: {"keep": chance(0.8), "grade": "Likely", "risk": "high", "demote_to_alert": chance(0.2)},
                   scan_extensions=scan_ext, is_questionable=lambda n, q: n == "vpn", scan_vm=scan_vm,
                   time=types.SimpleNamespace(time=lambda: clock[0]), datetime=Now, print=note,
                   _BASE=d, threading=types.SimpleNamespace(Lock=__import__("threading").Lock, Thread=Thread, Event=Stop))
    ts = fakes["eyeguard.textscan"]
    ts.ocr = lambda img: rng.choice(["term two", "nothing", "term"])
    ts.match_terms = lambda text, terms: ["term", "two"] if "term two" in text else (["term"] if "term" in text else [])
    fakes["eyeguard.risk"].pattern_hits = lambda p, ctx, hay: p.lower() in hay

    def footprint(cmd, **k):
        return types.SimpleNamespace(stdout=f"phys_footprint: {rng.choice([100, 100, 5000])} MB")

    with mock.patch.multiple(mod, create=True, **patches), mock.patch("subprocess.run", footprint), \
         mock.patch("os._exit", lambda c: note("exit", c)), \
         mock.patch.object(mod.EyeGuardApp, "_register_power_observers", lambda self: None), \
         mock.patch.object(mod.EyeGuardApp, "_probe_brightness", lambda self=None: rng.choice([None, 1.0, 80.0, 80.0])), \
         mock.patch.object(mod.EyeGuardApp, "_screen_is_black", lambda self: chance(0.5)), \
         mock.patch.object(mod.EyeGuardApp, "_self_test", lambda self, det: (chance(0.8), "why")):
        app = mod.EyeGuardApp("cfg")
        app._detection_loop()
        app._refresh_ui(None)
    out.append([app._mi_status.title, app._mi_counts.title, app._mi_last.title, app._mi_diag.title, Path(app._current_icon).name])
    for name in ("agent_diagnostic.log", "agent_error.log"):
        p = d / name
        if p.exists():
            lines = p.read_text().splitlines()
            out.append([ln.split(" ", 1)[1] for ln in lines] if name == "agent_diagnostic.log"
                       else [ln for ln in lines if ln.startswith("RuntimeError") or ln.startswith("OSError")])
    return [str(x) for x in out]


hits = {}
for seed in range(1500):
    a, b = run(v1, seed), run(v2, seed)
    if a != b:
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print(f"FAILED seed {seed} step {i}\n  v1 {x[:250]}\n  v2 {y[:250]}"); break
        else:
            print(f"FAILED seed {seed}: lengths {len(a)} {len(b)}")
        sys.exit(1)
    for key in ("'log'", "log_text", "log_activity", "log_drm", "log_extension", "log_vm_software", "report_tamper",
                "[selftest]", "[probe]", "memory-guard", "capture broke", "'RED'", "(RED)", "note_drm_cleared"):
        hits[key] = hits.get(key, 0) + any(key in ln for ln in a)
print("paths reached:", hits)
print("PASSED: menu bar loop parity over 1500 scripted runs")
