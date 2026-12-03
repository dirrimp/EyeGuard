#!/usr/bin/env python3
"""The G11 copy of the Find My cross-check: config matches the Mac's, shadow mode sends nothing, no Mac-only imports, installer is safe.
Synthetic data only. Run with the bundled python: python3 tests/test_findmy_g11.py"""
import os, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
import yaml
mac = yaml.safe_load((ROOT / "config.yaml").read_text())
g11 = yaml.safe_load((ROOT / "g11/findmy/config.yaml").read_text())
for k in ("url", "api_key"):
    check(f"supabase {k} equals the root config", g11["supabase"][k] == mac["supabase"][k])
for k in ("device_name_contains", "jada_device_name_contains", "check_seconds", "check_timeout_seconds"):
    check(f"findmy {k} equals the root config", g11["findmy"][k] == mac["findmy"][k])
check("G11 reports for real (phase 2c): shadow is off", g11["findmy"]["shadow"] is False and g11["findmy"]["enabled"] is True)
check("the Mac copy is off, so exactly ONE live copy reports (two share one session-expired flag)", mac["findmy"]["enabled"] is False and "shadow" not in mac["findmy"])
from eyeguard import findmy_watcher as fw
sent = []
fw._opener = type("O", (), {"open": lambda self, *a, **k: sent.append(a) or (_ for _ in ()).throw(AssertionError("network"))})()
cfg = {"logging": {"flag_log": str(Path(tempfile.mkdtemp()) / "flags.jsonl")}, "findmy": {"shadow": True}}
w = fw.FindMyWatcher(cfg, "http://x", "k", "iphone")
w._rpc("eg_report_findmy_status", {"p_last_seen": "x"}); w._post_flag({"a": 1}); w._alert_session_expired("session_expired")
check("shadow: report, dashboard row and expiry alert send nothing", sent == [], str(len(sent)))
w2 = fw.FindMyWatcher({"logging": cfg["logging"]}, "http://x", "k", "iphone")
try: w2._rpc("eg_report_findmy_status", {})
except AssertionError: pass
check("without shadow the report is sent as before", len(sent) == 1)
check("shadow defaults to off", w2.shadow is False)
src = (ROOT / "eyeguard/findmy_watcher.py").read_text()
check("no import of the Mac agent", "from .main import" not in src)
r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r); import eyeguard.findmy_watcher; print([m for m in sys.modules if m.split('.')[0] in ('Quartz','AppKit','Vision','objc','onnxruntime') or m=='eyeguard.main'])" % str(ROOT)], capture_output=True, text=True)
check("importing the watcher pulls in no Mac-only module", r.stdout.strip() == "[]", r.stdout + r.stderr[-300:])
reqs = (ROOT / "g11/findmy/requirements.txt").read_text().split()
check("every requirement is pinned", reqs and all("==" in x for x in reqs))
print("-- installer in a temp dir with a fake crontab")
t = Path(tempfile.mkdtemp()); tab = t / "tab"; tab.write_text("*/5 * * * * /usr/bin/python3 /opt/kev/mdm/poll.py  # other\n")
fake = t / "crontab"; fake.write_text('#!/bin/sh\nif [ "$1" = -l ]; then cat "%s"; else cat > "%s"; fi\n' % (tab, tab)); fake.chmod(0o755)
env = dict(os.environ, FM_DIR=str(t / "fm"), DATA_DIR=str(t / "data"), CRONTAB_CMD=str(fake), SKIP_VENV="1")
run = lambda *a: subprocess.run(["bash", str(ROOT / "deploy/g11_findmy_install.sh"), *a], env=env, capture_output=True, text=True)
before = tab.read_text(); d = run("--dry-run")
check("dry run changes nothing", d.returncode == 0 and not (t / "fm").exists() and tab.read_text() == before, d.stderr)
i = run()
lines = tab.read_text().splitlines()
check("installs files and keeps other cron lines", i.returncode == 0 and (t / "fm/eyeguard/findmy_watcher.py").exists() and (t / "fm/config.yaml").exists() and "poll.py" in tab.read_text(), i.stderr)
check("exactly one Find My cron line, pointing at the install dir", sum("findmy_watcher" in l for l in lines) == 1 and str(t / "fm/venv/bin/python") in tab.read_text() and str(t / "data/findmy.log") in tab.read_text(), tab.read_text())
check("data dir is private", oct((t / "data").stat().st_mode)[-3:] == "700")
j = run()
check("re-run is stable", j.returncode == 0 and tab.read_text().count("findmy_watcher") == 1 and "Cron: same" in j.stdout, j.stdout)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
