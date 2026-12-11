#!/usr/bin/env python3
"""deploy_bundle.sh must never write a launch agent and must refuse BEFORE stopping or replacing anything.
Runs the real script in a scratch HOME with fake launchctl/id-safe shims; nothing real is touched. 2026-12-06 incident: the old script
wrote a shadowing ~/Library/LaunchAgents plist and took the Mac dark.   python3 tests/test_deploy_bundle.py"""
import os, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
SCRIPT = Path(os.environ.get("EG_TEST_SCRIPT") or ROOT / "deploy_bundle.sh")
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)

def scenario(real_plist=True, user_plist=False, devpkg=False, src=True, bootstrap_fails=False, sign_fails=False):
    t = Path(tempfile.mkdtemp())
    home, bindir, log = t / "home", t / "bin", t / "calls.log"
    runtime = home / "Library/Application Support/EyeGuard"
    (home / "Library/LaunchAgents").mkdir(parents=True); bindir.mkdir()
    dst = t / "Applications/EyeGuard.app"; (dst / "Contents").mkdir(parents=True); (dst / "Contents/OLD").write_text("old")
    if src:
        s = runtime / "EyeGuard-bundled.app"; py = s / "Contents/Resources/python/bin"; py.mkdir(parents=True)
        (py / "python3.12").write_text("#!/bin/sh\n"); (py / "python3.12").chmod(0o755)
        site = s / "Contents/Resources/python/lib/python3.12/site-packages"; site.mkdir(parents=True)
        (site / ("transformers" if devpkg else "certifi")).mkdir()
    real = t / "LaunchAgents-real.plist"
    if real_plist: real.write_text("<plist/>")
    if user_plist: (home / "Library/LaunchAgents/com.eyeguard.monitor.plist").write_text("<plist/>")
    sh = bindir / "launchctl"
    sh.write_text(f'#!/bin/sh\necho "launchctl $*" >> "{log}"\n' + ('[ "$1" = bootstrap ] && exit 1\n' if bootstrap_fails else "") + "exit 0\n")
    sh.chmod(0o755)
    sign = bindir / "sign"
    sign.write_text(f'#!/bin/sh\necho "$1" >> "{t}/signed"\nexit {1 if sign_fails else 0}\n'); sign.chmod(0o755)
    env = dict(os.environ, EG_SIGN=str(sign), HOME=str(home), PATH=f"{bindir}:{os.environ['PATH']}", EG_DST=str(dst), EG_REAL_PLIST=str(real),
               EG_SUDO="", EG_SLEEP="0", EG_LSREGISTER="/usr/bin/true")
    r = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    calls = log.read_text() if log.exists() else ""
    return r, calls, home, dst, t

print("deploy_bundle.sh")
r, calls, home, dst, t = scenario()
check("good run exits 0", r.returncode == 0, r.stderr[-200:])
check("never writes a launch agent into ~/Library/LaunchAgents", not list((home / "Library/LaunchAgents").iterdir()))
check("bootout then bootstrap of the REAL plist", "bootout" in calls and "bootstrap" in calls and "LaunchAgents-real.plist" in calls, calls)
check("new app swapped in (old file gone, certifi dir present)", not (dst / "Contents/OLD").exists() and (dst / "Contents/Resources/python/lib/python3.12/site-packages/certifi").is_dir())
check("staging copy removed", not (home / "Library/Application Support/EyeGuard/EyeGuard-bundled.app").exists())
check("the STAGED app is signed, not the installed one", (t / "signed").read_text().strip().endswith("EyeGuard-bundled.app"))
check("prints the re-grant steps", "Screen Recording" in r.stdout and "python3.12" in r.stdout)
shutil.rmtree(t)

for name, kw in [("real launch agent missing", dict(real_plist=False)), ("a user plist would shadow it", dict(user_plist=True)),
                 ("bundle contains transformers", dict(devpkg=True)), ("no bundled app built", dict(src=False)),
                 ("signing fails", dict(sign_fails=True))]:
    r, calls, home, dst, t = scenario(**kw)
    check(f"refuses: {name}", r.returncode != 0, r.stdout[-100:])
    check(f"  and stops nothing, replaces nothing ({name})", calls == "" and (dst / "Contents/OLD").exists(), calls)
    shutil.rmtree(t)

r, calls, home, dst, t = scenario(bootstrap_fails=True)
check("if bootstrap fails (already loaded) it kickstarts instead", r.returncode == 0 and "kickstart -k" in calls, calls + r.stderr)
shutil.rmtree(t)
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "all passed"); sys.exit(1 if fails else 0)
