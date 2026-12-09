#!/usr/bin/env python3
"""android/onn-monitor/magisk/onn_report/service.sh run on a Mac with fake module folders and fake magisk/getprop. Synthetic data only.
It proves the OUTPUT shape and the change detection; whether the real box returns what the fakes return is the on-box spike
(docs/ONN-PHASE-C-ROOT-FACTS.md). Run: python3 tests/test_onn_report_module.py"""
import json, os, re, shutil, stat, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "android/onn-monitor/magisk/onn_report/service.sh"
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)

t = Path(tempfile.mkdtemp()); mods = t / "modules"; out = t / "files"; bin_ = t / "bin"
for d in (mods, out, bin_): d.mkdir()
def sh(name, body):
    p = bin_ / name; p.write_text("#!/bin/sh\n" + body); p.chmod(0o755); return p
sha = sh("sha256sum", 'if [ $# -eq 0 ]; then shasum -a 256 | sed "s/ *-$//"; else shasum -a 256 "$@"; fi\n')
mag = sh("magisk", 'echo "uid=2000|policy=2"; echo "uid=10123,policy=1"\n')
gp = sh("getprop", 'echo 20\n')
def mk(id_, files):
    d = mods / id_; d.mkdir(parents=True, exist_ok=True)
    for n, c in files.items(): (d / n).parent.mkdir(parents=True, exist_ok=True); (d / n).write_text(c)
mk("onn_sf_offset", {"module.prop": "id=onn_sf_offset\n", "system.prop": "debug.sf.early_gl_phase_offset_ns=4000000\n"})
mk("onn_usb_host", {"module.prop": "id=onn_usb_host\n", "service.sh": "echo SECRET-CONTENT-NOT-TO-LEAK\n"})
def run(**kw):
    env = dict(os.environ, EG_MODROOT=str(mods), EG_OUTDIR=str(out), EG_SHA256=str(sha), EG_MAGISK=str(mag), EG_GETPROP=str(gp), EG_LOOP="0")
    env.update(kw)
    r = subprocess.run(["sh", str(SCRIPT)], env=env, capture_output=True, text=True)
    f = out / "root_facts.json"
    return r, (json.loads(f.read_text()) if f.exists() else None)

print("onn_report/service.sh")
r, a = run()
check("runs clean and writes valid JSON", r.returncode == 0 and a is not None, r.stderr[-200:])
check("shape: v1, epoch, modules, su, vdec_margin", a and a["v"] == 1 and isinstance(a["generated_at"], int) and abs(a["generated_at"] - __import__("time").time()) < 30
      and a["vdec_margin"] == "20" and set(a) == {"v", "generated_at", "modules", "su", "vdec_margin"}, str(a))
check("modules are id:16-hex, both present", a and sorted(re.match(r"^([A-Za-z0-9._-]+):[0-9a-f]{16}$", m).group(1) for m in a["modules"]) == ["onn_sf_offset", "onn_usb_host"], str(a))
check("root grants parsed from both output styles (| and ,)", a and a["su"] == ["2000:2", "10123:1"], str(a))
check("no file contents leak into the report", "SECRET" not in (out / "root_facts.json").read_text())
check("no temp file left behind", not (out / "root_facts.json.tmp").exists())
r2, b = run()
check("unchanged modules give identical hashes", b["modules"] == a["modules"])
(mods / "onn_usb_host" / "service.sh").write_text("echo changed\n")
r3, c = run()
check("editing a module's script changes only that module's hash", [x for x in c["modules"] if x not in a["modules"]] and [x.split(":")[0] for x in c["modules"] if x not in a["modules"]] == ["onn_usb_host"], str(c))
(mods / "onn_usb_host" / "disable").write_text("")
r4, d = run()
check("a disable flag is reported on the id, hash unchanged by the flag", any(x.endswith(":disabled") for x in d["modules"]) and
      [x.split(":")[1] for x in d["modules"] if x.startswith("onn_usb_host")] == [x.split(":")[1] for x in c["modules"] if x.startswith("onn_usb_host")], str(d))
mk("evil;name", {"module.prop": "x"}); mk("onn_new", {"module.prop": "x"})
r5, e = run()
check("a new module appears; an odd id is neutralised", any(x.startswith("onn_new:") for x in e["modules"]) and any(x.startswith("invalid:") for x in e["modules"]) and not any(";" in x for x in e["modules"]), str(e))
(out / "root_facts.json").unlink()
shutil.rmtree(out); r6, f = run()
check("app folder missing: writes nothing, creates nothing, exits clean", r6.returncode == 0 and f is None and not out.exists())
gp.write_text("#!/bin/sh\nexit 1\n"); out.mkdir()
r7, g = run()
check("unreadable property gives an empty value, not a crash", g is not None and g["vdec_margin"] == "")
check("the script has no network or su/exec of anything unexpected", not re.search(r"\b(curl|wget|nc|ncat|ssh|scp|am |pm |su |settings |setprop|resetprop|rm -rf|dd )", SCRIPT.read_text()))
shutil.rmtree(t)
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "all passed"); sys.exit(1 if fails else 0)
