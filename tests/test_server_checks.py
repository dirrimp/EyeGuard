"""The server's forced commands run only fixed checks, never the caller's text, and never pass log text through."""
import os, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
fails = []


def check(label, ok, detail=""):
    print(("  ok  " if ok else "  FAIL ") + label + ("" if ok else f"  [{detail}]"))
    if not ok:
        fails.append(label)


HOMEDIR = tempfile.mkdtemp()
os.makedirs(f"{HOMEDIR}/Library/Logs")
USELOG = Path(HOMEDIR) / "Library/Logs/eyeguard-server-checks.log"


def run(script, cmd, env_extra=None):
    env = {"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd, "HOME": HOMEDIR, "SSH_CLIENT": "192.0.2.7 5 22", **(env_extra or {})}
    return subprocess.run([str(script)], env=env, capture_output=True, text=True, timeout=60)


for name, shell in (("mac-check.sh", "/bin/bash"), ("router-check.sh", "/bin/sh")):
    script = ROOT / "tools/server-checks" / name
    if name == "router-check.sh":   # its log path is fixed to /root
        copy = Path(HOMEDIR) / name
        copy.write_text(script.read_text().replace("/root/eyeguard-server-checks.log", str(USELOG)))
        copy.chmod(0o755)
        script = copy
    check(f"{name}: parses", subprocess.run([shell, "-n", str(script)]).returncode == 0)
    check(f"{name}: list works", run(script, "list").stdout.startswith("list\n"))
    with tempfile.TemporaryDirectory() as d:
        mark = Path(d) / "pwned"
        for bad in (f"list; touch {mark}", f"$(touch {mark})", f"`touch {mark}`", f"list\ntouch {mark}", "list ", "*", "", "hashes x"):
            r = run(script, bad)
            check(f"{name}: refuses {bad[:14]!r} and says nothing of it", r.returncode == 64 and r.stdout == "" and "pwned" not in r.stderr, (r.returncode, r.stdout[:60]))
        check(f"{name}: nothing from the caller was executed", not mark.exists())
    text = script.read_text()
    check(f"{name}: no eval, and the request is read once (in case)", "eval" not in text and text.count("SSH_ORIGINAL_COMMAND") == 1)
    USELOG.write_text("")
    run(script, "list"); run(script, "$(id) SECRETWORD")
    lines = USELOG.read_text().splitlines()
    check(f"{name}: each use is recorded, with the address and our own word only",
          [l.split()[1:] for l in lines] == [["192.0.2.7", "list"], ["192.0.2.7", "unknown"]] and "SECRET" not in "".join(lines), lines)
    run(script, "list", {"SSH_CLIENT": "evil `x` 1"})
    check(f"{name}: a strange address is not copied into the log", USELOG.read_text().splitlines()[-1].split()[1] == "unknown")
    USELOG.unlink(); USELOG.mkdir()
    r = run(script, "list")
    check(f"{name}: no record, no check", r.returncode == 73 and r.stdout == "", (r.returncode, r.stdout))
    USELOG.rmdir()

# log text never passes through
with tempfile.TemporaryDirectory() as d:
    live = Path(d) / "live"
    (live / "logs").mkdir(parents=True)
    (live / "logs/sessionwatcher.out.log").write_text(
        "[session_watcher] 2026-12-10T10:00:00.1 heartbeat network error: https://secret.example/token=abc (retrying)\n"
        "[session_watcher] 2026-12-10T10:01:00.1 something else https://private.example/page-title\n")
    (live / "pending_uploads.jsonl").write_text('{"subject":"PRIVATE WORDS"}\n')
    copy = Path(d) / "mac.sh"
    copy.write_text((ROOT / "tools/server-checks/mac-check.sh").read_text().replace('LIVE="/Library/Application Support/EyeGuard"', f'LIVE="{live}"'))
    copy.chmod(0o755)
    out = run(copy, "session-log").stdout
    check("a known line comes out as time + phrase only", out == "2026-12-10T10:00:00 heartbeat network error\n", repr(out))
    check("the upload queue gives a count, never a row", run(copy, "queue").stdout == "pending uploads: 1\n")

    fake = Path(d) / "bin"
    fake.mkdir()
    (fake / "ps").write_text("#!/bin/sh\necho 'u 10 Thu Dec 10 10:00:00 2026 /x/bin/python3.12 /L/Application Support/EyeGuard/run_agent.py'\n"
                             "echo 'u 11 Thu Dec 10 10:00:00 2026 vim PRIVATEFILE /x/run_agent.py'\n"
                             "echo 'u 12 Thu Dec 10 10:00:00 2026 /x/python3 other.py --note eyeguard.session_watcher PRIVATE'\n")
    (fake / "ps").chmod(0o755)
    pc = Path(d) / "macps.sh"
    pc.write_text((ROOT / "tools/server-checks/mac-check.sh").read_text().replace("PATH=/usr/bin", f"PATH={fake}:/usr/bin"))
    pc.chmod(0o755)
    out = run(pc, "procs").stdout
    check("procs names the monitor and nothing else from any command line", out == "u 10 Thu Dec 10 10:00:00 2026 run_agent.py\n", repr(out))
    (fake / "logread").write_text("#!/bin/sh\necho 'Thu Dec 10 10:00:00 2026 x: [router-watcher] script hash mismatch: expected sha256:aa secret.example'\n"
                                  "echo 'Thu Dec 10 10:00:01 2026 x: [eyeguard-phone] visited private.example'\n")
    (fake / "logread").chmod(0o755)
    rc = Path(d) / "router.sh"
    rc.write_text((ROOT / "tools/server-checks/router-check.sh").read_text().replace("PATH=/usr/sbin", f"PATH={fake}:/usr/sbin")
                  .replace("/root/eyeguard-server-checks.log", str(USELOG)))
    rc.chmod(0o755)
    out = run(rc, "watcher-log").stdout + run(rc, "counts").stdout
    check("the router gives phrases and counts, never a site", "script hash mismatch" in out and "example" not in out, out)

for forbidden in ("EyeGuard-data", "phone.json\" ", "cat ", "agent_diagnostic", "flags_report"):
    check(f"neither script touches {forbidden.strip()!r}",
          all(forbidden not in (ROOT / "tools/server-checks" / n).read_text() for n in ("mac-check.sh", "router-check.sh")))
print("ALL OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
