#!/usr/bin/env python3
"""Mac blind reminder, program fingerprint watch and stable signing (2026-12-11). Synthetic data only.
SQL part needs docker:  EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_mac_blind_and_build.py"""
import ctypes, os, shlex, shutil, subprocess, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from eyeguard import agent_build  # noqa: E402

fails = []


def check(label, ok, detail=""):
    print(("  ok  " if ok else "  FAIL ") + label + ("" if ok else f"  [{detail}]"))
    if not ok:
        fails.append(label)


print("A. client")
seen = []


def fake(rc, fill):
    def f(pid, op, buf, n):
        seen.append((pid, op, n))
        ctypes.memmove(buf, bytes([fill]) * n, n)
        return rc
    return f


check("fingerprint is 40 hex chars of CS_OPS_CDHASH (5), 20 bytes", agent_build.cdhash(7, fake(0, 0xab)) == "ab" * 20 and seen[-1] == (7, 5, 20), seen)
check("failed call, empty hash or no process report nothing", [agent_build.cdhash(7, fake(-1, 1)), agent_build.cdhash(7, fake(0, 0)), agent_build.cdhash(None, fake(0, 1))] == [None] * 3)
sw = (ROOT / "eyeguard/session_watcher.py").read_text()
check("session watcher reports each cycle, from the monitor's pid", "            self._report_build()\n            self._report_ssh()\n" in sw
      and "agent_build.cdhash(agent_build.monitor_pid())" in sw)
import re  # noqa: E402
# not plistlib: the file has a comment macOS accepts and a strict XML reader refuses
block = re.search(r"<key>ProgramArguments</key>\s*<array>(.*?)</array>", (ROOT / "deploy/com.eyeguard.monitor.plist").read_text(), re.S).group(1)
args = re.findall(r"<string>(.*?)</string>", block)
m = re.compile(agent_build.MONITOR_PATTERN)
check("the lookup matches the command the launch agent runs", bool(m.search(" ".join(args))), args)
check("and not an editor, a search or another copy", not any(m.search(c) for c in (
    "vim /Library/Application Support/EyeGuard/run_agent.py", "grep run_agent.py", "python3.12 /tmp/run_agent.py", " ".join(args) + " --x")))

print("B. signing script (fake codesign)")


def sign(requirement, flags="(runtime)", app_dir="EyeGuard.app", imports_rc=0):
    with tempfile.TemporaryDirectory() as d:
        py = Path(d) / app_dir / "Contents/Resources/python/bin"; py.mkdir(parents=True)
        (py / "python3.12").write_text('#!/bin/sh\necho "$*" >> "%s/pycalls"\ncase "$*" in *"import Quartz"*) exit %d;; esac\n' % (d, imports_rc)); (py / "python3.12").chmod(0o755)
        cs = Path(d) / "codesign"
        cs.write_text('#!/bin/sh\necho "$*" >> "%s/calls"\ncase "$1" in\n -d) echo \'designated => %s\';;\n -dvvv) echo "flags=0x10000%s"; echo CDHash=%s;;\nesac\n'
                      % (d, requirement, flags, "c" * 40))
        cs.chmod(0o755)
        r = subprocess.run(["bash", str(ROOT / "deploy/sign_bundle.sh"), str(Path(d) / app_dir)], capture_output=True, text=True,
                           env=dict(os.environ, EG_CODESIGN=str(cs), EG_SIGN_IDENTITY="T"))
        read = lambda f: (Path(d) / f).read_text() if (Path(d) / f).exists() else ""
        r.pycalls = read("pycalls")
        return r, read("calls")


CERT = 'identifier "com.eyeguard.monitor" and certificate leaf = H"00"'
r, calls = sign(CERT)
check("passes when macOS would remember the certificate", r.returncode == 0 and "CDHash=" in r.stdout, r.stderr)
first = calls.splitlines()[0]
check("interpreter signed first, hardened, with our identity", "--options runtime" in first and "--sign T" in first and first.endswith("python3.12"), first)
check("caches are built, never-rewrite, before sealing", "compileall" in r.pycalls and "unchecked-hash" in r.pycalls)
check("the finished app is verified", "--verify --strict" in calls)
check("the signed interpreter is made to load the monitor's libraries", "import Quartz, onnxruntime" in r.pycalls)
check("refuses if the signed interpreter cannot load them", sign(CERT, imports_rc=1)[0].returncode != 0)
check("refuses a hash-only requirement", sign('cdhash H"ab"')[0].returncode != 0)
check("refuses an empty requirement", sign("")[0].returncode != 0)
check("refuses if the hardened runtime is lost", sign(CERT, flags="(adhoc)")[0].returncode != 0)
r = subprocess.run(["bash", str(ROOT / "deploy/sign_bundle.sh"), "/Applications/EyeGuard.app"], capture_output=True, text=True)
check("will not sign the installed app in place", r.returncode != 0)

D = shlex.split(os.environ.get("EG_DOCKER", "docker"))
have = shutil.which(D[0]) and subprocess.run(D + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
print("C. real Postgres")
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1":
        check("SQL tests could run", False, "no docker/postgres")
    else:
        print("  [skip] no docker/postgres:16-alpine")
else:
    name = "eg-mac-" + uuid.uuid4().hex[:8]
    subprocess.run(D + ["run", "-d", "--rm", "--name", name, "--network", "none", "-e", "POSTGRES_PASSWORD=x", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        def psql(sql, err_ok=False):
            r = subprocess.run(D + ["exec", "-i", name, "psql", "-U", "postgres", "-qtA", "-v", "ON_ERROR_STOP=1"], input=sql, capture_output=True, text=True)
            if r.returncode and not err_ok:
                raise RuntimeError(r.stderr[:400])
            return (r.stdout.strip().splitlines() or [""]) if not r.returncode else ["ERR " + r.stderr.strip()[:160]]

        for _ in range(60):
            if subprocess.run(D + ["exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        time.sleep(1)
        psql("""create role anon; create role authenticated; create role service_role;
create schema cron; create table cron.job(jobname text);
create function cron.schedule(a text, b text, c text) returns void language sql as $$ insert into cron.job values (a) $$;
create function cron.unschedule(a text) returns void language sql as $$ delete from cron.job where jobname = a $$;
create table public.device_status(id int primary key, status text, last_heartbeat timestamptz, watcher_last_heartbeat timestamptz,
  screen_ok boolean, blind_alerted boolean, screen_dark_since timestamptz);
insert into public.device_status values (1, 'alive', now(), now(), true, false, null);
create table public.sent(id serial, subject text, html text);
create function public.eg_send_email(s text, h text) returns void language sql as $$ insert into public.sent(subject,html) values (s,h) $$;
create function public.eg_onn_mail(s text, h text) returns void language sql as $$ insert into public.sent(subject,html) values (s,h) $$;""")

        def mails():
            return int(psql("select count(*) from public.sent;")[0])

        for f, cols in (("mac_blind_repeat.sql", "t|t"), ("mac_agent_build.sql", "t|t|t|t")):
            sql = (ROOT / "supabase" / f).read_text()
            check(f"{f} installs and is safe to re-run", psql(sql)[-1] == cols and psql(sql)[-1] == cols)

        run = lambda: psql("select public.eg_check_blind_repeat();")
        age = "update public.mac_blind_repeat set last_sent = now() - interval '%s';"
        run()
        check("healthy Mac: silent", mails() == 0)
        psql("update public.device_status set screen_ok=false, blind_alerted=true, screen_dark_since=now();")
        run(); run()
        check("just gone blind: the existing alert covers it, no extra mail", mails() == 0)
        psql(age % "2 hours 59 minutes"); run()
        check("under 3 hours: silent", mails() == 0)
        psql(age % "3 hours"); run(); run()
        check("3 hours blind: one reminder", mails() == 1)
        psql(age % "3 hours"); run()
        check("and again after 3 more", mails() == 2)
        psql(age % "9 hours"); psql("update public.device_status set last_heartbeat = now() - interval '1 hour';"); run()
        check("asleep or offline: no reminder", mails() == 2)
        psql("update public.device_status set last_heartbeat = now();"); run()
        check("awake and still blind: reminder resumes", mails() == 3)
        psql("update public.device_status set screen_ok=true, blind_alerted=false;"); run()
        check("recovered: silent and the clock is cleared", mails() == 3 and psql("select count(*) from public.mac_blind_repeat;")[0] == "0")

        A, B = "a" * 40, "b" * 40
        rep = lambda h: psql(f"set role anon; select public.eg_agent_build_report('{h}');", err_ok=True)[0]
        n = mails()
        check("Dad cannot approve before a report", psql("select * from public.eg_agent_build_set_baseline();", err_ok=True)[0].startswith("ERR"))
        rep(A); rep(B)
        check("no alert before there is a baseline", mails() == n)
        rep(A); psql("select * from public.eg_agent_build_set_baseline();"); rep(A)
        check("the approved program is silent", mails() == n)
        rep(B); rep(B)
        check("a different program mails once", mails() == n + 1)
        rep(A)
        check("back to approved says so", mails() == n + 2)
        check("free text is refused and mails nothing", rep("<a>x</a>").startswith("ERR") and mails() == n + 2)
        check("anon cannot approve, read or reset", all(psql(f"set role anon; {q};", err_ok=True)[0].startswith("ERR") for q in
              ("select * from public.eg_agent_build_set_baseline()", "select * from public.agent_build_baseline",
               "update public.agent_build_state set alerted = null", "delete from public.mac_blind_repeat")))
        psql("update public.agent_build_state set reported_at = now() - interval '3 hours';")
        psql("select public.eg_check_agent_build(); select public.eg_check_agent_build();")
        check("watcher alive but not reporting mails once", mails() == n + 3)
        psql("update public.agent_build_state set silence_alerted=false; update public.device_status set watcher_last_heartbeat = now() - interval '1 day';")
        psql("select public.eg_check_agent_build();")
        check("a sleeping Mac is not 'silent'", mails() == n + 3)
    finally:
        subprocess.run(D + ["rm", "-f", name], capture_output=True)

print("ALL OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
