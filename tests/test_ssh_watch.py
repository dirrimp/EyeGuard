"""SSH access watch: fingerprints match ssh-keygen, a loosened restriction is a change, and the server mails only real new access.
SQL part needs docker:  EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_ssh_watch.py"""
import ast, json, os, shlex, shutil, subprocess, sys, tempfile, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from eyeguard import ssh_watch  # noqa: E402

fails = []


def check(label, ok, detail=""):
    print(("  ok  " if ok else "  FAIL ") + label + ("" if ok else f"  [{detail}]"))
    if not ok:
        fails.append(label)


if shutil.which("ssh-keygen"):
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "someone@PRIVATE-NAME", "-f", f"{d}/k"], check=True)
        pub = Path(f"{d}/k.pub").read_text().strip()
        want = subprocess.run(["ssh-keygen", "-lf", f"{d}/k.pub"], capture_output=True, text=True, check=True).stdout.split()[1]
        plain = ssh_watch.parse_line(pub)
        check("fingerprint matches ssh-keygen", plain == f"ssh-ed25519 {want} opts:none", (plain, want))
        locked = ssh_watch.parse_line('restrict,command="/usr/bin/x \\"a b\\"" ' + pub)
        loose = ssh_watch.parse_line('command="/usr/bin/x \\"a b\\"" ' + pub)
        check("restrictions are part of the entry, so loosening one is a change", locked and loose and len({plain, locked, loose}) == 3)
        check("neither the comment nor the command is sent", "PRIVATE" not in plain + locked and "/usr/bin" not in locked)
        ak = Path(d) / "u/.ssh"; ak.mkdir(parents=True)
        (ak / "authorized_keys").write_text("# note\n\n" + pub + "\n")
        (Path(d) / "sshd_config").write_text("PasswordAuthentication no\n")
        facts = ssh_watch.collect((f"{d}/*/.ssh/authorized_keys",), (f"{d}/sshd_config",), port=None)
        check("collect: one key, comment lines ignored", facts["keys"] == [plain], facts)
        (Path(d) / "sshd_config").write_text("PasswordAuthentication yes\n")
        check("a server configuration change shows", ssh_watch.collect((), (f"{d}/sshd_config",), port=None)["config"] != facts["config"])
        check("a line it cannot parse is still reported", ssh_watch.parse_line("ssh-rsa !!!").startswith("unparsed opts:"))

router = (ROOT / "router/eyeguard-router-watcher.py").read_text()


def funcs(text):
    return {n.name: ast.dump(n) for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)}


a, b = funcs((ROOT / "eyeguard/ssh_watch.py").read_text()), funcs(router)
check("router copy of the parser is identical", all(a[n] == b.get(n) for n in ("_short", "parse_line")))
check("router watcher reports each cycle", "        _report_ssh()\n        time.sleep(CHECK_SECONDS)" in router)
sw = (ROOT / "eyeguard/session_watcher.py").read_text()
check("Mac session watcher reports each cycle", "            self._report_ssh()\n            time.sleep(self.check_seconds)" in sw and "from . import ssh_watch" in sw)

D = shlex.split(os.environ.get("EG_DOCKER", "docker"))
have = shutil.which(D[0]) and subprocess.run(D + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1":
        check("SQL tests could run", False, "no docker/postgres")
    else:
        print("  [skip] no docker/postgres:16-alpine")
else:
    name = "eg-ssh-" + uuid.uuid4().hex[:8]
    subprocess.run(D + ["run", "-d", "--rm", "--name", name, "-e", "POSTGRES_PASSWORD=x", "postgres:16-alpine"], check=True, capture_output=True)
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
create table public.device_status(watcher_last_heartbeat timestamptz); insert into public.device_status values (now());
create table public.phone_status(watcher_last_heartbeat timestamptz); insert into public.phone_status values (now());
create table public.sent(id serial, subject text, html text);
create function public.eg_onn_mail(s text, h text) returns void language sql as $$ insert into public.sent(subject,html) values (s,h) $$;""")
        sql = (ROOT / "supabase/ssh_key_watch.sql").read_text()
        check("SQL installs, every verify column true", psql(sql)[-1] == "t|t|t|t")
        check("safe to re-run", psql(sql)[-1] == "t|t|t|t")
        K1 = "ssh-ed25519 SHA256:" + "A" * 43 + " opts:0123456789abcdef"
        K2 = "ssh-ed25519 SHA256:" + "B" * 43 + " opts:none"

        def report(keys, src="mac", config="a" * 16, remote=None):
            info = {"keys": keys, "config": config} | ({} if remote is None else {"remote_login": remote})
            return psql(f"set role anon; select public.eg_ssh_report('{src}', $j${json.dumps(info)}$j$::jsonb);", err_ok=True)[0]

        def mails():
            return int(psql("select count(*) from public.sent;")[0])

        check("Dad cannot approve before a report", psql("select * from public.eg_ssh_set_baseline();", err_ok=True)[0].startswith("ERR"))
        report([K1], remote=False)
        check("no alert before there is a baseline", mails() == 0)
        psql("select * from public.eg_ssh_set_baseline();")
        report([K1], remote=False)
        check("the approved state is silent", mails() == 0)
        report([K1, K2], remote=False); report([K1, K2], remote=False)
        check("a new key mails once", mails() == 1 and K2[:40] in psql("select html from public.sent order by id desc limit 1;")[0])
        report([K1], remote=False)
        check("back to approved says so", mails() == 2)
        report([K1.replace("0123456789abcdef", "none")], remote=False)
        check("a loosened restriction is a new key", mails() == 3)
        report([], remote=False)
        check("removing keys alone is not an alert", psql("select subject from public.sent order by id desc limit 1;")[0].startswith("SSH access is back"))
        n = mails(); report([K1], remote=True)
        check("Remote Login turned on mails", mails() == n + 1)
        report([K1], remote=False); n = mails(); report([K1], config="b" * 16, remote=False)
        check("a server configuration change mails", mails() == n + 1)
        n = mails()
        for bad in (["<a href=x>click</a>"], ["ssh-ed25519 SHA256:short opts:none"], [1]):
            check(f"a report with {str(bad)[:20]} is refused", report(bad).startswith("ERR"))
        check("a refused report mails nothing", mails() == n)
        check("anon cannot approve or read", all(psql(f"set role anon; {q};", err_ok=True)[0].startswith("ERR") for q in
              ("select * from public.eg_ssh_set_baseline()", "select * from public.ssh_baseline", "update public.ssh_state set alerted = null")))
        psql("select public.eg_check_ssh();")
        check("fresh reports are not 'silent'", mails() == n)
        psql("update public.ssh_state set reported_at = now() - interval '3 hours';")
        psql("select public.eg_check_ssh(); select public.eg_check_ssh();")
        check("alive but not reporting mails once", mails() == n + 1)
        psql("update public.ssh_state set silence_alerted = false; update public.device_status set watcher_last_heartbeat = now() - interval '2 days';")
        psql("select public.eg_check_ssh();")
        check("a sleeping Mac is not 'silent'", mails() == n + 1)
    finally:
        subprocess.run(D + ["rm", "-f", name], capture_output=True)

print("ALL OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
