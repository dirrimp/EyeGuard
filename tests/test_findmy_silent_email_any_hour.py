#!/usr/bin/env python3
"""supabase/findmy_silent_email_any_hour.sql (phase 3): the real chain (gate file -> wording file -> this file) in a throwaway Postgres.
Synthetic data only. Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_findmy_silent_email_any_hour.py"""
import os, re, shlex, shutil, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
rd = lambda f: (ROOT / "supabase" / f).read_text()
X, G, W = rd("findmy_silent_email_any_hour.sql"), rd("gate_findmy_stale_alert_on_mac_awake.sql"), rd("findmy_down_wording.sql")
live = re.sub(r"--[^\n]*", "", X)
print("A. static")
check("pure ASCII, names rollback and coverage", all(ord(c) < 128 for c in X) and "ROLLBACK" in X and "MORE alerting" in X)
check("defines no function, grants nothing", "create or replace function" not in live and "grant " not in live)
fn = re.search(r"create or replace function public\.eg_check_phone\(\).*?\nend \$\$;", G, re.S).group(0)
check("the repo gate file carries each fragment exactly once", fn.count("and d.watcher_confirmed_awake_at is not null") == 1 and fn.count("the Mac for the actual cause.") == 1)
dock = shlex.split(os.environ.get("EG_DOCKER", "docker"))
have = shutil.which(dock[0]) and subprocess.run(dock + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
print("B. real Postgres")
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "docker/postgres:16-alpine unavailable")
    else: print("  [skip] docker/postgres:16-alpine unavailable")
else:
    name = "egfmany-" + uuid.uuid4().hex[:8]
    subprocess.run(dock + ["run", "-d", "--rm", "--name", name, "--network", "none", "--memory", "512m",
                           "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(dock + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(dock + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"],
                               input=sql, capture_output=True, text=True)
            if r.returncode != 0 and not err_ok: raise RuntimeError(r.stderr[-1500:])
            return r.stdout.strip(), r.stderr
        val = lambda q: psql(q)[0]
        psql("""
create table public.phone_status(id int primary key, monitor_beat timestamptz, offline_alerted bool default false, watcher_last_heartbeat timestamptz,
  watcher_alerted bool default false, watcher_script_tampered bool default false, watcher_process_down bool default false,
  findmy_reported_at timestamptz, findmy_stale_alerted bool default false);
create table public.device_status(id int primary key, status text, last_heartbeat timestamptz, watcher_confirmed_awake_at timestamptz);
create table public.sent(id serial, subject text, html text);
create function public.eg_send_email(s text, h text) returns void language sql as $$ insert into public.sent(subject, html) values (s, h) $$;
insert into public.phone_status(id, monitor_beat, findmy_reported_at) values (1, now(), now() - interval '3 hours');
""")
        psql("""create function public.eg_check_phone_sustained_dark() returns void language plpgsql as $$ begin
 perform public.eg_send_email('dark', 'X ' || 'The Find My cross-check is not reporting right now, so this ' || 'y'); end $$;""")
        psql(fn)
        psql(W)  # the live function already carries the Nov 26 wording patch
        sent = lambda: val("select count(*) from public.sent where subject like '%went silent%'")
        psql("select public.eg_check_phone();")
        check("BEFORE: Mac asleep (no device row) and cross-check stale 3 h -> no email (the gap this closes)", sent() == "0")
        out, err = psql(X)
        check("applies and verifies", out.splitlines()[-1] == "t|t|t", out + err)
        psql("select public.eg_check_phone();")
        check("AFTER: same state -> one 'went silent' email", sent() == "1")
        body = val("select html from public.sent where subject like '%went silent%'")
        check("email says 3 hours, points at the G11, no longer claims the Mac is awake",
              "3 hours" in body and "/opt/kev/findmy-data/findmy.log" in body and "G11" in body and "Mac being awake" not in body, body)
        psql("select public.eg_check_phone(); select public.eg_check_phone();")
        check("once per outage (flag set, no repeat)", sent() == "1")
        psql("update public.phone_status set findmy_reported_at = now() - interval '5 minutes';  select public.eg_check_phone();")
        check("recovery clears the flag", val("select findmy_stale_alerted from public.phone_status") == "f")
        psql("update public.phone_status set findmy_reported_at = now() - interval '90 minutes'; select public.eg_check_phone();")
        check("under 2 hours: still no email (threshold unchanged)", sent() == "1")
        psql("update public.phone_status set findmy_reported_at = now() - interval '4 hours'; select public.eg_check_phone();")
        check("a NEW outage emails again", sent() == "2")
        psql("update public.phone_status set findmy_reported_at = null, findmy_stale_alerted = false; select public.eg_check_phone();")
        check("never-reported (null) stays silent as before", sent() == "2")
        psql("update public.device_status set status='x'; insert into public.device_status values (1,'alive',now(),now()-interval '2 hours') on conflict (id) do nothing;"
             "update public.phone_status set findmy_reported_at = now() - interval '3 hours'; select public.eg_check_phone();")
        check("Mac awake: also emails (nothing lost versus the old gate)", sent() == "3")
        out2, err2 = psql(X)
        check("re-run is a no-op", "already applied" in err2 + out2 and out2.splitlines()[-1] == "t|t|t", err2 + out2)
        psql(fn)
        psql("create or replace function public.eg_check_phone() returns void language plpgsql as $$ begin null; end $$;")
        _, e3 = psql(X, err_ok=True)
        check("a live function that differs stops with an error and changes nothing", "Nothing changed" in e3, e3)
    finally:
        subprocess.run(dock + ["rm", "-f", name], capture_output=True)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
