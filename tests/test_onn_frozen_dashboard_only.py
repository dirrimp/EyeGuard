#!/usr/bin/env python3
"""supabase/onn_frozen_dashboard_only.sql: the Onn 'same picture' email and its all-clear stop; the dashboard incident stays; every other
Onn alert still emails. Uses the repo's real eg_check_onn_status() and the real all-clear block; synthetic data only.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_onn_frozen_dashboard_only.py"""
import os, re, shlex, shutil, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
rd = lambda f: (ROOT / "supabase" / f).read_text(encoding="utf8")
X, P3, P5 = rd("onn_frozen_dashboard_only.sql"), rd("onn_monitor_phase3.sql"), rd("onn_monitor_phase5a_titlefacts.sql")
live = re.sub(r"--[^\n]*", "", X)
print("A. static")
check("pure ASCII, says REDUCES COVERAGE, names rollback", all(ord(c) < 128 for c in X) and "REDUCES COVERAGE" in X and "ROLLBACK" in X)
check("grants nothing", "grant " not in live.replace("revoke", ""))
chk = re.search(r"create or replace function public\.eg_check_onn_status\(\).*?\nend \$\$;", P3, re.S).group(0)
allclear = re.search(r"    if old\.frozen_alerted and frozen_ok then.*?\n    end if;\n", P5, re.S).group(0)
check("the repo check function carries the same-picture email once", chk.count("sees the same picture every time") == 1)
check("the repo heartbeat carries the all-clear once", P5.count("sees a changing screen again") == 1)
dock = shlex.split(os.environ.get("EG_DOCKER", "docker"))
have = shutil.which(dock[0]) and subprocess.run(dock + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
print("B. real Postgres")
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "docker/postgres:16-alpine unavailable")
    else: print("  [skip] docker/postgres:16-alpine unavailable")
else:
    name = "egonnfz-" + uuid.uuid4().hex[:8]
    subprocess.run(dock + ["run", "-d", "--rm", "--name", name, "--network", "none", "--memory", "512m",
                           "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(dock + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(dock + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"],
                               input=sql, capture_output=True, text=True, encoding="utf8")
            if r.returncode != 0 and not err_ok: raise RuntimeError(r.stderr[-1500:])
            return r.stdout.strip(), r.stderr
        val = lambda q: psql(q)[0]
        psql("""
create role anon; create role authenticated; create role service_role;
create table public.onn_status(id int primary key, last_beat_at timestamptz, svc_enabled bool, svc_off_since timestamptz, silent_alerted bool default false,
  off_alerted bool default false, blind_beats int default 0, blind_alerted bool default false, black_beats int default 0, black_alerted bool default false,
  frozen_beats int default 0, frozen_alerted bool default false, detector_bad_beats int default 0, detector_alerted bool default false,
  gap_armed bool default false, gap_beats int default 0, gap_alerted bool default false, drift_alerted bool default false,
  outdated_alerted bool default false, outdated_since timestamptz, app_version text, cert_sha256 text, model_sha256 text);
create table public.onn_beats(received_at timestamptz);
create table public.onn_approved(id serial, app_version text, cert_sha256 text, model_sha256 text);
create table public.onn_incidents(kind text, started_at timestamptz, ended_at timestamptz, detail text);
create table public.sent(subject text);
create function public.eg_onn_mail(s text, h text) returns void language sql as $$ insert into public.sent values (s) $$;
create function public.eg_onn_open(k text, started timestamptz, d text) returns void language sql as $$
  insert into public.onn_incidents(kind, started_at, detail) select k, started, d where not exists (select 1 from public.onn_incidents where kind=k and ended_at is null) $$;
create function public.eg_onn_close(k text) returns void language sql as $$ update public.onn_incidents set ended_at = now() where kind = k and ended_at is null $$;
create function public.eg_mdm_esc(t text) returns text language sql as $$ select t $$;
insert into public.onn_status(id, last_beat_at, svc_enabled) values (1, now(), true);
""")
        psql(chk)
        psql("create function public.eg_onn_heartbeat(p_token text, p_info jsonb default '{}'::jsonb) returns jsonb language plpgsql as $$\n"
             "declare old public.onn_status; frozen_ok boolean := true; black_ok boolean := false;\nbegin\n  select * into old from public.onn_status where id = 1;\n  begin\n"
             + allclear + "  exception when others then null; end;\n  return '{}'::jsonb; end $$;")
        sent = lambda like: val("select count(*) from public.sent where subject like '%s'" % like)
        def frozen(): psql("update public.onn_status set last_beat_at = now(), frozen_beats = 12, frozen_alerted = false; delete from public.sent; delete from public.onn_incidents; select public.eg_check_onn_status();")
        frozen()
        check("BEFORE: one hour of identical frames -> email and dashboard incident", sent("%same picture%") == "1" and val("select count(*) from public.onn_incidents where kind='onn_frozen'") == "1")
        psql("update public.onn_status set frozen_alerted = true; select public.eg_onn_heartbeat('t');")
        check("BEFORE: frames changing again -> all-clear email and incident closed", sent("%changing screen again%") == "1" and val("select count(*) from public.onn_incidents where kind='onn_frozen' and ended_at is null") == "0")
        out, err = psql(X)
        check("applies and verifies (4 true)", out.splitlines()[-1] == "t|t|t|t", out + err)
        frozen()
        check("AFTER: same state -> NO email", sent("%same picture%") == "0")
        check("AFTER: dashboard incident still opens", val("select count(*) from public.onn_incidents where kind='onn_frozen' and ended_at is null") == "1")
        check("AFTER: flag still set (one incident, not re-opened every minute)", val("select frozen_alerted from public.onn_status") == "t" and
              (psql("select public.eg_check_onn_status();")[0] or True) and val("select count(*) from public.onn_incidents where kind='onn_frozen'") == "1")
        psql("update public.onn_status set frozen_alerted = true; delete from public.sent; select public.eg_onn_heartbeat('t');")
        check("AFTER: frames change -> no all-clear email, incident closed", sent("%changing screen again%") == "0" and val("select count(*) from public.onn_incidents where kind='onn_frozen' and ended_at is null") == "0")
        psql("update public.onn_status set frozen_beats = 11, frozen_alerted = false; delete from public.sent; delete from public.onn_incidents; select public.eg_check_onn_status();")
        check("under the threshold (11 beats): nothing opens, as before", val("select count(*) from public.onn_incidents") == "0")
        psql("delete from public.sent; update public.onn_status set last_beat_at = now() - interval '20 minutes', frozen_beats = 0; select public.eg_check_onn_status();")
        check("other alerts still email (silent monitor)", sent("%STOPPED reporting%") == "1")
        psql("delete from public.sent; update public.onn_status set last_beat_at = now(), silent_alerted = false, black_beats = 6, black_alerted = false; select public.eg_check_onn_status();")
        check("other alerts still email (all black)", sent("%only seeing black%") == "1")
        out2, err2 = psql(X)
        check("re-run is a no-op", "already applied" in err2 + out2 and out2.splitlines()[-1] == "t|t|t|t", err2 + out2)
        psql(chk)
        psql("drop function public.eg_onn_heartbeat(text, jsonb); create function public.eg_onn_heartbeat(p_token text, p_info jsonb default '{}'::jsonb) returns jsonb language sql as $$ select '{}'::jsonb $$;")
        _, e4 = psql(X, err_ok=True)
        check("a live function that differs stops with an error and changes nothing", "Nothing changed" in e4 and val("select position('eg_onn_no_email' in pg_get_functiondef('public.eg_check_onn_status()'::regprocedure))") == "0", e4)
    finally:
        subprocess.run(dock + ["rm", "-f", name], capture_output=True)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
