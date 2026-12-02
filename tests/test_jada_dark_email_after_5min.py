#!/usr/bin/env python3
"""supabase/jada_dark_email_after_5min.sql in a throwaway Postgres: Jada's dark email waits for 5 minutes of darkness,
a short idle gap sends nothing, a real outage still emails once, everything else is unchanged. Synthetic only.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_jada_dark_email_after_5min.py"""
import os, re, shlex, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
read = lambda f: (ROOT / "supabase" / f).read_text()
def func(f, name):
    m = re.search(r"create or replace function public\.%s\(\).*?\nend \$\$;" % name, read(f), re.S)
    assert m, (f, name); return m.group(0)
SQL = read("jada_dark_email_after_5min.sql")
check("pure ASCII (Dad pastes this)", all(ord(c) < 128 for c in SQL))
check("the router still words the row the way the SQL matches it", "REASON_PREFIX + f\"phone-dark:" in (ROOT / "router/eyeguard-phone.py").read_text())
D = shlex.split(os.environ.get("EG_DOCKER", "docker"))
try: have = subprocess.run(D + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
except OSError: have = False
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "docker/postgres:16-alpine unavailable")
    else: print("  [skip] docker/postgres:16-alpine unavailable")
else:
    name = "egj5-" + uuid.uuid4().hex[:8]
    subprocess.run(D + ["run", "-d", "--rm", "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(D + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(D + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"], input=sql, capture_output=True, text=True)
            if r.returncode != 0 and not err_ok: raise RuntimeError(r.stderr[-800:])
            return r.stdout.strip(), r.stderr
        psql("""
create role anon; create role authenticated; create role service_role;
create schema cron; create table cron.job(jobname text);
insert into cron.job values ('eyeguard-phone-sustained-dark-jada');
create table public.sent(id serial, via text, subject text);
create function public.eg_send_email_jada(s text, h text) returns void language sql as $$ insert into public.sent(via,subject) values ('jada',s) $$;
create function public.eg_send_email(s text, h text) returns void language sql as $$ insert into public.sent(via,subject) values ('SHARED',s) $$;
create table public.flags(id serial, flagged_at timestamptz default now(), verdict text, reason text, app text, url text, window_title text);
create table public.phone_status_jada(id int primary key default 1, monitor_beat timestamptz, last_seen timestamptz, phone_active boolean,
  dark_since timestamptz, offline_alerted boolean not null default false, last_dark_email_at timestamptz, sustained_dark_alerted boolean not null default false);
insert into public.phone_status_jada(id) values (1);
create table public.phone_status(id int primary key, findmy_last_seen timestamptz, findmy_reported_at timestamptz);
""")
        psql(func("jada_phone.sql", "eg_on_jada_flag"))
        psql(func("jada_sustained_dark.sql", "eg_check_phone_jada_sustained_dark").replace("public.eg_check_phone_jada_sustained_dark()", "public.eg_check_phone_jada_sustained_dark()"))
        psql("create trigger eg_jada_alert after insert on public.flags for each row when (NEW.app = 'Jada''s iPhone' and NEW.verdict in ('flagged','alert')) execute function public.eg_on_jada_flag();")
        emails = lambda: int(psql("select count(*) from public.sent where via='jada'")[0])
        state = lambda act, ls, beat=1: psql(f"update public.phone_status_jada set phone_active={act}, last_seen=now()-interval '{ls} minutes', monitor_beat=now()-interval '{beat} minutes';")
        check_fn = lambda: psql("select public.eg_check_phone_jada_sustained_dark();")
        flag = lambda v, r: psql("insert into public.flags(verdict,reason,app) values ($v$%s$v$, $r$%s$r$, $a$Jada's iPhone$a$);" % (v, r))
        def reset(): psql("truncate public.sent; update public.phone_status_jada set sustained_dark_alerted=false, last_dark_email_at=null;")
        # BEFORE the patch: the dark row emails at once and a 6-minute dark is not yet re-checked
        reset(); flag("alert", "jada-phone-dark: silent for 168s"); before_immediate = emails()
        check("before the patch: the dark row emails at once", before_immediate == 1, str(before_immediate))
        out, err = psql(SQL)
        check("applies and verifies", out.splitlines()[-1] == "t|t|t|t", out + err)
        reset(); flag("alert", "jada-phone-dark: silent for 168s"); state("false", 3)
        check("after: a dark row sends nothing at once", emails() == 0)
        check_fn(); check("dark 3 minutes: still nothing", emails() == 0)
        state("false", 4.5); check_fn(); check("dark 4.5 minutes: still nothing", emails() == 0)
        state("false", 6); check_fn(); check("dark 6 minutes (a real outage): exactly one email", emails() == 1)
        check_fn(); check_fn(); check("checked again while still dark: still one", emails() == 1)
        subj = psql("select subject from public.sent")[0]
        check("it is the 'on but unmonitored' email to Jada's list", "unmonitored" in subj, subj)
        reset(); flag("alert", "jada-phone-dark: silent for 168s"); state("false", 3); check_fn()
        state("true", 0); check_fn(); state("true", 0); check_fn()
        check("a short idle gap that ends before 5 minutes: no email at all", emails() == 0)
        check("and it re-arms", psql("select sustained_dark_alerted from public.phone_status_jada")[0] == "f")
        reset(); flag("flagged", "jada-phone-signal: explicit domain example.invalid")
        check("explicit-site row for her phone still emails at once", emails() == 1 and "explicit site" in psql("select subject from public.sent")[0])
        reset(); psql("update public.phone_status_jada set monitor_beat = now() - interval '30 minutes', last_seen = now() - interval '60 minutes', phone_active = false;")
        check_fn(); check("router monitor itself silent: no 'dark' email (the MONITOR-offline email covers that)", emails() == 0)
        check("the shared (Dad/Jonah) sender is never used", psql("select count(*) from public.sent where via='SHARED'")[0] == "0")
        out2, err2 = psql(SQL)
        check("re-run is a no-op", out2.splitlines()[-1] == "t|t|t|t" and "already patched" in err2, out2 + err2)
        psql("create or replace function public.eg_on_jada_flag() returns trigger language plpgsql as $$ begin return NEW; end $$;")
        o3, e3 = psql(SQL, err_ok=True)
        check("if a live function differs, it raises and changes nothing",
              "found 0" in e3 and psql("select position('5 minutes' in pg_get_functiondef('public.eg_check_phone_jada_sustained_dark()'::regprocedure))")[0] != "0" and True, e3)
    finally:
        subprocess.run(D + ["rm", "-f", name], capture_output=True)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
