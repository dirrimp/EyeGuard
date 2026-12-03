#!/usr/bin/env python3
"""supabase/remove_alert_recipient.sql in a throwaway Postgres: removes exactly one address (any case), keeps the rest in order, refuses the
placeholder, refuses to leave fewer than 2, no-ops when absent. Synthetic addresses only.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_remove_alert_recipient.py"""
import os, shlex, shutil, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
X = (ROOT / "supabase/remove_alert_recipient.sql").read_text()
PH = "REPLACE-WITH-ADDRESS@example.invalid"
print("A. static")
check("pure ASCII, says REDUCES COVERAGE, has rollback, placeholder appears once, no real address", all(ord(c) < 128 for c in X) and "REDUCES COVERAGE" in X
      and "ROLLBACK" in X and X.count(PH) == 1 and "@gmail.com" not in X.lower() and "@pm.me" not in X.lower())
dock = shlex.split(os.environ.get("EG_DOCKER", "docker"))
have = shutil.which(dock[0]) and subprocess.run(dock + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
print("B. real Postgres")
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "docker/postgres:16-alpine unavailable")
    else: print("  [skip] docker/postgres:16-alpine unavailable")
else:
    name = "egrcpt-" + uuid.uuid4().hex[:8]
    subprocess.run(dock + ["run", "-d", "--rm", "--name", name, "--network", "none", "--memory", "512m", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(dock + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(dock + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"], input=sql, capture_output=True, text=True)
            if r.returncode != 0 and not err_ok: raise RuntimeError(r.stderr[-1500:])
            return r.stdout.strip(), r.stderr
        val = lambda q: psql(q)[0]
        L = '["dad@example.test","gm@example.test","pm@example.test"]'
        psql(f"""create table public.eg_mail_config(id int primary key, recipients jsonb, changed_at timestamptz);
insert into public.eg_mail_config values (1, '{L}', null);
create function public.eg_mail_to() returns jsonb language sql as $$ select recipients from public.eg_mail_config where id = 1 $$;""")
        _, e = psql(X, err_ok=True)
        check("placeholder: refuses, nothing changed", "type the address" in e and val("select recipients::text from public.eg_mail_config") == L.replace('","', '", "'), e)
        with_addr = lambda a: X.replace(PH, a)
        _, e = psql(with_addr("nobody@example.test"))
        check("address not on the list: no-op notice, nothing changed", "not on the list" in e and val("select jsonb_array_length(recipients) from public.eg_mail_config") == "3", e)
        out, e = psql(with_addr("GM@Example.TEST"))
        check("removes exactly that address (case-insensitive), keeps the others in order",
              val("select recipients::text from public.eg_mail_config") == '["dad@example.test", "pm@example.test"]' and "2 recipients remain" in e, e)
        check("changed_at is stamped and eg_mail_to() returns the new list", val("select changed_at is not null from public.eg_mail_config") == "t"
              and val("select jsonb_array_length(public.eg_mail_to())") == "2")
        _, e = psql(with_addr("GM@Example.TEST"))
        check("re-run: no-op", "not on the list" in e and val("select jsonb_array_length(recipients) from public.eg_mail_config") == "2", e)
        _, e = psql(with_addr("pm@example.test"), err_ok=True)
        check("refuses to leave fewer than 2 recipients, nothing changed", "fewer than 2" in e and val("select jsonb_array_length(recipients) from public.eg_mail_config") == "2", e)
    finally:
        subprocess.run(dock + ["rm", "-f", name], capture_output=True)
print(); print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK"); sys.exit(1 if fails else 0)
