#!/usr/bin/env python3
"""supabase/phone_bypass_subject.sql in a throwaway Postgres: DoH / Tor phone signals get a truthful subject, explicit
sites keep theirs, and exactly the same emails are sent. Synthetic only.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_phone_bypass_subject.py"""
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
router = (ROOT / "router/eyeguard-phone.py").read_text()
check("the router still words these two signals the way the SQL matches them",
      'phone-signal: DNS-over-HTTPS bypass attempt to ' in router and 'phone-signal: Tor connection to ' in router)
D = shlex.split(os.environ.get("EG_DOCKER", "docker"))
try: have = subprocess.run(D + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
except OSError: have = False
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "docker/postgres:16-alpine unavailable")
    else: print("  [skip] docker/postgres:16-alpine unavailable")
else:
    name = "egsubj-" + uuid.uuid4().hex[:8]
    subprocess.run(D + ["run", "-d", "--rm", "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(D + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(D + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"],
                               input=sql, capture_output=True, text=True)
            if r.returncode != 0 and not err_ok: raise RuntimeError(r.stderr[-800:])
            return r.stdout.strip(), r.stderr
        skip = re.search(r"E'\\nbegin\\n.*?'\n\s*\|\| E'(.*?)\\n', ''\);", read("alerts_to_both_partners.sql"), re.S)
        psql("""
create table public.sent(id serial, via text, subject text, html text);
create function public.eg_send_email(subject text, html text) returns void language sql as $$ insert into public.sent(via,subject,html) values ('main',subject,html) $$;
create function public.eg_send_email_jada(subject text, html text) returns void language sql as $$ insert into public.sent(via,subject,html) values ('jada',subject,html) $$;
create table public.flags(id serial, flagged_at timestamptz default '2026-01-01 12:00+00', verdict text, reason text, app text, url text, window_title text, is_nudity bool);
create table public.phone_status(id int primary key, findmy_last_seen timestamptz, findmy_reported_at timestamptz);
insert into public.phone_status(id) values (1);
create table public.phone_status_jada(id int primary key, last_dark_email_at timestamptz);
insert into public.phone_status_jada(id) values (1);
""")
        psql(func("network_alert_title.sql", "eg_on_red"))
        psql(func("jada_phone.sql", "eg_on_jada_flag"))
        psql("""
do $$ declare d text := pg_get_functiondef('public.eg_on_red()'::regprocedure); begin
  execute regexp_replace(d, E'\\nbegin\\n', E'\\nbegin\\n  if NEW.app = ''Jada''''s iPhone'' then return NEW; end if;\\n'); end $$;
create trigger eg_red_alert after insert on public.flags for each row when (NEW.verdict = 'flagged') execute function public.eg_on_red();
create trigger eg_jada_alert after insert on public.flags for each row when (NEW.app = 'Jada''s iPhone' and NEW.verdict in ('flagged','alert')) execute function public.eg_on_jada_flag();
""")
        def run_rows():
            psql("truncate public.sent; update public.phone_status_jada set last_dark_email_at = null;")
            for app, pre in (("iPhone", ""), ("Jada's iPhone", "jada-")):
                for reason in ("phone-signal: DNS-over-HTTPS bypass attempt to 192.0.2.1", "phone-signal: Tor connection to guard relay 192.0.2.2",
                               "phone-signal: explicit domain example.invalid"):
                    psql("insert into public.flags(verdict,reason,app) values ('flagged', $r$%s$r$, $a$%s$a$);" % (pre + reason, app))
            psql("insert into public.flags(verdict,reason,app) values ('alert','jada-phone-dark: silent', $a$Jada's iPhone$a$);")
            psql("insert into public.flags(verdict,reason,app,is_nudity) values ('flagged','clip','Safari',false);")
            return [l.split("\x1f") for l in psql("select via || E'\\x1f' || subject || E'\\x1f' || md5(html) from public.sent order by id;")[0].splitlines()]
        before = run_rows()
        out, err = psql(read("phone_bypass_subject.sql"))
        check("applies and verifies", out.splitlines()[-1] == "t|t|t|t", out + err)
        after = run_rows()
        check("the same number of emails, same sender, same body", len(before) == len(after) == 8
              and [(r[0], r[2]) for r in before] == [(r[0], r[2]) for r in after], f"{len(before)} {len(after)}")
        subj = [r[1].split("— ", 1)[1] for r in after]
        want = ["phone tried to get around monitoring"] * 2 + ["phone hit an explicit site"] \
             + ["phone tried to get around monitoring"] * 2 + ["phone hit an explicit site"]
        check("Jonah: DoH and Tor reworded, explicit domain unchanged", subj[:3] == want[:3], str(subj[:3]))
        check("Jada: DoH and Tor reworded, explicit domain unchanged",
              subj[3:6] == ["Jada's " + w for w in want[3:]], str(subj[3:6]))
        check("other subjects unchanged", [r[1] for r in before[6:]] == [r[1] for r in after[6:]], str(after[6:]))
        out2, err2 = psql(read("phone_bypass_subject.sql"))
        check("re-run is a no-op", out2.splitlines()[-1] == "t|t|t|t" and err2.count("already patched") == 2, out2 + err2)
        psql(func("network_alert_title.sql", "eg_on_red"))
        psql("create or replace function public.eg_on_jada_flag() returns trigger language plpgsql as $$ begin return NEW; end $$;")
        out3, err3 = psql(read("phone_bypass_subject.sql"), err_ok=True)
        check("if one function differs, it raises and neither is changed", "found 0" in err3 and psql(
              "select position('around monitoring' in pg_get_functiondef('public.eg_on_red()'::regprocedure));")[0] == "0", err3)
        labels = read("email_source_labels.sql")
        psql(re.search(r"create or replace function public\.eg_email_source.*?end \$f\$;", labels, re.S).group(0))
        got = psql("select public.eg_email_source('main','EyeGuard - phone tried to get around monitoring','') || '|' || public.eg_email_source('jada','x','');")[0]
        check("the source label still names the right phone", got == "Jonah's Phone|Jada's Phone", got)
    finally:
        subprocess.run(D + ["rm", "-f", name], capture_output=True)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
