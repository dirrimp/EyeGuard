#!/usr/bin/env python3
"""Behaviour tests for the v2 alert engine in a throwaway Postgres. Needs docker; skips (exit 0) without it.
Run: python3 v2/tests/test_engine.py"""
import shutil, subprocess, sys, time, uuid
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "db"

# Only the v1 columns the view reads. If a name here differs from live, creating the view on live fails loudly.
STUBS = """
create role anon; create role authenticated; create role service_role;
create table public.device_status (id int primary key, status text, last_heartbeat timestamptz, screen_ok boolean,
  screen_dark_since timestamptz, detector_ok boolean, watcher_last_heartbeat timestamptz, watcher_sleep_signaled_at timestamptz,
  watcher_confirmed_awake_at timestamptz, watcher_new_account boolean, watcher_wrong_user boolean,
  watcher_untrusted_library boolean, watcher_debugger_attached boolean, watcher_agent_unhardened boolean);
create table public.phone_status (id int primary key, monitor_beat timestamptz, last_seen timestamptz, phone_active boolean,
  watcher_last_heartbeat timestamptz, watcher_script_tampered boolean, watcher_process_down boolean,
  findmy_last_seen timestamptz, findmy_reported_at timestamptz);
create table public.phone_status_jada (id int primary key, monitor_beat timestamptz, last_seen timestamptz, phone_active boolean);
create table public.mdm_status (id int primary key, last_heartbeat_at timestamptz, enrolled_count int, unlisted_count int,
  stalest_apps_age_s bigint, blind_since timestamptz, unreachable_alerted boolean);
create table public.ssh_state (source text primary key, reported_at timestamptz);
create table public.ssh_baseline (source text primary key);
create table public.agent_build_state (id int primary key, reported_at timestamptz);
create table public.agent_build_baseline (id int primary key);
create table public.sent (subject text);
create function public.eg_send_email(subject text, html text) returns void language sql as 'insert into public.sent values (subject)';
create function public.eg_send_email_jada(subject text, html text) returns void language sql as 'insert into public.sent values (subject)';
create function public.eg_send_email_mdm(subject text, html text) returns void language sql as 'insert into public.sent values (subject)';
"""

TESTS = r"""
create function public.healthy() returns void language sql as $$
  truncate eg2.outbox, eg2.incident, public.sent, public.device_status, public.phone_status, public.phone_status_jada, public.mdm_status;
  update eg2.rule set live = false;
  insert into public.device_status values (1,'alive',now(),true,null,true,now(),null,now(),false,false,false,false,false);
  insert into public.phone_status values (1,now(),now(),true,now(),false,false,now(),now());
  insert into public.phone_status_jada values (1,now(),now(),true);
  insert into public.mdm_status values (1,now(),1,0,60,null,false);
$$;
-- run one tick and require exactly these rules in the outbox, in order of name
create function public.expect(label text, variadic rules text[] default '{}') returns void language plpgsql as $$
declare got text[];
begin
  perform eg2.tick();
  select coalesce(array_agg(rule order by rule), '{}') into got from eg2.outbox;
  if got <> coalesce((select array_agg(x order by x) from unnest(rules) x), '{}') then
    raise exception 'FAIL %: outbox = %, expected %', label, got, rules;
  end if;
  raise notice 'ok   %', label;
end $$;

select healthy(); select expect('healthy system is silent');

select healthy(); update device_status set last_heartbeat = now() - interval '4 minutes';
select expect('mac dark alerts', 'mac.dark');
select expect('...once, not every minute', 'mac.dark');
update device_status set last_heartbeat = now();
select expect('recovery closes without an email', 'mac.dark');
update device_status set last_heartbeat = now() - interval '4 minutes';
select expect('a second outage alerts again', 'mac.dark', 'mac.dark');

select healthy(); update device_status set last_heartbeat = now() - interval '4 minutes', watcher_last_heartbeat = now() - interval '4 minutes';
select expect('both quiet = one combined email', 'mac.dark');

select healthy(); update device_status set status = 'clean_shutdown', last_heartbeat = now() - interval '5 hours',
  watcher_last_heartbeat = now() - interval '5 hours', watcher_confirmed_awake_at = now() - interval '6 hours';
select expect('an ordinary sleep is silent');

select healthy(); update device_status set status = 'clean_shutdown', last_heartbeat = now() - interval '1 hour',
  watcher_confirmed_awake_at = now() - interval '2 minutes';
select expect('wake race inside the 3 minute grace is silent');
update device_status set watcher_confirmed_awake_at = now() - interval '4 minutes';
select expect('a fake asleep signal alerts', 'mac.fake_sleep');

select healthy(); update device_status set screen_ok = false, screen_dark_since = now() - interval '1 minute';
select expect('blind for under 2 minutes is silent');
update device_status set screen_dark_since = now() - interval '3 minutes';
select expect('blind alerts', 'mac.blind');
update device_status set last_heartbeat = now() - interval '10 minutes', status = 'clean_shutdown', watcher_last_heartbeat = now() - interval '10 minutes',
  watcher_confirmed_awake_at = now() - interval '1 hour';
select expect('asleep while blind: held, nothing new', 'mac.blind');
update device_status set last_heartbeat = now(), status = 'alive', watcher_last_heartbeat = now();
select expect('wake while still blind: not re-emailed', 'mac.blind');
update eg2.incident set notified_at = now() - interval '4 hours';
select expect('still blind after 3 hours: repeated', 'mac.blind', 'mac.blind');

select healthy(); update phone_status set watcher_last_heartbeat = now() - interval '11 minutes';
select expect('router watcher offline', 'phone.watcher_offline');
select expect('watcher still offline: second tick', 'phone.watcher_offline');
select expect('watcher still offline: third tick, one email', 'phone.watcher_offline');

select healthy(); update phone_status set watcher_script_tampered = true;
select expect('router tamper', 'phone.tamper');

select healthy(); update phone_status set phone_active = false, last_seen = now() - interval '11 minutes', findmy_last_seen = now() - interval '1 hour';
select expect('dark phone Find My has not seen since: quiet');
update phone_status set findmy_last_seen = now();
select expect('dark but seen by Find My: alerts', 'phone.dark');

select healthy(); update phone_status_jada set phone_active = false, last_seen = now() - interval '6 minutes';
select expect('jada dark after 5 minutes', 'jada.dark');

select healthy(); update mdm_status set last_heartbeat_at = now() - interval '16 minutes', blind_since = now() - interval '3 hours', stalest_apps_age_s = 99999;
select expect('silent MDM monitor reports only silence', 'mdm.silent');
update mdm_status set last_heartbeat_at = now(), blind_since = null, stalest_apps_age_s = 60;
select expect('MDM all-clear is sent', 'mdm.silent', 'mdm.silent');

select healthy(); update device_status set watcher_new_account = true;
select expect('anomaly', 'mac.anomaly');
do $$ begin
  if exists (select 1 from public.sent) then raise exception 'FAIL shadow mode sent mail'; end if;
  raise notice 'ok   shadow mode sends nothing';
end $$;

select healthy(); update device_status set detector_ok = false;
select expect('detector alert while still shadow', 'mac.detector');
select eg2.go_live('mac.detector');
select expect('going live re-fires a problem already open', 'mac.detector', 'mac.detector');
do $$ begin
  if (select count(*) from public.sent) <> 1 then raise exception 'FAIL live mode did not send exactly once'; end if;
  if has_function_privilege('anon', 'eg2.tick()', 'execute') or has_schema_privilege('anon', 'eg2', 'usage') then
    raise exception 'FAIL anon can reach eg2'; end if;
  raise notice 'ok   live mode sends once; anon is locked out';
end $$;

-- two senders at once: a row another session holds must not be sent again
create extension dblink;
create sequence public.attempts;   -- a sequence is not rolled back, so it counts every try
create or replace function public.eg_send_email(subject text, html text) returns void language sql as $$ select nextval('public.attempts'); $$;
select healthy(); select eg2.go_live('mac.detector');
insert into eg2.outbox (rule, subject, html) values ('mac.detector', 's', 'h');
select dblink_connect('other', 'host=127.0.0.1 user=postgres dbname=postgres');
select dblink_exec('other', 'begin');
select * from dblink('other', 'select id from eg2.outbox for update') as t(id bigint);
set lock_timeout = '3s';
select eg2.deliver();
do $$ begin
  if (select is_called from public.attempts) then raise exception 'FAIL a locked email was sent a second time'; end if;
  raise notice 'ok   a row held by another sender is skipped';
end $$;
select dblink_exec('other', 'commit');
select eg2.deliver();
do $$ begin
  if (select last_value from public.attempts) <> 1 or not (select is_called from public.attempts) then raise exception 'FAIL released row not sent once'; end if;
  raise notice 'ok   ...and sent once when released';
end $$;

-- one broken query must not silence the rest
create function eg2.boom() returns boolean language plpgsql as $$ begin raise exception 'boom'; end $$;
do $$ begin execute format('create or replace view eg2.state as %s union all select %L, eg2.boom(), null::text',
  rtrim(pg_get_viewdef('eg2.state'::regclass), ';'), 'mac.anomaly'); end $$;
select healthy(); update device_status set last_heartbeat = now() - interval '4 minutes';
select expect('one broken query: the others still alert, and it is reported', 'engine.broken', 'mac.dark');
"""


def main() -> int:
    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        print("[skip] docker unavailable")
        return 0
    name = "eg2-test-" + uuid.uuid4().hex[:8]
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "--network", "none", "-e",
                    "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        psql = ["docker", "exec", "-i", name, "psql", "-h", "127.0.0.1", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-q"]
        for _ in range(60):
            if subprocess.run(psql + ["-c", "select 1"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        sql = STUBS + (DB / "engine.sql").read_text() + (DB / "alerts.sql").read_text() + TESTS
        r = subprocess.run(psql, input=sql, text=True, capture_output=True)
        print("\n".join(line for line in r.stderr.splitlines() if "ok " in line or "ERROR" in line or "FAIL" in line))
        print("all v2 engine tests passed" if r.returncode == 0 else "v2 engine tests FAILED")
        return r.returncode
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
