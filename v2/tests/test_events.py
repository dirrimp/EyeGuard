#!/usr/bin/env python3
"""Behaviour tests for the v2 event alerts in a throwaway Postgres. Needs docker; skips (exit 0) without it.
Run: python3 v2/tests/test_events.py"""
import shutil, subprocess, sys, time, uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_engine import DB, STUBS   # noqa: E402

EVENT_STUBS = """
create table public.flags (flagged_at timestamptz default now(), verdict text, reason text, app text, url text,
  window_title text, is_nudity boolean default false);
create table public.mdm_events (event_type text, detected_at timestamptz default now(), window_start timestamptz,
  device text, app_name text, bundle_id text, app_version text);
create table public.mdm_incidents (kind text, started_at timestamptz default now(), ended_at timestamptz, detail text);
create table public.mac_boots (boot_at timestamptz default now(), prev_shutdown_clean boolean, verdict text);
"""

TESTS = r"""
insert into public.phone_status (id, findmy_last_seen, findmy_reported_at) values (1, now() - interval '1 hour', now());
create function public.expect(label text, p_rule text, subj_like text) returns void language plpgsql as $$
declare n int; s text;
begin
  select count(*), max(subject) into n, s from eg2.outbox;
  if p_rule is null then
    if n <> 0 then raise exception 'FAIL %: expected no email, got %', label, s; end if;
  elsif n <> 1 or not exists (select 1 from eg2.outbox where rule = p_rule and subject like subj_like) then
    raise exception 'FAIL %: got % email(s), %', label, n, s;
  end if;
  raise notice 'ok   %', label;
  truncate eg2.outbox;
end $$;
create function public.flag(v text, r text, a text default 'Safari', t text default 'x') returns void language sql as
  $$ insert into public.flags (verdict, reason, app, window_title) values (v, r, a, t) $$;

select flag('flagged', 'nudity');                       select expect('image flag', 'flag.image', '%alert%');
select flag('alert', 'suggestive');                     select expect('a yellow flag sends nothing', null, null);
select flag('flagged', 'signal: url — term');           select expect('explicit search', 'flag.search', '%search or URL');
select flag('flagged', 'phone-signal: explicit domain a.com', 'iPhone');
select expect('phone site', 'flag.phone_site', '%hit an explicit site');
select flag('flagged', 'phone-signal: Tor connection to guard relay 1.2.3.4', 'iPhone');
select expect('phone bypass wording', 'flag.phone_site', '%get around monitoring');
select flag('flagged', 'net-signal: explicit domain', 'Network'); select expect('network site', 'flag.network', '%home network');
select flag('flagged', 'net-bypass: vpn', 'Network');   select expect('network bypass', 'flag.network', '%bypass signal');
select flag('flagged', 'tamper: router config changed', 'Router'); select expect('tamper', 'flag.tamper', '%tampering%');
select flag('flagged', 'phone-dark: silent for 200s', 'iPhone'); select expect('phone dark', 'flag.phone_dark', '%went dark');
update phone_status set findmy_last_seen = now();
select flag('flagged', 'phone-dark: silent for 200s', 'iPhone'); select expect('Find My saw it: quiet', null, null);
select flag('flagged', 'jada-phone-signal: explicit domain a.com', 'Jada''s iPhone');
select expect('Jada site, once, to her sender', 'flag.jada_site', '%Jada%explicit%');
select flag('flagged', 'jada-phone-dark: silent', 'Jada''s iPhone'); select expect('Jada dark row is left to the 5 minute alert', null, null);
select flag('flagged', 'nudity', 'Safari', '<a href=evil>click</a>');
do $$ begin
  if exists (select 1 from eg2.outbox where html like '%<a href=evil%') then raise exception 'FAIL page title not escaped'; end if;
  raise notice 'ok   page title is escaped in the email';
end $$;
truncate eg2.outbox;

insert into mdm_events (event_type, app_name, bundle_id) values ('app_installed', 'Thing', 'com.thing');
select expect('new app', 'mdm.app_new', '%new app%Thing');
insert into mdm_events (event_type) values ('device_unreachable'); select expect('unreachable', 'mdm.unreachable', '%cannot reach%');
insert into mdm_events (event_type) values ('device_unreachable'); select expect('unreachable again: once per outage', null, null);
insert into mdm_events (event_type) values ('device_reachable_again'); select expect('all-clear', 'mdm.unreachable', '%reachable again');
insert into mdm_events (event_type) values ('device_reachable_again'); select expect('all-clear only if one was open', null, null);
insert into mdm_events (event_type) values ('device_reenrolled'); select expect('re-enrolled', 'mdm.reenrolled', '%installed again%');
insert into mac_boots (verdict) values ('rebooted'); select expect('boot with no dark alert is quiet', null, null);
insert into eg2.incident (rule) values ('mac.dark');
insert into mac_boots (verdict) values ('rebooted'); select expect('boot explains a dark alert', 'mac.restarted', '%restarted%');

do $$ begin
  if exists (select 1 from mdm_incidents) then raise exception 'FAIL shadow rules wrote the incident log'; end if;
  raise notice 'ok   shadow rules leave the incident log to v1';
end $$;
select eg2.go_live('mdm.unreachable'), eg2.go_live('mdm.reenrolled');
insert into mdm_events (event_type, detected_at) values ('device_unreachable', '2026-01-01 10:00+00');
insert into mdm_events (event_type, detected_at) values ('device_reachable_again', '2026-01-01 11:00+00');
insert into mdm_events (event_type) values ('device_reenrolled');
do $$ begin
  if not exists (select 1 from mdm_incidents where kind = 'phone_unreachable' and started_at = '2026-01-01 10:00+00'
                 and ended_at = '2026-01-01 11:00+00') then raise exception 'FAIL unreachable incident record'; end if;
  if not exists (select 1 from mdm_incidents where kind = 'mdm_reenrolled') then raise exception 'FAIL reenrol record'; end if;
  raise notice 'ok   live rules write the incident log with event times';
end $$;
insert into mdm_incidents (kind) values ('monitor_silent');   -- opened by v1 before the cutover
insert into eg2.incident (rule) values ('mdm.silent');        -- the same outage, seen in shadow
select eg2.go_live('mdm.silent');
insert into eg2.incident (rule) values ('mdm.silent');
do $$ begin
  if (select count(*) from mdm_incidents where kind = 'monitor_silent' and ended_at is null) <> 1
     then raise exception 'FAIL cutover split or closed the open record'; end if;
  raise notice 'ok   cutover keeps the open record, no duplicate';
end $$;
truncate eg2.outbox;

-- an alert that cannot be built is reported, and the flag row is kept
truncate eg2.outbox;
create or replace function eg2.flag_mail(f public.flags) returns table (rule text, subject text, html text)
  language plpgsql as $$ begin raise exception 'boom'; end $$;
select flag('flagged', 'nudity', 'Safari', 'unbuildable');
select flag('flagged', 'nudity', 'Safari', 'unbuildable 2');
do $$ begin
  if (select count(*) from eg2.outbox where rule = 'engine.broken') <> 1 then raise exception 'FAIL broken alert not reported once'; end if;
  if (select count(*) from public.flags where window_title like 'unbuildable%') <> 2 then raise exception 'FAIL flag row lost'; end if;
  raise notice 'ok   an unbuildable alert is reported once, rows kept';
end $$;

-- a broken mailer path must never lose the flag row
alter table eg2.outbox rename to outbox_gone;
select flag('flagged', 'nudity', 'Safari', 'kept');
do $$ begin
  if not exists (select 1 from public.flags where window_title = 'kept') then raise exception 'FAIL flag row lost'; end if;
  raise notice 'ok   flag insert survives a failure in v2';
end $$;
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
        sql = STUBS + EVENT_STUBS + "".join((DB / f).read_text() for f in ("engine.sql", "alerts.sql", "events.sql")) + TESTS
        r = subprocess.run(psql, input=sql, text=True, capture_output=True)
        print("\n".join(line for line in r.stderr.splitlines() if "ok " in line or "ERROR" in line or "FAIL" in line))
        print("all v2 event tests passed" if r.returncode == 0 else "v2 event tests FAILED")
        return r.returncode
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
