-- EyeGuard: Yattee request-log monitor -- server side of the G11 analyzer (g11/yattee/yattee_log.py).
-- ADDS alerting only. Nothing existing is redefined, changed or weakened. Safe to re-run.
-- NOT TESTED against a database by its author (no database on the author's server): IT or Dad runs the verify
-- select at the bottom, and a test heartbeat, before Yattee is allowed near a phone.
--
-- Why: once Yattee is in use, the router sees only "G11" for YouTube, so the request log IS the monitoring for
-- that traffic. A log that stops being written looks like "nobody watched anything". The server verifies the
-- client instead of trusting it:
--   1. no heartbeat for > 5 minutes (analyzer runs every minute)            -> email, once, all-clear when back
--   2. heartbeats arrive but the canary request is not found in the log      -> email, once, all-clear when back
--      (canary_ok = false continuously for > 10 minutes)
-- Both only after the FIRST heartbeat ("armed"): until then nothing can fire, so running this SQL early is safe.
-- Once armed it stays armed: silence can never switch the check off.
--
-- Auth: same device token the MDM poller uses (hash already in mdm_auth). No new secret. Recipients: the same as the
-- app-install emails (eg_send_email_mdm). The heartbeat takes COUNTS only and returns {ok:true}.
--
-- ============================ DAD: BEFORE RUNNING ===========================
-- * No placeholders to edit. Requires mdm_app_events.sql and mdm_heartbeat.sql to be installed already (it uses
--   mdm_auth and eg_send_email_mdm). Do NOT re-run mdm_app_events.sql afterwards (see mdm_heartbeat.sql).
-- ============================================================================

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.yattee_status (
  id                 int primary key default 1,
  armed              boolean not null default false,
  last_heartbeat_at  timestamptz,
  canary_ok          boolean,
  canary_bad_since   timestamptz,
  last_requests      int,
  last_downloads     int,
  last_log_age_s     int,
  silent_alerted     boolean not null default false,
  canary_alerted     boolean not null default false,
  constraint yattee_single_row check (id = 1)
);
insert into public.yattee_status (id) values (1) on conflict (id) do nothing;
alter table public.yattee_status enable row level security;
drop policy if exists "partner reads yattee_status" on public.yattee_status;
create policy "partner reads yattee_status" on public.yattee_status
  for select to authenticated using (
    auth.uid() in ('0e02aa87-1cd5-4bb6-a263-f51d4e2642b6',
                   '1818ac68-7ecf-4e39-a758-8526e496247d'));
revoke all on public.yattee_status from public, anon, authenticated, service_role;
grant select on public.yattee_status to authenticated;

-- ---- heartbeat (callable with the device token) ---------------------------------
create or replace function public.eg_yattee_heartbeat(p_token text, p_info jsonb default '{}'::jsonb)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare rq int; dl int; ok boolean; ag int; old public.yattee_status; gap interval;
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 256
     or not exists (select 1 from public.mdm_auth
                    where token_sha256 = encode(digest(p_token, 'sha256'), 'hex')) then
    raise exception 'unauthorized' using errcode = 'PT401';
  end if;
  if p_info is null or jsonb_typeof(p_info) <> 'object' then
    raise exception 'info must be a JSON object' using errcode = 'PT400';
  end if;
  begin
    rq := (p_info->>'requests')::int;
    dl := coalesce((p_info->>'downloads')::int, 0);
    ok := (p_info->>'canary_ok')::boolean;
    ag := (p_info->>'log_age_s')::int;
  exception when others then
    raise exception 'bad info' using errcode = 'PT400';
  end;
  -- canary_ok is REQUIRED: leaving it out must not be a way to dodge the check.
  if rq is null or rq < 0 or dl < 0 or ok is null then
    raise exception 'bad info' using errcode = 'PT400';
  end if;
  select * into old from public.yattee_status where id = 1 for update;
  update public.yattee_status set
    armed = true,
    last_heartbeat_at = now(),                         -- server clock, never the client's
    canary_ok = ok,
    canary_bad_since = case when ok then null else coalesce(canary_bad_since, now()) end,
    last_requests = rq, last_downloads = dl, last_log_age_s = ag,
    silent_alerted = false,
    canary_alerted = case when ok then false else canary_alerted end
  where id = 1;
  begin
    if old.silent_alerted then
      gap := age(now(), old.last_heartbeat_at);
      perform public.eg_send_email_mdm(
        E'✅ EyeGuard — Yattee request log is reporting again',
        format('<p><b>The Yattee request-log monitor is back.</b> It was silent for about %s. Requests made '
            || 'during the gap are in the log and are read on the next runs.</p>', gap));
    end if;
    if old.canary_alerted and ok then
      perform public.eg_send_email_mdm(
        E'✅ EyeGuard — Yattee request log is being written again',
        '<p><b>The test request now shows up in the log.</b> This clears the earlier alert.</p>');
    end if;
  exception when others then
    raise warning 'eg_yattee_heartbeat: email failed: % (heartbeat kept)', sqlerrm;
  end;
  return jsonb_build_object('ok', true);
end $$;
revoke execute on function public.eg_yattee_heartbeat(text, jsonb) from public, anon, authenticated, service_role;
grant execute on function public.eg_yattee_heartbeat(text, jsonb) to anon;

-- ---- the check (cron only; no API role may run it) ---------------------------------
create or replace function public.eg_check_yattee() returns void
language plpgsql security definer set search_path = public as $$
declare s public.yattee_status;
begin
  select * into s from public.yattee_status where id = 1;
  if s.armed is not true then return; end if;
  if now() - s.last_heartbeat_at > interval '5 minutes' and not s.silent_alerted then
    update public.yattee_status set silent_alerted = true where id = 1;
    perform public.eg_send_email_mdm(
      E'⚫ EyeGuard — Yattee request-log monitor STOPPED reporting',
      format('<p><b>The monitor that reads the Yattee request log has gone silent.</b></p>'
          || '<p>Last heartbeat %s ago. While it is silent, YouTube watching through Yattee on the phones is NOT being '
          || 'checked: the router only sees the home server. Possible causes: the home server is off, the analyzer cron '
          || 'stopped, or the device token was rejected.</p>', age(now(), s.last_heartbeat_at)));
  end if;
  if s.canary_ok is false and s.canary_bad_since is not null and now() - s.canary_bad_since > interval '10 minutes'
     and not s.canary_alerted then
    update public.yattee_status set canary_alerted = true where id = 1;
    perform public.eg_send_email_mdm(
      E'⚫ EyeGuard — Yattee request log is NOT being written',
      format('<p><b>The monitor is running, but its own test request has not appeared in the Yattee log for %s.</b></p>'
          || '<p>Yattee or its web server may be down, or the log is not being written. Searches and downloads on the '
          || 'phones may be going unrecorded.</p>', age(now(), s.canary_bad_since)));
  end if;
exception when others then
  raise warning 'eg_check_yattee: %', sqlerrm;
end $$;
revoke execute on function public.eg_check_yattee() from public, anon, authenticated, service_role;

select cron.unschedule('eyeguard-yattee-check')
  where exists (select 1 from cron.job where jobname = 'eyeguard-yattee-check');
select cron.schedule('eyeguard-yattee-check', '* * * * *', $$ select public.eg_check_yattee(); $$);

-- ---- verify (read-only) ----------------------------------------------------------------
-- Expect one row, all true. Then, from the G11, send ONE test heartbeat and expect armed = true.
select
  exists (select 1 from public.yattee_status where id = 1)                       as status_row,
  exists (select 1 from cron.job where jobname = 'eyeguard-yattee-check')         as cron_scheduled,
  (select not armed from public.yattee_status where id = 1)                       as not_armed_yet,
  has_function_privilege('anon', 'public.eg_yattee_heartbeat(text,jsonb)', 'execute') as heartbeat_callable,
  not has_function_privilege('anon', 'public.eg_check_yattee()', 'execute')       as check_not_callable;
