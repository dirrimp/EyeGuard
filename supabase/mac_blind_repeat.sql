-- Mac blind reminder (2026-12-11). Run once in the SQL editor (safe to re-run).
-- Why: on 2026-12-10 the Mac lost screen capture and stayed blind about a day. "Lost view of the screen" is mailed ONCE.
-- Adds: while that alert is still true on a Mac that is awake and reporting, mail again every 3 hours.
-- Changes NO existing function, table or alert: it only reads device_status. Needs public.eg_send_email (already installed).
-- Undo: select cron.unschedule('eg-check-blind-repeat');

create table if not exists public.mac_blind_repeat (
  id        int primary key check (id = 1),
  last_sent timestamptz not null            -- when the clock for the next reminder started
);
alter table public.mac_blind_repeat enable row level security;
revoke all on public.mac_blind_repeat from public, anon, authenticated, service_role;

create or replace function public.eg_check_blind_repeat() returns void
language plpgsql security definer set search_path = public as $$
declare
  d record;
  t timestamptz;
begin
  select * into d from public.device_status where id = 1;
  if not found then return; end if;
  -- Recovered: forget the clock. (blind_alerted is cleared only by a fresh heartbeat that can see again.)
  if not coalesce(d.blind_alerted, false) or d.screen_ok is not false then
    delete from public.mac_blind_repeat;
    return;
  end if;
  -- Asleep, off or offline: no reminder now (the went-dark alert covers that); keep the clock.
  if d.status is distinct from 'alive' or d.last_heartbeat is null or now() - d.last_heartbeat > interval '3 minutes' then
    return;
  end if;
  select last_sent into t from public.mac_blind_repeat where id = 1;
  if t is null then
    insert into public.mac_blind_repeat (id, last_sent) values (1, now());
  elsif now() - t >= interval '3 hours' then
    update public.mac_blind_repeat set last_sent = now() where id = 1;
    perform public.eg_send_email(
      'EyeGuard: the Mac still cannot see the screen',
      '<p><b>EyeGuard is running but still cannot see the screen.</b></p>'
      || '<p>Blind for ' || coalesce(date_trunc('minute', now() - d.screen_dark_since)::text, 'an unknown time')
      || '. Screen monitoring is not working until this is fixed. This repeats every 3 hours while it lasts.</p>');
  end if;
end $$;
revoke all on function public.eg_check_blind_repeat() from public, anon, authenticated, service_role;

select cron.unschedule('eg-check-blind-repeat') where exists (select 1 from cron.job where jobname = 'eg-check-blind-repeat');
select cron.schedule('eg-check-blind-repeat', '*/5 * * * *', 'select public.eg_check_blind_repeat()');

select not has_function_privilege('anon', 'public.eg_check_blind_repeat()', 'execute') as not_callable_by_anon,
       exists (select 1 from cron.job where jobname = 'eg-check-blind-repeat') as job_scheduled;
