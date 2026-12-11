-- Mac program fingerprint watch (2026-12-11). Run once in the SQL editor (safe to re-run). Then, a few minutes after the
-- new code is installed on the Mac, run:   select * from public.eg_agent_build_set_baseline();
-- Nothing alerts until Dad has set the baseline. Needs public.eg_onn_mail (already installed).
--
-- Alerts: the running monitor's program fingerprint differs from the approved one (once, plus an all-clear on return), and a
-- Mac whose watcher is alive but has stopped reporting the fingerprint for 2 hours.
-- Limit: the report uses the public key and is made by software on the Mac, so someone who controls the Mac can forge it. It
-- catches a replaced program that nobody bothered to hide.

create table if not exists public.agent_build_state (
  id              int primary key check (id = 1),
  cdhash          text not null,
  reported_at     timestamptz not null default now(),
  alerted         text,
  silence_alerted boolean not null default false
);
create table if not exists public.agent_build_baseline (
  id     int primary key check (id = 1),
  cdhash text not null,
  set_at timestamptz not null default now()
);
alter table public.agent_build_state enable row level security;
alter table public.agent_build_baseline enable row level security;
revoke all on public.agent_build_state, public.agent_build_baseline from public, anon, authenticated, service_role;

create or replace function public.eg_agent_build_report(p_cdhash text) returns void
language plpgsql security definer set search_path = public as $$
declare
  b     text;
  was   text;
  now_d text;
begin
  -- Only a 40-character fingerprint is accepted, so nothing from a caller can reach an email as free text.
  if p_cdhash is null or p_cdhash !~ '^[0-9a-f]{40}$' then
    raise exception 'eg_agent_build_report: not a valid report';
  end if;
  insert into public.agent_build_state (id, cdhash) values (1, p_cdhash)
  on conflict (id) do update set cdhash = excluded.cdhash, reported_at = now(), silence_alerted = false;

  select cdhash into b from public.agent_build_baseline where id = 1;
  if b is null then return; end if;
  now_d := case when p_cdhash <> b then p_cdhash end;
  select alerted into was from public.agent_build_state where id = 1 for update;
  if now_d is distinct from was then
    update public.agent_build_state set alerted = now_d where id = 1;
    if now_d is not null then
      perform public.eg_onn_mail('The EyeGuard program on the Mac changed',
        '<p>The program running the Mac monitor is not the one you approved.</p><p>Approved: ' || b || '<br>Running: ' || now_d
        || '</p><p>If an update of the app was planned, run <code>select * from public.eg_agent_build_set_baseline();</code></p>');
    else
      perform public.eg_onn_mail('The EyeGuard program on the Mac is the approved one again', '<p>No difference now.</p>');
    end if;
  end if;
end $$;
revoke all on function public.eg_agent_build_report(text) from public;
grant execute on function public.eg_agent_build_report(text) to anon;

create or replace function public.eg_agent_build_set_baseline()
returns table (approved_fingerprint text)
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.agent_build_state s where s.reported_at > now() - interval '1 hour') then
    raise exception 'no report in the last hour: nothing was approved';
  end if;
  insert into public.agent_build_baseline (id, cdhash) select 1, s.cdhash from public.agent_build_state s where s.id = 1
  on conflict (id) do update set cdhash = excluded.cdhash, set_at = now();
  update public.agent_build_state set alerted = null where id = 1;
  return query select b.cdhash from public.agent_build_baseline b where b.id = 1;
end $$;
revoke all on function public.eg_agent_build_set_baseline() from public, anon, authenticated, service_role;

create or replace function public.eg_check_agent_build() returns void
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.agent_build_state s join public.agent_build_baseline b using (id)
             where not s.silence_alerted and s.reported_at < now() - interval '2 hours')
     and exists (select 1 from public.device_status d where d.watcher_last_heartbeat > now() - interval '10 minutes') then
    update public.agent_build_state set silence_alerted = true where id = 1;
    perform public.eg_onn_mail('The Mac is no longer reporting which EyeGuard program runs',
      '<p>Its watcher is running, but it has not reported the monitor program for over two hours.</p>');
  end if;
end $$;
revoke all on function public.eg_check_agent_build() from public, anon, authenticated, service_role;

select cron.unschedule('eg-check-agent-build') where exists (select 1 from cron.job where jobname = 'eg-check-agent-build');
select cron.schedule('eg-check-agent-build', '*/15 * * * *', 'select public.eg_check_agent_build()');

select has_function_privilege('anon', 'public.eg_agent_build_report(text)', 'execute') as report_callable,
       not has_function_privilege('anon', 'public.eg_agent_build_set_baseline()', 'execute')
         and not has_function_privilege('service_role', 'public.eg_agent_build_set_baseline()', 'execute') as baseline_dad_only,
       not has_table_privilege('anon', 'public.agent_build_baseline', 'select') as baseline_not_readable,
       exists (select 1 from cron.job where jobname = 'eg-check-agent-build') as job_scheduled;
