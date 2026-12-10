-- SSH access watch (2026-12-10): tell Dad when a new way to log in appears on the Mac or the router.
-- Run once in the SQL editor (safe to re-run). Then, after both devices have reported (a few minutes after the new code is
-- installed), run:   select * from public.eg_ssh_set_baseline();
-- Nothing alerts for a device until Dad has set its baseline. Needs public.eg_onn_mail (already installed).
--
-- Alerts: a key that is not in the approved list (including an approved key whose restrictions changed), a changed SSH server
-- configuration, Remote Login on when it was approved as off, and a device that is alive but has stopped reporting.
-- Removing a key or turning Remote Login off is silent: neither adds a way in.
-- Limit: like the other heartbeats, the report call uses the public key, so a forged "all normal" report is possible; it
-- would be followed by an alert at the next true report.

create table if not exists public.ssh_state (
  source          text primary key check (source in ('mac', 'router')),
  info            jsonb not null,
  reported_at     timestamptz not null default now(),
  alerted         text,                 -- the differences already mailed, so one change mails once
  silence_alerted boolean not null default false
);
create table if not exists public.ssh_baseline (
  source text primary key check (source in ('mac', 'router')),
  info   jsonb not null,
  set_at timestamptz not null default now()
);
alter table public.ssh_state enable row level security;
alter table public.ssh_baseline enable row level security;
revoke all on public.ssh_state, public.ssh_baseline from public, anon, authenticated, service_role;

create or replace function public.eg_ssh_report(p_source text, p_info jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare
  b      jsonb;
  was    text;
  diffs  text[] := '{}';
  k      text;
  now_d  text;
begin
  -- Only our own shapes are accepted, so nothing from a caller can reach an email as free text.
  if p_source is null or p_source not in ('mac', 'router') or p_info is null
     or jsonb_typeof(p_info->'keys') is distinct from 'array' or jsonb_array_length(p_info->'keys') > 100
     or coalesce(p_info->>'config', '') !~ '^[0-9a-f]{16}$'
     or exists (select 1 from jsonb_array_elements(p_info->'keys') e
                where jsonb_typeof(e) <> 'string'
                   or (e #>> '{}') !~ '^(((ssh|ecdsa|sk)-[A-Za-z0-9@.-]{1,60} SHA256:[A-Za-z0-9+/]{43}|unparsed|unreadable) opts:(none|[0-9a-f]{16}))$') then
    raise exception 'eg_ssh_report: not a valid report';
  end if;

  insert into public.ssh_state (source, info) values (p_source, p_info)
  on conflict (source) do update set info = excluded.info, reported_at = now(), silence_alerted = false;

  select info into b from public.ssh_baseline where source = p_source;
  if b is null then return; end if;

  for k in select e #>> '{}' from jsonb_array_elements(p_info->'keys') e
           where not (b->'keys') @> jsonb_build_array(e #>> '{}') order by 1 loop
    diffs := diffs || ('a key that was not approved: ' || k);
  end loop;
  if p_info->>'config' is distinct from b->>'config' then
    diffs := diffs || 'the SSH server configuration changed'::text;
  end if;
  if coalesce(p_info->'remote_login' = 'true'::jsonb, false) and not coalesce(b->'remote_login' = 'true'::jsonb, false) then
    diffs := diffs || 'Remote Login was turned on'::text;
  end if;

  now_d := nullif(array_to_string(diffs, '; '), '');
  select alerted into was from public.ssh_state where source = p_source for update;
  if now_d is distinct from was then
    update public.ssh_state set alerted = now_d where source = p_source;
    if now_d is not null then
      perform public.eg_onn_mail('SSH access changed on the ' || p_source,
        '<p>A way to log in to the ' || p_source || ' differs from the list you approved:</p><p>' || array_to_string(diffs, '<br>')
        || '</p><p>If this was expected, run <code>select * from public.eg_ssh_set_baseline(''' || p_source || ''');</code></p>');
    else
      perform public.eg_onn_mail('SSH access is back to what you approved on the ' || p_source, '<p>No differences now.</p>');
    end if;
  end if;
end $$;
revoke all on function public.eg_ssh_report(text, jsonb) from public;
grant execute on function public.eg_ssh_report(text, jsonb) to anon;

create or replace function public.eg_ssh_set_baseline(p_source text default null)
returns table (device text, approved_keys jsonb, remote_login_approved boolean)
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.ssh_state s where (p_source is null or s.source = p_source)
                 and s.reported_at > now() - interval '1 day') then
    raise exception 'no report in the last day: nothing was approved';
  end if;
  insert into public.ssh_baseline (source, info)
    select s.source, s.info from public.ssh_state s
    where (p_source is null or s.source = p_source) and s.reported_at > now() - interval '1 day'
  on conflict (source) do update set info = excluded.info, set_at = now();
  update public.ssh_state s set alerted = null where p_source is null or s.source = p_source;
  return query select b.source, b.info->'keys', coalesce(b.info->'remote_login' = 'true'::jsonb, false)
               from public.ssh_baseline b order by b.source;
end $$;
revoke all on function public.eg_ssh_set_baseline(text) from public, anon, authenticated, service_role;

-- A device whose monitor is alive but no longer reports SSH facts (a Mac that is asleep has no fresh heartbeat either).
create or replace function public.eg_check_ssh() returns void
language plpgsql security definer set search_path = public as $$
declare r record;
begin
  for r in
    select s.source from public.ssh_state s join public.ssh_baseline b using (source)
    where not s.silence_alerted and s.reported_at < now() - interval '2 hours'
      and ((s.source = 'mac' and exists (select 1 from public.device_status d where d.watcher_last_heartbeat > now() - interval '10 minutes'))
        or (s.source = 'router' and exists (select 1 from public.phone_status p where p.watcher_last_heartbeat > now() - interval '10 minutes')))
  loop
    update public.ssh_state set silence_alerted = true where source = r.source;
    perform public.eg_onn_mail('SSH access is no longer being reported by the ' || r.source,
      '<p>Its monitor is running, but it has not reported who can log in for over two hours.</p>');
  end loop;
end $$;
revoke all on function public.eg_check_ssh() from public, anon, authenticated, service_role;

select cron.unschedule('eg-check-ssh') where exists (select 1 from cron.job where jobname = 'eg-check-ssh');
select cron.schedule('eg-check-ssh', '*/15 * * * *', 'select public.eg_check_ssh()');

select has_function_privilege('anon', 'public.eg_ssh_report(text, jsonb)', 'execute') as report_callable,
       not has_function_privilege('anon', 'public.eg_ssh_set_baseline(text)', 'execute')
         and not has_function_privilege('service_role', 'public.eg_ssh_set_baseline(text)', 'execute') as baseline_dad_only,
       not has_table_privilege('anon', 'public.ssh_baseline', 'select') as baseline_not_readable,
       exists (select 1 from cron.job where jobname = 'eg-check-ssh') as job_scheduled;
