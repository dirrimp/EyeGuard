-- EyeGuard Onn, rooted box: tamper facts (docs/ONN-ROOTED-TAMPER-EVIDENCE.md, phase A). Run by Dad BEFORE app 0.4.0 is installed.
-- ADDS ONLY: a new function the box reports to, two tables, one incident kind and one cron job. It does not touch the heartbeat,
-- the silence / service-off alerts or anything else. Nothing alerts on a difference until Dad sets the baseline (bottom of this file).
-- Limit: on a rooted box every fact can be forged. This catches careless or partial tampering, replays and a second sender.
-- ROLLBACK: select cron.unschedule('eyeguard-onn-tamper'); drop function public.eg_onn_state(text, jsonb);
-- 2026-12-06 addition: onn_approved gets an optional apk_sha256 column. When the approved row for the version the box reports has one,
-- the server compares the box's own APK hash with it (the server verifies the client; no baseline needed). Rows without it behave as before.
-- Safe to re-run. ROLLBACK of this part: alter table public.onn_approved drop column apk_sha256; then re-run the older version of this file.
alter table public.onn_approved add column if not exists apk_sha256 text check (apk_sha256 is null or apk_sha256 ~ '^[0-9a-f]{64}$');

alter table public.onn_incidents drop constraint if exists onn_incidents_kind_check;
alter table public.onn_incidents add constraint onn_incidents_kind_check check (kind in (
  'onn_silent','onn_service_off','onn_blind','onn_black','onn_frozen','onn_gap','onn_drift','onn_outdated','onn_detector',
  'onn_listener_off','onn_tamper'));

create table if not exists public.onn_tamper (
  id             int primary key check (id = 1),
  received_at    timestamptz,
  facts          jsonb,
  seq            bigint,
  boot_count     bigint,
  uptime_s       bigint,
  nonces         text[] not null default '{}',
  adb_since      timestamptz,
  dev_since      timestamptz,
  usage_bad      int not null default 0,
  alerted_sig    text,
  mailed_at      timestamptz,
  replay_mail_at timestamptz,
  missing_alerted boolean not null default false
);
insert into public.onn_tamper (id) values (1) on conflict (id) do nothing;
create table if not exists public.onn_baseline (
  key    text primary key,
  value  jsonb not null,
  set_at timestamptz not null default now()
);
alter table public.onn_tamper   enable row level security;
alter table public.onn_baseline enable row level security;
revoke all on public.onn_tamper, public.onn_baseline from public, anon, authenticated, service_role;

create or replace function public.eg_onn_esc(t text) returns text language sql immutable as $$
  select replace(replace(replace(left(coalesce(t, ''), 300), '&', '&amp;'), '<', '&lt;'), '>', '&gt;') $$;
revoke execute on function public.eg_onn_esc(text) from public, anon, authenticated, service_role;

-- 2026-12-09 TUNING WINDOW (!! REDUCES COVERAGE, narrowly: see docs/ONN-ROOTED-TAMPER-EVIDENCE.md). Dad, and only Dad (SQL editor), can open a
-- time-limited window, 15 minutes to 8 hours. While it is open, ONLY the two "has been on for over 60 minutes" alerts (USB/network debugging,
-- developer options) are held back. Every other difference still alerts: apps, Magisk modules, root grants, APK hash, a stale or missing report,
-- usage access, replays. The server decides; the box cannot open, extend or detect a window. It ends by itself; if the setting is still on afterwards,
-- the normal alert fires at the next report. Opening and closing mail Dad and Jada. Rollback: drop function public.eg_onn_open_tuning_window(int, text),
-- public.eg_onn_close_tuning_window(); drop table public.onn_tuning_windows; then re-run the older version of this file.
create table if not exists public.onn_tuning_windows (
  id           bigint generated always as identity primary key,
  opened_at    timestamptz not null default now(),
  until_at     timestamptz not null,
  note         text,
  closed_at    timestamptz,
  held_back_at timestamptz,          -- set the first time the window actually held back an alert
  constraint onn_tuning_len check (until_at > opened_at and until_at <= opened_at + interval '8 hours')
);
alter table public.onn_tuning_windows enable row level security;
revoke all on public.onn_tuning_windows from public, anon, authenticated, service_role;

create or replace function public.eg_onn_open_tuning_window(p_minutes int, p_note text default null)
returns table(window_until timestamptz, window_note text)
language plpgsql security definer set search_path = public as $$
declare u timestamptz; n text := nullif(left(coalesce(p_note, ''), 200), '');
begin
  if p_minutes is null or p_minutes < 15 or p_minutes > 480 then raise exception 'minutes must be between 15 and 480: nothing opened'; end if;
  update public.onn_tuning_windows set closed_at = now() where closed_at is null;
  u := now() + make_interval(mins => p_minutes);
  insert into public.onn_tuning_windows (until_at, note) values (u, n);
  perform public.eg_onn_mail(E'\U0001F527 EyeGuard \u2014 Dad opened a tuning window on the Onn TV box',
    '<p><b>Until ' || to_char(u at time zone 'utc', 'YYYY-MM-DD HH24:MI') || ' UTC the "developer options / USB debugging on for over 60 minutes" alerts are paused.</b></p>'
    || '<p>Every other change (apps, Magisk modules, root grants, the APK, a missing report, usage access) still alerts.</p>'
    || coalesce('<p>Note: ' || public.eg_onn_esc(n) || '</p>', ''));
  return query select u, n;
end $$;
revoke execute on function public.eg_onn_open_tuning_window(int, text) from public, anon, authenticated, service_role;

create or replace function public.eg_onn_close_tuning_window() returns void
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.onn_tuning_windows where closed_at is null and until_at > now()) then
    update public.onn_tuning_windows set closed_at = now() where closed_at is null;
    perform public.eg_onn_mail(E'\u2705 EyeGuard \u2014 the Onn tuning window was closed',
      '<p>The "developer options / USB debugging on for over 60 minutes" alerts are active again.</p>');
  end if;
end $$;
revoke execute on function public.eg_onn_close_tuning_window() from public, anon, authenticated, service_role;

create or replace function public.eg_onn_state(p_token text, p_info jsonb)
returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  s public.onn_tamper; b record; cur jsonb; diffs text[] := '{}'; odd text := null; nn text; sig text;
  appr text[]; ver text; n_seq bigint; n_boot bigint; n_up bigint; n_nonce text; added text; removed text; n_adb timestamptz; n_dev timestamptz; n_usage int; tuning boolean := false;
begin
  if p_token is null or length(p_token) < 32 or length(p_token) > 256
     or not exists (select 1 from public.onn_auth where token_sha256 = encode(digest(p_token, 'sha256'), 'hex')) then
    raise exception 'unauthorized' using errcode = 'PT401';
  end if;
  if p_info is null or jsonb_typeof(p_info) <> 'object' or length(p_info::text) > 40000 then
    raise exception 'bad info' using errcode = 'PT400';
  end if;
  select * into s from public.onn_tamper where id = 1 for update;
  if s.received_at is not null and now() - s.received_at < interval '20 seconds' then
    return jsonb_build_object('ok', true, 'nonce', s.nonces[1]);
  end if;
  n_seq   := case when jsonb_typeof(p_info->'seq') = 'number' then (p_info->>'seq')::numeric::bigint end;
  n_boot  := case when jsonb_typeof(p_info->'boot_count') = 'number' then (p_info->>'boot_count')::numeric::bigint end;
  n_up    := case when jsonb_typeof(p_info->'uptime_s') = 'number' then (p_info->>'uptime_s')::numeric::bigint end;
  n_nonce := coalesce(p_info->>'nonce', '');

  -- replay / second sender. An app restart starts again at seq 1 with no reply code; up to two lost first replies are allowed.
  if s.received_at is not null then
    if n_seq is null then odd := 'a report had no sequence number';
    elsif n_nonce <> '' and not (n_nonce = any (s.nonces)) then odd := 'a report carried an unknown or old reply code (replay, or a second sender)';
    elsif n_nonce = '' and n_seq > 3 then odd := 'a report carried no reply code';
    elsif n_boot < s.boot_count then odd := 'the boot counter went backwards';
    elsif n_boot = s.boot_count and abs((n_up - s.uptime_s) - extract(epoch from now() - s.received_at)) > 180 then
      odd := 'the box uptime does not match the server clock';
    end if;
  end if;

  nn := encode(gen_random_bytes(16), 'hex');
  n_adb := case when p_info->'adb_enabled' = 'false'::jsonb then null else coalesce(s.adb_since, now()) end;
  n_dev := case when p_info->'dev_options' = 'false'::jsonb then null else coalesce(s.dev_since, now()) end;
  n_usage := case when p_info->'usage_ok' = 'true'::jsonb then 0 else s.usage_bad + 1 end;

  if exists (select 1 from public.onn_baseline) then
    for b in select key, value from public.onn_baseline order by key loop
      cur := p_info->b.key;
      if cur is not distinct from b.value then continue; end if;
      if b.key in ('packages', 'root_modules', 'root_su') and jsonb_typeof(cur) = 'array' and jsonb_typeof(b.value) = 'array' then
        select string_agg(x, ', ' order by x) into added from (select jsonb_array_elements_text(cur) except select jsonb_array_elements_text(b.value)) t(x);
        select string_agg(x, ', ' order by x) into removed from (select jsonb_array_elements_text(b.value) except select jsonb_array_elements_text(cur)) t(x);
        if added is not null then diffs := diffs || (case b.key when 'packages' then 'apps added or re-enabled: '
          when 'root_modules' then 'Magisk modules added or changed (id:hash): ' else 'root grants added or changed (uid:policy): ' end || left(added, 600)); end if;
        if removed is not null then diffs := diffs || (case b.key when 'packages' then 'apps removed or disabled: '
          when 'root_modules' then 'Magisk modules removed or changed (id:hash): ' else 'root grants removed or changed (uid:policy): ' end || left(removed, 600)); end if;
      else
        diffs := diffs || (b.key || ': expected ' || left(b.value #>> '{}', 100) || ', now ' || coalesce(left(cur #>> '{}', 100), 'not reported'));
      end if;
    end loop;
    -- Phase C: once the baseline holds the root-side report, a missing, unreadable or stale report is itself a difference
    -- (the reporter module was removed, disabled or stopped). Reports from before Phase C (no baseline key) are not affected.
    if exists (select 1 from public.onn_baseline where key = 'root_modules')
       and not coalesce(case when jsonb_typeof(p_info->'root_age_s') = 'number' then (p_info->>'root_age_s')::numeric between 0 and 900 else false end, false) then
      diffs := diffs || 'the root-side report (Magisk modules, root grants) is missing, unreadable or older than 15 minutes'::text;
    end if;
    -- Dad's tuning window holds back ONLY these two duration alerts (see the top of this section); nothing else.
    tuning := exists (select 1 from public.onn_tuning_windows w where w.closed_at is null and w.until_at > now());
    if n_adb < now() - interval '60 minutes' then
      if tuning then update public.onn_tuning_windows set held_back_at = coalesce(held_back_at, now()) where closed_at is null and until_at > now();
      else diffs := diffs || 'USB/network debugging has been on for over 60 minutes'::text; end if;
    end if;
    if n_dev < now() - interval '60 minutes' then
      if tuning then update public.onn_tuning_windows set held_back_at = coalesce(held_back_at, now()) where closed_at is null and until_at > now();
      else diffs := diffs || 'developer options have been on for over 60 minutes'::text; end if;
    end if;
    if n_usage >= 2 then diffs := diffs || 'the monitor lost usage access'::text; end if;
  end if;

  -- approved-build pin: independent of the baseline. Only when an approved row for the reported version carries an apk hash.
  select o.app_version into ver from public.onn_status o where o.id = 1;
  select array_agg(a.apk_sha256) into appr from public.onn_approved a where a.app_version = ver and a.apk_sha256 is not null;
  if appr is not null and not (coalesce(p_info->>'apk_sha256', '') = any (appr)) then
    diffs := diffs || ('apk_sha256: not the approved build for ' || left(coalesce(ver, '?'), 40) || ' (reported '
                       || coalesce(left(p_info->>'apk_sha256', 64), 'nothing') || ')');
  end if;

  update public.onn_tamper set received_at = now(), facts = p_info, seq = n_seq, boot_count = n_boot, uptime_s = n_up,
    nonces = (array_prepend(nn, nonces))[1:4], adb_since = n_adb, dev_since = n_dev, usage_bad = n_usage where id = 1;

  begin   -- a failed email never rejects the report
    sig := case when cardinality(diffs) > 0 then md5(array_to_string(diffs, '|')) end;
    if sig is not null and sig is distinct from s.alerted_sig and (s.mailed_at is null or now() - s.mailed_at > interval '10 minutes') then
      perform public.eg_onn_open('onn_tamper', now(), array_to_string(diffs, '; '));
      perform public.eg_onn_mail(E'\U0001F6A8 EyeGuard \u2014 the Onn TV box CHANGED',
        '<p><b>The TV box differs from the setup Dad recorded:</b></p><ul>'
        || (select string_agg('<li>' || public.eg_onn_esc(x) || '</li>', '') from unnest(diffs) x)
        || '</ul><p>The box is rooted, so treat an unexplained change as possible tampering.</p>');
      update public.onn_tamper set alerted_sig = sig, mailed_at = now() where id = 1;
    elsif sig is null and s.alerted_sig is not null then
      perform public.eg_onn_close('onn_tamper');
      perform public.eg_onn_mail(E'\u2705 EyeGuard \u2014 the Onn TV box matches its recorded setup again',
        '<p>The differences reported earlier are gone. They stay in the incident log.</p>');
      update public.onn_tamper set alerted_sig = null where id = 1;
    end if;
    if odd is not null and (s.replay_mail_at is null or now() - s.replay_mail_at > interval '1 hour') then
      perform public.eg_onn_open('onn_tamper', now(), odd);
      perform public.eg_onn_mail(E'\U0001F6A8 EyeGuard \u2014 the Onn TV box sent an inconsistent report',
        '<p><b>' || public.eg_onn_esc(odd) || '.</b></p><p>A report may have been copied or sent from somewhere else.</p>');
      update public.onn_tamper set replay_mail_at = now() where id = 1;
    end if;
  exception when others then
    raise warning 'eg_onn_state: % (report kept)', sqlerrm;
  end;
  return jsonb_build_object('ok', true, 'nonce', nn);
end $$;
revoke execute on function public.eg_onn_state(text, jsonb) from public, anon, authenticated, service_role;
grant execute on function public.eg_onn_state(text, jsonb) to anon;

-- Heartbeats arriving but no tamper report: the report was removed or blocked (or an older build was put back).
create or replace function public.eg_check_onn_tamper() returns void
language plpgsql security definer set search_path = public as $$
declare s public.onn_tamper; beat timestamptz; since timestamptz; missing boolean;
begin
  select * into s from public.onn_tamper where id = 1 for update;
  select last_beat_at into beat from public.onn_status where id = 1;
  if beat is null or now() - beat > interval '15 minutes' then return; end if;    -- silence has its own alert
  since := coalesce(s.received_at,
           (select min(received_at) from public.onn_beats where app_version !~ '^0\.[123]\.'));   -- a 0.4+ build must report
  if since is null then return; end if;
  missing := beat - since > interval '20 minutes';
  if missing and not s.missing_alerted then
    perform public.eg_onn_open('onn_tamper', since, 'heartbeats without tamper reports');
    perform public.eg_onn_mail(E'\U0001F6A8 EyeGuard \u2014 the Onn TV box stopped sending its tamper report',
      '<p><b>Heartbeats still arrive, but the report on root state, apps and settings does not.</b></p>');
    update public.onn_tamper set missing_alerted = true where id = 1;
  elsif s.missing_alerted and not missing then
    perform public.eg_onn_mail(E'\u2705 EyeGuard \u2014 the Onn tamper report is back', '<p>It is arriving again.</p>');
    update public.onn_tamper set missing_alerted = false where id = 1;
    if s.alerted_sig is null then perform public.eg_onn_close('onn_tamper'); end if;
  end if;
end $$;
revoke execute on function public.eg_check_onn_tamper() from public, anon, authenticated, service_role;

-- For Dad only (SQL editor): record the CURRENT report as the expected setup. Run again after an approved change.
create or replace function public.eg_onn_set_baseline() returns table(key text, value text)
language plpgsql security definer set search_path = public as $$
declare f jsonb; at timestamptz;
begin
  select t.facts, t.received_at into f, at from public.onn_tamper t where t.id = 1;
  if f is null or now() - at > interval '15 minutes' then raise exception 'no fresh report from the TV box: nothing recorded'; end if;
  if exists (select 1 from jsonb_each(f) e where e.key in ('root_modules','root_su','root_vdec') and e.value = '"unreadable"'::jsonb) then
    raise exception 'the root-side report is unreadable (is the onn_report module installed and running?): nothing recorded';
  end if;
  delete from public.onn_baseline where true;
  insert into public.onn_baseline (key, value)
    select e.key, e.value from jsonb_each(f) e
    where e.key in ('vbstate','flash_locked','sf_offset','magisk','su','apk_sha256','config_sha256','private_dns','vpn','a11y','listener_ok','packages','root_modules','root_su','root_vdec');
  update public.onn_tamper set alerted_sig = null, mailed_at = null where id = 1;
  perform public.eg_onn_close('onn_tamper');
  return query select o.key, case when o.key = 'packages' then jsonb_array_length(o.value) || ' apps' else o.value #>> '{}' end
               from public.onn_baseline o order by o.key;
end $$;
revoke execute on function public.eg_onn_set_baseline() from public, anon, authenticated, service_role;

select cron.unschedule('eyeguard-onn-tamper') where exists (select 1 from cron.job where jobname = 'eyeguard-onn-tamper');
select cron.schedule('eyeguard-onn-tamper', '* * * * *', $$ select public.eg_check_onn_tamper(); $$);

-- verify (read-only). Expect every column true.
select
  has_function_privilege('anon', 'public.eg_onn_state(text, jsonb)', 'execute')               as state_callable_by_anon,
  not has_function_privilege('anon', 'public.eg_onn_set_baseline()', 'execute')               as baseline_locked_anon,
  not has_function_privilege('authenticated', 'public.eg_onn_set_baseline()', 'execute')      as baseline_locked_auth,
  not has_function_privilege('service_role', 'public.eg_onn_set_baseline()', 'execute')       as baseline_locked_service,
  not has_table_privilege('anon', 'public.onn_tamper', 'select')                              as state_not_anon_readable,
  (select count(*) = 1 from cron.job where jobname = 'eyeguard-onn-tamper')                   as job_scheduled,
  exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'onn_approved' and column_name = 'apk_sha256') as approved_has_apk,
  not has_function_privilege('anon', 'public.eg_onn_open_tuning_window(int, text)', 'execute') and not has_function_privilege('authenticated', 'public.eg_onn_open_tuning_window(int, text)', 'execute')
    and not has_function_privilege('service_role', 'public.eg_onn_open_tuning_window(int, text)', 'execute') and not has_table_privilege('anon', 'public.onn_tuning_windows', 'select') as tuning_window_dad_only;
-- AFTER app 0.4.0 has reported (about 6 minutes after install), and after the apps are final:
--   select * from public.eg_onn_set_baseline();
