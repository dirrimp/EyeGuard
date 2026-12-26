-- Event alerts: something happened (a red flag, an app install). Same outbox, same shadow switch as the state
-- alerts. Triggers never block or fail the v1 insert. Run after engine.sql and alerts.sql.
-- ROLLBACK: drop trigger eg2_flag on public.flags; drop trigger eg2_mdm on public.mdm_events;
--           drop trigger eg2_boot on public.mac_boots;

insert into eg2.rule (id, via, subject, body) values
 ('flag.image',    'main', '-', '-'), ('flag.search',  'main', '-', '-'), ('flag.phone_site', 'main', '-', '-'),
 ('flag.phone_dark','main','-', '-'), ('flag.network', 'main', '-', '-'), ('flag.tamper',     'main', '-', '-'),
 ('flag.jada_site','jada', '-', '-'), ('mdm.app_new',  'mdm',  '-', '-'), ('mdm.unreachable', 'mdm',  '-', '-'),
 ('mdm.reenrolled','mdm',  '-', '-'), ('mac.restarted','main', '-', '-')
on conflict (id) do nothing;

create or replace function eg2.esc(t text) returns text language sql immutable as $$
  select replace(replace(replace(coalesce(t, ''), '&', '&amp;'), '<', '&lt;'), '>', '&gt;') $$;

create or replace function eg2.et(t timestamptz) returns text language sql stable as $$
  select to_char(t at time zone 'America/New_York', 'Mon DD, HH12:MI AM') $$;

create or replace function eg2.event(p_rule text, p_subject text, p_html text) returns void
language plpgsql security definer set search_path = eg2, public as $$
begin
  insert into eg2.outbox (rule, subject, html) values (p_rule, p_subject, p_html);
  perform eg2.deliver();
end $$;

-- Which email, if any, a flag row earns. Pure apart from reading the Find My columns. First match wins.
create or replace function eg2.flag_mail(f public.flags)
returns table (rule text, subject text, html text)
language plpgsql stable security definer set search_path = eg2, public as $$
declare p record; r text := coalesce(f.reason, ''); whenn text := eg2.et(f.flagged_at);
        bypass boolean; place text;
begin
  bypass := position('phone-signal: DNS-over-HTTPS bypass' in r) > 0 or position('phone-signal: Tor connection' in r) > 0;
  place := coalesce(f.app, 'an app') || coalesce(' — ' || nullif(coalesce(f.url, f.window_title), ''), '');

  if f.app = 'Jada''s iPhone' then
    -- a dark phone is emailed by the jada.dark state alert after 5 minutes, not here
    if f.verdict = 'flagged' and r not like 'jada-phone-dark%' then
      return query select 'flag.jada_site',
        '🔴 EyeGuard — Jada''s phone ' || case when bypass then 'tried to get around monitoring' else 'hit an explicit site' end,
        format('<p><b>%s</b></p><p>When: %s</p><p>Seen on Jada''s iPhone via the network monitor.</p>', eg2.esc(r), whenn);
    end if;
    return;
  end if;
  if f.verdict is distinct from 'flagged' then return; end if;

  if r like 'phone-dark%' then
    select findmy_last_seen, findmy_reported_at into p from public.phone_status where id = 1;
    if p.findmy_last_seen >= now() - interval '20 minutes' then return; end if;   -- idle, not dark
    return query select 'flag.phone_dark', '📵 EyeGuard — phone went dark',
      format('<p><b>The iPhone stopped routing through the monitored network.</b></p><p>When: %s. The VPN may be off, '
          || 'the phone off, or out of signal. %s If it wasn''t expected, it warrants a check-in.</p>', whenn,
        case when not coalesce(p.findmy_reported_at >= now() - interval '20 minutes', false)
               then 'The Find My cross-check itself hasn''t reported recently either, so this can''t be corroborated.'
             when p.findmy_last_seen is not null
               then format('Find My also hasn''t seen it since %s, a stronger signal something is wrong.', eg2.et(p.findmy_last_seen))
             else 'Find My cross-check has no data yet (not set up, or the session needs a fresh login).' end);
  elsif r like 'phone-blocked%' or r like 'phone-signal%' then
    return query select 'flag.phone_site',
      '🔴 EyeGuard — phone ' || case when bypass then 'tried to get around monitoring' else 'hit an explicit site' end,
      format('<p><b>%s</b></p><p>When: %s</p><p>Seen on the iPhone via the network monitor.</p>', eg2.esc(r), whenn);
  elsif r like 'signal:%' then
    return query select 'flag.search', '🔴 EyeGuard — explicit search or URL',
      format('<p><b>An explicit term appeared in a URL, search or page title.</b></p><p><b>When:</b> %s<br>'
          || '<b>Where:</b> %s<br><b>Matched:</b> %s</p><p>No image is saved for these. Further hits in the next 10 '
          || 'minutes are on the dashboard as yellow items, not emailed.</p>',
        whenn, eg2.esc(place), eg2.esc(coalesce(nullif(split_part(r, '— ', 2), ''), r)));
  elsif f.app = 'Network' then
    return query select 'flag.network',
      case when r like 'net-signal:%' then '🔴 EyeGuard — explicit site on the home network'
           else '🔴 EyeGuard — network bypass signal' end,
      format('<p><b>%s</b></p><p><b>When:</b> %s</p><p>Seen by the router''s network monitor. It reads DNS names, '
          || 'destination addresses and TLS server names only. No screen content exists for this alert.</p>', eg2.esc(r), whenn);
  elsif f.app = 'EyeGuard' or r like 'tamper:%' then
    return query select 'flag.tamper', '🚨 EyeGuard — tampering detected',
      format('<p><b>EyeGuard detected local tampering.</b></p><p><b>When:</b> %s<br><b>Detail:</b> %s</p>'
          || '<p>The cloud record is append-only and cannot be erased.</p>', whenn, eg2.esc(r));
  else
    return query select 'flag.image',
      '🔴 EyeGuard alert — ' || case when f.is_nudity then 'Explicit nudity' else 'Very revealing content' end,
      format('<p><b>%s was flagged.</b></p><p><b>When:</b> %s<br><b>Where:</b> %s</p><p>Details are on the dashboard. '
          || 'The review image is encrypted and opens only on a device that holds the viewing key: '
          || '<a href="https://dirrimp.github.io/EyeGuard/">open dashboard</a></p>',
        case when f.is_nudity then 'Explicit nudity' else 'Very revealing content' end, whenn, eg2.esc(place));
  end if;
end $$;

create or replace function eg2.on_flag() returns trigger
language plpgsql security definer set search_path = eg2, public as $$
declare m record;
begin
  for m in select * from eg2.flag_mail(NEW) loop
    perform eg2.event(m.rule, m.subject, m.html);
  end loop;
  return NEW;
exception when others then
  raise warning 'eg2.on_flag: % (flag row kept)', sqlerrm;
  perform eg2.broken('on_flag failed for a new flag row: ' || sqlerrm);
  return NEW;
end $$;

create or replace function eg2.on_mdm() returns trigger
language plpgsql security definer set search_path = eg2, public as $$
declare dev text := coalesce(NEW.device, 'iPhone'); det text := eg2.et(NEW.detected_at);
begin
  if NEW.event_type = 'app_installed' then
    perform eg2.event('mdm.app_new', '📲 EyeGuard — new app on ' || dev || ': ' || coalesce(nullif(NEW.app_name, ''), NEW.bundle_id),
      format('<p><b>An app was installed on %s.</b></p><p><b>App:</b> %s<br><b>Bundle ID:</b> %s<br><b>Version:</b> %s<br>'
          || '<b>Detected:</b> %s</p><p>Installed some time between %s and %s. A redownload of a removed app shows up too.</p>',
        eg2.esc(dev), eg2.esc(NEW.app_name), eg2.esc(NEW.bundle_id), eg2.esc(NEW.app_version),
        det, coalesce(eg2.et(NEW.window_start), '(unknown: first check)'), det));
  elsif NEW.event_type = 'device_unreachable' then
    -- once per outage: the open incident is the memory
    insert into eg2.incident (rule, detail, opened_at) values ('mdm.unreachable', dev, NEW.detected_at) on conflict (rule) where closed_at is null do nothing;
    if found then
      perform eg2.event('mdm.unreachable', '📵 EyeGuard — ' || dev || ' app monitoring cannot reach the phone',
        format('<p><b>App-install monitoring cannot reach %s.</b></p><p>Detected: %s. Until it is reachable again, '
            || 'installs are not being watched. The phone may be off, out of signal, or its management profile may have '
            || 'been removed.</p>', eg2.esc(dev), det));
    end if;
  elsif NEW.event_type = 'device_reachable_again' then
    update eg2.incident set closed_at = NEW.detected_at where rule = 'mdm.unreachable' and closed_at is null;
    if found then
      perform eg2.event('mdm.unreachable', '✅ EyeGuard — iPhone is reachable again',
        '<p><b>The iPhone is answering MDM again.</b> This clears the earlier &ldquo;cannot reach the phone&rdquo; alert.</p>');
    end if;
  elsif NEW.event_type = 'device_reenrolled' then
    if exists (select 1 from eg2.rule where id = 'mdm.reenrolled' and live) then
      insert into public.mdm_incidents (kind, started_at, ended_at, detail)
      values ('mdm_reenrolled', NEW.detected_at, NEW.detected_at, left(dev, 100));
    end if;
    perform eg2.event('mdm.reenrolled', '🚨 EyeGuard — MDM was removed and installed again on ' || dev,
      format('<p><b>The MDM profile was installed again on %s at %s.</b></p><p>This server already knew this phone, so the '
          || 'profile was removed (or the phone erased) and enrolled again. Apps could have been installed or removed '
          || 'unseen.</p><p>If nobody did this on purpose, treat it as tampering.</p>', eg2.esc(dev), det));
  end if;
  return NEW;
exception when others then
  raise warning 'eg2.on_mdm: % (event row kept)', sqlerrm;
  perform eg2.broken('on_mdm failed for a new event row: ' || sqlerrm);
  return NEW;
end $$;

-- The dashboard's MDM incident log. Written only for LIVE rules: while shadow, v1 still writes it.
create or replace function eg2.log_mdm_incident() returns trigger
language plpgsql security definer set search_path = eg2, public as $$
declare k text := case NEW.rule when 'mdm.silent' then 'monitor_silent' when 'mdm.no_phone' then 'no_phone_watched'
                     when 'mdm.stale' then 'app_list_stale' when 'mdm.unreachable' then 'phone_unreachable' end;
begin
  if k is null or not exists (select 1 from eg2.rule where id = NEW.rule and live) then return NEW; end if;
  if NEW.closed_at is not null then
    update public.mdm_incidents set ended_at = NEW.closed_at where kind = k and ended_at is null;
  elsif not exists (select 1 from public.mdm_incidents where kind = k and ended_at is null) then
    insert into public.mdm_incidents (kind, started_at, detail)
    values (k, coalesce(case k
              when 'monitor_silent'   then (select last_heartbeat_at from public.mdm_status where id = 1)
              when 'no_phone_watched' then (select blind_since from public.mdm_status where id = 1)
              when 'app_list_stale'   then (select now() - make_interval(secs => stalest_apps_age_s)
                                              from public.mdm_status where id = 1)
              end, NEW.opened_at),
            left(NEW.detail, 200));
  end if;
  return NEW;
exception when others then
  raise warning 'eg2.log_mdm_incident: %', sqlerrm;
  return NEW;
end $$;
drop trigger if exists eg2_mdm_log on eg2.incident;
create trigger eg2_mdm_log after insert or update of closed_at on eg2.incident
  for each row execute function eg2.log_mdm_incident();

-- A boot report explains an earlier dark alert.
create or replace function eg2.on_boot() returns trigger
language plpgsql security definer set search_path = eg2, public as $$
begin
  if NEW.verdict in ('rebooted', 'restarted_no_reboot') and exists (
       select 1 from eg2.incident where rule in ('mac.dark', 'mac.watcher_dark')
          and (closed_at is null or closed_at > now() - interval '10 minutes')) then
    if NEW.verdict = 'rebooted' then
      perform eg2.event('mac.restarted', 'EyeGuard - the Mac restarted (this explains the earlier dark alert)',
        format('<p><b>The Mac restarted, which explains the earlier dark alert.</b></p><p>It booted at %s. %s</p>'
            || '<p>This is reported by the Mac itself: evidence, not proof.</p>', eg2.et(NEW.boot_at),
          case NEW.prev_shutdown_clean when true then 'The previous shutdown was clean.'
               when false then 'No clean shutdown was recorded: power loss, forced power-off or crash.'
               else 'Whether the previous shutdown was clean is unknown.' end));
    else
      perform eg2.event('mac.restarted', 'EyeGuard - monitoring came back WITHOUT a reboot after going dark',
        format('<p><b>The Mac did NOT restart, yet monitoring stopped and then came back.</b></p><p>Same boot as before '
            || '(%s): the monitoring processes were stopped, crashed or relaunched.</p><p>If nobody stopped them on '
            || 'purpose, check in.</p>', eg2.et(NEW.boot_at)));
    end if;
  end if;
  return NEW;
exception when others then
  raise warning 'eg2.on_boot: % (boot row kept)', sqlerrm;
  perform eg2.broken('on_boot failed for a new boot row: ' || sqlerrm);
  return NEW;
end $$;

drop trigger if exists eg2_flag on public.flags;
create trigger eg2_flag after insert on public.flags for each row
  when (NEW.verdict in ('flagged', 'alert')) execute function eg2.on_flag();
drop trigger if exists eg2_mdm on public.mdm_events;
create trigger eg2_mdm after insert on public.mdm_events for each row execute function eg2.on_mdm();
drop trigger if exists eg2_boot on public.mac_boots;
create trigger eg2_boot after insert on public.mac_boots for each row execute function eg2.on_boot();

revoke execute on all functions in schema eg2 from public, anon, authenticated, service_role;
