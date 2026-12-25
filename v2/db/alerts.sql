-- The state-based ("something stopped" / "something is wrong now") alerts. One rule row plus one SELECT each.
-- Reads the v1 tables, so no device changes are needed to run this beside v1.
-- Thresholds match the repo's newest definitions INCLUDING the in-place text patches (fake_asleep_grace,
-- findmy_silent_email_any_hour, jada_dark_email_after_5min, findmy_down_wording). The live database is the
-- authority: run live_dump.sql and reconcile before any rule goes live (eg2.go_live).

insert into eg2.rule (id, via, subject, body, repeat_every, recover_subject, recover_body) values
 ('mac.dark', 'main', '⚫ EyeGuard — monitoring went dark',
  '<p><b>EyeGuard stopped reporting.</b></p><p>{detail}</p><p>The Mac may be off, offline, or the monitor was stopped. If unexpected, check in.</p>',
  null, null, null),
 ('mac.blind', 'main', '🚨 EyeGuard — lost view of the screen',
  '<p><b>EyeGuard is running but can no longer see the screen.</b></p><p>Screen Recording may have been revoked, the display switched, or capture frozen. Detection is NOT working until this is resolved. Blind for {detail}.</p>',
  interval '3 hours', null, null),
 ('mac.detector', 'main', '🚨 EyeGuard — detection may be broken',
  '<p><b>EyeGuard is running and can see the screen, but its detector self-test is failing.</b></p><p>A quiet feed right now should NOT be read as "all clear" until this is fixed.</p>',
  null, null, null),
 ('mac.watcher_dark', 'main', '⚫ EyeGuard — session watcher went dark',
  '<p><b>The account/session watcher stopped reporting.</b></p><p>Last seen {detail} ago. It may have been disabled, or the Mac may be off. New-account and user-switch detection is NOT running while this is down.</p>',
  null, null, null),
 ('mac.anomaly', 'main', '🚨 EyeGuard — account/session/process anomaly detected',
  '<p><b>{detail}</b></p><p>This may be an attempt to bypass monitoring. Check in.</p>',
  null, null, null),
 ('mac.fake_sleep', 'main', '🚨 EyeGuard — possible fake "asleep" signal',
  '<p><b>The main app reports being asleep, but the session watcher, which cannot run while the Mac sleeps, registered a real wake at {detail} and has not signaled sleep since.</b></p><p>Check in.</p>',
  null, null, null),
 ('mac.ssh_silent', 'mdm', 'SSH access is no longer being reported by the mac',
  '<p>Its monitor is running, but it has not reported who can log in for over two hours.</p>', null, null, null),
 ('mac.build_silent', 'mdm', 'The Mac is no longer reporting which EyeGuard program runs',
  '<p>Its watcher is running, but it has not reported the monitor program for over two hours.</p>', null, null, null),
 ('router.ssh_silent', 'mdm', 'SSH access is no longer being reported by the router',
  '<p>Its monitor is running, but it has not reported who can log in for over two hours.</p>', null, null, null),
 ('phone.monitor_offline', 'main', '⚫ EyeGuard — phone MONITOR offline',
  '<p><b>The phone monitor (router) stopped reporting.</b></p><p>Last check-in {detail} ago. The phone is unmonitored until it is back.</p>',
  null, null, null),
 ('phone.watcher_offline', 'main', '⚫ EyeGuard — router watcher offline',
  '<p><b>The router integrity watcher stopped reporting.</b></p><p>Last seen {detail} ago. Script-tamper and process-liveness detection is NOT active while this is down.</p>',
  null, null, null),
 ('phone.tamper', 'main', '🚨 EyeGuard — router monitor tampering detected',
  '<p><b>{detail}</b></p><p>This may be an attempt to disable phone monitoring at the network level. Check in.</p>',
  null, null, null),
 ('phone.findmy_silent', 'main', '⚫ EyeGuard — Find My cross-check went silent',
  '<p><b>The Find My cross-check has not completed a check-and-report cycle in {detail}.</b></p><p>Check /opt/kev/findmy-data/findmy.log on the G11. Monitoring itself is NOT affected; phone-dark alerts fall back to their noisier default until this is fixed.</p>',
  null, null, null),
 ('phone.dark', 'main', '📵 EyeGuard — phone on but unmonitored',
  '<p><b>The iPhone has been off the monitored network.</b></p><p>{detail}</p><p>One email per dark period; it re-arms when the phone is back.</p>',
  null, null, null),
 ('jada.monitor_offline', 'jada', '⚫ EyeGuard — Jada''s phone MONITOR offline',
  '<p><b>The monitor for Jada''s phone (router) stopped reporting.</b></p><p>Last check-in {detail} ago. Her phone is unmonitored until it is back.</p>',
  null, null, null),
 ('jada.dark', 'jada', 'EyeGuard - Jada''s phone on but unmonitored',
  '<p><b>Jada''s iPhone has been off the monitored network.</b></p><p>{detail}</p><p>There is no Find My cross-check in this alert, so it is unconfirmed: the phone may be off, or on and unmonitored. One email per dark period.</p>',
  null, null, null),
 ('mdm.silent', 'mdm', '🛑 EyeGuard — iPhone app monitoring STOPPED reporting',
  '<p><b>The G11 app-install monitor has not checked in for {detail}.</b></p><p>Installs on the iPhone are <b>not being watched</b> until it is back.</p>',
  null, '✅ EyeGuard — iPhone app monitoring is back online',
  '<p><b>The G11 app-install monitor is reporting again.</b> This is not proof nothing happened: an app installed and removed inside the gap is invisible.</p>'),
 ('mdm.no_phone', 'mdm', '⚠️ EyeGuard — no iPhone is being watched by MDM',
  '<p><b>The monitor is running, but no phone is under watch.</b></p><p>{detail}</p><p>The MDM profile may not be installed yet, or it was removed.</p>',
  null, '✅ EyeGuard — an iPhone is being watched again', '<p>MDM has enrolled phones reporting app lists again.</p>'),
 ('mdm.stale', 'mdm', '📵 EyeGuard — iPhone app list is stale',
  '<p><b>No fresh app list from the iPhone for about {detail}.</b></p><p>It may be off, out of signal, or its management profile may have been removed. Installs in this period are not yet seen.</p>',
  null, '✅ EyeGuard — iPhone app list is fresh again', '<p>The iPhone is answering again and its app list is current.</p>')
on conflict (id) do update set via = excluded.via, subject = excluded.subject, body = excluded.body,
  repeat_every = excluded.repeat_every, recover_subject = excluded.recover_subject, recover_body = excluded.recover_body;

create or replace view eg2.state as
with mac as (
  select d.*,
         d.status = 'alive' and d.last_heartbeat >= now() - interval '3 minutes' as fresh,
         -- genuinely asleep (watcher silence expected): its own sleep signal, or the app's clean shutdown,
         -- newer than the last real wake and under 24 h old
         coalesce(d.watcher_sleep_signaled_at >= now() - interval '24 hours'
                  and (d.watcher_confirmed_awake_at is null or d.watcher_sleep_signaled_at > d.watcher_confirmed_awake_at), false)
         or coalesce(d.status = 'clean_shutdown' and d.last_heartbeat >= now() - interval '24 hours'
                  and (d.watcher_confirmed_awake_at is null or d.last_heartbeat > d.watcher_confirmed_awake_at), false) as asleep,
         coalesce(d.watcher_new_account, false) or coalesce(d.watcher_wrong_user, false)
         or coalesce(d.watcher_untrusted_library, false) or coalesce(d.watcher_debugger_attached, false)
         or coalesce(d.watcher_agent_unhardened, false) as anomaly
    from public.device_status d where d.id = 1
),
phone as (select * from public.phone_status where id = 1),
jada  as (select * from public.phone_status_jada where id = 1),
mdm   as (select s.*, s.last_heartbeat_at >= now() - interval '15 minutes' as fresh from public.mdm_status s where s.id = 1)

select 'mac.dark' as rule,
       case when status = 'alive' and last_heartbeat < now() - interval '3 minutes' then true
            when fresh then false end as firing,
       'Last seen ' || date_trunc('second', now() - last_heartbeat) || ' ago.'
       || case when watcher_last_heartbeat < now() - interval '3 minutes' and not asleep
               then ' The session watcher stopped too (last seen ' || date_trunc('second', now() - watcher_last_heartbeat)
                    || ' ago), which usually means the whole Mac lost its network. New-account checking is also down.'
               else '' end as detail
  from mac
union all
select 'mac.blind',
       case when not fresh then null
            when screen_ok is false and screen_dark_since <= now() - interval '2 minutes' then true
            when screen_ok is not false then false end,
       date_trunc('minute', now() - screen_dark_since)::text
  from mac
union all
select 'mac.detector', case when fresh then detector_ok is false end, null from mac
union all
select 'mac.watcher_dark',
       case when watcher_last_heartbeat >= now() - interval '3 minutes' then false
            -- while the main app is also going quiet, mac.dark reports both in one email
            when watcher_last_heartbeat is not null and not asleep
                 and not coalesce(status = 'alive' and last_heartbeat < now() - interval '2 minutes', false) then true end,
       date_trunc('second', now() - watcher_last_heartbeat)::text
  from mac
union all
select 'mac.anomaly',
       case when not anomaly then false
            when watcher_last_heartbeat >= now() - interval '3 minutes' then true end,
       case when watcher_agent_unhardened then 'The monitor agent is running WITHOUT the hardened runtime: it was replaced with a build that can be patched in memory.'
            when watcher_debugger_attached then 'A debugger appears to be attached to the monitor agent.'
            when watcher_untrusted_library then 'The monitor agent has an unexpected library loaded, a classic sign of code injection.'
            when watcher_new_account and watcher_wrong_user then 'A new macOS user account was created AND the active session is not the monitored account.'
            when watcher_new_account then 'A new macOS user account was created.'
            else 'The active console session is not the monitored account.' end
  from mac
union all
select 'mac.fake_sleep',
       case when status = 'alive' then false
            when status = 'clean_shutdown'
                 and watcher_confirmed_awake_at > last_heartbeat
                 and watcher_confirmed_awake_at < now() - interval '3 minutes'
                 and not coalesce(watcher_sleep_signaled_at > watcher_confirmed_awake_at, false) then true end,
       watcher_confirmed_awake_at::text
  from mac

-- "a report stopped while its monitor is alive"
union all
select case s.source when 'mac' then 'mac.ssh_silent' else 'router.ssh_silent' end,
       case when s.reported_at >= now() - interval '2 hours' then false
            when (s.source = 'mac' and exists (select 1 from mac where watcher_last_heartbeat > now() - interval '10 minutes'))
              or (s.source = 'router' and exists (select 1 from phone where watcher_last_heartbeat > now() - interval '10 minutes')) then true end,
       null
  from public.ssh_state s join public.ssh_baseline b using (source)
 where s.source in ('mac', 'router')
union all
select 'mac.build_silent',
       case when s.reported_at >= now() - interval '2 hours' then false
            when exists (select 1 from mac where watcher_last_heartbeat > now() - interval '10 minutes') then true end,
       null
  from public.agent_build_state s join public.agent_build_baseline b using (id)

-- router
union all
select 'phone.monitor_offline', monitor_beat < now() - interval '5 minutes', date_trunc('second', now() - monitor_beat)::text from phone
union all
select 'phone.watcher_offline', watcher_last_heartbeat < now() - interval '10 minutes',
       date_trunc('second', now() - watcher_last_heartbeat)::text from phone
union all
select 'phone.tamper',
       case when not (coalesce(watcher_script_tampered, false) or coalesce(watcher_process_down, false)) then false
            when watcher_last_heartbeat >= now() - interval '10 minutes' then true end,
       case when watcher_script_tampered and watcher_process_down then 'The phone monitor script on the router does not match the published version, AND the process is not running.'
            when watcher_script_tampered then 'The phone monitor script on the router does not match the published version.'
            else 'The phone monitor process is not running on the router.' end
  from phone
union all
select 'phone.findmy_silent', findmy_reported_at < now() - interval '2 hours',
       case when now() - findmy_reported_at >= interval '1 hour'
            then round(extract(epoch from now() - findmy_reported_at) / 3600)::int || ' hours'
            else greatest(round(extract(epoch from now() - findmy_reported_at) / 60)::int, 1) || ' minutes' end
  from phone
union all
select 'phone.dark',
       case when phone_active then false
            when phone_active is null or monitor_beat < now() - interval '5 minutes' then null
            when last_seen < now() - interval '10 minutes'
                 -- a healthy Find My that has not seen it since it went quiet: most likely off, stay quiet
                 and not (coalesce(findmy_reported_at >= now() - interval '20 minutes', false)
                          and not coalesce(findmy_last_seen > last_seen, false)) then true end,
       'Last confirmed on the monitored network: ' || to_char(last_seen at time zone 'America/New_York', 'Mon DD, HH12:MI AM') || '. '
       || case when findmy_last_seen > last_seen
               then 'Find My saw it at ' || to_char(findmy_last_seen at time zone 'America/New_York', 'Mon DD, HH12:MI AM')
                    || ', after that, so it is on and online but its traffic is not going through the monitored tunnel.'
               else 'The Find My cross-check has not reported since '
                    || coalesce(to_char(findmy_reported_at at time zone 'America/New_York', 'Mon DD, HH12:MI AM'), 'ever')
                    || ', so this cannot be confirmed either way. Treat it as unconfirmed.' end
  from phone
union all
select 'jada.monitor_offline', monitor_beat < now() - interval '5 minutes', date_trunc('second', now() - monitor_beat)::text from jada
union all
select 'jada.dark',
       case when phone_active then false
            when phone_active is null or monitor_beat < now() - interval '5 minutes' then null
            when last_seen < now() - interval '5 minutes' then true end,
       'Last confirmed on the monitored network: ' || to_char(last_seen at time zone 'America/New_York', 'Mon DD, HH12:MI AM') || '.'
  from jada

-- MDM (everything but mdm.silent is unknowable while the monitor itself is silent)
union all
select 'mdm.silent', not fresh, date_trunc('second', now() - last_heartbeat_at)::text from mdm
union all
select 'mdm.no_phone',
       case when not fresh then null
            when blind_since is null then false
            when blind_since < now() - interval '2 hours' then true end,
       'Enrolled phones: ' || coalesce(enrolled_count::text, '?') || '. Never returned an app list: ' || coalesce(unlisted_count::text, '?') || '.'
  from mdm
union all
select 'mdm.stale',
       case when not fresh then null
            when coalesce(stalest_apps_age_s, 0) <= 10800 then false
            when enrolled_count > 0 and not coalesce(unreachable_alerted, false)
                 and not exists (select 1 from eg2.incident where rule = 'mdm.unreachable' and closed_at is null) then true end,
       round(stalest_apps_age_s / 3600.0, 1) || ' hours'
  from mdm;

revoke all on eg2.rule, eg2.state from public, anon, authenticated, service_role;
