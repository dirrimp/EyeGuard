-- EyeGuard (2026-12-03): "Find My cross-check went silent" is emailed at ANY hour. Run by Dad. Phase 3 of docs/FINDMY-ON-G11.md.
--
-- WHY: the cross-check now runs on the always-on G11, not the sleeping Mac (cutover PR #215). The email was held back unless the
-- Mac had been awake for 30+ minutes (gate_findmy_stale_alert_on_mac_awake.sql, 2026-09-14b), because a sleeping Mac could not
-- run the cross-check. That reason is gone, and the gate now HIDES the one failure that matters: a dead G11 copy while the
-- Mac sleeps would never be emailed. The router and phone-dark emails would then keep saying "unconfirmed" with no explanation.
-- WHAT THIS CHANGES: removes the five Mac-awake conditions from the live eg_check_phone() "went silent" test, so it fires when
-- findmy_reported_at is more than 2 hours old (unchanged threshold), once per outage (findmy_stale_alerted, unchanged), and the
-- email now points at the G11 log instead of the Mac logs and no longer says "despite the Mac being awake".
-- COVERAGE: MORE alerting, never less. Same recipients, same flag, same clear-on-recovery. Only change in when it fires: also
-- while the Mac sleeps, which is exactly when the G11 is the only thing running the check.
-- HOW: patches the LIVE function text via pg_get_functiondef(); every fragment must be present exactly once or it stops with an
-- error and changes nothing. Re-running is a no-op.
-- ROLLBACK: re-run supabase/gate_findmy_stale_alert_on_mac_awake.sql, then supabase/findmy_down_wording.sql.

do $do$
declare
  def text; n int; i int;
  gate text := E'\n     and d.status = ''alive''\n     and d.last_heartbeat is not null\n     and now() - d.last_heartbeat <= interval ''5 minutes''\n     and d.watcher_confirmed_awake_at is not null\n     and now() - d.watcher_confirmed_awake_at > interval ''30 minutes'' then';
  olds text[] := array[gate, ', despite the Mac being awake.', 'check findmy_watcher.out.log and findmy_watcher_crash.log on ', 'the Mac for the actual cause.'];
  news text[] := array[' then',  '.', 'check /opt/kev/findmy-data/findmy.log on ', 'the G11 for the actual cause.'];
begin
  def := pg_get_functiondef('public.eg_check_phone()'::regprocedure);
  if position('now() - d.watcher_confirmed_awake_at > interval' in def) = 0
     and position('/opt/kev/findmy-data/findmy.log' in def) > 0 then
    raise notice 'findmy_silent_email_any_hour: already applied, nothing to do';
    return;
  end if;
  for i in 1 .. array_length(olds, 1) loop
    n := (length(def) - length(replace(def, olds[i], ''))) / length(olds[i]);
    if n <> 1 then
      raise exception 'findmy_silent_email_any_hour: expected fragment % exactly once in live eg_check_phone, found % times. Nothing changed. Tell Jonah: the live function differs from the repo.', i, n;
    end if;
  end loop;
  for i in 1 .. array_length(olds, 1) loop
    def := replace(def, olds[i], news[i]);
  end loop;
  execute def;
end $do$;

-- VERIFY (one row, 3 columns; all must be true)
select
  position('now() - d.watcher_confirmed_awake_at > interval' in pg_get_functiondef('public.eg_check_phone()'::regprocedure)) = 0 as mac_gate_gone,
  position('findmy_stale_alerted' in pg_get_functiondef('public.eg_check_phone()'::regprocedure)) > 0         as still_once_per_outage,
  position('/opt/kev/findmy-data/findmy.log' in pg_get_functiondef('public.eg_check_phone()'::regprocedure)) > 0 as points_at_g11;
