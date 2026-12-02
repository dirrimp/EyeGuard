-- EyeGuard (2026-12-02): Jada's "phone went dark" email now waits for the phone to be dark for 5 minutes.
--
-- !! REDUCES COVERAGE (delay only, her phone only). A real outage on her phone is emailed about 2-3 minutes later than
-- before: 5 minutes after her phone was last confirmed on the monitored network (the router flags it after 150 s of silence,
-- the immediate email used to go then). Every dark event is still recorded on the dashboard.
--
-- WHY: her iPhone goes quiet on the tunnel for 100-170 s at a time while idle even with Persistent Keepalive 25 (iOS suspends
-- the tunnel; the router sees the same silence as a phone that is off). Measured 2026-12-02: four of these in 50 minutes,
-- her tunnel up and her phone still doing lookups. The router cannot tell them apart and her phone has no MDM to wake it.
--
-- WHAT:
--   1. eg_on_jada_flag(): a 'jada-phone-dark' row no longer sends the immediate email (the row is still stored).
--   2. eg_check_phone_jada_sustained_dark() (already runs every minute, one email per dark period, re-arms when the phone
--      is back): its threshold goes from 10 minutes to 5. So a phone dark for 5+ minutes is still emailed, once.
--   Everything else is untouched: explicit-site rows for her phone still email at once; Jonah's phone, the MONITOR-offline
--   email, recipients and the sender are not touched.
--
-- KNOWN LIMIT (disclosed): a tunnel switched off for under 5 minutes, then back on, is not emailed (it is on the dashboard).
--
-- HOW: patches the LIVE text of both functions via pg_get_functiondef(), each must contain the old line exactly once, or it
-- raises and changes NOTHING (both are checked before either is changed). Safe to run again.
-- DAD: no placeholders. Run the whole file; the final row must be all true.

do $do$
declare
  d1 text; d2 text;
  a1 constant text := 'if NEW.reason like ''jada-phone-dark%'' then';
  b1 constant text := 'if NEW.reason like ''jada-phone-dark%'' then' || E'\n    return NEW;  -- 2026-12-02: emailed by eg_check_phone_jada_sustained_dark() after 5 minutes of darkness';
  a2 constant text := 'dark_for <= interval ''10 minutes''';
  b2 constant text := 'dark_for <= interval ''5 minutes''';
  n1 int; n2 int;
begin
  d1 := pg_get_functiondef('public.eg_on_jada_flag()'::regprocedure);
  d2 := pg_get_functiondef('public.eg_check_phone_jada_sustained_dark()'::regprocedure);
  if position('emailed by eg_check_phone_jada_sustained_dark' in d1) > 0 and position(b2 in d2) > 0 then
    raise notice 'already patched'; return;
  end if;
  n1 := (length(d1) - length(replace(d1, a1, ''))) / length(a1);
  n2 := (length(d2) - length(replace(d2, a2, ''))) / length(a2);
  if n1 <> 1 or n2 <> 1 then
    raise exception 'expected each old line exactly once, found % and %; nothing was changed. Tell Jonah: the live function differs from the repo.', n1, n2;
  end if;
  execute replace(d1, a1, b1);
  execute replace(d2, a2, b2);
end $do$;

-- verify (read-only). Expect one row: true, true, true, true.
select
  position('emailed by eg_check_phone_jada_sustained_dark' in pg_get_functiondef('public.eg_on_jada_flag()'::regprocedure)) > 0 as immediate_email_deferred,
  position('interval ''5 minutes''' in pg_get_functiondef('public.eg_check_phone_jada_sustained_dark()'::regprocedure)) > 0     as recheck_at_5_min,
  exists (select 1 from cron.job where jobname = 'eyeguard-phone-sustained-dark-jada')                                        as recheck_scheduled,
  position('hit an explicit site' in pg_get_functiondef('public.eg_on_jada_flag()'::regprocedure)) > 0                         as explicit_still_emails;

-- ROLLBACK (Dad): run this with the strings swapped:
-- do $$ begin
--   execute replace(pg_get_functiondef('public.eg_on_jada_flag()'::regprocedure),
--     E'then\n    return NEW;  -- 2026-12-02: emailed by eg_check_phone_jada_sustained_dark() after 5 minutes of darkness', 'then');
--   execute replace(pg_get_functiondef('public.eg_check_phone_jada_sustained_dark()'::regprocedure),
--     'dark_for <= interval ''5 minutes''', 'dark_for <= interval ''10 minutes''');
-- end $$;
