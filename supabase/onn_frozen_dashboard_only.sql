-- EyeGuard (2026-12-03): the Onn "same picture every time" alert stays on the DASHBOARD but no longer sends email. Run by Dad.
--
-- REDUCES COVERAGE (alerting only): needs approval from BOTH Jonah and Dad.
--
-- WHY: the TV is often on but idle (home screen, Jellyfin left on one screen), so the picture is identical for hours. That is
-- normal, and the email (and its all-clear email) became noise. Jonah asked for the email to go and the dashboard row to stay.
-- WHAT THIS CHANGES: when the Onn has shown identical frames for ~1 hour (frozen_beats >= 12) the server still sets
-- frozen_alerted, still opens the 'onn_frozen' incident (the dashboard row) and still closes it when frames change. It no longer
-- emails "the Onn monitor sees the same picture every time", nor the "sees a changing screen again" all-clear that only exists to
-- clear that email. Every other Onn alert (silent, service off, blind, black, detector, drift, outdated, gap) is untouched.
-- WHAT YOU LOSE: an email if the screenshot capture is stuck on one old frame while something else plays. The row is on the dashboard.
-- HOW: adds a do-nothing eg_onn_no_email(subject, html) and, in the LIVE eg_check_onn_status() and eg_onn_heartbeat(), points those
-- two calls at it. Each exact fragment must be present exactly once or this stops with an error and changes nothing. Re-running is a no-op.
-- ROLLBACK: re-run supabase/onn_monitor_phase3.sql (eg_check_onn_status) and supabase/onn_monitor_phase5a_titlefacts.sql, then re-apply
-- supabase/onn_black_facts.sql and supabase/onn_media_exempt.sql if they were applied (they patch the same heartbeat), or run this file's
-- two replacements backwards with eg_onn_mail in place of eg_onn_no_email.

create or replace function public.eg_onn_no_email(subject text, html text) returns void
language sql security definer set search_path = public as $$ select null::void $$;
revoke execute on function public.eg_onn_no_email(text, text) from public, anon, authenticated, service_role;

do $do$
declare
  d1 text; d2 text; n int;
  f1 text := E'public.eg_onn_mail(E''\u26a0\ufe0f EyeGuard \u2014 the Onn monitor sees the same picture every time'',';
  r1 text := replace(f1, 'eg_onn_mail', 'eg_onn_no_email');
  f2 text := E'public.eg_onn_mail(E''\u2705 EyeGuard \u2014 the Onn monitor sees a changing screen again'',';
  r2 text := replace(f2, 'eg_onn_mail', 'eg_onn_no_email');
begin
  d1 := pg_get_functiondef('public.eg_check_onn_status()'::regprocedure);
  d2 := pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure);
  if position(r1 in d1) > 0 and position(r2 in d2) > 0 then
    raise notice 'onn_frozen_dashboard_only: already applied, nothing to do';
    return;
  end if;
  n := (length(d1) - length(replace(d1, f1, ''))) / length(f1);
  if n <> 1 then
    raise exception 'onn_frozen_dashboard_only: expected the same-picture email exactly once in live eg_check_onn_status, found % times. Nothing changed. Tell Jonah: the live function differs from the repo.', n;
  end if;
  n := (length(d2) - length(replace(d2, f2, ''))) / length(f2);
  if n <> 1 then
    raise exception 'onn_frozen_dashboard_only: expected the changing-screen all-clear exactly once in live eg_onn_heartbeat, found % times. Nothing changed. Tell Jonah: the live function differs from the repo.', n;
  end if;
  execute replace(d1, f1, r1);
  execute replace(d2, f2, r2);
end $do$;

-- VERIFY (one row, 4 columns; all must be true)
select
  position('eg_onn_no_email' in pg_get_functiondef('public.eg_check_onn_status()'::regprocedure)) > 0                  as same_picture_email_off,
  position('eg_onn_no_email' in pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure)) > 0           as all_clear_email_off,
  position($q$perform public.eg_onn_open('onn_frozen'$q$ in pg_get_functiondef('public.eg_check_onn_status()'::regprocedure)) > 0 as dashboard_row_kept,
  (length(pg_get_functiondef('public.eg_check_onn_status()'::regprocedure))
    - length(replace(pg_get_functiondef('public.eg_check_onn_status()'::regprocedure), 'perform public.eg_onn_mail(', ''))) / length('perform public.eg_onn_mail(') >= 8 as other_alerts_still_email;
