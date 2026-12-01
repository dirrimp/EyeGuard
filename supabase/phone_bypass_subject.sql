-- EyeGuard (2026-12-01): a DNS-over-HTTPS or Tor signal from a phone was emailed under the subject
-- "phone hit an explicit site", which is not what happened (seen 2026-11-28, Jada's phone, DoH to 1.1.1.1).
-- Those two now say "phone tried to get around monitoring". Explicit-domain hits keep their subject.
--
-- WORDING ONLY (subject). Same rows, same recipients, same moment, same body; the senders are not touched.
--
-- HOW: patches the LIVE text of eg_on_red() and eg_on_jada_flag() via pg_get_functiondef(), so anything already
-- changed in the database is kept. Each must contain the old subject exactly once, or it raises and changes NOTHING
-- (both are patched in one block). Safe to run again: an already patched function is skipped.
--
-- DAD: no placeholders. Run the whole file in the SQL Editor; the final row must be all true.

do $do$
declare
  fn text; d text; n int;
  old_s constant text := 'phone hit an explicit site'',';
  new_s constant text := 'phone '' || case when position(''phone-signal: DNS-over-HTTPS bypass'' in NEW.reason) > 0'
    || ' or position(''phone-signal: Tor connection'' in NEW.reason) > 0'
    || ' then ''tried to get around monitoring'' else ''hit an explicit site'' end,';
begin
  foreach fn in array array['public.eg_on_red()', 'public.eg_on_jada_flag()'] loop
    d := pg_get_functiondef(fn::regprocedure);
    if position('tried to get around monitoring' in d) > 0 then
      raise notice '%: already patched', fn; continue;
    end if;
    n := (length(d) - length(replace(d, old_s, ''))) / length(old_s);
    if n <> 1 then
      raise exception '%: expected the old subject exactly once, found %; nothing was changed. Tell Jonah: the live function differs from the repo.', fn, n;
    end if;
    execute replace(d, old_s, new_s);
  end loop;
end $do$;

-- verify (read-only). Expect one row: true, true, true, true.
select
  position('tried to get around monitoring' in pg_get_functiondef('public.eg_on_red()'::regprocedure)) > 0       as main_patched,
  position('tried to get around monitoring' in pg_get_functiondef('public.eg_on_jada_flag()'::regprocedure)) > 0 as jada_patched,
  (select prosecdef from pg_proc where oid = 'public.eg_on_red()'::regprocedure)                                 as main_still_definer,
  (select prosecdef from pg_proc where oid = 'public.eg_on_jada_flag()'::regprocedure)                           as jada_still_definer;

-- ROLLBACK (Dad): run this with the two strings swapped:
-- do $$ declare fn text; begin foreach fn in array array['public.eg_on_red()','public.eg_on_jada_flag()'] loop
--   execute replace(pg_get_functiondef(fn::regprocedure),
--     'phone '' || case when position(''phone-signal: DNS-over-HTTPS bypass'' in NEW.reason) > 0 or position(''phone-signal: Tor connection'' in NEW.reason) > 0 then ''tried to get around monitoring'' else ''hit an explicit site'' end,',
--     'phone hit an explicit site'',');
-- end loop; end $$;
