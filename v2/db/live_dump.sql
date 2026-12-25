-- READ-ONLY. Run in the Supabase SQL Editor and hand back the single text cell.
-- It is the source of every eg_ function and the cron schedule as they are LIVE: code only, no rows, no flags,
-- no images, no vault secrets. Email addresses are masked. The repo cannot answer this by itself, because
-- several fixes rewrite live function text in place.
select regexp_replace(string_agg(def, E'\n\n' order by name),
                      '[[:alnum:]._%+-]+@[[:alnum:].-]+\.[[:alpha:]]{2,}', 'masked@example.com', 'g') as live_source
  from (
    select p.oid::regprocedure::text as name, pg_get_functiondef(p.oid) || ';' as def
      from pg_proc p join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public' and p.proname like 'eg\_%'
    union all
    select 'zz cron ' || jobname, '-- cron ' || jobname || ' [' || schedule || '] ' || command from cron.job
  ) x;
