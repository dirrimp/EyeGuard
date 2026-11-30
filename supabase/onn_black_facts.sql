-- EyeGuard Onn (0.3.1): store two diagnostic counts about black frames. Run by Dad, after supabase/onn_media_exempt.sql.
-- Changes NO alert and NO exemption rule: it only adds black_front and black_playing (numbers) to onn_beats. Safe to run
-- before or after the 0.3.1 app is installed; a build that does not send them stores nothing in the two columns.
-- ROLLBACK (by hand): re-run supabase/onn_monitor_phase5a_titlefacts.sql, then supabase/onn_media_exempt.sql.

alter table public.onn_beats
  add column if not exists black_front   int,
  add column if not exists black_playing int;

do $do$
declare
  def text; n int; i int;
  f text[] := array[
    'exempt_ok boolean := false;',
    E'lok   := (p_info->>''listener_ok'')::boolean;',
    'or tsent not between 0 and 1000',
    'title_distinct, black_exempt, titles_sent, listener_ok)',
    'te, tt, ts, td, bx, tsent, lok);'
  ];
  r text[] := array[
    'exempt_ok boolean := false; bfr int; bpl int;',
    E'lok   := (p_info->>''listener_ok'')::boolean;\n    bfr   := (p_info->>''black_front'')::int;\n    bpl   := (p_info->>''black_playing'')::int;',
    'or tsent not between 0 and 1000 or coalesce(bfr, 0) not between 0 and blk or coalesce(bpl, 0) not between 0 and blk',
    'title_distinct, black_exempt, titles_sent, listener_ok, black_front, black_playing)',
    'te, tt, ts, td, bx, tsent, lok, bfr, bpl);'
  ];
begin
  def := pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure);
  if position('black_front' in def) > 0 then
    raise notice 'onn_black_facts: heartbeat already patched, nothing to do';
    return;
  end if;
  for i in 1 .. array_length(f, 1) loop
    n := (length(def) - length(replace(def, f[i], ''))) / length(f[i]);
    if n <> 1 then
      raise exception 'onn_black_facts: expected the text "%" exactly once in the live eg_onn_heartbeat, found % times. Nothing changed. Run onn_media_exempt.sql first; if it already ran, tell Jonah.', f[i], n;
    end if;
  end loop;
  for i in 1 .. array_length(f, 1) loop
    def := replace(def, f[i], r[i]);
  end loop;
  execute def;
end $do$;

-- verify (read-only). Expect every column true.
select
  position('black_front' in pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure)) > 0  as heartbeat_patched,
  position('black_exempt' in pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure)) > 0 as heartbeat_keeps_exemption,
  has_function_privilege('anon', 'public.eg_onn_heartbeat(text, jsonb)', 'execute')                        as heartbeat_callable_by_anon,
  (select count(*) = 2 from information_schema.columns where table_schema = 'public' and table_name = 'onn_beats'
    and column_name in ('black_front', 'black_playing'))                                                   as columns_added;
