#!/usr/bin/env python3
"""supabase/onn_black_facts.sql: two diagnostic counts, no alert or exemption change. Synthetic data, throwaway Postgres in docker.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_onn_black_facts.py"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SQL = (ROOT / "supabase/onn_black_facts.sql").read_text()
# Reuse the exemption test's throwaway database and all of its checks, with this file applied on top.
base = (ROOT / "tests/test_onn_media_exempt.py").read_text()
extra = r'''
        print("C. onn_black_facts on top of the exemption")
        reset(); psql("create or replace function public.eg_onn_heartbeat(p_token text, p_info jsonb default '{}'::jsonb) returns jsonb language sql as $$ select '{}'::jsonb $$;")
        out, err = psql(pF, err_ok=True)
        check("a heartbeat without the exemption patch: refuses and changes nothing", "exactly once" in err and "black_front" not in val("select pg_get_functiondef('public.eg_onn_heartbeat(text, jsonb)'::regprocedure)"), err[-300:])
'''
src = base
def swap(old, new):
    global src
    assert src.count(old) == 1, old
    src = src.replace(old, new)
swap('        psql(pX); psql(pX)\n', '        psql(pX); psql(pX)\n        pF = (ROOT / "supabase/onn_black_facts.sql").read_text()\n')
swap('        tok = "ab" * 32\n', """        psql(pF); psql(pF)
        v2 = psql(pF)[0].splitlines()[-1]
        check("onn_black_facts verify select is all true (run three times)", set(v2.split("|")) == {"t"}, v2)
        tok = "ab" * 32
""")
swap('        print("B1. nothing changes', """        print("C0. the two counts")
        reset(); allow(); out, err = beat(attempted=20, succeeded=20, analysed=20, black=19, black_front=0, black_playing=19)
        check("stored as sent", '"ok": true' in out and row("black_front || ',' || black_playing") == "0,19", err)
        check("they excuse nothing: the beat still counts as black", st("black_beats") == "1", st("black_beats"))
        reset(); allow(); beat(attempted=20, succeeded=20, analysed=20, black=19)
        check("a build without them stores nothing", row("black_front is null and black_playing is null") == "t")
        out, err = beat(attempted=20, succeeded=20, analysed=20, black=3, black_front=4, black_playing=0)
        check("above the black count is rejected", "bad info" in err, err)
        out, err = beat(attempted=20, succeeded=20, analysed=20, black=3, black_front=0, black_playing=-1)
        check("negative is rejected", "bad info" in err, err)
        print("B1. nothing changes""")
swap('    finally:\n        subprocess.run(dock + ["rm"', extra.lstrip("\n") + '    finally:\n        subprocess.run(dock + ["rm"')
check_static = [("ASCII", all(ord(c) < 128 for c in SQL)), ("no mail, grant or cron change", not re.search(r"resend|grant |revoke |cron\.|eg_onn_mail", re.sub(r"--[^\n]*", "", SQL))),
                ("does not touch the alert or exemption lines", not re.search(r"blackrun|black_ok|exempt_ok :=", SQL))]
for n, ok in check_static:
    print(f"  [{'ok  ' if ok else 'FAIL'}] {n}")
if not all(ok for _, ok in check_static): raise SystemExit(1)
exec(compile(src, str(ROOT / "tests/test_onn_media_exempt.py"), "exec"), {"__file__": str(ROOT / "tests/test_onn_media_exempt.py"), "__name__": "__main__"})
