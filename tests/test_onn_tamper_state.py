#!/usr/bin/env python3
"""supabase/onn_tamper_state.sql in a throwaway Postgres: each change alerts, a normal day is silent. Synthetic data only.
Run: EG_DOCKER="ssh g11 docker" EG_REQUIRE_SQL=1 python3 tests/test_onn_tamper_state.py"""
import json, os, shlex, subprocess, sys, time, uuid
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
SQL = (ROOT / "supabase/onn_tamper_state.sql").read_text()
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
check("ASCII", all(ord(c) < 128 for c in SQL))
check("does not redefine the heartbeat or the status check", "function public.eg_onn_heartbeat" not in SQL and "eg_check_onn_status" not in SQL)
D = shlex.split(os.environ.get("EG_DOCKER", "docker"))
try: have = subprocess.run(D + ["image", "inspect", "postgres:16-alpine"], capture_output=True).returncode == 0
except OSError: have = False
if not have:
    if os.environ.get("EG_REQUIRE_SQL") == "1": check("SQL tests could run", False, "no docker/postgres")
    else: print("  [skip] no docker/postgres:16-alpine")
else:
    name = "egtamper-" + uuid.uuid4().hex[:8]
    subprocess.run(D + ["run", "-d", "--rm", "--name", name, "-e", "POSTGRES_HOST_AUTH_METHOD=trust", "postgres:16-alpine"], check=True, capture_output=True)
    try:
        for _ in range(60):
            if subprocess.run(D + ["exec", name, "pg_isready", "-U", "postgres"], capture_output=True).returncode == 0: break
            time.sleep(1)
        time.sleep(2)
        def psql(sql, err_ok=False):
            r = subprocess.run(D + ["exec", "-i", name, "psql", "-U", "postgres", "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1"],
                               input=sql, capture_output=True, text=True)
            if r.returncode and not err_ok: raise RuntimeError(r.stderr[-900:])
            return r.stdout.strip(), r.stderr
        tok = "ab" * 32
        psql("""
create role anon; create role authenticated; create role service_role;
create schema extensions; create extension pgcrypto schema extensions;
create schema cron; create table cron.job(jobname text);
create function cron.schedule(a text, b text, c text) returns void language sql as $$ insert into cron.job values (a) $$;
create function cron.unschedule(a text) returns void language sql as $$ delete from cron.job where jobname = a $$;
create table public.onn_auth(token_sha256 text primary key);
insert into public.onn_auth values (encode(extensions.digest('%s','sha256'),'hex'));
create table public.onn_status(id int primary key, last_beat_at timestamptz, app_version text); insert into public.onn_status values (1, null, '0.4.0');
create table public.onn_approved(id serial primary key, app_version text not null, cert_sha256 text, model_sha256 text, approved_at timestamptz default now(), note text);
create table public.onn_beats(received_at timestamptz default now(), app_version text);
create table public.onn_incidents(id serial, kind text not null, started_at timestamptz, ended_at timestamptz, detail text);
create table public.sent(id serial, subject text, html text);
create function public.eg_onn_mail(s text, h text) returns void language sql as $$ insert into public.sent(subject,html) values (s,h) $$;
create function public.eg_onn_open(k text, st timestamptz, d text) returns void language sql as $$
  insert into public.onn_incidents(kind,started_at,detail) select k,st,d where not exists(select 1 from public.onn_incidents where kind=k and ended_at is null) $$;
create function public.eg_onn_close(k text) returns void language sql as $$ update public.onn_incidents set ended_at=now() where kind=k and ended_at is null $$;
""" % tok)
        out, _ = psql(SQL)
        check("applies, verify all true", set(out.splitlines()[-1].split("|")) == {"t"}, out)
        out, _ = psql(SQL)
        check("re-run is clean", set(out.splitlines()[-1].split("|")) == {"t"}, out)
        good = dict(boot_count=7, vbstate="orange", flash_locked="0", sf_offset="4000000", magisk="30.7", su="present", apk_sha256="a" * 64,
                    config_sha256="c" * 64, adb_enabled=False, dev_options=False, private_dns="None", vpn=False, a11y="com.eyeguard.onn/x",
                    listener_ok=True, usage_ok=True, packages=["a.b", "com.eyeguard.onn"])
        state = {"seq": 0, "nonce": "", "up": 1000}
        def age(mins=5):
            psql(f"update public.onn_tamper set received_at = received_at - interval '{mins} minutes', mailed_at = mailed_at - interval '{mins} minutes',"
                 f" replay_mail_at = replay_mail_at - interval '{mins} minutes', adb_since = adb_since - interval '{mins} minutes', dev_since = dev_since - interval '{mins} minutes';")
        def report(token=tok, nonce=None, step=True, up=None, **change):
            if step: age(); state["seq"] += 1; state["up"] += 300
            info = {**good, **change, "seq": state["seq"], "uptime_s": state["up"] if up is None else up, "nonce": state["nonce"] if nonce is None else nonce}
            out, err = psql("set role anon; select public.eg_onn_state('%s', $j$%s$j$::jsonb);" % (token, json.dumps(info)), err_ok=True)
            if out: state["nonce"] = json.loads(out)["nonce"]
            return out, err
        mails = lambda: [l for l in psql("select subject || ' ' || html from public.sent order by id;")[0].splitlines()]
        clear = lambda: psql("truncate public.sent;")
        out, err = report(token="cd" * 32)
        check("a wrong token is refused", "unauthorized" in err, err)
        for _ in range(3): report(vbstate="green")
        check("nothing alerts before a baseline", mails() == [], str(mails()))
        report()
        # --- approved-build pin (onn_approved.apk_sha256); runs BEFORE any baseline exists, which also shows it does not depend on one ---
        out, err = psql("insert into public.onn_approved(app_version, cert_sha256, apk_sha256) values ('0.4.0', '%s', 'zz');" % ("1" * 64), err_ok=True)
        check("a malformed apk hash is refused by the table", "violates check constraint" in err, err)
        psql("insert into public.onn_approved(app_version, cert_sha256, apk_sha256) values ('0.4.0', '%s', '%s'), ('0.3.2', '%s', null);" % ("1" * 64, "a" * 64, "1" * 64))
        clear(); age(15); state["up"] += 900; report(); report()
        check("the approved hash reported: silent", mails() == [], str(mails()))
        age(15); state["up"] += 900; report(apk_sha256="e" * 64); report(apk_sha256="e" * 64)
        m = mails()
        check("a different hash alerts once, naming the version and the reported hash", len(m) == 1 and "not the approved build for 0.4.0" in m[0] and "e" * 64 in m[0], str(m))
        report()
        check("and clears when the approved hash is back", len(mails()) == 2 and "again" in mails()[1], str(mails()))
        clear(); psql("update public.onn_status set app_version = '0.3.2';")
        age(15); state["up"] += 900; report(apk_sha256="e" * 64)
        check("a version whose approved row has no hash is not checked (as before)", mails() == [], str(mails()))
        psql("update public.onn_status set app_version = '0.4.0';")
        psql("insert into public.onn_approved(app_version, cert_sha256, apk_sha256) values ('0.4.0', '%s', '%s');" % ("2" * 64, "e" * 64))
        age(15); state["up"] += 900; report(apk_sha256="e" * 64)
        check("several approved hashes for a version: any of them passes", mails() == [], str(mails()))
        psql("delete from public.onn_approved; update public.onn_tamper set alerted_sig = null;")
        age(15); state["up"] += 900; report(); clear()
        out, err = psql("set role anon; select * from public.eg_onn_set_baseline();", err_ok=True)
        check("the box cannot set its own baseline", "permission denied" in err, err)
        check("Dad can", "packages|2 apps" in psql("select * from public.eg_onn_set_baseline();")[0])
        for _ in range(6): report()
        check("a normal day is silent", mails() == [], str(mails()))
        for key, val in [("vbstate", "green"), ("flash_locked", "1"), ("sf_offset", ""), ("magisk", "absent"), ("su", "absent"), ("apk_sha256", "b" * 64),
                         ("config_sha256", "d" * 64), ("private_dns", "hostname"), ("vpn", True), ("a11y", "null"), ("listener_ok", False), ("su", "unreadable")]:
            clear(); age(15); state["up"] += 900; report(**{key: val}); report(**{key: val}); m1 = mails(); report()
            check(f"{key} -> {val if len(str(val)) < 20 else 'other'}: one alert naming it, then one all-clear",
                  len(m1) == 1 and key in m1[0] and len(mails()) == 2 and "again" in mails()[1], str(mails()))
        clear(); age(15); state["up"] += 900; report(packages=["com.eyeguard.onn", "evil<b>.app"])
        m = mails()
        check("an app added and one removed are named, and escaped", len(m) == 1 and "evil&lt;b&gt;.app" in m[0] and "removed or disabled: a.b" in m[0], str(m))
        report(); clear()
        gone = dict(good); gone.pop("su"); age(15); state["up"] += 900
        good_saved = dict(good); good.pop("su"); report(); good.update(good_saved)
        check("a missing field is an alert", "su: expected present, now not reported" in "".join(mails()), str(mails()))
        report(); clear(); age(15); state["up"] += 900
        for _ in range(11): report(adb_enabled=True)
        check("debugging on under an hour is silent", mails() == [], str(mails()))
        report(adb_enabled=True); report(adb_enabled=True)
        check("debugging on over an hour alerts once", len(mails()) == 1 and "debugging" in mails()[0], str(mails()))
        report(); clear(); age(15); state["up"] += 900
        report(usage_ok=False); check("one failed usage check is silent", mails() == [])
        report(usage_ok=False); check("two alert", len(mails()) == 1, str(mails()))
        report(); clear()
        old = state["nonce"]
        for _ in range(3): report()
        check("two or three lost replies are tolerated", (report(nonce=old), mails())[1] == [], str(mails()))
        report(nonce="f" * 32)
        check("an unknown reply code alerts", len(mails()) == 1 and "inconsistent" in mails()[0], str(mails()))
        clear(); age(90); state["up"] += 5400; report(up=5)
        check("uptime that does not match the clock alerts", "uptime" in "".join(mails()), str(mails()))
        clear(); age(90); state.update(seq=0, nonce="", up=10); report(boot_count=8)
        check("a reboot is silent", mails() == [], str(mails()))
        state.update(seq=0, nonce=""); report(boot_count=8)
        check("an app restart is silent", mails() == [], str(mails()))
        # --- tuning window (REDUCES COVERAGE, narrowly): only the two 60-minute debugging alerts, only while Dad's window is open ---
        for role in ("anon", "authenticated", "service_role"):
            out, err = psql("set role %s; select * from public.eg_onn_open_tuning_window(60, 'x');" % role, err_ok=True)
            check(f"{role} cannot open a tuning window", "permission denied" in err, err)
        out, err = psql("set role anon; select * from public.onn_tuning_windows;", err_ok=True)
        check("the box cannot read the window table", "permission denied" in err, err)
        for bad in (5, 481, 0):
            out, err = psql("select * from public.eg_onn_open_tuning_window(%d, 'x');" % bad, err_ok=True)
            check(f"a window of {bad} minutes is refused", "between 15 and 480" in err, err)
        check("refused windows left no window", psql("select count(*) from public.onn_tuning_windows;")[0] == "0")
        report(); clear(); age(15); state["up"] += 900
        out, _ = psql("select * from public.eg_onn_open_tuning_window(60, 'tuning <b>');")
        check("Dad can open a window; it mails once and escapes the note", len(mails()) == 1 and "tuning window" in mails()[0] and "tuning &lt;b&gt;" in mails()[0], str(mails()))
        clear()
        for _ in range(14): report(adb_enabled=True, dev_options=True)
        check("inside the window, debugging and developer options on for over an hour are held back", mails() == [], str(mails()))
        check("and the window records that it held something back", psql("select held_back_at is not null from public.onn_tuning_windows where closed_at is null;")[0] == "t")
        report(adb_enabled=True, dev_options=True, apk_sha256="b" * 64); m = mails()
        check("inside the window, a real change still alerts and does not name the held-back settings",
              len(m) == 1 and "apk_sha256" in m[0] and "developer options" not in m[0] and "debugging" not in m[0], str(m))
        report(adb_enabled=True, dev_options=True)
        check("and clears when the change is undone", len(mails()) == 2 and "again" in mails()[1], str(mails()))
        clear(); report(adb_enabled=True, dev_options=True, usage_ok=False); report(adb_enabled=True, dev_options=True, usage_ok=False)
        check("inside the window, losing usage access still alerts", len(mails()) == 1 and "usage access" in mails()[0], str(mails()))
        report(adb_enabled=True, dev_options=True); clear()
        psql("update public.onn_tuning_windows set opened_at = now() - interval '2 hours', until_at = now() - interval '1 minute' where closed_at is null;")
        report(adb_enabled=True, dev_options=True)
        check("once the window has expired, both alerts fire at the next report",
              len(mails()) == 1 and "developer options have been on" in mails()[0] and "debugging has been on" in mails()[0], str(mails()))
        report(); clear()
        report(dev_options=True); age(70); state["up"] += 4200
        psql("select * from public.eg_onn_open_tuning_window(30);"); clear()
        report(dev_options=True)
        check("a second window holds the alert back too", mails() == [], str(mails()))
        psql("select public.eg_onn_close_tuning_window();")
        check("closing it early mails once", len(mails()) == 1 and "closed" in mails()[0], str(mails()))
        clear(); report(dev_options=True)
        check("after an early close the alert fires at the next report", len(mails()) == 1 and "developer options have been on" in mails()[0], str(mails()))
        psql("select public.eg_onn_close_tuning_window();")
        check("closing with no open window is silent", len(mails()) == 1, str(mails()))
        report(); clear()
        # --- Phase C (docs/ONN-PHASE-C-ROOT-FACTS.md): root-side report facts, once Dad's baseline holds them ---
        ra, rb = "onn_sf_offset:" + "a" * 16, "onn_usb_host:" + "b" * 16
        rootgood = dict(root_modules=[ra, rb], root_su=["2000:2"], root_vdec="20", root_age_s=60)
        good_before = dict(good)
        clear(); age(15); state["up"] += 900
        report(); report()
        # a baseline taken BEFORE Phase C (no root_* keys): later root_* facts, even a stale report, change nothing
        psql("select * from public.eg_onn_set_baseline();")
        keys = psql("select string_agg(key, ',') from public.onn_baseline;")[0]
        # precondition for the next check, not a test of the new code: the baseline is real (has packages) and has no root keys
        check("precondition: the old-style baseline holds packages and no root keys", "packages" in keys and "root_" not in keys, keys)
        clear(); age(15); state["up"] += 900; good.update(rootgood)
        report(root_age_s=5000); report(root_age_s=5000); report(root_modules=[ra])
        check("without root keys in the baseline, root facts (even stale or different) are silent", mails() == [], str(mails()))
        # the app on 0.5.0 without the module: unreadable. Dad cannot record that as the baseline.
        report(root_modules="unreadable", root_su="unreadable", root_vdec="unreadable", root_age_s="unreadable")
        out, err = psql("select * from public.eg_onn_set_baseline();", err_ok=True)
        check("a baseline taken while the root report is unreadable is refused", "root-side report is unreadable" in err, err)
        report(); report()
        out, _ = psql("select * from public.eg_onn_set_baseline();")
        check("with the module reporting, Dad's baseline records modules, grants and the decoder value",
              "root_modules|" in out and "root_su|" in out and "root_vdec|20" in out and "root_age_s" not in out, out)
        clear()
        for _ in range(4): report()
        check("a normal day with the root report is silent", mails() == [], str(mails()))
        def phase_c(name, expect, **kw):
            clear(); age(15); state["up"] += 900; report(**kw); report(**kw); m1 = mails(); report()
            check(f"{name}: one alert naming it, then one all-clear", len(m1) == 1 and all(e in m1[0] for e in expect) and len(mails()) == 2 and "again" in mails()[1], str(mails()))
        phase_c("an edited module (same id, new hash)", ["Magisk modules added or changed", "onn_usb_host:" + "c" * 16, "Magisk modules removed or changed", rb], root_modules=[ra, "onn_usb_host:" + "c" * 16])
        phase_c("a new module", ["Magisk modules added or changed", "evil&lt;mod:" + "d" * 16], root_modules=[ra, rb, "evil<mod:" + "d" * 16])
        phase_c("a module removed", ["Magisk modules removed or changed", rb], root_modules=[ra])
        phase_c("a new root grant", ["root grants added or changed", "10999:2"], root_su=["2000:2", "10999:2"])
        phase_c("a grant removed", ["root grants removed or changed", "2000:2"], root_su=[])
        phase_c("the decoder property changed", ["root_vdec: expected 20, now 21"], root_vdec="21")
        phase_c("a stale root report", ["older than 15 minutes"], root_age_s=1000)
        phase_c("a root report that cannot be read", ["root_modules: expected"], root_modules="unreadable", root_su="unreadable", root_vdec="unreadable", root_age_s="unreadable")
        clear(); age(15); state["up"] += 900
        for k in ("root_modules", "root_su", "root_vdec", "root_age_s"): good.pop(k)
        report(); report(); m1 = mails(); good.update(rootgood); report()
        check("root keys missing altogether (module and app reporter gone): alerts, then clears", len(m1) == 1 and "not reported" in m1[0] and "older than 15 minutes" in m1[0] and len(mails()) == 2, str(mails()))
        good.clear(); good.update(good_before)
        psql("select * from public.eg_onn_set_baseline();")   # back to the plain baseline for the rest of the run
        clear()
        psql("update public.onn_status set last_beat_at = now(); update public.onn_tamper set received_at = now() - interval '10 minutes';")
        psql("select public.eg_check_onn_tamper();"); check("10 minutes without a report is silent", mails() == [])
        psql("update public.onn_tamper set received_at = now() - interval '25 minutes'; select public.eg_check_onn_tamper(); select public.eg_check_onn_tamper();")
        check("beats without reports alert once", len(mails()) == 1 and "stopped sending" in mails()[0], str(mails()))
        psql("update public.onn_tamper set received_at = now(); select public.eg_check_onn_tamper();")
        check("and clears", len(mails()) == 2 and "back" in mails()[1], str(mails()))
        clear()
        psql("update public.onn_tamper set received_at = null; truncate public.onn_beats; insert into public.onn_beats values (now() - interval '2 hours', '0.3.2'); select public.eg_check_onn_tamper();")
        check("the old build, never having reported, is silent", mails() == [], str(mails()))
        psql("insert into public.onn_beats values (now() - interval '30 minutes', '0.4.0'); select public.eg_check_onn_tamper();")
        check("a 0.4 build that never reports alerts", len(mails()) == 1, str(mails()))
        clear(); psql("create or replace function public.eg_onn_mail(s text, h text) returns void language plpgsql as $$ begin raise exception 'mail down'; end $$;")
        psql("update public.onn_tamper set received_at = now() - interval '5 minutes', nonces = '{}', alerted_sig = null, mailed_at = null, replay_mail_at = null;")
        state.update(seq=0, nonce=""); out, err = report(vbstate="green", step=False)
        check("a failed email does not reject the report", '"ok": true' in out, err)
    finally:
        subprocess.run(D + ["rm", "-f", name], capture_output=True)
print()
print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK")
sys.exit(1 if fails else 0)
