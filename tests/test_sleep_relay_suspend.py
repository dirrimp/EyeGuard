#!/usr/bin/env python3
"""router/eyeguard-phone.py sleep relay: a WillSleep / WillPowerOff / WillRestart packet with the right token makes the router call BOTH
eg_watcher_report_sleep and eg_report_suspend; wrong token, other reasons or garbage call nothing; a failing suspend call never kills the loop.
Real UDP on 127.0.0.1, fake server calls; synthetic only. Run: python3 tests/test_sleep_relay_suspend.py"""
import importlib.util, json, os, socket, sys, tempfile, threading, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
conf = {"api_key": "t", "supabase_url": "https://example.invalid", "explicit_terms": ["x"], "wg_interface": "wgserver", "home_ip": "192.0.2.10",
        "wg_ip": "10.1.0.3", "connlog_devices": {"phone": ["192.0.2.10"]}, "sleep_relay_token": "tok", "sleep_relay_port": port}
f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False); json.dump(conf, f); f.close()
os.environ["EG_PHONE_CONF"] = f.name
sp = importlib.util.spec_from_file_location("ph", ROOT / "router/eyeguard-phone.py"); m = importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
calls, fail_suspend = [], {"on": False}
def fake(name, params):
    calls.append(name)
    if name == "eg_report_suspend" and fail_suspend["on"]: raise RuntimeError("boom")
m.sb_rpc = fake
threading.Thread(target=m.sleep_relay_loop, daemon=True).start(); time.sleep(0.5)
def send(payload, raw=False):
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); calls.clear()
    c.sendto(payload if raw else json.dumps(payload).encode(), ("127.0.0.1", port)); c.close(); time.sleep(0.4); return list(calls)
check("WillSleep: watcher sleep AND suspend beacon", send({"token": "tok", "reason": "WillSleep"}) == ["eg_watcher_report_sleep", "eg_report_suspend"])
check("WillPowerOff: both", send({"token": "tok", "reason": "WillPowerOff"}) == ["eg_watcher_report_sleep", "eg_report_suspend"])
check("WillRestart: both", send({"token": "tok", "reason": "WillRestart"}) == ["eg_watcher_report_sleep", "eg_report_suspend"])
check("wrong token: nothing", send({"token": "bad", "reason": "WillSleep"}) == [])
check("garbage packet: nothing", send(b"not json", raw=True) == [])
check("unknown reason: only the old watcher call (no suspend)", send({"token": "tok", "reason": "Other"}) == ["eg_watcher_report_sleep"])
fail_suspend["on"] = True
check("a failing suspend call still did the watcher call", send({"token": "tok", "reason": "WillSleep"}) == ["eg_watcher_report_sleep", "eg_report_suspend"])
fail_suspend["on"] = False
check("and the loop is still alive afterwards", send({"token": "tok", "reason": "WillSleep"}) == ["eg_watcher_report_sleep", "eg_report_suspend"])
os.unlink(f.name)
print(); print("FAILED %d: %s" % (len(fails), ", ".join(fails)) if fails else "ALL OK"); sys.exit(1 if fails else 0)
