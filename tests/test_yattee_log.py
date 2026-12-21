#!/usr/bin/env python3
"""Yattee request-log analyzer (g11/yattee/yattee_log.py). Synthetic log lines only. Run: python3 tests/test_yattee_log.py"""
import importlib.util, json, os, sys, tempfile, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("yl", ROOT / "g11/yattee/yattee_log.py")
yl = importlib.util.module_from_spec(spec); spec.loader.exec_module(yl)
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)

JADA, JONAH = "10.1.0.5", "10.1.0.3"
CONF = {"clients": {JADA: "Jada's iPhone", JONAH: "Jonah's iPhone"}, "explicit_terms": ["porn", "xxx"]}
def L(ip=JADA, p="/api/v1/search", q="", x="", pm="", c="", s=200):
    return f"t=2026-12-21T10:00:00-05:00\tip={ip}\tm=GET\tp={p}\ts={s}\tb=10\tq={q}\tx={x}\tpm={pm}\tc={c}\n"

print("1. parsing")
r = yl.parse_line(L(q="cats%20and+dogs"))
check("percent and plus encoding are decoded", r["q"] == "cats and dogs", str(r))
check("nginx \\x escapes are decoded", yl.parse_line(L(q="a\\x20b"))["q"] == "a b")
check("a foreign line is ignored", yl.parse_line("garbage") is None)

print("1b. the nginx format in the repo matches the parser")
import re
conf_txt = (ROOT / "g11/yattee/nginx-yattee.conf").read_text()
fmt = re.search(r"log_format yattee_eg '([^']*)'", conf_txt).group(1)
keys = [f.split("=")[0] for f in fmt.split("\t")]
check("every logged field is one the analyzer understands", all(k in yl.FIELDS for k in keys), str(keys))
check("the log never contains the stream token, auth header or cookies",
      not re.search(r"token|authorization|cookie", fmt, re.I), fmt)
sample = fmt.replace("$time_iso8601", "2026-12-21T10:00:00-05:00").replace("$remote_addr", JADA).replace("$request_method", "GET") \
    .replace("$uri", "/api/v1/search").replace("$status", "200").replace("$body_bytes_sent", "9").replace("$arg_q", "cats") \
    .replace("$arg_url", "").replace("$arg_proxy_mode", "").replace("$arg_eg_canary", "")
check("a line written in that format parses", (yl.parse_line(sample) or {}).get("q") == "cats", sample)
check("the canary URL in the example config goes through nginx, not straight to Yattee",
      "8085" not in json.load(open(ROOT / "g11/yattee/yattee-log.json.example"))["canary_url"])

print("2. explicit terms")
res = yl.analyze([L(q="funny cats")], CONF)
check("an ordinary search makes no flag", not res["rows"] and res["requests"] == 1)
res = yl.analyze([L(q="hot+PORN+video")], CONF)
check("an explicit term in a search makes ONE flagged row naming the term and the person",
      len(res["rows"]) == 1 and res["rows"][0]["verdict"] == "flagged" and "porn" in res["rows"][0]["reason"] and "Jada" in res["rows"][0]["reason"])
check("the query text itself is NOT in the row", "hot" not in json.dumps(res["rows"]) and "video" not in json.dumps(res["rows"]))
check("a term inside a video-extract link is caught too", yl.analyze([L(p="/api/v1/extract", x="https://x.example/xxx-clip")], CONF)["rows"])
check("word boundary: 'pornography' is not 'porn' (same rule as the router)", not yl.analyze([L(q="pornography history")], CONF)["rows"])
check("the same hit repeated in one run is one row", len(yl.analyze([L(q="porn")] * 5, CONF)["rows"]) == 1)
check("rows carry the same shape the router monitor writes (app Network, net-signal prefix)",
      res["rows"][0]["app"] == "Network" and res["rows"][0]["reason"].startswith("net-signal:"))

print("3. downloads (downloads are ON, so every one is counted)")
res = yl.analyze([L(p="/proxy/fast/abcDEF12345"), L(p="/proxy/fast/abcDEF12345"), L(p="/proxy/fast/zzzzzz99999"),
                  L(p="/api/v1/videos/qqqqqq11111", pm="download"), L(p="/api/v1/videos/watchonly1", pm="")], CONF)
check("distinct downloads counted per person (range re-requests of one video count once)", res["downloads"] == {"Jada's iPhone": 3}, str(res["downloads"]))
check("streaming a video is not a download", "watchonly1" not in json.dumps(res["downloads"]) and res["downloads"]["Jada's iPhone"] == 3)
rows = yl.rows_for_downloads(res["downloads"])
check("download row is yellow (alert), not an email, and carries no video id", rows[0]["verdict"] == "alert" and "abcDEF" not in json.dumps(rows))

print("4. who is watching")
res = yl.analyze([L(ip="10.9.9.9", q="cats")], CONF)
check("an address not on the list is reported, not ignored", res["unlisted"] == {"10.9.9.9"})

print("5. canary")
res = yl.analyze([L(c="NONCE1", p="/health"), L(q="cats")], CONF, "NONCE1")
check("the canary is recognised and NOT counted as a request", res["canary_seen"] and res["requests"] == 1)
check("a different nonce is not the canary", not yl.analyze([L(c="OTHER", p="/health")], CONF, "NONCE1")["canary_seen"])

res = yl.analyze([L(q="porn", c="FORGED")], CONF, "NONCE1")
check("a request that merely carries some other eg_canary argument is still counted and checked (no way to hide a search)",
      res["requests"] == 1 and len(res["rows"]) == 1 and not res["canary_seen"])
res = yl.analyze([L(q="porn", c="FORGED")], CONF, None)
check("same with no canary pending", res["requests"] == 1 and len(res["rows"]) == 1)

print("6. end to end with a real file")
d = tempfile.mkdtemp(); logp = os.path.join(d, "access.log")
conf = dict(CONF, log_path=logp, state_dir=os.path.join(d, "st"), own_log=os.path.join(d, "own.log"),
            supabase_url="https://x.invalid", anon_key="anon", device_token="t" * 64, canary_url="http://x.invalid/health")
cp = os.path.join(d, "conf.json"); json.dump(conf, open(cp, "w"))
open(logp, "w").write(L(q="porn") + L(p="/proxy/fast/abcDEF12345") + "t=partial-line-no-newline")
posts, down = [], {"on": False}
def post(c, path, body):
    if down["on"]: raise urllib.error.URLError("down")
    posts.append((path, body))
nonce_box = []
def canary_fn(c, nonce):
    nonce_box.append(nonce); open(logp, "a").write("\n" + L(p="/health", c=nonce))
yl.main(cp, post, canary_fn)
flags = [b for p, b in posts if p.endswith("/flags")]; hb = [b for p, b in posts if "heartbeat" in p]
check("flagged row and a download row were sent", [f["verdict"] for f in flags] == ["flagged", "alert"], str(flags))
check("heartbeat sent with counts only (no text)", len(hb) == 1 and hb[0]["p_info"]["requests"] == 2 and hb[0]["p_info"]["downloads"] == 1
      and set(hb[0]["p_info"]) == {"requests", "downloads", "canary_ok", "log_age_s"} and hb[0]["p_token"] == "t" * 64)
posts.clear(); yl.main(cp, post, canary_fn)
hb = [b for p, b in posts if "heartbeat" in p]
check("the first canary came back through nginx: canary_ok true", hb[0]["p_info"]["canary_ok"] is True, str(hb))
check("old lines are not read twice", not [b for p, b in posts if p.endswith("/flags")])
# canary that never shows up
nonce_box.clear()
def dead_canary(c, nonce): pass
yl.main(cp, post, dead_canary); posts.clear(); yl.main(cp, post, dead_canary)
hb = [b for p, b in posts if "heartbeat" in p]
check("logging that stops working is visible: canary_ok false", hb[0]["p_info"]["canary_ok"] is False, str(hb))
# server down: rows kept
open(logp, "a").write(L(q="xxx") + "\n"); down["on"] = True; posts.clear()
yl.main(cp, post, dead_canary)
check("server down: the flag is kept for the next run, not lost",
      len(json.load(open(os.path.join(conf["state_dir"], "pending.json")))) == 1)
down["on"] = False; yl.main(cp, post, dead_canary)
check("...and sent when the server is back", any(p.endswith("/flags") and "xxx" in b["reason"] for p, b in posts))
check("pending is empty afterwards", json.load(open(os.path.join(conf["state_dir"], "pending.json"))) == [])
# rotation
os.rename(logp, logp + ".1"); open(logp, "w").write(L(q="porn", ip=JONAH)); posts.clear()
yl.main(cp, post, dead_canary)
check("after log rotation the new file is read from its start", any("Jonah" in b.get("reason", "") for p, b in posts if p.endswith("/flags")))

# truncated in place (copytruncate rotation): same inode, smaller file
open(logp, "w").write(L(q="porn", ip=JADA)); posts.clear(); yl.main(cp, post, dead_canary)
os.truncate(logp, 0); open(logp, "a").write(L(q="xxx", ip=JONAH)); posts.clear(); yl.main(cp, post, dead_canary)
check("a log truncated in place is read from its start", any("Jonah" in b.get("reason", "") for p, b in posts if p.endswith("/flags")), str(posts))
# rotated file that is BIGGER than the old offset
posts.clear(); os.rename(logp, logp + ".2"); open(logp, "w").write(L(q="porn", ip=JADA) + "".join(L(q="cats") for _ in range(30)))
yl.main(cp, post, dead_canary)
check("a new, larger file after rotation is read from its start (inode changed)", any("Jada" in b.get("reason", "") for p, b in posts if p.endswith("/flags")), str(posts))
# server errors are retried, client errors are dropped
def http(code):
    def f(c, path, body):
        raise urllib.error.HTTPError("u", code, "x", {}, None)
    return f
row = {"verdict": "flagged", "reason": "r"}
check("a 503 keeps the row for retry", yl.send_rows(conf, [row], http(503)) == [row])
check("a 400 is dropped (retrying cannot help) and logged", yl.send_rows(conf, [row], http(400)) == [] and "rejected" in open(conf["own_log"]).read())
# a crash while sending must not lose the flag
open(logp, "a").write(L(q="porn", ip=JONAH, p="/api/v1/search?x=1") + "")
def crash(c, path, body):
    if path.endswith("/flags"): raise KeyboardInterrupt
    posts.append((path, body))
open(logp, "a").write(L(q="xxx"))
try: yl.main(cp, crash, dead_canary)
except KeyboardInterrupt: pass
check("a crash while sending keeps the flags on disk", len(json.load(open(os.path.join(conf["state_dir"], "pending.json")))) >= 1)

# one download that spans several runs is counted ONCE per person per day
open(logp, "a").write(L(p="/proxy/fast/longvideo001")); posts.clear(); yl.main(cp, post, dead_canary)
first = [b for p, b in posts if p.endswith("/flags") and "download" in b["reason"]]
open(logp, "a").write(L(p="/proxy/fast/longvideo001") + L(p="/proxy/fast/longvideo001")); posts.clear(); yl.main(cp, post, dead_canary)
again = [b for p, b in posts if p.endswith("/flags") and "download" in b["reason"]]
hb = [b for p, b in posts if "heartbeat" in p][0]
check("a download that continues in later runs is not counted or shown again", len(first) == 1 and not again and hb["p_info"]["downloads"] == 0, f"{first} {again} {hb}")
open(logp, "a").write(L(p="/proxy/fast/anotherone02")); posts.clear(); yl.main(cp, post, dead_canary)
check("a different video still counts", len([b for p, b in posts if p.endswith("/flags") and "download" in b["reason"]]) == 1)
# corrupt state file: last good copy is used, no re-flood of the whole log
sf = os.path.join(conf["state_dir"], "state.json")
open(logp, "a").write(L(q="porn", ip=JADA)); yl.main(cp, post, dead_canary)      # leaves a .bak of the previous good state
open(sf, "w").write("{{{ broken"); posts.clear()
rec = yl.load_json(sf, {})
check("corrupt state: the last good copy is used (offset not reset to 0)", rec.get("offset", 0) > 0, str(rec))
yl.main(cp, post, dead_canary)
check("...so at most the last run's lines are seen again, never the whole log", len([b for p, b in posts if p.endswith("/flags") and "explicit" in b["reason"]]) <= 1, str(posts))
# two copies at once
import fcntl
held = open(os.path.join(conf["state_dir"], "run.lock"), "w"); fcntl.flock(held, fcntl.LOCK_EX)
open(logp, "a").write(L(q="porn", ip=JONAH)); posts.clear()
rc = yl.main(cp, post, dead_canary)
check("a second copy that finds the first still running does nothing", rc == 0 and not posts and "still going" in open(conf["own_log"]).read())
fcntl.flock(held, fcntl.LOCK_UN); held.close(); posts.clear(); yl.main(cp, post, dead_canary)
check("...and the lines it skipped are read by the next run", any("Jonah" in b.get("reason", "") for p, b in posts if p.endswith("/flags")))

try:
    yl._https("file:///etc/passwd"); ok = False
except ValueError: ok = True
check("only https URLs are opened (no file:// from a bad config)", ok and yl._https("https://a.example/x"))

print()
if fails: print(f"FAILED {len(fails)}: " + "; ".join(fails)); sys.exit(1)
print("all yattee log tests passed")
