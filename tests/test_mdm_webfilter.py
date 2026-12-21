#!/usr/bin/env python3
"""Safari deny list on Jonah's supervised iPhone (poll.py apply_webfilter / read_denylist).
No network, no docker, synthetic data. Run: python3 tests/test_mdm_webfilter.py"""
import importlib.util, json, os, plistlib, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
fails = []
def check(name, ok, detail=""):
    print(f"  [{'ok  ' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
    if not ok: fails.append(name)

pst = tempfile.mkdtemp()
os.environ.update({"MDM_STATE": pst, "MDM_SENDER": "/bin/true", "MDM_LOG": str(Path(pst) / "log")})
spec = importlib.util.spec_from_file_location("poll_w", ROOT / "g11/mdm/poll.py")
pl = importlib.util.module_from_spec(spec); spec.loader.exec_module(pl)
enq = []
def fake_enq(udid, key, request):
    cid = f"CID-{len(enq)}"; enq.append((cid, request)); return cid
pl.enqueue_command = fake_enq
def pushes(): return [r for _, r in enq if r["RequestType"] == "InstallProfile"]

REPO_LIST = str(ROOT / "g11/mdm/safari_denylist.json")
def write(obj):
    p = Path(pst) / "dl.json"; p.write_text(json.dumps(obj) if not isinstance(obj, str) else obj); pl.DENYLIST = str(p); return p

print("1. the reviewed list in the repo")
urls = pl.read_denylist(REPO_LIST)
check("repo list loads", bool(urls))
check("facebook, instagram, tiktok, x, reddit, discord are all denied (https and http, bare/www/m)",
      all(u in urls for u in ("https://facebook.com", "http://www.facebook.com", "https://m.instagram.com",
                              "https://tiktok.com", "https://x.com", "https://reddit.com", "https://discord.gg")))
check("YouTube is STAGED: not in the live list while enabled is empty",
      not any("youtu" in u for u in urls), str([u for u in urls if "youtu" in u]))
check("a link shortener we depend on (t.co) is not denied", not any("t.co" == u.split("//")[1] for u in urls))

print("2. staging")
repo = json.load(open(REPO_LIST)); repo["enabled"] = ["youtube"]
write(repo)
y = pl.read_denylist()
check("naming the group in enabled turns it on (a separate reviewed change)",
      "https://youtube.com" in y and "https://m.youtube.com" in y and "https://youtu.be" in y and "https://youtube-nocookie.com" in y)
check("m.youtube.com is not turned into m.m.youtube.com", not any("m.m." in u for u in y))

print("3. bad files never push junk")
for label, obj in (("not json", "{{{"), ("hostile domain", {"groups": {"a": {"domains": ["x.com/../y; rm"]}}}),
                   ("domain with scheme", {"groups": {"a": {"domains": ["https://x.com"]}}}), ("missing", None)):
    if obj is None: pl.DENYLIST = str(Path(pst) / "nope.json")
    else: write(obj)
    check(f"{label}: no list (None)", pl.read_denylist() is None)

print("4. profile")
prof = plistlib.loads(pl.webfilter_profile(["https://b.com", "https://a.com", "https://a.com"]))
inner = prof["PayloadContent"][0]
check("built-in filter, deny only, no auto filter, no permitted list",
      inner["PayloadType"] == "com.apple.webcontent-filter" and inner["FilterType"] == "BuiltIn"
      and inner["AutoFilterEnabled"] is False and "PermittedURLs" not in inner)
check("deny list sorted and de-duplicated", inner["DenyListURLs"] == ["https://a.com", "https://b.com"])
p2 = plistlib.loads(pl.webfilter_profile(["https://c.com"]))
check("stable identifiers so a re-push UPDATES the profile",
      prof["PayloadIdentifier"] == p2["PayloadIdentifier"] and prof["PayloadUUID"] == p2["PayloadUUID"]
      and inner["PayloadUUID"] == p2["PayloadContent"][0]["PayloadUUID"])
check("does not collide with the app block profile identifier", prof["PayloadIdentifier"] != "me.orthanc.eyeguard.blocklist")

print("5. apply_webfilter")
write(json.load(open(REPO_LIST)))
dev = lambda sup: {"enrolled": True, "supervised": sup}
enq.clear(); pl.apply_webfilter("U", "k", dev(False)); pl.apply_webfilter("U", "k", dev(None))
check("unsupervised or unknown phone: nothing pushed", not pushes())
pl.apply_webfilter("U", "k", dev(True))
check("supervised phone: one InstallProfile pushed", len(pushes()) == 1)
check("pushed deny list matches the reviewed file",
      plistlib.loads(pushes()[0]["Payload"])["PayloadContent"][0]["DenyListURLs"] == pl.read_denylist(REPO_LIST))
enq.clear(); pl.apply_webfilter("U", "k", dev(True))
check("an unanswered push is not stacked", not pushes())
cmds = json.load(open(Path(pst) / "pending-cmds.json"))
cid = [k for k, v in cmds.items() if v["kind"] == "webfilter"][0]
os.makedirs(Path(pst) / "results", exist_ok=True)
json.dump({"uuid": cid, "status": "Error", "error": "4000: bad"}, open(Path(pst) / "results" / "w.json", "w"))
pl.report_results()
check("a phone ERROR is not recorded as applied", not (Path(pst) / "webfilter-state.json").exists())
check("the result file is consumed", not (Path(pst) / "results" / "w.json").exists())
c2 = json.load(open(Path(pst) / "pending-cmds.json")); c2.pop(cid, None); json.dump(c2, open(Path(pst) / "pending-cmds.json", "w"))
enq.clear(); pl.apply_webfilter("U", "k", dev(True))
check("after a failure it is pushed again", len(pushes()) == 1)
cid = [k for k, v in json.load(open(Path(pst) / "pending-cmds.json")).items() if v["kind"] == "webfilter"][-1]
json.dump({"uuid": cid, "status": "Acknowledged", "error": ""}, open(Path(pst) / "results" / "w.json", "w"))
pl.report_results()
check("phone ACK is recorded with the list hash", json.load(open(Path(pst) / "webfilter-state.json"))["hash"])
enq.clear(); pl.apply_webfilter("U", "k", dev(True))
check("applied and unchanged: not re-pushed", not pushes())
r = json.load(open(REPO_LIST)); r["groups"]["social"]["domains"].append("example-new.com"); write(r)
pl.apply_webfilter("U", "k", dev(True))
check("a changed list is pushed again", len(pushes()) == 1)
write(json.load(open(REPO_LIST)))
for f in ("webfilter-state.json",): (Path(pst) / f).unlink(missing_ok=True)
c3 = json.load(open(Path(pst) / "pending-cmds.json")); json.dump({k: v for k, v in c3.items() if v["kind"] != "webfilter"}, open(Path(pst) / "pending-cmds.json", "w"))
enq.clear(); pl.apply_webfilter("U", "k", dev(True), {"U": dev(True), "J": dev(True)})
check("TWO enrolled phones: refuses (could be Jada's, who is not restricted)", not pushes())
enq.clear(); pl.apply_webfilter("U", "k", dev(True), {"U": dev(True)})
check("exactly one enrolled phone: pushed", len(pushes()) == 1)
pl.DENYLIST = str(Path(pst) / "gone.json"); enq.clear(); pl.apply_webfilter("U", "k", dev(True))
check("list file gone: nothing pushed and the phone's profile is left as it is", not enq)

print()
if fails: print(f"FAILED {len(fails)}: " + "; ".join(fails)); sys.exit(1)
print("all webfilter tests passed")
