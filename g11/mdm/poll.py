#!/usr/bin/env python3
"""App-install notifier poller (cron */5 on the G11; was */15 until 2026-10-07).

1. Asks every enrolled device for InstalledApplicationList via the NanoMDM API (with push).
   Results come back through the webhook (hook.py), which diffs and writes events.
2. Reports a device as unreachable once if no app list arrived for UNREACHABLE_AFTER.
3. Delivers queued events to EyeGuard via SENDER (defined by the EyeGuard repo).
   Until SENDER exists, events stay queued in outbox/ and nothing is lost.
4. After a COMPLETED run, sends a heartbeat (counts only, no app data). The
   server alerts if heartbeats stop, if no phone is enrolled, or if app lists
   go stale -- so this script dying, cron stopping or the G11 going dark is
   caught by the server, not trusted to this script. A run that crashes
   (e.g. missing API key) deliberately sends no heartbeat.
"""
import base64, fcntl, hashlib, json, os, plistlib, re, shutil, ssl, subprocess, sys, time, urllib.parse, urllib.request, uuid
from datetime import datetime, timezone, timedelta

STATE = os.environ.get("MDM_STATE", "/opt/stack/mdm/hook-state")
OUTBOX = os.path.join(STATE, "outbox")
SENT = os.path.join(STATE, "sent")
SENDER = os.environ.get("MDM_SENDER", "/opt/kev/mdm/eg-report.sh")
API = "https://mdm.orthanc.me/v1"
UNREACHABLE_AFTER = timedelta(minutes=30)   # was 2 h; 6 missed 5-minute checks. The server also sends an all-clear when it answers again
POLL_STATE = "poll-state.json"          # poller-owned (the hook owns devices.json: no write races)
ANSWER_WAIT = float(os.environ.get("MDM_ANSWER_WAIT", "25"))   # seconds to wait for the phone's answer
AWAIT_REPOLL = timedelta(minutes=30)    # re-QUEUE a command only after this (the first one may have been lost)
REPOLL_ON_CONTACT = timedelta(minutes=10)   # ...or after this when the phone has connected since we asked (2026-11-24): a phone that
                                            # connects on every push but never answers should be asked again, not left for 30 minutes
POLLER_DOWN_AFTER = timedelta(minutes=12)   # no poller run for this long = the G11/poller was down, not the phone
RUNMARK = "poller-run.json"    # don't stack commands for a phone that has not answered
CMDS = "pending-cmds.json"          # commands this poller sent; hook records their outcome
RESULTS = os.path.join(STATE, "results")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
CMD_STALE = timedelta(minutes=20)    # an unanswered command is re-sent after this
BLOCK_REFRESH = timedelta(hours=6)
WEBFILTER_STATE = "webfilter-state.json"   # poller-owned: hash + time of the Safari deny list the phone last accepted
DENYLIST = os.environ.get("MDM_DENYLIST", "/opt/kev/mdm/safari_denylist.json")   # reviewed list in the repo, installed by deploy/g11_install.sh
REMOVE_STATE = "remove-state.json"   # poller-owned: per denied app, how removal has gone so far
STORE_IDS = "store-ids.json"         # bundle id -> App Store id (public data, looked up once)
PLAIN_WINDOW = timedelta(hours=36)   # a plain removal already tried within this long -> take management first
LOG = os.environ.get("MDM_LOG", "/opt/kev/mdm/poll.log")
HOOK_PATH = os.environ.get("MDM_HOOK_PATH", "/opt/stack/mdm/hook/hook.py")
CRONTAB_CMD = os.environ.get("MDM_CRONTAB", "crontab")


def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")


def api_key():
    for line in open("/opt/stack/.env"):
        if line.startswith("NANOMDM_API_KEY="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("no API key")


def enqueue(udid, key):
    cmd = (b'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
           b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'
           b'<key>Command</key><dict><key>RequestType</key><string>InstalledApplicationList</string>'
           b'<key>ManagedAppsOnly</key><false/></dict><key>CommandUUID</key><string>'
           + str(uuid.uuid4()).encode() + b'</string></dict></plist>')
    req = urllib.request.Request(f"{API}/enqueue/{udid}", data=cmd, method="PUT")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"nanomdm:{key}".encode()).decode())
    # the vhost resolves to the G11 itself; connect via the published port
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        return r.status


def push(udid, key):
    """Wake the phone with an APNs push WITHOUT queuing another command (NanoMDM: GET /v1/push/<id>).
    APNs delivery is best-effort: a push can be missed. While a request is still unanswered we
    wake the phone again every run instead of waiting silently; the command already queued is
    delivered the moment the phone checks in."""
    req = urllib.request.Request(f"{API}/push/{udid}", method="GET")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"nanomdm:{key}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30, context=ssl.create_default_context()) as r:
        return r.status


def _atomic_write(path, text):
    """Write the WHOLE file (flush + fsync) to a temp file, and only then swap it in. If anything
    fails (a full disk raises ENOSPC here), the temp file is removed, the existing file is left
    exactly as it was, and the error is raised so the caller knows. (The previous version wrote
    through an unclosed file object: on a full disk the last write failed silently and a
    truncated file replaced the good one. That is how devices.json became 0 bytes.)"""
    tmp = path + ".tmp"
    try:
        with open(tmp, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load(name, default):
    """Read a state file. If it EXISTS but is unreadable (empty/corrupt), fall back to the last good
    copy (.bak, kept by save) and say so loudly. A file that does not exist yields the default
    (first run, or someone deleted it on purpose to reset); the .bak is NOT used then."""
    p = os.path.join(STATE, name)
    for cand in (p, p + ".bak"):
        try:
            with open(cand) as f:
                data = json.load(f)
            if cand != p:
                log(f"WARNING {name} was unreadable; using the last good copy ({os.path.basename(cand)})")
            return data
        except FileNotFoundError:
            if cand == p:
                return default      # missing = first run or a deliberate reset: never resurrect an old copy
            continue
        except (json.JSONDecodeError, UnicodeDecodeError):
            log(f"ERROR {os.path.basename(cand)} is empty or corrupt")
            continue
    return default


def save(name, data):
    p = os.path.join(STATE, name)
    text = json.dumps(data, indent=1, sort_keys=True)
    try:                                    # keep the previous good copy for recovery
        if os.path.getsize(p) > 0:
            shutil.copyfile(p, p + ".bak")
    except OSError:
        pass
    _atomic_write(p, text)


def emit(event):
    os.makedirs(OUTBOX, exist_ok=True)
    p = os.path.join(OUTBOX, f"{int(time.time()*1000)}-{uuid.uuid4().hex[:8]}.json")
    _atomic_write(p, json.dumps(event))


def sender(*args):
    r = subprocess.run([SENDER, *args], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def enqueue_command(udid, key, request):
    """Queue an MDM command for the phone; returns its CommandUUID."""
    cid = str(uuid.uuid4())
    body = plistlib.dumps({"Command": request, "CommandUUID": cid})
    req = urllib.request.Request(f"{API}/enqueue/{udid}", data=body, method="PUT")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"nanomdm:{key}".encode()).decode())
    with urllib.request.urlopen(req, timeout=30, context=ssl.create_default_context()):
        pass
    return cid


def track(cid, info):
    cmds = load(CMDS, {})
    cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    cmds = {k: v for k, v in cmds.items() if v.get("at", "") > cutoff}
    cmds[cid] = dict(info, at=datetime.now(timezone.utc).isoformat())
    save(CMDS, cmds)


def pending(kind, ident=None):
    """Is there a recent unanswered command of this kind (and action id)?"""
    cutoff = (datetime.now(timezone.utc) - CMD_STALE).isoformat()
    return any(v.get("kind") == kind and v.get("at", "") > cutoff and (ident is None or v.get("id") == ident)
               for v in load(CMDS, {}).values())


def block_profile(ids):
    """Restrictions profile blocking the given bundle ids. SUPERVISED phones only
    (Apple ignores these keys elsewhere), so the caller refuses to push it otherwise.
    Both key names are sent: blockedAppBundleIDs is the current one, the older
    blacklistedAppBundleIDs is kept for older iOS. Unverified until tested on the
    real phone."""
    ids = sorted(set(ids))
    inner = {"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1,
             "PayloadIdentifier": "me.orthanc.eyeguard.blocklist.restrictions",
             "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, "eyeguard-blocklist-restrictions")),
             "PayloadDisplayName": "EyeGuard blocked apps",
             "blockedAppBundleIDs": ids, "blacklistedAppBundleIDs": ids}
    outer = {"PayloadType": "Configuration", "PayloadVersion": 1,
             "PayloadIdentifier": "me.orthanc.eyeguard.blocklist",
             "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, "eyeguard-blocklist")),
             "PayloadDisplayName": "EyeGuard app block list", "PayloadOrganization": "EyeGuard",
             "PayloadContent": [inner]}
    return plistlib.dumps(outer)


def read_denylist(path=None):
    """Safari deny list from the reviewed repo file. Returns a sorted list of http(s) URL prefixes.
    Groups listed under "staged" are INCLUDED only when their name is in "enabled" (the enable flag is a
    reviewed change of its own: Dad merges it). A missing, unreadable or malformed file means NO list, so a bad
    file can never push junk to the phone. Never raises."""
    try:
        data = json.load(open(path or DENYLIST))
        enabled = set(data.get("enabled", []))
        urls = []
        for name, group in data.get("groups", {}).items():
            if group.get("staged") and name not in enabled:
                continue
            for dom in group.get("domains", []):
                if not isinstance(dom, str) or not DOMAIN_RE.match(dom):
                    raise ValueError(f"bad domain {dom!r}")
                for host in (dom,) if dom.startswith(("m.", "www.")) else (dom, "www." + dom, "m." + dom):
                    urls += ["https://" + host, "http://" + host]
        return sorted(set(urls))
    except Exception as e:
        log(f"deny list unreadable, not applied: {e!r}")
        return None


def webfilter_profile(urls):
    """Built-in web content filter that DENIES the listed URLs and leaves everything else alone
    (AutoFilterEnabled false, no PermittedURLs). Supervised phones only. Covers Safari and WebKit views, not
    other apps' own networking: apps go through the app block list. Whether Apple matches subdomains or
    only the literal prefix is unverified: the list names www./m. variants and the phone test decides."""
    inner = {"PayloadType": "com.apple.webcontent-filter", "PayloadVersion": 1,
             "PayloadIdentifier": "me.orthanc.eyeguard.webfilter.filter",
             "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, "eyeguard-webfilter-filter")),
             "PayloadDisplayName": "EyeGuard Safari deny list",
             "FilterType": "BuiltIn", "AutoFilterEnabled": False, "DenyListURLs": sorted(set(urls))}
    outer = {"PayloadType": "Configuration", "PayloadVersion": 1,
             "PayloadIdentifier": "me.orthanc.eyeguard.webfilter",
             "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, "eyeguard-webfilter")),
             "PayloadDisplayName": "EyeGuard Safari deny list", "PayloadOrganization": "EyeGuard",
             "PayloadContent": [inner]}
    return plistlib.dumps(outer)


def apply_webfilter(udid, key, d, devices=None):
    """Push the Safari deny list to the SUPERVISED phone when it changed (or every BLOCK_REFRESH).
    Adds a restriction only; never touches monitoring. Never raises into the caller."""
    try:
        # The deny list is for Jonah's phone ONLY (Jada is monitored, not restricted). The poller manages "the" enrolled
        # phone, so with more than one enrolled device it cannot know which is Jonah's: refuse rather than guess.
        if devices is not None and sum(1 for x in devices.values() if x.get("enrolled")) != 1:
            log("Safari deny list NOT applied: more than one enrolled device, cannot tell which is Jonah's")
            return
        urls = read_denylist()
        if not urls:
            return
        h = hashlib.sha256("\n".join(urls).encode()).hexdigest()
        ws = load(WEBFILTER_STATE, {})
        fresh = ws.get("applied_at") and datetime.now(timezone.utc) - datetime.fromisoformat(ws["applied_at"]) < BLOCK_REFRESH
        if ws.get("hash") == h and fresh:
            return
        if d.get("supervised") is not True:
            log("Safari deny list not applied: phone not known to be supervised")
            return
        if pending("webfilter"):
            return
        cid = enqueue_command(udid, key, {"RequestType": "InstallProfile", "Payload": webfilter_profile(urls)})
        track(cid, {"kind": "webfilter", "count": len(urls), "hash": h})
        log(f"Safari deny list queued ({len(urls)} urls)")
    except Exception as e:
        log(f"Safari deny list FAILED {e!r}")


def store_id(bundle_id):
    """App Store id for a bundle id (public iTunes lookup; only the bundle id leaves the G11). None if
    the app is not on the store or the lookup fails. Successful lookups are cached."""
    cache = load(STORE_IDS, {})
    if isinstance(cache.get(bundle_id), int):
        return cache[bundle_id]
    try:
        url = "https://itunes.apple.com/lookup?entity=software&bundleId=" + urllib.parse.quote(bundle_id, safe="")
        with urllib.request.urlopen(url, timeout=20, context=ssl.create_default_context()) as r:
            data = json.load(r)
        hits = [x for x in data.get("results", []) if x.get("bundleId") == bundle_id and isinstance(x.get("trackId"), int)]
        if not hits:
            return None
        cache[bundle_id] = hits[0]["trackId"]
        save(STORE_IDS, cache)
        return cache[bundle_id]
    except Exception as e:
        log(f"store id lookup for {bundle_id} FAILED {e!r}")
        return None


def take_request(sid):
    """Make MDM the manager of an app the user installed himself. RemoveApplication only reliably
    removes apps MDM manages; verified live 2026-10-18 on the supervised phone (Duolingo: a
    take-management + removal removed it while the block profile was active)."""
    return {"RequestType": "InstallApplication", "iTunesStoreID": sid,
            "ChangeManagementState": "Managed", "ManagementFlags": 1}


def _rstate(bundle_id, **kw):
    st = load(REMOVE_STATE, {})
    st[bundle_id] = dict(st.get(bundle_id, {}), **kw)
    save(REMOVE_STATE, st)


def queue_remove(udid, key, action_id, bundle_id, after_take):
    cid = enqueue_command(udid, key, {"RequestType": "RemoveApplication", "Identifier": bundle_id})
    track(cid, {"kind": "remove", "id": action_id, "bundle": bundle_id, "after_take": after_take})
    return cid


def report_results():
    """Send the phone's answers for earlier removals / block pushes to the server."""
    if not os.path.isdir(RESULTS):
        return
    cmds = load(CMDS, {})
    for f in sorted(os.listdir(RESULTS)):
        path = os.path.join(RESULTS, f)
        try:
            res = json.load(open(path))
            info = cmds.get(res["uuid"])
        except Exception:
            os.remove(path)
            continue
        if not info:
            os.remove(path)
            continue
        ok = res.get("status") == "Acknowledged"
        detail = res.get("error") or res.get("status") or ""
        if info["kind"] == "take":
            if ok:
                # accepted, not yet proof: the removal that follows is what gets reported
                _rstate(info["bundle"], take_ok_at=datetime.now(timezone.utc).isoformat(),
                        action_id=info["id"], followup_at=None)
                rc, err = 0, ""
            else:
                rc, _, err = sender("--action-result", str(info["id"]), "fail", "take-management: " + detail)
        elif info["kind"] == "webfilter":
            if ok:
                save(WEBFILTER_STATE, {"hash": info["hash"], "applied_at": datetime.now(timezone.utc).isoformat()})
            rc = 0
            err = ""
            log(f"Safari deny list result ok={ok} {detail[:120]}")
        elif info["kind"] == "remove":
            if not info.get("after_take"):
                _rstate(info["bundle"], plain_at=datetime.now(timezone.utc).isoformat()) if info.get("bundle") else None
            rc, _, err = sender("--action-result", str(info["id"]), "ok" if ok else "fail", detail)
        else:
            rc, _, err = sender("--block-result", "ok" if ok else "fail", str(info.get("count", 0)), detail)
            if rc == 0:
                save("block-state.json", {"hash": info["hash"] if ok else None,
                                          "applied_at": datetime.now(timezone.utc).isoformat()})
        log(f"result {info['kind']} {info.get('id', '')} ok={ok} rc={rc} {err[:120]}")
        if rc == 0:                       # else keep the file; retried next run
            os.remove(path)
            cmds.pop(res["uuid"], None)
            save(CMDS, cmds)


def approvals(devices, key):
    """Enforce partner decisions. The server decides; this only carries them out and
    reports what the phone said. Never raises into main()."""
    enrolled = [u for u, d in devices.items() if d.get("enrolled")]
    if not enrolled:
        return
    udid = enrolled[0]
    d = devices[udid]
    ps = load(POLL_STATE, {})
    last = ps.get(udid, {}).get("last_devinfo_at")
    if not last or datetime.now(timezone.utc) - datetime.fromisoformat(last) > timedelta(hours=1):
        try:                                 # supervision almost never changes: ask hourly, not every 5 minutes
            enqueue_command(udid, key, {"RequestType": "DeviceInformation", "Queries": ["IsSupervised"]})
            ps[udid] = dict(ps.get(udid, {}), last_devinfo_at=datetime.now(timezone.utc).isoformat())
            save(POLL_STATE, ps)
        except Exception as e:
            log(f"DeviceInformation FAILED {e}")
    report_results()
    apply_webfilter(udid, key, d, devices)
    rc, out, err = sender("--sync")
    if rc != 0:
        log(f"sync FAILED rc={rc} {err[:160]}")
        return
    try:
        sync = json.loads(out)
        blocked = [b for b in sync.get("blocked", []) if isinstance(b, str) and BUNDLE_RE.match(b)]
        actions = [a for a in sync.get("actions", []) if a.get("action") == "remove"
                   and isinstance(a.get("id"), int) and BUNDLE_RE.match(str(a.get("bundle_id", "")))]
    except Exception as e:
        log(f"sync response unreadable: {e}")
        return
    # follow-up: management was taken in an earlier run, so now remove the app
    try:
        for bid, rs in sorted(load(REMOVE_STATE, {}).items()):
            if rs.get("take_ok_at") and not rs.get("followup_at") and rs.get("action_id") is not None \
                    and not pending("remove", rs["action_id"]):
                queue_remove(udid, key, rs["action_id"], bid, True)
                _rstate(bid, followup_at=datetime.now(timezone.utc).isoformat())
                log(f"removal after taking management queued for action {rs['action_id']}")
    except Exception as e:
        log(f"removal follow-up FAILED {e}")
    for a in actions:
        if pending("remove", a["id"]) or pending("take", a["id"]):
            continue
        try:
            bid = a["bundle_id"]
            if bid.startswith("com.apple."):      # system apps: never ours to remove
                sender("--action-result", str(a["id"]), "fail", "system app: MDM cannot remove it")
                continue
            rs = load(REMOVE_STATE, {}).get(bid, {})
            plain_at = rs.get("plain_at")
            plain_recent = bool(plain_at) and datetime.now(timezone.utc) - datetime.fromisoformat(plain_at) < PLAIN_WINDOW
            sid = store_id(bid) if plain_recent else None
            if plain_recent and sid is not None:
                # a plain removal was already tried and the app is STILL installed (the server only asks
                # again when it is): take management first, then remove on a later run
                cid = enqueue_command(udid, key, take_request(sid))
                track(cid, {"kind": "take", "id": a["id"], "bundle": bid})
                log(f"take-management queued for action {a['id']}")
            else:
                queue_remove(udid, key, a["id"], bid, False)
                log(f"remove queued for action {a['id']}")
        except Exception as e:
            log(f"remove action {a['id']} FAILED {e}")
    h = hashlib.sha256("\n".join(sorted(blocked)).encode()).hexdigest()
    bs = load("block-state.json", {})
    fresh = bs.get("applied_at") and datetime.now(timezone.utc) - datetime.fromisoformat(bs["applied_at"]) < BLOCK_REFRESH
    if bs.get("hash") == h and fresh:
        return
    if not blocked and not bs.get("hash"):
        return                              # nothing blocked, nothing ever applied
    if d.get("supervised") is not True:     # the profile would install but enforce nothing
        why = "phone is not supervised: block list not enforced" if d.get("supervised") is False \
              else "supervision state unknown yet: block list not applied"
        rc, _, err = sender("--block-result", "fail", str(len(blocked)), why)   # server emails once
        log(f"block list not applied ({why}) rc={rc}")
        return
    if pending("block"):
        return
    try:
        cid = enqueue_command(udid, key, {"RequestType": "InstallProfile", "Payload": block_profile(blocked)})
        track(cid, {"kind": "block", "count": len(blocked), "hash": h})
        log(f"block list queued ({len(blocked)} apps)")
    except Exception as e:
        log(f"block list FAILED {e}")


def coalesce_snapshots():
    """Only the newest queued app_snapshot matters (the server diffs the latest list)."""
    if not os.path.isdir(OUTBOX):
        return
    snaps = []
    for f in sorted(os.listdir(OUTBOX)):
        if f.endswith(".json"):
            try:
                if json.load(open(os.path.join(OUTBOX, f))).get("type") == "app_snapshot":
                    snaps.append(f)
            except Exception:
                pass
    for f in snaps[:-1]:
        os.remove(os.path.join(OUTBOX, f))


def prune_sent(days=2):
    cutoff = time.time() - days * 86400
    if os.path.isdir(SENT):
        for f in os.listdir(SENT):
            p = os.path.join(SENT, f)
            if os.path.getmtime(p) < cutoff:
                os.remove(p)


def poller_was_down(now):
    """Record this run and say whether the PREVIOUS run was long ago. If the G11 itself was off or
    the poller stopped, the phone could not have been asked, so its silence is not evidence about
    the phone (the server's heartbeat alert already covers the G11 being down)."""
    prev = load(RUNMARK, {}).get("last_run_at")
    save(RUNMARK, {"last_run_at": now.isoformat()})
    return bool(prev) and now - datetime.fromisoformat(prev) > POLLER_DOWN_AFTER


def wait_for_answers(asked):
    """The phone normally answers within a couple of seconds, and the hook turns the answer
    into a snapshot in the outbox. Without this wait, that snapshot sat there until the NEXT
    poll five minutes later (install-to-email up to ~10 minutes). Wait briefly so it is
    delivered in THIS run. Gives up after ANSWER_WAIT: an unanswered phone is handled by the
    unreachable alert, and the next run delivers whatever arrives later."""
    deadline = time.time() + ANSWER_WAIT
    pending = dict(asked)
    while pending and time.time() < deadline:
        now_devices = load("devices.json", {})
        for udid, t in list(pending.items()):
            la = now_devices.get(udid, {}).get("last_apps_at")
            if la and datetime.fromisoformat(la) >= t:
                del pending[udid]
        if pending:
            time.sleep(0.5)
    return not pending


def last_contact(d):
    """Newest sign of life from the phone: an app list OR any other check-in the hook saw (it stamps
    last_seen on every acknowledgement, including the 'Idle' connect a push causes). 2026-11-24: a locked,
    idle iPhone connects on every push but cannot hand over its app list for 35-65 minutes; judging by the
    app list alone called a phone that WAS answering 'unreachable', then 'reachable again' 2 seconds later,
    every 5 minutes. A phone that really is off, out of signal or un-enrolled makes no contact at all, so it
    still goes unreachable after UNREACHABLE_AFTER. A stale app list from a reachable phone is covered by the
    server's separate 'app list is stale' alert (3 hours)."""
    best = None
    for k in ("last_apps_at", "last_seen"):
        v = d.get(k)
        if not v:
            continue
        try:
            t = datetime.fromisoformat(v)
        except Exception:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        if best is None or t > best:
            best = t
    return best.isoformat() if best else None


def main():
    key = api_key()
    devices = load("devices.json", {})
    now = datetime.now(timezone.utc)
    asked = {}                              # udid -> when we asked (whole seconds, like the hook's clock)
    was_down = poller_was_down(now)
    if was_down:
        log("the poller itself had not run for over 12 minutes; not judging the phone's silence this run")
    for udid, d in devices.items():
        if not d.get("enrolled"):
            continue
        # With a 5-minute cadence an offline phone would otherwise collect hundreds of
        # queued commands (and answer them all at once when it returns). Ask again only
        # once the last request was answered, or after AWAIT_REPOLL.
        ps = load(POLL_STATE, {})
        sent_at = ps.get(udid, {}).get("last_enqueue_at")
        answered = d.get("last_apps_at")
        awaiting = bool(sent_at) and now - datetime.fromisoformat(sent_at) < AWAIT_REPOLL and (
            not answered or datetime.fromisoformat(answered) < datetime.fromisoformat(sent_at))
        if awaiting and now - datetime.fromisoformat(sent_at) >= REPOLL_ON_CONTACT:
            try:
                seen = datetime.fromisoformat(d.get("last_seen") or "")
                if seen.tzinfo is None:
                    seen = seen.replace(tzinfo=timezone.utc)
            except Exception:
                seen = None
            if seen and seen > datetime.fromisoformat(sent_at):
                awaiting = False   # it IS connecting but has not answered: ask again (an offline phone still waits the full 30 minutes)
        if awaiting:
            # A request is already queued and unanswered. Do NOT queue another, but do NOT go quiet
            # either: wake the phone again now. (Staying silent for the whole 30 minutes made one
            # missed push look like 30 minutes of "unreachable", a false alert, when the phone
            # answered within seconds of the next ask.)
            try:
                log(f"push {udid[:8]}… -> {push(udid, key)} (previous request still unanswered)")
                asked[udid] = datetime.fromisoformat(sent_at)
            except Exception as e:
                log(f"push {udid[:8]}… FAILED {e}")
        else:
            try:
                log(f"enqueue {udid[:8]}… -> {enqueue(udid, key)}")
                try:        # battery rides along with the app-list request (same check-in); never blocks it
                    enqueue_command(udid, key, {"RequestType": "DeviceInformation", "Queries": ["BatteryLevel"]})
                except Exception as e:
                    log(f"battery query FAILED {e!r}")
                # whole seconds: the hook stamps last_apps_at in whole seconds, so a sub-second
                # answer must still count as an answer (microseconds would make it look unanswered)
                ps[udid] = dict(ps.get(udid, {}), last_enqueue_at=now.replace(microsecond=0).isoformat())
                save(POLL_STATE, ps)
                asked[udid] = now.replace(microsecond=0)
            except Exception as e:
                log(f"enqueue {udid[:8]}… FAILED {e}")
        last = last_contact(d)
        if last and not d.get("unreachable_reported"):
            if now - datetime.fromisoformat(last) > UNREACHABLE_AFTER and not was_down:
                emit({"type": "device_unreachable", "detected_at": now.replace(microsecond=0).isoformat(),
                      "window_start": last, "device": d.get("name", "Jonah iPhone"),
                      "reason": f"no contact from the phone since {last}"})
                d["unreachable_reported"] = True
                save("devices.json", devices)
                log(f"device {udid[:8]}… unreachable since {last}")
    if asked:
        got = wait_for_answers(asked)
        log("phone answered; delivering in this run" if got else f"no answer within {ANSWER_WAIT:g}s; next run will deliver it")
    # deliver queued events in order
    os.makedirs(SENT, exist_ok=True)
    coalesce_snapshots()
    prune_sent()
    queued = sorted(f for f in os.listdir(OUTBOX) if f.endswith(".json")) if os.path.isdir(OUTBOX) else []
    if queued and not os.access(SENDER, os.X_OK):
        log(f"{len(queued)} event(s) queued; sender {SENDER} not installed yet")
        return
    for f in queued:
        p = os.path.join(OUTBOX, f)
        r = subprocess.run([SENDER, open(p).read()], capture_output=True, text=True, timeout=60)
        if r.returncode in (0, 3):   # 0 delivered/queued by sender; 3 queued, needs a human (logged)
            os.replace(p, os.path.join(SENT, f))
            log(f"handed to sender {f} rc={r.returncode} {r.stdout.strip()[:80]} {r.stderr.strip()[:160]}")
        elif r.returncode == 2:      # sender rejected the event as malformed: park it, keep going
            os.makedirs(os.path.join(STATE, "bad"), exist_ok=True)
            os.replace(p, os.path.join(STATE, "bad", f))
            log(f"BAD event parked {f}: {r.stderr.strip()[:200]}")
        else:
            log(f"send FAILED {f} rc={r.returncode} {r.stderr.strip()[:200]}")
            break  # keep order; retry next run
    if os.access(SENDER, os.X_OK):
        rc, _, err = sender("--flush")      # anything the sender queued on an earlier blip
        if rc not in (0, 3):
            log(f"flush rc={rc} {err[:120]}")
    try:
        approvals(load("devices.json", {}), key)
    except Exception as e:
        log(f"approvals ERROR {e!r}")


def heartbeat():
    """Counts only. Server compares against its own clock (gone-quiet) and these
    figures (no phone enrolled / stale app lists)."""
    devices = load("devices.json", {})
    now = datetime.now(timezone.utc)
    enrolled = [d for d in devices.values() if d.get("enrolled")]
    ages, unlisted = [], 0
    for d in enrolled:
        t = d.get("last_apps_at")
        if t:
            ages.append(int((now - datetime.fromisoformat(t)).total_seconds()))
        else:
            unlisted += 1
    pending = len([f for f in os.listdir(OUTBOX) if f.endswith(".json")]) if os.path.isdir(OUTBOX) else 0
    info = {"enrolled": len(enrolled), "unlisted": unlisted,
            "stalest_apps_age_s": max(ages) if ages else None, "outbox_pending": pending}
    if not os.access(SENDER, os.X_OK):
        log("heartbeat skipped: sender not installed")
        return info
    r = subprocess.run([SENDER, "--heartbeat", json.dumps(info)], capture_output=True, text=True, timeout=60)
    log(f"heartbeat rc={r.returncode} {json.dumps(info)} {r.stderr.strip()[:160]}")
    return info


def report_battery(devices=None):
    """Hand the phone's last battery reading to the server (supabase/phone_battery.sql), once per reading. Evidence only: the server
    uses it to word the "phone went dark" email ("Phone dead") when the last reading was 5% or lower; it suppresses nothing."""
    devices = devices if devices is not None else load("devices.json", {})
    ps = load(POLL_STATE, {})
    now = datetime.now(timezone.utc)
    for udid, d in devices.items():
        if not d.get("enrolled") or d.get("battery") is None or not d.get("battery_at"):
            continue
        if ps.get(udid, {}).get("battery_reported_at") == d["battery_at"]:
            continue
        try:
            age = int((now - datetime.fromisoformat(d["battery_at"])).total_seconds())
        except ValueError:
            continue
        if age < 0 or age > 6 * 3600:
            continue
        if not os.access(SENDER, os.X_OK):
            log("battery report skipped: sender not installed")
            return
        rc, _, err = sender("--battery", str(int(d["battery"])), str(age))
        if rc == 0:
            ps[udid] = dict(ps.get(udid, {}), battery_reported_at=d["battery_at"])
            save(POLL_STATE, ps)
            log(f"battery {int(d['battery'])}% reported (read {age}s ago)")
        else:
            log(f"battery report FAILED rc={rc} {err[:120]}")
        return


def file_hash(path):
    try:
        with open(path, "rb") as f:
            return "sha256:" + hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None                          # missing = reported as missing, never skipped


FINDMY_DIR = os.environ.get("FM_DIR", "/opt/kev/findmy")  # same default as deploy/g11_findmy_install.sh
FINDMY_FILES = {"file:findmy_watcher.py": "eyeguard/findmy_watcher.py", "file:findmy_net.py": "eyeguard/net.py",
                "file:findmy_init.py": "eyeguard/__init__.py", "file:findmy_config.yaml": "config.yaml",
                "file:findmy_requirements.txt": "requirements.txt"}


def attestation():
    """What this G11 is actually running, as hashes only (no content). The SERVER compares
    this with the manifest Dad's CI published; see supabase/g11_attest.sql for exactly what
    that does and does not prove (the report is made on this machine, so it is evidence,
    not proof against root)."""
    here = os.path.dirname(os.path.abspath(SENDER))
    items = {"file:eg_report.py": file_hash(os.path.join(here, "eg_report.py")),
             "file:eg-report.sh": file_hash(os.path.join(here, "eg-report.sh")),
             "file:poll.py": file_hash(os.path.abspath(__file__)),
             "file:hook.py": file_hash(HOOK_PATH),
             "file:poke_listener.py": file_hash(os.path.join(here, "poke_listener.py"))}
    for key, rel in FINDMY_FILES.items():  # the server ignores items its latest manifest does not list
        items[key] = file_hash(os.path.join(FINDMY_DIR, rel))
    try:
        cur = subprocess.run([CRONTAB_CMD, "-l"], capture_output=True, text=True, timeout=20).stdout
    except Exception:
        cur = ""
    for key, needle in (("cron:poller", "poll.py"), ("cron:poke", "poke_listener.py"),
                        ("cron:findmy", "eyeguard.findmy_watcher")):
        lines = [l.strip() for l in cur.splitlines() if needle in l and not l.lstrip().startswith("#")]
        # exactly one live line per job is expected; none, or extras, hash to something no manifest has
        items[key] = ("sha256:" + hashlib.sha256(lines[0].encode()).hexdigest()) if len(lines) == 1 else \
            ("sha256:" + hashlib.sha256(("\n".join(sorted(lines)) + "\n#count=%d" % len(lines)).encode()).hexdigest())
    return {"items": items}


def send_attestation():
    rep = attestation()
    if not os.access(SENDER, os.X_OK):
        return rep
    r = subprocess.run([SENDER, "--attest", json.dumps(rep)], capture_output=True, text=True, timeout=60)
    log(f"attest rc={r.returncode} {r.stderr.strip()[:160]}")
    return rep


def lock():
    """One run at a time. A run that is still going when the next fires (slow network)
    makes the newer one exit quietly; the running one sends the heartbeat when done. A run
    that HANGS for 15 minutes is exactly what the server's silence alert is for."""
    os.makedirs(STATE, exist_ok=True)
    f = open(os.path.join(STATE, ".poll.lock"), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return None
    return f


if __name__ == "__main__":
    _lock = lock()
    if _lock is None:
        log("previous run still active; skipping")
        sys.exit(0)
    main()
    heartbeat()
    try:
        report_battery()                     # after the heartbeat so a failure here never blocks it
    except Exception as e:
        log(f"battery ERROR {e!r}")
    try:
        send_attestation()                   # after the heartbeat so a failure here never blocks it
    except Exception as e:
        log(f"attest ERROR {e!r}")
