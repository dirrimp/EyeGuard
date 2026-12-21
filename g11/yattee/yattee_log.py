#!/usr/bin/env python3
"""Yattee request-log analyzer (runs on the G11, cron every minute). Stdlib only.

Reads ONLY the dedicated nginx access log in front of Yattee Server (format in docs/YATTEE-LOG-SPEC.md),
applies the router monitor's explicit_terms to search/extract arguments, counts downloads, and reports:
  * flags into public.flags (anon insert, same as the router monitor): the matched TERM and who, never the query,
  * a server-verified heartbeat (RPC eg_yattee_heartbeat, same device token as the MDM poller) with COUNTS only.
No agent reads the raw log: it is mode 640 and owned by a service user. Nothing here sends a query, a video id
or a title off the G11.

Why a canary: a log that silently stops being written looks exactly like "nobody watched anything". Each run
sends one request through nginx carrying a random nonce and checks that the nonce shows up in the log on the next
run. The heartbeat says whether that worked; the server alerts when it stays false or the heartbeat stops.
"""
import fcntl, json, os, re, secrets, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

CONF_PATH = os.environ.get("YATTEE_LOG_CONF", "/opt/kev/yattee/yattee-log.json")
FIELDS = {"t": "time", "ip": "ip", "m": "method", "p": "path", "s": "status", "b": "bytes", "q": "q", "x": "x", "pm": "pm", "c": "canary"}
VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def parse_line(line):
    """One tab-separated log line -> dict, or None if it is not ours. Field values are nginx-escaped
    ('\\x22' etc.) and percent-encoded; both are undone here."""
    rec = {}
    for part in line.rstrip("\n").split("\t"):
        k, sep, v = part.partition("=")
        if sep and k in FIELDS:
            rec[FIELDS[k]] = v
    if "path" not in rec or "ip" not in rec:
        return None
    for k in ("q", "x"):
        v = rec.get(k, "")
        v = re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), v)
        rec[k] = urllib.parse.unquote_plus(v)[:500]
    return rec


def term_hits(text, terms):
    t = (text or "").lower()
    return sorted({w for w in terms if re.search(r"\b" + re.escape(w) + r"\b", t)})


def is_download(rec):
    return rec["path"].startswith("/proxy/fast/") or rec.get("pm") == "download"


def download_id(rec):
    if rec["path"].startswith("/proxy/fast/"):
        return rec["path"].rsplit("/", 1)[-1][:64]
    m = re.match(r"^/api/v1/videos/([A-Za-z0-9_-]{6,64})$", rec["path"])
    return m.group(1) if m else None


def analyze(lines, conf, canary=None, already=None):
    """Pure. -> dict(rows=[flag rows], requests=int, downloads={label: n}, canary_seen=bool, unlisted=set(ips))."""
    clients, terms = conf.get("clients", {}), [t.lower() for t in conf.get("explicit_terms", [])]
    out = {"rows": [], "requests": 0, "downloads": {}, "canary_seen": False, "unlisted": set(), "dl_keys": []}
    seen_dl, seen_hit = set(already or ()), set()
    for line in lines:
        rec = parse_line(line)
        if not rec:
            continue
        if canary and rec.get("canary") == canary:
            out["canary_seen"] = True
            continue                                  # only OUR nonce is skipped; anyone adding a made-up eg_canary=
                                                      # argument to a real request is still counted and checked
        out["requests"] += 1
        ip = rec["ip"]
        label = clients.get(ip)
        if label is None:
            out["unlisted"].add(ip)
            label = "an unlisted address"
        if is_download(rec):
            vid = download_id(rec)
            key = (label, vid or rec["path"])
            if key not in seen_dl:
                seen_dl.add(key)
                out["dl_keys"].append(list(key))
                out["downloads"][label] = out["downloads"].get(label, 0) + 1
        for field in ("q", "x"):
            hits = term_hits(rec.get(field, ""), terms)
            if hits and (label, tuple(hits)) not in seen_hit:
                seen_hit.add((label, tuple(hits)))
                out["rows"].append({"verdict": "flagged", "app": "Network", "url": None, "grade": "Likely", "risk": "high",
                                    "is_nudity": False,
                                    "reason": f"net-signal: explicit term in a Yattee {'search' if field == 'q' else 'link'} "
                                              f"({', '.join(hits)}) from {label}",
                                    "window_title": f"Yattee request log: explicit term from {label}"})
    return out


def rows_for_downloads(downloads):
    return [{"verdict": "alert", "app": "Network", "url": None, "grade": "Possible", "risk": "low", "is_nudity": False,
             "reason": f"net-signal: Yattee download: {n} video(s) saved from {who} (ids are in the G11 log, offline viewing is only visible as the download)",
             "window_title": f"Yattee downloads from {who}: {n}"} for who, n in sorted(downloads.items())]


# ---- state, transport ---------------------------------------------------------

def _atomic(path, text):
    try:                                   # keep the last good copy (load_json falls back to it)
        if os.path.getsize(path) > 0:
            import shutil; shutil.copyfile(path, path + ".bak")
    except OSError:
        pass
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)


def load_json(path, default):
    """Missing file = first run (default). An unreadable file falls back to the last good copy (.bak)."""
    for cand in (path, path + ".bak"):
        try:
            return json.load(open(cand))
        except FileNotFoundError:
            if cand == path:
                return default
        except Exception:
            continue
    return default


def read_new(log_path, state):
    """New complete lines since the saved offset. Handles rotation (inode change or a shorter file) by reading the
    new file from the start; whatever the old file still held is read first if it can be (state keeps its inode)."""
    st = os.stat(log_path)
    off = state.get("offset", 0) if state.get("inode") == st.st_ino and st.st_size >= state.get("offset", 0) else 0
    with open(log_path, "rb") as f:
        f.seek(off)
        data = f.read()
    if not data.endswith(b"\n") and b"\n" in data:
        data = data[: data.rindex(b"\n") + 1]
    elif not data.endswith(b"\n"):
        data = b""
    state["inode"], state["offset"] = st.st_ino, off + len(data)
    return data.decode("utf-8", "replace").splitlines(), st


def _https(url):
    """Only https URLs are ever opened (urllib would also open file:// and ftp://)."""
    if not str(url).startswith("https://"):
        raise ValueError("only https URLs are allowed")
    return url


def _post(conf, path, body, headers=None, timeout=15):
    req = urllib.request.Request(_https(conf["supabase_url"].rstrip("/") + path), data=json.dumps(body).encode(), method="POST")
    req.add_header("apikey", conf["anon_key"]); req.add_header("Authorization", "Bearer " + conf["anon_key"])
    req.add_header("Content-Type", "application/json"); req.add_header("Prefer", "return=minimal")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status


def send_rows(conf, rows, post=_post):
    """Returns the rows that could not be sent (kept for the next run). A 4xx is dropped and logged (retrying cannot help)."""
    left = []
    for i, row in enumerate(rows):
        row = dict(row, flagged_at=datetime.now(timezone.utc).isoformat())
        try:
            post(conf, "/rest/v1/flags", row)
        except urllib.error.HTTPError as e:
            if e.code >= 500:
                left = rows[i:]; break
            log(conf, f"flag rejected http={e.code}: {row['reason'][:60]}")
        except Exception:
            left = rows[i:]; break
    return left


def heartbeat(conf, requests, downloads, canary_ok, lines_age_s, post=_post):
    info = {"requests": requests, "downloads": sum(downloads.values()), "canary_ok": bool(canary_ok),
            "log_age_s": lines_age_s}
    try:
        post(conf, "/rest/v1/rpc/eg_yattee_heartbeat", {"p_token": conf["device_token"], "p_info": info})
        return True
    except Exception as e:
        log(conf, f"heartbeat FAILED {e!r}")
        return False


def log(conf, msg):
    try:
        with open(conf.get("own_log", "/opt/kev/yattee/yattee-log.log"), "a") as f:
            f.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")
    except OSError:
        pass


def canary_request(conf, nonce):
    try:
        urllib.request.urlopen(_https(conf["canary_url"] + ("&" if "?" in conf["canary_url"] else "?") + "eg_canary=" + nonce), timeout=10).read(1)
    except Exception:
        pass       # a failing canary shows up as canary_ok=false; nginx or Yattee being down is exactly what it detects


def main(conf_path=CONF_PATH, post=_post, canary_fn=canary_request):
    conf = json.load(open(conf_path))
    sdir = conf.get("state_dir", "/opt/kev/yattee/state")
    os.makedirs(sdir, exist_ok=True)
    lock = open(os.path.join(sdir, "run.lock"), "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log(conf, "previous run still going; skipping this minute")     # two copies would read the same lines twice
        return 0
    sp = os.path.join(sdir, "state.json")
    state = load_json(sp, {})
    try:
        lines, st = read_new(conf["log_path"], state)
        log_age = int(time.time() - st.st_mtime)
    except OSError as e:
        log(conf, f"log unreadable {e!r}"); lines, log_age = [], -1
    day = datetime.now().strftime("%Y-%m-%d")
    if state.get("dl_day") != day:
        state["dl_day"], state["dl_seen"] = day, []        # a download is counted once per person per video per day,
    res = analyze(lines, conf, state.get("canary"), [tuple(k) for k in state["dl_seen"]])   # however many runs its Range requests span
    state["dl_seen"] = (state["dl_seen"] + res["dl_keys"])[-5000:]
    canary_ok = res["canary_seen"] if state.get("canary") else state.get("canary_ok", True)
    rows = load_json(os.path.join(sdir, "pending.json"), []) + res["rows"] + rows_for_downloads(res["downloads"])
    for ip in sorted(res["unlisted"]):
        day = datetime.now().strftime("%Y-%m-%d")
        if state.setdefault("unlisted_seen", {}).get(ip) != day:
            state["unlisted_seen"][ip] = day
            rows.append({"verdict": "alert", "app": "Network", "url": None, "grade": "Possible", "risk": "medium", "is_nudity": False,
                         "reason": f"net-signal: Yattee used from an address that is not on the monitored list ({ip})",
                         "window_title": f"Yattee request from unlisted address {ip}"})
    _atomic(os.path.join(sdir, "pending.json"), json.dumps(rows))       # saved BEFORE the offset moves
    nonce = secrets.token_hex(8)
    state["canary"], state["canary_ok"] = nonce, canary_ok
    _atomic(sp, json.dumps(state))
    left = send_rows(conf, rows, post)
    _atomic(os.path.join(sdir, "pending.json"), json.dumps(left))
    canary_fn(conf, nonce)
    heartbeat(conf, res["requests"], res["downloads"], canary_ok, log_age, post)
    return 0


if __name__ == "__main__":
    sys.exit(main())
