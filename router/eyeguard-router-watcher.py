#!/usr/bin/env python3
"""Router watcher: a SEPARATE process from eyeguard-phone.py, because a check inside the watched program can be
removed by the same edit that disables it. Every check_seconds it asks:
  - does the installed phone monitor match the published release, and is it running?
  - for each optional component the published manifest lists: right files, running, enabled at boot?
  - who can log in to this router (fingerprints only; the server compares them with the approved list)
and reports through eg_router_watcher_heartbeat (server-stamped). If this stops, the server notices the silence.
The manifest lives on the server and only the partner publishes it, so editing a local file drops no requirement.
HTTPS goes through curl: the router's python3-light has no ssl module.
"""
from __future__ import annotations

import base64
import binascii
import glob
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.parse
from datetime import datetime, timezone

CONF_PATH = os.environ.get("EG_PHONE_CONF", "/etc/eyeguard/phone.json")
CONF = json.load(open(CONF_PATH))
API_KEY = CONF["api_key"]
SB = CONF["supabase_url"].rstrip("/")
VERSION = CONF.get("router_script_version", "unknown")
CHECK_SECONDS = int(CONF.get("router_watcher_check_seconds", 300))

WATCHED_SCRIPT = "/usr/bin/eyeguard-phone.py"
# Connection logger. Only file mtimes and `ps` are read, never its lines (they include Jada's phone).
CONNLOG_FILES = {"connlog.sh": "/usr/bin/connlog.sh", "connlog.init": "/etc/init.d/connlog"}
CONNLOG_DIR = CONF.get("connlog_dir", "/tmp/connlog")
CONNLOG_STALE_SECONDS = int(CONF.get("connlog_stale_seconds", 300))
JADA_CONF = "/etc/eyeguard/phone-jada.json"
JADA_INIT_NAME = "eyeguard-phone-jada.init"
JADA_INIT_PATH = "/etc/init.d/eyeguard-phone-jada"
DNSNET_FILES = {"eyeguard-dnsnet.py": "/usr/bin/eyeguard-dnsnet.py",
                "eyeguard-dnsnet.init": "/etc/init.d/eyeguard-dnsnet"}
DNSNET_INIT_NAME = "eyeguard-dnsnet.init"
DNSNET_STATS = CONF.get("dnsnet_stats_file", "/tmp/dnsnet-stats.json")
DNSNET_STALE_SECONDS = 300
CONNLOG_CONSECUTIVE = 2          # bad checks in a row before flagging (~10 min)
BOOT_GRACE_SECONDS = 600


def log(msg):
    print(f"[router-watcher] {msg}", flush=True)


# ---- server ------------------------------------------------------------------
_SB_RETRY_BACKOFF = (3, 9, 20)
_SB_FAILING = [False]


def _curl(args, timeout=15):
    try:
        return subprocess.run(["curl", "-s", "--max-time", str(timeout)] + args,
                              capture_output=True, text=True).stdout
    except Exception:
        return ""


def _curl_code(args, timeout=15):
    """-> (body, http status). Status 0 = no response, None = curl could not run."""
    try:
        p = subprocess.run(["curl", "-s", "--max-time", str(timeout), "-w", "\n%{http_code}"] + args,
                           capture_output=True, text=True)
    except Exception:
        return "", None
    body, _, code = p.stdout.rpartition("\n")
    return body, (int(code) if code.strip().isdigit() else None)


def _sb_headers():
    return ["-H", f"apikey: {API_KEY}", "-H", f"Authorization: Bearer {API_KEY}",
            "-H", "Content-Type: application/json"]


def _rpc(name: str, params: dict):
    """-> sent? Retries transient failures; two lost check-ins would raise a false "watcher stopped" email."""
    code = None
    for delay in (0,) + _SB_RETRY_BACKOFF:
        if delay:
            time.sleep(delay)
        _, code = _curl_code([f"{SB}/rest/v1/rpc/{name}"] + _sb_headers() + ["-X", "POST", "-d", json.dumps(params)])
        if code is not None and 200 <= code < 300:
            if _SB_FAILING[0]:
                log("supabase writes recovered")
                _SB_FAILING[0] = False
            return True
        if code is not None and 400 <= code < 500:
            break
    if not _SB_FAILING[0]:
        log(f"supabase write FAILING ({name}, last http={code}) -- next line is on recovery")
        _SB_FAILING[0] = True
    return False


def _post_flag(detail: str, what: str = "router connection log", title: str = "Router connection log"):
    body = {"flagged_at": datetime.now(timezone.utc).isoformat(), "verdict": "flagged",
            "reason": f"tamper: {what} -- {detail}", "app": "Router", "url": None, "window_title": title,
            "grade": "Likely", "risk": "high", "is_nudity": False}
    _, code = _curl_code([f"{SB}/rest/v1/flags"] + _sb_headers() + ["-X", "POST", "-d", json.dumps(body)])
    return code is not None and 200 <= code < 300


def _fetch_manifest() -> dict | None:
    """Published hashes for this release, or None (unpublished or unreachable is not tampering)."""
    out = _curl([f"{SB}/rest/v1/router_manifests?version=eq.{urllib.parse.quote(VERSION, safe='')}&select=manifest"]
                + _sb_headers())
    try:
        rows = json.loads(out)
    except Exception:
        return None
    return (rows[0].get("manifest") or {}).get("files") if rows else None


# ---- local facts ---------------------------------------------------------------
def _file_hash(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return "sha256:" + hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


def _script_hash() -> str | None:
    return _file_hash(WATCHED_SCRIPT)


def _ps() -> str | None:
    try:
        return subprocess.run(["ps", "w"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None                 # a failed lookup is never read as "not running"


def _uptime():
    try:
        with open("/proc/uptime") as f:
            return float(f.read().split()[0])
    except Exception:
        return None


def _enabled_at_boot(service):
    return bool(glob.glob(f"/etc/rc.d/S*{service}"))


def phone_instances(ps_out: str) -> tuple[bool, bool]:
    """-> (primary running, Jada's running). The primary has no --conf, so neither can mask the other."""
    lines = [line for line in ps_out.splitlines() if "eyeguard-phone.py" in line]
    return (any(JADA_CONF not in line and "--conf" not in line for line in lines),
            any(JADA_CONF in line for line in lines))


def _phone_process_running() -> bool | None:
    out = _ps()
    return None if out is None else phone_instances(out)[0]


# ---- health rules (pure: return problem strings; skipped just after a reboot) --
def _booting(uptime):
    return uptime is not None and uptime < BOOT_GRACE_SECONDS


def evaluate_connlog(running, newest_age, init_enabled, uptime):
    if _booting(uptime):
        return []
    problems = [] if running is not False else ["the connection logger is not running"]
    if newest_age is None:
        problems.append("the connection log has no files")
    elif newest_age > CONNLOG_STALE_SECONDS:
        problems.append(f"the connection log hasn't been written for {int(newest_age)}s")
    if not init_enabled:
        problems.append("the connection logger is not enabled at boot")
    return problems


def evaluate_jada(running, init_enabled, uptime):
    if _booting(uptime):
        return []
    problems = [] if running is not False else ["the monitor for Jada's phone is not running"]
    if not init_enabled:
        problems.append("the monitor for Jada's phone is not enabled at boot")
    return problems


def evaluate_dnsnet(running, init_enabled, stats_age, captures, expected, uptime):
    """stats_age/captures/expected are the daemon's own counters; what it observed is never read."""
    if _booting(uptime):
        return []
    problems = [] if running is not False else ["the network monitor is not running"]
    if not init_enabled:
        problems.append("the network monitor is not enabled at boot")
    if running is not False:
        if stats_age is None:
            problems.append("the network monitor has written no status")
        elif stats_age > DNSNET_STALE_SECONDS:
            problems.append(f"the network monitor has been silent for {int(stats_age)}s")
        elif captures is not None and expected and captures < expected:
            problems.append(f"only {captures} of {expected} network captures are running")
    return problems


def _connlog_inputs():
    out = _ps()
    running = None if out is None else "conntrack -E" in out and "connlog.sh" in out
    mtimes = []
    for f in glob.glob(os.path.join(CONNLOG_DIR, "log.*")):
        try:
            mtimes.append(os.stat(f).st_mtime)
        except OSError:
            pass
    return running, (time.time() - max(mtimes)) if mtimes else None, _enabled_at_boot("connlog"), _uptime()


def _dnsnet_inputs():
    out = _ps()
    running = None if out is None else "eyeguard-dnsnet.py" in out
    stats_age = captures = expected = None
    try:
        stats_age = time.time() - os.stat(DNSNET_STATS).st_mtime
        with open(DNSNET_STATS) as f:
            d = json.load(f)
        captures, expected = int(d.get("captures")), int(d.get("expected_captures"))
    except Exception:
        pass
    return running, _enabled_at_boot("eyeguard-dnsnet"), stats_age, captures, expected, _uptime()


def _jada_inputs():
    out = _ps()
    return None if out is None else phone_instances(out)[1], _enabled_at_boot("eyeguard-phone-jada"), _uptime()


# ---- optional components -------------------------------------------------------
# per component: bad checks in a row, and whether this outage has been flagged
_CONNLOG_BAD = [0]
_CONNLOG_ALERTED = [False]
_JADA_BAD = [0]
_JADA_ALERTED = [False]
_DNSNET_BAD = [0]
_DNSNET_ALERTED = [False]


def _check_component(manifest, required_key, label, files, problems_now, bad, alerted, **flag_names) -> bool:
    """Required only if the published manifest lists `required_key`. -> True if a file differs from the release
    (reported as script_tampered). Missing/not running/not enabled flags once per outage after two checks."""
    if not manifest or required_key not in manifest:
        return False
    tampered, problems = False, []
    for name, path in files.items():
        expected = manifest.get(name)
        if expected is None:
            continue
        live = _file_hash(path)
        if live is None:
            problems.append(f"{path} is missing")
        elif live != expected:
            tampered = True
            log(f"{name} hash mismatch: expected {expected}, got {live}")
    problems += problems_now()
    if not problems:
        bad[0], alerted[0] = 0, False
        return tampered
    bad[0] += 1
    log(f"{label} problems ({bad[0]}): {problems}")
    if bad[0] >= CONNLOG_CONSECUTIVE and not alerted[0]:
        alerted[0] = bool(_post_flag("; ".join(problems), **flag_names))
    return tampered


def _check_connlog(manifest) -> bool:
    return _check_component(manifest, "connlog.sh", "connlog", CONNLOG_FILES,
                            lambda: evaluate_connlog(*_connlog_inputs()),
                            _CONNLOG_BAD, _CONNLOG_ALERTED)


def _check_jada(manifest) -> bool:
    return _check_component(manifest, JADA_INIT_NAME, "jada-phone", {JADA_INIT_NAME: JADA_INIT_PATH},
                            lambda: evaluate_jada(*_jada_inputs()),
                            _JADA_BAD, _JADA_ALERTED, what="Jada's phone monitor", title="Jada's phone monitor")


def _check_dnsnet(manifest) -> bool:
    return _check_component(manifest, DNSNET_INIT_NAME, "network-monitor", DNSNET_FILES,
                            lambda: evaluate_dnsnet(*_dnsnet_inputs()),
                            _DNSNET_BAD, _DNSNET_ALERTED, what="network DNS/bypass monitor", title="Network monitor")


def _check_once() -> tuple[bool, bool]:
    """-> (script_tampered, process_down)."""
    manifest, live = _fetch_manifest(), _script_hash()
    expected = (manifest or {}).get("eyeguard-phone.py")
    tampered = bool(expected and live and expected != live)
    if tampered:
        log(f"script hash mismatch: expected {expected}, got {live}")
    # every component is checked every time (no short-circuit): each keeps its own count
    results = [check(manifest) for check in (_check_connlog, _check_jada, _check_dnsnet)]
    process_down = _phone_process_running() is False
    if process_down:
        log("eyeguard-phone.py is not running")
    return tampered or any(results), process_down


# ---- who can log in to this router (2026-12-10) -----------------------------
# Fingerprints only; Dad's server compares them with the list he approved (supabase/ssh_key_watch.sql).
# The two functions below are copies of eyeguard/ssh_watch.py (a test keeps them identical).
SSH_KEY_FILES = ("/etc/dropbear/authorized_keys", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys")

_KEY = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+/]+={0,2})(?=\s|$)")
def _short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def parse_line(line: str) -> str | None:
    """One authorized_keys line -> an entry, or None for a blank or comment line."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _KEY.search(line)
    if m:
        try:
            blob = base64.b64decode(m.group(2), validate=True)
        except (binascii.Error, ValueError):
            blob = b""
        if blob:
            fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            options = line[:m.start(1)].strip()
            return f"{m.group(1)} SHA256:{fp} opts:{_short(options.encode()) if options else 'none'}"
    return f"unparsed opts:{_short(line.encode())}"      # still a change if it appears


def ssh_facts(key_files=SSH_KEY_FILES) -> dict:
    keys = []
    for pattern in key_files:
        for path in sorted(glob.glob(pattern)):
            try:
                text = open(path, errors="replace").read()
            except OSError:
                keys.append(f"unreadable opts:{_short(path.encode())}")
                continue
            keys += [e for e in map(parse_line, text.splitlines()) if e]
    config = subprocess.run(["uci", "show", "dropbear"], capture_output=True, timeout=10, check=True).stdout
    return {"keys": sorted(set(keys)), "config": _short(config)}


def _report_ssh():
    try:
        _rpc("eg_ssh_report", {"p_source": "router", "p_info": ssh_facts()})
    except Exception as e:
        log(f"ssh report failed: {type(e).__name__}")


def run():
    log(f"active, checking every {CHECK_SECONDS}s (watched script version: {VERSION})")
    while True:
        try:
            script_tampered, process_down = _check_once()
            _rpc("eg_router_watcher_heartbeat", {"p_script_tampered": script_tampered, "p_process_down": process_down})
        except Exception as e:
            log(f"check raised {e!r} -- continuing")          # a bad check must never kill this daemon
        _report_ssh()
        time.sleep(CHECK_SECONDS)


if __name__ == "__main__":
    run()
