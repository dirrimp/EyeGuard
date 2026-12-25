#!/usr/bin/env python3
"""EyeGuard phone connector, run on the GL.iNet Flint 2 (OpenWrt, python3-light: standard library only).

The firewall forces plaintext DNS, so every lookup a phone makes crosses this router, at home or over WireGuard.
  capture    tcpdump on the phone's DNS        -> red explicit hits, green browsing trail
  bypass     SYNs to DoH providers / Tor guards -> red
  liveness   DNS, home ARP, WireGuard rx bytes  -> "phone went dark" + heartbeat
  AdGuard    its query log, after the fact      -> catch-all, and a tripwire if the log stops
  router     hardened settings re-checked       -> tamper flags
  connlog    destinations nothing resolved      -> counts only, never a flag

One file on purpose: the router watcher verifies this file's hash against the published release.
HTTPS goes through curl. Config: /etc/eyeguard/phone.json (see phone.config.example); `--conf <path>` runs a
second instance for another phone (argv, not env, because BusyBox ps shows only argv to the router watcher).
"""
import base64
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

CONF_PATH = os.environ.get("EG_PHONE_CONF", "/etc/eyeguard/phone.json")
if "--conf" in sys.argv[1:-1]:
    CONF_PATH = sys.argv[sys.argv.index("--conf") + 1]
CONF = json.load(open(CONF_PATH))
_get = CONF.get

# Per-device identity. Defaults are the first phone's. The server keys that phone's alert logic on reasons that
# START with "phone-", so any other device MUST set a reason_prefix.
DEVICE_APP = _get("device_app", "iPhone")
REASON_PREFIX = _get("reason_prefix", "")
HEARTBEAT_RPC = _get("heartbeat_rpc", "eg_phone_heartbeat")
DARK_VERDICT = _get("dark_verdict", "flagged")
SECONDARY = bool(_get("secondary_instance", False))     # skip the router-wide jobs the first instance does

API_KEY = CONF["api_key"]                               # public anon key only: no secret lives on the router
SB = CONF["supabase_url"].rstrip("/")
HOME_IP, HOME_IFACE = _get("home_ip", ""), _get("home_interface", "br-lan")
WG_IP, WG_IFACE, WG_PEER = _get("wg_ip", ""), _get("wg_interface", ""), _get("wg_peer", "")
TERMS = [t.lower() for t in _get("explicit_terms", [])]
NOISE = [n.lower() for n in _get("noise_domains", [])]
APP_MAP = {k.lower(): v for k, v in _get("app_map", {}).items()}

DARK = int(_get("dark_buffer_seconds", 30))
TRANSITION_GRACE = int(_get("transition_grace_seconds", 40))
GREEN_THROTTLE = int(_get("green_repeat_seconds", 900))
SLEEP_RELAY_TOKEN = _get("sleep_relay_token", "")
SLEEP_RELAY_PORT = int(_get("sleep_relay_port", 51900))
MDM_POKE_HOST = _get("mdm_poke_host", "")
MDM_POKE_PORT = int(_get("mdm_poke_port", 51902))
MDM_POKE_TOKEN = _get("mdm_poke_token", "")
MDM_POKE_AFTER = int(_get("mdm_poke_after_seconds", 75))
MDM_POKE_EVERY = int(_get("mdm_poke_every_seconds", 45))
MDM_POKE_ENABLED = bool(MDM_POKE_HOST and MDM_POKE_TOKEN) and not SECONDARY
HEARTBEAT_SECONDS = int(_get("heartbeat_seconds", 20))  # local dark detection cadence
REPORT_SECONDS = int(_get("report_seconds", 60))        # server report cadence (state changes report at once)
ROUTER_CHECK_SECONDS = int(_get("router_check_seconds", 300))
ROUTER_BASELINE_PATH = Path(_get("router_baseline_file", "/etc/eyeguard/router_baseline.json"))
TOR_RELAY_CACHE_PATH = Path(_get("tor_relay_cache_file", "/etc/eyeguard/tor_relays.json"))
TOR_REFRESH_SECONDS = int(_get("tor_refresh_seconds", 21600))
QUERYLOG_PATH = Path(_get("adguard_querylog_file", "/etc/AdGuardHome/data/querylog.json"))
QUERYLOG_MAX_LAG = int(_get("querylog_max_lag_seconds", 14400))   # AdGuard flushes in batches, so it lags
QUERYLOG_CHECK_SECONDS = int(_get("querylog_check_seconds", 120))
QUERYLOG_MISSING_THRESHOLD = int(_get("querylog_missing_threshold", 5))
QUERYLOG_MISSING_ALERTS = bool(_get("querylog_missing_alerts", False))
CONNLOG_DIR = Path(_get("connlog_dir", "/tmp/connlog"))
CONNLOG_EXCLUDED_IPS = set(_get("connlog_excluded_ips", ["10.1.0.5"]))
CONNLOG_WINDOW = int(_get("connlog_answer_window_seconds", 21600))
CONNLOG_SETTLE = int(_get("connlog_settle_seconds", 300))
CONNLOG_REPORT_SECONDS = int(_get("connlog_report_seconds", 3600))
CONNLOG_STATS_PATH = Path(_get("connlog_stats_file", "/tmp/connlog-stats.json"))


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def log(msg):
    print(f"[eyeguard-phone] {msg}", flush=True)


_LOCK = threading.Lock()
_STATE = {"last_activity": time.time(), "last_home_seen": time.time(), "last_wg_seen": time.time(), "last_rx": -1,
          "dark_alerted": False, "transition_grace_logged": False, "last_poke": 0.0, "poked_at": 0.0,
          "green_seen": {}}
_LAST_REPORT = {"active": None, "at": 0.0}             # None = report on the first pass


def _throttled(bucket, key, window):
    """True if `key` was already let through within `window` seconds."""
    now = time.time()
    with _LOCK:
        seen = _STATE.setdefault(bucket, {})
        if now - seen.get(key, 0) < window:
            return True
        seen[key] = now
    return False


# ---- server writes ----------------------------------------------------------
_SB_RETRY_BACKOFF = (3, 9, 20)
_SB_FAIL_STATE = {"failing": False}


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


def _sb_write(args, what):
    """POST with retries -> sent? A lost flag is a missed alert, so failures are retried and logged.
    4xx is permanent and not retried. Bounded to 45 s because dark detection shares a thread with this."""
    deadline, code = time.time() + 45, None
    for delay in (0,) + _SB_RETRY_BACKOFF:
        if delay:
            if time.time() + delay >= deadline:
                break
            time.sleep(delay)
        remaining = deadline - time.time()
        if remaining <= 1:
            break
        _, code = _curl_code(args, timeout=min(15, int(remaining)))
        if code is not None and 200 <= code < 300:
            with _LOCK:
                if _SB_FAIL_STATE["failing"]:
                    log(f"{now_iso()} supabase writes recovered")
                _SB_FAIL_STATE["failing"] = False
            return True
        if code is not None and 400 <= code < 500:
            break
    with _LOCK:                                        # log the transition only: the log partition is small
        if not _SB_FAIL_STATE["failing"]:
            log(f"{now_iso()} supabase write FAILING ({what}, last http={code}) -- next line is on recovery")
            _SB_FAIL_STATE["failing"] = True
    return False


def sb_post(path, row, prefer="return=minimal"):
    return _sb_write([f"{SB}{path}"] + _sb_headers()
                     + ["-H", f"Prefer: {prefer}", "-X", "POST", "-d", json.dumps(row)], path)


def sb_rpc(name, params):
    return _sb_write([f"{SB}/rest/v1/rpc/{name}"] + _sb_headers() + ["-X", "POST", "-d", json.dumps(params)], name)


def sb_phone_heartbeat(active):
    return sb_rpc(HEARTBEAT_RPC, {"p_active": active})   # the server stamps the time; there is none to forge


def flag(reason, title, verdict="flagged", app=None, red=None):
    """One row in the flags table. Grade and risk follow the verdict unless `red` says otherwise."""
    red = verdict != "clear" if red is None else red
    return sb_post("/rest/v1/flags", {
        "flagged_at": now_iso(), "verdict": verdict, "reason": reason, "app": app or DEVICE_APP,
        "url": None, "window_title": title, "grade": "Likely" if red else "Possible",
        "risk": "high" if red else "neutral", "is_nudity": False})


# ---- liveness signals -------------------------------------------------------
_LIVENESS_FAIL_STATE = {"wg": None, "ping": None}


def _liveness(signal_name, failure=None):
    """Log a signal going bad or recovering, once. A silently dead signal looks like a quiet phone."""
    with _LOCK:
        if _LIVENESS_FAIL_STATE[signal_name] == failure:
            return
        _LIVENESS_FAIL_STATE[signal_name] = failure
    log(f"{now_iso()} {signal_name} liveness signal " + (f"FAILING: {failure}" if failure else "recovered"))


def _run(cmd, timeout):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def home_ping_alive():
    """Is the phone on the home LAN? Read ARP state, not ICMP: a locked iPhone answers ARP but drops pings.
    The ping only forces a fresh ARP probe."""
    if not HOME_IP:
        return False
    try:
        _run(["ping", "-c", "1", "-W", "1", HOME_IP], 3)
        out = _run(["ip", "neigh", "show", HOME_IP], 3).stdout
        _liveness("ping")
        return "REACHABLE" in out or "DELAY" in out
    except Exception as ex:
        _liveness("ping", f"{type(ex).__name__}: {ex}")
        return False


def wg_rx_bytes():
    """Bytes received from the phone's WireGuard peer (keepalives climb even while it sleeps), or None."""
    if not WG_IFACE:
        return None
    try:
        proc = _run(["awg", "show", WG_IFACE, "transfer"], 5)
        if proc.returncode != 0:
            raise RuntimeError(f"awg show exited {proc.returncode}: {proc.stderr.strip()}")
    except Exception as ex:
        _liveness("wg", f"{type(ex).__name__}: {ex}")
        return None
    counts = [int(c[1]) for c in (line.split("\t") for line in proc.stdout.splitlines())
              if len(c) >= 3 and c[1].strip().isdigit() and (not WG_PEER or c[0].strip() == WG_PEER)]
    if not counts:
        _liveness("wg", f"no peer matching wg_peer={WG_PEER!r} in 'awg show {WG_IFACE} transfer' output")
        return None
    _liveness("wg")
    return sum(counts)


# ---- classification ---------------------------------------------------------
# tcpdump -nn: "...: 36802+ Type65? ocsp2.apple.com. (33)" (any query type)
QUERY_RE = re.compile(r"\d+\+\s+\S+\?\s+(\S+)\.\s+\(\d+\)")


def base_domain(name):
    return ".".join((name or "").rstrip(".").lower().split(".")[-2:])


def is_noise(domain):
    """Reverse DNS, mDNS, iOS captive-portal probes and configured telemetry."""
    if domain in ("arpa", "local", "lan") or domain.endswith((".arpa", ".local", ".lan", ".invalid")):
        return True
    return any(n in domain for n in NOISE)


def app_name(domain):
    return next((app for key, app in APP_MAP.items() if key in domain), None)


def classify(raw_name):
    """-> (verdict, reason, label), or None to skip. An explicit query is red even if AdGuard blocked it:
    the attempt is the signal."""
    domain = base_domain(raw_name)
    if not domain or is_noise(domain):
        return None
    label = app_name(domain) or domain
    if any(re.search(r"\b" + re.escape(t) + r"\b", domain) for t in TERMS):
        return ("flagged", f"phone-signal: explicit domain {domain}", label)
    return ("clear", f"phone: {label}", label)


def _handle_query(raw_name, suffix=""):
    c = classify(raw_name)
    if not c:
        return
    verdict, reason, label = c
    if verdict == "clear" and _throttled("green_seen", label, GREEN_THROTTLE):
        return
    flag(REASON_PREFIX + reason + suffix, label, verdict)


# ---- tcpdump streams --------------------------------------------------------
_CHILDREN = set()
# procd signals only python, so captures are tracked and killed on stop, and leftovers reaped at start.
_CAPTURE_SHAPES = ("udp src port 53 and dst host", "udp dst port 53 and src host", "tcp and src host")


def _spawn_tcpdump(iface, filt):
    proc = subprocess.Popen(["tcpdump", "-i", iface, "-l", "-nn", filt], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, bufsize=1)
    with _LOCK:
        _CHILDREN.difference_update([c for c in _CHILDREN if c.poll() is not None])
        _CHILDREN.add(proc)
    return proc


def _terminate_children(signum=None, frame=None):
    with _LOCK:
        kids = list(_CHILDREN)
    for k in kids:
        try:
            k.terminate()
        except Exception:
            pass
    os._exit(0)


def reap_orphan_captures(proc_root="/proc", kill=os.kill):
    """Kill this script's captures left under init by a crash or SIGKILL; never anyone else's tcpdump."""
    killed = []
    try:
        pids = [d for d in os.listdir(proc_root) if d.isdigit()]
    except OSError:
        return killed
    for pid in pids:
        try:
            with open(f"{proc_root}/{pid}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
            with open(f"{proc_root}/{pid}/cmdline") as f:
                cmd = f.read().split("\0")
        except (OSError, ValueError, IndexError):
            continue
        line = " ".join(cmd)
        if (ppid == 1 and os.path.basename(cmd[0]) == "tcpdump" and " -l -nn " in line
                and any(shape in line for shape in _CAPTURE_SHAPES)):
            try:
                kill(int(pid), signal.SIGTERM)
                killed.append(int(pid))
            except OSError:
                pass
    return killed


def _stream(what, iface, filt, on_line):
    """Run a capture forever, restarting it if it exits (interface flap, transient error)."""
    while True:
        try:
            proc = _spawn_tcpdump(iface, filt)
            for line in proc.stdout:
                on_line(line)
            proc.wait()
        except Exception as ex:
            log(f"{what}({iface}) {type(ex).__name__}: {ex}")
        time.sleep(5)


def _mark_alive(source):
    with _LOCK:
        now = time.time()
        _STATE["last_activity"] = _STATE["last_home_seen" if source == "home" else "last_wg_seen"] = now


# (client, base domain) -> when the wire saw it, so the AdGuard reader does not flag the same query twice.
_WIRE_SEEN: dict = {}
_WIRE_SEEN_TTL = 3 * 3600


def _wire_seen_record(client, raw_name, now=None):
    now = now or time.time()
    with _LOCK:
        _WIRE_SEEN[(client, base_domain(raw_name))] = now
        if len(_WIRE_SEEN) > 5000:
            for k in [k for k, t in _WIRE_SEEN.items() if now - t > _WIRE_SEEN_TTL]:
                del _WIRE_SEEN[k]


def _wire_seen_recently(client, raw_name, now=None):
    now = now or time.time()
    with _LOCK:
        t = _WIRE_SEEN.get((client, base_domain(raw_name)))
    return t is not None and now - t <= _WIRE_SEEN_TTL


def capture_loop(iface, host_ip, source):
    def on_line(line):
        _mark_alive(source)                            # any packet proves the phone is up
        m = QUERY_RE.search(line)
        if m:
            _wire_seen_record(host_ip, m.group(1))
            QUERYLOG_XCHECK.record_wire(time.time(), host_ip, m.group(1))
            _handle_query(m.group(1))
    _stream("capture", iface, f"udp dst port 53 and src host {host_ip}", on_line)


# ---- bypass detection: DoH and Tor ------------------------------------------
# The firewall rejects known DoH providers; the SYN still crosses the wire, so an attempt stays visible even if
# a rule is lost. Keep the list in step with the Block-DoH-Providers rules. Self-hosted DoH is not caught.
DOH_IPS = [
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10",
    "149.112.112.112", "149.112.112.10", "208.67.222.222", "208.67.220.220",
    "208.67.222.123", "208.67.220.123", "94.140.14.14", "94.140.15.15",
    "185.228.168.9", "185.228.169.9",
]
SYN_DST_RE = re.compile(r"IP \S+ > (\d+\.\d+\.\d+\.\d+)\.\d+:")
_BYPASS_THROTTLE = 300                                  # one flag per IP per burst of SYN retries
# Tor hides the sites from DNS, but the first hop must be a public Guard relay. Bridges are not caught.
_TOR_LOCK = threading.Lock()
_TOR_STATE = {"ips": set()}


def _syn_filter(host_ip):
    return f"tcp and src host {host_ip} and dst port 443 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"


def _handle_doh_attempt(ip):
    if not _throttled("doh_seen", ip, _BYPASS_THROTTLE):
        flag(REASON_PREFIX + f"phone-signal: DNS-over-HTTPS bypass attempt to {ip}", f"DoH attempt: {ip}")


def _handle_tor_attempt(ip):
    if not _throttled("tor_seen", ip, _BYPASS_THROTTLE):
        flag(REASON_PREFIX + f"phone-signal: Tor connection to guard relay {ip}", f"Tor guard relay: {ip}")


def doh_syn_loop(iface, host_ip):
    def on_line(line):
        m = SYN_DST_RE.search(line)
        if m:
            _handle_doh_attempt(m.group(1))
    hosts = " or ".join(f"host {ip}" for ip in DOH_IPS)
    _stream("doh_syn", iface, f"{_syn_filter(host_ip)} and ({hosts})", on_line)


def tor_syn_loop(iface, host_ip):
    def on_line(line):                                 # thousands of relays: match here, not in the BPF filter
        m = SYN_DST_RE.search(line)
        if m:
            with _TOR_LOCK:
                hit = m.group(1) in _TOR_STATE["ips"]
            if hit:
                _handle_tor_attempt(m.group(1))
    _stream("tor_syn", iface, _syn_filter(host_ip), on_line)


def _load_tor_cache():
    try:
        return set(json.loads(TOR_RELAY_CACHE_PATH.read_text()).get("ips", []))
    except Exception:
        return set()


def _fetch_tor_guard_ips():
    """Current Guard relay IPv4 addresses, or None (keep the last good list)."""
    try:
        data = json.loads(_curl(["https://onionoo.torproject.org/summary?type=relay&running=true&flag=Guard"],
                                timeout=30))
        ips = {a for relay in data.get("relays", []) for a in relay.get("a", []) if a and not a.startswith("[")}
        return ips or None
    except Exception as ex:
        log(f"tor relay fetch {type(ex).__name__}: {ex}")
        return None


def tor_refresh_loop():
    with _TOR_LOCK:
        _TOR_STATE["ips"] = _load_tor_cache()
    log(f"tor relay cache loaded: {len(_TOR_STATE['ips'])} IPs")
    while True:
        fresh = _fetch_tor_guard_ips()
        if fresh:                                      # a failed refresh never blanks the list
            with _TOR_LOCK:
                _TOR_STATE["ips"] = fresh
            try:
                TOR_RELAY_CACHE_PATH.write_text(json.dumps({"ips": sorted(fresh)}))
            except Exception:
                pass
            log(f"tor relay list refreshed: {len(fresh)} IPs")
        time.sleep(TOR_REFRESH_SECONDS)


# ---- liveness and heartbeat -------------------------------------------------
def _evaluate_liveness(state, now, ping_ok, rx, dark, grace):
    """Pure. Alive if ANY of DNS, home ARP or WireGuard rx is fresh. Returns (fire_dark, dark_secs, active, log_line).

    Leaving home silences all three until the tunnel connects, so while the last confirmation was a HOME one the
    threshold is dark+grace. A phone already away gets no grace."""
    if ping_ok:
        state["last_activity"] = state["last_home_seen"] = now
    if rx is not None:
        if rx > state["last_rx"]:
            state["last_activity"] = state["last_wg_seen"] = now
        state["last_rx"] = rx
    dark_secs = now - state["last_activity"]
    left_home = state["last_home_seen"] > state["last_wg_seen"] and now - state["last_home_seen"] <= dark + grace
    threshold = dark + grace if left_home else dark
    fire_dark = dark_secs > threshold and not state["dark_alerted"]
    if fire_dark:
        state["dark_alerted"] = True
    elif dark_secs <= dark:
        state["dark_alerted"] = False

    line, in_grace = None, left_home and dark < dark_secs <= threshold
    if in_grace and not state["transition_grace_logged"]:
        line = (f"[eyeguard-phone] {now_iso()} phone-dark threshold extended to {threshold}s (left home "
                f"{int(now - state['last_home_seen'])}s ago, no WG confirmation yet) -- would have fired at the "
                f"normal {dark}s")
    state["transition_grace_logged"] = in_grace
    return fire_dark, dark_secs, not state["dark_alerted"], line


def _should_poke(state, now, dark_secs, after, every):
    """Pure. Ask for an MDM wake push? iOS suspends the tunnel on a locked phone; a push wakes it. This only
    sends a wake: it never touches the threshold or the flag, so a really dead phone alerts at the same moment."""
    if state.get("dark_alerted") or dark_secs < after or now - state.get("last_poke", 0.0) < every:
        return False
    state["last_poke"] = state["poked_at"] = now
    return True


def _poke_followup(state, now):
    """Pure. One log line per poke saying whether the phone answered."""
    poked = state.get("poked_at", 0.0)
    if not poked:
        return None
    if state["last_activity"] > poked:
        msg = f"ANSWERED: phone active {int(state['last_activity'] - poked)}s after the poke"
    elif now - poked > 120:
        msg = "NOT answered within 120s"
    else:
        return None
    state["poked_at"] = 0.0
    return f"[eyeguard-phone] {now_iso()} mdm wake poke {msg}"


def send_mdm_poke(dark_secs):
    """One UDP datagram to the G11's poke listener. Best effort: never raises or blocks."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.sendto(json.dumps({"token": MDM_POKE_TOKEN, "silent": int(dark_secs)}).encode(),
                        (MDM_POKE_HOST, MDM_POKE_PORT))
        log(f"{now_iso()} mdm wake poke sent (silent {int(dark_secs)}s)")
    except Exception as e:
        log(f"{now_iso()} mdm wake poke failed: {e!r}")


def _dark_context(state, now, ping_ok, dark_secs, dark, grace):
    """Pure, log only: which signal was last alive when a dark flag fired."""
    home_age, wg_age = now - state["last_home_seen"], now - state["last_wg_seen"]
    home_last = state["last_home_seen"] > state["last_wg_seen"]
    left_home = home_last and home_age <= dark + grace
    return (f"last={'home' if home_last else 'wg'} home_age={int(home_age)}s wg_age={int(wg_age)}s ping_ok={ping_ok} "
            f"grace_applied={left_home} dark_secs={int(dark_secs)} threshold={dark + grace if left_home else dark}")


def _dark_probe():
    """Log only: ARP state and handshake age at the moment of a dark flag. Never raises."""
    neigh = hs = "unknown"
    try:
        if HOME_IP:
            out = _run(["ip", "neigh", "show", HOME_IP], 3).stdout.split()
            neigh = out[-1] if out else "none"
    except Exception as ex:
        neigh = f"error:{type(ex).__name__}"
    try:
        if WG_IFACE and WG_PEER:
            for line in _run(["awg", "show", WG_IFACE, "latest-handshakes"], 5).stdout.splitlines():
                pk, _, ts = line.partition("\t")
                if pk == WG_PEER and ts.strip().isdigit():
                    hs = "never" if int(ts) == 0 else f"{int(time.time() - int(ts))}s"
    except Exception as ex:
        hs = f"error:{type(ex).__name__}"
    return f"neigh={neigh} handshake_age={hs}"


def heartbeat_loop():
    while True:
        rx, ping_ok = wg_rx_bytes(), home_ping_alive()
        poke, poke_line = False, None
        with _LOCK:
            tick = time.time()
            fire_dark, dark_secs, active, line = _evaluate_liveness(_STATE, tick, ping_ok, rx, DARK, TRANSITION_GRACE)
            if MDM_POKE_ENABLED:
                poke_line = _poke_followup(_STATE, tick)
                poke = _should_poke(_STATE, tick, dark_secs, MDM_POKE_AFTER, MDM_POKE_EVERY)
        for out in (line, poke_line):
            if out:
                print(out, flush=True)
        if poke:
            send_mdm_poke(dark_secs)
        if fire_dark:
            try:                                       # diagnostics must never block or change the flag
                with _LOCK:
                    ctx = _dark_context(_STATE, tick, ping_ok, dark_secs, DARK, TRANSITION_GRACE)
                log(f"{now_iso()} dark-context: {ctx} {_dark_probe()}")
            except Exception as ex:
                log(f"{now_iso()} dark-context failed: {ex!r}")
            flag(REASON_PREFIX + f"phone-dark: silent for {int(dark_secs)}s (VPN off / phone off / no signal)",
                 "phone went dark", DARK_VERDICT, red=True)
        now = time.time()
        if active != _LAST_REPORT["active"] or now - _LAST_REPORT["at"] >= REPORT_SECONDS:
            if sb_phone_heartbeat(active):             # only a confirmed send advances the throttle
                _LAST_REPORT.update(active=active, at=now)
        time.sleep(HEARTBEAT_SECONDS)


# ---- router settings tamper evidence ----------------------------------------
def _uci_show(pkg):
    try:
        return _run(["uci", "show", pkg], 5).stdout
    except Exception:
        return ""


def _parse_uci_show(text):
    """{'pkg.section': {option: value}}. Sections are later matched by name, never by index."""
    sections = {}
    for line in text.splitlines():
        key, sep, val = line.strip().partition("=")
        if not sep:
            continue
        val, parts = val.strip().strip("'"), key.split(".")
        if len(parts) >= 3:
            sections.setdefault(".".join(parts[:2]), {})[".".join(parts[2:])] = val
        elif len(parts) == 2:
            sections.setdefault(key, {})["_type"] = val
    return sections


def _find(sections, key, val):
    return next((o for o in sections.values() if o.get(key) == val), {})


def _adguard_config():
    try:
        return Path("/etc/AdGuardHome/config.yaml").read_text()
    except Exception:
        return None


def parse_querylog_config(text):
    """True if AdGuard logs everything to file; None if its querylog block cannot be read (treated as drift)."""
    m = re.search(r"^querylog:\s*\n((?:[ \t]+.*\n?|\n)*)", text or "", re.MULTILINE)
    if not m:
        return None

    def val(key):
        mm = re.search(r"^[ \t]+" + key + r":\s*(\S.*?)\s*$", m.group(1), re.MULTILINE)
        return mm.group(1) if mm else None

    nothing_ignored = bool(re.search(r"^[ \t]+ignored:\s*\[\s*\]\s*$", m.group(1), re.MULTILINE))
    return (val("enabled") == "true" and val("file_enabled") == "true"
            and val("ignored_enabled") in ("false", None) and nothing_ignored)


def _wg_peer_pubkeys():
    try:
        lines = _run(["awg", "show", "wgserver", "dump"], 5).stdout.splitlines()
    except Exception:
        return None
    return sorted(line.split("\t")[0] for line in lines[1:] if line.strip()) if lines else None


def router_snapshot():
    fw, db, cloud, uh = (_parse_uci_show(_uci_show(p)) for p in ("firewall", "dropbear", "gl-cloud", "uhttpd"))
    agh = _adguard_config()
    protection = re.search(r"^\s*protection_enabled:\s*(true|false)", agh or "", re.MULTILINE)
    ssh = db.get("dropbear.main", {})
    return {
        "adguard_protection_enabled": protection.group(1) if protection else None,
        "adguard_querylog_ok": parse_querylog_config(agh),
        "block_dot_ok": _find(fw, "name", "Block-DoT").get("target") == "REJECT",
        "wan_input_policy": _find(fw, "name", "wan").get("input"),
        "dropbear_password_auth": ssh.get("PasswordAuth"),
        "dropbear_root_password_auth": ssh.get("RootPasswordAuth"),
        "goodcloud_enabled": next(iter(cloud.values()), {}).get("enable"),
        "uhttpd_has_http_listener": "listen_http" in uh.get("uhttpd.main", {}),
        "wg_peers": _wg_peer_pubkeys(),
    }


# (snapshot key, hardened value, what to say). Compared with these fixed values, never with a local file
# someone with a shell could edit.
_ROUTER_INVARIANTS = [
    ("adguard_protection_enabled", "true", "AdGuard protection was disabled"),
    ("adguard_querylog_ok", True, "AdGuard query logging was disabled, filtered or its file log turned off "
                                  "(EyeGuard's DNS-log view is blind)"),
    ("block_dot_ok", True, "the Block-DoT firewall rule was removed/weakened (DNS-over-TLS can now bypass filtering)"),
    ("wan_input_policy", "DROP", "the WAN firewall default-deny policy changed"),
    ("dropbear_password_auth", "off", "SSH password authentication was re-enabled (was key-only)"),
    ("dropbear_root_password_auth", "off", "SSH root password authentication was re-enabled (was key-only)"),
    ("goodcloud_enabled", "0", "GoodCloud remote management was re-enabled"),
    ("uhttpd_has_http_listener", False, "an insecure HTTP admin listener was added (was HTTPS-only)"),
]


def _router_tamper_flag(detail):
    flag(f"tamper: router config changed -- {detail}", "Router configuration changed", app="Router")


def router_check_loop():
    try:
        baseline = json.loads(ROUTER_BASELINE_PATH.read_text())     # WireGuard peers only: they do change
    except Exception:
        baseline = None
    alerted = set()                                    # de-duplication only, not a security boundary
    while True:
        try:
            current = router_snapshot()
            for key, expected, detail in _ROUTER_INVARIANTS:
                if current.get(key) == expected:
                    alerted.discard(key)
                elif key not in alerted:
                    _router_tamper_flag(detail)
                    alerted.add(key)
            now, was = current.get("wg_peers"), (baseline or {}).get("wg_peers")
            if now is not None and was is not None:
                for pk in set(now) - set(was):
                    _router_tamper_flag(f"a new WireGuard peer was added ({pk[:12]}...)")
                for pk in set(was) - set(now):
                    _router_tamper_flag(f"a WireGuard peer was removed ({pk[:12]}...)")
            baseline = current
            ROUTER_BASELINE_PATH.write_text(json.dumps(baseline))
        except Exception as ex:
            log(f"router_check {type(ex).__name__}: {ex}")
        time.sleep(ROUTER_CHECK_SECONDS)


# ---- AdGuard query log: second view of the phone's DNS ----------------------
class QueryLogTailer:
    """Follow a log by offset: start at the end, survive rotation and truncation, hold partial lines."""

    def __init__(self, path):
        self.path = Path(path)
        self._fh = None
        self._buf = b""
        self._opened_before = False

    def _open(self, from_start):
        self._fh = open(self.path, "rb")
        if not from_start:
            self._fh.seek(0, os.SEEK_END)
        self._buf = b""
        self._opened_before = True

    def poll(self):
        if self._fh is None:
            try:
                self._open(from_start=self._opened_before)    # a file that appears later is all new
            except OSError:
                self._opened_before = True
                return []
        while True:
            chunk = self._fh.read(1 << 20)
            if not chunk:
                break
            self._buf += chunk
        *lines, self._buf = self._buf.split(b"\n")
        out = [line for line in lines if line.strip()]
        try:
            st = os.stat(self.path)
            replaced = st.st_ino != os.fstat(self._fh.fileno()).st_ino or st.st_size < self._fh.tell()
        except OSError:
            return out                                 # briefly absent mid-rotation
        if replaced:
            self._fh.close()
            try:
                self._open(from_start=True)
            except OSError:
                self._fh = None
        return out


def parse_querylog_line(raw):
    """-> (epoch, client ip, name) or None."""
    try:
        d = json.loads(raw)
        qh, ip, t = d["QH"], d["IP"], d["T"]
    except Exception:
        return None
    if not qh or not ip:
        return None
    try:                                               # AdGuard trims fraction zeros: pad to 6
        t = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], t.replace("Z", "+00:00"), count=1)
        ts = datetime.fromisoformat(t).timestamp()
    except Exception:
        ts = time.time()                               # never drop a query over a timestamp
    return ts, ip, qh


class QueryLogCrossCheck:
    """Pure (time injected). Stalled: the log never reached an overdue wire query. Missing: it passed it by."""

    def __init__(self, max_lag, slack=120, missing_threshold=5, cap=20000):
        self.max_lag, self.slack = max_lag, slack
        self.missing_threshold, self.cap = missing_threshold, cap
        self._lock = threading.Lock()
        self._pending = []          # wire queries waiting for the log: (ts, client, name)
        self._log = {}              # (client, name) -> [ts]
        self._last_log_t = {}       # client -> newest entry
        self._any_entry_t = 0.0     # diagnostics only
        self._any_read_at = 0.0

    @staticmethod
    def _norm(raw_name):
        return (raw_name or "").rstrip(".").lower()

    def record_wire(self, ts, client, raw_name):
        d = self._norm(raw_name)    # the full name: a dropped subdomain must not hide behind a logged sibling
        if not d or is_noise(base_domain(d)):
            return
        with self._lock:
            self._pending.append((ts, client, d))
            del self._pending[: max(0, len(self._pending) - self.cap)]

    def record_log(self, ts, client, raw_name):
        d = self._norm(raw_name)
        if not d:
            return
        with self._lock:
            self._log.setdefault((client, d), []).append(ts)
            self._last_log_t[client] = max(ts, self._last_log_t.get(client, 0))

    def note_any(self, entry_ts, read_at):
        with self._lock:
            self._any_entry_t = max(entry_ts, self._any_entry_t)
            self._any_read_at = read_at

    def oldest_pending(self, now):
        with self._lock:
            return int(now - min(t for t, _, _ in self._pending)) if self._pending else 0

    def diagnostics(self, now):
        """Numbers only, no names: did the whole file stop, or only the phone's entries?"""
        try:
            oldest = self.oldest_pending(now)
            with self._lock:
                pend = len(self._pending)
                phone_t = max(self._last_log_t.values(), default=0.0)
                any_entry = int(now - self._any_entry_t) if self._any_entry_t else -1
                any_read = int(now - self._any_read_at) if self._any_read_at else -1
                held = sum(len(v) for v in self._log.values())
            phone = int(now - phone_t) if phone_t else -1
            f = lambda v: "never seen" if v < 0 else f"{v}s"
            return (f"diagnostic: {pend} phone queries waiting (oldest {oldest}s); newest log entry from any device "
                    f"is {f(any_entry)} old; newest phone entry in the log is {f(phone)}{'' if phone < 0 else ' old'} "
                    f"({held} phone entries held); the log file last gained lines {f(any_read)} ago")
        except Exception:
            return "diagnostic unavailable"

    def evaluate(self, now):
        stalled, missing, keep = {}, [], []
        with self._lock:
            for ts, client, d in self._pending:
                if now - ts <= self.max_lag:
                    keep.append((ts, client, d))
                elif self._last_log_t.get(client) is None or self._last_log_t[client] < ts - self.slack:
                    stalled[client] = max(stalled.get(client, 0), now - ts)
                    keep.append((ts, client, d))
                elif not any(abs(t - ts) <= self.slack for t in self._log.get((client, d), ())):
                    missing.append((client, d))
            self._pending = keep
            horizon = now - 2 * self.max_lag - self.slack
            self._log = {k: kept for k, v in self._log.items() if (kept := [t for t in v if t >= horizon])}
        return {"stalled": sorted(stalled.items()), "missing": missing}


QUERYLOG_XCHECK = QueryLogCrossCheck(QUERYLOG_MAX_LAG, missing_threshold=QUERYLOG_MISSING_THRESHOLD)


def _querylog_flag(detail):
    flag(f"tamper: AdGuard DNS log -- {REASON_PREFIX}{detail}", "AdGuard DNS log health", app="Router")


def querylog_loop():
    clients = {ip for ip in (HOME_IP, WG_IP) if ip}
    tailer = QueryLogTailer(QUERYLOG_PATH)
    while True:
        try:
            for raw in tailer.poll():
                parsed = parse_querylog_line(raw)
                if not parsed:
                    continue
                ts, ip, qname = parsed
                QUERYLOG_XCHECK.note_any(ts, time.time())
                if ip in clients:
                    QUERYLOG_XCHECK.record_log(ts, ip, qname)
                    connlog_answers_from_querylog(ip, raw)
                    if not _wire_seen_recently(ip, qname):
                        _handle_query(qname, suffix=" (via AdGuard log, after the fact)")
                elif ip in CONNLOG_IPMAP:              # a connlog device that is not this phone: answers only
                    connlog_answers_from_querylog(ip, raw)
        except Exception as ex:
            log(f"querylog_reader {type(ex).__name__}: {ex}")
        time.sleep(15)


def querylog_watch_loop():
    alerted = set()                                    # one alert per condition until it recovers
    while True:
        time.sleep(QUERYLOG_CHECK_SECONDS)
        try:
            res = QUERYLOG_XCHECK.evaluate(time.time())
            if QUERYLOG_XCHECK.oldest_pending(time.time()) >= QUERYLOG_MAX_LAG // 2 and not res["stalled"]:
                if "slow" not in alerted:
                    log(f"querylog slow (log-only): {QUERYLOG_XCHECK.diagnostics(time.time())}")
                    alerted.add("slow")
            else:
                alerted.discard("slow")
            if not res["stalled"]:
                alerted.discard("stalled")
            elif "stalled" not in alerted:
                who = ", ".join(f"{c} (oldest unlogged query {int(a)}s ago)" for c, a in res["stalled"])
                diag = QUERYLOG_XCHECK.diagnostics(time.time())
                log(f"querylog stalled: {who}; {diag}")
                _querylog_flag(f"the log has stopped recording the phone: {who} ({diag})")
                alerted.add("stalled")
            n = len(res["missing"])
            if n:
                sample = ", ".join(sorted({d for _, d in res["missing"]})[:3])
                log(f"querylog: {n} wire quer(ies) absent from AdGuard's log (e.g. {sample})")
            else:
                alerted.discard("missing")
            if n >= QUERYLOG_MISSING_THRESHOLD and QUERYLOG_MISSING_ALERTS and "missing" not in alerted:
                _querylog_flag(f"{n} phone DNS queries seen on the wire are missing from AdGuard's log")
                alerted.add("missing")
        except Exception as ex:
            log(f"querylog_watch {type(ex).__name__}: {ex}")


# ---- connection log: destinations no DNS answer explains (LOG-ONLY) ---------
# Counts only, never a flag, no names or per-connection records. Only allow-listed source IPs are parsed past
# the source field; excluded ones (Jada's phone) cannot be allow-listed.
def parse_dns_answer(b64):
    """base64 DNS message -> [(ip, ttl)] for A/AAAA; [] on anything malformed."""
    try:
        msg = base64.b64decode(b64)
        qd, an = struct.unpack(">HH", msg[4:8])

        def skip_name(i):
            while msg[i]:
                if msg[i] & 0xC0 == 0xC0:
                    return i + 2
                i += 1 + msg[i]
            return i + 1

        i, out = 12, []
        for _ in range(qd):
            i = skip_name(i) + 4
        for _ in range(an):
            i = skip_name(i)
            rtype, _cls, ttl, rdlen = struct.unpack(">HHIH", msg[i:i + 10])
            rdata, i = msg[i + 10:i + 10 + rdlen], i + 10 + rdlen
            if (rtype, rdlen) in ((1, 4), (28, 16)):
                out.append((socket.inet_ntop(socket.AF_INET if rtype == 1 else socket.AF_INET6, rdata), ttl))
        return out
    except Exception:
        return []


_WIRE_ANSWER_RE = re.compile(r"\b(?:A|AAAA) ([0-9a-fA-F:.]+)(?=[,\s(])")


def parse_wire_answers(line):
    out = []
    for m in _WIRE_ANSWER_RE.finditer(line):
        try:
            out.append(str(ipaddress.ip_address(m.group(1))))
        except ValueError:
            pass
    return out


def build_device_map(devices, excluded):
    """{'phone': [ips]} -> ({ip: device}, [refused ips])."""
    pairs = [(ip, dev) for dev, ips in (devices or {}).items() for ip in ips]
    return {ip: dev for ip, dev in pairs if ip not in excluded}, [ip for ip, _ in pairs if ip in excluded]


def parse_connlog_line(raw, ipmap):
    """`<epoch> <N|D> <proto> <src> <dst> <dport> <bytes>`; the source is checked before anything else."""
    try:
        f = raw.decode("ascii", "ignore").split()
        if len(f) < 7 or f[3] not in ipmap:
            return None
        return (int(f[0]), f[1], f[2], ipmap[f[3]], f[4], int(f[5]), int(f[6]))
    except Exception:
        return None


class ConnExplainer:
    """Pure (time injected): did the device resolve this destination recently?"""

    def __init__(self, window=21600, settle=300, slack=120, warmup_until=0):
        self.window, self.settle, self.slack = window, settle, slack
        self.warmup_until = warmup_until
        self._lock = threading.Lock()
        self._answers = {}      # (device, ip) -> newest answer
        self._pending = []      # (ts, device, dst, dport, proto)
        self._bytes = {}
        self.stats = Counter()
        self.unexplained_prefix = Counter()
        self.unexplained_port = Counter()

    def add_answer(self, device, ip, ts):
        with self._lock:
            self._answers[(device, ip)] = max(ts, self._answers.get((device, ip), 0))

    def add_event(self, ev):
        ts, kind, proto, device, dst, dport, nbytes = ev
        with self._lock:
            if kind == "N":
                self._pending.append((ts, device, dst, dport, proto))
                del self._pending[: max(0, len(self._pending) - 50000)]
            elif kind == "D" and nbytes:
                self._bytes[(device, dst)] = self._bytes.get((device, dst), 0) + nbytes

    @staticmethod
    def _prefix(dst):
        try:
            bits = 16 if ipaddress.ip_address(dst).version == 4 else 32
            return str(ipaddress.ip_network(f"{dst}/{bits}", strict=False))
        except ValueError:
            return "?"

    def evaluate(self, now):
        judged, keep = 0, []
        with self._lock:
            for ev in self._pending:
                ts, device, dst, dport, proto = ev
                if now - ts < self.settle:
                    keep.append(ev)
                    continue
                if ts < self.warmup_until:
                    self.stats["skipped_warmup"] += 1
                    continue
                judged += 1
                self.stats["new_total"] += 1
                if dport in (53, 853):
                    self.stats["resolver_port"] += 1
                a = self._answers.get((device, dst))
                if a is not None and a - self.slack <= ts <= a + self.window:
                    self.stats["explained"] += 1
                    continue
                self.stats["unexplained"] += 1
                self.unexplained_prefix[self._prefix(dst)] += 1
                self.unexplained_port[f"{proto}/{dport}"] += 1
                b = self._bytes.get((device, dst), 0)
                self.stats["unexplained_" + ("big" if b >= 1_000_000 else "medium" if b >= 50_000 else "tiny")] += 1
            self._pending = keep
            horizon = now - self.window - self.slack
            self._answers = {k: t for k, t in self._answers.items() if t >= horizon}
            if len(self._bytes) > 20000:
                self._bytes.clear()
        return judged

    def snapshot(self, top=5):
        with self._lock:
            s, tot = self.stats, self.stats["new_total"]
            keys = ("unexplained_tiny", "unexplained_medium", "unexplained_big", "resolver_port", "skipped_warmup")
            return {"new_total": tot, "explained": s["explained"], "unexplained": s["unexplained"],
                    "unexplained_pct": round(100.0 * s["unexplained"] / tot, 1) if tot else None,
                    **{k: s[k] for k in keys}, "pending": len(self._pending),
                    "top_unexplained_prefixes": self.unexplained_prefix.most_common(top),
                    "top_unexplained_ports": self.unexplained_port.most_common(top)}


CONNLOG_IPMAP, _CONNLOG_DROPPED = build_device_map(_get("connlog_devices", {}), CONNLOG_EXCLUDED_IPS)
CONNLOG_EXPLAINER = ConnExplainer(CONNLOG_WINDOW, CONNLOG_SETTLE, warmup_until=time.time() + 600)


def _answers(raw):
    try:
        return parse_dns_answer(json.loads(raw).get("Answer") or "")
    except Exception:
        return []


def seed_answers_from_querylog(explainer, ipmap, path=QUERYLOG_PATH):
    """Warm the index from the existing log so a restart does not make everything look unexplained."""
    n = 0
    for p in (Path(str(path) + ".1"), Path(path)):
        try:
            fh = open(p, "rb")
        except OSError:
            continue
        with fh:
            for raw in fh:
                parsed = parse_querylog_line(raw)
                if parsed and parsed[1] in ipmap:
                    for ip, _ttl in _answers(raw):
                        explainer.add_answer(ipmap[parsed[1]], ip, parsed[0])
                        n += 1
    return n


def connlog_answers_from_querylog(ip, raw):
    dev = CONNLOG_IPMAP.get(ip)
    parsed = parse_querylog_line(raw) if dev is not None else None
    if parsed:
        for aip, _ttl in _answers(raw):
            CONNLOG_EXPLAINER.add_answer(dev, aip, parsed[0])


def wire_answers_loop(iface, host_ip):
    dev = CONNLOG_IPMAP.get(host_ip)

    def on_line(line):
        now = time.time()
        for aip in parse_wire_answers(line):
            CONNLOG_EXPLAINER.add_answer(dev, aip, now)
    _stream("wire_answers", iface, f"udp src port 53 and dst host {host_ip}", on_line)


def connlog_loop():
    if not CONNLOG_IPMAP:
        return
    if _CONNLOG_DROPPED:
        log(f"connlog: REFUSED excluded IPs in connlog_devices: {_CONNLOG_DROPPED}")
    try:
        n = seed_answers_from_querylog(CONNLOG_EXPLAINER, CONNLOG_IPMAP)
        log(f"connlog: devices={sorted(set(CONNLOG_IPMAP.values()))} seeded {n} DNS answers from AdGuard log (LOG-ONLY)")
    except Exception as ex:
        log(f"connlog seed {type(ex).__name__}: {ex}")
    tailers = [QueryLogTailer(CONNLOG_DIR / f"log.{i}") for i in range(4)]
    last_eval = last_report = time.time()
    while True:
        try:
            for t in tailers:
                for raw in t.poll():
                    ev = parse_connlog_line(raw, CONNLOG_IPMAP)
                    if ev:
                        CONNLOG_EXPLAINER.add_event(ev)
            now = time.time()
            if now - last_eval >= 60:
                CONNLOG_EXPLAINER.evaluate(now)
                last_eval = now
            if now - last_report >= CONNLOG_REPORT_SECONDS:
                snap = {**CONNLOG_EXPLAINER.snapshot(), "at": now_iso()}
                log(f"connlog stats (log-only): {json.dumps(snap)}")
                try:
                    CONNLOG_STATS_PATH.write_text(json.dumps(snap))
                except OSError:
                    pass
                last_report = now
        except Exception as ex:
            log(f"connlog {type(ex).__name__}: {ex}")
        time.sleep(5)


# ---- Mac sleep relay ---------------------------------------------------------
def sleep_relay_loop():
    """The Mac has a tight deadline when it sleeps: a UDP packet on the LAN reaches here reliably, and the router
    tells the server. The token is plain: anyone with the anon key can already report a suspend."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SLEEP_RELAY_PORT))           # LAN only: the firewall exposes it nowhere else
    log(f"sleep relay listening on UDP :{SLEEP_RELAY_PORT}")
    while True:
        try:
            data, addr = sock.recvfrom(512)
            msg = json.loads(data.decode())
            if msg.get("token") != SLEEP_RELAY_TOKEN:
                continue
            sb_rpc("eg_watcher_report_sleep", {})
            log(f"relayed sleep signal from {addr[0]} ({msg.get('reason', '?')})")
            if msg.get("reason") in ("WillSleep", "WillPowerOff", "WillRestart"):
                # The monitor's own suspend beacon races Wi-Fi going down and can be lost. A Mac that stays
                # awake sends a heartbeat that flips it back to alive, so this silences nothing.
                try:
                    sb_rpc("eg_report_suspend", {})
                    log(f"relayed suspend beacon from {addr[0]} ({msg.get('reason')})")
                except Exception as e:
                    log(f"suspend relay error: {e!r}")
        except Exception as e:
            log(f"sleep relay error: {e!r}")


def main():
    signal.signal(signal.SIGTERM, _terminate_children)
    n = reap_orphan_captures()
    if n:
        log(f"reaped {len(n)} orphaned tcpdump capture(s) from a previous run: {n}")
    links = [(iface, ip, source) for iface, ip, source in
             ((HOME_IFACE, HOME_IP, "home"), (WG_IFACE, WG_IP, "wg")) if iface and ip]
    jobs = [(tor_refresh_loop,)]
    if SECONDARY:
        log(f"secondary instance for {DEVICE_APP!r} (conf {CONF_PATH}): router config check + sleep relay left "
            "to the primary")
    else:
        jobs.append((router_check_loop,))
        if SLEEP_RELAY_TOKEN:
            jobs.append((sleep_relay_loop,))
    if CONNLOG_IPMAP:
        jobs.append((connlog_loop,))
        jobs += [(wire_answers_loop, (WG_IFACE or HOME_IFACE) if ip.startswith("10.1.") else HOME_IFACE, ip)
                 for ip in CONNLOG_IPMAP]
    if HOME_IP or WG_IP:
        jobs += [(querylog_loop,), (querylog_watch_loop,)]
    watchers = [(fn, iface, ip) + ((source,) if fn is capture_loop else ())
                for fn in (capture_loop, doh_syn_loop, tor_syn_loop) for iface, ip, source in links]
    if not watchers:
        log("no home_ip or wg_interface+wg_ip configured -- nothing to capture")
        sys.exit(1)
    for fn, *args in jobs + watchers:
        threading.Thread(target=fn, args=args, daemon=True).start()
    heartbeat_loop()


if __name__ == "__main__":
    main()
