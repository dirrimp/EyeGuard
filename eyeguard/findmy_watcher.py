"""Find My cross-check for the phone-dark alert.

The router only sees the VPN tunnel, and iOS suspends the VPN app while the phone sleeps, so "asleep" and "off"
look the same there. Find My's last-seen time is kept fresh by iOS itself, so it tells them apart. There is no
official API: this uses `pyicloud` with Jonah's own Apple ID, stored on a machine he already administers. The
server function eg_report_findmy_status() stamps the report time itself.

  --setup    interactive Apple ID + 2FA login, run by Jonah in a real terminal; saves a reusable session
  --once     one check-and-report cycle (cron, deploy/findmy-cron.txt)
  (default)  the same, in a loop every check_seconds

Unattended runs NEVER hand pyicloud the password (it would sign in by itself after any error, which Apple shows
as a sign-in prompt). The one exception is _renew_session(), with its own strict limits.
"""

from __future__ import annotations

import contextlib
import fcntl
import getpass
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .net import opener as _opener
from .net import hardened_dns as _hardened_dns

_BASE = Path(__file__).resolve().parent.parent

# Bounds sockets that set no timeout of their own. pyicloud passes timeout=None on several calls and DNS lookups
# are not covered at all, so _hard_timeout() below bounds the whole cycle as well.
socket.setdefaulttimeout(30)
_DEFAULT_CHECK_TIMEOUT_SECONDS = 120    # findmy.check_timeout_seconds; far below the 10 minute cron period


def _log(msg: str, now: datetime | None = None):
    print(f"[findmy_watcher] {(now or datetime.now()).isoformat()} {msg}", flush=True)


class WatcherTimeout(Exception):
    """A cycle overran its budget (logged distinctly from an ordinary failure)."""


@contextlib.contextmanager
def _hard_timeout(seconds: int):
    """Wall-clock bound via SIGALRM, which interrupts a blocked call wherever it is. Main thread only. Always
    restores the previous handler and cancels the alarm."""
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _on_alarm(signum, frame):
        raise WatcherTimeout(f"exceeded {seconds}s hard timeout")

    previous_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous_handler)


# ---- files in the data dir ----------------------------------------------------

def _data_dir(cfg: dict) -> Path:
    # the user-writable dir that already holds flag_log, not the root-owned code tree
    return Path(cfg["logging"]["flag_log"]).resolve().parent


def _lock_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_watcher.lock"


def _try_acquire_lock(cfg: dict):
    """Non-blocking flock, so a cron tick SKIPS while an earlier run is still alive. The kernel releases it
    however the holder exits. Returns the open file, or None."""
    path = _lock_path(cfg)
    fh = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(path, "a+")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        with contextlib.suppress(Exception):
            fh.close()
        return None
    with contextlib.suppress(Exception):    # bookkeeping only
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()} {datetime.now().isoformat()}\n")
        fh.flush()
    return fh


def _release_lock(fh) -> None:
    with contextlib.suppress(Exception):
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    with contextlib.suppress(Exception):
        fh.close()


def _credentials_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_credentials.json"


def _cookie_dir(cfg: dict) -> Path:
    d = _data_dir(cfg) / ".findmy_session"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _load_credentials(cfg: dict) -> tuple[str, str] | None:
    try:
        data = json.loads(_credentials_path(cfg).read_text())
        return data["apple_id"], data["password"]
    except Exception:
        return None


def _save_credentials(cfg: dict, apple_id: str, password: str):
    path = _credentials_path(cfg)
    path.write_text(json.dumps({"apple_id": apple_id, "password": password}))
    path.chmod(0o600)


# The back-off marker: a saved session was found dead. While it exists no Apple call is made; each tick only
# re-raises the (server-debounced) alert. A successful --setup removes it.
def _needs_setup_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_needs_setup"


def _read_needs_setup(cfg: dict) -> str | None:
    try:
        return json.loads(_needs_setup_path(cfg).read_text()).get("reason", "session_expired")
    except FileNotFoundError:
        return None
    except Exception:
        return "session_expired"    # unreadable still means back off


def _write_needs_setup(cfg: dict, reason: str) -> None:
    with contextlib.suppress(Exception):
        _needs_setup_path(cfg).write_text(json.dumps({"reason": reason, "at": datetime.now().isoformat()}))


def _clear_needs_setup(cfg: dict) -> None:
    with contextlib.suppress(Exception):
        _needs_setup_path(cfg).unlink()


# ---- session age and diagnostics ----------------------------------------------
# Apple's 2FA trust cannot be refreshed silently and lasted about 30 days when measured, so a yellow row warns
# once the session is older than findmy.setup_warn_days, at most daily. No Apple call.
_DEFAULT_SETUP_WARN_DAYS = 21
_WARN_REPEAT_SECONDS = 24 * 3600
SESSION_AGE_REASON_PREFIX = "findmy: session aging"
# Shown in the heads-up so nobody has to look the steps up.
SETUP_STEPS = ('In Terminal: cd "/Library/Application Support/EyeGuard" then '
               '/Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12 -m eyeguard.findmy_watcher --setup '
               '(needs your Apple password and a 2FA code; wait for the prompt before typing; '
               'if Apple answers 503, wait 45-60 minutes)')


def _setup_info_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_setup_info.json"    # timestamps only, outside the session dir


def _read_setup_info(cfg: dict) -> dict | None:
    try:
        d = json.loads(_setup_info_path(cfg).read_text())
        datetime.fromisoformat(d["setup_at"])
        return d
    except Exception:
        return None    # missing or unreadable = unknown age


def _write_setup_info(cfg: dict, info: dict) -> bool:
    try:
        _setup_info_path(cfg).write_text(json.dumps(info))
        return True
    except Exception:
        return False


def _record_setup(cfg: dict, now: datetime | None = None) -> None:
    _write_setup_info(cfg, {"setup_at": (now or datetime.now()).isoformat(), "assumed": False, "warned_at": None})


def _setup_warn_days(cfg: dict) -> float:
    try:
        v = float((cfg.get("findmy") or {}).get("setup_warn_days", _DEFAULT_SETUP_WARN_DAYS))
        return v if v > 0 else _DEFAULT_SETUP_WARN_DAYS
    except Exception:
        return _DEFAULT_SETUP_WARN_DAYS


def _last_ok_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_last_ok"


def _session_trace(cfg: dict, now: datetime | None = None) -> str:
    """Hours since --setup, minutes since the last good cycle, hours since renewal. Times only. Never raises."""
    now = now or datetime.now()
    parts = []
    try:
        info = _read_setup_info(cfg)
        if info:
            h = (now - datetime.fromisoformat(info["setup_at"])).total_seconds() / 3600
            parts.append(f"{h:.1f} h since --setup")
        else:
            parts.append("setup age unknown")
    except Exception:
        parts.append("setup age unknown")
    try:
        t = datetime.fromisoformat(_last_ok_path(cfg).read_text().strip())
        parts.append(f"last good cycle {(now - t).total_seconds() / 60:.0f} min ago")
    except Exception:
        parts.append("no good cycle on record")
    with contextlib.suppress(Exception):
        d = json.loads((_data_dir(cfg) / ".findmy_renew.json").read_text())
        if d.get("state") == "ok":
            h = (now - datetime.fromisoformat(d["last_attempt"])).total_seconds() / 3600
            parts.append(f"{h:.1f} h since renewal")
    return "; ".join(parts)


def _note_ok(cfg: dict) -> None:
    with contextlib.suppress(Exception):
        _last_ok_path(cfg).write_text(datetime.now().isoformat())


# Per-cycle facts for working out why sessions die. Yes/no answers and minutes only; the file holds an 8-hex
# SHA-256 prefix of the token, which is not usable as a credential. No token value is ever logged.
def _facts_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_cycle_facts.json"


def _token_fp(token) -> str | None:
    return hashlib.sha256(token.encode()).hexdigest()[:8] if token else None


def _mac_wake_age_min(now_epoch: float | None = None) -> str:
    """Minutes since the Mac's last wake (sysctl kern.waketime), or 'unknown'."""
    try:
        out = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.waketime"], capture_output=True, text=True,
                             timeout=5).stdout
        m = re.search(r"sec\s*=\s*(\d+)", out)
        return f"{((now_epoch or time.time()) - int(m.group(1))) / 60:.0f}" if m else "unknown"
    except Exception:
        return "unknown"


def _cycle_facts_line(cfg: dict, start_fp, end_fp, saved, now: datetime | None = None) -> str:
    """'start token = previous end' = NO means a rotation was lost or overwritten. Stores this cycle's end
    fingerprint. Never raises."""
    now = now or datetime.now()
    try:
        prev, gap = None, "unknown"
        with contextlib.suppress(Exception):
            d = json.loads(_facts_path(cfg).read_text())
            prev = d.get("end_fp")
            gap = f"{(now - datetime.fromisoformat(d['at'])).total_seconds() / 60:.0f}"
        link = "unknown" if (prev is None or start_fp is None) else ("yes" if prev == start_fp else "NO")
        rot = "unknown" if (start_fp is None or end_fp is None) else ("yes" if start_fp != end_fp else "no")
        sv = "n/a" if saved is None else ("yes" if saved else "NO")
        with contextlib.suppress(Exception):
            _facts_path(cfg).write_text(json.dumps({"end_fp": end_fp, "at": now.isoformat()}))
        return (f"facts: start token = previous cycle's end: {link}; token rotated this cycle: {rot}; "
                f"saved to disk after cycle: {sv}; {gap} min since previous cycle; Mac woke {_mac_wake_age_min()} min ago")
    except Exception:
        return "facts: unavailable"


def _saved_matches(api) -> bool | None:
    try:
        path = getattr(api.session, "session_path", None)
        if not path:
            return None
        return json.loads(Path(path).read_text()).get("session_token") == api.session.data.get("session_token")
    except Exception:
        return None


# --- Automatic session renewal -------------------------------------------------
# Apple rejects the --setup token after about 8 hours. One password sign-in with the saved trust token makes a new
# session with no 2FA code. Rules (approved by Jonah): renew EARLY (7 h old, still working; also after a
# rejection); at most one success per _RENEW_MIN_GAP; work on a copy that replaces the live session only if it
# lists devices; never ask Apple to send a code. Network failures retry (_RENEW_RETRY_GAP, _RENEW_MAX_TRIES);
# anything else stays off until --setup.
_RENEW_MIN_GAP = timedelta(hours=6)
_RENEW_RETRY_GAP = timedelta(minutes=20)
_RENEW_MAX_TRIES = 3
_DEFAULT_RENEW_AFTER_HOURS = 7.0


def _renew_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_renew.json"


def _reset_renew(cfg: dict) -> None:
    _renew_path(cfg).unlink(missing_ok=True)


def _renew_blocker(cfg: dict, now: datetime) -> str | None:
    """Why a renewal may not be attempted now, or None. Fails closed."""
    if not (cfg.get("findmy") or {}).get("auto_renew", True):
        return "turned off in config"
    path = _renew_path(cfg)
    if not path.exists():
        return None
    try:
        d = json.loads(path.read_text())
        since = now - datetime.fromisoformat(d["last_attempt"])
        if d["state"] == "retry":
            if since < _RENEW_RETRY_GAP:
                return "a network failure under 20 minutes ago"
        elif d["state"] != "ok":
            return "the last renewal did not succeed (run --setup to re-enable)"
        elif since < _RENEW_MIN_GAP:
            return "the last renewal was under 6 hours ago"
    except Exception:
        return "renewal record unreadable"
    return None


def _write_renew(cfg: dict, state: str, now: datetime, tries: int = 0) -> None:
    path = _renew_path(cfg)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps({"state": state, "last_attempt": now.isoformat(), "tries": tries}))
    os.replace(tmp, path)


def _renew_tries(cfg: dict) -> int:
    try:
        return int(json.loads(_renew_path(cfg).read_text()).get("tries", 0))
    except Exception:
        return 0


def _is_network_error(e: BaseException) -> bool:
    """True when the failure says only that Apple was not reached (or 5xx), looking through pyicloud's wrapping."""
    from pyicloud.exceptions import PyiCloudAPIResponseException
    seen = 0
    while e is not None and seen < 6:
        if isinstance(e, (WatcherTimeout, ConnectionError, TimeoutError, socket.gaierror)):
            return True
        if type(e).__module__.startswith("requests") and type(e).__name__ in (
                "ConnectionError", "ConnectTimeout", "ReadTimeout", "Timeout", "ProxyError", "SSLError"):
            return True
        if isinstance(e, PyiCloudAPIResponseException):
            return _is_transient_api_error(e)
        wrapped = [a for a in getattr(e, "args", ()) if isinstance(a, BaseException)]
        e = e.__cause__ or (wrapped[0] if wrapped else None)
        seen += 1
    return False


def _renew_due(cfg: dict, now: datetime) -> bool:
    """Is the sign-in old enough to replace before Apple ends it? Unknown age means no."""
    try:
        info = _read_setup_info(cfg)
        if not info or info.get("assumed"):
            return False
        signed_in = datetime.fromisoformat(info["setup_at"])
        with contextlib.suppress(FileNotFoundError):
            d = json.loads(_renew_path(cfg).read_text())
            if d.get("state") == "ok":
                signed_in = max(signed_in, datetime.fromisoformat(d["last_attempt"]))
        hours = float((cfg.get("findmy") or {}).get("renew_after_hours", _DEFAULT_RENEW_AFTER_HOURS))
        return now - signed_in >= timedelta(hours=hours)
    except Exception:
        return False


def _renew_session(cfg: dict, apple_id: str, now: datetime | None = None) -> tuple[bool, str]:
    """One password sign-in on a copy of the session. (True, note) only if the copy then lists devices and has
    replaced the live files. Logs and returns step names and error type names only. Never raises."""
    now = now or datetime.now()
    work = None
    step = "checks"
    try:
        blocker = _renew_blocker(cfg, now)
        if blocker:
            return False, f"not attempted: {blocker}"
        creds = _load_credentials(cfg)
        if not creds or creds[0] != apple_id:
            return False, "not attempted: no saved credentials"

        def failed(why: str):
            _write_renew(cfg, "failed", now)
            return False, f"failed: {why}"

        # Recorded BEFORE the attempt: a crash counts as a failure.
        _write_renew(cfg, "attempting", now, _renew_tries(cfg) + 1)
        from pyicloud import PyiCloudService
        live = _cookie_dir(cfg)
        step = "copy"
        work = Path(tempfile.mkdtemp(prefix=".findmy_renew_work-", dir=_data_dir(cfg)))
        copy = work / "session"
        shutil.copytree(live, copy)
        api = PyiCloudService(creds[0], creds[1], cookie_directory=str(copy), authenticate=False)
        asked_2fa = []

        def saw_2fa(*_a, **_k):    # record it; send no code
            asked_2fa.append(True)
            return {}

        def no_other_sign_in():    # pyicloud may call this itself after an error
            raise RuntimeError("blocked")

        api._get_mfa_auth_options = saw_2fa
        api._request_2fa_code = saw_2fa
        api._authenticate = no_other_sign_in
        old = api.session.data.get("session_token")
        if not api.session.data.get("trust_token"):
            return failed("no trust token saved")
        step = "password sign-in"
        api._srp_authentication()
        if asked_2fa:
            return failed("Apple demanded a 2FA code")
        if api.session.data.get("session_token") in (None, old):
            return failed("no new session token")
        step = "accountLogin"
        _token_only_reauth(api)
        api._authenticate = lambda: _token_only_reauth(api)
        step = "device list"
        if not list(api.devices):
            return failed("the new session listed no devices")
        step = "replace session files"
        for f in copy.iterdir():
            if f.is_file():
                tmp = live / (f.name + ".new")
                shutil.copy2(f, tmp)
                os.replace(tmp, live / f.name)
        _write_renew(cfg, "ok", now)
        return True, "renewed: new session in place, no 2FA code asked"
    except Exception as e:    # type name only: messages can carry account details
        retry = False
        with contextlib.suppress(Exception):
            tries = _renew_tries(cfg)
            retry = _is_network_error(e) and tries < _RENEW_MAX_TRIES
            _write_renew(cfg, "retry" if retry else "failed", now, tries)
        if isinstance(e, WatcherTimeout):
            raise    # the whole cycle overran: check_once reports it
        return False, f"failed at {step}: {type(e).__name__}" + (" (network; will retry)" if retry else "")
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


# ---- Apple sign-in helpers ------------------------------------------------------

def _is_transient_api_error(e: Exception) -> bool:
    """No HTTP response at all (code None: DNS, tunnel, timeout) or 5xx says nothing about the session. These
    must not set the back-off marker or alert."""
    code = getattr(e, "code", None)
    if code is None:
        return True
    try:
        return int(code) >= 500
    except (TypeError, ValueError):
        return False


class _TransientReauthError(Exception):
    """Token re-auth failed for a network reason (not a dead session)."""


def _token_only_reauth(api) -> None:
    """Replaces PyiCloudService._authenticate when unattended. Find My answers 450 in every new process, and
    pyicloud's own recovery ends in a password sign-in. The accountLogin call with the session token alone sets
    the needed cookie, even though it reports an untrusted browser. Dead sessions are still caught by /validate
    and by accountLogin's error status. Never touches idmsa/SRP."""
    from pyicloud.exceptions import PyiCloudAPIResponseException, PyiCloudFailedLoginException
    d = api.session.data
    if not d.get("session_token"):
        raise PyiCloudFailedLoginException("No session token available")
    try:
        resp = api.session.post(
            f"{api._setup_endpoint}/accountLogin",
            json={"accountCountryCode": d.get("account_country"),
                  "dsWebAuthToken": d.get("session_token"),
                  "extended_login": True,
                  "trustToken": d.get("trust_token", "")})
        resp.raise_for_status()
        api.data = resp.json()
    except PyiCloudAPIResponseException as e:
        if _is_transient_api_error(e):
            raise _TransientReauthError(repr(e)) from e
        raise PyiCloudFailedLoginException("Invalid authentication token.", e) from e
    except OSError as e:    # requests' HTTPError/ConnectionError are OSErrors
        raise _TransientReauthError(repr(e)) from e
    api._update_state()


_CODE_TRIES = 3


def _clean_code(raw: str) -> str:
    """Digits only: keys typed ahead of the prompt (arrows send ESC sequences) must not reach Apple."""
    return re.sub(r"\D", "", raw or "")


def _flush_typeahead() -> None:
    """Drop keys pressed before a prompt appears. No-op without a terminal."""
    with contextlib.suppress(Exception):
        import termios
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)


def _login_failure_message(exc: BaseException) -> str:
    """A 503 or rate limit comes before the password is looked at, so it must not read like a wrong password."""
    text = repr(exc)
    if "503" in text or "Service Temporarily Unavailable" in text or "429" in text or "Too Many" in text:
        return ("Apple is temporarily refusing sign-in requests (HTTP 503/429). That is Apple's server, not your password "
                "and not this program, and nothing was changed. Wait 45 to 60 minutes before trying again: retrying right "
                "away makes the throttling last longer, and every attempt sends new codes to your devices.")
    return f"Login failed: {exc}"


def setup(cfg: dict):
    """Interactive login, run by Jonah: the 2FA code goes to his own devices. Safe to re-run."""
    print("EyeGuard Find My setup -- this needs YOUR Apple ID (the one signed "
          "into the monitored iPhone), and a 2FA code from your own device.")
    apple_id = input("Apple ID email: ").strip()
    password = getpass.getpass("Apple ID password: ")

    from pyicloud import PyiCloudService

    with _hardened_dns():
        try:
            api = PyiCloudService(apple_id, password, cookie_directory=str(_cookie_dir(cfg)))
        except Exception as e:    # never a traceback in setup
            print(_login_failure_message(e))
            return

        if api.requires_2fa:
            accepted = False
            for attempt in range(1, _CODE_TRIES + 1):
                _flush_typeahead()
                code = _clean_code(input("Enter the 2FA code Apple just sent to your device: "))
                if len(code) != 6:
                    print("That does not look like a 6-digit code (anything that was not a digit was ignored), so it was "
                          "not sent to Apple. Try again with the newest code." if attempt < _CODE_TRIES else
                          "That does not look like a 6-digit code.")
                    continue
                try:
                    accepted = bool(api.validate_2fa_code(code))
                except Exception as e:
                    print(_login_failure_message(e))
                    return
                if accepted:
                    break
                if attempt < _CODE_TRIES:
                    print("Apple did not accept that code. Codes work for only a few minutes and a newer code replaces an "
                          "older one: use the newest code on your device. Try again.")
            if not accepted:
                print("That code didn't validate -- nothing was saved. Run --setup again (wait a few minutes first).")
                return
            api.trust_session()    # fewer future 2FA prompts, within Apple's own trust window

        devices = [d.status().get("deviceDisplayName", "?") + ": " + d.status().get("name", "?")
                   for d in api.devices]
    print(f"Login succeeded. Devices visible in Find My: {devices}")
    _save_credentials(cfg, apple_id, password)
    _clear_needs_setup(cfg)
    _reset_renew(cfg)
    _record_setup(cfg)
    print(f"Saved to {_credentials_path(cfg)} (chmod 600). "
          "The background watcher will pick this up on its next cycle.")


def _collect_last_seen(devices, primary: str, extras: dict | None = None):
    """(primary_candidates, {key: candidates}), each (epoch_ms, name), for matching devices that have a location.
    `primary` is one lowercase substring; an extra phone needs ALL its substrings in the name, so another family
    member's phone cannot match on one word. Only matching devices are asked for a location."""
    extras = extras or {}
    prim, ext = [], {k: [] for k in extras}
    for device in devices:
        name = (device.status().get("name") or "") + " " + (device.status().get("deviceDisplayName") or "")
        low = name.lower()
        hit_primary = bool(primary) and primary in low
        hit_extra = [k for k, needles in extras.items() if needles and all(n in low for n in needles)]
        if not hit_primary and not hit_extra:
            continue
        loc = device.location
        if loc and "timeStamp" in loc:
            if hit_primary:
                prim.append((loc["timeStamp"], name))
            for k in hit_extra:
                ext[k].append((loc["timeStamp"], name))
    return prim, ext


# extra phone key -> the server function that records its Find My last-seen time
_EXTRA_PHONE_RPC = {"jada": "eg_report_findmy_status_jada"}


class FindMyWatcher:
    def __init__(self, cfg: dict, url: str, api_key: str,
                 device_name_contains: str, check_seconds: int = 600,
                 check_timeout_seconds: int = _DEFAULT_CHECK_TIMEOUT_SECONDS,
                 extra_phones: dict | None = None):
        self.cfg = cfg
        self.extra_phones = {k: [n.lower() for n in v] for k, v in (extra_phones or {}).items()}
        self.extra_last_seen: dict = {}     # key -> datetime, filled each cycle
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.device_name_contains = device_name_contains.lower()
        self.check_seconds = check_seconds
        self.check_timeout_seconds = check_timeout_seconds
        # Shadow mode (a second install being proven, e.g. the G11): reads and logs, sends NOTHING.
        self.shadow = bool((cfg.get("findmy") or {}).get("shadow", False))

    # ---- server ------------------------------------------------------------

    def _post(self, path: str, body: dict, extra: dict | None = None):
        import urllib.request
        req = urllib.request.Request(
            f"{self.base}/{path}", data=json.dumps(body).encode(), method="POST",
            headers={"apikey": self.api_key, "Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json", **(extra or {})})
        with _opener.open(req, timeout=15) as r:
            r.read()

    def _rpc(self, name: str, params: dict):
        if self.shadow:
            _log(f"shadow: not sending {name}")
            return
        self._post(f"rest/v1/rpc/{name}", params)

    def _post_flag(self, row: dict) -> None:
        if self.shadow:
            _log("shadow: not posting a dashboard row")
            return
        self._post("rest/v1/flags", row, {"Prefer": "return=minimal"})

    def _session_age_heads_up(self, now: datetime | None = None) -> str | None:
        """One yellow row when the session is older than findmy.setup_warn_days, at most daily. Never raises.
        None when the session-expired path owns the case. A session with no timestamp starts the clock."""
        try:
            now = now or datetime.now()
            if _load_credentials(self.cfg) is None or _read_needs_setup(self.cfg) is not None:
                return None
            info = _read_setup_info(self.cfg)
            if info is None:
                _write_setup_info(self.cfg, {"setup_at": now.isoformat(), "assumed": True, "warned_at": None})
                _log("no --setup timestamp on record (session predates age tracking) -- starting "
                     "the session-age clock now; no alert", now)
                return "clock_started"
            age = max((now - datetime.fromisoformat(info["setup_at"])).total_seconds(), 0) / 86400
            limit = _setup_warn_days(self.cfg)
            if age < limit:
                return "fresh"
            if info.get("warned_at"):
                with contextlib.suppress(Exception):    # unreadable: treat as never warned
                    if (now - datetime.fromisoformat(info["warned_at"])).total_seconds() < _WARN_REPEAT_SECONDS:
                        return "debounced"
            days = int(age)
            basis = ("clock started at first run after age tracking was added; "
                     "real --setup date unknown, so age is a minimum"
                     if info.get("assumed") else "days since last --setup")
            self._post_flag({
                "flagged_at": datetime.now(timezone.utc).isoformat(),
                "verdict": "alert",
                "reason": (f"{SESSION_AGE_REASON_PREFIX}: {days} days ({basis}); "
                           f"heads-up at {limit:g}. Renew it before Apple expires "
                           f"it (the last one lasted ~30 days). {SETUP_STEPS}"),
                "app": "Find My", "url": None,
                "window_title": "Find My session aging",
                "grade": "Possible", "risk": "neutral", "is_nudity": False})
            info["warned_at"] = now.isoformat()
            _write_setup_info(self.cfg, info)
            _log(f"session is {days} days old (threshold {limit:g}) -- raised yellow heads-up", now)
            return "warned"
        except Exception as e:
            _log(f"session-age check failed ({e!r}) -- ignored")
            return "error"

    def _alert_session_expired(self, reason: str):
        """Immediate, not a staleness wait. `reason` picks the email's instructions ('accept_terms' needs only the
        icloud.com prompt, 'session_expired' needs --setup). The server debounces. Never raises."""
        try:
            self._rpc("eg_report_findmy_session_expired", {"p_reason": reason})
        except Exception as e:
            _log(f"failed to report session-expired ({reason}): {e!r}")

    # ---- the check ---------------------------------------------------------

    def _find_my_last_seen(self) -> datetime | None:
        """The phone's Find My last-seen time, or None (not set up, session dead, no match, no location)."""
        self.extra_last_seen = {}
        creds = _load_credentials(self.cfg)
        if creds is None:
            _log("no saved credentials -- run 'findmy_watcher.py --setup' once, interactively, as jonahdirrim")
            return None
        apple_id, _password = creds  # password deliberately NOT used here

        marker = _read_needs_setup(self.cfg)
        if marker is not None:
            _log(f"backed off -- saved session is dead ({marker}); no Apple request made, re-alerting only. "
                 f"Run 'findmy_watcher.py --setup' to resume")
            self._alert_session_expired("session_expired")
            return None

        from pyicloud import PyiCloudService
        from pyicloud.exceptions import (PyiCloudAPIResponseException,
                                         PyiCloudFailedLoginException,
                                         PyiCloud2FARequiredException,
                                         PyiCloudAuthRequiredException,
                                         PyiCloudAcceptTermsException)

        facts = {"start": None}

        def _rejected(why: str):
            # one renewal attempt, else marker + alert
            ok, note = _renew_session(self.cfg, apple_id)
            _log(f"session rejected ({_session_trace(self.cfg)}); renewal {note}")
            if not ok:
                _dead("session_expired", why)

        def _dead(reason: str, why: str):
            _log(f"{why} -- saved session unusable; backing off until 'findmy_watcher.py --setup' is re-run")
            _log(f"death trace: {_session_trace(self.cfg)}")
            _log(f"death {_cycle_facts_line(self.cfg, facts['start'], facts['start'], None)}")
            _write_needs_setup(self.cfg, reason)
            self._alert_session_expired(reason)

        # password=None and authenticate=False: any path to a password sign-in fails locally, before any request.
        with _hardened_dns():
            try:
                api = PyiCloudService(apple_id, None, cookie_directory=str(_cookie_dir(self.cfg)),
                                      authenticate=False)
                facts["start"] = _token_fp(api.session.data.get("session_token"))
                if not (api.session.data.get("session_token")
                        and api.session.cookies.get("X-APPLE-WEBAUTH-TOKEN")):
                    _dead("session_expired", "no saved session token")
                    return None
                try:
                    api.data = api._validate_token()
                except PyiCloudAPIResponseException as e:
                    if _is_transient_api_error(e):
                        _log(f"session validate hit a transient error ({e!r}) -- skipping this cycle, no sign-in")
                        return None
                    _rejected(f"session validate rejected ({e!r})")
                    return None
                api._update_state()
                api._authenticate = lambda: _token_only_reauth(api)    # for Find My's 450

                if api.requires_2fa or api.requires_2sa or not api.is_trusted_session:
                    # original wording kept so existing log searches work
                    _log("session needs a fresh 2FA challenge -- run 'findmy_watcher.py --setup' again")
                    _dead("session_expired", "2FA required")
                    return None

                candidates, extra_candidates = _collect_last_seen(
                    api.devices, self.device_name_contains, self.extra_phones)
                for k, cands in extra_candidates.items():
                    if cands:
                        self.extra_last_seen[k] = datetime.fromtimestamp(
                            max(c[0] for c in cands) / 1000, tz=timezone.utc)
            except PyiCloudAcceptTermsException as e:
                _log(f"{e} -- accept the updated terms at icloud.com, no --setup or 2FA needed")
                self._alert_session_expired("accept_terms")
                return None
            except _TransientReauthError as e:
                _log(f"Find My token re-auth hit a transient error ({e}) -- skipping this cycle, no sign-in")
                return None
            except PyiCloudAuthRequiredException as e:
                # No password path exists, so retrying each tick is harmless: alert, but no marker.
                _log(f"Find My still demands re-auth after token login ({e}) -- alerting, will retry "
                     f"token-only next tick")
                self._alert_session_expired("session_expired")
                return None
            except (PyiCloudFailedLoginException, PyiCloud2FARequiredException) as e:
                _rejected(f"token re-auth rejected ({e!r})")
                return None
        _note_ok(self.cfg)
        _log(f"cycle ok ({_session_trace(self.cfg)})")
        _log(f"cycle {_cycle_facts_line(self.cfg, facts['start'], _token_fp(api.session.data.get('session_token')), _saved_matches(api))}")
        self._read_ok = True  # _renew_early() may run after the reports
        # The account lists several family phones and Jonah's old ones. Retired devices have no location, so take
        # the freshest match, never the first. device_name_contains must still be specific enough (config.yaml).
        if candidates:
            candidates.sort(key=lambda c: c[0], reverse=True)
            ts_ms, matched_name = candidates[0]
            if len(candidates) > 1:
                _log(f"{len(candidates)} devices matched {self.device_name_contains!r} with live location "
                     f"data -- picked the freshest: {matched_name!r}")
            return datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc)    # Apple sends milliseconds
        _log(f"no device matching {self.device_name_contains!r} has live location data in Find My -- check "
             f"config.yaml's findmy.device_name_contains against the actual name in Settings -> [name] -> Find My")
        return None

    def check_once(self):
        """One cycle under the hard timeout. A timeout or failure reports NOTHING, so the server sees the report
        go stale ("unknown"), never a confirmed value."""
        self._read_ok = False
        try:
            with _hard_timeout(self.check_timeout_seconds):
                self._session_age_heads_up()    # local only; before, never instead of, the Apple check
                last_seen = self._find_my_last_seen()
                if last_seen is not None:
                    self._rpc("eg_report_findmy_status", {"p_last_seen": last_seen.isoformat()})
                # Jada's phone (same Apple ID listing). A failure here never affects Jonah's report above.
                for key, seen in list(self.extra_last_seen.items()):
                    rpc = _EXTRA_PHONE_RPC.get(key)
                    if not rpc:
                        continue
                    try:
                        self._rpc(rpc, {"p_last_seen": seen.isoformat()})
                    except Exception as e:
                        _log(f"{key} phone report failed ({type(e).__name__}: {e}) -- Jonah's report is unaffected")
        except WatcherTimeout as e:
            _log(f"TIMED OUT -- {e} -- aborting this cycle, nothing reported (findmy_reported_at stays exactly "
                 f"as stale as it was; stale is never read as a confirmed on/off value -- see eg_check_phone() "
                 f"branch (e) and eg_on_red()'s fm_watcher_healthy check)")
        except Exception as e:
            _log(f"check raised {e!r} -- continuing")
        # After the reports, so a renewal can never delay or lose them.
        self._renew_early()

    def _renew_early(self):
        """Replace a still-working session before Apple ends it, after a good read only. Never raises."""
        try:
            now = datetime.now()
            if not getattr(self, "_read_ok", False) or not _renew_due(self.cfg, now):
                return
            if _renew_blocker(self.cfg, now):
                return
            creds = _load_credentials(self.cfg)
            if not creds:
                return
            age = _session_trace(self.cfg, now)
            with _hard_timeout(self.check_timeout_seconds), _hardened_dns():
                _ok, note = _renew_session(self.cfg, creds[0])
            _log(f"early renewal ({age}); renewal {note}")
        except Exception as e:
            _log(f"early renewal did not finish ({type(e).__name__})")

    def run(self):
        _log(f"active, checking every {self.check_seconds}s")
        while True:
            self.check_once()
            time.sleep(self.check_seconds)


# The installed, root-owned tree is what runs. --setup from an older copy under a home dir would save a login but
# leave the back-off marker, so the watcher would never use it. Refuse, and say what to run instead.
SYSTEM_TREE = Path("/Library/Application Support/EyeGuard")


def _setup_tree_problem(base: Path, system_tree: Path = SYSTEM_TREE) -> str | None:
    """None if --setup may run from `base`, else why not."""
    try:
        if not system_tree.is_dir():
            return None          # dev box: nothing to compare with
        if base.resolve() == system_tree.resolve():
            return None
    except OSError:
        return None
    return ("This copy of EyeGuard (%s) is not the installed one. The installed copy, which the watcher "
            "actually runs, is %s. --setup run from here saves a login but skips clearing the back-off "
            "marker and recording the setup, so the watcher keeps ignoring the new session. Nothing was "
            "changed. Run instead:\n  cd \"%s\"\n  /Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12 "
            "-m eyeguard.findmy_watcher --setup\n(or pass --allow-any-tree if you really mean this copy)"
            % (base, system_tree, system_tree))


def _load_config(path: str) -> dict:
    # main.load_config without importing the Mac-only agent: this file also runs on the G11.
    import yaml
    with open(path) as f:
        return yaml.safe_load(f)


def main():
    import argparse
    p = argparse.ArgumentParser(prog="eyeguard-findmy-watcher")
    p.add_argument("--config", default=str(_BASE / "config.yaml"))
    p.add_argument("--setup", action="store_true",
                   help="Interactive one-time (or re-run if the session "
                        "expired) Apple ID login. Run this yourself, in a "
                        "real terminal -- needs a 2FA code from your phone.")
    p.add_argument("--once", action="store_true",
                   help="Run a single check-and-report cycle and exit (for cron, "
                        "see deploy/findmy-cron.txt; a LaunchAgent loop crash-looped).")
    p.add_argument("--allow-any-tree", action="store_true",
                   help="Let --setup run from a copy of the code that is not the installed one "
                        "(not normally wanted; see _setup_tree_problem).")
    args = p.parse_args()
    if args.setup and not args.allow_any_tree:
        problem = _setup_tree_problem(_BASE)
        if problem:
            print(problem, file=sys.stderr)
            sys.exit(2)
    cfg = _load_config(args.config)

    if args.setup:
        setup(cfg)
        return

    fm = cfg.get("findmy", {})
    if not fm.get("enabled", True):
        print("[findmy_watcher] disabled in config, exiting", flush=True)
        return
    sb = cfg.get("supabase", {})
    watcher = FindMyWatcher(
        cfg=cfg, url=sb["url"], api_key=sb["api_key"],
        device_name_contains=fm.get("device_name_contains", "iPhone"),
        check_seconds=int(fm.get("check_seconds", 600)),
        check_timeout_seconds=int(fm.get("check_timeout_seconds", _DEFAULT_CHECK_TIMEOUT_SECONDS)),
        extra_phones=({"jada": list(fm["jada_device_name_contains"])}
                      if fm.get("jada_device_name_contains") else None),
    )
    lock = _try_acquire_lock(cfg)
    if lock is None:
        _log(f"SKIPPED -- a previous run is still active (non-blocking lock held) -- exiting immediately "
             f"instead of piling up; see {_lock_path(cfg)} for the pid that holds it")
        return
    try:
        if args.once:
            watcher.check_once()
        else:
            watcher.run()
    finally:
        _release_lock(lock)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        # Last resort: under launchd a crash once left no output at all, so write the traceback to a fixed path
        # (hardcoded, in case $HOME is what broke), then to /tmp.
        import traceback
        tb = f"\n--- {datetime.now().isoformat()} ---\n" + traceback.format_exc()
        for crash_path in (Path("/Users/jonahdirrim/Library/Application Support/EyeGuard-data/findmy_watcher_crash.log"),
                           Path("/tmp/findmy_watcher_crash.log")):
            try:
                crash_path.parent.mkdir(parents=True, exist_ok=True)
                with crash_path.open("a") as f:
                    f.write(tb)
                break
            except Exception:
                pass
        raise
