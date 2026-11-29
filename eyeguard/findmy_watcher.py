"""Find My cross-check for the phone-dark alert (2026-08-31).

Why this exists: the router's phone-dark detection (router/eyeguard-phone.py)
can only see the WireGuard tunnel's own liveness signals -- and those go
silent not just when the phone is genuinely off/disabled, but also whenever
iOS suspends AmneziaWG's background execution during ordinary sleep/idle
periods. Confirmed live (2026-08-29 through 2026-08-31): raising the dark
buffer and fixing a wrong-peer bug both helped real bugs, but couldn't fix
this -- from the router's side, "iOS suspended the VPN" and "the phone is
actually off" are indistinguishable, because both just look like silence.

Researched directly (2026-08-31, not guessed): there is no supported way for
ANY third-party iOS app -- including AmneziaWG, including any hypothetical
fork of it -- to get a "device is about to sleep" notification the way
eyeguard/session_watcher.py does via IOKit on macOS. Apple has actively
blocked the Darwin-notification workarounds developers used to use for this.
Checked AmneziaWG's own source (both the archived amnezia-vpn/awg-apple and
the current amnezia-vpn/amneziawg-apple) directly: neither implements the
NEPacketTunnelProvider sleep()/wake() hooks that DO exist specifically for
VPN tunnel providers, so even the app itself doesn't participate in what
little cooperation iOS offers. Building that in is possible in principle but
means forking and maintaining a security-sensitive VPN app's iOS build
indefinitely, for no guaranteed improvement (iOS's background-time budget
still governs regardless) -- a much bigger, riskier undertaking than this
file, ruled out in favor of this approach instead.

The actual fix: sidestep the problem by using a signal that ISN'T subject to
the same background-suspension rules. Apple's Find My network reports device
status using a privileged background mechanism (including Bluetooth-mesh
relay through nearby Apple devices with zero internet connectivity at all)
that Apple grants only to its own system process -- never to third-party
apps, VPN or otherwise. So Find My's last-seen timestamp stays fresh through
exactly the idle periods that suspend AmneziaWG's own keepalive, giving a
genuinely independent way to tell "phone is asleep, not off" from "phone/VPN
really is down."

No official Apple API exists for this -- `pyicloud` (an unofficial,
actively-maintained, reverse-engineered iCloud client) is the practical way
in. Real, accepted tradeoff: Apple can break its private API without notice,
and this requires storing Jonah's own Apple ID credentials locally (the only
Apple ID that can see this specific iPhone in Find My without Family Sharing
already being set up). Consistent with this project's standing trust model:
Jonah already has full admin on this Mac, so a locally-stored credential
here doesn't change what he can already reach -- the same reasoning already
applied to every other local secret in this project.

Reports via eg_report_findmy_status() (see
supabase/findmy_cross_check.sql), which stamps the report time server-side;
the ACTUAL last-seen value comes from Find My's own timestamp (an honest
signal about the phone, not something this script or the client can fake
more favorably than what Apple's API actually returned).

Two entry points:
  --setup   Interactive. Prompts for the Apple ID + password, walks through
            the 2FA challenge (needs Jonah's own phone in hand to read the
            code -- cannot be run by anyone else, cannot be automated), then
            saves a reusable session. Run this once, in a real terminal.
  (default) The periodic background loop -- reads the session --setup saved,
            checks Find My every check_seconds, reports the result. Meant to
            run as a LaunchAgent (deploy/com.eyeguard.findmy.plist) --
            doesn't need root, only reads a file in Jonah's own data dir.
"""

from __future__ import annotations

import contextlib
import fcntl
import getpass
import json
import os
import re
import signal
import socket
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .net import opener as _opener
from .net import hardened_dns as _hardened_dns

_BASE = Path(__file__).resolve().parent.parent

# Confirmed live (2026-09-02): pyicloud's internal requests.Session() calls
# have no explicit timeout set anywhere -- unlike this project's own network
# code (see net.py's module docstring for the exact same class of problem,
# fixed there but that fix only covers OUR OWN opener, not third-party
# libraries' independent networking). Watched a real bootstrapped run hang
# for 3+ minutes with no progress and no exception, on a Mac already known
# to have intermittent DNS/tunnel instability -- a plain `requests` call
# with no timeout blocks forever on a hung connection rather than failing
# cleanly, which meant every check_seconds cycle could silently wedge the
# whole watcher instead of erroring, retrying, or even being catchable by
# run()'s own try/except. socket.setdefaulttimeout() is process-global and
# applies to every socket this interpreter opens, including ones inside
# pyicloud/requests/urllib3 that never set their own -- turns an indefinite
# hang into a clean, catchable TimeoutError after a bounded wait instead.
#
# GAP FOUND (2026-09-28, while diagnosing 4 --once invocations stuck for up
# to 10 days -- oldest since 2026-09-18, found via `ps -axo pid,etime,command
# | grep run_findmy`): this fix doesn't actually cover every hang mode it was
# meant to. Read the installed pyicloud package directly (not guessed):
# pyicloud/base.py's login flow (`accountLogin`, the trust-token exchange,
# the initial `self.data` fetch) and several other `self.session.get/post`
# call sites pass NO `timeout=` kwarg at all. `requests` treats a missing
# timeout as `timeout=None`, and urllib3's `create_connection()` treats an
# explicit `None` as "block forever on this socket" -- NOT "fall back to
# socket.getdefaulttimeout()" the way an *omitted* argument would. So this
# module's own `socket.setdefaulttimeout(30)` silently does not bound those
# specific calls; confirmed by reading urllib3's own connection.py, not
# assumed. Separately, DNS resolution itself (`socket.getaddrinfo`, reached
# either directly by the system resolver in hardened_dns()'s fallback path,
# or indirectly by anything that skips this module's patch) is ALSO not
# bounded by socket.setdefaulttimeout() -- it's a libc call, not a socket
# read/connect. Either gap alone is enough to explain a multi-day hang with
# zero CPU use and zero log output, exactly what the 4 stuck processes
# looked like. Fixed below with `_hard_timeout()`, a SIGALRM-based wall-clock
# bound around the ENTIRE check -- signal delivery interrupts a blocked
# syscall wherever it is, so this is the one mechanism that actually covers
# every hang location above (known and not-yet-found alike), instead of
# chasing individual call sites inside a third-party library.
socket.setdefaulttimeout(30)

# Overall wall-clock budget for one check-and-report cycle, regardless of
# where inside it a call is blocked (see the GAP FOUND note above). Cron
# fires a fresh --once every 10 minutes by default (deploy/findmy-cron.txt);
# 120s leaves a large margin below that cadence -- comfortably more than any
# observed healthy run needs (login + device list + per-device status for a
# handful of devices), while still bounding a hang to a small fraction of one
# cron period instead of potentially forever. Configurable via
# findmy.check_timeout_seconds for the same reason every other timing knob
# in this project's config files is configurable, not hardcoded.
_DEFAULT_CHECK_TIMEOUT_SECONDS = 120


class WatcherTimeout(Exception):
    """Raised by _hard_timeout() when the wrapped block overran its budget.
    Deliberately its own type, not a bare TimeoutError -- check_once() logs
    this case with an explicit "TIMED OUT" line distinguishable from an
    ordinary caught exception, per the ops requirement that a timed-out run
    must be easy to tell apart from a normal failure or a real result when
    reading the log."""


@contextlib.contextmanager
def _hard_timeout(seconds: int):
    """Bounds the wrapped block to `seconds` wall-clock seconds, no matter
    WHERE inside it blocks -- including a DNS lookup or a `requests` call
    with no timeout of its own (see the module docstring's GAP FOUND note:
    confirmed neither is covered by socket.setdefaulttimeout()).
    SIGALRM interrupts a blocked syscall wherever it currently is, which is
    exactly the property socket-level timeouts don't have here. Main-thread
    only, by construction of signal.alarm() -- true for every caller in this
    file (check_once() runs synchronously from --once or from run()'s own
    loop, never from a worker thread). Restores the previous SIGALRM handler
    and cancels the pending alarm on every exit path (normal, exception, or
    the timeout itself), so this can never leave a stray alarm armed against
    unrelated code that runs later in the same process."""
    if not hasattr(signal, "SIGALRM"):
        # Defensive only -- every platform this project runs findmy_watcher.py
        # on (macOS cron) has SIGALRM. Never let the safety mechanism itself
        # be a new crash on some hypothetical other platform.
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


def _lock_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_watcher.lock"


def _try_acquire_lock(cfg: dict):
    """Non-blocking exclusive flock so an overlapping cron tick SKIPS
    immediately instead of piling up behind a run that's still active (or
    hung -- see the module docstring). Returns an open file handle to hold
    for the life of this run, or None if another run already holds it.
    flock is released automatically by the kernel when the holding process
    exits for ANY reason -- normal return, exception, SIGKILL, even the
    hard timeout deciding to os._exit() -- so a lock can never be left
    stuck by a process that no longer exists, only by one that's genuinely
    still running (or, before this fix existed, hung).
    Confirmed live (2026-09-28): 4 --once invocations were stuck
    simultaneously, oldest 10 days, precisely because nothing before this
    stopped cron from starting a brand new one every 10 minutes on top of
    the last."""
    path = _lock_path(cfg)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(path, "a+")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        try:
            fh.close()
        except Exception:
            pass
        return None
    try:
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()} {datetime.now().isoformat()}\n")
        fh.flush()
    except Exception:
        pass  # best-effort bookkeeping only -- never blocks holding the lock
    return fh


def _release_lock(fh) -> None:
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    try:
        fh.close()
    except Exception:
        pass


def _data_dir(cfg: dict) -> Path:
    # Same directory flag_log/pending_file already live in -- see
    # config.yaml's logging.flag_log comment for why this is the
    # user-writable one, not the root-owned code tree.
    return Path(cfg["logging"]["flag_log"]).resolve().parent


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


def _needs_setup_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_needs_setup"


def _read_needs_setup(cfg: dict) -> str | None:
    """Back-off marker (2026-10-18). Present = a previous unattended run found
    the saved Apple session dead (expired / 2FA needed / token rejected).
    While it exists, cron ticks make NO Apple network call at all -- they only
    re-raise the (server-debounced) session-expired alert. Removed by a
    successful --setup. Returns the recorded reason, or None if absent."""
    try:
        return json.loads(_needs_setup_path(cfg).read_text()).get("reason", "session_expired")
    except FileNotFoundError:
        return None
    except Exception:
        return "session_expired"  # unreadable marker still means 'back off'


def _write_needs_setup(cfg: dict, reason: str) -> None:
    try:
        _needs_setup_path(cfg).write_text(json.dumps(
            {"reason": reason, "at": datetime.now().isoformat()}))
    except Exception:
        pass  # best-effort; worst case we retry token-only next tick (no password)


def _clear_needs_setup(cfg: dict) -> None:
    try:
        _needs_setup_path(cfg).unlink()
    except FileNotFoundError:
        pass
    except Exception:
        pass


# --- Session-age heads-up (2026-10-18) -------------------------------------
# Apple's 2FA trust cannot be refreshed silently, and its lifetime is
# undocumented. Measured here: --setup 2026-09-17 ~20:45 -> trust dead
# 2026-10-18 05:02 = ~30.3 days (one sample; see the PR). So warn BEFORE that:
# a yellow dashboard row once the saved session is older than
# findmy.setup_warn_days (default 21), at most once per 24 h, until --setup is
# re-run. Pure bookkeeping: it makes no Apple call and never skips one.
_DEFAULT_SETUP_WARN_DAYS = 21
_WARN_REPEAT_SECONDS = 24 * 3600
SESSION_AGE_REASON_PREFIX = "findmy: session aging"
# The exact steps for renewing the session. Shown in the heads-up so nobody has to look them up (the 2026-11-17 renewal needed them).
SETUP_STEPS = ('In Terminal: cd "/Library/Application Support/EyeGuard" then '
               '/Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12 -m eyeguard.findmy_watcher --setup '
               '(needs your Apple password and a 2FA code; wait for the prompt before typing; '
               'if Apple answers 503, wait 45-60 minutes)')


def _last_ok_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_last_ok"


def _session_trace(cfg: dict, now: datetime | None = None) -> str:
    """One line of session facts for the log: hours since --setup and minutes
    since the last cycle that reached Apple and got a device list. Times only
    (no tokens, no device names). Never raises. Added 2026-11-24: the Apple
    session died ~9 h after login twice (2026-11-20, 2026-11-22) with no record
    of the last good cycle."""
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
    try:
        d = json.loads((_data_dir(cfg) / ".findmy_renew.json").read_text())
        if d.get("state") == "ok":
            h = (now - datetime.fromisoformat(d["last_attempt"])).total_seconds() / 3600
            parts.append(f"{h:.1f} h since renewal")
    except Exception:
        pass
    return "; ".join(parts)


def _note_ok(cfg: dict) -> None:
    try:
        _last_ok_path(cfg).write_text(datetime.now().isoformat())
    except Exception:
        pass


# --- Per-cycle session facts (2026-11-27) ----------------------------------
# The saved Apple session died four times in a row, at 05:00-06:30 and 8-12 h
# after login, though Apple's own cookies promise 30+ days. Suspects: (1) Apple
# rotates the session token every cycle and a rotation was not saved or was
# overwritten by an overlapping run; (2) a network change; (3) something Apple
# does at a fixed hour. These lines separate (1) from the rest. Facts only:
# yes/no answers and minutes. No token value is ever logged; the file below
# holds an 8-hex-char SHA-256 prefix of the token (not usable as a credential).
def _facts_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_cycle_facts.json"


def _token_fp(token) -> str | None:
    import hashlib
    return hashlib.sha256(token.encode()).hexdigest()[:8] if token else None


def _mac_wake_age_min(now_epoch: float | None = None) -> str:
    """Minutes since the Mac's last wake (sysctl kern.waketime), or 'unknown'."""
    try:
        import re, subprocess, time as _t
        out = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.waketime"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"sec\s*=\s*(\d+)", out)
        if not m:
            return "unknown"
        return f"{((now_epoch or _t.time()) - int(m.group(1))) / 60:.0f}"
    except Exception:
        return "unknown"


def _cycle_facts_line(cfg: dict, start_fp, end_fp, saved, now: datetime | None = None) -> str:
    """One log line. 'start token = previous end' is the key fact: NO means the
    token we loaded is not the one the last cycle finished with (a lost or
    overwritten save). 'rotated' = Apple issued a new token this cycle.
    'saved' = the token on disk equals the one in memory after the cycle.
    Stores this cycle's end fingerprint for the next cycle. Never raises."""
    now = now or datetime.now()
    try:
        prev = None
        gap = "unknown"
        try:
            d = json.loads(_facts_path(cfg).read_text())
            prev = d.get("end_fp")
            gap = f"{(now - datetime.fromisoformat(d['at'])).total_seconds() / 60:.0f}"
        except Exception:
            pass
        link = "unknown" if (prev is None or start_fp is None) else ("yes" if prev == start_fp else "NO")
        rot = "unknown" if (start_fp is None or end_fp is None) else ("yes" if start_fp != end_fp else "no")
        sv = "n/a" if saved is None else ("yes" if saved else "NO")
        try:
            _facts_path(cfg).write_text(json.dumps({"end_fp": end_fp, "at": now.isoformat()}))
        except Exception:
            pass
        return (f"facts: start token = previous cycle's end: {link}; token rotated this cycle: {rot}; "
                f"saved to disk after cycle: {sv}; {gap} min since previous cycle; Mac woke {_mac_wake_age_min()} min ago")
    except Exception:
        return "facts: unavailable"


def _saved_matches(api) -> bool | None:
    try:
        path = getattr(api.session, "session_path", None)
        if not path:
            return None
        on_disk = json.loads(Path(path).read_text()).get("session_token")
        return on_disk == api.session.data.get("session_token")
    except Exception:
        return None


# --- Automatic session renewal (2026-11-28) --------------------------------
# Apple rejects the token from --setup after about 8 hours (five sessions seen;
# the token never rotates). Tested 2026-11-28: one password sign-in with the
# saved trust token makes a new working session with no 2FA code and no prompt.
# Rules (approved by Jonah): renew EARLY, once the sign-in is 7 h old and the
# session still works (and as a fallback if Apple has already rejected it); at
# most one successful sign-in per _RENEW_MIN_GAP; works on a copy that replaces
# the live session only if the new one returns devices; never asks Apple to send
# a code. A network failure is retried (_RENEW_RETRY_GAP, _RENEW_MAX_TRIES in a
# row); any other failure keeps it off until --setup, and the usual alert goes
# out when the old session dies.
_RENEW_MIN_GAP = timedelta(hours=6)
_RENEW_RETRY_GAP = timedelta(minutes=20)
_RENEW_MAX_TRIES = 3
_DEFAULT_RENEW_AFTER_HOURS = 7.0


def _renew_path(cfg: dict) -> Path:
    return _data_dir(cfg) / ".findmy_renew.json"


def _reset_renew(cfg: dict) -> None:
    try:
        _renew_path(cfg).unlink()
    except FileNotFoundError:
        pass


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
    """True when the failure says only that Apple was not reached (or 5xx),
    looking through pyicloud's wrapping."""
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
    """Is the current sign-in old enough to replace before Apple ends it?
    Unknown age means no (the rejection fallback still applies)."""
    try:
        info = _read_setup_info(cfg)
        if not info or info.get("assumed"):
            return False
        signed_in = datetime.fromisoformat(info["setup_at"])
        try:
            d = json.loads(_renew_path(cfg).read_text())
            if d.get("state") == "ok":
                signed_in = max(signed_in, datetime.fromisoformat(d["last_attempt"]))
        except FileNotFoundError:
            pass
        hours = float((cfg.get("findmy") or {}).get("renew_after_hours", _DEFAULT_RENEW_AFTER_HOURS))
        return now - signed_in >= timedelta(hours=hours)
    except Exception:
        return False


def _renew_session(cfg: dict, apple_id: str, now: datetime | None = None) -> tuple[bool, str]:
    """One password sign-in on a copy of the session. (True, note) only if the
    copy then lists devices and has replaced the live session files. Logs and
    returns step names and error type names only. Never raises."""
    import shutil
    import tempfile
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
        tries = _renew_tries(cfg) + 1
        # Recorded BEFORE the attempt: a crash counts as a failure.
        _write_renew(cfg, "attempting", now, tries)
        from pyicloud import PyiCloudService
        live = _cookie_dir(cfg)
        step = "copy"
        work = Path(tempfile.mkdtemp(prefix=".findmy_renew_work-", dir=_data_dir(cfg)))
        copy = work / "session"
        shutil.copytree(live, copy)
        api = PyiCloudService(creds[0], creds[1], cookie_directory=str(copy), authenticate=False)
        asked_2fa = []

        def saw_2fa(*_a, **_k):  # record it; send no code
            asked_2fa.append(True)
            return {}

        def no_other_sign_in():  # pyicloud may call this itself after an error
            raise RuntimeError("blocked")

        api._get_mfa_auth_options = saw_2fa
        api._request_2fa_code = saw_2fa
        api._authenticate = no_other_sign_in
        old = api.session.data.get("session_token")
        if not api.session.data.get("trust_token"):
            _write_renew(cfg, "failed", now)
            return False, "failed: no trust token saved"
        step = "password sign-in"
        api._srp_authentication()
        if asked_2fa:
            _write_renew(cfg, "failed", now)
            return False, "failed: Apple demanded a 2FA code"
        if api.session.data.get("session_token") in (None, old):
            _write_renew(cfg, "failed", now)
            return False, "failed: no new session token"
        step = "accountLogin"
        _token_only_reauth(api)
        api._authenticate = lambda: _token_only_reauth(api)
        step = "device list"
        if not list(api.devices):
            _write_renew(cfg, "failed", now)
            return False, "failed: the new session listed no devices"
        step = "replace session files"
        for f in copy.iterdir():
            if f.is_file():
                tmp = live / (f.name + ".new")
                shutil.copy2(f, tmp)
                os.replace(tmp, live / f.name)
        _write_renew(cfg, "ok", now)
        return True, "renewed: new session in place, no 2FA code asked"
    except Exception as e:  # type name only: messages can carry account details
        retry = False
        try:
            tries = _renew_tries(cfg)
            retry = _is_network_error(e) and tries < _RENEW_MAX_TRIES
            _write_renew(cfg, "retry" if retry else "failed", now, tries)
        except Exception:
            pass
        if isinstance(e, WatcherTimeout):
            raise  # the whole cycle overran: let check_once report it
        return False, (f"failed at {step}: {type(e).__name__}"
                       + (" (network; will retry)" if retry else ""))
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


def _setup_info_path(cfg: dict) -> Path:
    # Beside (not inside) the session dir; holds timestamps only -- no
    # credential or session contents.
    return _data_dir(cfg) / ".findmy_setup_info.json"


def _read_setup_info(cfg: dict) -> dict | None:
    try:
        d = json.loads(_setup_info_path(cfg).read_text())
        datetime.fromisoformat(d["setup_at"])
        return d
    except Exception:
        return None  # missing or unreadable == unknown age


def _write_setup_info(cfg: dict, info: dict) -> bool:
    try:
        _setup_info_path(cfg).write_text(json.dumps(info))
        return True
    except Exception:
        return False


def _record_setup(cfg: dict, now: datetime | None = None) -> None:
    """Called by a successful --setup: the clock restarts, warning state resets."""
    _write_setup_info(cfg, {"setup_at": (now or datetime.now()).isoformat(),
                            "assumed": False, "warned_at": None})


def _setup_warn_days(cfg: dict) -> float:
    try:
        v = float((cfg.get("findmy") or {}).get("setup_warn_days",
                                                _DEFAULT_SETUP_WARN_DAYS))
        return v if v > 0 else _DEFAULT_SETUP_WARN_DAYS
    except Exception:
        return _DEFAULT_SETUP_WARN_DAYS


def _is_transient_api_error(e: Exception) -> bool:
    """True for failures that say nothing about the session being dead: no
    HTTP response at all (DNS/tunnel/timeout -- pyicloud wraps these as
    PyiCloudAPIResponseException('Request failed to iCloud') with code None)
    or a 5xx. These must NOT trigger the back-off marker or an alert."""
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
    """Replacement for PyiCloudService._authenticate in unattended mode.

    Find My's initClient returns 450 in every fresh process, because pyicloud
    2.6.5 deliberately drops the persisted X-APPLE-WEBAUTH-FMIP cookie on
    cookie-jar load (cookie_jar.py). Its recovery, authenticate(force_refresh)
    -> _authenticate(), POSTs setup.icloud.com/accountLogin with the session
    token; that response comes back hsaTrustedBrowser=False (even though
    /validate says True) so pyicloud raises 2FA-required and falls into a full
    SRP password sign-in -- the Apple "Sign In Requested" prompt, every run.
    Verified live 2026-10-18 on a copy of the session: the SAME accountLogin
    response sets the FMIP cookie and initClient/refreshClient then return all
    devices, with no password involved. So: do exactly that accountLogin, and
    do not treat the untrusted flag as fatal (dead sessions are caught by
    /validate and by accountLogin's own error status). Never touches idmsa/SRP.
    """
    from pyicloud.exceptions import (PyiCloudAPIResponseException,
                                      PyiCloudFailedLoginException)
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
    except OSError as e:  # requests' HTTPError/ConnectionError are OSErrors
        raise _TransientReauthError(repr(e)) from e
    api._update_state()


_CODE_TRIES = 3


def _clean_code(raw: str) -> str:
    """Keep only the digits of what was typed at the 2FA prompt. Anything typed ahead of the prompt (arrow keys arrive as
    escape sequences like ESC[B, a stray space, a pasted dash) used to be sent to Apple as part of the code, which Apple
    then rejected even though the digits were right (2026-11-17)."""
    return re.sub(r"\D", "", raw or "")


def _flush_typeahead() -> None:
    """Drop keys pressed before a prompt appears, so they cannot become part of the answer. No-op when stdin is not a
    terminal (tests, pipes) or termios is unavailable."""
    try:
        import termios
        if sys.stdin.isatty():
            termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)
    except Exception:
        pass


def _login_failure_message(exc: BaseException) -> str:
    """A plain-words message for a failed Apple sign-in. A 503 or rate-limit answer comes from Apple's server before the
    password is even looked at, so it must not read like a wrong password."""
    text = repr(exc)
    if "503" in text or "Service Temporarily Unavailable" in text or "429" in text or "Too Many" in text:
        return ("Apple is temporarily refusing sign-in requests (HTTP 503/429). That is Apple's server, not your password "
                "and not this program, and nothing was changed. Wait 45 to 60 minutes before trying again: retrying right "
                "away makes the throttling last longer, and every attempt sends new codes to your devices.")
    return f"Login failed: {exc}"


def setup(cfg: dict):
    """Interactive one-time login. Must be run by Jonah himself in a real
    terminal -- the 2FA code is sent to his own trusted devices, nothing
    here can read or guess it. Safe to re-run any time the saved session
    stops working (Apple sessions expire after weeks/months)."""
    print("EyeGuard Find My setup -- this needs YOUR Apple ID (the one signed "
          "into the monitored iPhone), and a 2FA code from your own device.")
    apple_id = input("Apple ID email: ").strip()
    password = getpass.getpass("Apple ID password: ")

    from pyicloud import PyiCloudService
    from pyicloud.exceptions import PyiCloudFailedLoginException

    # See net.py's hardened_dns() docstring (2026-09-04): pyicloud manages
    # its own requests.Session(), so this is the only way to give its calls
    # the same tunnel-resilient DNS resolution every other HTTP call in this
    # project already gets.
    with _hardened_dns():
        try:
            api = PyiCloudService(apple_id, password,
                                   cookie_directory=str(_cookie_dir(cfg)))
        except PyiCloudFailedLoginException as e:
            print(_login_failure_message(e))
            return
        except Exception as e:   # e.g. Apple answering 503 outside the login-failed path: never a traceback in setup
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
            # Reduces how often future runs need a fresh 2FA challenge --
            # this trusts the SESSION, not the device, and only lasts as
            # long as Apple's own trust window (weeks/months, not
            # indefinite).
            api.trust_session()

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
    """Walk Find My devices once. Returns (primary_candidates, {key: candidates}); each candidate is
    (epoch_ms, name) for a device that matches AND has live location data. `primary` is a lowercase
    substring (Jonah's own phone, unchanged behaviour). `extras` maps a key to a LIST of lowercase
    substrings that must ALL appear in the device name (Jada's phone, 2026-11-21: the iPhone 16 is
    listed under Jonah's Apple ID as 'Jonah Dirrim...' + 'iPhone 16'; Dad's or anyone else's phone
    must not match, so one word is not enough). A device is asked for its location only when it
    matches something, same as before."""
    extras = extras or {}
    prim, ext = [], {k: [] for k in extras}
    for device in devices:
        name = (device.status().get("name") or "") + " " + \
               (device.status().get("deviceDisplayName") or "")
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
        self.extra_last_seen: dict = {}     # key -> datetime, filled by _find_my_last_seen() each cycle
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.device_name_contains = device_name_contains.lower()
        self.check_seconds = check_seconds
        self.check_timeout_seconds = check_timeout_seconds
        # Shadow mode (a second install being proven, e.g. the G11): reads Find My
        # and logs, but sends NOTHING to the server. Never set in the Mac config.
        self.shadow = bool((cfg.get("findmy") or {}).get("shadow", False))

    def _rpc(self, name: str, params: dict):
        if self.shadow:
            print(f"[findmy_watcher] {datetime.now().isoformat()} shadow: not sending {name}", flush=True)
            return
        import urllib.request
        req = urllib.request.Request(
            f"{self.base}/rest/v1/rpc/{name}",
            data=json.dumps(params).encode(), method="POST",
            headers={"apikey": self.api_key,
                     "Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json"})
        with _opener.open(req, timeout=15) as r:
            r.read()

    def _post_flag(self, row: dict) -> None:
        if self.shadow:
            print(f"[findmy_watcher] {datetime.now().isoformat()} shadow: not posting a dashboard row", flush=True)
            return
        import urllib.request
        req = urllib.request.Request(
            f"{self.base}/rest/v1/flags",
            data=json.dumps(row).encode(), method="POST",
            headers={"apikey": self.api_key,
                     "Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json",
                     "Prefer": "return=minimal"})
        with _opener.open(req, timeout=15) as r:
            r.read()

    def _session_age_heads_up(self, now: datetime | None = None) -> str | None:
        """Raise ONE yellow ('alert') heads-up once the saved Find My session
        is older than findmy.setup_warn_days, at most once per 24 h, until
        --setup is re-run. Local bookkeeping only: no Apple call, never
        raises. Returns a short status string (for tests/logs).
        - no credentials / back-off marker present: None (the session-expired
          path owns those cases)
        - no setup timestamp (session predates this feature): the clock starts
          now, flagged 'assumed'; NO alert this run."""
        try:
            now = now or datetime.now()
            if _load_credentials(self.cfg) is None or _read_needs_setup(self.cfg) is not None:
                return None
            info = _read_setup_info(self.cfg)
            if info is None:
                _write_setup_info(self.cfg, {"setup_at": now.isoformat(),
                                             "assumed": True, "warned_at": None})
                print(f"[findmy_watcher] {now.isoformat()} no --setup timestamp "
                      f"on record (session predates age tracking) -- starting "
                      f"the session-age clock now; no alert", flush=True)
                return "clock_started"
            age = max((now - datetime.fromisoformat(info["setup_at"])).total_seconds(), 0) / 86400
            limit = _setup_warn_days(self.cfg)
            if age < limit:
                return "fresh"
            warned = info.get("warned_at")
            if warned:
                try:
                    if (now - datetime.fromisoformat(warned)).total_seconds() < _WARN_REPEAT_SECONDS:
                        return "debounced"
                except Exception:
                    pass  # unreadable warned_at: treat as never warned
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
            print(f"[findmy_watcher] {now.isoformat()} session is {days} days "
                  f"old (threshold {limit:g}) -- raised yellow heads-up", flush=True)
            return "warned"
        except Exception as e:
            print(f"[findmy_watcher] {datetime.now().isoformat()} session-age "
                  f"check failed ({e!r}) -- ignored", flush=True)
            return "error"

    def _alert_session_expired(self, reason: str):
        """Called the moment login fails, a fresh 2FA challenge is needed, or
        (added 2026-09-14) Apple is blocking on an unaccepted ToS update --
        Jonah asked for this to be immediate, not a delayed staleness check
        (see supabase/findmy_session_expired_alert.sql). `reason` selects the
        email's instructions server-side -- 'accept_terms' needs a different,
        much simpler fix (just accept the prompt at icloud.com) than
        'session_expired' (needs --setup re-run with a 2FA code), and sending
        the wrong instructions for the actual cause would send Jonah looking
        for a --setup prompt that was never the problem. One shared debounce
        flag still covers both (see that RPC's own definition for why that's
        fine, not a regression) -- calling this every check_seconds while
        either stays broken only sends one email, not one per cycle.
        Best-effort: must never raise back into the caller (which is already
        mid-error-handling for the failure itself)."""
        try:
            self._rpc("eg_report_findmy_session_expired", {"p_reason": reason})
        except Exception as e:
            print(f"[findmy_watcher] {datetime.now().isoformat()} failed to "
                  f"report session-expired ({reason}): {e!r}", flush=True)

    def _find_my_last_seen(self) -> datetime | None:
        """Returns the phone's Find My last-seen timestamp, or None if the
        credentials/session aren't set up yet, the session has expired
        (needs `--setup` re-run), no matching device was found, or Find My
        has no location data for it right now (e.g. it's genuinely offline
        with no recent mesh contact either -- itself meaningful, handled by
        the caller reporting nothing rather than a stale/wrong value)."""
        self.extra_last_seen = {}
        creds = _load_credentials(self.cfg)
        if creds is None:
            print(f"[findmy_watcher] {datetime.now().isoformat()} no saved "
                  f"credentials -- run 'findmy_watcher.py --setup' once, "
                  f"interactively, as jonahdirrim", flush=True)
            return None
        apple_id, _password = creds  # password deliberately NOT used here

        # Back-off (2026-10-18): once an unattended run has found the session
        # dead, do not touch Apple again until --setup is re-run. Alert only.
        marker = _read_needs_setup(self.cfg)
        if marker is not None:
            print(f"[findmy_watcher] {datetime.now().isoformat()} backed "
                  f"off -- saved session is dead ({marker}); no Apple "
                  f"request made, re-alerting only. Run 'findmy_watcher.py "
                  f"--setup' to resume", flush=True)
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
            # Apple rejected the saved session: try ONE renewal, else give up
            # exactly as before (marker + alert).
            ok, note = _renew_session(self.cfg, apple_id)
            print(f"[findmy_watcher] {datetime.now().isoformat()} session rejected "
                  f"({_session_trace(self.cfg)}); renewal {note}", flush=True)
            if not ok:
                _dead("session_expired", why)

        def _dead(reason: str, why: str):
            print(f"[findmy_watcher] {datetime.now().isoformat()} {why} -- "
                  f"saved session unusable; backing off until 'findmy_watcher"
                  f".py --setup' is re-run",
                  flush=True)
            print(f"[findmy_watcher] {datetime.now().isoformat()} death trace: "
                  f"{_session_trace(self.cfg)}", flush=True)
            print(f"[findmy_watcher] {datetime.now().isoformat()} death "
                  f"{_cycle_facts_line(self.cfg, facts['start'], facts['start'], None)}", flush=True)
            _write_needs_setup(self.cfg, reason)
            self._alert_session_expired(reason)

        # ROOT CAUSE of the 2026-10-18 "Apple Account Sign In Requested"
        # prompts (read from the installed pyicloud 2.6.5, not guessed):
        # PyiCloudService(apple_id, password) runs authenticate(), and ANY
        # failure of its /validate probe -- including a transient DNS/tunnel
        # error -- falls through to _authenticate() -> _srp_authentication(),
        # a full password sign-in that Apple surfaces as a sign-in prompt.
        # Separately, api.devices -> findmyiphone._refresh_client_with_reauth()
        # calls authenticate(force_refresh=True) on a Find My 450, which skips
        # /validate and goes straight to the same SRP path. Both are only
        # reachable if pyicloud HOLDS the password. So unattended mode never
        # gives it one (password=None, authenticate=False): SRP then raises
        # 'No password set' locally, before any network request. The ONLY
        # unattended password use is _renew_session() (2026-11-28), after Apple
        # has rejected the session.
        with _hardened_dns():
            try:
                api = PyiCloudService(apple_id, None,
                                       cookie_directory=str(_cookie_dir(self.cfg)),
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
                        # Network blip: say nothing, change nothing, retry
                        # next tick. (Before: this escalated to a password
                        # sign-in.)
                        print(f"[findmy_watcher] {datetime.now().isoformat()} "
                              f"session validate hit a transient error "
                              f"({e!r}) -- skipping this cycle, no sign-in",
                              flush=True)
                        return None
                    _rejected(f"session validate rejected ({e!r})")
                    return None
                api._update_state()
                # Token-only re-auth for Find My's 450 (see helper docstring);
                # with no password held, SRP is unreachable regardless.
                api._authenticate = lambda: _token_only_reauth(api)

                if api.requires_2fa or api.requires_2sa or not api.is_trusted_session:
                    # Prints the original message so existing log greps work.
                    print(f"[findmy_watcher] {datetime.now().isoformat()} "
                          f"session needs a fresh 2FA challenge -- run "
                          f"'findmy_watcher.py --setup' again", flush=True)
                    _dead("session_expired", "2FA required")
                    return None

                candidates, extra_candidates = _collect_last_seen(
                    api.devices, self.device_name_contains, self.extra_phones)
                for k, cands in extra_candidates.items():
                    if cands:
                        self.extra_last_seen[k] = datetime.fromtimestamp(
                            max(c[0] for c in cands) / 1000, tz=timezone.utc)
            except PyiCloudAcceptTermsException as e:
                print(f"[findmy_watcher] {datetime.now().isoformat()} {e} "
                      f"-- accept the updated terms at icloud.com, no "
                      f"--setup or 2FA needed", flush=True)
                self._alert_session_expired("accept_terms")
                return None
            except _TransientReauthError as e:
                print(f"[findmy_watcher] {datetime.now().isoformat()} Find My "
                      f"token re-auth hit a transient error ({e}) -- "
                      f"skipping this cycle, no sign-in", flush=True)
                return None
            except PyiCloudAuthRequiredException as e:
                # Token re-auth succeeded but Find My still wants more. No
                # password path exists, so retrying each tick is harmless
                # (and self-heals); alert, but no back-off marker.
                print(f"[findmy_watcher] {datetime.now().isoformat()} Find My "
                      f"still demands re-auth after token login ({e}) -- "
                      f"alerting, will retry token-only next tick", flush=True)
                self._alert_session_expired("session_expired")
                return None
            except (PyiCloudFailedLoginException,
                    PyiCloud2FARequiredException) as e:
                # accountLogin rejected the session token (really expired).
                _rejected(f"token re-auth rejected ({e!r})")
                return None
        _note_ok(self.cfg)
        print(f"[findmy_watcher] {datetime.now().isoformat()} cycle ok "
              f"({_session_trace(self.cfg)})", flush=True)
        print(f"[findmy_watcher] {datetime.now().isoformat()} cycle "
              f"{_cycle_facts_line(self.cfg, facts['start'], _token_fp(api.session.data.get('session_token')), _saved_matches(api))}",
              flush=True)
        self._read_ok = True  # _renew_early() may run after the reports
        # Confirmed live (2026-09-02): this Apple ID has visibility into
        # a large shared/family group -- device_name_contains alone is
        # NOT enough to identify the right phone. Two real hazards
        # found: (1) several OTHER family members' devices also contain
        # "iPhone" in their name, so a broad match string can pick a
        # stranger's phone, not just Jonah's own; (2) Jonah's own Find
        # My history has FOUR old iPhones still listed (previously-owned
        # devices never fully expire from this list) alongside the
        # current one -- taking the FIRST name match, as this used to,
        # depended entirely on API ordering luck (confirmed: the current
        # phone happened to sort first, but nothing guarantees that
        # stays true). Fixed to collect EVERY device matching
        # device_name_contains that has ANY live location data (retired
        # devices report loc=None, naturally excluding them), then pick
        # whichever has the MOST RECENT timestamp -- the genuinely-in-
        # use phone, not whichever the API happened to list first. Still
        # depends on device_name_contains being scoped tightly enough to
        # exclude other family members (e.g. "Jonah's iPhone", not a
        # bare "iPhone") -- this fixes the ordering hazard, not the
        # scoping one, which is a config.yaml concern.
        if candidates:
            candidates.sort(key=lambda c: c[0], reverse=True)
            ts_ms, matched_name = candidates[0]
            if len(candidates) > 1:
                print(f"[findmy_watcher] {datetime.now().isoformat()} "
                      f"{len(candidates)} devices matched "
                      f"{self.device_name_contains!r} with live location "
                      f"data -- picked the freshest: {matched_name!r}",
                      flush=True)
            # Apple's timeStamp is epoch milliseconds.
            return datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc)
        print(f"[findmy_watcher] {datetime.now().isoformat()} no device "
              f"matching {self.device_name_contains!r} has live location "
              f"data in Find My -- check config.yaml's "
              f"findmy.device_name_contains against the actual name in "
              f"Settings -> [name] -> Find My", flush=True)
        return None

    def check_once(self):
        """One check-and-report cycle. Shared by run() (the old
        LaunchAgent-loop mode, kept for now in case cron ever needs
        replacing) and the cron entry point (--once, see main()) -- cron
        itself handles the every-check_seconds scheduling in that mode, so
        this just does a single cycle and returns.

        Wrapped in a hard overall timeout (see module docstring's GAP FOUND
        note and _hard_timeout()'s own docstring) -- bounds the WHOLE cycle
        regardless of where inside it a call hangs, not just the pieces that
        already had their own socket-level timeout. On a timeout (or any
        other exception) this returns WITHOUT calling
        eg_report_findmy_status() -- last_seen is only computed and only
        reported inside the same try, so a timed-out/failed cycle can never
        be read downstream as a confirmed on/off value. Server-side,
        findmy_reported_at simply stays exactly as stale as it already was:
        eg_check_phone() branch (e) treats prolonged staleness as its own
        backstop condition, and eg_on_red()'s fm_watcher_healthy check
        already refuses to treat a stale findmy_last_seen as corroborating
        evidence either way (see supabase/findmy_ToS_gap_and_stale_
        backstop.sql) -- both existed before this fix and are unchanged by
        it; this fix just makes sure a timeout actually reaches that
        existing "unknown, not confirmed" path instead of hanging forever
        and never reaching it at all."""
        self._read_ok = False
        try:
            with _hard_timeout(self.check_timeout_seconds):
                self._session_age_heads_up()  # local-only; before, never instead of, the Apple check
                last_seen = self._find_my_last_seen()
                if last_seen is not None:
                    self._rpc("eg_report_findmy_status",
                              {"p_last_seen": last_seen.isoformat()})
                # Jada's phone (same Apple ID listing). Reported ONLY when a matching device with
                # live location was found; failure here never affects Jonah's report above.
                for key, seen in list(self.extra_last_seen.items()):
                    rpc = _EXTRA_PHONE_RPC.get(key)
                    if not rpc:
                        continue
                    try:
                        self._rpc(rpc, {"p_last_seen": seen.isoformat()})
                    except Exception as e:
                        print(f"[findmy_watcher] {datetime.now().isoformat()} {key} phone report failed "
                              f"({type(e).__name__}: {e}) -- Jonah's report is unaffected", flush=True)
        except WatcherTimeout as e:
            print(f"[findmy_watcher] {datetime.now().isoformat()} TIMED "
                  f"OUT -- {e} -- aborting this cycle, nothing reported "
                  f"(findmy_reported_at stays exactly as stale as it was; "
                  f"stale is never read as a confirmed on/off value -- see "
                  f"eg_check_phone() branch (e) and eg_on_red()'s "
                  f"fm_watcher_healthy check)", flush=True)
        except Exception as e:
            # A bad check must never kill the caller -- same rule as every
            # other background watcher in this project.
            print(f"[findmy_watcher] {datetime.now().isoformat()} check "
                  f"raised {e!r} -- continuing", flush=True)
        # After the reports, so a renewal can never delay or lose them.
        self._renew_early()

    def _renew_early(self):
        """Replace a still-working session before Apple ends it (about 8 h).
        Only after a good read this cycle. Never raises."""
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
            print(f"[findmy_watcher] {datetime.now().isoformat()} early renewal "
                  f"({age}); renewal {note}", flush=True)
        except Exception as e:
            print(f"[findmy_watcher] {datetime.now().isoformat()} early renewal "
                  f"did not finish ({type(e).__name__})", flush=True)

    def run(self):
        print(f"[findmy_watcher] {datetime.now().isoformat()} active, "
              f"checking every {self.check_seconds}s", flush=True)
        while True:
            self.check_once()
            time.sleep(self.check_seconds)

# The installed code tree is root-owned and is what launchd runs. A second,
# older copy under a user's home (left from the first install, Sep 2026) has no
# marker-clearing or setup-recording code: running --setup from it saves a
# login but silently leaves the back-off marker in place, so the watcher never
# uses the new session (seen 2026-11-21). Refuse, and say what to run instead.
SYSTEM_TREE = Path("/Library/Application Support/EyeGuard")


def _setup_tree_problem(base: Path, system_tree: Path = SYSTEM_TREE) -> str | None:
    """None if --setup may run from `base`; otherwise a message saying why not.
    Pure (no I/O beyond resolving paths) so it is testable."""
    try:
        if not system_tree.is_dir():
            return None          # no installed tree on this machine (dev box): nothing to compare with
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
    # Same as main.load_config, without importing the Mac-only agent: this file also runs on the G11.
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
                   help="Run a single check-and-report cycle and exit, "
                        "instead of looping forever. For cron -- see "
                        "deploy/findmy-cron.txt. Switched to this (2026-09-02) "
                        "after a LaunchAgent running this same script "
                        "reproducibly crash-looped under launchd's GUI "
                        "domain (exit 78/EX_CONFIG, zero log output "
                        "anywhere, not reproducible by running the exact "
                        "same command+environment directly) -- ruled out "
                        "environment variables, ThrottleInterval, and "
                        "-m-module-vs-direct-script invocation as the cause "
                        "before giving up on diagnosing it further and "
                        "switching to cron, which doesn't go through "
                        "launchd/Background Task Management at all.")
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
        check_timeout_seconds=int(fm.get("check_timeout_seconds",
                                          _DEFAULT_CHECK_TIMEOUT_SECONDS)),
        extra_phones=({"jada": list(fm["jada_device_name_contains"])}
                      if fm.get("jada_device_name_contains") else None),
    )
    # Non-blocking lock covers BOTH entry points (see _try_acquire_lock()'s
    # docstring) -- --once is cron's mode and the one that was actually
    # found piling up, but run() (the legacy LaunchAgent loop, kept for now)
    # gets the same protection for free rather than leaving it exposed to
    # the identical class of bug if it's ever used again.
    lock = _try_acquire_lock(cfg)
    if lock is None:
        print(f"[findmy_watcher] {datetime.now().isoformat()} SKIPPED -- "
              f"a previous run is still active (non-blocking lock held) -- "
              f"exiting immediately instead of piling up; see "
              f"{_lock_path(cfg)} for the pid that holds it", flush=True)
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
        raise  # argparse's own --help/bad-args exit -- not a crash, don't log it
    except BaseException:
        # Confirmed live (2026-09-02): this LaunchAgent crash-looped
        # (launchctl showing runs climbing fast, exit code 78/EX_CONFIG)
        # with a COMPLETELY EMPTY StandardErrorPath log every single time --
        # running the exact same command manually, outside launchd, worked
        # fine and printed normally. Something about launchd's invocation
        # environment is different enough to cause a crash before Python's
        # own default traceback-to-stderr even reaches the log file (or
        # reaches it in a way this specific launchd config doesn't capture
        # -- unconfirmed which). This is a last-resort catch specifically to
        # find out: writes the full traceback to a fixed path in the SAME
        # user-writable data dir every other diagnostic file in this project
        # already uses, independent of whatever is going wrong with
        # stdout/stderr capture under launchd. If this file appears empty
        # too after a crash, the process is being killed externally (jetsam,
        # a signal) before Python's own exception machinery ever runs at
        # all -- a meaningfully different, more serious finding than a
        # normal unhandled exception.
        import traceback
        tb = f"\n--- {datetime.now().isoformat()} ---\n" + traceback.format_exc()
        # Hardcoded absolute path, NOT Path.home() -- if home-directory
        # resolution itself is what's going wrong under launchd (unproven,
        # but Path.home() depends on $HOME/pwd lookups that could behave
        # differently in a stripped launchd environment), a dynamic path
        # could silently fail here too, hidden by this except-and-continue,
        # making the "empty crash log" finding meaningless either way.
        # Matches the exact path this file's own plist already hardcodes
        # for StandardOutPath/StandardErrorPath.
        wrote = False
        try:
            crash_path = Path("/Users/jonahdirrim/Library/Application Support/EyeGuard-data/findmy_watcher_crash.log")
            crash_path.parent.mkdir(parents=True, exist_ok=True)
            with crash_path.open("a") as f:
                f.write(tb)
            wrote = True
        except Exception:
            pass
        if not wrote:
            # Last-resort fallback: /tmp is world-writable regardless of
            # user/home-resolution issues -- if even THIS fails, something
            # more fundamental than a permissions/path problem is going on.
            try:
                with open("/tmp/findmy_watcher_crash.log", "a") as f:
                    f.write(tb)
            except Exception:
                pass
        raise
