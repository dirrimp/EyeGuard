"""Session/account watcher: a root LaunchDaemon.

The monitor is a per-user LaunchAgent and sees only its own session. A second macOS account would leave it
heartbeating "alive" while blind, so something root-level has to look across sessions. It holds no secret
(the same public anon key as everything else).

Every check_seconds it reports, through eg_watcher_heartbeat() (server-stamped time):
  1. a local user account that was not in the baseline
  2. a console session that is not expected_user
  3. executable code loaded into the monitor from outside the trusted roots (DYLD_INSERT_LIBRARIES style)
  4. a debugger attached to the monitor (the kernel's P_TRACED flag)
  5. the monitor not running under the hardened runtime, or allowing debugger attach
It also reports sleep, wake and boot, the SSH keys that can log in, and the monitor's code fingerprint.

Tamper-EVIDENT, not tamper-proof: killing this daemon shows up as its own gone-dark alert, and deleting the
baseline only re-baselines. What it closes is the SILENT case.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import json
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import agent_build
from . import sleep_marker
from . import ssh_watch
from .net import opener as _opener

_BASE = Path(__file__).resolve().parent.parent
_BASELINE_PATH = _BASE / "session_watcher_baseline.json"

_MIN_HUMAN_UID = 500    # macOS reserves lower UIDs for system accounts

# Trusted ROOTS, not a file list: no baseline to tamper with, nothing to update for new bundled libraries.
_TRUSTED_LIB_PREFIXES = (
    "/Applications/EyeGuard.app/",
    "/usr/lib/",
    "/usr/libexec/",
    "/System/Library/",
)

# A vmmap region line ends "<cur>/<max> SM=<mode> <path>", and paths contain spaces, so anchor there. Only
# the CURRENT protection counts: read-only resource files often show "r--/rwx" and are not loaded code.
_VMMAP_LINE_RE = re.compile(r"([a-zA-Z-]+)/[a-zA-Z-]+\s+SM=\S+\s+(/.+)$")

# sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID, pid). Values taken from the real headers with a C program, not
# guessed: a wrong offset fails silently as "not traced", so the returned size is checked on every call.
_CTL_KERN, _KERN_PROC, _KERN_PROC_PID = 1, 14, 1
_P_FLAG_OFFSET = 32     # offsetof(struct kinfo_proc, kp_proc.p_flag)
_P_TRACED = 0x800
_KINFO_PROC_SIZE = 648  # sizeof(struct kinfo_proc) on this target

# argtypes matter: without them ctypes corrupts data silently instead of failing.
_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
                         ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                         ctypes.c_void_p, ctypes.c_size_t]
_libc.sysctl.restype = ctypes.c_int
# int csops(pid_t, unsigned int ops, void *useraddr, size_t)
_libc.csops.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t]
_libc.csops.restype = ctypes.c_int
_CS_OPS_STATUS = 0
_CS_GET_TASK_ALLOW = 0x00000004   # debugger attach permitted: must be CLEAR
_CS_RUNTIME = 0x00010000          # hardened runtime: must be SET


def _log(msg: str):
    print(f"[session_watcher] {datetime.now().isoformat()} {msg}", flush=True)


def _output(cmd: list, timeout: int) -> str | None:
    """A command's stdout, or None if it could not run. A hiccup skips this cycle; it never raises an alert."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return None


def _agent_unhardened(pid: int) -> bool | None:
    """True if the LIVE process lacks the hardened runtime or permits debugger attach (a swapped
    interpreter). None if unknown this cycle."""
    try:
        flags = ctypes.c_uint32(0)
        if _libc.csops(pid, _CS_OPS_STATUS, ctypes.byref(flags), ctypes.sizeof(flags)) != 0:
            return None
        f = flags.value
        return not (f & _CS_RUNTIME) or bool(f & _CS_GET_TASK_ALLOW)
    except Exception:
        return None


def _is_debugger_attached(pid: int) -> bool | None:
    """The kernel's P_TRACED flag. None on any failure, including an unexpected struct size."""
    try:
        mib = (ctypes.c_int * 4)(_CTL_KERN, _KERN_PROC, _KERN_PROC_PID, pid)
        size = ctypes.c_size_t(0)
        if _libc.sysctl(mib, 4, None, ctypes.byref(size), None, 0) != 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if _libc.sysctl(mib, 4, buf, ctypes.byref(size), None, 0) != 0:
            return None
        if size.value != _KINFO_PROC_SIZE:
            return None
        p_flag = int.from_bytes(buf.raw[_P_FLAG_OFFSET:_P_FLAG_OFFSET + 4], "little")
        return (p_flag & _P_TRACED) != 0
    except Exception:
        return None


def _local_user_accounts() -> dict[str, int] | None:
    """{username: uid} for human accounts, or None if it cannot be read."""
    out = _output(["dscl", ".", "-list", "/Users", "UniqueID"], 10)
    if out is None:
        return None
    accounts: dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        try:
            uid = int(parts[1])
        except ValueError:
            continue
        if uid >= _MIN_HUMAN_UID:
            accounts[parts[0]] = uid
    return accounts


def _active_console_user() -> str | None:
    """Owner of the console session, or None if it cannot be read."""
    out = _output(["stat", "-f", "%Su", "/dev/console"], 5)
    return (out or "").strip() or None


def _monitor_agent_pid() -> int | None:
    """PID of run_agent.py, or None if it is not running (its own heartbeat check covers that)."""
    lines = (_output(["pgrep", "-f", "run_agent.py"], 10) or "").strip().splitlines()
    try:
        return int(lines[0]) if lines else None
    except ValueError:
        return None


def _loaded_executable_paths(pid: int) -> set[str] | None:
    """Files mapped into `pid` with currently-executable protection. None if vmmap failed."""
    out = _output(["vmmap", str(pid)], 20)
    if out is None:
        return None
    matches = (_VMMAP_LINE_RE.search(line) for line in out.splitlines())
    return {m.group(2) for m in matches if m and "x" in m.group(1)} or None


def _untrusted_library(pid: int) -> str | None:
    """The first loaded code from outside the trusted roots, else None."""
    paths = _loaded_executable_paths(pid) or ()
    return next((p for p in sorted(paths) if not p.startswith(_TRUSTED_LIB_PREFIXES)), None)


def _load_baseline() -> dict[str, int] | None:
    try:
        return json.loads(_BASELINE_PATH.read_text())
    except Exception:
        return None


def _save_baseline(accounts: dict[str, int]):
    try:
        _BASELINE_PATH.write_text(json.dumps(accounts))
    except OSError:
        pass  # the next cycle re-derives it


# ---- sleep/wake, via IOKit ----------------------------------------------------
# This daemon is suspended during real sleep and has no GUI session for NSWorkspace notifications, so it
# registers with the kernel and tells the server "a gap is coming" before it happens.
_IOKit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
_CF = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")

_IOServiceInterestCallback = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p)

_IOKit.IORegisterForSystemPower.restype = ctypes.c_uint32
_IOKit.IORegisterForSystemPower.argtypes = [
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    _IOServiceInterestCallback, ctypes.POINTER(ctypes.c_uint32)]
_IOKit.IONotificationPortGetRunLoopSource.restype = ctypes.c_void_p
_IOKit.IONotificationPortGetRunLoopSource.argtypes = [ctypes.c_void_p]
_IOKit.IOAllowPowerChange.restype = ctypes.c_int
_IOKit.IOAllowPowerChange.argtypes = [ctypes.c_uint32, ctypes.c_long]

_CF.CFRunLoopGetCurrent.restype = ctypes.c_void_p
_CF.CFRunLoopAddSource.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
_CF.CFRunLoopRun.restype = None
_kCFRunLoopDefaultMode = ctypes.c_void_p.in_dll(_CF, "kCFRunLoopDefaultMode")

# IOMessage.h: iokit_common_msg(x) = 0xe0000000 | x
_K_CAN_SLEEP = 0xE0000270
_K_WILL_SLEEP = 0xE0000280
_K_WILL_NOT_SLEEP = 0xE0000290
_K_HAS_POWERED_ON = 0xE0000300
_K_WILL_POWER_OFF = 0xE0000250
_K_WILL_RESTART = 0xE0000310


class SleepWatcher:
    """Tells the server a real sleep or shutdown is starting (eg_watcher_report_sleep)."""

    def __init__(self, watcher: "SessionWatcher"):
        self.watcher = watcher
        self._root_port = 0
        self._callback = None  # kept alive so ctypes can't collect the trampoline

    def _lan_relay(self, reason: str) -> bool:
        """One UDP packet to the router (eyeguard-phone.py's sleep_relay_loop). It needs no DNS, VPN or
        internet, so it beats the OS's sleep deadline. True only means the send did not fail."""
        w = self.watcher
        if not (w.sleep_relay_router_ip and w.sleep_relay_token):
            return False
        import socket as _socket
        sock = None
        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            sock.settimeout(0.5)
            sock.sendto(json.dumps({"token": w.sleep_relay_token, "reason": reason}).encode(),
                        (w.sleep_relay_router_ip, w.sleep_relay_port))
            return True
        except Exception:
            return False
        finally:
            if sock is not None:
                sock.close()

    def _report_sleep(self, reason: str):
        """LAN relay first, then a direct call with a short timeout (for when away from the router). Both are
        best effort and neither may hold up the sleep; if both fail the server alerts as usual."""
        relay_sent = self._lan_relay(reason)
        if relay_sent:
            _log(f"IOKit: {reason} -- sent LAN relay to router")
        try:
            self.watcher._rpc("eg_watcher_report_sleep", {}, timeout=3)
            _log(f"IOKit: {reason} -- also reported sleep directly to server")
        except Exception as e:
            _log(f"IOKit: {reason} -- direct report failed: {e!r}"
                 f"{' (LAN relay was sent though)' if relay_sent else ''}")

    def _handle(self, refcon, service, message_type, message_arg):
        try:
            if message_type == _K_WILL_SLEEP:
                # FIRST, and local only, so it cannot eat the sleep deadline: deploy_watcher must not restart
                # the monitor during a DarkWake (eyeguard/sleep_marker.py).
                sleep_marker.mark_asleep()
                self._report_sleep("WillSleep")
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
            elif message_type == _K_CAN_SLEEP:
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
            elif message_type == _K_WILL_NOT_SLEEP:
                sleep_marker.clear_asleep()     # sleep cancelled: deploys may proceed
            elif message_type == _K_HAS_POWERED_ON:
                sleep_marker.clear_asleep()     # a real full wake
                _log("IOKit: HasPoweredOn -- forcing an immediate check-in")
                self.watcher.heartbeat_now()
            elif message_type in (_K_WILL_POWER_OFF, _K_WILL_RESTART):
                self._report_sleep("WillPowerOff" if message_type == _K_WILL_POWER_OFF else "WillRestart")
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
        except Exception:
            pass  # a bad power notification must never kill this thread

    def run(self):
        """Blocks in a CFRunLoop; call on its own daemon thread."""
        notify_port = ctypes.c_void_p()
        notifier = ctypes.c_uint32()
        self._callback = _IOServiceInterestCallback(self._handle)
        self._root_port = _IOKit.IORegisterForSystemPower(
            None, ctypes.byref(notify_port), self._callback, ctypes.byref(notifier))
        if not self._root_port:
            print("[session_watcher] IORegisterForSystemPower failed -- "
                  "sleep-awareness disabled, dark-alert false positives on "
                  "sleep are possible again", flush=True)
            return
        rl_source = _IOKit.IONotificationPortGetRunLoopSource(notify_port)
        _CF.CFRunLoopAddSource(_CF.CFRunLoopGetCurrent(), rl_source, _kCFRunLoopDefaultMode)
        print("[session_watcher] IOKit sleep/wake watcher active", flush=True)
        _CF.CFRunLoopRun()


# ---- boot reconciliation -------------------------------------------------------
# Lets the server tell a REBOOT from a KILLED watcher (supabase/boot_reconcile.sql). Sent once per start,
# BEFORE the first heartbeat, so the server still sees the last pre-gap one. It is the Mac's word: evidence.
_BOOTTIME_RE = re.compile(r"sec\s*=\s*(\d+)")


def boot_time_utc(sysctl_out: str | None = None) -> str | None:
    """ISO-8601 UTC boot time from `sysctl -n kern.boottime` ('{ sec = 1792374535, usec = 98 } ...')."""
    if sysctl_out is None:
        sysctl_out = _output(["/usr/sbin/sysctl", "-n", "kern.boottime"], 10)
    try:
        m = _BOOTTIME_RE.search(sysctl_out)
        return datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc).isoformat() if m else None
    except Exception:
        return None


def prev_shutdown_clean(last_out: str | None = None) -> bool | None:
    """`last reboot shutdown`, newest first: a shutdown row right after the current boot's reboot row means
    it went down cleanly; another reboot row means power loss or a crash. None if it cannot tell."""
    if last_out is None:
        last_out = _output(["/usr/bin/last", "reboot", "shutdown"], 15)
    try:
        kinds = [ln.split()[0] for ln in last_out.splitlines()
                 if ln.strip() and ln.split()[0] in ("reboot", "shutdown")]
    except Exception:
        return None
    if len(kinds) < 2 or kinds[0] != "reboot":
        return None
    return kinds[1] == "shutdown"


class SessionWatcher:
    # Same schedule as uploader.py: ~32 s, well inside check_seconds. With one attempt per 120 s tick, two
    # blips would pass the server's 3 minute threshold.
    _FAST_RETRY_BACKOFF = (3, 9, 20)
    _boot_reported = False

    def __init__(self, url: str, api_key: str, expected_user: str,
                 check_seconds: int = 120, sleep_relay_router_ip: str = "",
                 sleep_relay_port: int = 51900, sleep_relay_token: str = ""):
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.expected_user = expected_user
        self.check_seconds = check_seconds
        self.sleep_relay_router_ip = sleep_relay_router_ip   # optional: empty skips the LAN relay
        self.sleep_relay_port = sleep_relay_port
        self.sleep_relay_token = sleep_relay_token
        self._rpc_lock = threading.Lock()

    def _rpc(self, name: str, params: dict, timeout: int = 15):
        """Bound to the physical interface (net.py). Serialised: a heartbeat already in flight must not land
        after the sleep report and erase it."""
        with self._rpc_lock:
            req = urllib.request.Request(
                f"{self.base}/rest/v1/rpc/{name}",
                data=json.dumps(params).encode(), method="POST",
                headers={"apikey": self.api_key,
                         "Authorization": f"Bearer {self.api_key}",
                         "Content-Type": "application/json"})
            with _opener.open(req, timeout=timeout) as r:
                r.read()

    def _rpc_with_fast_retry(self, fn: str, args: dict):
        """Retry 5xx and network faults within this tick. 4xx fails at once: it is a deploy bug."""
        last = None
        for delay in (0,) + self._FAST_RETRY_BACKOFF:
            if delay:
                time.sleep(delay)
            try:
                self._rpc(fn, args)
                return
            except urllib.error.HTTPError as e:
                last = e
                if e.code < 500:
                    raise
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last = e
        raise last

    def _maybe_report_boot(self):
        """Once per start. A failure is retried next cycle and never delays a heartbeat."""
        if self._boot_reported:
            return
        boot = boot_time_utc()
        if boot is None:
            self._boot_reported = True        # nothing to report here; do not retry forever
            return
        try:
            self._rpc("eg_report_boot", {"p_boot_at": boot, "p_prev_shutdown_clean": prev_shutdown_clean()})
            self._boot_reported = True
            _log(f"boot time reported ({boot})")
        except urllib.error.HTTPError as e:
            if e.code < 500:      # retrying cannot fix a 4xx; the next start reports again
                self._boot_reported = True
                _log(f"boot report rejected by the server (HTTP {e.code}) -- not retrying this start")
            else:
                _log(f"boot report failed: {e!r} -- will retry next cycle")
        except Exception as e:
            _log(f"boot report failed: {e!r} -- will retry next cycle")

    def _check_once(self) -> tuple[bool, bool, bool, bool, bool]:
        """(new_account, wrong_user, untrusted_library, debugger_attached, agent_unhardened).
        Unreadable is never a signal."""
        new_account = False
        current = _local_user_accounts()
        if current is not None:
            baseline = _load_baseline()     # missing: baseline silently
            added = set(current) - set(baseline) if baseline is not None else set()
            if added:
                _log(f"new account(s) detected: {sorted(added)}")
                new_account = True
            _save_baseline(current)         # always advances: each new account is reported once

        # 'root' means the login window with nobody logged in (e.g. after an update restart).
        active = _active_console_user()
        wrong_user = active is not None and active != "root" and active != self.expected_user
        if wrong_user:
            _log(f"active console user is '{active}', expected '{self.expected_user}'")

        untrusted_library = debugger_attached = agent_unhardened = False
        pid = _monitor_agent_pid()
        if pid is not None:
            untrusted_path = _untrusted_library(pid)
            untrusted_library = untrusted_path is not None
            if untrusted_library:
                _log(f"untrusted library loaded in monitor agent: {untrusted_path}")
            debugger_attached = bool(_is_debugger_attached(pid))
            if debugger_attached:
                _log(f"debugger attached to monitor agent (pid {pid})")
            agent_unhardened = _agent_unhardened(pid) is True
            if agent_unhardened:
                _log(f"monitor agent is NOT running under hardened runtime (pid {pid}) "
                     f"-- interpreter may have been swapped")

        return new_account, wrong_user, untrusted_library, debugger_attached, agent_unhardened

    def _check_and_heartbeat(self, confirmed_awake: bool = False):
        """`confirmed_awake` is True ONLY for a real IOKit wake: the timer loop also runs in brief DarkWakes,
        which the server must not read as the Mac being awake."""
        self._maybe_report_boot()          # goes BEFORE the first heartbeat
        try:
            names = ("p_new_account", "p_wrong_user", "p_untrusted_library", "p_debugger_attached")
            *flags, unhardened = self._check_once()
            self._rpc_with_fast_retry("eg_watcher_heartbeat",
                                      {**dict(zip(names, flags)), "p_confirmed_awake": confirmed_awake,
                                       "p_agent_unhardened": unhardened})
        except urllib.error.URLError as e:
            _log(f"heartbeat network error: {e} -- will retry next cycle")
        except Exception as e:
            _log(f"check raised {e!r} -- continuing")      # a bad check must never kill this daemon

    def _report_ssh(self):
        """Who can log in over SSH (fingerprints only). Dad's server compares (supabase/ssh_key_watch.sql)."""
        try:
            self._rpc("eg_ssh_report", {"p_source": "mac", "p_info": ssh_watch.collect()})
        except Exception as e:
            _log(f"ssh report failed: {type(e).__name__}")

    def _report_build(self):
        """The monitor's code fingerprint. Dad's server compares (supabase/mac_agent_build.sql)."""
        try:
            h = agent_build.cdhash(agent_build.monitor_pid())
            if h:
                self._rpc("eg_agent_build_report", {"p_cdhash": h})
        except Exception as e:
            _log(f"build report failed: {type(e).__name__}")

    def heartbeat_now(self):
        """For a real wake only (the HasPoweredOn handler)."""
        self._check_and_heartbeat(confirmed_awake=True)

    def run(self):
        _log(f"active, checking every {self.check_seconds}s (expected user: {self.expected_user})")
        threading.Thread(target=SleepWatcher(self).run, daemon=True).start()
        while True:
            self._check_and_heartbeat()
            self._report_build()
            self._report_ssh()
            time.sleep(self.check_seconds)


def main():
    import argparse
    from .main import load_config
    p = argparse.ArgumentParser(prog="eyeguard-session-watcher")
    p.add_argument("--config", default=str(_BASE / "config.yaml"))
    args = p.parse_args()
    cfg = load_config(args.config)
    sw = cfg.get("session_watcher", {})
    sb = cfg.get("supabase", {})
    if not sw.get("enabled", True):
        print("[session_watcher] disabled in config, exiting", flush=True)
        return
    SessionWatcher(
        url=sb["url"], api_key=sb["api_key"],
        expected_user=sw["expected_user"],
        check_seconds=int(sw.get("check_seconds", 120)),
        sleep_relay_router_ip=sw.get("sleep_relay_router_ip", ""),
        sleep_relay_port=int(sw.get("sleep_relay_port", 51900)),
        sleep_relay_token=sw.get("sleep_relay_token", ""),
    ).run()


if __name__ == "__main__":
    main()
