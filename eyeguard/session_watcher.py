"""Session/account watcher — root LaunchDaemon, admin-trust-model pivot.

Why this needs its own root process, separate from the main app: the main
app is a per-user LaunchAgent, so it can only ever see its own user's
session. If the monitored user (who has full admin on their own Mac) creates
a second macOS account and switches to it, the original account's EyeGuard
keeps running and heartbeating "alive" the whole time -- completely blind to
what's happening in the other session. That's a silent bypass needing no
killing, no tampering, no uninstall at all. Only root can see across all
local sessions on the machine, so this one check has to stay root-level --
not to protect a secret (it holds none, the same public anon key as
everything else), but because cross-session visibility is an OS-level
capability no per-user process has, admin or not.

Three checks, every `check_seconds`:
  1. New local user account created (compared against a baseline captured
     on first run -- same "baseline silently, flag drift after" pattern used
     everywhere else in this project: extensions.py, vm_monitor.py, the
     router's config tamper-evidence monitor).
  2. The active console/GUI session is not `expected_user`.
  3. The monitor agent (run_agent.py) has an injected library loaded --
     the classic DYLD_INSERT_LIBRARIES-style in-memory tampering technique,
     used to hook/patch a running process without ever touching disk. This
     specifically closes the "in-memory patching is undetectable" gap
     accepted earlier in this project's design: confirmed on this exact
     Mac that root CAN inspect another process's loaded libraries (`vmmap`
     works without any special entitlement here), so rather than trying to
     diff raw memory bytes (impractical for a Python process -- the actual
     interpreted logic lives in dynamic heap objects, not a fixed
     on-disk-comparable region), this checks WHERE every loaded library
     came from. Every legitimate library loads from a small, fixed set of
     trusted path prefixes (the app bundle, /usr/lib, /System/Library);
     anything loaded from outside those is flagged immediately -- no
     baseline needed, no locally-tamperable trust anchor, matching the
     same "don't trust something a local admin could also tamper with"
     reasoning that moved integrity.py off a local baseline file.
  4. A debugger is attached to the monitor agent. Dylib injection (#3) only
     catches ONE way to patch a running process -- an attacker could
     instead attach lldb/gdb directly and rewrite live Python heap objects
     in place, no external library involved at all. Checked via the
     kernel's own P_TRACED process flag (sysctl CTL_KERN/KERN_PROC/
     KERN_PROC_PID), the same mechanism debuggers themselves rely on to
     know a target is already claimed. The exact byte offset of p_flag
     within struct kinfo_proc, and P_TRACED's value, were extracted by
     compiling a tiny C program against the real macOS system headers
     (never hand-guessed) and cross-checked against the returned struct's
     actual size before being hardcoded here -- ctypes calls into sysctl
     without correctly declared argtypes silently corrupt data rather than
     erroring, which is exactly what happened on a first attempt at this
     during development, caught by comparing the returned size against
     the compiler's own sizeof(). Note: on this Mac, debugger attachment
     is ALREADY blocked by default at the OS level (macOS's Developer
     Tools authorization gate) -- for ANYONE, even root -- which is a
     real, independent barrier this check adds a second layer behind, not
     the only thing standing in the way.

Reports both via eg_watcher_heartbeat() (supabase/anon_client_pivot.sql),
which stamps its own server-side timestamp -- same principle as the main
app's heartbeat, no client-supplied value the watcher itself could forge if
it were ever compromised. Disabling this daemon is just as visible as
disabling the main app: eg_check_gone_dark() alerts independently on
watcher_last_heartbeat staleness.

Tamper-EVIDENT, not tamper-proof, same standing philosophy as the rest of
this project: a determined admin can still kill this daemon (that shows up
as its own gone-dark alert) or delete the baseline file (a missing baseline
just means the next run re-baselines silently -- same honest limit the
file-integrity watcher already has with its own trust anchor, see
integrity.py). What this closes is the SILENT case: switching sessions or
adding an account without anyone noticing at all.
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
from datetime import datetime
from pathlib import Path

from . import agent_build
from . import sleep_marker
from . import ssh_watch
from .net import opener as _opener

_BASE = Path(__file__).resolve().parent.parent
_BASELINE_PATH = _BASE / "session_watcher_baseline.json"

# macOS reserves UID < 500 for system/service accounts (root, daemon, _www,
# etc.) -- only UIDs >= 500 are real, human-created accounts.
_MIN_HUMAN_UID = 500

# Every legitimate loaded library/framework the monitor agent should ever
# have mapped comes from one of these roots: the app bundle itself
# (interpreter + bundled site-packages), or standard macOS system paths.
# Anything outside this set is flagged unconditionally -- this list needs
# no baseline file (nothing here for a local admin to tamper with) and
# needs no update when new legitimate dependencies get bundled, since it's
# a set of trusted ROOTS, not a specific list of expected files.
_TRUSTED_LIB_PREFIXES = (
    "/Applications/EyeGuard.app/",
    "/usr/lib/",
    "/usr/libexec/",
    "/System/Library/",
)

# vmmap's plain-text columns aren't fixed-width and a loaded library's path
# can itself contain spaces (e.g. "Library/Application Support/...") -- a
# naive whitespace split breaks on that. Every region line that references a
# file has "<current-prot>/<max-prot> SM=<mode>" immediately before the
# path with nothing after it, so anchoring there and capturing both the
# CURRENT protection and the path is what holds up against real vmmap
# output (verified against real captured output, including a path with a
# space in it, before shipping this).
#
# Only the CURRENT protection field is checked for 'x' -- not the max
# protection. A first version of this check used the whole "cur/max" field,
# which produced a real false positive in production: ordinary read-only
# resource files (an AppKit .loctable, an asset catalog) commonly show
# "r--/rwx" -- current is read-only (not executable code), max is just the
# ceiling of what COULD be mprotect'd, which is a generic default for many
# benign mappings, not itself suspicious. Checking current-only correctly
# excludes plain data files while still catching a real loaded dylib, which
# always shows a genuine "r-x" (or similar) CURRENT protection on its
# executable segment.
_VMMAP_LINE_RE = re.compile(r"([a-zA-Z-]+)/[a-zA-Z-]+\s+SM=\S+\s+(/.+)$")

# ---- P_TRACED check: sysctl(CTL_KERN, KERN_PROC, KERN_PROC_PID, pid) ------
# All four values below were extracted by compiling a tiny C program against
# the REAL macOS system headers (<sys/sysctl.h>, <sys/proc.h>) on the actual
# target OS/arch, never hand-guessed from documentation -- struct layouts
# like kinfo_proc are not something worth risking a wrong offset on, since a
# wrong offset fails silently (always reads as "not traced") rather than
# erroring. _KINFO_PROC_SIZE is checked against sysctl's own returned size
# every call as a cheap sanity guard against this exact failure mode.
_CTL_KERN, _KERN_PROC, _KERN_PROC_PID = 1, 14, 1
_P_FLAG_OFFSET = 32     # offsetof(struct kinfo_proc, kp_proc.p_flag)
_P_TRACED = 0x800
_KINFO_PROC_SIZE = 648  # sizeof(struct kinfo_proc) on this target

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint,
                          ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                          ctypes.c_void_p, ctypes.c_size_t]
_libc.sysctl.restype = ctypes.c_int
# csops(2): int csops(pid_t, unsigned int ops, void *useraddr, size_t)
_libc.csops.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_void_p,
                        ctypes.c_size_t]
_libc.csops.restype = ctypes.c_int
_CS_OPS_STATUS = 0
_CS_GET_TASK_ALLOW = 0x00000004   # debugger attach permitted -- must be CLEAR
_CS_RUNTIME = 0x00010000          # hardened runtime -- must be SET


def _agent_unhardened(pid: int) -> bool | None:
    """True if `pid` is NOT running under the hardened runtime, or has
    debugger-attach permitted -- i.e. lldb / DYLD_INSERT_LIBRARIES could
    neuter it in place. None on any lookup failure (treated as
    "unknown this cycle", not a signal).

    The agent's interpreter is shipped hardened-runtime signed, but it lives
    in a user-writable path (`/Applications/EyeGuard.app/...`) outside the
    root-owned code tree and the file-integrity manifest, so it could be
    swapped for an unhardened build that takes effect on the next restart.
    install_app.sh + deploy_watcher lock the bundle to root:wheel
    (prevention); this is the per-cycle evidence half. Checked against the
    LIVE process via csops(), not the on-disk file, so a swapped-then-running
    binary is what gets caught."""
    try:
        flags = ctypes.c_uint32(0)
        r = _libc.csops(pid, _CS_OPS_STATUS, ctypes.byref(flags),
                        ctypes.sizeof(flags))
        if r != 0:
            return None
        f = flags.value
        return not (f & _CS_RUNTIME) or bool(f & _CS_GET_TASK_ALLOW)
    except Exception:
        return None


def _is_debugger_attached(pid: int) -> bool | None:
    """True if the kernel's P_TRACED flag is set for `pid`, None on any
    lookup failure (process exited, sysctl error, or the returned struct
    doesn't match the expected size -- treated as unreadable, not a
    signal, rather than trusting a mismatched buffer)."""
    try:
        mib = (ctypes.c_int * 4)(_CTL_KERN, _KERN_PROC, _KERN_PROC_PID, pid)
        size = ctypes.c_size_t(0)
        if _libc.sysctl(mib, 4, None, ctypes.byref(size), None, 0) != 0:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if _libc.sysctl(mib, 4, buf, ctypes.byref(size), None, 0) != 0:
            return None
        if size.value != _KINFO_PROC_SIZE:
            return None  # not the struct shape this was verified against
        p_flag = int.from_bytes(
            buf.raw[_P_FLAG_OFFSET:_P_FLAG_OFFSET + 4], "little")
        return (p_flag & _P_TRACED) != 0
    except Exception:
        return None


def _local_user_accounts() -> dict[str, int] | None:
    """{username: uid} for real (non-system) local accounts, or None on any
    lookup failure (never raises -- a transient dscl hiccup should skip this
    cycle, not crash the daemon or report a false new-account alert)."""
    try:
        out = subprocess.run(
            ["dscl", ".", "-list", "/Users", "UniqueID"],
            capture_output=True, text=True, timeout=10,
        ).stdout
    except Exception:
        return None
    accounts: dict[str, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        name, uid_str = parts
        try:
            uid = int(uid_str)
        except ValueError:
            continue
        if uid >= _MIN_HUMAN_UID:
            accounts[name] = uid
    return accounts


def _active_console_user() -> str | None:
    """The account that owns the active GUI/console session, or None on any
    lookup failure (e.g. no one logged in at the console at all -- not
    itself suspicious, just not checkable this cycle)."""
    try:
        out = subprocess.run(
            ["stat", "-f", "%Su", "/dev/console"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
    except Exception:
        return None
    return out or None


def _monitor_agent_pid() -> int | None:
    """PID of the running run_agent.py process, or None if it's not
    currently running (not itself suspicious -- e.g. the monitored user
    isn't in an active GUI session right now -- just nothing to check this
    cycle; the main app's own absence is already covered separately by its
    heartbeat-based gone-dark check)."""
    try:
        out = subprocess.run(
            ["pgrep", "-f", "run_agent.py"],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
    except Exception:
        return None
    if not out:
        return None
    try:
        return int(out.splitlines()[0])
    except ValueError:
        return None


def _loaded_executable_paths(pid: int) -> set[str] | None:
    """File paths vmmap reports as mapped into `pid`'s address space WITH
    currently-executable protection on at least one region -- i.e. paths
    that could actually contain running code, not incidental read-only
    data (resource files, preference caches, etc. commonly get mapped for
    entirely unrelated reasons and must not be treated as "a loaded
    library"). None on any failure (this daemon already runs as root, so a
    failure here means vmmap itself had a problem -- e.g. the process
    exited between the pgrep and this call -- not a permissions issue;
    never treated as a signal, just skip this cycle)."""
    try:
        out = subprocess.run(
            ["vmmap", str(pid)],
            capture_output=True, text=True, timeout=20,
        ).stdout
    except Exception:
        return None
    paths = set()
    for line in out.splitlines():
        m = _VMMAP_LINE_RE.search(line)
        if m and "x" in m.group(1):
            paths.add(m.group(2))
    return paths or None


def _untrusted_library(pid: int) -> str | None:
    """The path of an untrusted loaded library, if the monitor agent has
    one loaded right now -- the classic signature of DYLD_INSERT_LIBRARIES-
    style in-memory injection. None if vmmap couldn't be read this cycle,
    or everything loaded is from a trusted root -- neither is itself
    suspicious."""
    paths = _loaded_executable_paths(pid)
    if paths is None:
        return None
    for path in sorted(paths):
        if not any(path.startswith(prefix) for prefix in _TRUSTED_LIB_PREFIXES):
            return path
    return None


def _load_baseline() -> dict[str, int] | None:
    try:
        return json.loads(_BASELINE_PATH.read_text())
    except Exception:
        return None


def _save_baseline(accounts: dict[str, int]):
    try:
        _BASELINE_PATH.write_text(json.dumps(accounts))
    except OSError:
        pass  # a failed save just means the next cycle re-derives it


# ---- sleep/wake awareness (2026-08-27) -------------------------------------
# Confirmed live: every "session watcher went dark" alert landed 3:05-3:21
# after a `pmset -g log` "Entering Sleep state" line -- right at
# eg_check_gone_dark()'s 3-minute threshold, every time. Root cause: this
# daemon has no sleep/wake awareness at all -- during real system sleep its
# own process is genuinely suspended (can't heartbeat, can't run anything)
# and the server has no way to tell "legitimately asleep" from "disabled."
# The main app already solved this for itself via NSWorkspace notifications
# (menubar.py, GUI-session only) -- this daemon has no GUI session to
# subscribe to, so it needs the kernel-level equivalent, IORegisterForSystemPower.
# This is the exact same mechanism (and largely the same code) the original,
# now-deleted vault.py used for the identical reason -- see git history at
# 71f700c:eyeguard/vault.py for the version this was adapted from.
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
_K_WILL_POWER_OFF = 0xE0000250  # real shutdown, not sleep
_K_WILL_RESTART = 0xE0000310


class SleepWatcher:
    """Root-level sleep/wake via IOKit, so this daemon can tell the server
    "expect a gap, this is a real sleep" BEFORE it actually suspends -- see
    eg_watcher_report_sleep() in supabase/fix_watcher_dark_sleep_awareness.sql
    for how eg_check_gone_dark() uses the signal (bounded, not indefinite --
    see that file for the full reasoning)."""

    def __init__(self, watcher: "SessionWatcher"):
        self.watcher = watcher
        self._root_port = 0
        self._callback = None  # kept alive so ctypes can't GC the trampoline

    def _lan_relay(self, reason: str) -> bool:
        """Fire-and-forget UDP packet to the router's sleep-relay listener
        (router/eyeguard-phone.py's sleep_relay_loop()) -- see _report_sleep()'s
        docstring for the full reasoning. A UDP send to a LAN address needs
        no DNS, no VPN tunnel, no internet round trip; it returns
        essentially instantly whether or not the router is even listening,
        which is exactly the property this needs given IOKit's tight
        WillSleep deadline. Returns True only if the SEND itself succeeded
        without error -- UDP has no delivery confirmation, so this does NOT
        mean the router received or relayed it, only that this attempt
        didn't block or raise. That's fine: it's one of two independent
        attempts _report_sleep() makes, not the only one. No-ops (returns
        False immediately) if the relay isn't configured."""
        if not (self.watcher.sleep_relay_router_ip
                and self.watcher.sleep_relay_token):
            return False
        import socket as _socket
        sock = None
        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            sock.settimeout(0.5)  # a UDP send essentially never blocks; this
            # is a sanity ceiling, not a real constraint in practice.
            payload = json.dumps({"token": self.watcher.sleep_relay_token,
                                   "reason": reason}).encode()
            sock.sendto(payload, (self.watcher.sleep_relay_router_ip,
                                   self.watcher.sleep_relay_port))
            return True
        except Exception:
            return False
        finally:
            if sock is not None:
                sock.close()

    def _report_sleep(self, reason: str):
        """Confirmed live (2026-09-03/04): two real "session watcher went
        dark" false alarms, both landing ~3 min after an actual WillSleep
        (cross-referenced against `pmset -g log`'s own Sleep entries) --
        this IS the exact case eg_watcher_report_sleep() exists to suppress,
        yet the signal wasn't there. Root cause: the direct call below races
        a tight, OS-shared deadline for calling IOAllowPowerChange (`pmset
        -g log`'s own "PM Client Acks: Delays to Sleep notifications" lines
        show OTHER system daemons routinely eating 1-3s of that shared
        budget already) -- any WAN network call in this window is
        genuinely risky: DNS + VPN tunnel + internet round trip, all before
        the OS runs out of patience.

        Primary fix: _lan_relay() above -- a UDP packet to the router on
        the same LAN needs none of that, so it sidesteps the race instead
        of just narrowing it. The direct call below still runs too, as a
        fallback for when the router itself isn't reachable (e.g. away from
        home with no LAN at all) -- now with a short 3s timeout (this
        project's own heartbeats normally complete in ~1.3s on a healthy
        connection) so it fails fast rather than still hanging when the
        OS's patience runs out. Neither attempt blocks the other; both are
        best-effort. If BOTH fail (or the relay isn't configured AND the
        direct call fails), branch (d) just alerts normally after 3
        minutes, same as before this feature existed -- no worse than the
        pre-fix behavior, never blocks the sleep itself."""
        ts = datetime.now().isoformat()
        relay_sent = self._lan_relay(reason)
        if relay_sent:
            print(f"[session_watcher] {ts} IOKit: {reason} -- sent LAN "
                  f"relay to router", flush=True)
        try:
            self.watcher._rpc("eg_watcher_report_sleep", {}, timeout=3)
            print(f"[session_watcher] {ts} IOKit: {reason} -- also reported "
                  f"sleep directly to server", flush=True)
        except Exception as e:
            # Best-effort: if this ALSO fails, branch (d) just alerts
            # normally after 3 minutes, same as before this feature existed
            # -- no worse than the pre-fix behavior, never blocks the sleep
            # itself. Not a real problem if the LAN relay already got
            # through -- this is belt-and-suspenders, not the only path.
            print(f"[session_watcher] {ts} IOKit: {reason} -- direct report "
                  f"failed: {e!r}"
                  f"{' (LAN relay was sent though)' if relay_sent else ''}",
                  flush=True)

    def _handle(self, refcon, service, message_type, message_arg):
        try:
            if message_type == _K_WILL_SLEEP:
                # FIRST, and local-only (a file write), so it cannot eat the OS's sleep deadline: tell deploy_watcher a real sleep has
                # started, so it does not restart the monitor during a DarkWake (eyeguard/sleep_marker.py, 2026-11-25).
                sleep_marker.mark_asleep()
                self._report_sleep("WillSleep")
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
            elif message_type == _K_CAN_SLEEP:
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
            elif message_type == _K_WILL_NOT_SLEEP:
                # Sleep was requested then cancelled/vetoed -- nothing to
                # undo here (unlike vault.py's old _suspended flag), since
                # the sleep signal only ever explains a gap that's already
                # happened; if the Mac never actually slept, the watcher's
                # own next heartbeat lands normally within check_seconds and
                # nothing was ever at risk of a false "recovered" state.
                sleep_marker.clear_asleep()          # the Mac stayed awake: deploys may proceed
            elif message_type == _K_HAS_POWERED_ON:
                ts = datetime.now().isoformat()
                sleep_marker.clear_asleep()          # a real full wake: the Mac is awake, deploys may proceed
                print(f"[session_watcher] {ts} IOKit: HasPoweredOn -- "
                      f"forcing an immediate check-in", flush=True)
                # Don't wait for the next scheduled check_seconds tick --
                # closes the window between wake and the next normal
                # heartbeat as fast as possible.
                self.watcher.heartbeat_now()
            elif message_type in (_K_WILL_POWER_OFF, _K_WILL_RESTART):
                kind = "WillPowerOff" if message_type == _K_WILL_POWER_OFF \
                    else "WillRestart"
                self._report_sleep(kind)
                _IOKit.IOAllowPowerChange(self._root_port, message_arg)
        except Exception:
            pass  # a bad power notification must never kill this thread

    def run(self):
        """Blocks forever running a CFRunLoop -- call on its own daemon thread."""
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
        _CF.CFRunLoopAddSource(_CF.CFRunLoopGetCurrent(), rl_source,
                                _kCFRunLoopDefaultMode)
        print("[session_watcher] IOKit sleep/wake watcher active", flush=True)
        _CF.CFRunLoopRun()


# ---- boot-time reconciliation (2026-10-18) -------------------------------------------------
# After a both-dark alert the server wants two facts from the Mac so it can tell a REBOOT from a
# KILLED watcher (supabase/boot_reconcile.sql): when the Mac booted, and whether the shutdown before
# that boot was clean. Reported once per watcher start, BEFORE the first heartbeat, so the server
# can still see the watcher's own last pre-gap heartbeat. Evidence, not proof: it is the Mac's word.
_BOOTTIME_RE = re.compile(r"sec\s*=\s*(\d+)")


def boot_time_utc(sysctl_out: str | None = None) -> str | None:
    """ISO-8601 UTC boot time from `sysctl -n kern.boottime` (e.g. '{ sec = 1792374535, usec = 98 } ...')."""
    try:
        if sysctl_out is None:
            sysctl_out = subprocess.run(["/usr/sbin/sysctl", "-n", "kern.boottime"],
                                        capture_output=True, text=True, timeout=10).stdout
        m = _BOOTTIME_RE.search(sysctl_out)
        if not m:
            return None
        from datetime import timezone as _tz
        return datetime.fromtimestamp(int(m.group(1)), tz=_tz.utc).isoformat()
    except Exception:
        return None


def prev_shutdown_clean(last_out: str | None = None) -> bool | None:
    """Was the shutdown before the CURRENT boot recorded? Reads `last reboot shutdown` (newest first):
    the current boot is the first 'reboot' row; a 'shutdown' row right after it means the Mac went
    down cleanly. Another 'reboot' row instead means no shutdown record = power loss / forced
    power-off / crash. None when it cannot tell (no output, or only one row)."""
    try:
        if last_out is None:
            last_out = subprocess.run(["/usr/bin/last", "reboot", "shutdown"],
                                      capture_output=True, text=True, timeout=15).stdout
        kinds = [ln.split()[0] for ln in last_out.splitlines()
                 if ln.strip() and ln.split()[0] in ("reboot", "shutdown")]
        if len(kinds) < 2 or kinds[0] != "reboot":
            return None
        return kinds[1] == "shutdown"
    except Exception:
        return None


class SessionWatcher:
    def __init__(self, url: str, api_key: str, expected_user: str,
                 check_seconds: int = 120, sleep_relay_router_ip: str = "",
                 sleep_relay_port: int = 51900, sleep_relay_token: str = ""):
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.expected_user = expected_user
        self.check_seconds = check_seconds
        # LAN sleep-signal relay (2026-09-04) -- see SleepWatcher's
        # _report_sleep() docstring and router/eyeguard-phone.py's
        # sleep_relay_loop() for the full reasoning. Optional: an empty
        # router_ip/token just means _report_sleep() skips the LAN attempt
        # and falls back to the direct call only, same as before this
        # existed.
        self.sleep_relay_router_ip = sleep_relay_router_ip
        self.sleep_relay_port = sleep_relay_port
        self.sleep_relay_token = sleep_relay_token
        self._rpc_lock = threading.Lock()  # serializes _rpc() calls -- see
        # _rpc()'s own docstring for the real race this closes

    _boot_reported = False

    def _maybe_report_boot(self):
        """Report boot time once per start. Best-effort: a failure is logged and retried on the next
        cycle; it can never block or delay a heartbeat (the server then records a 'late_report')."""
        if self._boot_reported:
            return
        boot = boot_time_utc()
        if boot is None:
            self._boot_reported = True        # nothing to report on this platform; do not retry forever
            return
        try:
            self._rpc("eg_report_boot", {"p_boot_at": boot,
                                         "p_prev_shutdown_clean": prev_shutdown_clean()})
            self._boot_reported = True
            print(f"[session_watcher] {datetime.now().isoformat()} boot time reported ({boot})", flush=True)
        except urllib.error.HTTPError as e:
            if e.code < 500:
                # 4xx (404 = the SQL has not been run yet): retrying every 2 minutes cannot fix it and
                # only fills the log. Give up for this start; the next start reports again.
                self._boot_reported = True
                print(f"[session_watcher] {datetime.now().isoformat()} boot report rejected by the server "
                      f"(HTTP {e.code}) -- not retrying this start", flush=True)
            else:
                print(f"[session_watcher] {datetime.now().isoformat()} boot report failed: {e!r} "
                      f"-- will retry next cycle", flush=True)
        except Exception as e:
            print(f"[session_watcher] {datetime.now().isoformat()} boot report failed: {e!r} "
                  f"-- will retry next cycle", flush=True)

    def _rpc(self, name: str, params: dict, timeout: int = 15):
        # Bound to the physical interface (see eyeguard/net.py) -- this call
        # used plain urllib.request.urlopen() until 2026-08-25, unprotected
        # from the same on-demand-VPN-tunnel instability uploader.py was
        # fixed against on 2026-08-19. At this class's 120s check_seconds,
        # just TWO consecutive failures already exceed
        # eg_check_gone_dark()'s 3-minute watcher_last_heartbeat threshold --
        # confirmed live: several consecutive "heartbeat network error" lines
        # in a row in this daemon's own log, a real risk of a false "session
        # watcher went dark" email from exactly this gap.
        #
        # `timeout` is caller-overridable (2026-09-04) for SleepWatcher's
        # WillSleep call specifically -- see _report_sleep()'s docstring for
        # why 15s is actively harmful there, not just slow. The LAN relay
        # added the same day is the primary fix for that call; this direct
        # attempt (now with a short timeout too) is only the fallback for
        # when the router itself isn't reachable (e.g. away from home).
        #
        # CONFIRMED LIVE (2026-09-04/05): _check_and_heartbeat() (main
        # thread, regular 120s timer loop) and SleepWatcher's
        # IOKit-triggered _report_sleep() (its own daemon thread) both call
        # through here independently, with no coordination. A real
        # overnight sleep showed the exact failure this enables: WillSleep
        # fires and eg_watcher_report_sleep()'s RPC starts, but if the
        # regular loop's OWN eg_watcher_heartbeat() call happens to COMPLETE
        # afterward, its unconditional watcher_sleep_signaled_at=null (see
        # that RPC's own definition) silently erases the sleep signal
        # moments before the Mac actually suspends -- leaving no valid
        # signal for the whole night, even though neither individual call
        # failed or logged anything wrong. This lock fully serializes every
        # call through here so two can never be in flight at once --
        # whichever thread gets here first completes its entire round-trip
        # before the other's write can even begin. Worst-case added latency
        # for the time-critical WillSleep call: about one regular
        # heartbeat's typical duration (~1.3s, this project's own observed
        # RTT elsewhere) if one happens to already be in flight -- a small
        # price against IOKit's much larger patience budget, and far better
        # than silently losing the signal entirely.
        with self._rpc_lock:
            req = urllib.request.Request(
                f"{self.base}/rest/v1/rpc/{name}",
                data=json.dumps(params).encode(), method="POST",
                headers={"apikey": self.api_key,
                         "Authorization": f"Bearer {self.api_key}",
                         "Content-Type": "application/json"})
            with _opener.open(req, timeout=timeout) as r:
                r.read()

    def _check_once(self) -> tuple[bool, bool, bool, bool, bool]:
        """Returns (new_account, wrong_user, untrusted_library,
        debugger_attached, agent_unhardened). Baselines silently on first run
        -- no accounts existing yet, or the baseline file missing, both just
        mean "start fresh from here," matching the established
        baseline-then-flag-new pattern used everywhere else in this project.
        The library / debugger / hardened-runtime checks need no baseline at
        all -- see _untrusted_library(), _is_debugger_attached(),
        _agent_unhardened()."""
        new_account = False
        current = _local_user_accounts()
        if current is not None:
            baseline = _load_baseline()
            if baseline is None:
                _save_baseline(current)
            else:
                added = set(current) - set(baseline)
                if added:
                    print(f"[session_watcher] {datetime.now().isoformat()} new account(s) detected: "
                          f"{sorted(added)}", flush=True)
                    new_account = True
                # Baseline always advances to the current set -- an added
                # account that gets deleted later shouldn't keep alerting
                # forever once it's gone; the report already fired.
                _save_baseline(current)

        wrong_user = False
        active = _active_console_user()
        # 'root' means the console is at the login window with nobody
        # actually logged in yet -- confirmed live 2026-09-09: a routine
        # macOS software-update auto-restart (SoftwareUpdateNotification
        # Manager's RestartCountdownOperation, per `pmset -g log`) briefly
        # left /dev/console root-owned right before the reboot, and again
        # for over two hours after (the Mac sat at the login window
        # unattended overnight before anyone logged back in), producing a
        # real 'attempt to bypass monitoring' alert for an ordinary OS
        # update. This is the exact same "not itself suspicious" case
        # _active_console_user()'s own docstring already carves out for a
        # lookup failure (None) -- root-owned-but-nobody-logged-in is that
        # same state, just reachable through stat() succeeding instead of
        # failing, which the original check didn't distinguish.
        if active is not None and active != "root" and active != self.expected_user:
            print(f"[session_watcher] {datetime.now().isoformat()} active console user is '{active}', "
                  f"expected '{self.expected_user}'", flush=True)
            wrong_user = True

        untrusted_library = False
        debugger_attached = False
        agent_unhardened = False
        pid = _monitor_agent_pid()
        if pid is not None:
            untrusted_path = _untrusted_library(pid)
            untrusted_library = untrusted_path is not None
            if untrusted_library:
                print(f"[session_watcher] {datetime.now().isoformat()} untrusted library loaded in "
                      f"monitor agent: {untrusted_path}", flush=True)

            traced = _is_debugger_attached(pid)
            debugger_attached = bool(traced)
            if debugger_attached:
                print(f"[session_watcher] {datetime.now().isoformat()} debugger attached to monitor "
                      f"agent (pid {pid})", flush=True)

            # None (unreadable) is not a signal -- only an explicit True.
            agent_unhardened = _agent_unhardened(pid) is True
            if agent_unhardened:
                print(f"[session_watcher] {datetime.now().isoformat()} monitor agent is NOT running "
                      f"under hardened runtime (pid {pid}) -- interpreter may have been swapped",
                      flush=True)

        return (new_account, wrong_user, untrusted_library, debugger_attached,
                agent_unhardened)

    def _check_and_heartbeat(self, confirmed_awake: bool = False):
        """One check-and-report cycle -- shared by the scheduled loop below
        and SleepWatcher's HasPoweredOn handler, which calls this out of
        cycle right after wake so a real check-in doesn't wait for the next
        scheduled check_seconds tick.

        `confirmed_awake` (2026-09-06): True ONLY when this call originates
        from a genuine IOKit HasPoweredOn event (see heartbeat_now() below),
        never from the plain scheduled loop. Root LaunchDaemons like this
        one can get a few seconds of scheduled CPU time during an ordinary
        Maintenance Sleep DarkWake blip -- confirmed live overnight
        2026-09-05/06 (49 DarkWake cycles, zero IOKit wake events, yet the
        scheduled loop's own tick still advanced watcher_last_heartbeat each
        time it happened to run). That's fine for watcher_last_heartbeat
        itself (still an accurate "last time this process ran"), but it
        must NOT be mistaken for a real wake by the server's sleep
        corroboration logic. Passing this through only from the IOKit path
        lets eg_watcher_heartbeat() stamp a separate,
        DarkWake-blip-immune watcher_confirmed_awake_at -- see that RPC's
        SQL definition (fix_darkwake_heartbeat_drift.sql) for how it's used."""
        self._maybe_report_boot()          # first call of a start-up goes BEFORE the first heartbeat
        try:
            (new_account, wrong_user, untrusted_library, debugger_attached,
             agent_unhardened) = self._check_once()
            self._rpc_with_fast_retry(
                "eg_watcher_heartbeat",
                {"p_new_account": new_account,
                 "p_wrong_user": wrong_user,
                 "p_untrusted_library": untrusted_library,
                 "p_debugger_attached": debugger_attached,
                 "p_confirmed_awake": confirmed_awake,
                 "p_agent_unhardened": agent_unhardened})
        except urllib.error.URLError as e:
            print(f"[session_watcher] {datetime.now().isoformat()} heartbeat network error: {e} "
                  f"-- will retry next cycle", flush=True)
        except Exception as e:
            # A bad check must never kill this daemon -- same rule as
            # every other background watcher in this project.
            print(f"[session_watcher] {datetime.now().isoformat()} check raised {e!r} -- continuing",
                  flush=True)

    def _report_ssh(self):
        """Who can log in over SSH (fingerprints only). Dad's server compares; see supabase/ssh_key_watch.sql."""
        try:
            self._rpc("eg_ssh_report", {"p_source": "mac", "p_info": ssh_watch.collect()})
        except Exception as e:
            print(f"[session_watcher] {datetime.now().isoformat()} ssh report failed: {type(e).__name__}", flush=True)

    def _report_build(self):
        """Which program the monitor runs as (a fingerprint). Dad's server compares; see supabase/mac_agent_build.sql."""
        try:
            h = agent_build.cdhash(agent_build.monitor_pid())
            if h:
                self._rpc("eg_agent_build_report", {"p_cdhash": h})
        except Exception as e:
            print(f"[session_watcher] {datetime.now().isoformat()} build report failed: {type(e).__name__}", flush=True)

    # See uploader.py's _FAST_RETRY_BACKOFF -- same schedule, same reasoning.
    # ~32s across 4 attempts, comfortably inside this class's 120s
    # check_seconds so a cycle can never overrun into the next tick.
    _FAST_RETRY_BACKOFF = (3, 9, 20)

    def _rpc_with_fast_retry(self, fn: str, args: dict):
        """_rpc(), retrying transient server/network faults within this tick.

        Added 2026-09-14, alongside the matching fix in uploader.py. This
        watcher was the MORE exposed of the two: one attempt per 120s tick
        against eg_check_gone_dark()'s 3-minute threshold means just TWO
        consecutive failures were enough to email "session watcher went dark"
        -- and during the Supabase degradation of 2026-09-10..14 that is
        exactly what happened, while this process was running fine the whole
        time and the Mac was awake and on home wifi.

        Only 5xx / timeouts / connection errors are retried. A 4xx -- above
        all a 404, meaning this RPC's argument signature doesn't exist
        server-side -- must still fail on the first attempt and get logged,
        since that is a deploy ordering bug this project has shipped twice and
        retries would only hide it (see uploader._is_transient's note).
        """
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

    def heartbeat_now(self):
        """Called from SleepWatcher's IOKit callback thread on a real
        HasPoweredOn wake ONLY (see that handler's own call site) -- runs
        the same check-and-heartbeat logic inline, with confirmed_awake=True
        so the server can tell this apart from an ordinary DarkWake-blip
        tick of the scheduled loop. A wake-triggered call racing the
        scheduled loop's own call is harmless (both just report the current
        state; eg_watcher_heartbeat() is idempotent-safe to call more often
        than check_seconds)."""
        self._check_and_heartbeat(confirmed_awake=True)

    def run(self):
        print(f"[session_watcher] {datetime.now().isoformat()} active, checking every "
              f"{self.check_seconds}s (expected user: {self.expected_user})",
              flush=True)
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
