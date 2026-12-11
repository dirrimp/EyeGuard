"""Fingerprint (CDHash) of the program the monitor is running as, for Dad's server to compare with the one he approved.

Read from the LIVE process through csops(), not from the file on disk, so it names what is actually running. It equals the
"CDHash=" line of `codesign -dvvv` on that program. Only the 40-character fingerprint leaves the machine.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import subprocess

_CS_OPS_CDHASH = 5
_CDHASH_LEN = 20
# The monitor exactly as /Library/LaunchAgents starts it. Looser matching would report an editor or a search that merely
# names run_agent.py, and mail a "program changed" false alarm.
MONITOR_PATTERN = r"python3\.12 /Library/Application Support/EyeGuard/run_agent\.py$"


def monitor_pid() -> int | None:
    try:
        out = subprocess.run(["pgrep", "-f", MONITOR_PATTERN], capture_output=True, text=True, timeout=10).stdout.split()
        return int(out[0]) if out else None
    except Exception:
        return None


def cdhash(pid: int | None, csops=None) -> str | None:
    """40 hex characters, or None when it cannot be read this cycle (the server alerts if that lasts)."""
    if not pid:
        return None
    try:
        if csops is None:
            csops = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True).csops
            csops.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t]
            csops.restype = ctypes.c_int
        buf = (ctypes.c_ubyte * _CDHASH_LEN)()
        if csops(pid, _CS_OPS_CDHASH, buf, _CDHASH_LEN) != 0:
            return None
        h = bytes(buf).hex()
        return None if h == "0" * 40 else h
    except Exception:
        return None
