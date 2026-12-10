"""Facts about who can log in over SSH, for Dad's server to compare with the list he approved (2026-12-10).

Only fingerprints leave the machine: "<key type> SHA256:<fingerprint> opts:<hash of the restrictions>". Key comments and the
options themselves are not sent. The options are hashed so that loosening a restricted key (for example removing its forced
command) shows as a change. The server decides what is new; nothing here keeps a local baseline.
"""
from __future__ import annotations

import base64
import binascii
import glob
import hashlib
import re
import socket
from pathlib import Path

_KEY = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+/]+={0,2})(?=\s|$)")
KEY_FILES = ("/Users/*/.ssh/authorized_keys", "/Users/*/.ssh/authorized_keys2",
             "/var/root/.ssh/authorized_keys", "/var/root/.ssh/authorized_keys2")
CONFIG_FILES = ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*")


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


def collect(key_files=KEY_FILES, config_files=CONFIG_FILES, port: int | None = 22) -> dict:
    keys = []
    for pattern in key_files:
        for path in sorted(glob.glob(pattern)):
            try:
                text = Path(path).read_text(errors="replace")
            except OSError:
                keys.append(f"unreadable opts:{_short(path.encode())}")
                continue
            keys += [e for e in map(parse_line, text.splitlines()) if e]
    config = hashlib.sha256()
    for pattern in config_files:
        for path in sorted(glob.glob(pattern)):
            try:
                config.update(path.encode() + b"\0" + Path(path).read_bytes() + b"\0")
            except OSError:
                config.update(path.encode() + b"\0unreadable\0")
    info = {"keys": sorted(set(keys)), "config": config.hexdigest()[:16]}
    if port:
        with socket.socket() as s:
            s.settimeout(2)
            info["remote_login"] = s.connect_ex(("127.0.0.1", port)) == 0
    return info
