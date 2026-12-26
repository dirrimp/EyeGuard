"""Code/config integrity check (tamper-evident, not tamper-proof).

Fetches the published manifest for this version fresh from Supabase (release_manifests, anon read
only) on every check, because a local copy could be edited along with the code. It sees only what
is on disk. Killing the process shows up as gone-dark."""

from __future__ import annotations

import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_MANIFEST_TIMEOUT = 15

# A dropped connection proves nothing, so it is raised, not folded into "no manifest".
class _ManifestUnreachable(Exception):
    pass


def _fetch_manifest(url: str, api_key: str, version: str) -> dict | None:
    """{rel_path: "sha256:..."}, or None if the server confirms no manifest. Raises _ManifestUnreachable on any failure."""
    try:
        req = urllib.request.Request(
            f"{url.rstrip('/')}/rest/v1/release_manifests"
            f"?version=eq.{urllib.parse.quote(version)}&select=manifest",
            headers={"apikey": api_key, "Authorization": f"Bearer {api_key}"})
        with urllib.request.urlopen(req, timeout=_MANIFEST_TIMEOUT) as r:
            rows = json.loads(r.read().decode())
    except Exception as e:
        raise _ManifestUnreachable(str(e)) from e
    if not rows:
        return None  # confirmed: no manifest published for this exact version
    manifest = rows[0].get("manifest") or {}
    return manifest.get("files")


def _local_hash(base_dir: Path, rel_path: str) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(base_dir / rel_path, "rb") as f:   # an absolute rel_path replaces base_dir
            for block in iter(lambda: f.read(1 << 20), b""):   # models are hundreds of MB
                digest.update(block)
        return "sha256:" + digest.hexdigest()
    except OSError:
        return None  # missing / unreadable


class IntegrityWatcher:
    """Reports a mismatch, or a version with no published manifest, once it persists for two checks,
    and once per path per episode. A network failure is never a signal."""

    _UNKNOWN_VERSION_KEY = "__unknown_version__"

    def __init__(self, uploader, base_dir: str | Path, url: str,
                 api_key: str, version: str, check_seconds: int = 300):
        self.uploader = uploader
        self.base_dir = Path(base_dir)
        self.url = url
        self.api_key = api_key
        self.version = version
        self.check_seconds = check_seconds
        self._pending: dict[str, int] = {}   # path -> consecutive-mismatch count
        self._reported: set[str] = set()     # paths already alerted for THIS drift

    def _check_once(self):
        try:
            manifest = _fetch_manifest(self.url, self.api_key, self.version)
        except _ManifestUnreachable:
            return  # transient -- skip this cycle, never treated as a signal

        if manifest is None:
            self._note_mismatch(
                self._UNKNOWN_VERSION_KEY,
                f"no manifest has ever been published for the running "
                f"version '{self.version}' -- this build did not come from "
                f"the normal release/publish process")
            return
        self._clear(self._UNKNOWN_VERSION_KEY)

        for rel_path, expected_hash in manifest.items():
            live_hash = _local_hash(self.base_dir, rel_path)
            if live_hash is None:
                self._note_mismatch(rel_path, "file is missing or "
                                     "unreadable but is listed in the "
                                     "published manifest")
            elif live_hash != expected_hash:
                self._note_mismatch(rel_path, "file content differs from "
                                     "the published known-good version")
            else:
                self._clear(rel_path)

    def _note_mismatch(self, path: str, detail: str):
        n = self._pending.get(path, 0) + 1
        self._pending[path] = n
        if n >= 2 and path not in self._reported:
            self._reported.add(path)
            msg = f"deployed-file integrity check: {path} -- {detail}"
            try:
                self.uploader.report_tamper(msg)
            except Exception:
                pass  # a failed report must never kill this thread
            print(f"[integrity] {msg} -- reported", flush=True)

    def _clear(self, path: str):
        if path in self._pending or path in self._reported:
            self._pending.pop(path, None)
            self._reported.discard(path)

    def run(self):
        """Blocks forever on its own daemon thread."""
        print(f"[integrity] watcher active, checking every "
              f"{self.check_seconds}s against {self.base_dir} "
              f"(version {self.version})", flush=True)
        while True:
            try:
                self._check_once()
            except Exception as e:
                # A bad check must never kill this thread.
                print(f"[integrity] check raised {e!r} -- continuing",
                      flush=True)
            time.sleep(self.check_seconds)
