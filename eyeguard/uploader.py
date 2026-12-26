"""Reliable Supabase uploader for flags, frame images and heartbeats.

* Never blocks the detection loop: a background worker does the sending.
* Survives offline: each flag sits in a persistent queue until it lands, across restarts.
* "No alert without an image": a detected flag's row is inserted only after its image uploads.
* Idempotent: a deterministic row id and ignore-duplicates make retries safe.

The client holds ONLY the public anon key (the monitored user may be admin, so no local secret stays
secret). It can insert flags and frames but never change or delete them, and device_status is written only
through SECURITY DEFINER functions that stamp the SERVER's clock (eg_heartbeat, eg_report_suspend,
eg_authorized_stop, the last one password-checked).
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import sleep_marker
from .net import opener as _opener

_NS = uuid.UUID("e7e9f1c0-0000-4000-8000-eeeeeeeeeeee")  # stable namespace
_GAP_FILE = "pending_network_gap.json"


def _score(reason: str) -> float | None:
    m = re.search(r"clip-(?:red|yellow):([0-9.]+)", reason or "") or re.search(r"=([0-9.]+)", reason or "")
    return float(m.group(1)) if m else None


class SupabaseUploader:
    # Waits before the 2nd..4th heartbeat attempt: ~32 s in all, so one cycle never overruns the next. A
    # short gateway blip then cannot add up to the 3 minute gone-dark gap; a dead Mac or network still does.
    _FAST_RETRY_BACKOFF = (3, 9, 20)
    # Each upload is its own TLS connection (~1.3 s), so a big backlog drains over several cycles, each
    # of which starts with a fresh heartbeat.
    _MAX_PER_FLUSH = 25

    def __init__(self, url: str, api_key: str, pending_path: str,
                 retry_seconds: int = 60, heartbeat: bool = True,
                 encryption_public_key_pem: str | None = None,
                 encryption_extra_public_keys: list | None = None):
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.pending_path = Path(pending_path)
        self.retry_seconds = retry_seconds
        self.heartbeat = heartbeat
        # Frames are encrypted before they leave this process (frame_crypto.py); only the holder of the
        # private key, never this device, can view them. None = plain JPEG. Dad's key is ALWAYS recipient
        # #0; extra partner keys are optional and a bad one never stops encryption for Dad.
        self.encryption_public_key_pem = encryption_public_key_pem
        self.encryption_extra_keys = self._valid_extra_keys(encryption_extra_public_keys or [])
        self._suspended = False          # between sleep/power-off and wake
        self._marker_suspended = False   # we STARTED during a real sleep
        self._boot_epoch = None
        self._boot_epoch_read = False
        self._status_provider = None     # fn() -> {screen_ok, frames_analyzed, detector_ok}
        self._heartbeat_failing = False  # log the first failure and the recovery only
        self._resumed_at = 0.0
        self._display_asleep = False     # the whole time the display is off
        self._drm_active = False         # a known streaming service is blanking the capture
        self._network_gap_flush_failed = False
        self._outage_started_at = 0.0    # 0.0 = not currently failing
        self._outage_confirmed_offline = True
        self._rpc_lock = threading.Lock()
        self._lock = threading.Lock()    # guards the pending files
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- public API ---------------------------------------------------------

    def start(self):
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def set_status_provider(self, fn):
        """Stamped onto each heartbeat so the server can alert if the agent goes blind or stalls."""
        self._status_provider = fn

    def enqueue(self, record: dict):
        """Append a flag record to the persistent queue and wake the worker."""
        with self._lock:
            with self.pending_path.open("a") as f:
                f.write(json.dumps(record) + "\n")
        self._wake.set()

    def report_tamper(self, detail: str):
        """An imageless flag row: append-only, fires the tamper alert, and retries while offline."""
        self.enqueue({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "verdict": "flagged",
            "reason": f"tamper: {detail}",
            "app": "EyeGuard",
            "url": None,
            "window_title": "local log tamper detected",
            "grade": "Likely",
            "risk": "high",
            "no_image": True,
        })

    # Cloud images are never deleted from here: retention is server-side and anon can only insert.

    # ---- heartbeat bookkeeping ----------------------------------------------

    def _log_diag(self, msg: str):
        """The daemon has no stdout on the Mac, so this file is the only trail. Best effort."""
        try:
            with (self.pending_path.parent / "agent_diagnostic.log").open("a") as f:
                f.write(f"{datetime.now().isoformat()} {msg}\n")
        except Exception:
            pass

    def _log_both(self, msg: str, console: str):
        self._log_diag(msg)
        print(f"[uploader] {datetime.now().isoformat()} {console}", flush=True)

    def _heartbeat_ok(self):
        if self._heartbeat_failing:
            self._log_both("heartbeat recovered", "heartbeat recovered")
            self._heartbeat_failing = False
            # Context only. The server's gone-dark alert already fired on its own clock; this self-reported
            # follow-up says whether there was no network at all or only Supabase was unreachable.
            gap_seconds = time.time() - self._outage_started_at
            self._outage_started_at = 0.0
            if gap_seconds >= 180:
                self._queue_network_gap(self._outage_confirmed_offline, gap_seconds)
            self._outage_confirmed_offline = True
        self._flush_network_gap()   # retried on EVERY good heartbeat until it lands

    def _heartbeat_failed(self, e: Exception, context: str):
        if not self._heartbeat_failing:
            self._outage_started_at = time.time()
            self._outage_confirmed_offline = True
            head = f"heartbeat FAILING ({context}): {type(e).__name__}: {e} -- retrying every {self.retry_seconds}s, "
            self._log_both(head + "next line is on recovery", head + "next log line is on recovery")
            self._heartbeat_failing = True
        # Sampled on every retry: a single moment with working internet means the outage was NOT "offline".
        if self._outage_confirmed_offline:
            try:
                from .net import general_internet_reachable
                if general_internet_reachable():
                    self._outage_confirmed_offline = False
            except Exception:
                pass    # being unable to check is not evidence either way

    def _queue_network_gap(self, confirmed_offline: bool, gap_seconds: float):
        """Written to disk first, because the moment of recovery is the least reliable one to send. Keeps the
        oldest unsent report."""
        try:
            path = self.pending_path.parent / _GAP_FILE
            with self._lock:
                if not path.exists():
                    path.write_text(json.dumps({"p_confirmed_offline": confirmed_offline,
                                                "p_gap_seconds": gap_seconds}))
        except Exception:
            pass

    def _flush_network_gap(self):
        path = self.pending_path.parent / _GAP_FILE
        try:
            if not path.exists():
                return
            params = json.loads(path.read_text())
        except Exception:
            return    # unreadable: leave it
        try:
            self._rpc("eg_report_network_gap", params)
            with self._lock:
                path.unlink(missing_ok=True)
        except Exception as e:
            if not self._network_gap_flush_failed:   # a permanently failing call must leave a trail
                self._network_gap_flush_failed = True
                self._log_diag(f"network-gap follow-up FAILING: {type(e).__name__}: {e} -- will keep "
                               f"retrying on future heartbeats")
        else:
            self._network_gap_flush_failed = False

    # ---- started during a real sleep -----------------------------------------
    # A process restarted while the Mac sleeps would send "alive" at the next DarkWake, then go silent and
    # raise false alerts. session_watcher's root-written marker (sleep_marker.py) says a real sleep is in
    # progress: stay suspended until a wake event, the marker clearing, or input after the sleep began.
    # Nothing can be captured while the Mac sleeps.

    def _marker_asleep_since(self):
        """Epoch the marker was written if a real sleep is in progress, else None. Never raises."""
        try:
            if not self._boot_epoch_read:
                self._boot_epoch = sleep_marker.boot_epoch()
                self._boot_epoch_read = True
            if not sleep_marker.is_asleep(boot_epoch=self._boot_epoch):
                return None
            return int(sleep_marker.MARKER.read_text().strip())
        except Exception:
            return None

    @staticmethod
    def _seconds_since_input():
        """Seconds since the last keyboard/mouse/trackpad event, or None if it cannot be read."""
        try:
            import Quartz
            return float(Quartz.CGEventSourceSecondsSinceLastEventType(
                Quartz.kCGEventSourceStateCombinedSessionState, 0xFFFFFFFF))
        except Exception:
            return None

    def _start_suspended_if_asleep(self) -> bool:
        if self._marker_asleep_since() is None:
            return False
        self._suspended = True
        self._marker_suspended = True
        self._log_diag("started during a real sleep (marker set): staying suspended until the Mac wakes")
        return True

    def _end_marker_suspend_if_awake(self):
        if not self._marker_suspended:
            return
        since = self._marker_asleep_since()
        idle = self._seconds_since_input()
        input_since_sleep = idle is not None and since is not None and idle < time.time() - since - 5
        if since is None or input_since_sleep:
            self._log_diag("marker-suspended and the Mac is awake (%s): resuming"
                           % ("marker cleared" if since is None else "input after the sleep began"))
            self.resume()

    # ---- worker -------------------------------------------------------------

    def _pulse(self):
        """One beat: the sleep beacon while suspended, otherwise "alive"."""
        if self._suspended:
            self._send_suspend_beacon()
        else:
            self.send_heartbeat()

    def _worker(self):
        self._start_suspended_if_asleep()
        # Pulse right away so "last seen" is fresh.
        if self.heartbeat:
            try:
                self._pulse()
                self._heartbeat_ok()
            except Exception as e:
                self._heartbeat_failed(e, "startup pulse")
        while not self._stop.is_set():
            # Heartbeat FIRST: a long backlog must never delay the signal that keeps gone-dark quiet.
            self._end_marker_suspend_if_awake()
            if self.heartbeat:
                try:
                    self._heartbeat_with_fast_retry()
                    self._heartbeat_ok()
                except Exception as e:
                    self._heartbeat_failed(e, "worker loop")
            try:
                self._flush()
            except Exception:
                pass    # never let the uploader crash the app
            self._wake.wait(self.retry_seconds)
            self._wake.clear()

    @staticmethod
    def _is_transient(e: Exception) -> bool:
        """5xx and network faults are retried within the cycle. 4xx is not: it is a deploy bug (a missing
        function, say) and must be logged on the first attempt."""
        if isinstance(e, urllib.error.HTTPError):
            return e.code >= 500
        return isinstance(e, (urllib.error.URLError, TimeoutError, OSError))

    def _heartbeat_with_fast_retry(self):
        last = None
        for delay in (0,) + self._FAST_RETRY_BACKOFF:
            if delay and self._stop.wait(delay):
                break
            try:
                self._pulse()
                return
            except Exception as e:
                last = e
                if not self._is_transient(e):
                    raise
        raise last

    # ---- power and screen events ---------------------------------------------

    def suspend(self):
        """Real sleep or power-off: send the clean beacon and keep pulses clean until resumed. A MANUAL stop
        sends nothing, so disabling the monitor still alerts."""
        self._suspended = True
        self._marker_suspended = False     # a real sleep event supersedes the marker-based start state
        try:
            self._send_suspend_beacon()
            self._heartbeat_ok()
        except Exception as e:
            self._heartbeat_failed(e, "suspend beacon")

    def resume(self):
        """Mac woke: alive again."""
        self._suspended = False
        self._marker_suspended = False
        self._resumed_at = time.time()
        try:
            self.send_heartbeat()
            self._heartbeat_ok()
        except Exception as e:
            self._heartbeat_failed(e, "resume beacon")

    # The next four only decide whether a BLIND screen is reported; heartbeats and text/URL flags continue.

    def note_screen_resumed(self):
        """Display-only wake (no system sleep): same grace window as a real wake."""
        self._resumed_at = time.time()
        self._display_asleep = False

    def note_screen_asleep(self):
        """Display off: nothing to see, for as long as it lasts."""
        self._display_asleep = True

    def note_drm_playing(self):
        """macOS blanks capture for DRM video: black frame plus a known streaming service (menubar.py)."""
        self._drm_active = True

    def note_drm_cleared(self):
        """So a later, unrelated capture failure is reported again."""
        self._drm_active = False

    def recently_resumed(self, grace_seconds: int = 120) -> bool:
        """The session agent was frozen all through sleep, so for a moment after waking it looks stale."""
        return time.time() - self._resumed_at < grace_seconds

    # ---- server calls --------------------------------------------------------

    def authorized_stop(self, password: str) -> bool:
        """The server checks the password and sets clean_shutdown in ONE call. False on a wrong password or
        the server-side lockout."""
        return json.loads(self._post("rest/v1/rpc/eg_authorized_stop", json.dumps({"pw": password}).encode(),
                                     15).decode()) is True

    def send_heartbeat(self):
        """eg_heartbeat() takes no timestamp: the server's now() is the only value ever written."""
        params: dict = {}
        if self._status_provider is not None:
            try:
                extra = self._status_provider() or {}
                if "screen_ok" in extra:
                    screen_ok = bool(extra["screen_ok"])
                    # Leave the key out (the server keeps the last value) when "blind" has a benign cause:
                    # just woke, display off, or DRM video playing.
                    if not (screen_ok is False and
                            (self.recently_resumed() or self._display_asleep or self._drm_active)):
                        params["p_screen_ok"] = screen_ok
                if "frames_analyzed" in extra:
                    params["p_frames_analyzed"] = int(extra["frames_analyzed"])
                if "detector_ok" in extra:
                    params["p_detector_ok"] = bool(extra["detector_ok"])
            except Exception:
                pass
        self._rpc("eg_heartbeat", params)

    def _send_suspend_beacon(self):
        self._rpc("eg_report_suspend", {})

    def _rpc(self, name: str, params: dict):
        """Serialised: an "alive" already in flight must not land after the sleep beacon and overwrite it."""
        with self._rpc_lock:
            self._post(f"rest/v1/rpc/{name}", json.dumps(params).encode(), 15)

    # ---- queue ---------------------------------------------------------------

    def _queued_lines(self) -> list:
        return [ln for ln in self.pending_path.read_text().splitlines() if ln.strip()]

    def _flush(self):
        with self._lock:
            if not self.pending_path.exists():
                return
            batch = self._queued_lines()[:self._MAX_PER_FLUSH]
        if not batch:
            return
        sent_lines: list[str] = []
        for line in batch:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                sent_lines.append(line)       # malformed: drop
                continue
            try:
                sent = self._upload(rec)
            except Exception:
                sent = False                  # offline or server error: keep for retry
            if sent:
                sent_lines.append(line)
        if not sent_lines:
            return
        # Re-read: enqueue() may have appended during the uploads. Remove only as many copies of each line as
        # were sent, since two records can be byte-identical.
        with self._lock:
            if not self.pending_path.exists():
                return
            to_remove = Counter(sent_lines)
            remaining = []
            for ln in self._queued_lines():
                if to_remove[ln] > 0:
                    to_remove[ln] -= 1
                else:
                    remaining.append(ln)
            tmp = self.pending_path.with_suffix(".tmp")
            tmp.write_text("".join(ln + "\n" for ln in remaining))
            tmp.replace(self.pending_path)

    def _upload(self, rec: dict) -> bool:
        """True when done, or when it can never complete."""
        # Activity records and tamper events are imageless by design.
        if rec.get("verdict") == "clear" or rec.get("no_image"):
            self._post_row(self._row(rec, None))
            return True
        local = rec.get("saved_frame")
        if not local or not Path(local).exists():
            return True     # a flag whose image is gone is dropped: no alert without an image
        data = Path(local).read_bytes()
        remote = Path(local).name
        if self.encryption_public_key_pem:     # encrypt BEFORE the bytes reach the network
            from .frame_crypto import encrypt_frame, encrypt_frame_v2
            remote += ".enc"
            if self.encryption_extra_keys:
                data = encrypt_frame_v2(data, [self.encryption_public_key_pem] + self.encryption_extra_keys, remote)
            else:
                data = encrypt_frame(data, self.encryption_public_key_pem)
        self._put_image(remote, data)
        self._post_row(self._row(rec, remote))
        return True

    def _valid_extra_keys(self, pems: list) -> list:
        """Usable extra recipients only (RSA >= 2048, within MAX_RECIPIENTS, not Dad's key again). Others are
        logged and skipped."""
        from .frame_crypto import MAX_RECIPIENTS, key_id, load_recipient
        good, seen = [], set()
        try:
            if self.encryption_public_key_pem:
                seen.add(key_id(load_recipient(self.encryption_public_key_pem)))
        except Exception:
            pass
        for i, pem in enumerate(pems):
            try:
                kid = key_id(load_recipient(pem))
            except Exception as e:
                self._log_diag(f"encryption recipient #{i + 1} ignored: {type(e).__name__}")
                continue
            if kid in seen:
                continue
            if len(good) >= MAX_RECIPIENTS - 1:
                self._log_diag(f"encryption recipient #{i + 1} ignored: more than {MAX_RECIPIENTS} recipients")
                continue
            seen.add(kid)
            good.append(pem)
        return good

    def _row(self, rec: dict, remote_path: str) -> dict:
        seed = f"{rec.get('timestamp')}|{rec.get('reason')}|{rec.get('display')}"
        return {
            "id": str(uuid.uuid5(_NS, seed)),   # deterministic -> idempotent
            "flagged_at": rec.get("timestamp"),
            "verdict": rec.get("verdict"),
            "is_nudity": bool((rec.get("reason") or "").startswith("nudenet")),
            "grade": rec.get("grade"),
            "risk": rec.get("risk"),
            "app": rec.get("app"),
            "url": rec.get("url"),
            "window_title": rec.get("window_title"),
            "reason": rec.get("reason"),
            "score": _score(rec.get("reason", "")),
            "image_path": remote_path,
        }

    # ---- HTTP (urllib, no extra deps) ---------------------------------------

    def _headers(self, extra: dict | None = None) -> dict:
        return {"apikey": self.api_key, "Authorization": f"Bearer {self.api_key}", **(extra or {})}

    def _post(self, path: str, data: bytes, timeout: int,
              content_type: str = "application/json", extra: dict | None = None) -> bytes:
        req = urllib.request.Request(f"{self.base}/{path}", data=data, method="POST",
                                     headers=self._headers({"Content-Type": content_type, **(extra or {})}))
        with _opener.open(req, timeout=timeout) as r:
            return r.read()

    def _put_image(self, remote_path: str, data: bytes):
        """Insert-only (anon cannot overwrite or erase). 409 = an earlier attempt already landed."""
        content_type = "application/octet-stream" if remote_path.endswith(".enc") else "image/jpeg"
        try:
            self._post(f"storage/v1/object/frames/{remote_path}", data, 20, content_type)
        except urllib.error.HTTPError as e:
            if e.code != 409:
                raise

    def _post_row(self, row: dict):
        # ON CONFLICT DO NOTHING: idempotent with INSERT alone, so the flags table stays append-only.
        self._post("rest/v1/flags", json.dumps(row).encode(), 20,
                   extra={"Prefer": "resolution=ignore-duplicates,return=minimal"})
