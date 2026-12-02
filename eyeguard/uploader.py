"""Reliable Supabase uploader for flags + frame images.

Design goals:
  * Never block the detection loop — uploads run on a background worker thread.
  * Survive offline — each flag is appended to a persistent pending queue; the
    worker retries the whole queue periodically, so a backlog auto-sends the
    moment the network is back (and across restarts).
  * "No alert without an image" — the flag row is only inserted after its image
    uploads; if the local image is gone (e.g. pruned), the flag is dropped.
  * Idempotent — a deterministic row id + upsert means a retry after a crash
    never creates a duplicate.

Admin-trust-model pivot (2026-08-24): the client holds ONLY the public anon
key from now on. There is no secret/service_role key anywhere in this file,
on disk, or in config -- once the monitored user has full admin on their own
Mac, no locally-held secret can be assumed hidden from them, so there's no
longer a meaningful distinction between "the powerful key" and "the public
key." Every write goes through one of two mechanisms, both safe to expose to
a fully-untrusted, fully-admin client:
  * `flags` and the `frames` storage bucket: explicit anon-scoped INSERT-only
    RLS policies (frames' policy predates this pivot -- Storage doesn't honor
    a REVOKE against service_role the same way table access does, a confirmed
    Supabase platform quirk, which is exactly why frames moved to anon+RLS
    first; flags now uses the identical pattern).
  * `device_status`: no direct table write exists for any role anymore.
    Every write is a SECURITY DEFINER RPC (`eg_heartbeat`, `eg_report_suspend`,
    `eg_authorized_stop`) that stamps `last_heartbeat = now()` itself -- the
    SERVER's clock, never anything the client submits -- so a local admin
    reading this key can't forge a future timestamp to silence gone-dark, or
    set `status='clean_shutdown'` without passing `eg_authorized_stop`'s
    password check.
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


def _score(reason: str) -> float | None:
    m = re.search(r"clip-(?:red|yellow):([0-9.]+)", reason or "")
    if m:
        return float(m.group(1))
    m = re.search(r"=([0-9.]+)", reason or "")
    return float(m.group(1)) if m else None


class SupabaseUploader:
    def __init__(self, url: str, api_key: str, pending_path: str,
                 retry_seconds: int = 60, heartbeat: bool = True,
                 encryption_public_key_pem: str | None = None,
                 encryption_extra_public_keys: list | None = None):
        self.base = url.rstrip("/")
        self.api_key = api_key
        self.pending_path = Path(pending_path)
        self.retry_seconds = retry_seconds
        self.heartbeat = heartbeat
        # When set, review-frame bytes are encrypted (see frame_crypto.py)
        # before they ever leave this process -- what lands in Storage is
        # opaque ciphertext, viewable only by whoever holds the matching
        # private key (never this device). None = upload as plain JPEG,
        # same as before this existed.
        self.encryption_public_key_pem = encryption_public_key_pem
        # Extra approved recipients (partners' browser keys, merged into config.yaml by Dad). Empty =
        # exactly the old behaviour (single-recipient v1 frames). Dad's key above is ALWAYS recipient #0;
        # a bad extra key is skipped and logged, never allowed to stop a frame from being encrypted for Dad.
        self.encryption_extra_keys = self._valid_extra_keys(encryption_extra_public_keys or [])
        self._suspended = False  # True between sleep/power-off and wake
        self._marker_suspended = False  # True when WE STARTED while the Mac was in a real sleep (2026-12-02), see _start_suspended_if_asleep()
        self._boot_epoch = None
        self._boot_epoch_read = False
        self._status_provider = None  # returns {screen_ok, frames_analyzed}
        self._heartbeat_failing = False  # logged on first failure + recovery only
        self._resumed_at = 0.0  # time.time() of the last resume() call
        self._display_asleep = False  # True for the WHOLE duration the display
        # is off (NSWorkspaceScreensDidSleepNotification -> DidWake), not just
        # the short post-wake grace window recently_resumed() covers -- see
        # note_screen_asleep()'s own docstring.
        self._drm_active = False  # True while menubar.py's own black-frame +
        # known-streaming-service check is currently matching -- see
        # note_drm_playing()'s own docstring.
        self._network_gap_flush_failed = False  # tracks whether the last
        # _flush_network_gap() attempt's failure was already logged -- see
        # that method's own docstring.
        self._outage_started_at = 0.0  # time.time() when the CURRENT heartbeat
        # outage began (0.0 = not currently failing)
        self._outage_confirmed_offline = True  # rolling per-outage flag; see
        # _heartbeat_failed()'s use of net.general_internet_reachable()
        self._rpc_lock = threading.Lock()  # serializes _rpc() calls -- see
        # _rpc()'s own docstring for the real race this closes (confirmed
        # live 2026-09-04/05, the sibling bug in session_watcher.py)
        self._lock = threading.Lock()          # guards the pending file
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- public API ---------------------------------------------------------

    def start(self):
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def set_status_provider(self, fn):
        """fn() -> {"screen_ok": bool, "frames_analyzed": int}. Stamped onto each
        heartbeat so the server can alert if the agent goes blind or stalls."""
        self._status_provider = fn

    def enqueue(self, record: dict):
        """Append a flag record to the persistent queue and wake the worker."""
        with self._lock:
            with self.pending_path.open("a") as f:
                f.write(json.dumps(record) + "\n")
        self._wake.set()

    def report_tamper(self, detail: str):
        """Record a tamper/system event (e.g. the local log was deleted) as an
        imageless flag row. It's append-only so it can't be erased, and it fires
        the tamper alert email. Goes through the reliable queue (retries offline)."""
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

    # Cloud image retention runs SERVER-SIDE (pg_cron, as postgres -- outside
    # the API entirely). The agent itself never deletes cloud images: uploads
    # go through the anon key's insert-only Storage RLS policy (see
    # _put_image), which is what actually prevents deleting/overwriting them.

    # ---- worker -------------------------------------------------------------

    def _log_diag(self, msg: str):
        """Append a timestamped line to agent_diagnostic.log (same file
        menubar.py's own _log_diag() writes the screen-probe lines to, same
        directory pending_path already lives in post the 2026-08-27
        pending_file fix). Confirmed live (2026-08-31): the plist defines no
        stdout/stderr path at all -- like the frozen-probe gap this same
        file already closed once before -- so _heartbeat_ok()/_failed()'s
        bare print() calls below were going nowhere, making a real spike of
        'monitoring went dark' alerts undiagnosable after the fact (no way
        to tell DNS error vs timeout vs something else). Best-effort: a
        failure here must never break the heartbeat loop trying to report
        through it."""
        try:
            with (self.pending_path.parent / "agent_diagnostic.log").open("a") as f:
                f.write(f"{datetime.now().isoformat()} {msg}\n")
        except Exception:
            pass

    def _heartbeat_ok(self):
        if self._heartbeat_failing:
            self._log_diag("heartbeat recovered")
            print(f"[uploader] {datetime.now().isoformat()} heartbeat recovered",
                  flush=True)
            self._heartbeat_failing = False
            # Retroactive context only -- the real-time gone-dark alert (if
            # this gap was long enough) already fired unconditionally off
            # the server's own clock, before this ever runs; nothing here
            # can retract or delay that, by design. This is purely a
            # best-effort, self-reported, LOWER-TRUST follow-up (same
            # standing as every other local-only signal in this project --
            # tamper-evident, not proof) telling the partners whether the
            # gap looked like "no network reachable at all" (e.g. the Mac
            # left with no wifi around) vs. "Supabase specifically was
            # unreachable while the rest of the internet worked fine" (the
            # case actually worth being suspicious of). Floored at 180s
            # (the gone-dark threshold) so trivial sub-threshold blips that
            # never even alerted don't generate noise.
            gap_seconds = time.time() - self._outage_started_at
            self._outage_started_at = 0.0
            if gap_seconds >= 180:
                self._queue_network_gap(self._outage_confirmed_offline, gap_seconds)
            self._outage_confirmed_offline = True
        # Retry any previously-queued gap report on EVERY successful
        # heartbeat, not just this transition -- see _queue_network_gap()'s
        # docstring for why a single attempt right on recovery isn't enough.
        self._flush_network_gap()

    def _queue_network_gap(self, confirmed_offline: bool, gap_seconds: float):
        """Persist a network-gap follow-up so it survives a failed first
        attempt (2026-09-08). The original code tried eg_report_network_gap()
        exactly once, at the single least reliable moment possible -- the
        instant a connection that was JUST failing is used again, before
        it's had any chance to prove stable. Confirmed live: a real
        80-minute gap on 2026-09-06/07 produced no follow-up email at all,
        while the main heartbeat itself did recover and kept working --
        consistent with that one extra RPC call landing on a connection
        still settling down. Now written to disk first and retried on
        every subsequent successful heartbeat until it actually lands, same
        durability principle as the flag-record pending queue. Keeps only
        the OLDEST unresolved report -- if another outage ends before this
        one flushes, its own call queues nothing new (rare in practice,
        gap_seconds already includes everything up to the point THIS
        outage recovered; losing a second concurrent gap's exact duration
        is an accepted, bounded loss of precision, not of the underlying
        signal -- the primary alert already fired for it regardless)."""
        try:
            path = self.pending_path.parent / "pending_network_gap.json"
            with self._lock:
                if not path.exists():
                    path.write_text(json.dumps({
                        "p_confirmed_offline": confirmed_offline,
                        "p_gap_seconds": gap_seconds}))
        except Exception:
            pass  # best-effort persistence -- worst case, back to one attempt

    def _flush_network_gap(self):
        path = self.pending_path.parent / "pending_network_gap.json"
        try:
            if not path.exists():
                return
            params = json.loads(path.read_text())
        except Exception:
            return  # unreadable/corrupt -- leave it; not worth crashing over
        try:
            self._rpc("eg_report_network_gap", params)
            with self._lock:
                path.unlink(missing_ok=True)
        except Exception as e:
            # Log on the FIRST failure only (self._network_gap_flush_failed
            # tracks whether the last attempt's failure was already logged)
            # -- same "log the transition, not every retry" pattern as
            # _heartbeat_failed() -- so a persistently-broken server-side
            # function (confirmed live 2026-09-09: a SQL type-cast bug made
            # this RPC 404 on every single call since it was written, always
            # silently swallowed here with a bare `pass`, undiagnosable
            # after the fact) leaves an actual trail instead of vanishing.
            if not self._network_gap_flush_failed:
                self._network_gap_flush_failed = True
                self._log_diag(f"network-gap follow-up FAILING: "
                                f"{type(e).__name__}: {e} -- will keep "
                                f"retrying on future heartbeats")
                return
        else:
            self._network_gap_flush_failed = False

    def _heartbeat_failed(self, e: Exception, context: str):
        # Logged only on the FIRST failure and again on recovery -- a sustained
        # outage would otherwise print once per retry_seconds forever. This is
        # the only local trail a missed heartbeat ("gone dark") leaves; before
        # this, the exception was swallowed entirely and a real outage was
        # indistinguishable, after the fact, from no attempt having been made.
        # Timestamped so a later alert email can actually be correlated to a
        # specific line here instead of just "somewhere in this log".
        if not self._heartbeat_failing:
            self._outage_started_at = time.time()
            self._outage_confirmed_offline = True
            self._log_diag(f"heartbeat FAILING ({context}): "
                            f"{type(e).__name__}: {e} -- retrying every "
                            f"{self.retry_seconds}s, next line is on recovery")
            print(f"[uploader] {datetime.now().isoformat()} heartbeat FAILING "
                  f"({context}): {type(e).__name__}: {e} -- retrying every "
                  f"{self.retry_seconds}s, next log line is on recovery",
                  flush=True)
            self._heartbeat_failing = True
        # Sampled on EVERY retry, not just the first -- a long outage might
        # start with the whole network down and partially recover (wifi
        # back but Supabase specifically still blocked), which must NOT be
        # reported as "confirmed offline the whole time." One False sample
        # anywhere in the outage permanently clears the flag for it.
        if self._outage_confirmed_offline:
            try:
                from .net import general_internet_reachable
                if general_internet_reachable():
                    self._outage_confirmed_offline = False
            except Exception:
                pass  # best-effort -- inability to check is not evidence either way

    # ---- started during a real sleep (2026-12-02) ----------------------------
    # A deploy restarted this process 2 s after the lid closed (the deploy had passed its sleep check 4 s earlier). The new process knew nothing
    # about the sleep, so at the next Maintenance DarkWake it sent "alive" heartbeats with no screen to see, then the Mac slept again: "lost view of
    # the screen", "Find My cross-check went silent" and "monitoring went dark" two hours after the lid closed (same class as 2026-11-24).
    # session_watcher's root-written marker (sleep_marker.py) says whether a real sleep is in progress. A process that STARTS while it is set stays
    # suspended (sends the clean sleep beacon, never "alive") until a wake: the normal wake event, the marker being cleared, or keyboard/mouse input
    # after the sleep began. Nothing can be captured while the Mac sleeps, so no capture is lost.

    def _marker_asleep_since(self):
        """Epoch the marker was written if it says a real sleep is in progress, else None. Never raises."""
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
        """Seconds since the last keyboard/mouse/trackpad event of the logged-in session, or None if it cannot be read."""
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
            self.resume()      # clears _marker_suspended, sends the alive heartbeat

    def _worker(self):
        self._start_suspended_if_asleep()
        # Pulse once right away so "last seen" is fresh the moment we start.
        if self.heartbeat:
            try:
                if self._suspended:
                    self._send_suspend_beacon()
                else:
                    self.send_heartbeat()
                self._heartbeat_ok()
            except Exception as e:
                self._heartbeat_failed(e, "startup pulse")
        while not self._stop.is_set():
            # Heartbeat FIRST, flush second -- confirmed live (2026-09-01):
            # each upload is its own fresh TCP+TLS connection (~1.3s, no
            # connection reuse), and _flush() processes the ENTIRE pending
            # backlog sequentially. With a real backlog of 270 records that's
            # ~5.7 minutes for one flush cycle -- comfortably longer than
            # eg_check_gone_dark()'s 3-minute threshold. Heartbeat used to
            # run AFTER flush, so a big backlog directly delayed the one
            # signal that keeps "monitoring went dark" from firing -- a real
            # structural bug, not network flakiness (zero heartbeat
            # exceptions were ever logged; the calls just weren't happening
            # in time). This reorder means the accountability signal is
            # never held hostage behind a backlog of ordinary activity
            # uploads -- _flush() itself is also now capped per cycle (see
            # its own docstring) as defense in depth.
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
                pass  # never let the uploader crash the app
            self._wake.wait(self.retry_seconds)
            self._wake.clear()

    # Backoff schedule for _heartbeat_with_fast_retry(), in seconds to wait
    # BEFORE each attempt after the first. Totals ~32s of wall clock across 4
    # attempts -- deliberately shorter than retry_seconds (60s) so a cycle can
    # never overrun into the next one.
    _FAST_RETRY_BACKOFF = (3, 9, 20)

    @staticmethod
    def _is_transient(e: Exception) -> bool:
        """Is this error worth retrying within the same cycle?

        Retry the server/network faults that resolve on their own -- 5xx from
        the gateway (502/503/504 are PostgREST/Warp or the edge, not us), plus
        timeouts and connection errors.

        Do NOT retry 4xx. A 404 means the RPC signature doesn't exist
        server-side, which is a DEPLOY bug, not a blip -- and this project has
        been bitten by exactly that twice (eg_report_network_gap silently
        retrying a 404 for three days; the eg_watcher_heartbeat 404 window when
        code shipped ahead of its SQL). Burying those under retries is how they
        stayed invisible. They must fail fast and get logged on the first
        attempt, same as before this existed.
        """
        if isinstance(e, urllib.error.HTTPError):
            return e.code >= 500
        # URLError covers DNS/refused/unreachable; TimeoutError covers a read
        # that hung. socket.timeout is an alias of TimeoutError on 3.10+.
        return isinstance(e, (urllib.error.URLError, TimeoutError, OSError))

    def _heartbeat_with_fast_retry(self):
        """Send one heartbeat, retrying transient failures within this cycle.

        Added 2026-09-14. Before this, the worker made exactly ONE attempt per
        retry_seconds (60s) cycle, so a single transient 504 meant nothing
        reached the server for a full minute -- and eg_check_gone_dark() emails
        at a 3-minute gap. Three unlucky blips in a row, spaced a minute apart
        purely by our own polling interval, was enough to alert.

        That is what actually happened during the Supabase platform degradation
        of 2026-09-10..14 (their status page: "Partially Degraded Service",
        incident "Unresponsive Projects"). The local log proves the stalls
        themselves were brief -- every recovery timestamp landed on a retry
        boundary (60s, 37s, ~130s), meaning we have no evidence any outage
        outlived a few seconds; we simply never asked again until the next
        minute. The blips were Supabase's, but turning them into alert emails
        was ours.

        Four attempts across ~32s turns "3 failures a minute apart" into "12
        failures across half a minute," which a transient gateway blip will not
        produce. A genuinely dead Mac, unreachable network, or stopped monitor
        still alerts on exactly the same 3-minute schedule as before -- every
        attempt fails, and the cycle reports failure just as it always did.
        """
        last = None
        for i, delay in enumerate((0,) + self._FAST_RETRY_BACKOFF):
            if delay:
                # Interruptible: shutdown and an explicit wake() must not have
                # to sit through the backoff.
                if self._stop.wait(delay):
                    break
            try:
                if self._suspended:
                    self._send_suspend_beacon()
                else:
                    self.send_heartbeat()
                return
            except Exception as e:
                last = e
                if not self._is_transient(e):
                    raise
        raise last

    def suspend(self):
        """Mac going to sleep / shutting down normally: beacon a clean state so
        the gone-dark watchdog stays quiet, and keep pulses clean until resumed.
        (A MANUAL stop sends no beacon at all, so disabling the monitor still
        alerts — the clean beacon only fires on real sleep/power-off events.)
        Not password-gated (routine sleep shouldn't need a password prompt) --
        see supabase/anon_client_pivot.sql's eg_report_suspend() docstring for
        the accepted residual this implies."""
        self._suspended = True
        self._marker_suspended = False     # a real sleep event supersedes the marker-based start state
        try:
            self._send_suspend_beacon()
            self._heartbeat_ok()
        except Exception as e:
            self._heartbeat_failed(e, "suspend beacon")

    def resume(self):
        """Mac woke: back to alive (also clears the gone-dark `alerted` flag)."""
        self._suspended = False
        self._marker_suspended = False
        self._resumed_at = time.time()
        try:
            self.send_heartbeat()
            self._heartbeat_ok()
        except Exception as e:
            self._heartbeat_failed(e, "resume beacon")

    def note_screen_resumed(self):
        """Display-only wake (NSWorkspaceScreensDidWakeNotification, not a
        full system resume) -- see menubar.py's _register_power_observers()
        docstring for the full reasoning. Confirmed live (2026-09-02): 4
        real 'lost view of the screen' false alarms in one night, none
        within recently_resumed()'s grace window of an actual SYSTEM wake
        (that part already confirmed working) -- these were the display
        blanking on its own idle timer while the Mac stayed fully awake,
        which NSWorkspaceWillSleep/DidWake never fire for at all.
        Deliberately does NOT set self._suspended or send any beacon -- the
        Mac was never actually offline, the normal heartbeat loop kept
        running the whole time; this only extends the same grace window
        recently_resumed() already uses for real wakes, so a capture
        briefly seeing a blank/black display during the display-sleep
        transition doesn't get misread as a real blind condition."""
        self._resumed_at = time.time()
        self._display_asleep = False

    def note_screen_asleep(self):
        """Display-only sleep start (NSWorkspaceScreensDidSleepNotification)
        -- the missing other half of note_screen_resumed()'s pair (2026-09-03).
        recently_resumed()'s grace window only covers the first ~2 minutes
        AFTER waking; it does nothing for the sleep itself, which routinely
        runs much longer (a real ~14-minute display sleep alerted 'lost view
        of the screen' after the 2026-09-02 debounce fix, confirmed via
        agent_diagnostic.log cross-referenced against the probe's own
        frozen-since-19:48/woke-at-20:02 timestamps). Nothing risky can
        happen on a screen that's off, same reasoning already applied to the
        phone (phone_unlock_active_use_signal.sql) and to session_watcher's
        own IOKit sleep-awareness -- so screen_ok=false is simply not
        reported at all for the whole sleep duration, reserving the alert
        for when the Mac is actually awake and in use but capture is
        genuinely broken, which is the only case that matters."""
        self._display_asleep = True

    def note_drm_playing(self):
        """DRM-protected streaming video confirmed active (2026-09-07):
        menubar.py's own black-frame probe matched BOTH a near-uniform-black
        capture AND a known streaming service (netflix, disney+, etc, see
        config.yaml's drm.services) in the active app/URL/title -- macOS
        itself blanks screen-capture APIs to black for DRM content, this is
        not a capture failure. Confirmed live: a full hour of Disney+
        playback (Safari, 'Ant-Man') produced a real 'lost view of the
        screen' alert even though the display was demonstrably on the whole
        time (an active NSWorkspace PreventUserIdleDisplaySleep assertion
        for HTMLMediaElement playback, cross-referenced via `pmset -g log`,
        held continuously through the entire black period). Same suppression
        principle as note_screen_asleep() -- screen_ok=false is simply not
        reported while this is true, since there is a known-benign
        explanation and the title/service is already recorded separately via
        logger.log_drm() for the report. Any explicit text/URL signal found
        during this same window still flags normally through the completely
        independent OCR/signal-term pipeline (menubar.py's _signals_on
        block) -- this only suppresses the blindness alert, nothing else."""
        self._drm_active = True

    def note_drm_cleared(self):
        """The other half of note_drm_playing()'s pair -- called once the
        black-frame + known-service match stops holding (video paused,
        ended, or a different app/site became active), so a LATER, genuinely
        unrelated capture failure isn't silently suppressed forever by a
        stale DRM flag."""
        self._drm_active = False

    def authorized_stop(self, password: str) -> bool:
        """Ask the server to verify `password` and, only if correct, set
        status='clean_shutdown' -- one atomic RPC call (eg_authorized_stop),
        replacing the old two-call check-then-beacon sequence, which had a
        real gap: nothing tied the two together, so a direct POST with the
        old secret key could set the clean-shutdown status without ever
        passing the password check. Returns True iff the password was
        correct and the beacon was set; False on a wrong password OR the
        server-side lockout (5 wrong attempts / 15 min, tracked in
        `settings`, immune to a local reset no matter what key you hold)."""
        req = urllib.request.Request(
            f"{self.base}/rest/v1/rpc/eg_authorized_stop",
            data=json.dumps({"pw": password}).encode(), method="POST",
            headers=self._headers({"Content-Type": "application/json"}))
        with _opener.open(req, timeout=15) as r:
            return json.loads(r.read().decode()) is True

    def recently_resumed(self, grace_seconds: int = 120) -> bool:
        """True for a window after resume() -- the session agent is frozen
        for the ENTIRE sleep duration (unlike this daemon, which IOKit can
        wake right at the boundary), so its last-contact timestamp is stale
        by however long the sleep lasted the instant we wake. Without this,
        resume()'s own immediate "alive" heartbeat would carry a false
        screen_ok=false (the daemon's own staleness check has no way to tell
        "genuinely blind" from "just hasn't reconnected yet") -- confirmed
        live: this fired a real 'lost view of the screen' alert on ordinary
        wake, every time, since the agent's actual catch-up window
        (comfortably under agent_timeout once it resumes) is not
        distinguishable from the sleep-induced staleness that preceded it."""
        return time.time() - self._resumed_at < grace_seconds

    def send_heartbeat(self):
        """Calls eg_heartbeat() -- the ONLY way status='alive' +
        last_heartbeat gets set. The RPC signature has no timestamp
        parameter at all, so there is nothing for the client to forge; the
        server's own now() is the only value ever written."""
        params: dict = {}
        if self._status_provider is not None:
            try:
                extra = self._status_provider() or {}
                if "screen_ok" in extra:
                    screen_ok = bool(extra["screen_ok"])
                    # Confirmed live (2026-08-29): recently_resumed() was
                    # defined but never actually called anywhere -- dead
                    # code since the admin-trust pivot deleted the old
                    # vault.py this was originally written for. Result: a
                    # real 'lost view of the screen' alert fired on ordinary
                    # wake (timing matched agent_diagnostic.log's own frozen-
                    # probe recovery to the second). Omit the key entirely
                    # during the grace window rather than forcing True --
                    # eg_heartbeat()'s coalesce(p_screen_ok, screen_ok) then
                    # just keeps whatever was last reported (almost always
                    # True, from before sleep) instead of asserting a value
                    # this process doesn't actually know yet.
                    # Omit p_screen_ok entirely (rather than forcing True)
                    # during the post-wake grace window, while the display
                    # is currently, legitimately asleep, OR while a known
                    # DRM streaming service is confirmed playing (2026-09-07,
                    # see note_drm_playing()'s docstring) -- eg_heartbeat()'s
                    # coalesce(p_screen_ok, screen_ok) then just keeps
                    # whatever was last reported instead of asserting a
                    # value this process doesn't actually know yet, or
                    # reporting a "problem" that isn't one. See
                    # note_screen_asleep()'s docstring for why the sleep
                    # itself (not just the post-wake catch-up) needs this.
                    if not (screen_ok is False and
                            (self.recently_resumed() or self._display_asleep
                             or self._drm_active)):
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
        """Confirmed live (2026-09-04/05, first caught in session_watcher.py's
        IOKit-triggered analog of this same pattern): _worker() (background
        thread, regular timer-driven heartbeat) and suspend()/resume()
        (main thread, NSWorkspace notification callback) both call through
        here independently, with no coordination between them. A real
        overnight sleep showed the exact failure this enables: WillSleep
        fires, the sleep beacon's RPC starts, but if the regular heartbeat's
        OWN RPC (already in flight, or about to fire on its own 60s timer)
        happens to COMPLETE afterward, its status='alive' write silently
        overwrites the beacon's status='clean_shutdown' moments before the
        Mac actually suspends -- leaving no valid signal for the whole
        sleep, even though neither individual call failed or logged
        anything wrong. This lock fully serializes every call through here
        (heartbeat, suspend beacon, network-gap report) so two of them can
        never be in flight at once -- whichever thread gets here first
        completes its entire round-trip before the other's write can even
        begin, eliminating the race instead of just narrowing it. All
        three RPCs here are small and infrequent (never the high-volume
        flag/image uploads, which use their own separate request calls,
        not this method), so serializing them costs at most one RPC's
        round-trip of extra latency, never a meaningful delay."""
        with self._rpc_lock:
            req = urllib.request.Request(
                f"{self.base}/rest/v1/rpc/{name}", data=json.dumps(params).encode(),
                method="POST",
                headers=self._headers({"Content-Type": "application/json"}))
            with _opener.open(req, timeout=15) as r:
                r.read()

    # Each upload is its own fresh TCP+TLS connection (~1.3s, confirmed live
    # 2026-09-01 -- no connection reuse across calls) -- an unbounded flush
    # against a real backlog (270 records observed live) takes minutes in
    # one call. Heartbeat now runs before flush (see _worker()) so a slow
    # flush can no longer delay it, but a multi-minute-long single call is
    # still bad for responsiveness generally -- this caps how much one
    # _flush() call processes, so a big backlog drains gradually over
    # several retry_seconds-spaced cycles (each starting with a fresh
    # heartbeat) instead of in one long blocking pass.
    _MAX_PER_FLUSH = 25

    def _flush(self):
        with self._lock:
            if not self.pending_path.exists():
                return
            lines = [l for l in self.pending_path.read_text().splitlines()
                     if l.strip()]
        if not lines:
            return
        batch = lines[:self._MAX_PER_FLUSH]
        sent_lines: list[str] = []
        for line in batch:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                sent_lines.append(line)       # malformed -> drop, same as before
                continue
            try:
                sent = self._upload(rec)      # True = done (sent or dropped)
            except urllib.error.URLError:
                sent = False                  # offline -> keep for retry
            except Exception:
                sent = False                  # transient server error -> retry
            if sent:
                sent_lines.append(line)
        if not sent_lines:
            return
        # Re-read the CURRENT file rather than blindly overwriting with what
        # was in-memory before the (potentially slow) upload loop ran --
        # enqueue() may have appended new lines while this batch was
        # uploading (lock only held for the read above and the write below,
        # not across the network calls in between, so this window is real).
        # Removing exactly the sent lines from a fresh read means a record
        # enqueued mid-flush can never be silently dropped by this write-back.
        with self._lock:
            if not self.pending_path.exists():
                return
            current = [l for l in self.pending_path.read_text().splitlines()
                       if l.strip()]
            # Remove exactly len(sent_lines) copies of each distinct sent
            # line, not just "any line matching this content" -- two records
            # can legitimately be byte-identical (e.g. two "activity" pulses
            # for the same app in the same second), and removing without
            # counting could drop more of them than were actually sent.
            to_remove = Counter(sent_lines)
            remaining = []
            for l in current:
                if to_remove.get(l, 0) > 0:
                    to_remove[l] -= 1
                else:
                    remaining.append(l)
            tmp = self.pending_path.with_suffix(".tmp")
            tmp.write_text("\n".join(remaining) + ("\n" if remaining else ""))
            tmp.replace(self.pending_path)

    # ---- one record ---------------------------------------------------------

    def _upload(self, rec: dict) -> bool:
        """Upload one record. Returns True when done (or when it can never
        complete, so we stop retrying)."""
        # GREEN activity records + tamper/system events are intentionally
        # imageless — just insert the row. The "no alert without an image" rule
        # applies only to real detected FLAGS, which must carry a review frame.
        if rec.get("verdict") == "clear" or rec.get("no_image"):
            self._post_row(self._row(rec, None))             # raises on failure
            return True
        local = rec.get("saved_frame")
        if not local or not Path(local).exists():
            return True  # flag with no image -> no alert; drop from queue
        data = Path(local).read_bytes()
        remote = Path(local).name
        if self.encryption_public_key_pem:
            # Encrypt BEFORE this process ever hands the bytes to the network
            # -- what lands in Storage is opaque ciphertext, not a viewable
            # JPEG, so a data breach or anyone holding the anon key can't see
            # actual frame content, only whoever holds the private key
            # (never this device -- see eyeguard/frame_crypto.py).
            from .frame_crypto import encrypt_frame, encrypt_frame_v2
            remote += ".enc"
            if self.encryption_extra_keys:
                data = encrypt_frame_v2(
                    data, [self.encryption_public_key_pem] + self.encryption_extra_keys, remote)
            else:
                data = encrypt_frame(data, self.encryption_public_key_pem)
        self._put_image(remote, data)                         # raises on failure
        self._post_row(self._row(rec, remote))               # raises on failure
        return True

    def _valid_extra_keys(self, pems: list) -> list:
        """Keep only usable extra recipient keys (RSA >= 2048, at most MAX_RECIPIENTS - 1, no duplicates of
        Dad's key). Anything else is logged and skipped: encryption for Dad must never depend on them."""
        from .frame_crypto import MAX_RECIPIENTS, key_id, load_recipient
        good, seen = [], set()
        try:
            seen.add(key_id(load_recipient(self.encryption_public_key_pem))) if self.encryption_public_key_pem else None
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
        h = {"apikey": self.api_key, "Authorization": f"Bearer {self.api_key}"}
        if extra:
            h.update(extra)
        return h

    def _put_image(self, remote_path: str, data: bytes):
        # Insert-only on the 'frames' bucket via RLS (no update/delete policy
        # exists for anon), so this key can create an image but never
        # overwrite or erase one. A 409 means it already exists (an earlier
        # attempt succeeded) -> fine.
        content_type = ("application/octet-stream"
                        if remote_path.endswith(".enc") else "image/jpeg")
        url = f"{self.base}/storage/v1/object/frames/{remote_path}"
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers=self._headers({"Content-Type": content_type}))
        try:
            with _opener.open(req, timeout=20) as r:
                r.read()
        except urllib.error.HTTPError as e:
            if e.code == 409:  # already uploaded on a previous attempt
                return
            raise

    def _post_row(self, row: dict):
        # ignore-duplicates (ON CONFLICT DO NOTHING) keeps retries idempotent
        # using only INSERT — no UPDATE — so the flags table can be locked
        # append-only (Phase 4): the agent can never alter or delete a flag.
        url = f"{self.base}/rest/v1/flags"
        req = urllib.request.Request(
            url, data=json.dumps(row).encode(), method="POST",
            headers=self._headers({
                "Content-Type": "application/json",
                "Prefer": "resolution=ignore-duplicates,return=minimal"}))
        with _opener.open(req, timeout=20) as r:
            r.read()
