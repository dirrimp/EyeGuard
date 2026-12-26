# v2 build ledger (branch sauron/v2, sandbox: nothing deploys until Dad merges)

Method: rewrite each file in place; v1's tests and a v1-vs-v2 parity test must pass.
Order (Jonah, 2026-12-25): build the whole thing, then tests and reviews, then push one major update.
No PR for this branch until then.

| Part | State | Proof |
|---|---|---|
| Router phone monitor | done, 2009 -> 1200 lines | v1 tests + tests/test_parity_router_phone.py |
| Router watcher | done, 560 -> 370 lines | v1 tests + tests/test_parity_router_watcher.py |
| Router network monitor | compacted (duplicate loops removed) | v1 tests + tests/test_parity_router_dnsnet.py |
| Database: state alerts | engine + 19 alerts, shadow only (draft PR #254) | v2/tests/test_engine.py (28/28, run by IT) |
| Database: event alerts (red flags, app events, boot) | written, shadow only, passed on 7be4f89 (22/22) | v2/tests/test_events.py (needs docker) |
| Database: ingestion, digests, app reminders, TV, G11 integrity | not started | reconcile with v2/db/live_dump.sql (Dad) |
| G11 reporter | done (three HTTP calls -> one) | v1 tests + tests/test_parity_g11_report.py |
| G11 hook, poke listener | reviewed, kept unchanged | no duplication worth removing |
| G11 poller (poll.py) | not started | PRs #252/#253 touch it: merge or rebase them first |
| Mac uploader | done, 828 -> 500 lines; Mac tests passed (b7c7d44) | tests/test_parity_uploader.py |
| Mac session watcher | done, 862 -> 500 lines; Mac tests passed (598c3a3); SQL parts skipped, unchanged SQL | tests/test_parity_session_watcher.py |
| Find My watcher (Mac and G11) | done, 1383 -> 961 lines; pyicloud tests passed on the Mac (09ffc4e) | v1 tests + tests/test_parity_findmy.py (one layout assertion changed) |
| Mac menubar app | done, 1124 -> 991 lines (comments commit AST-checked; loop split separate); full Mac run 87/91 on d36318e, the 4 need docker (same on main) | tests/test_parity_menubar.py |
| Dashboard (docs/dashboard.js) | done; same page and server calls as today over 1500 random worlds (index.html and CSS untouched; not viewed in a real browser) | tests/test_parity_dashboard.js |
| Mac: net, detector, integrity, risk, deploy_watcher | comments shortened, code identical (AST) | |
| Mac: viewer, logger, main, other small modules; deploy scripts | kept as they are: already lean | |
| Onn TV apps | kept as they are: cannot build or sign here | |
| Onn Android apps | not started | APK build and signing are not possible here |
| Dashboard | not started | |

Two assertions that searched for the old source layout were rewritten (test_phone_dark_transition, test_phone_reap).
The parity tests compare against origin/main: they are for this migration and become trivial after merge.

Deploy note: the router scripts change hash. Dad must publish a router manifest for the new version
(deploy/RELEASE_CHECKLIST.md) together with the install, or the watcher reports a mismatch.

## Open before cutover (event alerts)
- mdm_incidents rows: ported (written only by live rules); tests passed on 5c28ab5 (25/25).
- Email wording is shortened in places (e.g. the "reachable again" email). Compare each with the live functions.
- Deploy: findmy_watcher.py also runs on the G11; its hash change needs a new G11 manifest or the attest check reports drift.
- Review pre-pass on d36318e: mechanical none; EG-COV-07 lists 130 lines (read 2026-12-25: comments, moved code and equivalent rewrites, no threshold or recipient changed; contextlib.suppress lines checked as a class); 1 inherited Opengrep note (intentional string split). Judgment passes not run yet.
- Docker tests on d36318e (IT, G11): 29/30 pass; boot_reconcile needs macOS ctypes, same on main, passes with ctypes faked. tcpdump checks pass on the Mac.
- Judgment pass, v2/db only (2026-12-25): fixed double-send race in deliver(). Fixed after: one broken state query no longer stops the others, and it (or a failed event alert) sends engine.broken; forced-failure tests added. Rest of the diff not judgment-reviewed yet.
- a364c52: SQL tests all pass (57 checks, IT, G11). Pattern pass over eyeguard/router/g11/docs diff: no new mail path, secret, shell or permission call. Left: live SQL check, a live Mac run, phone poller after #252/#253.
- Line review done (comment-free diffs of all rewritten Python): fixed (1) dnsnet ignored every event when the router address list was empty (parity test now covers it); (2) idle flush rewrote the queue file. Accepted, minor: menubar reads the activity intervals each tick; g11 report would retry if reading a successful reply failed.
- Live-trial kit: v2/LIVE_TRIAL.md, v2/trial/ (fake local server, network blocked, no images). Dry check on the Mac passed (IT, 9b04300): sandbox blocks internet and the live folder, code loads. Full run by Jonah pending.
