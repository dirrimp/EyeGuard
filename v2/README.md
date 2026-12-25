# EyeGuard v2: the rewrite

v1 is not scrapped until v2 has proven, on live data, that it catches everything v1 catches. Nothing in `v2/`
is deployed by the Mac, router or G11 installers.

## What is wrong with v1
- **The database is not in the repo.** 82 hand-run SQL files; `eg_check_gone_dark` is defined 16 times, and 11
  functions have also been edited in place by text replacement. What runs depends on what was pasted, and when.
- **One mechanism, written about 20 times.** Condition, `*_alerted` flag, re-arm branch, email. Sharing or
  forgetting a flag causes repeat or missing emails. Example: in the repo's `eg_check_phone`, "router watcher
  offline" shares `watcher_alerted` with the tamper alert, whose reset branch re-arms it, so it repeats about every
  2 minutes while the watcher is down.
- **Anyone holding the public anon key can post a heartbeat** for the Mac or router.

## Shape of v2
    devices report facts  ->  one server evaluates rules  ->  one incident per rule  ->  one outbox
- An alert is a row in `eg2.rule` and a SELECT in `eg2.state`. The engine (`db/engine.sql`) never changes.
- Three-valued conditions: bad, healthy, or cannot tell. "Cannot tell" (asleep, monitor stale) holds the incident.
- Shadow mode: v2 reads v1's tables and records what it would send. No device changes, no email.

## Capability ledger
| Capability | v2 |
|---|---|
| Mac dark / blind / detector broken / watcher dark / anomaly / fake sleep | ported (`db/alerts.sql`) |
| SSH and agent-build report silence | ported |
| Router monitor offline / watcher offline / tamper / Find My silent / phone dark (both phones) | ported |
| MDM monitor silent / no phone watched / stale app list, with all-clears | ported; all-clear text is shorter, incident log rows not yet |
| Red/explicit emails (Mac, both phones, network), app-install and unreachable events | not ported (event alerts: v1 triggers) |
| Onn TV checks, G11 integrity, boot/restart explanation, network-gap context | not ported |
| Find My session expired, deploy notice, digest, app-approval reminders, outage batching, source labels | not ported (batching and labels still apply: v2 sends through v1's senders) |
| Retention, RLS, storage, dashboard RPCs | unchanged |
| Mac agent, watchers, router monitors, G11 MDM, Onn apps | not started |

## Order of work
1. **This change:** engine + state alerts, shadow only.
2. **Live baseline:** Dad runs `db/live_dump.sql`; the masked function source is committed and v2 is reconciled with it.
3. Event and remaining alerts; then run shadow for a week and compare with the emails actually received.
   **Before any rule goes live:** one view and one cron job carry every alert, so one SQL error would silence all
   of them (v1's separate jobs do not share that fate). v2 needs a watchdog on `eg2.tick` outside `eg2`, and a
   failing rule must not stop the others.
4. Cut over one rule group at a time (Dad): `select eg2.go_live(rule)`, unschedule the matching v1 job. Rollback: reschedule the v1 job.
5. One authenticated heartbeat call per device (per-device token), replacing the anon heartbeat functions.
6. Devices: one shared reporter library (queue, retry, state files) used by Mac, router and G11, then rewrite each
   monitor on it behind its existing tests.

## Install (shadow) and rollback
Dad runs `db/engine.sql`, `db/alerts.sql`, `db/schedule.sql` in that order.
Rollback: `select cron.unschedule('eyeguard-v2-tick'); drop schema eg2 cascade;`

## Test
`python3 v2/tests/test_engine.py` (needs docker; skips without it).
