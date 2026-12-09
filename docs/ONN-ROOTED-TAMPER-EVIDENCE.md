# Onn, now rooted: making tampering leave a trail (design, docs only, nothing built)

## Read first
- **The box is rooted** (2026-12-05: bootloader unlocked, verified boot `orange`, Magisk 30.7, one module, Shell granted root; as
  reported by Agent 01, not read by the author). It cannot be assumed to be reversible.
- **No approval from Dad is recorded on GitHub.** #221 was merged without a review or comment, and it said merging was not approval.
  Rooting reduces coverage. **Dad: please state your approval (or not) in a review or comment on this PR.**
- **Today the server cannot tell this box from an unrooted one.** It runs the same signed 0.3.2 with the same token.
- Checked from the router only (2026-12-05 10:29-10:55): a new TCP 443 connection to the database from the box's built-in MAC every
  5 min. Whether beats are accepted is **not** verified: Dad, check `onn_status` and `onn_beats`.
- The reset left known gaps (about 13:21-14:10Z and 15:10-15:40Z). Dad should confirm he got "stopped reporting" and the all-clears.

## What can and cannot be promised
Root can stop the app and send **forged beats from the box itself**, with the real token, over the same network path. Silence alerts and
the router cross-check would both stay quiet. It can also feed the real app a blank picture. **No control here proves the TV is being
watched.** (An earlier draft of the request called silence and the router check undefeatable from the box. They are not.)

What this design does catch: careless or partial tampering, changes someone forgets to hide, beats sent from somewhere else, replays,
and a box that goes dark. The router's network monitor stays the only evidence the box cannot edit, and it sees names, not pixels.

## Phase A: facts the app reports (new build 0.4.0 + SQL)
Whether an ordinary app can read each item on this box is **untested**; test before writing the SQL. A value it cannot read is sent as
`"unreadable"`, never left out.

| Field | How | Server rule |
|---|---|---|
| `vbstate`, `flash_locked` | system properties | differs from baseline |
| `magisk_pkg_version` | package manager, one `<queries>` entry | differs, including disappearing. Magisk can rename itself |
| `su_present` | look for `su` on PATH | differs, including disappearing |
| `sf_offset` | `debug.sf.early_gl_phase_offset_ns` | differs |
| `apk_sha256` | hash of own installed APK | differs from baseline; and, when the approved `onn_approved` row for the reported version carries an `apk_sha256`, not equal to it (checked by the server even before a baseline exists) |
| `config_sha256` | hash of the config file (never its contents) | differs |
| `usage_ok` | appops check (a11y and listener are already sent) | false for 3 min |
| `adb_enabled`, `dev_options` | global settings | on for more than 60 min |
| `vpn_active`, `private_dns` | connectivity APIs | differs (either can hide names from the router) |
| `a11y_services`, `users` | enabled services, user count | differs |
| `packages_sha256`, list on change | needs `QUERY_ALL_PACKAGES` (**new permission**) | any add, remove, enable or disable; email lists the difference |

**Baseline:** a table Dad writes by hand (no trust-on-first-use). A change emails once, stays an open incident until Dad updates the
baseline, and an all-clear only follows a return to it. For builds from 0.4.0, a missing field is itself an alert.
Package names are metadata, not screen content. Finish adding apps (Aerial Views) before Dad records the baseline.

**Replay and second senders:** each beat carries `boot_count`, `boot_id` if readable, elapsed uptime, a sequence number and the nonce
the server returned last time (the app starts reading the response body). Accept the last two nonces so one lost reply is harmless.
Alert on a wrong or reused nonce, sequence going backwards, or uptime moving differently from the server clock. Reboots are logged,
not emailed. Root can read all of these, so this catches replays and two senders, not a careful forger.

**Unchanged:** silence after 15 min and service-off after 3 min.

## Phase B: router cross-check (router PR + SQL; any firewall edit is Agent IT's)
- The router watcher reads the existing `onn-supa` accept counters (read-only, both MACs) and reports "new connections since last
  report" each 5 min. Counter resets after a firewall reload are reported as resets, not zero.
- **The report needs its own router-only token** (hash in a table, like `onn_auth`). With only the public key, the box could forge it.
- Over 30 min: beats accepted but no router connections from the TV = beats are coming from elsewhere. Alert. Connections but no beats
  is already covered by silence. No router reports for 15 min is its own alert.
- Limits: the router cannot see inside TLS, and the accept rule is rate-limited, so compare presence, not exact counts.

## Phase C (optional): root-only facts
Detailed design and build: `docs/ONN-PHASE-C-ROOT-FACTS.md` (built, not installed).
The module list hash and Magisk's superuser grants (`/data/adb/magisk.db`) cannot be read by the app.
| Option | For | Against |
|---|---|---|
| Nothing (**recommended first**) | no new root code | a new module goes unreported |
| Small Magisk module writing counts and hashes for the app | sees modules and grants | more root code to review and keep; root can edit its output |
| Give EyeGuard `su` | simplest | the monitor itself becomes a root process. Not recommended |

## Proposals needing Jonah's and Dad's answer
1. **Revoke Shell's root grant after setup, and turn ADB off.** Recommended: yes. Today any computer the box trusts for ADB gets root.
   It does not stop someone at the TV from granting it again.
2. Phase C module: recommended to decide after A and B are running.
3. Close the temporary rule `claude-adb-temp-g11` when the work ends (still present 2026-12-05 10:59).

## Rollout
A first: spike what the app can read, then PR (app + SQL + tests), Dad approves, build, Jonah signs, Dad adds the `onn_approved` row,
install with Jonah at the TV, Dad records the baseline. Then B. Each alert needs a test showing it fires (change one value) and that a
normal day stays silent. Nothing here removes or loosens an existing alert, except the tuning window below, which is a reviewed, narrow exception.

## Tuning window (2026-12-09; REDUCES COVERAGE, narrowly; needs Jonah's and Dad's written approval)
Why: Jonah tunes the box often and has to leave developer options (and sometimes USB debugging) on for more than an hour. The "on for over
60 minutes" alerts then mail Dad and Jada for a planned session. Raising the 60 minutes, or dropping the alerts, would also hide a real one, so
neither is done. Instead the SERVER holds the alerts back only while Dad has an open, time-limited window.
- **Who opens it:** Dad, in the Supabase SQL editor: `select * from public.eg_onn_open_tuning_window(240, 'tuning the decoder');` (15 to 480 minutes, one open
  window at a time; opening another replaces it). Close early: `select public.eg_onn_close_tuning_window();`. The box, the anon key, signed-in users
  and the service role cannot call either (execute revoked; the table is not readable by them). The box cannot extend or detect a window.
- **What is held back:** only "USB/network debugging has been on for over 60 minutes" and "developer options have been on for over 60 minutes".
- **What still alerts during a window:** every other difference: apps, Magisk modules, root grants, SELinux/boot facts, APK hash, the config file hash,
  a missing or stale root report, usage access lost, replays, a second sender. A tuning session that changes the box therefore still emails.
- **Visible:** opening and closing each mail Dad and Jada. `onn_tuning_windows` keeps every window (opened, until, note, closed, first time it held
  something back). Dad's SQL history is the audit trail.
- **Ends by itself:** after `until_at` the alerts apply again at the next report; if the setting is still on, the normal alert fires then.
- **Honest limit:** inside a window, someone who turned developer options on for a bad reason is not told about THAT alone. Their next move (a new app,
  module or grant, a different APK) still is. The cap is 8 hours per window and Dad decides each time.
