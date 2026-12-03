# Find My cross-check on the G11

## Why
The cross-check runs on Jonah's Mac. While the Mac sleeps there is none, so any quiet spell on either phone emails
"unconfirmed" (example: 2026-11-28 16:24, lid closed 16:07-16:49). The G11 is always on. Asked for by Jonah 2026-11-28.

## What moves
Jonah's Apple ID password, trust token and Find My session will also be stored on the G11 (`/opt/kev/findmy-data`, mode 700).
Anyone with root or Jonah's account there can read them (same standing as the Mac data directory today). The directory
must be left out of the G11 backups.

## Phases
1. **Install in shadow mode** (this PR). The G11 reads Find My and logs; it sends nothing to the server. The Mac stays as it is.
   Pass: at least 48 h of good cycles, renewals included, with the Mac session not disturbed by the second login.
2. **Cut over**, in three merges so a normal deploy never reads as drift. Each one is installed on the G11 before the next merges.
   - 2a. The poller also reports the Find My files and cron line (the server ignores them until a manifest lists them), and the
     library pins are updated. Install: `deploy/g11_findmy_install.sh` and `deploy/g11_install.sh`.
   - 2b. The G11 manifest lists those items (five files + `cron:findmy`). Nothing to install: the G11 already reports matching hashes.
     Note: `eyeguard/net.py` and `eyeguard/__init__.py` are shared with the Mac, so a PR that changes either publishes a new manifest
     and the G11 copy reads "older approved code" (email only after 24 h) until `deploy/g11_findmy_install.sh` is re-run there.
   - 2c. G11 `shadow: false` and Mac `findmy.enabled: false` in one merge. The Mac stops by itself; then run
     `deploy/g11_findmy_install.sh` on the G11 (reads as "older approved code" until then, emailed only after 24 h).
     Merge, then install on the G11 at once (the Mac stops within minutes of its deploy; until the G11 install the cross-check
     is down, so phone-dark emails read "unconfirmed"). Two live copies must never both report: they share one "session expired" flag, which one would set and the other clear,
     repeating the email.
   - Not attested: the installed Python packages in the venv (only the pinned list is).
3. **Server** (SQL, Dad runs it). The "cross-check went silent" email is gated on the Mac being awake; remove that gate so a
   dead G11 copy is reported at any hour. Done by `supabase/findmy_silent_email_any_hour.sql` (Dad runs it).

## Honest limits
- Until phase 2 the G11 files are not attested. They report nothing in that phase.
- The report is self-made on the G11, where Jonah has root: tamper-evident at best, as on the Mac, where the report is also
  accepted from anyone holding the public key. This does not change that.
- If the G11 is off, phone-dark emails fall back to "unconfirmed", as today with the Mac asleep.

## Rollback of 2c
Set the Mac `findmy.enabled: true` and the G11 `shadow: true` in one PR (or on the G11, edit `/opt/kev/findmy/config.yaml`, which reads as drift until merged).

## Install (after merge)
On the G11, in an up-to-date checkout: `deploy/g11_findmy_install.sh --dry-run`, then without the flag. Then once, in a real
terminal: `cd /opt/kev/findmy && venv/bin/python -m eyeguard.findmy_watcher --setup --config /opt/kev/findmy/config.yaml`.
Rollback: remove the one cron line, delete `/opt/kev/findmy` and `/opt/kev/findmy-data`.
