# Onn Phase C: reporting the root-only facts (design, docs only, nothing built)

Follows `docs/ONN-ROOTED-TAMPER-EVIDENCE.md` Phase C. **EyeGuard itself never gets `su`.** This is the "small Magisk module" option,
written down so Jonah and Dad can decide. Nothing here is built or tested on the box.

## Why it is needed (a gap in what is recorded today)
App 0.4.0 can report `sf_offset` but **cannot read** `vendor.media.c2.vdec.margin` (SELinux blocks the app, as it blocks Shell) and
cannot list Magisk modules or superuser grants (root-only paths). So the baseline Dad records will hold `sf_offset` and the package
list, and **a changed decoder property, a new or removed module (`onn_sf_offset`, `onn_usb_host`, anything added later) or a new root
grant raises no alert.** Reported by the 12-06 corrections from Agent 01; the module names are theirs, not read by the author.

## Design
**1. A third Magisk module, `onn_report` (the only new root code).** `service.sh` runs as root at boot and every 5 min and writes ONE
small file, `facts.json`, into the app's own external directory (`/sdcard/Android/data/<EyeGuard Onn package>/files/`). No network
code in the module, no token, no secrets. It writes counts and hashes, never file contents:

| Field | Source (to be confirmed on the box, see Spike) | Server rule |
|---|---|---|
| `modules` | sorted list of module ids under `/data/adb/modules` with `disable`/`remove` flags | differs from baseline; list in the email |
| `modules_sha256` | hash over each module's files (`module.prop`, scripts, `system/` tree), per module | differs (catches an edited module that keeps its name) |
| `su_grants` | uids and policy (allow/deny) from Magisk's database via `magisk --sqlite`, no log text | differs from baseline |
| `vdec_margin`, `early_gl_offset` | `getprop` as root | differs |
| `generated_at`, `module_ver` | module's own clock and version | report older than 15 min counts as missing |

**2. App 0.5.0 reads that file and forwards it** inside the existing `eg_onn_state` report as a nested `root_facts` object (no new
permission: it is the app's own directory). No file, or a malformed one, is sent as `"unreadable"`, never left out.

**3. Server (SQL, adds only, same pattern as Phase A).** New baseline keys written by Dad with `eg_onn_set_baseline()`; same rule as
Phase A: a change emails once, stays open until Dad updates the baseline, all-clear only on return to it. A missing or stale
`root_facts` from 0.5.0 on is itself an alert (so removing or disabling `onn_report` is not silent). Existing alerts untouched.

## What this catches, and what it does not
Catches: a module added, removed, disabled or edited; a new superuser grant; the decoder or SurfaceFlinger property changed; the
reporter module removed (report goes stale).
**Does not stop a careful attacker.** Root can edit `facts.json`, replace the module, or feed the app a forged file, exactly as it can
forge beats today. It raises the cost from "change one thing" to "change it and also fake the report", and it catches forgetting.
The router's name-level cross-check (Phase B) remains the one record the box cannot edit.

## Cost and risk (for the decision)
- New root code: about 40 lines of shell, reviewed in the PR; the module never talks to the network.
- A new module means a new item on the Magisk module list: Dad's baseline lists `onn_report` as expected.
- A bad module can bootloop. Mitigation: install with Jonah at the TV, ADB on; the spike must first find and write down how to remove a module if the box
  will not boot (not documented in `docs/ONN-ROOT-REDEPLOY.md` today).
- Rejected: giving EyeGuard `su` (the monitor itself would be a root process).

## Spike before any build (Agent IT or Jonah at the TV, ADB, no app changes)
1. As root, confirm each command in the table returns what is expected and what a non-root app cannot read.
2. Confirm the app can read a root-written file in its own external dir (SELinux label after `restorecon`).
3. Confirm output stays free of content: module ids, hashes, uids, property values only.

## Needs a decision
Jonah **and** Dad: build Phase C (recommended: yes, after the baseline is recorded) or accept the two modules and the decoder property
as unmonitored. This PR changes nothing; it only records the choice.

Coverage impact: none (design only). If built later, it adds alerts and removes none.
