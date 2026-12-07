# Bug checklist for the judgment passes (2026-12-06)

The categories commercial reviewers ask about on every PR (Greptile, CodeRabbit, Cursor Bugbot, PR-Agent: from
their public docs, not their prompts), followed by EyeGuard's own, built from the 18 "missed" entries in
feedback.jsonl. Each pass reads this list. A finding still needs a concrete failing input or state (skill step 4).
A new miss that fits no line here adds a line, naming the PR.

## General (every PR)
- **Logic and edge cases:** empty, zero, one, none/null, max size, duplicates, off-by-one at boundaries, first run with no state.
- **Error handling:** every failure path is logged with enough to diagnose it and leaves a known state; no silent fallback that hides a failure.
- **Concurrency and timing:** two copies running at once, a retry overlapping the original, cron overlap, a restart mid-write, clock or timezone change.
- **Resources:** files, sockets, child processes and locks released on every path, including SIGTERM and exceptions.
- **Input trust:** data from the network, a device or the database is validated before use; shell and SQL built from data are quoted or parameterised.
- **Security:** no secret in code, logs or errors; least privilege on new grants, files and services; new outbound hosts named and justified.
- **Contracts:** every caller of a changed function, schema, config key or message format still works (use the callers list); old and new versions side by side during a deploy.
- **Tests:** the test fails without the change; it uses real shapes of input, not only the happy path the code expects.
- **Operations:** rollback is possible; migrations and deploys are ordered; the change survives reboot, upgrade and full disk.

## EyeGuard (from our own misses)
- **Real device, not the model of it:** a value derived from Android or Apple events, accessibility lists or media sessions is checked against what the real box emits, read-only, before it is trusted (#181, #208, #209).
- **Sleep and DarkWake:** anything that restarts, polls or suppresses alerts on the Mac is safe during a lid-closed maintenance wake and after a restart in sleep (#203, Find My cross-check).
- **Same signal for both directions:** an alert and its "recovered" pair test the same signal, so a phone that is fine cannot flap between them (#197, #198).
- **Every client of a covered service:** a low-risk or exemption list names every app that delivers the service (FreeTube for YouTube: #196).
- **Human-readable alerts:** no raw intervals, timestamps or enum values in an email; every alert says what happened, for how long, and from which device (Find My stale email).
- **Evidence in timing alerts:** an alert that can be a timing artifact carries the numbers needed to tell it from a real stop (#195).
- **Credential lifetime:** anything that can silently lose a login logs its last good cycle and credential age; removing a refresh path needs a stated replacement (#194, the 10-18 token change).
- **Schema with the code:** a new incident kind, status or enum value ships with the constraint change and a test that uses it (#199).
- **Build environment:** tests run in the real build container (ASCII sources under LC_ALL=C, no node on the Mac, BusyBox on the router) (#200, #201).
- **Wording hooks:** a wording or inference change is checked against every email that uses it, including the slow ones (#202).
- **Operator steps:** any command given to a person names the exact tree, user and machine it runs on (#190).
