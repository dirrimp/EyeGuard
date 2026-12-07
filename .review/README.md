# .review/

Rules and context for the EyeGuard review agent. See `rules.md` (what is checked and why),
`context.md` (system map), `ignore.txt` (never reviewed), `denylist.txt` (never READ: captured content and keys),
`feedback.jsonl` (verdicts). Run: `python3 tools/review_context.py origin/main`. Test: `python3 tests/test_review_agent.py`.
Phase 1 is advisory. It adds review; it removes no monitoring and changes no runtime code, CI check or SQL.

**Comment-only, permanently (Jonah, 2026-12-06).** The review agent posts findings for Dad to read; it never blocks a merge and is not wired into CI. Phase 4 (blocking) is closed. Dad remains the reviewer.

Phase 3 (2026-12-06): planted-violation and clean-diff tests cover every mechanical rule, including the new EG-OPS-07 pre-pass (tests/test_review_agent.py).

## Learning from bugs we catch (2026-12-06)
Every bug that reaches main teaches the reviewer something. When a PR fixes a bug (any PR whose purpose is a fix):
1. Run `python3 tools/review_learn.py trace <fix commit> --record`. It finds the commit that introduced the bug and replays today's checks on it, in its own tree, so later fixes don't give hindsight.
2. If it says NOT caught, the same PR (or the next one) adds either a pre-pass check in tools/review_context.py with a planted-violation test and a clean test in tests/test_review_agent.py, or a judgment rule in rules.md whose "Why" names the escape. Replay the new check on the 25 latest merges: it must add no false alarms.
3. Log every review verdict in feedback.jsonl (accepted / rejected / missed).
4. Monthly, or when tuning: `python3 tools/review_learn.py report` lists escapes still not caught, recent misses and noisy rules (rejected at least as often as accepted). Fix the noisiest rule first.
Learning only changes what the reviewer comments. It stays comment-only and never blocks a merge.
