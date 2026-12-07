# .review/

Rules and context for the EyeGuard review agent. See `rules.md` (what is checked and why),
`context.md` (system map), `ignore.txt` (never reviewed), `denylist.txt` (never READ: captured content and keys),
`feedback.jsonl` (verdicts). Run: `python3 tools/review_context.py origin/main`. Test: `python3 tests/test_review_agent.py`.
Phase 1 is advisory. It adds review; it removes no monitoring and changes no runtime code, CI check or SQL.

**Comment-only, permanently (Jonah, 2026-12-06).** The review agent posts findings for Dad to read; it never blocks a merge and is not wired into CI. Phase 4 (blocking) is closed. Dad remains the reviewer.

Phase 3 (2026-12-06): planted-violation and clean-diff tests cover every mechanical rule, including the new EG-OPS-07 pre-pass (tests/test_review_agent.py).
