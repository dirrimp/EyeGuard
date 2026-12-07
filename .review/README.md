# .review/

Rules and context for the EyeGuard review agent. See `rules.md` (what is checked and why),
`context.md` (system map), `ignore.txt` (never reviewed), `denylist.txt` (never READ: captured content and keys),
`feedback.jsonl` (verdicts), `PROTOCOL.md` (what every PR author does with the findings). Run: `python3 tools/review_context.py origin/main`. Test: `python3 tests/test_review_agent.py`.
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

## Inherited skills (2026-12-06)
What commercial reviewers (Greptile, CodeRabbit, Cursor Bugbot, PR-Agent) do, rebuilt locally from their public docs. Nothing leaves the machine:
- **Standard rules:** `tools/review_inherited.py` runs Opengrep's community Python and Bash rules (pinned in `inherited.txt`) and ShellCheck (POSIX sh for router scripts, which run on BusyBox ash) on the lines a PR adds. tests/ are skipped. Replay on the 25 newest merges: 126 raw hits, 125 in tests/ plus 1 style hit, so 4 style/audit rules are switched off in `inherited.txt`, each with its reason. Missing tools say "skipped"; a failed run says "FAILED".
- **Majority vote (Bugbot):** each judgment pass runs twice, on the diff in file order and in reverse; only findings both runs raise are kept (skill step 3).
- **Bug checklist:** `checklist.md` = the general categories these tools ask about, plus EyeGuard's own from the 18 logged misses. Pass (e) reads it.
- **Learning from what people do (Greptile/CodeRabbit), measured as resolution rate (Bugbot):** `tools/review_feedback.py record` saves a review's numbered findings; `harvest` (after merge or close) turns 👍/👎 on the PR, replies like "F2 wrong", and later commits that changed the flagged lines into feedback.jsonl verdicts; `rate` (also in `review_learn.py report`) shows how often each rule's comments were worth making.
Still comment-only: none of this can block a merge.

## Coverage, benchmark, test check, scanners, every PR (2026-12-07)
- **EG-COV-07 coverage check:** `tools/review_coverage.py` lists every added or removed line that changes what is caught or who is told; `review_context.py --pr N` checks the PR body for "REDUCES COVERAGE" or "Coverage untouched: why".
- **Benchmark:** `tools/review_bench.py` scores the reviewer on real past bugs (`benchmark.jsonl`): 9 automatic cases (today 9/9) plus 12 judgment cases from logged misses, and noise on the 10 newest merges (today 1). Run it before and after any reviewer change; the score must not drop. Add a case for every new escape.
- **Test check:** `tools/review_testcheck.py` re-runs the PR's Python tests with the code change undone (Python 3.12); a test that still passes does not test the change.
- **Secrets and packages:** the inherited layer also runs gitleaks on added lines (value never printed) and OSV-Scanner on changed dependency files. OSV sends package names and versions (not code) to osv.dev.
- **Every PR:** an hourly job on Jonah's Mac (outside this repo) runs the automatic layers on each open PR whose head changed and leaves a report for Sauron. Reviewer code comes from main; PR tests run only for collaborators; it never posts.
