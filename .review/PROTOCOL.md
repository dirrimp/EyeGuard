# Acting on the review agent (every author, every EyeGuard PR) — Jonah, 2026-12-07

The review agent never blocks a merge. The authors act as if it did. This applies to every agent and person who
opens an EyeGuard PR (Sauron, IT, Agent 01, anyone else), not only the one who usually runs the review.

1. **Get the review of the current head.** Run the eyeguard-review skill, or read the hourly report
   `~/.claude/dashboard/reports/review-pr<N>-<sha>.md` (automatic layers) and run the judgment passes. A new push
   means a new review: the hourly job re-reviews each new head within the hour.
2. **Answer every finding.** Each one is either
   - **fixed**: push the fix, then check the next review no longer raises it; or
   - **explained**: one line with the concrete reason it is wrong here ("F2: not a bug, the path only runs in tests").
   Nothing is left unanswered. An explanation is a "rejected" verdict that teaches the reviewer.
3. **Blockers stop the author.** A blocker (secret material, a mail path outside the senders, coverage removed
   unlabelled, ...) is fixed before Dad is asked to review. Never explained away unless Dad agrees in writing on the PR.
4. **Write it in the PR body**, section `## Review agent`:
   ```
   ## Review agent
   Reviewed head: <sha7> · findings: <n> (fixed <a>, explained <b>)
   - F1 major EG-OPS-06 g11/mdm/poll.py:88 state write without fsync. FIXED in <sha7>
   - F2 minor opengrep/... tools/x.py:12. EXPLAINED: list-form call, no shell
   Tests: tests/test_x.py fails without the change (review_testcheck)
   Coverage untouched: <why>        (or the body starts with "⚠️ REDUCES COVERAGE")
   ```
5. **Hand-off line to Dad.** The message that asks Dad to review says "review agent: all findings fixed or
   explained". If the head changes after that, redo steps 1-4 first.
6. **Record verdicts.** `python3 tools/review_feedback.py record <PR> findings.json` when the review is written;
   after merge, `harvest` adds the outcomes to feedback.jsonl. A miss found later goes through
   `tools/review_learn.py trace` (README, "Learning from bugs we catch").
