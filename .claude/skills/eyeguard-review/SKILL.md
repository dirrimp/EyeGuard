---
name: eyeguard-review
description: Review an EyeGuard plan or diff against .review/rules.md before a PR opens. Use before opening any EyeGuard PR, or when asked to review a plan, diff or branch.
---
# EyeGuard review (comment-only, permanently)

Inputs are SOURCE, diffs, SQL and metadata only. Never read captured content, review frames, EyeGuard-data/,
flags, pending queues, decrypted data or keys (EG-PRIV-01, `.review/denylist.txt`). Nothing captured goes to any API.

## 1. Plan review (before code)
Load `.review/rules.md` and `.review/context.md`. List every rule whose scope the plan touches.
Return PASS or a list of `RULE-ID: concrete risk`. Revise the plan until no blockers remain.

## 2. Build the input
`python3 tools/review_context.py origin/main --pr N` -> changed files, coverage-sensitive lines and the PR's coverage label (EG-COV-07), mechanical pre-pass hits, inherited checks
(Opengrep community rules and ShellCheck, run locally; see `.review/inherited.txt`), callers of every changed symbol.
Withheld (denylisted) paths show by name only. A FAILED or skipped inherited tool is said in the output, never hidden.

Also `python3 tools/review_testcheck.py origin/main`: tests that still pass with the change undone are a finding.
An hourly report may already exist in ~/.claude/dashboard/reports/review-pr<N>-<sha>.md.

## 3. Five passes, each run TWICE (cheap model, in parallel)
(a) correctness, (b) security and secrets, (c) rules.md, (d) operations: deploy survival, TCC, rollback, alerting,
(e) `.review/checklist.md` (the general bug categories, then EyeGuard's own misses).
Each pass runs twice: once on the diff in file order, once in reverse file order. Keep a finding only if both runs
raise it (same file, same problem), or if one run ties it to a concrete failing input. This is Cursor Bugbot's
majority vote: it cuts one-off guesses. Each finding cites a rule ID, a checklist line, or a concrete input/state that fails.

## 4. Verify pass (main model)
Re-read the code for each blocker/major finding and each inherited hit. Drop any not tied to a real failing input
or state. An inherited hit that is noise on this repo is proposed for `off:` in `.review/inherited.txt` (in a PR).

## 5. Output
Add a `## Review agent` section to the PR body, findings numbered F1, F2, ... by severity with rule IDs, and one line
"Coverage untouched: yes/no + why". If coverage is reduced the body starts with "⚠️ REDUCES COVERAGE".
Ask the reader to react 👍/👎 to the PR or reply "F2 wrong" / "F2 good". Then save the findings:
`python3 tools/review_feedback.py record <PR> findings.json` (id, rule, path, line, severity, text).
After merge or close: `python3 tools/review_feedback.py harvest` turns reactions, replies and later commits that
changed the flagged lines into feedback.jsonl verdicts. The reviewer never blocks a merge (Jonah, 2026-12-06).

## 6. Act on it (every author)
Follow `.review/PROTOCOL.md`: every finding fixed or explained in the PR body's `## Review agent` section,
blockers fixed before Dad is asked, and the hand-off says "review agent: all findings fixed or explained".

## Changing the reviewer
Run `python3 tools/review_bench.py` before and after. The automatic score must not drop and noise must not rise without a reason in the PR.

## Rules for this skill
- Never edit `.review/rules.md` from a review run; propose changes in a PR.
- Record verdicts in `.review/feedback.jsonl`: {"rule","pr","verdict","reason"}.
- Never post to GitHub by yourself; never change required CI checks.
- Check `~/.claude/usage/check.sh` before fan-out; stop at 85%.
