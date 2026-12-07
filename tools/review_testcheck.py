#!/usr/bin/env python3
"""Do the PR's tests actually test the change? (2026-12-06)

  python3 tools/review_testcheck.py [BASE]        (default origin/main; the PR is BASE...HEAD)

In a throwaway worktree at HEAD, run each Python test file the PR adds or changes (tests/*.py). Then put every
NON-test file the PR changed back to BASE and run the same tests again. A test that still passes with the change
undone does not exercise it: the review says so (checklist "Tests": the test fails without the change).

Only plain-script tests (`python3 tests/x.py`, exit 0 = pass) are run, each with a time limit. Tests that need
hardware, network or a database are skipped by their own guards. Read-only on the repo; advisory.
"""
import shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIMIT = 180
import re
SKIPPED = re.compile(r"\[skip\]|\bSKIP(PED)?\b|skipping", re.I)
# The app runs on Python 3.12 (PEP 604 types); an older default python3 fails at import, not at the test.
PY = next((p for p in (__import__("os").environ.get("EG_PYTHON"), shutil.which("python3.12"), shutil.which("python3.13"), "/opt/homebrew/bin/python3.12") if p and Path(p).exists()), sys.executable)


def git(*a, cwd=ROOT):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout


def run_test(wt, t):
    try:
        r = subprocess.run([PY, "-I", t], cwd=wt, capture_output=True, text=True, timeout=LIMIT)
        if r.returncode == 0 and SKIPPED.search(r.stdout + r.stderr):
            return "skipped"   # the test guarded itself out (no database, docker, device): it proved nothing
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return None


def check(base="origin/main", head="HEAD"):
    mb = git("merge-base", base, head).strip()
    changed = [l for l in git("diff", "--name-status", mb, head).splitlines() if l]
    tests, code = [], []
    for l in changed:
        st, p = l.split("\t")[0], l.split("\t")[-1]
        if p.startswith("tests/") and p.endswith(".py") and st != "D":
            tests.append(p)
        elif not p.startswith(("tests/", "docs/", ".review/", ".github/")) and not p.endswith(".md"):
            code.append((st, p))
    if not tests:
        return ["no Python tests added or changed" + (" (the PR changes code: checklist 'Tests')" if code else "")]
    if not code:
        return ["only tests changed; nothing to undo"]
    wt = Path(tempfile.mkdtemp(prefix="review-testcheck-"))
    out = []
    try:
        git("worktree", "add", "-q", "--detach", str(wt), head)
        before = {t: run_test(wt, t) for t in tests}
        for st, p in code:              # undo the change: restore base content, drop files the PR added
            if st.startswith("A"):
                (wt / p).unlink(missing_ok=True)
            else:
                git("checkout", mb, "--", p, cwd=wt)
        for t in tests:
            if before[t] == "skipped":
                out.append(f"{t}: skipped itself here (needs a database, docker or device), so it cannot be judged; run it where it can")
                continue
            if before[t] is not True:
                out.append(f"{t}: {'times out' if before[t] is None else 'FAILS'} on the PR itself, so it cannot be judged")
                continue
            after = run_test(wt, t)
            if after == "skipped":
                out.append(f"{t}: skipped itself with the change undone (inconclusive)")
            elif after is True:
                out.append(f"{t}: still PASSES with the code change undone, so it does not test the change")
            elif after is None:
                out.append(f"{t}: times out with the change undone (inconclusive)")
            else:
                out.append(f"{t}: fails without the change (good)")
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=ROOT, capture_output=True)
        shutil.rmtree(wt, ignore_errors=True)
    return out


if __name__ == "__main__":
    a = sys.argv[1:]
    for line in check(*(a[:2] or ["origin/main"])):
        print("-", line)
