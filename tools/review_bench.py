#!/usr/bin/env python3
"""Benchmark the review agent against real EyeGuard bugs (2026-12-06), so every change to it is measured.

  python3 tools/review_bench.py           run the automatic cases and the noise check; print the score
  python3 tools/review_bench.py --list    also list the judgment cases (scored by hand or by a model run)

.review/benchmark.jsonl holds the cases:
  - "auto": a commit that introduced a real bug, and the rule that must fire on it. Today's mechanical pre-pass,
    coverage check (EG-COV-07 = any coverage-sensitive line) and inherited checks run on that commit's own diff, in
    its own tree (no hindsight from later fixes).
  - "judgment": a logged miss and the checklist line a judgment pass should raise. A change to the passes or the
    checklist is evaluated on these by running the review skill on each PR.
Noise: findings on the 10 newest merged PRs (lower is better; each one is a comment Dad must read).
Add a case for every new escape (review_learn.py trace says which commit). The score must never go down.
"""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ["review_context.py", "review_coverage.py", "review_inherited.py"]


def git(*a, cwd=ROOT):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout


def findings(commit):
    wt = Path(tempfile.mkdtemp(prefix="review-bench-"))
    try:
        git("worktree", "add", "-q", "--detach", str(wt), commit)
        for t in TOOLS:
            shutil.copy(ROOT / "tools" / t, wt / "tools" / t)
        (wt / ".review").mkdir(exist_ok=True)
        for f in ("denylist.txt", "ignore.txt", "inherited.txt"):
            if (ROOT / ".review" / f).exists():
                shutil.copy(ROOT / ".review" / f, wt / ".review" / f)
        parents = git("rev-list", "--parents", "-n", "1", commit).split()[1:]
        diff = git("diff", parents[0], commit, cwd=wt)
        code = ("import sys,json; sys.path.insert(0,'tools'); import review_context as rc, review_coverage as cv, review_inherited as ri\n"
                "d=sys.stdin.read(); f,_=rc.split_diff(d)\n"
                "ids=[h[0] for h in rc.mechanical(f)] + (['EG-COV-07'] if cv.sensitive(d,set(f)) else [])\n"
                "ids+= [h[0] for h in ri.run(d, rc.ROOT, set(f))[0]]\nprint(json.dumps(ids))")
        r = subprocess.run([sys.executable, "-I", "-c", code], cwd=wt, input=diff, capture_output=True, text=True, timeout=900)
        return json.loads(r.stdout.strip().splitlines()[-1]) if r.returncode == 0 else ["ERROR: " + r.stderr[-200:]]
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=ROOT, capture_output=True)
        shutil.rmtree(wt, ignore_errors=True)


def main(show_list):
    cases = [json.loads(l) for l in (ROOT / ".review" / "benchmark.jsonl").read_text().splitlines() if l.strip()]
    auto = [c for c in cases if c["kind"] == "auto"]
    caught = 0
    for c in auto:
        ids = findings(c["commit"])
        ok = c["expect"] in ids
        caught += ok
        print(f"{'CAUGHT' if ok else 'MISSED'}  {c['id']} {c['commit']} expect {c['expect']}: {c['why']}")
    print(f"\nAutomatic score: {caught}/{len(auto)}")
    noise = 0
    for m in git("log", "--merges", "--format=%h", "-10", "origin/main").split():
        noise += len([i for i in findings(m) if not i.startswith("ERROR")])
    print(f"Noise on the 10 newest merged PRs: {noise} findings")
    judg = [c for c in cases if c["kind"] == "judgment"]
    print(f"Judgment cases: {len(judg)} (run the review skill on each PR to score)")
    if show_list:
        for c in judg:
            print(f"  {c['id']} PR #{c['pr']}: {c['expect']} ({c['why']})")


if __name__ == "__main__":
    main("--list" in sys.argv)
