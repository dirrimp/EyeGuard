#!/usr/bin/env python3
"""The review agent's learning loop (2026-12-06). Stdlib only, offline, read-only on the repo.

  python3 tools/review_learn.py trace FIX_COMMIT [--record]
      A bug was fixed in FIX_COMMIT. Find the commit(s) that introduced the lines the fix removed or changed
      (git blame at the fix's parent), replay TODAY's mechanical pre-pass on each original diff in a throwaway
      worktree (no hindsight from later fixes), and say whether the review agent would now catch it.
      --record appends one line to .review/escapes.jsonl.

  python3 tools/review_learn.py report
      What to improve next: escapes still not caught, and rules whose findings Dad keeps rejecting
      (from .review/feedback.jsonl). Use it when tuning rules.

Every escape that is still not caught gets either a new pre-pass check plus a planted-violation test in
tests/test_review_agent.py, or a judgment rule in .review/rules.md with the escape as its "Why". The agent
stays comment-only: learning changes what it says, never whether a merge can happen.
"""
import collections, json, re, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
REV = ROOT / ".review"


def git(*a, cwd=ROOT):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout


def introducing_commits(fix):
    """Commits that last touched the old-side lines of each hunk the fix changed."""
    out = collections.OrderedDict()
    diff = git("diff", "-U0", f"{fix}^", fix)
    path = None
    for line in diff.splitlines():
        m = re.match(r"^--- a/(.+)$", line)
        if m:
            path = m.group(1); continue
        if line.startswith("--- /dev/null"):
            path = None; continue
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? ", line)
        if m and path:
            start, n = int(m.group(1)), int(m.group(2) or 1)
            if n == 0:          # pure addition: blame the line above (the code the fix had to extend)
                if start == 0: continue
                n = 1
            try:
                blame = git("blame", "-l", "-s", "-L", f"{start},{start + n - 1}", f"{fix}^", "--", path)
            except subprocess.CalledProcessError:
                continue
            for b in blame.splitlines():
                c = b.split()[0].lstrip("^")
                out.setdefault(c, set()).add(path)
    return out


def replay(commit, paths):
    """Today's pre-pass on the original commit's diff, run inside that commit's own tree."""
    wt = Path(tempfile.mkdtemp(prefix="review-replay-"))
    try:
        git("worktree", "add", "-q", "--detach", str(wt), commit)
        (wt / "tools").mkdir(exist_ok=True)
        shutil.copy(ROOT / "tools" / "review_context.py", wt / "tools" / "review_context.py")
        for f in REV.glob("*.txt"):
            (wt / ".review").mkdir(exist_ok=True); shutil.copy(f, wt / ".review" / f.name)
        parent = git("rev-list", "--parents", "-n", "1", commit).split()[1:2]
        base = parent[0] if parent else "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # empty tree
        diff = git("diff", base, commit, "--", *sorted(paths), cwd=wt)
        sys.path.insert(0, str(wt / "tools"))
        import importlib, review_context as rc
        importlib.reload(rc)
        files, _ = rc.split_diff(diff)
        return [(h[0], h[2], h[3]) for h in rc.mechanical(files)]
    finally:
        sys.path[:] = [p for p in sys.path if not p.startswith(str(wt))]
        subprocess.run(["git", "worktree", "remove", "--force", str(wt)], cwd=ROOT, capture_output=True)
        shutil.rmtree(wt, ignore_errors=True)


def trace(fix, record):
    fix = git("rev-parse", "--short", fix).strip()
    subj = git("log", "-1", "--format=%s", fix).strip()
    intro = introducing_commits(fix)
    print(f"Fix {fix}: {subj}")
    if not intro:
        print("  no introducing commit found (the fix only added new files); trace by hand"); return
    caught_any = False
    for c, paths in intro.items():
        hits = replay(c, paths)
        caught_any |= bool(hits)
        s = git("log", "-1", "--format=%h %s", c).strip()
        print(f"  introduced by {s}")
        print("    " + ("CAUGHT now: " + "; ".join(f"{r} {p}" for r, p, _ in hits) if hits else "NOT caught: add a pre-pass check + planted test, or a judgment rule"))
    if record:
        with open(REV / "escapes.jsonl", "a") as f:
            f.write(json.dumps({"fix": fix, "subject": subj, "introduced_by": list(intro),
                                "caught_now": caught_any}) + "\n")
        print("  recorded in .review/escapes.jsonl")


def report():
    fb = [json.loads(l) for l in (REV / "feedback.jsonl").read_text().splitlines() if l.strip()] if (REV / "feedback.jsonl").exists() else []
    es = [json.loads(l) for l in (REV / "escapes.jsonl").read_text().splitlines() if l.strip()] if (REV / "escapes.jsonl").exists() else []
    open_es = [e for e in es if not e.get("caught_now")]
    print(f"Escapes recorded: {len(es)}, still not caught: {len(open_es)}")
    for e in open_es:
        print(f"  - {e['fix']} {e['subject'][:90]}")
    missed = [f for f in fb if f.get("verdict") == "missed"]
    print(f"Missed by the reviewer (feedback.jsonl): {len(missed)}")
    for f in missed[-10:]:
        print(f"  - PR #{f.get('pr')}: {str(f.get('reason', ''))[:100]}")
    by = collections.defaultdict(collections.Counter)
    for f in fb:
        by[f.get("rule")][f.get("verdict")] += 1
    noisy = [(r, c) for r, c in by.items() if r != "none" and c["rejected"] >= 2 and c["rejected"] >= c["accepted"]]
    try:
        import review_feedback
        print("Resolution rate per rule (useful = accepted, resolved or fixed):")
        review_feedback.rate()
    except Exception as e:
        print("rate unavailable:", e)
    print("Noisy rules (rejected >= accepted, at least 2 rejections):", ", ".join(f"{r} ({c['rejected']}/{sum(c.values())})" for r, c in noisy) or "none")


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["trace"] and len(a) >= 2:
        trace(a[1], "--record" in a)
    elif a[:1] == ["report"]:
        report()
    else:
        print(__doc__); sys.exit(2)
