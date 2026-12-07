#!/usr/bin/env python3
"""Automatic feedback for the review agent (2026-12-06), the way Greptile, CodeRabbit and Bugbot learn:
from what people DO with a finding, not only from hand-written verdicts.

  python3 tools/review_feedback.py record PR FINDINGS.json
      Save the findings a review posted on PR (list of {"id","rule","path","line","severity","text"}) with the
      head commit they were made against, in .review/findings/PR.json. The review skill calls this.

  python3 tools/review_feedback.py harvest
      For every recorded PR that is now merged or closed, and not yet harvested, append one line per finding to
      .review/feedback.jsonl (source "auto"):
        - "resolved" when a later commit in the PR changed the flagged lines (within 3 lines), else "unresolved"
          (Bugbot's resolution-rate signal);
        - "accepted" / "rejected" when a human replied on the PR naming the finding id ("F2 good", "F3 wrong",
          or a reply quoting it) or reacted +1 / -1 to the PR that carries the review. Human words win over the git signal.
      Needs `gh` logged in. Reads GitHub; writes only .review/.

  python3 tools/review_feedback.py rate
      Resolution and acceptance rate per rule, from all of feedback.jsonl. Used by review_learn.py report.

The review stays comment-only. This only measures which comments were worth making.
"""
import collections, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REV = ROOT / ".review"
FIND = REV / "findings"
FB = REV / "feedback.jsonl"
GOOD = re.compile(r"\b(good|right|agree|fixed|valid|true|thanks|yes|accept(ed)?)\b|👍|✅", re.I)
BAD = re.compile(r"\b(wrong|false|no|nope|not a bug|noise|disagree|reject(ed)?|invalid|ignore)\b|👎|❌", re.I)


def sh(*a, cwd=ROOT):
    return subprocess.run(a, cwd=cwd, capture_output=True, text=True, check=True).stdout


def gh(*a):
    return json.loads(sh("gh", *a) or "null")


def record(pr, path):
    findings = json.loads(Path(path).read_text())
    head = gh("pr", "view", str(pr), "--json", "headRefOid")["headRefOid"]
    FIND.mkdir(exist_ok=True)
    (FIND / f"{pr}.json").write_text(json.dumps({"pr": int(pr), "head": head, "harvested": False, "findings": findings}, indent=1) + "\n")
    print(f"recorded {len(findings)} findings for PR #{pr} at {head[:7]}")


def touched(head, end, path, line):
    """Did commits after `head` up to `end` change lines near `line` of `path`?"""
    try:
        d = sh("git", "diff", "-U0", head, end, "--", path)
    except subprocess.CalledProcessError:
        return False
    for m in re.finditer(r"^@@ -(\d+)(?:,(\d+))? ", d, re.M):
        a, n = int(m.group(1)), int(m.group(2) or 1)
        if a - 3 <= line <= a + max(n, 1) + 3:
            return True
    return False


def human_verdicts(pr, ids):
    """{finding id: 'accepted'|'rejected'} from PR comments and reactions by people (bots ignored)."""
    out = {}
    data = gh("pr", "view", str(pr), "--json", "body,reactionGroups,comments,reviews")
    pr_itself = {"body": data.get("body") or "", "reactionGroups": data.get("reactionGroups") or []}   # the review lives in the PR body
    texts = [pr_itself] + [c for c in data.get("comments", []) + data.get("reviews", []) if not (c.get("author") or {}).get("login", "").endswith("[bot]")]
    for c in texts:
        body = c.get("body") or ""
        if "## Review agent" in body:
            ups = sum(r.get("users", {}).get("totalCount", 0) for r in c.get("reactionGroups", []) if r.get("content") == "THUMBS_UP")
            downs = sum(r.get("users", {}).get("totalCount", 0) for r in c.get("reactionGroups", []) if r.get("content") == "THUMBS_DOWN")
            if ups or downs:
                for i in ids:
                    out.setdefault(i, "accepted" if ups > downs else "rejected")
            continue
        for i in ids:
            for m in re.finditer(rf"\b{re.escape(i)}\b[^\n]*", body):
                seg = m.group(0)
                if BAD.search(seg):
                    out[i] = "rejected"
                elif GOOD.search(seg):
                    out[i] = "accepted"
    return out


def harvest():
    if not FIND.is_dir():
        print("nothing recorded yet"); return
    n = 0
    for f in sorted(FIND.glob("*.json")):
        rec = json.loads(f.read_text())
        if rec.get("harvested"):
            continue
        st = gh("pr", "view", str(rec["pr"]), "--json", "state,headRefOid,mergeCommit")
        if st["state"] == "OPEN":
            continue
        end = st["headRefOid"]
        sh("git", "fetch", "-q", "origin", f"pull/{rec['pr']}/head")
        hv = human_verdicts(rec["pr"], [x["id"] for x in rec["findings"]])
        with open(FB, "a") as out:
            for x in rec["findings"]:
                v = hv.get(x["id"]) or ("resolved" if touched(rec["head"], end, x["path"], int(x.get("line") or 0)) else "unresolved")
                out.write(json.dumps({"rule": x.get("rule", "none"), "pr": rec["pr"], "verdict": v, "source": "auto",
                                      "reason": f"{x['id']} {x.get('path')}:{x.get('line')} {str(x.get('text', ''))[:120]}"}) + "\n")
                n += 1
        rec["harvested"] = True
        f.write_text(json.dumps(rec, indent=1) + "\n")
    print(f"harvested {n} findings")


def rate():
    rows = [json.loads(l) for l in FB.read_text().splitlines() if l.strip()] if FB.exists() else []
    by = collections.defaultdict(collections.Counter)
    for r in rows:
        by[r.get("rule", "none")][r.get("verdict")] += 1
    useful, total = 0, 0
    print("rule\tuseful\tnot\trate")
    for rule, c in sorted(by.items()):
        u = c["accepted"] + c["resolved"] + c["fixed"]
        x = c["rejected"] + c["unresolved"]
        if u + x:
            print(f"{rule}\t{u}\t{x}\t{u / (u + x):.0%}")
        useful, total = useful + u, total + u + x
    print(f"overall resolution rate: {useful}/{total}" + (f" = {useful / total:.0%}" if total else ""))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["record"] and len(a) == 3:
        record(a[1], a[2])
    elif a[:1] == ["harvest"]:
        harvest()
    elif a[:1] == ["rate"]:
        rate()
    else:
        print(__doc__); sys.exit(2)
