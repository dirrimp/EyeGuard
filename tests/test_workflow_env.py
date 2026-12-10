"""Every workflow job that reads the service_role key must run in the `publish` environment
(Dad limits it to main; see docs/SERVICE-KEY-ENVIRONMENT.md). Offline, stdlib only."""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
fails = []


def check(label, ok, detail=""):
    print(("  ok  " if ok else "  FAIL ") + label + ("" if ok else f"  [{detail}]"))
    if not ok:
        fails.append(label)


users = []
for wf in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
    text = "\n".join(l for l in wf.read_text().splitlines() if not l.lstrip().startswith("#"))
    if "jobs:" not in text:
        continue
    # one block per job: a line indented exactly two spaces starts a job
    for block in re.split(r"(?m)^(?=  [A-Za-z0-9_-]+:\s*$)", text.split("jobs:", 1)[1]):
        if re.search(r"secrets\s*(\.|\[)|secrets:\s*inherit", block):
            users.append(wf.name)
            check(f"{wf.name}: the job that reads a secret runs in the publish environment",
                  re.search(r"(?m)^    environment: publish\b", block) is not None, block[:80])
    check(f"{wf.name}: no pull_request_target trigger", "pull_request_target" not in text)

check("the three known secret users were all examined",
      {"publish-manifest.yml", "publish-g11-manifest.yml", "purge-frames.yml"} <= set(users), users)
print("ALL OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
