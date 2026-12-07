#!/usr/bin/env python3
"""EG-COV-07: find coverage-sensitive changes so a quiet coverage cut cannot pass unlabelled (2026-12-06).

EyeGuard's first rule: nothing reduces monitoring without Jonah's and Dad's approval, and such a PR says
"⚠️ REDUCES COVERAGE". Today that label depends on the author. This module flags every added OR removed line that
changes what gets caught or who hears about it, so the review can insist the PR body says either
"REDUCES COVERAGE" or "Coverage untouched: <why>".

  - config.yaml: any line in a detection-relevant section (capture, detection, arbiter, ignore, context_risk,
    drm, extensions, vm_monitor, supabase.heartbeat) or any *threshold/confidence/interval/seconds key.
  - SQL (supabase/): alert timing and gating (interval literals, grace/debounce/suppress/mute/skip), recipients
    and partners, cron (un)scheduling, dropped functions or triggers, early returns in alert functions.
  - Code (eyeguard/, router/, g11/, android/): exemption, allow/low-risk lists, suppression, thresholds, grace,
    debounce, cooldown, recipients.
  - Any REMOVED line that sent or recorded an alert.

Advisory: the review agent comments; it never blocks.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CONFIG_SECTIONS = {"capture", "detection", "arbiter", "ignore", "context_risk", "drm", "extensions", "vm_monitor"}
CONFIG_KEY = re.compile(r"^\s*[\w-]*(threshold|confidence|interval|seconds|enabled|low_risk|high_risk|suppress|"
                        r"show_mute|window_title|services|questionable|prompts|labels|heartbeat)[\w-]*\s*:", re.I)
SQL = re.compile(r"interval\s*'|\b(grace|debounce|suppress|mute|skip|exempt|cooldown|partner|recipient|to_address|"
                 r"alert_to)\w*|cron\.(un)?schedule|drop\s+(function|trigger)|\bthen\s+return\b|\breturn\s+null\b", re.I)
CODE = re.compile(r"\b\w*(exempt|allow_?list|white_?list|low_?risk|suppress|mute|threshold|grace|debounce|"
                  r"cooldown|recipient|defer|delay|postpone|ignore_(app|title|window)|skip_alert)\w*\b", re.I)
ALERT_SEND = re.compile(r"eg_on_red|eg_alert|send_alert|insert\s+into\s+(public\.)?(alerts|flags|incidents)|"
                        r"\.alert\(|post_flag|report_flag|notify\(", re.I)
CODE_DIRS = ("eyeguard/", "router/", "g11/", "android/")
LABEL = re.compile(r"REDUCES COVERAGE|Coverage untouched\s*:", re.I)


def _section_of(path, lineno):
    """Top-level YAML section that holds new-file line `lineno` of `path`."""
    f = ROOT / path
    try:
        lines = f.read_text(errors="replace").splitlines()
    except OSError:
        return None
    for l in reversed(lines[:max(lineno, 1)]):
        m = re.match(r"^([A-Za-z_][\w-]*)\s*:", l)
        if m:
            return m.group(1)
    return None


def changes(diff):
    """-> [(path, sign, new_lineno, text)] for every added (+) and removed (-) line."""
    out, path, n = [], None, 0
    for line in diff.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            path = m.group(1); continue
        if line.startswith(("+++ /dev/null", "--- ")):
            if line.startswith("+++"):
                path = None
            continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m:
            n = int(m.group(1)); continue
        if path is None:
            continue
        if line.startswith("+"):
            out.append((path, "+", n, line[1:])); n += 1
        elif line.startswith("-"):
            out.append((path, "-", n, line[1:]))
        elif line.startswith(" "):
            n += 1
    return out


def sensitive(diff, allowed=None):
    """-> [(path, sign, lineno, text, why)] coverage-sensitive changed lines (tests/ and docs never count)."""
    hits = []
    for path, sign, n, text in changes(diff):
        if allowed is not None and path not in allowed and sign == "+":
            continue
        if path.startswith(("tests/", "docs/", ".review/")) or path.endswith(".md"):
            continue
        t = text.strip()
        if not t or t.startswith(("#", "--", "//")):
            continue
        why = None
        if path == "config.yaml":
            if _section_of(path, n) in CONFIG_SECTIONS or CONFIG_KEY.search(text):
                why = "detection config"
        elif path.startswith("supabase/") and path.endswith(".sql") and SQL.search(text):
            why = "alert timing, gating or recipients (SQL)"
        elif path.startswith(CODE_DIRS) and CODE.search(text):
            why = "exemption, suppression, threshold, delay or recipient logic"
        if sign == "-" and ALERT_SEND.search(text) and not why:
            why = "removed a line that sends or records an alert"
        if why:
            hits.append((path, sign, n, t[:140], why))
    return hits


def labelled(pr_body):
    return bool(pr_body and LABEL.search(pr_body))


if __name__ == "__main__":
    import sys
    d = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    for h in sensitive(d):
        print(*h, sep="\t")
