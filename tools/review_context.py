#!/usr/bin/env python3
"""Build the review agent's input for a diff: the diff itself, callers of every changed symbol,
and a mechanical pre-pass for the greppable rules in .review/rules.md. Stdlib only, offline.

EG-PRIV-01: paths matching .review/denylist.txt are WITHHELD (name only, no content, no grep hits).
Paths matching .review/ignore.txt are skipped. Nothing here reads captured data.

Usage: python3 tools/review_context.py [BASE_REF]      (default origin/main; diff is BASE...HEAD)
       python3 tools/review_context.py --diff-file F  (review a saved unified diff; used by tests)
"""
import base64, fnmatch, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
REV = ROOT / ".review"
SEARCH_DIRS = ["eyeguard", "router", "g11", "supabase", "deploy", "tests", "tools"]


def _patterns(name):
    p = REV / name
    if not p.exists():
        return []
    return [l.strip() for l in p.read_text().splitlines() if l.strip() and not l.startswith("#")]


def _match(path, pats):
    base = path.rsplit("/", 1)[-1]
    for pat in pats:
        if pat.endswith("/"):
            if path.startswith(pat) or f"/{pat}" in f"/{path}":
                return True
        elif fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(base, pat) or fnmatch.fnmatch(path, f"*/{pat}"):
            return True
    return False


def denied(path):  # EG-PRIV-01
    return _match(path, _patterns("denylist.txt"))


def ignored(path):
    return _match(path, _patterns("ignore.txt"))


def split_diff(diff):
    """-> {path: [added lines]} from a unified diff; denied/ignored paths are dropped, denied ones reported."""
    files, withheld, cur = {}, [], None
    for line in diff.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            p = m.group(1)
            if denied(p):
                withheld.append(p); cur = None
            elif ignored(p):
                cur = None
            else:
                cur = files.setdefault(p, [])
            continue
        if cur is not None and line.startswith("+") and not line.startswith("+++"):
            cur.append(line[1:])
    return files, withheld


SYMBOL_RES = [
    re.compile(r"^\s*(?:async\s+)?def\s+(\w+)"), re.compile(r"^\s*class\s+(\w+)"),
    re.compile(r"create\s+(?:or\s+replace\s+)?function\s+(?:\w+\.)?(\w+)", re.I),
    re.compile(r"^\s{0,8}([a-z_][a-z0-9_]{3,}):\s"),  # yaml-ish config key
]


def symbols(added):
    out = set()
    for l in added:
        for r in SYMBOL_RES:
            m = r.search(l)
            if m:
                out.add(m.group(1))
    return sorted(s for s in out if len(s) > 3)


# Built from fragments so this file does not itself trip tests/test_mail_sender_guard.py (we never edit that guard).
MAIL_RX = "|".join(["api\\.re" + "send\\.com", "smt" + "plib", "\\.send" + "mail\\(", "from_address\\s*[:=]\\s*['\"]"])

# (rule id, severity, file glob, regex on an ADDED line, message)
MECH = [
    ("EG-COV-02", "blocker", "*.py", r"except\b[^:]*:\s*(pass|continue)\s*(#.*)?$", "catch-all swallows errors; log a traceback and surface the state"),
    ("EG-COV-04", "blocker", "*", MAIL_RX, "mail path outside the three SQL senders"),
    ("EG-OPS-02", "major", "*.sh", r"chmod\s+-R", "blanket chmod; git modes are the source of truth"),
    ("EG-OPS-03", "major", "*", r"(~|/Users/[^/\s]+)/(Desktop|Documents|Downloads)/", "app/launchd path under a TCC-protected folder"),
    # EG-SEC-02 matches KEY MATERIAL, not the secret's NAME: SUPABASE_SERVICE_ROLE_KEY in an env block, a
    # `secrets.` reference or a comment is how code is supposed to use the key. Three shapes:
    #  - a PEM private-key header
    #  - a new-style Supabase secret key: sb_secret_ + 16 or more key characters
    #  - a long literal assigned to a service_role-named setting (needs a digit: keeps "your-key-here" out)
    # A legacy service_role JWT is caught by jwt_service_role() below (its payload is base64, so the text
    # "service_role" never appears in the token). Hits on these are REDACTED in the output (see mechanical()).
    ("EG-SEC-02", "blocker", "*", r"BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY|sb_secret_[A-Za-z0-9_\-]{16,}"
     r"|service_role\w*[\"']?\s*[:=]\s*[\"']?(?=[A-Za-z0-9_.\-]*\d)[A-Za-z0-9_.\-]{24,}",
     "secret/private key material in the repo"),
    ("EG-SEC-01", "blocker", "*.py", r"(print|log\w*\.\w+|logging\.\w+)\(.*\b(password|secret|token|api_key|private_key)\b", "possible secret value written to a log/stdout"),
]
ALLOW_MARK = "review-ok:"  # "review-ok: EG-XXX-NN <reason>" is ANNOTATED, never downgraded: severity stays, a human/PR body must justify it


SEC02_MSG = "secret/private key material in the repo"
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]{8,}")


def jwt_service_role(line):
    """True if the line holds a JWT whose payload says role=service_role. The anon key is also a JWT
    (public, deliberately in the repo), so the role is decoded, not guessed from the shape."""
    for m in _JWT.finditer(line):
        try:
            seg = m.group(1)
            payload = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        except Exception:
            continue
        if isinstance(payload, dict) and payload.get("role") == "service_role":
            return True
    return False


# Replay tuning (2026-11-17, PRs #100-#137): every pre-pass hit on that set was a false alarm, all of one of
# three kinds: (1) tests/ that plant or assert on the very pattern; (2) the SQL files the mail guard itself
# allows to name Resend or a sender; (3) a print() whose STRING merely says "token"/"password".
TEST_EXEMPT = {"EG-COV-02", "EG-COV-04", "EG-SEC-01"}
# Mirrors LITERAL_OK in tests/test_mail_sender_guard.py (read, never edited here).
MAIL_OK = {"alerts.sql", "jada_phone.sql", "mdm_app_events.sql",
           "switch_sender_to_orthanc.sql", "central_mail_sender.sql", "align_alert_senders.sql"}
_STR = re.compile(r"""(?P<q>'|")(?:\\.|(?!(?P=q)).)*(?P=q)""")


def _code_only(line):
    """Drop string-literal text but keep f-string {expressions}: "token" in a message is not a token value."""
    return _STR.sub(lambda m: " " + " ".join(re.findall(r"\{([^{}]*)\}", m.group(0))), line)


def _skip(rid, path):
    if rid in TEST_EXEMPT and path.startswith("tests/"):
        return True
    return rid == "EG-COV-04" and path.rsplit("/", 1)[-1] in MAIL_OK


def _head_text(path):
    f = ROOT / path
    try:
        return f.read_text(errors="replace") if f.is_file() and not denied(path) else ""
    except OSError:
        return ""


_FN = re.compile(r"create\s+(?:or\s+replace\s+)?function\s+(?:public\.)?(\w+)\s*\(", re.I)


def anon_unhandled(path, added):
    """EG-SEC-02 (last line): a NEW function in supabase/ with no revoke-from-anon and no deliberate grant to anon.
    `revoke ... from public` alone leaves anon able to call it on Supabase (the #108/#110 -> #112 escape)."""
    if not path.startswith("supabase/") or not path.endswith(".sql"):
        return []
    text = "\n".join(added) + "\n" + _head_text(path)
    out = []
    for name in dict.fromkeys(_FN.findall("\n".join(added))):
        if not re.search(rf"(revoke[^;]*\b{name}\b[^;]*\bfrom\b[^;]*\banon\b|grant[^;]*\b{name}\b[^;]*\bto\b[^;]*\banon\b)", text, re.I | re.S):
            out.append(name)
    return out


def unsafe_state_write(path, added):
    """EG-OPS-06: a write-mode open() in runtime Python whose file has no fsync (the #114 -> #120 escape)."""
    if path.startswith("tests/") or not path.endswith(".py") or not path.startswith(("eyeguard/", "router/", "g11/")):
        return []
    w = [l for l in added if re.search(r"""open\([^)]*,\s*['"]w""", l)]
    if not w or "fsync" in "\n".join(added) + _head_text(path):
        return []
    return w


_ROUTER_INSTALL = re.compile(r"^(router/.*\.(sh|init)|deploy/[^/]*(router|phone|dnsnet)[^/]*\.sh)$")


def router_cleanup(path, added):
    """EG-OPS-07: (a) `pkill` in a router installer or init script (BusyBox on the router has none, so the
    cleanup fails silently: #109); (b) a new subprocess.Popen in router/ Python whose file has no SIGTERM
    handler, so its children outlive a restart (#136)."""
    out = []
    if _ROUTER_INSTALL.match(path):
        out += [("installer uses pkill (not on the router's BusyBox)", l) for l in added
                if re.search(r"\bpkill\b", l) and not l.lstrip().startswith("#")]
    if path.startswith("router/") and path.endswith(".py"):
        pop = [l for l in added if "subprocess.Popen(" in l and not l.lstrip().startswith("#")]
        if pop and "signal.SIGTERM" not in "\n".join(added) + _head_text(path):
            out += [("child process started with no SIGTERM handler to stop it", l) for l in pop]
    return out


def mechanical(files):
    hits = []
    for path, added in files.items():
        for name in anon_unhandled(path, added):
            hits.append(("EG-SEC-02", "major", path, f"function {name}",
                         "new RPC without `revoke ... from anon` (or a reasoned `grant ... to anon`)"))
        for why, l in router_cleanup(path, added)[:3]:
            hits.append(("EG-OPS-07", "major", path, l.strip()[:140], why + "; stop children on SIGTERM, sweep only own orphans"))
        for l in unsafe_state_write(path, added)[:3]:
            hits.append(("EG-OPS-06", "major", path, l.strip()[:140],
                         "state write without fsync; use write-temp/fsync/rename and keep a last good copy"))
        for l in added:
            for rid, sev, glob, rx, msg in MECH:
                if _skip(rid, path):
                    continue
                probe = _code_only(l) if rid == "EG-SEC-01" else l
                if fnmatch.fnmatch(path.rsplit("/", 1)[-1], glob) and re.search(rx, probe, re.I):
                    if ALLOW_MARK in l and rid in l:
                        msg += " (author marked review-ok; severity unchanged, justify in PR body)"
                    shown = "[line withheld: possible key material]" if rid == "EG-SEC-02" else l.strip()[:140]
                    hits.append((rid, sev, path, shown, msg))
            if jwt_service_role(l):
                hits.append(("EG-SEC-02", "blocker", path, "[line withheld: possible key material]", SEC02_MSG + " (service_role JWT)"))
    return hits


def callers(sym):
    cmd = ["git", "grep", "-n", "-w", "-I", sym, "--"] + SEARCH_DIRS
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return [l for l in r.stdout.splitlines() if not denied(l.split(":", 1)[0]) and not ignored(l.split(":", 1)[0])][:12]


def build(diff):
    files, withheld = split_diff(diff)
    out = ["# Review input", ""]
    if withheld:
        out += ["## Withheld (EG-PRIV-01, name only)"] + [f"- {p}" for p in withheld] + [""]
    out += ["## Changed files"] + [f"- {p}" for p in files] + [""]
    out += ["## Mechanical pre-pass"]
    hits = mechanical(files)
    out += [f"- **{s}** {r} `{p}`: {m}  `{l}`" for r, s, p, l, m in hits] or ["- none"]
    import review_coverage as rcov
    cov = rcov.sensitive(diff, set(files))
    body = PR_BODY
    out += ["", "## Coverage-sensitive changes (EG-COV-07)"]
    if cov:
        state = ("labelled in the PR body" if rcov.labelled(body) else
                 "PR body NOT checked (run with --pr N)" if body is None else
                 "MISSING: the PR body must say \"⚠️ REDUCES COVERAGE\" or \"Coverage untouched: <why>\"")
        out += [f"- {len(cov)} line(s) change what is caught or who hears about it; label: {state}"]
        out += [f"  - `{p}:{n}` {sg} {why}: `{t}`" for p, sg, n, t, why in cov[:25]]
        if body is not None and not rcov.labelled(body):
            hits.append(("EG-COV-07", "major", "PR body", "no coverage statement", "coverage-sensitive change without a coverage label"))
            out.insert(out.index("## Mechanical pre-pass") + 1, "- **major** EG-COV-07 `PR body`: coverage-sensitive change without \"REDUCES COVERAGE\" or \"Coverage untouched: why\"")
    else:
        out += ["- none"]
    out += ["", "## Inherited checks (Opengrep community rules, ShellCheck; advisory, never blocking)"]
    try:
        import review_inherited
        ih, notes = review_inherited.run(diff, ROOT, set(files))
        out += [f"- {r} `{p}:{n}`: {m}" for r, p, n, m in ih] or ["- none"]
        out += [f"- _{x}_" for x in notes]
    except Exception as e:  # an inherited tool failing must never break the review
        out += [f"- _skipped: {type(e).__name__}_"]
    out += ["", "## Callers of changed symbols (outside the diff)"]
    for path, added in files.items():
        for sym in symbols(added):
            c = callers(sym)
            if c:
                out += [f"### {sym}  ({path})"] + [f"- {x}" for x in c]
    return "\n".join(out) + "\n", hits


PR_BODY = None   # set by --pr N (read with gh) or --pr-body FILE


if __name__ == "__main__":
    a = sys.argv[1:]
    if "--pr" in a:
        i = a.index("--pr"); n = a[i + 1]; del a[i:i + 2]
        PR_BODY = subprocess.run(["gh", "pr", "view", n, "--json", "body", "-q", ".body"], cwd=ROOT, capture_output=True, text=True).stdout
    if "--pr-body" in a:
        i = a.index("--pr-body"); PR_BODY = Path(a[i + 1]).read_text(); del a[i:i + 2]
    if a[:1] == ["--diff-file"]:
        diff = Path(a[1]).read_text()
    else:
        base = a[0] if a else "origin/main"
        diff = subprocess.run(["git", "diff", f"{base}...HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    text, hits = build(diff)
    sys.stdout.write(text)
    sys.exit(1 if any(s == "blocker" for _, s, *_ in hits) else 0)
