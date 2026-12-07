#!/usr/bin/env python3
"""Inherited checks for the review agent (2026-12-06): the standard bug and security rules that commercial
reviewers (Greptile, CodeRabbit, Bugbot) layer on top of their models, taken from free, local tools.

  - Opengrep (open-source Semgrep fork) with the community rule packs for Python and Bash, rules pinned by
    commit in .review/inherited.txt.
  - ShellCheck in POSIX sh mode (the router runs BusyBox ash), warnings and errors only.

Only lines the PR ADDS are reported. Rule ids listed under "off:" in .review/inherited.txt are dropped (each
with the replay that showed it was noise). Missing tools are reported as skipped, never as a failure.
Advisory only: these hits never change the review's exit code. Nothing leaves the machine.

Env: EG_OPENGREP (default ~/.local/bin/opengrep), EG_OPENGREP_RULES (default ~/.local/share/opengrep-rules),
     EG_SHELLCHECK (default ~/.local/bin/shellcheck, else shellcheck on PATH).
"""
import json, os, re, shutil, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONF = ROOT / ".review" / "inherited.txt"
HOME = Path.home()


def _conf():
    off, pin = set(), None
    if CONF.exists():
        for l in CONF.read_text().splitlines():
            l = l.split("#", 1)[0].strip()
            if l.startswith("off:"):
                off.add(l[4:].strip())
            elif l.startswith("opengrep-rules:"):
                pin = l.split(":", 1)[1].strip()
    return off, pin


def _bin(env, default, name):
    p = os.environ.get(env) or str(default)
    return p if Path(p).is_file() else shutil.which(name)


def added_lines(diff):
    """{path: set(line numbers in the new file that the diff adds)}"""
    out, path, n = {}, None, 0
    for line in diff.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            path = m.group(1); out.setdefault(path, set()); continue
        if line.startswith("+++ /dev/null"):
            path = None; continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m:
            n = int(m.group(1)); continue
        if path is None or line.startswith("---"):
            continue
        if line.startswith("+"):
            out[path].add(n); n += 1
        elif line.startswith(" "):
            n += 1
    return out


def added_text(diff, keep):
    """{path: [(new line number, text)]} for added lines of the kept paths."""
    out, path, n = {}, None, 0
    for line in diff.splitlines():
        m = re.match(r"^\+\+\+ b/(.+)$", line)
        if m:
            path = m.group(1) if m.group(1) in keep else None
            if path: out.setdefault(path, [])
            continue
        m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)", line)
        if m:
            n = int(m.group(1)); continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            if path: out[path].append((n, line[1:]))
            n += 1
        elif line.startswith(" "):
            n += 1
    return out


def _is_shell(p):
    f = ROOT / p
    if p.endswith((".sh", ".init")):
        return True
    try:
        return f.is_file() and f.read_text(errors="replace").startswith("#!/bin/sh")
    except OSError:
        return False


def opengrep(paths, off, root):
    og, rules = _bin("EG_OPENGREP", HOME / ".local/bin/opengrep", "opengrep"), Path(os.environ.get("EG_OPENGREP_RULES", HOME / ".local/share/opengrep-rules"))
    if not og or not rules.is_dir():
        return None
    cfg = []
    for lang in ("python", "bash"):
        if (rules / lang).is_dir():
            cfg += ["--config", str(rules / lang)]
    targets = [p for p in paths if (root / p).is_file()]
    if not targets:
        return []
    r = subprocess.run([og, "scan", "-q", "--json", "--severity", "ERROR", "--severity", "WARNING", *cfg, *targets],
                       cwd=root, capture_output=True, text=True, timeout=600)
    try:
        res = json.loads(r.stdout or "{}").get("results", [])
    except json.JSONDecodeError:
        raise RuntimeError("opengrep ran but returned no JSON: " + (r.stderr or r.stdout)[:120])
    out = []
    for h in res:
        rid = h.get("check_id", "").rsplit(".", 1)[-1]
        if rid in off:
            continue
        out.append(("opengrep/" + rid, h.get("path"), h.get("start", {}).get("line"), h.get("extra", {}).get("message", "").split("\n")[0][:160]))
    return out


def shellcheck(paths, off, root):
    sc = _bin("EG_SHELLCHECK", HOME / ".local/bin/shellcheck", "shellcheck")
    if not sc:
        return None
    targets = [p for p in paths if (root / p).is_file() and _is_shell(p)]
    if not targets:
        return []
    res = []
    # Router scripts run on BusyBox ash: check them as POSIX sh. Others follow their own shebang (bash on the Mac).
    for group, extra in (([p for p in targets if p.startswith("router/") or "router" in p], ["-s", "sh"]),
                         ([p for p in targets if not (p.startswith("router/") or "router" in p)], [])):
        if not group:
            continue
        r = subprocess.run([sc, *extra, "-S", "warning", "-f", "json", *group], cwd=root, capture_output=True, text=True, timeout=300)
        try:
            res += json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            raise RuntimeError("shellcheck returned no JSON: " + r.stderr[:120])
    return [("shellcheck/SC%d" % h["code"], h["file"], h["line"], h["message"][:160]) for h in res if "SC%d" % h["code"] not in off]


def gitleaks(add_text, off, root):
    """Secrets in the ADDED text only (per file), redacted: the secret itself is never printed."""
    gl = _bin("EG_GITLEAKS", "/opt/homebrew/bin/gitleaks", "gitleaks")
    if not gl:
        return None
    out = []
    for path, lines in add_text.items():
        if not lines:
            continue
        r = subprocess.run([gl, "stdin", "--no-banner", "--redact", "--report-format", "json", "--report-path", "-", "--exit-code", "0"],
                           input="\n".join(t for _, t in lines), cwd=root, capture_output=True, text=True, timeout=120)
        try:
            res = json.loads(r.stdout or "[]")
        except json.JSONDecodeError:
            raise RuntimeError("gitleaks returned no JSON: " + r.stderr[:120])
        for h in res:
            rid = h.get("RuleID", "secret")
            if rid in off:
                continue
            i = max(1, int(h.get("StartLine", 1))) - 1
            n = lines[min(i, len(lines) - 1)][0]
            out.append(("gitleaks/" + rid, path, n, "possible secret (value withheld)"))
    return out


MANIFEST = re.compile(r"(^|/)(requirements[\w.-]*\.txt|[\w.-]*\.lock(\.txt)?|poetry\.lock|Pipfile\.lock|package-lock\.json|build\.gradle(\.kts)?)$")


def osv(paths, off, root):
    """Known vulnerabilities in any dependency manifest the PR changes (OSV-Scanner, offline database cache if present)."""
    ov = _bin("EG_OSV", "/opt/homebrew/bin/osv-scanner", "osv-scanner")
    if not ov:
        return None
    out = []
    for p in [p for p in paths if MANIFEST.search(p) and (root / p).is_file()]:
        r = subprocess.run([ov, "scan", "source", "--format", "json", "-L", p], cwd=root, capture_output=True, text=True, timeout=300)
        try:
            res = json.loads(r.stdout or "{}")
        except json.JSONDecodeError:
            raise RuntimeError("osv-scanner returned no JSON: " + r.stderr[:120])
        for src in res.get("results") or []:
            for pk in src.get("packages") or []:
                name = pk.get("package", {}).get("name"); ver = pk.get("package", {}).get("version")
                ids = sorted({v.get("id") for v in pk.get("vulnerabilities") or []} - off)
                if ids:
                    out.append(("osv/" + ids[0], p, 0, f"{name} {ver}: {len(ids)} known vulnerabilities ({', '.join(ids[:4])})"))
    return out


def run(diff, root=ROOT, allowed=None):
    """-> (hits [(rule, path, line, message)], notes [str]) for lines the diff adds. `allowed` = the paths the
    review may read (review_context drops denylisted/ignored ones first: EG-PRIV-01)."""
    off, pin = _conf()
    add = {p: s for p, s in added_lines(diff).items() if s and (allowed is None or p in allowed) and not p.startswith("tests/")}   # tests plant patterns on purpose
    notes, hits = [], []
    texts = added_text(diff, add)
    for name, fn in (("opengrep", opengrep), ("shellcheck", shellcheck), ("gitleaks", None), ("osv-scanner", osv)):
        try:
            got = gitleaks(texts, off, root) if name == "gitleaks" else fn(list(add), off, root)
        except Exception as e:   # a failed run is reported as FAILED, never silently as "none"
            notes.append(f"{name}: FAILED ({str(e)[:120]})")
            continue
        if got is None:
            notes.append(f"{name}: not installed here, skipped")
            continue
        hits += [h for h in got if h[2] in add.get(h[1], ()) or h[0].startswith("osv/")]
    if pin:
        notes.append(f"opengrep rules pinned at {pin}")
    return hits, notes


if __name__ == "__main__":
    import sys
    d = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else sys.stdin.read()
    h, n = run(d)
    for x in h:
        print(*x, sep="\t")
    for x in n:
        print("#", x)
