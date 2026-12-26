#!/usr/bin/env python3
"""Live-trial kit for the v2 Mac app (see v2/LIVE_TRIAL.md). Run by the person at the Mac.

  kit.py config    write a trial config: fake local server, separate data folder, nothing that touches the live install
  kit.py server    the fake server: answers the app and records only names, kinds and yes/no values
  kit.py summary   compare the trial with the live log: times, verdicts and kinds only, never titles or addresses
"""
import json
import re
import sys
import time
from collections import Counter
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
TRIAL = Path.home() / "eyeguard-trial-data"
PORT = 8765
URL = f"http://127.0.0.1:{PORT}"
LIVE_LOG = Path("/Users/jonahdirrim/Library/Application Support/EyeGuard-data/flags.jsonl")


def trial_config(cfg: dict, data: Path) -> dict:
    cfg["supabase"].update(url=URL, api_key="trial", pending_file=str(data / "pending.jsonl"))
    cfg["logging"].update(flag_log=str(data / "flags.jsonl"), flagged_frames_dir=str(data / "frames"),
                          save_flagged_frames=False)   # no screen images are written during the trial
    for section in ("file_integrity", "memory_guard", "deploy_watcher", "findmy"):
        cfg.setdefault(section, {})["enabled"] = False
    cfg.setdefault("session_watcher", {}).update(enabled=False, sleep_relay_router_ip="", sleep_relay_token="")
    return cfg


def kind(reason) -> str:
    m = re.search(r"clip-red|clip-yellow|nudenet|^(?:signal|text|tamper|extension|vm|drm)", reason or "")
    return m.group(0) if m else "other"


def record(path: str, body: bytes) -> dict:
    """What the fake server keeps: the call, and only kinds, verdicts and yes/no or number values from it."""
    out = {"at": datetime.now().isoformat(timespec="seconds"), "call": path.split("/frames/")[0].rsplit("/", 1)[-1]}
    try:
        data = json.loads(body)
        out.update({k: v for k, v in data.items() if isinstance(v, (bool, int, float))})
        if "verdict" in data:
            out.update(verdict=data["verdict"], kind=kind(data.get("reason")))
    except Exception:
        pass
    return out


class Fake(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        with open(TRIAL / "calls.jsonl", "a") as f:
            f.write(json.dumps(record(self.path, body)) + "\n")
        reply = b"false" if self.path.endswith("eg_authorized_stop") else b"null"
        self.send_response(200)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST

    def log_message(self, *args):
        pass


def rows(path: Path, since: float) -> Counter:
    seen = Counter()
    for line in path.read_text().splitlines() if path.exists() else []:
        try:
            r = json.loads(line)
            if datetime.fromisoformat(r["timestamp"]).timestamp() >= since:
                seen[(r["verdict"], kind(r.get("reason")))] += 1
        except Exception:
            continue
    return seen


def main(command: str):
    TRIAL.mkdir(exist_ok=True)
    TRIAL.chmod(0o700)
    if command == "config":
        import yaml
        cfg = trial_config(yaml.safe_load((ROOT / "config.yaml").read_text()), TRIAL)
        (TRIAL / "config.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
        (TRIAL / "started").write_text(str(time.time()))
        print(f"trial config written: {TRIAL / 'config.yaml'}")
    elif command == "server":
        ThreadingHTTPServer(("127.0.0.1", PORT), Fake).serve_forever()
    elif command == "summary":
        since = float((TRIAL / "started").read_text())
        live, trial = rows(LIVE_LOG, since), rows(TRIAL / "flags.jsonl", since)
        print(f"since {datetime.fromtimestamp(since):%b %d %H:%M}\n{'verdict':10}{'kind':14}{'live':>6}{'v2':>6}")
        for key in sorted(set(live) | set(trial)):
            print(f"{key[0]:10}{key[1]:14}{live[key]:>6}{trial[key]:>6}")
        calls = Counter(json.loads(line)["call"] for line in (TRIAL / "calls.jsonl").read_text().splitlines()) \
            if (TRIAL / "calls.jsonl").exists() else Counter()
        print("calls the v2 app made:", dict(calls))
        errors = TRIAL / "agent_error.log"
        print("error log:", f"{errors.stat().st_size} bytes, read it" if errors.exists() else "none")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "")
