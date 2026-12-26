#!/usr/bin/env python3
"""The live-trial kit must point only at this computer and record no titles or addresses."""
import importlib.util, json, sys, tempfile, threading
from pathlib import Path
import yaml
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from eyeguard.uploader import SupabaseUploader

spec = importlib.util.spec_from_file_location("kit", ROOT / "v2" / "trial" / "kit.py")
kit = importlib.util.module_from_spec(spec); spec.loader.exec_module(kit)
kit.TRIAL = tmp = Path(tempfile.mkdtemp())
cfg = kit.trial_config(yaml.safe_load((ROOT / "config.yaml").read_text()), tmp)
text = yaml.safe_dump(cfg)
server = kit.ThreadingHTTPServer(("127.0.0.1", 0), kit.Fake)
threading.Thread(target=server.serve_forever, daemon=True).start()
u = SupabaseUploader(f"http://127.0.0.1:{server.server_port}", "trial", str(tmp / "q.jsonl"), heartbeat=False)
u.send_heartbeat()
u._post_row({"verdict": "alert", "reason": "text: explicit SECRETWORD", "window_title": "SECRETTITLE", "url": "https://SECRET"})
stopped = u.authorized_stop("pw")
server.shutdown()
log = (tmp / "calls.jsonl").read_text()
checks = {
    "no real server, key or live folder left": "ucgldleacehxjjwwqomk" not in text and "sb_publishable" not in text and "EyeGuard-data" not in text,
    "no images, live-tree checks off": cfg["logging"]["save_flagged_frames"] is False and not cfg["file_integrity"]["enabled"] and not cfg["session_watcher"]["sleep_relay_token"],
    "calls recorded": "eg_heartbeat" in log and '"kind": "text"' in log,
    "no titles, addresses, words or passwords": "SECRET" not in log and '"pw"' not in log,
    "quit is refused": stopped is False,
}
for name, ok in checks.items():
    print(("ok   " if ok else "FAIL ") + name)
sys.exit(0 if all(checks.values()) else 1)
