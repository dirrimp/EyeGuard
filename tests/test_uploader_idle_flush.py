#!/usr/bin/env python3
"""A flush with nothing to send must not rewrite the queue file (it runs every minute)."""
import sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from eyeguard.uploader import SupabaseUploader

q = Path(tempfile.mkdtemp()) / "pending.jsonl"
q.write_text("\n")
u = SupabaseUploader("https://x.invalid", "k", str(q), heartbeat=False)
before = q.stat().st_ino
u._flush()
ok = q.stat().st_ino == before and q.read_text() == "\n"
print("ALL OK" if ok else "FAIL: an idle flush rewrote the queue file")
sys.exit(0 if ok else 1)
