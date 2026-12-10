"""The Mac manifest covers the settings, prompt vectors and models, and a change to any of them is reported.
Offline: the published manifest is faked from gen_manifest's own output."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from eyeguard import integrity  # noqa: E402

fails = []


def check(label, ok, detail=""):
    print(("  ok  " if ok else "  FAIL ") + label + ("" if ok else f"  [{detail}]"))
    if not ok:
        fails.append(label)


files = json.loads(subprocess.check_output([sys.executable, "-B", str(ROOT / "deploy/gen_manifest.py"), "x"]))["files"]
NUDE = "/Applications/EyeGuard.app/Contents/Resources/python/lib/python3.12/site-packages/nudenet/320n.onnx"
for p in ("config.yaml", "eyeguard/clip_assets/text_features.npz", "models/clip_vision.onnx", "models/clip_meta.json",
          NUDE, "run_agent.py", "eyeguard/integrity.py"):
    check(f"manifest covers {p.rsplit('/', 1)[-1]}", p in files, p)
check("every model the detector loads is pinned",
      all(f'"{n}"' not in (ROOT / "eyeguard/detector.py").read_text() or f"models/{n}" in files
          for n in ("clip_vision.onnx", "clip_meta.json", "clip_text.onnx")))
wf = (ROOT / ".github/workflows/publish-manifest.yml").read_text()
for p in ('"config.yaml"', '"eyeguard/clip_assets/**"', '"deploy/model_hashes.json"'):
    check(f"a change to {p} republishes the manifest", p in wf)


class Up:
    def __init__(self):
        self.sent = []

    def report_tamper(self, m):
        self.sent.append(m)


with tempfile.TemporaryDirectory() as d:
    base, outside = Path(d) / "base", Path(d) / "bundle.onnx"
    (base / "models").mkdir(parents=True)
    blobs = {"config.yaml": b"a: 1\n", "models/clip_vision.onnx": b"m" * (3 << 20), str(outside): b"nude"}
    for rel, b in blobs.items():
        (base / rel).write_bytes(b)
    manifest = {rel: "sha256:" + hashlib.sha256(b).hexdigest() for rel, b in blobs.items()}
    integrity._fetch_manifest = lambda *a: manifest
    up = Up()
    w = integrity.IntegrityWatcher(up, base, "u", "k", "v")
    w._check_once(); w._check_once()
    check("untouched files (a multi-block one and an absolute path) report nothing", up.sent == [], up.sent)
    for rel in blobs:
        (base / rel).write_bytes(blobs[rel][:-1] + b"!")
        w._check_once(); w._check_once()
        check(f"a one-byte change to {Path(rel).name} is reported", any(Path(rel).name in m for m in up.sent), up.sent)
    outside.unlink()
    up2 = Up()
    w2 = integrity.IntegrityWatcher(up2, base, "u", "k", "v")
    w2._check_once(); w2._check_once()
    check("a removed model is reported", any("bundle.onnx" in m and "missing" in m for m in up2.sent), up2.sent)

bar = (ROOT / "eyeguard/menubar.py").read_text()
check("config.yaml cannot switch the check off", 'fi_cfg.get("enabled"' not in bar and "IntegrityWatcher(" in bar)
check("config.yaml cannot slow the check past 5 minutes", '), 30), 300)' in bar)
print("ALL OK" if not fails else f"{len(fails)} FAILED")
sys.exit(1 if fails else 0)
