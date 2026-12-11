#!/bin/bash
# Sign an EyeGuard.app with our own certificate, so macOS remembers "signed by this certificate" instead of one exact file and
# the Screen Recording / Accessibility permissions can survive a rebuild. Run as the logged-in user on a copy that is not
# running (deploy_bundle.sh calls this on the staged app). See docs/MAC-STABLE-SIGNING.md.
set -euo pipefail
APP="${1:?usage: sign_bundle.sh <path to EyeGuard.app>}"
IDENTITY="${EG_SIGN_IDENTITY:-EyeGuard Signing}"
CODESIGN="${EG_CODESIGN:-codesign}"
PY="$APP/Contents/Resources/python/bin/python3.12"
[ -x "$PY" ] || { echo "No python3.12 in $APP" >&2; exit 1; }
case "$APP" in /Applications/*) echo "Refusing to sign the installed app in place; sign a staged copy." >&2; exit 1 ;; esac

ENT="$(mktemp)"; trap 'rm -f "$ENT"' EXIT
cat > "$ENT" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.cs.disable-library-validation</key><true/>
	<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
	<key>com.apple.security.cs.allow-jit</key><true/>
</dict>
</plist>
PLIST

# Build every Python cache file BEFORE sealing, in a form Python never rewrites: the root watchers run this interpreter and
# would otherwise write caches into the app later and break the seal. (Some bundled test files do not compile: not an error.)
"$PY" -B -m compileall -q -f --invalidation-mode unchecked-hash "$APP/Contents/Resources/python/lib" >/dev/null 2>&1 || true

# the interpreter first (hardened runtime, as before), then the app around it
"$CODESIGN" -f --timestamp=none --options runtime --entitlements "$ENT" --identifier com.eyeguard.python --sign "$IDENTITY" "$PY"
"$CODESIGN" -f --timestamp=none --identifier com.eyeguard.monitor --sign "$IDENTITY" "$APP"

# Prove it: the requirement macOS will remember must name the certificate, not one file's hash.
for t in "$PY" "$APP"; do
  req="$("$CODESIGN" -d -r- "$t" 2>&1 | grep 'designated =>' || true)"
  case "$req" in
    *cdhash*) echo "FAILED: $t is still remembered by file hash: $req" >&2; exit 1 ;;
    *certificate*) echo "ok: $req" ;;
    *) echo "FAILED: no certificate requirement for $t: $req" >&2; exit 1 ;;
  esac
done
info="$("$CODESIGN" -dvvv "$PY" 2>&1)"
case "$info" in *'(runtime)'*) ;; *) echo "FAILED: the interpreter lost the hardened runtime" >&2; exit 1 ;; esac
"$CODESIGN" --verify --strict "$APP" || { echo "FAILED: the signed app does not verify" >&2; exit 1; }
# the signed interpreter must still load what the monitor needs, or switching to it would leave the Mac unmonitored
"$PY" -B -c "import Quartz, onnxruntime, numpy, PIL, mss, rumps" || { echo "FAILED: the signed interpreter cannot load the monitor's libraries" >&2; exit 1; }
printf '%s\n' "$info" | grep '^CDHash='
