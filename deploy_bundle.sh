#!/usr/bin/env bash
# Promote the self-contained EyeGuard-bundled.app to /Applications/EyeGuard.app and restart the EXISTING launch agent.
# Run in Terminal (needs admin for /Applications). Procedure: docs/BUNDLE-UPDATE.md. Test: tests/test_deploy_bundle.py.
#
# 2026-12-06: this script used to WRITE ~/Library/LaunchAgents/com.eyeguard.monitor.plist (eyeguard.menubar from the empty
# ~/Library/Application Support/EyeGuard). That shadowed the real root-owned /Library/LaunchAgents plist and left the Mac
# unmonitored. It now never writes a launch agent. Every refusal happens BEFORE anything is stopped or replaced.
set -euo pipefail

RUNTIME="${EG_RUNTIME:-$HOME/Library/Application Support/EyeGuard}"
SRC="$RUNTIME/EyeGuard-bundled.app"
DST="${EG_DST:-/Applications/EyeGuard.app}"
LABEL="com.eyeguard.monitor"
REAL_PLIST="${EG_REAL_PLIST:-/Library/LaunchAgents/$LABEL.plist}"
USER_PLIST="${EG_USER_PLIST:-$HOME/Library/LaunchAgents/$LABEL.plist}"
SUDO="${EG_SUDO-sudo}"

# ---- preflight: refuse BEFORE touching anything ----
[ -d "$SRC" ] || { echo "No bundled app at $SRC - run build_bundled_app.sh first." >&2; exit 1; }
[ -x "$SRC/Contents/Resources/python/bin/python3.12" ] || { echo "Bundled app has no python3.12." >&2; exit 1; }
[ -f "$REAL_PLIST" ] || { echo "Missing $REAL_PLIST - not touching launch config." >&2; exit 1; }
[ ! -e "$USER_PLIST" ] || { echo "$USER_PLIST exists and would shadow the real agent. Move it away first." >&2; exit 1; }
for bad in transformers torch huggingface_hub tokenizers; do
  [ ! -d "$SRC"/Contents/Resources/python/lib/python3.12/site-packages/"$bad" ] || { echo "Bundle contains dev-only $bad." >&2; exit 1; }
done

# sign the STAGED copy with our certificate before anything is stopped (docs/MAC-STABLE-SIGNING.md)
SIGN="${EG_SIGN:-$(cd "$(dirname "$0")" && pwd)/deploy/sign_bundle.sh}"
"$SIGN" "$SRC" || { echo "Signing failed - nothing was stopped or replaced." >&2; exit 1; }

echo "==> Stopping the current agent"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
sleep "${EG_SLEEP:-1}"

echo "==> Installing EyeGuard.app to $DST (admin password)"
$SUDO rm -rf "$DST"
$SUDO cp -R "$SRC" "$DST"
# locked at once, as install_app.sh and the deploy watcher do: with a stable signature a swapped interpreter would keep the grants
$SUDO chown -R root:wheel "$DST" 2>/dev/null || true
$SUDO chmod -R go-w "$DST" 2>/dev/null || true

echo "==> Restarting the existing agent ($REAL_PLIST)"
launchctl bootstrap "gui/$(id -u)" "$REAL_PLIST" 2>/dev/null || launchctl kickstart -k "gui/$(id -u)/$LABEL"
"${EG_LSREGISTER:-/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister}" -f "$DST" 2>/dev/null || true

rm -rf "$SRC"

cat <<MSG

Done. If the old app was not yet signed with our certificate, macOS drops the old grants and the eye stays GRAY until you do this:
 System Settings > Privacy & Security > Screen Recording: remove (-) every EyeGuard/python row, then add (+, Cmd+Shift+G):
   $DST
   $DST/Contents/Resources/python/bin/python3.12
 Accessibility: remove and re-add python3.12 the same way.
 Then: launchctl kickstart -k gui/$(id -u)/$LABEL
Verify: docs/BUNDLE-UPDATE.md.
MSG
