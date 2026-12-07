#!/usr/bin/env bash
# Promote the self-contained EyeGuard-bundled.app to /Applications/EyeGuard.app
# and point the login agent at it. Run in Terminal (needs admin for /Applications).
# After this, grant Screen Recording to EyeGuard ONE time — it's then permanent
# (the embedded Python lives at a fixed path inside the app forever).
set -euo pipefail

RUNTIME="$HOME/Library/Application Support/EyeGuard"
SRC="$RUNTIME/EyeGuard-bundled.app"
DST="/Applications/EyeGuard.app"
EXE="$DST/Contents/MacOS/EyeGuard"
LABEL="com.eyeguard.monitor"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

[ -d "$SRC" ] || { echo "No bundled app at $SRC — run build_bundled_app.sh first." >&2; exit 1; }

echo "==> Stopping the current agent"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
pkill -f "m eyeguard.menubar" 2>/dev/null || true
sleep 1

echo "==> Installing self-contained EyeGuard.app to /Applications (admin password)"
sudo rm -rf "$DST"
sudo cp -R "$SRC" "$DST"
sudo chown -R "$(id -un)":staff "$DST" 2>/dev/null || true

# 2026-12-06: this script used to WRITE a new ~/Library/LaunchAgents/com.eyeguard.monitor.plist that ran
# `eyeguard.menubar` from the old ~/Library/Application Support/EyeGuard folder. The live agent is the root-owned
# /Library/LaunchAgents/com.eyeguard.monitor.plist (run_agent.py from /Library/Application Support/EyeGuard), so that
# user copy shadowed it, found no code and left the Mac unmonitored until it was removed. We now only swap the app and
# restart the existing agent.
[ -f /Library/LaunchAgents/com.eyeguard.monitor.plist ] || { echo "Missing /Library/LaunchAgents/com.eyeguard.monitor.plist - not touching launch config." >&2; exit 1; }
[ ! -f "$PLIST" ] || { echo "WARNING: $PLIST exists and would shadow the real agent. Move it away first." >&2; exit 1; }
launchctl bootstrap "gui/$(id -u)" /Library/LaunchAgents/com.eyeguard.monitor.plist 2>/dev/null || launchctl kickstart -k "gui/$(id -u)/$LABEL"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister \
  -f "$DST" 2>/dev/null || true

# Clean up the staging copy and the old lightweight app shell to save ~1GB.
rm -rf "$SRC"

echo
echo "Done — EyeGuard now runs from its own embedded Python (self-contained)."
echo
echo "ONE-TIME STEP: the eye in the menu bar will be GRAY until you grant the new"
echo "app Screen Recording. Open System Settings > Privacy & Security >"
echo "Screen Recording, enable EyeGuard (add it with + if needed:"
echo "  $EXE ), then it relaunches and the eye goes green. Permanent after this."
echo
echo "You can also now unpin Homebrew Python (optional):  brew unpin python@3.12"
