#!/bin/bash
# Live trial of the v2 Mac app beside the live one. Run in Terminal from the trial checkout; Ctrl-C stops it.
# The app can reach only this Mac (no internet) and cannot write to the live EyeGuard data folder.
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=/Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12
LIVE="$HOME/Library/Application Support/EyeGuard-data"
TRIAL="$HOME/eyeguard-trial-data"
PROFILE='(version 1)
(allow default)
(deny network-outbound (remote ip))
(allow network-outbound (remote ip "localhost:8765"))
(deny file-write* (subpath (param "LIVE")))'

[ -e models ] || ln -s "/Library/Application Support/EyeGuard/models" models
"$PY" -B -c 'import sys; sys.path.insert(0, "."); import eyeguard, os; p = os.path.dirname(eyeguard.__file__)
sys.exit(0 if p == os.path.abspath("eyeguard") else "stop: would run code from " + p)'
"$PY" -B v2/trial/kit.py config
"$PY" -B v2/trial/kit.py server &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
sleep 1
kill -0 $SERVER || { echo "stop: the fake server did not start"; exit 1; }

# Started as a module (not through run_agent.py). HOME is moved so its lock and files stay in the trial folder.
HOME="$TRIAL" sandbox-exec -D "LIVE=$LIVE" -p "$PROFILE" "$PY" -B -m eyeguard.menubar --config "$TRIAL/config.yaml" \
  2>&1 | tee "$TRIAL/console.log"
