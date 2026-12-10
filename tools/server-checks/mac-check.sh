#!/bin/bash -p
# Forced command for the agent's server key on the monitored Mac: one named, read-only health check.
# The requested name is only ever compared in `case`; it is never executed, expanded into a path or echoed.
# Prints health facts only. Log text is never passed through: each line is reduced to its time plus a fixed phrase.
set -f -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
LIVE="/Library/Application Support/EyeGuard"
NUDE="/Applications/EyeGuard.app/Contents/Resources/python/lib/python3.12/site-packages/nudenet/320n.onnx"

# classify <phrase>...  : stdin log lines -> "<timestamp> <phrase>" for known phrases only
classify() {
  awk -v phrases="$(IFS="|"; echo "$*")" '
    BEGIN { n = split(phrases, p, "|") }
    { ts = "-"
      if (match($0, /20[0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:]+/)) ts = substr($0, RSTART, RLENGTH)
      for (i = 1; i <= n; i++) if (p[i] != "" && index($0, p[i])) { print ts " " p[i]; break } }'
}

NAMES="list head hashes procs jobs power session-log deploy-log queue"

# Which fixed check was asked for. The caller's text is only compared; `name` is always one of our own words.
name=unknown
for n in $NAMES; do [ "${SSH_ORIGINAL_COMMAND-}" = "$n" ] && name=$n; done
# Dad's safeguard: every use is recorded on this machine before anything runs. No record, no check.
from=${SSH_CLIENT-${SSH_CONNECTION-}}; from=${from%% *}
case $from in ''|*[!0-9a-fA-F.:]*) from=unknown ;; esac
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $from $name" >> "$HOME/Library/Logs/eyeguard-server-checks.log" || { echo "cannot record this use; refusing" >&2; exit 73; }

case $name in
  list) printf '%s\n' $NAMES ;;
  head)
    git -c safe.directory="$LIVE" -C "$LIVE" rev-parse HEAD
    echo "changed files:"; git --no-optional-locks -c safe.directory="$LIVE" -C "$LIVE" status --porcelain ;;
  hashes)   # compare on the server with the published release manifest
    cd "$LIVE" || exit 1
    find eyeguard -maxdepth 1 -name '*.py' -exec shasum -a 256 {} +
    shasum -a 256 run_agent.py config.yaml eyeguard/clip_assets/text_features.npz models/clip_vision.onnx models/clip_meta.json "$NUDE" ;;
  procs)   # user, pid, start time and which monitor: only Python processes, and never their command line
    ps -axo user=,pid=,lstart=,command= | awk '$8 ~ /python[0-9.]*$/ {
      name = ""
      if ($0 ~ /\/run_agent\.py$/) name = "run_agent.py"
      else if ($9 == "-m" && ($10 == "eyeguard.session_watcher" || $10 == "eyeguard.deploy_watcher")) name = $10
      if (name != "") print $1, $2, $3, $4, $5, $6, $7, name }' ;;
  jobs)
    for j in com.eyeguard.sessionwatcher com.eyeguard.deploywatcher; do
      echo "== $j"; launchctl print "system/$j" 2>/dev/null | grep -E '^[[:space:]]*(state|runs|last exit code|pid) =' ; done ;;
  power) pmset -g log | awk '$4 == "Sleep" || $4 == "Wake" || $4 == "DarkWake" { print $1, $2, $3, $4 }' | tail -60; uptime ;;
  session-log) tail -n 2000 "$LIVE/logs/sessionwatcher.out.log" | classify \
      "sleep/wake watcher active" "HasPoweredOn" "sent LAN" "also reported" "direct report" "boot time reported" \
      "boot report rejected" "boot report failed" "new account(s) detected" "active console user is" "untrusted library loaded" \
      "debugger attached" "monitor agent is NOT running" "heartbeat network error" "check raised" "active, checking every" \
      "IORegisterForSystemPower failed" | tail -60 ;;
  deploy-log) tail -n 2000 "$LIVE/logs/deploywatcher.out.log" | classify \
      "GitHub API request failed" "deploying" "deployed" "waiting: the Mac is in a real sleep" "active, checking every" \
      "network error" "deploy step failed" "check raised" | tail -40 ;;
  queue) if [ -f "$LIVE/pending_uploads.jsonl" ]; then echo "pending uploads: $(wc -l < "$LIVE/pending_uploads.jsonl" | tr -d ' ')"; else echo "pending uploads: 0"; fi ;;
  *) echo "unknown check; ask for: list" >&2; exit 64 ;;
esac
