#!/usr/bin/env bash
# Install / update the Find My cross-check on the G11 from this repo checkout (after Dad merged the PR).
# Run ON the G11 as the stack user. Safe to re-run.
#   deploy/g11_findmy_install.sh --dry-run   show what would change, change nothing
#   deploy/g11_findmy_install.sh             back up, copy, build the venv from pinned packages, add one cron line
# Installs only: eyeguard/{__init__,findmy_watcher,net}.py, g11/findmy/{config.yaml,requirements.txt} -> $FM_DIR
# (default /opt/kev/findmy); data (Apple login, session) goes to $DATA_DIR, mode 700. Never reads or prints it.
set -euo pipefail
DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FM_DIR="${FM_DIR:-/opt/kev/findmy}"
DATA_DIR="${DATA_DIR:-/opt/kev/findmy-data}"
CRONTAB_CMD="${CRONTAB_CMD:-crontab}"
PYTHON="${PYTHON:-/usr/bin/python3}"
SKIP_VENV="${SKIP_VENV:-0}"
say() { printf '%s\n' "$*"; }
die() { printf 'g11_findmy_install: %s\n' "$*" >&2; exit 1; }
FILES="eyeguard/__init__.py:eyeguard/__init__.py eyeguard/findmy_watcher.py:eyeguard/findmy_watcher.py eyeguard/net.py:eyeguard/net.py g11/findmy/config.yaml:config.yaml g11/findmy/requirements.txt:requirements.txt"
CRON_LINE="$(sed "s|/opt/kev/findmy-data|$DATA_DIR|g; s|/opt/kev/findmy\([/ ]\)|$FM_DIR\1|g" "$REPO/deploy/g11-findmy.cron" | sed '/^$/d' | head -n1)"
TS="$(date +%Y%m%dT%H%M%S)"
changed=()
say "Files:"
for pair in $FILES; do
  src="$REPO/${pair%%:*}"; dest="$FM_DIR/${pair##*:}"
  [ -f "$src" ] || die "${pair%%:*} not found (run from a full checkout)"
  if [ ! -f "$dest" ]; then say "  NEW      $dest"; changed+=("$src|$dest"); elif ! cmp -s "$src" "$dest"; then say "  CHANGED  $dest"; changed+=("$src|$dest"); else say "  same     $dest"; fi
done
CUR="$($CRONTAB_CMD -l 2>/dev/null || true)"
NEWCRON="$(printf '%s\n' "$CUR" | grep -v -e 'eyeguard.findmy_watcher' | sed '/^$/d' || true)"
NEWCRON="$(printf '%s\n%s\n' "$NEWCRON" "$CRON_LINE" | sed '/^$/d')"
if [ "$(printf '%s\n' "$CUR" | sed '/^$/d')" = "$NEWCRON" ]; then say "Cron: same"; else say "Cron: add/replace the one Find My line (other lines untouched)"; fi
if [ "$DRY" = 1 ]; then say "(dry run: nothing changed)"; exit 0; fi
mkdir -p "$FM_DIR/eyeguard" "$DATA_DIR"; chmod 700 "$DATA_DIR"
if [ "${#changed[@]}" -gt 0 ]; then
  BK="$FM_DIR/backup-$TS"; mkdir -p "$BK"; chmod 700 "$BK"
  for c in "${changed[@]}"; do
    IFS='|' read -r src dest <<<"$c"
    [ -f "$dest" ] && cp -p "$dest" "$BK/$(basename "$dest")"
    install -m 0644 "$src" "$dest.new" && mv -f "$dest.new" "$dest"
  done
  say "Backed up replaced files to $BK"
fi
if [ "$SKIP_VENV" != 1 ]; then
  [ -x "$FM_DIR/venv/bin/python" ] || "$PYTHON" -m venv "$FM_DIR/venv"
  "$FM_DIR/venv/bin/pip" install --quiet --disable-pip-version-check -r "$FM_DIR/requirements.txt"
  "$FM_DIR/venv/bin/python" -c "import sys; sys.path.insert(0, '$FM_DIR'); import eyeguard.findmy_watcher" || die "the installed watcher does not import; cron not changed"
fi
printf '%s\n' "$NEWCRON" | $CRONTAB_CMD -
say "Done. First login (once, in a real terminal):"
say "  cd $FM_DIR && venv/bin/python -m eyeguard.findmy_watcher --setup --config $FM_DIR/config.yaml"
