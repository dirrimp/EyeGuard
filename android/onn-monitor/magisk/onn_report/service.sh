#!/system/bin/sh
# EyeGuard Onn, Phase C (docs/ONN-PHASE-C-ROOT-FACTS.md). Runs as root from Magisk at boot, then every 5 minutes.
# Writes ONE small file, root_facts.json, into the app's own external folder. NO network code, NO secrets, no file CONTENTS:
# only module ids, short hashes, uid:policy pairs and one property value. The app (never root) reads it and forwards it.
# Paths and tools are overridable (EG_*) so tests/test_onn_report_module.py can run this script on a Mac with fake data.
MODROOT=${EG_MODROOT:-/data/adb/modules}
OUTDIR=${EG_OUTDIR:-/sdcard/Android/data/com.eyeguard.onn/files}
OUT=$OUTDIR/root_facts.json
SHA=${EG_SHA256:-sha256sum}
MAGISK=${EG_MAGISK:-magisk}
GETPROP=${EG_GETPROP:-/system/bin/getprop}
NOW=${EG_NOW:-date}
LOOP=${EG_LOOP:-1}
SLEEP=${EG_SLEEP:-300}

# hash of everything in one module that defines what it does; flags (disable/remove/update) are reported separately.
mod_hash() {
  ( cd "$1" && find . -type f ! -name disable ! -name remove ! -name update ! -name '*.log' | LC_ALL=C sort | while read -r f; do
      printf '%s ' "$f"; $SHA "$f" | cut -d' ' -f1
    done ) | $SHA | cut -c1-16
}

collect() {
  mods=""
  for d in "$MODROOT"/*/; do
    [ -d "$d" ] || continue
    id=$(basename "$d")
    case "$id" in *[!A-Za-z0-9._-]*|"") id="invalid" ;; esac
    flag=""
    [ -e "$d/disable" ] && flag="${flag}:disabled"
    [ -e "$d/remove" ] && flag="${flag}:remove"
    h=$(mod_hash "$d")
    mods="${mods}${mods:+,}\"${id}:${h}${flag}\""
  done
  su=""
  for row in $($MAGISK --sqlite "select uid,policy from policies order by uid" 2>/dev/null | tr -d '\r'); do
    u=$(printf '%s' "$row" | sed -n 's/^uid=\([0-9]*\)[,|]policy=\([0-9]*\)$/\1:\2/p')
    [ -n "$u" ] && su="${su}${su:+,}\"${u}\""
  done
  vd=$($GETPROP vendor.media.c2.vdec.margin 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-32)
  printf '{"v":1,"generated_at":%s,"modules":[%s],"su":[%s],"vdec_margin":"%s"}\n' "$($NOW +%s)" "$mods" "$su" "$vd"
}

while :; do
  if [ -d "$OUTDIR" ]; then
    collect > "$OUT.tmp" && chmod 664 "$OUT.tmp" && \
      { o=$(stat -c '%u:%g' "$OUTDIR" 2>/dev/null) && chown "$o" "$OUT.tmp" 2>/dev/null; true; } && mv -f "$OUT.tmp" "$OUT"
  fi
  [ "$LOOP" = 1 ] || break
  sleep "$SLEEP"
done
