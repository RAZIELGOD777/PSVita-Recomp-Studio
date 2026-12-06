#!/bin/bash
# test_black.sh <project dir> <TITLEID> <secs> <range list>...: for each VITA_RECOMP_OFF list ("" = all native), is the screen black?
P="$1"; ID="$2"; SECS="$3"; shift 3
V="$(dirname "$0")/../source/vita3k/build/bin/Vita3K"; W=$(mktemp -d)
for r in "$@"; do
  touch "$W/mark"
  VITA_SHOT_EVERY=10 VITA_RECOMP_OFF="$r" VITA_RECOMP_LIB="$P/recomp/libgame.so" timeout -k 10 "$SECS" "$V" --frontend sdl -r "$ID" > "$W/run.log" 2>&1
  find ~/.local/share/Vita3K/screenshots -newer "$W/mark" -type f | sort | while IFS= read -r f; do magick "$f" -colorspace Gray -format '%[fx:int(mean*255)] ' info:; done | { read -r m; echo "off '$r': brightness $m"; }
done
