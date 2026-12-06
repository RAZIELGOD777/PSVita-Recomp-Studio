#!/bin/bash
# bisect_black.sh <project dir> <TITLEID> [secs]: finds the recompiled function whose native code
# leaves the screen black (the game shows something when everything runs on the emulator).
# Ranges of functions run on the emulator via VITA_RECOMP_OFF; a run is good if any screenshot
# taken in the first <secs> seconds is not black.
P="$1"; ID="$2"; SECS="${3:-42}"
V="$(dirname "$0")/../source/vita3k/build/bin/Vita3K"
W=$(mktemp -d)
bad() {
  touch "$W/mark"
  VITA_SHOT_EVERY=10 VITA_RECOMP_OFF="$1" VITA_RECOMP_LIB="$P/recomp/libgame.so" timeout -k 10 "$SECS" "$V" --frontend sdl -r "$ID" > "$W/run.log" 2>&1
  local lit=0 f
  while IFS= read -r f; do
    m=$(magick "$f" -colorspace Gray -format '%[fx:int(mean*255)]' info: 2>/dev/null)
    [ "${m:-0}" -gt 8 ] && lit=1
  done < <(find ~/.local/share/Vita3K/screenshots -newer "$W/mark" -type f)
  echo $((1 - lit))
}
read lo hi < <(awk -F'\t' 'NR>0 && $1 ~ /^[0-9a-f]+$/ {a=strtonum("0x"$1); if(!mn||a<mn)mn=a; if(a>mx)mx=a} END{printf "%d %d\n", mn, mx+2}' "$P/symbols.tsv" 2>/dev/null)
[ -z "$lo" ] || [ "$lo" = 0 ] && { lo=$((16#81000000)); hi=$((16#82000000)); }
echo "none off: bad=$(bad '')"
echo "all off:  bad=$(bad "$(printf '%08X-%08X' $lo $hi)")"
while [ $((hi - lo)) -gt 2 ]; do
  mid=$(( (lo + (hi - lo) / 2) & ~1 ))
  a=$(printf '%08X-%08X' $lo $mid); b=$(printf '%08X-%08X' $mid $hi)
  if [ "$(bad "$a")" = 0 ]; then hi=$mid; echo "off $a fixes it"
  elif [ "$(bad "$b")" = 0 ]; then lo=$mid; echo "off $b fixes it"
  else echo "neither half alone fixes it: $a / $b"; break; fi
done
printf 'RESULT %08X-%08X\n' $lo $hi
find "$W" -mindepth 1 -delete; rmdir "$W"
