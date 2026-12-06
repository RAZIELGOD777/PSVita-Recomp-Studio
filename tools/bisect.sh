#!/bin/bash
# bisect.sh crash|black|log <project dir> <secs> [log regex]: finds the recompiled function whose native code
# crashes the game / leaves the screen black / makes a log line appear, then follows direct callees down
MODE="$1"; P="$(readlink -f "$2")"; SECS="$3"; RX="$4"; ID=$(basename "$P" | cut -d_ -f1)
V="$(dirname "$0")/../source/vita3k/build/bin/Vita3K"; W=$(mktemp -d)
export VITA_HIDDEN=1 SDL_VIDEO_DRIVER=x11 SDL_AUDIO_DRIVER=dummy SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT=0x0001/0x0001
eval "$(python3 -c 'import json,sys,shlex
for k,v in json.load(open(sys.argv[1])).get("env",{}).items(): print("export",k+"="+shlex.quote(v))' "$P/project.json")"
bad() { # $1 = VITA_RECOMP_OFF list: 1 if the bug shows
  touch "$W/mark"; local b=0 lit=0
  VITA_SHOT_EVERY=10 VITA_RECOMP_OFF="$1" VITA_RECOMP_LIB="$P/recomp/libgame.so" timeout -k 5 "$SECS" "$V" --frontend sdl -r "$ID" > "$W/run.log" 2>&1
  local rc=$?
  case "$MODE" in
  crash) [ $rc -ne 124 ] && b=1 ;;
  log) grep -aqE "$RX" "$W/run.log" && b=1 ;;
  black) while IFS= read -r f; do m=$(magick "$f" -colorspace Gray -format '%[fx:int(mean*255)]' info:); [ "${m:-0}" -gt 8 ] && lit=1; done < <(find ~/.local/share/Vita3K/screenshots -newer "$W/mark" -type f); b=$((1 - lit)) ;;
  esac
  : > "$W/run.log"; echo $b
}
rg() { printf '%08X-%08X' "$1" "$2"; }
read lo hi < <(grep -ohE "F_[0-9a-f]{8}" "$P/recomp/table.c" | sed 's/F_//' | sort | sed -n '1p;$p' | while read x; do echo $((16#$x)); done | tr '\n' ' ')
hi=$((hi + 2)); echo "none off: bad=$(bad '')"
[ "$(bad "$(rg $lo $hi)")" = 0 ] || { echo "still bad with everything on the emulator: not a recompiler bug (or needs a longer run)"; exit 1; }
off=
while [ $((hi - lo)) -gt 2 ]; do
  mid=$(( (lo + (hi - lo) / 2) & ~1 ))
  if [ "$(bad "$off$(rg $lo $mid)")" = 0 ]; then hi=$mid
  elif [ "$(bad "$off$(rg $mid $hi)")" = 0 ]; then lo=$mid
  else off="$off$(rg $mid $hi),"; hi=$mid; echo "both halves matter: keeping $off off"; fi
  echo "$(date +%T) now $(rg $lo $hi)"
done
cur=$(printf '%08x' $lo); echo "TOP $cur (also off: ${off:-nothing})"
while :; do
  f=$(grep -l "^void F_$cur(" "$P"/recomp/f_*.c); next=
  for x in $(awk -v k="^void F_$cur\\\\(" '$0~k{p=1} p{print} p&&/^}/{exit}' "$f" | grep -oE '\bF_[0-9a-f]{8}\(c\)' | grep -oE '[0-9a-f]{8}' | sort -u | grep -v "^$cur$"); do
    [ "$(bad "$off$(rg $((16#$x)) $((16#$x + 2)))")" = 0 ] && { echo "$cur -> $x"; next=$x; break; }
  done
  [ -z "$next" ] && { echo "RESULT $cur itself (or an indirect callee)"; break; }
  cur=$next
done
find "$W" -mindepth 1 -delete; rmdir "$W"
