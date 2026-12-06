#!/bin/bash
# smoke.sh <project dir> <out.jpg> [secs] [input script] [emu]: runs a game and makes a contact sheet of its screenshots
P="$1"; OUT="$2"; SECS="${3:-110}"; IN="${4:-30:start,40:cross,50:cross,60:cross,70:cross,80:cross}"
ID=$(basename "$P" | cut -d_ -f1); V="$(dirname "$0")/../source/vita3k/build/bin/Vita3K"; M=$(mktemp)
[ "$5" = emu ] || export VITA_RECOMP_LIB="$(readlink -f "$P")/recomp/libgame.so"
export VITA_RECOMP_MISSES="$(readlink -f "$P")/misses.txt"; [ "$5" = emu ] && unset VITA_RECOMP_MISSES
export VITA_HIDDEN=1 SDL_VIDEO_DRIVER=x11 SDL_AUDIO_DRIVER=${SDL_AUDIO_DRIVER:-dummy} # no window on screen
export SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT=0x0001/0x0001 # not the pad of someone playing something else
eval "$(python3 -c 'import json,sys,shlex
for k,v in json.load(open(sys.argv[1])).get("env",{}).items(): print("export",k+"="+shlex.quote(v))' "$P/project.json")"
VITA_AUTO_INPUT="$IN" VITA_SHOT_EVERY=10 timeout -k 10 "$SECS" "$V" --frontend sdl -r "$ID" 2>&1 | { head -c 20000000 > "${OUT%.jpg}.log"; cat > /dev/null; }; echo "$ID rc ${PIPESTATUS[0]} (124 = ran to the end)"
find ~/.local/share/Vita3K/screenshots -newer "$M" -type f | sort | tr '\n' '\0' | xargs -0 -r sh -c 'magick "$@" -resize 320x181 miff:- | magick montage - -tile 4x -geometry +1+1 "'"$OUT"'"' _; rm "$M"
