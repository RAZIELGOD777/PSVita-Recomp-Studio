#!/bin/bash
# stackdump.sh <project> <at secs> [input]: runs a game natively (hidden), then core-dumps it and prints the
# stacks of the threads inside recompiled code
P="$(readlink -f "$1")"; ID=$(basename "$P" | cut -d_ -f1); V="$(dirname "$0")/../source/vita3k/build/bin/Vita3K"
export VITA_HIDDEN=1 SDL_VIDEO_DRIVER=x11 SDL_AUDIO_DRIVER=dummy VITA_AUTO_INPUT="$3" VITA_RECOMP_LIB="$P/recomp/libgame.so"
"$V" --frontend sdl -r "$ID" > /dev/null 2>&1 & p=$!
sleep "$2"; kill -ABRT $p; sleep 8; kill -KILL $p 2>/dev/null; wait $p 2>/dev/null; sleep 3
C=$(mktemp); coredumpctl dump $p -o "$C" > /dev/null 2>&1
gdb -q -batch -iex 'set debuginfod enabled off' -ex 'set pagination off' -ex 'thread apply all bt 24' "$V" "$C" 2>/dev/null | sed -E 's/ from \/.*//; s/0x0000[0-9a-f]+ in //' | awk '/^Thread/{if(k)print b; b=$0; k=0; next} {b=b "\n" $0} /F_8/{k=1} END{if(k)print b}' | cut -c1-110
rm "$C"
