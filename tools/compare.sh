#!/bin/bash
# compare.sh <out dir> <TITLEID>...: native (top) vs emulator (bottom) contact sheets
D="$(dirname "$0")"; O="$1"; shift; I="${INPUT:-30:start,40:cross,50:cross,60:cross,70:cross,80:cross,90:cross}"; T="${SECS:-95}"
for g in "$@"; do P=$(echo "$D"/../Projects/${g}_*); "$D/smoke.sh" "$P" $O/${g}_n.jpg $T "$I"; "$D/smoke.sh" "$P" $O/${g}_e.jpg $T "$I" emu
magick $O/${g}_n.jpg $O/${g}_e.jpg -bordercolor red -border 2 -append -resize 900x $O/${g}_cmp.jpg
for m in n e; do grep -ahE 'game aborts|exited with code|Unhandled C\+\+' $O/${g}_$m.log | head -2 | cut -c1-200; done; done
