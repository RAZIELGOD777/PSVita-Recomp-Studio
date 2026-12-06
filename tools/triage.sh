#!/bin/bash
# triage.sh <out dir>: waits for batch_build.sh, then smoke-tests every built game natively and on the emulator (hidden windows)
cd "$(dirname "$0")/.." || exit 1
O="$1"; mkdir -p "$O"
I="30:start,40:cross,50:cross,60:cross,70:cross,80:cross,90:cross,100:cross,110:start,120:cross"
while pgrep -f 'tools/batch_build[.]sh' > /dev/null; do sleep 10; done
for p in Projects/*; do
  [ -f "$p/recomp/libgame.so" ] || { echo "$(basename "$p") not built"; continue; }
  id=$(basename "$p" | cut -d_ -f1)
  tools/smoke.sh "$p" "$O/${id}_n.jpg" 140 "$I" | sed 's/^/native /'
  tools/smoke.sh "$p" "$O/${id}_e.jpg" 140 "$I" emu | sed 's/^/emu    /'
done
