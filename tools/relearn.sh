#!/bin/bash
# relearn.sh <project dir>...: finds functions Ghidra decoded in the wrong mode and, if there are any,
# runs Learn (decode again + rebuild) with them and the recorded misses
D="$(readlink -f "$(dirname "$0")/..")"; T=$(mktemp -d)
for P in "$@"; do P="$(readlink -f "$P")"; [ -f "$P/pcode/pcode.bin" ] || continue
  ln -sfn "$P" "$T/p"
  "$D/source/target/release/vitarecomp" "$P/pcode/pcode.bin" "$P/symbols.tsv" "$T/out" > "$T/log" 2>&1 || { echo "$(basename "$P"): recompiler failed"; continue; }
  n=$(grep -c . "$T/out/misread.txt")
  [ "$n" = 0 ] && { echo "$(basename "$P"): no misreads"; continue; }
  cp "$T/out/misread.txt" "$P/recomp/misread.txt"
  r=$("$D/vita-recomp-studio" --learn "$P" 2>&1 | grep -E 'VitaAddSeeds: added|^recompiled|Built|rror' | tr '\n' ' ')
  echo "$(basename "$P"): $n misreads; $r; left $(grep -c . "$P/recomp/misread.txt")"
done
find "$T" -mindepth 1 -delete; rmdir "$T"
