#!/bin/bash
# batch_build.sh [project...]: decompiles and builds each project that has no libgame.so yet, one at a time
cd "$(dirname "$0")/.." || exit 1
[ $# -gt 0 ] || set -- Projects/*
for p in "$@"; do
  [ -f "$p/recomp/libgame.so" ] && continue
  s=$(date +%s)
  nice ./vita-recomp-studio --decompile "$p" > /dev/null 2>&1; d=$?
  nice ./vita-recomp-studio --build "$p" > "$p/logs/batch_build.log" 2>&1; b=$?
  echo "$(basename "$p") decompile=$d build=$b $(grep -hE '^recompiled|^Built|rror' "$p/logs/batch_build.log" | head -4 | tr '\n' ' ') $(( $(date +%s) - s ))s"
done
echo ALLDONE
