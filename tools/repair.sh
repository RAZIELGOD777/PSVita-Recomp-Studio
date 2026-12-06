#!/bin/bash
# repair.sh <project>...: full decompile again, then Learn for misread functions (builds too)
D="$(readlink -f "$(dirname "$0")/..")"
for P in "$@"; do P="$(readlink -f "$P")"; n=$(basename "$P")
  nice "$D/vita-recomp-studio" --decompile "$P" > /dev/null 2>&1; echo "$n decompile=$?"
  r=$("$D/tools/relearn.sh" "$P"); echo "$r"
  case "$r" in *Built*) ;; *) nice "$D/vita-recomp-studio" --build "$P" > "$P/logs/batch_build.log" 2>&1; echo "$n build=$? $(grep -hE '^recompiled|^Built|rror' "$P/logs/batch_build.log" | head -3 | tr '\n' ' ')";; esac
done
