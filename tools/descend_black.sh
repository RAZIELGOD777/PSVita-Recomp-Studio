#!/bin/bash
# descend_black.sh <project dir> <TITLEID> <secs> <function addr>: from a function that fixes a black
# screen when its subtree runs on the emulator, follows direct callees down to the guilty one
P="$1"; ID="$2"; SECS="$3"; cur="${4,,}"; D="$(dirname "$0")"
lit() { "$D/test_black.sh" "$P" "$ID" "$SECS" "$1" | sed 's/.*brightness//' | tr ' ' '\n' | awk '$1>8{f=1} END{exit !f}'; }
while :; do
  f=$(grep -l "^void F_$cur(" "$P"/recomp/f_*.c)
  next=
  for x in $(awk -v k="^void F_$cur\\\\(" '$0~k{p=1} p{print} p&&/^}/{exit}' "$f" | grep -oE '\bF_[0-9a-f]{8}\(c\)' | grep -oE '[0-9a-f]{8}' | sort -u | grep -v "^$cur$"); do
    if lit "$(printf '%s-%08x' $x $((16#$x + 2)))"; then echo "$cur -> $x fixes it"; next=$x; break; else echo "$cur -> $x no"; fi
  done
  [ -z "$next" ] && { echo "RESULT $cur itself (or an indirect callee)"; break; }
  cur=$next
done
