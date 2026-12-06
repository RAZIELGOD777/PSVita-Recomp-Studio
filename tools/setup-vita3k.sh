#!/bin/bash
# PSVita Recomp Studio: downloads Vita3K at the version the Studio was made for, applies the Studio's
# changes (tools/vita3k-recomp.patch: the recompiled-code CPU, scripted input, ...) and builds it into
# source/vita3k/build/bin/Vita3K. Needs git, cmake, ninja, clang, lld and Qt 6.11+ (see README).
#   tools/setup-vita3k.sh            (JOBS=8 tools/setup-vita3k.sh limits the parallel compiles)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$HERE/source/vita3k"
COMMIT=21bce6ca8eb35af5c57e9799a90a02e6185b82ae
PATCH="$HERE/tools/vita3k-recomp.patch"
# the patched CPU includes the Studio's runtime header (source/runtime/vrt.h)
[ -f "$HERE/source/runtime/vrt.h" ] || { echo "$HERE/source/runtime/vrt.h is missing: run this from the complete Studio folder." >&2; exit 1; }
if [ ! -d "$V/.git" ]; then
  git clone https://github.com/Vita3K/Vita3K.git "$V"
fi
cd "$V"
if ! git cat-file -e "$COMMIT^{commit}" 2>/dev/null; then git fetch origin; fi
if git apply --reverse --check "$PATCH" 2>/dev/null; then
  echo "== the Studio's changes are already applied"
else
  git checkout --quiet --force "$COMMIT"
  git submodule update --init --recursive
  git apply "$PATCH"
  echo "== applied the Studio's changes to Vita3K ${COMMIT:0:10}"
fi
git submodule update --init --recursive
CC=clang CXX=clang++ cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DUSE_DISCORD_RICH_PRESENCE=OFF
cmake --build build ${JOBS:+-j "$JOBS"}
echo "== built $V/build/bin/Vita3K"
