#!/bin/bash
# Differential test of the recompiler against Dynarmic: neon_cases.s -> one ELF function per case
# (ARM and Thumb) -> Ghidra p-code -> vitarecomp -> C, run both from the same random registers.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"; SRC="$HERE/.."; T=${T:-/tmp/claude-1000/neontest}
mkdir -p $T/pcode $T/gh
python3 - "$HERE/neon_cases.s" $T <<'PY'
import sys
src=[l for l in open(sys.argv[1]).read().splitlines() if l and not l.startswith('.')]
out=['.syntax unified','.fpu neon-fp16','.text']
for i,l in enumerate(src):
    for mode in ('arm','thumb'):
        n=f't{i}_{mode[0]}'
        # each test function gets a 64-byte slot: ARM at 64*i, Thumb at 64*i + 32
        out+=['.balign 32',f'.{mode}',f'.globl {n}',f'.type {n},%function',f'{n}:']+['  '+x.strip() for x in l.split(';')]+['  bx lr']
open(sys.argv[2]+'/t.s','w').write('\n'.join(out)+'\n')
open(sys.argv[2]+'/cases.txt','w').write('\n'.join(src)+'\n')
PY
clang --target=armv7a-none-eabi -mfpu=neon-fp16 -c $T/t.s -o $T/t.o
ld.lld -m armelf --no-dynamic-linker -e 0 -Ttext=0x81000000 $T/t.o -o $T/eboot.elf
GHIDRA_HEADLESS_MAXMEM=4G JAVA_HOME=~/.local/opt/jdk-25.0.5+8 ~/.local/opt/ghidra_12.2_PUBLIC/support/analyzeHeadless $T/gh nt -import $T/eboot.elf -overwrite -processor ARM:LE:32:v7 -scriptPath "$SRC/../tools/ghidra" -postScript VitaExportPcode.java $T/pcode > $T/ghidra.log 2>&1
: > $T/syms.tsv; rm -rf $T/out
"$SRC/target/release/vitarecomp" $T/pcode/pcode.bin $T/syms.tsv $T/out > $T/recomp.log
(cd $T/out && clang -O1 -fPIC -fno-strict-aliasing -ffp-contract=off -w -I"$SRC/runtime" -c f_*.c table.c)
B="$SRC/vita3k/build"; D="$SRC/vita3k/external/dynarmic"
clang++ -std=c++20 -O1 -flto=thin -fuse-ld=lld -I"$SRC/runtime" -I"$D/src" -I"$D/externals/mcl/include" -I"$SRC/vita3k/external/fmt/include" "$HERE/neon_diff.cpp" $T/out/*.o -o $T/neon_diff \
  "$B/external/dynarmic/src/dynarmic/libdynarmic.a" "$B/external/dynarmic/externals/zydis/libZydis.a" "$B/external/dynarmic/externals/zydis/zycore/libZycore.a" "$B/external/dynarmic/externals/mcl/src/libmcl.a" "$B/external/fmt/libfmt.a" -lm
$T/neon_diff $T/eboot.elf $T/cases.txt ${TRIALS:-2000}
