#!/usr/bin/env python3
"""PS Vita SELF (with plain, uncompressed segments) -> ARM ELF for Ghidra, plus names
for the imported/exported functions from the vitasdk NID database.
  vita_self2elf.py eboot.bin out.elf symbols.tsv <vita-headers/db>"""
import sys, struct, glob, yaml

src, out_elf, out_sym, dbdir = sys.argv[1:5]
d = open(src, 'rb').read()
if d[:4] == b'SCE\0':
    elf_off, phdr_off, seginfo_off = (struct.unpack_from('<Q', d, o)[0] for o in (0x40, 0x48, 0x58))
else:
    elf_off, phdr_off, seginfo_off = 0, struct.unpack_from('<I', d, 28)[0], None
eh = bytearray(d[elf_off:elf_off + 52])
phnum = struct.unpack_from('<H', eh, 44)[0]
segs = []
for i in range(phnum):
    p = list(struct.unpack_from('<8I', d, phdr_off + i * 32))
    if seginfo_off is not None:
        o, ln, comp, enc = struct.unpack_from('<QQQQ', d, seginfo_off + i * 32)
        if comp != 1 or enc != 2: sys.exit(f'segment {i}: compressed={comp} encrypted={enc} - needs a decrypted eboot')
    else:
        o, ln = p[1], p[4]
    segs.append((p, d[o:o + ln]))

# module info: e_entry = (segment index << 30) | offset in that segment
ent = struct.unpack_from('<I', eh, 24)[0]
mseg, moff = ent >> 30, ent & 0x3fffffff
base = segs[mseg][0][2]
seg0 = segs[0][1]; seg0_va = segs[0][0][2]
def rd(va, n):
    for p, b in segs:
        if p[2] <= va < p[2] + len(b): return b[va - p[2]: va - p[2] + n]
    return None
def u32(va): v = rd(va, 4); return struct.unpack('<I', v)[0] if v and len(v) == 4 else 0
def cstr(va):
    out = b''
    while va and len(out) < 256:
        c = rd(va, 1)
        if not c or c == b'\0': break
        out += c; va += 1
    return out.decode('latin1')
mi = base + moff
name = rd(mi + 4, 27).split(b'\0')[0].decode('latin1')
f = lambda off: u32(mi + off)
exp_top, exp_end, imp_top, imp_end = f(36), f(40), f(44), f(48)
mod_start, mod_stop = f(68), f(72)
# these are offsets from the start of the module's first segment
mod_start = seg0_va + mod_start if 0 < mod_start < 0x40000000 else 0
mod_stop = seg0_va + mod_stop if 0 < mod_stop < 0x40000000 else 0

# NID -> name from the vitasdk database (every firmware folder; later ones win)
nids = {}
for y in sorted(glob.glob(dbdir + '/**/*.yml', recursive=True)):
    try: doc = yaml.safe_load(open(y))
    except Exception: continue
    for mod in (doc or {}).get('modules', {}).values():
        for lib in (mod.get('libraries') or {}).values():
            for k in ('functions', 'variables'):
                for nm, nid in (lib.get(k) or {}).items(): nids[int(nid)] = nm

rows = []
def sym(addr, nm, kind): rows.append((addr, nm, kind))
# imports
va = base + imp_top; known = unk = 0
while va < base + imp_end:
    size = struct.unpack('<H', rd(va, 2))[0]
    if size == 0x34:
        nfunc, nvar = struct.unpack('<HH', rd(va + 6, 4)); libname = cstr(u32(va + 20))
        fnid, fent, vnid, vent = u32(va + 28), u32(va + 32), u32(va + 36), u32(va + 40)
    elif size == 0x24:
        nfunc, nvar = struct.unpack('<HH', rd(va + 6, 4)); libname = cstr(u32(va + 16))
        fnid, fent, vnid, vent = u32(va + 20), u32(va + 24), u32(va + 28), u32(va + 32)
    else:
        break
    for i in range(nfunc):
        n = u32(fnid + 4 * i); a = u32(fent + 4 * i)
        nm = nids.get(n)
        if nm: known += 1
        else: unk += 1; nm = f'{libname}_{n:08X}'
        sym(a, nm, 'import_func')
    for i in range(nvar):
        n = u32(vnid + 4 * i); a = u32(vent + 4 * i)
        sym(a, nids.get(n) or f'{libname}_var_{n:08X}', 'import_var')
    va += size
# exports (module_start etc)
va = base + exp_top
while va < base + exp_end:
    size = struct.unpack('<H', rd(va, 2))[0]
    if size < 0x20: break
    nfunc, nvar = struct.unpack('<HH', rd(va + 6, 4))
    nidt, entt = u32(va + 24), u32(va + 28)
    for i in range(nfunc):
        n = u32(nidt + 4 * i); a = u32(entt + 4 * i)
        sym(a & ~1, {0x935CD196: 'module_start', 0x79F8E492: 'module_stop', 0x913482A9: 'module_exit'}.get(n) or nids.get(n) or f'export_{n:08X}', 'export_func')
    va += size
if mod_start: sym(mod_start & ~1, 'module_start', 'entry')
if mod_stop: sym(mod_stop & ~1, 'module_stop', 'entry')

# a plain ELF: header, program headers, then each segment on a 4 KB boundary
struct.pack_into('<H', eh, 16, 2)                            # ET_EXEC (was ET_SCE_EXEC 0xFE00)
struct.pack_into('<I', eh, 24, (mod_start or seg0_va) & ~1)  # entry: module_start
struct.pack_into('<III', eh, 28, 52, 0, struct.unpack_from('<I', eh, 36)[0])  # phoff, shoff=0, flags kept
struct.pack_into('<HHHHHH', eh, 40, 52, 32, phnum, 40, 0, 0)  # ehsize, phentsize, phnum, shentsize, shnum, shstrndx
off = 0x1000; phs = bytearray(); body = []
for p, b in segs:
    p = list(p); p[0] = 1; p[1] = off; p[4] = len(b)
    phs += struct.pack('<8I', *p); body.append((off, b))
    off = (off + len(b) + 0xfff) & ~0xfff
img = bytearray(off)
img[0:52] = eh; img[52:52 + len(phs)] = phs
for o, b in body: img[o:o + len(b)] = b
open(out_elf, 'wb').write(img)
with open(out_sym, 'w') as fo:
    for a, nm, k in sorted(set(rows)): fo.write(f'0x{a:08X}\t{nm}\t{k}\n')
print(f'module "{name}"  module_start=0x{mod_start:08X}  imports named {known}, unknown {unk}  symbols {len(set(rows))}')
