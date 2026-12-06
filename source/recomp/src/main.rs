//! vitarecomp <pcode.bin> <symbols.tsv> <outdir>
//! Writes outdir/f_NNN.c, vfuncs.h, table.c, skipped.tsv, stats.txt.
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Write};
use vitarecomp::*;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 4 {
        eprintln!("usage: vitarecomp <pcode.bin> <symbols.tsv> <outdir> [instructions-per-file]");
        std::process::exit(2);
    }
    let (pc, syms, outdir) = (&a[1], &a[2], &a[3]);
    let per_file: usize = a.get(4).and_then(|x| x.parse().ok()).unwrap_or(12000);
    fs::create_dir_all(outdir).unwrap();
    let mut stubs = HashSet::new();
    for l in fs::read_to_string(syms).unwrap_or_default().lines() {
        let c: Vec<&str> = l.split('\t').collect();
        if c.len() >= 3 && c[2] == "import_func" {
            if let Ok(v) = u32::from_str_radix(c[0].trim_start_matches("0x"), 16) {
                stubs.insert(v & !1);
            }
        }
    }
    let open = || Reader::new(BufReader::with_capacity(1 << 22, File::open(pc).expect("pcode.bin"))).expect("read pcode.bin");
    // pass 1: which functions are recompiled
    let mut r = open();
    let userops = r.userops.clone();
    let empty = HashMap::new();
    // eboot.elf next to the p-code folder (the project layout)
    let image = std::path::Path::new(pc).parent().and_then(|d| d.parent()).and_then(|d| Image::load(&d.join("eboot.elf")));
    if image.is_none() { eprintln!("note: no eboot.elf next to the p-code folder; some NEON instructions stay on the emulator"); }
    let probe = Emitter { image: image.as_ref(), userops: &userops, entries: &empty, stubs: &stubs };
    let mut entries: HashMap<u32, bool> = HashMap::new();
    let mut skipped: Vec<(u32, String, String)> = vec![];
    let mut total = 0usize;
    // mode each function is called in by direct calls: [ARM, Thumb] votes
    let mut votes: HashMap<u32, [u32; 2]> = HashMap::new();
    while let Some(f) = r.next_func().unwrap() {
        total += 1;
        let thumb = f.instrs.iter().find(|i| i.addr == f.entry).map(|i| i.thumb).unwrap_or(true);
        if stubs.contains(&f.entry) {
            entries.insert(f.entry, false);
            continue;
        }
        if let Some(im) = image.as_ref() {
            for i in &f.instrs {
                if let Some(m) = im.word(i.addr, i.thumb).and_then(|w| vitarecomp::call_mode(w, i.thumb)) {
                    for o in i.ops.iter().filter(|o| o.opc == vitarecomp::opc::CALL) {
                        votes.entry(o.ins[0].off as u32).or_default()[m as usize] += 1;
                    }
                }
            }
        }
        // ARM code that runs off its end: Thumb code read as ARM (a real ARM function ends in a branch)
        if !thumb && f.instrs.len() <= 8 && f.instrs.last().map(|i| !i.ops.iter().any(|o| matches!(o.opc, 4..=10))).unwrap_or(false) {
            votes.entry(f.entry).or_default()[1] += 1000;
        }
        match probe.check(&f) {
            Ok(()) => {
                entries.insert(f.entry, thumb);
            }
            Err(e) => skipped.push((f.entry, f.name.clone(), e)),
        }
    }
    // functions Ghidra decoded in the other mode than they're called in: not native, and listed for
    // Learn to decode again
    let mut misread = String::new();
    entries.retain(|e, th| {
        let v = votes.get(e).copied().unwrap_or_default();
        let wrong = !stubs.contains(e) && v[!*th as usize] > v[*th as usize];
        if wrong {
            misread += &format!("0x{:08X}\n", e | !*th as u32);
            skipped.push((*e, format!("FUN_{e:08x}"), "decoded in the wrong mode".into()));
        }
        !wrong
    });
    fs::write(format!("{outdir}/misread.txt"), &misread).unwrap();
    println!("misread {}", misread.lines().count());
    // pass 2: emit
    let em = Emitter { image: image.as_ref(), userops: &userops, entries: &entries, stubs: &stubs };
    let mut r = open();
    let (mut file_no, mut in_file, mut buf) = (0usize, 0usize, String::new());
    let head = "#include \"vrt.h\"\n#include \"vfuncs.h\"\n\n";
    let mut flush = |buf: &mut String, file_no: &mut usize| {
        if !buf.is_empty() {
            fs::write(format!("{outdir}/f_{:03}.c", *file_no), format!("{head}{buf}")).unwrap();
            *file_no += 1;
            buf.clear();
        }
    };
    let mut ninstr = 0usize;
    while let Some(f) = r.next_func().unwrap() {
        if !entries.contains_key(&f.entry) {
            continue;
        }
        // a giant function gets a file of its own (the build may have to compile it unoptimized)
        let giant = f.instrs.len() > 4000;
        if giant {
            flush(&mut buf, &mut file_no);
            in_file = 0;
        }
        em.emit(&f, &mut buf);
        in_file += f.instrs.len().max(1);
        ninstr += f.instrs.len();
        if giant || in_file >= per_file {
            flush(&mut buf, &mut file_no);
            in_file = 0;
        }
    }
    flush(&mut buf, &mut file_no);
    let mut ents: Vec<(&u32, &bool)> = entries.iter().collect();
    ents.sort();
    let mut h = String::from("#pragma once\n");
    let mut t = String::from("#include \"vrt.h\"\n#include \"vfuncs.h\"\nVHost vr_host;\nconst VFuncEntry vr_table[] = {\n");
    for (e, th) in &ents {
        h += &format!("void F_{:08x}(VCtx *c);\n", e);
        t += &format!("  {{0x{:08x}u, {}, F_{:08x}}},\n", e, **th as u8, e);
    }
    t += &format!("}};\nconst unsigned vr_table_count = {};\n", ents.len());
    fs::write(format!("{outdir}/vfuncs.h"), h).unwrap();
    fs::write(format!("{outdir}/table.c"), t).unwrap();
    let mut sk = File::create(format!("{outdir}/skipped.tsv")).unwrap();
    let mut reasons: HashMap<String, usize> = HashMap::new();
    for (e, n, why) in &skipped {
        writeln!(sk, "0x{e:08x}\t{n}\t{why}").unwrap();
        let key = why.split(": ").nth(1).unwrap_or(why).to_string();
        *reasons.entry(key).or_default() += 1;
    }
    let mut rs: Vec<_> = reasons.into_iter().collect();
    rs.sort_by(|a, b| b.1.cmp(&a.1));
    let mut st = format!(
        "functions {total}\nrecompiled {} ({} import stubs)\nskipped {} (run on the CPU emulator)\ninstructions {ninstr}\nfiles {file_no}\n\nskipped because:\n",
        entries.len(), stubs.len(), skipped.len()
    );
    for (k, v) in rs.iter().take(40) {
        st += &format!("  {v:7}  {k}\n");
    }
    fs::write(format!("{outdir}/stats.txt"), &st).unwrap();
    print!("{st}");
}
