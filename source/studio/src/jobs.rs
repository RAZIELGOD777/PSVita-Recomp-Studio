//! Background jobs of the PSVita Recomp Studio: import a VPK, decompile with Ghidra, recompile
//! to C and build the native library, play with the Vita3K-based runtime, learn from misses.

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Info,
    Ok,
    Warn,
    Err,
}

pub enum Msg {
    Line(String, Kind),
    Progress(f32),
    Done(Result<PathBuf, String>),
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// The Studio folder: the binary sits in it, next to tools/, source/ and Projects/
pub fn studio_dir() -> PathBuf {
    let exe = std::env::current_exe().ok().and_then(|p| crate::plat::real(&p).ok());
    if let Some(d) = exe.as_ref().and_then(|p| p.parent()) {
        if d.join("tools").exists() {
            return d.to_path_buf();
        }
    }
    home().join("N64 Recomp Studio").join("PSVita Recomp Studio")
}
pub fn tools() -> PathBuf {
    studio_dir().join("tools")
}
pub fn runtime_include() -> PathBuf {
    studio_dir().join("source").join("runtime")
}
pub fn vita3k() -> PathBuf {
    studio_dir().join("source/vita3k/build/bin/Vita3K")
}
pub fn vitarecomp() -> PathBuf {
    studio_dir().join(if cfg!(windows) { "source/target/release/vitarecomp.exe" } else { "source/target/release/vitarecomp" })
}
pub fn vita3k_data() -> PathBuf {
    home().join(".local/share/Vita3K/Vita3K")
}
pub fn nid_db() -> PathBuf {
    home().join(".cache/vita/vita-headers/db")
}
/// newest folder in `dir` whose name starts with `prefix` and that holds `marker`
fn newest_in(dir: &Path, prefix: &str, marker: &str) -> Option<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(prefix)) && p.join(marker).exists()).collect();
    v.sort();
    v.pop()
}
/// Ghidra 12+: GHIDRA_HOME / GHIDRA_INSTALL_DIR, else the newest ~/.local/opt/ghidra_*, /opt/ghidra*, or the distro package
pub fn ghidra_home() -> PathBuf {
    let marker = &format!("support/{}", crate::plat::HEADLESS);
    for v in ["GHIDRA_HOME", "GHIDRA_INSTALL_DIR"] {
        if let Some(d) = std::env::var_os(v).map(PathBuf::from).filter(|d| d.join(marker).exists()) {
            return d;
        }
    }
    crate::plat::ghidra_dirs().into_iter().next()
        .or_else(|| newest_in(&home().join(".local/opt"), "ghidra_", marker))
        .or_else(|| newest_in(Path::new("/opt"), "ghidra", marker))
        .or_else(|| Some(PathBuf::from("/usr/share/ghidra")).filter(|d| d.join(marker).exists()))
        .or_else(|| Some(PathBuf::from("/opt/ghidra")).filter(|d| d.join(marker).exists()))
        .unwrap_or_else(|| home().join(".local/opt/ghidra"))
}
/// a JDK for Ghidra: JAVA_HOME, else the newest ~/.local/opt/jdk-*; None = the system's java
pub fn java_home() -> Option<PathBuf> {
    std::env::var_os("JAVA_HOME").map(PathBuf::from).filter(|d| d.join("bin/java").exists() || d.join("bin/java.exe").exists())
        .or_else(|| newest_in(&home().join(".local/opt"), "jdk", "bin/java"))
}
/// Ghidra's memory: 20 GB, or half of this PC's memory when that is less
fn ghidra_maxmem() -> String {
    let kb = std::fs::read_to_string("/proc/meminfo").ok()
        .and_then(|t| t.lines().find(|l| l.starts_with("MemTotal:")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()));
    let gb = kb.map(|k| (k / 1024 / 1024 / 2).clamp(2, 20)).unwrap_or(8);
    format!("{gb}G")
}
/// the vitasdk NID database (names of the system functions): fetched with git the first time
fn ensure_nid_db(tx: &Sender<Msg>) -> Result<(), String> {
    if nid_db().exists() {
        return Ok(());
    }
    let dir = nid_db().parent().unwrap().to_path_buf();
    let _ = tx.send(Msg::Line("Downloading the vitasdk function names (vita-headers, once)".into(), Kind::Info));
    let _ = std::fs::create_dir_all(dir.parent().unwrap());
    let ok = crate::plat::cmd("git").args(["clone", "--depth", "1", "https://github.com/vitasdk/vita-headers.git"]).arg(&dir)
        .stdin(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    if !ok || !nid_db().exists() {
        return Err("Could not download vita-headers (needs git and the internet).".into());
    }
    Ok(())
}

pub fn read_info(p: &Path) -> Option<serde_json::Value> {
    serde_json::from_str(&std::fs::read_to_string(p.join("project.json")).ok()?).ok()
}

/// What the project has done so far
#[derive(Clone, Copy, Default)]
pub struct State {
    pub imported: bool,
    pub decompiled: bool,
    pub built: bool,
    pub misses: usize,
}
pub fn state(p: &Path) -> State {
    let misses = std::fs::read_to_string(p.join("misses.txt")).map(|s| s.lines().filter(|l| !l.trim().is_empty()).count()).unwrap_or(0);
    State {
        imported: p.join("eboot.bin").exists(),
        decompiled: p.join("pcode/pcode.bin").exists(),
        built: p.join("recomp/libgame.so").exists(),
        misses,
    }
}

fn safe_name(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    let mut out = String::new();
    for c in t.trim_matches('_').chars() {
        if c == '_' && out.ends_with('_') {
            continue;
        }
        out.push(c);
    }
    out.chars().take(48).collect()
}

/// Reads TITLE and TITLE_ID from a param.sfo
pub fn parse_sfo(d: &[u8]) -> Option<(String, String)> {
    if d.len() < 20 || &d[0..4] != b"\0PSF" {
        return None;
    }
    let u32le = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as usize;
    let u16le = |o: usize| u16::from_le_bytes(d[o..o + 2].try_into().unwrap()) as usize;
    let (keys, data, n) = (u32le(8), u32le(12), u32le(16));
    let (mut title, mut id) = (String::new(), String::new());
    for i in 0..n {
        let e = 20 + i * 16;
        let kname: String = d[keys + u16le(e)..].iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
        let (len, off) = (u32le(e + 4), u32le(e + 12));
        let v = String::from_utf8_lossy(&d[data + off..data + off + len]).trim_end_matches('\0').to_string();
        match kname.as_str() {
            "TITLE" => title = v,
            "TITLE_ID" => id = v,
            _ => {}
        }
    }
    Some((title, id))
}

fn unzip_one(vpk: &Path, name: &str) -> Result<Vec<u8>, String> {
    // an installed game folder (ux0:app/<TITLEID>) works as well as a VPK
    if vpk.is_dir() {
        return std::fs::read(vpk.join(name)).map_err(|e| format!("{name} in {}: {e}", vpk.display()));
    }
    // Windows has no unzip; Python is needed there anyway
    let out = if cfg!(windows) {
        crate::plat::cmd(crate::plat::PYTHON)
            .args(["-I", "-c", "import sys,zipfile; sys.stdout.buffer.write(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]))"])
            .arg(vpk).arg(name).output()
    } else {
        crate::plat::cmd("unzip").arg("-p").arg(vpk).arg(name).output()
    }.map_err(|e| format!("unzip: {e}"))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err(format!("{name} isn't in {}", vpk.display()));
    }
    Ok(out.stdout)
}

/// Runs a command, sending its output lines to the log
fn run_logged(mut cmd: Command, tx: &Sender<Msg>, log: &Path, filter: impl Fn(&str) -> Option<Kind>) -> Result<(), String> {
    let _ = std::fs::create_dir_all(log.parent().unwrap());
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("can't start {:?}: {e}", cmd.get_program()))?;
    let err = child.stderr.take().unwrap();
    let errlog = log.with_extension("err.log");
    let t = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = BufReader::new(err).read_to_string(&mut s);
        let _ = std::fs::write(errlog, &s);
        s
    });
    let mut all = String::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok) {
        if let Some(k) = filter(&line) {
            let _ = tx.send(Msg::Line(line.clone(), k));
        }
        all.push_str(&line);
        all.push('\n');
    }
    let st = child.wait().map_err(|e| e.to_string())?;
    let errs = t.join().unwrap_or_default();
    let _ = std::fs::write(log, &all);
    if !st.success() {
        let tail: Vec<&str> = errs.lines().rev().take(8).collect();
        return Err(format!("{:?} failed ({st}): {}", cmd.get_program(), tail.into_iter().rev().collect::<Vec<_>>().join(" | ")));
    }
    Ok(())
}

/// Import: reads the VPK's param.sfo, copies eboot.bin into a new project, installs the game
/// into Vita3K's ux0:app when it isn't there yet.
pub fn import(vpk: &Path, projects: &Path, tx: &Sender<Msg>) -> Result<PathBuf, String> {
    let say = |s: String, k: Kind| {
        let _ = tx.send(Msg::Line(s, k));
    };
    say(format!("Reading {}", vpk.display()), Kind::Info);
    let sfo = unzip_one(vpk, "sce_sys/param.sfo")?;
    let (title, id) = parse_sfo(&sfo).ok_or("param.sfo is not readable")?;
    say(format!("{id} — {title}"), Kind::Ok);
    let dir = projects.join(format!("{id}_{}", safe_name(&title)));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let eboot = unzip_one(vpk, "eboot.bin")?;
    if eboot.len() > 0x60 && &eboot[0..4] == b"SCE\0" {
        let si = u64::from_le_bytes(eboot[0x58..0x60].try_into().unwrap()) as usize;
        let enc = u64::from_le_bytes(eboot[si + 24..si + 32].try_into().unwrap());
        if enc != 2 {
            return Err("eboot.bin is encrypted: this needs a decrypted (NoNpDrm/Vitamin) dump".into());
        }
    }
    std::fs::write(dir.join("eboot.bin"), &eboot).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("param.sfo"), &sfo).map_err(|e| e.to_string())?;
    if let Ok(icon) = unzip_one(vpk, "sce_sys/icon0.png") {
        let _ = std::fs::write(dir.join("icon0.png"), icon);
    }
    let info = serde_json::json!({ "title": title, "title_id": id, "vpk": vpk.display().to_string() });
    std::fs::write(dir.join("project.json"), serde_json::to_string_pretty(&info).unwrap()).map_err(|e| e.to_string())?;
    let app = vita3k_data().join("ux0/app").join(&id);
    if cfg!(windows) {
        // only Play needs the game inside Vita3K
    } else if app.join("eboot.bin").exists() {
        say(format!("{id} is already installed in Vita3K"), Kind::Info);
    } else {
        say(format!("Installing {id} into {}", app.display()), Kind::Info);
        std::fs::create_dir_all(&app).map_err(|e| e.to_string())?;
        let st = crate::plat::cmd("unzip").arg("-q").arg("-o").arg(vpk).arg("-d").arg(&app).status().map_err(|e| e.to_string())?;
        if !st.success() {
            return Err("unzip of the VPK failed".into());
        }
    }
    say(format!("Imported into {}", dir.display()), Kind::Ok);
    Ok(dir)
}

fn ghidra_cmd(project: &Path) -> Command {
    let mut c = crate::plat::cmd(ghidra_home().join("support").join(crate::plat::HEADLESS));
    if let Some(j) = java_home() {
        c.env("JAVA_HOME", j);
    }
    c.env("GHIDRA_HEADLESS_MAXMEM", ghidra_maxmem());
    c.arg(project.join("ghidra")).arg("vita");
    c
}

fn ghidra_filter(l: &str) -> Option<Kind> {
    if l.contains("> Vita") {
        Some(Kind::Info)
    } else if l.contains("ERROR") || l.contains("Exception") {
        Some(Kind::Warn)
    } else if l.contains("REPORT: Analysis succeeded") || l.contains("REPORT: Post-analysis succeeded") {
        Some(Kind::Ok)
    } else {
        None
    }
}

/// Decompile: SELF -> ELF + import names, Ghidra analysis, C for every function, p-code export
pub fn decompile(p: &Path, tx: &Sender<Msg>) -> Result<PathBuf, String> {
    let say = |s: String, k: Kind| {
        let _ = tx.send(Msg::Line(s, k));
    };
    if !ghidra_home().join("support").join(crate::plat::HEADLESS).exists() {
        return Err("Ghidra 12 or newer was not found: unpack it into ~/.local/opt (or set GHIDRA_HOME), with a JDK 21+ (JAVA_HOME or ~/.local/opt/jdk-*).".into());
    }
    if !crate::plat::cmd(crate::plat::PYTHON).args(["-c", "import yaml"]).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) {
        return Err("Python's yaml module is missing: install python-yaml (Arch), python3-yaml (Ubuntu/Fedora) or, on Windows, run: python -m pip install pyyaml".into());
    }
    ensure_nid_db(tx)?;
    if let Some(c) = crate::plat::real(&p).unwrap_or_else(|_| p.to_path_buf()).components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned()).find(|c| c.starts_with('.') && c != "." && c != "..")
    {
        return Err(format!("Ghidra cannot use a project inside a hidden folder ({c}): move the Studio to a folder without a leading dot."));
    }
    say("Converting eboot.bin to ELF and naming the system imports".into(), Kind::Info);
    let mut c = crate::plat::cmd(crate::plat::PYTHON);
    c.arg(tools().join("vita_self2elf.py")).arg(p.join("eboot.bin")).arg(p.join("eboot.elf")).arg(p.join("symbols.tsv")).arg(nid_db());
    run_logged(c, tx, &p.join("logs/self2elf.log"), |_| Some(Kind::Info))?;
    let _ = tx.send(Msg::Progress(0.05));
    std::fs::create_dir_all(p.join("ghidra")).map_err(|e| e.to_string())?;
    say("Ghidra: analysing the program (large games take 10-40 minutes)".into(), Kind::Info);
    let mut c = ghidra_cmd(p);
    c.arg("-import").arg(p.join("eboot.elf")).arg("-overwrite").arg("-processor").arg("ARM:LE:32:v7");
    c.arg("-scriptPath").arg(tools().join("ghidra"));
    c.arg("-preScript").arg("VitaSymbols.java").arg(p.join("symbols.tsv"));
    c.arg("-postScript").arg("VitaNameFromStrings.java").arg(p.join("decomp"));
    c.arg("-postScript").arg("VitaDecompileAll.java").arg(p.join("decomp"));
    c.arg("-postScript").arg("VitaExportPcode.java").arg(p.join("pcode"));
    c.arg("-analysisTimeoutPerFile").arg("36000");
    std::fs::create_dir_all(p.join("decomp")).map_err(|e| e.to_string())?;
    run_logged(c, tx, &p.join("logs/ghidra.log"), ghidra_filter)?;
    if !p.join("pcode/pcode.bin").exists() {
        return Err("Ghidra finished without writing pcode/pcode.bin (see logs/ghidra.log)".into());
    }
    say("Decompiled: C in decomp/src, p-code in pcode/".into(), Kind::Ok);
    Ok(p.to_path_buf())
}

/// Recompile: p-code -> C (recomp/), then clang -> recomp/libgame.so
pub fn build(p: &Path, workers: usize, tx: &Sender<Msg>) -> Result<PathBuf, String> {
    let say = |s: String, k: Kind| {
        let _ = tx.send(Msg::Line(s, k));
    };
    let out = p.join("recomp");
    let _ = std::fs::create_dir_all(&out);
    // old sources go, objects of unchanged files are rebuilt anyway (the C changes as a whole)
    if let Ok(rd) = std::fs::read_dir(&out) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("f_") || n == "table.c" || n == "vfuncs.h" {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    say("Recompiling p-code to C".into(), Kind::Info);
    let mut c = crate::plat::cmd(vitarecomp());
    c.arg(p.join("pcode/pcode.bin")).arg(p.join("symbols.tsv")).arg(&out);
    run_logged(c, tx, &p.join("logs/recomp.log"), |l| {
        if l.starts_with("recompiled") || l.starts_with("skipped") || l.starts_with("functions") || l.starts_with("instructions") { Some(Kind::Info) } else { None }
    })?;
    if cfg!(windows) {
        say("The game's code as C is in the project's recomp folder. Building and playing it needs the Linux version of the Studio.".into(), Kind::Ok);
        return Ok(p.to_path_buf());
    }
    let _ = tx.send(Msg::Progress(0.2));
    let mk = format!(
        "CFLAGS=-O1 -fPIC -fno-strict-aliasing -ffp-contract=off -w -I\"{}\" -I.\nSRCS=$(wildcard f_*.c) table.c\nlibgame.so: $(SRCS:.c=.o)\n\tclang -shared -o $@ $^ -lm\n%.o: %.c\n\ttimeout 240 clang $(CFLAGS) -c $< -o $@ || {{ echo \"$<: optimizing takes too long, compiling unoptimized\"; find . -maxdepth 1 -name '$*-*.o.tmp' -delete; clang $(CFLAGS) -O0 -c $< -o $@; }}\n",
        runtime_include().display()
    );
    std::fs::write(out.join("Makefile"), mk).map_err(|e| e.to_string())?;
    // objects from an older generation must go: the function bodies changed
    let _ = crate::plat::cmd("sh").arg("-c").arg("rm -f *.o libgame.so").current_dir(&out).status();
    say(format!("Compiling the C with clang ({workers} at a time)"), Kind::Info);
    let mut c = crate::plat::cmd("make");
    c.arg(format!("-j{workers}")).arg("-s").current_dir(&out);
    run_logged(c, tx, &p.join("logs/build.log"), |l| if l.contains("error") { Some(Kind::Err) } else if l.contains("unoptimized") { Some(Kind::Warn) } else { None })?;
    if !out.join("libgame.so").exists() {
        return Err("the build made no libgame.so (see logs/build.log)".into());
    }
    let mb = std::fs::metadata(out.join("libgame.so")).map(|m| m.len() / 1_000_000).unwrap_or(0);
    say(format!("Built recomp/libgame.so ({mb} MB of native code)"), Kind::Ok);
    Ok(p.to_path_buf())
}

/// Learn: makes functions at the addresses the last sessions ran on the CPU emulator, exports the
/// p-code again and rebuilds
pub fn learn(p: &Path, workers: usize, tx: &Sender<Msg>) -> Result<PathBuf, String> {
    let st = state(p);
    // functions Ghidra decoded in the wrong mode, found by the recompiler ("!" = decode again)
    let misread = std::fs::read_to_string(p.join("recomp/misread.txt")).unwrap_or_default();
    if !misread.trim().is_empty() {
        let mut s = std::fs::read_to_string(p.join("misses.txt")).unwrap_or_default();
        for l in misread.lines() {
            s += &format!("\n{l} !");
        }
        std::fs::write(p.join("misses.txt"), s).map_err(|e| e.to_string())?;
    }
    let st = state(p);
    if st.misses == 0 {
        let _ = tx.send(Msg::Line("No misses yet: play the game first".into(), Kind::Info));
        return Ok(p.to_path_buf());
    }
    let _ = tx.send(Msg::Line(format!("Adding {} addresses the game ran on the emulator", st.misses), Kind::Info));
    // Learn changes the analysis: keep a copy, and go back to it if functions were lost
    let bak = p.join("learn.bak");
    let _ = std::fs::remove_dir_all(&bak);
    std::fs::create_dir_all(&bak).map_err(|e| e.to_string())?;
    let cp = |from: &Path, to: &Path| -> Result<(), String> {
        if cfg!(windows) {
            return copy_tree(from, &to.join(from.file_name().unwrap_or_default())).map_err(|e| format!("can't copy {}: {e}", from.display()));
        }
        let st = crate::plat::cmd("cp").arg("-a").arg(from).arg(to).status().map_err(|e| e.to_string())?;
        if st.success() { Ok(()) } else { Err(format!("can't copy {}", from.display())) }
    };
    cp(&p.join("ghidra"), &bak)?;
    cp(&p.join("pcode"), &bak)?;
    let size = |d: &Path| std::fs::metadata(d.join("pcode.bin")).map(|m| m.len()).unwrap_or(0);
    let before = size(&p.join("pcode"));
    let mut c = ghidra_cmd(p);
    c.arg("-process").arg("eboot.elf").arg("-noanalysis");
    c.arg("-scriptPath").arg(tools().join("ghidra"));
    c.arg("-preScript").arg("VitaAddSeeds.java").arg(p.join("misses.txt"));
    c.arg("-postScript").arg("VitaExportPcode.java").arg(p.join("pcode"));
    let ran = run_logged(c, tx, &p.join("logs/learn.log"), ghidra_filter);
    if ran.is_err() || size(&p.join("pcode")) < before / 100 * 99 {
        for d in ["ghidra", "pcode"] {
            std::fs::remove_dir_all(p.join(d)).map_err(|e| e.to_string())?;
            std::fs::rename(bak.join(d), p.join(d)).map_err(|e| e.to_string())?;
        }
        let _ = std::fs::remove_dir_all(&bak);
        ran?;
        return Err("Learn lost code, so the previous analysis is back in place".into());
    }
    let _ = std::fs::remove_dir_all(&bak);
    let _ = std::fs::rename(p.join("misses.txt"), p.join("misses.learned.txt"));
    build(p, workers, tx)
}

/// Play: the Vita3K runtime with the recompiled library
pub fn play(p: &Path, info: &serde_json::Value, recomp: bool) -> Result<std::process::Child, String> {
    if cfg!(windows) {
        return Err("Playing works only in the Linux version of the Studio for now (its Vita3K runtime is Linux only). Decompiling and the C export work on Windows too.".into());
    }
    let id = info["title_id"].as_str().ok_or("project.json has no title_id")?;
    if !vita3k().exists() {
        return Err(format!("Vita3K is not built yet: run {} once (about 20 minutes)", tools().join("setup-vita3k.sh").display()));
    }
    let mut c = crate::plat::cmd(vita3k());
    c.arg("--frontend").arg("sdl").arg("-r").arg(id);
    if recomp && p.join("recomp/libgame.so").exists() {
        c.env("VITA_RECOMP_LIB", p.join("recomp/libgame.so"));
        c.env("VITA_RECOMP_MISSES", p.join("misses.txt"));
    }
    // "env" in project.json: runtime settings this game needs, e.g. {"VITA_IO_MBPS": "7"}
    for (k, v) in game_env(info) {
        c.env(k, v);
    }
    let _ = std::fs::create_dir_all(p.join("logs"));
    let log = std::fs::File::create(p.join("logs/play.log")).map_err(|e| e.to_string())?;
    c.stdout(log.try_clone().map_err(|e| e.to_string())?).stderr(log);
    c.spawn().map_err(|e| format!("can't start Vita3K: {e}"))
}

/// Copies a directory tree (files and subdirectories)
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let dst = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &dst)?;
        } else {
            std::fs::copy(e.path(), &dst)?;
        }
    }
    Ok(())
}

/// Export: a standalone playable build in ~/Games/PSVita Native/<title>/ (the runtime, the native
/// library, a launcher script) plus an applications-menu entry. The game data stays in Vita3K's ux0.
pub fn export(p: &Path, tx: &Sender<Msg>) -> Result<PathBuf, String> {
    let say = |s: String, k: Kind| { let _ = tx.send(Msg::Line(s, k)); };
    if cfg!(windows) {
        return Err("Playing works only in the Linux version of the Studio for now (its Vita3K runtime is Linux only). Decompiling and the C export work on Windows too.".into());
    }
    let info = read_info(p).ok_or("no project.json")?;
    let id = info["title_id"].as_str().ok_or("project.json has no title_id")?.to_string();
    let title = info["title"].as_str().unwrap_or(&id).to_string();
    let lib = p.join("recomp/libgame.so");
    if !lib.exists() {
        return Err("build the game first".into());
    }
    let out = home().join("Games/PSVita Native").join(safe_name(&title));
    say(format!("Exporting to {}", out.display()), Kind::Info);
    let rt = out.join("runtime");
    if rt.exists() {
        std::fs::remove_dir_all(&rt).map_err(|e| e.to_string())?;
    }
    let bin = vita3k().parent().unwrap().to_path_buf();
    copy_tree(&bin, &rt).map_err(|e| format!("copying the runtime: {e}"))?;
    std::fs::copy(&lib, out.join("libgame.so")).map_err(|e| e.to_string())?;
    if p.join("icon0.png").exists() {
        let _ = std::fs::copy(p.join("icon0.png"), out.join("icon0.png"));
    }
    let exports: String = game_env(&info).iter().map(|(k, v)| format!("export {k}='{}'\n", v.replace('\'', ""))).collect();
    // a title can have line breaks: they'd end the comment in play.sh and the name in the menu entry
    let title = title.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
    let script = format!(
        r#"#!/bin/bash
# {title} ({id}) — native build made by PSVita Recomp Studio
D="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
if [ ! -d "$HOME/.local/share/Vita3K/Vita3K/ux0/app/{id}" ]; then
  echo "{id} isn't installed in Vita3K (ux0/app/{id}); install the game there first" >&2
  exit 1
fi
export VITA_RECOMP_LIB="$D/libgame.so"
{exports}exec "$D/runtime/Vita3K" --frontend sdl -r {id} "$@"
"#
    );
    let sp = out.join("play.sh");
    std::fs::write(&sp, script).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o755));
    }
    let apps = home().join(".local/share/applications");
    let _ = std::fs::create_dir_all(&apps);
    let desk = format!(
        "[Desktop Entry]\nType=Application\nName={title} (Native)\nComment=PS Vita game recompiled to native code\nExec=\"{}\"\nIcon={}\nTerminal=false\nCategories=Game;\n",
        sp.display(),
        out.join("icon0.png").display()
    );
    let df = apps.join(format!("vita-native-{}.desktop", id.to_lowercase()));
    std::fs::write(&df, desk).map_err(|e| e.to_string())?;
    say(format!("Launcher: {} — menu entry \"{title} (Native)\"", sp.display()), Kind::Ok);
    Ok(p.to_path_buf())
}

/// Installed games in Vita3K's ux0:app that have no project yet
pub fn installed_games(projects: &Path) -> Vec<(String, PathBuf)> {
    let mut v = Vec::new();
    let have: Vec<String> = std::fs::read_dir(projects).map(|r| r.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    if let Ok(r) = std::fs::read_dir(vita3k_data().join("ux0/app")) {
        for e in r.flatten() {
            let id = e.file_name().to_string_lossy().to_string();
            if e.path().join("eboot.bin").exists() && !have.iter().any(|h| h.starts_with(&format!("{id}_"))) {
                v.push((id, e.path()));
            }
        }
    }
    v.sort();
    v
}

/// Runtime settings (VITA_* environment variables only) from the project's "env"
pub fn game_env(info: &serde_json::Value) -> Vec<(String, String)> {
    info["env"].as_object().map(|o| o.iter()
        .filter(|(k, _)| k.starts_with("VITA_") && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect()).unwrap_or_default()
}
