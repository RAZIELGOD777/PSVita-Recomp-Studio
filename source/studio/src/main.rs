//! PSVita Recomp Studio: import a PS Vita game (VPK), decompile it with Ghidra, recompile its
//! ARM code to native C, and play it with the Vita3K-based runtime.

mod jobs;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

use eframe::egui;
use jobs::{Kind, Msg};

struct Project {
    path: PathBuf,
    title: String,
    id: String,
    info: serde_json::Value,
}

struct Func {
    addr: String,
    name: String,
    size: u64,
    file: String,
}

struct Job {
    what: String,
    rx: Receiver<Msg>,
    progress: Option<f32>,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Overview,
    Functions,
    Log,
}

struct App {
    projects_dir: PathBuf,
    projects: Vec<Project>,
    sel: Option<PathBuf>,
    tab: Tab,
    funcs: Vec<Func>,
    skipped: std::collections::HashMap<String, String>,
    filter: String,
    sel_func: Option<usize>,
    code_ghidra: String,
    code_recomp: String,
    log: Vec<(String, Kind)>,
    job: Option<Job>,
    game: Option<std::process::Child>,
    workers: usize,
}

fn load_funcs(p: &Path) -> (Vec<Func>, std::collections::HashMap<String, String>) {
    let mut v = vec![];
    if let Ok(s) = std::fs::read_to_string(p.join("decomp/functions.tsv")) {
        for l in s.lines() {
            let c: Vec<&str> = l.split('\t').collect();
            if c.len() >= 4 {
                v.push(Func { addr: c[0].to_string(), name: c[1].to_string(), size: c[2].parse().unwrap_or(0), file: c[3].to_string() });
            }
        }
    }
    let mut sk = std::collections::HashMap::new();
    if let Ok(s) = std::fs::read_to_string(p.join("recomp/skipped.tsv")) {
        for l in s.lines() {
            let c: Vec<&str> = l.split('\t').collect();
            if c.len() >= 3 {
                sk.insert(c[0].trim_start_matches("0x").to_lowercase(), c[2].to_string());
            }
        }
    }
    (v, sk)
}

/// The text of one function from a file of many: from its header comment to the next one
fn cut(text: &str, start: &str, next: &str) -> Option<String> {
    let i = text.find(start)?;
    let rest = &text[i..];
    let j = rest[start.len()..].find(next).map(|j| j + start.len()).unwrap_or(rest.len());
    Some(rest[..j].to_string())
}

impl App {
    fn new(_cc: &eframe::CreationContext) -> App {
        let projects_dir = jobs::studio_dir().join("Projects");
        let _ = std::fs::create_dir_all(&projects_dir);
        let mut a = App {
            projects_dir,
            projects: vec![],
            sel: None,
            tab: Tab::Overview,
            funcs: vec![],
            skipped: Default::default(),
            filter: String::new(),
            sel_func: None,
            code_ghidra: String::new(),
            code_recomp: String::new(),
            log: vec![],
            job: None,
            game: None,
            workers: std::thread::available_parallelism().map(|n| n.get().saturating_sub(4).max(1)).unwrap_or(4),
        };
        a.refresh();
        if let Some(p) = a.projects.first().map(|p| p.path.clone()) {
            a.select(p);
        }
        a
    }
    fn say(&mut self, s: String, k: Kind) {
        self.log.push((s, k));
    }
    fn refresh(&mut self) {
        self.projects.clear();
        if let Ok(rd) = std::fs::read_dir(&self.projects_dir) {
            for e in rd.flatten() {
                if let Some(info) = jobs::read_info(&e.path()) {
                    self.projects.push(Project {
                        path: e.path(),
                        title: info["title"].as_str().unwrap_or("?").to_string(),
                        id: info["title_id"].as_str().unwrap_or("?").to_string(),
                        info,
                    });
                }
            }
        }
        self.projects.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()));
    }
    fn select(&mut self, p: PathBuf) {
        let (f, s) = load_funcs(&p);
        self.funcs = f;
        self.skipped = s;
        self.sel_func = None;
        self.code_ghidra.clear();
        self.code_recomp.clear();
        self.sel = Some(p);
    }
    fn project(&self) -> Option<&Project> {
        let s = self.sel.as_ref()?;
        self.projects.iter().find(|p| &p.path == s)
    }
    fn show_func(&mut self, i: usize) {
        let Some(p) = self.sel.clone() else { return };
        let f = &self.funcs[i];
        let text = std::fs::read_to_string(p.join("decomp").join(&f.file)).unwrap_or_default();
        self.code_ghidra = cut(&text, &format!("// {}  ", f.addr), "\n// ").unwrap_or_else(|| "(not found)".into());
        let key = f.addr.trim_start_matches("0x").to_lowercase();
        self.code_recomp = if let Some(why) = self.skipped.get(&key) {
            format!("// Not recompiled: {why}\n// It runs on the CPU emulator.")
        } else {
            let mut found = String::from("(not in the recompiled code: build first)");
            if let Ok(rd) = std::fs::read_dir(p.join("recomp")) {
                let needle = format!("void F_{key}(VCtx *c) {{");
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_string();
                    if n.starts_with("f_") && n.ends_with(".c") {
                        let t = std::fs::read_to_string(e.path()).unwrap_or_default();
                        if let Some(s) = cut(&t, &needle, "\n}\n") {
                            found = s + "\n}";
                            break;
                        }
                    }
                }
            }
            found
        };
        self.sel_func = Some(i);
    }
    fn start(&mut self, what: &str, f: impl FnOnce(&std::sync::mpsc::Sender<Msg>) -> Result<PathBuf, String> + Send + 'static) {
        if self.job.is_some() {
            return;
        }
        let (tx, rx) = channel();
        self.say(format!("— {what} —"), Kind::Info);
        std::thread::spawn(move || {
            let r = f(&tx);
            let _ = tx.send(Msg::Done(r));
        });
        self.job = Some(Job { what: what.to_string(), rx, progress: None });
        self.tab = Tab::Log;
    }
    fn import(&mut self, vpk: PathBuf) {
        let pd = self.projects_dir.clone();
        self.start("Import", move |tx| jobs::import(&vpk, &pd, tx));
    }
    fn play(&mut self, recomp: bool) {
        let Some(p) = self.project() else { return };
        let (path, info) = (p.path.clone(), p.info.clone());
        match jobs::play(&path, &info, recomp) {
            Ok(c) => {
                self.say(format!("Playing {} ({}) — log in logs/play.log", info["title"].as_str().unwrap_or(""), if recomp { "native code" } else { "emulator only" }), Kind::Ok);
                self.game = Some(c);
            }
            Err(e) => self.say(e, Kind::Err),
        }
    }
    fn poll(&mut self) {
        let mut done = None;
        if let Some(j) = &mut self.job {
            while let Ok(m) = j.rx.try_recv() {
                match m {
                    Msg::Line(s, k) => self.log.push((s, k)),
                    Msg::Progress(p) => j.progress = Some(p),
                    Msg::Done(r) => done = Some((j.what.clone(), r)),
                }
            }
        }
        if let Some((what, r)) = done {
            self.job = None;
            match r {
                Ok(p) => {
                    self.say(format!("{what}: done"), Kind::Ok);
                    self.refresh();
                    self.select(p);
                    self.tab = Tab::Overview;
                }
                Err(e) => self.say(format!("{what} failed: {e}"), Kind::Err),
            }
        }
        if let Some(g) = &mut self.game {
            if let Ok(Some(st)) = g.try_wait() {
                self.game = None;
                let misses = self.sel.as_ref().map(|p| jobs::state(p).misses).unwrap_or(0);
                self.say(format!("Game closed ({st}). Code it ran on the emulator: {misses} addresses — use Learn to recompile them"), Kind::Info);
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        if self.job.is_some() || self.game.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        // drop a .vpk on the window to import it
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        for d in dropped {
            if d.extension().map(|e| e.eq_ignore_ascii_case("vpk")).unwrap_or(false) || d.join("eboot.bin").exists() {
                self.import(d);
            }
        }
        egui::SidePanel::left("projects").resizable(true).default_width(260.0).show(ctx, |ui| {
            ui.add_space(6.0);
            ui.heading("PSVita Recomp Studio");
            ui.add_space(4.0);
            if ui.add_enabled(self.job.is_none(), egui::Button::new("＋ Import VPK…")).clicked() {
                if let Some(f) = rfd::FileDialog::new().add_filter("PS Vita game", &["vpk"]).pick_file() {
                    self.import(f);
                }
            }
            let installed = jobs::installed_games(&self.projects_dir);
            if !installed.is_empty() {
                let mut imp = None;
                ui.menu_button(format!("＋ Import installed game ({})", installed.len()), |ui| {
                    for (id, path) in &installed {
                        if ui.button(id).clicked() {
                            imp = Some(path.clone());
                            ui.close_menu();
                        }
                    }
                });
                if let Some(path) = imp {
                    if self.job.is_none() {
                        self.import(path);
                    }
                }
            }
            ui.separator();
            let mut pick = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                for p in &self.projects {
                    let st = jobs::state(&p.path);
                    let tag = if st.built { "● native" } else if st.decompiled { "◐ decompiled" } else { "○ imported" };
                    let sel = self.sel.as_ref() == Some(&p.path);
                    if ui.selectable_label(sel, format!("{}\n{}  {}", p.title, p.id, tag)).clicked() {
                        pick = Some(p.path.clone());
                    }
                }
            });
            if let Some(p) = pick {
                self.select(p);
            }
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(j) = &self.job {
                    ui.spinner();
                    ui.label(format!("{}…", j.what));
                    if let Some(p) = j.progress {
                        ui.add(egui::ProgressBar::new(p).desired_width(200.0));
                    }
                } else if self.game.is_some() {
                    ui.label("Game running");
                } else {
                    ui.label("Ready");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add(egui::Slider::new(&mut self.workers, 1..=64).text("build jobs"));
                });
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| {
            let Some(p) = self.project() else {
                ui.centered_and_justified(|ui| ui.label("Import a PS Vita game (.vpk) to start — or drop one here."));
                return;
            };
            let (path, title, id) = (p.path.clone(), p.title.clone(), p.id.clone());
            let st = jobs::state(&path);
            ui.horizontal(|ui| {
                ui.heading(&title);
                ui.label(egui::RichText::new(&id).weak());
            });
            // steps
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let busy = self.job.is_some();
                    let mark = |b: bool| if b { "✔" } else { "•" };
                    ui.label(format!("{} 1 Imported", mark(st.imported)));
                    if ui.add_enabled(!busy && st.imported, egui::Button::new(format!("{} 2 Decompile (Ghidra)", mark(st.decompiled)))).clicked() {
                        let p2 = path.clone();
                        self.start("Decompile", move |tx| jobs::decompile(&p2, tx));
                    }
                    if ui.add_enabled(!busy && st.decompiled, egui::Button::new(format!("{} 3 Recompile & build", mark(st.built)))).clicked() {
                        let (p2, w) = (path.clone(), self.workers);
                        self.start("Recompile & build", move |tx| jobs::build(&p2, w, tx));
                    }
                    if ui.add_enabled(!busy && st.built && self.game.is_none(), egui::Button::new("▶ 4 Play (native)")).clicked() {
                        self.play(true);
                    }
                    if ui.add_enabled(!busy && st.misses > 0, egui::Button::new(format!("⟳ Learn {} misses", st.misses))).on_hover_text("Recompiles the code the game ran on the emulator, then rebuilds").clicked() {
                        let (p2, w) = (path.clone(), self.workers);
                        self.start("Learn & rebuild", move |tx| jobs::learn(&p2, w, tx));
                    }
                    if ui.add_enabled(!busy && st.built, egui::Button::new("📦 5 Export playable build")).on_hover_text("Makes ~/Games/PSVita Native/<game>/play.sh and an applications-menu entry").clicked() {
                        let p2 = path.clone();
                        self.start("Export", move |tx| jobs::export(&p2, tx));
                    }
                    ui.separator();
                    if ui.add_enabled(self.game.is_none(), egui::Button::new("Play on emulator only")).clicked() {
                        self.play(false);
                    }
                    if let Some(g) = &mut self.game {
                        if ui.button("■ Stop game").clicked() {
                            let _ = g.kill();
                        }
                    }
                    if ui.button("Open folder").clicked() {
                        let _ = std::process::Command::new("xdg-open").arg(&path).spawn();
                    }
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Overview, "Overview");
                ui.selectable_value(&mut self.tab, Tab::Functions, format!("Functions & code ({})", self.funcs.len()));
                ui.selectable_value(&mut self.tab, Tab::Log, "Log");
            });
            ui.separator();
            match self.tab {
                Tab::Overview => {
                    let stats = std::fs::read_to_string(path.join("recomp/stats.txt")).unwrap_or_else(|_| "Not recompiled yet.".into());
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.label(egui::RichText::new("Recompiler").strong());
                        ui.monospace(stats);
                        ui.add_space(8.0);
                        ui.label(egui::RichText::new("How it runs").strong());
                        ui.label("The game's ARM code is decompiled by Ghidra and recompiled to C, then to native x86-64 code (recomp/libgame.so). The runtime is Vita3K: its system functions (graphics, audio, files, threads) serve the native code. Functions the recompiler skips, and code it never saw, run on Vita3K's CPU emulator; their addresses go to misses.txt, and Learn adds them to the next build.");
                    });
                }
                Tab::Functions => {
                    ui.horizontal(|ui| {
                        ui.label("Find:");
                        ui.text_edit_singleline(&mut self.filter);
                    });
                    let q = self.filter.to_lowercase();
                    let shown: Vec<usize> = (0..self.funcs.len()).filter(|&i| q.is_empty() || self.funcs[i].name.to_lowercase().contains(&q) || self.funcs[i].addr.contains(&q)).take(5000).collect();
                    let mut pick = None;
                    egui::SidePanel::left("funclist").resizable(true).default_width(320.0).show_inside(ui, |ui| {
                        egui::ScrollArea::vertical().show_rows(ui, 18.0, shown.len(), |ui, range| {
                            for k in range {
                                let i = shown[k];
                                let f = &self.funcs[i];
                                let skipped = self.skipped.contains_key(&f.addr.trim_start_matches("0x").to_lowercase());
                                let txt = egui::RichText::new(format!("{} {}{}", f.addr, f.name, if skipped { "  (emulated)" } else { "" }));
                                if ui.selectable_label(self.sel_func == Some(i), txt).on_hover_text(format!("{} bytes", f.size)).clicked() {
                                    pick = Some(i);
                                }
                            }
                        });
                    });
                    if let Some(i) = pick {
                        self.show_func(i);
                    }
                    ui.columns(2, |cols| {
                        cols[0].label(egui::RichText::new("Ghidra decompiled C++").strong());
                        egui::ScrollArea::both().id_salt("g").show(&mut cols[0], |ui| {
                            ui.add(egui::TextEdit::multiline(&mut self.code_ghidra.as_str()).code_editor().desired_width(f32::INFINITY));
                        });
                        cols[1].label(egui::RichText::new("Recompiled C (what runs)").strong());
                        egui::ScrollArea::both().id_salt("r").show(&mut cols[1], |ui| {
                            ui.add(egui::TextEdit::multiline(&mut self.code_recomp.as_str()).code_editor().desired_width(f32::INFINITY));
                        });
                    });
                }
                Tab::Log => {
                    egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                        for (s, k) in &self.log {
                            let c = match k {
                                Kind::Info => ui.visuals().text_color(),
                                Kind::Ok => egui::Color32::from_rgb(90, 200, 120),
                                Kind::Warn => egui::Color32::from_rgb(230, 180, 60),
                                Kind::Err => egui::Color32::from_rgb(240, 90, 90),
                            };
                            ui.label(egui::RichText::new(s).color(c).monospace());
                        }
                    });
                }
            }
        });
    }
}

/// Command line: --import <vpk or installed game folder> | --decompile <proj> | --build <proj> | --learn <proj> | --play <proj> | --export <proj>
fn cli(args: &[String]) -> Option<i32> {
    let cmd = args.get(1)?.clone();
    let arg = PathBuf::from(args.get(2)?);
    let (tx, rx) = channel();
    let printer = std::thread::spawn(move || {
        for m in rx {
            if let Msg::Line(s, _) = m {
                println!("{s}");
            }
        }
    });
    let workers = std::thread::available_parallelism().map(|n| n.get().saturating_sub(4).max(1)).unwrap_or(4);
    let r = match cmd.as_str() {
        "--import" => jobs::import(&arg, &jobs::studio_dir().join("Projects"), &tx),
        "--decompile" => jobs::decompile(&arg, &tx),
        "--build" => jobs::build(&arg, workers, &tx),
        "--learn" => jobs::learn(&arg, workers, &tx),
        "--export" => jobs::export(&arg, &tx),
        "--play" => {
            let info = jobs::read_info(&arg).unwrap_or_default();
            jobs::play(&arg, &info, true).and_then(|mut c| c.wait().map_err(|e| e.to_string())).map(|_| arg.clone())
        }
        _ => return None,
    };
    drop(tx);
    let _ = printer.join();
    match r {
        Ok(p) => {
            println!("ok: {}", p.display());
            Some(0)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Some(1)
        }
    }
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli(&args) {
        std::process::exit(code);
    }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]).with_title("PSVita Recomp Studio").with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native("PSVita Recomp Studio", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
