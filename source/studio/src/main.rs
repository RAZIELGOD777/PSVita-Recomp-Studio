//! PSVita Recomp Studio: import a PS Vita game (VPK), decompile it with Ghidra, recompile its
//! ARM code to native C, and play it with the Vita3K-based runtime.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod plat;
mod jobs;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Align2, Color32, CornerRadius, FontFamily, FontId, Margin, Rect, RichText, Sense, Stroke, Vec2};
use jobs::{Kind, Msg};

// ── palette: the navy and cyan→mint of the studio's icon ─────────────────────
const BG: Color32 = Color32::from_rgb(9, 14, 26);
const SIDEBAR: Color32 = Color32::from_rgb(12, 19, 34);
const PANEL: Color32 = Color32::from_rgb(17, 26, 45);
const PANEL_HI: Color32 = Color32::from_rgb(24, 36, 61);
const EDGE: Color32 = Color32::from_rgb(34, 48, 78);
const TEXT: Color32 = Color32::from_rgb(222, 232, 245);
const MUTED: Color32 = Color32::from_rgb(132, 150, 180);
const CYAN: Color32 = Color32::from_rgb(34, 211, 238);
const MINT: Color32 = Color32::from_rgb(52, 224, 161);
const AMBER: Color32 = Color32::from_rgb(245, 185, 70);
const RED: Color32 = Color32::from_rgb(244, 98, 106);
const ON_ACCENT: Color32 = Color32::from_rgb(6, 22, 30);

fn bold() -> FontFamily {
    FontFamily::Name("bold".into())
}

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
    started: Instant,
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Overview,
    Functions,
    Log,
}

/// What stats.txt says about the last recompile
#[derive(Default)]
struct Stats {
    functions: u64,
    recompiled: u64,
    stubs: u64,
    skipped: u64,
    instructions: u64,
    files: u64,
    reasons: Vec<(u64, String)>,
}

fn parse_stats(s: &str) -> Option<Stats> {
    let mut st = Stats::default();
    let mut in_reasons = false;
    let num = |w: Option<&str>| w.and_then(|w| w.trim_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().ok()).unwrap_or(0);
    for l in s.lines() {
        if l.starts_with("skipped because") {
            in_reasons = true;
            continue;
        }
        let mut w = l.split_whitespace();
        if in_reasons {
            if let Some(n) = w.next().and_then(|n| n.parse().ok()) {
                st.reasons.push((n, w.collect::<Vec<_>>().join(" ")));
            }
            continue;
        }
        match w.next() {
            Some("functions") => st.functions = num(w.next()),
            Some("recompiled") => {
                st.recompiled = num(w.next());
                st.stubs = num(w.next());
            }
            Some("skipped") => st.skipped = num(w.next()),
            Some("instructions") => st.instructions = num(w.next()),
            Some("files") => st.files = num(w.next()),
            _ => {}
        }
    }
    (st.functions > 0).then_some(st)
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

struct App {
    projects_dir: PathBuf,
    projects: Vec<Project>,
    sel: Option<PathBuf>,
    tab: Tab,
    funcs: Vec<Func>,
    skipped: HashMap<String, String>,
    filter: String,
    lib_filter: String,
    sel_func: Option<usize>,
    code_ghidra: String,
    code_recomp: String,
    log: Vec<(String, Kind)>,
    job: Option<Job>,
    game: Option<std::process::Child>,
    workers: usize,
    // caches, so the disk isn't read on every repaint
    states: HashMap<PathBuf, jobs::State>,
    installed: Vec<(String, PathBuf)>,
    scanned: Instant,
    textures: HashMap<PathBuf, Option<egui::TextureHandle>>,
}

fn load_funcs(p: &Path) -> (Vec<Func>, HashMap<String, String>) {
    let mut v = vec![];
    if let Ok(s) = std::fs::read_to_string(p.join("decomp/functions.tsv")) {
        for l in s.lines() {
            let c: Vec<&str> = l.split('\t').collect();
            if c.len() >= 4 {
                v.push(Func { addr: c[0].to_string(), name: c[1].to_string(), size: c[2].parse().unwrap_or(0), file: c[3].to_string() });
            }
        }
    }
    let mut sk = HashMap::new();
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

// ── theme ────────────────────────────────────────────────────────────────────

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let load = |p: &str| std::fs::read(p).ok().map(|b| std::sync::Arc::new(egui::FontData::from_owned(b)));
    let noto = "/usr/share/fonts/noto/";
    if let Some(f) = load(&format!("{noto}NotoSans-Regular.ttf")) {
        fonts.font_data.insert("sans".into(), f);
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "sans".into());
    }
    if let Some(f) = load(&format!("{noto}NotoSansMono-Regular.ttf")) {
        fonts.font_data.insert("mono".into(), f);
        fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "mono".into());
    }
    // a bold family for headings; without Noto it is the regular font
    let mut b = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Some(f) = load(&format!("{noto}NotoSans-Bold.ttf")).or_else(|| load(crate::plat::WIN_BOLD)) {
        fonts.font_data.insert("sans-bold".into(), f);
        b.insert(0, "sans-bold".into());
    }
    fonts.families.insert(bold(), b);
    // symbols (● ▶ → ■ ⤓ …) the text fonts lack, tried last
    for (name, file) in [("sym-dejavu", "/usr/share/fonts/TTF/DejaVuSans.ttf"), ("sym-noto", "/usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf"), ("sym-win", crate::plat::WIN_SYMBOLS)] {
        if let Some(f) = load(file) {
            fonts.font_data.insert(name.into(), f);
            for fam in [FontFamily::Proportional, bold(), FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push(name.into());
            }
        }
    }
    ctx.set_fonts(fonts);
}

fn setup_style(ctx: &egui::Context) {
    ctx.style_mut(|s| {
        use egui::TextStyle::*;
        s.text_styles = [
            (Heading, FontId::new(24.0, bold())),
            (Body, FontId::proportional(14.5)),
            (Button, FontId::proportional(14.0)),
            (Small, FontId::proportional(12.0)),
            (Monospace, FontId::monospace(13.0)),
        ]
        .into();
        s.spacing.item_spacing = Vec2::new(8.0, 7.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.spacing.scroll.bar_width = 8.0;
        s.spacing.scroll.floating = true;
        let v = &mut s.visuals;
        *v = egui::Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = PANEL;
        v.extreme_bg_color = Color32::from_rgb(7, 11, 21);
        v.faint_bg_color = PANEL;
        v.code_bg_color = Color32::from_rgb(7, 11, 21);
        v.override_text_color = None;
        v.hyperlink_color = CYAN;
        v.selection.bg_fill = CYAN.gamma_multiply(0.35);
        v.selection.stroke = Stroke::new(1.0f32, CYAN);
        v.window_corner_radius = CornerRadius::same(12);
        v.menu_corner_radius = CornerRadius::same(10);
        v.window_stroke = Stroke::new(1.0f32, EDGE);
        v.window_shadow = egui::Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(120) };
        v.popup_shadow = v.window_shadow;
        let r = CornerRadius::same(8);
        let w = &mut v.widgets;
        w.noninteractive.bg_fill = PANEL;
        w.noninteractive.weak_bg_fill = PANEL;
        w.noninteractive.bg_stroke = Stroke::new(1.0f32, EDGE);
        w.noninteractive.fg_stroke = Stroke::new(1.0f32, TEXT);
        w.noninteractive.corner_radius = r;
        w.inactive.bg_fill = PANEL_HI;
        w.inactive.weak_bg_fill = PANEL_HI;
        w.inactive.bg_stroke = Stroke::new(1.0f32, EDGE);
        w.inactive.fg_stroke = Stroke::new(1.0f32, TEXT);
        w.inactive.corner_radius = r;
        w.hovered.bg_fill = Color32::from_rgb(32, 48, 80);
        w.hovered.weak_bg_fill = Color32::from_rgb(32, 48, 80);
        w.hovered.bg_stroke = Stroke::new(1.0f32, CYAN.gamma_multiply(0.7));
        w.hovered.fg_stroke = Stroke::new(1.5f32, Color32::WHITE);
        w.hovered.corner_radius = r;
        w.active.bg_fill = Color32::from_rgb(38, 58, 96);
        w.active.weak_bg_fill = Color32::from_rgb(38, 58, 96);
        w.active.bg_stroke = Stroke::new(1.0f32, CYAN);
        w.active.fg_stroke = Stroke::new(1.5f32, Color32::WHITE);
        w.active.corner_radius = r;
        w.open = w.active;
    });
}

// ── little widgets ───────────────────────────────────────────────────────────

fn card() -> egui::Frame {
    egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0f32, EDGE)).corner_radius(12).inner_margin(Margin::same(14))
}

fn pill(ui: &mut egui::Ui, text: impl Into<String>, c: Color32) {
    egui::Frame::new()
        .fill(c.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0f32, c.gamma_multiply(0.45)))
        .corner_radius(255)
        .inner_margin(Margin::symmetric(9, 2))
        .show(ui, |ui| ui.label(RichText::new(text.into()).color(c).size(12.0)));
}

fn primary(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(ON_ACCENT).font(FontId::new(14.0, bold()))).fill(MINT).stroke(Stroke::NONE).corner_radius(9)
}

fn ghost(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(TEXT)).fill(Color32::TRANSPARENT).stroke(Stroke::new(1.0f32, EDGE)).corner_radius(9)
}

/// A left-to-right gradient bar (used for accents)
fn gradient(p: &egui::Painter, r: Rect, a: Color32, b: Color32) {
    let mut m = egui::Mesh::default();
    m.colored_vertex(r.left_top(), a);
    m.colored_vertex(r.right_top(), b);
    m.colored_vertex(r.right_bottom(), b);
    m.colored_vertex(r.left_bottom(), a);
    m.add_triangle(0, 1, 2);
    m.add_triangle(0, 2, 3);
    p.add(m);
}

/// A rounded progress track filled with the accent gradient
fn meter(ui: &mut egui::Ui, frac: f32, width: f32, height: f32) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let p = ui.painter();
    let rad = CornerRadius::same((height / 2.0) as u8);
    p.rect_filled(r, rad, Color32::from_rgb(28, 40, 66));
    let f = Rect::from_min_size(r.min, Vec2::new(r.width() * frac.clamp(0.0, 1.0), r.height()));
    if f.width() > 1.0 {
        // gradient body, then rounded caps in the end colours
        let inner = f.shrink2(Vec2::new(height / 2.0, 0.0));
        p.rect_filled(Rect::from_min_size(f.min, Vec2::new(height.min(f.width()), height)), rad, CYAN);
        p.rect_filled(Rect::from_min_max(egui::pos2((f.max.x - height).max(f.min.x), f.min.y), f.max), rad, MINT);
        if inner.width() > 0.0 {
            gradient(p, inner, CYAN, MINT);
        }
    }
}

fn elide(ui: &egui::Ui, text: &str, font: FontId, color: Color32, width: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(width);
    ui.fonts(|f| f.layout_job(job))
}

impl App {
    fn new(cc: &eframe::CreationContext) -> App {
        setup_fonts(&cc.egui_ctx);
        setup_style(&cc.egui_ctx);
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
            lib_filter: String::new(),
            sel_func: None,
            code_ghidra: String::new(),
            code_recomp: String::new(),
            log: vec![],
            job: None,
            game: None,
            workers: std::thread::available_parallelism().map(|n| n.get().saturating_sub(4).max(1)).unwrap_or(4),
            states: HashMap::new(),
            installed: vec![],
            scanned: Instant::now(),
            textures: HashMap::new(),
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
        self.rescan();
    }
    /// Re-reads each project's progress and the list of games installed in Vita3K
    fn rescan(&mut self) {
        self.states = self.projects.iter().map(|p| (p.path.clone(), jobs::state(&p.path))).collect();
        self.installed = jobs::installed_games(&self.projects_dir);
        self.scanned = Instant::now();
    }
    fn st(&self, p: &Path) -> jobs::State {
        self.states.get(p).copied().unwrap_or_default()
    }
    fn texture(&mut self, ctx: &egui::Context, path: &Path) -> Option<egui::TextureHandle> {
        self.textures
            .entry(path.to_path_buf())
            .or_insert_with(|| {
                let img = image::open(path).ok()?.to_rgba8();
                let (w, h) = img.dimensions();
                let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
                Some(ctx.load_texture(path.to_string_lossy(), ci, egui::TextureOptions::LINEAR))
            })
            .clone()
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
        self.job = Some(Job { what: what.to_string(), rx, progress: None, started: Instant::now() });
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
                self.rescan();
                let misses = self.sel.as_ref().map(|p| self.st(p).misses).unwrap_or(0);
                self.say(format!("Game closed ({st}). Code it ran on the emulator: {misses} addresses — use Learn to recompile them"), Kind::Info);
            }
        }
        if self.scanned.elapsed() > Duration::from_secs(3) {
            self.rescan();
        }
    }

    // ── panels ───────────────────────────────────────────────────────────────

    fn sidebar(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.add_space(14.0);
        // brand
        ui.horizontal(|ui| {
            if let Some(t) = self.texture(&ctx, &jobs::studio_dir().join("icon.png")) {
                ui.add(egui::Image::new(&t).fit_to_exact_size(Vec2::splat(42.0)).corner_radius(10));
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                ui.label(RichText::new("PSVita").font(FontId::new(17.0, bold())).color(Color32::WHITE));
                ui.label(RichText::new("Recomp Studio").font(FontId::new(17.0, bold())).color(MINT));
            });
        });
        ui.add_space(14.0);
        let busy = self.job.is_some();
        let w = ui.available_width();
        if ui.add_enabled(!busy, primary("+  Import VPK…").min_size(Vec2::new(w, 36.0))).clicked() {
            if let Some(f) = rfd::FileDialog::new().add_filter("PS Vita game", &["vpk"]).pick_file() {
                self.import(f);
            }
        }
        if !self.installed.is_empty() {
            let mut imp = None;
            ui.add_enabled_ui(!busy, |ui| {
                ui.menu_button(RichText::new(format!("From Vita3K ({} installed)", self.installed.len())).color(MUTED), |ui| {
                    ui.set_min_width(200.0);
                    for (id, path) in &self.installed {
                        if ui.button(id).clicked() {
                            imp = Some(path.clone());
                            ui.close_menu();
                        }
                    }
                });
            });
            if let Some(path) = imp {
                self.import(path);
            }
        }
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("LIBRARY").size(11.5).color(MUTED).strong());
            ui.label(RichText::new(self.projects.len().to_string()).size(11.5).color(CYAN));
        });
        if self.projects.len() > 6 {
            ui.add(egui::TextEdit::singleline(&mut self.lib_filter).hint_text("🔍  Filter games").desired_width(f32::INFINITY).margin(Margin::symmetric(8, 5)));
        }
        ui.add_space(4.0);
        let q = self.lib_filter.to_lowercase();
        let rows: Vec<(PathBuf, String, String)> = self
            .projects
            .iter()
            .filter(|p| q.is_empty() || p.title.to_lowercase().contains(&q) || p.id.to_lowercase().contains(&q))
            .map(|p| (p.path.clone(), p.title.clone(), p.id.clone()))
            .collect();
        let mut pick = None;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            for (path, title, id) in rows {
                let st = self.st(&path);
                let sel = self.sel.as_ref() == Some(&path);
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 62.0), Sense::click());
                let p = ui.painter();
                let bg = if sel { PANEL_HI } else if resp.hovered() { PANEL } else { Color32::TRANSPARENT };
                p.rect_filled(rect, 10, bg);
                if sel {
                    p.rect_stroke(rect, 10, Stroke::new(1.0f32, CYAN.gamma_multiply(0.55)), egui::StrokeKind::Inside);
                    p.rect_filled(Rect::from_min_size(rect.left_top() + Vec2::new(0.0, 14.0), Vec2::new(3.0, rect.height() - 28.0)), 2, MINT);
                }
                let icon = Rect::from_min_size(rect.left_top() + Vec2::new(10.0, 9.0), Vec2::splat(44.0));
                match self.texture(&ctx, &path.join("icon0.png")) {
                    Some(t) => {
                        egui::Image::new(&t).corner_radius(8).paint_at(ui, icon);
                    }
                    None => {
                        ui.painter().rect_filled(icon, 8, EDGE);
                    }
                }
                let x = icon.right() + 10.0;
                let tw = rect.right() - x - 8.0;
                let g = elide(ui, &title, FontId::new(14.0, bold()), if sel { Color32::WHITE } else { TEXT }, tw);
                ui.painter().galley(egui::pos2(x, rect.top() + 11.0), g, TEXT);
                let (dot, label) = if st.built { (MINT, "Native") } else if st.decompiled { (CYAN, "Decompiled") } else { (MUTED, "Imported") };
                let y = rect.top() + 42.0;
                ui.painter().circle_filled(egui::pos2(x + 4.0, y), 3.5, dot);
                ui.painter().text(egui::pos2(x + 13.0, y), Align2::LEFT_CENTER, format!("{label}  ·  {id}"), FontId::proportional(12.0), MUTED);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    pick = Some(path.clone());
                }
                ui.add_space(2.0);
            }
        });
        if let Some(p) = pick {
            self.select(p);
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.set_min_height(30.0);
            let (c, t) = if let Some(j) = &self.job {
                (AMBER, format!("{}…  {}s", j.what, j.started.elapsed().as_secs()))
            } else if self.game.is_some() {
                (MINT, "Game running".into())
            } else {
                (MUTED, "Ready".into())
            };
            if self.job.is_some() {
                ui.spinner();
            } else {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 4.0, c);
            }
            ui.label(RichText::new(t).color(c));
            if let Some(p) = self.job.as_ref().and_then(|j| j.progress) {
                meter(ui, p, 220.0, 8.0);
                ui.label(RichText::new(format!("{:.0}%", p * 100.0)).color(MUTED).size(12.0));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(egui::Slider::new(&mut self.workers, 1..=64).show_value(true));
                ui.label(RichText::new("Build jobs").color(MUTED).size(12.5));
            });
        });
    }

    fn header(&mut self, ui: &mut egui::Ui, path: &Path, title: &str, id: &str, st: jobs::State) {
        let ctx = ui.ctx().clone();
        let resp = card().inner_margin(Margin::same(18)).show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(t) = self.texture(&ctx, &path.join("icon0.png")) {
                    ui.add(egui::Image::new(&t).fit_to_exact_size(Vec2::splat(88.0)).corner_radius(14));
                }
                ui.add_space(8.0);
                ui.vertical(|ui| {
                    ui.add_space(4.0);
                    ui.label(RichText::new(title).font(FontId::new(26.0, bold())).color(Color32::WHITE));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(id).monospace().color(MUTED));
                        if st.built {
                            pill(ui, "● Native build ready", MINT);
                        } else if st.decompiled {
                            pill(ui, "◐ Decompiled", CYAN);
                        } else {
                            pill(ui, "○ Imported", MUTED);
                        }
                        if !self.funcs.is_empty() {
                            pill(ui, format!("{} functions", thousands(self.funcs.len() as u64)), CYAN);
                        }
                        if st.misses > 0 {
                            pill(ui, format!("{} emulated addresses", thousands(st.misses as u64)), AMBER);
                        }
                    });
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let busy = self.job.is_some();
                    if let Some(g) = &mut self.game {
                        if ui.add(egui::Button::new(RichText::new("■  Stop game").color(Color32::WHITE).font(FontId::new(15.0, bold()))).fill(RED.gamma_multiply(0.8)).corner_radius(10).min_size(Vec2::new(150.0, 44.0))).clicked() {
                            let _ = g.kill();
                        }
                    } else if ui
                        .add_enabled(!busy && st.built, egui::Button::new(RichText::new("▶  Play").color(ON_ACCENT).font(FontId::new(17.0, bold()))).fill(MINT).corner_radius(10).min_size(Vec2::new(150.0, 44.0)))
                        .on_hover_text("Run the recompiled native code")
                        .on_disabled_hover_text("Recompile & build first")
                        .clicked()
                    {
                        self.play(true);
                    }
                    if ui.add(ghost("Open folder")).on_hover_text("Open the project folder").clicked() {
                        crate::plat::open(path);
                    }
                    if ui.add_enabled(self.game.is_none(), ghost("Emulator only")).on_hover_text("Play without the recompiled code, on Vita3K's CPU emulator").clicked() {
                        self.play(false);
                    }
                });
            });
        });
        // accent line along the top of the header
        let r = resp.response.rect;
        gradient(ui.painter(), Rect::from_min_size(r.left_top() + Vec2::new(14.0, 0.0), Vec2::new(r.width() - 28.0, 2.0)), CYAN, MINT);
    }

    fn pipeline(&mut self, ui: &mut egui::Ui, path: &Path, st: jobs::State) {
        let busy = self.job.is_some();
        let running = self.job.as_ref().map(|j| j.what.clone()).unwrap_or_default();
        struct Step {
            n: &'static str,
            title: &'static str,
            desc: String,
            done: bool,
            ready: bool,
            job: &'static str,
            button: &'static str,
        }
        let steps = [
            Step { n: "1", title: "Import", desc: "eboot.bin unpacked".into(), done: st.imported, ready: false, job: "Import", button: "" },
            Step { n: "2", title: "Decompile", desc: "Ghidra P-code of every function".into(), done: st.decompiled, ready: st.imported, job: "Decompile", button: "Decompile" },
            Step { n: "3", title: "Recompile", desc: "ARM → C → native libgame.so".into(), done: st.built, ready: st.decompiled, job: "Recompile & build", button: "Build" },
            Step {
                n: "4",
                title: "Learn",
                desc: if st.misses > 0 { format!("{} addresses ran emulated", thousands(st.misses as u64)) } else { "Nothing ran on the emulator".into() },
                done: st.built && st.misses == 0,
                ready: st.misses > 0,
                job: "Learn & rebuild",
                button: "Learn & rebuild",
            },
            Step { n: "5", title: "Export", desc: "Playable build + menu entry".into(), done: false, ready: st.built, job: "Export", button: "Export" },
        ];
        let gap = 10.0;
        let w = ((ui.available_width() - gap * 4.0) / 5.0).max(120.0);
        let mut clicked = None;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for s in &steps {
                let active = busy && running == s.job;
                let (accent, stroke) = if active {
                    (AMBER, AMBER.gamma_multiply(0.6))
                } else if s.done {
                    (MINT, MINT.gamma_multiply(0.35))
                } else if s.ready {
                    (CYAN, CYAN.gamma_multiply(0.5))
                } else {
                    (MUTED, EDGE)
                };
                ui.allocate_ui_with_layout(Vec2::new(w, 118.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0f32, stroke)).corner_radius(12).inner_margin(Margin::same(12)).show(ui, |ui| {
                        ui.set_width(w - 26.0);
                        ui.set_min_height(92.0);
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::hover());
                            let p = ui.painter();
                            if s.done && !active {
                                p.circle_filled(r.center(), 12.0, MINT);
                                p.text(r.center(), Align2::CENTER_CENTER, "✔", FontId::proportional(13.0), ON_ACCENT);
                            } else {
                                p.circle_stroke(r.center(), 11.0, Stroke::new(1.5f32, accent));
                                p.text(r.center(), Align2::CENTER_CENTER, s.n, FontId::new(12.5, bold()), accent);
                            }
                            ui.label(RichText::new(s.title).font(FontId::new(15.0, bold())).color(if s.done || s.ready { Color32::WHITE } else { MUTED }));
                            if active {
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.spinner());
                            }
                        });
                        ui.label(RichText::new(&s.desc).size(12.0).color(MUTED));
                        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                            if s.button.is_empty() {
                                return;
                            }
                            let label = if s.done && s.title != "Learn" { format!("↻  Re-{}", s.button.to_lowercase()) } else { s.button.to_string() };
                            let b = if s.ready && !s.done { primary(&label) } else { ghost(&label) };
                            if ui.add_enabled(!busy && s.ready, b.min_size(Vec2::new(w - 24.0, 30.0))).clicked() {
                                clicked = Some(s.job);
                            }
                        });
                    });
                });
            }
        });
        let (p2, wk) = (path.to_path_buf(), self.workers);
        match clicked {
            Some("Decompile") => self.start("Decompile", move |tx| jobs::decompile(&p2, tx)),
            Some("Recompile & build") => self.start("Recompile & build", move |tx| jobs::build(&p2, wk, tx)),
            Some("Learn & rebuild") => self.start("Learn & rebuild", move |tx| jobs::learn(&p2, wk, tx)),
            Some("Export") => self.start("Export", move |tx| jobs::export(&p2, tx)),
            _ => {}
        }
    }

    fn tabs(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0f32, EDGE)).corner_radius(10).inner_margin(Margin::same(4)).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                let errs = self.log.iter().filter(|(_, k)| *k == Kind::Err).count();
                let items = [
                    (Tab::Overview, "Overview".to_string()),
                    (Tab::Functions, format!("Functions  {}", thousands(self.funcs.len() as u64))),
                    (Tab::Log, if errs > 0 { format!("Log  ⚠ {errs}") } else { "Log".into() }),
                ];
                for (t, label) in items {
                    let on = self.tab == t;
                    let b = egui::Button::new(RichText::new(label).color(if on { ON_ACCENT } else { MUTED }).font(FontId::new(13.5, if on { bold() } else { FontFamily::Proportional })))
                        .fill(if on { CYAN } else { Color32::TRANSPARENT })
                        .stroke(Stroke::NONE)
                        .corner_radius(7)
                        .min_size(Vec2::new(96.0, 28.0));
                    if ui.add(b).clicked() {
                        self.tab = t;
                    }
                }
            });
        });
    }

    fn overview(&mut self, ui: &mut egui::Ui, path: &Path) {
        let text = std::fs::read_to_string(path.join("recomp/stats.txt")).unwrap_or_default();
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if let Some(s) = parse_stats(&text) {
                let gap = 10.0;
                let w = ((ui.available_width() - gap * 3.0) / 4.0).max(120.0);
                let frac = s.recompiled as f32 / s.functions.max(1) as f32;
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    let tiles = [
                        ("Functions", thousands(s.functions), format!("{} import stubs", thousands(s.stubs)), CYAN),
                        ("Native coverage", format!("{:.2}%", frac * 100.0), format!("{} recompiled", thousands(s.recompiled)), MINT),
                        ("On the emulator", thousands(s.skipped), "functions skipped".into(), if s.skipped > 0 { AMBER } else { MINT }),
                        ("ARM instructions", thousands(s.instructions), format!("in {} C files", thousands(s.files)), CYAN),
                    ];
                    for (label, big, small, c) in tiles {
                        ui.allocate_ui_with_layout(Vec2::new(w, 100.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                            card().show(ui, |ui| {
                                ui.set_width(w - 30.0);
                                ui.label(RichText::new(label.to_uppercase()).size(11.0).color(MUTED).strong());
                                ui.label(RichText::new(big).font(FontId::new(26.0, bold())).color(c));
                                ui.label(RichText::new(small).size(12.0).color(MUTED));
                            });
                        });
                    }
                });
                ui.add_space(10.0);
                card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Recompiled to native code").font(FontId::new(14.5, bold())).color(Color32::WHITE));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(RichText::new(format!("{} / {}", thousands(s.recompiled), thousands(s.functions))).color(MUTED).monospace());
                        });
                    });
                    meter(ui, frac, ui.available_width(), 10.0);
                    if !s.reasons.is_empty() {
                        ui.add_space(10.0);
                        ui.label(RichText::new("WHY FUNCTIONS WERE SKIPPED").size(11.0).color(MUTED).strong());
                        let max = s.reasons.iter().map(|r| r.0).max().unwrap_or(1).max(1);
                        egui::Grid::new("reasons").num_columns(3).spacing([12.0, 6.0]).show(ui, |ui| {
                            for (n, why) in &s.reasons {
                                ui.label(RichText::new(n.to_string()).monospace().color(AMBER));
                                let (r, _) = ui.allocate_exact_size(Vec2::new(160.0, 8.0), Sense::hover());
                                ui.painter().rect_filled(r, 4, Color32::from_rgb(28, 40, 66));
                                ui.painter().rect_filled(Rect::from_min_size(r.min, Vec2::new(r.width() * (*n as f32 / max as f32), r.height())), 4, AMBER.gamma_multiply(0.8));
                                ui.label(RichText::new(why).monospace().color(TEXT));
                                ui.end_row();
                            }
                        });
                    }
                });
            } else {
                card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Not recompiled yet").font(FontId::new(16.0, bold())).color(Color32::WHITE));
                    ui.label(RichText::new("Run Decompile, then Recompile, to see coverage here.").color(MUTED));
                });
            }
            ui.add_space(10.0);
            card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("How it runs").font(FontId::new(14.5, bold())).color(Color32::WHITE));
                ui.add_space(2.0);
                ui.label(RichText::new("The game's ARM code is decompiled by Ghidra and recompiled to C, then to native x86-64 code (recomp/libgame.so). The runtime is Vita3K: its system functions (graphics, audio, files, threads) serve the native code. Functions the recompiler skips, and code it never saw, run on Vita3K's CPU emulator; their addresses go to misses.txt, and Learn adds them to the next build.").color(MUTED));
            });
        });
    }

    fn functions(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.filter).hint_text("🔍  Find a function by name or address").desired_width(360.0).margin(Margin::symmetric(10, 6)));
            ui.label(RichText::new(format!("{} emulated", self.skipped.len())).color(AMBER).size(12.5));
        });
        ui.add_space(4.0);
        let q = self.filter.to_lowercase();
        let shown: Vec<usize> = (0..self.funcs.len()).filter(|&i| q.is_empty() || self.funcs[i].name.to_lowercase().contains(&q) || self.funcs[i].addr.contains(&q)).take(5000).collect();
        let mut pick = None;
        egui::SidePanel::left("funclist").resizable(true).default_width(330.0).frame(egui::Frame::new().fill(PANEL).corner_radius(10).inner_margin(Margin::same(6)).stroke(Stroke::new(1.0f32, EDGE))).show_inside(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink(false).show_rows(ui, 24.0, shown.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y = 2.0;
                for k in range {
                    let i = shown[k];
                    let f = &self.funcs[i];
                    let skipped = self.skipped.contains_key(&f.addr.trim_start_matches("0x").to_lowercase());
                    let sel = self.sel_func == Some(i);
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::click());
                    let p = ui.painter();
                    if sel {
                        p.rect_filled(rect, 6, CYAN.gamma_multiply(0.22));
                    } else if resp.hovered() {
                        p.rect_filled(rect, 6, PANEL_HI);
                    }
                    p.text(rect.left_center() + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, &f.addr, FontId::monospace(12.0), if skipped { AMBER } else { CYAN.gamma_multiply(0.8) });
                    let x = 8.0 + 92.0;
                    let g = elide(ui, &f.name, FontId::monospace(12.5), if sel { Color32::WHITE } else { TEXT }, rect.width() - x - if skipped { 70.0 } else { 8.0 });
                    let gh = g.size().y;
                    ui.painter().galley(egui::pos2(rect.left() + x, rect.center().y - gh / 2.0), g, TEXT);
                    if skipped {
                        ui.painter().text(rect.right_center() - Vec2::new(8.0, 0.0), Align2::RIGHT_CENTER, "emulated", FontId::proportional(11.0), AMBER);
                    }
                    if resp.on_hover_text(format!("{} bytes", f.size)).clicked() {
                        pick = Some(i);
                    }
                }
            });
        });
        if let Some(i) = pick {
            self.show_func(i);
        }
        ui.add_space(2.0);
        ui.columns(2, |cols| {
            let panes: [(&str, Color32, &str, &mut String); 2] = [("Ghidra decompiled C++", CYAN, "g", &mut self.code_ghidra), ("Recompiled C — what runs", MINT, "r", &mut self.code_recomp)];
            for ((title, c, salt, code), ui) in panes.into_iter().zip(cols.iter_mut()) {
                egui::Frame::new().fill(Color32::from_rgb(7, 11, 21)).stroke(Stroke::new(1.0f32, EDGE)).corner_radius(10).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_min_height(ui.available_height() - 4.0);
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                        ui.painter().circle_filled(r.center(), 4.0, c);
                        ui.label(RichText::new(title).font(FontId::new(13.5, bold())).color(Color32::WHITE));
                    });
                    ui.separator();
                    egui::ScrollArea::both().id_salt(salt).auto_shrink(false).show(ui, |ui| {
                        if code.is_empty() {
                            ui.label(RichText::new("Pick a function on the left.").color(MUTED));
                        } else {
                            ui.add(egui::TextEdit::multiline(&mut code.as_str()).code_editor().frame(false).desired_width(f32::INFINITY));
                        }
                    });
                });
            }
        });
    }

    fn log_view(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new().fill(Color32::from_rgb(7, 11, 21)).stroke(Stroke::new(1.0f32, EDGE)).corner_radius(10).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            egui::ScrollArea::vertical().auto_shrink(false).stick_to_bottom(true).show(ui, |ui| {
                if self.log.is_empty() {
                    ui.label(RichText::new("Nothing has run yet.").color(MUTED));
                }
                for (s, k) in &self.log {
                    let (c, mark) = match k {
                        Kind::Info => (TEXT, " "),
                        Kind::Ok => (MINT, "✔"),
                        Kind::Warn => (AMBER, "!"),
                        Kind::Err => (RED, "✖"),
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(mark).color(c).monospace());
                        ui.label(RichText::new(s).color(c).monospace());
                    });
                }
            });
        });
    }

    fn empty(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.12).max(10.0));
            if let Some(t) = self.texture(&ctx, &jobs::studio_dir().join("cover.png")) {
                let w = ui.available_width().min(760.0);
                ui.add(egui::Image::new(&t).fit_to_exact_size(Vec2::new(w, w / 2.0)).corner_radius(16));
            }
            ui.add_space(18.0);
            ui.label(RichText::new("Bring a PS Vita game to native code").font(FontId::new(22.0, bold())).color(Color32::WHITE));
            ui.label(RichText::new("Import a .vpk, or drop one or an installed game folder on this window.").color(MUTED));
            ui.add_space(10.0);
            if ui.add_enabled(self.job.is_none(), primary("+  Import VPK…").min_size(Vec2::new(200.0, 40.0))).clicked() {
                if let Some(f) = rfd::FileDialog::new().add_filter("PS Vita game", &["vpk"]).pick_file() {
                    self.import(f);
                }
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        if self.job.is_some() || self.game.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        // drop a .vpk on the window to import it
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        for d in dropped {
            if d.extension().map(|e| e.eq_ignore_ascii_case("vpk")).unwrap_or(false) || d.join("eboot.bin").exists() {
                self.import(d);
            }
        }
        egui::SidePanel::left("projects")
            .resizable(true)
            .default_width(290.0)
            .width_range(230.0..=420.0)
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(Margin::symmetric(14, 0)).stroke(Stroke::new(1.0f32, EDGE)))
            .show(ctx, |ui| self.sidebar(ui));
        egui::TopBottomPanel::bottom("status")
            .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(Margin::symmetric(16, 4)).stroke(Stroke::new(1.0f32, EDGE)))
            .show(ctx, |ui| self.status_bar(ui));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG).inner_margin(Margin::same(20))).show(ctx, |ui| {
            let Some(p) = self.project() else {
                self.empty(ui);
                return;
            };
            let (path, title, id) = (p.path.clone(), p.title.clone(), p.id.clone());
            let st = self.st(&path);
            self.header(ui, &path, &title, &id, st);
            ui.add_space(12.0);
            self.pipeline(ui, &path, st);
            ui.add_space(12.0);
            self.tabs(ui);
            ui.add_space(8.0);
            match self.tab {
                Tab::Overview => self.overview(ui, &path),
                Tab::Functions => self.functions(ui),
                Tab::Log => self.log_view(ui),
            }
        });
        if hovering {
            let r = ctx.screen_rect();
            let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop")));
            p.rect_filled(r, 0, Color32::from_black_alpha(170));
            p.rect_stroke(r.shrink(24.0), 18, Stroke::new(2.0f32, MINT), egui::StrokeKind::Inside);
            p.text(r.center(), Align2::CENTER_CENTER, "Drop to import", FontId::new(28.0, bold()), MINT);
        }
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
    plat::attach_console();
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = cli(&args) {
        std::process::exit(code);
    }
    let mut viewport = egui::ViewportBuilder::default().with_inner_size([1360.0, 860.0]).with_min_inner_size([980.0, 640.0]).with_title("PSVita Recomp Studio").with_app_id("vita-recomp-studio").with_drag_and_drop(true);
    if let Some(img) = image::open(jobs::studio_dir().join("icon.png")).ok().map(|i| i.to_rgba8()) {
        let (w, h) = img.dimensions();
        viewport = viewport.with_icon(egui::IconData { rgba: img.into_raw(), width: w, height: h });
    }
    let opts = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("PSVita Recomp Studio", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}
