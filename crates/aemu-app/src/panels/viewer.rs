//! The file viewer, a sub-view of the Files tab: the first 4 MiB of a file as
//! text, hex, indented XML or JSON, or a shared preferences table. The file
//! comes from the device: everything shown is plain text made by
//! `aemu_core::view` (control characters visible, never interpreted).

use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, HexRow, MAX_PREF_ROWS, PrefEntry, ToolCommand, ViewKind, detect, first_lines,
    hex_rows, parse_shared_prefs, parse_shared_prefs_partial, plain_lines, plain_text, pretty_json,
    pretty_xml, sanitize_line,
};
use egui::{Button, Key, Label, RichText, ScrollArea, TextWrapMode, Ui};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Most lines kept of a text view; the rest is left out.
pub const MAX_LINES: usize = 100_000;
/// Bytes of a hex dump put on the clipboard by Copy all.
const COPY_HEX_BYTES: usize = 64 * 1024;
/// Bytes per hex row.
const HEX_WIDTH: usize = 16;
/// Characters of a preference value shown in its cell.
const CELL_LIMIT: usize = 300;

/// How the file is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Indented XML or JSON.
    Pretty,
    /// The text as the file has it.
    Raw,
    Hex,
    /// The `shared_prefs` table.
    Table,
}

impl Mode {
    fn label(self, kind: ViewKind) -> &'static str {
        match (self, kind) {
            (Mode::Pretty, _) => "Indented",
            (Mode::Raw, ViewKind::Text) => "Text",
            (Mode::Raw, _) => "Source",
            (Mode::Hex, _) => "Hex",
            (Mode::Table, _) => "Table",
        }
    }
}

/// What arrived for the file.
#[derive(Debug)]
struct Content {
    bytes: Vec<u8>,
    truncated: bool,
    kind: ViewKind,
    mode: Mode,
    modes: Vec<Mode>,
    raw: Vec<String>,
    pretty: Option<Vec<String>>,
    prefs: Option<Vec<PrefEntry>>,
    /// The preferences file was cut: the table has the entries before the cut.
    prefs_cut: bool,
    /// Lines were left out ([`MAX_LINES`]).
    lines_cut: bool,
}

/// Lets one viewer build run at a time in a device's Files tab: a file
/// opened while another is still being made into views waits until that
/// build has ended (a replaced viewer's build stops at its next step).
#[derive(Debug, Default, Clone)]
pub struct BuildSlot(Arc<SlotState>);

#[derive(Debug, Default)]
pub struct SlotState {
    /// A build holds the slot.
    taken: AtomicBool,
    /// Build threads running now, and the most that ever ran at once.
    threads: AtomicUsize,
    peak: AtomicUsize,
}

impl BuildSlot {
    /// How many build threads run now.
    #[cfg(test)]
    pub fn running(&self) -> usize {
        self.0.threads.load(Ordering::SeqCst)
    }

    /// The most build threads that ran at once.
    #[cfg(test)]
    pub fn peak(&self) -> usize {
        self.0.peak.load(Ordering::SeqCst)
    }

    /// Takes the slot if it is free; it is free again when the guard goes.
    fn take(&self) -> Option<SlotGuard> {
        self.0
            .taken
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| SlotGuard(self.0.clone()))
    }
}

/// Holds the build slot while a build runs (on the build's thread).
struct SlotGuard(Arc<SlotState>);

impl SlotGuard {
    /// Counts the build thread as running until the guard goes.
    fn running(self) -> RunningGuard {
        let now = self.0.threads.fetch_add(1, Ordering::SeqCst) + 1;
        self.0.peak.fetch_max(now, Ordering::SeqCst);
        RunningGuard(self)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::SeqCst);
    }
}

struct RunningGuard(SlotGuard);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        (self.0).0.threads.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Content {
    /// The views of the file, or `None` once `cancel` is set (checked
    /// between the passes over the bytes).
    fn build(path: &str, bytes: Vec<u8>, truncated: bool, cancel: &AtomicBool) -> Option<Content> {
        let stop = || cancel.load(Ordering::SeqCst);
        let kind = detect(path, &bytes);
        let binary = matches!(kind, ViewKind::Hex | ViewKind::Sqlite | ViewKind::BinaryXml);
        let text = (!binary).then(|| String::from_utf8_lossy(&bytes).into_owned());
        // Only the lines that are kept are made plain.
        let lines_of = |s: &str| {
            plain_lines(
                &plain_text(first_lines(s, MAX_LINES + 1).as_bytes()),
                MAX_LINES + 1,
            )
        };
        if stop() {
            return None;
        }
        let mut raw = text.as_deref().map(lines_of).unwrap_or_default();
        if stop() {
            return None;
        }
        let pretty_lines = text
            .as_deref()
            .and_then(|t| match kind {
                ViewKind::Json => pretty_json(t),
                ViewKind::Xml | ViewKind::Prefs => pretty_xml(t),
                _ => None,
            })
            .map(|p| lines_of(&p));
        if stop() {
            return None;
        }
        let (prefs, prefs_cut) = match (&text, kind) {
            (Some(t), ViewKind::Prefs) if truncated => match parse_shared_prefs_partial(t) {
                Ok((rows, cut)) => (Some(rows), cut),
                Err(_) => (None, false),
            },
            (Some(t), ViewKind::Prefs) => (parse_shared_prefs(t).ok(), false),
            _ => (None, false),
        };
        let mut lines_cut = raw.len() > MAX_LINES;
        raw.truncate(MAX_LINES);
        let pretty = pretty_lines.map(|mut l| {
            lines_cut |= l.len() > MAX_LINES;
            l.truncate(MAX_LINES);
            l
        });
        let mut modes = Vec::new();
        if prefs.is_some() {
            modes.push(Mode::Table);
        }
        if pretty.is_some() {
            modes.push(Mode::Pretty);
        }
        if !binary {
            modes.push(Mode::Raw);
        }
        modes.push(Mode::Hex);
        if stop() {
            return None;
        }
        Some(Content {
            mode: modes[0],
            modes,
            bytes,
            truncated,
            kind,
            raw,
            pretty,
            prefs,
            prefs_cut,
            lines_cut,
        })
    }

    /// The text Copy all puts on the clipboard for the mode on show.
    fn copy_text(&self) -> String {
        match self.mode {
            Mode::Pretty => self.pretty.as_deref().unwrap_or_default().join("\n"),
            Mode::Raw => self.raw.join("\n"),
            Mode::Hex => {
                let part = &self.bytes[..self.bytes.len().min(COPY_HEX_BYTES)];
                hex_rows(part, 0, part.len() / HEX_WIDTH + 1)
                    .iter()
                    .map(hex_line)
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            Mode::Table => self
                .prefs
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|p| format!("{}\t{}\t{}", p.name, p.kind, p.value))
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    fn lines(&self) -> &[String] {
        match self.mode {
            Mode::Pretty => self.pretty.as_deref().unwrap_or_default(),
            _ => &self.raw,
        }
    }
}

fn hex_line(row: &HexRow) -> String {
    format!("{:08x}  {}  {}", row.offset, row.hex, row.ascii)
}

#[derive(Debug)]
enum State {
    /// Waiting for the device.
    Loading,
    /// The bytes arrived; another file's build still runs.
    Queued {
        bytes: Vec<u8>,
        truncated: bool,
    },
    /// The bytes are being made into views on another thread.
    Building(std::sync::mpsc::Receiver<Content>),
    Failed,
    Ready(Box<Content>),
}

/// One open file.
#[derive(Debug)]
pub struct Viewer {
    path: String,
    state: State,
    /// Set by "Open as database": the path of the SQLite file the database
    /// browser should open (the panel takes it).
    pub database_request: Option<String>,
    /// The tab's build slot.
    slot: BuildSlot,
    /// Set when the viewer goes: its build stops.
    cancel: Arc<AtomicBool>,
}

impl Drop for Viewer {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl Viewer {
    /// Starts viewing `path`: asks the device for its first bytes.
    pub fn open(id: &str, path: String, slot: &BuildSlot, out: &mut Vec<Command>) -> Viewer {
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ReadFile { path: path.clone() },
        });
        Viewer {
            path,
            state: State::Loading,
            database_request: None,
            slot: slot.clone(),
            cancel: Arc::default(),
        }
    }

    /// The file's bytes arrived (one for another file is out of date and
    /// ignored).
    pub fn content(&mut self, path: &str, bytes: Vec<u8>, truncated: bool) {
        if path == self.path && matches!(self.state, State::Loading) {
            self.state = State::Queued { bytes, truncated };
            self.start();
        }
    }

    /// Starts making the views once the tab's build slot is free. Up to
    /// 4 MiB of text is cleaned and indented: not on the thread that draws.
    fn start(&mut self) {
        if !matches!(self.state, State::Queued { .. }) {
            return;
        }
        let Some(guard) = self.slot.take() else {
            return;
        };
        let State::Queued { bytes, truncated } = std::mem::replace(&mut self.state, State::Loading)
        else {
            return;
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let path = self.path.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || {
            let _running = guard.running();
            if let Some(content) = Content::build(&path, bytes, truncated, &cancel) {
                let _ = tx.send(content);
            }
        });
        self.state = State::Building(rx);
    }

    /// Reading `path` failed (the notice says why); a failure of another
    /// file, or one that comes after the file arrived, changes nothing.
    pub fn failed(&mut self, path: &str) {
        if path == self.path && matches!(self.state, State::Loading) {
            self.state = State::Failed;
        }
    }

    /// Takes the views once they are built. Returns whether it is still
    /// waiting for them.
    fn poll(&mut self) -> bool {
        self.start();
        if matches!(self.state, State::Queued { .. }) {
            return true;
        }
        let State::Building(rx) = &self.state else {
            return false;
        };
        match rx.try_recv() {
            Ok(c) => self.state = State::Ready(Box::new(c)),
            Err(std::sync::mpsc::TryRecvError::Empty) => return true,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => self.state = State::Failed,
        }
        false
    }

    pub fn kind(&self) -> Option<ViewKind> {
        match &self.state {
            State::Ready(c) => Some(c.kind),
            _ => None,
        }
    }

    /// "Open as database": hands the file to the database browser.
    pub fn open_as_database(&mut self) {
        if self.kind() == Some(ViewKind::Sqlite) {
            self.database_request = Some(self.path.clone());
        }
    }

    /// Draws the viewer; returns whether the user went back to the list.
    pub fn ui(&mut self, ui: &mut Ui) -> bool {
        let mut back = ui.input(|i| i.key_pressed(Key::Escape));
        if self.poll() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(50));
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button("Back").clicked() {
                back = true;
            }
            ui.add(
                Label::new(RichText::new(sanitize_line(&truncate(&self.path, 80), false)).strong())
                    .truncate(),
            );
        });
        match &mut self.state {
            State::Loading | State::Queued { .. } | State::Building(_) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, "Reading the file…");
                });
            }
            State::Failed => muted(ui, "The file couldn't be opened."),
            State::Ready(c) => {
                let mut open_db = false;
                ui.horizontal_wrapped(|ui| {
                    for m in c.modes.clone() {
                        ui.selectable_value(&mut c.mode, m, m.label(c.kind));
                    }
                    if ui.button("Copy all").clicked() {
                        let text = c.copy_text();
                        ui.ctx().copy_text(text);
                    }
                    if c.kind == ViewKind::Sqlite {
                        open_db = ui
                            .add(Button::new("Open as database"))
                            .on_hover_text("Browse the tables of this SQLite file")
                            .clicked();
                    }
                });
                if c.truncated {
                    muted(ui, "Showing the first 4 MiB");
                }
                if c.prefs_cut && c.mode == Mode::Table {
                    muted(ui, "The file is cut: showing the entries before the cut");
                }
                if c.lines_cut && c.mode != Mode::Hex {
                    muted(ui, format!("Showing the first {MAX_LINES} lines"));
                }
                match c.kind {
                    ViewKind::BinaryXml => muted(ui, "Compiled Android XML, shown as hex."),
                    ViewKind::Sqlite => muted(ui, "A SQLite database, shown as hex."),
                    ViewKind::Prefs if c.prefs.is_none() => {
                        muted(ui, "Couldn't read this as preferences.");
                    }
                    ViewKind::Json | ViewKind::Xml if c.pretty.is_none() => muted(
                        ui,
                        "Not shown indented: the file is cut or isn't well-formed.",
                    ),
                    _ => {}
                }
                draw(ui, c);
                if open_db {
                    self.open_as_database();
                }
            }
        }
        back
    }
}

#[cfg(test)]
impl Viewer {
    /// Waits for the views of the bytes that arrived.
    pub fn settle(&mut self) {
        let start = std::time::Instant::now();
        while self.poll() {
            assert!(start.elapsed().as_secs() < 20, "the views never came");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn mode(&self) -> Option<Mode> {
        match &self.state {
            State::Ready(c) => Some(c.mode),
            _ => None,
        }
    }

    pub fn modes(&self) -> Vec<Mode> {
        match &self.state {
            State::Ready(c) => c.modes.clone(),
            _ => Vec::new(),
        }
    }

    pub fn set_mode(&mut self, mode: Mode) {
        if let State::Ready(c) = &mut self.state
            && c.modes.contains(&mode)
        {
            c.mode = mode;
        }
    }
}

fn draw(ui: &mut Ui, c: &Content) {
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    let area = ScrollArea::both().auto_shrink([false, false]);
    match c.mode {
        Mode::Hex => {
            let rows = c.bytes.len().div_ceil(HEX_WIDTH);
            area.id_salt("viewer-hex")
                .show_rows(ui, row_height, rows, |ui, range| {
                    for row in hex_rows(&c.bytes, range.start * HEX_WIDTH, range.len()) {
                        mono(ui, hex_line(&row));
                    }
                });
        }
        Mode::Table => {
            let prefs = c.prefs.as_deref().unwrap_or_default();
            if prefs.len() >= MAX_PREF_ROWS {
                muted(ui, format!("Showing the first {MAX_PREF_ROWS} entries"));
            }
            area.id_salt("viewer-table")
                .show_rows(ui, row_height, prefs.len(), |ui, range| {
                    for p in &prefs[range] {
                        let line = format!(
                            "{:<28} {:<8} {}",
                            truncate(&p.name, 28),
                            p.kind,
                            truncate(&p.value.replace('\n', " "), CELL_LIMIT)
                        );
                        mono(ui, line);
                    }
                });
        }
        Mode::Pretty | Mode::Raw => {
            let lines = c.lines();
            area.id_salt(("viewer-text", c.mode as u8)).show_rows(
                ui,
                row_height,
                lines.len(),
                |ui, range| {
                    for line in &lines[range] {
                        mono(ui, line.clone());
                    }
                },
            );
        }
    }
}

fn mono(ui: &mut Ui, text: String) {
    ui.add(Label::new(RichText::new(text).monospace()).wrap_mode(TextWrapMode::Extend));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opened(path: &str) -> (Viewer, Vec<Command>) {
        let mut out = Vec::new();
        (
            Viewer::open("d", path.into(), &BuildSlot::default(), &mut out),
            out,
        )
    }

    #[test]
    fn opening_five_files_quickly_runs_one_build_at_a_time() {
        let slot = BuildSlot::default();
        // Big enough that a build takes a while: a 4 MiB JSON file.
        let json = format!("[{}0]", "1,".repeat(2 * 1024 * 1024 - 2)).into_bytes();
        let mut viewer = None;
        for n in 0..5 {
            let path = format!("/x/{n}.json");
            let mut v = Viewer::open("d", path.clone(), &slot, &mut Vec::new());
            v.content(&path, json.clone(), false);
            // The one before is replaced: its build is told to stop.
            viewer = Some(v);
            assert!(slot.running() <= 1, "{} builds run", slot.running());
        }
        let mut v = viewer.expect("opened");
        let start = std::time::Instant::now();
        while v.poll() {
            assert!(slot.running() <= 1);
            assert!(start.elapsed().as_secs() < 30, "the last file never came");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(v.kind(), Some(ViewKind::Json), "the last file opens");
        drop(v);
        let start = std::time::Instant::now();
        while slot.running() > 0 {
            assert!(start.elapsed().as_secs() < 10, "the slot stays taken");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(slot.peak(), 1, "never two builds at once");
    }

    #[test]
    fn a_cancelled_build_makes_nothing() {
        let stop = AtomicBool::new(true);
        assert!(Content::build("/x/a.txt", b"hi".to_vec(), false, &stop).is_none());
        let go = AtomicBool::new(false);
        assert!(Content::build("/x/a.txt", b"hi".to_vec(), false, &go).is_some());
    }

    #[test]
    fn opening_asks_the_device_for_the_file() {
        let (v, out) = opened("/sdcard/a.txt");
        assert_eq!(v.path(), "/sdcard/a.txt");
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { id, cmd: ToolCommand::ReadFile { path } }]
                if id == "d" && path == "/sdcard/a.txt"
        ));
        assert!(v.kind().is_none());
    }

    #[test]
    fn text_is_shown_as_text_and_can_switch_to_hex() {
        let (mut v, _) = opened("/sdcard/a.txt");
        v.content("/sdcard/a.txt", b"one\ntwo\x1b[0m\n".to_vec(), false);
        v.settle();
        assert_eq!(v.kind(), Some(ViewKind::Text));
        assert_eq!(v.mode(), Some(Mode::Raw));
        assert_eq!(v.modes(), [Mode::Raw, Mode::Hex]);
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.raw, ["one", "two\u{241b}[0m", ""]);
        v.set_mode(Mode::Hex);
        assert_eq!(v.mode(), Some(Mode::Hex));
        v.set_mode(Mode::Table);
        assert_eq!(v.mode(), Some(Mode::Hex), "a mode the file has none of");
    }

    #[test]
    fn json_opens_indented_and_falls_back_to_the_source() {
        let (mut v, _) = opened("/x/a.json");
        v.content("/x/a.json", br#"{"a":[1,2]}"#.to_vec(), false);
        v.settle();
        assert_eq!(v.modes(), [Mode::Pretty, Mode::Raw, Mode::Hex]);
        assert_eq!(v.mode(), Some(Mode::Pretty));
        // Cut in the middle: no indented view.
        let (mut v, _) = opened("/x/b.json");
        v.content("/x/b.json", br#"{"a":[1,"#.to_vec(), true);
        v.settle();
        assert_eq!(v.modes(), [Mode::Raw, Mode::Hex]);
        assert_eq!(v.mode(), Some(Mode::Raw));
    }

    #[test]
    fn shared_prefs_open_as_a_table() {
        let src = br#"<?xml version='1.0'?><map><int name="a" value="1"/></map>"#;
        let (mut v, _) = opened("/data/data/p/shared_prefs/p.xml");
        v.content("/data/data/p/shared_prefs/p.xml", src.to_vec(), false);
        v.settle();
        assert_eq!(v.kind(), Some(ViewKind::Prefs));
        assert_eq!(v.mode(), Some(Mode::Table));
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.copy_text(), "a\tint\t1");
    }

    #[test]
    fn binary_files_open_as_hex_and_sqlite_can_open_as_a_database() {
        let (mut v, _) = opened("/x/a.db");
        v.content("/x/a.db", b"SQLite format 3\0abc".to_vec(), false);
        v.settle();
        assert_eq!(v.kind(), Some(ViewKind::Sqlite));
        assert_eq!(v.modes(), [Mode::Hex]);
        v.open_as_database();
        assert_eq!(v.database_request.as_deref(), Some("/x/a.db"));
        // Other files never ask for the database browser.
        let (mut t, _) = opened("/x/a.txt");
        t.content("/x/a.txt", b"hi".to_vec(), false);
        t.settle();
        t.open_as_database();
        assert!(t.database_request.is_none());
    }

    #[test]
    fn hex_copy_is_a_dump_of_the_first_bytes() {
        let (mut v, _) = opened("/x/a.bin");
        v.content("/x/a.bin", vec![0u8; COPY_HEX_BYTES * 2], true);
        v.settle();
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.copy_text().lines().count(), COPY_HEX_BYTES / HEX_WIDTH);
        assert!(c.truncated);
    }

    #[test]
    fn long_text_is_cut_at_the_line_limit() {
        let (mut v, _) = opened("/x/a.txt");
        v.content("/x/a.txt", "a\n".repeat(MAX_LINES + 5).into_bytes(), false);
        v.settle();
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.raw.len(), MAX_LINES);
        assert!(c.lines_cut);
    }

    #[test]
    fn answers_for_another_file_or_after_a_failure_change_nothing() {
        let (mut v, _) = opened("/x/a.txt");
        v.content("/x/other.txt", b"no".to_vec(), false);
        v.settle();
        assert!(v.kind().is_none());
        v.failed("/x/a.txt");
        assert!(matches!(v.state, State::Failed));
        v.content("/x/a.txt", b"late".to_vec(), false);
        v.settle();
        assert!(v.kind().is_none());
    }

    /// Each view's rows are drawn as far apart as `show_rows` counts them
    /// (its row height plus the spacing), so a list scrolled to the end ends
    /// at the bottom of the view.
    #[test]
    fn rows_are_drawn_as_tall_as_the_list_counts_them() {
        let text: String = (0..100).map(|i| format!("l{i}\n")).collect();
        let prefs: String = (0..100)
            .map(|i| format!("<string name=\"k{i}\">v</string>"))
            .collect();
        let cases = [
            ("/x/a.txt", text.into_bytes(), Mode::Raw),
            (
                "/x/p.xml",
                format!("<map>{prefs}</map>").into_bytes(),
                Mode::Table,
            ),
            ("/x/b.bin", vec![0u8; 4096], Mode::Hex),
        ];
        let ctx = egui::Context::default();
        for (path, bytes, mode) in cases {
            let c = Content::build(path, bytes, false, &AtomicBool::new(false)).expect("built");
            let c = Content { mode, ..c };
            let mut want = 0.0;
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(900.0, 400.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| {
                want =
                    ui.text_style_height(&egui::TextStyle::Monospace) + ui.spacing().item_spacing.y;
                draw(ui, &c);
            });
            out.textures_delta.clear();
            let texts = match mode {
                Mode::Table => [
                    format!("{:<28} {:<8} {}", "k0", "string", "v"),
                    format!("{:<28} {:<8} {}", "k5", "string", "v"),
                ],
                Mode::Hex => [
                    hex_line(&hex_rows(&c.bytes, 0, 1)[0]),
                    hex_line(&hex_rows(&c.bytes, 5 * HEX_WIDTH, 1)[0]),
                ],
                _ => ["l0".to_string(), "l5".to_string()],
            };
            let step = super::super::lines::row_step(&out.shapes, [&texts[0], &texts[1]], [0, 5]);
            assert!(
                (step - want).abs() < 0.5,
                "{mode:?}: rows {step} apart, counted {want}"
            );
        }
    }

    #[test]
    fn every_state_draws() {
        let ctx = egui::Context::default();
        let run = |v: &mut Viewer| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(400.0, 300.0),
                )),
                ..Default::default()
            };
            ctx.run_ui(input, |ui| {
                v.ui(ui);
            })
            .textures_delta
            .clear();
        };
        let (mut v, _) = opened("/x/a.txt");
        run(&mut v);
        v.content("/x/a.txt", b"hello\n".to_vec(), true);
        v.settle();
        run(&mut v);
        for m in [Mode::Hex, Mode::Raw] {
            v.set_mode(m);
            run(&mut v);
        }
        let (mut p, _) = opened("/x/p.xml");
        p.content(
            "/x/p.xml",
            b"<map><int name='a' value='1'/></map>".to_vec(),
            false,
        );
        p.settle();
        run(&mut p);
        let (mut f, _) = opened("/x/f");
        f.failed("/x/f");
        run(&mut f);
    }

    #[test]
    fn a_failure_of_another_file_or_a_late_one_changes_nothing() {
        let (mut v, _) = opened("/x/a.txt");
        v.failed("/x/earlier.txt");
        assert!(matches!(v.state, State::Loading));
        v.content("/x/a.txt", b"hi".to_vec(), false);
        v.settle();
        v.failed("/x/a.txt");
        assert_eq!(v.kind(), Some(ViewKind::Text));
        let (mut w, _) = opened("/x/a.txt");
        w.failed("/x/a.txt");
        assert!(matches!(w.state, State::Failed));
    }

    #[test]
    fn the_views_are_built_off_the_calling_thread() {
        let (mut v, _) = opened("/x/a.txt");
        v.content("/x/a.txt", b"hi".to_vec(), false);
        assert!(
            matches!(v.state, State::Building(_) | State::Queued { .. }),
            "not built inline"
        );
        v.settle();
        assert!(matches!(v.state, State::Ready(_)));
    }

    #[test]
    fn only_the_kept_lines_are_made_plain_and_the_label_is_plain() {
        let (mut v, _) = opened("/x/a.txt");
        let text = format!("{}tail\u{202e}\n", "a\n".repeat(MAX_LINES + 10));
        v.content("/x/a.txt", text.into_bytes(), false);
        v.settle();
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.raw.len(), MAX_LINES);
        // Controls in the path never reach the label.
        let label = sanitize_line(&truncate("/x/a\u{202e}\u{1b}b", 80), false);
        assert_eq!(label, "/x/a\u{241b}b");
    }

    #[test]
    fn a_cut_prefs_file_shows_a_partial_table() {
        let src = b"<map><int name=\"a\" value=\"1\"/><string name=\"b\">tw";
        let (mut v, _) = opened("/x/p.xml");
        v.content("/x/p.xml", src.to_vec(), true);
        v.settle();
        let State::Ready(c) = &v.state else {
            panic!("ready")
        };
        assert_eq!(c.mode, Mode::Table);
        assert!(c.prefs_cut);
        assert_eq!(c.prefs.as_ref().map(Vec::len), Some(1));
    }
}
