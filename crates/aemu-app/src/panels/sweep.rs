//! The exported activity sweep of an app's report (M7 F16): "Sweep N
//! activities…" beside the exported components, a consent that names the
//! app and the count, Stop at any time, and the contact sheet: each
//! activity's name, how it ended (shown, crashed, refused with its line,
//! timeout) and a 360 px-wide thumbnail.
//!
//! The sheet lives in this window's memory only: nothing is logged or put
//! in a workspace. "Save sheet…" writes it, when the user asks, into a new
//! owner-only folder (never over anything): the PNGs and an `index.md`.
//! Device text (a crash, a refusal's line) is plain text through `clean`,
//! in the sheet and in the Markdown, which escapes it; what looks secret is
//! shown hidden until "Show secret text" and is always hidden on disk.

use super::app_report::clean;
use super::highlights::clock_now;
use super::launcher::NO_DEVICE;
use super::menu::small_note;
use crate::widgets::muted;
use aemu_core::{
    Command, MAX_SWEEP, SweepCommand, SweepResult, SweepUpdate, ToolCommand, sweep_consent,
};
use egui::{Button, TextureHandle, TextureOptions, Ui, vec2};
use std::fmt;
use std::io::{self, Write};
use std::path::Path;

/// The width of a sheet's thumbnails, in pixels.
pub const THUMB_WIDTH: u32 = 360;
/// The width a thumbnail is drawn at in the sheet.
const CARD_WIDTH: f32 = 120.0;
/// Shown with the consent and the sheet.
pub const NOTE_SECRETS: &str = "Screenshots may show secrets that are on the screen, and crash or refusal text may hold them too (what looks secret is hidden until Show secret text, and a saved sheet keeps it hidden). The sheet stays in this window's memory until you save or clear it.";
/// The switch that shows a row's device text as the device gave it.
pub const SHOW_SECRET: &str = "Show secret text";
/// Why the sweep can't start: nothing to sweep.
pub const NO_ACTIVITIES: &str = "No exported activities match the filter.";
/// Why Save sheet… is off while a sweep runs.
pub const WAIT_FOR_SWEEP: &str = "Wait for the sweep to end, or stop it.";
/// The most characters of a row's device text shown in the sheet.
const DETAIL_CHARS: usize = 300;
/// The most characters of a name in the sheet.
const NAME_CHARS: usize = 200;
/// The largest screenshot decoded, in bytes.
const MAX_SHOT: usize = 32 * 1024 * 1024;
/// The widest and tallest screenshot decoded.
const MAX_SIDE: u32 = 8192;
/// The most the decoder may allocate.
const MAX_DECODE: u64 = 512 * 1024 * 1024;

/// Why the sweep can't start: too many activities.
pub fn too_many(n: usize) -> String {
    format!(
        "{n} exported activities match. A sweep starts at most {MAX_SWEEP}: filter the list to {MAX_SWEEP} or fewer."
    )
}

/// One row of the contact sheet: the activity, how it ended and its
/// thumbnail (PNG, [`THUMB_WIDTH`] wide). `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct SheetRow {
    pub name: String,
    pub result: SweepResult,
    /// The result's device text with what looks secret hidden (the core's
    /// redaction over the whole text, before any cut), when it has any.
    pub hidden: Option<String>,
    pub png: Option<Vec<u8>>,
}

impl SheetRow {
    /// The device text to show: as the device gave it only when `reveal`.
    fn text(&self, reveal: bool) -> Option<&str> {
        let raw = result_text(&self.result)?;
        match (&self.hidden, reveal) {
            (Some(h), false) => Some(h),
            _ => Some(raw),
        }
    }

    /// The device text a saved sheet writes: always with secrets hidden
    /// (checked here again, should the core's form be missing).
    fn saved_text(&self) -> Option<String> {
        self.text(false)
            .map(|t| aemu_core::redact_secrets(t).into_owned())
    }
}

impl fmt::Debug for SheetRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SheetRow")
            .field("name_len", &self.name.len())
            .field("result", &self.result)
            .field("hidden_len", &self.hidden.as_ref().map(String::len))
            .field("png_len", &self.png.as_ref().map(Vec::len))
            .finish()
    }
}

/// `png` (a screenshot) made `width` pixels wide, keeping its shape, as a
/// PNG; a narrower one keeps its size. `None` when it isn't a PNG within
/// the decoder's limits.
pub fn thumbnail_png(png: &[u8], width: u32) -> Option<Vec<u8>> {
    use image::{ImageFormat, ImageReader, Limits, imageops::FilterType};
    use std::io::Cursor;
    if png.len() > MAX_SHOT || width == 0 {
        return None;
    }
    if image::guess_format(png).ok()? != ImageFormat::Png {
        return None;
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE);
    let mut reader = ImageReader::with_format(Cursor::new(png), ImageFormat::Png);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let img = if img.width() > width {
        let height = (u64::from(img.height()) * u64::from(width) / u64::from(img.width())).max(1);
        img.resize_exact(width, u32::try_from(height).ok()?, FilterType::Triangle)
    } else {
        img
    };
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .ok()?;
    Some(out)
}

/// Writes the sheet into the new folder `dir` (an error, and nothing
/// written, when anything is there already, a link included): one PNG per
/// row that has a thumbnail and `index.md`, with device text only in its
/// hidden form. The folder is owner-only (0700; on Windows a protected
/// DACL for the current user) and so is every file (0600), each created
/// new, never replaced. A save that fails part way removes the folder it
/// made.
pub fn save_sheet(dir: &Path, rows: &[SheetRow]) -> io::Result<()> {
    write_sheet(dir, rows, write_new)
}

/// [`save_sheet`] with its file writer.
fn write_sheet(
    dir: &Path,
    rows: &[SheetRow],
    mut write: impl FnMut(&Path, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    // Made new here (never an existing folder or a link), then owner-only.
    std::fs::create_dir(dir)?;
    let written =
        aemu_core::ensure_owner_only_dir(dir).and_then(|()| fill_sheet(dir, rows, &mut write));
    if written.is_err() {
        // The folder is ours: made just now by this save.
        let _ = std::fs::remove_dir_all(dir);
    }
    written
}

fn fill_sheet(
    dir: &Path,
    rows: &[SheetRow],
    write: &mut impl FnMut(&Path, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut md = String::from("# Exported activity sweep\n\n");
    md.push_str(&format!("{NOTE_SECRETS}\n\n"));
    md.push_str("| # | Activity | Result | Screenshot |\n|---|---|---|---|\n");
    let mut details = String::new();
    for (i, row) in rows.iter().enumerate() {
        let n = i + 1;
        let shot = match &row.png {
            Some(png) => {
                let file = format!("{n:03}-{}.png", file_part(&row.name));
                write(&dir.join(&file), png)?;
                format!("![{n}]({file})")
            }
            None => "none".to_owned(),
        };
        md.push_str(&format!(
            "| {n} | {} | {} | {shot} |\n",
            md_escape(&clean(&row.name, NAME_CHARS)),
            result_label(&row.result)
        ));
        if let Some(text) = row.saved_text() {
            details.push_str(&format!(
                "\n## {n}. {}\n\n",
                md_escape(&clean(&row.name, NAME_CHARS))
            ));
            // An indented block: shown as typed, and no line of it can end
            // the block.
            for line in aemu_core::sanitize_text(&text).lines() {
                details.push_str("    ");
                details.push_str(line);
                details.push('\n');
            }
        }
    }
    if !details.is_empty() {
        md.push_str("\n# Details\n");
        md.push_str(&details);
    }
    write(&dir.join("index.md"), md.as_bytes())
}

/// A new owner-only file (an existing file or link is an error).
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = aemu_core::create_owner_only_file(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// The last part of a class name, made a safe file name part.
fn file_part(name: &str) -> String {
    let last = name.rsplit('.').next().unwrap_or(name);
    let safe: String = last
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' => c,
            _ => '_',
        })
        .take(60)
        .collect();
    if safe.is_empty() {
        "activity".to_owned()
    } else {
        safe
    }
}

/// Text made inert in Markdown: one line, every special character escaped.
fn md_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
            | '!' | '|' | '<' | '>' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// What a result is called.
pub fn result_label(result: &SweepResult) -> &'static str {
    match result {
        SweepResult::Shown => "Shown",
        SweepResult::Crashed(_) => "Crashed",
        SweepResult::Refused(_) => "Refused",
        SweepResult::Timeout => "Timeout (20 s)",
    }
}

/// The device text of a result, if it has any.
fn result_text(result: &SweepResult) -> Option<&str> {
    match result {
        SweepResult::Crashed(t) | SweepResult::Refused(t) => Some(t),
        SweepResult::Shown | SweepResult::Timeout => None,
    }
}

/// Where the sweep is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Idle,
    /// The consent is shown for these activities.
    Confirm(Vec<String>),
    Running {
        total: usize,
        since: String,
    },
    Ended {
        total: usize,
        stopped: bool,
        at: String,
    },
}

/// The sweep of one app's report.
pub struct SweepPane {
    package: String,
    state: State,
    rows: Vec<SheetRow>,
    /// Each row's small texture, made when first drawn.
    textures: Vec<Option<TextureHandle>>,
    /// What the last save said.
    saved: Option<String>,
    /// "Show secret text" (off at first, never saved).
    pub reveal: bool,
}

impl fmt::Debug for SweepPane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SweepPane")
            .field("package_len", &self.package.len())
            .field("state", &std::mem::discriminant(&self.state))
            .field("rows", &self.rows.len())
            .finish()
    }
}

impl SweepPane {
    pub fn new(package: &str) -> SweepPane {
        SweepPane {
            package: package.to_owned(),
            state: State::Idle,
            rows: Vec::new(),
            textures: Vec::new(),
            saved: None,
            reveal: false,
        }
    }

    /// A sweep is on its way.
    pub fn running(&self) -> bool {
        matches!(self.state, State::Running { .. })
    }

    /// The sheet's rows.
    #[cfg(test)]
    pub fn rows(&self) -> &[SheetRow] {
        &self.rows
    }

    /// The Stop to send when the report goes while a sweep runs.
    pub fn stop_command(&self, device: &str) -> Option<Command> {
        self.running().then(|| stop(device))
    }

    /// An answer of the core's sweep.
    pub fn update(&mut self, update: SweepUpdate) {
        match update {
            SweepUpdate::Row {
                name,
                result,
                hidden,
                png,
                ..
            } => {
                if !self.running() {
                    return;
                }
                let png = png.and_then(|p| thumbnail_png(&p, THUMB_WIDTH));
                self.rows.push(SheetRow {
                    name,
                    result,
                    hidden,
                    png,
                });
                self.textures.push(None);
            }
            SweepUpdate::Done { stopped } => {
                if let State::Running { total, .. } = self.state {
                    self.state = State::Ended {
                        total,
                        stopped: stopped || self.rows.len() < total,
                        at: clock_now(),
                    };
                }
            }
        }
    }

    /// Starts a sweep of `activities` on `device` (after the consent).
    pub fn start(&mut self, device: &str, activities: Vec<String>, out: &mut Vec<Command>) {
        self.rows.clear();
        self.textures.clear();
        self.saved = None;
        self.state = State::Running {
            total: activities.len(),
            since: clock_now(),
        };
        out.push(Command::Tool {
            id: device.to_owned(),
            cmd: ToolCommand::Sweep(SweepCommand::Start {
                device: device.to_owned(),
                package: self.package.clone(),
                activities,
            }),
        });
    }

    fn clear(&mut self) {
        self.rows.clear();
        self.textures.clear();
        self.saved = None;
        self.state = State::Idle;
    }

    fn save(&mut self) {
        let name = format!(
            "sweep-{}-{}",
            file_part(&self.package.replace('.', "_")),
            clock_now().replace(':', "")
        );
        let Some(dir) = crate::pickers::pick_sweep_sheet(&name) else {
            return;
        };
        self.saved = Some(save_result(&dir, save_sheet(&dir, &self.rows)));
    }
}

/// What a save says.
fn save_result(dir: &Path, result: io::Result<()>) -> String {
    match result {
        Ok(()) => format!("Saved the sheet to {}", dir.display()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            "Something with that name is already there, and a sheet never replaces anything. Choose a new name.".to_owned()
        }
        Err(e) => format!("The sheet couldn't be saved: {e}"),
    }
}

fn stop(device: &str) -> Command {
    Command::Tool {
        id: device.to_owned(),
        cmd: ToolCommand::Sweep(SweepCommand::Stop(device.to_owned())),
    }
}

/// The sweep's controls and sheet for the exported `activities` the list
/// shows (`device`: the app's device, none for an APK file).
pub fn show_sweep(
    ui: &mut Ui,
    pane: &mut SweepPane,
    activities: &[String],
    device: Option<&str>,
    out: &mut Vec<Command>,
) {
    match pane.state.clone() {
        State::Idle | State::Ended { .. } => {
            let n = activities.len();
            let reason = match device {
                None => Some(NO_DEVICE.to_owned()),
                Some(_) if n == 0 => Some(NO_ACTIVITIES.to_owned()),
                Some(_) if n > MAX_SWEEP => Some(too_many(n)),
                Some(_) => None,
            };
            let label = format!("Sweep {n} activities…");
            if ui
                .add_enabled(reason.is_none(), Button::new(label))
                .clicked()
            {
                pane.state = State::Confirm(activities.to_vec());
            }
            if let Some(reason) = &reason {
                small_note(ui, reason);
            }
        }
        State::Confirm(list) => {
            ui.label(sweep_consent(list.len(), &clean(&pane.package, NAME_CHARS)));
            small_note(ui, NOTE_SECRETS);
            ui.horizontal(|ui| {
                if ui.button("Start sweep").clicked()
                    && let Some(device) = device
                {
                    pane.start(device, list.clone(), out);
                }
                if ui.button("Cancel").clicked() {
                    pane.state = State::Idle;
                }
            });
            if device.is_none() {
                small_note(ui, NO_DEVICE);
            }
        }
        State::Running { total, since } => {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Sweeping: {} of {total} done (started {since})",
                    pane.rows.len()
                ));
                if ui.button("Stop").clicked()
                    && let Some(device) = device
                {
                    out.push(stop(device));
                }
            });
        }
    }
    if let State::Ended { total, stopped, at } = &pane.state {
        let done = pane.rows.len();
        muted(
            ui,
            if *stopped {
                format!("Sweep stopped at {at}: {done} of {total} done.")
            } else {
                format!("Sweep ended at {at}: {done} of {total} done.")
            },
        );
    }
    if pane.rows.is_empty() {
        return;
    }
    muted(ui, summary(&pane.rows));
    small_note(ui, NOTE_SECRETS);
    ui.horizontal(|ui| {
        let running = pane.running();
        if ui
            .add_enabled(!running, Button::new("Save sheet…"))
            .clicked()
        {
            pane.save();
        }
        if ui
            .add_enabled(!running, Button::new("Clear sheet"))
            .clicked()
        {
            pane.clear();
        }
    });
    if pane.running() {
        small_note(ui, WAIT_FOR_SWEEP);
    }
    if let Some(saved) = &pane.saved {
        small_note(ui, saved);
    }
    if pane.rows.iter().any(|r| r.hidden.is_some()) {
        ui.checkbox(&mut pane.reveal, SHOW_SECRET);
    }
    sheet(ui, pane);
}

/// How many ended each way.
fn summary(rows: &[SheetRow]) -> String {
    let count = |f: fn(&SweepResult) -> bool| rows.iter().filter(|r| f(&r.result)).count();
    format!(
        "{} shown, {} crashed, {} refused, {} timed out",
        count(|r| matches!(r, SweepResult::Shown)),
        count(|r| matches!(r, SweepResult::Crashed(_))),
        count(|r| matches!(r, SweepResult::Refused(_))),
        count(|r| matches!(r, SweepResult::Timeout)),
    )
}

/// The contact sheet: a card per row (thumbnail, name, result and its
/// device text), wrapped to the width.
fn sheet(ui: &mut Ui, pane: &mut SweepPane) {
    let SweepPane {
        rows,
        textures,
        reveal,
        ..
    } = pane;
    let reveal = *reveal;
    ui.horizontal_wrapped(|ui| {
        for (i, row) in rows.iter().enumerate() {
            ui.allocate_ui(vec2(CARD_WIDTH + 12.0, 0.0), |ui| {
                ui.vertical(|ui| {
                    ui.set_width(CARD_WIDTH);
                    match textures.get_mut(i) {
                        Some(slot) => thumbnail(ui, i, row, slot),
                        None => muted(ui, "No screenshot"),
                    }
                    let short = row.name.rsplit('.').next().unwrap_or(&row.name);
                    ui.label(clean(short, NAME_CHARS));
                    small_note(ui, &clean(&row.name, NAME_CHARS));
                    ui.label(result_label(&row.result));
                    if let Some(text) = row.text(reveal) {
                        small_note(ui, &clean(text, DETAIL_CHARS));
                    }
                });
            });
        }
    });
}

/// Row `i`'s thumbnail, its texture made the first time it is drawn.
fn thumbnail(ui: &mut Ui, i: usize, row: &SheetRow, slot: &mut Option<TextureHandle>) {
    if slot.is_none()
        && let Some(png) = &row.png
        && let Some(img) = display_image(png)
    {
        *slot = Some(ui.ctx().load_texture(
            format!("sweep-thumb-{i}"),
            img,
            TextureOptions::LINEAR,
        ));
    }
    match slot {
        Some(t) => {
            let [w, h] = t.resolution();
            let scale = CARD_WIDTH / (w.max(1) as f32);
            ui.image((t.id(), vec2(CARD_WIDTH, h as f32 * scale)));
        }
        None => muted(ui, "No screenshot"),
    }
}

/// A thumbnail made small enough to draw.
fn display_image(png: &[u8]) -> Option<egui::ColorImage> {
    let small = thumbnail_png(png, CARD_WIDTH as u32)?;
    let img = image::load_from_memory_with_format(&small, image::ImageFormat::Png).ok()?;
    let rgba = img.into_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    Some(egui::ColorImage::from_rgba_unmultiplied(
        size,
        rgba.as_raw(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspaces::testing::{click, texts};

    const DEV: &str = "dev-1";
    const PKG: &str = "com.example.app";

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([(x % 251) as u8, (y % 241) as u8, 90])
        });
        let mut out = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    fn size_of(png: &[u8]) -> (u32, u32) {
        let img = image::load_from_memory(png).unwrap();
        (img.width(), img.height())
    }

    fn activities(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{PKG}.A{i}")).collect()
    }

    #[test]
    fn thumbnail_360_px_wide() {
        let t = thumbnail_png(&png(1080, 2400), THUMB_WIDTH).expect("a thumbnail");
        assert_eq!(size_of(&t), (360, 800));
        // A narrower screenshot keeps its size.
        let t = thumbnail_png(&png(200, 100), THUMB_WIDTH).unwrap();
        assert_eq!(size_of(&t), (200, 100));
        // Anything but a PNG, or a broken one, gives none.
        assert_eq!(thumbnail_png(b"not a png", THUMB_WIDTH), None);
        let mut cut = png(64, 64);
        cut.truncate(cut.len() / 2);
        assert_eq!(thumbnail_png(&cut, THUMB_WIDTH), None);
        // A row's PNG becomes the thumbnail it keeps.
        let mut pane = SweepPane::new(PKG);
        let mut out = vec![];
        pane.start(DEV, activities(1), &mut out);
        pane.update(SweepUpdate::Row {
            index: 0,
            name: format!("{PKG}.A0"),
            result: SweepResult::Shown,
            hidden: None,
            png: Some(png(1080, 1920)),
        });
        let kept = pane.rows()[0].png.as_ref().unwrap();
        assert_eq!(size_of(kept), (360, 640));
    }

    #[test]
    fn save_sheet_new_folder_never_overwrites() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = vec![
            SheetRow {
                name: format!("{PKG}.Main"),
                result: SweepResult::Shown,
                hidden: None,
                png: Some(png(36, 80)),
            },
            SheetRow {
                name: "com.x.Bad|Name`".into(),
                result: SweepResult::Crashed(
                    "FATAL EXCEPTION: main\n    ```\n# not a heading\u{202e}".into(),
                ),
                hidden: None,
                png: None,
            },
            SheetRow {
                name: format!("{PKG}.Locked"),
                result: SweepResult::Refused("Error: <b>denied</b>".into()),
                hidden: None,
                png: Some(png(10, 10)),
            },
        ];
        let dir = tmp.path().join("sheet");
        save_sheet(&dir, &rows).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["001-Main.png", "003-Locked.png", "index.md"]);
        assert_eq!(
            std::fs::read(dir.join("001-Main.png")).unwrap(),
            rows[0].png.clone().unwrap()
        );
        let md = std::fs::read_to_string(dir.join("index.md")).unwrap();
        assert!(md.contains(NOTE_SECRETS), "{md}");
        assert!(md.contains("![1](001-Main.png)"), "{md}");
        // Device text is escaped or indented, never Markdown.
        assert!(md.contains(r"com\.x\.Bad\|Name\`"), "{md}");
        assert!(md.contains("    FATAL EXCEPTION: main\n"), "{md}");
        assert!(md.contains("        ```\n"), "{md}");
        assert!(!md.contains("\n# not a heading"), "{md}");
        assert!(!md.contains('\u{202e}'), "{md}");
        assert!(md.contains(r"Error: <b>denied</b>") && md.contains("\n    Error: <b>denied</b>"));
        // Again into the same folder: refused, and nothing changed.
        let before = std::fs::read(dir.join("index.md")).unwrap();
        let err = save_sheet(&dir, &rows[..1]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(dir.join("index.md")).unwrap(), before);
        assert!(save_result(&dir, Err(err)).contains("never replaces"));
        // A file of that name is never replaced either.
        let file = tmp.path().join("taken");
        std::fs::write(&file, b"mine").unwrap();
        assert!(save_sheet(&file, &rows).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"mine");
    }

    /// The sheet's folder is 0700 and its files 0600 (owner-only), made new.
    #[cfg(unix)]
    #[test]
    fn saved_sheet_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sheet");
        let rows = vec![SheetRow {
            name: format!("{PKG}.Main"),
            result: SweepResult::Shown,
            hidden: None,
            png: Some(png(8, 8)),
        }];
        save_sheet(&dir, &rows).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("index.md")), 0o600);
        assert_eq!(mode(&dir.join("001-Main.png")), 0o600);
        // A link in its place is never followed or written through.
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(save_sheet(&link, &rows).is_err());
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
    }

    /// A save that fails part way removes the folder it made.
    #[test]
    fn failed_save_removes_its_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sheet");
        let rows = vec![
            SheetRow {
                name: format!("{PKG}.A"),
                result: SweepResult::Shown,
                hidden: None,
                png: Some(png(8, 8)),
            },
            SheetRow {
                name: format!("{PKG}.B"),
                result: SweepResult::Shown,
                hidden: None,
                png: Some(png(8, 8)),
            },
        ];
        let mut calls = 0;
        let err = write_sheet(&dir, &rows, |path, bytes| {
            calls += 1;
            if calls == 2 {
                return Err(io::Error::other("disk full"));
            }
            write_new(path, bytes)
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "disk full");
        assert!(!dir.exists());
        // A refusal because the name is taken removes nothing.
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("mine"), b"x").unwrap();
        assert!(save_sheet(&dir, &rows).is_err());
        assert_eq!(std::fs::read(dir.join("mine")).unwrap(), b"x");
    }

    /// Secret-looking crash text shows masked until "Show secret text"
    /// (per pane, off at first), and a saved sheet holds only the masked
    /// form.
    #[test]
    fn secret_text_hidden_until_shown_and_never_saved() {
        const GHP: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"; // secret-scan:allow
        let ctx = egui::Context::default();
        let mut pane = SweepPane::new(PKG);
        let list = activities(1);
        let mut out = vec![];
        pane.start(DEV, list.clone(), &mut out);
        let raw = format!("java.lang.IllegalStateException: token={GHP}");
        let hidden = aemu_core::redact_secrets(&raw).into_owned();
        assert!(!hidden.contains("ghp_"));
        pane.update(SweepUpdate::Row {
            index: 0,
            name: list[0].clone(),
            result: SweepResult::Crashed(raw.clone()),
            hidden: Some(hidden.clone()),
            png: None,
        });
        pane.update(SweepUpdate::Done { stopped: false });
        let shown = |pane: &mut SweepPane, out: &mut Vec<Command>| {
            texts(&ctx, |ui| show_sweep(ui, pane, &list, Some(DEV), out)).join("\n")
        };
        let t = shown(&mut pane, &mut out);
        assert!(!t.contains("ghp_"), "{t}");
        assert!(t.contains("IllegalStateException"), "{t}");
        assert!(t.contains(SHOW_SECRET), "{t}");
        click(&ctx, SHOW_SECRET, |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        let t = shown(&mut pane, &mut out);
        assert!(t.contains("ghp_abcdefghij"), "{t}");
        // A new pane starts hidden again.
        assert!(!SweepPane::new(PKG).reveal);
        // The saved sheet has the masked form only, even while shown.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sheet");
        save_sheet(&dir, pane.rows()).unwrap();
        let md = std::fs::read_to_string(dir.join("index.md")).unwrap();
        assert!(!md.contains("ghp_"), "{md}");
        assert!(md.contains("IllegalStateException"), "{md}");
        // A row whose core form missed nothing is still checked here.
        let dir2 = tmp.path().join("sheet2");
        let rows = vec![SheetRow {
            name: "a.B".into(),
            result: SweepResult::Refused(raw.clone()),
            hidden: None,
            png: None,
        }];
        save_sheet(&dir2, &rows).unwrap();
        let md = std::fs::read_to_string(dir2.join("index.md")).unwrap();
        assert!(!md.contains("ghp_"), "{md}");
        assert!(NOTE_SECRETS.contains("crash"), "{NOTE_SECRETS}");
    }

    #[test]
    fn note_screenshots_may_show_secrets() {
        let ctx = egui::Context::default();
        let mut pane = SweepPane::new(PKG);
        let list = activities(3);
        let mut out = vec![];
        // The button names the count; its click asks first.
        click(&ctx, "Sweep 3 activities…", |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(out.is_empty());
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(t.iter().any(|t| t == &sweep_consent(3, PKG)), "{t:?}");
        assert!(t.iter().any(|t| t == NOTE_SECRETS), "{t:?}");
        // Start sends the list; Stop is there at once.
        click(&ctx, "Start sweep", |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(matches!(
            &out[..],
            [Command::Tool { id, cmd: ToolCommand::Sweep(SweepCommand::Start { device, package, activities }) }]
                if id == DEV && device == DEV && package == PKG && *activities == list
        ));
        assert!(pane.running());
        pane.update(SweepUpdate::Row {
            index: 0,
            name: list[0].clone(),
            result: SweepResult::Crashed("boom\u{1b}[31m".into()),
            hidden: None,
            png: Some(png(720, 1280)),
        });
        out.clear();
        click(&ctx, "Stop", |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(matches!(
            &out[..],
            [Command::Tool { cmd: ToolCommand::Sweep(SweepCommand::Stop(d)), .. }] if d == DEV
        ));
        // The sheet says it too, and the device text is plain.
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(t.iter().any(|t| t == NOTE_SECRETS), "{t:?}");
        assert!(t.iter().any(|t| t == WAIT_FOR_SWEEP), "{t:?}");
        assert!(t.iter().any(|t| t == "Crashed"));
        assert!(!t.iter().any(|t| t.contains('\u{1b}')), "{t:?}");
        pane.update(SweepUpdate::Done { stopped: true });
        assert!(!pane.running());
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(
            t.iter()
                .any(|t| t.starts_with("Sweep stopped at ") && t.ends_with(": 1 of 3 done.")),
            "{t:?}"
        );
        // 24-hour time: HH:MM:SS.
        let at = t
            .iter()
            .find(|t| t.starts_with("Sweep stopped at "))
            .unwrap();
        let hm = &at["Sweep stopped at ".len()..][..8];
        assert!(hm.as_bytes()[2] == b':' && hm.as_bytes()[5] == b':', "{hm}");
        assert!(!at.contains("AM") && !at.contains("PM"));
        assert!(
            t.iter()
                .any(|t| t == "0 shown, 1 crashed, 0 refused, 0 timed out"),
            "{t:?}"
        );
        // Clear drops the sheet.
        click(&ctx, "Clear sheet", |ui| {
            show_sweep(ui, &mut pane, &list, Some(DEV), &mut out)
        });
        assert!(pane.rows().is_empty());
    }

    #[test]
    fn disabled_sweep_says_why() {
        let ctx = egui::Context::default();
        let mut out = vec![];
        let mut pane = SweepPane::new(PKG);
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &activities(2), None, &mut out)
        });
        assert!(t.iter().any(|t| t == NO_DEVICE), "{t:?}");
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &[], Some(DEV), &mut out)
        });
        assert!(t.iter().any(|t| t == NO_ACTIVITIES), "{t:?}");
        let many = activities(MAX_SWEEP + 1);
        let t = texts(&ctx, |ui| {
            show_sweep(ui, &mut pane, &many, Some(DEV), &mut out)
        });
        assert!(t.iter().any(|t| *t == too_many(201)), "{t:?}");
        assert!(too_many(201).contains("filter"));
        // A disabled button does nothing.
        click(&ctx, "Sweep 201 activities…", |ui| {
            show_sweep(ui, &mut pane, &many, Some(DEV), &mut out)
        });
        assert!(out.is_empty());
        assert_eq!(pane.state, State::Idle);
    }

    #[test]
    fn debug_shows_lengths_only() {
        let row = SheetRow {
            name: "com.secret.Activity".into(),
            result: SweepResult::Crashed("token=abc".into()),
            hidden: None,
            png: Some(vec![1, 2, 3]),
        };
        let s = format!("{row:?}");
        assert!(!s.contains("secret") && !s.contains("token"), "{s}");
        assert!(s.contains("png_len: Some(3)"), "{s}");
        let pane = SweepPane::new("com.secret.app");
        assert!(!format!("{pane:?}").contains("secret"));
        // Updates for a sweep this pane didn't start are dropped.
        let mut pane = SweepPane::new(PKG);
        pane.update(SweepUpdate::Row {
            index: 0,
            name: "x".into(),
            result: SweepResult::Shown,
            hidden: None,
            png: None,
        });
        assert!(pane.rows().is_empty());
        assert!(pane.stop_command(DEV).is_none());
    }
}
