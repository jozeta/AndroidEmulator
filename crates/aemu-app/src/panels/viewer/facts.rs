//! The viewer's File facts strip: size, type, owner, group, mode, SELinux
//! label, modified time, link target and the access used, with the hashes
//! on request (the spec's call 11: computed on the device).
//!
//! The device's facts are hostile text: drawn plain ([`sanitize_line`]).
//! The size never comes from the facts' `size` (for a link that is the
//! link's own size, plan Task 2): it is the length that arrived, or the
//! paged read's total.

use crate::theme;
use aemu_core::{
    AccessKind, DeviceKind, FileFacts, FileProperties, FileType, Hashes, ToolCommand, access_kind,
    sanitize_line,
};
use egui::{CollapsingHeader, Grid, Label, RichText, Ui};

/// What is known of the file's size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Size {
    /// Still reading.
    Unknown,
    Exact(u64),
    /// Longer than the edit cap; the exact size comes with the first pages.
    MoreThan(u64),
}

/// Where the hashes are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashState {
    NotAsked,
    Asked,
    Got(Hashes),
    Failed(String),
}

/// The facts of the open file.
#[derive(Debug)]
pub struct FactsStrip {
    path: String,
    pub facts: Option<FileFacts>,
    pub size: Size,
    pub file_type: Option<FileType>,
    pub hashes: HashState,
    /// Open the strip at the next pass (Properties in the menu).
    open_next: bool,
    /// Commands for the device, sent at the next pass.
    pending: Vec<ToolCommand>,
}

impl FactsStrip {
    pub fn new(path: String) -> FactsStrip {
        FactsStrip {
            path,
            facts: None,
            size: Size::Unknown,
            file_type: None,
            hashes: HashState::NotAsked,
            open_next: false,
            pending: Vec::new(),
        }
    }

    /// Opens the strip (the menu's Properties).
    pub fn open(&mut self) {
        self.open_next = true;
    }

    /// Asks the device for the file's hashes (unless they are on their way).
    pub fn ask_hashes(&mut self) {
        if self.hashes == HashState::Asked {
            return;
        }
        self.hashes = HashState::Asked;
        self.pending.push(ToolCommand::FileProperties {
            // The Properties window ignores request 0: it is the strip's.
            request: 0,
            path: self.path.clone(),
            hashes: true,
            totals: false,
        });
    }

    /// The commands to send.
    pub fn take_commands(&mut self) -> Vec<ToolCommand> {
        std::mem::take(&mut self.pending)
    }

    /// The device's properties of a file: taken only for this file while
    /// its hashes are awaited.
    pub fn properties(&mut self, p: &FileProperties) {
        if p.path != self.path || self.hashes != HashState::Asked {
            return;
        }
        self.hashes = match (&p.hashes, &p.hashes_error) {
            (Some(h), _) => HashState::Got(h.clone()),
            (None, Some(e)) => HashState::Failed(sanitize_line(e, false)),
            (None, None) => HashState::Failed("The device didn't give the hashes".into()),
        };
    }

    /// Reading the properties of `path` failed.
    pub fn properties_failed(&mut self, path: &str, reason: &str) {
        if path == self.path && self.hashes == HashState::Asked {
            self.hashes = HashState::Failed(sanitize_line(reason, false));
        }
    }

    /// The strip, collapsed until opened.
    pub fn ui(&mut self, ui: &mut Ui, id: egui::Id, device: DeviceKind) {
        let open = std::mem::take(&mut self.open_next).then_some(true);
        CollapsingHeader::new("File facts")
            .id_salt(id.with("facts"))
            .open(open)
            .show(ui, |ui| self.grid(ui, id, device));
    }

    fn grid(&mut self, ui: &mut Ui, id: egui::Id, device: DeviceKind) {
        let facts = self.facts.clone().unwrap_or_default();
        let known = self.facts.is_some();
        Grid::new(id.with("facts-grid"))
            .num_columns(2)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                row(ui, "Size", &size_text(self.size));
                row(
                    ui,
                    "Type",
                    self.file_type.map_or("Not known yet", FileType::label),
                );
                if known {
                    row(ui, "Owner", &plain(&facts.owner));
                    row(ui, "Group", &plain(&facts.group));
                    row(ui, "Mode", &mode_text(&facts.mode));
                    match &facts.label {
                        Some(l) => row(ui, "SELinux label", &plain(l)),
                        None => {
                            ui.label("SELinux label");
                            ui.vertical(|ui| {
                                ui.label("—");
                                small(ui, "The device didn't give a label");
                            });
                            ui.end_row();
                        }
                    }
                    row(ui, "Modified", &super::local_time_text(facts.modified_unix));
                    if let Some(t) = &facts.link_target {
                        row(ui, "Link to", &plain(t));
                    }
                }
                let root = device == DeviceKind::Research;
                row(ui, "Read as", &access_text(&access_kind(root, &self.path)));
            });
        if !known {
            small(
                ui,
                "The device didn't give this file's owner, mode or label",
            );
        }
        self.hashes_ui(ui);
    }

    fn hashes_ui(&mut self, ui: &mut Ui) {
        match self.hashes.clone() {
            HashState::NotAsked => {
                if ui.button("Compute hashes").clicked() {
                    self.ask_hashes();
                }
                small(ui, "MD5, SHA-1 and SHA-256, computed on the device");
            }
            HashState::Asked => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Computing hashes…");
                });
            }
            HashState::Got(h) => {
                Grid::new("viewer-hashes")
                    .num_columns(3)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        for (name, value) in
                            [("MD5", &h.md5), ("SHA-1", &h.sha1), ("SHA-256", &h.sha256)]
                        {
                            let value = plain(value);
                            ui.label(name);
                            ui.add(Label::new(RichText::new(&value).monospace()).selectable(true));
                            if ui.button("Copy").clicked() {
                                ui.ctx().copy_text(value);
                            }
                            ui.end_row();
                        }
                    });
            }
            HashState::Failed(reason) => {
                ui.horizontal(|ui| {
                    if ui.button("Compute hashes").clicked() {
                        self.ask_hashes();
                    }
                });
                small(ui, &format!("Couldn't compute the hashes: {reason}"));
            }
        }
    }
}

fn row(ui: &mut Ui, name: &str, value: &str) {
    ui.label(name);
    ui.add(Label::new(value).selectable(true).wrap());
    ui.end_row();
}

/// Small muted text under what it explains (nothing is hover-only).
pub fn small(ui: &mut Ui, text: &str) {
    let color = theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}

/// Device text cut to one plain line.
fn plain(s: &str) -> String {
    sanitize_line(s, false)
}

pub fn size_text(size: Size) -> String {
    match size {
        Size::Unknown => "Not known yet".into(),
        Size::Exact(n) => format!("{} ({n} bytes)", crate::model::format_bytes(n)),
        Size::MoreThan(n) => format!("More than {}", crate::model::format_bytes(n)),
    }
}

/// The mode as `rw-rw----` and its octal digits.
pub(crate) fn mode_text(mode: &str) -> String {
    let mode = plain(mode);
    let Ok(bits) = u32::from_str_radix(&mode, 8) else {
        return mode;
    };
    let mut s = String::new();
    for shift in [6u32, 3, 0] {
        let b = (bits >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    format!("{s} ({mode})")
}

pub(crate) fn access_text(a: &AccessKind) -> String {
    match a {
        AccessKind::Root => "Root".into(),
        AccessKind::Shell => "The shell user".into(),
        AccessKind::RunAs(p) => format!("{} (run-as)", plain(p)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_reads_as_letters_and_octal() {
        assert_eq!(mode_text("660"), "rw-rw---- (660)");
        assert_eq!(mode_text("x\u{1b}"), "x\u{241b}");
    }

    #[test]
    fn hashes_of_another_file_or_unasked_are_ignored() {
        let mut f = FactsStrip::new("/x/a".into());
        let props = |path: &str| FileProperties {
            path: path.into(),
            facts: FileFacts::default(),
            head_type: FileType::Text,
            hashes: None,
            hashes_error: Some("no sha1sum".into()),
            totals: None,
            totals_error: None,
            access: AccessKind::Root,
        };
        f.properties(&props("/x/a"));
        assert_eq!(f.hashes, HashState::NotAsked, "not asked");
        f.ask_hashes();
        f.ask_hashes();
        assert_eq!(f.take_commands().len(), 1, "asked once");
        f.properties(&props("/x/b"));
        assert_eq!(f.hashes, HashState::Asked);
        f.properties_failed("/x/b", "no");
        assert_eq!(f.hashes, HashState::Asked);
        f.properties(&props("/x/a"));
        assert_eq!(f.hashes, HashState::Failed("no sha1sum".into()));
    }
}
