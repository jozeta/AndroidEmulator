//! Settings → Certificates: the certificate identities (each a local CA
//! whose private key is only in an owner-only file in the data folder), and New, Rename, Set as
//! default, Rotate, Revoke, Remove, Export certificate (PEM or DER) and
//! Export private key… (PKCS#12, behind the warning and a password typed
//! twice). Destructive actions ask first; unavailable ones are disabled with
//! the reason.
//!
//! The list comes from `Event::Identities` (cached in the view state); no
//! file or keystore is read while drawing.

use crate::app::Action;
use crate::panels::listnav::ListNav;
use crate::panels::table::{self, Col, Spec};
use crate::theme;
use crate::widgets::{muted, primary_button, truncate};
use aemu_core::{
    CertCommand, Command, ExportPassword, IdentityStatus, IdentityView, PKCS12_WARNING,
    PublicFormat, sanitize_line,
};
use egui::{Id, Label, RichText, TextEdit, Ui, vec2};
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

/// Shown while the keys live in memory (debug builds with
/// `AEMU_KEYSTORE=memory`).
pub const TEST_KEYSTORE_BANNER: &str = "Test key store: keys are kept in memory and are lost when the app quits. Devices that trust these certificates will need new ones next time.";
pub const ROTATE_CONFIRM: &str = "A new certificate with the same name takes its place as the default and on every device that uses it; the old private key is deleted.";
pub const REVOKE_CONFIRM: &str =
    "Devices that trust it will stop trusting it; the private key is deleted.";
pub const REMOVE_CONFIRM: &str = "The identity and its certificate are deleted from this computer.";
/// Why Remove is off for an active identity.
pub const REMOVE_ACTIVE: &str =
    "Only a rotated or revoked identity can be removed: revoke it first";
/// Why Set as default, Rotate, Revoke and Export private key are off.
pub const NOT_ACTIVE: &str = "Only an active identity can do this";
/// The visible line under the buttons for a rotated or revoked identity.
const NOT_ACTIVE_LINE: &str = "A rotated or revoked identity has no private key: it can be renamed, its certificate exported, or removed.";
const ALREADY_DEFAULT: &str = "This is already the default";
const SELECT_FIRST: &str = "Select an identity first";
const NAME_NEEDED: &str = "Type a name first";
const EMPTY: &str = "No identities yet. Type a name and choose New, or turn the proxy on for a device: the first identity becomes the default.";
/// Said when the chosen export file exists.
pub const EXPORT_EXISTS: &str =
    "A file with that name already exists, and an export never replaces one. Choose a new name.";
/// Rows the table shows before it scrolls.
const VISIBLE_ROWS: usize = 8;
/// The longest name the store takes (`aemu_certs::NAME_MAX_CHARS`; the
/// core checks it again).
const NAME_MAX_CHARS: usize = 40;
/// The password fields' ids are made from these and a number new for each
/// opening of the dialog, so a new dialog never loads an old one's egui
/// state (whose undo history holds what was typed).
const PW1_ID: &str = "pkcs12-password-1";
const PW2_ID: &str = "pkcs12-password-2";
/// Where the ids of password fields drawn so far are listed (egui temp
/// data), until [`sweep_password_state`] drops their state.
const PW_REGISTRY: &str = "pkcs12-password-registry";
/// The number of the next opening of the private key dialog.
static NEXT_OPENING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The two password fields' ids of one opening.
fn password_ids(opening: u64) -> [Id; 2] {
    [Id::unique((PW1_ID, opening)), Id::unique((PW2_ID, opening))]
}

/// Drops the egui state of every password field drawn so far except the
/// open dialog's (`live`). Its undo history holds what was typed; the state
/// is dropped, not wiped. Runs at the end of every pass of the
/// Certificates dialog and of every pass of the main window (also when the
/// dialog went away by Escape or a click outside it), so every way out of
/// the private key dialog is covered.
pub fn sweep_password_state(ctx: &egui::Context, live: Option<&CertsSettings>) {
    let keep: Vec<Id> = live
        .and_then(CertsSettings::password_ids)
        .map(Vec::from)
        .unwrap_or_default();
    ctx.data_mut(|d| {
        let registry = Id::unique(PW_REGISTRY);
        let drawn: Vec<Id> = d.get_temp(registry).unwrap_or_default();
        if drawn.is_empty() {
            return;
        }
        for id in drawn.iter().filter(|id| !keep.contains(id)) {
            d.remove::<egui::text_edit::TextEditState>(*id);
        }
        let left: Vec<Id> = drawn.into_iter().filter(|id| keep.contains(id)).collect();
        d.insert_temp(registry, left);
    });
}

/// Lists the open dialog's field ids for [`sweep_password_state`].
fn register_password_fields(ui: &Ui, ids: [Id; 2]) {
    ui.data_mut(|d| {
        let registry = Id::unique(PW_REGISTRY);
        let mut drawn: Vec<Id> = d.get_temp(registry).unwrap_or_default();
        for id in ids {
            if !drawn.contains(&id) {
                drawn.push(id);
            }
        }
        d.insert_temp(registry, drawn);
    });
}

/// Which keystore the app uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStoreChoice {
    /// Owner-only files in the data folder's `keys` folder (owner decision
    /// 2026-12-16); the OS keystore is only read once, to move an old key.
    File,
    /// In memory, keys lost at quit (debug builds, UI automation).
    Memory,
}

/// The file store, except in a debug build with `AEMU_KEYSTORE=memory`.
pub fn keystore_choice(debug: bool, env: Option<&str>) -> KeyStoreChoice {
    if debug && env == Some("memory") {
        KeyStoreChoice::Memory
    } else {
        KeyStoreChoice::File
    }
}

/// The password dialog of "Export private key…": the password typed twice,
/// wiped when the dialog closes (and on drop).
///
/// egui's `TextEdit` edits the strings in place through `DerefMut`, but
/// egui keeps copies of its own that can't be wiped: the field's undo
/// history in the context's memory (dropped, not wiped, when the dialog
/// closes) and the laid-out text of the frame. SECURITY.md says so.
#[derive(Default)]
pub struct Pkcs12Dialog {
    pub pw1: Zeroizing<String>,
    pub pw2: Zeroizing<String>,
    pub error: Option<&'static str>,
}

impl Pkcs12Dialog {
    /// The checked password (and the fields wiped), or why not (kept in
    /// `error`).
    pub fn submit(&mut self) -> Option<ExportPassword> {
        match ExportPassword::new(&self.pw1, &self.pw2) {
            Ok(password) => {
                self.clear();
                Some(password)
            }
            Err(why) => {
                self.error = Some(why);
                None
            }
        }
    }

    /// Wipes both fields and the error.
    pub fn clear(&mut self) {
        self.pw1.zeroize();
        self.pw2.zeroize();
        self.error = None;
    }
}

/// An export the app runs a save dialog for.
#[derive(Debug)]
pub enum CertExport {
    Public {
        id: String,
        name: String,
        format: PublicFormat,
    },
    Pkcs12 {
        id: String,
        name: String,
        password: ExportPassword,
    },
}

impl CertExport {
    /// The identity's name (for the suggested file name).
    pub fn name(&self) -> &str {
        match self {
            CertExport::Public { name, .. } | CertExport::Pkcs12 { name, .. } => name,
        }
    }
}

/// The save dialog's title, filter name and extension.
pub fn export_picker(export: &CertExport) -> (&'static str, &'static str, &'static str) {
    match export {
        CertExport::Public {
            format: PublicFormat::Pem,
            ..
        } => ("Export certificate", "PEM certificate", "pem"),
        CertExport::Public {
            format: PublicFormat::Der,
            ..
        } => ("Export certificate", "DER certificate", "der"),
        CertExport::Pkcs12 { .. } => ("Export private key", "PKCS#12 file", "p12"),
    }
}

/// The suggested file name: the identity's name made plain (letters,
/// digits, `-` and `_`; spaces become `-`), at most 60 characters.
pub fn export_file_name(name: &str, ext: &str) -> String {
    let base: String = name
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_ascii_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .take(60)
        .collect();
    let base = if base.is_empty() { "identity" } else { &base };
    format!("AndroidEmulator-CA-{base}.{ext}")
}

/// The command that writes the export to `dest`.
pub fn export_command(export: CertExport, dest: PathBuf) -> Command {
    Command::Certs(match export {
        CertExport::Public { id, format, .. } => CertCommand::ExportPublic { id, format, dest },
        CertExport::Pkcs12 { id, password, .. } => CertCommand::ExportPkcs12 { id, password, dest },
    })
}

/// The last certificate error or saved export (`seq` grows with each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertNote {
    pub seq: u64,
    pub ok: bool,
    pub text: String,
}

/// What the dialog shows.
pub struct CertsData<'a> {
    pub identities: &'a [IdentityView],
    pub note: Option<&'a CertNote>,
    pub memory_keystore: bool,
}

/// A destructive action waiting for its confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirm {
    Rotate,
    Revoke,
    Remove,
}

impl Confirm {
    fn label(self) -> &'static str {
        match self {
            Confirm::Rotate => "Rotate",
            Confirm::Revoke => "Revoke",
            Confirm::Remove => "Remove",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Confirm::Rotate => ROTATE_CONFIRM,
            Confirm::Revoke => REVOKE_CONFIRM,
            Confirm::Remove => REMOVE_CONFIRM,
        }
    }

    fn command(self, id: String) -> CertCommand {
        match self {
            Confirm::Rotate => CertCommand::Rotate(id),
            Confirm::Revoke => CertCommand::Revoke(id),
            Confirm::Remove => CertCommand::Remove(id),
        }
    }
}

/// What the part under the buttons shows (one at a time).
enum Panel {
    None,
    Rename(String),
    Confirm(Confirm),
    /// The private key dialog and the number of its opening.
    Pkcs12(Pkcs12Dialog, u64),
}

/// The dialog's state.
pub struct CertsSettings {
    /// The name typed for New.
    pub new_name: String,
    /// The selected identity's id.
    selected: Option<String>,
    panel: Panel,
    nav: ListNav,
    /// The core's notes up to this one were there before the last action.
    seen: u64,
    /// Said by the app (an export refused before it was sent).
    error: Option<&'static str>,
    /// The Settings draft this was opened from, shown again on close.
    pub back: Option<Box<crate::dialogs::SettingsDraft>>,
}

impl Default for CertsSettings {
    fn default() -> Self {
        CertsSettings::new(0)
    }
}

/// Whether Remove can be used.
pub fn remove_availability(i: &IdentityView) -> Result<(), &'static str> {
    if i.status == IdentityStatus::Active {
        Err(REMOVE_ACTIVE)
    } else {
        Ok(())
    }
}

/// Whether an action that needs the key (Set as default, Rotate, Revoke,
/// Export private key) can be used.
pub fn active_availability(i: &IdentityView) -> Result<(), &'static str> {
    if i.status == IdentityStatus::Active {
        Ok(())
    } else {
        Err(NOT_ACTIVE)
    }
}

fn status_word(s: IdentityStatus) -> &'static str {
    match s {
        IdentityStatus::Active => "Active",
        IdentityStatus::Rotated => "Rotated",
        IdentityStatus::Revoked => "Revoked",
    }
}

/// An identity's name as drawn.
fn plain(name: &str) -> String {
    sanitize_line(&truncate(name, 80), false)
}

fn columns() -> [Col<'static>; 5] {
    [
        Col::fill("Name"),
        Col::new("Status", 80.0),
        Col::new("Created", 90.0).priority(3),
        Col::new("Expires", 90.0).priority(2),
        Col::new("Devices", 64.0)
            .numeric()
            .priority(4)
            .hover("Devices that chose this identity themselves (others follow the default)"),
    ]
}

impl CertsSettings {
    /// `seen`: the newest core note when the dialog opened (older ones
    /// aren't shown).
    pub fn new(seen: u64) -> CertsSettings {
        CertsSettings {
            new_name: String::new(),
            selected: None,
            panel: Panel::None,
            nav: ListNav::default(),
            seen,
            error: None,
            back: None,
        }
    }

    /// Selects the identity `id` (closing any open confirmation).
    pub fn select(&mut self, id: &str) {
        if self.selected.as_deref() != Some(id) {
            self.set_panel(Panel::None);
        }
        self.selected = Some(id.to_string());
    }

    /// The private key dialog, while open.
    #[cfg(test)]
    pub fn pkcs12_mut(&mut self) -> Option<&mut Pkcs12Dialog> {
        match &mut self.panel {
            Panel::Pkcs12(d, _) => Some(d),
            _ => None,
        }
    }

    /// The open private key dialog's field ids.
    fn password_ids(&self) -> Option<[Id; 2]> {
        match &self.panel {
            Panel::Pkcs12(_, opening) => Some(password_ids(*opening)),
            _ => None,
        }
    }

    /// The app refused an export before sending it.
    pub fn refuse(&mut self, why: &'static str) {
        self.error = Some(why);
    }

    /// The only way the panel under the buttons changes: a private key
    /// dialog that is left is wiped first ([`Self::close_pkcs12`]); its
    /// egui state goes at the end of the pass ([`sweep_password_state`]).
    fn set_panel(&mut self, panel: Panel) {
        self.close_pkcs12();
        self.panel = panel;
    }

    /// Wipes and closes the private key dialog, if open.
    fn close_pkcs12(&mut self) {
        if let Panel::Pkcs12(d, _) = &mut self.panel {
            d.clear();
            self.panel = Panel::None;
        }
    }

    /// Opens the private key dialog with fields never used before.
    fn open_pkcs12(&mut self) {
        let opening = NEXT_OPENING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.set_panel(Panel::Pkcs12(Pkcs12Dialog::default(), opening));
    }

    /// Sends `command`; notes from before it are no longer shown.
    fn send(&mut self, command: CertCommand, note: Option<&CertNote>, actions: &mut Vec<Action>) {
        self.seen = note.map_or(self.seen, |n| n.seq);
        self.error = None;
        actions.push(Action::Send(Command::Certs(command)));
    }
}

/// A button with its hover text, or disabled with the reason on hover.
fn button(ui: &mut Ui, label: &str, available: Result<(), &'static str>) -> bool {
    let response = ui.add_enabled(available.is_ok(), egui::Button::new(label));
    match available {
        Ok(()) => response.clicked(),
        Err(reason) => {
            response.on_disabled_hover_text(reason);
            false
        }
    }
}

/// Draws the dialog's contents; true when it should close.
pub fn show(
    ui: &mut Ui,
    s: &mut CertsSettings,
    data: &CertsData,
    actions: &mut Vec<Action>,
) -> bool {
    let p = theme::palette_of(ui);
    ui.heading("Certificates");
    ui.add_space(4.0);
    if data.memory_keystore {
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.warn))
            .corner_radius(theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.add(Label::new(RichText::new(TEST_KEYSTORE_BANNER).color(p.warn_text)).wrap());
            });
        ui.add_space(4.0);
    }
    muted(
        ui,
        "Each identity is a certificate authority of its own. The proxy signs with the default one, or with the one a device chose in its Traffic tab. Private keys stay in the system's key store.",
    );
    ui.add_space(4.0);
    // A selection that no longer exists is dropped.
    if let Some(id) = &s.selected
        && !data.identities.iter().any(|i| &i.id == id)
    {
        s.selected = None;
        s.set_panel(Panel::None);
    }
    if data.identities.is_empty() {
        muted(ui, EMPTY);
    } else {
        identity_table(ui, s, data.identities);
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.add(
            TextEdit::singleline(&mut s.new_name)
                .hint_text("Name of a new identity")
                .desired_width(220.0)
                .char_limit(NAME_MAX_CHARS),
        );
        let name = s.new_name.trim().to_string();
        let available = if name.is_empty() {
            Err(NAME_NEEDED)
        } else {
            Ok(())
        };
        if button(ui, "New", available) {
            s.send(CertCommand::Create(name), data.note, actions);
            s.new_name.clear();
        }
    });
    let selected = s
        .selected
        .as_ref()
        .and_then(|id| data.identities.iter().find(|i| &i.id == id))
        .cloned();
    actions_row(ui, s, selected.as_ref(), data, actions);
    if let Some(i) = &selected {
        panel(ui, s, i, data, actions);
    }
    if let Some(why) = s.error {
        ui.add(Label::new(RichText::new(why).color(p.bad_text)).wrap());
    }
    if let Some(note) = data.note.filter(|n| n.seq > s.seen) {
        let color = if note.ok { p.ok_text } else { p.bad_text };
        ui.add(Label::new(RichText::new(note.text.as_str()).color(color)).wrap());
    }
    ui.add_space(8.0);
    let mut close = false;
    ui.horizontal(|ui| {
        if primary_button(ui, true, "Close").clicked() {
            close = true;
        }
    });
    if close {
        s.set_panel(Panel::None);
    }
    sweep_password_state(ui.ctx(), Some(s));
    close
}

/// The identities: name (and default), status, dates and how many devices
/// chose each one.
fn identity_table(ui: &mut Ui, s: &mut CertsSettings, identities: &[IdentityView]) {
    let cols = columns();
    let fit = table::fit(ui, &cols);
    s.nav.selected = s
        .selected
        .as_ref()
        .and_then(|id| identities.iter().position(|i| &i.id == id));
    let spec = Spec {
        id: Id::unique("cert-identities"),
        columns: &cols,
        fit: &fit,
        sort: None,
        rows: identities.len(),
        keyboard: false,
        scroll_top: false,
        scroll_bottom: false,
        scroll_row: None,
    };
    let p = theme::palette_of(ui);
    let rows = identities.len().min(VISIBLE_ROWS) as f32;
    let height = (rows + 1.0) * table::row_stride(ui) + 6.0;
    let out = ui
        .allocate_ui(vec2(ui.available_width(), height), |ui| {
            table::show(ui, &spec, &mut s.nav, |ui, row, col| {
                let Some(i) = identities.get(row) else {
                    return;
                };
                let text = match col {
                    0 if i.is_default => RichText::new(format!("{} (default)", plain(&i.name))),
                    0 => RichText::new(plain(&i.name)),
                    1 => {
                        let word = RichText::new(status_word(i.status));
                        match i.status {
                            IdentityStatus::Active => word,
                            IdentityStatus::Rotated => word.color(p.muted),
                            IdentityStatus::Revoked => word.color(p.bad_text),
                        }
                    }
                    2 => table::mono(i.created.as_str()),
                    3 => table::mono(i.expires.as_str()),
                    _ => table::mono(i.devices.len().to_string()),
                };
                ui.add(Label::new(text).truncate());
            })
        })
        .inner;
    if let Some((row, _)) = out.clicked
        && let Some(i) = identities.get(row)
    {
        let id = i.id.clone();
        s.select(&id);
    }
}

/// The buttons for the selected identity, and why some are off.
fn actions_row(
    ui: &mut Ui,
    s: &mut CertsSettings,
    selected: Option<&IdentityView>,
    data: &CertsData,
    actions: &mut Vec<Action>,
) {
    let need = |check: fn(&IdentityView) -> Result<(), &'static str>| match selected {
        Some(i) => check(i),
        None => Err(SELECT_FIRST),
    };
    let any = need(|_| Ok(()));
    let set_default = need(|i| {
        active_availability(i)?;
        if i.is_default {
            Err(ALREADY_DEFAULT)
        } else {
            Ok(())
        }
    });
    let active = need(active_availability);
    let remove = need(remove_availability);
    ui.horizontal_wrapped(|ui| {
        if button(ui, "Rename…", any)
            && let Some(i) = selected
        {
            s.set_panel(Panel::Rename(i.name.clone()));
        }
        if button(ui, "Set as default", set_default)
            && let Some(i) = selected
        {
            s.send(CertCommand::SetDefault(i.id.clone()), data.note, actions);
        }
        for (label, available, confirm) in [
            ("Rotate…", active, Confirm::Rotate),
            ("Revoke…", active, Confirm::Revoke),
            ("Remove…", remove, Confirm::Remove),
        ] {
            if button(ui, label, available) {
                s.set_panel(Panel::Confirm(confirm));
            }
        }
    });
    ui.horizontal_wrapped(|ui| {
        for (label, format) in [
            ("Export certificate (PEM)…", PublicFormat::Pem),
            ("Export certificate (DER)…", PublicFormat::Der),
        ] {
            if button(ui, label, any)
                && let Some(i) = selected
            {
                s.error = None;
                actions.push(Action::CertExport(CertExport::Public {
                    id: i.id.clone(),
                    name: i.name.clone(),
                    format,
                }));
            }
        }
        if button(ui, "Export private key…", active) {
            s.open_pkcs12();
        }
    });
    // Why the buttons are off, also without hovering.
    match selected {
        None => muted(ui, SELECT_FIRST),
        Some(i) if i.status == IdentityStatus::Active => muted(ui, REMOVE_ACTIVE),
        Some(_) => muted(ui, NOT_ACTIVE_LINE),
    }
}

/// The rename field, the confirmation or the private key dialog.
fn panel(
    ui: &mut Ui,
    s: &mut CertsSettings,
    i: &IdentityView,
    data: &CertsData,
    actions: &mut Vec<Action>,
) {
    let p = theme::palette_of(ui);
    let frame = |ui: &mut Ui, add: &mut dyn FnMut(&mut Ui)| {
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.border))
            .corner_radius(theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                add(ui);
            });
    };
    let name = plain(&i.name);
    match &mut s.panel {
        Panel::None => {}
        Panel::Rename(text) => {
            let mut done: Option<bool> = None;
            frame(ui, &mut |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(text)
                            .desired_width(220.0)
                            .char_limit(NAME_MAX_CHARS),
                    );
                    let ok = !text.trim().is_empty();
                    if primary_button(ui, ok, "Save").clicked() {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            match done {
                Some(true) => {
                    let new = text.trim().to_string();
                    s.set_panel(Panel::None);
                    s.send(
                        CertCommand::Rename {
                            id: i.id.clone(),
                            name: new,
                        },
                        data.note,
                        actions,
                    );
                }
                Some(false) => s.set_panel(Panel::None),
                None => {}
            }
        }
        Panel::Confirm(confirm) => {
            let confirm = *confirm;
            let mut done: Option<bool> = None;
            frame(ui, &mut |ui| {
                ui.label(RichText::new(format!("{} {name}?", confirm.label())).strong());
                ui.add(Label::new(confirm.message()).wrap());
                ui.horizontal(|ui| {
                    // The destructive choice is not the accent button.
                    if ui.button(confirm.label()).clicked() {
                        done = Some(true);
                    }
                    if primary_button(ui, true, "Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            match done {
                Some(true) => {
                    s.set_panel(Panel::None);
                    s.send(confirm.command(i.id.clone()), data.note, actions);
                }
                Some(false) => s.set_panel(Panel::None),
                None => {}
            }
        }
        Panel::Pkcs12(d, opening) => {
            let [pw1_id, pw2_id] = password_ids(*opening);
            register_password_fields(ui, [pw1_id, pw2_id]);
            let mut done: Option<bool> = None;
            frame(ui, &mut |ui| {
                ui.label(RichText::new(format!("Export the private key of {name}")).strong());
                ui.add(Label::new(RichText::new(PKCS12_WARNING).color(p.warn_text)).wrap());
                ui.add(
                    TextEdit::singleline(&mut *d.pw1)
                        .id(pw1_id)
                        .password(true)
                        .hint_text("Password (at least 12 characters)")
                        .desired_width(260.0),
                );
                ui.add(
                    TextEdit::singleline(&mut *d.pw2)
                        .id(pw2_id)
                        .password(true)
                        .hint_text("The same password again")
                        .desired_width(260.0),
                );
                if let Some(why) = d.error {
                    ui.add(Label::new(RichText::new(why).color(p.bad_text)).wrap());
                }
                ui.horizontal(|ui| {
                    if primary_button(ui, true, "Export…").clicked() {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                });
            });
            match done {
                Some(true) => {
                    if let Some(password) = d.submit() {
                        s.set_panel(Panel::None);
                        s.error = None;
                        actions.push(Action::CertExport(CertExport::Pkcs12 {
                            id: i.id.clone(),
                            name: i.name.clone(),
                            password,
                        }));
                    }
                }
                Some(false) => s.set_panel(Panel::None),
                None => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table::testing;
    use aemu_core::{CertCommand, Command, IdentityStatus};

    fn identity(id: &str, name: &str, status: IdentityStatus, default: bool) -> IdentityView {
        IdentityView {
            id: id.into(),
            name: name.into(),
            created: "2026-12-16".into(),
            expires: "2028-12-16".into(),
            fingerprint: "ab".repeat(32),
            status,
            is_default: default,
            devices: vec![],
        }
    }

    const A: &str = "0123456789abcdef";
    const B: &str = "1111111111111111";
    const C: &str = "2222222222222222";

    fn list() -> Vec<IdentityView> {
        vec![
            identity(A, "Default", IdentityStatus::Active, true),
            identity(B, "Old", IdentityStatus::Rotated, false),
            identity(C, "Gone", IdentityStatus::Revoked, false),
        ]
    }

    /// One pass: the actions and the texts drawn (with where).
    fn pass(
        ctx: &egui::Context,
        s: &mut CertsSettings,
        data: &CertsData,
        events: Vec<egui::Event>,
    ) -> (Vec<Action>, Vec<(String, egui::Rect)>) {
        let mut actions = vec![];
        let input = testing::input((900.0, 1000.0), events);
        let mut output = ctx.run_ui(input, |ui| {
            show(ui, s, data, &mut actions);
        });
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect();
        (actions, texts)
    }

    fn drawn(s: &mut CertsSettings, data: &CertsData) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, s, data, vec![]);
        pass(&ctx, s, data, vec![])
            .1
            .into_iter()
            .map(|t| t.0)
            .collect()
    }

    fn click(s: &mut CertsSettings, data: &CertsData, label: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        pass(&ctx, s, data, vec![]);
        let (_, texts) = pass(&ctx, s, data, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = testing::click_at(at);
        let mut out = pass(&ctx, s, data, down).0;
        out.extend(pass(&ctx, s, data, up).0);
        out
    }

    fn sent(actions: &[Action]) -> Vec<CertCommand> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Send(Command::Certs(c)) => Some(c.clone()),
                _ => None,
            })
            .collect()
    }

    fn data(identities: &[IdentityView]) -> CertsData<'_> {
        CertsData {
            identities,
            note: None,
            memory_keystore: false,
        }
    }

    #[test]
    fn settings_lists_identities_with_status_and_default() {
        let ids = list();
        let mut s = CertsSettings::default();
        let texts = drawn(&mut s, &data(&ids));
        for want in [
            "Default (default)",
            "Old",
            "Gone",
            "Active",
            "Rotated",
            "Revoked",
            "2028-12-16",
        ] {
            assert!(texts.iter().any(|t| t == want), "{want} in {texts:?}");
        }
        // No identity yet: says how to start.
        let texts = drawn(&mut s, &data(&[]));
        assert!(
            texts.iter().any(|t| t.starts_with("No identities yet")),
            "{texts:?}"
        );
        // New sends the typed name.
        let mut s = CertsSettings {
            new_name: "Work".into(),
            ..CertsSettings::default()
        };
        let out = sent(&click(&mut s, &data(&ids), "New"));
        assert!(matches!(out.as_slice(), [CertCommand::Create(n)] if n == "Work"));
        // Set as default on another active identity.
        let mut ids = ids;
        ids.push(identity(
            "3333333333333333",
            "Work",
            IdentityStatus::Active,
            false,
        ));
        let mut s = CertsSettings::default();
        s.select("3333333333333333");
        let out = sent(&click(&mut s, &data(&ids), "Set as default"));
        assert!(matches!(out.as_slice(), [CertCommand::SetDefault(i)] if i == "3333333333333333"));
    }

    #[test]
    fn rotate_and_revoke_confirm_first() {
        assert_eq!(
            REVOKE_CONFIRM,
            "Devices that trust it will stop trusting it; the private key is deleted."
        );
        let ids = list();
        let mut s = CertsSettings::default();
        s.select(A);
        assert!(sent(&click(&mut s, &data(&ids), "Rotate…")).is_empty());
        let texts = drawn(&mut s, &data(&ids));
        assert!(texts.iter().any(|t| t == ROTATE_CONFIRM), "{texts:?}");
        let out = sent(&click(&mut s, &data(&ids), "Rotate"));
        assert!(matches!(out.as_slice(), [CertCommand::Rotate(i)] if i == A));
        assert!(sent(&click(&mut s, &data(&ids), "Revoke…")).is_empty());
        let texts = drawn(&mut s, &data(&ids));
        assert!(texts.iter().any(|t| t == REVOKE_CONFIRM), "{texts:?}");
        // Cancel sends nothing.
        assert!(sent(&click(&mut s, &data(&ids), "Cancel")).is_empty());
        assert!(
            !drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == REVOKE_CONFIRM)
        );
        click(&mut s, &data(&ids), "Revoke…");
        let out = sent(&click(&mut s, &data(&ids), "Revoke"));
        assert!(matches!(out.as_slice(), [CertCommand::Revoke(i)] if i == A));
        // Remove asks too.
        s.select(B);
        assert!(sent(&click(&mut s, &data(&ids), "Remove…")).is_empty());
        assert!(
            drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == REMOVE_CONFIRM)
        );
        let out = sent(&click(&mut s, &data(&ids), "Remove"));
        assert!(matches!(out.as_slice(), [CertCommand::Remove(i)] if i == B));
    }

    #[test]
    fn remove_disabled_for_active_with_reason() {
        let ids = list();
        assert_eq!(remove_availability(&ids[0]), Err(REMOVE_ACTIVE));
        assert_eq!(remove_availability(&ids[1]), Ok(()));
        assert_eq!(remove_availability(&ids[2]), Ok(()));
        // Rotate, revoke and the private key need an active identity.
        assert_eq!(active_availability(&ids[1]), Err(NOT_ACTIVE));
        assert_eq!(active_availability(&ids[0]), Ok(()));
        // A click on the disabled Remove does nothing; the reason is shown.
        let mut s = CertsSettings::default();
        s.select(A);
        assert!(click(&mut s, &data(&ids), "Remove…").is_empty());
        assert!(
            !drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == REMOVE_CONFIRM)
        );
        assert!(
            drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == REMOVE_ACTIVE)
        );
    }

    #[test]
    fn pkcs12_dialog_shows_the_warning_and_validates() {
        let mut d = Pkcs12Dialog::default();
        *d.pw1 = "short".into();
        *d.pw2 = "short".into();
        assert!(d.submit().is_none());
        assert_eq!(d.error, Some("Use at least 12 characters"));
        *d.pw1 = "correct horse battery".into();
        *d.pw2 = "correct horse battery!".into();
        assert!(d.submit().is_none());
        assert_eq!(d.error, Some("The passwords don't match"));
        *d.pw2 = "correct horse battery".into();
        assert!(d.submit().is_some());
        // In the dialog: the warning, and the export goes to the app.
        let ids = list();
        let mut s = CertsSettings::default();
        s.select(A);
        click(&mut s, &data(&ids), "Export private key…");
        let texts = drawn(&mut s, &data(&ids));
        assert!(
            texts.iter().any(|t| t == aemu_core::PKCS12_WARNING),
            "{texts:?}"
        );
        let out = click(&mut s, &data(&ids), "Export…");
        assert!(out.is_empty(), "no password yet");
        assert!(
            drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == "Use at least 12 characters")
        );
        if let Some(d) = s.pkcs12_mut() {
            *d.pw1 = "correct horse battery".into();
            *d.pw2 = "correct horse battery".into();
        }
        let out = click(&mut s, &data(&ids), "Export…");
        assert!(matches!(
            out.as_slice(),
            [Action::CertExport(CertExport::Pkcs12 { id, .. })] if id == A
        ));
        // A rotated identity has no key to export.
        s.select(B);
        assert!(click(&mut s, &data(&ids), "Export private key…").is_empty());
    }

    #[test]
    fn pkcs12_dialog_clears_passwords_on_close() {
        let mut d = Pkcs12Dialog::default();
        *d.pw1 = "correct horse battery".into();
        *d.pw2 = "wrong".into();
        assert!(d.submit().is_none());
        d.clear();
        assert!(d.pw1.is_empty() && d.pw2.is_empty() && d.error.is_none());
        // A good submit clears them too.
        *d.pw1 = "correct horse battery".into();
        *d.pw2 = "correct horse battery".into();
        assert!(d.submit().is_some());
        assert!(d.pw1.is_empty() && d.pw2.is_empty());
        // Cancel in the dialog closes and clears it.
        let ids = list();
        let mut s = CertsSettings::default();
        s.select(A);
        click(&mut s, &data(&ids), "Export private key…");
        if let Some(d) = s.pkcs12_mut() {
            *d.pw1 = "typed so far".into();
        }
        click(&mut s, &data(&ids), "Cancel");
        assert!(s.pkcs12_mut().is_none());
    }

    /// Clicks `label` in a pass of `ctx` (which keeps its egui state).
    fn click_in(ctx: &egui::Context, s: &mut CertsSettings, data: &CertsData, label: &str) {
        let (_, texts) = pass(ctx, s, data, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = testing::click_at(at);
        let mut actions = pass(ctx, s, data, down).0;
        actions.extend(pass(ctx, s, data, up).0);
        for a in actions {
            if let Action::CertExport(e) = a {
                drop(e);
            }
        }
    }

    /// Opens the private key dialog for identity A, clicks its first
    /// field and types `text` there (so egui's undo history holds it);
    /// the fields' ids.
    fn open_and_type(
        ctx: &egui::Context,
        s: &mut CertsSettings,
        data: &CertsData,
        text: &str,
    ) -> [Id; 2] {
        s.select(A);
        click_in(ctx, s, data, "Export private key…");
        let ids = s.password_ids().expect("dialog open");
        click_in(ctx, s, data, "Password (at least 12 characters)");
        pass(ctx, s, data, vec![egui::Event::Text(text.into())]);
        pass(ctx, s, data, vec![]);
        ids
    }

    /// The state of field `id` that egui keeps.
    fn field_state(ctx: &egui::Context, id: Id) -> Option<egui::text_edit::TextEditState> {
        egui::text_edit::TextEditState::load(ctx, id)
    }

    /// Cmd-Z (macOS) or Ctrl-Z.
    fn undo(cmd: bool) -> egui::Event {
        egui::Event::Key {
            key: egui::Key::Z,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: if cmd {
                egui::Modifiers::COMMAND
            } else {
                egui::Modifiers::CTRL
            },
        }
    }

    /// Opens the dialog again, presses Undo in its empty first field, and
    /// checks that nothing of `old` comes back and `old_ids` left no state.
    fn reopen_is_clean(
        ctx: &egui::Context,
        s: &mut CertsSettings,
        data: &CertsData,
        old_ids: [Id; 2],
    ) {
        for id in old_ids {
            assert!(field_state(ctx, id).is_none(), "old field state kept");
        }
        s.select(A);
        click_in(ctx, s, data, "Export private key…");
        let ids = s.password_ids().expect("dialog open");
        assert_ne!(ids, old_ids, "a new opening gets new fields");
        click_in(ctx, s, data, "Password (at least 12 characters)");
        pass(ctx, s, data, vec![undo(true)]);
        pass(ctx, s, data, vec![undo(false)]);
        pass(ctx, s, data, vec![]);
        let d = s.pkcs12_mut().expect("dialog open");
        assert!(
            d.pw1.is_empty() && d.pw2.is_empty(),
            "undo brought text back"
        );
        // Leave it closed for the next path.
        s.set_panel(Panel::None);
        pass(ctx, s, data, vec![]);
    }

    #[test]
    fn pkcs12_fields_leave_no_state_on_any_way_out() {
        const SECRET: &str = "correct horse battery";
        let ids = list();
        let data = data(&ids);
        let ctx = egui::Context::default();
        let mut s = CertsSettings::default();
        // The undo history really holds the text while the dialog is open.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        assert_eq!(
            s.pkcs12_mut().map(|d| d.pw1.as_str().to_owned()).as_deref(),
            Some(SECRET)
        );
        assert!(field_state(&ctx, typed[0]).is_some());
        // Undo works in these passes: it takes the typing back (so the
        // checks after each way out would see a restored password).
        pass(&ctx, &mut s, &data, vec![undo(true), undo(false)]);
        pass(&ctx, &mut s, &data, vec![]);
        assert_eq!(
            s.pkcs12_mut().map(|d| d.pw1.is_empty()),
            Some(true),
            "undo works"
        );
        pass(&ctx, &mut s, &data, vec![egui::Event::Text(SECRET.into())]);
        pass(&ctx, &mut s, &data, vec![]);
        // Cancel.
        click_in(&ctx, &mut s, &data, "Cancel");
        reopen_is_clean(&ctx, &mut s, &data, typed);
        // Export… with a good password.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        if let Some(d) = s.pkcs12_mut() {
            *d.pw2 = SECRET.into();
        }
        click_in(&ctx, &mut s, &data, "Export…");
        assert!(s.pkcs12_mut().is_none(), "exported");
        reopen_is_clean(&ctx, &mut s, &data, typed);
        // Close.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        click_in(&ctx, &mut s, &data, "Close");
        reopen_is_clean(&ctx, &mut s, &data, typed);
        // Another row selected.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        s.select(B);
        pass(&ctx, &mut s, &data, vec![]);
        reopen_is_clean(&ctx, &mut s, &data, typed);
        // Another action's button.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        click_in(&ctx, &mut s, &data, "Rotate…");
        reopen_is_clean(&ctx, &mut s, &data, typed);
        // Escape or a click outside: the app drops the dialog, and its own
        // pass sweeps with no dialog shown.
        let typed = open_and_type(&ctx, &mut s, &data, SECRET);
        drop(s);
        let mut input = testing::input((900.0, 1000.0), vec![]);
        input.time = Some(1000.0);
        let _ = ctx.run_ui(input, |ui| sweep_password_state(ui.ctx(), None));
        let mut s = CertsSettings::default();
        reopen_is_clean(&ctx, &mut s, &data, typed);
    }

    #[test]
    fn keystore_choice_is_file_unless_memory_env() {
        for (debug, env) in [
            (false, None),
            (true, None),
            (false, Some("memory")),
            (true, Some("os")),
            (true, Some("keychain")),
            (true, Some("")),
        ] {
            assert_eq!(
                keystore_choice(debug, env),
                KeyStoreChoice::File,
                "{debug} {env:?}"
            );
        }
    }

    #[test]
    fn memory_env_still_wins_in_debug() {
        assert_eq!(
            keystore_choice(true, Some("memory")),
            KeyStoreChoice::Memory
        );
        assert_eq!(keystore_choice(false, Some("memory")), KeyStoreChoice::File);
    }

    #[test]
    fn test_keystore_banner_in_debug_memory_mode() {
        assert_eq!(
            keystore_choice(true, Some("memory")),
            KeyStoreChoice::Memory
        );
        let ids = list();
        let mut s = CertsSettings::default();
        assert!(
            !drawn(&mut s, &data(&ids))
                .iter()
                .any(|t| t == TEST_KEYSTORE_BANNER)
        );
        let memory = CertsData {
            memory_keystore: true,
            ..data(&ids)
        };
        assert!(
            drawn(&mut s, &memory)
                .iter()
                .any(|t| t == TEST_KEYSTORE_BANNER)
        );
        assert!(TEST_KEYSTORE_BANNER.len() > 20);
    }

    #[test]
    fn certs_export_file_names_are_plain() {
        assert_eq!(
            export_file_name("My CA/../x", "pem"),
            "AndroidEmulator-CA-My-CAx.pem"
        );
        assert_eq!(
            export_file_name("åäö", "p12"),
            "AndroidEmulator-CA-identity.p12"
        );
        let long = "a".repeat(200);
        assert!(export_file_name(&long, "der").len() < 100);
        let pick = CertExport::Public {
            id: A.into(),
            name: "x".into(),
            format: PublicFormat::Der,
        };
        assert_eq!(export_picker(&pick).2, "der");
        assert!(matches!(
            export_command(pick, PathBuf::from("/tmp/x.der")),
            Command::Certs(CertCommand::ExportPublic { id, format: PublicFormat::Der, .. }) if id == A
        ));
    }

    #[test]
    fn certs_export_and_errors_show_in_the_dialog() {
        let ids = list();
        let mut s = CertsSettings::default();
        s.select(B);
        // A rotated identity's certificate can still be exported.
        let out = click(&mut s, &data(&ids), "Export certificate (PEM)…");
        assert!(matches!(
            out.as_slice(),
            [Action::CertExport(CertExport::Public { id, format: PublicFormat::Pem, .. })] if id == B
        ));
        // The core's answer after the dialog opened shows in it.
        let note = CertNote {
            seq: 1,
            ok: false,
            text: "Couldn't export the certificate".into(),
        };
        let with = CertsData {
            note: Some(&note),
            ..data(&ids)
        };
        assert!(
            drawn(&mut s, &with)
                .iter()
                .any(|t| t == "Couldn't export the certificate")
        );
    }
}
