//! The app detail view of the Apps tab: an info card read from
//! `dumpsys package`, then sections (Data links to Files, permissions, app
//! ops, Backup of the app's data, App Standby, and on Research devices the
//! Android Keystore). Everything in it
//! comes from the device: shown as plain, truncated labels only.

use super::app_report::{ReportView, show_report_sections};
use super::context::{ContextLink, context_links};
use super::device::{Note, WAITING, show_note};
use super::keystore::{KeystoreInputs, KeystoreView};
use crate::theme::palette_of;
use crate::widgets::{muted, truncate};
use aemu_core::{
    AppDetail, AppInfo, AppOp, AppOpMode, DeviceKind, NetCommand, PermKind, Permission, UserError,
    parse_inactive, valid_app_op, valid_permission,
};
use egui::{
    Button, Checkbox, CollapsingHeader, Color32, ComboBox, Frame, Grid, Label, Margin, RichText, Ui,
};

/// Shown for a value the dump did not give.
pub const UNKNOWN: &str = "–";
/// Characters of one card value shown (the full text is on hover).
const VALUE_LIMIT: usize = 120;

/// Where the detail of one app is.
#[derive(Debug)]
pub enum DetailState {
    Loading,
    Loaded(Box<AppDetail>),
    Failed(UserError),
}

/// A change of the app waiting for the user's yes: permission and app-op
/// changes alter what the app may do, so they are confirmed first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    Permission { name: String, grant: bool },
    AppOp { name: String, mode: AppOpMode },
}

/// The app whose detail view is open.
#[derive(Debug)]
pub struct DetailView {
    pub package: String,
    pub state: DetailState,
    /// The change the user asked for and has not confirmed.
    pub pending: Option<Pending>,
    /// The APK analysis (manifest, permissions, components, package).
    pub report: ReportView,
    /// Commands the view asked for while drawing; the tab sends them.
    pub outbox: Vec<aemu_core::Command>,
    /// The app's App Standby state.
    pub standby: StandbyView,
    /// The Keystore section (Research devices only).
    pub keystore: KeystoreView,
    /// What the Keystore section needs this pass (the Apps tab sets it).
    pub keystore_in: Option<KeystoreInputs>,
    /// Where the change question was drawn last (tests check it stays in view).
    #[cfg(test)]
    bar_rect: Option<egui::Rect>,
}

impl DetailView {
    pub fn new(package: &str) -> Self {
        Self {
            package: package.to_owned(),
            state: DetailState::Loading,
            pending: None,
            report: ReportView::for_app("", package),
            outbox: Vec::new(),
            standby: StandbyView::default(),
            keystore: KeystoreView::new(package),
            keystore_in: None,
            #[cfg(test)]
            bar_rect: None,
        }
    }

    /// Opens the report's section `section` (a jump to a match in it).
    pub fn open_section(&mut self, section: aemu_core::ReportSection) {
        self.report.open_section(section);
    }
}

/// What the user asked for in one pass of the view.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DetailActions {
    pub back: bool,
    pub retry: bool,
    pub use_as_context: bool,
    /// A folder of the app to open in the Files tab.
    pub open_folder: Option<String>,
    /// A confirmed permission change: name and whether to grant.
    pub set_permission: Option<(String, bool)>,
    /// A confirmed app-op change.
    pub set_op: Option<(String, AppOpMode)>,
    /// Back up the app's data.
    pub backup: bool,
    /// Stop the running backup of this app.
    pub stop_backup: bool,
    /// Make the app inactive (`Some(true)`) or active (App Standby).
    pub standby: Option<bool>,
    /// Read whether the app is inactive.
    pub read_standby: bool,
}

/// The app's App Standby state (D7.4), read with `am get-inactive` when the
/// section first opens and after each change's answer.
#[derive(Debug, Default)]
pub struct StandbyView {
    /// Whether the app is inactive, as last read or set.
    pub inactive: Option<bool>,
    /// A command for it waits for its answer.
    pub waiting: bool,
    /// The state was asked for once (when the section opened).
    asked: bool,
    pub note: Option<Note>,
}

/// The line that says the app's App Standby state.
pub fn standby_line(s: &StandbyView) -> &'static str {
    match s.inactive {
        Some(true) => "Inactive: the app is in App Standby.",
        Some(false) => "Active: the app isn't in App Standby.",
        None => "Not read yet.",
    }
}

impl StandbyView {
    /// The answer to `cmd` (an App Standby command of this app).
    pub fn answer(&mut self, cmd: &NetCommand, result: Result<String, UserError>) {
        self.waiting = false;
        match (cmd, result) {
            (_, Err(e)) => self.note = Some(Note::failed(&e)),
            (NetCommand::GetInactive(_), Ok(text)) => match parse_inactive(&text) {
                Some(inactive) => {
                    self.inactive = Some(inactive);
                    self.note = None;
                }
                None => {
                    self.note = Some(Note::bad(
                        "Couldn't read the state from the device's answer.",
                    ));
                }
            },
            (NetCommand::SetInactive { inactive, .. }, Ok(_)) => {
                self.inactive = Some(*inactive);
                self.note = Some(Note::ok(if *inactive {
                    "Made inactive."
                } else {
                    "Made active."
                }));
            }
            (_, Ok(_)) => {}
        }
    }
}

/// Why a permission's switch is disabled, or `Ok` when it can be changed.
/// Only runtime permissions can be (the device refuses the rest).
pub fn can_change(p: &Permission) -> Result<(), &'static str> {
    if !valid_permission(&p.name) {
        return Err("Not a valid permission name");
    }
    match p.kind {
        PermKind::Runtime => Ok(()),
        PermKind::Install => Err("Only runtime permissions can be changed"),
    }
}

/// Why the lists are read-only: a report that looks forged can't be trusted
/// to say what a change would do, and a running change is waited for.
pub fn changes_blocked(info: &AppInfo, changing: bool) -> Option<&'static str> {
    if info.tampered {
        Some("This app's report looks forged, so changes are off")
    } else {
        changing.then_some(CHANGING)
    }
}

/// The name without the `android.permission.` prefix.
pub fn short_permission(name: &str) -> &str {
    name.strip_prefix("android.permission.").unwrap_or(name)
}

/// The question asked before a change.
pub fn pending_text(package: &str, pending: &Pending) -> String {
    match pending {
        Pending::Permission { name, grant } => {
            let verb = if *grant { "Grant" } else { "Revoke" };
            let prep = if *grant { "to" } else { "from" };
            format!(
                "{verb} {} {prep} {}?",
                truncate(short_permission(name), 60),
                truncate(package, 60)
            )
        }
        Pending::AppOp { name, mode } => format!(
            "Set {} to {} for {}?",
            truncate(name, 40),
            mode.as_arg(),
            truncate(package, 60)
        ),
    }
}

fn text_or_dash(s: &str) -> String {
    if s.trim().is_empty() {
        UNKNOWN.to_owned()
    } else {
        s.to_owned()
    }
}

fn number_or_dash(n: Option<u32>) -> String {
    n.map_or_else(|| UNKNOWN.to_owned(), |n| n.to_string())
}

/// The version as "name (code)", with a dash for what is unknown.
fn version_text(info: &AppInfo) -> String {
    match (info.version_name.trim().is_empty(), info.version_code) {
        (true, 0) => UNKNOWN.to_owned(),
        (true, code) => format!("({code})"),
        (false, 0) => info.version_name.clone(),
        (false, code) => format!("{} ({code})", info.version_name),
    }
}

/// The rows of the info card: label and value, a dash where the dump gave
/// nothing.
pub fn card_rows(info: &AppInfo) -> Vec<(&'static str, String)> {
    vec![
        ("Package", text_or_dash(&info.package)),
        ("Version", version_text(info)),
        ("Target SDK", number_or_dash(info.target_sdk)),
        ("Min SDK", number_or_dash(info.min_sdk)),
        ("UID", number_or_dash(info.uid)),
        (
            "Installer",
            info.installer
                .as_deref()
                .map_or_else(|| UNKNOWN.to_owned(), text_or_dash),
        ),
        ("First installed", text_or_dash(&info.first_install)),
        ("Last updated", text_or_dash(&info.last_update)),
        ("Code path", text_or_dash(&info.code_path)),
        ("Data folder", text_or_dash(&info.data_dir)),
        ("Signing", text_or_dash(&info.signing)),
    ]
}

/// The dump's own debuggable flag as display text: it is what the report
/// says, not what the device allows (that is `run-as`).
pub fn reported_debuggable(info: &AppInfo) -> &'static str {
    match (info.tampered, info.debuggable) {
        (true, _) => UNKNOWN,
        (false, true) => "yes",
        (false, false) => "no",
    }
}

/// What the card says when the dump has extra lines.
pub const TAMPERED: &str = "This app's report contains extra lines; values may be forged.";

/// The chips under the title: label and what it means. Debuggable and
/// allowBackup are the ones a researcher looks for. `debuggable` is the
/// device's own answer (`run-as`); only when it is unknown is the dump's flag
/// used, and not at all when the dump looks forged, in which case no flag of
/// it is shown.
pub fn chips(
    info: &AppInfo,
    debuggable: Option<bool>,
) -> Vec<(&'static str, &'static str, ChipKind)> {
    let mut chips = vec![];
    if debuggable == Some(true) {
        chips.push((
            "Debuggable",
            "The app can be debugged and its data read with run-as",
            ChipKind::Risk,
        ));
    }
    if info.tampered {
        return chips;
    }
    if info.allow_backup {
        chips.push((
            "allowBackup",
            "The app allows adb backup of its data",
            ChipKind::Caution,
        ));
    }
    if info.test_only {
        chips.push(("Test only", "Marked testOnly", ChipKind::Note));
    }
    if info.system {
        chips.push(("System", "A system app", ChipKind::Note));
    }
    chips
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipKind {
    Risk,
    Caution,
    Note,
}

fn chip(ui: &mut Ui, text: &str, hover: &str, kind: ChipKind) {
    let p = palette_of(ui);
    let color: Color32 = match kind {
        ChipKind::Risk => p.bad,
        ChipKind::Caution => p.warn,
        ChipKind::Note => p.muted,
    };
    Frame::new()
        .fill(color.gamma_multiply(0.18))
        .stroke(egui::Stroke::new(1.0, color))
        .corner_radius(8)
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.add(Label::new(RichText::new(text).color(color).small()));
        })
        .response
        .on_hover_text(hover);
}

/// The Files links the Data section offers for the app.
pub fn data_links(
    info: &AppInfo,
    debuggable: Option<bool>,
    device: DeviceKind,
) -> Vec<ContextLink> {
    context_links(&info.package, device, debuggable)
}

/// The backup the device's tools are running, as the detail view shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupState {
    /// The package being backed up, if a backup runs.
    pub running: Option<String>,
    /// The device asked the user to confirm (`ToolUpdate::BackupWaiting`).
    pub asked: bool,
    /// Bytes received so far.
    pub bytes: Option<u64>,
}

/// Why the lists wait while a permission or app-op change runs.
pub const CHANGING: &str = "Applying the last change…";

/// Why the Backup button is off, shown on hover.
pub const NO_BACKUP: &str = "This app doesn't allow backups (allowBackup is off)";

/// Whether a backup of the app can start now, or why not.
pub fn backup_availability(info: &AppInfo, running: Option<&str>) -> Result<(), String> {
    if let Some(other) = running {
        return Err(format!(
            "A backup of {} is running",
            truncate(other, VALUE_LIMIT)
        ));
    }
    // A report that looks forged can't be trusted to say no; the device
    // enforces allowBackup itself.
    if !info.allow_backup && !info.tampered {
        return Err(NO_BACKUP.to_owned());
    }
    Ok(())
}

/// The line shown while a backup runs.
pub fn backup_status(state: &BackupState) -> Option<String> {
    state.running.as_ref()?;
    Some(match (state.asked, state.bytes) {
        (_, Some(b)) if b > 0 => format!("Backing up… {}", crate::model::format_bytes(b)),
        (true, _) => BACKUP_CONFIRM.to_owned(),
        (false, _) => "Starting the backup…".to_owned(),
    })
}

/// What the user is asked to do while the device waits.
pub const BACKUP_CONFIRM: &str = "Confirm on the device screen: tap \u{201c}Back up my data\u{201d} and leave the password empty.";

/// Draws the view; the caller acts on the returned [`DetailActions`].
/// `changing`: a permission or app-op change of this app runs.
pub fn ui(
    ui: &mut Ui,
    view: &mut DetailView,
    device: DeviceKind,
    backup: &BackupState,
    changing: bool,
) -> DetailActions {
    let mut actions = DetailActions::default();
    ui.horizontal_wrapped(|ui| {
        if ui
            .button("Back")
            .on_hover_text("Back to the apps")
            .clicked()
        {
            actions.back = true;
        }
        let name = truncate(&view.package, VALUE_LIMIT);
        ui.add(Label::new(RichText::new(name).strong()).truncate())
            .on_hover_text(&view.package);
    });
    ui.add_space(4.0);
    match &view.state {
        DetailState::Loading => {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the app…");
            });
        }
        DetailState::Failed(e) => {
            ui.label(RichText::new(&e.title).strong());
            muted(ui, e.next_step.clone());
            if ui.button("Try again").clicked() {
                actions.retry = true;
            }
        }
        DetailState::Loaded(detail) => {
            // A question left open when the card turns out forged is dropped.
            if detail.info.tampered {
                view.pending = None;
            }
            // Above the scroll area: the checkbox that asked can be far down
            // a long list, and the question must stay in view.
            let _bar = confirm_bar(ui, &detail.info.package, &mut view.pending, &mut actions);
            #[cfg(test)]
            {
                view.bar_rect = _bar;
            }
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    loaded(
                        ui,
                        detail,
                        &mut view.pending,
                        device,
                        changing,
                        &mut actions,
                    );
                    backup_section(ui, &detail.info, backup, &mut actions);
                    standby_section(ui, &mut view.standby, &mut actions);
                    // Research devices only (D11.1).
                    if device == DeviceKind::Research
                        && let Some(inputs) = &view.keystore_in
                    {
                        view.keystore.ui(ui, &inputs.ctx(), &mut view.outbox);
                    }
                    show_report_sections(ui, &mut view.report, &mut view.outbox);
                })
                .inner
        }
    }
    actions
}

/// Said when the device's report was longer than its cap.
fn partial_note(detail: &AppDetail) -> Option<&'static str> {
    detail.cut.then_some(
        "Partial: the device's report was longer than the limit, so some details, permissions or app ops may be missing.",
    )
}

fn loaded(
    ui: &mut Ui,
    detail: &AppDetail,
    pending: &mut Option<Pending>,
    device: DeviceKind,
    changing: bool,
    actions: &mut DetailActions,
) {
    let info = &detail.info;
    if info.tampered {
        let bad = palette_of(ui).bad;
        ui.add(Label::new(RichText::new(TAMPERED).color(bad)).wrap());
        ui.add_space(4.0);
    }
    if let Some(note) = partial_note(detail) {
        muted(ui, note);
        ui.add_space(4.0);
    }
    ui.horizontal_wrapped(|ui| {
        for (text, hover, kind) in chips(info, detail.debuggable) {
            chip(ui, text, hover, kind);
        }
        if ui
            .button("Use as app context")
            .on_hover_text("Scopes Logcat, Files and Processes to this app")
            .clicked()
        {
            actions.use_as_context = true;
        }
    });
    ui.add_space(6.0);
    Grid::new(("app-card", &info.package))
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            for (label, value) in card_rows(info) {
                muted(ui, label);
                ui.add(Label::new(truncate(&value, VALUE_LIMIT)).wrap())
                    .on_hover_text(value);
                ui.end_row();
            }
            muted(ui, "Debuggable (reported)");
            ui.label(reported_debuggable(info))
                .on_hover_text("What the report says; the device's own answer is the chip");
            ui.end_row();
        });
    ui.add_space(8.0);
    CollapsingHeader::new("Data")
        .default_open(true)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for link in data_links(info, detail.debuggable, device) {
                    let button = ui.add_enabled(link.enabled, Button::new(link.label));
                    let button = match (link.note, link.enabled) {
                        (Some(n), false) => button.on_disabled_hover_text(n),
                        (Some(n), true) => button.on_hover_text(format!("{}\n{n}", link.path)),
                        (None, _) => button.on_hover_text(&link.path),
                    };
                    if button.clicked() {
                        actions.open_folder = Some(link.path);
                    }
                }
            });
            muted(ui, "Opens the folder in the Files tab.");
        });
    let blocked = changes_blocked(info, changing);
    if changing {
        ui.horizontal(|ui| {
            ui.spinner();
            muted(ui, CHANGING);
        });
    }
    permissions_section(ui, &detail.permissions, pending, blocked);
    ops_section(ui, &detail.ops, pending, blocked);
}

/// The Backup section: the device's own backup of the app's data, unpacked
/// into the exports folder; while it runs, what the user is to do and Stop.
fn backup_section(ui: &mut Ui, info: &AppInfo, backup: &BackupState, actions: &mut DetailActions) {
    let mine = backup.running.as_deref() == Some(info.package.as_str());
    CollapsingHeader::new("Backup")
        .default_open(false)
        // A running backup stays in view: the user has to act on it.
        .open(mine.then_some(true))
        .show(ui, |ui| {
            if mine {
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    if let Some(text) = backup_status(backup) {
                        ui.add(Label::new(text).wrap());
                    }
                });
                if ui
                    .button("Stop")
                    .on_hover_text("Stops the backup; nothing is kept")
                    .clicked()
                {
                    actions.stop_backup = true;
                }
                return;
            }
            let can = backup_availability(info, backup.running.as_deref());
            let button = ui.add_enabled(can.is_ok(), Button::new("Back up data"));
            let button = match &can {
                Err(reason) => button.on_disabled_hover_text(reason),
                Ok(()) => button.on_hover_text("Saves the app's backup into your exports folder"),
            };
            if button.clicked() {
                actions.backup = true;
            }
            muted(
                ui,
                "Shows what the app's backup exposes (adb backup), which differs from Export app data. \
The device asks you to confirm on its screen. Android 12 and later leave out the data of most apps that aren't debuggable.",
            );
        });
}

/// The App Standby section: the state, Make inactive and Make active. The
/// state is read the first time the section opens.
fn standby_section(ui: &mut Ui, s: &mut StandbyView, actions: &mut DetailActions) {
    let shown = CollapsingHeader::new("App Standby")
        .default_open(false)
        .show(ui, |ui| {
            ui.label(standby_line(s));
            let can = !s.waiting;
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(can, Button::new("Make inactive")).clicked() {
                    s.waiting = true;
                    s.note = None;
                    actions.standby = Some(true);
                }
                if ui.add_enabled(can, Button::new("Make active")).clicked() {
                    s.waiting = true;
                    s.note = None;
                    actions.standby = Some(false);
                }
                if ui.add_enabled(can, Button::new("Check again")).clicked() {
                    s.waiting = true;
                    actions.read_standby = true;
                }
            });
            if s.waiting {
                super::menu::small_note(ui, WAITING);
            }
            super::menu::small_note(
                ui,
                "Make inactive unplugs the battery first, as App Standby needs; Leave Doze on \
                 the Device tab plugs it back in.",
            );
            show_note(ui, s.note.as_ref());
        });
    if shown.body_returned.is_some() && !s.asked {
        s.asked = true;
        s.waiting = true;
        actions.read_standby = true;
    }
}

/// Asks to confirm the pending change; returns where the question was drawn.
fn confirm_bar(
    ui: &mut Ui,
    package: &str,
    pending: &mut Option<Pending>,
    actions: &mut DetailActions,
) -> Option<egui::Rect> {
    let p = pending.clone()?;
    let mut answer = None;
    let row = ui.horizontal_wrapped(|ui| {
        ui.add(Label::new(pending_text(package, &p)).wrap());
        if ui.button("Change").clicked() {
            answer = Some(true);
        }
        if ui.button("Cancel").clicked() {
            answer = Some(false);
        }
    });
    let Some(yes) = answer else {
        return Some(row.response.rect);
    };
    *pending = None;
    if yes {
        match p {
            Pending::Permission { name, grant } => actions.set_permission = Some((name, grant)),
            Pending::AppOp { name, mode } => actions.set_op = Some((name, mode)),
        }
    }
    None
}

fn permissions_section(
    ui: &mut Ui,
    permissions: &[Permission],
    pending: &mut Option<Pending>,
    blocked: Option<&'static str>,
) {
    CollapsingHeader::new(format!("Permissions ({})", permissions.len()))
        .default_open(false)
        .show(ui, |ui| {
            if permissions.is_empty() {
                muted(ui, "This app asks for no permissions.");
            }
            for p in permissions {
                ui.horizontal(|ui| {
                    let mut on = p.granted;
                    let can = blocked.map_or_else(|| can_change(p), Err);
                    let check = ui.add_enabled(can.is_ok(), Checkbox::new(&mut on, ""));
                    let check = match can {
                        Err(reason) => check.on_disabled_hover_text(reason),
                        Ok(()) => check.on_hover_text(if p.granted { "Revoke" } else { "Grant" }),
                    };
                    if check.changed() {
                        *pending = Some(Pending::Permission {
                            name: p.name.clone(),
                            grant: on,
                        });
                    }
                    ui.add(Label::new(truncate(short_permission(&p.name), VALUE_LIMIT)).truncate())
                        .on_hover_text(&p.name);
                    if p.kind == PermKind::Install {
                        muted(ui, "install-time");
                    }
                });
            }
        });
}

fn ops_section(
    ui: &mut Ui,
    ops: &[AppOp],
    pending: &mut Option<Pending>,
    blocked: Option<&'static str>,
) {
    CollapsingHeader::new(format!("App ops ({})", ops.len()))
        .default_open(false)
        .show(ui, |ui| {
            if ops.is_empty() {
                muted(ui, "No app-ops are set or used.");
            }
            for op in ops {
                ui.horizontal(|ui| {
                    let current = AppOpMode::from_arg(&op.mode);
                    let can = valid_app_op(&op.name) && blocked.is_none();
                    let shown = truncate(&op.mode, 20);
                    ui.add_enabled_ui(can, |ui| {
                        ComboBox::from_id_salt(("op", &op.name))
                            .selected_text(shown)
                            .width(110.0)
                            .show_ui(ui, |ui| {
                                for m in AppOpMode::ALL {
                                    if ui
                                        .selectable_label(current == Some(m), m.as_arg())
                                        .clicked()
                                        && current != Some(m)
                                    {
                                        *pending = Some(Pending::AppOp {
                                            name: op.name.clone(),
                                            mode: m,
                                        });
                                    }
                                }
                            });
                    });
                    ui.add(Label::new(truncate(&op.name, VALUE_LIMIT)).truncate())
                        .on_hover_text(&op.name);
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> AppInfo {
        AppInfo {
            package: "com.example.notes".into(),
            version_name: String::new(),
            version_code: 0,
            target_sdk: None,
            min_sdk: None,
            uid: None,
            code_path: String::new(),
            data_dir: String::new(),
            installer: None,
            first_install: String::new(),
            last_update: String::new(),
            debuggable: false,
            allow_backup: false,
            test_only: false,
            system: false,
            signing: String::new(),
            tampered: false,
        }
    }

    #[test]
    fn card_rows_show_dashes_for_unknown_fields() {
        let rows = card_rows(&empty());
        assert_eq!(rows[0], ("Package", "com.example.notes".to_owned()));
        for (label, value) in &rows[1..] {
            assert_eq!(value, UNKNOWN, "{label}");
        }
    }

    #[test]
    fn card_rows_show_what_is_known() {
        let mut i = empty();
        i.version_name = "1.4.2".into();
        i.version_code = 42;
        i.target_sdk = Some(36);
        i.installer = Some("com.android.vending".into());
        let rows = card_rows(&i);
        let get = |l: &str| rows.iter().find(|r| r.0 == l).map(|r| r.1.clone());
        assert_eq!(get("Version").as_deref(), Some("1.4.2 (42)"));
        assert_eq!(get("Target SDK").as_deref(), Some("36"));
        assert_eq!(get("Installer").as_deref(), Some("com.android.vending"));
        i.version_name.clear();
        assert_eq!(version_text(&i), "(42)");
    }

    #[test]
    fn debuggable_and_allow_backup_show_as_chips() {
        assert!(chips(&empty(), None).is_empty());
        let mut i = empty();
        i.debuggable = true;
        i.allow_backup = true;
        // Without the device's answer the dump's flag is not a chip.
        let names: Vec<&str> = chips(&i, None).iter().map(|c| c.0).collect();
        assert_eq!(names, ["allowBackup"]);
        assert_eq!(reported_debuggable(&i), "yes");
        i.tampered = true;
        assert_eq!(reported_debuggable(&i), UNKNOWN);
        i.tampered = false;
        // The device's own answer wins over the dump's text.
        let names: Vec<&str> = chips(&i, Some(false)).iter().map(|c| c.0).collect();
        assert_eq!(names, ["allowBackup"]);
        assert_eq!(chips(&empty(), Some(true))[0].0, "Debuggable");
        // A dump that looks forged shows none of its own flags.
        i.tampered = true;
        assert!(chips(&i, None).is_empty());
        assert_eq!(chips(&i, Some(true)).len(), 1);
    }

    #[test]
    fn the_data_link_follows_the_debuggable_flag_on_play_store() {
        let mut i = empty();
        assert!(!data_links(&i, Some(false), DeviceKind::PlayStore)[0].enabled);
        // The dump's flag is not what decides: the run-as answer is.
        i.debuggable = true;
        assert!(!data_links(&i, Some(false), DeviceKind::PlayStore)[0].enabled);
        assert!(data_links(&i, Some(true), DeviceKind::PlayStore)[0].enabled);
    }

    /// The question stays in view however far the card is scrolled (the
    /// checkbox that asked it can be far down a long list).
    #[test]
    fn the_change_question_stays_in_view_when_the_card_is_scrolled() {
        let permissions: Vec<Permission> = (0..40)
            .map(|i| perm(&format!("android.permission.P{i}"), PermKind::Runtime))
            .collect();
        let detail = AppDetail {
            info: empty(),
            debuggable: Some(true),
            permissions,
            ops: vec![],
            cut: false,
        };
        let mut view = DetailView {
            state: DetailState::Loaded(Box::new(detail)),
            pending: Some(Pending::Permission {
                name: "android.permission.P39".into(),
                grant: true,
            }),
            ..DetailView::new("com.example.notes")
        };
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(320.0, 110.0));
        let mut frame = |events: Vec<egui::Event>, time: f64| {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                time: Some(time),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                ui_actions(ui, &mut view);
            });
            output.textures_delta.clear();
        };
        frame(
            vec![egui::Event::PointerMoved(egui::pos2(160.0, 90.0))],
            1.0,
        );
        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -5000.0),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Trackpad,
            modifiers: egui::Modifiers::NONE,
        };
        frame(vec![wheel], 1.1);
        for step in 1..=20 {
            frame(vec![], 1.1 + f64::from(step) * 0.05);
        }
        let bar = view.bar_rect.expect("the question was drawn");
        assert!(screen.contains_rect(bar), "{bar:?} is outside {screen:?}");
    }

    #[test]
    fn a_cut_report_says_the_card_may_be_partial() {
        let mut detail = AppDetail {
            info: empty(),
            debuggable: None,
            permissions: vec![],
            ops: vec![],
            cut: false,
        };
        assert_eq!(partial_note(&detail), None);
        detail.cut = true;
        let note = partial_note(&detail).unwrap();
        assert!(note.starts_with("Partial"), "{note}");
    }

    #[test]
    fn the_view_draws_in_every_state_with_a_back_button() {
        let ctx = egui::Context::default();
        let detail = AppDetail {
            info: empty(),
            debuggable: None,
            permissions: vec![],
            ops: vec![],
            cut: false,
        };
        let states = [
            DetailState::Loading,
            DetailState::Failed(UserError {
                title: "Couldn't read it".into(),
                next_step: "Try again.".into(),
                details: String::new(),
            }),
            DetailState::Loaded(Box::new(detail)),
        ];
        for state in states {
            let mut view = DetailView {
                state,
                ..DetailView::new("com.example.notes")
            };
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                assert_eq!(ui_actions(ui, &mut view), DetailActions::default());
            });
            output.textures_delta.clear();
        }
    }

    fn ui_actions(u: &mut Ui, view: &mut DetailView) -> DetailActions {
        super::ui(
            u,
            view,
            DeviceKind::Research,
            &BackupState::default(),
            false,
        )
    }

    fn perm(name: &str, kind: PermKind) -> Permission {
        Permission {
            name: name.into(),
            kind,
            granted: false,
        }
    }

    #[test]
    fn only_runtime_permissions_can_be_changed() {
        let cam = perm("android.permission.CAMERA", PermKind::Runtime);
        assert_eq!(can_change(&cam), Ok(()));
        let net = perm("android.permission.INTERNET", PermKind::Install);
        assert_eq!(
            can_change(&net),
            Err("Only runtime permissions can be changed")
        );
        let odd = perm("CAMERA;reboot", PermKind::Runtime);
        assert!(can_change(&odd).is_err());
    }

    /// While a change runs, the lists wait for it (no second change, no
    /// double click).
    #[test]
    fn a_running_change_makes_the_lists_wait() {
        let i = empty();
        assert!(changes_blocked(&i, false).is_none());
        assert_eq!(changes_blocked(&i, true), Some(CHANGING));
    }

    #[test]
    fn a_forged_report_makes_the_lists_read_only() {
        let mut i = empty();
        assert!(changes_blocked(&i, false).is_none());
        i.tampered = true;
        assert!(changes_blocked(&i, false).is_some());
        // A question left open when the card turns out forged is dropped.
        let ctx = egui::Context::default();
        let detail = AppDetail {
            info: i,
            debuggable: None,
            permissions: vec![perm("android.permission.CAMERA", PermKind::Runtime)],
            ops: vec![],
            cut: false,
        };
        let mut view = DetailView {
            state: DetailState::Loaded(Box::new(detail)),
            pending: Some(Pending::Permission {
                name: "android.permission.CAMERA".into(),
                grant: true,
            }),
            ..DetailView::new("com.example.notes")
        };
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert_eq!(ui_actions(ui, &mut view), DetailActions::default());
        });
        output.textures_delta.clear();
        assert!(view.pending.is_none());
    }

    #[test]
    fn the_question_names_the_change_and_the_app() {
        let p = Pending::Permission {
            name: "android.permission.CAMERA".into(),
            grant: true,
        };
        assert_eq!(
            pending_text("com.example.notes", &p),
            "Grant CAMERA to com.example.notes?"
        );
        let p = Pending::Permission {
            name: "android.permission.CAMERA".into(),
            grant: false,
        };
        assert!(pending_text("a.b", &p).starts_with("Revoke CAMERA from"));
        let p = Pending::AppOp {
            name: "COARSE_LOCATION".into(),
            mode: AppOpMode::Deny,
        };
        assert_eq!(
            pending_text("com.example.notes", &p),
            "Set COARSE_LOCATION to deny for com.example.notes?"
        );
    }

    #[test]
    fn backup_button_is_disabled_when_allow_backup_is_false_with_the_reason() {
        let mut i = empty();
        assert_eq!(backup_availability(&i, None), Err(NO_BACKUP.to_owned()));
        assert!(NO_BACKUP.contains("allowBackup"), "{NO_BACKUP}");
        i.allow_backup = true;
        assert_eq!(backup_availability(&i, None), Ok(()));
        // One backup at a time, whichever app it is for.
        let other = backup_availability(&i, Some("com.other.app")).unwrap_err();
        assert!(other.contains("com.other.app"), "{other}");
        // A report that looks forged can't say no: the device decides.
        let mut forged = empty();
        forged.tampered = true;
        assert_eq!(backup_availability(&forged, None), Ok(()));
    }

    fn running(asked: bool, bytes: Option<u64>) -> BackupState {
        BackupState {
            running: Some("com.example.notes".into()),
            asked,
            bytes,
        }
    }

    #[test]
    fn waiting_state_tells_the_user_to_confirm_on_the_device_screen() {
        assert_eq!(backup_status(&BackupState::default()), None);
        let starting = backup_status(&running(false, None)).unwrap();
        assert!(starting.contains("Starting"), "{starting}");
        let waiting = backup_status(&running(true, None)).unwrap();
        assert!(waiting.contains("device screen"), "{waiting}");
        assert!(waiting.contains("Back up my data"), "{waiting}");
        assert!(waiting.contains("password"), "{waiting}");
        // No bytes yet is still waiting; data flowing is a copy.
        assert_eq!(backup_status(&running(true, Some(0))).unwrap(), waiting);
        let copying = backup_status(&running(true, Some(3 * 1024 * 1024))).unwrap();
        assert!(copying.contains("3.0 MB"), "{copying}");
        // The view of the running app draws the status with a Stop button.
        let mut i = empty();
        i.allow_backup = true;
        let detail = AppDetail {
            info: i,
            debuggable: Some(true),
            permissions: vec![],
            ops: vec![],
            cut: false,
        };
        let mut view = DetailView {
            state: DetailState::Loaded(Box::new(detail)),
            ..DetailView::new("com.example.notes")
        };
        let ctx = egui::Context::default();
        let state = running(true, None);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let actions = super::ui(ui, &mut view, DeviceKind::Research, &state, false);
            assert_eq!(actions, DetailActions::default());
        });
        output.textures_delta.clear();
    }

    #[test]
    fn app_detail_standby_buttons_and_state() {
        use crate::workspaces::testing::{click, texts};
        let ctx = egui::Context::default();
        let detail = AppDetail {
            info: empty(),
            debuggable: None,
            permissions: vec![],
            ops: vec![],
            cut: false,
        };
        let mut view = DetailView {
            state: DetailState::Loaded(Box::new(detail)),
            ..DetailView::new("com.example.notes")
        };
        let mut acts = vec![];
        // Closed at first: nothing is read.
        let t = texts(&ctx, |ui| acts.push(ui_actions(ui, &mut view)));
        assert!(t.iter().any(|t| t == "App Standby"), "{t:?}");
        assert!(!t.iter().any(|t| t == "Make inactive"));
        assert!(acts.iter().all(|a| *a == DetailActions::default()));
        // Opened: the state is read once.
        click(&ctx, "App Standby", |ui| {
            acts.push(ui_actions(ui, &mut view))
        });
        assert_eq!(acts.iter().filter(|a| a.read_standby).count(), 1);
        assert!(view.standby.waiting);
        // The section's opening animation runs its course.
        for _ in 0..30 {
            texts(&ctx, |ui| acts.push(ui_actions(ui, &mut view)));
        }
        let t = texts(&ctx, |ui| acts.push(ui_actions(ui, &mut view)));
        assert!(t.iter().any(|t| t == WAITING), "{t:?}");
        assert!(t.iter().any(|t| t == "Not read yet."));
        assert_eq!(acts.iter().filter(|a| a.read_standby).count(), 1);
        // The answer: the state shows, and the buttons are on.
        view.standby.answer(
            &NetCommand::GetInactive("com.example.notes".into()),
            Ok("Idle=true".into()),
        );
        let t = texts(&ctx, |ui| acts.push(ui_actions(ui, &mut view)));
        assert!(
            t.iter()
                .any(|t| t == "Inactive: the app is in App Standby.")
        );
        assert!(!t.iter().any(|t| t == WAITING));
        acts.clear();
        click(&ctx, "Make active", |ui| {
            acts.push(ui_actions(ui, &mut view))
        });
        assert_eq!(
            acts.iter().filter_map(|a| a.standby).collect::<Vec<_>>(),
            [false]
        );
        view.standby.answer(
            &NetCommand::SetInactive {
                package: "com.example.notes".into(),
                inactive: false,
            },
            Ok(String::new()),
        );
        assert_eq!(view.standby.inactive, Some(false));
        let t = texts(&ctx, |ui| acts.push(ui_actions(ui, &mut view)));
        assert!(t.iter().any(|t| t == "Made active."), "{t:?}");
        // Through the panel: an answer for this app reaches its detail view.
        let mut tools = crate::panels::Tools::default();
        tools.apps.detail = Some(view);
        tools.apply(aemu_core::ToolUpdate::Net(aemu_core::NetReply {
            cmd: NetCommand::SetInactive {
                package: "com.example.notes".into(),
                inactive: true,
            },
            text: String::new(),
        }));
        let view = tools.apps.detail.as_ref().unwrap();
        assert_eq!(view.standby.inactive, Some(true));
        // Another app's answer is not this one's.
        tools.apply(aemu_core::ToolUpdate::Net(aemu_core::NetReply {
            cmd: NetCommand::GetInactive("com.other".into()),
            text: "Idle=false".into(),
        }));
        assert_eq!(
            tools.apps.detail.as_ref().unwrap().standby.inactive,
            Some(true)
        );
    }

    #[test]
    fn the_view_draws_permissions_ops_and_a_question() {
        let ctx = egui::Context::default();
        let detail = AppDetail {
            info: empty(),
            debuggable: Some(true),
            permissions: vec![
                perm("android.permission.CAMERA", PermKind::Runtime),
                perm("android.permission.INTERNET", PermKind::Install),
            ],
            ops: vec![AppOp {
                name: "CAMERA".into(),
                mode: "allow".into(),
            }],
            cut: false,
        };
        let mut view = DetailView {
            state: DetailState::Loaded(Box::new(detail)),
            pending: Some(Pending::AppOp {
                name: "CAMERA".into(),
                mode: AppOpMode::Deny,
            }),
            ..DetailView::new("com.example.notes")
        };
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            assert_eq!(ui_actions(ui, &mut view), DetailActions::default());
        });
        output.textures_delta.clear();
        // Nothing is sent until the user says yes.
        assert!(view.pending.is_some());
    }
}
