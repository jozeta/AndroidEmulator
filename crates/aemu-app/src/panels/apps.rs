//! The Apps tab: installed apps with Launch, Stop and Restart, and exports
//! of an app's APK and data. Package names come from the device: shown as
//! plain, truncated labels only.

use super::app_detail::{self, BackupState, DetailActions, DetailState, DetailView};
use super::app_report::{self, ReportView};
use super::highlights::{self, ListedRow, RowLister, RowSource};
use super::listnav::ListNav;
use super::marks::{TextMarks, marked_text};
use super::{Busy, focus_ring, list_row};
use crate::pickers::Pick;
use crate::widgets::{muted, truncate};
use aemu_core::{
    AppAction, AppDetail, AppReport, Command, DeviceKind, HighlightSource, Highlighter, JumpTarget,
    PackageInfo, ReportSection, ToolCommand, ToolUpdate, UserError, backup_key, keys,
    valid_package_name,
};
use egui::{Align, Id, Label, Layout, ScrollArea, TextEdit, Ui};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

/// The id of the filter field of device `device`'s Apps tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("apps-filter", device))
}

/// Characters of a package name shown in a row.
const PACKAGE_LIMIT: usize = 80;
/// The label of a row's menu (an ellipsis: egui's own fonts have no "⋯").
const MORE: &str = "…";
/// Most apps whose debuggable flag is remembered.
const KNOWN_LIMIT: usize = 512;
/// Most APK file reports kept open at once; the oldest goes first.
const MAX_FILE_REPORTS: usize = 6;
/// Hover text of Export data on Play Store devices.
pub const EXPORT_DATA_PLAY_STORE: &str = "Works only for debuggable apps on Play Store devices";

#[derive(Debug, Default)]
pub struct AppsView {
    pub apps: Vec<PackageInfo>,
    pub include_system: bool,
    pub filter: String,
    /// A list has arrived (or the request failed) since the tab first showed.
    pub loaded: bool,
    /// Something was installed since the list arrived.
    pub stale: bool,
    /// A `ListApps` is on its way; no second one is sent meanwhile.
    pub loading: bool,
    /// The list's keyboard use and selected row.
    pub nav: ListNav,
    /// An app the user chose "Use as app context" on; the panel takes it.
    pub use_as_context: Option<String>,
    /// The app whose detail view is open (it replaces the list).
    pub detail: Option<DetailView>,
    /// The `debuggable` flag of each app whose info card was read: the Files
    /// tab uses it for the app context's data link.
    pub known_debuggable: Vec<(String, bool)>,
    /// A folder of the app in the detail view that the Files tab is to open.
    pub open_in_files: Option<String>,
    /// The detail view's proxy redirect switch (package, on); the panel
    /// asks the consent for on.
    pub redirect_request: Option<(String, bool)>,
    /// A Traffic query the detail view asked to show.
    pub show_traffic: Option<String>,
    /// The package whose running backup the device asked the user to
    /// confirm (`ToolUpdate::BackupWaiting`); cleared when the backup ends.
    pub backup_asked: Option<String>,
    /// The reports of APK files chosen on this computer, one window each.
    pub file_reports: Vec<ReportView>,
    /// What the detail view's Keystore section needs (the panel sets it
    /// each pass while a detail view is open).
    pub keystore_in: super::keystore::KeystoreInputs,
    /// The highlight words the reports are marked with.
    hl: Option<Arc<Highlighter>>,
    /// The list's highlight matches, made again when it is refreshed.
    pub rows_hl: RowLister<(), AppRows>,
    /// The marks of the package names drawn.
    marks: TextMarks,
    /// Workbench commands the reports' summary sessions left to send.
    workbench_out: Vec<Command>,
    /// Summary opens of reports gone before the open's id came: the first
    /// answer to one gets its `Close` (at most [`MAX_WB_ORPHANS`] kept).
    wb_orphans: VecDeque<u64>,
    /// The installed apps' reports analysed in this window, newest last
    /// (at most [`MAX_ANALYSED`]; one per package), for the assessment
    /// report.
    analysed: VecDeque<Arc<AppReport>>,
}

/// Installed apps' reports kept for the assessment report.
const MAX_ANALYSED: usize = 16;

/// Summary opens of gone reports remembered at most (the core answers an
/// open at once, so one waits a moment at most).
const MAX_WB_ORPHANS: usize = 32;

/// The Apps list's matches: one list, replaced on each refresh.
#[derive(Debug, Default)]
pub struct AppRows;

impl RowSource for AppRows {
    const SOURCE: HighlightSource = HighlightSource::Apps;
}

impl AppsView {
    /// The choices kept for the device (see `aemu_core::ui_state`).
    pub fn ui_state(&self) -> aemu_core::AppsUi {
        aemu_core::AppsUi {
            filter: Some(self.filter.clone()),
            include_system: Some(self.include_system),
        }
    }

    /// Takes back the kept choices (the window opens); what isn't kept
    /// stays the default.
    pub fn restore_ui(&mut self, s: &aemu_core::AppsUi) {
        if let Some(f) = &s.filter {
            self.filter.clone_from(f);
        }
        if let Some(on) = s.include_system {
            self.include_system = on;
        }
    }

    /// The apps whose package contains the filter (case-insensitive).
    pub fn visible(&self) -> Vec<&PackageInfo> {
        let filter = self.filter.trim().to_lowercase();
        self.apps
            .iter()
            .filter(|a| filter.is_empty() || a.package.to_lowercase().contains(&filter))
            .collect()
    }

    /// Whether showing the tab must ask for the list.
    pub fn wants_list(&self) -> bool {
        (!self.loaded || self.stale) && !self.loading
    }

    pub fn set_apps(&mut self, apps: Vec<PackageInfo>) {
        let rows = apps
            .iter()
            .map(|a| ListedRow {
                cells: vec![a.package.clone()],
                target: JumpTarget::App {
                    package: a.package.clone(),
                },
            })
            .collect();
        self.rows_hl.refresh((), rows);
        self.apps = apps;
        self.loaded = true;
        self.stale = false;
        self.loading = false;
    }

    /// The list failed (`ToolUpdate::AppsFailed`): stop waiting for it; the
    /// Refresh button asks again.
    pub fn failed(&mut self) {
        self.loading = false;
        self.loaded = true;
    }

    /// The device stopped: the list is asked for again once it runs, and an
    /// answer still on its way no longer counts as pending.
    pub fn device_stopped(&mut self) {
        self.forget_device_state();
        self.backup_asked = None;
        // A file analysis runs under the device's id: it ends with it.
        for v in &mut self.file_reports {
            let id = v.request;
            v.failed(
                id,
                UserError {
                    title: "The device stopped".to_owned(),
                    next_step: "Start it again and analyze the file again.".to_owned(),
                    details: String::new(),
                },
            );
        }
        self.stale |= self.loaded;
        self.loading = false;
    }

    pub(crate) fn request(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.loading && !self.stale {
            // One request at a time: a second click on Refresh waits.
            return;
        }
        self.loading = true;
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ListApps {
                include_system: self.include_system,
            },
        });
    }

    /// Opens the detail view of `package` and asks for its info card. A name
    /// that isn't a package name is ignored.
    pub fn open_detail(&mut self, id: &str, package: &str, out: &mut Vec<Command>) {
        if !valid_package_name(package) {
            return;
        }
        let mut view = DetailView::new(package);
        view.report.device = id.to_owned();
        if let Some(hl) = &self.hl {
            view.report.set_highlighter(hl);
        }
        if let Some(old) = self.detail.replace(view) {
            self.retire(old.report);
        }
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::AppDetail(package.to_owned()),
        });
    }

    /// Starts the report of the APK file `path` in a window of its own.
    pub fn open_file_report(&mut self, id: &str, path: PathBuf, out: &mut Vec<Command>) {
        if self.file_reports.len() >= MAX_FILE_REPORTS {
            let old = self.file_reports.remove(0);
            self.retire(old);
        }
        let mut view = ReportView::for_file(id, path);
        if let Some(hl) = &self.hl {
            view.set_highlighter(hl);
        }
        view.request(out);
        self.file_reports.push(view);
    }

    /// The highlight words to mark the reports with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.hl = Some(Arc::clone(hl));
        self.rows_hl.set_highlighter(hl);
        if let Some(d) = &mut self.detail {
            d.report.set_highlighter(hl);
        }
        for v in &mut self.file_reports {
            v.set_highlighter(hl);
        }
    }

    /// Selects the row of `package` in the list and scrolls to it (a
    /// jump): the details close, and a search that hides it is cleared.
    /// False when the list doesn't have it.
    pub fn select_package(&mut self, package: &str) -> bool {
        let is = |a: &PackageInfo| highlights::same_name(&a.package, package);
        if !self.apps.iter().any(is) {
            return false;
        }
        self.close_detail();
        if !self.visible().into_iter().any(is) {
            self.filter.clear();
        }
        let Some(row) = self.visible().into_iter().position(is) else {
            return false;
        };
        self.nav.restore([row].into(), Some(row), Some(row));
        self.nav.reveal = true;
        true
    }

    /// Whether the list has `package` (a jump's app is still there).
    pub fn has_package(&self, package: &str) -> bool {
        self.apps
            .iter()
            .any(|a| highlights::same_name(&a.package, package))
    }

    /// Shows the app analysis of `package` with `section` open (a jump):
    /// its detail view, opened first if another app's (or none) shows.
    pub fn show_report_section(
        &mut self,
        id: &str,
        package: &str,
        section: ReportSection,
        out: &mut Vec<Command>,
    ) -> bool {
        if self.detail.as_ref().is_none_or(|d| d.package != package) {
            self.open_detail(id, package, out);
        }
        match &mut self.detail {
            Some(d) if d.package == package => {
                d.open_section(section);
                true
            }
            _ => false,
        }
    }

    /// The analysis with request id `id` answered: only the view that asked
    /// for it takes the report; a late or unknown id is dropped.
    pub fn set_report(&mut self, id: u64, report: Arc<AppReport>) {
        if let Some(v) = self.report_of(id) {
            let installed = matches!(v.source, app_report::Source::App(_));
            v.loaded(id, Arc::clone(&report));
            if installed {
                let package = &report.manifest.package;
                self.analysed.retain(|r| &r.manifest.package != package);
                self.analysed.push_back(report);
                if self.analysed.len() > MAX_ANALYSED {
                    self.analysed.pop_front();
                }
            }
        }
    }

    /// The installed apps' reports analysed in this window (M7 F10).
    pub fn analysed(&self) -> impl Iterator<Item = &Arc<AppReport>> {
        self.analysed.iter()
    }

    /// The workspace's suppressions, for every report's notes.
    pub fn set_suppress(&mut self, cx: &super::assessment::SuppressCtx) {
        for v in self
            .detail
            .as_mut()
            .map(|d| &mut d.report)
            .into_iter()
            .chain(self.file_reports.iter_mut())
        {
            v.suppress = cx.clone();
        }
    }

    /// What the reports' "Not an issue…" controls asked for.
    pub fn take_suppress_actions(&mut self) -> Vec<super::assessment::SuppressAction> {
        self.detail
            .as_mut()
            .map(|d| &mut d.report)
            .into_iter()
            .chain(self.file_reports.iter_mut())
            .flat_map(|v| v.take_actions())
            .collect()
    }

    /// The analysis with request id `id` failed (refused, timed out or
    /// cancelled): its own view shows the reason.
    pub fn report_failed(&mut self, id: u64, reason: UserError) {
        if let Some(v) = self.report_of(id) {
            v.failed(id, reason);
        }
    }

    fn report_of(&mut self, id: u64) -> Option<&mut ReportView> {
        self.detail
            .as_mut()
            .map(|d| &mut d.report)
            .into_iter()
            .chain(self.file_reports.iter_mut())
            .find(|v| v.request == id)
    }

    /// A keystore run's result changed: the open detail view takes it if
    /// it is its app's run.
    pub fn keystore_ready(
        &mut self,
        run: aemu_core::RunId,
        result: Option<aemu_core::KeystoreRead>,
    ) {
        if let Some(d) = self.detail.as_mut() {
            d.keystore.result_ready(run, result);
        }
    }

    /// Back to the list.
    pub fn close_detail(&mut self) {
        if let Some(old) = self.detail.take() {
            self.retire(old.report);
        }
    }

    /// A report goes: its summary session is closed (now, or when its id
    /// comes).
    fn retire(&mut self, mut view: ReportView) {
        // A sweep running for it stops.
        if let Some(stop) = view.sweep.stop_command(&view.device) {
            self.workbench_out.push(stop);
        }
        let left = view.abandon();
        if let Some(id) = left.close {
            self.workbench_out
                .push(Command::Workbench(aemu_core::WorkbenchCommand::Close(id)));
        }
        if let Some(request) = left.orphan {
            self.wb_orphans.push_back(request);
            if self.wb_orphans.len() > MAX_WB_ORPHANS {
                self.wb_orphans.pop_front();
            }
        }
    }

    /// The window goes: every report is retired. Gives the `Close`
    /// commands to send now and the open requests whose id hasn't come yet
    /// (the app closes those on their first answer).
    pub fn abandon_workbench(&mut self) -> (Vec<Command>, Vec<u64>) {
        self.close_detail();
        for view in std::mem::take(&mut self.file_reports) {
            self.retire(view);
        }
        (
            std::mem::take(&mut self.workbench_out),
            self.wb_orphans.drain(..).collect(),
        )
    }

    /// An App Links answer for `package`: the open report takes it when it
    /// is that app's and asked; false otherwise.
    pub fn app_links_update(
        &mut self,
        package: &str,
        result: &Result<Vec<(String, aemu_core::AppLinkState)>, String>,
    ) -> bool {
        self.detail
            .as_mut()
            .is_some_and(|d| d.report.app_links_update(package, result))
    }

    /// An answer of the exported activity sweep: the open report's sweep
    /// takes it (one for a report that is gone is dropped; its sweep was
    /// stopped when it went).
    pub fn sweep_update(&mut self, update: aemu_core::SweepUpdate) {
        if let Some(d) = self.detail.as_mut() {
            d.report.sweep.update(update);
        }
    }

    /// A launch's answer: the open report's form takes its own; false when
    /// none does.
    pub fn launch_update(&mut self, update: &ToolUpdate) -> bool {
        self.detail
            .as_mut()
            .is_some_and(|d| d.report.launch_update(update))
    }

    /// The info card arrived; an answer for an app that isn't the open one
    /// (Back was pressed, or another app opened) is dropped, but the flag it
    /// carries is still remembered.
    pub fn set_detail(&mut self, detail: AppDetail) {
        let known = &mut self.known_debuggable;
        known.retain(|(p, _)| *p != detail.info.package);
        if known.len() >= KNOWN_LIMIT {
            // The oldest entry goes.
            known.remove(0);
        }
        if let Some(d) = detail.debuggable {
            known.push((detail.info.package.clone(), d));
        }
        if let Some(view) = self.detail.as_mut()
            && view.package == detail.info.package
        {
            view.state = DetailState::Loaded(Box::new(detail));
            view.pending = None;
        }
    }

    /// The info card of `package` failed.
    pub fn detail_failed(&mut self, package: &str, error: UserError) {
        if let Some(view) = self.detail.as_mut()
            && view.package == package
        {
            view.state = DetailState::Failed(error);
        }
    }

    /// Whether `package` is debuggable, when its info card was read.
    pub fn debuggable(&self, package: &str) -> Option<bool> {
        self.known_debuggable
            .iter()
            .find(|(p, _)| p == package)
            .map(|(_, d)| *d)
    }

    /// What the device said is out of date: the detail view closes.
    fn forget_device_state(&mut self) {
        self.close_detail();
        self.known_debuggable.clear();
    }

    /// adbd restarted (a snapshot was loaded): the apps may differ.
    pub fn device_reset(&mut self) {
        self.forget_device_state();
    }

    /// The command for Enter on the selected row: open that app, unless it
    /// is busy.
    pub fn enter(&self, busy: &Busy) -> Option<ToolCommand> {
        let app = *self.visible().get(self.nav.selected?)?;
        busy_free(busy, &app.package).then(|| ToolCommand::App {
            package: app.package.clone(),
            action: AppAction::Launch,
        })
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        busy: &Busy,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        self.file_report_windows(ui.ctx(), out);
        if self.detail.is_some() {
            self.detail_ui(ui, id, device, busy, out);
            return;
        }
        if self.wants_list() {
            self.request(id, out);
        }
        let tool = |cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        };
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .id(filter_id(id))
                    .hint_text("Search apps")
                    .char_limit(255)
                    .desired_width(ui.available_width().clamp(120.0, 200.0)),
            );
            if ui
                .checkbox(&mut self.include_system, "Show system apps")
                .changed()
            {
                self.request(id, out);
            }
            if ui
                .add_enabled(!self.loading, egui::Button::new("Refresh"))
                .clicked()
            {
                self.request(id, out);
            }
            if self.loading {
                ui.spinner();
            }
            let analyzing = busy.is(&keys::analyze_file());
            if ui
                .add_enabled(!analyzing, egui::Button::new("Analyze an APK file…"))
                .on_hover_text("Reads an APK on this computer: manifest, permissions, components")
                .on_disabled_hover_text("An APK file is being analyzed")
                .clicked()
            {
                *pick = Some(Pick::AnalyzeApk);
            }
        });
        ui.add_space(4.0);
        let visible: Vec<PackageInfo> = self.visible().into_iter().cloned().collect();
        if visible.is_empty() {
            if self.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, "Loading apps…");
                });
            } else if self.apps.is_empty() {
                muted(ui, empty_apps());
                ui.add_space(4.0);
                if ui.button("Install APK").clicked() {
                    *pick = Some(Pick::Apks);
                }
            } else {
                muted(ui, "No apps match the search.");
            }
            return;
        }
        muted(ui, count_text(visible.len(), self.include_system));
        let page = 8;
        let keys = ui.input_mut(|i| self.nav.take_keys(i, visible.len(), page));
        if keys.activate
            && let Some(cmd) = self.enter(busy)
        {
            out.push(tool(cmd));
        }
        let row_height = ui.spacing().interact_size.y;
        let mut commands = vec![];
        let mut details = None;
        let list_rect = ui.available_rect_before_wrap();
        let mut clicked = None;
        let area = self.nav.scroll(
            ScrollArea::vertical().auto_shrink([false, false]),
            row_height + ui.spacing().item_spacing.y,
        );
        let selected = self.nav.selected;
        let keyboard = self.nav.focused;
        let hl = Arc::clone(self.rows_hl.hl());
        let shown = area.show_rows(ui, row_height, visible.len(), |ui, range| {
            for i in range {
                let app = &visible[i];
                let click = list_row(ui, &app.package, selected == Some(i), keyboard, |ui| {
                    app_row(
                        ui,
                        app,
                        device,
                        busy,
                        (&mut self.marks, &hl),
                        &mut commands,
                        &mut self.use_as_context,
                        &mut details,
                    );
                });
                if click.clicked {
                    clicked = Some(i);
                }
            }
        });
        self.nav.seen(&shown);
        if let Some(package) = details {
            self.open_detail(id, &package, out);
        }
        if let Some(i) = clicked {
            self.nav.click(i, egui::Modifiers::NONE);
        }
        focus_ring(ui, list_rect, self.nav.focused);
        out.extend(commands.into_iter().map(tool));
    }
}

impl AppsView {
    /// The detail view in place of the list.
    fn detail_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) {
        let backup = self.backup_state(busy);
        let Some(view) = self.detail.as_mut() else {
            return;
        };
        let package = view.package.clone();
        view.report.shell_user = aemu_core::launches_as_shell_user(device);
        let changing = busy.is(&keys::app_setting(&package));
        view.keystore_in = Some(std::mem::take(&mut self.keystore_in));
        let actions = app_detail::ui(ui, view, device, &backup, changing);
        out.append(&mut view.outbox);
        detail_commands(id, &package, &actions, out);
        if let Some(on) = actions.redirect {
            self.redirect_request = Some((package.clone(), on));
        }
        if let Some(query) = actions.show_traffic.clone() {
            self.show_traffic = Some(query);
        }
        if actions.back {
            self.close_detail();
        }
        if actions.retry {
            self.open_detail(id, &package, out);
        }
        if actions.use_as_context {
            self.use_as_context = Some(package);
        }
        if let Some(path) = actions.open_folder {
            self.open_in_files = Some(path);
        }
    }
}

impl AppsView {
    /// The workbench windows the reports asked for ("Open in workbench")
    /// and the workbench commands their summary sessions left to send.
    pub fn take_workbench(&mut self) -> (Vec<aemu_core::WorkbenchSource>, Vec<Command>) {
        let opens = self
            .detail
            .as_mut()
            .map(|d| &mut d.report)
            .into_iter()
            .chain(self.file_reports.iter_mut())
            .filter_map(ReportView::take_workbench_open)
            .collect();
        (opens, std::mem::take(&mut self.workbench_out))
    }

    /// An answer of the core's workbench that no window took: a report's
    /// summary session's, or given back.
    pub fn workbench_update(
        &mut self,
        id: aemu_core::WorkbenchId,
        request: u64,
        update: aemu_core::WorkbenchUpdate,
    ) -> Result<(), aemu_core::WorkbenchUpdate> {
        if let Some(at) = self.wb_orphans.iter().position(|r| *r == request) {
            self.wb_orphans.remove(at);
            self.workbench_out
                .push(Command::Workbench(aemu_core::WorkbenchCommand::Close(id)));
            return Ok(());
        }
        let mut update = update;
        let views = self
            .detail
            .as_mut()
            .map(|d| &mut d.report)
            .into_iter()
            .chain(self.file_reports.iter_mut());
        for view in views {
            match view.workbench_update(id, request, update) {
                Ok(commands) => {
                    self.workbench_out.extend(commands);
                    return Ok(());
                }
                Err(back) => update = back,
            }
        }
        Err(update)
    }

    /// The windows of the APK file reports; a closed one is dropped.
    fn file_report_windows(&mut self, ctx: &egui::Context, out: &mut Vec<Command>) {
        let mut closed = Vec::new();
        let mut kept = Vec::new();
        for mut view in std::mem::take(&mut self.file_reports) {
            if app_report::show_file_window(ctx, &mut view, out) {
                kept.push(view);
            } else {
                closed.push(view);
            }
        }
        self.file_reports = kept;
        for view in closed {
            self.retire(view);
        }
    }

    /// The running backup as the detail view shows it.
    pub fn backup_state(&self, busy: &Busy) -> BackupState {
        match busy.backup() {
            Some((package, bytes)) => BackupState {
                asked: self.backup_asked.as_deref() == Some(package),
                running: Some(package.to_owned()),
                bytes,
            },
            None => BackupState::default(),
        }
    }
}

/// The commands for what the user asked for in the detail view.
fn detail_commands(id: &str, package: &str, actions: &DetailActions, out: &mut Vec<Command>) {
    if actions.backup {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::BackupApp(package.to_owned()),
        });
    }
    if actions.stop_backup {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::CancelAction(backup_key(package)),
        });
    }
    if let Some((permission, grant)) = &actions.set_permission {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::SetPermission {
                package: package.to_owned(),
                permission: permission.clone(),
                grant: *grant,
            },
        });
    }
    if let Some(inactive) = actions.standby {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::Net(aemu_core::NetCommand::SetInactive {
                package: package.to_owned(),
                inactive,
            }),
        });
    }
    if actions.read_standby {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::Net(aemu_core::NetCommand::GetInactive(package.to_owned())),
        });
    }
    if let Some((op, mode)) = &actions.set_op {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::SetAppOp {
                package: package.to_owned(),
                op: op.clone(),
                mode: *mode,
            },
        });
    }
}

/// Shown when the device has no app the user installed.
pub fn empty_apps() -> String {
    empty_apps_for(cfg!(target_os = "macos"))
}

/// [`empty_apps`] with the shortcut written for macOS or for Windows.
fn empty_apps_for(mac: bool) -> String {
    let keys = crate::shortcuts::shortcut_for(crate::toolbar::Tool::InstallApk)
        .map(|s| format!(" ({})", crate::shortcuts::text_for(s, mac)))
        .unwrap_or_default();
    format!("No apps you installed yet. Drop an APK on the screen or press Install APK{keys}.")
}

fn count_text(n: usize, system: bool) -> String {
    let what = if system { "app" } else { "installed app" };
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

fn busy_free(busy: &Busy, package: &str) -> bool {
    !busy.is(&keys::app(package))
}

#[allow(clippy::too_many_arguments)]
fn app_row(
    ui: &mut Ui,
    app: &PackageInfo,
    device: DeviceKind,
    busy: &Busy,
    (marks, hl): (&mut TextMarks, &Highlighter),
    out: &mut Vec<ToolCommand>,
    use_as_context: &mut Option<String>,
    details: &mut Option<String>,
) {
    let package = &app.package;
    let control = |action| ToolCommand::App {
        package: package.clone(),
        action,
    };
    let working = !busy_free(busy, package);
    let exporting = busy.is(&keys::export_apk(package)) || busy.is(&keys::export_data(package));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.add_enabled_ui(!exporting, |ui| {
            ui.menu_button(MORE, |ui| {
                if ui
                    .button("Use as app context")
                    .on_hover_text("Scopes Logcat, Files and Processes to this app")
                    .clicked()
                {
                    *use_as_context = Some(package.clone());
                    ui.close();
                }
                if ui.button("Details").clicked() {
                    *details = Some(package.clone());
                    ui.close();
                }
                if ui.button("Export APK").clicked() {
                    out.push(ToolCommand::ExportApk(package.clone()));
                }
                let mut data = ui.button("Export data");
                if device == DeviceKind::PlayStore {
                    data = data.on_hover_text(EXPORT_DATA_PLAY_STORE);
                }
                if data.clicked() {
                    out.push(ToolCommand::ExportAppData(package.clone()));
                }
            })
            .response
            .on_hover_text("Export the APK or the app's data to Downloads/AndroidEmulator");
        });
        let busy_hint = "Working on this app…";
        ui.add_enabled_ui(!working, |ui| {
            let mut restart = ui.small_button("Restart");
            let mut stop = ui.small_button("Stop");
            let mut launch = ui.small_button("Launch");
            if ui
                .small_button("Details")
                .on_hover_text("Version, SDK levels, flags and folders of this app")
                .clicked()
            {
                *details = Some(package.clone());
            }
            if working {
                restart = restart.on_disabled_hover_text(busy_hint);
                stop = stop.on_disabled_hover_text(busy_hint);
                launch = launch.on_disabled_hover_text(busy_hint);
            }
            if restart.clicked() {
                out.push(control(AppAction::Restart));
            }
            if stop.clicked() {
                out.push(control(AppAction::Stop));
            }
            if launch.clicked() {
                out.push(control(AppAction::Launch));
            }
        });
        if working || exporting {
            ui.spinner();
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            let name = truncate(package, PACKAGE_LIMIT);
            let m = marks.of(hl, &name);
            ui.add(Label::new(marked_text(ui, &name, &m, hl, false)).truncate())
                .on_hover_text(name);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(package: &str) -> PackageInfo {
        PackageInfo {
            package: package.into(),
            apk_path: format!("/data/app/{package}/base.apk"),
        }
    }

    fn fixture() -> AppsView {
        AppsView {
            apps: vec![
                app("com.example.notes"),
                app("com.android.settings"),
                app("org.mozilla.firefox"),
            ],
            loaded: true,
            ..Default::default()
        }
    }

    /// The rows are drawn as far apart as `show_rows` counts them, so the
    /// list ends at the bottom when scrolled to the end.
    #[test]
    fn rows_are_drawn_as_tall_as_the_list_counts_them() {
        let mut v = AppsView {
            apps: (0..40)
                .map(|i| app(&format!("com.example.a{i:02}")))
                .collect(),
            loaded: true,
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let (busy, mut pick, mut out) = (Busy::default(), None, vec![]);
        let mut want = 0.0;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(700.0, 600.0),
            )),
            ..Default::default()
        };
        let mut o = ctx.run_ui(input, |ui| {
            want = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
            v.ui(ui, "d", DeviceKind::Research, &busy, &mut pick, &mut out);
        });
        o.textures_delta.clear();
        let step = crate::panels::lines::row_step(
            &o.shapes,
            ["com.example.a00", "com.example.a05"],
            [0, 5],
        );
        assert!(
            (step - want).abs() < 0.5,
            "rows {step} apart, counted {want}"
        );
    }

    /// A sweep's answers go to the open report; Back stops a sweep that
    /// still runs.
    #[test]
    fn sweep_goes_to_the_report_and_stops_with_it() {
        use aemu_core::{SweepCommand, SweepResult, SweepUpdate};
        let mut v = AppsView::default();
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        let report = &mut v.detail.as_mut().unwrap().report;
        report
            .sweep
            .start("d", vec!["com.example.notes.Main".into()], &mut out);
        v.sweep_update(SweepUpdate::Row {
            index: 0,
            name: "com.example.notes.Main".into(),
            result: SweepResult::Shown,
            hidden: None,
            png: None,
        });
        assert_eq!(v.detail.as_ref().unwrap().report.sweep.rows().len(), 1);
        v.close_detail();
        let (_, sent) = v.take_workbench();
        assert!(
            matches!(
                &sent[..],
                [Command::Tool { id, cmd: ToolCommand::Sweep(SweepCommand::Stop(d)) }]
                    if id == "d" && d == "d"
            ),
            "{sent:?}"
        );
        // An answer with no report open is dropped.
        v.sweep_update(SweepUpdate::Done { stopped: true });
        // A report whose sweep ended sends nothing when it goes.
        v.open_detail("d", "com.example.notes", &mut out);
        v.close_detail();
        assert!(v.take_workbench().1.is_empty());
    }

    #[test]
    fn apps_view_filters() {
        let mut v = fixture();
        assert_eq!(v.visible().len(), 3);
        v.filter = "NOTES".into();
        let visible: Vec<&str> = v.visible().iter().map(|a| a.package.as_str()).collect();
        assert_eq!(visible, ["com.example.notes"]);
        v.filter = "com.".into();
        assert_eq!(v.visible().len(), 2);
        v.filter = "nothing".into();
        assert!(v.visible().is_empty());
    }

    #[test]
    fn the_list_is_asked_for_once_and_again_when_stale() {
        let mut v = AppsView::default();
        assert!(v.wants_list());
        let mut out = vec![];
        v.request("d", &mut out);
        assert!(!v.wants_list(), "one request at a time");
        v.set_apps(vec![app("a.b")]);
        assert!(!v.wants_list());
        v.stale = true;
        assert!(v.wants_list());
        // A failed list doesn't make the tab ask again and again.
        v.request("d", &mut out);
        v.failed();
        v.stale = false;
        assert!(!v.wants_list());
    }

    #[test]
    fn a_second_refresh_while_one_runs_asks_nothing() {
        let mut v = fixture();
        let mut out = vec![];
        v.request("d", &mut out);
        v.request("d", &mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn enter_opens_the_selected_app_unless_it_is_busy() {
        let mut v = fixture();
        let busy = Busy::default();
        assert!(v.enter(&busy).is_none(), "nothing selected");
        v.nav.click(1, egui::Modifiers::NONE);
        let Some(ToolCommand::App { package, action }) = v.enter(&busy) else {
            panic!("expected a launch");
        };
        assert_eq!(package, "com.android.settings");
        assert!(matches!(action, AppAction::Launch));
        let mut busy = Busy::default();
        busy.start("app:com.android.settings".into());
        assert!(v.enter(&busy).is_none(), "already working on it");
    }

    #[test]
    fn the_empty_state_says_what_to_do_and_counts_read_well() {
        assert!(empty_apps().contains("Install APK"));
        // The shortcut is written for the platform, from the shortcut table.
        assert!(empty_apps_for(true).ends_with("Install APK (⌘I)."));
        assert!(empty_apps_for(false).ends_with("Install APK (Ctrl+I)."));
        assert_eq!(count_text(1, false), "1 installed app");
        assert_eq!(count_text(34, true), "34 apps");
    }

    fn detail_of(package: &str, debuggable: bool) -> AppDetail {
        let mut info = aemu_core::AppInfo {
            package: package.into(),
            version_name: "1".into(),
            version_code: 1,
            target_sdk: None,
            min_sdk: None,
            uid: None,
            code_path: String::new(),
            data_dir: String::new(),
            installer: None,
            first_install: String::new(),
            last_update: String::new(),
            debuggable,
            allow_backup: false,
            test_only: false,
            system: false,
            signing: String::new(),
            tampered: false,
        };
        info.package = package.into();
        AppDetail {
            info,
            debuggable: Some(debuggable),
            permissions: vec![],
            ops: vec![],
            cut: false,
        }
    }

    #[test]
    fn opening_the_details_asks_for_the_card_and_back_returns_to_the_list() {
        let mut v = fixture();
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool { cmd: ToolCommand::AppDetail(p), .. }] if p == "com.example.notes"
        ));
        assert!(matches!(
            v.detail.as_ref().map(|d| &d.state),
            Some(DetailState::Loading)
        ));
        v.set_detail(detail_of("com.example.notes", true));
        assert!(matches!(
            v.detail.as_ref().map(|d| &d.state),
            Some(DetailState::Loaded(_))
        ));
        v.close_detail();
        assert!(v.detail.is_none());
        // The Enter key still launches (R13): the row's Enter is unchanged.
        v.nav.click(0, egui::Modifiers::NONE);
        assert!(matches!(
            v.enter(&Busy::default()),
            Some(ToolCommand::App {
                action: AppAction::Launch,
                ..
            })
        ));
    }

    #[test]
    fn the_flag_cache_evicts_the_oldest_entry_at_its_cap() {
        let mut v = fixture();
        for n in 0..KNOWN_LIMIT {
            v.set_detail(detail_of(&format!("com.example.app{n}"), true));
        }
        assert_eq!(v.known_debuggable.len(), KNOWN_LIMIT);
        v.set_detail(detail_of("com.example.newest", false));
        assert_eq!(v.known_debuggable.len(), KNOWN_LIMIT);
        assert_eq!(v.debuggable("com.example.app0"), None);
        assert_eq!(v.debuggable("com.example.app1"), Some(true));
        assert_eq!(v.debuggable("com.example.newest"), Some(false));
    }

    #[test]
    fn a_hostile_package_name_opens_nothing() {
        let mut v = fixture();
        let mut out = vec![];
        v.open_detail("d", "a b; reboot", &mut out);
        assert!(out.is_empty() && v.detail.is_none());
    }

    #[test]
    fn an_answer_for_another_app_is_not_shown_but_its_flag_is_kept() {
        let mut v = fixture();
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        v.set_detail(detail_of("org.mozilla.firefox", true));
        assert!(matches!(
            v.detail.as_ref().map(|d| &d.state),
            Some(DetailState::Loading)
        ));
        assert_eq!(v.debuggable("org.mozilla.firefox"), Some(true));
        assert_eq!(v.debuggable("com.example.notes"), None);
        v.detail_failed(
            "org.mozilla.firefox",
            UserError {
                title: "x".into(),
                next_step: String::new(),
                details: String::new(),
            },
        );
        assert!(matches!(
            v.detail.as_ref().map(|d| &d.state),
            Some(DetailState::Loading)
        ));
    }

    fn reason(title: &str) -> UserError {
        UserError {
            title: title.into(),
            next_step: "Try again in a moment.".into(),
            details: String::new(),
        }
    }

    /// A report whose package is `name`.
    fn report_of(name: &str) -> Arc<AppReport> {
        let mut r = super::super::app_report::tests::report();
        r.manifest.package = name.into();
        Arc::new(r)
    }

    /// The package of the report a view shows, or `None` if none loaded.
    fn shown(v: &ReportView) -> Option<String> {
        match &v.state {
            super::super::app_report::ReportState::Loaded(r) => Some(r.manifest.package.clone()),
            _ => None,
        }
    }

    fn files(n: usize) -> (AppsView, Vec<Command>) {
        let mut v = AppsView::default();
        let mut out = vec![];
        for i in 0..n {
            v.open_file_report("d", PathBuf::from(format!("/x/{i}.apk")), &mut out);
        }
        (v, out)
    }

    #[test]
    fn an_app_analysis_asks_with_its_own_id_for_the_open_app() {
        let mut v = AppsView::default();
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        let view = v.detail.as_mut().expect("open");
        assert_eq!(view.report.device, "d");
        let mut cmds = vec![];
        view.report.request(&mut cmds);
        let id = view.report.request;
        assert!(matches!(
            cmds.as_slice(),
            [Command::Tool { id: d, cmd: ToolCommand::AnalyzeApp(p, r) }]
                if d == "d" && p == "com.example.notes" && *r == id
        ));
        v.set_report(id, report_of("com.example.notes"));
        assert_eq!(
            shown(&v.detail.as_ref().expect("open").report).as_deref(),
            Some("com.example.notes")
        );
    }

    #[test]
    fn two_file_windows_get_their_own_reports() {
        // A (large) and B (small) are asked for in that order; B answers
        // first. Each window shows its own file's report.
        let (mut v, out) = files(2);
        let ids: Vec<u64> = out
            .iter()
            .map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::AnalyzeApkFile(_, r),
                    ..
                } => *r,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_ne!(ids[0], ids[1]);
        v.set_report(ids[1], report_of("b.small"));
        assert_eq!(shown(&v.file_reports[0]), None, "A is still waiting");
        assert_eq!(shown(&v.file_reports[1]).as_deref(), Some("b.small"));
        v.set_report(ids[0], report_of("a.large"));
        assert_eq!(shown(&v.file_reports[0]).as_deref(), Some("a.large"));
        assert_eq!(shown(&v.file_reports[1]).as_deref(), Some("b.small"));
    }

    #[test]
    fn refused_third_file_marks_only_its_own_window() {
        let (mut v, _) = files(3);
        let third = v.file_reports[2].request;
        v.report_failed(third, reason("An analysis is still finishing"));
        assert!(v.file_reports[0].loading() && v.file_reports[1].loading());
        match &v.file_reports[2].state {
            super::super::app_report::ReportState::Failed(e) => {
                assert_eq!(e.title, "An analysis is still finishing");
            }
            other => panic!("{other:?}"),
        }
        // The first one's report still lands in the first window.
        let first = v.file_reports[0].request;
        v.set_report(first, report_of("a"));
        assert_eq!(shown(&v.file_reports[0]).as_deref(), Some("a"));
    }

    #[test]
    fn failure_reason_is_the_analysis_own() {
        let (mut v, _) = files(1);
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        let detail = v.detail.as_mut().expect("open");
        let mut cmds = vec![];
        detail.report.request(&mut cmds);
        let (app_id, file_id) = (detail.report.request, v.file_reports[0].request);
        v.report_failed(file_id, reason("file reason"));
        assert!(v.detail.as_ref().expect("open").report.loading());
        v.report_failed(app_id, reason("app reason"));
        let title = |r: &ReportView| match &r.state {
            super::super::app_report::ReportState::Failed(e) => e.title.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(title(&v.file_reports[0]), "file reason");
        assert_eq!(
            title(&v.detail.as_ref().expect("open").report),
            "app reason"
        );
    }

    #[test]
    fn stale_id_is_dropped() {
        let (mut v, _) = files(1);
        let old = v.file_reports[0].request;
        // Unknown ids change nothing.
        v.set_report(old + 1_000, report_of("x"));
        v.report_failed(old + 1_000, reason("x"));
        assert!(v.file_reports[0].loading());
        // After a failure and Try again the old id is stale.
        v.report_failed(old, reason("first"));
        let mut out = vec![];
        v.file_reports[0].retry(&mut out);
        let new = v.file_reports[0].request;
        assert_ne!(old, new);
        v.set_report(old, report_of("late"));
        assert_eq!(
            shown(&v.file_reports[0]),
            None,
            "the late answer is dropped"
        );
        v.set_report(new, report_of("fresh"));
        assert_eq!(shown(&v.file_reports[0]).as_deref(), Some("fresh"));
        // A closed detail view takes nothing.
        let mut cmds = vec![];
        v.open_detail("d", "com.example.notes", &mut cmds);
        let id = {
            let d = v.detail.as_mut().expect("open");
            d.report.request(&mut cmds);
            d.report.request
        };
        v.close_detail();
        v.set_report(id, report_of("gone"));
        assert!(v.detail.is_none());
    }

    #[test]
    fn a_gone_reports_summary_session_is_closed() {
        use aemu_core::{WorkbenchCommand, WorkbenchId, WorkbenchUpdate};
        let ctx = egui::Context::default();
        // The Workbench section asks once it is drawn.
        let open_section = |v: &mut AppsView, out: &mut Vec<Command>| {
            let report = &mut v.detail.as_mut().expect("open").report;
            report.state = app_report::ReportState::Loaded(report_of("com.ex"));
            let mut o = ctx.run_ui(egui::RawInput::default(), |ui| {
                app_report::show_workbench_section_for_tests(ui, report, out);
            });
            o.textures_delta.clear();
        };
        let open_request = |out: &[Command]| {
            out.iter()
                .find_map(|c| match c {
                    Command::Workbench(WorkbenchCommand::Open { request, .. }) => Some(*request),
                    _ => None,
                })
                .expect("an Open")
        };
        let mut v = AppsView::default();
        let mut out = vec![];
        v.open_detail("d", "com.ex", &mut out);
        open_section(&mut v, &mut out);
        let request = open_request(&out);
        // Its id came: Back closes the session.
        let id = WorkbenchId(5);
        assert!(
            v.workbench_update(id, request, WorkbenchUpdate::Progress("p".into()))
                .is_ok()
        );
        v.close_detail();
        let (_, cmds) = v.take_workbench();
        assert!(
            matches!(cmds.as_slice(), [Command::Workbench(WorkbenchCommand::Close(c))] if *c == id),
            "{cmds:?}"
        );
        // Gone before its id came: the first answer gets the Close.
        let mut out = vec![];
        v.open_detail("d", "com.ex", &mut out);
        open_section(&mut v, &mut out);
        let request = open_request(&out);
        v.open_detail("d", "com.other", &mut out);
        assert!(v.take_workbench().1.is_empty());
        let id = WorkbenchId(6);
        assert!(
            v.workbench_update(id, request, WorkbenchUpdate::Progress("p".into()))
                .is_ok()
        );
        let (_, cmds) = v.take_workbench();
        assert!(
            matches!(cmds.as_slice(), [Command::Workbench(WorkbenchCommand::Close(c))] if *c == id),
            "{cmds:?}"
        );
        // Once: a second answer is nobody's.
        assert!(
            v.workbench_update(id, request, WorkbenchUpdate::Progress("p".into()))
                .is_err()
        );
    }

    #[test]
    fn a_stopped_device_ends_the_file_analyses_waiting() {
        let (mut v, _) = files(2);
        v.device_stopped();
        assert!(v.file_reports.iter().all(|r| !r.loading()));
    }

    #[test]
    fn a_stopped_or_reset_device_closes_the_details_and_forgets_the_flags() {
        for reset in [false, true] {
            let mut v = fixture();
            let mut out = vec![];
            v.open_detail("d", "com.example.notes", &mut out);
            v.set_detail(detail_of("com.example.notes", false));
            assert_eq!(v.debuggable("com.example.notes"), Some(false));
            if reset {
                v.device_reset();
            } else {
                v.device_stopped();
            }
            assert!(v.detail.is_none() && v.debuggable("com.example.notes").is_none());
        }
    }

    #[test]
    fn the_more_glyph_renders_in_the_default_fonts() {
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::proportional(13.0), MORE));
    }

    #[test]
    fn confirmed_changes_become_commands_for_the_open_app() {
        let actions = DetailActions {
            set_permission: Some(("android.permission.CAMERA".into(), true)),
            set_op: Some(("COARSE_LOCATION".into(), aemu_core::AppOpMode::Deny)),
            ..Default::default()
        };
        let mut out = vec![];
        detail_commands("d", "com.example.notes", &actions, &mut out);
        assert!(matches!(
            out.as_slice(),
            [
                Command::Tool { cmd: ToolCommand::SetPermission { package, permission, grant: true }, .. },
                Command::Tool { cmd: ToolCommand::SetAppOp { op, mode: aemu_core::AppOpMode::Deny, .. }, .. },
            ] if package == "com.example.notes" && permission == "android.permission.CAMERA" && op == "COARSE_LOCATION"
        ));
        let mut none = vec![];
        detail_commands(
            "d",
            "com.example.notes",
            &DetailActions::default(),
            &mut none,
        );
        assert!(none.is_empty());
    }

    #[test]
    fn backup_and_its_stop_become_commands_for_the_open_app() {
        let actions = DetailActions {
            backup: true,
            stop_backup: true,
            ..Default::default()
        };
        let mut out = vec![];
        detail_commands("d", "com.example.notes", &actions, &mut out);
        assert!(matches!(
            out.as_slice(),
            [
                Command::Tool { cmd: ToolCommand::BackupApp(p), .. },
                Command::Tool { cmd: ToolCommand::CancelAction(k), .. },
            ] if p == "com.example.notes" && *k == backup_key("com.example.notes")
        ));
    }

    #[test]
    fn the_backup_state_follows_the_busy_key_and_the_device_question() {
        let mut v = fixture();
        let mut busy = Busy::default();
        assert_eq!(v.backup_state(&busy), BackupState::default());
        busy.start(backup_key("com.example.notes"));
        let s = v.backup_state(&busy);
        assert_eq!(s.running.as_deref(), Some("com.example.notes"));
        assert!(!s.asked);
        v.backup_asked = Some("com.example.notes".into());
        busy.progress(&backup_key("com.example.notes"), 10);
        let s = v.backup_state(&busy);
        assert!(s.asked);
        assert_eq!(s.bytes, Some(10));
        v.device_stopped();
        assert!(v.backup_asked.is_none());
    }

    #[test]
    fn a_fresh_card_clears_an_unanswered_question() {
        let mut v = fixture();
        let mut out = vec![];
        v.open_detail("d", "com.example.notes", &mut out);
        v.detail.as_mut().unwrap().pending = Some(super::app_detail::Pending::Permission {
            name: "android.permission.CAMERA".into(),
            grant: true,
        });
        v.set_detail(detail_of("com.example.notes", true));
        assert!(v.detail.as_ref().unwrap().pending.is_none());
    }

    /// Every row of the lists matched (the frames' shares run out).
    fn settle(v: &mut AppsView) {
        while v.rows_hl.step(super::super::highlights::ROWS_PER_FRAME) {}
    }

    fn app_entries(v: &AppsView, key: aemu_core::WordKey) -> Vec<aemu_core::MatchEntry> {
        v.rows_hl
            .lists()
            .filter_map(|l| l.bucket(key, aemu_core::HighlightSource::Apps))
            .flat_map(|b| b.entries.iter().cloned())
            .collect()
    }

    #[test]
    fn apps_cells_marked_and_listed() {
        use super::super::app_report::tests::{highlighter, marked_in};
        let hl = highlighter(&["notes"]);
        let mut v = AppsView::default();
        v.set_highlighter(&hl);
        v.set_apps(vec![app("com.example.notes"), app("com.android.settings")]);
        settle(&mut v);
        let key = hl.keys()[0];
        let entries = app_entries(&v, key);
        assert_eq!(entries.len(), 1, "one entry per app and word");
        assert_eq!(
            entries[0].target,
            aemu_core::JumpTarget::App {
                package: "com.example.notes".into()
            }
        );
        let added = v.rows_hl.added();
        assert_eq!(added, 1);
        // The package cell is drawn marked.
        let ctx = egui::Context::default();
        let mut shapes = vec![];
        for _ in 0..2 {
            let mut output = ctx.run_ui(
                crate::panels::table::testing::input((700.0, 500.0), vec![]),
                |ui| {
                    v.ui(
                        ui,
                        "d",
                        DeviceKind::Research,
                        &Busy::default(),
                        &mut None,
                        &mut vec![],
                    );
                },
            );
            output.textures_delta.clear();
            shapes = output.shapes;
        }
        assert!(
            marked_in(&shapes).iter().any(|t| t == "notes"),
            "{:?}",
            marked_in(&shapes)
        );
        // The same list again counts nothing new; a refresh without the
        // app replaces its entries.
        v.set_apps(vec![app("com.example.notes"), app("com.android.settings")]);
        settle(&mut v);
        assert_eq!(v.rows_hl.added(), added);
        v.set_apps(vec![app("com.android.settings")]);
        settle(&mut v);
        assert!(app_entries(&v, key).is_empty());
    }
}
