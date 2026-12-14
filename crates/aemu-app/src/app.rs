//! The application: owns the core handle, feeds core events into
//! [`ViewState`], routes between first run and the library, and quits.

use crate::components_view::ComponentsDialogView;
use crate::device_window::{DeviceWindow, PendingOpens, hand_off_frames};
use crate::dialogs::{self, SettingsDraft};
use crate::first_run::{self, FirstRunView};
use crate::library::{self, LibraryView};
use crate::model::is_active;
use crate::theme;
use crate::view_state::{Effect, ViewState};
use crate::widgets;
use crate::wizard::{self, WizardState, WizardView};
use aemu_core::{AppPaths, Command, ComponentsView, CoreHandle, Settings};
use aemu_platform::Host;
use egui::{CentralPanel, Frame, Id, Margin, Modal, Panel, RichText, Ui};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc::TryRecvError;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Events handled per frame; more means another frame right away.
const EVENTS_PER_FRAME: usize = 256;

/// What a view asks the app to do (views never touch the core directly).
pub enum Action {
    Send(Command),
    Dialog(Box<Dialog>),
    RefreshComponents,
    /// Install every missing base component.
    StartInstall,
    CancelInstalls,
    CheckAccel,
    OpenWizard,
    /// Open (or bring forward) a running device's window.
    OpenDevice(String),
    ToggleDiskUse(String),
    SaveSettings(Settings),
    /// Close the app (the user declined the license).
    Quit,
    /// Close now, without waiting for the devices.
    QuitAnyway,
}

impl Action {
    pub fn dialog(dialog: Dialog) -> Action {
        Action::Dialog(Box::new(dialog))
    }
}

pub enum Dialog {
    Settings(SettingsDraft),
    About,
    Components,
    Clone {
        id: String,
        name: String,
        disk_bytes: u64,
    },
    Edit {
        id: String,
        name: String,
        ram_mb: u32,
        cores: u32,
        storage_gb: u32,
    },
    Confirm {
        title: String,
        message: String,
        confirm: String,
        command: Box<Command>,
    },
}

pub struct App {
    core: CoreHandle,
    state: ViewState,
    disk_shown: BTreeSet<String>,
    snapshot_names: BTreeMap<String, String>,
    dialog: Option<Dialog>,
    wizard: Option<WizardState>,
    /// Open device windows by device id.
    windows: BTreeMap<String, DeviceWindow>,
    /// Devices started from the library; their windows open once they run.
    open_when_running: PendingOpens,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, paths: AppPaths) -> App {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let core = aemu_core::start(paths, Box::new(move || ctx.request_repaint()));
        let mut app = App {
            core,
            state: ViewState::new(),
            disk_shown: BTreeSet::new(),
            snapshot_names: BTreeMap::new(),
            dialog: None,
            wizard: None,
            windows: BTreeMap::new(),
            open_when_running: PendingOpens::default(),
        };
        app.send(Command::RefreshComponents);
        app
    }

    fn send(&mut self, command: Command) {
        if self.core.commands.send(command).is_err() {
            self.state.core_disconnected();
        }
    }

    /// Takes up to [`EVENTS_PER_FRAME`] events from the core.
    fn drain_events(&mut self, ctx: &egui::Context) {
        let mut batch = Vec::new();
        while batch.len() < EVENTS_PER_FRAME {
            match self.core.events.try_recv() {
                Ok(event) => batch.push(event),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.state.core_disconnected();
                    break;
                }
            }
        }
        if batch.len() == EVENTS_PER_FRAME {
            ctx.request_repaint();
        }
        for effect in self.state.apply_batch(batch) {
            match effect {
                Effect::Clipboard(text) => ctx.copy_text(text),
                Effect::Close => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            }
        }
        self.forward_installs();
    }

    /// Tells the wizard about finished installs (it creates its device once
    /// its image is in) and about the core's answer to the create (it closes
    /// on success and stays open on a rejection).
    fn forward_installs(&mut self) {
        for (path, ok) in std::mem::take(&mut self.state.finished_installs) {
            let Some(w) = &mut self.wizard else {
                continue;
            };
            if let Some(command) = w.on_install_result(&path, ok) {
                self.send(command);
            }
        }
        for ok in std::mem::take(&mut self.state.device_answers) {
            if let Some(w) = &mut self.wizard
                && w.on_device_created(ok)
            {
                self.wizard = None;
            }
        }
    }

    /// Opens the device's window, or brings it forward if it is open.
    fn open_window(&mut self, ctx: &egui::Context, id: &str) {
        if let Some(w) = self.windows.get(id) {
            ctx.send_viewport_cmd_to(w.viewport(), egui::ViewportCommand::Focus);
            return;
        }
        let Some(device) = self.state.devices.iter().find(|d| d.id == id) else {
            return;
        };
        let monitor = ctx.input(|i| i.viewport().monitor_size);
        self.windows
            .insert(id.to_string(), DeviceWindow::new(device.clone(), monitor));
    }

    /// Hands new frames and device states to the open windows, opens the
    /// windows of devices that started and drops closed windows. Runs in
    /// `logic`, so it also runs while the main window is hidden.
    fn sync_windows(&mut self, ctx: &egui::Context) {
        for id in std::mem::take(&mut self.state.ended_streams) {
            if let Some(w) = self.windows.get(&id) {
                w.stream_ended();
                ctx.request_repaint_of(w.viewport());
            }
        }
        for viewport in hand_off_frames(
            &self.core.frames,
            &mut self.state.pending_frames,
            &self.windows,
        ) {
            ctx.request_repaint_of(viewport);
        }
        let ready = self.open_when_running.take_ready(&self.state.devices);
        if !ready.is_empty() {
            // New windows appear in the next `ui` pass; ask for one even
            // if the main window is minimized.
            ctx.send_viewport_cmd_to(
                egui::ViewportId::ROOT,
                egui::ViewportCommand::RequestPaintWhileHidden,
            );
        }
        for id in ready {
            self.open_window(ctx, &id);
        }
        let devices = &self.state.devices;
        let failures = &self.state.failure_details;
        let commands = &self.core.commands;
        self.windows.retain(|id, w| {
            let device = devices.iter().find(|d| d.id == *id);
            let keep = !w.is_closed() && device.is_some();
            if let Some(d) = device
                && keep
                && w.update_device(d, failures.get(id))
            {
                ctx.request_repaint_of(w.viewport());
            }
            if !keep {
                // A gone core is reported elsewhere.
                let _ = commands.send(Command::CloseStream(id.clone()));
            }
            keep
        });
    }

    /// Declares the open windows; every `ui` pass must, or they close.
    fn show_windows(&self, ctx: &egui::Context) {
        for w in self.windows.values() {
            w.show(ctx, self.core.commands.clone());
        }
    }

    fn request_quit(&mut self, ctx: &egui::Context) {
        let now = ctx.input(|i| i.time);
        if self.state.quit.request(now) {
            self.send(Command::Quit);
        }
        if self.state.quit.is_ready() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) || self.state.quit.is_ready() {
            return;
        }
        // Keep the window until the devices are handled.
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        self.request_quit(ctx);
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Send(command) => {
                if let Command::StartDevice { id, .. } = &command {
                    self.open_when_running.insert(id.clone());
                }
                self.send(command);
            }
            Action::OpenDevice(id) => self.open_window(ctx, &id),
            Action::Dialog(d) => self.dialog = Some(*d),
            Action::RefreshComponents => {
                self.state.begin_refresh();
                self.send(Command::RefreshComponents);
            }
            Action::StartInstall => {
                for path in self.state.begin_install() {
                    self.send(Command::InstallComponent(path));
                }
            }
            Action::CancelInstalls => {
                let paths: Vec<String> = self.state.installing.iter().cloned().collect();
                for path in paths {
                    self.send(Command::CancelInstall(path));
                }
            }
            Action::OpenWizard => self.wizard = Some(WizardState::new()),
            Action::CheckAccel => {
                self.state.begin_accel_check();
                self.send(Command::CheckAccel);
            }
            Action::ToggleDiskUse(id) => {
                if !self.disk_shown.remove(&id) {
                    self.disk_shown.insert(id);
                }
            }
            Action::SaveSettings(settings) => self.send(Command::UpdateSettings(settings)),
            Action::Quit => self.request_quit(ctx),
            Action::QuitAnyway => {
                self.state.quit.force();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    fn show_messages(&mut self, ui: &mut Ui) {
        let mut dismiss = None;
        for (i, m) in self.state.messages.iter().enumerate() {
            ui.push_id(i, |ui| {
                if widgets::banner(ui, m) {
                    dismiss = Some(i);
                }
            });
            ui.add_space(6.0);
        }
        if let Some(i) = dismiss {
            self.state.messages.remove(i);
        }
    }

    fn show_footer(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            let version = format!("v{}", aemu_platform::app_version());
            if ui
                .link(RichText::new(version).small())
                .on_hover_text("About AndroidEmulator")
                .clicked()
            {
                actions.push(Action::dialog(Dialog::About));
            }
            if ui.link("Components").clicked() {
                actions.push(Action::dialog(Dialog::Components));
            }
            if ui.link("Settings").clicked() {
                let settings = self.state.settings.clone().unwrap_or_default();
                actions.push(Action::dialog(Dialog::Settings(
                    SettingsDraft::from_settings(&settings),
                )));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .link("Use with my tools")
                    .on_hover_text("Copy the line that points your own adb at this app's server")
                    .clicked()
                {
                    actions.push(Action::Send(Command::CopyToolsEnv));
                }
            });
        });
    }

    fn show_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let empty = ComponentsView::default();
        let components = ComponentsDialogView {
            view: self.state.view.as_ref().unwrap_or(&empty),
            progress: &self.state.progress,
            installing: &self.state.installing,
            devices_active: self.state.devices.iter().any(|d| is_active(&d.state)),
        };
        let restart_required = self.state.restart_required;
        if !dialogs::show(ctx, &mut dialog, &components, restart_required, actions) {
            self.dialog = Some(dialog);
        }
    }

    fn show_wizard(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(mut w) = self.wizard.take() else {
            return;
        };
        let empty = ComponentsView::default();
        let view = self.state.view.as_ref().unwrap_or(&empty);
        // The license on screen needs its reading time, like on first run.
        let needs_license = w.step == wizard::WizardStep::Confirm
            && w.image.as_ref().is_some_and(|i| !i.installed)
            && w.installing().is_none();
        let now = ctx.input(|i| i.time);
        let first = view.licenses_pending.first().map(|l| l.id.clone());
        let license_armed = match first {
            Some(id) if needs_license => {
                let armed = self.state.license_armed(&id, now);
                if !armed {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
                armed
            }
            _ => false,
        };
        let view = self.state.view.as_ref().unwrap_or(&empty);
        let v = WizardView {
            view,
            progress: &self.state.progress,
            license_armed,
            host_abi: Host::current().image_abi(),
        };
        if !wizard::show(ctx, &mut w, &v, &mut self.state.messages, actions) {
            self.wizard = Some(w);
        }
    }

    fn show_quit_overlay(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        if !self.state.quit.is_stopping() {
            return;
        }
        // Wake up to show the "Quit anyway" button when its time comes.
        ctx.request_repaint_after(Duration::from_millis(250));
        let now = ctx.input(|i| i.time);
        let can_force = self.state.quit.can_force(now);
        Modal::new(Id::unique("quitting")).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Stopping devices…");
            });
            if can_force {
                widgets::muted(ui, "This is taking longer than expected.");
                if ui.button("Quit anyway").clicked() {
                    actions.push(Action::QuitAnyway);
                }
            }
        });
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

impl eframe::App for App {
    /// Runs before every `ui` pass and also while the main window is
    /// minimized or covered (when `ui` doesn't run), so core events and
    /// frames keep flowing to the device windows.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);
        self.handle_close_request(ctx);
        self.sync_windows(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut actions: Vec<Action> = vec![];

        let p = theme::palette_of(ui);
        Panel::bottom("footer")
            .frame(
                Frame::new()
                    .fill(p.sidebar)
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ui, |ui| self.show_footer(ui, &mut actions));

        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(p.bg)
                    .inner_margin(Margin::symmetric(20, 8)),
            )
            .show(ui, |ui| {
                self.show_messages(ui);
                let state = &mut self.state;
                if state.view.is_none() {
                    ui.add_space(48.0);
                    ui.vertical_centered(|ui| ui.spinner());
                } else if state.needs_first_run() {
                    let emulator_installed = state.emulator_installed();
                    let now = ui.ctx().input(|i| i.time);
                    let pending = state
                        .view
                        .as_ref()
                        .and_then(|v| v.licenses_pending.first())
                        .map(|l| l.id.clone());
                    let license_armed = match pending {
                        Some(id) => {
                            let armed = state.license_armed(&id, now);
                            if !armed {
                                // Enable the button without waiting for input.
                                ui.ctx().request_repaint_after(Duration::from_millis(100));
                            }
                            armed
                        }
                        None => false,
                    };
                    if let Some(view) = &state.view {
                        first_run::show(
                            ui,
                            &FirstRunView {
                                view,
                                refresh: state.refresh,
                                license_armed,
                                accel: &state.accel,
                                emulator_installed,
                                progress: &state.progress,
                                installing: &state.installing,
                                install_failed: state.install_failed,
                            },
                            &mut actions,
                        );
                    }
                } else {
                    library::show(
                        ui,
                        LibraryView {
                            devices: &state.devices,
                            devices_loaded: state.devices_loaded,
                            accel: &state.accel,
                            emulator_installed: state.emulator_installed(),
                            now_unix: now_unix(),
                            disk_shown: &self.disk_shown,
                            snapshot_names: &mut self.snapshot_names,
                        },
                        &mut actions,
                    );
                }
            });

        self.show_dialog(&ctx, &mut actions);
        self.show_wizard(&ctx, &mut actions);
        self.show_quit_overlay(&ctx, &mut actions);
        for action in actions {
            self.apply(&ctx, action);
        }
        self.show_windows(&ctx);
    }
}
