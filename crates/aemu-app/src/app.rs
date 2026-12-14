//! The application: owns the core handle, folds core events into view state,
//! routes between first run and the library, and handles quitting.

use crate::components_view::ComponentsDialogView;
use crate::dialogs::{self, SettingsDraft};
use crate::first_run::{self, FirstRunView, Progress, Refresh};
use crate::library::{self, LibraryView};
use crate::model::is_active;
use crate::theme;
use crate::widgets::{self, Message};
use aemu_core::{
    AccelStatus, AppPaths, Command, ComponentEvent, ComponentsView, CoreHandle, DeviceSummary,
    Event, Settings,
};
use egui::{CentralPanel, Frame, Id, Margin, Modal, Panel, RichText, Ui};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

/// Title of the core's error when the component list couldn't be fetched.
const REFRESH_FAILED_TITLE: &str = "Couldn't load the component list";
/// Banners kept at once; older ones are dropped.
const MAX_MESSAGES: usize = 4;

/// What a view asks the app to do (views never touch the core directly).
pub enum Action {
    Send(Command),
    Dialog(Box<Dialog>),
    RefreshComponents,
    /// Install every missing base component.
    StartInstall,
    CancelInstalls,
    ToggleDiskUse(String),
    SaveSettings(Settings),
    /// Close the app (the user declined the license).
    Quit,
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
    Confirm {
        title: String,
        message: String,
        confirm: String,
        command: Box<Command>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuitState {
    Running,
    /// `Command::Quit` is sent; waiting for `Event::QuitReady`.
    Stopping,
    Ready,
}

pub struct App {
    core: CoreHandle,
    paths: AppPaths,
    settings: Settings,
    view: Option<ComponentsView>,
    refresh: Refresh,
    /// Components events seen: the first one is the startup view, before
    /// the refresh from Google has answered.
    components_events: u32,
    devices: Vec<DeviceSummary>,
    devices_loaded: bool,
    accel: Option<AccelStatus>,
    progress: BTreeMap<String, Progress>,
    installing: BTreeSet<String>,
    install_failed: bool,
    messages: Vec<Message>,
    /// Devices with a frame waiting in `core.frames` (read by the device window).
    pending_frames: BTreeSet<String>,
    disk_shown: BTreeSet<String>,
    snapshot_names: BTreeMap<String, String>,
    dialog: Option<Dialog>,
    quit: QuitState,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, paths: AppPaths) -> App {
        theme::apply(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let core = aemu_core::start(paths.clone(), Box::new(move || ctx.request_repaint()));
        let (settings, _warning) = Settings::load(&paths.settings_file);
        // The core reports a settings problem itself; this copy is for the dialog.
        let mut app = App {
            core,
            paths,
            settings,
            view: None,
            refresh: Refresh::Loading,
            components_events: 0,
            devices: vec![],
            devices_loaded: false,
            accel: None,
            progress: BTreeMap::new(),
            installing: BTreeSet::new(),
            install_failed: false,
            messages: vec![],
            pending_frames: BTreeSet::new(),
            disk_shown: BTreeSet::new(),
            snapshot_names: BTreeMap::new(),
            dialog: None,
            quit: QuitState::Running,
        };
        app.send(Command::RefreshComponents);
        app
    }

    fn send(&mut self, command: Command) {
        if self.core.commands.send(command).is_err() {
            // The core is gone: nothing will answer a quit either.
            self.quit = QuitState::Ready;
            self.push_message(Message::error(aemu_core::UserError {
                title: "The background service stopped".into(),
                next_step: "Restart the app.".into(),
                details: String::new(),
            }));
        }
    }

    fn push_message(&mut self, message: Message) {
        self.messages.push(message);
        if self.messages.len() > MAX_MESSAGES {
            self.messages.remove(0);
        }
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.core.events.try_recv() {
            match event {
                Event::Components(view) => {
                    self.components_events += 1;
                    if self.components_events > 1 {
                        self.refresh = Refresh::Done;
                    }
                    self.view = Some(view);
                }
                Event::ComponentProgress(ev) => self.on_component_event(ev),
                Event::Devices(devices) => {
                    self.devices = devices;
                    self.devices_loaded = true;
                }
                Event::FrameReady(id) => {
                    self.pending_frames.insert(id);
                }
                Event::Saved { what, path } => {
                    self.push_message(Message::info(format!("{what} saved to {}", path.display())));
                }
                Event::Clipboard(text) => ctx.copy_text(text),
                Event::Error(e) => {
                    if e.title == REFRESH_FAILED_TITLE {
                        self.refresh = Refresh::Failed;
                    }
                    self.push_message(Message::error(e));
                }
                Event::Accel(status) => self.accel = Some(status),
                Event::QuitReady => {
                    self.quit = QuitState::Ready;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn on_component_event(&mut self, ev: ComponentEvent) {
        match ev {
            ComponentEvent::Progress {
                path,
                phase,
                done,
                total,
            } => {
                self.progress.insert(path, Progress { phase, done, total });
            }
            ComponentEvent::Installed(c) => {
                self.progress.remove(&c.path);
                self.installing.remove(&c.path);
            }
            ComponentEvent::Failed { path, error } => {
                self.progress.remove(&path);
                self.installing.remove(&path);
                self.install_failed = true;
                self.push_message(Message::error(error));
            }
        }
    }

    fn request_quit(&mut self, ctx: &egui::Context) {
        if self.quit != QuitState::Running {
            return;
        }
        self.quit = QuitState::Stopping;
        let stop_devices = self.settings.stop_devices_on_quit;
        self.send(Command::Quit { stop_devices });
        if self.quit == QuitState::Ready {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) || self.quit == QuitState::Ready {
            return;
        }
        // Keep the window until the devices are handled.
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        self.request_quit(ctx);
    }

    fn apply(&mut self, ctx: &egui::Context, action: Action) {
        match action {
            Action::Send(command) => self.send(command),
            Action::Dialog(d) => self.dialog = Some(*d),
            Action::RefreshComponents => {
                self.refresh = Refresh::Loading;
                // The next view is the answer to this refresh.
                self.components_events = self.components_events.max(1);
                self.send(Command::RefreshComponents);
            }
            Action::StartInstall => {
                let missing = self
                    .view
                    .as_ref()
                    .map(|v| v.missing_base.clone())
                    .unwrap_or_default();
                self.install_failed = false;
                for path in missing {
                    if self.installing.insert(path.clone()) {
                        self.send(Command::InstallComponent(path));
                    }
                }
            }
            Action::CancelInstalls => {
                let paths: Vec<String> = self.installing.iter().cloned().collect();
                for path in paths {
                    self.send(Command::CancelInstall(path));
                }
            }
            Action::ToggleDiskUse(id) => {
                if !self.disk_shown.remove(&id) {
                    self.disk_shown.insert(id);
                }
            }
            Action::SaveSettings(settings) => match settings.save(&self.paths.settings_file) {
                Ok(()) => self.settings = settings,
                Err(e) => self.push_message(Message::error(aemu_core::UserError {
                    title: "Couldn't save the settings".into(),
                    next_step: "Check that the app's data folder is writable.".into(),
                    details: e.to_string(),
                })),
            },
            Action::Quit => self.request_quit(ctx),
        }
    }

    fn needs_first_run(&self) -> bool {
        self.view
            .as_ref()
            .is_some_and(|v| !v.licenses_pending.is_empty() || !v.missing_base.is_empty())
    }

    fn show_messages(&mut self, ui: &mut Ui) {
        let mut dismiss = None;
        for (i, m) in self.messages.iter().enumerate() {
            if widgets::banner(ui, m) {
                dismiss = Some(i);
            }
            ui.add_space(6.0);
        }
        if let Some(i) = dismiss {
            self.messages.remove(i);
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
                actions.push(Action::dialog(Dialog::Settings(
                    SettingsDraft::from_settings(&self.settings),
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
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx);
        self.handle_close_request(&ctx);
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
                if self.view.is_none() {
                    ui.add_space(48.0);
                    ui.vertical_centered(|ui| ui.spinner());
                } else if self.needs_first_run() {
                    if let Some(view) = &self.view {
                        first_run::show(
                            ui,
                            &FirstRunView {
                                view,
                                refresh: self.refresh,
                                accel: self.accel.as_ref(),
                                progress: &self.progress,
                                installing: &self.installing,
                                install_failed: self.install_failed,
                            },
                            &mut actions,
                        );
                    }
                } else {
                    library::show(
                        ui,
                        LibraryView {
                            devices: &self.devices,
                            devices_loaded: self.devices_loaded,
                            accel: self.accel.as_ref(),
                            now_unix: now_unix(),
                            disk_shown: &self.disk_shown,
                            snapshot_names: &mut self.snapshot_names,
                        },
                        &mut actions,
                    );
                }
            });

        self.show_dialog(&ctx, &mut actions);
        if self.quit == QuitState::Stopping {
            Modal::new(Id::unique("quitting")).show(&ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Stopping devices…");
                });
            });
        }
        for action in actions {
            self.apply(&ctx, action);
        }
    }
}

impl App {
    fn show_dialog(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(mut dialog) = self.dialog.take() else {
            return;
        };
        let empty = ComponentsView::default();
        let components = ComponentsDialogView {
            view: self.view.as_ref().unwrap_or(&empty),
            progress: &self.progress,
            installing: &self.installing,
            devices_active: self.devices.iter().any(|d| is_active(&d.state)),
        };
        // A dialog opened by this frame's actions replaces nothing here:
        // `self.dialog` is restored below unless it closes.
        if !dialogs::show(ctx, &mut dialog, &components, actions) {
            self.dialog = Some(dialog);
        }
    }
}
