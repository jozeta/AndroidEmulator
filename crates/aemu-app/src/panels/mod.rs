//! The developer tools panel on the right of a device window: one tab at a
//! time (Apps, Logcat, Processes, Files, Shell, adb), a notice for the last tool
//! result, and the rules for files dropped on the window.
//!
//! The panel's width is the window's width beyond the screen and the toolbar.
//! The device window can't be resized by hand, except in width while the
//! panel is open: that changes the panel only. Opening the panel widens the
//! window by the panel's width ([`DEFAULT_PANEL_WIDTH`] until the user
//! changes it) and closing it narrows it again; the device screen keeps its
//! size (see [`window_size_with_panel`]).

pub mod adb;
pub mod apps;
pub mod files;
pub mod logcat;
pub mod processes;
pub mod shell;
pub mod text;

pub use adb::AdbView;
pub use apps::AppsView;
pub use files::FilesView;
pub use logcat::LogcatView;
pub use processes::ProcessesView;
pub use shell::ShellView;

use crate::device_window::fit_window;
use crate::pickers::Pick;
use crate::toolbar::{NAV_BAR_HEIGHT, TOOLBAR_WIDTH};
use crate::widgets::{self, Message, MessageKind, muted};
use aemu_core::{Command, DeviceKind, ToolUpdate, UserError};
use egui::{Button, Ui, Vec2, vec2};
use std::path::PathBuf;
use std::time::Duration;

/// Width of the developer panel, in points, until the user changes it.
pub const DEFAULT_PANEL_WIDTH: f32 = aemu_core::DEFAULT_PANEL_WIDTH as f32;
/// The least and the most the panel can be made, in points.
pub const MIN_PANEL_WIDTH: f32 = aemu_core::MIN_PANEL_WIDTH as f32;
pub const MAX_PANEL_WIDTH: f32 = aemu_core::MAX_PANEL_WIDTH as f32;
/// Seconds an info notice stays; errors stay until dismissed.
pub const NOTICE_SECONDS: f64 = 6.0;
/// Shown when files other than APKs are dropped outside the Files tab.
pub const ONLY_APKS: &str =
    "Only .apk files can be installed. To copy other files, open Files and drop them there.";

/// The panel's tabs, in tab order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PanelKind {
    Apps,
    Logcat,
    Processes,
    Files,
    Shell,
    Adb,
}

impl PanelKind {
    pub const ALL: [PanelKind; 6] = [
        PanelKind::Apps,
        PanelKind::Logcat,
        PanelKind::Processes,
        PanelKind::Files,
        PanelKind::Shell,
        PanelKind::Adb,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PanelKind::Apps => "Apps",
            PanelKind::Logcat => "Logcat",
            PanelKind::Processes => "Processes",
            PanelKind::Files => "Files",
            PanelKind::Shell => "Shell",
            PanelKind::Adb => "adb",
        }
    }
}

/// Whether a tab works on this kind of device, or why not.
pub fn panel_availability(_kind: PanelKind, _device: DeviceKind) -> Result<(), &'static str> {
    Ok(())
}

/// Window inner size for a device screen of `screen` points with a panel
/// `panel` points wide (0: closed): the screen plus the toolbar, the panel
/// and the navigation bar. If that is wider or higher than 90% of the monitor, the
/// screen shrinks just enough, keeping its aspect (no bars beside it).
pub fn window_size_with_panel(screen: Vec2, panel: f32, monitor: Option<Vec2>) -> Vec2 {
    fit_window(screen, chrome(panel), monitor)
}

/// The bars around the device screen: the toolbar and the panel (`panel`
/// points wide, 0 when closed) beside it, the navigation bar under it.
pub fn chrome(panel: f32) -> Vec2 {
    vec2(TOOLBAR_WIDTH + panel, NAV_BAR_HEIGHT)
}

/// What to do with files dropped on the device window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropPlan {
    Install(Vec<PathBuf>),
    Push(Vec<PathBuf>),
}

/// Files dropped while the Files tab shows are copied to its folder; else
/// `.apk` files are installed and anything else is refused with a message.
pub fn plan_drop(
    paths: Vec<PathBuf>,
    files_tab_showing: bool,
) -> (Option<DropPlan>, Option<&'static str>) {
    if paths.is_empty() {
        return (None, None);
    }
    if files_tab_showing {
        return (Some(DropPlan::Push(paths)), None);
    }
    let total = paths.len();
    let apks: Vec<PathBuf> = paths.into_iter().filter(|p| is_apk(p)).collect();
    let message = (apks.len() < total).then_some(ONLY_APKS);
    let plan = (!apks.is_empty()).then_some(DropPlan::Install(apks));
    (plan, message)
}

fn is_apk(path: &std::path::Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
}

/// A device window's developer tools: which tab is open, the last notice and
/// the state of each tab.
#[derive(Debug)]
pub struct Tools {
    /// The open tab; `None` while the panel is closed.
    pub panel: Option<PanelKind>,
    /// The tab the panel opens with next time.
    pub last: PanelKind,
    pub notice: Option<Message>,
    /// When the notice was first on screen (window time); `None` until then,
    /// so an info notice gets its full time even if it arrives while the
    /// window isn't drawn.
    pub notice_at: Option<f64>,
    pub apps: AppsView,
    pub logcat: LogcatView,
    pub processes: ProcessesView,
    pub files: FilesView,
    pub shell: ShellView,
    pub adb: AdbView,
    /// A file picker a tab asked for; the window opens it once its lock is
    /// released.
    pub pick: Option<Pick>,
}

impl Default for Tools {
    fn default() -> Self {
        Tools {
            panel: None,
            last: PanelKind::Apps,
            notice: None,
            notice_at: None,
            apps: AppsView::default(),
            logcat: LogcatView::default(),
            processes: ProcessesView::default(),
            files: FilesView::default(),
            shell: ShellView::default(),
            adb: AdbView::default(),
            pick: None,
        }
    }
}

impl Tools {
    /// Opens the panel on its last tab, or closes it.
    pub fn toggle(&mut self) {
        self.panel = match self.panel {
            Some(_) => None,
            None => Some(self.last),
        };
    }

    pub fn open(&mut self, kind: PanelKind) {
        self.panel = Some(kind);
        self.last = kind;
    }

    /// Folds in a tool's answer for this device.
    pub fn apply(&mut self, update: ToolUpdate) {
        match update {
            ToolUpdate::Failed(e) => self.set_notice(Message::error(e)),
            ToolUpdate::AppsFailed(e) => {
                self.apps.failed();
                self.set_notice(Message::error(e));
            }
            ToolUpdate::Installed { file_name } => {
                self.apps.stale = true;
                self.set_notice(Message::info(format!("Installed {file_name}")));
            }
            ToolUpdate::Saved { what, path } => {
                self.set_notice(Message::info(saved_text(&what, &path)));
            }
            ToolUpdate::Done(text) => self.set_notice(Message::info(text)),
            ToolUpdate::Apps(apps) => self.apps.set_apps(apps),
            ToolUpdate::Logcat(lines) => self.logcat.buffer.push(lines),
            ToolUpdate::LogcatEnded => self.logcat.stream_ended(),
            ToolUpdate::LogcatFailed(e) => self.logcat.failed(&e),
            ToolUpdate::Processes(list) => self.processes.set_list(list),
            ToolUpdate::ProcessesFailed(e) => {
                self.processes.list_failed();
                self.set_notice(Message::error(e));
            }
            ToolUpdate::Files { path, listing } => self.files.set_listing(&path, listing),
            ToolUpdate::FilesFailed { path, error } => {
                if self.files.list_failed(&path) {
                    self.set_notice(Message::error(error));
                }
            }
            // Output of a session that was closed may still arrive.
            ToolUpdate::Shell(lines) => {
                if self.shell.open {
                    self.shell.push_output(lines);
                }
            }
            ToolUpdate::ShellOpened { root } => {
                if self.shell.open {
                    self.shell.opened(root);
                }
            }
            ToolUpdate::ShellEnded => {
                if self.shell.open {
                    self.shell.session_ended();
                }
            }
            ToolUpdate::AdbOutput(lines) => self.adb.push_output(lines),
            ToolUpdate::AdbDone { exit, saved } => self.adb.done(exit, &saved),
            ToolUpdate::AdbFailed(e) => self.adb.failed(&e),
            ToolUpdate::ShellFailed(e) => {
                if self.shell.open {
                    self.shell.failed(&e);
                }
            }
        }
    }

    /// The notice to show at window time `now`; an info notice expires after
    /// [`NOTICE_SECONDS`] on screen, an error stays until dismissed.
    pub fn notice(&mut self, now: f64) -> Option<&Message> {
        let kind = self.notice.as_ref()?.kind;
        let at = *self.notice_at.get_or_insert(now);
        if kind == MessageKind::Info && now - at >= NOTICE_SECONDS {
            self.dismiss_notice();
            return None;
        }
        self.notice.as_ref()
    }

    /// The panel closed (or the window left it): the log stops streaming and
    /// the shell closes.
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        self.logcat.panel_closed(id, out);
        self.shell.panel_closed(id, out);
        self.adb.panel_closed(id, out);
    }

    /// The device stopped: what the tabs showed is out of date.
    pub fn device_stopped(&mut self) {
        self.apps.device_stopped();
        self.logcat.device_stopped();
        self.processes.device_stopped();
        self.files.device_stopped();
        self.shell.device_stopped();
        self.adb.device_stopped();
    }

    pub fn dismiss_notice(&mut self) {
        self.notice = None;
        self.notice_at = None;
    }

    /// A message of ours (not from the device) as an error notice.
    pub fn error(&mut self, title: &str) {
        self.set_notice(Message::error(UserError {
            title: title.to_string(),
            next_step: String::new(),
            details: String::new(),
        }));
    }

    fn set_notice(&mut self, message: Message) {
        self.notice = Some(message);
        self.notice_at = None;
    }

    /// The device folder dropped files are copied to: the Files tab's folder
    /// while it shows.
    pub fn drop_folder(&self) -> Option<String> {
        match self.panel {
            Some(PanelKind::Files) => self.files.drop_folder(),
            _ => None,
        }
    }

    /// Draws the notice as a banner; returns whether one was drawn.
    pub fn notice_ui(&mut self, ui: &mut Ui, now: f64) -> bool {
        let Some(message) = self.notice(now).cloned() else {
            return false;
        };
        self.repaint_for_notice(ui.ctx(), now);
        if widgets::banner(ui, &message) {
            self.dismiss_notice();
        }
        true
    }

    /// Asks for a pass when the info notice on screen expires.
    pub fn repaint_for_notice(&self, ctx: &egui::Context, now: f64) {
        if let (Some(m), Some(at)) = (&self.notice, self.notice_at)
            && m.kind == MessageKind::Info
        {
            let left = (NOTICE_SECONDS - (now - at)).max(0.0);
            ctx.request_repaint_after(Duration::from_secs_f64(left + 0.05));
        }
    }

    /// The panel's contents: the tab row, the notice and the open tab.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        ui.horizontal_wrapped(|ui| {
            for kind in PanelKind::ALL {
                let available = panel_availability(kind, device);
                let response = ui.add_enabled(
                    available.is_ok(),
                    Button::selectable(self.panel == Some(kind), kind.label()),
                );
                match available {
                    Err(reason) => {
                        response.on_disabled_hover_text(reason);
                    }
                    Ok(()) => {
                        if response.clicked() {
                            self.open(kind);
                        }
                    }
                }
            }
        });
        ui.separator();
        if self.notice_ui(ui, now) {
            ui.add_space(6.0);
        }
        // The log streams while the panel is open, whatever the tab.
        self.logcat.ensure_started(id, out);
        let Some(kind) = self.panel else {
            return;
        };
        if let Err(reason) = panel_availability(kind, device) {
            muted(ui, reason);
            return;
        }
        match kind {
            PanelKind::Apps => self.apps.ui(ui, id, device, out),
            PanelKind::Logcat => self.logcat.ui(ui, id, out),
            PanelKind::Processes => self.processes.ui(ui, id, device, now, out),
            PanelKind::Files => self.files.ui(ui, id, device, &mut self.pick, out),
            PanelKind::Shell => self.shell.ui(ui, id, device, out),
            PanelKind::Adb => self.adb.ui(ui, id, out),
        }
        if let Some(e) = self.logcat.save_error.take() {
            self.set_notice(Message::error(e));
        }
    }
}

/// Paints the background of a list that fills the rest of the panel (down to
/// `height` points), so its full extent shows even when it holds few rows.
pub(super) fn list_background(ui: &Ui, height: f32) {
    let rect = egui::Rect::from_min_size(
        ui.available_rect_before_wrap().min,
        vec2(
            ui.available_width(),
            height.min(ui.available_height()).max(0.0),
        ),
    );
    let p = crate::theme::palette_of(ui);
    ui.painter()
        .rect_filled(rect, crate::theme::card_radius(), p.code);
}

/// "<what> saved to <path>", as the library says it for screenshots.
pub fn saved_text(what: &str, path: &std::path::Path) -> String {
    format!("{what} saved to {}", path.display())
}

/// The commands for a drop plan on device `id` (`folder`: where pushed
/// files go).
pub fn drop_commands(id: &str, plan: DropPlan, folder: Option<String>) -> Vec<Command> {
    use aemu_core::ToolCommand;
    let tool = |cmd| Command::Tool {
        id: id.to_string(),
        cmd,
    };
    match plan {
        DropPlan::Install(paths) => paths
            .into_iter()
            .map(|p| tool(ToolCommand::InstallApk(p)))
            .collect(),
        DropPlan::Push(local) => match folder {
            Some(remote_dir) => vec![tool(ToolCommand::Push { local, remote_dir })],
            None => vec![],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// Draws the panel with `kind` open in a tall area and returns how far
    /// the contents reach: the bottom of what was drawn and of the area.
    fn filled(setup: impl FnOnce(&mut Tools), kind: PanelKind) -> (f32, f32) {
        let ctx = egui::Context::default();
        let mut tools = Tools::default();
        tools.open(kind);
        let mut setup = Some(setup);
        let mut reach = (0.0, 0.0);
        // The first pass starts the tab's stream (which clears what it
        // shows); then the content arrives, and the next pass measures the
        // text before the last one counts.
        for pass in 0..3 {
            if pass == 1
                && let Some(setup) = setup.take()
            {
                setup(&mut tools);
            }
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    vec2(440.0, 1000.0),
                )),
                ..Default::default()
            };
            let mut out = vec![];
            let mut output = ctx.run_ui(input, |ui| {
                let area = egui::Rect::from_min_size(egui::pos2(10.0, 10.0), vec2(420.0, 900.0));
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(area));
                tools.ui(&mut child, "d", DeviceKind::Research, 1.0, &mut out);
                reach = (child.min_rect().bottom(), area.bottom());
            });
            output.textures_delta.clear();
        }
        reach
    }

    #[test]
    fn every_tab_with_content_fills_the_height_of_the_panel() {
        use aemu_core::{LogLevel, LogLine};
        let log = |n: usize| LogLine {
            time: "12-15 10:00:00.000".into(),
            pid: 1,
            tid: 1,
            level: LogLevel::Info,
            tag: "T".into(),
            message: format!("line {n}"),
            process: None,
        };
        type Setup = Box<dyn FnOnce(&mut Tools)>;
        let cases: Vec<(&str, PanelKind, Setup)> = vec![
            (
                "logcat",
                PanelKind::Logcat,
                Box::new(move |t| t.apply(ToolUpdate::Logcat((0..5).map(log).collect()))),
            ),
            (
                "processes",
                PanelKind::Processes,
                Box::new(|t| {
                    t.apply(ToolUpdate::Processes(
                        (1..6)
                            .map(|i| aemu_core::ProcessInfo {
                                pid: i,
                                ppid: 1,
                                user: "root".into(),
                                name: format!("p{i}"),
                            })
                            .collect(),
                    ));
                }),
            ),
            (
                "shell",
                PanelKind::Shell,
                Box::new(|t| t.apply(ToolUpdate::Shell(vec!["a".into(), "b".into()]))),
            ),
            (
                "adb",
                PanelKind::Adb,
                Box::new(|t| t.apply(ToolUpdate::AdbOutput(vec!["a".into(), "b".into()]))),
            ),
        ];
        for (name, kind, setup) in cases {
            let (bottom, area) = filled(setup, kind);
            assert!(
                (area - bottom).abs() <= 1.0,
                "{name}: the contents end at {bottom}, the panel at {area}"
            );
        }
    }

    #[test]
    fn panel_availability_by_kind() {
        // Every tab works on both kinds, the shell included (as the shell user
        // on a Play Store device).
        for kind in PanelKind::ALL {
            assert_eq!(panel_availability(kind, DeviceKind::Research), Ok(()));
            assert_eq!(panel_availability(kind, DeviceKind::PlayStore), Ok(()));
        }
        let labels: Vec<&str> = PanelKind::ALL.iter().map(|k| k.label()).collect();
        assert_eq!(
            labels,
            ["Apps", "Logcat", "Processes", "Files", "Shell", "adb"]
        );
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn drop_plan_cases() {
        assert_eq!(
            plan_drop(paths(&["a.apk", "B.APK"]), false),
            (Some(DropPlan::Install(paths(&["a.apk", "B.APK"]))), None)
        );
        assert_eq!(
            plan_drop(paths(&["a.apk", "b.txt"]), false),
            (Some(DropPlan::Install(paths(&["a.apk"]))), Some(ONLY_APKS))
        );
        assert_eq!(plan_drop(paths(&["b.txt"]), false), (None, Some(ONLY_APKS)));
        assert_eq!(
            plan_drop(paths(&["a.apk", "b.txt"]), true),
            (Some(DropPlan::Push(paths(&["a.apk", "b.txt"]))), None)
        );
        // A folder named like an APK, or no extension at all.
        assert_eq!(plan_drop(paths(&["apk"]), false), (None, Some(ONLY_APKS)));
        assert_eq!(plan_drop(vec![], false), (None, None));
    }

    #[test]
    fn drop_commands_install_each_apk_and_push_once() {
        let install = drop_commands("d", DropPlan::Install(paths(&["a.apk", "b.apk"])), None);
        assert_eq!(install.len(), 2);
        assert!(matches!(
            &install[1],
            Command::Tool { id, cmd: aemu_core::ToolCommand::InstallApk(p) }
                if id == "d" && p == Path::new("b.apk")
        ));
        let push = drop_commands(
            "d",
            DropPlan::Push(paths(&["x", "y"])),
            Some("/sdcard".into()),
        );
        assert!(matches!(
            push.as_slice(),
            [Command::Tool { cmd: aemu_core::ToolCommand::Push { local, remote_dir }, .. }]
                if local.len() == 2 && remote_dir == "/sdcard"
        ));
        assert!(drop_commands("d", DropPlan::Push(paths(&["x"])), None).is_empty());
    }

    #[test]
    fn panel_widens_window_and_stays_on_monitor() {
        // A 400 x 760 screen: 444 x 800 without the panel, 884 x 800 with it.
        let screen = vec2(400.0, 760.0);
        assert_eq!(
            window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, None),
            vec2(884.0, 800.0)
        );
        assert_eq!(
            window_size_with_panel(screen, 0.0, None),
            vec2(444.0, 800.0)
        );
        let big = Some(vec2(2560.0, 1440.0));
        assert_eq!(
            window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, big),
            vec2(884.0, 800.0)
        );
        // An 800-point-wide monitor (90% = 720): the screen shrinks, aspect kept.
        let s = window_size_with_panel(screen, DEFAULT_PANEL_WIDTH, Some(vec2(800.0, 900.0)));
        assert_eq!(s.x, 720.0);
        let shrunk = s - vec2(TOOLBAR_WIDTH + DEFAULT_PANEL_WIDTH, NAV_BAR_HEIGHT);
        assert!(
            (shrunk.x / shrunk.y - 400.0 / 760.0).abs() < 0.01,
            "{shrunk:?}"
        );
    }

    fn info_update() -> ToolUpdate {
        ToolUpdate::Done("Launched com.example.notes".into())
    }

    #[test]
    fn a_failed_tool_update_shows_a_notice_until_dismissed() {
        let mut t = Tools::default();
        assert!(t.notice(0.0).is_none());
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't install".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        assert_eq!(t.notice(0.0).map(|m| m.kind), Some(MessageKind::Error));
        assert!(t.notice(100.0).is_some(), "errors stay");
        t.dismiss_notice();
        assert!(t.notice(100.0).is_none());
        // Info notices go 6 s after they were first shown.
        t.apply(info_update());
        assert_eq!(t.notice(200.0).map(|m| m.kind), Some(MessageKind::Info));
        assert!(t.notice(205.9).is_some());
        assert!(t.notice(206.1).is_none());
    }

    #[test]
    fn saved_and_installed_become_info_notices() {
        let mut t = Tools::default();
        t.apps.loaded = true;
        t.apply(ToolUpdate::Installed {
            file_name: "notes.apk".into(),
        });
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Installed notes.apk")
        );
        assert!(t.apps.stale, "the app list is out of date");
        t.apply(ToolUpdate::Saved {
            what: "APK".into(),
            path: PathBuf::from("/tmp/x.apk"),
        });
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("APK saved to /tmp/x.apk")
        );
    }

    fn error(title: &str) -> UserError {
        UserError {
            title: title.into(),
            next_step: String::new(),
            details: String::new(),
        }
    }

    #[test]
    fn only_a_failed_app_list_stops_the_apps_tab_waiting() {
        let mut t = Tools::default();
        let mut out = vec![];
        t.apps.request("d", &mut out);
        // Another command failed meanwhile: the list may still come.
        t.apply(ToolUpdate::Failed(error("Couldn't launch")));
        assert!(t.apps.loading);
        t.apply(ToolUpdate::AppsFailed(error("Couldn't list the apps")));
        assert!(!t.apps.loading);
        assert!(!t.apps.wants_list(), "no request loop after a failure");
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't list the apps")
        );
    }

    #[test]
    fn a_restarted_device_lists_its_apps_again() {
        let mut t = Tools::default();
        t.apps.set_apps(vec![]);
        assert!(!t.apps.wants_list());
        t.device_stopped();
        assert!(t.apps.wants_list());
    }

    fn listing_of(n: usize) -> aemu_core::DirListing {
        aemu_core::DirListing {
            entries: (0..n)
                .map(|i| aemu_core::FileEntry {
                    name: format!("f{i}"),
                    display_name: format!("f{i}"),
                    kind: aemu_core::FileKind::File,
                    size: Some(1),
                    mode: String::new(),
                    owner: String::new(),
                    group: String::new(),
                    modified: String::new(),
                    link_target: None,
                    exact: true,
                })
                .collect(),
            truncated: false,
        }
    }

    #[test]
    fn stale_listing_is_ignored() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        t.apply(ToolUpdate::Files {
            path: "/data".into(),
            listing: listing_of(3),
        });
        assert_eq!(t.files.listing.as_ref().map(|l| l.entries.len()), Some(1));
        assert_eq!(t.files.path, "/sdcard");
    }

    #[test]
    fn failed_lists_stop_the_tabs_waiting() {
        let mut t = Tools::default();
        t.files.go("d", "/data".into(), &mut vec![]);
        t.apply(ToolUpdate::FilesFailed {
            path: "/other".into(),
            error: error("old"),
        });
        assert!(t.files.loading, "an old failure changes nothing");
        assert!(t.notice(0.0).is_none());
        t.apply(ToolUpdate::FilesFailed {
            path: "/data".into(),
            error: error("Couldn't open /data"),
        });
        assert!(!t.files.loading);
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't open /data")
        );
        t.apply(ToolUpdate::ProcessesFailed(error("Couldn't list")));
        assert!(t.processes.loaded && t.processes.failed);
        t.apply(ToolUpdate::Processes(vec![]));
        assert!(!t.processes.failed);
    }

    #[test]
    fn a_push_answers_with_the_folder_again_and_it_replaces_the_listing() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(1),
        });
        t.apply(ToolUpdate::Done("Copied 1 item(s) to /sdcard".into()));
        t.apply(ToolUpdate::Files {
            path: "/sdcard".into(),
            listing: listing_of(2),
        });
        assert_eq!(t.files.listing.as_ref().map(|l| l.entries.len()), Some(2));
    }

    #[test]
    fn files_dropped_go_to_the_folder_on_show() {
        let mut t = Tools::default();
        t.files.go("d", "/sdcard/x".into(), &mut vec![]);
        t.apply(ToolUpdate::Files {
            path: "/sdcard/x".into(),
            listing: listing_of(1),
        });
        assert_eq!(t.drop_folder(), None, "another tab shows");
        t.open(PanelKind::Files);
        assert_eq!(t.drop_folder().as_deref(), Some("/sdcard/x"));
        t.device_stopped();
        assert_eq!(t.drop_folder(), None);
    }

    #[test]
    fn shell_updates_fill_end_and_fail_the_session() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::Shell(vec!["late".into()]));
        assert!(t.shell.output.is_empty(), "no session, no output");
        t.shell.start("d", &mut vec![]);
        t.apply(ToolUpdate::Shell(vec!["uid=0(root)".into()]));
        assert_eq!(t.shell.output.len(), 1);
        t.apply(ToolUpdate::ShellEnded);
        assert!(t.shell.ended && !t.shell.open);
        t.apply(ToolUpdate::ShellFailed(error("late")));
        assert!(t.shell.failure.is_none(), "no session, nothing to fail");
        t.shell.start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellFailed(UserError {
            title: "Can't open the shell".into(),
            next_step: "Try again.".into(),
            details: String::new(),
        }));
        assert!(t.shell.ended);
        assert_eq!(
            t.shell.failure.as_deref(),
            Some("Can't open the shell Try again.")
        );
    }

    #[test]
    fn the_shell_opened_update_sets_what_the_session_is() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::ShellOpened { root: false });
        assert!(!t.shell.confirmed, "no session, nothing to confirm");
        t.shell.start("d", &mut vec![]);
        t.apply(ToolUpdate::ShellOpened { root: false });
        assert!(t.shell.confirmed && t.shell.plain_user);
    }

    #[test]
    fn adb_updates_fill_end_and_fail_the_command() {
        let mut t = Tools::default();
        t.apply(ToolUpdate::AdbOutput(vec!["late".into()]));
        assert!(t.adb.output.is_empty(), "no command, no output");
        t.adb.input = "devices".into();
        assert!(t.adb.submit().is_some());
        t.apply(ToolUpdate::AdbOutput(vec![
            "List of devices attached".into(),
        ]));
        t.apply(ToolUpdate::AdbDone {
            exit: aemu_core::AdbExit::Code(0),
            saved: vec![],
        });
        assert!(!t.adb.running);
        assert_eq!(
            t.adb.output.len(),
            3,
            "the line, its output and the exit code"
        );
        // A refusal shows in the tab's output, not as a notice.
        t.adb.input = "kill-server".into();
        t.adb.submit();
        t.apply(ToolUpdate::AdbFailed(error(
            "kill-server isn't allowed here.",
        )));
        assert!(!t.adb.running);
        assert!(t.notice(0.0).is_none());
    }

    #[test]
    fn toggling_reopens_the_last_tab() {
        let mut t = Tools::default();
        t.toggle();
        assert_eq!(t.panel, Some(PanelKind::Apps));
        t.open(PanelKind::Files);
        t.toggle();
        assert_eq!(t.panel, None);
        t.toggle();
        assert_eq!(t.panel, Some(PanelKind::Files));
    }
}
