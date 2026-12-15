//! The Processes tab: the device's processes, refreshed every few seconds
//! while the tab shows, with Stop app and (on Research devices) Kill.
//! Process names and users come from the device: plain, truncated labels only.

use crate::widgets::{muted, truncate};
use aemu_core::{
    AppAction, Command, DeviceKind, NO_ROOT, ProcessInfo, ToolCommand, valid_package_name,
};
use egui::{Align, Button, Id, Label, Layout, ScrollArea, TextEdit, Ui, vec2};
use std::time::Duration;

/// Seconds between automatic refreshes while the tab shows.
pub const PROCESS_REFRESH: f64 = 3.0;
/// Characters of a process name or user shown in a row.
const NAME_LIMIT: usize = 80;
const PID_WIDTH: f32 = 50.0;
const USER_WIDTH: f32 = 76.0;

/// The id of the filter field of device `device`'s Processes tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("processes-filter", device))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcSort {
    #[default]
    Pid,
    Name,
    User,
}

#[derive(Debug, Default)]
pub struct ProcessesView {
    pub list: Vec<ProcessInfo>,
    pub filter: String,
    pub sort: ProcSort,
    /// When the list was last asked for (window time).
    pub last_request: Option<f64>,
    /// A list has arrived (or the request failed) since the tab first showed.
    pub loaded: bool,
    /// The last request failed: no automatic refresh until Refresh is
    /// pressed, so one error doesn't repeat every few seconds.
    pub failed: bool,
    /// A list was asked for and hasn't answered: no automatic refresh asks
    /// again meanwhile (a slow device would queue requests).
    pub pending: bool,
    /// A process waiting for the user to confirm Kill.
    pub confirm_kill: Option<(u32, String)>,
    /// Rows to show, as indices into `list`, for `shown_for`.
    shown: Vec<usize>,
    shown_for: Option<(String, ProcSort)>,
}

/// Whether Kill works on this kind of device, or why not.
pub fn kill_availability(kind: DeviceKind) -> Result<(), &'static str> {
    match kind {
        DeviceKind::PlayStore => Err(NO_ROOT),
        DeviceKind::Research => Ok(()),
    }
}

/// Process 0 and 1 (init) are never signalled.
pub fn can_kill(pid: u32) -> bool {
    pid > 1
}

/// The package of an app process (`com.example.notes:sync` is the process
/// `sync` of `com.example.notes`), or `None` for a system process.
pub fn app_package(name: &str) -> Option<&str> {
    let package = name.split(':').next().unwrap_or(name);
    valid_package_name(package).then_some(package)
}

/// Whether `haystack` contains `needle` ignoring ASCII case, without
/// allocating (`needle` is already lower case).
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let (h, n) = (haystack.as_bytes(), needle.as_bytes());
    n.is_empty() || h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

impl ProcessesView {
    fn matches(p: &ProcessInfo, needle: &str, pid: Option<u32>) -> bool {
        needle.is_empty()
            || pid == Some(p.pid)
            || contains_ci(&p.name, needle)
            || contains_ci(&p.user, needle)
    }

    fn compare(&self, a: &ProcessInfo, b: &ProcessInfo) -> std::cmp::Ordering {
        match self.sort {
            ProcSort::Pid => a.pid.cmp(&b.pid),
            ProcSort::Name => a.name.cmp(&b.name).then(a.pid.cmp(&b.pid)),
            ProcSort::User => a.user.cmp(&b.user).then(a.pid.cmp(&b.pid)),
        }
    }

    fn matching(&self) -> Vec<usize> {
        let filter = self.filter.trim().to_lowercase();
        let pid = filter.parse::<u32>().ok();
        let mut rows: Vec<usize> = (0..self.list.len())
            .filter(|&i| Self::matches(&self.list[i], &filter, pid))
            .collect();
        rows.sort_by(|&a, &b| self.compare(&self.list[a], &self.list[b]));
        rows
    }

    /// The processes whose name or user contains the filter (ignoring case)
    /// or whose pid is the filter, in the chosen order.
    #[cfg(test)]
    pub fn visible(&self) -> Vec<&ProcessInfo> {
        self.matching().into_iter().map(|i| &self.list[i]).collect()
    }

    /// Whether the list is due: never asked for, or `PROCESS_REFRESH` ago.
    /// (The caller only asks while the tab shows.)
    pub fn due(&self, now: f64) -> bool {
        self.last_request.is_none_or(|t| now - t >= PROCESS_REFRESH)
    }

    /// Whether the automatic refresh should ask now.
    pub fn auto_due(&self, now: f64) -> bool {
        !self.failed && !self.pending && self.due(now)
    }

    pub fn set_list(&mut self, list: Vec<ProcessInfo>) {
        // A confirmation is about one process: gone, or its pid reused.
        if let Some((pid, name)) = &self.confirm_kill
            && !list.iter().any(|p| p.pid == *pid && p.name == *name)
        {
            self.confirm_kill = None;
        }
        self.pending = false;
        self.list = list;
        self.loaded = true;
        self.failed = false;
        self.shown_for = None;
    }

    /// The list failed (`ToolUpdate::ProcessesFailed`): stop waiting for it
    /// and stop asking again until Refresh.
    pub fn list_failed(&mut self) {
        self.pending = false;
        self.loaded = true;
        self.failed = true;
    }

    /// The device stopped: what was listed is gone.
    pub fn device_stopped(&mut self) {
        *self = ProcessesView {
            filter: std::mem::take(&mut self.filter),
            sort: self.sort,
            ..Default::default()
        };
    }

    fn request(&mut self, id: &str, now: f64, out: &mut Vec<Command>) {
        self.last_request = Some(now);
        self.pending = true;
        self.failed = false;
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ListProcesses,
        });
    }

    /// The row indices to draw, recomputed only when the list, filter or
    /// sort changed.
    fn rows(&mut self) -> &[usize] {
        let key = (self.filter.clone(), self.sort);
        if self.shown_for.as_ref() != Some(&key) {
            self.shown = self.matching();
            self.shown_for = Some(key);
        }
        &self.shown
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        if self.auto_due(now) {
            self.request(id, now, out);
        }
        if !self.failed && !self.pending {
            let next = self.last_request.map_or(0.0, |t| t + PROCESS_REFRESH - now);
            ui.ctx()
                .request_repaint_after(Duration::from_secs_f64(next.max(0.05)));
        }
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .id(filter_id(id))
                    .hint_text("Filter by name, user or pid")
                    .char_limit(255)
                    .desired_width(220.0),
            );
            if ui.button("Refresh").clicked() {
                self.request(id, now, out);
            }
        });
        ui.add_space(4.0);
        let tool = |cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        };
        if let Some((pid, name)) = self.confirm_kill.clone() {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(format!("Kill {} (pid {pid})?", truncate(&name, 40))).truncate());
                if ui.button("Kill").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
            match answer {
                Some(true) => {
                    out.push(tool(ToolCommand::KillProcess(pid)));
                    self.confirm_kill = None;
                }
                Some(false) => self.confirm_kill = None,
                None => {}
            }
            ui.add_space(4.0);
        }
        self.header(ui);
        if self.rows().is_empty() {
            if !self.loaded {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(ui, "Loading processes…");
                });
            } else if self.failed {
                muted(
                    ui,
                    "The processes couldn't be listed. Press Refresh to try again.",
                );
            } else if self.list.is_empty() {
                muted(ui, "No processes.");
            } else {
                muted(ui, "No processes match the filter.");
            }
            return;
        }
        let kill = kill_availability(device);
        let row_height = ui.spacing().interact_size.y;
        let total = self.shown.len();
        let mut commands = vec![];
        let mut confirm = None;
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show_rows(ui, row_height, total, |ui, range| {
                for &i in &self.shown[range] {
                    process_row(ui, &self.list[i], kill, &mut commands, &mut confirm);
                }
            });
        out.extend(commands.into_iter().map(tool));
        if confirm.is_some() {
            self.confirm_kill = confirm;
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (sort, label, width) in [
                (ProcSort::Pid, "PID", PID_WIDTH),
                (ProcSort::User, "User", USER_WIDTH),
                (ProcSort::Name, "Name", 80.0),
            ] {
                let button = Button::selectable(self.sort == sort, label);
                if ui.add_sized(vec2(width, 20.0), button).clicked() {
                    self.sort = sort;
                }
            }
        });
    }
}

fn cell(ui: &mut Ui, width: f32, text: &str) {
    let text = truncate(text, NAME_LIMIT);
    ui.allocate_ui_with_layout(
        vec2(width, ui.spacing().interact_size.y),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add(Label::new(text.clone()).truncate())
                .on_hover_text(text);
        },
    );
}

fn process_row(
    ui: &mut Ui,
    p: &ProcessInfo,
    kill: Result<(), &'static str>,
    out: &mut Vec<ToolCommand>,
    confirm: &mut Option<(u32, String)>,
) {
    ui.push_id(p.pid, |ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let allowed = kill.and_then(|()| {
                if can_kill(p.pid) {
                    Ok(())
                } else {
                    Err("This process can't be stopped.")
                }
            });
            let button = ui.add_enabled(allowed.is_ok(), Button::new("Kill").small());
            match allowed {
                Err(reason) => {
                    button.on_disabled_hover_text(reason);
                }
                Ok(()) => {
                    if button.clicked() {
                        *confirm = Some((p.pid, p.name.clone()));
                    }
                }
            }
            if let Some(package) = app_package(&p.name)
                && ui.small_button("Stop app").clicked()
            {
                out.push(ToolCommand::App {
                    package: package.to_string(),
                    action: AppAction::Stop,
                });
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                cell(ui, PID_WIDTH, &p.pid.to_string());
                cell(ui, USER_WIDTH, &p.user);
                let name = truncate(&p.name, NAME_LIMIT);
                ui.add(Label::new(name.clone()).truncate())
                    .on_hover_text(name);
            });
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, user: &str, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid: 1,
            user: user.into(),
            name: name.into(),
        }
    }

    fn view() -> ProcessesView {
        ProcessesView {
            list: vec![
                p(1700, "system", "system_server"),
                p(4021, "u0_a190", "com.example.notes"),
                p(4100, "u0_a190", "com.example.notes:sync"),
                p(612, "root", "adbd"),
                p(300, "root", "zygote64"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn processes_filter_sort_and_refresh() {
        let mut v = view();
        assert_eq!(v.visible().len(), 5);
        v.filter = "u0_a190".into();
        assert_eq!(v.visible().len(), 2);
        v.filter = "4021".into();
        assert_eq!(v.visible().len(), 1, "an exact pid");
        v.filter = "402".into();
        assert!(v.visible().is_empty(), "a pid prefix is no match");
        v.filter = "ADBD".into();
        assert_eq!(v.visible()[0].pid, 612, "case-insensitive");
        v.filter.clear();
        assert_eq!(v.visible()[0].pid, 300, "by pid");
        v.sort = ProcSort::Name;
        assert_eq!(v.visible()[0].name, "adbd");
        v.sort = ProcSort::User;
        assert_eq!(v.visible()[0].user, "root");

        let mut v = ProcessesView::default();
        assert!(v.due(0.0));
        v.last_request = Some(10.0);
        assert!(!v.due(12.0));
        assert!(v.due(13.0));
    }

    #[test]
    fn app_package_of_process_names() {
        assert_eq!(
            app_package("com.example.notes:sync"),
            Some("com.example.notes")
        );
        assert_eq!(app_package("com.example.notes"), Some("com.example.notes"));
        assert_eq!(app_package("system_server"), None);
        assert_eq!(app_package("zygote64"), None);
        assert_eq!(app_package("/system/bin/adbd"), None);
    }

    #[test]
    fn kill_is_disabled_on_play_store() {
        assert_eq!(kill_availability(DeviceKind::PlayStore), Err(NO_ROOT));
        assert_eq!(kill_availability(DeviceKind::Research), Ok(()));
    }

    #[test]
    fn a_failed_list_stops_loading_and_the_refresh_loop() {
        let mut v = ProcessesView::default();
        assert!(!v.loaded);
        v.list_failed();
        assert!(v.loaded && v.failed);
        v.set_list(vec![p(2, "root", "x")]);
        assert!(!v.failed);
        v.device_stopped();
        assert!(v.list.is_empty() && !v.loaded && v.last_request.is_none());
    }

    #[test]
    fn auto_refresh_waits_for_the_answer() {
        let mut v = ProcessesView::default();
        assert!(v.auto_due(0.0));
        v.request("d", 0.0, &mut vec![]);
        assert!(!v.auto_due(3.0), "a slow list isn't asked for again");
        assert!(!v.auto_due(60.0));
        v.set_list(vec![]);
        assert!(!v.auto_due(3.0 - 0.1));
        assert!(v.auto_due(3.0));
        v.request("d", 3.0, &mut vec![]);
        v.list_failed();
        assert!(!v.auto_due(30.0), "no loop after a failure");
        v.request("d", 30.0, &mut vec![]);
        assert!(!v.failed, "Refresh tries again");
    }

    #[test]
    fn kill_confirmation_ends_when_the_process_changes() {
        let mut v = view();
        v.confirm_kill = Some((4021, "com.example.notes".into()));
        v.set_list(view().list);
        assert!(v.confirm_kill.is_some());
        v.set_list(vec![p(4021, "u0_a190", "com.other.app")]);
        assert!(
            v.confirm_kill.is_none(),
            "the pid belongs to another process"
        );
        v.confirm_kill = Some((4021, "com.other.app".into()));
        v.set_list(vec![]);
        assert!(v.confirm_kill.is_none(), "the process ended");
    }

    #[test]
    fn init_and_pid_zero_cannot_be_killed() {
        assert!(!can_kill(0) && !can_kill(1));
        assert!(can_kill(2));
    }

    #[test]
    fn rows_follow_the_filter_and_are_cached() {
        let mut v = view();
        assert_eq!(v.rows().len(), 5);
        v.filter = "root".into();
        assert_eq!(v.rows().len(), 2);
        v.set_list(vec![p(9, "root", "a")]);
        assert_eq!(v.rows(), [0]);
    }
}
