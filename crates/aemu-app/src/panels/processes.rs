//! The Processes tab: the device's processes, refreshed every few seconds
//! while the tab shows, with Stop app and (on Research devices) Kill.
//! Process names and users come from the device: plain, truncated labels only.

use super::listnav::ListNav;
use super::{Busy, focus_ring, list_row};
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
const PID_WIDTH: f32 = 46.0;
const STATE_WIDTH: f32 = 22.0;
const USER_WIDTH: f32 = 72.0;

/// The id of the filter field of device `device`'s Processes tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("processes-filter", device))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcSort {
    #[default]
    Pid,
    Ppid,
    State,
    Name,
    User,
}

#[derive(Debug, Default)]
pub struct ProcessesView {
    pub list: Vec<ProcessInfo>,
    pub filter: String,
    pub sort: ProcSort,
    /// The sort runs from the biggest (clicking the active column again).
    pub descending: bool,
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
    /// An app waiting for the user to confirm Stop app.
    pub confirm_stop: Option<String>,
    /// The list's keyboard use and selected row.
    pub nav: ListNav,
    /// The selected process (rows move; the pid stays).
    pub selected_pid: Option<u32>,
    /// A list that arrived while the pointer was on the list: shown once it
    /// leaves, so rows don't move under it.
    deferred: Option<Vec<ProcessInfo>>,
    /// The pointer was on the list in the last pass.
    pub hovered: bool,
    /// Rows to show, as indices into `list`, for `shown_for`.
    shown: Vec<usize>,
    shown_for: Option<(String, ProcSort, bool)>,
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
        let main = match self.sort {
            ProcSort::Pid => a.pid.cmp(&b.pid),
            ProcSort::Ppid => a.ppid.cmp(&b.ppid),
            ProcSort::State => a.state.cmp(&b.state),
            ProcSort::Name => a.name.cmp(&b.name),
            ProcSort::User => a.user.cmp(&b.user),
        };
        // Ties always by pid, ascending, so equal rows keep their places.
        (if self.descending {
            main.reverse()
        } else {
            main
        })
        .then(a.pid.cmp(&b.pid))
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
        self.pending = false;
        if self.hovered && self.loaded {
            // The pointer is on the list: the rows would move under it.
            self.deferred = Some(list);
            return;
        }
        self.apply_list(list);
    }

    /// A deferred list is applied once the pointer isn't on the list.
    pub fn apply_deferred(&mut self) {
        if !self.hovered
            && let Some(list) = self.deferred.take()
        {
            self.apply_list(list);
        }
    }

    /// Whether a newer list waits for the pointer to leave.
    pub fn has_deferred(&self) -> bool {
        self.deferred.is_some()
    }

    /// Asks for the list again at the next pass (a snapshot was loaded).
    pub fn refresh_now(&mut self) {
        self.last_request = None;
        self.failed = false;
        self.pending = false;
    }

    fn apply_list(&mut self, list: Vec<ProcessInfo>) {
        // A confirmation is about one process: gone, or its pid reused.
        if let Some((pid, name)) = &self.confirm_kill
            && !list.iter().any(|p| p.pid == *pid && p.name == *name)
        {
            self.confirm_kill = None;
        }
        self.deferred = None;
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
            descending: self.descending,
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
        let key = (self.filter.clone(), self.sort, self.descending);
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
        busy: &Busy,
        out: &mut Vec<Command>,
    ) {
        self.apply_deferred();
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
        if let Some(package) = self.confirm_stop.clone() {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(format!("Stop {}?", truncate(&package, 40))).truncate());
                if ui.button("Stop app").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
            match answer {
                Some(true) => {
                    out.push(tool(ToolCommand::App {
                        package,
                        action: AppAction::Stop,
                    }));
                    self.confirm_stop = None;
                }
                Some(false) => self.confirm_stop = None,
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
        // The selection follows the process, not the row.
        self.nav.selected = self
            .selected_pid
            .and_then(|pid| self.shown.iter().position(|&i| self.list[i].pid == pid));
        let before = self.nav.selected;
        let keys = ui.input_mut(|i| self.nav.take_keys(i, total, 8));
        if self.nav.selected != before {
            self.selected_pid = self.nav.selected.map(|i| self.list[self.shown[i]].pid);
        }
        let _ = keys;
        let count = if self.has_deferred() {
            format!("{total} processes · updating paused while you point at the list")
        } else {
            format!("{total} processes")
        };
        muted(ui, count);
        let commands = vec![];
        let mut confirm = None;
        let mut confirm_stop = None;
        let mut clicked = None;
        let list_rect = ui.available_rect_before_wrap();
        let area = self.nav.scroll(
            ScrollArea::vertical().auto_shrink([false, false]),
            row_height + ui.spacing().item_spacing.y,
        );
        let (selected, keyboard) = (self.nav.selected, self.nav.focused);
        let shown = area.show_rows(ui, row_height, total, |ui, range| {
            for (n, &i) in self.shown[range.clone()].iter().enumerate() {
                let p = &self.list[i];
                let row = range.start + n;
                let click = list_row(ui, p.pid, selected == Some(row), keyboard, |ui| {
                    process_row(ui, p, kill, busy, &mut confirm, &mut confirm_stop);
                });
                if click.clicked {
                    clicked = Some(row);
                }
            }
        });
        self.nav.seen(&shown);
        self.hovered = ui.rect_contains_pointer(shown.inner_rect);
        if let Some(row) = clicked {
            self.nav.click(row);
            self.selected_pid = Some(self.list[self.shown[row]].pid);
        }
        focus_ring(ui, list_rect, self.nav.focused);
        out.extend(commands.into_iter().map(tool));
        if confirm.is_some() {
            self.confirm_kill = confirm;
        }
        if confirm_stop.is_some() {
            self.confirm_stop = confirm_stop;
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            for (sort, label, width) in [
                (ProcSort::Pid, "PID", PID_WIDTH),
                (ProcSort::Ppid, "PPID", PID_WIDTH),
                (ProcSort::State, "S", STATE_WIDTH),
                (ProcSort::User, "User", USER_WIDTH),
                (ProcSort::Name, "Name", 80.0),
            ] {
                let active = self.sort == sort;
                let arrow = match (active, self.descending) {
                    (false, _) => "",
                    (true, false) => " ↑",
                    (true, true) => " ↓",
                };
                let button = Button::selectable(active, format!("{label}{arrow}"));
                if ui.add_sized(vec2(width, 20.0), button).clicked() {
                    self.click_column(sort);
                }
            }
        });
    }

    /// A click on a column's title: sorts by it, or turns the order round
    /// when it already does.
    pub fn click_column(&mut self, sort: ProcSort) {
        if self.sort == sort {
            self.descending = !self.descending;
        } else {
            self.sort = sort;
            self.descending = false;
        }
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
    busy: &Busy,
    confirm: &mut Option<(u32, String)>,
    confirm_stop: &mut Option<String>,
) {
    let killing = busy.is(&format!("kill:{}", p.pid));
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        let allowed = kill.and_then(|()| {
            if can_kill(p.pid) {
                Ok(())
            } else {
                Err("This process can't be stopped.")
            }
        });
        let button = ui.add_enabled(allowed.is_ok() && !killing, Button::new("Kill").small());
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
        if killing {
            ui.spinner();
        }
        if let Some(package) = app_package(&p.name) {
            let working = busy.is(&format!("app:{package}"));
            if ui
                .add_enabled(!working, Button::new("Stop app").small())
                .clicked()
            {
                *confirm_stop = Some(package.to_string());
            }
        }
        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
            cell(ui, PID_WIDTH, &p.pid.to_string());
            cell(ui, PID_WIDTH, &p.ppid.to_string());
            cell(ui, STATE_WIDTH, &p.state);
            cell(ui, USER_WIDTH, &p.user);
            let name = truncate(&p.name, NAME_LIMIT);
            ui.add(Label::new(name.clone()).truncate())
                .on_hover_text(name);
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
            state: "S".into(),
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
    fn clicking_the_active_column_turns_the_order_round_and_ties_keep_their_pids() {
        let mut v = ProcessesView {
            list: vec![p(30, "root", "a"), p(10, "root", "b"), p(20, "app", "c")],
            ..Default::default()
        };
        v.click_column(ProcSort::User);
        let pids = |v: &ProcessesView| v.visible().iter().map(|p| p.pid).collect::<Vec<_>>();
        assert_eq!(pids(&v), [20, 10, 30], "app first; the root tie by pid");
        v.click_column(ProcSort::User);
        assert!(v.descending);
        assert_eq!(pids(&v), [10, 30, 20], "root first, still 10 before 30");
        v.click_column(ProcSort::Name);
        assert!(!v.descending, "another column starts ascending");
    }

    #[test]
    fn a_list_that_arrives_under_the_pointer_waits_until_it_leaves() {
        let mut v = view();
        v.set_list(view().list);
        let first = v.list.len();
        v.hovered = true;
        v.set_list(vec![p(9, "root", "new")]);
        assert_eq!(v.list.len(), first, "rows stay where they are");
        assert!(v.has_deferred());
        v.apply_deferred();
        assert!(v.has_deferred(), "still pointed at");
        v.hovered = false;
        v.apply_deferred();
        assert_eq!(v.list.len(), 1);
        assert!(!v.has_deferred());
    }

    #[test]
    fn the_first_list_is_never_deferred() {
        let mut v = ProcessesView {
            hovered: true,
            ..Default::default()
        };
        v.set_list(view().list);
        assert_eq!(v.list.len(), 5);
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
