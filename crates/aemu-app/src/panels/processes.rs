//! The Processes tab: the device's processes in a table (or a tree by
//! parent), refreshed every few seconds while the tab shows, with Stop app
//! and (on Research devices) Kill for the selected one. Process names and
//! users come from the device: plain, truncated labels only.

use super::highlights::{self, ListedRow, RowLister, RowSource};
use super::listnav::ListNav;
use super::marks::{TextMarks, append_marked, marked_text};
use super::memsearch;
#[cfg(test)]
use super::menu::MenuItem;
use super::menu::{MenuLog, menu_item, small_note};
use super::table::{self, Col, Spec, mono};
use super::{Busy, focus_ring};
use crate::widgets::{muted, truncate};
use aemu_core::{
    AppAction, Command, DeviceKind, HighlightSource, Highlighter, JumpTarget, NO_ROOT,
    ProcessDetail, ProcessInfo, ProcessProperties, ToolCommand, UserError, valid_package_name,
};
use egui::{Button, Id, Label, RichText, TextEdit, Ui, vec2};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

/// Seconds between automatic refreshes while the tab shows.
pub const PROCESS_REFRESH: f64 = 3.0;
/// Characters of a process name or user shown in a cell.
const NAME_LIMIT: usize = 80;
/// Most rows a tree (or list) shows.
pub const MAX_ROWS: usize = 5000;
/// Deepest indentation of a tree row; deeper processes stay at it.
pub const MAX_DEPTH: u16 = 64;
/// Points a tree level is indented by (also the chevron's width, so a
/// child's guide sits under its parent's chevron).
const INDENT: f32 = 16.0;
/// Most levels a tree row is indented by.
const MAX_INDENT: u16 = 6;
/// The height of the detail pane in a tab `available` points high: nearly
/// half, between 140 and 300, and never more than leaves the table 80.
fn pane_height(available: f32) -> f32 {
    (available * 0.45)
        .clamp(140.0, 300.0)
        .min((available - 90.0).max(0.0))
}

/// Why Stop app is off for a process the device couldn't tie to its app.
const UNVERIFIED: &str =
    "The device doesn't list this process's name as an app of its user ID, so Stop app is off.";

/// Shown on the disabled "This app only" box.
pub const PICK_AN_APP: &str = "Pick an app first";

/// The id of the filter field of device `device`'s Processes tab.
pub fn filter_id(device: &str) -> Id {
    Id::unique(("processes-filter", device))
}

/// The columns a list can be sorted by, in the order the table shows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProcSort {
    #[default]
    Pid,
    Name,
    User,
    State,
    Cpu,
    Memory,
    Ppid,
}

impl ProcSort {
    /// The table's columns, in order.
    pub const ALL: [ProcSort; 7] = [
        ProcSort::Pid,
        ProcSort::Name,
        ProcSort::User,
        ProcSort::State,
        ProcSort::Cpu,
        ProcSort::Memory,
        ProcSort::Ppid,
    ];

    fn column(self) -> usize {
        Self::ALL.iter().position(|s| *s == self).unwrap_or(0)
    }
}

/// The table's columns (in [`ProcSort::ALL`] order).
/// In a narrow panel PPID goes first, then User, S, Mem and CPU; Name and
/// PID always stay (the bar above the table names what is left out).
pub const COLUMNS: [Col<'static>; 7] = [
    Col::new("PID", 48.0).numeric().priority(1),
    Col::fill("Name"),
    Col::new("User", 64.0).priority(5),
    Col::new("S", 20.0).hover(STATE_HOVER).priority(4),
    Col::new("CPU %", 44.0)
        .numeric()
        .hover("CPU use averaged since the process started, not its use right now.")
        .priority(2),
    Col::new("Mem MB", 52.0)
        .numeric()
        .hover("Resident memory (RSS) in MB.")
        .priority(3),
    Col::new("PPID", 44.0)
        .numeric()
        .hover("The process that started this one.")
        .priority(6),
];

const STATE_HOVER: &str =
    "State: R running, S sleeping, D waiting for the disk, Z zombie, T stopped.";

/// What a `ps` state letter means.
pub fn state_meaning(state: &str) -> &'static str {
    match state {
        "R" => "Running",
        "S" => "Sleeping",
        "D" => "Waiting for the disk",
        "Z" => "Zombie (ended, not yet collected)",
        "T" | "t" => "Stopped",
        "I" => "Idle",
        _ => "Unknown state",
    }
}

/// The order of the rows: a column and its direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SortKey {
    pub column: ProcSort,
    pub descending: bool,
}

/// Which processes show.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessFilter {
    /// Part of a name or user (any case), or an exact pid.
    pub text: String,
    /// Only this app's processes and the ones they started.
    pub app: Option<String>,
    /// Leave out the processes run by root.
    pub hide_root: bool,
}

impl ProcessFilter {
    fn active(&self) -> bool {
        !self.text.trim().is_empty() || self.app.is_some() || self.hide_root
    }
}

/// Whether root runs the process: the `ps` user column says `root` (the
/// rows carry no numeric uid, and uid 0 is always shown by that name).
fn is_root(p: &ProcessInfo) -> bool {
    p.user == "root"
}

/// One row of the table: a process, how deep in the tree it is, and whether
/// it has children shown (or to show when expanded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeRow {
    pub pid: u32,
    pub depth: u16,
    pub has_children: bool,
    pub expanded: bool,
    /// The last of its parent's children shown (its guide ends in └).
    pub last: bool,
    /// Bit `k`: the guide of tree level `k` goes on past this row (its
    /// ancestor at depth `k + 1` has later siblings).
    pub rails: u64,
    /// Its children the filter keeps (shown or not).
    pub children: u32,
}

#[derive(Debug, Default)]
pub struct ProcessesView {
    pub list: Vec<ProcessInfo>,
    pub filter: String,
    pub sort: ProcSort,
    /// The sort runs from the biggest (clicking the active column again).
    pub descending: bool,
    /// Show the processes as a tree by parent.
    pub tree: bool,
    /// Show only the app context's processes (when there is a context).
    pub this_app_only: bool,
    /// Hide the processes run by root (uid 0).
    pub hide_root: bool,
    /// How many root processes the last rows left out (the box's note).
    pub hidden_roots: usize,
    /// The package of the app context (set by the panel each pass).
    pub app_context: Option<String>,
    /// The processes whose children show in the tree (kept across refreshes).
    pub expanded: BTreeSet<u32>,
    /// The tree has been opened up once (every process with children
    /// expanded); later lists and Tree off/on keep what the user collapsed.
    seeded: bool,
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
    /// The process whose detail pane is open (Enter or a double click).
    pub detail_for: Option<u32>,
    /// What the device said about `detail_for`; `None` while it loads.
    pub detail: Option<ProcessDetail>,
    /// Reading `detail_for` failed.
    pub detail_failed: bool,
    /// What the device said about the app of each process asked about
    /// (the Stop app buttons need it).
    pub checked: HashMap<u32, Check>,
    /// The process whose app is being checked.
    pub check_pending: Option<u32>,
    /// The uid shown in the Stop app question.
    pub confirm_stop_uid: Option<u32>,
    /// The pane asked to see this process's log (the panel acts on it).
    pub jump_to_log: Option<u32>,
    /// The list's keyboard use and selected row.
    pub nav: ListNav,
    /// The selected process (rows move; the pid stays).
    pub selected_pid: Option<u32>,
    /// A list that arrived while the pointer was on the list: shown once it
    /// leaves, so rows don't move under it.
    deferred: Option<Vec<ProcessInfo>>,
    /// The pointer was on the list in the last pass.
    pub hovered: bool,
    /// Rows to show, for `shown_for`.
    shown: Vec<TreeRow>,
    shown_for: Option<RowsKey>,
    /// The table of the last pass (tests look at it).
    #[cfg(test)]
    pub last_table: Option<table::TableOut>,
    /// Where the action bar's buttons were drawn (tests click them).
    #[cfg(test)]
    pub bar: Vec<(&'static str, egui::Rect)>,
    /// Where the detail pane and its buttons were drawn (tests click them).
    #[cfg(test)]
    pub pane: Option<egui::Rect>,
    #[cfg(test)]
    pub pane_buttons: Vec<(&'static str, egui::Rect)>,
    /// The Properties window (one at a time).
    pub props_window: Option<PropsWindow>,
    /// A Go to waiting for its process's properties: the pid, where, and
    /// the device kind (for the reason when the path can't be read).
    pub pending_goto: Option<(u32, GoTarget, DeviceKind)>,
    /// A Copy ▸ Command line waiting for the process's detail.
    pub pending_copy: Option<u32>,
    /// Text to put on the clipboard at the next pass.
    pub copy_out: Option<String>,
    /// A folder the Files tab is to open (the panel acts on it).
    pub open_in_files: Option<FilesJump>,
    /// Something to tell (a Go to that couldn't go); the panel shows it.
    pub notice: Option<UserError>,
    /// The items of the open row menu (tests click them).
    #[cfg(test)]
    pub menu_items: Vec<MenuItem>,
    /// The row under the pointer in the last pass (the tree lights up its
    /// relations).
    pub hover_pid: Option<u32>,
    /// The open row menu: its row, and the pid and name it was opened on.
    pub menu_for: Option<(usize, u32, String)>,
    /// Where the chevrons and the tree buttons were drawn (tests click them).
    #[cfg(test)]
    pub chevrons: Vec<(u32, egui::Rect)>,
    /// Why Frida can't run a memory search now (the panel sets it each
    /// pass from the Frida tab); `None` when it can.
    pub memory_frida: Option<&'static str>,
    /// "Search memory…" was picked for this process (pid and name): the
    /// panel opens its window.
    pub search_memory: Option<(u32, String)>,
    #[cfg(test)]
    pub toolbar: Vec<(&'static str, egui::Rect)>,
    /// Where the Properties window and its buttons were drawn.
    #[cfg(test)]
    pub window: Option<egui::Rect>,
    #[cfg(test)]
    pub window_buttons: Vec<(&'static str, egui::Rect)>,
    /// The list's highlight matches, made again when it is refreshed.
    pub rows_hl: RowLister<(), ProcessRows>,
    /// The marks of the names, users and pids drawn.
    marks: TextMarks,
}

/// The Processes list's matches: one list, replaced on each refresh.
#[derive(Debug, Default)]
pub struct ProcessRows;

impl RowSource for ProcessRows {
    const SOURCE: HighlightSource = HighlightSource::Processes;
}

/// The cells of a process a match is looked for in, as plain text: its
/// name, user and pid (the name first: it gives the snippet).
fn listed_row(p: &ProcessInfo) -> ListedRow {
    ListedRow {
        cells: vec![p.name.clone(), p.user.clone(), p.pid.to_string()],
        target: JumpTarget::Process {
            pid: p.pid,
            name: p.name.clone(),
        },
    }
}

/// The device's answer about the app of one process: the process name it
/// was asked for, the package the device confirmed for its uid (if any) and
/// the uid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub package: Option<String>,
    pub uid: Option<u32>,
    /// The command line the device gave (plain text).
    pub cmdline: Option<String>,
}

/// Whether Stop app may be offered for `p`, from what the device said
/// (`checked`): only for the package it confirmed for the process's uid.
fn verdict_of(checked: &HashMap<u32, Check>, p: &ProcessInfo) -> Verdict {
    if app_package(&p.name).is_none() {
        return Verdict::NotApp;
    }
    match checked.get(&p.pid) {
        Some(c) if c.name == p.name => match &c.package {
            Some(package) => Verdict::Verified {
                package: package.clone(),
                uid: c.uid,
            },
            None => Verdict::Unverified,
        },
        _ => Verdict::Checking,
    }
}

/// Whether Stop app may be offered for a process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Not an app process by its name.
    NotApp,
    /// The device hasn't said yet.
    Checking,
    /// The device says the uid is not that app's (or could not say).
    Unverified,
    /// The device confirmed this package for the process's uid.
    Verified { package: String, uid: Option<u32> },
}

/// What the pane tells about caps and cut answers.
pub fn cap_notes(d: &ProcessDetail) -> Vec<String> {
    let mut notes = Vec::new();
    if d.files_total > d.files.len() {
        notes.push(format!(
            "Showing {} of {} open files.",
            d.files.len(),
            d.files_total
        ));
    }
    if d.ports_total > d.ports.len() {
        notes.push(format!(
            "Showing {} of {} sockets.",
            d.ports.len(),
            d.ports_total
        ));
    }
    if let Some(n) = d.fds_total
        && n as usize > aemu_core::SCRIPT_CAP
    {
        notes.push(format!(
            "Read {} of {n} open descriptors.",
            aemu_core::SCRIPT_CAP
        ));
    }
    if d.ports_incomplete {
        notes.push(
            "The ports list may be incomplete: the device's network table or descriptor list was cut."
                .to_owned(),
        );
    }
    if d.cut {
        notes.push("The device's answer was cut short; this is what was read.".to_owned());
    }
    notes
}

/// What the rows on show were made from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RowsKey {
    filter: ProcessFilter,
    sort: SortKey,
    tree: bool,
    expanded: BTreeSet<u32>,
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

/// Whether Kill may be offered for `pid` on this device, or why not.
fn kill_allowed(device: DeviceKind, pid: u32) -> Result<(), &'static str> {
    kill_availability(device).and_then(|()| {
        if can_kill(pid) {
            Ok(())
        } else {
            Err("This process can't be stopped.")
        }
    })
}

/// Where a "Go to" takes the Files tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoTarget {
    /// The folder of the executable, with the file selected.
    Executable,
    WorkingDir,
    Root,
    /// `/data/data/<package>` of a confirmed app.
    AppData,
}

impl GoTarget {
    fn what(self) -> &'static str {
        match self {
            GoTarget::Executable => "executable",
            GoTarget::WorkingDir => "working directory",
            GoTarget::Root => "root folder",
            GoTarget::AppData => "app data folder",
        }
    }
}

/// A folder the Files tab is to open, and the entry to select in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesJump {
    pub folder: String,
    pub select: Option<String>,
}

/// The Files jump for an exact device path: an executable's folder with
/// the file selected (a deleted one's `(deleted)` mark dropped), or the
/// folder itself.
pub fn files_jump(exact: &str, target: GoTarget) -> FilesJump {
    if target != GoTarget::Executable {
        return FilesJump {
            folder: exact.to_owned(),
            select: None,
        };
    }
    let path = exact.strip_suffix(" (deleted)").unwrap_or(exact);
    match path.rsplit_once('/') {
        Some((dir, name)) if !name.is_empty() => FilesJump {
            folder: if dir.is_empty() { "/" } else { dir }.to_owned(),
            select: Some(name.to_owned()),
        },
        _ => FilesJump {
            folder: path.to_owned(),
            select: None,
        },
    }
}

/// Why a field of the Properties window is "—".
pub fn missing_reason(device: DeviceKind, ended: bool) -> &'static str {
    if ended {
        "The process ended, or the device couldn't read it. Press Refresh."
    } else if device == DeviceKind::PlayStore {
        "Needs root: a Play Store device doesn't let the shell read this."
    } else {
        "The device didn't give this (a kernel thread has no executable, for example)."
    }
}

/// What a row's context menu can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    Properties,
    GoTo(GoTarget),
    CopyPid,
    CopyName,
    CopyCmdline,
    ShowInLogcat,
    ShowDetails,
    StopApp,
    Kill,
    SearchMemory,
}

/// Why a row menu's items are off when its process is gone (or its pid
/// now belongs to another process).
pub const PROCESS_ENDED: &str = "Process ended";

/// What a row's menu needs to know about its process.
struct MenuFacts {
    /// The process is gone, or its pid now belongs to another one: every
    /// item is off.
    ended: bool,
    verdict: Verdict,
    kill: Result<(), &'static str>,
    killing: bool,
    stopping: bool,
    /// Whether "Search memory…" can be used, or why not.
    memory: Result<(), &'static str>,
}

/// A row's context menu; returns the item picked.
fn row_menu(ui: &mut Ui, f: &MenuFacts, items: &mut MenuLog) -> Option<MenuAction> {
    let mut picked = None;
    let mut item = |ui: &mut Ui, label, allowed: Result<(), &'static str>, action| {
        let allowed = if f.ended { Err(PROCESS_ENDED) } else { allowed };
        if menu_item(ui, label, allowed, items) {
            picked = Some(action);
        }
    };
    item(ui, "Properties…", Ok(()), MenuAction::Properties);
    let app_data = match &f.verdict {
        Verdict::Verified { .. } => Ok(()),
        _ => Err("Only for a process the device confirmed as an app's."),
    };
    let go_to = ui.menu_button("Go to", |ui| {
        item(
            ui,
            "Executable",
            Ok(()),
            MenuAction::GoTo(GoTarget::Executable),
        );
        item(
            ui,
            "Working directory",
            Ok(()),
            MenuAction::GoTo(GoTarget::WorkingDir),
        );
        item(
            ui,
            "App data folder",
            app_data,
            MenuAction::GoTo(GoTarget::AppData),
        );
    });
    let copy = ui.menu_button("Copy", |ui| {
        item(ui, "PID", Ok(()), MenuAction::CopyPid);
        item(ui, "Name", Ok(()), MenuAction::CopyName);
        item(ui, "Command line", Ok(()), MenuAction::CopyCmdline);
    });
    item(ui, "Show in Logcat", Ok(()), MenuAction::ShowInLogcat);
    item(ui, "Show details", Ok(()), MenuAction::ShowDetails);
    item(
        ui,
        memsearch::MENU_LABEL,
        f.memory,
        MenuAction::SearchMemory,
    );
    ui.separator();
    let stop = match &f.verdict {
        Verdict::Verified { .. } if f.stopping => Err("The app is being stopped."),
        Verdict::Verified { .. } => Ok(()),
        Verdict::NotApp => Err("Not an app's process."),
        Verdict::Checking => Err("Checking which app this is…"),
        Verdict::Unverified => Err(UNVERIFIED),
    };
    item(ui, "Stop app…", stop, MenuAction::StopApp);
    let kill = match f.kill {
        Ok(()) if f.killing => Err("It is being stopped."),
        other => other,
    };
    item(ui, "Kill…", kill, MenuAction::Kill);
    #[cfg(test)]
    for (label, r) in [("Go to", &go_to.response), ("Copy", &copy.response)] {
        items.push(MenuItem {
            label,
            rect: r.rect,
            enabled: true,
            reason: None,
        });
    }
    #[cfg(not(test))]
    let _ = (go_to, copy);
    picked
}

/// The Properties window of one process.
#[derive(Debug, Default)]
pub struct PropsWindow {
    pub pid: u32,
    /// The listed name when it opened.
    pub name: String,
    pub props: Option<ProcessProperties>,
    pub props_failed: bool,
    /// The open files, ports, command line and package (`ProcessDetail`).
    pub detail: Option<ProcessDetail>,
    pub detail_failed: bool,
}

/// CPU milliseconds as `4.28 s` or `12 min 3.50 s`.
pub fn cpu_ms_text(ms: u64) -> String {
    let (min, rest) = (ms / 60_000, ms % 60_000);
    let secs = format!("{}.{:02} s", rest / 1000, rest % 1000 / 10);
    if min == 0 {
        secs
    } else {
        format!("{min} min {secs}")
    }
}

/// The package the device confirmed for a process listed as `listed`: only
/// when the answered command line names the same app as the list (the pid
/// may have been reused between the two).
fn confirmed_package(d: &ProcessDetail, listed: &str) -> Option<String> {
    let own = app_package(listed)?;
    let answered = d.cmdline.split(' ').next().unwrap_or_default();
    (app_package(answered) == Some(own) && d.package.as_deref() == Some(own))
        .then(|| own.to_owned())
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

/// Whether `p` matches the filter text (lower case, trimmed).
fn matches_text(p: &ProcessInfo, needle: &str, pid: Option<u32>) -> bool {
    needle.is_empty()
        || pid == Some(p.pid)
        || contains_ci(&p.name, needle)
        || contains_ci(&p.user, needle)
}

/// The order of two processes by `sort`; ties always by pid, ascending, so
/// equal rows keep their places. Unknown CPU or memory counts as least.
pub fn compare(a: &ProcessInfo, b: &ProcessInfo, sort: SortKey) -> Ordering {
    let main = match sort.column {
        ProcSort::Pid => a.pid.cmp(&b.pid),
        ProcSort::Ppid => a.ppid.cmp(&b.ppid),
        ProcSort::State => a.state.cmp(&b.state),
        ProcSort::Name => a.name.cmp(&b.name),
        ProcSort::User => a.user.cmp(&b.user),
        ProcSort::Cpu => a.cpu_tenths.cmp(&b.cpu_tenths),
        ProcSort::Memory => a.rss_kb.cmp(&b.rss_kb),
    };
    (if sort.descending {
        main.reverse()
    } else {
        main
    })
    .then(a.pid.cmp(&b.pid))
}

/// The processes of `list` as rows. Without the tree: the ones the filter
/// keeps, sorted. See [`build_tree`] for the tree.
pub fn flat_rows(list: &[ProcessInfo], sort: SortKey, filter: &ProcessFilter) -> Vec<TreeRow> {
    let forest = Forest::new(list, sort);
    let keep = forest.keep(filter, false);
    let mut rows: Vec<usize> = (0..forest.list.len())
        .filter(|&i| keep.as_ref().is_none_or(|k| k.contains(&i)))
        .collect();
    rows.sort_by(|&a, &b| compare(forest.list[a], forest.list[b], sort));
    rows.truncate(MAX_ROWS);
    rows.into_iter()
        .map(|i| TreeRow {
            pid: forest.list[i].pid,
            ..Default::default()
        })
        .collect()
}

/// The processes of `list` as a tree by parent, as rows top to bottom.
/// Siblings are sorted by `sort` (ties by pid); a process whose parent isn't
/// listed is a root; a process that is its own parent, or in a loop of
/// parents (hostile output), is cut loose as a root so every process shows
/// once. Children show only under an expanded process, except while a filter
/// is on: then the matches show with all their ancestors. At most
/// [`MAX_ROWS`] rows; depth stops growing at [`MAX_DEPTH`].
pub fn build_tree(
    list: &[ProcessInfo],
    expanded: &BTreeSet<u32>,
    sort: SortKey,
    filter: &ProcessFilter,
) -> Vec<TreeRow> {
    let forest = Forest::new(list, sort);
    let keep = forest.keep(filter, true);
    let kept = |i: usize| keep.as_ref().is_none_or(|k| k.contains(&i));
    let open_all = filter.active();
    // A kept process whose parent isn't kept is a top-level row only when no
    // ancestor is kept either: otherwise it sits under the nearest kept one.
    let kept_above = |i: usize| {
        let mut at = forest.parent[i];
        while let Some(p) = at {
            if kept(p) {
                return true;
            }
            at = forest.parent[p];
        }
        false
    };
    let mut roots: Vec<usize> = (0..forest.list.len())
        .filter(|&i| kept(i) && !kept_above(i))
        .collect();
    forest.sort(&mut roots);
    let mut rows = Vec::new();
    // Depth-first, children in order: the stack holds them reversed, each
    // with its depth, whether it is the last sibling and its rails.
    let last_root = roots.len().saturating_sub(1);
    let mut stack: Vec<(usize, u16, bool, u64)> = roots
        .into_iter()
        .enumerate()
        .rev()
        .map(|(n, i)| (i, 0, n == last_root, 0))
        .collect();
    while let Some((i, depth, last, rails)) = stack.pop() {
        if rows.len() >= MAX_ROWS {
            break;
        }
        let pid = forest.list[i].pid;
        // The kept children, with the kept ones below a hidden child
        // lifted to its place.
        let mut children: Vec<usize> = Vec::new();
        let mut below: Vec<usize> = forest.children[i].iter().rev().copied().collect();
        while let Some(c) = below.pop() {
            if kept(c) {
                children.push(c);
            } else {
                below.extend(forest.children[c].iter().rev().copied());
            }
        }
        forest.sort(&mut children);
        let open = open_all || expanded.contains(&pid);
        rows.push(TreeRow {
            pid,
            depth,
            has_children: !children.is_empty(),
            expanded: open,
            last,
            rails,
            children: u32::try_from(children.len()).unwrap_or(u32::MAX),
        });
        if open {
            let next = (depth + 1).min(MAX_DEPTH);
            // The children's rails: this row's, and its own level's when it
            // has later siblings (a root's level has no guide).
            let own = match depth.checked_sub(1) {
                Some(level) if !last => 1u64.checked_shl(u32::from(level)).unwrap_or(0),
                _ => 0,
            };
            let below = rails | own;
            let end = children.len().saturating_sub(1);
            stack.extend(
                children
                    .into_iter()
                    .enumerate()
                    .rev()
                    .map(|(n, c)| (c, next, n == end, below)),
            );
        }
    }
    rows
}

/// The processes with their parents and children, loops cut.
struct Forest<'a> {
    /// The processes, each pid once (later duplicates are left out).
    list: Vec<&'a ProcessInfo>,
    /// Index of each process's parent in `list`.
    parent: Vec<Option<usize>>,
    /// Indices of each process's children, sorted.
    children: Vec<Vec<usize>>,
    sort: SortKey,
}

impl<'a> Forest<'a> {
    fn new(all: &'a [ProcessInfo], sort: SortKey) -> Forest<'a> {
        let mut index: HashMap<u32, usize> = HashMap::new();
        let mut list = Vec::new();
        for p in all {
            if let std::collections::hash_map::Entry::Vacant(e) = index.entry(p.pid) {
                e.insert(list.len());
                list.push(p);
            }
        }
        let mut parent: Vec<Option<usize>> = list
            .iter()
            .map(|p| {
                (p.ppid != p.pid)
                    .then(|| index.get(&p.ppid).copied())
                    .flatten()
            })
            .collect();
        cut_loops(&mut parent);
        let mut children = vec![Vec::new(); list.len()];
        for (i, p) in parent.iter().enumerate() {
            if let Some(p) = p {
                children[*p].push(i);
            }
        }
        let mut forest = Forest {
            list,
            parent,
            children,
            sort,
        };
        let mut children = std::mem::take(&mut forest.children);
        for c in &mut children {
            forest.sort(c);
        }
        forest.children = children;
        forest
    }

    fn sort(&self, rows: &mut [usize]) {
        rows.sort_by(|&a, &b| compare(self.list[a], self.list[b], self.sort));
    }

    /// The processes the filter keeps (`None`: all of them). The app filter
    /// keeps the app's processes and everything they started; the text keeps
    /// its matches among those, and in a tree (`ancestors`) their parents up
    /// to the top of what the app filter keeps.
    fn keep(&self, filter: &ProcessFilter, ancestors: bool) -> Option<HashSet<usize>> {
        if !filter.active() {
            return None;
        }
        let base: Option<HashSet<usize>> = filter.app.as_deref().map(|package| {
            let mut set = HashSet::new();
            let mut stack: Vec<usize> = (0..self.list.len())
                .filter(|&i| app_package(&self.list[i].name) == Some(package))
                .collect();
            while let Some(i) = stack.pop() {
                if set.insert(i) {
                    stack.extend(self.children[i].iter().copied());
                }
            }
            set
        });
        let in_base = |i: usize| base.as_ref().is_none_or(|b| b.contains(&i));
        let needle = filter.text.trim().to_lowercase();
        let pid = needle.parse::<u32>().ok();
        let mut keep = HashSet::new();
        for i in 0..self.list.len() {
            if !in_base(i) || !matches_text(self.list[i], &needle, pid) {
                continue;
            }
            if filter.hide_root && is_root(self.list[i]) {
                continue;
            }
            keep.insert(i);
            if ancestors {
                let mut at = self.parent[i];
                while let Some(p) = at.filter(|&p| in_base(p)) {
                    if filter.hide_root && is_root(self.list[p]) {
                        // Hidden: the way up goes on past it.
                        at = self.parent[p];
                        continue;
                    }
                    if !keep.insert(p) {
                        break;
                    }
                    at = self.parent[p];
                }
            }
        }
        Some(keep)
    }
}

/// Cuts every loop of parents: a process whose chain of parents comes back
/// to itself becomes a root. Afterwards every chain ends at a root.
fn cut_loops(parent: &mut [Option<usize>]) {
    // 0: not seen; 1: on the chain being walked; 2: known to end at a root.
    let mut state = vec![0u8; parent.len()];
    let mut chain = Vec::new();
    for start in 0..parent.len() {
        let mut at = Some(start);
        while let Some(i) = at {
            match state[i] {
                2 => break,
                1 => {
                    // Back on the chain: `i` closes a loop.
                    parent[i] = None;
                    break;
                }
                _ => {
                    state[i] = 1;
                    chain.push(i);
                    at = parent[i];
                }
            }
        }
        for i in chain.drain(..) {
            state[i] = 2;
        }
    }
}

impl ProcessesView {
    /// The choices kept for the device (see `aemu_core::ui_state`).
    pub fn ui_state(&self) -> aemu_core::ProcessesUi {
        aemu_core::ProcessesUi {
            filter: Some(self.filter.clone()),
            sort: Some(format!("{:?}", self.sort)),
            descending: Some(self.descending),
            tree: Some(self.tree),
            this_app_only: Some(self.this_app_only),
            hide_root: Some(self.hide_root),
        }
    }

    /// Takes back the kept choices (the window opens); an unknown sort
    /// stays the default.
    pub fn restore_ui(&mut self, s: &aemu_core::ProcessesUi) {
        if let Some(f) = &s.filter {
            self.filter.clone_from(f);
        }
        if let Some(sort) = super::named(&ProcSort::ALL, s.sort.as_deref()) {
            self.sort = sort;
        }
        if let Some(d) = s.descending {
            self.descending = d;
        }
        if let Some(t) = s.tree {
            self.set_tree(t);
        }
        if let Some(only) = s.this_app_only {
            self.this_app_only = only;
        }
        if let Some(hide) = s.hide_root {
            self.hide_root = hide;
        }
    }

    fn sort_key(&self) -> SortKey {
        SortKey {
            column: self.sort,
            descending: self.descending,
        }
    }

    /// The filter in force: the text, and the app when "This app only" is
    /// ticked and there is an app context.
    pub fn process_filter(&self) -> ProcessFilter {
        ProcessFilter {
            text: self.filter.clone(),
            app: self.app_context.clone().filter(|_| self.this_app_only),
            hide_root: self.hide_root,
        }
    }

    fn make_rows(&self) -> Vec<TreeRow> {
        let filter = self.process_filter();
        if self.tree {
            build_tree(&self.list, &self.expanded, self.sort_key(), &filter)
        } else {
            flat_rows(&self.list, self.sort_key(), &filter)
        }
    }

    /// The processes shown, in order.
    #[cfg(test)]
    pub fn visible(&self) -> Vec<&ProcessInfo> {
        self.make_rows()
            .into_iter()
            .filter_map(|r| self.list.iter().find(|p| p.pid == r.pid))
            .collect()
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
        // The pids of a pane belong to the device before the snapshot.
        self.close_detail();
        self.menu_for = None;
        self.props_window = None;
        self.pending_goto = None;
        self.pending_copy = None;
        self.checked.clear();
        self.check_pending = None;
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
        // What was checked is about listed pids only (the map never grows
        // past the list).
        self.checked
            .retain(|pid, _| list.iter().any(|p| p.pid == *pid));
        self.deferred = None;
        self.rows_hl
            .refresh((), list.iter().map(listed_row).collect());
        self.list = list;
        self.loaded = true;
        self.failed = false;
        self.shown_for = None;
        self.seed();
    }

    /// The list failed (`ToolUpdate::ProcessesFailed`): stop waiting for it
    /// and stop asking again until Refresh.
    pub fn list_failed(&mut self) {
        self.pending = false;
        self.loaded = true;
        self.failed = true;
    }

    /// Opens the detail pane for `pid` and asks the device about it.
    pub fn open_detail(&mut self, id: &str, pid: u32, out: &mut Vec<Command>) {
        self.detail_for = Some(pid);
        self.detail = None;
        self.detail_failed = false;
        // The check of the same process in flight answers for the pane too.
        if self.check_pending != Some(pid) {
            out.push(Command::Tool {
                id: id.to_string(),
                cmd: ToolCommand::ProcessDetail(pid),
            });
        }
    }

    /// Asks the device which app the selected process belongs to (once, and
    /// again when the name at the pid changed), for the Stop app button.
    fn request_check(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.check_pending.is_some() {
            return;
        }
        let Some(p) = self.selected() else {
            return;
        };
        if self.verdict(p) != Verdict::Checking {
            return;
        }
        let pid = p.pid;
        self.check_pending = Some(pid);
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::ProcessDetail(pid),
        });
    }

    /// Keeps what the device said about the app of a listed process.
    fn record_check(&mut self, d: &ProcessDetail) {
        if self.check_pending == Some(d.pid) {
            self.check_pending = None;
        }
        if let Some(p) = self.list.iter().find(|p| p.pid == d.pid) {
            self.checked.insert(
                d.pid,
                Check {
                    name: p.name.clone(),
                    package: confirmed_package(d, &p.name),
                    uid: d.uid,
                    cmdline: Some(d.cmdline.clone()),
                },
            );
        }
    }

    /// Whether Stop app may be offered for `p`: only for the package the
    /// device confirmed for the process's uid, never for a name the process
    /// gave itself.
    pub fn verdict(&self, p: &ProcessInfo) -> Verdict {
        verdict_of(&self.checked, p)
    }

    /// Closes the detail pane; an answer that comes later is ignored.
    pub fn close_detail(&mut self) {
        self.detail_for = None;
        self.detail = None;
        self.detail_failed = false;
    }

    /// The device's answer; ignored unless it is for the open pane.
    pub fn set_detail(&mut self, detail: ProcessDetail) {
        self.record_check(&detail);
        if self.pending_copy == Some(detail.pid) {
            self.pending_copy = None;
            self.copy_out = Some(detail.cmdline.clone());
        }
        if let Some(w) = self.props_window.as_mut().filter(|w| w.pid == detail.pid) {
            w.detail_failed = false;
            w.detail = Some(detail.clone());
        }
        if self.detail_for == Some(detail.pid) {
            self.detail_failed = false;
            self.detail = Some(detail);
        }
    }

    /// Reading process `pid` failed (ignored unless its pane is open).
    pub fn detail_error(&mut self, pid: u32) {
        if self.check_pending == Some(pid) {
            self.check_pending = None;
            if let Some(p) = self.list.iter().find(|p| p.pid == pid) {
                let name = p.name.clone();
                self.checked.insert(
                    pid,
                    Check {
                        name,
                        package: None,
                        uid: None,
                        cmdline: None,
                    },
                );
            }
        }
        if self.detail_for == Some(pid) {
            self.detail = None;
            self.detail_failed = true;
        }
        if self.pending_copy == Some(pid) {
            self.pending_copy = None;
            self.notice = Some(UserError {
                title: format!("Couldn't read the command line of process {pid}"),
                next_step: "It may have ended. Refresh the list.".into(),
                details: String::new(),
            });
        }
        if let Some(w) = self.props_window.as_mut().filter(|w| w.pid == pid) {
            w.detail = None;
            w.detail_failed = true;
        }
    }

    /// Opens the Properties window of `pid` (closing another one) and asks
    /// the device for its properties and its detail.
    pub fn open_properties(&mut self, id: &str, pid: u32, out: &mut Vec<Command>) {
        let name = self
            .list
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        self.props_window = Some(PropsWindow {
            pid,
            name,
            ..Default::default()
        });
        self.ask_properties(id, pid, out);
    }

    /// Asks for what the Properties window of `pid` shows.
    fn ask_properties(&mut self, id: &str, pid: u32, out: &mut Vec<Command>) {
        let tool = |cmd| Command::Tool {
            id: id.to_string(),
            cmd,
        };
        out.push(tool(ToolCommand::ProcessProperties(pid)));
        // The check of the same process in flight answers for it too.
        if self.check_pending != Some(pid) {
            out.push(tool(ToolCommand::ProcessDetail(pid)));
        }
    }

    /// The device's properties of a process: for the window, and for a Go to
    /// that waited for them.
    pub fn set_properties(&mut self, props: ProcessProperties) {
        if let Some((pid, target, device)) = self.pending_goto
            && pid == props.pid
        {
            self.pending_goto = None;
            self.jump_from(&props, target, device);
        }
        if let Some(w) = self.props_window.as_mut().filter(|w| w.pid == props.pid) {
            w.props_failed = false;
            w.props = Some(props);
        }
    }

    /// Reading the properties of `pid` failed: the window says so; a Go to
    /// that waited tells why.
    pub fn properties_error(&mut self, pid: u32, error: UserError) {
        if self.pending_goto.is_some_and(|(p, _, _)| p == pid) {
            self.pending_goto = None;
            self.notice = Some(error);
        }
        if let Some(w) = self.props_window.as_mut().filter(|w| w.pid == pid) {
            w.props = None;
            w.props_failed = true;
        }
    }

    /// Goes to a place of process `pid` in the Files tab: at once when its
    /// properties are at hand, else once the device answered.
    pub fn go_to(
        &mut self,
        id: &str,
        pid: u32,
        target: GoTarget,
        device: DeviceKind,
        out: &mut Vec<Command>,
    ) {
        if target == GoTarget::AppData {
            let verdict = self
                .list
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| self.verdict(p));
            match verdict {
                Some(Verdict::Verified { package, .. }) if valid_package_name(&package) => {
                    self.open_in_files = Some(FilesJump {
                        folder: format!("/data/data/{package}"),
                        select: None,
                    });
                }
                _ => {
                    self.notice = Some(UserError {
                        title: format!("Process {pid} isn't a confirmed app's"),
                        next_step: "Only an app's own process has an app data folder.".into(),
                        details: String::new(),
                    });
                }
            }
            return;
        }
        let known = self
            .props_window
            .as_ref()
            .filter(|w| w.pid == pid)
            .and_then(|w| w.props.clone());
        match known {
            Some(props) => self.jump_from(&props, target, device),
            None => {
                self.pending_goto = Some((pid, target, device));
                out.push(Command::Tool {
                    id: id.to_string(),
                    cmd: ToolCommand::ProcessProperties(pid),
                });
            }
        }
    }

    /// The Files jump to `target` of a process whose properties are known,
    /// or a notice saying why there is none.
    fn jump_from(&mut self, props: &ProcessProperties, target: GoTarget, device: DeviceKind) {
        let pid = props.pid;
        let path = match target {
            GoTarget::Executable => props.exe.as_ref(),
            GoTarget::WorkingDir => props.cwd.as_ref(),
            GoTarget::Root => props.root.as_ref(),
            GoTarget::AppData => None,
        };
        let what = target.what();
        match path {
            None => {
                self.notice = Some(UserError {
                    title: format!("Couldn't read the {what} of process {pid}"),
                    next_step: missing_reason(device, false).into(),
                    details: String::new(),
                });
            }
            Some(p) => match &p.exact {
                Some(exact) => self.open_in_files = Some(files_jump(exact, target)),
                None => {
                    self.notice = Some(UserError {
                        title: format!("The {what} of process {pid} can't be opened"),
                        next_step: "Its path isn't a plain absolute path.".into(),
                        details: truncate(&p.shown, 200),
                    });
                }
            },
        }
    }

    /// Carries out a row menu's item for process `pid`.
    fn act(
        &mut self,
        id: &str,
        pid: u32,
        action: MenuAction,
        device: DeviceKind,
        out: &mut Vec<Command>,
    ) {
        let listed = self.list.iter().find(|p| p.pid == pid).cloned();
        match action {
            MenuAction::Properties => self.open_properties(id, pid, out),
            MenuAction::GoTo(target) => self.go_to(id, pid, target, device, out),
            MenuAction::CopyPid => self.copy_out = Some(pid.to_string()),
            MenuAction::CopyName => self.copy_out = listed.map(|p| p.name),
            MenuAction::CopyCmdline => {
                let known = listed.as_ref().and_then(|p| {
                    self.checked
                        .get(&pid)
                        .filter(|c| c.name == p.name)
                        .and_then(|c| c.cmdline.clone())
                });
                match known {
                    Some(cmdline) => self.copy_out = Some(cmdline),
                    None => {
                        self.pending_copy = Some(pid);
                        out.push(Command::Tool {
                            id: id.to_string(),
                            cmd: ToolCommand::ProcessDetail(pid),
                        });
                    }
                }
            }
            MenuAction::ShowInLogcat => self.jump_to_log = Some(pid),
            MenuAction::ShowDetails => {
                self.selected_pid = Some(pid);
                self.open_detail(id, pid, out);
            }
            MenuAction::StopApp => {
                if let Some(Verdict::Verified { package, uid }) = listed.map(|p| self.verdict(&p)) {
                    self.confirm_kill = None;
                    self.confirm_stop = Some(package);
                    self.confirm_stop_uid = uid;
                }
            }
            MenuAction::SearchMemory => {
                if let Some(p) = listed
                    && memsearch::search_availability(device, &p, self.memory_reason()).is_ok()
                {
                    self.search_memory = Some((pid, p.name));
                }
            }
            MenuAction::Kill => {
                if let Some(p) = listed
                    && kill_allowed(device, pid).is_ok()
                {
                    self.confirm_stop = None;
                    self.confirm_kill = Some((pid, p.name));
                }
            }
        }
    }

    /// Whether Frida can run a memory search now.
    fn memory_reason(&self) -> Result<(), &'static str> {
        self.memory_frida.map_or(Ok(()), Err)
    }

    /// The device stopped: what was listed is gone.
    pub fn device_stopped(&mut self) {
        self.rows_hl.device_stopped();
        *self = ProcessesView {
            filter: std::mem::take(&mut self.filter),
            sort: self.sort,
            descending: self.descending,
            tree: self.tree,
            this_app_only: self.this_app_only,
            hide_root: self.hide_root,
            // The matches stay: their processes show as gone.
            rows_hl: std::mem::take(&mut self.rows_hl),
            marks: std::mem::take(&mut self.marks),
            ..Default::default()
        };
    }

    /// The highlight words to mark and list with.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        self.rows_hl.set_highlighter(hl);
    }

    /// Whether the list has the process `pid` named `name` (a jump's
    /// process hasn't ended, and its pid isn't another's now).
    pub fn has_process(&self, pid: u32, name: &str) -> bool {
        self.list
            .iter()
            .any(|p| p.pid == pid && highlights::same_name(&p.name, name))
    }

    /// Selects the row of process `pid` and scrolls to it (a jump): the
    /// tree opens down to it, and a filter that hides it is cleared. False
    /// when the list doesn't have it or can't show it.
    pub fn select_pid(&mut self, pid: u32) -> bool {
        let parent: HashMap<u32, u32> = self.list.iter().map(|p| (p.pid, p.ppid)).collect();
        if !parent.contains_key(&pid) {
            return false;
        }
        if self.tree {
            // Every listed ancestor opens (a loop ends the walk).
            let mut at = pid;
            for _ in 0..parent.len() {
                match parent.get(&at) {
                    Some(&up) if up != at && parent.contains_key(&up) => {
                        self.expanded.insert(up);
                        at = up;
                    }
                    _ => break,
                }
            }
        }
        if !self.rows().iter().any(|r| r.pid == pid) {
            self.filter.clear();
            self.this_app_only = false;
            self.hide_root = false;
        }
        let Some(row) = self.rows().iter().position(|r| r.pid == pid) else {
            return false;
        };
        self.select_row(row);
        true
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

    /// The rows to draw, made again only when the list, filter, sort, tree
    /// or expanded processes changed.
    fn rows(&mut self) -> &[TreeRow] {
        let key = RowsKey {
            filter: self.process_filter(),
            sort: self.sort_key(),
            tree: self.tree,
            expanded: if self.tree {
                self.expanded.clone()
            } else {
                BTreeSet::new()
            },
        };
        if self.shown_for.as_ref() != Some(&key) {
            self.hidden_roots = if key.filter.hide_root {
                let shown = ProcessFilter {
                    hide_root: false,
                    ..key.filter.clone()
                };
                let forest = Forest::new(&self.list, key.sort);
                let keep = forest.keep(&shown, false);
                (0..forest.list.len())
                    .filter(|&i| keep.as_ref().is_none_or(|k| k.contains(&i)))
                    .filter(|&i| is_root(forest.list[i]))
                    .count()
            } else {
                0
            };
            self.shown = self.make_rows();
            self.shown_for = Some(key);
        }
        &self.shown
    }

    /// Turns the tree on or off. The first time it shows a list, every
    /// process with children starts expanded (also when the list arrives
    /// after Tree was turned on).
    pub fn set_tree(&mut self, on: bool) {
        self.tree = on;
        self.seed();
    }

    /// Expands every process with children, once.
    fn seed(&mut self) {
        if !self.tree || self.seeded || self.list.is_empty() {
            return;
        }
        let parents: HashSet<u32> = self.list.iter().map(|p| p.ppid).collect();
        self.expanded.extend(
            self.list
                .iter()
                .map(|p| p.pid)
                .filter(|pid| parents.contains(pid)),
        );
        self.seeded = true;
    }

    /// Expands every process with children (Expand all).
    pub fn expand_all(&mut self) {
        let parents: HashSet<u32> = self.list.iter().map(|p| p.ppid).collect();
        self.expanded = self
            .list
            .iter()
            .map(|p| p.pid)
            .filter(|pid| *pid != 0 && parents.contains(pid))
            .collect();
    }

    /// ← and → in the tree: ← collapses the selected row, or else goes to
    /// its parent; → expands it, or else goes to its first child.
    fn tree_key(&mut self, right: bool) {
        let Some(at) = self
            .selected_pid
            .and_then(|pid| self.shown.iter().position(|r| r.pid == pid))
        else {
            return;
        };
        let r = self.shown[at];
        if right {
            if r.has_children && !r.expanded {
                self.expanded.insert(r.pid);
            } else if r.has_children && self.shown.get(at + 1).is_some_and(|c| c.depth > r.depth) {
                self.select_row(at + 1);
            }
        } else if r.has_children && r.expanded {
            self.expanded.remove(&r.pid);
        } else if let Some(parent) = self.shown[..at].iter().rposition(|p| p.depth < r.depth) {
            self.select_row(parent);
        }
    }

    /// Selects shown row `row` as a key move does, and scrolls it into view.
    fn select_row(&mut self, row: usize) {
        let Some(r) = self.shown.get(row) else {
            return;
        };
        self.selected_pid = Some(r.pid);
        self.nav.restore([row].into(), Some(row), Some(row));
        self.nav.reveal = true;
    }

    /// Expands or collapses the children of `pid`.
    pub fn toggle(&mut self, pid: u32) {
        if !self.expanded.remove(&pid) {
            self.expanded.insert(pid);
        }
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
        // A copy whose text arrived from the device since the last pass.
        if let Some(text) = self.copy_out.take() {
            ui.ctx().copy_text(text);
        }
        if self.auto_due(now) {
            self.request(id, now, out);
        }
        if !self.failed && !self.pending {
            let next = self.last_request.map_or(0.0, |t| t + PROCESS_REFRESH - now);
            ui.ctx()
                .request_repaint_after(Duration::from_secs_f64(next.max(0.05)));
        }
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.filter)
                    .id(filter_id(id))
                    .hint_text("Filter by name, user or pid")
                    .char_limit(255)
                    .desired_width(200.0),
            );
            if ui.button("Refresh").clicked() {
                self.request(id, now, out);
            }
            let mut tree = self.tree;
            if ui
                .toggle_value(&mut tree, "Tree")
                .on_hover_text("Show each process under the one that started it")
                .changed()
            {
                self.set_tree(tree);
            }
            #[cfg(test)]
            self.toolbar.clear();
            if self.tree {
                let b = ui
                    .button("Expand all")
                    .on_hover_text("Show every process's children");
                #[cfg(test)]
                self.toolbar.push(("Expand all", b.rect));
                if b.clicked() {
                    self.expand_all();
                }
                let b = ui
                    .button("Collapse all")
                    .on_hover_text("Show only the processes at the top");
                #[cfg(test)]
                self.toolbar.push(("Collapse all", b.rect));
                if b.clicked() {
                    self.expanded.clear();
                }
            }
            ui.checkbox(&mut self.hide_root, "Hide root");
            let has_context = self.app_context.is_some();
            let mut only = self.this_app_only && has_context;
            let response =
                ui.add_enabled(has_context, egui::Checkbox::new(&mut only, "This app only"));
            if has_context {
                if response.changed() {
                    self.this_app_only = only;
                }
            } else {
                response.on_disabled_hover_text(PICK_AN_APP);
            }
        });
        let note = if self.hide_root {
            format!(
                "Hides processes run by root (uid 0): {} hidden",
                self.hidden_roots
            )
        } else {
            "Hide root leaves out the processes run by root (uid 0).".to_string()
        };
        ui.label(egui::RichText::new(note).small().weak());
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
            let uid = self.confirm_stop_uid;
            ui.horizontal_wrapped(|ui| {
                let what = match uid {
                    Some(uid) => format!("Stop {} (uid {uid})?", truncate(&package, 40)),
                    None => format!("Stop {}?", truncate(&package, 40)),
                };
                ui.add(Label::new(what).truncate());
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
        self.rows();
        // One answer to "which columns fit" for the count line and the table.
        let fit = table::fit(ui, &COLUMNS);
        self.request_check(id, out);
        self.action_bar(ui, device, busy);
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
            self.hovered = false;
            return;
        }
        let total = self.shown.len();
        // The selection follows the process, not the row.
        self.nav.selected = self
            .selected_pid
            .and_then(|pid| self.shown.iter().position(|r| r.pid == pid));
        let before = self.nav.selected;
        // The first Escape closes the pane; the next gives the keyboard back.
        if self.detail_for.is_some()
            && self.nav.focused
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.close_detail();
        }
        if self.tree && self.nav.focused {
            let (left, right) = ui.input_mut(|i| {
                (
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowLeft),
                    i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowRight),
                )
            });
            if left || right {
                self.tree_key(right);
            }
        }
        let keys = ui.input_mut(|i| self.nav.take_keys(i, total, 8));
        if self.nav.selected != before {
            self.selected_pid = self.nav.selected.map(|i| self.shown[i].pid);
        }
        let count = if self.has_deferred() {
            format!("{total} processes · updating paused while you point at the list")
        } else {
            format!("{total} processes")
        };
        let count = match table::hidden_sort_hint(&COLUMNS, &fit.visible, self.sort.column()) {
            Some(hint) => format!("{count} · {hint}"),
            None => count,
        };
        muted(ui, count);
        let tree = self.tree;
        let index: HashMap<u32, usize> = self
            .list
            .iter()
            .enumerate()
            .map(|(i, p)| (p.pid, i))
            .rev()
            .collect();
        let sort = self.sort.column();
        let spec = Spec {
            id: Id::unique(("processes-table", id, self.tree)),
            columns: &COLUMNS,
            fit: &fit,
            sort: Some((sort, self.descending)),
            rows: total,
            keyboard: self.nav.focused,
            scroll_top: false,
            scroll_bottom: false,
            scroll_row: None,
        };
        let (list, shown) = (&self.list, &self.shown);
        let mut toggled = None;
        // The row under the pointer (or else the selected one) lights up its
        // parent's row and its children's guides.
        let focus = self
            .hover_pid
            .or(self.selected_pid)
            .and_then(|pid| shown.iter().find(|r| r.pid == pid))
            .map(|r| (r.pid, r.depth));
        let look = TreeLook {
            tree,
            focus,
            focus_parent: focus
                .filter(|(_, depth)| *depth > 0)
                .and_then(|(pid, _)| index.get(&pid))
                .map(|&i| list[i].ppid),
        };
        let parent_of = |pid: u32| index.get(&pid).map(|&i| list[i].ppid);
        #[cfg(test)]
        let mut chevrons = Vec::new();
        // The pane takes the bottom of the tab; the table keeps the rest.
        let pane_height = self.detail_for.map(|_| pane_height(ui.available_height()));
        let table_room = vec2(
            ui.available_width(),
            (ui.available_height() - pane_height.map_or(0.0, |h| h + ui.spacing().item_spacing.y))
                .max(60.0),
        );
        let checked = &self.checked;
        let memory_frida = self.memory_reason();
        let hl = Arc::clone(self.rows_hl.hl());
        let marks = &mut self.marks;
        let mut picked = None;
        // The menu acts on the process it was opened on, wherever its row
        // moves; a right click this pass opens a new one.
        let fresh = ui.input(|i| i.pointer.button_clicked(egui::PointerButton::Secondary));
        let menu_for = self.menu_for.clone();
        let mut opened: Option<(usize, u32, String)> = None;
        let mut items = MenuLog::default();
        let mut menu = |ui: &mut Ui, row: usize| {
            let target = match &menu_for {
                Some((r, pid, name)) if *r == row && !fresh => Some((*pid, name.clone())),
                _ => shown
                    .get(row)
                    .and_then(|r| index.get(&r.pid))
                    .map(|&i| (list[i].pid, list[i].name.clone())),
            };
            let Some((pid, name)) = target else {
                return;
            };
            #[cfg(test)]
            items.clear();
            // Still listed under the same name, or ended (pid reused).
            let listed = index
                .get(&pid)
                .map(|&i| &list[i])
                .filter(|p| p.name == name);
            let facts = MenuFacts {
                ended: listed.is_none(),
                verdict: listed.map_or(Verdict::NotApp, |p| verdict_of(checked, p)),
                kill: kill_allowed(device, pid),
                killing: busy.is(&aemu_core::keys::kill(pid)),
                stopping: app_package(&name).is_some_and(|a| busy.is(&aemu_core::keys::app(a))),
                memory: listed.map_or(Ok(()), |p| {
                    memsearch::search_availability(device, p, memory_frida)
                }),
            };
            if let Some(action) = row_menu(ui, &facts, &mut items) {
                picked = Some((pid, action));
            }
            opened = Some((row, pid, name));
        };
        let t = ui
            .allocate_ui(table_room, |ui| {
                table::show_with_menu(
                    ui,
                    &spec,
                    &mut self.nav,
                    |ui, row, col| {
                        let r = shown[row];
                        let Some(p) = index.get(&r.pid).map(|&i| &list[i]) else {
                            return;
                        };
                        let accent = if tree {
                            accent_level(r.pid, r.depth, look.focus, &parent_of)
                        } else {
                            None
                        };
                        let chevron = process_cell(
                            ui,
                            p,
                            &r,
                            &look,
                            accent,
                            (&mut *marks, &hl),
                            ProcSort::ALL[col],
                        );
                        if let Some(c) = chevron {
                            #[cfg(test)]
                            chevrons.push((r.pid, c.rect));
                            if c.clicked() {
                                toggled = Some(r.pid);
                            }
                        }
                    },
                    |_, _| None::<String>,
                    Some(&mut menu),
                )
            })
            .inner;
        #[cfg(test)]
        if !items.is_empty() {
            self.menu_items = items;
        }
        #[cfg(test)]
        {
            self.chevrons = chevrons;
        }
        // An open row menu holds new lists back, as the pointer on the table
        // does, so its rows don't move under it.
        self.hovered = t.hovered || opened.is_some();
        self.menu_for = opened;
        let hover_pid = t
            .hovered_row
            .and_then(|row| self.shown.get(row))
            .map(|r| r.pid);
        if hover_pid != self.hover_pid {
            self.hover_pid = hover_pid;
            ui.ctx().request_repaint();
        }
        // A right click selects the row its menu is about, and the menu
        // keeps that process.
        if let Some(row) = t.secondary_clicked {
            self.nav.click(row, egui::Modifiers::NONE);
            self.selected_pid = self.shown.get(row).map(|r| r.pid);
            self.menu_for = self
                .shown
                .get(row)
                .and_then(|r| self.list.iter().find(|p| p.pid == r.pid))
                .map(|p| (row, p.pid, p.name.clone()));
        }
        if let Some((pid, action)) = picked {
            self.act(id, pid, action, device, out);
        }
        if let Some(text) = self.copy_out.take() {
            // A host copy, as everywhere else in the app.
            ui.ctx().copy_text(text);
        }
        if let Some(pid) = toggled {
            self.toggle(pid);
        }
        if let Some(i) = t.header_clicked {
            self.click_column(ProcSort::ALL[i]);
        }
        if let Some((row, _)) = t.clicked {
            self.nav.click(row, egui::Modifiers::NONE);
            self.selected_pid = self.shown.get(row).map(|r| r.pid);
        }
        let open = if keys.activate {
            self.selected_pid
        } else {
            t.double_clicked
                .and_then(|row| self.shown.get(row).map(|r| r.pid))
        };
        focus_ring(ui, t.rect, self.nav.focused);
        #[cfg(test)]
        {
            self.last_table = Some(t);
        }
        if let Some(pid) = open {
            self.selected_pid = Some(pid);
            self.open_detail(id, pid, out);
        }
        if let Some(height) = pane_height {
            self.detail_pane(ui, id, device, busy, height, out);
        }
    }

    /// The pane under the table: what the open process has open, and the
    /// buttons that act on it. Everything in it came from the device and is
    /// plain text.
    fn detail_pane(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        busy: &Busy,
        height: f32,
        out: &mut Vec<Command>,
    ) {
        let Some(pid) = self.detail_for else {
            return;
        };
        #[cfg(test)]
        self.pane_buttons.clear();
        let palette = crate::theme::palette_of(ui);
        let name = self
            .list
            .iter()
            .find(|p| p.pid == pid)
            .map(|p| p.name.clone());
        // Stop app only for the package the device confirmed for the uid,
        // and only when it is the listed process's own.
        let package = match (&self.detail, &name) {
            (Some(d), Some(n)) => confirmed_package(d, n),
            _ => None,
        };
        let uid = self.detail.as_ref().and_then(|d| d.uid);
        let (mut jump, mut kill, mut stop, mut refresh, mut close) =
            (false, false, None, false, false);
        let margin = 8.0;
        let width = ui.available_width();
        let frame = egui::Frame::new()
            .fill(palette.elevated)
            .stroke(egui::Stroke::new(1.0, palette.border))
            .corner_radius(8)
            .inner_margin(margin)
            .show(ui, |ui| {
                ui.set_width(width - 2.0 * margin - 2.0);
                ui.set_height(height - 2.0 * margin - 2.0);
                let title = match &name {
                    Some(n) => format!("Process {pid} · {}", truncate(n, NAME_LIMIT)),
                    None => format!("Process {pid} (no longer listed)"),
                };
                ui.add(Label::new(RichText::new(title).strong()).truncate());
                #[cfg(test)]
                let mut buttons = Vec::new();
                ui.horizontal_wrapped(|ui| {
                    let b = ui
                        .button("Logcat for this PID")
                        .on_hover_text("Opens Logcat showing only this process's lines");
                    #[cfg(test)]
                    buttons.push(("Logcat for this PID", b.rect));
                    jump = b.clicked();
                    if let Some(p) = &package {
                        let working = busy.is(&aemu_core::keys::app(p));
                        let b = ui
                            .add_enabled(!working, Button::new("Stop app…"))
                            .on_hover_text("Force-stops the whole app (asks first)");
                        #[cfg(test)]
                        buttons.push(("Stop app", b.rect));
                        if b.clicked() {
                            stop = Some((p.clone(), uid));
                        }
                    }
                    let allowed = kill_availability(device).and_then(|()| {
                        if can_kill(pid) {
                            Ok(())
                        } else {
                            Err("This process can't be stopped.")
                        }
                    });
                    let busy_kill = busy.is(&aemu_core::keys::kill(pid));
                    let listed = name.is_some();
                    let b = ui.add_enabled(
                        allowed.is_ok() && !busy_kill && listed,
                        Button::new("Kill…"),
                    );
                    #[cfg(test)]
                    buttons.push(("Kill", b.rect));
                    let allowed = if listed {
                        allowed
                    } else {
                        Err("This process is no longer listed.")
                    };
                    match allowed {
                        Err(reason) => {
                            b.on_disabled_hover_text(reason);
                        }
                        Ok(()) => {
                            kill = b.on_hover_text("Ends the process (asks first)").clicked();
                        }
                    }
                    let b = ui.button("Refresh");
                    #[cfg(test)]
                    buttons.push(("Refresh", b.rect));
                    refresh = b.clicked();
                    let b = ui.button("Close").on_hover_text("Close the details (Esc)");
                    #[cfg(test)]
                    buttons.push(("Close", b.rect));
                    close = b.clicked();
                });
                #[cfg(test)]
                {
                    self.pane_buttons = buttons;
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("process-detail", id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.detail_body(ui));
            });
        #[cfg(test)]
        {
            self.pane = Some(frame.response.rect);
        }
        #[cfg(not(test))]
        let _ = frame;
        if kill {
            self.confirm_stop = None;
            self.confirm_kill = Some((pid, name.unwrap_or_default()));
        }
        if let Some((package, uid)) = stop {
            self.confirm_kill = None;
            self.confirm_stop = Some(package);
            self.confirm_stop_uid = uid;
        }
        if jump {
            self.jump_to_log = Some(pid);
        }
        if refresh {
            self.open_detail(id, pid, out);
        }
        if close {
            self.close_detail();
        }
    }

    /// The fields of the open pane (or what it waits for).
    fn detail_body(&self, ui: &mut Ui) {
        if self.detail_failed {
            muted(
                ui,
                "This process couldn't be read. It may have ended; press Refresh.",
            );
            return;
        }
        let Some(d) = &self.detail else {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Reading the process…");
            });
            return;
        };
        let field = |ui: &mut Ui, label: &str, value: &str| {
            ui.horizontal_wrapped(|ui| {
                muted(ui, label);
                ui.add(Label::new(mono(value)).wrap());
            });
        };
        let none = "—";
        field(
            ui,
            "Command line",
            if d.cmdline.is_empty() {
                none
            } else {
                &d.cmdline
            },
        );
        let uid = d.uid.map_or_else(|| none.to_owned(), |u| u.to_string());
        field(ui, "User ID", &uid);
        if let Some(package) = &d.package {
            field(ui, "Package", package);
        } else if let Some(claimed) = &d.claimed_package {
            let warn = crate::theme::palette_of(ui).warn_text;
            ui.add(
                Label::new(
                    RichText::new(format!("Claims to be {claimed} — not this process's app"))
                        .color(warn),
                )
                .wrap(),
            );
        } else {
            field(ui, "Package", none);
        }
        let apps = if d.uid_packages.is_empty() {
            "none listed".to_owned()
        } else {
            d.uid_packages.join(", ")
        };
        field(ui, "Apps of this user ID", &apps);
        let parent = d.parent.as_ref().map_or_else(
            || none.to_owned(),
            |(pid, name)| format!("{pid} · {}", if name.is_empty() { none } else { name }),
        );
        field(ui, "Parent", &parent);
        for note in cap_notes(d) {
            muted(ui, note);
        }
        if let Some(note) = &d.root_only_note {
            let muted_color = crate::theme::palette_of(ui).muted;
            ui.add(Label::new(RichText::new(note).color(muted_color)).wrap());
            return;
        }
        egui::CollapsingHeader::new(format!(
            "Open ports ({} of {})",
            d.ports.len(),
            d.ports_total.max(d.ports.len())
        ))
        .id_salt("detail-ports")
        .default_open(true)
        .show(ui, |ui| {
            if d.ports.is_empty() {
                muted(ui, "No open sockets.");
            }
            for p in &d.ports {
                ui.add(
                    Label::new(mono(format!(
                        "{} {}:{} {}",
                        p.proto, p.address, p.port, p.state
                    )))
                    .truncate(),
                );
            }
        });
        egui::CollapsingHeader::new(format!(
            "Open files ({} of {})",
            d.files.len(),
            d.files_total.max(d.files.len())
        ))
        .id_salt("detail-files")
        .default_open(false)
        .show(ui, |ui| {
            if d.files.is_empty() {
                muted(ui, "No open files.");
            }
            for f in &d.files {
                ui.add(Label::new(mono(f)).truncate()).on_hover_text(f);
            }
        });
    }

    /// The selected process, if it is still listed.
    /// The selected process, if it is listed and shown (not filtered out
    /// or under a collapsed parent).
    fn selected(&self) -> Option<&ProcessInfo> {
        let pid = self.selected_pid?;
        if !self.shown.iter().any(|r| r.pid == pid) {
            return None;
        }
        self.list.iter().find(|p| p.pid == pid)
    }

    /// The buttons for the selected process: Stop app (an app's process)
    /// then Kill, in the detail pane's order. Both only ask; the confirmation strip acts.
    fn action_bar(&mut self, ui: &mut Ui, device: DeviceKind, busy: &Busy) {
        #[cfg(test)]
        self.bar.clear();
        let Some(p) = self.selected().cloned() else {
            muted(ui, "Select a process to stop or kill it.");
            return;
        };
        let verdict = self.verdict(&p);
        let mut kill = false;
        let mut stop = None;
        #[cfg(test)]
        let mut bar = Vec::new();
        ui.horizontal(|ui| {
            match &verdict {
                Verdict::NotApp => {}
                Verdict::Checking => {
                    let b = ui.add_enabled(false, Button::new("Stop app…"));
                    #[cfg(test)]
                    bar.push(("Stop app", b.rect));
                    b.on_disabled_hover_text("Checking which app this is…");
                }
                Verdict::Unverified => {
                    let b = ui.add_enabled(false, Button::new("Stop app…"));
                    #[cfg(test)]
                    bar.push(("Stop app", b.rect));
                    b.on_disabled_hover_text(UNVERIFIED);
                }
                Verdict::Verified { package, uid } => {
                    let working = busy.is(&aemu_core::keys::app(package));
                    let button = ui.add_enabled(!working, Button::new("Stop app…"));
                    #[cfg(test)]
                    bar.push(("Stop app", button.rect));
                    if button
                        .on_hover_text("Force-stops the whole app (asks first)")
                        .clicked()
                    {
                        stop = Some((package.clone(), *uid));
                    }
                }
            }
            // After Stop app, as in the detail pane.
            let allowed = kill_availability(device).and_then(|()| {
                if can_kill(p.pid) {
                    Ok(())
                } else {
                    Err("This process can't be stopped.")
                }
            });
            let killing = busy.is(&aemu_core::keys::kill(p.pid));
            let button = ui.add_enabled(allowed.is_ok() && !killing, Button::new("Kill…"));
            #[cfg(test)]
            bar.push(("Kill", button.rect));
            match allowed {
                Err(reason) => {
                    button.on_disabled_hover_text(reason);
                }
                Ok(()) => {
                    if button
                        .on_hover_text("Ends the process (asks first)")
                        .clicked()
                    {
                        kill = true;
                    }
                }
            }
            if killing {
                ui.spinner();
            }
            ui.add(
                Label::new(RichText::new(bar_text(&p)).color(crate::theme::palette_of(ui).muted))
                    .truncate(),
            );
        });
        #[cfg(test)]
        {
            self.bar = bar;
        }
        if kill {
            self.confirm_stop = None;
            self.confirm_kill = Some((p.pid, p.name.clone()));
        }
        if let Some((package, uid)) = stop {
            self.confirm_kill = None;
            self.confirm_stop = Some(package);
            self.confirm_stop_uid = uid;
        }
    }

    /// The Properties window, when one is open (drawn whatever the tab, so a
    /// Go to into Files keeps it). Everything in it came from the device
    /// and is plain, selectable text.
    pub fn properties_window(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        device: DeviceKind,
        out: &mut Vec<Command>,
    ) {
        let Some(w) = self.props_window.as_ref() else {
            return;
        };
        let pid = w.pid;
        let mut open = true;
        let mut refresh = false;
        let mut go = None;
        #[cfg(test)]
        let mut buttons: Vec<(&'static str, egui::Rect)> = Vec::new();
        let title = if w.name.is_empty() {
            format!("Process {pid}")
        } else {
            format!("Process {pid} · {}", truncate(&w.name, 40))
        };
        let parent_name = |ppid: u32| {
            self.list
                .iter()
                .find(|p| p.pid == ppid)
                .map(|p| p.name.clone())
        };
        let shown = egui::Window::new(title)
            .id(Id::unique(("process-properties", id)))
            .open(&mut open)
            .default_size([460.0, 520.0])
            .collapsible(false)
            .show(ctx, |ui| {
                let b = ui.button("Refresh").on_hover_text("Read the process again");
                #[cfg(test)]
                buttons.push(("Refresh", b.rect));
                refresh = b.clicked();
                if w.props.is_none() && !w.props_failed {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        muted(ui, "Reading the process…");
                    });
                }
                if w.props_failed {
                    muted(
                        ui,
                        "This process couldn't be read. It may have ended; press Refresh.",
                    );
                }
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt(("process-properties-scroll", id))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let mut sink = |label: &'static str, rect: egui::Rect| {
                            #[cfg(test)]
                            buttons.push((label, rect));
                            #[cfg(not(test))]
                            let _ = (label, rect);
                        };
                        go = props_body(ui, w, device, &parent_name, &mut sink);
                    });
            });
        #[cfg(test)]
        {
            self.window = shown.as_ref().map(|r| r.response.rect);
            self.window_buttons = buttons;
        }
        #[cfg(not(test))]
        let _ = shown;
        if !open {
            self.props_window = None;
            return;
        }
        if refresh {
            if let Some(w) = self.props_window.as_mut() {
                w.props_failed = false;
                w.detail_failed = false;
            }
            self.ask_properties(id, pid, out);
        }
        if let Some(target) = go {
            self.go_to(id, pid, target, device, out);
        }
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

/// Characters of a field shown in the Properties window.
const FIELD_LIMIT: usize = 4096;

/// The rows of the Properties window, grouped; returns a Go to clicked.
/// `sink` gets each Go to button's place (tests click them).
fn props_body(
    ui: &mut Ui,
    w: &PropsWindow,
    device: DeviceKind,
    parent_name: &dyn Fn(u32) -> Option<String>,
    sink: &mut dyn FnMut(&'static str, egui::Rect),
) -> Option<GoTarget> {
    let reason = missing_reason(device, w.props_failed);
    let p = w.props.as_ref();
    let d = w.detail.as_ref();
    let mut go = None;
    // A group with a "—" says why under it, in text.
    let missing = std::cell::Cell::new(false);
    let why = |ui: &mut Ui| {
        if missing.replace(false) {
            small_note(ui, &format!("—: {reason}"));
        }
    };
    // One labelled row: the value as selectable text, or "—" with why.
    let row = |ui: &mut Ui, label: &str, value: Option<String>| {
        muted(ui, label);
        match value {
            Some(v) => {
                ui.add(
                    Label::new(mono(truncate(&v, FIELD_LIMIT)))
                        .selectable(true)
                        .wrap(),
                );
            }
            None => {
                ui.label("—").on_hover_text(reason);
                missing.set(true);
            }
        }
        ui.end_row();
    };
    let mut path_row = |ui: &mut Ui,
                        label: &'static str,
                        path: Option<&aemu_core::DevicePath>,
                        target: GoTarget| {
        muted(ui, label);
        match path {
            Some(path) => {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        Label::new(mono(truncate(&path.shown, FIELD_LIMIT)))
                            .selectable(true)
                            .wrap(),
                    );
                    let b = ui.add_enabled(path.exact.is_some(), Button::new("Go to").small());
                    sink(label, b.rect);
                    if path.exact.is_none() {
                        let why = "Its path isn't a plain absolute path.";
                        b.on_disabled_hover_text(why);
                        small_note(ui, why);
                    } else if b.on_hover_text("Open it in the Files tab").clicked() {
                        go = Some(target);
                    }
                });
            }
            None => {
                ui.label("—").on_hover_text(reason);
                missing.set(true);
            }
        }
        ui.end_row();
    };
    let heading = |ui: &mut Ui, text: &str| {
        ui.add_space(6.0);
        ui.label(RichText::new(text).strong());
    };
    heading(ui, "Process");
    egui::Grid::new("process-props-process")
        .num_columns(2)
        .striped(false)
        .show(ui, |ui| {
            row(ui, "Name", Some(w.name.clone()).filter(|n| !n.is_empty()));
            row(ui, "Kernel name", p.and_then(|p| p.name.clone()));
            row(ui, "PID", Some(w.pid.to_string()));
            let parent = p
                .and_then(|p| p.ppid)
                .or(d.and_then(|d| d.parent.as_ref().map(|x| x.0)));
            let parent = parent.map(|ppid| {
                let name = d
                    .and_then(|d| d.parent.as_ref())
                    .filter(|(p, n)| *p == ppid && !n.is_empty())
                    .map(|(_, n)| n.clone())
                    .or_else(|| parent_name(ppid));
                match name {
                    Some(n) => format!("{ppid} · {n}"),
                    None => ppid.to_string(),
                }
            });
            row(ui, "Parent", parent);
            let user = p.and_then(|p| match (&p.user, p.uid) {
                (Some(u), Some(id)) => Some(format!("{u} (uid {id})")),
                (Some(u), None) => Some(u.clone()),
                (None, Some(id)) => Some(format!("uid {id}")),
                (None, None) => None,
            });
            row(ui, "User", user);
            row(
                ui,
                "State",
                p.and_then(|p| p.state.as_ref())
                    .map(|s| format!("{s} · {}", state_meaning(s))),
            );
            row(
                ui,
                "Threads",
                p.and_then(|p| p.threads).map(|t| t.to_string()),
            );
            let started = p.and_then(|p| match (&p.started, p.started_after_boot) {
                (Some(at), Some(after)) => Some(format!("{at} ({after} s after boot)")),
                (Some(at), None) => Some(at.clone()),
                (None, Some(after)) => Some(format!("{after} s after boot")),
                (None, None) => None,
            });
            row(ui, "Started", started);
            row(ui, "CPU time", p.and_then(|p| p.cpu_ms).map(cpu_ms_text));
            let memory = p.and_then(|p| match (p.rss_kib, p.vsz_kib) {
                (None, None) => None,
                (rss, vsz) => Some(format!(
                    "RSS {} MB · virtual {} MB",
                    memory_text(rss),
                    memory_text(vsz)
                )),
            });
            row(ui, "Memory", memory);
            let priority = p.and_then(|p| match (p.priority, p.nice) {
                (Some(pr), Some(n)) => Some(format!("priority {pr} · nice {n}")),
                _ => None,
            });
            row(ui, "Priority", priority);
            row(ui, "SELinux context", p.and_then(|p| p.selinux.clone()));
            if let Some(package) = d.and_then(|d| d.package.as_ref()) {
                let app = match d.and_then(|d| d.uid) {
                    Some(uid) => format!("{package} (app uid {uid})"),
                    None => package.clone(),
                };
                row(ui, "Package", Some(app));
            }
            row(
                ui,
                "Command line",
                d.map(|d| d.cmdline.clone()).filter(|c| !c.is_empty()),
            );
        });
    why(ui);
    heading(ui, "Executable");
    let exe = p.and_then(|p| p.exe_facts.as_ref());
    egui::Grid::new("process-props-exe")
        .num_columns(2)
        .show(ui, |ui| {
            path_row(
                ui,
                "Path",
                p.and_then(|p| p.exe.as_ref()),
                GoTarget::Executable,
            );
            row(
                ui,
                "Size",
                exe.and_then(|f| f.size).map(|s| format!("{s} bytes")),
            );
            let mode = exe.and_then(|f| match (&f.mode_text, f.mode) {
                (Some(t), Some(m)) => Some(format!("{t} ({m:04o})")),
                (Some(t), None) => Some(t.clone()),
                (None, Some(m)) => Some(format!("{m:04o}")),
                (None, None) => None,
            });
            row(ui, "Permissions", mode);
            let owner = exe.and_then(|f| match (&f.owner, &f.group) {
                (Some(o), Some(g)) => Some(format!(
                    "{o}:{g} ({}:{})",
                    f.uid.map_or("?".into(), |u| u.to_string()),
                    f.gid.map_or("?".into(), |g| g.to_string())
                )),
                _ => None,
            });
            row(ui, "Owner", owner);
            row(ui, "Modified", exe.and_then(|f| f.modified.clone()));
            row(ui, "SELinux label", exe.and_then(|f| f.label.clone()));
        });
    why(ui);
    heading(ui, "Locations");
    egui::Grid::new("process-props-places")
        .num_columns(2)
        .show(ui, |ui| {
            path_row(
                ui,
                "Working directory",
                p.and_then(|p| p.cwd.as_ref()),
                GoTarget::WorkingDir,
            );
            path_row(ui, "Root", p.and_then(|p| p.root.as_ref()), GoTarget::Root);
            row(
                ui,
                "Open descriptors",
                p.and_then(|p| p.fds).map(|n| n.to_string()),
            );
        });
    why(ui);
    if let Some(d) = d {
        egui::CollapsingHeader::new(format!(
            "Open files ({} of {}) and ports ({} of {})",
            d.files.len(),
            d.files_total.max(d.files.len()),
            d.ports.len(),
            d.ports_total.max(d.ports.len())
        ))
        .id_salt("process-props-open")
        .default_open(false)
        .show(ui, |ui| {
            if let Some(note) = &d.root_only_note {
                muted(ui, note);
            }
            for note in cap_notes(d) {
                muted(ui, note);
            }
            for port in &d.ports {
                ui.add(
                    Label::new(mono(format!(
                        "{} {}:{} {}",
                        port.proto, port.address, port.port, port.state
                    )))
                    .selectable(true)
                    .truncate(),
                );
            }
            for f in &d.files {
                ui.add(Label::new(mono(f)).selectable(true).truncate())
                    .on_hover_text(f);
            }
        });
    } else if w.detail_failed {
        muted(ui, "The open files and ports couldn't be read.");
    }
    if p.is_some_and(|p| p.cut) {
        muted(
            ui,
            "The device's answer was cut short; this is what was read.",
        );
    }
    go
}

/// The line beside the bar's buttons: what a narrow table may leave out.
fn bar_text(p: &ProcessInfo) -> String {
    format!(
        "PID {} · {} · parent {} · {}",
        p.pid,
        truncate(&p.user, 32),
        p.ppid,
        truncate(&p.name, NAME_LIMIT)
    )
}

/// The indent of a tree row: [`INDENT`] points a level, at most
/// [`MAX_INDENT`] levels (the name's hover says the real depth).
fn indent_of(depth: u16) -> f32 {
    f32::from(depth.min(MAX_INDENT)) * INDENT
}

/// Where a row's name starts in its cell (before item spacing): the indent
/// and, in the tree, the chevron's room (left empty for a leaf).
fn name_offset(r: &TreeRow, tree: bool) -> f32 {
    indent_of(r.depth) + if tree { INDENT } else { 0.0 }
}

/// The guide lines of a tree row whose name cell starts at `x0` and spans
/// `top` to `bottom` (the whole row): for each shown level whose guide goes
/// on, a vertical line; then the elbow into the row (├ when siblings follow,
/// └ for the last one). Each line comes with its level (level `k` belongs to
/// the ancestor at depth `k`). Rows deeper than [`MAX_INDENT`] draw within
/// the shown levels.
pub fn guide_lines(
    r: &TreeRow,
    x0: f32,
    top: f32,
    bottom: f32,
) -> Vec<(u16, egui::Pos2, egui::Pos2)> {
    let shown = r.depth.min(MAX_INDENT);
    let Some(elbow) = shown.checked_sub(1) else {
        return Vec::new();
    };
    let x = |level: u16| x0 + f32::from(level) * INDENT + INDENT / 2.0;
    let mid = (top + bottom) / 2.0;
    let mut lines = Vec::new();
    for level in 0..elbow {
        if r.rails & (1u64 << level) != 0 {
            lines.push((
                level,
                egui::pos2(x(level), top),
                egui::pos2(x(level), bottom),
            ));
        }
    }
    let end = if r.last { mid } else { bottom };
    lines.push((elbow, egui::pos2(x(elbow), top), egui::pos2(x(elbow), end)));
    // Into the row: up to the chevron, or near the name of a leaf.
    let reach = x0 + f32::from(shown) * INDENT + if r.has_children { 3.0 } else { INDENT - 4.0 };
    lines.push((elbow, egui::pos2(x(elbow), mid), egui::pos2(reach, mid)));
    lines
}

/// The guide level of a row that belongs to the focused row (the one under
/// the pointer, or the selected one): its depth, when the row descends from
/// it. `parent_of` gives a listed process's parent.
pub fn accent_level(
    pid: u32,
    depth: u16,
    focus: Option<(u32, u16)>,
    parent_of: &dyn Fn(u32) -> Option<u32>,
) -> Option<u16> {
    let (focus_pid, focus_depth) = focus?;
    if depth <= focus_depth || focus_depth >= MAX_INDENT {
        return None;
    }
    let mut at = pid;
    for _ in focus_depth..depth {
        at = parent_of(at)?;
    }
    (at == focus_pid).then_some(focus_depth)
}

/// A row's name in the table: in the tree, a collapsed parent says how many
/// children it hides ("zygote64 (42)").
pub fn tree_name(p: &ProcessInfo, r: &TreeRow, tree: bool) -> String {
    let name = truncate(&p.name, NAME_LIMIT);
    if tree && r.has_children && !r.expanded {
        format!("{name} ({})", r.children)
    } else {
        name
    }
}

/// A ▸ / ▾ chevron in a square as wide as a tree level and as high as the
/// row; returns its response (a click toggles).
fn chevron(ui: &mut Ui, open: bool) -> egui::Response {
    let size = vec2(INDENT, ui.available_height().max(INDENT));
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    let p = crate::theme::palette_of(ui);
    let color = if response.hovered() { p.text } else { p.muted };
    let c = rect.center();
    let r = 4.0;
    let points = if open {
        vec![
            egui::pos2(c.x - r, c.y - r * 0.5),
            egui::pos2(c.x + r, c.y - r * 0.5),
            egui::pos2(c.x, c.y + r * 0.7),
        ]
    } else {
        vec![
            egui::pos2(c.x - r * 0.5, c.y - r),
            egui::pos2(c.x + r * 0.7, c.y),
            egui::pos2(c.x - r * 0.5, c.y + r),
        ]
    };
    ui.painter().add(egui::Shape::convex_polygon(
        points,
        color,
        egui::Stroke::NONE,
    ));
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if open { "Collapse" } else { "Expand" })
}

/// What the Name cells of a pass need to draw the tree.
struct TreeLook {
    tree: bool,
    /// The row under the pointer, or else the selected one, and its depth.
    focus: Option<(u32, u16)>,
    /// The focused row's parent: its row is tinted.
    focus_parent: Option<u32>,
}

/// CPU tenths of a percent as text (`125` is `12.5`).
pub fn cpu_text(tenths: Option<u32>) -> String {
    tenths.map_or_else(|| "—".to_owned(), |t| format!("{}.{}", t / 10, t % 10))
}

/// Resident memory in KiB as MB with one decimal.
pub fn memory_text(kib: Option<u64>) -> String {
    kib.map_or_else(
        || "—".to_owned(),
        |k| {
            let tenths = k.saturating_mul(10) / 1024;
            format!("{}.{}", tenths / 10, tenths % 10)
        },
    )
}

/// Fills one cell of a process's row; returns the response of its chevron
/// (a tree row with children), so a click toggles it. `accent` is the guide
/// level that belongs to the focused row.
fn process_cell(
    ui: &mut Ui,
    p: &ProcessInfo,
    r: &TreeRow,
    look: &TreeLook,
    accent: Option<u16>,
    (marks, hl): (&mut TextMarks, &Highlighter),
    col: ProcSort,
) -> Option<egui::Response> {
    let palette = crate::theme::palette_of(ui);
    match col {
        ProcSort::Pid => {
            let pid = p.pid.to_string();
            let m = marks.of(hl, &pid);
            ui.label(marked_text(ui, &pid, &m, hl, true));
        }
        ProcSort::Ppid => {
            ui.label(mono(p.ppid.to_string()).color(palette.muted));
        }
        ProcSort::Cpu => {
            ui.label(mono(cpu_text(p.cpu_tenths)));
        }
        ProcSort::Memory => {
            ui.label(mono(memory_text(p.rss_kb)));
        }
        ProcSort::State => {
            ui.add(Label::new(mono(truncate(&p.state, 2))).truncate())
                .on_hover_text(state_meaning(&p.state));
        }
        ProcSort::User => {
            let user = truncate(&p.user, NAME_LIMIT);
            let m = marks.of(hl, &user);
            ui.add(Label::new(marked_text(ui, &user, &m, hl, false)).truncate())
                .on_hover_text(user);
        }
        ProcSort::Name => {
            let tree = look.tree;
            // The cell's room, out to the row's edges (the cell margin), so
            // the guides of one row meet the next row's.
            let cell = ui.max_rect();
            let margin = f32::from(table::CELL_MARGIN.top);
            let row = egui::Rect::from_min_max(
                egui::pos2(cell.left(), cell.top() - margin),
                egui::pos2(cell.right(), cell.bottom() + margin),
            );
            // The cell's clip already spans its margins (the table's cells
            // are clipped with them), so the guides reach the row's edges.
            let painter = ui.painter().clone();
            if tree && look.focus_parent == Some(p.pid) {
                painter.rect_filled(row, 2.0, palette.accent.gamma_multiply(0.10));
            }
            if tree {
                // The muted text colour, toned down: clear on light and dark.
                let weak = palette.muted.gamma_multiply(0.55);
                let strong = palette.accent.gamma_multiply(0.8);
                for (level, a, b) in guide_lines(r, cell.left(), row.top(), row.bottom()) {
                    let color = if accent == Some(level) { strong } else { weak };
                    // 1-pixel lines on pixel centres stay crisp. A vertical
                    // line keeps its exact ends, so it meets the next row's.
                    let horizontal = a.y == b.y;
                    let snap = |p: egui::Pos2| {
                        egui::pos2(
                            painter.round_to_pixel_center(p.x),
                            if horizontal {
                                painter.round_to_pixel_center(p.y)
                            } else {
                                p.y
                            },
                        )
                    };
                    let (a, b) = (snap(a), snap(b));
                    let width = 1.0 / ui.ctx().pixels_per_point();
                    painter.line_segment([a, b], egui::Stroke::new(width, color));
                }
            }
            let mut toggle = None;
            ui.spacing_mut().item_spacing.x = 2.0;
            if tree && r.has_children {
                ui.add_space(indent_of(r.depth));
                toggle = Some(chevron(ui, r.expanded));
            } else {
                // A leaf's name starts where its siblings' names do (the
                // chevron is followed by the item spacing).
                let spacing = if tree {
                    ui.spacing().item_spacing.x
                } else {
                    0.0
                };
                let room = name_offset(r, tree) + spacing;
                if room > 0.0 {
                    ui.add_space(room);
                }
            }
            let name = truncate(&p.name, NAME_LIMIT);
            // App processes in the text colour; system and native ones dimmed.
            let color = if app_package(&p.name).is_some() {
                palette.text
            } else {
                palette.muted
            };
            let hover = if r.depth > MAX_INDENT {
                format!("{name}\nDepth {}", r.depth)
            } else {
                name.clone()
            };
            let mut text = egui::text::LayoutJob::default();
            let font = egui::TextStyle::Body.resolve(ui.style());
            // Marks only colour the runs: the name starts where it did, by
            // its guides.
            let m = marks.of(hl, &name);
            append_marked(&mut text, &name, &m, hl, &font, color);
            let shown = tree_name(p, r, tree);
            if let Some(count) = shown.strip_prefix(name.as_str()) {
                text.append(count, 0.0, egui::TextFormat::simple(font, palette.muted));
            }
            ui.add(Label::new(text).truncate()).on_hover_text(hover);
            return toggle;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table::testing::{click_at, input};

    fn p(pid: u32, user: &str, name: &str) -> ProcessInfo {
        pp(pid, 1, user, name)
    }

    fn pp(pid: u32, ppid: u32, user: &str, name: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            ppid,
            user: user.into(),
            state: "S".into(),
            name: name.into(),
            rss_kb: None,
            cpu_tenths: None,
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

    fn key(column: ProcSort) -> SortKey {
        SortKey {
            column,
            descending: false,
        }
    }

    fn pids(rows: &[TreeRow]) -> Vec<u32> {
        rows.iter().map(|r| r.pid).collect()
    }

    fn depths(rows: &[TreeRow]) -> Vec<(u32, u16)> {
        rows.iter().map(|r| (r.pid, r.depth)).collect()
    }

    /// init(1) ─ zygote(300) ─ notes(4021) ─ helper(5000)
    ///                       └ sync(4100)
    ///         └ adbd(612)
    fn family() -> Vec<ProcessInfo> {
        vec![
            pp(1, 0, "root", "init"),
            pp(300, 1, "root", "zygote64"),
            pp(612, 1, "root", "adbd"),
            pp(4021, 300, "u0_a190", "com.example.notes"),
            pp(4100, 300, "u0_a190", "com.example.notes:sync"),
            pp(5000, 4021, "u0_a190", "/data/local/tmp/helper"),
            pp(1700, 300, "system", "system_server"),
        ]
    }

    fn all_open(list: &[ProcessInfo]) -> BTreeSet<u32> {
        list.iter().map(|p| p.pid).collect()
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
    fn tree_nests_children_under_parents() {
        let list = family();
        let rows = build_tree(
            &list,
            &all_open(&list),
            key(ProcSort::Pid),
            &Default::default(),
        );
        assert_eq!(
            depths(&rows),
            [
                (1, 0),
                (300, 1),
                (1700, 2),
                (4021, 2),
                (5000, 3),
                (4100, 2),
                (612, 1)
            ]
        );
        assert!(rows[0].has_children && rows[0].expanded);
        assert!(!rows[6].has_children);
        // A collapsed process hides its children.
        let mut open = all_open(&list);
        open.remove(&300);
        let rows = build_tree(&list, &open, key(ProcSort::Pid), &Default::default());
        assert_eq!(pids(&rows), [1, 300, 612]);
        assert!(rows[1].has_children && !rows[1].expanded);
    }

    #[test]
    fn tree_orphans_become_roots() {
        let list = vec![
            pp(1, 0, "root", "init"),
            pp(50, 999, "root", "orphan"),
            pp(60, 50, "root", "child"),
        ];
        let rows = build_tree(
            &list,
            &all_open(&list),
            key(ProcSort::Pid),
            &Default::default(),
        );
        assert_eq!(depths(&rows), [(1, 0), (50, 0), (60, 1)]);
    }

    #[test]
    fn tree_survives_cycles_and_self_parent() {
        let list = vec![
            pp(7, 7, "root", "self"),
            pp(10, 11, "root", "a"),
            pp(11, 12, "root", "b"),
            pp(12, 10, "root", "c"),
            pp(13, 12, "root", "under the loop"),
            // A duplicate pid (hostile) shows once.
            pp(7, 1, "root", "again"),
        ];
        let rows = build_tree(
            &list,
            &all_open(&list),
            key(ProcSort::Pid),
            &Default::default(),
        );
        let mut seen = pids(&rows);
        seen.sort_unstable();
        assert_eq!(seen, [7, 10, 11, 12, 13], "each process exactly once");
        assert_eq!(
            (
                rows[0].pid,
                rows[0].depth,
                rows[0].has_children,
                rows[0].expanded
            ),
            (7, 0, false, true)
        );
        assert!(
            rows.iter()
                .any(|r| r.depth == 0 && [10, 11, 12].contains(&r.pid))
        );
        assert!(flat_rows(&list, key(ProcSort::Pid), &Default::default()).len() == 5);
    }

    #[test]
    fn filter_keeps_ancestors_of_matches() {
        let list = family();
        let filter = ProcessFilter {
            text: "helper".into(),
            app: None,
            hide_root: false,
        };
        // Collapsed or not: the way to a match is open.
        let rows = build_tree(&list, &BTreeSet::new(), key(ProcSort::Pid), &filter);
        assert_eq!(depths(&rows), [(1, 0), (300, 1), (4021, 2), (5000, 3)]);
        // Without the tree only the match shows.
        assert_eq!(pids(&flat_rows(&list, key(ProcSort::Pid), &filter)), [5000]);
    }

    #[test]
    fn this_app_only_keeps_the_app_and_its_descendants() {
        let list = family();
        let filter = ProcessFilter {
            text: String::new(),
            app: Some("com.example.notes".into()),
            hide_root: false,
        };
        let flat = flat_rows(&list, key(ProcSort::Pid), &filter);
        assert_eq!(pids(&flat), [4021, 4100, 5000]);
        let rows = build_tree(&list, &BTreeSet::new(), key(ProcSort::Pid), &filter);
        assert_eq!(depths(&rows), [(4021, 0), (5000, 1), (4100, 0)]);
        // The text filter works inside the app's processes.
        let filter = ProcessFilter {
            text: "sync".into(),
            app: Some("com.example.notes".into()),
            hide_root: false,
        };
        assert_eq!(pids(&flat_rows(&list, key(ProcSort::Pid), &filter)), [4100]);
        // The view applies it only with a context and the box ticked.
        let mut v = ProcessesView {
            list: family(),
            this_app_only: true,
            ..Default::default()
        };
        assert_eq!(v.visible().len(), 7, "no context: everything");
        v.app_context = Some("com.example.notes".into());
        assert_eq!(v.visible().len(), 3);
        v.this_app_only = false;
        assert_eq!(v.visible().len(), 7);
    }

    #[test]
    fn hide_root_drops_root_rows_and_lifts_their_children() {
        let list = family();
        let filter = ProcessFilter {
            hide_root: true,
            ..Default::default()
        };
        // Without the tree: only the non-root processes.
        let flat = flat_rows(&list, key(ProcSort::Pid), &filter);
        assert_eq!(pids(&flat), [1700, 4021, 4100, 5000]);
        // In the tree: init and zygote64 are hidden, their children rise to
        // the top level, each with its own children.
        let rows = build_tree(&list, &all_open(&list), key(ProcSort::Pid), &filter);
        assert_eq!(depths(&rows), [(1700, 0), (4021, 0), (5000, 1), (4100, 0)]);
        // A lifted child sits under the nearest shown ancestor.
        let mut list = family();
        list.push(pp(6000, 300, "root", "root helper"));
        list.push(pp(6001, 6000, "u0_a190", "com.example.notes:ui"));
        list.push(pp(4200, 4021, "u0_a190", "com.example.notes:x"));
        let filter = ProcessFilter {
            hide_root: true,
            ..Default::default()
        };
        let rows = build_tree(&list, &all_open(&list), key(ProcSort::Pid), &filter);
        assert!(depths(&rows).contains(&(6001, 0)));
        // With the text filter: a match under a root parent still shows.
        let filter = ProcessFilter {
            text: "helper".into(),
            hide_root: true,
            ..Default::default()
        };
        let rows = build_tree(&list, &BTreeSet::new(), key(ProcSort::Pid), &filter);
        assert_eq!(depths(&rows), [(4021, 0), (5000, 1)]);
        // The view counts what it hides.
        let mut v = ProcessesView {
            list: family(),
            ..Default::default()
        };
        assert_eq!(v.visible().len(), 7);
        v.hide_root = true;
        assert_eq!(v.visible().len(), 4);
        v.rows();
        assert_eq!(v.hidden_roots, 3);
    }

    #[test]
    fn a_jump_to_a_root_process_clears_hide_root() {
        let mut v = ProcessesView {
            list: family(),
            hide_root: true,
            tree: true,
            ..Default::default()
        };
        assert!(v.select_pid(612));
        assert!(!v.hide_root, "the jump reveals the root process");
        assert_eq!(v.selected_pid, Some(612));
        // A jump to a process that shows leaves the box alone.
        v.hide_root = true;
        assert!(v.select_pid(4021));
        assert!(v.hide_root);
    }

    #[test]
    fn hide_root_is_kept_and_restored() {
        let v = ProcessesView {
            hide_root: true,
            ..Default::default()
        };
        let ui = v.ui_state();
        assert_eq!(ui.hide_root, Some(true));
        let mut w = ProcessesView::default();
        w.restore_ui(&ui);
        assert!(w.hide_root);
        let mut w = ProcessesView::default();
        w.restore_ui(&aemu_core::ProcessesUi::default());
        assert!(!w.hide_root, "off by default");
    }

    #[test]
    fn sorting_by_memory_keeps_siblings_ordered_and_stable() {
        let mut list = family();
        let mem = [
            (300, Some(1000)),
            (612, Some(5000)),
            (4021, Some(2000)),
            (4100, Some(2000)),
            (1700, None),
            (5000, Some(10)),
        ];
        for (pid, kb) in mem {
            if let Some(p) = list.iter_mut().find(|p| p.pid == pid) {
                p.rss_kb = kb;
            }
        }
        let sort = SortKey {
            column: ProcSort::Memory,
            descending: true,
        };
        let rows = build_tree(&list, &all_open(&list), sort, &Default::default());
        // Siblings biggest first; the 2000 tie by pid; unknown last.
        assert_eq!(pids(&rows), [1, 612, 300, 4021, 5000, 4100, 1700]);
        let again = build_tree(&list, &all_open(&list), sort, &Default::default());
        assert_eq!(rows, again, "stable");
        let flat = flat_rows(&list, key(ProcSort::Memory), &Default::default());
        assert_eq!(pids(&flat)[..2], [1, 1700], "unknown first when ascending");
    }

    #[test]
    fn tree_is_bounded_at_5000_rows_and_depth_64() {
        let list: Vec<ProcessInfo> = (1..=6000u32)
            .map(|pid| pp(pid, pid - 1, "root", "p"))
            .collect();
        let rows = build_tree(
            &list,
            &all_open(&list),
            key(ProcSort::Pid),
            &Default::default(),
        );
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(rows.iter().map(|r| r.depth).max(), Some(MAX_DEPTH));
        assert_eq!(rows[100].depth, MAX_DEPTH);
        let flat = flat_rows(&list, key(ProcSort::Pid), &Default::default());
        assert_eq!(flat.len(), MAX_ROWS);
    }

    #[test]
    fn cpu_header_hover_says_average_since_start() {
        let cpu = COLUMNS[ProcSort::Cpu.column()];
        assert_eq!(cpu.title, "CPU %");
        assert!(
            cpu.hover.is_some_and(|h| h
                .to_lowercase()
                .contains("averaged since the process started")),
            "{:?}",
            cpu.hover
        );
        assert_eq!(cpu_text(Some(125)), "12.5");
        assert_eq!(cpu_text(None), "—");
        assert_eq!(memory_text(Some(312_448)), "305.1");
        assert_eq!(state_meaning("Z"), "Zombie (ended, not yet collected)");
        assert!(COLUMNS.iter().filter(|c| c.width.is_none()).count() == 1);
    }

    #[test]
    fn the_tree_starts_expanded_and_keeps_what_was_collapsed() {
        let mut v = ProcessesView {
            list: family(),
            ..Default::default()
        };
        v.set_tree(true);
        assert_eq!(v.visible().len(), 7, "everything open the first time");
        v.toggle(300);
        assert_eq!(v.visible().len(), 3);
        v.set_list(family());
        assert_eq!(
            v.visible().len(),
            3,
            "collapsed stays collapsed after a refresh"
        );
        v.set_tree(false);
        v.set_tree(true);
        assert_eq!(v.visible().len(), 3);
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
        assert_eq!(pids(v.rows()), [9]);
    }

    /// Draws the tab in a 600×500 window with `events`; returns the commands.
    fn pass(ctx: &egui::Context, v: &mut ProcessesView, events: Vec<egui::Event>) -> Vec<Command> {
        pass_at(ctx, v, 600.0, events)
    }

    fn pass_at(
        ctx: &egui::Context,
        v: &mut ProcessesView,
        width: f32,
        events: Vec<egui::Event>,
    ) -> Vec<Command> {
        let mut out = vec![];
        let mut output = ctx.run_ui(input((width, 500.0), events), |ui| {
            v.ui(
                ui,
                "d",
                DeviceKind::Research,
                1.0,
                &Busy::default(),
                &mut out,
            );
        });
        output.textures_delta.clear();
        out
    }

    fn click(ctx: &egui::Context, v: &mut ProcessesView, pos: egui::Pos2) -> Vec<Command> {
        let [press, release] = click_at(pos);
        let mut out = pass(ctx, v, press);
        out.extend(pass(ctx, v, release));
        out
    }

    fn loaded() -> ProcessesView {
        let mut v = ProcessesView {
            last_request: Some(1.0),
            ..Default::default()
        };
        v.set_list(family());
        v
    }

    #[test]
    fn the_table_has_a_header_and_its_columns_line_up() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        let t = v.last_table.as_ref().expect("a table");
        assert_eq!(t.visible.len(), COLUMNS.len(), "one title per column");
        for col in 0..COLUMNS.len() {
            let xs: Vec<(f32, f32)> = t
                .cells
                .iter()
                .filter(|(_, c, _)| *c == col)
                .map(|(_, _, r)| (r.left(), r.right()))
                .collect();
            assert_eq!(xs.len(), family().len(), "column {col}: a cell per row");
            assert!(
                xs.iter().all(|x| *x == xs[0]),
                "column {col} moves between rows: {xs:?}"
            );
            assert_eq!(xs[0].0, t.header[col].left(), "title over its cells");
        }
        // Rows are as high as the Logcat rows, and the header above them.
        let rows: Vec<&egui::Rect> = t
            .cells
            .iter()
            .filter(|(_, c, _)| *c == 0)
            .map(|(_, _, r)| r)
            .collect();
        assert!(rows.windows(2).all(|w| w[1].top() > w[0].top()));
        assert!(t.header[0].bottom() <= rows[0].top());
    }

    #[test]
    fn the_columns_fit_narrow_panels() {
        for width in [300.0, 420.0, 700.0] {
            let ctx = egui::Context::default();
            let mut v = loaded();
            for _ in 0..3 {
                pass_at(&ctx, &mut v, width, vec![]);
            }
            let t = v.last_table.as_ref().expect("a table");
            assert!(t.rect.right() <= width + 0.5, "{width}: the table fits");
            for &col in &t.visible {
                let h = t.header[col];
                assert!(
                    h.left() >= t.rect.left() - 0.5 && h.right() <= t.rect.right() + 0.5,
                    "{width}: title {col} {h:?} outside {:?}",
                    t.rect
                );
            }
            let name = t.header[ProcSort::Name.column()];
            assert!(name.width() >= 120.0, "{width}: Name is {}", name.width());
            assert!(
                t.visible.contains(&ProcSort::Pid.column()),
                "{width}: PID stays"
            );
            if width >= 700.0 {
                assert_eq!(t.visible.len(), COLUMNS.len(), "everything fits at 700");
            } else {
                assert!(
                    !t.visible.contains(&ProcSort::Ppid.column()),
                    "{width}: PPID goes first"
                );
            }
        }
    }

    #[test]
    fn a_widened_column_cannot_push_the_table_out_of_the_panel() {
        let width = 420.0;
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass_at(&ctx, &mut v, width, vec![]);
        }
        let t = v.last_table.as_ref().expect("a table");
        let (pid, name) = (
            t.header[ProcSort::Pid.column()],
            t.header[ProcSort::Name.column()],
        );
        let before = pid.width();
        let grip = egui::pos2((pid.right() + name.left()) / 2.0, pid.center().y);
        for events in table::testing::drag(grip, 300.0) {
            pass_at(&ctx, &mut v, width, events);
        }
        for _ in 0..2 {
            pass_at(&ctx, &mut v, width, vec![]);
        }
        let t = v.last_table.as_ref().expect("a table");
        let pid = t.header[ProcSort::Pid.column()];
        assert!(
            pid.width() > before + 1.0,
            "the drag widened PID: {before} -> {}",
            pid.width()
        );
        assert!(
            t.rect.right() <= width + 0.5,
            "the table fits: {:?}",
            t.rect
        );
        for &col in &t.visible {
            assert!(
                t.header[col].right() <= t.rect.right() + 0.5,
                "title {col} inside"
            );
        }
        assert!(t.header[ProcSort::Name.column()].width() >= 120.0);
    }

    #[test]
    fn the_sort_arrow_shows_in_narrow_columns() {
        for width in [300.0, 420.0] {
            for sort in [ProcSort::Pid, ProcSort::Cpu, ProcSort::Name] {
                let ctx = egui::Context::default();
                let mut v = loaded();
                v.click_column(sort);
                v.click_column(sort);
                for _ in 0..3 {
                    pass_at(&ctx, &mut v, width, vec![]);
                }
                let t = v.last_table.as_ref().expect("a table");
                let header = t.header[sort.column()];
                let arrow = t.arrow.expect("an arrow");
                assert!(
                    arrow.width() > 0.0 && header.contains_rect(arrow),
                    "{width} {sort:?}: arrow {arrow:?} outside {header:?}"
                );
            }
        }
    }

    #[test]
    fn a_hidden_sort_column_is_named_and_hidden_values_show_in_the_bar() {
        let visible = [0, 1, 4];
        assert_eq!(
            table::hidden_sort_hint(&COLUMNS, &visible, 6).as_deref(),
            Some("Sorted by PPID")
        );
        assert_eq!(table::hidden_sort_hint(&COLUMNS, &visible, 1), None);
        let p = pp(4021, 412, "u0_a190", "com.example.notes");
        assert_eq!(
            bar_text(&p),
            "PID 4021 · u0_a190 · parent 412 · com.example.notes"
        );
    }

    #[test]
    fn deep_trees_indent_at_most_six_levels_and_leaf_roots_line_up() {
        assert_eq!(indent_of(0), 0.0);
        assert_eq!(indent_of(3), 48.0);
        assert_eq!(indent_of(6), 96.0);
        assert_eq!(indent_of(40), 96.0);
        // In the tree a root without children starts its name where a root
        // with children does (after the triangle's room).
        let leaf = TreeRow {
            pid: 1,
            ..Default::default()
        };
        let parent = TreeRow {
            pid: 2,
            has_children: true,
            expanded: true,
            ..Default::default()
        };
        assert_eq!(name_offset(&leaf, true), name_offset(&parent, true));
        assert_eq!(name_offset(&leaf, false), 0.0, "no room without the tree");
        let deep = TreeRow {
            pid: 3,
            depth: 30,
            ..Default::default()
        };
        assert_eq!(
            name_offset(&deep, true),
            name_offset(&TreeRow { depth: 6, ..deep }, true)
        );
    }

    #[test]
    fn the_bar_ends_when_the_selected_process_is_filtered_out() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        v.selected_pid = Some(4021);
        for _ in 0..2 {
            pass(&ctx, &mut v, vec![]);
        }
        assert!(!v.bar.is_empty(), "the bar acts on 4021");
        v.filter = "adbd".into();
        pass(&ctx, &mut v, vec![]);
        assert!(v.bar.is_empty(), "4021 isn't shown: no buttons for it");
    }

    #[test]
    fn a_tree_turned_on_before_the_list_expands_when_it_arrives() {
        let mut v = ProcessesView::default();
        v.set_tree(true);
        v.set_list(family());
        assert_eq!(v.visible().len(), 7, "expanded once the list came");
        // Collapse everything; off and on again keeps it collapsed.
        v.expanded.clear();
        v.set_tree(false);
        v.set_tree(true);
        assert_eq!(v.visible().len(), 1, "only init");
        v.set_list(family());
        assert_eq!(v.visible().len(), 1, "a refresh keeps it too");
    }

    #[test]
    fn clicking_a_title_sorts_by_it() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        let name = v.last_table.as_ref().expect("table").header[ProcSort::Name.column()];
        click(&ctx, &mut v, name.center());
        assert_eq!((v.sort, v.descending), (ProcSort::Name, false));
        pass(&ctx, &mut v, vec![]);
        let name = v.last_table.as_ref().expect("table").header[ProcSort::Name.column()];
        click(&ctx, &mut v, name.center());
        assert_eq!(
            (v.sort, v.descending),
            (ProcSort::Name, true),
            "again: the other way"
        );
        assert_eq!(v.visible()[0].name, "zygote64");
    }

    #[test]
    fn the_action_bar_acts_on_the_selected_row() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        assert!(v.bar.is_empty(), "nothing selected: no buttons");
        // Click the row of com.example.notes (pid 4021, the fifth by pid).
        let row = v
            .last_table
            .as_ref()
            .expect("table")
            .cells
            .iter()
            .find(|(r, c, _)| *r == 4 && *c == ProcSort::User.column())
            .map(|(_, _, rect)| *rect)
            .expect("row 4");
        click(&ctx, &mut v, row.center());
        assert_eq!(v.selected_pid, Some(4021));
        pass(&ctx, &mut v, vec![]);
        let stop = v
            .bar
            .iter()
            .find(|(n, _)| *n == "Stop app")
            .map(|(_, r)| *r)
            .expect("Stop app");
        answered(&mut v, 4021, Some("com.example.notes"), 10190);
        pass(&ctx, &mut v, vec![]);
        let out = click(&ctx, &mut v, stop.center());
        assert!(
            out.iter().all(|c| !matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::App { .. },
                    ..
                }
            )),
            "it only asks: {out:?}"
        );
        assert_eq!(v.confirm_stop.as_deref(), Some("com.example.notes"));
        pass(&ctx, &mut v, vec![]);
        let kill = v
            .bar
            .iter()
            .find(|(n, _)| *n == "Kill")
            .map(|(_, r)| *r)
            .expect("Kill");
        click(&ctx, &mut v, kill.center());
        assert_eq!(v.confirm_kill, Some((4021, "com.example.notes".into())));
        assert!(v.confirm_stop.is_none(), "one question at a time");
    }

    /// The bar under the table and the detail pane offer Stop app and Kill
    /// in the same order.
    #[test]
    fn the_bar_puts_stop_app_before_kill_like_the_pane() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        v.selected_pid = Some(4021);
        answered(&mut v, 4021, Some("com.example.notes"), 10190);
        pass(&ctx, &mut v, vec![]);
        let names: Vec<&str> = v.bar.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["Stop app", "Kill"]);
        assert!(v.bar[0].1.left() < v.bar[1].1.left());
    }

    #[test]
    fn arrow_keys_move_the_selection_through_the_table() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        pass(&ctx, &mut v, vec![]);
        v.nav.focused = true;
        v.selected_pid = Some(1);
        let down = egui::Event::Key {
            key: egui::Key::ArrowDown,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        pass(&ctx, &mut v, vec![down]);
        assert_eq!(v.selected_pid, Some(300));
    }

    fn press_key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn detail_of(pid: u32) -> ProcessDetail {
        ProcessDetail {
            pid,
            cmdline: "com.example.notes".into(),
            uid: Some(10190),
            package: Some("com.example.notes".into()),
            parent: Some((300, "zygote64".into())),
            ports: vec![aemu_core::OpenPort {
                proto: "tcp",
                address: "127.0.0.1".into(),
                port: 8080,
                state: "LISTEN".into(),
            }],
            files: vec!["/dev/null".into()],
            root_only_note: None,
            claimed_package: None,
            uid_packages: vec!["com.example.notes".into()],
            files_total: 1,
            fds_total: Some(2),
            ports_total: 1,
            ports_incomplete: false,
            cut: false,
        }
    }

    fn detail_commands(out: &[Command]) -> Vec<u32> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::ProcessDetail(pid),
                    ..
                } => Some(*pid),
                _ => None,
            })
            .collect()
    }

    /// A view with process 4021 selected, its detail pane open and answered.
    fn with_pane(ctx: &egui::Context, width: f32) -> ProcessesView {
        let mut v = loaded();
        pass_at(ctx, &mut v, width, vec![]);
        v.nav.focused = true;
        v.selected_pid = Some(4021);
        let out = pass_at(ctx, &mut v, width, vec![press_key(egui::Key::Enter)]);
        assert_eq!(detail_commands(&out), [4021]);
        v.set_detail(detail_of(4021));
        for _ in 0..3 {
            pass_at(ctx, &mut v, width, vec![]);
        }
        v
    }

    #[test]
    fn enter_opens_the_detail_pane_and_escape_closes_it() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        pass(&ctx, &mut v, vec![]);
        v.nav.focused = true;
        v.selected_pid = Some(4021);
        let out = pass(&ctx, &mut v, vec![press_key(egui::Key::Enter)]);
        assert_eq!(detail_commands(&out), [4021]);
        assert_eq!(v.detail_for, Some(4021));
        assert!(v.detail.is_none(), "loading");
        v.set_detail(detail_of(4021));
        assert!(v.detail.is_some());
        pass(&ctx, &mut v, vec![press_key(egui::Key::Escape)]);
        assert_eq!(v.detail_for, None);
        assert!(v.detail.is_none());
        assert!(v.nav.focused, "the first Escape only closes the pane");
        pass(&ctx, &mut v, vec![press_key(egui::Key::Escape)]);
        assert!(!v.nav.focused, "the second gives the keyboard back");
    }

    #[test]
    fn a_double_click_opens_the_pane_and_a_single_click_only_selects() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        let row = v
            .last_table
            .as_ref()
            .expect("table")
            .cells
            .iter()
            .find(|(r, c, _)| *r == 3 && *c == ProcSort::Pid.column())
            .map(|(_, _, rect)| *rect)
            .expect("row 3");
        let [press, release] = click_at(row.center());
        let mut out = pass(&ctx, &mut v, press.clone());
        out.extend(pass(&ctx, &mut v, release.clone()));
        assert!(detail_commands(&out).is_empty(), "{out:?}");
        assert_eq!(v.detail_for, None);
        assert!(v.selected_pid.is_some());
        let pid = v.selected_pid.unwrap();
        out.extend(pass(&ctx, &mut v, press));
        out.extend(pass(&ctx, &mut v, release));
        assert_eq!(detail_commands(&out), [pid], "{out:?}");
        assert_eq!(v.detail_for, Some(pid));
    }

    /// The pid was reused between the list and the answer: the device's
    /// package isn't the listed process's, so Stop app isn't offered for it.
    #[test]
    fn an_answer_for_another_app_at_the_pid_verifies_nothing() {
        let mut v = loaded();
        let mut d = detail_of(4021);
        d.cmdline = "com.other.app".into();
        d.package = Some("com.other.app".into());
        v.set_detail(d);
        let p = v.list.iter().find(|p| p.pid == 4021).unwrap().clone();
        assert_eq!(v.verdict(&p), Verdict::Unverified);
    }

    /// What was checked about pids no longer listed is dropped.
    #[test]
    fn checks_of_pids_that_left_the_list_are_dropped() {
        let mut v = loaded();
        v.set_detail(detail_of(4021));
        assert!(v.checked.contains_key(&4021));
        let rest: Vec<ProcessInfo> = v.list.iter().filter(|p| p.pid != 4021).cloned().collect();
        v.apply_list(rest);
        assert!(!v.checked.contains_key(&4021), "{:?}", v.checked.keys());
    }

    /// The pane offers Stop app only for the listed process's own package.
    #[test]
    fn the_pane_hides_stop_app_for_another_apps_answer() {
        let ctx = egui::Context::default();
        let mut v = with_pane(&ctx, 600.0);
        let mut d = detail_of(4021);
        d.cmdline = "com.other.app".into();
        d.package = Some("com.other.app".into());
        v.set_detail(d);
        for _ in 0..2 {
            pass_at(&ctx, &mut v, 600.0, vec![]);
        }
        assert!(
            v.pane_buttons.iter().all(|(n, _)| *n != "Stop app"),
            "{:?}",
            v.pane_buttons
        );
        assert!(v.pane_buttons.iter().any(|(n, _)| *n == "Kill"));
    }

    #[test]
    fn a_detail_for_another_process_or_after_closing_is_ignored() {
        let mut v = loaded();
        v.open_detail("d", 4021, &mut vec![]);
        v.set_detail(detail_of(300));
        assert!(v.detail.is_none(), "not the open process");
        v.detail_error(300);
        assert!(!v.detail_failed);
        v.detail_error(4021);
        assert!(v.detail_failed);
        v.open_detail("d", 300, &mut vec![]);
        assert!(
            !v.detail_failed && v.detail.is_none(),
            "a new open starts again"
        );
        v.close_detail();
        v.set_detail(detail_of(300));
        assert!(v.detail.is_none(), "a late answer after Close");
    }

    #[test]
    fn the_panes_buttons_jump_to_the_log_and_ask_before_stopping() {
        let ctx = egui::Context::default();
        let mut v = with_pane(&ctx, 600.0);
        let find = |v: &ProcessesView, name: &str| {
            v.pane_buttons
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("{name} in {:?}", v.pane_buttons))
        };
        let kill = find(&v, "Kill");
        click(&ctx, &mut v, kill.center());
        assert_eq!(v.confirm_kill, Some((4021, "com.example.notes".into())));
        pass(&ctx, &mut v, vec![]);
        let stop = find(&v, "Stop app");
        click(&ctx, &mut v, stop.center());
        assert_eq!(v.confirm_stop.as_deref(), Some("com.example.notes"));
        assert!(v.confirm_kill.is_none());
        pass(&ctx, &mut v, vec![]);
        let logcat = find(&v, "Logcat for this PID");
        click(&ctx, &mut v, logcat.center());
        assert_eq!(v.jump_to_log, Some(4021));
        pass(&ctx, &mut v, vec![]);
        let close = find(&v, "Close");
        click(&ctx, &mut v, close.center());
        assert_eq!(v.detail_for, None);
    }

    #[test]
    fn the_pane_sits_under_the_table_and_fits_narrow_panels() {
        for width in [300.0, 420.0, 700.0] {
            let ctx = egui::Context::default();
            let v = with_pane(&ctx, width);
            let pane = v.pane.expect("a pane");
            let t = v.last_table.as_ref().expect("a table");
            assert!(
                pane.left() >= -0.5 && pane.right() <= width + 0.5,
                "{width}: {pane:?}"
            );
            assert!(pane.bottom() <= 500.5, "{width}: {pane:?}");
            assert!(
                t.rect.bottom() <= pane.top() + 0.5,
                "{width}: table {:?} pane {pane:?}",
                t.rect
            );
            assert!(
                t.rect.right() <= width + 0.5,
                "{width}: the table still fits"
            );
            for (name, r) in &v.pane_buttons {
                assert!(
                    r.left() >= -0.5 && r.right() <= width + 0.5,
                    "{width}: {name} {r:?} outside the panel"
                );
            }
        }
    }

    fn answered(v: &mut ProcessesView, pid: u32, package: Option<&str>, uid: u32) {
        let mut d = detail_of(pid);
        d.package = package.map(str::to_owned);
        d.uid = Some(uid);
        v.set_detail(d);
    }

    #[test]
    fn stop_app_waits_for_the_device_to_confirm_the_apps_package() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        v.selected_pid = Some(4021);
        let out = pass(&ctx, &mut v, vec![]);
        assert_eq!(detail_commands(&out), [4021], "the check is asked for");
        let out = pass(&ctx, &mut v, vec![]);
        assert!(detail_commands(&out).is_empty(), "once: {out:?}");
        let p = v.list.iter().find(|p| p.pid == 4021).unwrap().clone();
        assert_eq!(v.verdict(&p), Verdict::Checking);
        let stop = |v: &ProcessesView| {
            v.bar
                .iter()
                .find(|(n, _)| *n == "Stop app")
                .map(|(_, r)| *r)
                .expect("Stop app")
        };
        let at = stop(&v).center();
        click(&ctx, &mut v, at);
        assert!(v.confirm_stop.is_none(), "disabled while checking");
        answered(&mut v, 4021, Some("com.example.notes"), 10190);
        assert_eq!(
            v.verdict(&p),
            Verdict::Verified {
                package: "com.example.notes".into(),
                uid: Some(10190)
            }
        );
        pass(&ctx, &mut v, vec![]);
        let at = stop(&v).center();
        click(&ctx, &mut v, at);
        assert_eq!(v.confirm_stop.as_deref(), Some("com.example.notes"));
        assert_eq!(v.confirm_stop_uid, Some(10190));
    }

    #[test]
    fn a_process_named_like_another_app_gets_no_stop_app() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        v.selected_pid = Some(4021);
        pass(&ctx, &mut v, vec![]);
        // The device lists another app for the uid: nothing is verified.
        let mut d = detail_of(4021);
        d.package = None;
        d.claimed_package = Some("com.example.notes".into());
        d.uid_packages = vec!["com.other.app".into()];
        v.open_detail("d", 4021, &mut vec![]);
        v.set_detail(d);
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        let p = v.list.iter().find(|p| p.pid == 4021).unwrap().clone();
        assert_eq!(v.verdict(&p), Verdict::Unverified);
        let stop = v.bar.iter().find(|(n, _)| *n == "Stop app").unwrap().1;
        click(&ctx, &mut v, stop.center());
        assert!(v.confirm_stop.is_none());
        assert!(
            v.pane_buttons.iter().all(|(n, _)| *n != "Stop app"),
            "the pane offers no Stop app: {:?}",
            v.pane_buttons
        );
        // A failed check is not a pass either.
        let mut v = loaded();
        v.selected_pid = Some(4021);
        v.check_pending = Some(4021);
        v.detail_error(4021);
        assert_eq!(v.verdict(&p), Verdict::Unverified);
        // A reused pid with another name is checked again.
        v.list.iter_mut().find(|q| q.pid == 4021).unwrap().name = "com.evil.app".into();
        let q = v.list.iter().find(|q| q.pid == 4021).unwrap().clone();
        assert_eq!(v.verdict(&q), Verdict::Checking);
    }

    #[test]
    fn kill_is_disabled_in_the_pane_when_the_process_is_gone() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        pass(&ctx, &mut v, vec![]);
        v.open_detail("d", 9999, &mut vec![]);
        v.set_detail(detail_of(9999));
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        let kill = v.pane_buttons.iter().find(|(n, _)| *n == "Kill").unwrap().1;
        click(&ctx, &mut v, kill.center());
        assert!(v.confirm_kill.is_none());
    }

    #[test]
    fn caps_and_cut_answers_are_told() {
        let mut d = detail_of(4021);
        assert!(cap_notes(&d).is_empty());
        d.files_total = 800;
        d.files = vec!["x".into(); 500];
        d.ports_total = 250;
        d.ports = vec![d.ports[0].clone(); 200];
        d.ports_incomplete = true;
        d.fds_total = Some(5000);
        d.cut = true;
        let notes = cap_notes(&d).join("\n");
        for want in [
            "500 of 800 open files",
            "200 of 250 sockets",
            "may be incomplete",
            "3000 of 5000",
            "cut short",
        ] {
            assert!(notes.contains(want), "{want:?} in {notes:?}");
        }
    }

    // ---- The row menu and the Properties window ----

    /// One pass of the tab and the Properties window on a `kind` device;
    /// the commands and what egui output (the clipboard).
    fn pass_on(
        ctx: &egui::Context,
        v: &mut ProcessesView,
        kind: DeviceKind,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, egui::PlatformOutput) {
        let mut out = vec![];
        let mut output = ctx.run_ui(input((600.0, 500.0), events), |ui| {
            v.ui(ui, "d", kind, 1.0, &Busy::default(), &mut out);
            v.properties_window(ui.ctx(), "d", kind, &mut out);
        });
        output.textures_delta.clear();
        (out, output.platform_output)
    }

    fn row_rect(v: &ProcessesView, pid: u32) -> egui::Rect {
        let t = v.last_table.as_ref().expect("table");
        let row = v.shown.iter().position(|r| r.pid == pid).expect("shown");
        t.cells
            .iter()
            .find(|(r, c, _)| *r == row && *c == ProcSort::User.column())
            .map(|(_, _, rect)| *rect)
            .expect("cell")
    }

    /// Right-clicks the row of `pid` and draws until its menu shows.
    fn open_menu(ctx: &egui::Context, v: &mut ProcessesView, kind: DeviceKind, pid: u32) {
        for _ in 0..3 {
            pass_on(ctx, v, kind, vec![]);
        }
        let at = row_rect(v, pid).center();
        let [press, release] = crate::panels::table::testing::right_click_at(at);
        pass_on(ctx, v, kind, press);
        pass_on(ctx, v, kind, release);
        pass_on(ctx, v, kind, vec![]);
    }

    fn menu_item<'a>(v: &'a ProcessesView, label: &str) -> &'a MenuItem {
        v.menu_items
            .iter()
            .find(|i| i.label == label)
            .unwrap_or_else(|| panic!("{label} in {:?}", v.menu_items))
    }

    /// Points at a submenu's button until its items show.
    fn open_submenu(ctx: &egui::Context, v: &mut ProcessesView, kind: DeviceKind, sub: &str) {
        let at = menu_item(v, sub).rect.center();
        for _ in 0..3 {
            pass_on(ctx, v, kind, vec![egui::Event::PointerMoved(at)]);
        }
    }

    /// Clicks a menu item (a submenu's after pointing at `submenu`).
    fn click_item(
        ctx: &egui::Context,
        v: &mut ProcessesView,
        kind: DeviceKind,
        submenu: Option<&str>,
        label: &str,
    ) -> (Vec<Command>, egui::PlatformOutput) {
        if let Some(sub) = submenu {
            open_submenu(ctx, v, kind, sub);
        }
        let at = menu_item(v, label).rect.center();
        let mut out = pass_on(ctx, v, kind, vec![egui::Event::PointerMoved(at)]).0;
        let [press, release] = click_at(at);
        out.extend(pass_on(ctx, v, kind, press).0);
        let (more, platform) = pass_on(ctx, v, kind, release);
        out.extend(more);
        (out, platform)
    }

    fn props_of(pid: u32, exe: Option<&str>) -> ProcessProperties {
        let path = |p: &str| aemu_core::DevicePath {
            shown: p.into(),
            exact: Some(p.into()),
        };
        ProcessProperties {
            pid,
            name: Some("e.notes".into()),
            user: Some("u0_a190".into()),
            exe: exe.map(path),
            cwd: Some(path("/")),
            ..Default::default()
        }
    }

    fn asks_properties(out: &[Command], pid: u32) -> bool {
        out.iter().any(|c| {
            matches!(c, Command::Tool { cmd: ToolCommand::ProcessProperties(p), .. } if *p == pid)
        })
    }

    #[test]
    fn a_right_click_selects_the_row_and_opens_its_menu() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 4021);
        assert_eq!(v.selected_pid, Some(4021));
        let labels: Vec<&str> = v.menu_items.iter().map(|i| i.label).collect();
        assert_eq!(
            labels,
            [
                "Properties…",
                "Show in Logcat",
                "Show details",
                "Search memory…",
                "Stop app…",
                "Kill…",
                "Go to",
                "Copy"
            ],
            "the submenus' items show when pointed at"
        );
        // In the menu, Go to and Copy sit between Properties and Logcat.
        let y = |l| menu_item(&v, l).rect.top();
        assert!(y("Properties…") < y("Go to") && y("Go to") < y("Copy"));
        assert!(y("Copy") < y("Show in Logcat"));
        assert!(menu_item(&v, "Kill…").enabled);
        // Stop app waits for the device to confirm the app.
        assert_eq!(
            menu_item(&v, "Stop app…").reason,
            Some("Checking which app this is…")
        );
    }

    #[test]
    fn properties_opens_the_window_and_asks_the_device() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        let (out, _) = click_item(&ctx, &mut v, DeviceKind::Research, None, "Properties…");
        assert!(asks_properties(&out, 612), "{out:?}");
        assert_eq!(detail_commands(&out), [612], "the open files too");
        assert_eq!(v.props_window.as_ref().map(|w| w.pid), Some(612));
        v.set_properties(props_of(612, Some("/system/bin/adbd")));
        pass_on(&ctx, &mut v, DeviceKind::Research, vec![]);
        assert!(v.window.is_some(), "the window shows");
        // Its Go to goes to the executable's folder, the file selected.
        let go = v
            .window_buttons
            .iter()
            .find(|(n, _)| *n == "Path")
            .map(|(_, r)| *r)
            .expect("Go to");
        let [press, release] = click_at(go.center());
        pass_on(&ctx, &mut v, DeviceKind::Research, press);
        pass_on(&ctx, &mut v, DeviceKind::Research, release);
        assert_eq!(
            v.open_in_files,
            Some(FilesJump {
                folder: "/system/bin".into(),
                select: Some("adbd".into())
            })
        );
        // Another process's answer doesn't fill it.
        v.set_properties(props_of(300, None));
        let w = v.props_window.as_ref().unwrap();
        assert_eq!(w.props.as_ref().map(|p| p.pid), Some(612));
    }

    #[test]
    fn go_to_executable_reads_the_path_then_opens_its_folder() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        let (out, _) = click_item(
            &ctx,
            &mut v,
            DeviceKind::Research,
            Some("Go to"),
            "Executable",
        );
        assert!(asks_properties(&out, 612), "{out:?}");
        assert!(v.open_in_files.is_none(), "it waits for the path");
        v.set_properties(props_of(612, Some("/system/bin/adbd")));
        assert_eq!(
            v.open_in_files,
            Some(FilesJump {
                folder: "/system/bin".into(),
                select: Some("adbd".into())
            })
        );
        assert!(v.pending_goto.is_none());
    }

    #[test]
    fn a_path_that_cant_be_read_is_told_never_a_blank_jump() {
        let mut v = loaded();
        v.go_to(
            "d",
            612,
            GoTarget::Executable,
            DeviceKind::PlayStore,
            &mut vec![],
        );
        v.set_properties(props_of(612, None));
        assert!(v.open_in_files.is_none());
        let n = v.notice.take().expect("a notice");
        assert!(n.title.contains("executable of process 612"), "{n:?}");
        assert!(n.next_step.contains("root"), "{n:?}");
        // A process that ended: the device's error is told.
        v.go_to(
            "d",
            612,
            GoTarget::WorkingDir,
            DeviceKind::Research,
            &mut vec![],
        );
        v.properties_error(
            612,
            UserError {
                title: "Couldn't read the properties of process 612".into(),
                next_step: "It may have ended already.".into(),
                details: String::new(),
            },
        );
        assert!(v.notice.take().is_some() && v.open_in_files.is_none());
        // A path plain text would change can't be gone to.
        let mut odd = props_of(612, None);
        odd.exe = Some(aemu_core::DevicePath {
            shown: "/tmp/x\u{241b}".into(),
            exact: None,
        });
        v.go_to(
            "d",
            612,
            GoTarget::Executable,
            DeviceKind::Research,
            &mut vec![],
        );
        v.set_properties(odd);
        assert!(v.open_in_files.is_none() && v.notice.is_some());
    }

    #[test]
    fn files_jumps_take_the_folder_and_select_the_executable() {
        let j = |p, t| {
            let j = files_jump(p, t);
            (j.folder, j.select)
        };
        let s = |a: &str, b: Option<&str>| (a.to_owned(), b.map(str::to_owned));
        assert_eq!(
            j("/system/bin/app_process64", GoTarget::Executable),
            s("/system/bin", Some("app_process64"))
        );
        assert_eq!(
            j("/data/local/tmp/tool (deleted)", GoTarget::Executable),
            s("/data/local/tmp", Some("tool"))
        );
        assert_eq!(j("/init", GoTarget::Executable), s("/", Some("init")));
        assert_eq!(
            j("/data/user/0", GoTarget::WorkingDir),
            s("/data/user/0", None)
        );
    }

    #[test]
    fn app_data_is_offered_only_for_a_confirmed_app() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        open_submenu(&ctx, &mut v, DeviceKind::Research, "Go to");
        assert!(!menu_item(&v, "App data folder").enabled);
        assert!(menu_item(&v, "Executable").enabled);
        answered(&mut v, 4021, Some("com.example.notes"), 10190);
        v.go_to(
            "d",
            4021,
            GoTarget::AppData,
            DeviceKind::Research,
            &mut vec![],
        );
        assert_eq!(
            v.open_in_files.map(|j| j.folder).as_deref(),
            Some("/data/data/com.example.notes")
        );
    }

    #[test]
    fn kill_is_disabled_on_play_store_with_its_reason() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::PlayStore, 4021);
        let kill = menu_item(&v, "Kill…");
        assert!(!kill.enabled);
        assert_eq!(kill.reason, Some(NO_ROOT));
    }

    #[test]
    fn search_memory_item_only_for_app_processes() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        // A system process: off, with its reason as small text.
        open_menu(&ctx, &mut v, DeviceKind::Research, 1700);
        let item = menu_item(&v, memsearch::MENU_LABEL);
        assert!(!item.enabled);
        assert_eq!(item.reason, Some(memsearch::ONLY_APPS));
        // Play Store devices: Frida's root reason.
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::PlayStore, 4021);
        let item = menu_item(&v, memsearch::MENU_LABEL);
        assert_eq!(item.reason, Some(aemu_core::FRIDA_NEEDS_ROOT));
        // Frida's own reason, then an app process: picked, the panel opens
        // the window.
        let mut v = loaded();
        v.memory_frida = Some("Frida isn't downloaded");
        open_menu(&ctx, &mut v, DeviceKind::Research, 4021);
        let item = menu_item(&v, memsearch::MENU_LABEL);
        assert_eq!(item.reason, Some("Frida isn't downloaded"));
        let mut v = loaded();
        let ctx = egui::Context::default();
        open_menu(&ctx, &mut v, DeviceKind::Research, 4021);
        assert!(menu_item(&v, memsearch::MENU_LABEL).enabled);
        click_item(
            &ctx,
            &mut v,
            DeviceKind::Research,
            None,
            memsearch::MENU_LABEL,
        );
        assert_eq!(
            v.search_memory,
            Some((4021, "com.example.notes".to_owned()))
        );
    }

    #[test]
    fn kill_on_research_opens_the_confirmation() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        let (out, _) = click_item(&ctx, &mut v, DeviceKind::Research, None, "Kill…");
        assert_eq!(v.confirm_kill, Some((612, "adbd".into())));
        assert!(
            out.iter().all(|c| !matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::KillProcess(_),
                    ..
                }
            )),
            "it only asks"
        );
    }

    #[test]
    fn copy_pid_puts_it_on_the_clipboard() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 4021);
        let (_, platform) = click_item(&ctx, &mut v, DeviceKind::Research, Some("Copy"), "PID");
        assert!(
            platform
                .commands
                .iter()
                .any(|c| matches!(c, egui::OutputCommand::CopyText(t) if t == "4021")),
            "{:?}",
            platform.commands
        );
    }

    #[test]
    fn copy_command_line_waits_for_the_device_when_unknown() {
        let mut v = loaded();
        let mut out = vec![];
        v.act(
            "d",
            612,
            MenuAction::CopyCmdline,
            DeviceKind::Research,
            &mut out,
        );
        assert_eq!(detail_commands(&out), [612]);
        let mut d = detail_of(612);
        d.cmdline = "/system/bin/adbd --root_seclabel=u:r:su:s0".into();
        v.set_detail(d);
        assert_eq!(
            v.copy_out.as_deref(),
            Some("/system/bin/adbd --root_seclabel=u:r:su:s0")
        );
    }

    #[test]
    fn show_in_logcat_and_show_details_act_on_the_row() {
        let mut v = loaded();
        let mut out = vec![];
        v.act(
            "d",
            612,
            MenuAction::ShowInLogcat,
            DeviceKind::Research,
            &mut out,
        );
        assert_eq!(v.jump_to_log, Some(612));
        v.act(
            "d",
            612,
            MenuAction::ShowDetails,
            DeviceKind::Research,
            &mut out,
        );
        assert_eq!((v.detail_for, v.selected_pid), (Some(612), Some(612)));
    }

    #[test]
    fn a_disabled_menu_item_shows_its_reason_as_text() {
        let ctx = egui::Context::default();
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            super::menu_item(ui, "Stop app…", Err("Not an app's process."), &mut vec![]);
            super::menu_item(ui, "Copy", Ok(()), &mut vec![]);
        });
        assert!(t.iter().any(|s| s == "Not an app's process."), "{t:?}");
    }

    #[test]
    fn properties_say_why_a_field_is_missing_as_text() {
        let w = PropsWindow {
            pid: 612,
            name: "com.example".into(),
            props: None,
            props_failed: false,
            detail: None,
            detail_failed: false,
        };
        let ctx = egui::Context::default();
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            props_body(ui, &w, DeviceKind::PlayStore, &|_| None, &mut |_, _| {});
        });
        let reason = missing_reason(DeviceKind::PlayStore, false);
        assert!(t.iter().any(|s| s.contains(reason)), "{t:?}");
    }

    #[test]
    fn missing_fields_say_why() {
        assert!(missing_reason(DeviceKind::PlayStore, false).contains("root"));
        assert!(missing_reason(DeviceKind::Research, true).contains("ended"));
        assert_eq!(cpu_ms_text(4280), "4.28 s");
        assert_eq!(cpu_ms_text(723_500), "12 min 3.50 s");
    }

    // ---- The tree's look and keys ----

    /// (pid, depth, last, rails, children) of each row.
    fn shape(rows: &[TreeRow]) -> Vec<(u32, u16, bool, u64, u32)> {
        rows.iter()
            .map(|r| (r.pid, r.depth, r.last, r.rails, r.children))
            .collect()
    }

    #[test]
    fn the_tree_knows_last_siblings_and_which_rails_go_on() {
        let list = family();
        let rows = build_tree(
            &list,
            &all_open(&list),
            key(ProcSort::Pid),
            &Default::default(),
        );
        assert_eq!(
            shape(&rows),
            [
                (1, 0, true, 0, 2),
                (300, 1, false, 0, 3),
                (1700, 2, false, 0b1, 0),
                (4021, 2, false, 0b1, 1),
                (5000, 3, true, 0b11, 0),
                (4100, 2, true, 0b1, 0),
                (612, 1, true, 0, 0),
            ]
        );
        // Collapsed: the children are counted, not shown.
        let open: BTreeSet<u32> = [1].into();
        let rows = build_tree(&list, &open, key(ProcSort::Pid), &Default::default());
        assert_eq!(
            shape(&rows),
            [
                (1, 0, true, 0, 2),
                (300, 1, false, 0, 3),
                (612, 1, true, 0, 0)
            ]
        );
        assert!(!rows[1].expanded);
        // A filter keeps the match and its parents: each the last one kept.
        let filter = ProcessFilter {
            text: "helper".into(),
            app: None,
            hide_root: false,
        };
        let rows = build_tree(&list, &BTreeSet::new(), key(ProcSort::Pid), &filter);
        assert_eq!(
            shape(&rows),
            [
                (1, 0, true, 0, 1),
                (300, 1, true, 0, 1),
                (4021, 2, true, 0, 1),
                (5000, 3, true, 0, 0),
            ]
        );
    }

    #[test]
    fn guides_draw_rails_and_an_elbow_into_each_row() {
        let x = |k: f32| 10.0 + k * INDENT + INDENT / 2.0;
        let row = |depth, last, rails| TreeRow {
            pid: 1,
            depth,
            last,
            rails,
            ..Default::default()
        };
        // A root has no guides.
        assert!(guide_lines(&row(0, true, 0), 10.0, 0.0, 20.0).is_empty());
        // 5000: rails at levels 0 and 1, then └ at level 2.
        let g = guide_lines(&row(3, true, 0b11), 10.0, 0.0, 20.0);
        assert!(g.contains(&(0, egui::pos2(x(0.0), 0.0), egui::pos2(x(0.0), 20.0))));
        assert!(g.contains(&(1, egui::pos2(x(1.0), 0.0), egui::pos2(x(1.0), 20.0))));
        assert!(g.contains(&(2, egui::pos2(x(2.0), 0.0), egui::pos2(x(2.0), 10.0))));
        assert!(
            g.iter()
                .any(|(l, a, b)| *l == 2 && a.y == 10.0 && b.y == 10.0 && a.x == x(2.0))
        );
        // 4021: a rail at level 0 and ├ (full height) at level 1; no rail
        // where the ancestor was the last child.
        let g = guide_lines(&row(2, false, 0b1), 10.0, 0.0, 20.0);
        assert!(g.contains(&(1, egui::pos2(x(1.0), 0.0), egui::pos2(x(1.0), 20.0))));
        assert_eq!(g.iter().filter(|(l, ..)| *l == 0).count(), 1);
        let g = guide_lines(&row(2, false, 0), 10.0, 0.0, 20.0);
        assert!(g.iter().all(|(l, ..)| *l != 0));
        // A row deeper than the indent cap draws within the shown levels.
        let deep = guide_lines(&row(40, false, u64::MAX), 10.0, 0.0, 20.0);
        assert!(deep.iter().all(|(l, ..)| *l < MAX_INDENT));
        assert!(deep.iter().any(|(l, ..)| *l == MAX_INDENT - 1));
    }

    #[test]
    fn the_focused_row_lights_its_childrens_guides() {
        let list = family();
        let parent_of = |pid: u32| list.iter().find(|p| p.pid == pid).map(|p| p.ppid);
        // Focus on zygote (300, depth 1): its descendants' level-1 guides.
        let focus = Some((300, 1));
        assert_eq!(accent_level(4021, 2, focus, &parent_of), Some(1));
        assert_eq!(accent_level(5000, 3, focus, &parent_of), Some(1));
        assert_eq!(accent_level(612, 1, focus, &parent_of), None, "a sibling");
        assert_eq!(accent_level(300, 1, focus, &parent_of), None, "itself");
        assert_eq!(accent_level(5000, 3, None, &parent_of), None);
    }

    #[test]
    fn a_collapsed_parent_shows_its_child_count() {
        let p = pp(300, 1, "root", "zygote64");
        let collapsed = TreeRow {
            pid: 300,
            has_children: true,
            children: 3,
            ..Default::default()
        };
        assert_eq!(tree_name(&p, &collapsed, true), "zygote64 (3)");
        let open = TreeRow {
            expanded: true,
            ..collapsed
        };
        assert_eq!(tree_name(&p, &open, true), "zygote64");
        assert_eq!(
            tree_name(&p, &collapsed, false),
            "zygote64",
            "not in the list"
        );
    }

    fn tree_view(ctx: &egui::Context) -> ProcessesView {
        let mut v = loaded();
        v.set_tree(true);
        for _ in 0..3 {
            pass(ctx, &mut v, vec![]);
        }
        v
    }

    #[test]
    fn the_chevron_toggles_its_row() {
        let ctx = egui::Context::default();
        let mut v = tree_view(&ctx);
        assert!(v.expanded.contains(&300));
        let at = v
            .chevrons
            .iter()
            .find(|(pid, _)| *pid == 300)
            .map(|(_, r)| *r)
            .expect("a chevron on zygote64");
        assert!(at.width() >= INDENT, "a decent hit area: {at:?}");
        click(&ctx, &mut v, at.center());
        assert!(!v.expanded.contains(&300));
        pass(&ctx, &mut v, vec![]);
        assert!(
            v.chevrons.iter().all(|(pid, _)| *pid != 1700),
            "leaves have no chevron"
        );
    }

    #[test]
    fn expand_all_and_collapse_all() {
        let ctx = egui::Context::default();
        let mut v = tree_view(&ctx);
        let button = |v: &ProcessesView, name: &str| {
            v.toolbar
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("{name}"))
        };
        let at = button(&v, "Collapse all").center();
        click(&ctx, &mut v, at);
        assert!(v.expanded.is_empty());
        pass(&ctx, &mut v, vec![]);
        assert_eq!(v.shown.len(), 1, "only init shows");
        let at = button(&v, "Expand all").center();
        click(&ctx, &mut v, at);
        assert_eq!(v.expanded, [1, 300, 4021].into());
        // Without the tree they are off.
        v.set_tree(false);
        pass(&ctx, &mut v, vec![]);
        assert!(v.toolbar.iter().all(|(n, _)| *n != "Expand all"));
    }

    #[test]
    fn left_and_right_walk_the_tree() {
        let ctx = egui::Context::default();
        let mut v = tree_view(&ctx);
        v.nav.focused = true;
        v.selected_pid = Some(300);
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowLeft)]);
        assert!(!v.expanded.contains(&300), "← collapses an open row");
        assert_eq!(v.selected_pid, Some(300));
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowLeft)]);
        assert_eq!(v.selected_pid, Some(1), "← again goes to the parent");
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowRight)]);
        assert_eq!(
            v.selected_pid,
            Some(300),
            "→ on an open row: its first child"
        );
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowRight)]);
        assert!(v.expanded.contains(&300), "→ expands a closed row");
        assert_eq!(v.selected_pid, Some(300));
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowRight)]);
        assert_eq!(v.selected_pid, Some(1700));
        // A leaf: → does nothing.
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowRight)]);
        assert_eq!(v.selected_pid, Some(1700));
    }

    // ---- Fix round 1 ----

    /// The family with one more process at the top, so every row below
    /// moves down by one.
    fn shifted() -> Vec<ProcessInfo> {
        let mut list = family();
        list.push(pp(2, 0, "root", "kthreadd"));
        list
    }

    #[test]
    fn a_reordered_list_leaves_the_open_menu_on_its_process() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        let row = v.shown.iter().position(|r| r.pid == 612).unwrap();
        v.apply_list(shifted());
        pass_on(&ctx, &mut v, DeviceKind::Research, vec![]);
        assert_ne!(v.shown.get(row).map(|r| r.pid), Some(612), "the rows moved");
        assert!(menu_item(&v, "Kill…").enabled, "{:?}", v.menu_items);
        click_item(&ctx, &mut v, DeviceKind::Research, None, "Kill…");
        assert_eq!(v.confirm_kill, Some((612, "adbd".into())));
        // Properties too.
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        v.apply_list(family());
        pass_on(&ctx, &mut v, DeviceKind::Research, vec![]);
        click_item(&ctx, &mut v, DeviceKind::Research, None, "Properties…");
        assert_eq!(v.props_window.as_ref().map(|w| w.pid), Some(612));
    }

    #[test]
    fn a_list_waits_while_a_row_menu_is_open() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        // The pointer leaves the table for the menu.
        let at = menu_item(&v, "Kill…").rect.center();
        pass_on(
            &ctx,
            &mut v,
            DeviceKind::Research,
            vec![egui::Event::PointerMoved(at)],
        );
        v.set_list(shifted());
        assert!(v.has_deferred(), "the list waits for the menu");
        pass_on(&ctx, &mut v, DeviceKind::Research, vec![]);
        assert!(v.list.iter().all(|p| p.pid != 2), "not applied while open");
    }

    #[test]
    fn a_menu_whose_process_ended_or_changed_disables_its_items() {
        for gone in [true, false] {
            let ctx = egui::Context::default();
            let mut v = loaded();
            open_menu(&ctx, &mut v, DeviceKind::Research, 612);
            let mut list = family();
            if gone {
                list.retain(|p| p.pid != 612);
            } else {
                // The pid now belongs to another process.
                list.iter_mut().find(|p| p.pid == 612).unwrap().name = "other".into();
            }
            v.apply_list(list);
            pass_on(&ctx, &mut v, DeviceKind::Research, vec![]);
            for label in ["Properties…", "Show in Logcat", "Kill…"] {
                let item = menu_item(&v, label);
                assert!(!item.enabled, "{label} (gone: {gone})");
                assert_eq!(item.reason, Some(PROCESS_ENDED));
            }
        }
    }

    #[test]
    fn left_to_a_parent_above_the_view_scrolls_to_it() {
        let ctx = egui::Context::default();
        let mut list = vec![pp(1, 0, "root", "init")];
        list.extend((0..200).map(|i| pp(100 + i, 1, "root", "child")));
        let mut v = ProcessesView {
            last_request: Some(1.0),
            ..Default::default()
        };
        v.set_list(list);
        v.set_tree(true);
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        v.nav.focused = true;
        v.selected_pid = Some(1);
        pass(&ctx, &mut v, vec![press_key(egui::Key::End)]);
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        assert_eq!(v.selected_pid, Some(299));
        assert!(v.nav.offset > 100.0, "scrolled down: {}", v.nav.offset);
        pass(&ctx, &mut v, vec![press_key(egui::Key::ArrowLeft)]);
        assert_eq!(v.selected_pid, Some(1));
        assert_eq!(v.nav.selected, Some(0), "the row follows at once");
        for _ in 0..3 {
            pass(&ctx, &mut v, vec![]);
        }
        assert!(v.nav.offset < 1.0, "scrolled up to init: {}", v.nav.offset);
    }

    // ---- Fix round 2 ----

    /// The vertical guide lines painted in a pass, as (x, visible top,
    /// visible bottom): each segment cut to the clip it was painted with.
    fn painted_guides(output: &egui::FullOutput) -> Vec<(f32, f32, f32)> {
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::LineSegment { points: [a, b], .. } if a.x == b.x && a.y != b.y => {
                    let top = a.y.min(b.y).max(c.clip_rect.top());
                    let bottom = a.y.max(b.y).min(c.clip_rect.bottom());
                    (bottom > top).then_some((a.x, top, bottom))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn guide_lines_meet_from_row_to_row() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        v.set_tree(true);
        let mut output = None;
        for _ in 0..3 {
            let mut out = vec![];
            let mut full = ctx.run_ui(input((600.0, 500.0), vec![]), |ui| {
                v.ui(
                    ui,
                    "d",
                    DeviceKind::Research,
                    1.0,
                    &Busy::default(),
                    &mut out,
                );
            });
            full.textures_delta.clear();
            output = Some(full);
        }
        let guides = painted_guides(&output.expect("a pass"));
        // zygote64's children (1700, 4021, 4100) hang on one guide column:
        // the pieces painted in their rows join without a gap.
        let mut xs: Vec<f32> = guides.iter().map(|g| g.0).collect();
        xs.sort_by(f32::total_cmp);
        xs.dedup();
        let mut joined = false;
        for x in xs {
            let mut pieces: Vec<(f32, f32)> = guides
                .iter()
                .filter(|g| g.0 == x)
                .map(|g| (g.1, g.2))
                .collect();
            pieces.sort_by(|a, b| a.0.total_cmp(&b.0));
            for w in pieces.windows(2) {
                assert!(
                    (w[1].0 - w[0].1).abs() < 0.01,
                    "a gap between rows at x {x}: {pieces:?}"
                );
                joined = true;
            }
        }
        assert!(joined, "some guide spans several rows: {guides:?}");
        // The rows' stride is covered whole by a piece.
        let stride = {
            let t = v.last_table.as_ref().unwrap();
            let tops: Vec<f32> = t
                .cells
                .iter()
                .filter(|(_, c, _)| *c == 0)
                .map(|(_, _, r)| r.top())
                .collect();
            tops[1] - tops[0]
        };
        assert!(
            guides.iter().any(|g| g.2 - g.1 >= stride - 0.5),
            "a full row: stride {stride}, {guides:?}"
        );
    }

    #[test]
    fn a_snapshot_forgets_the_open_menu() {
        let ctx = egui::Context::default();
        let mut v = loaded();
        open_menu(&ctx, &mut v, DeviceKind::Research, 612);
        assert!(v.menu_for.is_some());
        v.refresh_now();
        assert!(v.menu_for.is_none());
    }

    /// Every row of the lists matched (the frames' shares run out).
    fn settle(v: &mut ProcessesView) {
        while v.rows_hl.step(super::super::highlights::ROWS_PER_FRAME) {}
    }

    fn process_entries(v: &ProcessesView, key: aemu_core::WordKey) -> Vec<aemu_core::MatchEntry> {
        v.rows_hl
            .lists()
            .filter_map(|l| l.bucket(key, aemu_core::HighlightSource::Processes))
            .flat_map(|b| b.entries.iter().cloned())
            .collect()
    }

    /// One tree pass after two to settle: the shapes drawn.
    fn tree_shapes(ctx: &egui::Context, v: &mut ProcessesView) -> egui::FullOutput {
        let mut last = None;
        for _ in 0..3 {
            let mut out = vec![];
            let mut full = ctx.run_ui(input((600.0, 500.0), vec![]), |ui| {
                v.ui(
                    ui,
                    "d",
                    DeviceKind::Research,
                    1.0,
                    &Busy::default(),
                    &mut out,
                );
            });
            full.textures_delta.clear();
            last = Some(full);
        }
        last.expect("a pass")
    }

    #[test]
    fn processes_refresh_replaces_entries() {
        use super::super::app_report::tests::{highlighter, marked_in};
        let hl = highlighter(&["notes", "system"]);
        let (notes, system) = (hl.keys()[0], hl.keys()[1]);
        let mut v = ProcessesView::default();
        v.set_highlighter(&hl);
        v.set_list(family());
        settle(&mut v);
        let targets = |v: &ProcessesView, key| -> Vec<aemu_core::JumpTarget> {
            process_entries(v, key)
                .into_iter()
                .map(|e| e.target)
                .collect()
        };
        assert_eq!(targets(&v, notes).len(), 2, "notes and notes:sync");
        assert!(
            targets(&v, notes).contains(&aemu_core::JumpTarget::Process {
                pid: 4100,
                name: "com.example.notes:sync".into()
            })
        );
        // The name and the user of system_server both match: one entry,
        // both counted.
        let sys = process_entries(&v, system);
        assert_eq!(sys.len(), 1, "one entry per row and word");
        assert_eq!(sys[0].hits, 2);
        // The cells are drawn marked: name, user and pid.
        let ctx = egui::Context::default();
        let marked = marked_in(&tree_shapes(&ctx, &mut v).shapes);
        assert!(marked.iter().any(|t| t == "notes"), "{marked:?}");
        assert!(marked.iter().any(|t| t == "system"), "{marked:?}");
        // Another word list (a new generation, as the core makes it).
        let words = vec![aemu_core::HighlightWord {
            pattern: "4021".into(),
            regex: false,
            match_case: false,
            color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Blue),
            on: true,
            session_only: false,
        }];
        let pid = Arc::new(aemu_core::Highlighter::compile(&words, 2).0);
        v.set_highlighter(&pid);
        let marked = marked_in(&tree_shapes(&ctx, &mut v).shapes);
        assert!(marked.iter().any(|t| t == "4021"), "{marked:?}");
        // The word change lists the shown list again, without a refresh;
        // the old words' entries go at once.
        assert!(targets(&v, notes).is_empty());
        settle(&mut v);
        assert_eq!(
            targets(&v, pid.keys()[0]),
            [aemu_core::JumpTarget::Process {
                pid: 4021,
                name: "com.example.notes".into()
            }]
        );
        v.set_highlighter(&hl);
        settle(&mut v);
        assert_eq!(targets(&v, notes).len(), 2);
        // A refresh replaces the entries: the ended process's go.
        let added = v.rows_hl.added();
        let mut list = family();
        list.retain(|p| p.pid != 4100);
        v.set_list(list);
        settle(&mut v);
        assert_eq!(
            targets(&v, notes),
            [aemu_core::JumpTarget::Process {
                pid: 4021,
                name: "com.example.notes".into()
            }]
        );
        assert_eq!(v.rows_hl.added(), added, "nothing new to count");
    }

    #[test]
    fn a_stopped_device_keeps_its_matches_but_lists_nothing_again() {
        use super::super::app_report::tests::highlighter;
        let hl = highlighter(&["notes"]);
        let mut v = ProcessesView::default();
        v.set_highlighter(&hl);
        v.set_list(family());
        settle(&mut v);
        v.device_stopped();
        assert_eq!(process_entries(&v, hl.keys()[0]).len(), 2, "shown as gone");
        let other = Arc::new(
            aemu_core::Highlighter::compile(
                &[aemu_core::HighlightWord {
                    pattern: "zygote".into(),
                    regex: false,
                    match_case: false,
                    color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Blue),
                    on: true,
                    session_only: false,
                }],
                2,
            )
            .0,
        );
        v.set_highlighter(&other);
        settle(&mut v);
        assert!(
            process_entries(&v, other.keys()[0]).is_empty(),
            "the ended list isn't matched again"
        );
    }

    #[test]
    fn marked_tree_names_keep_their_place_by_the_guides() {
        use super::super::app_report::tests::{highlighter, marked_in};
        let ctx = egui::Context::default();
        let mut v = loaded();
        v.set_tree(true);
        let texts = |o: &egui::FullOutput| -> Vec<(String, f32)> {
            o.shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some((t.galley.text().to_string(), t.pos.x)),
                    _ => None,
                })
                .collect()
        };
        let plain = tree_shapes(&ctx, &mut v);
        v.set_highlighter(&highlighter(&["notes", "zygote"]));
        let marked = tree_shapes(&ctx, &mut v);
        assert!(!marked_in(&marked.shapes).is_empty(), "something is marked");
        assert_eq!(painted_guides(&plain), painted_guides(&marked));
        assert_eq!(
            texts(&plain),
            texts(&marked),
            "the names start where they did"
        );
    }
}
