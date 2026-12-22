//! Process events, crash/ANR/native-crash grouping and pid tracking for the log viewer.
//!
//! logd stamps every line with the pid of the process that wrote it, so the
//! writer's pid is trusted and the tag and message are not: process start,
//! death and ANR lines count only when they come from `system_server`.
use crate::logquery::IsKey;
use crate::tools::LogLine;
use std::collections::{BTreeMap, HashMap};

/// Lines seen while a group is open (members and interleaved ones).
const GROUP_MAX_LINES: u32 = 200;
/// Interleaved foreign lines a Java or native group survives in a row.
const FOREIGN_MAX: u8 = 3;
/// Pids the tracker remembers; the oldest is dropped first.
const TRACKED_PIDS: usize = 4096;
/// Longest package or process name accepted from the (untrusted) log.
const NAME_MAX: usize = 300;
/// Groups open at once; opening one more closes the oldest.
const OPEN_MAX: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    Normal,
    ProcessStarted { package: String, pid: u32 },
    ProcessEnded { package: String, pid: u32 },
    Crash,
    Anr,
    NativeCrash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub kind: LineKind,
    /// Id of the crash/ANR group the line belongs to (opening line included).
    pub group: Option<u32>,
    /// False for a process or ANR marker that did not come from a known
    /// `system_server`; such lines change no state and should be shown dimmed.
    pub verified: bool,
}

impl Annotation {
    fn plain(group: Option<u32>) -> Self {
        Self {
            kind: LineKind::Normal,
            group,
            verified: true,
        }
    }

    /// Answers the `is:` keys that depend on detection.
    pub fn kind_is(&self, key: IsKey) -> bool {
        match key {
            IsKey::Crash => matches!(self.kind, LineKind::Crash | LineKind::NativeCrash),
            IsKey::Anr => self.kind == LineKind::Anr && self.verified,
            IsKey::Stacktrace => self.group.is_some() && self.kind == LineKind::Normal,
            IsKey::Secret | IsKey::Marker => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupType {
    Java,
    Anr,
    Native,
}

enum Fit {
    Member,
    /// Not part of the group, but the group stays open (bounded).
    Foreign,
    Stop,
}

#[derive(Debug)]
struct OpenGroup {
    pid: u32,
    tag: String,
    ty: GroupType,
    count: u32,
    foreign: u8,
    /// Native groups: the pid of the crash dumper, once known.
    dumper: Option<u32>,
    id: u32,
}

#[derive(Debug, Default)]
pub struct Annotator {
    /// Open groups, oldest first; at most `OPEN_MAX`, one per pid.
    open: Vec<OpenGroup>,
    next_id: u32,
    system_pid: Option<u32>,
}

impl Annotator {
    /// `system_pid` is the pid of `system_server` when known.
    pub fn new(system_pid: Option<u32>) -> Self {
        Self {
            system_pid,
            ..Self::default()
        }
    }

    /// The pid must come from `pidof system_server` run on the device (trusted),
    /// never from log lines: anything read from the log can be forged by an app.
    /// Residual risk: an app that forges a `crash_dump*` tag or process name with
    /// a matching message can only mis-group up to 200 lines (cosmetic).
    pub fn set_system_pid(&mut self, pid: Option<u32>) {
        self.system_pid = pid;
    }

    /// Classifies one line; lines must be passed in log order.
    pub fn annotate(&mut self, line: &LogLine) -> Annotation {
        let from_system = self.system_pid == Some(line.pid);
        if line.tag == "ActivityManager" {
            if let Some(kind) = process_event(&line.message) {
                if from_system {
                    self.open.clear();
                }
                return Annotation {
                    kind,
                    group: None,
                    verified: from_system,
                };
            }
            if line.message.starts_with("ANR in ") {
                if !from_system {
                    return Annotation {
                        kind: LineKind::Anr,
                        group: None,
                        verified: false,
                    };
                }
                return self.open_group(line, LineKind::Anr, GroupType::Anr);
            }
        }
        if line.tag == "AndroidRuntime" && line.message.starts_with("FATAL EXCEPTION") {
            return self.open_group(line, LineKind::Crash, GroupType::Java);
        }
        if line.tag == "libc" && line.message.starts_with("Fatal signal ") {
            return self.open_group(line, LineKind::NativeCrash, GroupType::Native);
        }
        self.fit_open(line)
    }

    /// Offers a line to every open group; a line that fits none counts as
    /// foreign for all of them.
    fn fit_open(&mut self, line: &LogLine) -> Annotation {
        let mut hit = None;
        let mut fits = Vec::with_capacity(self.open.len());
        for g in self.open.iter_mut() {
            g.count += 1;
            let f = g.fit(line);
            if matches!(f, Fit::Member) && g.count <= GROUP_MAX_LINES && hit.is_none() {
                g.foreign = 0;
                hit = Some(g.id);
            }
            fits.push(f);
        }
        let matched = hit.is_some();
        let mut fits = fits.into_iter();
        self.open.retain_mut(|g| match fits.next() {
            Some(Fit::Stop) | None => false,
            _ if g.count > GROUP_MAX_LINES => false,
            _ if matched => true,
            _ if g.foreign < FOREIGN_MAX && g.count < GROUP_MAX_LINES => {
                g.foreign += 1;
                true
            }
            _ => false,
        });
        Annotation::plain(hit)
    }

    fn open_group(&mut self, line: &LogLine, kind: LineKind, ty: GroupType) -> Annotation {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        // One group per pid (a new crash of the same pid replaces its old group);
        // a fifth group closes the oldest. Other groups' counters are untouched,
        // so forged crash lines cannot age a real group out.
        self.open.retain(|g| g.pid != line.pid);
        if self.open.len() >= OPEN_MAX {
            self.open.remove(0);
        }
        self.open.push(OpenGroup {
            pid: line.pid,
            tag: line.tag.clone(),
            ty,
            count: 1,
            foreign: 0,
            dumper: None,
            id,
        });
        Annotation {
            kind,
            group: Some(id),
            verified: true,
        }
    }

    /// A group member that is not the opening line.
    pub fn is_stacktrace(&self, a: &Annotation) -> bool {
        a.group.is_some() && a.kind == LineKind::Normal
    }
}

impl OpenGroup {
    fn fit(&mut self, line: &LogLine) -> Fit {
        let own = line.pid == self.pid && line.tag == self.tag;
        match self.ty {
            GroupType::Java if own => Fit::Member,
            GroupType::Anr if own => {
                if anr_block_line(&line.message) {
                    Fit::Member
                } else {
                    Fit::Stop
                }
            }
            GroupType::Native => self.fit_native(line, own),
            _ => Fit::Foreign,
        }
    }

    /// The dump of a native crash is written by the crash dumper under its own
    /// pid. The dumper is learned only from a `crash_dump*` line that names the
    /// crashing pid, comes from another pid and, when the process name is known,
    /// from a process called `crash_dump*`. `tombstoned` lines join only when
    /// the dumper is known and they name the crashing pid (or the process is
    /// `tombstoned`).
    fn fit_native(&mut self, line: &LogLine, own: bool) -> Fit {
        if own {
            return Fit::Member;
        }
        if line.tag.starts_with("crash_dump") {
            return match self.dumper {
                None if line.pid != self.pid
                    && dump_target(&line.message) == Some(self.pid)
                    && line
                        .process
                        .as_deref()
                        .is_none_or(|p| p.starts_with("crash_dump")) =>
                {
                    self.dumper = Some(line.pid);
                    Fit::Member
                }
                Some(p) if p == line.pid => Fit::Member,
                _ => Fit::Foreign,
            };
        }
        let Some(dumper) = self.dumper else {
            return Fit::Foreign;
        };
        if line.tag == "tombstoned" {
            let named = mentions_pid(&line.message, self.pid)
                || line.process.as_deref() == Some("tombstoned");
            return if named { Fit::Member } else { Fit::Foreign };
        }
        if line.tag == "DEBUG" && line.pid == dumper {
            return Fit::Member;
        }
        Fit::Foreign
    }
}

/// The pid in `performing dump of process <pid>` / `dump of process <pid>`.
fn dump_target(msg: &str) -> Option<u32> {
    let rest = msg
        .strip_prefix("performing dump of process ")
        .or_else(|| msg.strip_prefix("dump of process "))?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    parse_pid(&rest[..digits])
}

/// Whether `pid` appears as a whole number in `msg`.
fn mentions_pid(msg: &str, pid: u32) -> bool {
    msg.split(|c: char| !c.is_ascii_digit())
        .any(|t| parse_pid(t) == Some(pid))
}

/// Whether a line of the ActivityManager looks like part of an ANR report.
fn anr_block_line(msg: &str) -> bool {
    const PREFIXES: [&str; 7] = [
        "PID:",
        "Reason:",
        "Parent:",
        "Load:",
        "Subject:",
        "CPU usage",
        "-----",
    ];
    let digits = msg.bytes().take_while(u8::is_ascii_digit).count();
    msg.starts_with(char::is_whitespace)
        || PREFIXES.iter().any(|p| msg.starts_with(p))
        || (digits > 0 && msg[digits..].starts_with('%'))
}

/// ASCII digits only (no sign, no spaces).
fn parse_pid(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn process_event(msg: &str) -> Option<LineKind> {
    if let Some(rest) = msg.strip_prefix("Start proc ") {
        // "4021:com.example.notes/u0a190 for ..."
        let (pid, rest) = rest.split_once(':')?;
        let pid = parse_pid(pid)?;
        let end = rest
            .find('/')
            .or_else(|| rest.find(' '))
            .unwrap_or(rest.len());
        let package = valid_name(&rest[..end])?;
        return Some(LineKind::ProcessStarted { package, pid });
    }
    if let Some(rest) = msg.strip_prefix("Process ") {
        // "com.example.notes (pid 4021) has died: fg TOP"
        let (package, rest) = rest.split_once(" (pid ")?;
        let (pid, rest) = rest.split_once(')')?;
        if !rest.starts_with(" has died") {
            return None;
        }
        let pid = parse_pid(pid)?;
        let package = valid_name(package)?;
        return Some(LineKind::ProcessEnded { package, pid });
    }
    None
}

fn valid_name(s: &str) -> Option<String> {
    let ok = !s.is_empty()
        && s.len() <= NAME_MAX
        && s.chars().all(|c| !c.is_whitespace() && !c.is_control());
    ok.then(|| s.to_string())
}

/// The most crash groups [`crash_groups`] returns.
const MAX_CRASH_GROUPS: usize = 256;

/// One Java or native crash found by [`crash_groups`]: the pid that wrote
/// its opening marker, its kind, and the indexes of its lines (the marker
/// first, then the members the [`Annotator`] put in its group).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrashGroup {
    pub pid: u32,
    pub kind: LineKind,
    pub lines: Vec<usize>,
}

/// The crashes (Java and native) in `lines`, in log order, as the
/// [`Annotator`] groups them for the log viewer. No `system_server` pid is
/// used: crash markers need none, and process lines then close no group.
/// At most [`MAX_CRASH_GROUPS`]; each group holds at most the Annotator's
/// group cap of lines.
pub fn crash_groups(lines: &[LogLine]) -> Vec<CrashGroup> {
    let mut annotator = Annotator::new(None);
    let mut groups: Vec<CrashGroup> = Vec::new();
    // Group id -> index in `groups`.
    let mut by_id: HashMap<u32, usize> = HashMap::new();
    for (i, line) in lines.iter().enumerate() {
        let a = annotator.annotate(line);
        let Some(id) = a.group else { continue };
        match a.kind {
            LineKind::Crash | LineKind::NativeCrash => {
                if groups.len() >= MAX_CRASH_GROUPS {
                    by_id.remove(&id);
                    continue;
                }
                by_id.insert(id, groups.len());
                groups.push(CrashGroup {
                    pid: line.pid,
                    kind: a.kind,
                    lines: vec![i],
                });
            }
            _ => {
                if let Some(g) = by_id.get(&id).and_then(|&n| groups.get_mut(n)) {
                    g.lines.push(i);
                }
            }
        }
    }
    groups
}

/// The pids `package` (or one of its `package:<name>` processes) was
/// started with in `lines`, from the verified `Start proc` lines of
/// `system_server` (`system_pid`, read from the device, never the log), in
/// log order, each once. None when `system_pid` is unknown.
pub fn started_pids(lines: &[LogLine], system_pid: Option<u32>, package: &str) -> Vec<u32> {
    if system_pid.is_none() {
        return Vec::new();
    }
    let mut annotator = Annotator::new(system_pid);
    let mut pids = Vec::new();
    for line in lines {
        let a = annotator.annotate(line);
        if let (true, LineKind::ProcessStarted { package: p, pid }) = (a.verified, &a.kind)
            && is_package_process(p, package)
            && !pids.contains(pid)
        {
            pids.push(*pid);
        }
    }
    pids
}

/// `process` is `package` or one of its processes (`package:<name>`).
pub fn is_package_process(process: &str, package: &str) -> bool {
    process == package
        || process
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// Which package each live pid belongs to, from the verified start and death lines.
#[derive(Debug, Default)]
pub struct PidTracker {
    by_pid: HashMap<u32, (String, u64)>,
    /// Insertion order (sequence number -> pid) for dropping the oldest.
    order: BTreeMap<u64, u32>,
    seq: u64,
}

impl PidTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Unverified annotations (forged or before `system_server` is known) are ignored.
    pub fn observe(&mut self, a: &Annotation) {
        if !a.verified {
            return;
        }
        match &a.kind {
            LineKind::ProcessStarted { package, pid } => {
                if let Some((_, old)) = self.by_pid.remove(pid) {
                    self.order.remove(&old);
                }
                while self.by_pid.len() >= TRACKED_PIDS {
                    let Some((_, oldest)) = self.order.pop_first() else {
                        break;
                    };
                    self.by_pid.remove(&oldest);
                }
                self.seq += 1;
                self.by_pid.insert(*pid, (package.clone(), self.seq));
                self.order.insert(self.seq, *pid);
            }
            LineKind::ProcessEnded { package, pid } => {
                // A late death line of an older process must not drop a reused pid's new owner.
                if self.by_pid.get(pid).is_some_and(|(p, _)| p == package)
                    && let Some((_, seq)) = self.by_pid.remove(pid)
                {
                    self.order.remove(&seq);
                }
            }
            _ => {}
        }
    }

    pub fn package_of(&self, pid: u32) -> Option<&str> {
        self.by_pid.get(&pid).map(|(p, _)| p.as_str())
    }

    /// The pid's process is `pkg` or one of its services (`pkg:<service>`).
    pub fn pid_in_package(&self, pid: u32, pkg: &str) -> bool {
        self.package_of(pid)
            .is_some_and(|p| is_package_process(p, pkg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::LogLevel;
    use aemu_testkit::fixtures::LOGCAT_CRASH;
    use std::time::Instant;

    const SYS: u32 = 1830;

    fn ll(pid: u32, tag: &str, msg: &str) -> LogLine {
        LogLine {
            time: "12-15 10:00:00.000".into(),
            pid,
            tid: pid,
            level: LogLevel::Error,
            tag: tag.into(),
            message: msg.into(),
            process: None,
        }
    }

    fn start(pid: u32, pkg: &str) -> Annotation {
        Annotation {
            kind: LineKind::ProcessStarted {
                package: pkg.into(),
                pid,
            },
            group: None,
            verified: true,
        }
    }

    fn died(pid: u32, pkg: &str) -> Annotation {
        Annotation {
            kind: LineKind::ProcessEnded {
                package: pkg.into(),
                pid,
            },
            group: None,
            verified: true,
        }
    }

    impl Annotator {
        fn open_len(&self) -> usize {
            self.open.len()
        }
    }

    fn sys() -> Annotator {
        Annotator::new(Some(SYS))
    }

    #[test]
    fn start_proc_line_is_a_process_start() {
        let mut a = sys();
        let r = a.annotate(&ll(
            SYS,
            "ActivityManager",
            "Start proc 4021:com.example.notes/u0a190 for pre-top-activity {x/y}",
        ));
        assert_eq!(
            r.kind,
            LineKind::ProcessStarted {
                package: "com.example.notes".into(),
                pid: 4021
            }
        );
        assert!(r.verified);
    }

    #[test]
    fn died_line_is_a_process_end() {
        let mut a = sys();
        let r = a.annotate(&ll(
            SYS,
            "ActivityManager",
            "Process com.example.notes (pid 4021) has died: fg TOP",
        ));
        assert_eq!(
            r.kind,
            LineKind::ProcessEnded {
                package: "com.example.notes".into(),
                pid: 4021
            }
        );
    }

    #[test]
    fn fatal_exception_opens_a_group_with_its_stack() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        assert_eq!(open.kind, LineKind::Crash);
        assert!(open.group.is_some());
        assert!(!a.is_stacktrace(&open));
        let m = a.annotate(&ll(4021, "AndroidRuntime", "\tat x.Y.z(Y.java:1)"));
        assert_eq!(m.group, open.group);
        assert!(a.is_stacktrace(&m));
        assert!(m.kind_is(IsKey::Stacktrace) && open.kind_is(IsKey::Crash));
    }

    #[test]
    fn group_closes_after_a_few_foreign_lines() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        // Up to three foreign lines in a row do not split the trace.
        for _ in 0..3 {
            assert_eq!(a.annotate(&ll(4022, "Other", "noise")).group, None);
        }
        assert_eq!(
            a.annotate(&ll(4021, "AndroidRuntime", "\tat a")).group,
            open.group
        );
        // A fourth in a row closes it for good.
        for _ in 0..4 {
            a.annotate(&ll(4022, "Other", "noise"));
        }
        assert_eq!(a.annotate(&ll(4021, "AndroidRuntime", "late")).group, None);
    }

    #[test]
    fn group_closes_after_200_lines() {
        let mut a = sys();
        a.annotate(&ll(1, "AndroidRuntime", "FATAL EXCEPTION: main"));
        let mut members = 0;
        for _ in 0..300 {
            if a.annotate(&ll(1, "AndroidRuntime", "\tat x"))
                .group
                .is_some()
            {
                members += 1;
            }
        }
        assert_eq!(members, 199);
    }

    fn run(text: &str) -> Vec<Annotation> {
        let mut a = sys();
        text.lines()
            .filter_map(aemu_adb::parse_threadtime)
            .map(|l| a.annotate(&l))
            .collect()
    }

    #[test]
    fn anr_block_is_grouped() {
        let r = run(LOGCAT_CRASH);
        let i = r.iter().position(|a| a.kind == LineKind::Anr).expect("anr");
        assert!(r[i].group.is_some() && r[i].verified);
        assert_eq!(r[i + 1].group, r[i].group);
        assert_eq!(r[i + 2].group, r[i].group);
        assert!(r[i].kind_is(IsKey::Anr));
    }

    #[test]
    fn anr_group_stops_at_a_line_that_is_not_the_report() {
        let mut a = sys();
        let open = a.annotate(&ll(SYS, "ActivityManager", "ANR in x (x/.A)"));
        for m in [
            "PID: 4021",
            "Reason: Input dispatching timed out",
            "Parent: x",
            "Load: 1.0 / 2.0 / 3.0",
            "CPU usage from 0ms to 1000ms ago:",
            "  12% 100/system_server: 3% user",
            "100% TOTAL: 5% user",
        ] {
            assert_eq!(
                a.annotate(&ll(SYS, "ActivityManager", m)).group,
                open.group,
                "{m}"
            );
        }
        let other = a.annotate(&ll(SYS, "ActivityManager", "Unrelated message"));
        assert_eq!(other.group, None);
        assert_eq!(
            a.annotate(&ll(SYS, "ActivityManager", "PID: 1")).group,
            None
        );
    }

    #[test]
    fn native_crash_is_grouped_with_dumper_lines() {
        let r = run(LOGCAT_CRASH);
        let i = r
            .iter()
            .position(|a| a.kind == LineKind::NativeCrash)
            .expect("native");
        for k in 1..=6 {
            assert_eq!(r[i + k].group, r[i].group, "line {k}");
        }
        assert_eq!(r[i + 7].group, None);
        let j = r
            .iter()
            .position(|a| a.kind == LineKind::Crash)
            .expect("crash");
        assert_ne!(r[j].group, r[i].group);
        assert_eq!(r[j + 3].group, r[j].group);
        // The died line (from system_server) closes the Java group.
        assert_eq!(r[j + 4].group, None);
        assert_eq!(r[j + 5].group, None);
    }

    fn proc(mut l: LogLine, name: &str) -> LogLine {
        l.process = Some(name.into());
        l
    }

    #[test]
    fn debug_lines_from_another_pid_do_not_join_a_native_group() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "libc", "Fatal signal 11 (SIGSEGV), code 1"));
        a.annotate(&ll(4150, "crash_dump64", "performing dump of process 4021"));
        assert_eq!(
            a.annotate(&ll(4150, "DEBUG", "backtrace:")).group,
            open.group
        );
        // An app writing under its own pid cannot attach lines.
        assert_eq!(
            a.annotate(&ll(4300, "DEBUG", "pid: 4021, tid: 1")).group,
            None
        );
    }

    #[test]
    fn debug_lines_without_a_dumper_never_join() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "libc", "Fatal signal 11 (SIGSEGV)"));
        assert!(open.group.is_some());
        for m in ["*** *** ***", "pid: 4021, tid: 4033, name: x", "#00 pc 1"] {
            assert_eq!(a.annotate(&ll(4150, "DEBUG", m)).group, None, "{m}");
        }
    }

    #[test]
    fn forged_dumper_does_not_take_the_group() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "libc", "Fatal signal 11 (SIGSEGV)"));
        // Wrong message, right message from the crashing pid, wrong process name
        // (each on its own group: three foreign lines in a row close one).
        for l in [
            ll(4300, "crash_dump64", "hello"),
            ll(4300, "crash_dump64", "pid: 4021"),
            ll(4300, "crash_dump64", "performing dump of process 9999"),
            ll(4021, "crash_dump64", "performing dump of process 4021"),
            proc(
                ll(4300, "crash_dump64", "performing dump of process 4021"),
                "com.evil.app",
            ),
        ] {
            let mut b = sys();
            b.annotate(&ll(4021, "libc", "Fatal signal 11 (SIGSEGV)"));
            assert_eq!(b.annotate(&l).group, None, "{}", l.message);
            assert_eq!(b.annotate(&ll(4300, "DEBUG", "x")).group, None);
        }
        // The real dumper still joins, and a later forgery cannot replace it.
        let real = proc(
            ll(4150, "crash_dump64", "performing dump of process 4021"),
            "crash_dump64",
        );
        assert_eq!(a.annotate(&real).group, open.group);
        assert_eq!(
            a.annotate(&ll(4150, "DEBUG", "backtrace:")).group,
            open.group
        );
        a.annotate(&ll(4300, "crash_dump64", "performing dump of process 4021"));
        assert_eq!(a.annotate(&ll(4300, "DEBUG", "x")).group, None);
    }

    #[test]
    fn tombstoned_joins_only_when_it_names_the_crash() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "libc", "Fatal signal 11 (SIGSEGV)"));
        // Dumper not known yet.
        assert_eq!(
            a.annotate(&ll(
                1840,
                "tombstoned",
                "received crash request for pid 4021"
            ))
            .group,
            None
        );
        a.annotate(&ll(4150, "crash_dump64", "performing dump of process 4021"));
        assert_eq!(a.annotate(&ll(4300, "tombstoned", "hello")).group, None);
        assert_eq!(a.annotate(&ll(4300, "tombstoned", "pid 40210")).group, None);
        assert_eq!(
            a.annotate(&ll(
                1840,
                "tombstoned",
                "received crash request for pid 4021"
            ))
            .group,
            open.group
        );
        assert_eq!(
            a.annotate(&proc(ll(1840, "tombstoned", "done"), "tombstoned"))
                .group,
            open.group
        );
    }

    #[test]
    fn anr_needs_verification_for_is_anr() {
        let mut a = sys();
        let forged = a.annotate(&ll(4300, "ActivityManager", "ANR in x"));
        assert!(!forged.kind_is(IsKey::Anr));
        let real = a.annotate(&ll(SYS, "ActivityManager", "ANR in x"));
        assert!(real.kind_is(IsKey::Anr));
    }

    #[test]
    fn real_crash_after_an_open_anr_gets_its_own_group() {
        let mut a = sys();
        let anr = a.annotate(&ll(SYS, "ActivityManager", "ANR in x (x/.A)"));
        let crash = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        assert_eq!(crash.kind, LineKind::Crash);
        assert_ne!(crash.group, anr.group);
        assert_eq!(
            a.annotate(&ll(SYS, "ActivityManager", "PID: 4021")).group,
            anr.group
        );
        assert_eq!(
            a.annotate(&ll(4021, "AndroidRuntime", "\tat x")).group,
            crash.group
        );
        assert_eq!(
            a.annotate(&ll(SYS, "ActivityManager", "Reason: y")).group,
            anr.group
        );
    }

    #[test]
    fn forged_crash_lines_cannot_cut_another_pids_group() {
        let mut a = sys();
        let victim = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        for p in 5000..5003 {
            a.annotate(&ll(p, "AndroidRuntime", "FATAL EXCEPTION: main"));
        }
        assert_eq!(a.open_len(), 4);
        assert_eq!(
            a.annotate(&ll(4021, "AndroidRuntime", "\tat x")).group,
            victim.group
        );
        // Ten forging pids: never more than four groups open at once.
        for p in 6000..6010 {
            a.annotate(&ll(p, "AndroidRuntime", "FATAL EXCEPTION: main"));
            assert!(a.open_len() <= 4);
        }
        // The victim was the oldest and is gone by now.
        assert_eq!(a.annotate(&ll(4021, "AndroidRuntime", "late")).group, None);
    }

    #[test]
    fn newer_victim_survives_forged_flood_below_the_limit() {
        let mut a = sys();
        let victim = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        for p in 5000..5003 {
            a.annotate(&ll(p, "libc", "Fatal signal 11 (SIGSEGV)"));
        }
        assert_eq!(
            a.annotate(&ll(4021, "AndroidRuntime", "\tat x")).group,
            victim.group
        );
    }

    #[test]
    fn markers_from_an_app_pid_are_unverified_and_ignored() {
        let mut a = sys();
        let mut t = PidTracker::new();
        t.observe(&a.annotate(&ll(
            SYS,
            "ActivityManager",
            "Start proc 7:real.app/u0 for x",
        )));
        let forged = a.annotate(&ll(
            4300,
            "ActivityManager",
            "Start proc 7:evil.app/u0 for x",
        ));
        assert!(!forged.verified);
        assert!(matches!(forged.kind, LineKind::ProcessStarted { .. }));
        t.observe(&forged);
        assert_eq!(t.package_of(7), Some("real.app"));
        t.observe(&a.annotate(&ll(
            4300,
            "ActivityManager",
            "Process real.app (pid 7) has died: x",
        )));
        assert_eq!(t.package_of(7), Some("real.app"));
        let anr = a.annotate(&ll(4300, "ActivityManager", "ANR in real.app"));
        assert!(!anr.verified && anr.group.is_none());
    }

    #[test]
    fn forged_lines_evict_nothing() {
        let mut a = sys();
        let mut t = PidTracker::new();
        t.observe(&a.annotate(&ll(
            SYS,
            "ActivityManager",
            "Start proc 7:real.app/u0 for x",
        )));
        for p in 0..(TRACKED_PIDS as u32 * 2) {
            let msg = format!("Start proc {}:evil.app/u0 for x", 10_000 + p);
            t.observe(&a.annotate(&ll(4300, "ActivityManager", &msg)));
        }
        assert_eq!(t.package_of(7), Some("real.app"));
        assert_eq!(t.by_pid.len(), 1);
    }

    #[test]
    fn markers_are_unverified_until_the_system_pid_is_known() {
        let mut a = Annotator::new(None);
        let r = a.annotate(&ll(
            SYS,
            "ActivityManager",
            "Start proc 7:real.app/u0 for x",
        ));
        assert!(!r.verified);
        let mut t = PidTracker::new();
        t.observe(&r);
        assert_eq!(t.package_of(7), None);
        a.set_system_pid(Some(SYS));
        assert!(
            a.annotate(&ll(
                SYS,
                "ActivityManager",
                "Start proc 7:real.app/u0 for x"
            ))
            .verified
        );
    }

    #[test]
    fn forged_lines_do_not_close_a_real_group() {
        let mut a = sys();
        let open = a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        a.annotate(&ll(
            4300,
            "ActivityManager",
            "Process x (pid 1) has died: y",
        ));
        a.annotate(&ll(4300, "ActivityManager", "Start proc 1:x/u0 for y"));
        assert_eq!(
            a.annotate(&ll(4021, "AndroidRuntime", "\tat x")).group,
            open.group
        );
    }

    #[test]
    fn pids_are_strict_ascii_digits() {
        let mut a = sys();
        for m in [
            "Start proc +5:a.b/u0 x",
            "Start proc 5 :a.b/u0 x",
            "Start proc \u{663}:a.b/u0 x",
            "Start proc 99999999999:a.b/u0 x",
            "Process a.b (pid +5) has died",
        ] {
            assert_eq!(
                a.annotate(&ll(SYS, "ActivityManager", m)).kind,
                LineKind::Normal,
                "{m}"
            );
        }
    }

    #[test]
    fn reused_pid_belongs_to_the_new_process() {
        let mut t = PidTracker::new();
        t.observe(&start(7, "A"));
        t.observe(&died(7, "A"));
        assert_eq!(t.package_of(7), None);
        t.observe(&start(7, "B"));
        assert_eq!(t.package_of(7), Some("B"));
        t.observe(&died(7, "A"));
        assert_eq!(t.package_of(7), Some("B"));
        t.observe(&start(7, "A"));
        t.observe(&start(7, "B"));
        assert_eq!(t.package_of(7), Some("B"));
    }

    #[test]
    fn service_process_counts_for_its_package() {
        let mut t = PidTracker::new();
        t.observe(&start(9, "com.example.notes:sync"));
        assert!(t.pid_in_package(9, "com.example.notes"));
        assert!(t.pid_in_package(9, "com.example.notes:sync"));
        assert!(!t.pid_in_package(9, "com.example"));
        assert!(!t.pid_in_package(10, "com.example.notes"));
    }

    #[test]
    fn tracker_is_bounded() {
        let mut t = PidTracker::new();
        for p in 0..(TRACKED_PIDS as u32 + 50) {
            t.observe(&start(p, "a.b"));
        }
        assert_eq!(t.by_pid.len(), TRACKED_PIDS);
        assert_eq!(t.order.len(), TRACKED_PIDS);
        assert_eq!(t.package_of(0), None);
        assert_eq!(t.package_of(TRACKED_PIDS as u32 + 49), Some("a.b"));
    }

    #[test]
    fn plain_lines_are_normal() {
        let mut a = sys();
        let r = a.annotate(&ll(4021, "NotesApp", "hello"));
        assert_eq!(r, Annotation::plain(None));
        assert!(!a.is_stacktrace(&r));
        // Hostile process names are ignored.
        let bad = a.annotate(&ll(SYS, "ActivityManager", "Start proc 5:a b\u{7}c/u0 x"));
        assert_eq!(bad.kind, LineKind::Normal);
    }

    #[test]
    fn annotation_is_linear() {
        let mut a = sys();
        let mut t = PidTracker::new();
        let begun = Instant::now();
        for i in 0..100_000u32 {
            let l = match i % 4 {
                0 => ll(SYS, "ActivityManager", "Start proc 5:com.x/u0 for y"),
                1 => ll(5, "AndroidRuntime", "FATAL EXCEPTION: main"),
                _ => ll(5, "AndroidRuntime", "\tat x"),
            };
            t.observe(&a.annotate(&l));
        }
        assert!(begun.elapsed().as_millis() < 500);
    }
}
