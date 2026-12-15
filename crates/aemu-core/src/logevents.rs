//! Process events, crash/ANR/native-crash grouping and pid tracking for the log viewer.
use crate::logquery::IsKey;
use crate::tools::LogLine;
use std::collections::{BTreeMap, HashMap};

/// Lines in a group, the opening line included.
const GROUP_MAX_LINES: u32 = 200;
/// Pids the tracker remembers; the oldest is dropped first.
const TRACKED_PIDS: usize = 4096;
/// Longest package or process name accepted from the (untrusted) log.
const NAME_MAX: usize = 300;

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
}

impl Annotation {
    /// Answers the `is:` keys that depend on detection.
    pub fn kind_is(&self, key: IsKey) -> bool {
        match key {
            IsKey::Crash => matches!(self.kind, LineKind::Crash | LineKind::NativeCrash),
            IsKey::Anr => self.kind == LineKind::Anr,
            IsKey::Stacktrace => self.group.is_some() && self.kind == LineKind::Normal,
            IsKey::Secret | IsKey::Marker => false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GroupType {
    Java,
    Anr,
    Native,
}

struct OpenGroup {
    pid: u32,
    tag: String,
    ty: GroupType,
    count: u32,
    id: u32,
}

#[derive(Default)]
pub struct Annotator {
    open: Option<OpenGroup>,
    next_id: u32,
}

impl Annotator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Classifies one line; lines must be passed in log order.
    pub fn annotate(&mut self, line: &LogLine) -> Annotation {
        if line.tag == "ActivityManager"
            && let Some(kind) = process_event(&line.message)
        {
            self.open = None;
            return Annotation { kind, group: None };
        }
        if let Some(g) = self.open.as_mut() {
            if g.count < GROUP_MAX_LINES && g.accepts(line) {
                g.count += 1;
                return Annotation {
                    kind: LineKind::Normal,
                    group: Some(g.id),
                };
            }
            self.open = None;
        }
        let opened = match (line.tag.as_str(), line.message.as_str()) {
            ("AndroidRuntime", m) if m.starts_with("FATAL EXCEPTION") => {
                Some((LineKind::Crash, GroupType::Java))
            }
            ("ActivityManager", m) if m.starts_with("ANR in ") => {
                Some((LineKind::Anr, GroupType::Anr))
            }
            ("libc", m) if m.starts_with("Fatal signal ") => {
                Some((LineKind::NativeCrash, GroupType::Native))
            }
            _ => None,
        };
        match opened {
            Some((kind, ty)) => {
                let id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                self.open = Some(OpenGroup {
                    pid: line.pid,
                    tag: line.tag.clone(),
                    ty,
                    count: 1,
                    id,
                });
                Annotation {
                    kind,
                    group: Some(id),
                }
            }
            None => Annotation {
                kind: LineKind::Normal,
                group: None,
            },
        }
    }

    /// A group member that is not the opening line.
    pub fn is_stacktrace(&self, a: &Annotation) -> bool {
        a.group.is_some() && a.kind == LineKind::Normal
    }
}

impl OpenGroup {
    fn accepts(&self, line: &LogLine) -> bool {
        match self.ty {
            GroupType::Java | GroupType::Anr => line.pid == self.pid && line.tag == self.tag,
            // The debuggerd lines come from the crash dumper, so its pid may differ.
            GroupType::Native => {
                line.tag == "DEBUG" || (line.pid == self.pid && line.tag == self.tag)
            }
        }
    }
}

fn process_event(msg: &str) -> Option<LineKind> {
    if let Some(rest) = msg.strip_prefix("Start proc ") {
        // "4021:com.example.notes/u0a190 for ..."
        let (pid, rest) = rest.split_once(':')?;
        let pid: u32 = pid.parse().ok()?;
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
        let pid: u32 = pid.parse().ok()?;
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

/// Which package each live pid belongs to, from the start and death lines.
#[derive(Default)]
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

    pub fn observe(&mut self, a: &Annotation) {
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
        self.package_of(pid).is_some_and(|p| {
            p == pkg
                || p.strip_prefix(pkg)
                    .is_some_and(|rest| rest.starts_with(':'))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::LogLevel;
    use aemu_testkit::fixtures::LOGCAT_CRASH;
    use std::time::Instant;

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
        }
    }

    fn died(pid: u32, pkg: &str) -> Annotation {
        Annotation {
            kind: LineKind::ProcessEnded {
                package: pkg.into(),
                pid,
            },
            group: None,
        }
    }

    #[test]
    fn start_proc_line_is_a_process_start() {
        let mut a = Annotator::new();
        let r = a.annotate(&ll(
            1830,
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
    }

    #[test]
    fn died_line_is_a_process_end() {
        let mut a = Annotator::new();
        let r = a.annotate(&ll(
            1830,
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
        let mut a = Annotator::new();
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
    fn group_closes_on_another_pid_or_tag() {
        let mut a = Annotator::new();
        a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        let other_pid = a.annotate(&ll(4022, "AndroidRuntime", "more"));
        assert_eq!(other_pid.group, None);
        a.annotate(&ll(4021, "AndroidRuntime", "FATAL EXCEPTION: main"));
        let other_tag = a.annotate(&ll(4021, "NotesApp", "more"));
        assert_eq!(other_tag.group, None);
        // Once closed, the old pid/tag does not rejoin.
        assert_eq!(a.annotate(&ll(4021, "AndroidRuntime", "late")).group, None);
    }

    #[test]
    fn group_closes_after_200_lines() {
        let mut a = Annotator::new();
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
        let mut a = Annotator::new();
        text.lines()
            .filter_map(aemu_adb::parse_threadtime)
            .map(|l| a.annotate(&l))
            .collect()
    }

    #[test]
    fn anr_block_is_grouped() {
        let r = run(LOGCAT_CRASH);
        let i = r.iter().position(|a| a.kind == LineKind::Anr).expect("anr");
        assert!(r[i].group.is_some());
        assert_eq!(r[i + 1].group, r[i].group);
        assert_eq!(r[i + 2].group, r[i].group);
        assert!(r[i].kind_is(IsKey::Anr));
    }

    #[test]
    fn native_crash_is_grouped_with_debug_lines() {
        let r = run(LOGCAT_CRASH);
        let i = r
            .iter()
            .position(|a| a.kind == LineKind::NativeCrash)
            .expect("native");
        assert_eq!(r[i + 1].group, r[i].group);
        assert_eq!(r[i + 2].group, r[i].group);
        assert!(r[i].group.is_some());
        // The Java crash is a different group from the native one.
        let j = r
            .iter()
            .position(|a| a.kind == LineKind::Crash)
            .expect("crash");
        assert_ne!(r[j].group, r[i].group);
        // Its stack stops at the died line; the next pid's line is plain.
        assert_eq!(r[j + 3].group, r[j].group);
        assert_eq!(r[j + 4].group, None);
        assert_eq!(r[j + 5].group, None);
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
        let mut a = Annotator::new();
        let r = a.annotate(&ll(4021, "NotesApp", "hello"));
        assert_eq!(
            r,
            Annotation {
                kind: LineKind::Normal,
                group: None
            }
        );
        assert!(!a.is_stacktrace(&r));
        // Hostile process names are ignored.
        let bad = a.annotate(&ll(1, "ActivityManager", "Start proc 5:a b\u{7}c/u0 x"));
        assert_eq!(bad.kind, LineKind::Normal);
    }

    #[test]
    fn annotation_is_linear() {
        let mut a = Annotator::new();
        let mut t = PidTracker::new();
        let begun = Instant::now();
        for i in 0..100_000u32 {
            let l = match i % 4 {
                0 => ll(i, "ActivityManager", "Start proc 5:com.x/u0 for y"),
                1 => ll(5, "AndroidRuntime", "FATAL EXCEPTION: main"),
                _ => ll(5, "AndroidRuntime", "\tat x"),
            };
            t.observe(&a.annotate(&l));
        }
        assert!(begun.elapsed().as_millis() < 500);
    }
}
