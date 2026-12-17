//! The Logcat buffer: the newest [`LOG_MAX_LINES`] lines of a device's log
//! (the core's event channel is unbounded, so this is the bound), each with
//! what the log says about it (process start, crash, stack), and the filtered
//! view of them, kept up to date incrementally so a full buffer stays cheap to
//! filter. Log lines are untrusted device text: their tags and messages are
//! made plain when they arrive (see [`super::text::sanitize`]).

use super::logquery_bar::{ActiveFilter, FilterKey};
use super::text::sanitize;
use super::timeline::{LogMarker, MarkerKind};
use crate::widgets::truncate;
use aemu_core::{
    Annotation, Annotator, IsKey, LineFacts, LineKind, LogLevel, LogLine, PidTracker,
    format_threadtime, parse_log_time_ms,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The tag of the lines the tab adds itself ("reconnected"); they always show.
pub const MARKER_TAG: &str = "·";
/// Most app names offered by the picker.
const MAX_SEEN: usize = 200;

/// Characters of a message shown in a row (the hover text shows more).
pub const ROW_LIMIT: usize = 400;

/// A part of a message that matched a secret rule, as byte offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub start: usize,
    pub end: usize,
    /// The rule's name, never the text.
    pub label: &'static str,
}

/// Every secret hit in `text` (see [`aemu_core::scan`]).
pub fn hits_of(text: &str) -> Vec<Hit> {
    aemu_core::scan(text)
        .into_iter()
        .map(|h| Hit {
            start: h.start,
            end: h.end,
            label: aemu_core::SECRET_RULES
                .iter()
                .find(|r| r.id == h.rule)
                .map_or("Secret", |r| r.label),
        })
        .collect()
}

/// What a row with a secret needs to be drawn, worked out once when the line
/// arrives.
#[derive(Debug)]
pub struct SecretInfo {
    /// The hits inside the text a row shows ([`ROW_LIMIT`] characters).
    pub hits: Box<[Hit]>,
    /// The kinds of secret in the whole message, each once.
    pub labels: Box<[&'static str]>,
}

impl SecretInfo {
    fn of(message: &str) -> Option<Box<SecretInfo>> {
        let all = hits_of(message);
        if all.is_empty() {
            return None;
        }
        let cut = message
            .char_indices()
            .nth(ROW_LIMIT)
            .map_or(message.len(), |(i, _)| i);
        let mut labels: Vec<&'static str> = Vec::new();
        for h in &all {
            if !labels.contains(&h.label) {
                labels.push(h.label);
            }
        }
        let hits = all
            .into_iter()
            .filter(|h| h.start < cut)
            .map(|h| Hit {
                end: h.end.min(cut),
                ..h
            })
            .collect();
        Some(Box::new(SecretInfo {
            hits,
            labels: labels.into(),
        }))
    }
}

/// The most lines kept (live, and again while paused).
pub const LOG_MAX_LINES: usize = 20_000;
/// The longest process name kept (names come from the device).
pub(super) const PROCESS_LIMIT: usize = 200;
/// How long a reconnected log skips lines it already has: the replay comes in
/// the first moments, so a clock that went back can't hide lines for long.
pub(super) const REPLAY_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);
/// Crash and ANR groups remembered while their lines are in the buffer.
const GROUP_KINDS_MAX: usize = 256;
/// Groups whose opening line matched, remembered while the view is cached.
const VIEW_GROUPS_MAX: usize = 4_096;

/// What kind of stack a line belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Crash,
    Anr,
}

/// How a row is drawn beyond its text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RowLook {
    /// The row is in a crash or ANR group (the coloured bar).
    pub group: Option<GroupKind>,
    /// The row opens that group (the badge).
    pub opener: bool,
    /// The row is a stack line of it (dimmer).
    pub stack: bool,
    /// A process or ANR line that did not come from `system_server`: shown
    /// dimmed, counted for nothing.
    pub unverified: bool,
    /// The message looks like it holds a secret (highlighted).
    pub secret: bool,
}

/// One log line with what the log says about it. The app is the one the line
/// had when it arrived, so a pid that is reused later does not change it.
#[derive(Debug)]
struct Row {
    line: LogLine,
    ann: Annotation,
    group: Option<GroupKind>,
    package: Option<Box<str>>,
    /// The message matches a secret rule (checked once, when it arrives).
    secret: Option<Box<SecretInfo>>,
    /// Counts the lines that entered the live queue; the numbers of the lines
    /// in it are consecutive, so a selection can say which lines it means
    /// however many have fallen off the front since.
    seq: u64,
    /// The tag and message in lower case, when that differs from the text.
    lower_tag: Option<Box<str>>,
    lower_message: Option<Box<str>>,
}

fn lowered(text: &str) -> Option<Box<str>> {
    let lower = text.to_lowercase();
    (lower != text).then(|| lower.into_boxed_str())
}

impl Row {
    fn new(
        line: LogLine,
        ann: Annotation,
        group: Option<GroupKind>,
        package: Option<String>,
    ) -> Row {
        Row {
            secret: SecretInfo::of(&line.message),
            seq: 0,
            lower_tag: lowered(&line.tag),
            lower_message: lowered(&line.message),
            package: package.map(String::into_boxed_str),
            line,
            ann,
            group,
        }
    }

    /// A note the tab adds itself ("reconnected").
    fn note(line: LogLine) -> Row {
        Row::new(
            line,
            Annotation {
                kind: LineKind::Normal,
                group: None,
                verified: true,
            },
            None,
            None,
        )
    }

    fn opens_group(&self) -> bool {
        self.ann.group.is_some()
            && matches!(
                self.ann.kind,
                LineKind::Crash | LineKind::NativeCrash | LineKind::Anr
            )
    }

    fn is_process_marker(&self) -> bool {
        matches!(
            self.ann.kind,
            LineKind::ProcessStarted { .. } | LineKind::ProcessEnded { .. }
        )
    }

    /// See [`LogBuffer::app_at`].
    fn app(&self) -> Option<&str> {
        let name = match &self.ann.kind {
            LineKind::Anr => {
                let rest = self.line.message.strip_prefix("ANR in ")?;
                rest.split([' ', '(', ',']).next()?
            }
            _ => self.package.as_deref()?,
        };
        let name = name.split(':').next().unwrap_or(name);
        (!name.is_empty()).then_some(name)
    }

    /// The app event of this line, if it is one.
    fn marker(&self) -> Option<LogMarker> {
        let (kind, text) = match &self.ann.kind {
            LineKind::ProcessStarted { package, pid } if self.ann.verified => {
                (MarkerKind::Started, format!("{package} ({pid})"))
            }
            LineKind::ProcessEnded { package, pid } if self.ann.verified => {
                (MarkerKind::Ended, format!("{package} ({pid})"))
            }
            LineKind::Crash | LineKind::NativeCrash if self.opens_group() => {
                (MarkerKind::Crash, self.line.message.clone())
            }
            LineKind::Anr if self.opens_group() && self.ann.verified => {
                (MarkerKind::Anr, self.line.message.clone())
            }
            _ => return None,
        };
        let app = match &self.ann.kind {
            LineKind::ProcessStarted { package, .. } | LineKind::ProcessEnded { package, .. } => {
                package.split(':').next().unwrap_or(package).to_owned()
            }
            _ => self.app()?.to_owned(),
        };
        Some(LogMarker {
            seq: self.seq,
            kind,
            app,
            time: self.line.time.clone(),
            text: truncate(&text, ROW_LIMIT),
        })
    }

    /// Whether a drawn marker row goes with this line.
    fn has_marker_row(&self) -> bool {
        self.is_process_marker() && self.ann.verified
    }
}

/// Whether the process `name` is the app `package` or one of its processes
/// (`package:service`).
fn in_package(name: &str, package: &str) -> bool {
    name == package
        || name
            .strip_prefix(package)
            .is_some_and(|rest| rest.starts_with(':'))
}

impl LineFacts for Row {
    fn kind_is(&self, which: IsKey) -> bool {
        match which {
            IsKey::Marker => self.line.tag == MARKER_TAG || self.is_process_marker(),
            other => self.ann.kind_is(other),
        }
    }

    fn has_secret(&self) -> bool {
        self.secret.is_some()
    }

    fn pid_in_package(&self, pkg: &str) -> bool {
        self.package.as_deref().is_some_and(|p| in_package(p, pkg))
    }

    fn lower_tag(&self) -> Option<&str> {
        Some(self.lower_tag.as_deref().unwrap_or(&self.line.tag))
    }

    fn lower_message(&self) -> Option<&str> {
        Some(self.lower_message.as_deref().unwrap_or(&self.line.message))
    }
}

/// One row of the list: a log line, or the marker drawn just above the line
/// of a process start or end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The line's index in the live queue.
    pub index: usize,
    pub marker: bool,
}

/// The cached view: the lines a filter shows, kept up to date as lines come.
#[derive(Debug)]
struct Cache {
    key: FilterKey,
    filter: ActiveFilter,
    /// Indices into the live queue, ascending.
    indices: Vec<usize>,
    shown: Vec<Shown>,
    /// The lines of `indices` that open a crash or ANR group, ascending
    /// (what the crash buttons and their enabled state read).
    openers: Vec<usize>,
    /// Groups whose opening line matched (for `is:crash` and `is:anr`).
    groups: BTreeSet<u32>,
}

impl Cache {
    fn new(key: FilterKey, filter: ActiveFilter) -> Cache {
        Cache {
            key,
            filter,
            indices: vec![],
            shown: vec![],
            openers: vec![],
            groups: BTreeSet::new(),
        }
    }

    /// Adds row `i` if the filter shows it. A query for crashes or ANRs shows
    /// the whole group of a line it matched, not only the opening line.
    fn visit(&mut self, i: usize, row: &Row, newest_ms: u64) {
        let direct = self.filter.accepts(&row.line, row, newest_ms);
        let whole = self.filter.selects_groups();
        let group = row.ann.group;
        if direct
            && whole
            && row.opens_group()
            && let Some(g) = group
        {
            if self.groups.len() >= VIEW_GROUPS_MAX {
                self.groups.pop_first();
            }
            self.groups.insert(g);
        }
        let member = whole && group.is_some_and(|g| self.groups.contains(&g));
        if direct || member {
            self.indices.push(i);
            if row.opens_group() {
                self.openers.push(i);
            }
            if row.has_marker_row() {
                self.shown.push(Shown {
                    index: i,
                    marker: true,
                });
            }
            self.shown.push(Shown {
                index: i,
                marker: false,
            });
        }
    }

    /// The `over` oldest lines left the queue: the rest move down.
    fn shift(&mut self, over: usize) {
        self.indices.retain(|i| *i >= over);
        for i in &mut self.indices {
            *i -= over;
        }
        self.openers.retain(|i| *i >= over);
        for i in &mut self.openers {
            *i -= over;
        }
        self.shown.retain(|s| s.index >= over);
        for s in &mut self.shown {
            s.index -= over;
        }
    }
}

/// The log lines of a device: the live queue, the lines held back while
/// paused, and the filtered view of the live queue.
#[derive(Debug, Default)]
pub struct LogBuffer {
    live: VecDeque<Row>,
    held: VecDeque<Row>,
    paused: bool,
    /// Lines dropped because the buffer was full (live or held), since the
    /// last clear; a line is counted once, when it falls off a queue.
    pub dropped: u64,
    cache: Option<Cache>,
    /// The apps (packages) lines were seen from, for the picker.
    seen: BTreeSet<String>,
    /// After a reconnect: the time the log continues from and the lines of
    /// that very time already in the buffer, so a line that comes again isn't
    /// shown twice; and when the skipping began (it is given up after
    /// [`REPLAY_WINDOW`]).
    pub(super) skip: Option<(String, Vec<LogLine>, std::time::Instant)>,
    /// The device was reset: the next reconnect skips nothing (its clock may
    /// have gone back, so old times say nothing).
    no_skip_next: bool,
    annotator: Annotator,
    tracker: PidTracker,
    /// The kind of each recent group, to tell its stack lines.
    group_kinds: BTreeMap<u32, GroupKind>,
    /// The time of the newest line in the live queue (what `age:` counts from).
    newest_ms: u64,
    /// Lines of the live queue that look like they hold a secret, kept as
    /// lines come and go.
    secret_lines: usize,
    /// The number the next line entering the live queue gets.
    next_seq: u64,
}

/// `l` with its tag and message made plain.
fn plain(mut l: LogLine) -> LogLine {
    l.tag = sanitize(std::mem::take(&mut l.tag));
    l.message = sanitize(std::mem::take(&mut l.message));
    l.process = l
        .process
        .take()
        .map(|p| truncate(&sanitize(p), PROCESS_LIMIT));
    l
}

impl LogBuffer {
    /// The pid of `system_server`, as the device told it: only its lines
    /// count as process starts, deaths and ANRs.
    pub fn set_system_pid(&mut self, pid: Option<u32>) {
        self.annotator.set_system_pid(pid);
    }

    /// Adds lines from the device, made plain once, here, and read once for
    /// what they say (process start, crash, stack).
    pub fn push(&mut self, lines: Vec<LogLine>) {
        let mut lines: Vec<LogLine> = lines.into_iter().map(plain).collect();
        self.drop_replayed(&mut lines);
        let rows: Vec<Row> = lines.into_iter().map(|l| self.row_for(l)).collect();
        for row in &rows {
            if let Some(p) = row.package.as_deref()
                && self.seen.len() < MAX_SEEN
            {
                self.seen
                    .insert(p.split(':').next().unwrap_or(p).to_string());
            }
        }
        if self.paused {
            self.held.extend(rows);
            let over = self.held.len().saturating_sub(LOG_MAX_LINES);
            self.held.drain(..over);
            self.dropped += over as u64;
        } else {
            self.append_live(rows);
        }
    }

    /// The row of a line that just arrived. The app is the pid tracker's
    /// when the log named the pid, else the core's process name.
    fn row_for(&mut self, line: LogLine) -> Row {
        let ann = self.annotator.annotate(&line);
        self.tracker.observe(&ann);
        let group = self.group_of(&ann);
        let package = self
            .tracker
            .package_of(line.pid)
            .map(str::to_owned)
            .or_else(|| line.process.clone());
        Row::new(line, ann, group, package)
    }

    fn group_of(&mut self, ann: &Annotation) -> Option<GroupKind> {
        let id = ann.group?;
        let opened = match ann.kind {
            LineKind::Crash | LineKind::NativeCrash => Some(GroupKind::Crash),
            LineKind::Anr => Some(GroupKind::Anr),
            _ => None,
        };
        if let Some(kind) = opened {
            if self.group_kinds.len() >= GROUP_KINDS_MAX {
                self.group_kinds.pop_first();
            }
            self.group_kinds.insert(id, kind);
        }
        self.group_kinds.get(&id).copied()
    }

    /// The time of the newest line (what a reconnect continues from).
    pub fn last_time(&self) -> Option<String> {
        self.held
            .back()
            .or(self.live.iter().rev().find(|r| r.line.tag != MARKER_TAG))
            .map(|r| r.line.time.clone())
    }

    /// How many lines of the log look like they hold a secret.
    pub fn secret_lines(&self) -> usize {
        self.secret_lines
    }

    /// The text of the Secrets quick filter: a count, never the lines, and
    /// no count when there are none.
    pub fn secret_chip_label(&self) -> String {
        match self.secret_lines() {
            0 => "Secrets".into(),
            n => format!("Secrets {n}"),
        }
    }

    /// The hover text of the Secrets quick filter: what it counts and what a
    /// click does.
    pub fn secret_hover(&self) -> String {
        format!(
            "{} of the lines in this log look like they hold a secret. Click to show only them, \
             again to turn it off.",
            self.secret_lines()
        )
    }

    /// The number of the line at `index` (see [`Row`]'s `seq`).
    pub fn seq_at(&self, index: usize) -> Option<u64> {
        self.live.get(index).map(|r| r.seq)
    }

    /// The number of the oldest line kept.
    pub fn first_seq(&self) -> u64 {
        self.live.front().map_or(self.next_seq, |r| r.seq)
    }

    /// The index of the line numbered `seq`, if it is still kept.
    pub fn index_of_seq(&self, seq: u64) -> Option<usize> {
        let index = usize::try_from(seq.checked_sub(self.first_seq())?).ok()?;
        (index < self.live.len()).then_some(index)
    }

    /// What changes when lines arrive or leave: the numbers of the oldest
    /// line kept and of the next one.
    pub fn version(&self) -> (u64, u64) {
        (self.first_seq(), self.next_seq)
    }

    /// The app of line `index`: for an ANR the app it names, else the app
    /// the line had when it arrived (without its `:service` part). Device
    /// text: check it before using it in a filter.
    pub fn app_at(&self, index: usize) -> Option<&str> {
        self.live.get(index).and_then(Row::app)
    }

    /// The app events of the live queue (process start and end, crash, ANR),
    /// oldest first, at most the newest [`aemu_core::MAX_TIMELINE`].
    pub fn markers(&self) -> Vec<LogMarker> {
        let mut all: Vec<LogMarker> = self.live.iter().filter_map(Row::marker).collect();
        let over = all.len().saturating_sub(aemu_core::MAX_TIMELINE);
        all.drain(..over);
        all
    }

    /// What drawing line `index` needs when it looks like a secret.
    pub fn secret_info(&self, index: usize) -> Option<&SecretInfo> {
        self.live.get(index)?.secret.as_deref()
    }

    /// The apps lines were seen from, sorted.
    pub fn apps_seen(&self) -> Vec<String> {
        self.seen.iter().cloned().collect()
    }

    /// The log continues from the time of its newest line: lines before it,
    /// and those of that time already shown, are dropped when they arrive
    /// again. Adds a marker line saying so.
    #[cfg(test)]
    pub fn reconnecting(&mut self) {
        self.reconnecting_with("— reconnected —");
    }

    /// [`reconnecting`](Self::reconnecting) with `note` as the marker's text
    /// (the log also continues like this when the buffers change).
    pub fn reconnecting_with(&mut self, note: &str) {
        let Some(time) = self.last_time() else {
            return;
        };
        let same: Vec<LogLine> = self
            .live
            .iter()
            .chain(self.held.iter())
            .filter(|r| r.line.time == time && r.line.tag != MARKER_TAG)
            .map(|r| r.line.clone())
            .collect();
        self.skip = if std::mem::take(&mut self.no_skip_next) {
            None
        } else {
            Some((time.clone(), same, std::time::Instant::now()))
        };
        let marker = Row::note(LogLine {
            time,
            pid: 0,
            tid: 0,
            level: LogLevel::Info,
            tag: MARKER_TAG.into(),
            message: note.into(),
            process: None,
        });
        // Added after the skip is set up, and not counted as a seen line.
        if self.paused {
            self.held.push_back(marker);
        } else {
            self.append_live(vec![marker]);
        }
    }

    /// The device was reset (a snapshot was loaded): its clock may have gone
    /// back, so nothing is skipped as a replay any more, and what was learned
    /// about its processes is gone with the old session.
    pub fn device_reset(&mut self) {
        self.skip = None;
        self.no_skip_next = true;
        self.annotator = Annotator::new(None);
        self.tracker = PidTracker::new();
        self.group_kinds.clear();
    }

    fn drop_replayed(&mut self, lines: &mut Vec<LogLine>) {
        self.drop_replayed_at(lines, std::time::Instant::now());
    }

    pub(super) fn drop_replayed_at(&mut self, lines: &mut Vec<LogLine>, now: std::time::Instant) {
        let Some((time, same, since)) = &self.skip else {
            return;
        };
        if now.saturating_duration_since(*since) >= REPLAY_WINDOW {
            self.skip = None;
            return;
        }
        // Log times sort as text within a year.
        lines.retain(|l| {
            l.time.as_str() > time.as_str()
                || (l.time == *time
                    && !same
                        .iter()
                        .any(|s| s.pid == l.pid && s.tid == l.tid && s.message == l.message))
        });
        if lines.iter().any(|l| l.time.as_str() > time.as_str()) {
            self.skip = None;
        }
    }

    fn append_live(&mut self, mut rows: Vec<Row>) {
        for row in &mut rows {
            row.seq = self.next_seq;
            self.next_seq += 1;
        }
        let before = self.live.len();
        if let Some(ms) = rows
            .iter()
            .rev()
            .find_map(|r| parse_log_time_ms(&r.line.time))
        {
            self.newest_ms = ms;
        }
        self.secret_lines += rows.iter().filter(|r| r.secret.is_some()).count();
        self.live.extend(rows);
        let over = self.live.len().saturating_sub(LOG_MAX_LINES);
        self.secret_lines -= self
            .live
            .drain(..over)
            .filter(|r| r.secret.is_some())
            .count();
        self.dropped += over as u64;
        if let Some(cache) = &mut self.cache {
            // Indices shift down by what fell off the front; the new lines
            // start where the old ones ended.
            cache.shift(over);
            let from = before.saturating_sub(over);
            for (i, row) in self.live.iter().enumerate().skip(from) {
                cache.visit(i, row, self.newest_ms);
            }
        }
    }

    pub fn set_paused(&mut self, paused: bool) {
        if self.paused == paused {
            return;
        }
        self.paused = paused;
        if !paused {
            let held: Vec<Row> = self.held.drain(..).collect();
            self.append_live(held);
        }
    }

    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Lines collected while paused.
    pub fn held(&self) -> usize {
        self.held.len()
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    pub fn line(&self, index: usize) -> Option<&LogLine> {
        self.live.get(index).map(|r| &r.line)
    }

    /// What the log says about line `index`.
    #[cfg(test)]
    pub fn annotation(&self, index: usize) -> Option<&Annotation> {
        self.live.get(index).map(|r| &r.ann)
    }

    /// How line `index` is drawn beyond its text.
    pub fn look(&self, index: usize) -> RowLook {
        let Some(row) = self.live.get(index) else {
            return RowLook::default();
        };
        RowLook {
            group: row.group,
            opener: row.opens_group(),
            stack: row.ann.group.is_some() && row.ann.kind == LineKind::Normal,
            unverified: !row.ann.verified,
            secret: row.secret.is_some(),
        }
    }

    /// Brings the filtered view up to date for `f`: kept while the filter
    /// is the same and extended as lines arrive, so this is cheap to call
    /// every frame.
    pub fn ensure_filtered(&mut self, f: &ActiveFilter) {
        if self
            .cache
            .as_ref()
            .is_some_and(|c| f.is_key(&c.key, self.newest_ms))
        {
            return;
        }
        let mut cache = Cache::new(f.key(self.newest_ms), f.clone());
        for (i, row) in self.live.iter().enumerate() {
            cache.visit(i, row, self.newest_ms);
        }
        self.cache = Some(cache);
    }

    /// The indices into the live queue of the lines the last
    /// [`ensure_filtered`](Self::ensure_filtered) filter matches.
    pub fn filtered_indices(&self) -> &[usize] {
        self.cache.as_ref().map_or(&[], |c| c.indices.as_slice())
    }

    /// [`ensure_filtered`](Self::ensure_filtered), then the indices.
    pub fn filtered(&mut self, f: &ActiveFilter) -> &[usize] {
        self.ensure_filtered(f);
        self.filtered_indices()
    }

    /// The rows of the list: the filtered lines, each process start or end
    /// with a marker row above it.
    pub fn shown(&self) -> &[Shown] {
        self.cache.as_ref().map_or(&[], |c| c.shown.as_slice())
    }

    /// The text of a marker row (`None` for a log line's row).
    pub fn marker_text(&self, row: &Shown) -> Option<String> {
        if !row.marker {
            return None;
        }
        match &self.live.get(row.index)?.ann.kind {
            LineKind::ProcessStarted { package, pid } => {
                Some(format!("PROCESS STARTED {package} ({pid})"))
            }
            LineKind::ProcessEnded { package, pid } => {
                Some(format!("PROCESS ENDED {package} ({pid})"))
            }
            _ => None,
        }
    }

    /// The row of the list that shows line `index`, if it is shown.
    pub fn row_of(&self, index: usize) -> Option<usize> {
        let shown = self.shown();
        let at = shown.partition_point(|s| s.index < index);
        shown[at..]
            .iter()
            .take(2)
            .position(|s| s.index == index && !s.marker)
            .map(|p| at + p)
    }

    /// The line of the next (or previous) crash or ANR group after (before)
    /// line `from`, among the lines the view shows: its index.
    pub fn jump_crash(&self, from: usize, forward: bool) -> Option<usize> {
        let openers = &self.cache.as_ref()?.openers;
        if forward {
            let start = openers.partition_point(|i| *i <= from);
            openers.get(start).copied()
        } else {
            let end = openers.partition_point(|i| *i < from);
            end.checked_sub(1).map(|n| openers[n])
        }
    }

    /// Whether the view shows a crash or ANR.
    pub fn has_crash(&self) -> bool {
        self.cache.as_ref().is_some_and(|c| !c.openers.is_empty())
    }

    /// The size in bytes of [`export_text`](Self::export_text) for `f`,
    /// without building it.
    pub fn export_len(&mut self, f: &ActiveFilter) -> usize {
        self.ensure_filtered(f);
        self.filtered_indices()
            .iter()
            .filter_map(|i| self.live.get(*i))
            .map(|r| format_threadtime(&r.line).len() + 1)
            .sum()
    }

    /// The lines matching `f` as `logcat -v threadtime` text. Marker rows
    /// are the tab's own: they are not in it.
    pub fn export_text(&mut self, f: &ActiveFilter) -> String {
        self.ensure_filtered(f);
        let mut text = String::new();
        for r in self
            .filtered_indices()
            .iter()
            .filter_map(|i| self.live.get(*i))
        {
            text.push_str(&format_threadtime(&r.line));
            text.push('\n');
        }
        text
    }

    pub fn clear(&mut self) {
        self.live.clear();
        self.held.clear();
        self.secret_lines = 0;
        self.dropped = 0;
        self.cache = None;
        self.skip = None;
    }
}
