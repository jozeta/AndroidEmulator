//! The Logcat buffer: the newest [`LOG_MAX_LINES`] lines of a device's log
//! (the core's event channel is unbounded, so this is the bound), each with
//! what the log says about it (process start, crash, stack), and the filtered
//! view of them, kept up to date incrementally so a full buffer stays cheap to
//! filter. Log lines are untrusted device text: their tags and messages are
//! made plain when they arrive (see [`super::text::sanitize`]).

use super::highlights::list_marks;
use super::logquery_bar::{ActiveFilter, FilterKey};
use super::text::sanitize;
use super::timeline::{LogMarker, MarkerKind};
use crate::widgets::truncate;
use aemu_core::{
    Annotation, Annotator, HighlightSource, Highlighter, IsKey, JumpTarget, LineFacts, LineKind,
    LogLevel, LogLine, Mark, MatchList, PidTracker, WordKey, format_threadtime, parse_log_time_ms,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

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
/// The most earlier listings a rematch remembers (see [`LogBuffer::rematch`]).
const MAX_LISTED: usize = 8;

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
    /// The highlight marks inside the text a row shows ([`ROW_LIMIT`]
    /// characters), from the buffer's matcher (see [`LogBuffer::rematch`]).
    marks: Option<Box<[Mark]>>,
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
            marks: None,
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
    /// The highlight words the lines are matched with (`None`: none yet).
    hl: Option<Arc<Highlighter>>,
    /// Lines numbered below this are matched with `hl` (and listed for its
    /// every word); the rest wait for [`rematch`](Self::rematch).
    matched: u64,
    /// What earlier matchers listed of the lines not yet matched with `hl`:
    /// those numbered below each `end` (and not below an earlier one) were
    /// listed for its words, which a rematch doesn't list again. Ascending.
    listed: Vec<Listed>,
    /// The Logcat matches of the lines (see [`rematch`](Self::rematch)).
    pub matches: MatchList,
}

/// Lines listed by an earlier matcher (see [`LogBuffer::rematch`]).
#[derive(Debug)]
struct Listed {
    end: u64,
    words: Vec<WordKey>,
}

/// Marks `row` with `hl` (within what its row shows) and lists its matches
/// in `matches`, but not those of the words in `except` (listed before). A
/// match past what the row shows is listed all the same. The tab's own
/// lines are never listed.
fn match_row(row: &mut Row, hl: &Highlighter, matches: &mut MatchList, except: &[WordKey]) {
    let message = &row.line.message;
    let cut = message
        .char_indices()
        .nth(ROW_LIMIT)
        .map_or(message.len(), |(i, _)| i);
    // One pass of the matcher serves the row and the list.
    let all = hl.marks(message);
    if row.line.tag != MARKER_TAG && !all.is_empty() {
        let seq = row.seq;
        let time = super::logcat::clock(&row.line.time);
        list_marks(
            matches,
            hl,
            (HighlightSource::Logcat, time),
            (message, &all),
            except,
            || JumpTarget::LogLine { seq },
        );
    }
    let marks: Box<[Mark]> = all
        .into_iter()
        .filter(|m| m.range.start < cut)
        .map(|m| Mark {
            range: m.range.start..m.range.end.min(cut),
            word: m.word,
        })
        .collect();
    row.marks = (!marks.is_empty()).then_some(marks);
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

    /// Matches the lines not yet matched with `hl`, oldest first, at most
    /// `budget` of them: their rows get their marks and their matches are
    /// listed. Lines are matched here, never as they arrive, so a flood
    /// costs at most `budget` lines a frame and the list stays in line
    /// order. A matcher of another generation starts over from the oldest
    /// line kept; for the lines listed before, it lists only its new words
    /// (a colour or order change lists nothing again). True while lines are
    /// left.
    pub fn rematch(&mut self, hl: &Arc<Highlighter>, budget: usize) -> bool {
        self.set_highlighter(hl);
        let first = self.first_seq();
        let start = self.matched.max(first);
        let Some(hl) = self.hl.as_deref() else {
            return false;
        };
        let from = usize::try_from(start - first).unwrap_or(usize::MAX);
        let mut done = 0u64;
        for row in self.live.iter_mut().skip(from).take(budget) {
            let except = self
                .listed
                .iter()
                .find(|l| row.seq < l.end)
                .map_or(&[][..], |l| l.words.as_slice());
            match_row(row, hl, &mut self.matches, except);
            done += 1;
        }
        self.matched = start + done;
        let matched = self.matched;
        self.listed.retain(|l| l.end > matched);
        self.matched < self.next_seq
    }

    /// The highlight words changed: the lines are to be matched again (see
    /// [`rematch`](Self::rematch)). Called when the change arrives, with
    /// the list's own update, so the record of what is listed always
    /// agrees with the list, however many changes come between two frames.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        let current = self.hl.as_ref().map_or(0, |h| h.generation());
        if self.hl.is_none() || hl.generation() != current {
            self.restart_matching(Arc::clone(hl));
        }
    }

    /// `hl` replaces the matcher: every line kept is to be matched again,
    /// and what was listed is remembered so it isn't listed twice. Matches
    /// of words the old matcher didn't have are gone from the list (the tab
    /// keeps only the words in use), so they don't count as listed.
    fn restart_matching(&mut self, hl: Arc<Highlighter>) {
        let old = self
            .hl
            .as_deref()
            .map(Highlighter::keys)
            .unwrap_or_default();
        let mut listed = Vec::with_capacity(self.listed.len() + 1);
        if self.matched > self.first_seq() {
            listed.push(Listed {
                end: self.matched,
                words: old.clone(),
            });
        }
        for l in std::mem::take(&mut self.listed) {
            if l.end > self.matched {
                listed.push(Listed {
                    end: l.end,
                    words: l.words.into_iter().filter(|w| old.contains(w)).collect(),
                });
            }
        }
        // Only a burst of word changes within a few frames gets here: the
        // oldest listings are joined, keeping only their common words.
        while listed.len() > MAX_LISTED {
            let gone = listed.remove(0);
            if let Some(next) = listed.first_mut() {
                next.words.retain(|w| gone.words.contains(w));
            }
        }
        self.listed = listed;
        self.matched = self.first_seq();
        self.hl = Some(hl);
    }

    /// Lines kept that wait to be matched (see [`rematch`](Self::rematch)).
    pub fn unmatched(&self) -> u64 {
        match self.hl.as_deref() {
            Some(hl) if !hl.is_empty() => self.next_seq - self.matched.max(self.first_seq()),
            _ => 0,
        }
    }

    /// The highlight marks of line `index` inside the text its row shows.
    pub fn marks(&self, index: usize) -> &[Mark] {
        self.live
            .get(index)
            .and_then(|r| r.marks.as_deref())
            .unwrap_or_default()
    }

    /// The matcher the marks are from.
    pub fn highlighter(&self) -> Option<&Highlighter> {
        self.hl.as_deref()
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

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::{
        HighlightColor, HighlightSource, HighlightWord, JumpTarget, MAX_KEPT, PresetColor,
    };

    fn word(pattern: &str) -> HighlightWord {
        HighlightWord {
            pattern: pattern.to_string(),
            regex: false,
            match_case: false,
            color: HighlightColor::Preset(PresetColor::Yellow),
            on: true,
            session_only: false,
        }
    }

    fn hl(words: &[&str], generation: u64) -> Arc<Highlighter> {
        let words: Vec<HighlightWord> = words.iter().map(|w| word(w)).collect();
        Arc::new(Highlighter::compile(&words, generation).0)
    }

    fn line(message: &str) -> LogLine {
        LogLine {
            time: "12-15 10:00:01.000".into(),
            pid: 1,
            tid: 1,
            level: LogLevel::Info,
            tag: "T".into(),
            message: message.into(),
            process: None,
        }
    }

    fn entries(b: &LogBuffer, w: &str) -> Vec<(String, JumpTarget)> {
        b.matches
            .bucket(word(w).key(), HighlightSource::Logcat)
            .map(|bucket| {
                bucket
                    .entries
                    .iter()
                    .map(|e| (e.snippet.shown(true).text, e.target.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn arriving_lines_are_marked_and_listed() {
        let mut b = LogBuffer::default();
        let h = hl(&["apple"], 1);
        assert!(!b.rematch(&h, 5_000));
        b.push(vec![
            line("an apple a day"),
            line("no fruit"),
            line("apple"),
        ]);
        assert!(!b.rematch(&h, 5_000));
        assert_eq!(
            b.marks(0),
            &[Mark {
                range: 3..8,
                word: 0
            }]
        );
        assert!(b.marks(1).is_empty());
        assert_eq!(b.marks(2).len(), 1);
        let listed = entries(&b, "apple");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].1, JumpTarget::LogLine { seq: 0 });
        assert_eq!(listed[1].1, JumpTarget::LogLine { seq: 2 });
        let e = &b
            .matches
            .bucket(word("apple").key(), HighlightSource::Logcat)
            .unwrap()
            .entries[0];
        assert_eq!(e.time, "10:00:01");
        // Lines the tab adds itself are never listed.
        b.reconnecting_with("apple reconnected");
        b.rematch(&h, 5_000);
        assert_eq!(entries(&b, "apple").len(), 2);
    }

    #[test]
    fn marks_painted_only_within_row_limit_but_listed_beyond() {
        let mut b = LogBuffer::default();
        let h = hl(&["kiwi"], 1);
        b.rematch(&h, 5_000);
        let late = format!("{}kiwi", "x".repeat(ROW_LIMIT + 10));
        let edge = format!("{}kiwi", "é".repeat(ROW_LIMIT - 2));
        b.push(vec![line(&late), line(&edge)]);
        b.rematch(&h, 5_000);
        assert!(b.marks(0).is_empty(), "{:?}", b.marks(0));
        // A match cut by the limit is marked up to it.
        let start = "é".len() * (ROW_LIMIT - 2);
        assert_eq!(
            b.marks(1),
            &[Mark {
                range: start..start + 2,
                word: 0
            }]
        );
        assert_eq!(entries(&b, "kiwi").len(), 2);
    }

    #[test]
    fn new_generation_rematches_buffer_in_budgeted_steps() {
        let mut b = LogBuffer::default();
        b.rematch(&hl(&["apple"], 1), 5_000);
        b.push((0..10).map(|i| line(&format!("apple berry {i}"))).collect());
        b.rematch(&hl(&["apple"], 1), 5_000);
        assert_eq!(entries(&b, "apple").len(), 10);
        // Another word: the old lines are matched again, four at a time;
        // the word kept is not listed twice, the new one is listed.
        let h = hl(&["berry", "apple"], 2);
        assert!(b.rematch(&h, 4));
        assert_eq!(entries(&b, "berry").len(), 4);
        // Lines arriving meanwhile wait their turn, so the list stays in order.
        b.push(vec![line("apple berry 10")]);
        assert!(b.rematch(&h, 4));
        assert!(!b.rematch(&h, 4));
        let berries = entries(&b, "berry");
        assert_eq!(berries.len(), 11);
        assert!(
            berries
                .iter()
                .enumerate()
                .all(|(i, (_, t))| *t == JumpTarget::LogLine { seq: i as u64 }),
            "{berries:?}"
        );
        assert_eq!(entries(&b, "apple").len(), 11);
        // Marks follow the new list order: berry is word 0 now.
        assert_eq!(
            b.marks(0),
            &[
                Mark {
                    range: 0..5,
                    word: 1
                },
                Mark {
                    range: 6..11,
                    word: 0
                }
            ]
        );
        // A colour change lists nothing again.
        let mut red = vec![word("berry"), word("apple")];
        red[0].color = HighlightColor::Preset(PresetColor::Red);
        let h = Arc::new(Highlighter::compile(&red, 3).0);
        while b.rematch(&h, 4) {}
        assert_eq!(entries(&b, "berry").len(), 11);
        assert_eq!(entries(&b, "apple").len(), 11);
    }

    #[test]
    fn a_second_change_during_a_rematch_lists_nothing_twice() {
        let mut b = LogBuffer::default();
        b.rematch(&hl(&["apple"], 1), 5_000);
        b.push(
            (0..10)
                .map(|i| line(&format!("apple berry cherry {i}")))
                .collect(),
        );
        b.rematch(&hl(&["apple"], 1), 5_000);
        // Halfway through berry's rematch, cherry comes too.
        assert!(b.rematch(&hl(&["apple", "berry"], 2), 4));
        let h = hl(&["apple", "berry", "cherry"], 3);
        while b.rematch(&h, 4) {}
        for w in ["apple", "berry", "cherry"] {
            assert_eq!(entries(&b, w).len(), 10, "{w}");
        }
        // A word removed (the tab drops its matches) and added back is
        // listed again.
        b.matches.retain_words(&[word("apple").key()]);
        while b.rematch(&hl(&["apple"], 4), 4) {}
        let h = hl(&["apple", "berry"], 5);
        while b.rematch(&h, 4) {}
        assert_eq!(entries(&b, "apple").len(), 10);
        assert_eq!(entries(&b, "berry").len(), 10);
    }

    #[test]
    fn a_word_removed_and_added_back_before_a_rematch_is_listed_again_once() {
        let mut b = LogBuffer::default();
        b.set_highlighter(&hl(&["apple"], 1));
        b.push((0..10).map(|i| line(&format!("apple {i}"))).collect());
        while b.rematch(&hl(&["apple"], 1), 4) {}
        assert_eq!(entries(&b, "apple").len(), 10);
        // Two changes reach the window before its next frame: the tab drops
        // the word's matches at once, each time.
        b.set_highlighter(&hl(&[], 2));
        b.matches.retain_words(&[]);
        let h = hl(&["apple"], 3);
        b.set_highlighter(&h);
        while b.rematch(&h, 4) {}
        assert_eq!(entries(&b, "apple").len(), 10);
        // Handing the same matcher again changes nothing.
        b.set_highlighter(&h);
        while b.rematch(&h, 4) {}
        assert_eq!(entries(&b, "apple").len(), 10);
    }

    #[test]
    fn matching_flood_stays_within_frame_budget() {
        const FRAME: usize = 5_000;
        let mut b = LogBuffer::default();
        let h = hl(&["e"], 1);
        b.rematch(&h, FRAME);
        b.push(
            (0..LOG_MAX_LINES)
                .map(|i| line(&format!("line {i}")))
                .collect(),
        );
        let mut frames = 0;
        loop {
            let before = b.matched;
            let more = b.rematch(&h, FRAME);
            frames += 1;
            assert!(b.matched - before <= FRAME as u64);
            if !more {
                break;
            }
        }
        assert_eq!(frames, LOG_MAX_LINES / FRAME);
        let bucket = b
            .matches
            .bucket(word("e").key(), HighlightSource::Logcat)
            .unwrap();
        assert_eq!(bucket.entries.len(), MAX_KEPT);
        assert_eq!(bucket.more, (LOG_MAX_LINES - MAX_KEPT) as u64);
        assert!((0..LOG_MAX_LINES).all(|i| b.marks(i).len() == 1));
    }

    #[test]
    fn lines_that_rotate_out_before_their_turn_are_skipped() {
        let mut b = LogBuffer::default();
        let h = hl(&["e"], 1);
        b.rematch(&h, 10);
        b.push(
            (0..LOG_MAX_LINES + 100)
                .map(|i| line(&format!("line {i}")))
                .collect(),
        );
        b.rematch(&h, 10);
        let listed = entries(&b, "e");
        assert_eq!(listed.first().unwrap().1, JumpTarget::LogLine { seq: 100 });
    }
}
