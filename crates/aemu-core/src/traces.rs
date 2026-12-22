//! The calls Frida trace runs recorded, per device, in memory only (a saved
//! session can carry them). Each run of `RunKind::Trace` gets one trace when
//! it starts; its events (already plain and capped by `aemu-frida`) are kept
//! in arrival order up to [`MAX_TRACE_EVENTS`] and [`MAX_TRACE_BYTES`], and
//! the rest only counted, so pages stay stable while a run goes on. At most
//! [`MAX_TRACES`] traces are kept per device: the oldest goes first, an
//! ended one before one whose run still records.
//!
//! The events are untrusted text from the app's process: shown as plain
//! text only, searched only by plain substrings ([`trace_query`]).
//!
//! A traffic session (format 3) saves a device's traces as attachments
//! ([`TraceStore::attachments`]). Opening one keeps its traces apart, as the
//! open session's read-only "From <file>" traces
//! ([`TraceStore::load_attachments`], [`TraceStore::loaded_traces`]): never
//! on a device (the file's device id is display text only), at most
//! [`MAX_TRACES`], replaced by the next session opened and freed when the
//! session is closed ([`TraceStore::close_loaded`]).

use aemu_frida::{Preset, RunId, TraceEvent, parse_trace_line, trace_line};
use aemu_proxy::{
    Attachment, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENT_META, MAX_ATTACHMENTS, MAX_ATTACHMENTS_TOTAL,
    is_attachment_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Mutex, MutexGuard};
use time::OffsetDateTime;

/// Most events kept per trace.
pub const MAX_TRACE_EVENTS: usize = 20_000;
/// Most bytes of events kept per trace (see [`event_bytes`]).
pub const MAX_TRACE_BYTES: usize = 16 << 20;
/// Most traces kept per device, and in the open session.
pub const MAX_TRACES: usize = 8;
/// Longest trace name: a session's attachment names are `[a-z0-9-]{1,64}`.
pub const TRACE_NAME_MAX: usize = 64;
/// Longest origin kept from a file (see [`TraceMeta::origin`]), in chars.
pub const ORIGIN_MAX: usize = 255;
/// `-yyyymmdd-hhmmss`.
const STAMP_LEN: usize = 16;
/// Room for a `-N` that makes a name unique on its device.
const SUFFIX_ROOM: usize = 3;

/// One trace, as lists show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceMeta {
    /// `<package>-<preset ids>-<yyyymmdd-hhmmss>` (local time) in
    /// `[a-z0-9-]`, at most [`TRACE_NAME_MAX`]; unique on its device (or
    /// in the open session).
    pub name: String,
    /// The AVD id it was recorded on. For a loaded trace this is text from
    /// the file (a safe AVD id), shown only: it may name no device here.
    pub device: String,
    pub package: String,
    pub presets: Vec<Preset>,
    /// When the run started (UTC).
    pub started: OffsetDateTime,
    /// Events kept.
    pub events: u64,
    /// Events not kept: past this trace's caps, plus those the run dropped
    /// (over the script's or the host's rate, lines cut by adb).
    pub dropped: u64,
    /// The session file a loaded trace came from (plain text; shown as
    /// "From <file>"). A loaded trace is read-only. `None` for a trace
    /// recorded here.
    pub from_file: Option<String>,
    /// For a loaded trace that was itself loaded from a session when it was
    /// saved: that file's name, as the file says (plain text, at most
    /// [`ORIGIN_MAX`] chars). `None` when it was recorded where it was saved.
    pub origin: Option<String>,
}

struct Trace {
    meta: TraceMeta,
    /// The run recording it; `None` for a loaded trace.
    run: Option<RunId>,
    /// The run still records.
    live: bool,
    events: Vec<TraceEvent>,
    bytes: usize,
    /// Events past the caps.
    over_caps: u64,
    /// The run's own drop total.
    by_run: u64,
}

impl Trace {
    fn update_meta(&mut self) {
        self.meta.events = self.events.len() as u64;
        self.meta.dropped = self.over_caps.saturating_add(self.by_run);
    }
}

/// The open session's traces: `session` is its store's epoch.
struct Loaded {
    session: u64,
    traces: Vec<Trace>,
}

#[derive(Default)]
struct State {
    /// Recorded traces, per device.
    devices: HashMap<String, VecDeque<Trace>>,
    /// The open session's traces.
    loaded: Option<Loaded>,
}

/// The traces of every device and of the open session (see the module
/// docs).
#[derive(Default)]
pub struct TraceStore {
    state: Mutex<State>,
}

impl TraceStore {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The traces of `device`, oldest first.
    pub fn traces(&self, device: &str) -> Vec<TraceMeta> {
        self.lock()
            .devices
            .get(device)
            .map(|d| d.iter().map(|t| t.meta.clone()).collect())
            .unwrap_or_default()
    }

    /// Up to `n` events of trace `name` of `device` from index `from`, in
    /// the order they arrived; empty past the end or for an unknown trace.
    pub fn trace_page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.lock()
            .devices
            .get(device)
            .and_then(|d| d.iter().find(|t| t.meta.name == name))
            .map(|t| page(t, from, n))
            .unwrap_or_default()
    }

    /// The open session's traces, in the file's order (none when no
    /// session is open).
    pub fn loaded_traces(&self) -> Vec<TraceMeta> {
        self.lock()
            .loaded
            .as_ref()
            .map(|l| l.traces.iter().map(|t| t.meta.clone()).collect())
            .unwrap_or_default()
    }

    /// [`trace_page`](Self::trace_page) for the open session's trace `name`.
    pub fn loaded_trace_page(&self, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.lock()
            .loaded
            .as_ref()
            .and_then(|l| l.traces.iter().find(|t| t.meta.name == name))
            .map(|t| page(t, from, n))
            .unwrap_or_default()
    }

    /// Bytes of events kept by trace `name` of `device`.
    #[cfg(test)]
    fn bytes(&self, device: &str, name: &str) -> usize {
        self.lock()
            .devices
            .get(device)
            .and_then(|d| d.iter().find(|t| t.meta.name == name))
            .map_or(0, |t| t.bytes)
    }

    /// Starts the trace of run `run` (started at `started`); its name.
    pub(crate) fn begin(
        &self,
        device: &str,
        run: RunId,
        package: &str,
        presets: &[Preset],
        started: OffsetDateTime,
    ) -> String {
        self.begin_at(device, run, package, presets, started, local(started))
    }

    /// [`begin`](Self::begin) with the local time of the start given.
    fn begin_at(
        &self,
        device: &str,
        run: RunId,
        package: &str,
        presets: &[Preset],
        started: OffsetDateTime,
        local: OffsetDateTime,
    ) -> String {
        let mut state = self.lock();
        let d = state.devices.entry(device.to_owned()).or_default();
        while d.len() >= MAX_TRACES {
            let oldest = d.iter().position(|t| !t.live).unwrap_or(0);
            d.remove(oldest);
        }
        let base = trace_name(package, presets, local);
        let taken = |n: &str| d.iter().any(|t| t.meta.name == n);
        // At most MAX_TRACES - 1 others: one of 1..=MAX_TRACES is free.
        let name = (1..=MAX_TRACES)
            .map(|n| {
                if n == 1 {
                    base.clone()
                } else {
                    format!("{base}-{n}")
                }
            })
            .find(|n| !taken(n))
            .unwrap_or(base);
        d.push_back(Trace {
            meta: TraceMeta {
                name: name.clone(),
                device: device.to_owned(),
                package: package.to_owned(),
                presets: chosen(presets),
                started,
                events: 0,
                dropped: 0,
                from_file: None,
                origin: None,
            },
            run: Some(run),
            live: true,
            events: Vec::new(),
            bytes: 0,
            over_caps: 0,
            by_run: 0,
        });
        name
    }

    /// Runs `f` on the trace of run `run` of `device`, if it is kept.
    fn with_trace(&self, device: &str, run: RunId, f: impl FnOnce(&mut Trace)) {
        if let Some(t) = self
            .lock()
            .devices
            .get_mut(device)
            .and_then(|d| d.iter_mut().find(|t| t.run == Some(run)))
        {
            f(t);
            t.update_meta();
        }
    }

    /// Adds events of run `run`; those past the caps are counted only.
    pub(crate) fn push(&self, device: &str, run: RunId, events: &[TraceEvent]) {
        self.with_trace(device, run, |t| {
            for e in events {
                let size = event_bytes(e);
                if t.events.len() >= MAX_TRACE_EVENTS
                    || t.bytes.saturating_add(size) > MAX_TRACE_BYTES
                {
                    t.over_caps = t.over_caps.saturating_add(1);
                    continue;
                }
                let copy = e.clone();
                t.bytes = t.bytes.saturating_add(event_bytes(&copy));
                t.events.push(copy);
            }
        });
    }

    /// Run `run`'s own drop total so far.
    pub(crate) fn run_dropped(&self, device: &str, run: RunId, total: u64) {
        self.with_trace(device, run, |t| t.by_run = total);
    }

    /// Run `run` ended: its trace records no more.
    pub(crate) fn end(&self, device: &str, run: RunId) {
        self.with_trace(device, run, |t| t.live = false);
    }

    /// The traces recorded on `device` (oldest first; never the open
    /// session's) as session attachments, and how many were left out
    /// because they didn't fit [`MAX_ATTACHMENTS_TOTAL`] (see
    /// [`left_out_note`]). The save never fails over traces.
    pub(crate) fn attachments(&self, device: &str) -> (Vec<Attachment>, usize) {
        self.attachments_within(device, MAX_ATTACHMENTS_TOTAL)
    }

    /// [`attachments`](Self::attachments) within `cap` bytes.
    pub(crate) fn attachments_within(&self, device: &str, cap: usize) -> (Vec<Attachment>, usize) {
        let names: Vec<String> = self.traces(device).into_iter().map(|m| m.name).collect();
        build_attachments(&names, cap, |name| self.recorded(device, name))
    }

    /// How many traces of `device` still record whose names are not in
    /// `saved` (a workspace Save leaves them for later).
    pub(crate) fn recording_except(&self, device: &str, saved: &HashSet<String>) -> usize {
        self.lock().devices.get(device).map_or(0, |d| {
            d.iter()
                .filter(|t| t.live && !saved.contains(&t.meta.name))
                .count()
        })
    }

    /// [`attachments`](Self::attachments) of the ended traces of `device`
    /// whose names are not in `saved` (those a workspace holds already).
    pub(crate) fn attachments_except(
        &self,
        device: &str,
        saved: &HashSet<String>,
    ) -> (Vec<Attachment>, usize) {
        // A trace still recording is left for later (it isn't done).
        let names: Vec<String> = self
            .lock()
            .devices
            .get(device)
            .map(|d| {
                d.iter()
                    .filter(|t| !t.live && !saved.contains(&t.meta.name))
                    .map(|t| t.meta.name.clone())
                    .collect()
            })
            .unwrap_or_default();
        build_attachments(&names, MAX_ATTACHMENTS_TOTAL, |name| {
            self.recorded(device, name)
        })
    }

    /// A copy of the details and events of `device`'s trace `name`.
    fn recorded(&self, device: &str, name: &str) -> Option<(TraceMeta, Vec<TraceEvent>)> {
        let state = self.lock();
        let t = state
            .devices
            .get(device)?
            .iter()
            .find(|t| t.meta.name == name)?;
        Some((t.meta.clone(), t.events.clone()))
    }

    /// The open session's traces as attachments, with their origin, when
    /// `session` (a store epoch) is the session they were loaded with;
    /// none otherwise. As [`attachments`](Self::attachments) otherwise.
    pub(crate) fn loaded_attachments(&self, session: u64) -> (Vec<Attachment>, usize) {
        let names: Vec<String> = {
            let state = self.lock();
            match &state.loaded {
                Some(l) if l.session == session => {
                    l.traces.iter().map(|t| t.meta.name.clone()).collect()
                }
                _ => return (Vec::new(), 0),
            }
        };
        build_attachments(&names, MAX_ATTACHMENTS_TOTAL, |name| {
            let state = self.lock();
            let l = state.loaded.as_ref().filter(|l| l.session == session)?;
            let t = l.traces.iter().find(|t| t.meta.name == name)?;
            Some((t.meta.clone(), t.events.clone()))
        })
    }

    /// Makes the traces of the session file named `file` (the attachments
    /// its load returned; untrusted), opened as the store with epoch
    /// `session`, the open session's read-only "From <file>" traces,
    /// replacing those of a session opened before. Left out: a name that
    /// isn't `[a-z0-9-]{1,64}`, details that aren't valid (JSON, a safe AVD
    /// id, a package name, known presets), and those past [`MAX_TRACES`]
    /// (the first in the file's order are kept). The file's device id is
    /// kept as display text only; no device's traces change. A name used
    /// twice gets `-2`, `-3`, … Lines that aren't events are skipped and
    /// counted; events past [`MAX_TRACE_EVENTS`] or [`MAX_TRACE_BYTES`] are
    /// counted as dropped. Parses on the calling thread (blocking).
    pub fn load_attachments(
        &self,
        session: u64,
        file: &str,
        attachments: &[Attachment],
    ) -> LoadedTraces {
        let mut out = LoadedTraces::default();
        let mut traces: Vec<Trace> = Vec::new();
        for a in attachments {
            let Some(saved) = parse_saved(a) else {
                out.left_out += 1;
                continue;
            };
            if traces.len() >= MAX_TRACES {
                out.left_out += 1;
                continue;
            }
            let (events, bytes, over_caps, skipped) = parse_events(&a.jsonl);
            out.lines_skipped += skipped;
            let mut t = Trace {
                meta: TraceMeta {
                    name: unique_name(&traces, &a.name),
                    device: saved.device,
                    package: saved.package,
                    presets: chosen(&saved.presets),
                    started: saved.started,
                    events: 0,
                    dropped: 0,
                    from_file: Some(file.to_owned()),
                    origin: saved.from_file.map(|f| plain_text(&f, ORIGIN_MAX)),
                },
                run: None,
                live: false,
                events,
                bytes,
                over_caps,
                by_run: saved.dropped,
            };
            t.update_meta();
            traces.push(t);
        }
        out.traces = traces.len();
        self.lock().loaded = Some(Loaded { session, traces });
        out
    }

    /// The open session was closed: its traces go.
    pub fn close_loaded(&self) {
        self.lock().loaded = None;
    }
}

/// What [`TraceStore::load_attachments`] did: traces kept, event lines
/// skipped (not an event), traces left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadedTraces {
    pub traces: usize,
    pub lines_skipped: usize,
    pub left_out: usize,
}

/// The note shown with a saved session when `n` traces didn't fit.
pub fn left_out_note(n: usize) -> String {
    let what = if n == 1 { "trace" } else { "traces" };
    format!("{n} {what} left out of the save: too large")
}

/// A trace's details in a session (`traces/<name>.json`). Unknown fields
/// are ignored; `events` is informational (the lines are counted on load).
/// `from_file`: the session file the trace had been loaded from when it was
/// saved (absent for a trace recorded there).
#[derive(Serialize, Deserialize)]
struct SavedTrace {
    device: String,
    package: String,
    presets: Vec<Preset>,
    #[serde(with = "time::serde::rfc3339")]
    started: OffsetDateTime,
    events: u64,
    dropped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    from_file: Option<String>,
}

/// Up to `n` of `t`'s events from index `from`.
fn page(t: &Trace, from: usize, n: usize) -> Vec<TraceEvent> {
    t.events.iter().skip(from).take(n).cloned().collect()
}

/// The attachments of the traces `names` (oldest first), each read by
/// `read` (a copy of its details and events, taken one trace at a time so
/// the lock isn't held while they are written out), within `cap` bytes in
/// all and [`MAX_ATTACHMENTS`]: the newest are kept, the oldest that don't
/// fit are left out and counted, and so is a trace whose details don't fit
/// [`MAX_ATTACHMENT_META`]. Events that would pass [`MAX_ATTACHMENT_BYTES`]
/// are left out and counted as dropped. The text is saved as recorded.
fn build_attachments(
    names: &[String],
    cap: usize,
    read: impl Fn(&str) -> Option<(TraceMeta, Vec<TraceEvent>)>,
) -> (Vec<Attachment>, usize) {
    let mut kept = Vec::new();
    let mut left_out = 0;
    let mut total = 0usize;
    for name in names.iter().rev() {
        // Gone meanwhile (dropped by a newer trace): nothing to save.
        let Some((meta, events)) = read(name) else {
            continue;
        };
        let Some(a) = attachment_of(name, meta, &events) else {
            left_out += 1;
            continue;
        };
        let size = a.meta.len().saturating_add(a.jsonl.len());
        if kept.len() >= MAX_ATTACHMENTS || total.saturating_add(size) > cap {
            left_out += 1;
            continue;
        }
        total += size;
        kept.push(a);
    }
    kept.reverse();
    (kept, left_out)
}

/// One trace as an attachment; `None` when its details don't fit.
fn attachment_of(name: &str, meta: TraceMeta, events: &[TraceEvent]) -> Option<Attachment> {
    let mut jsonl = Vec::new();
    let mut cut = 0u64;
    for e in events {
        let line = trace_line(e);
        if cut > 0 || jsonl.len() + line.len() + 1 > MAX_ATTACHMENT_BYTES {
            cut += 1;
            continue;
        }
        jsonl.extend_from_slice(line.as_bytes());
        jsonl.push(b'\n');
    }
    let saved = SavedTrace {
        device: meta.device,
        package: meta.package,
        presets: meta.presets,
        started: meta.started,
        events: meta.events.saturating_sub(cut),
        dropped: meta.dropped.saturating_add(cut),
        from_file: meta.from_file,
    };
    let meta = serde_json::to_vec(&saved).ok()?;
    (meta.len() <= MAX_ATTACHMENT_META).then(|| Attachment {
        name: name.to_owned(),
        meta,
        jsonl,
    })
}

/// `a`'s details, when its name and details are valid.
fn parse_saved(a: &Attachment) -> Option<SavedTrace> {
    if !is_attachment_name(&a.name) || a.meta.len() > MAX_ATTACHMENT_META {
        return None;
    }
    let saved: SavedTrace = serde_json::from_slice(&a.meta).ok()?;
    (aemu_avd::is_safe_id(&saved.device) && aemu_adb::valid_package_name(&saved.package))
        .then_some(saved)
}

/// `s` without control characters, at most `max` chars.
fn plain_text(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// The events of a session's `jsonl` within the trace caps: the events, the
/// bytes they take, how many were past the caps, and how many lines were
/// not events. Blank lines are passed over.
fn parse_events(jsonl: &[u8]) -> (Vec<TraceEvent>, usize, u64, usize) {
    let mut events = Vec::new();
    let mut bytes = 0usize;
    let mut over_caps = 0u64;
    let mut skipped = 0;
    for line in jsonl.split(|&b| b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let Some(e) = std::str::from_utf8(line).ok().and_then(parse_trace_line) else {
            skipped += 1;
            continue;
        };
        let size = event_bytes(&e);
        if events.len() >= MAX_TRACE_EVENTS || bytes.saturating_add(size) > MAX_TRACE_BYTES {
            over_caps = over_caps.saturating_add(1);
            continue;
        }
        bytes = bytes.saturating_add(size);
        events.push(e);
    }
    events.shrink_to_fit();
    (events, bytes, over_caps, skipped)
}

/// `want`, or `want` cut to fit with `-2`, `-3`, … when a trace of `traces`
/// already has that name.
fn unique_name(traces: &[Trace], want: &str) -> String {
    let taken = |n: &str| traces.iter().any(|t| t.meta.name == n);
    if !taken(want) {
        return want.to_owned();
    }
    // At most MAX_TRACES - 1 others: one of these is free.
    (2..=MAX_TRACES + 1)
        .map(|n| {
            let suffix = format!("-{n}");
            // ASCII only (a valid attachment name).
            let head = want.get(..TRACE_NAME_MAX - suffix.len()).unwrap_or(want);
            format!("{head}{suffix}")
        })
        .find(|n| !taken(n))
        .unwrap_or_else(|| want.to_owned())
}

/// The memory one kept event takes: the struct, its argument list's slots
/// and every string's allocation.
fn event_bytes(e: &TraceEvent) -> usize {
    let strings = e
        .args
        .iter()
        .map(String::capacity)
        .fold(e.api.capacity(), usize::saturating_add)
        .saturating_add(e.ret.as_ref().map_or(0, String::capacity));
    std::mem::size_of::<TraceEvent>()
        .saturating_add(
            e.args
                .capacity()
                .saturating_mul(std::mem::size_of::<String>()),
        )
        .saturating_add(strings)
}

/// `presets` once each, in [`Preset::ALL`] order.
pub(crate) fn chosen(presets: &[Preset]) -> Vec<Preset> {
    Preset::ALL
        .into_iter()
        .filter(|p| presets.contains(p))
        .collect()
}

/// `t` in this computer's time zone (UTC if it isn't known).
fn local(t: OffsetDateTime) -> OffsetDateTime {
    let offset = aemu_platform::local_offset_secs(t.unix_timestamp());
    time::UtcOffset::from_whole_seconds(offset)
        .map(|o| t.to_offset(o))
        .unwrap_or(t)
}

/// `<package>-<preset ids>-<yyyymmdd-hhmmss>` of `at` (its own offset) in
/// `[a-z0-9-]`: other characters become `-`, runs of `-` one, and the
/// package and presets are cut so the whole fits [`TRACE_NAME_MAX`] with
/// room for a `-N`.
fn trace_name(package: &str, presets: &[Preset], at: OffsetDateTime) -> String {
    let mut raw = package.to_owned();
    for p in chosen(presets) {
        raw.push('-');
        raw.push_str(p.id());
    }
    let mut head = String::new();
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_lowercase() || c.is_ascii_digit() {
            c
        } else {
            '-'
        };
        if c == '-' && (head.is_empty() || head.ends_with('-')) {
            continue;
        }
        head.push(c);
    }
    head.truncate(TRACE_NAME_MAX - STAMP_LEN - SUFFIX_ROOM);
    let head = head.trim_end_matches('-');
    let head = if head.is_empty() { "trace" } else { head };
    format!(
        "{head}-{:04}{:02}{:02}-{:02}{:02}{:02}",
        at.year().clamp(0, 9999),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Whether `text` occurs in `e`'s api, an argument or the return value,
/// ignoring case (plain substrings only; an empty text matches).
pub fn trace_query(e: &TraceEvent, text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let want = text.to_lowercase();
    let has = |s: &str| s.to_lowercase().contains(&want);
    has(&e.api) || e.args.iter().any(|a| has(a)) || e.ret.as_deref().is_some_and(has)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_frida::{Preset, RunId, TraceEvent};
    use time::{OffsetDateTime, UtcOffset};

    /// 2026-12-17 08:08:07 UTC.
    const T0: i64 = 1_797_494_887;

    /// [`T0`] seen at an offset of `hours`.
    fn at(hours: i8) -> OffsetDateTime {
        let offset = UtcOffset::from_hms(hours, 0, 0).unwrap();
        OffsetDateTime::from_unix_timestamp(T0)
            .unwrap()
            .to_offset(offset)
    }

    fn event(n: usize) -> TraceEvent {
        TraceEvent {
            at_ms: 1_700_000_000_000 + n as i64,
            preset: Preset::Crypto,
            api: "javax.crypto.Cipher.init".into(),
            args: vec!["AES/GCM/NoPadding".into(), n.to_string()],
            ret: None,
            thread: Some(7),
        }
    }

    fn begin(store: &TraceStore, run: u64, package: &str) -> String {
        store.begin_at("dev", RunId(run), package, &[Preset::Crypto], at(0), at(1))
    }

    #[test]
    fn trace_caps_events_and_counts_drops() {
        let store = TraceStore::default();
        let name = begin(&store, 1, "com.example.app");
        // By count: everything past MAX_TRACE_EVENTS is counted, not kept.
        let batch: Vec<TraceEvent> = (0..1000).map(event).collect();
        for _ in 0..(MAX_TRACE_EVENTS / 1000) {
            store.push("dev", RunId(1), &batch);
        }
        store.push("dev", RunId(1), &batch[..5]);
        let m = &store.traces("dev")[0];
        assert_eq!(m.name, name);
        assert_eq!(m.events, MAX_TRACE_EVENTS as u64);
        assert_eq!(m.dropped, 5);
        // The first events are kept in order; a page past the end is empty.
        let page = store.trace_page("dev", &name, MAX_TRACE_EVENTS - 2, 10);
        assert_eq!(page.len(), 2);
        assert_eq!(page[1].args[1], "999");
        assert!(store.trace_page("dev", &name, usize::MAX, 10).is_empty());
        assert!(store.trace_page("dev", "nope", 0, 10).is_empty());
        assert!(store.trace_page("other", &name, 0, 10).is_empty());
        // The run's own drops (rate caps) are added to the trace's; the
        // run reports its running total.
        store.run_dropped("dev", RunId(1), 40);
        store.run_dropped("dev", RunId(1), 42);
        assert_eq!(store.traces("dev")[0].dropped, 5 + 42);

        // By bytes: big events stop at MAX_TRACE_BYTES, honestly counted.
        let store = TraceStore::default();
        let name = begin(&store, 2, "com.example.big");
        let big = TraceEvent {
            api: "é".repeat(aemu_frida::API_MAX_CHARS),
            args: vec!["€".repeat(aemu_frida::ARG_MAX_CHARS); aemu_frida::MAX_ARGS],
            ret: Some("€".repeat(aemu_frida::ARG_MAX_CHARS)),
            ..event(0)
        };
        let one = event_bytes(&big);
        // Every byte of the strings is counted, and the struct itself.
        assert!(one >= 9 * 3 * aemu_frida::ARG_MAX_CHARS + 2 * aemu_frida::API_MAX_CHARS);
        assert!(one >= std::mem::size_of::<TraceEvent>());
        let fit = MAX_TRACE_BYTES / one;
        let batch = vec![big; 100];
        let rounds = fit / 100 + 2;
        for _ in 0..rounds {
            store.push("dev", RunId(2), &batch);
        }
        let m = &store.traces("dev")[0];
        assert_eq!(m.events, fit as u64);
        assert_eq!(m.events + m.dropped, 100 * rounds as u64);
        assert!(store.bytes("dev", &name) <= MAX_TRACE_BYTES);
        // Events for a run with no trace are ignored.
        store.push("dev", RunId(99), &batch);
        assert_eq!(store.traces("dev").len(), 1);
    }

    #[test]
    fn ninth_trace_drops_the_oldest() {
        let store = TraceStore::default();
        let names: Vec<String> = (1..=MAX_TRACES as u64)
            .map(|run| {
                let n = begin(&store, run, &format!("com.example.app{run}"));
                store.end("dev", RunId(run));
                n
            })
            .collect();
        assert_eq!(store.traces("dev").len(), MAX_TRACES);
        let ninth = begin(&store, 9, "com.example.app9");
        let kept: Vec<String> = store.traces("dev").into_iter().map(|m| m.name).collect();
        assert_eq!(kept.len(), MAX_TRACES);
        assert!(!kept.contains(&names[0]), "{kept:?}");
        assert_eq!(kept.first(), names.get(1));
        assert_eq!(kept.last(), Some(&ninth));
        // A trace whose run is still live outlasts older ended ones.
        let store = TraceStore::default();
        let live = begin(&store, 1, "com.example.live");
        for run in 2..=(MAX_TRACES as u64 + 1) {
            begin(&store, run, &format!("com.example.app{run}"));
            store.end("dev", RunId(run));
        }
        let kept: Vec<String> = store.traces("dev").into_iter().map(|m| m.name).collect();
        assert_eq!(kept.len(), MAX_TRACES);
        assert!(kept.contains(&live), "{kept:?}");
        // Devices are separate.
        assert!(store.traces("other").is_empty());
    }

    #[test]
    fn trace_name_is_file_safe() {
        // The local time of the start names it (here UTC+1).
        assert_eq!(
            trace_name(
                "com.Example.my_app",
                &[Preset::Crypto, Preset::WebView],
                at(1)
            ),
            "com-example-my-app-crypto-webview-20261217-090807"
        );
        let safe = |n: &str| {
            !n.is_empty()
                && n.len() <= TRACE_NAME_MAX
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !n.starts_with('-')
                && !n.ends_with('-')
                && !n.contains("--")
        };
        // A long package and every preset still fit, the time kept at the end.
        let long = format!("com.{}.app", "a_b".repeat(80));
        let n = trace_name(&long, &Preset::ALL, at(1));
        assert!(safe(&n), "{n}");
        assert!(n.ends_with("-20261217-090807"), "{n}");
        // Names are unique per device: a second trace in the same second
        // gets `-2`.
        let store = TraceStore::default();
        let a = store.begin_at("dev", RunId(1), &long, &Preset::ALL, at(0), at(1));
        let b = store.begin_at("dev", RunId(2), &long, &Preset::ALL, at(0), at(1));
        assert_ne!(a, b);
        assert!(safe(&a) && safe(&b), "{a} {b}");
        assert_eq!(b, format!("{a}-2"));
        let m = &store.traces("dev")[0];
        assert_eq!(
            (m.package.as_str(), m.device.as_str()),
            (long.as_str(), "dev")
        );
        assert_eq!(m.presets, Preset::ALL);
        assert_eq!(m.started, at(0));
    }

    #[test]
    fn loaded_traces_parse_and_skip_bad_lines() {
        let store = TraceStore::default();
        let name = begin(&store, 1, "com.example.app");
        let events: Vec<TraceEvent> = (0..5).map(event).collect();
        store.push("dev", RunId(1), &events);
        store.run_dropped("dev", RunId(1), 3);
        store.end("dev", RunId(1));
        // A live trace on another device is not saved with this one's.
        store.begin_at(
            "other",
            RunId(2),
            "com.other",
            &[Preset::File],
            at(0),
            at(1),
        );
        let (saved, left_out) = store.attachments("dev");
        assert_eq!((saved.len(), left_out), (1, 0));
        assert_eq!(saved[0].name, name);
        assert!(saved[0].meta.len() <= aemu_proxy::MAX_ATTACHMENT_META);

        // Damaged lines in the file: skipped and counted, the rest kept.
        let mut damaged = saved[0].clone();
        damaged
            .jsonl
            .extend_from_slice(b"not json\n{\"at_ms\":1}\n{\"api\":\"x\"}\n");
        // A bad name, bad details, an invalid device or package: left out.
        let bad = |f: &dyn Fn(&mut Attachment)| {
            let mut a = saved[0].clone();
            f(&mut a);
            a
        };
        let rewrite = |meta: &[u8], key: &str, value: serde_json::Value| -> Vec<u8> {
            let mut v: serde_json::Value = serde_json::from_slice(meta).unwrap();
            v[key] = value;
            serde_json::to_vec(&v).unwrap()
        };
        let others = vec![
            bad(&|a| a.name = "../x".into()),
            bad(&|a| a.meta = b"{".to_vec()),
            bad(&|a| a.meta = rewrite(&a.meta, "device", "../dev".into())),
            bad(&|a| a.meta = rewrite(&a.meta, "package", "com example".into())),
            bad(&|a| a.meta = rewrite(&a.meta, "presets", serde_json::json!(["nope"]))),
        ];
        // The same name twice in one load: the second gets `-2`.
        let mut all = vec![damaged, saved[0].clone()];
        all.extend(others);
        let loaded = TraceStore::default();
        let got = loaded.load_attachments(7, "s.aemutraffic", &all);
        assert_eq!(
            got,
            LoadedTraces {
                traces: 2,
                lines_skipped: 3,
                left_out: 5,
            }
        );
        let metas = loaded.loaded_traces();
        assert_eq!(metas.len(), 2);
        let m = &metas[0];
        assert_eq!(m.name, name);
        assert_eq!(metas[1].name, format!("{name}-2"));
        assert_eq!(m.from_file.as_deref(), Some("s.aemutraffic"));
        assert_eq!(m.origin, None, "recorded where it was saved");
        assert_eq!(
            (m.device.as_str(), m.package.as_str()),
            ("dev", "com.example.app")
        );
        assert_eq!(m.presets, vec![Preset::Crypto]);
        assert_eq!(m.started, at(0));
        assert_eq!((m.events, m.dropped), (5, 3));
        assert_eq!(loaded.loaded_trace_page(&m.name, 0, 10), events);
        // Read-only: no run's events reach it.
        loaded.push("dev", RunId(1), &events);
        assert_eq!(loaded.loaded_traces()[0].events, 5);
        // A long line from a session never parses.
        let long = format!("{}\n", "x".repeat(aemu_frida::MAX_LINE + 1));
        let mut a = saved[0].clone();
        a.jsonl = long.into_bytes();
        let got = TraceStore::default().load_attachments(1, "f", &[a]);
        assert_eq!((got.traces, got.lines_skipped), (1, 1));
    }

    /// `n` attachments `<prefix>-<i>` of one saved trace of device `device`.
    fn saved_copies(device: &str, prefix: &str, n: usize) -> Vec<Attachment> {
        let store = TraceStore::default();
        store.begin_at(
            device,
            RunId(1),
            "com.example.app",
            &[Preset::Crypto],
            at(0),
            at(1),
        );
        store.push(device, RunId(1), &[event(1)]);
        store.end(device, RunId(1));
        let one = store.attachments(device).0.remove(0);
        (0..n)
            .map(|i| Attachment {
                name: format!("{prefix}-{i}"),
                ..one.clone()
            })
            .collect()
    }

    fn names(store: &TraceStore) -> Vec<String> {
        store.traces("dev").into_iter().map(|m| m.name).collect()
    }

    fn loaded_names(store: &TraceStore) -> Vec<String> {
        store.loaded_traces().into_iter().map(|m| m.name).collect()
    }

    #[test]
    fn loaded_traces_never_land_on_a_device() {
        let store = TraceStore::default();
        let mine = begin(&store, 1, "com.example.mine");
        store.end("dev", RunId(1));
        // Traces naming a device that exists here, and made-up ones.
        let mut files = saved_copies("dev", "d", 2);
        files.extend(saved_copies("made-up-1", "m", 1));
        files.extend(saved_copies("made-up-2", "n", 1));
        let got = store.load_attachments(3, "s", &files);
        assert_eq!((got.traces, got.left_out), (4, 0));
        // No device's list changed, and no list was made for an id.
        assert_eq!(names(&store), vec![mine]);
        assert!(store.traces("made-up-1").is_empty());
        assert!(store.traces("made-up-2").is_empty());
        assert!(store.trace_page("dev", "d-0", 0, 10).is_empty());
        // They are the open session's, whatever devices exist; the file's
        // device id is display text only.
        assert_eq!(loaded_names(&store), ["d-0", "d-1", "m-0", "n-0"]);
        let devices: Vec<String> = store
            .loaded_traces()
            .into_iter()
            .map(|m| m.device)
            .collect();
        assert_eq!(devices, ["dev", "dev", "made-up-1", "made-up-2"]);
        assert_eq!(store.loaded_trace_page("m-0", 0, 10), vec![event(1)]);
        // At most MAX_TRACES per session: the first in the file's order.
        let got = store.load_attachments(4, "big", &saved_copies("dev", "t", MAX_TRACES + 2));
        assert_eq!((got.traces, got.left_out), (MAX_TRACES, 2));
        assert_eq!(
            loaded_names(&store).first().map(String::as_str),
            Some("t-0")
        );
    }

    #[test]
    fn loading_a_session_never_evicts_recorded_traces() {
        let store = TraceStore::default();
        // A full device: one live run and MAX_TRACES - 1 ended ones.
        let mut recorded = vec![begin(&store, 100, "com.example.live")];
        for run in 1..MAX_TRACES as u64 {
            recorded.push(begin(&store, run, &format!("com.example.app{run}")));
            store.end("dev", RunId(run));
        }
        let got = store.load_attachments(1, "s", &saved_copies("dev", "t", MAX_TRACES + 2));
        assert_eq!((got.traces, got.left_out), (MAX_TRACES, 2));
        assert_eq!(names(&store), recorded);
        assert_eq!(loaded_names(&store).len(), MAX_TRACES);
        // A new recording drops the oldest ended recorded trace only.
        let next = begin(&store, 50, "com.example.next");
        let now = names(&store);
        assert!(!now.contains(&recorded[1]), "{now:?}");
        assert!(now.contains(&recorded[0]) && now.contains(&next));
        assert_eq!(loaded_names(&store).len(), MAX_TRACES);
    }

    #[test]
    fn opening_another_session_replaces_loaded_traces() {
        let store = TraceStore::default();
        store.load_attachments(1, "a", &saved_copies("dev", "a", 3));
        assert_eq!(loaded_names(&store), ["a-0", "a-1", "a-2"]);
        store.load_attachments(2, "b", &saved_copies("dev", "b", 1));
        assert_eq!(loaded_names(&store), ["b-0"]);
        assert!(store.loaded_trace_page("a-0", 0, 10).is_empty());
        assert_eq!(store.loaded_traces()[0].from_file.as_deref(), Some("b"));
        // A file with no traces leaves none.
        store.load_attachments(3, "c", &[]);
        assert!(store.loaded_traces().is_empty());
    }

    #[test]
    fn close_session_frees_loaded_traces() {
        let store = TraceStore::default();
        let mine = begin(&store, 1, "com.example.mine");
        store.load_attachments(1, "a", &saved_copies("dev", "a", 2));
        store.close_loaded();
        assert!(store.loaded_traces().is_empty());
        assert!(store.loaded_trace_page("a-0", 0, 10).is_empty());
        assert_eq!(store.loaded_attachments(1), (vec![], 0));
        assert_eq!(names(&store), vec![mine]);
    }

    #[test]
    fn device_save_never_includes_loaded_traces() {
        let store = TraceStore::default();
        let mine = begin(&store, 1, "com.example.mine");
        store.end("dev", RunId(1));
        store.load_attachments(5, "a.aemutraffic", &saved_copies("dev", "a", 2));
        let (device, _) = store.attachments("dev");
        let names: Vec<&str> = device.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, [mine.as_str()]);
        // Re-saving the open session saves its own traces, with their origin.
        let (session, left_out) = store.loaded_attachments(5);
        assert_eq!(left_out, 0);
        let names: Vec<&str> = session.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["a-0", "a-1"]);
        // Only for that session: another store gets none.
        assert_eq!(store.loaded_attachments(6), (vec![], 0));
        // Opened again elsewhere, the origin is kept as plain text.
        let again = TraceStore::default();
        again.load_attachments(1, "b.aemutraffic", &session);
        let m = &again.loaded_traces()[0];
        assert_eq!(m.from_file.as_deref(), Some("b.aemutraffic"));
        assert_eq!(m.origin.as_deref(), Some("a.aemutraffic"));
        // An origin from a file is plain text, capped.
        let mut v: serde_json::Value = serde_json::from_slice(&session[0].meta).unwrap();
        v["from_file"] = format!("x\u{1b}[31m\n{}", "y".repeat(400)).into();
        let odd = Attachment {
            meta: serde_json::to_vec(&v).unwrap(),
            ..session[0].clone()
        };
        again.load_attachments(2, "c", &[odd]);
        let origin = again.loaded_traces()[0].origin.clone().unwrap();
        assert!(!origin.chars().any(char::is_control), "{origin:?}");
        assert!(origin.chars().count() <= ORIGIN_MAX, "{}", origin.len());
    }

    #[test]
    fn oversize_traces_are_left_out_and_the_save_succeeds() {
        let store = TraceStore::default();
        let mut made = Vec::new();
        for run in 1..=4u64 {
            made.push(begin(&store, run, &format!("com.example.app{run}")));
            let batch: Vec<TraceEvent> = (0..50).map(event).collect();
            store.push("dev", RunId(run), &batch);
            store.end("dev", RunId(run));
        }
        let (all, none) = store.attachments("dev");
        assert_eq!(none, 0);
        let one = all[0].meta.len() + all[0].jsonl.len();
        // Room for two and a half: the newest two are kept, oldest first.
        let (kept, left_out) = store.attachments_within("dev", one * 5 / 2);
        assert_eq!(left_out, 2);
        let names: Vec<&str> = kept.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, [made[2].as_str(), made[3].as_str()]);
        // The save with what fits succeeds, flows included.
        let tmp = tempfile::tempdir().unwrap();
        let flows = aemu_proxy::FlowStore::new(
            tmp.path().join("spill"),
            aemu_proxy::StoreLimits::default(),
        );
        let dest = tmp.path().join("s.aemutraffic");
        aemu_proxy::save_session_with(&flows, &flows.ids(), &dest, "1.2.0", &kept).unwrap();
        let (_, report) = aemu_proxy::load_session(&dest, tmp.path().join("l")).unwrap();
        assert_eq!(report.attachments.len(), 2);
        assert_eq!(left_out_note(2), "2 traces left out of the save: too large");
        assert_eq!(left_out_note(1), "1 trace left out of the save: too large");
    }

    /// A session with one flow and the trace attachment `a`, saved and
    /// read back: what loaded and the file's manifest version.
    fn save_and_load(a: Attachment) -> (aemu_proxy::LoadReport, u64) {
        let tmp = tempfile::tempdir().unwrap();
        let flows = aemu_proxy::FlowStore::new(
            tmp.path().join("spill"),
            aemu_proxy::StoreLimits::default(),
        );
        let id = flows.begin(
            aemu_proxy::NewFlow {
                started: at(0),
                device: "dev".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "example.com".into(),
                path: "/".into(),
                protocol: None,
                transport: aemu_proxy::Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            Vec::new(),
        );
        flows.finish(id, aemu_proxy::FlowState::Complete);
        let dest = tmp.path().join("s.aemutraffic");
        aemu_proxy::save_session_with(&flows, &flows.ids(), &dest, "1.5.0", &[a]).unwrap();
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&dest).unwrap()).unwrap();
        let manifest: serde_json::Value =
            serde_json::from_reader(zip.by_name("manifest.json").unwrap()).unwrap();
        let version = manifest["version"].as_u64().unwrap();
        let (_, report) = aemu_proxy::load_session(&dest, tmp.path().join("l")).unwrap();
        (report, version)
    }

    /// One saved trace whose details name `presets` (raw ids).
    fn attachment_naming(presets: serde_json::Value) -> Attachment {
        let mut a = saved_copies("dev", "x", 1).remove(0);
        let mut meta: serde_json::Value = serde_json::from_slice(&a.meta).unwrap();
        meta["presets"] = presets;
        a.meta = serde_json::to_vec(&meta).unwrap();
        a
    }

    #[test]
    fn unknown_preset_trace_left_out_session_opens() {
        // A preset no version knows (as 1.4.0 sees "jni"): only the trace
        // is left out, the session's flows still open (P-3).
        let (report, _) = save_and_load(attachment_naming(serde_json::json!(["future"])));
        assert_eq!(report.flows, 1);
        let got = TraceStore::default().load_attachments(1, "s.aemutraffic", &report.attachments);
        assert_eq!((got.traces, got.left_out), (0, 1));
    }

    #[test]
    fn session_format_stays_3_with_jni_trace() {
        // Plan call 5: a JNI trace needs no new format; 1.4.0 leaves out
        // only that trace (see the test above).
        let store = TraceStore::default();
        store.begin_at("dev", RunId(1), "com.a", &[Preset::Jni], at(0), at(1));
        let jni = TraceEvent {
            preset: Preset::Jni,
            api: "JNIEnv.RegisterNatives".into(),
            args: ["Lcom/a/Main;", "nativeCall", "()V", "libfoo.so", "0x1f00"]
                .map(String::from)
                .to_vec(),
            ret: None,
            ..event(1)
        };
        store.push("dev", RunId(1), std::slice::from_ref(&jni));
        store.end("dev", RunId(1));
        let a = store.attachments("dev").0.remove(0);
        let (report, version) = save_and_load(a);
        assert_eq!(version, 3);
        assert_eq!(report.flows, 1);
        let loaded = TraceStore::default();
        let got = loaded.load_attachments(1, "s.aemutraffic", &report.attachments);
        assert_eq!((got.traces, got.left_out), (1, 0));
        let m = &loaded.loaded_traces()[0];
        assert_eq!(m.presets, vec![Preset::Jni]);
        assert_eq!(loaded.loaded_trace_page(&m.name, 0, 10), vec![jni]);
    }

    #[test]
    fn trace_query_matches_args() {
        let e = TraceEvent {
            ret: Some("Returned-Value".into()),
            ..event(42)
        };
        for hit in [
            "",
            "aes/gcm",
            "AES/GCM/NOPADDING",
            "42",
            "cipher.INIT",
            "javax.crypto",
            "returned-v",
        ] {
            assert!(trace_query(&e, hit), "{hit}");
        }
        // Only api, args and ret are searched, as plain text (no patterns).
        for miss in ["nope", "AES GCM", "7", "webview", "a.*b", "^javax"] {
            assert!(!trace_query(&e, miss), "{miss}");
        }
        // Non-ASCII text folds too.
        let e = TraceEvent {
            args: vec!["ÄRGER".into()],
            ..event(0)
        };
        assert!(trace_query(&e, "ärger"));
    }
}
