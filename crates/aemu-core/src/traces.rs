//! The calls Frida trace runs recorded, per device, in memory only (a saved
//! session can carry them). Each run of `RunKind::Trace` gets one trace when
//! it starts; its events (already plain and capped by `aemu-frida`) are kept
//! in arrival order up to [`MAX_TRACE_EVENTS`] and [`MAX_TRACE_BYTES`], and
//! the rest only counted, so pages stay stable while a run goes on. At most
//! [`MAX_TRACES`] recorded traces are kept per device: the oldest goes
//! first, an ended one before one whose run still records.
//!
//! The events are untrusted text from the app's process: shown as plain
//! text only, searched only by plain substrings ([`trace_query`]).
//!
//! A traffic session (format 3) saves a device's traces as attachments
//! ([`TraceStore::attachments`]); opening one adds them back as read-only
//! "From <file>" traces ([`TraceStore::load_attachments`]). Those have their
//! own limit of [`MAX_TRACES`] per device: a loaded trace replaces only an
//! older loaded one, never a recorded one.

use aemu_frida::{Preset, RunId, TraceEvent, parse_trace_line, trace_line};
use aemu_proxy::{Attachment, MAX_ATTACHMENT_BYTES, MAX_ATTACHMENT_META, is_attachment_name};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use time::OffsetDateTime;

/// Most events kept per trace.
pub const MAX_TRACE_EVENTS: usize = 20_000;
/// Most bytes of events kept per trace (see [`event_bytes`]).
pub const MAX_TRACE_BYTES: usize = 16 << 20;
/// Most traces kept per device.
pub const MAX_TRACES: usize = 8;
/// Longest trace name: a session's attachment names are `[a-z0-9-]{1,64}`.
pub const TRACE_NAME_MAX: usize = 64;
/// `-yyyymmdd-hhmmss`.
const STAMP_LEN: usize = 16;
/// Room for a `-N` that makes a name unique on its device.
const SUFFIX_ROOM: usize = 3;

/// One trace, as lists show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceMeta {
    /// `<package>-<preset ids>-<yyyymmdd-hhmmss>` (local time) in
    /// `[a-z0-9-]`, at most [`TRACE_NAME_MAX`]; unique on its device.
    pub name: String,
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

/// The traces of every device (see the module docs).
#[derive(Default)]
pub struct TraceStore {
    devices: Mutex<HashMap<String, VecDeque<Trace>>>,
}

impl TraceStore {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, VecDeque<Trace>>> {
        self.devices.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The traces of `device`, oldest first.
    pub fn traces(&self, device: &str) -> Vec<TraceMeta> {
        self.lock()
            .get(device)
            .map(|d| d.iter().map(|t| t.meta.clone()).collect())
            .unwrap_or_default()
    }

    /// Up to `n` events of trace `name` of `device` from index `from`, in
    /// the order they arrived; empty past the end or for an unknown trace.
    pub fn trace_page(&self, device: &str, name: &str, from: usize, n: usize) -> Vec<TraceEvent> {
        self.lock()
            .get(device)
            .and_then(|d| d.iter().find(|t| t.meta.name == name))
            .map(|t| t.events.iter().skip(from).take(n).cloned().collect())
            .unwrap_or_default()
    }

    /// Bytes of events kept by trace `name` of `device`.
    #[cfg(test)]
    fn bytes(&self, device: &str, name: &str) -> usize {
        self.lock()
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
        let mut devices = self.lock();
        let d = devices.entry(device.to_owned()).or_default();
        // Recorded traces have their own limit: a recording drops only
        // recorded traces, never a loaded one.
        while d.iter().filter(|t| t.run.is_some()).count() >= MAX_TRACES {
            let oldest = d
                .iter()
                .position(|t| t.run.is_some() && !t.live)
                .or_else(|| d.iter().position(|t| t.run.is_some()));
            match oldest {
                Some(i) => {
                    d.remove(i);
                }
                None => break,
            }
        }
        let base = trace_name(package, presets, local);
        let taken = |n: &str| d.iter().any(|t| t.meta.name == n);
        // At most MAX_TRACES - 1 recorded and MAX_TRACES loaded others: one
        // of 1..=2 * MAX_TRACES is free (`-16` fits SUFFIX_ROOM).
        let name = (1..=2 * MAX_TRACES)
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

    /// The traces of `device` (oldest first, loaded ones too) as session
    /// attachments: details as [`SavedTrace`] JSON, events one
    /// [`trace_line`] each. Events that would pass
    /// [`MAX_ATTACHMENT_BYTES`] are left out and counted as dropped. The
    /// text is saved as recorded.
    pub(crate) fn attachments(&self, device: &str) -> Vec<Attachment> {
        let names: Vec<String> = self.traces(device).into_iter().map(|m| m.name).collect();
        names
            .into_iter()
            .filter_map(|name| {
                // One trace's events copied at a time, outside the lock
                // while they are written out.
                let (meta, events) = {
                    let devices = self.lock();
                    let t = devices.get(device)?.iter().find(|t| t.meta.name == name)?;
                    (t.meta.clone(), t.events.clone())
                };
                let mut jsonl = Vec::new();
                let mut cut = 0u64;
                for e in &events {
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
                };
                let meta = serde_json::to_vec(&saved).ok()?;
                // A valid package and AVD id always fit; never a cut file.
                (meta.len() <= MAX_ATTACHMENT_META).then_some(Attachment { name, meta, jsonl })
            })
            .collect()
    }

    /// Adds the traces of a session file named `file` (the attachments a
    /// load returned; untrusted) as read-only "From <file>" traces, each on
    /// the device its details name. Left out: a name that isn't
    /// `[a-z0-9-]{1,64}`, details that aren't valid (JSON, a safe AVD id, a
    /// package name, known presets), and traces with no room on their
    /// device. Loaded traces have their own limit of [`MAX_TRACES`] per
    /// device, beside the recorded ones: a loaded trace replaces only the
    /// oldest loaded trace of a full device, never a recorded one, and one
    /// load adds at most `MAX_TRACES` per device (the first in the file's
    /// order; a later one never replaces an earlier one of the same load).
    /// A name already used on the device gets `-2`, `-3`, … Lines that
    /// aren't events are skipped and counted; events past
    /// [`MAX_TRACE_EVENTS`] or [`MAX_TRACE_BYTES`] are counted as dropped.
    pub fn load_attachments(&self, file: &str, attachments: &[Attachment]) -> LoadedTraces {
        let mut out = LoadedTraces::default();
        let mut added: HashMap<String, usize> = HashMap::new();
        for a in attachments {
            let Some(saved) = parse_saved(a) else {
                out.left_out += 1;
                continue;
            };
            let count = added.entry(saved.device.clone()).or_default();
            if *count >= MAX_TRACES {
                out.left_out += 1;
                continue;
            }
            let (events, bytes, over_caps, skipped) = parse_events(&a.jsonl);
            out.lines_skipped += skipped;
            let mut devices = self.lock();
            let d = devices.entry(saved.device.clone()).or_default();
            if d.iter().filter(|t| t.run.is_none()).count() >= MAX_TRACES {
                // The oldest loaded one: from an earlier load, since this
                // one has added fewer than MAX_TRACES.
                match d.iter().position(|t| t.run.is_none()) {
                    Some(oldest) => {
                        d.remove(oldest);
                    }
                    None => {
                        out.left_out += 1;
                        continue;
                    }
                }
            }
            *count += 1;
            out.traces += 1;
            let mut t = Trace {
                meta: TraceMeta {
                    name: unique_name(d, &a.name),
                    device: saved.device,
                    package: saved.package,
                    presets: chosen(&saved.presets),
                    started: saved.started,
                    events: 0,
                    dropped: 0,
                    from_file: Some(file.to_owned()),
                },
                run: None,
                live: false,
                events,
                bytes,
                over_caps,
                by_run: saved.dropped,
            };
            t.update_meta();
            d.push_back(t);
        }
        out
    }
}

/// What [`TraceStore::load_attachments`] did: traces added, event lines
/// skipped (not an event), traces left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadedTraces {
    pub traces: usize,
    pub lines_skipped: usize,
    pub left_out: usize,
}

/// A trace's details in a session (`traces/<name>.json`). Unknown fields
/// are ignored; `events` is informational (the lines are counted on load).
#[derive(Serialize, Deserialize)]
struct SavedTrace {
    device: String,
    package: String,
    presets: Vec<Preset>,
    #[serde(with = "time::serde::rfc3339")]
    started: OffsetDateTime,
    events: u64,
    dropped: u64,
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

/// `want`, or `want` cut to fit with `-2`, `-3`, … when a trace of `d`
/// already has that name.
fn unique_name(d: &VecDeque<Trace>, want: &str) -> String {
    let taken = |n: &str| d.iter().any(|t| t.meta.name == n);
    if !taken(want) {
        return want.to_owned();
    }
    // At most MAX_TRACES recorded and MAX_TRACES - 1 loaded others: one of
    // these is free.
    (2..=2 * MAX_TRACES + 1)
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
        let saved = store.attachments("dev");
        assert_eq!(saved.len(), 1);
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
        let mut all = vec![damaged];
        all.extend(others);
        let loaded = TraceStore::default();
        // A local trace of the same name stays; the loaded one gets `-2`.
        let local = loaded.begin_at(
            "dev",
            RunId(7),
            "com.example.app",
            &[Preset::Crypto],
            at(0),
            at(1),
        );
        assert_eq!(local, name);
        let got = loaded.load_attachments("s.aemutraffic", &all);
        assert_eq!(
            got,
            LoadedTraces {
                traces: 1,
                lines_skipped: 3,
                left_out: 5,
            }
        );
        let metas = loaded.traces("dev");
        assert_eq!(metas.len(), 2);
        let m = &metas[1];
        assert_eq!(m.name, format!("{name}-2"));
        assert_eq!(m.from_file.as_deref(), Some("s.aemutraffic"));
        assert_eq!(metas[0].from_file, None);
        assert_eq!(
            (m.device.as_str(), m.package.as_str()),
            ("dev", "com.example.app")
        );
        assert_eq!(m.presets, vec![Preset::Crypto]);
        assert_eq!(m.started, at(0));
        assert_eq!((m.events, m.dropped), (5, 3));
        assert_eq!(loaded.trace_page("dev", &m.name, 0, 10), events);
        // Read-only: no run's events reach it.
        loaded.push("dev", RunId(1), &events);
        loaded.push("dev", RunId(7), &events);
        let m2 = &loaded.traces("dev")[1];
        assert_eq!(m2.events, 5);
        // A long line from a session never parses.
        let long = format!("{}\n", "x".repeat(aemu_frida::MAX_LINE + 1));
        let mut a = saved[0].clone();
        a.jsonl = long.into_bytes();
        let got = TraceStore::default().load_attachments("f", &[a]);
        assert_eq!((got.traces, got.lines_skipped), (1, 1));
    }

    /// `n` attachments `<prefix>-<i>` of one saved trace of device "dev".
    fn saved_copies(prefix: &str, n: usize) -> Vec<Attachment> {
        let store = TraceStore::default();
        begin(&store, 1, "com.example.app");
        store.push("dev", RunId(1), &[event(1)]);
        store.end("dev", RunId(1));
        let one = store.attachments("dev").remove(0);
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

    #[test]
    fn loading_a_session_never_evicts_recorded_traces() {
        let store = TraceStore::default();
        // A full device: one live run and MAX_TRACES - 1 ended ones.
        let mut recorded = vec![begin(&store, 100, "com.example.live")];
        for run in 1..MAX_TRACES as u64 {
            recorded.push(begin(&store, run, &format!("com.example.app{run}")));
            store.end("dev", RunId(run));
        }
        assert_eq!(names(&store), recorded);
        // A session with more traces than the loaded limit: the first
        // MAX_TRACES are added beside the recorded ones, the rest left out.
        let got = store.load_attachments("s", &saved_copies("t", MAX_TRACES + 2));
        assert_eq!((got.traces, got.left_out), (MAX_TRACES, 2));
        let now = names(&store);
        for r in &recorded {
            assert!(now.contains(r), "{r} evicted: {now:?}");
        }
        let loaded = store
            .traces("dev")
            .into_iter()
            .filter(|m| m.from_file.is_some())
            .count();
        assert_eq!(loaded, MAX_TRACES);
        assert_eq!(now.len(), 2 * MAX_TRACES, "each kind has its own limit");
        // A new recording drops the oldest ended recorded trace, never a
        // loaded one.
        let next = begin(&store, 50, "com.example.next");
        let now = names(&store);
        assert!(!now.contains(&recorded[1]), "{now:?}");
        assert!(now.contains(&recorded[0]) && now.contains(&next));
        assert!(now.contains(&"t-0".to_owned()), "{now:?}");
        assert_eq!(now.len(), 2 * MAX_TRACES);
    }

    #[test]
    fn loaded_traces_evict_only_loaded_ones() {
        let store = TraceStore::default();
        let mine = begin(&store, 1, "com.example.mine");
        store.end("dev", RunId(1));
        // A first session fills the loaded limit.
        let got = store.load_attachments("a", &saved_copies("a", MAX_TRACES));
        assert_eq!((got.traces, got.left_out), (MAX_TRACES, 0));
        // A second one replaces the oldest loaded traces, one by one.
        let got = store.load_attachments("b", &saved_copies("b", 3));
        assert_eq!((got.traces, got.left_out), (3, 0));
        let now = names(&store);
        assert_eq!(now.len(), 1 + MAX_TRACES);
        assert!(now.contains(&mine), "{now:?}");
        for gone in ["a-0", "a-1", "a-2"] {
            assert!(!now.contains(&gone.to_owned()), "{now:?}");
        }
        for kept in ["a-3", "b-0", "b-2"] {
            assert!(now.contains(&kept.to_owned()), "{now:?}");
        }
        // Within one load, a later trace never pushes out an earlier one.
        let got = store.load_attachments("c", &saved_copies("c", MAX_TRACES + 1));
        assert_eq!((got.traces, got.left_out), (MAX_TRACES, 1));
        let now = names(&store);
        assert!(
            now.contains(&"c-0".to_owned()) && now.contains(&mine),
            "{now:?}"
        );
        assert!(!now.contains(&format!("c-{MAX_TRACES}")), "{now:?}");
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
