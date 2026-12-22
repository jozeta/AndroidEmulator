//! Watch runs (M7 F8 D8.3–D8.5, §8.1): the ticked overloads of an app are
//! hooked by `js/inspect/watch.js`, and every call comes back with its
//! thread, its arguments and its return value or exception, rendered as
//! text on the device.
//!
//! The values are shown in full (owner decision 2): they are often tokens,
//! keys and personal data, so they stay **in memory only**. Each is a
//! [`WatchValue`], which has no `Serialize`, prints its length only and is
//! wiped on drop; the calls live in the device's [`WatchStore`] (within its
//! 64 MiB, ended runs included), kept past the run's end so the view can
//! pull its last batch, and dropped when the run leaves the run list, on
//! the window's close, the device's stop or exit and quit (T15 fix round,
//! amending T14's "dropped on run end"); they are
//! never logged, saved, exported, put in a workspace or answered over MCP.
//! They leave the screen only through the user's own "Copy call".
//!
//! A call comes as its JSON text in parts (adb cuts a line at 4 KiB), each
//! a payload `{w, i, n, d}`; [`WatchCollector`] puts the parts together in
//! order, and counts every call it can't (a part lost, cut or out of
//! order, an unreadable call, one over the rate or over 16 KiB) as dropped,
//! never silently.

use super::super::runs::{self, AttachFor, Packed, RunKind};
use super::{Handler, InspectMode, InspectUpdate, class_desc, keyable, primitive_name, type_parts};
use crate::state::{SharedCore, uerr};
use aemu_frida::{BypassPart, InspectKind, RunId, RunNonce};
pub use aemu_frida::{
    MAX_WATCHED, WATCH_CALL_BYTES, WATCH_CALLS_KEPT, WATCH_CALLS_PER_SECOND, WATCH_DEVICE_BYTES,
};
use aemu_sdk::UserError;
use serde_json::{Map, Value, json};
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// What the view says once calls were removed to stay within the caps.
pub const OLDER_CALLS_REMOVED: &str = "Older calls removed";
/// The note under "Use toString() on other objects" (D8.4).
pub const TO_STRING_NOTE: &str =
    "Off by default: toString() runs the app's own code, which can change its state or hang it.";

/// Most parts of one call.
const MAX_PARTS: usize = 64;
/// Most JSON text of one call before it is read, in bytes (escapes make
/// it longer than what is kept).
const MAX_CALL_TEXT: usize = 6 * WATCH_CALL_BYTES;
/// Most calls one page holds.
const MAX_PAGE: usize = 1_000;
/// Longest thread name and backtrace frame kept, in chars.
const THREAD_CHARS: usize = 256;
const FRAME_CHARS: usize = 512;
/// Most backtrace frames of a call.
const MAX_FRAMES: usize = 16;
/// Most arguments of a call (the JVM's limit).
const MAX_ARGS: usize = 255;
/// Bytes a kept call costs beyond its text.
const CALL_OVERHEAD: usize = 128;

/// One rendered value of a watched call, kept as the device sent it (made
/// plain). It has no `Serialize`; `Debug` shows its length only, and the
/// kept copy is wiped on drop (the call's parts while they are put together
/// are too; the raw output lines and the parsed JSON tree they pass through
/// are not). Only the watch handler makes one.
#[derive(Clone, PartialEq, Eq)]
pub struct WatchValue(String);

impl WatchValue {
    /// The value's text, for the screen and the user's own "Copy call".
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A value for tests (this crate's, and the app's through the
    /// `test-values` feature, which only its dev-dependency turns on).
    #[cfg(any(test, feature = "test-values"))]
    #[doc(hidden)]
    pub fn for_tests(text: &str) -> WatchValue {
        WatchValue(text.to_owned())
    }
}

impl Drop for WatchValue {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for WatchValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WatchValue({} bytes)", self.0.len())
    }
}

/// How a watched call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchOutcome {
    Returned(WatchValue),
    /// The exception it threw (its message as the device gave it).
    Threw(WatchValue),
    /// A `void` method returned.
    Void,
}

/// One call of a watched method (D8.3), in memory only. `Debug` shows
/// lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct WatchCall {
    /// When this computer received it (UTC milliseconds).
    pub at_ms: i64,
    /// The method's key, `La/B;->m(I)V` (one the user ticked).
    pub method: String,
    /// The calling thread's name.
    pub thread: String,
    pub args: Vec<WatchValue>,
    pub ret: WatchOutcome,
    /// At most 16 frames, when "Backtraces" was ticked.
    pub backtrace: Vec<String>,
}

impl WatchCall {
    /// The text the call keeps from the device, in bytes (at most
    /// [`WATCH_CALL_BYTES`]).
    pub fn kept_bytes(&self) -> usize {
        let ret = match &self.ret {
            WatchOutcome::Returned(v) | WatchOutcome::Threw(v) => v.0.len(),
            WatchOutcome::Void => 0,
        };
        self.thread.len()
            + self.args.iter().map(|v| v.0.len()).sum::<usize>()
            + ret
            + self.backtrace.iter().map(String::len).sum::<usize>()
    }
}

impl std::fmt::Debug for WatchCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchCall")
            .field("at_ms", &self.at_ms)
            .field("method_len", &self.method.len())
            .field("thread_len", &self.thread.len())
            .field("args", &self.args)
            .field("ret", &self.ret)
            .field("frames", &self.backtrace.len())
            .finish()
    }
}

/// A watch run's state beside its calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WatchMeta {
    /// Calls not kept: over a rate, over 16 KiB, or lost or unreadable on
    /// the way. The view says "dropped N".
    pub dropped: u64,
    /// Calls were removed to stay within the caps: the view says
    /// [`OLDER_CALLS_REMOVED`].
    pub removed_older: bool,
    /// The number of the oldest call kept (calls are numbered from 0 in
    /// the run).
    pub first: u64,
    /// Calls kept so far, the removed ones included (the next call's
    /// number).
    pub total: u64,
    /// The keys hooked, and those not hooked: still tried while the script
    /// retries (10 s, for classes the app loads later), then not found.
    /// Empty until the script's first report.
    pub hooked: Vec<String>,
    pub missing: Vec<String>,
}

/// What a watch run's handler gathered since the last flush.
#[derive(Default)]
pub(crate) struct WatchBatch {
    pub(crate) calls: Vec<WatchCall>,
    pub(crate) dropped: u64,
    /// The hooks report (hooked, missing keys), when it came.
    pub(crate) hooks: Option<(Vec<String>, Vec<String>)>,
}

impl std::fmt::Debug for WatchBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchBatch")
            .field("calls", &self.calls.len())
            .field("dropped", &self.dropped)
            .field("hooks", &self.hooks.is_some())
            .finish()
    }
}

/// A call whose parts are coming.
struct Pending {
    w: u64,
    n: usize,
    next: usize,
    /// The parts so far, wiped on drop.
    text: zeroize::Zeroizing<String>,
}

/// Puts a watch run's payloads (the app's JSON, raw) together into calls,
/// keeping only plain, capped text and counting what it can't keep.
pub(crate) struct WatchCollector {
    /// The run's keys, in the config's order (the script names a method by
    /// its index).
    methods: Vec<String>,
    pending: Option<Pending>,
    /// A call whose later parts are ignored (already counted).
    skip: Option<u64>,
    /// Lines were lost and counted that no call in parts accounted for:
    /// the next orphan part belongs to one of them.
    lost_unclaimed: bool,
    window_start: Option<Instant>,
    in_window: u32,
    /// Calls kept in this run (the run's count).
    calls: u64,
    batch: WatchBatch,
}

impl WatchCollector {
    pub(crate) fn new(methods: Vec<String>) -> WatchCollector {
        WatchCollector {
            methods,
            pending: None,
            skip: None,
            lost_unclaimed: false,
            window_start: None,
            in_window: 0,
            calls: 0,
            batch: WatchBatch::default(),
        }
    }

    /// Calls kept so far in the run.
    pub(crate) fn calls(&self) -> u64 {
        self.calls
    }

    /// What was gathered since the last take.
    pub(crate) fn take(&mut self) -> WatchBatch {
        std::mem::take(&mut self.batch)
    }

    fn drop_one(&mut self) {
        self.batch.dropped = self.batch.dropped.saturating_add(1);
    }

    /// `n` lines of the run never arrived whole (cut by adb, over the
    /// host's rate): a call in parts loses its rest, and each other line
    /// counts as a dropped call.
    pub(crate) fn lost(&mut self, n: u64) {
        if n == 0 {
            return;
        }
        let mut n = n;
        if let Some(p) = self.pending.take() {
            self.skip = Some(p.w);
            n -= 1;
            self.drop_one();
        }
        if n > 0 {
            self.batch.dropped = self.batch.dropped.saturating_add(n);
            self.lost_unclaimed = true;
        }
    }

    /// One payload of the run, read at `now`.
    pub(crate) fn payload(&mut self, value: Value, now: Instant) {
        let Value::Object(map) = value else {
            self.drop_one();
            return;
        };
        if map.contains_key("w") {
            self.part(&map, now);
        } else if let Some(n) = map.get("dropped").and_then(Value::as_u64) {
            self.batch.dropped = self.batch.dropped.saturating_add(n);
        } else if let Some(hooks) = map.get("hooks").and_then(Value::as_object) {
            let keys = |field: &str| -> Vec<String> {
                let mut out: Vec<String> = Vec::new();
                for i in hooks
                    .get(field)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_u64)
                    .take(MAX_WATCHED)
                {
                    if let Some(key) = usize::try_from(i).ok().and_then(|i| self.methods.get(i))
                        && !out.contains(key)
                    {
                        out.push(key.clone());
                    }
                }
                out
            };
            self.batch.hooks = Some((keys("hooked"), keys("missing")));
        } else {
            self.drop_one();
        }
    }

    /// Call `w`'s parts are unusable: counted once, the rest ignored.
    fn broken(&mut self, w: u64) {
        if self.pending.as_ref().is_some_and(|p| p.w == w) {
            self.pending = None;
        }
        if self.skip != Some(w) {
            self.drop_one();
        }
        self.skip = Some(w);
    }

    /// One part `{w, i, n, d}` of a call's JSON text.
    fn part(&mut self, map: &Map<String, Value>, now: Instant) {
        let get = |k: &str| map.get(k).and_then(Value::as_u64);
        let (Some(w), Some(i), Some(n), Some(d)) = (
            get("w"),
            get("i").and_then(|i| usize::try_from(i).ok()),
            get("n").and_then(|n| usize::try_from(n).ok()),
            map.get("d").and_then(Value::as_str),
        ) else {
            self.drop_one();
            return;
        };
        if n == 0 || n > MAX_PARTS || i >= n {
            self.broken(w);
            return;
        }
        if self.pending.as_ref().is_some_and(|p| p.w == w) {
            let fits = self.pending.as_ref().is_some_and(|p| {
                i == p.next && p.n == n && p.text.len() + d.len() <= MAX_CALL_TEXT
            });
            if !fits {
                self.broken(w);
                return;
            }
            if let Some(p) = self.pending.as_mut() {
                p.text.push_str(d);
                p.next += 1;
            }
        } else if self.skip == Some(w) {
            return;
        } else if i != 0 {
            // Its first part never came: counted with the lost line, or
            // now.
            if !std::mem::take(&mut self.lost_unclaimed) {
                self.drop_one();
            }
            self.skip = Some(w);
            return;
        } else {
            if self.pending.take().is_some() {
                // The call before never ended.
                self.drop_one();
            }
            self.lost_unclaimed = false;
            if d.len() > MAX_CALL_TEXT {
                self.broken(w);
                return;
            }
            self.pending = Some(Pending {
                w,
                n,
                next: 1,
                text: zeroize::Zeroizing::new(d.to_owned()),
            });
        }
        if self.pending.as_ref().is_some_and(|p| p.next == p.n) {
            let text = self.pending.take().map(|p| p.text).unwrap_or_default();
            self.complete(text.as_str(), now);
        }
    }

    /// Whether a call read at `now` is within [`WATCH_CALLS_PER_SECOND`]
    /// (a fixed one-second window).
    fn admit(&mut self, now: Instant) -> bool {
        let fresh = self
            .window_start
            .is_none_or(|s| now.saturating_duration_since(s) >= Duration::from_secs(1));
        if fresh {
            self.window_start = Some(now);
            self.in_window = 0;
        }
        if self.in_window >= WATCH_CALLS_PER_SECOND {
            return false;
        }
        self.in_window += 1;
        true
    }

    /// A call's whole JSON text.
    fn complete(&mut self, text: &str, now: Instant) {
        let call = serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| self.read_call(&v));
        match call {
            Some(call)
                if call.kept_bytes() <= WATCH_CALL_BYTES
                    && self.batch.calls.len() < WATCH_CALLS_KEPT
                    && self.admit(now) =>
            {
                self.calls += 1;
                self.batch.calls.push(call);
            }
            _ => self.drop_one(),
        }
    }

    /// `{m, t, a, b, r | x | v}` as a call; `None` if any part isn't one.
    fn read_call(&self, v: &Value) -> Option<WatchCall> {
        let o = v.as_object()?;
        let m = usize::try_from(o.get("m")?.as_u64()?).ok()?;
        let method = self.methods.get(m)?.clone();
        let thread = plain_chars(o.get("t")?.as_str()?, THREAD_CHARS);
        let raw_args = o.get("a")?.as_array()?;
        if raw_args.len() > MAX_ARGS {
            return None;
        }
        let mut args = Vec::with_capacity(raw_args.len());
        for a in raw_args {
            args.push(WatchValue(plain_value(a.as_str()?)));
        }
        let ret = match (o.get("r"), o.get("x"), o.get("v")) {
            (Some(r), None, None) => WatchOutcome::Returned(WatchValue(plain_value(r.as_str()?))),
            (None, Some(x), None) => WatchOutcome::Threw(WatchValue(plain_value(x.as_str()?))),
            (None, None, Some(_)) => WatchOutcome::Void,
            _ => return None,
        };
        let mut backtrace = Vec::new();
        if let Some(frames) = o.get("b") {
            for f in frames.as_array()?.iter().take(MAX_FRAMES) {
                backtrace.push(plain_chars(f.as_str()?, FRAME_CHARS));
            }
        }
        let at_ms = i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .unwrap_or(i64::MAX);
        Some(WatchCall {
            at_ms,
            method,
            thread,
            args,
            ret,
            backtrace,
        })
    }
}

/// Device text made plain as [`aemu_adb::sanitize_line`] makes it, but
/// never cut (a value is shown in full; the script capped it).
fn plain_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start = 0;
    for (count, (at, _)) in s.char_indices().enumerate() {
        if count > 0 && count % aemu_adb::LINE_LIMIT == 0 {
            out.push_str(&aemu_adb::sanitize_line(
                s.get(start..at).unwrap_or_default(),
                false,
            ));
            start = at;
        }
    }
    out.push_str(&aemu_adb::sanitize_line(
        s.get(start..).unwrap_or_default(),
        false,
    ));
    out
}

/// Device text made plain, at most `max` chars.
fn plain_chars(s: &str, max: usize) -> String {
    let cut: String = s.chars().take(max).collect();
    aemu_adb::sanitize_line(&cut, false)
}

/// One kept call.
struct Kept {
    /// Its place in the device's order (the oldest go first).
    stamp: u64,
    bytes: usize,
    call: WatchCall,
}

/// One run's kept calls.
struct RunCalls {
    run: RunId,
    calls: VecDeque<Kept>,
    meta: WatchMeta,
}

/// A device's watched calls, in memory only (D8.5): the last
/// [`WATCH_CALLS_KEPT`] of each run, at most [`WATCH_DEVICE_BYTES`] in
/// all (the oldest go first). Never saved, logged or exported.
#[derive(Default)]
pub(crate) struct WatchStore {
    runs: Vec<RunCalls>,
    bytes: usize,
    stamp: u64,
}

impl WatchStore {
    /// Adds `batch` to `run`'s calls; how many calls it kept.
    pub(crate) fn add(&mut self, run: RunId, batch: WatchBatch) -> u32 {
        let at = match self.runs.iter().position(|r| r.run == run) {
            Some(at) => at,
            None => {
                self.runs.push(RunCalls {
                    run,
                    calls: VecDeque::new(),
                    meta: WatchMeta::default(),
                });
                self.runs.len() - 1
            }
        };
        let Some(entry) = self.runs.get_mut(at) else {
            return 0;
        };
        entry.meta.dropped = entry.meta.dropped.saturating_add(batch.dropped);
        if let Some((hooked, missing)) = batch.hooks {
            entry.meta.hooked = hooked;
            entry.meta.missing = missing;
        }
        let mut new = 0u32;
        for call in batch.calls {
            if call.kept_bytes() > WATCH_CALL_BYTES {
                entry.meta.dropped = entry.meta.dropped.saturating_add(1);
                continue;
            }
            let bytes = call.kept_bytes() + call.method.len() + CALL_OVERHEAD;
            self.stamp += 1;
            entry.calls.push_back(Kept {
                stamp: self.stamp,
                bytes,
                call,
            });
            entry.meta.total += 1;
            self.bytes += bytes;
            new = new.saturating_add(1);
            if entry.calls.len() > WATCH_CALLS_KEPT
                && let Some(old) = entry.calls.pop_front()
            {
                self.bytes -= old.bytes;
                entry.meta.removed_older = true;
            }
        }
        self.trim();
        new
    }

    /// Removes the device's oldest calls until it is within
    /// [`WATCH_DEVICE_BYTES`].
    fn trim(&mut self) {
        while self.bytes > WATCH_DEVICE_BYTES {
            let oldest = self
                .runs
                .iter_mut()
                .filter(|r| !r.calls.is_empty())
                .min_by_key(|r| r.calls.front().map_or(u64::MAX, |k| k.stamp));
            let Some(r) = oldest else {
                break;
            };
            if let Some(old) = r.calls.pop_front() {
                self.bytes -= old.bytes;
                r.meta.removed_older = true;
            }
        }
    }

    /// Up to `n` (at most [`MAX_PAGE`]) of `run`'s calls from call number
    /// `from` on, and its state.
    pub(crate) fn page(&self, run: RunId, from: u64, n: usize) -> (Vec<WatchCall>, WatchMeta) {
        let Some(r) = self.runs.iter().find(|r| r.run == run) else {
            return (Vec::new(), WatchMeta::default());
        };
        let mut meta = r.meta.clone();
        meta.first = meta.total - r.calls.len() as u64;
        let skip = usize::try_from(from.saturating_sub(meta.first)).unwrap_or(usize::MAX);
        let calls = r
            .calls
            .iter()
            .skip(skip)
            .take(n.min(MAX_PAGE))
            .map(|k| k.call.clone())
            .collect();
        (calls, meta)
    }

    /// Forgets `run`'s calls.
    pub(crate) fn remove_run(&mut self, run: RunId) {
        if let Some(at) = self.runs.iter().position(|r| r.run == run) {
            let r = self.runs.remove(at);
            self.bytes -= r.calls.iter().map(|k| k.bytes).sum::<usize>();
        }
    }

    /// The bytes kept on the device.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Keeps `batch` as watch run `run`'s on `device`, only while the run is
/// active there (a batch after its end, a window close or a device stop is
/// dropped); what changed, for the view.
pub(crate) fn store_batch(
    core: &SharedCore,
    device: &str,
    run: RunId,
    batch: WatchBatch,
) -> Option<InspectUpdate> {
    if batch.calls.is_empty() && batch.dropped == 0 && batch.hooks.is_none() {
        return None;
    }
    let mut devices = core.frida.devices();
    let d = devices.get_mut(device)?;
    if !d.runs.iter().any(|r| r.view.run == run && r.active()) {
        return None;
    }
    let new = d.watch.add(run, batch);
    Some(InspectUpdate::Watched { new })
}

/// Up to `n` of watch run `run`'s calls on `device` from call number
/// `from` on, and the run's state. An ended run keeps them until it leaves
/// the run list; empty after that, and once its window closed or the
/// device stopped.
pub(crate) fn watch_calls(
    core: &SharedCore,
    device: &str,
    run: RunId,
    from: u64,
    n: usize,
) -> (Vec<WatchCall>, WatchMeta) {
    match core.frida.devices().get(device) {
        Some(d) => d.watch.page(run, from, n),
        None => (Vec::new(), WatchMeta::default()),
    }
}

/// The type `Class.getName()` names, read from the front of descriptor
/// text `s` (`I`, `La/B;`, `[[La/B;`), and what follows it.
fn next_type(s: &str) -> Option<(String, &str)> {
    let element = s.trim_start_matches('[');
    let dims = s.len() - element.len();
    let first = element.chars().next()?;
    if first == 'L' {
        let end = element.find(';')?;
        let dotted = element.get(1..end)?.replace('/', ".");
        let rest = element.get(end + 1..)?;
        let name = if dims == 0 {
            dotted
        } else {
            format!("{}L{dotted};", "[".repeat(dims))
        };
        return Some((name, rest));
    }
    let rest = element.get(first.len_utf8()..)?;
    let name = match (dims, first) {
        (0, 'V') => "void".to_owned(),
        (0, c) => primitive_name(c)?.to_owned(),
        (_, c) => format!("{}{c}", "[".repeat(dims)),
    };
    Some((name, rest))
}

/// The hook of method key `key` (`La/B;->m(I)V`, as a class listing makes
/// it) for the script: `{c, m, p, r}`, the class, the method (`$init` for
/// a constructor), the parameter types and the return type as
/// `Class.getName()` names them. `None` unless the key is rebuilt exactly
/// from those parts by the listing's own rules.
fn method_spec(key: &str) -> Option<Value> {
    let (class_path, rest) = key.strip_prefix('L')?.split_once(";->")?;
    if class_path.contains('.') {
        return None;
    }
    let class = class_path.replace('/', ".");
    let (name, rest) = rest.split_once('(')?;
    let (mut params, ret) = rest.split_once(')')?;
    if !keyable(&class, false) || !keyable(name, true) {
        return None;
    }
    let mut names = Vec::new();
    while !params.is_empty() {
        if names.len() >= super::MAX_PARAMS {
            return None;
        }
        let (n, after) = next_type(params)?;
        names.push(n);
        params = after;
    }
    let (ret_name, after) = next_type(ret)?;
    if !after.is_empty() {
        return None;
    }
    let mut descs = String::new();
    for n in &names {
        descs.push_str(&type_parts(n, false)?.0);
    }
    let ret_desc = type_parts(&ret_name, true)?.0;
    let constructor = name == "<init>";
    if constructor && ret_desc != "V" {
        return None;
    }
    if format!("{}->{name}({descs}){ret_desc}", class_desc(&class)) != key {
        return None;
    }
    let method = if constructor { "$init" } else { name };
    Some(json!({ "c": class, "m": method, "p": names, "r": ret_name }))
}

/// The settings of a watch of `methods` (each key once, in order): one
/// JSON object with each method's hook, and the keys it holds. Refused
/// for none, more than [`MAX_WATCHED`], or a key that can't be hooked
/// exactly. `to_string` (off by default, [`TO_STRING_NOTE`]) lets the
/// script call `toString()` on other objects.
pub(crate) fn watch_config(
    methods: &[String],
    backtraces: bool,
    to_string: bool,
) -> Result<(String, Vec<String>), UserError> {
    let mut keys: Vec<String> = Vec::new();
    for key in methods {
        if !keys.contains(key) {
            keys.push(key.clone());
        }
        if keys.len() > MAX_WATCHED {
            return Err(uerr(
                "Too many methods to watch",
                format!("Tick at most {MAX_WATCHED} methods."),
                "",
            ));
        }
    }
    if keys.is_empty() {
        return Err(uerr(
            "No methods to watch",
            "Tick at least one method in the Classes view.",
            "",
        ));
    }
    let mut specs = Vec::with_capacity(keys.len());
    for key in &keys {
        specs.push(method_spec(key).ok_or_else(|| {
            uerr(
                "A method can't be watched",
                "List the classes again and tick it there.",
                "",
            )
        })?);
    }
    let config = json!({ "methods": specs, "backtraces": backtraces, "toString": to_string });
    Ok((config.to_string(), keys))
}

/// What the user asked to watch (`FridaCommand::Watch`).
pub(crate) struct WatchRequest {
    pub(crate) package: String,
    pub(crate) methods: Vec<String>,
    pub(crate) spawn: bool,
    pub(crate) backtraces: bool,
    pub(crate) to_string: bool,
    pub(crate) also: Vec<BypassPart>,
}

/// "Watch" (D8.3): a long run in `package` that hooks the ticked
/// overloads, spawn or attach, with the bypass parts `also`. One per app,
/// one of the device's 4 runs; Research devices only.
pub(crate) async fn watch(
    core: &SharedCore,
    device: &str,
    req: WatchRequest,
) -> Result<RunId, UserError> {
    let (config, keys) = watch_config(&req.methods, req.backtraces, req.to_string)?;
    super::super::supported(core, device)?;
    runs::check_package(&req.package)?;
    // One nonce per run: a failure refuses the run, never runs without one.
    let nonce =
        RunNonce::new_random().map_err(|_| uerr("Couldn't prepare the watch", "Try again.", ""))?;
    let also: Vec<BypassPart> = BypassPart::ALL
        .into_iter()
        .filter(|p| req.also.contains(p))
        .collect();
    let js = aemu_frida::inspect_bundle(InspectKind::Watch, &config, &also, &nonce)
        .map_err(|e| uerr("Couldn't prepare the watch", e.to_string(), ""))?;
    let kind = RunKind::Watch {
        methods: keys.clone(),
        also,
    };
    let mode = InspectMode::for_run(&kind, nonce)
        .and_then(|m| m.with_handler(Handler::Watch(Box::new(WatchCollector::new(keys)))))
        .ok_or_else(|| uerr("Couldn't prepare the watch", "Try again.", ""))?;
    runs::start_long(
        core,
        device,
        req.package,
        kind,
        Packed::inspect(js, mode),
        req.spawn,
        AttachFor::Watch,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frida::runs::{self, RunKind};
    use aemu_platform::{AppPaths, ensure_private_dir};
    use serde_json::json;
    use std::time::{Duration, Instant};

    const DEV: &str = "dev_1";
    const PKG: &str = "com.example.app";
    const KEY: &str = "Lcom/example/Api;->login(Ljava/lang/String;[B)Z";

    fn core_with_device() -> (tempfile::TempDir, SharedCore) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let (core, _events) = crate::test_core(paths);
        core.frida.devices().entry(DEV.to_owned()).or_default();
        (dir, core)
    }

    /// One whole call's JSON as one part.
    fn part(w: u64, call: &Value) -> Value {
        json!({ "w": w, "i": 0, "n": 1, "d": call.to_string() })
    }

    fn call_json(arg: &str) -> Value {
        json!({ "m": 0, "t": "main", "a": [arg, "0a0b (2 bytes)"], "r": "true", "b": [] })
    }

    fn collector() -> WatchCollector {
        WatchCollector::new(vec![KEY.to_owned()])
    }

    /// A call of `bytes` kept bytes or so.
    fn sized_call(bytes: usize) -> WatchCall {
        WatchCall {
            at_ms: 0,
            method: KEY.to_owned(),
            thread: "main".into(),
            args: vec![WatchValue::for_tests(&"v".repeat(bytes))],
            ret: WatchOutcome::Void,
            backtrace: vec![],
        }
    }

    fn batch(calls: Vec<WatchCall>) -> WatchBatch {
        WatchBatch {
            calls,
            ..WatchBatch::default()
        }
    }

    #[test]
    fn watch_value_debug_shows_length_only() {
        assert_eq!(
            format!("{:?}", WatchValue::for_tests("secret-token")),
            "WatchValue(12 bytes)"
        );
        let call = WatchCall {
            at_ms: 1,
            method: KEY.into(),
            thread: "secret-token".into(),
            args: vec![WatchValue::for_tests("secret-token")],
            ret: WatchOutcome::Threw(WatchValue::for_tests("secret-token")),
            backtrace: vec!["secret-token".into()],
        };
        let shown = format!("{call:?}");
        assert!(!shown.contains("secret-token"), "{shown}");
        let shown = format!(
            "{:?}",
            WatchOutcome::Returned(WatchValue::for_tests("secret-token"))
        );
        assert!(!shown.contains("secret-token"), "{shown}");
        assert_eq!(WatchValue::for_tests("x").as_str(), "x");
        let mut c = collector();
        c.payload(part(0, &call_json("secret-token")), Instant::now());
        assert!(!format!("{:?}", c.take()).contains("secret-token"));
    }

    #[test]
    fn keys_round_trip_exactly() {
        let spec = method_spec(KEY).unwrap();
        assert_eq!(spec["c"], "com.example.Api");
        assert_eq!(spec["m"], "login");
        assert_eq!(spec["p"], json!(["java.lang.String", "[B"]));
        assert_eq!(spec["r"], "boolean");
        let ctor = method_spec("La/B$C;-><init>([[La/D;IJ)V").unwrap();
        assert_eq!(ctor["c"], "a.B$C");
        assert_eq!(ctor["m"], "$init");
        assert_eq!(ctor["p"], json!(["[[La.D;", "int", "long"]));
        assert_eq!(ctor["r"], "void");
        // T13's listing makes keys that come back as they went.
        let mut c = super::super::ClassCollector::new(PKG.into(), String::new());
        c.payload(json!({ "classes": [{ "c": "a.B", "m": [
            ["f", ["int", "[Ljava.lang.String;", "a.B$C"], "[[J"],
            ["<init>", [], "void"]
        ], "more": 0 }] }));
        for row in &c.finish(None).classes[0].methods {
            assert!(method_spec(&row.key).is_some(), "{}", row.key);
        }
        // Anything else is refused: a name T13 never keeps (U+FFFD, ','),
        // a void parameter, a constructor that returns, trailing text.
        for bad in [
            "",
            "La/B;->f()",
            "La/B;->f(V)V",
            "La/B;-><init>()I",
            "La/B;->f()VX",
            "La/B;->f\u{fffd}()V",
            "La/B,C;->f()V",
            "La/B;->f(Lx;Q)V",
            "La.B;->f()V",
            "La/B;->a.b()V",
            "La/B;->f([)V",
            "a/B;->f()V",
            "La/B;->f(La/B)V",
            "La/B;->f()V\n",
        ] {
            assert!(method_spec(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn more_than_64_methods_refused() {
        let keys: Vec<String> = (0..=MAX_WATCHED)
            .map(|i| format!("La/B;->m{i}()V"))
            .collect();
        let Err(e) = watch_config(&keys, false, false) else {
            panic!("65 methods were accepted")
        };
        assert_eq!(e.title, "Too many methods to watch");
        assert!(e.next_step.contains("64"), "{}", e.next_step);
        let (cfg, kept) = watch_config(&keys[..MAX_WATCHED], false, false).unwrap();
        assert_eq!(kept.len(), MAX_WATCHED);
        let cfg: Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(cfg["methods"].as_array().unwrap().len(), MAX_WATCHED);
        // None, or one that can't be hooked exactly, is refused too.
        assert!(watch_config(&[], false, false).is_err());
        assert!(watch_config(&["La/B;->f\u{fffd}()V".to_owned()], false, false).is_err());
        // A key ticked twice is one method.
        let twice = vec![KEY.to_owned(), KEY.to_owned()];
        assert_eq!(watch_config(&twice, false, false).unwrap().1.len(), 1);
    }

    #[tokio::test]
    async fn too_many_methods_refused_before_anything_runs() {
        let (_dir, core) = core_with_device();
        let keys: Vec<String> = (0..=MAX_WATCHED)
            .map(|i| format!("La/B;->m{i}()V"))
            .collect();
        let req = WatchRequest {
            package: PKG.into(),
            methods: keys,
            spawn: false,
            backtraces: false,
            to_string: false,
            also: vec![],
        };
        let Err(e) = watch(&core, DEV, req).await else {
            panic!("a watch of 65 methods started")
        };
        assert_eq!(e.title, "Too many methods to watch");
        assert!(core.frida.devices().get(DEV).unwrap().runs.is_empty());
    }

    #[test]
    fn to_string_opt_in_off_by_default() {
        let keys = [KEY.to_owned()];
        let (cfg, _) = watch_config(&keys, false, false).unwrap();
        let cfg: Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(cfg["toString"], false);
        assert_eq!(cfg["backtraces"], false);
        let (cfg, _) = watch_config(&keys, true, true).unwrap();
        let cfg: Value = serde_json::from_str(&cfg).unwrap();
        assert_eq!(cfg["toString"], true);
        assert_eq!(cfg["backtraces"], true);
        // The note the option carries: it runs app code.
        assert!(TO_STRING_NOTE.contains("runs the app's own code"));
    }

    #[test]
    fn consent_text_exact() {
        let kind = |n: usize| RunKind::Watch {
            methods: (0..n).map(|i| format!("La/B;->m{i}()V")).collect(),
            also: vec![],
        };
        assert_eq!(
            super::super::consent_text(&kind(64), PKG, &Default::default()),
            "Watch 64 methods in `com.example.app` as root? Arguments and return values are \
             shown in full on screen and kept in memory only."
        );
        assert_eq!(
            super::super::consent_text(&kind(2), PKG, &Default::default()),
            "Watch 2 methods in `com.example.app` as root? Arguments and return values are \
             shown in full on screen and kept in memory only."
        );
    }

    #[test]
    fn calls_are_kept_whole_with_their_values() {
        let mut c = collector();
        let now = Instant::now();
        c.payload(part(0, &call_json("user@example.com")), now);
        // A call in three parts, in order.
        let json = json!({ "m": 0, "t": "pool-1", "a": ["\"x\"", "null"], "x": "boom",
            "b": ["a.B.f(B.java:1)"] })
        .to_string();
        let (a, rest) = json.split_at(10);
        let (b, d) = rest.split_at(10);
        for (i, piece) in [a, b, d].into_iter().enumerate() {
            c.payload(json!({ "w": 1, "i": i, "n": 3, "d": piece }), now);
        }
        // Void.
        c.payload(
            part(2, &json!({ "m": 0, "t": "main", "a": [], "v": 1, "b": [] })),
            now,
        );
        // The hooks report names keys.
        c.payload(json!({ "hooks": { "hooked": [0], "missing": [] } }), now);
        let b = c.take();
        assert_eq!(b.calls.len(), 3);
        assert_eq!(b.calls[0].method, KEY);
        assert_eq!(b.calls[0].args[0].as_str(), "user@example.com");
        assert_eq!(
            b.calls[0].ret,
            WatchOutcome::Returned(WatchValue::for_tests("true"))
        );
        assert_eq!(b.calls[1].thread, "pool-1");
        assert_eq!(
            b.calls[1].ret,
            WatchOutcome::Threw(WatchValue::for_tests("boom"))
        );
        assert_eq!(b.calls[1].backtrace, ["a.B.f(B.java:1)"]);
        assert_eq!(b.calls[2].ret, WatchOutcome::Void);
        assert_eq!(b.dropped, 0);
        assert_eq!(b.hooks, Some((vec![KEY.to_owned()], vec![])));
        // Values are made plain, never cut below the script's caps.
        let mut c = collector();
        let long = format!("{}\u{1b}[31m\u{202e}", "é".repeat(4096));
        c.payload(part(0, &call_json(&long)), now);
        let b = c.take();
        let v = b.calls[0].args[0].as_str();
        assert!(v.starts_with(&"é".repeat(4096)), "cut");
        assert!(v.ends_with("\u{241b}[31m"), "{:?}", &v[v.len() - 12..]);
    }

    #[test]
    fn broken_and_lost_parts_count_as_dropped() {
        let now = Instant::now();
        let json = call_json("v").to_string();
        let (a, b) = json.split_at(8);
        // A part out of order.
        let mut c = collector();
        c.payload(json!({ "w": 5, "i": 0, "n": 2, "d": a }), now);
        c.payload(json!({ "w": 5, "i": 0, "n": 2, "d": a }), now);
        assert_eq!(c.take().dropped, 1);
        // A line lost (cut by adb, or over the host's rate) mid-call: that
        // call is dropped once, its later parts too.
        let mut c = collector();
        c.payload(json!({ "w": 5, "i": 0, "n": 3, "d": a }), now);
        c.lost(1);
        c.payload(json!({ "w": 5, "i": 2, "n": 3, "d": b }), now);
        c.payload(part(6, &call_json("v")), now);
        let got = c.take();
        assert_eq!((got.calls.len(), got.dropped), (1, 1));
        // A lost first part: the call's later parts are dropped with it.
        let mut c = collector();
        c.lost(1);
        c.payload(json!({ "w": 7, "i": 1, "n": 2, "d": b }), now);
        let got = c.take();
        assert_eq!((got.calls.len(), got.dropped), (0, 1));
        // A call whose parts never end, then a new call.
        let mut c = collector();
        c.payload(json!({ "w": 1, "i": 0, "n": 2, "d": a }), now);
        c.payload(part(2, &call_json("v")), now);
        let got = c.take();
        assert_eq!((got.calls.len(), got.dropped), (1, 1));
        // The script's own count of calls over its rate.
        let mut c = collector();
        c.payload(json!({ "dropped": 41 }), now);
        assert_eq!(c.take().dropped, 41);
        // Unreadable: an unknown method, a bad shape, too many parts, too
        // much text.
        let mut c = collector();
        c.payload(
            part(0, &json!({ "m": 1, "t": "x", "a": [], "v": 1, "b": [] })),
            now,
        );
        c.payload(
            part(1, &json!({ "m": 0, "t": "x", "a": [1], "v": 1, "b": [] })),
            now,
        );
        c.payload(part(2, &json!({ "m": 0, "t": "x", "a": [], "b": [] })), now);
        c.payload(json!({ "w": 3, "i": 0, "n": MAX_PARTS + 1, "d": "{" }), now);
        c.payload(json!({ "nothing": 1 }), now);
        let big = "x".repeat(MAX_CALL_TEXT + 1);
        c.payload(
            part(4, &json!({ "m": 0, "t": "x", "a": [big], "v": 1, "b": [] })),
            now,
        );
        let got = c.take();
        assert_eq!((got.calls.len(), got.dropped), (0, 6));
    }

    #[test]
    fn rate_200_per_second_counts_dropped() {
        let mut c = collector();
        let start = Instant::now();
        for w in 0..250 {
            c.payload(part(w, &call_json("v")), start);
        }
        let b = c.take();
        assert_eq!(b.calls.len(), WATCH_CALLS_PER_SECOND as usize);
        assert_eq!(b.dropped, 50);
        // A new second takes calls again.
        c.payload(part(250, &call_json("v")), start + Duration::from_secs(1));
        let b = c.take();
        assert_eq!((b.calls.len(), b.dropped), (1, 0));
    }

    #[test]
    fn keeps_last_5000_calls_each_16_kib() {
        let run = RunId(3);
        let mut store = WatchStore::default();
        let calls: Vec<WatchCall> = (0..WATCH_CALLS_KEPT + 1).map(|_| sized_call(8)).collect();
        assert_eq!(store.add(run, batch(calls)), WATCH_CALLS_KEPT as u32 + 1);
        let (page, meta) = store.page(run, 0, 10);
        assert_eq!(page.len(), 10);
        assert_eq!(meta.first, 1);
        assert_eq!(meta.total, WATCH_CALLS_KEPT as u64 + 1);
        assert!(meta.removed_older);
        let (page, _) = store.page(run, 0, usize::MAX);
        assert_eq!(page.len(), MAX_PAGE);
        let (page, _) = store.page(run, WATCH_CALLS_KEPT as u64, 10);
        assert_eq!(page.len(), 1);
        // A call over 16 KiB of kept text is refused and counted.
        let mut store = WatchStore::default();
        let fits = sized_call(WATCH_CALL_BYTES - 64);
        assert!(fits.kept_bytes() <= WATCH_CALL_BYTES);
        let over = sized_call(WATCH_CALL_BYTES);
        assert!(over.kept_bytes() > WATCH_CALL_BYTES);
        store.add(run, batch(vec![fits, over]));
        let (page, meta) = store.page(run, 0, 10);
        assert_eq!((page.len(), meta.dropped), (1, 1));
        assert!(!meta.removed_older);
        // The collector refuses such a call before the store sees it.
        let mut c = collector();
        let v = "v".repeat(WATCH_CALL_BYTES);
        c.payload(part(0, &call_json(&v)), Instant::now());
        let b = c.take();
        assert_eq!((b.calls.len(), b.dropped), (0, 1));
    }

    #[test]
    fn device_total_64_mib_drops_oldest_and_says_so() {
        let (a, b) = (RunId(1), RunId(2));
        let mut store = WatchStore::default();
        let each = WATCH_CALL_BYTES - 512;
        let half = WATCH_DEVICE_BYTES / each / 2 + 1;
        store.add(a, batch((0..half).map(|_| sized_call(each)).collect()));
        assert!(!store.page(a, 0, 1).1.removed_older);
        // Run b's calls go past the device total: run a's oldest go.
        store.add(b, batch((0..half + 10).map(|_| sized_call(each)).collect()));
        assert!(store.bytes() <= WATCH_DEVICE_BYTES);
        let (_, ma) = store.page(a, 0, 1);
        let (_, mb) = store.page(b, 0, 1);
        assert!(ma.removed_older && ma.first > 0, "{ma:?}");
        assert!(!mb.removed_older && mb.first == 0, "{mb:?}");
        assert_eq!(OLDER_CALLS_REMOVED, "Older calls removed");
        // Then b's own oldest, once a's are older still and gone.
        store.add(b, batch((0..half).map(|_| sized_call(each)).collect()));
        assert!(store.bytes() <= WATCH_DEVICE_BYTES);
        assert!(store.page(b, 0, 1).1.removed_older);
        // Run a's calls, all older, went first.
        assert!(store.page(a, 0, 1).0.is_empty());
        // A run leaving the list takes its calls and their bytes.
        store.remove_run(b);
        assert_eq!(store.bytes(), 0);
        assert_eq!(store.page(b, 0, 10), (vec![], WatchMeta::default()));
    }

    /// A Watch run reserved on `DEV` with one call kept.
    fn watched(core: &SharedCore) -> RunId {
        let (run, _rx, _) = runs::reserve(
            core,
            DEV,
            PKG,
            RunKind::Watch {
                methods: vec![KEY.into()],
                also: vec![],
            },
            false,
        )
        .unwrap();
        let mut b = batch(vec![sized_call(8)]);
        b.hooks = Some((vec![KEY.into()], vec![]));
        let update = store_batch(core, DEV, run, b);
        assert_eq!(update, Some(InspectUpdate::Watched { new: 1 }));
        assert_eq!(watch_calls(core, DEV, run, 0, 10).0.len(), 1);
        run
    }

    async fn gone(core: &SharedCore, run: RunId) -> bool {
        for _ in 0..400 {
            if watch_calls(core, DEV, run, 0, 10).0.is_empty() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The fix round's ruling (T15, option a): an ended run's calls and
    /// state stay until the run leaves the run list, so the view's pull
    /// after the end (its last batch was flushed just before `finish`)
    /// still finds them.
    #[tokio::test]
    async fn pull_after_finish_returns_every_call_and_the_meta() {
        let (_dir, core) = core_with_device();
        let run = watched(&core);
        // The run's last batch, flushed right before its end.
        let mut last = batch(vec![sized_call(8), sized_call(8)]);
        last.dropped = 3;
        assert_eq!(
            store_batch(&core, DEV, run, last),
            Some(InspectUpdate::Watched { new: 2 })
        );
        runs::finish(&core, DEV, run, "Stopped".into()).await;
        let (calls, meta) = watch_calls(&core, DEV, run, 0, 10);
        assert_eq!(calls.len(), 3, "every call, the last batch too");
        assert_eq!(meta.total, 3);
        assert_eq!(meta.dropped, 3);
        assert_eq!(meta.hooked, vec![KEY.to_owned()]);
        // A late batch of an ended run is not kept.
        assert_eq!(
            store_batch(&core, DEV, run, batch(vec![sized_call(8)])),
            None
        );
        assert_eq!(watch_calls(&core, DEV, run, 0, 10).0.len(), 3);
    }

    /// An ended run that leaves the run list (older ended runs make room
    /// for new ones) takes its calls with it.
    #[tokio::test]
    async fn removing_the_run_drops_its_calls() {
        let (_dir, core) = core_with_device();
        let first = watched(&core);
        runs::finish(&core, DEV, first, "Stopped".into()).await;
        assert_eq!(watch_calls(&core, DEV, first, 0, 10).0.len(), 1);
        let mut last = first;
        for _ in 0..runs::MAX_ENDED_KEPT {
            last = watched(&core);
            runs::finish(&core, DEV, last, "Stopped".into()).await;
        }
        assert!(
            !core.frida.devices()[DEV]
                .runs
                .iter()
                .any(|r| r.view.run == first),
            "the oldest ended run left the list"
        );
        assert_eq!(
            watch_calls(&core, DEV, first, 0, 10),
            (vec![], WatchMeta::default())
        );
        assert_eq!(watch_calls(&core, DEV, last, 0, 10).0.len(), 1);
    }

    #[tokio::test]
    async fn watch_store_dropped_on_window_close_device_stop_and_quit() {
        let (_dir, core) = core_with_device();
        // Window close.
        let run = watched(&core);
        crate::frida::window_closed(&core, DEV);
        assert!(gone(&core, run).await, "kept after the window closed");
        // Device stop.
        core.frida.devices().entry(DEV.to_owned()).or_default();
        let run = watched(&core);
        crate::frida::off_bounded(&core, DEV).await;
        assert!(gone(&core, run).await, "kept after the device stopped");
        // The device exited.
        let run = watched(&core);
        crate::frida::device_gone(&core, DEV);
        assert!(watch_calls(&core, DEV, run, 0, 10).0.is_empty());
        // Quit.
        core.frida.devices().entry(DEV.to_owned()).or_default();
        let run = watched(&core);
        crate::frida::quit(&core).await;
        assert!(watch_calls(&core, DEV, run, 0, 10).0.is_empty());
    }

    /// The top-level test module's start: the scan reads everything before
    /// it, test-only helpers elsewhere in the file included (pre-flight #6
    /// as amended in T14's fix round: a nested `#[cfg(test)]` doesn't end
    /// the scan).
    const TEST_MODULE: &str = "\n#[cfg(test)]\nmod tests {";

    /// `text` before its top-level `#[cfg(test)] mod tests` block; `None`
    /// when it has none (a file the scan can't cut is a test failure).
    fn before_test_module(text: &str) -> Option<&str> {
        text.find(TEST_MODULE).and_then(|at| text.get(..at))
    }

    #[test]
    fn scan_reads_past_nested_test_helpers() {
        let fixture = "fn a() {}\n#[cfg(test)]\nfn helper() {}\n\
                       fn b(v: WatchValue) {}\n    #[cfg(test)]\n    fn inner() {}\n\
                       fn c(v: WatchCall) {}\n#[cfg(test)]\nmod tests {\n    WatchOutcome\n}\n";
        let scanned = before_test_module(fixture).unwrap();
        assert!(scanned.contains("WatchValue") && scanned.contains("WatchCall"));
        assert!(!scanned.contains("WatchOutcome"));
        assert_eq!(
            before_test_module("fn a() {}\n#[cfg(test)]\nfn h() {}\n"),
            None
        );
    }

    #[test]
    fn watch_value_never_reaches_persisted_types() {
        let core_src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![
            core_src.join("ui_state.rs"),
            core_src.join("traces.rs"),
            core_src.join("../../aemu-proxy/src/session.rs"),
        ];
        let mut ws: Vec<_> = std::fs::read_dir(core_src.join("workspace"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .collect();
        ws.sort();
        assert!(ws.len() >= 8, "{ws:?}");
        files.extend(ws);
        // MCP (§8.1, D20.7): the transport crate and the core's tools
        // (which must exist). The transport's files are scanned whole up
        // to a test module where they have one.
        let mut mcp: Vec<_> = std::fs::read_dir(core_src.join("../../aemu-mcp/src"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "rs"))
            .collect();
        mcp.sort();
        assert!(mcp.len() >= 5, "{mcp:?}");
        let tools = core_src.join("mcp_tools.rs");
        assert!(tools.exists(), "{} is missing", tools.display());
        files.push(tools);
        let banned = ["WatchValue", "WatchCall", "WatchOutcome", "watch_calls"];
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let scanned = before_test_module(&text)
                .unwrap_or_else(|| panic!("{} has no test module to cut at", file.display()));
            assert!(
                scanned.len() > 1000,
                "{} is too short to scan",
                file.display()
            );
            for banned in banned {
                assert!(
                    !scanned.contains(banned),
                    "{} names {banned}",
                    file.display()
                );
            }
        }
        for file in mcp {
            let text = std::fs::read_to_string(&file).unwrap();
            let scanned = before_test_module(&text).unwrap_or(&text);
            assert!(scanned.len() > 1000, "{} is too short", file.display());
            for banned in banned {
                assert!(
                    !scanned.contains(banned),
                    "{} names {banned}",
                    file.display()
                );
            }
        }
    }

    #[test]
    fn cut_and_over_cap_lines_count_as_dropped() {
        let (_dir, core) = core_with_device();
        let (run, _rx, _) = runs::reserve(
            &core,
            DEV,
            PKG,
            RunKind::Watch {
                methods: vec![KEY.into()],
                also: vec![],
            },
            false,
        )
        .unwrap();
        let nonce = RunNonce::new_random().unwrap();
        let mode = super::super::InspectMode::watch(nonce.clone(), vec![KEY.into()]);
        let mut pump = runs::Pump::inspect(mode);
        let ours = |body: &str| {
            format!(
                r#"{{"type":"send","payload":{{"aemu":1,"kind":"payload","data":{body},"nonce":"{}"}}}}"#,
                nonce.expose()
            )
        };
        let whole = ours(&part(0, &call_json("v")).to_string());
        assert!(pump.line(&core, DEV, run, &whole).is_none());
        // adb cut a line at its limit.
        let long = ours(&part(1, &call_json(&"x".repeat(aemu_adb::MAX_LINE_BYTES))).to_string());
        let cut = format!("{}…", &long[..aemu_adb::MAX_LINE_BYTES]);
        assert!(pump.line(&core, DEV, run, &cut).is_none());
        // A line over the parser's cap.
        let huge = ours(&part(2, &call_json(&"x".repeat(aemu_frida::MAX_LINE))).to_string());
        assert!(pump.line(&core, DEV, run, &huge).is_none());
        pump.flush(&core, DEV, run);
        let (calls, meta) = watch_calls(&core, DEV, run, 0, 10);
        assert_eq!(calls.len(), 1);
        assert_eq!(meta.dropped, 2);
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
        }
    }

    #[test]
    fn watch_payload_mutations_never_panic() {
        let seeds = [
            part(0, &call_json("v")).to_string(),
            json!({ "w": 1, "i": 0, "n": 2, "d": "{\"m\":0," }).to_string(),
            json!({ "w": 1, "i": 1, "n": 2, "d": "\"t\":\"a\",\"a\":[],\"v\":1,\"b\":[]}" })
                .to_string(),
            json!({ "hooks": { "hooked": [0, 5, -1], "missing": ["x"] } }).to_string(),
            json!({ "dropped": 18_446_744_073_709_551_615u64 }).to_string(),
            part(
                9,
                &json!({ "m": 0, "t": "\u{1b}", "a": ["\u{d7ff}"], "x": "e",
                "b": vec!["f"; 20] }),
            )
            .to_string(),
        ];
        const BYTES: &[u8] = b"0123456789{}[]\",:\\abcdeimnrtvwx \xc3\xa9\x00";
        let mut rng = Rng(0x5EED_0014_3A7C_4E11);
        let mut c = collector();
        let start = Instant::now();
        for i in 0..20_000u64 {
            let seed = seeds
                .get(rng.below(seeds.len()))
                .cloned()
                .unwrap_or_default();
            let mut b = seed.into_bytes();
            match i % 4 {
                0 => b.truncate(rng.below(b.len() + 1)),
                1 => {
                    for _ in 0..=rng.below(4) {
                        let at = rng.below(b.len());
                        let with = BYTES.get(rng.below(BYTES.len())).copied().unwrap_or(b'0');
                        if let Some(byte) = b.get_mut(at) {
                            *byte = with;
                        }
                    }
                }
                2 => {
                    for _ in 0..=rng.below(6) {
                        let at = rng.below(b.len() + 1);
                        b.insert(at, u8::try_from(rng.below(256)).unwrap_or(0));
                    }
                }
                _ => {
                    let mut r = vec![0u8; rng.below(200)];
                    for byte in &mut r {
                        *byte = u8::try_from(rng.below(256)).unwrap_or(0);
                    }
                    b = r;
                }
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                c.payload(v, start + Duration::from_millis(i));
            }
            if i % 7 == 0 {
                c.lost(rng.below(3) as u64);
            }
            if i % 500 == 0 {
                for call in c.take().calls {
                    assert!(call.kept_bytes() <= WATCH_CALL_BYTES);
                    assert!(call.backtrace.len() <= 16);
                    assert_eq!(call.method, KEY);
                    for v in call.args.iter().map(WatchValue::as_str) {
                        assert_eq!(aemu_adb::sanitize_line(v, false), v);
                    }
                }
            }
        }
    }
}
