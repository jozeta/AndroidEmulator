//! Process memory search (M7 F9, D9.1–D9.5, §8.2): a short attach-only
//! run in one app process that looks for a pattern in its readable memory.
//!
//! - **The process the user consented to, exactly**: the run attaches to
//!   the pid the consent named, after the device confirmed (one `/proc`
//!   read, [`consented_target`]) that the pid still runs that process name,
//!   with an app's uid, and that the device lists the named app for that
//!   uid. It never looks the app up by `pidof`.
//! - **No regex on the device**: the script gets byte patterns only (hex
//!   pairs and `??`, [`config_for`]); "Text, then regex" sends its literal
//!   prefix, and the host checks each hit's excerpt with the `regex` crate
//!   at 1 MiB limits.
//! - **Caps** (D9.3): ranges over [`MEM_RANGE_MAX`] skipped, [`MEM_TOTAL_MAX`]
//!   scanned, [`MEM_HITS_MAX`] hits and [`MEM_LIMIT`]; the script stops in
//!   time, and the host ends a run that never says `done` at the limit
//!   (`InspectMode::limit`), stopping the device side and keeping what came
//!   as Partial.
//! - **Hits are memory only** (§8.2, as §8.1): kept per run in the
//!   device's [`MemStore`] until the run leaves the run list, the window
//!   closes, the device stops or the app quits; never logged, saved,
//!   exported or put in a workspace; `Debug` shows lengths only. The
//!   payloads are the app's raw JSON: everything kept is checked and plain.

use super::super::runs::{self, Packed, RunKind};
use super::super::supported;
use super::{Inspect, InspectMode, InspectUpdate, counted, grouped};
use crate::hexdata::HexNeedle;
use crate::state::{SharedCore, uerr};
use crate::tools::Target;
use aemu_adb::ProcessInfo;
pub use aemu_frida::{
    EXCERPT_AFTER, EXCERPT_BEFORE, MEM_HITS_MAX, MEM_LIMIT, MEM_RANGE_MAX, MEM_TOTAL_MAX,
};
use aemu_frida::{InjectTarget, InspectKind, RunId, RunNonce};
use aemu_sdk::UserError;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
#[cfg(test)]
use std::time::Duration;

/// The shortest literal prefix of "Text, then regex", in bytes (D9.2).
pub const MIN_PREFIX_BYTES: usize = 3;
/// The longest regex, in bytes.
pub const MAX_REGEX_BYTES: usize = 1024;
/// The regex's compiled size and lazy DFA limits (D9.2: 1 MiB).
pub const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// The longest pattern, in bytes (the hex view's needle limit).
const MAX_PATTERN_BYTES: usize = crate::hexdata::MAX_NEEDLE;
/// The longest module name kept, in chars.
pub const MODULE_CHARS: usize = 255;
/// Longest process name in a search, in chars.
const PROCESS_CHARS: usize = 255;
/// An app's uid within its user: 10000 and up (Android's `AID_APP_START`).
const FIRST_APP_ID: u32 = 10_000;
/// Uids per Android user.
const PER_USER: u32 = 100_000;

/// The uid a `ps` USER column names (plan call 14): `u<N>_a<M>` is
/// 10000 + M, `u<N>_i<M>` (an isolated process) 99000 + M, plain digits
/// that number; anything else (`system`, `root`) is no app's.
pub fn uid_of_user(user: &str) -> Option<u32> {
    fn number(s: &str) -> Option<u32> {
        (!s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten()
    }
    if let Some(n) = number(user) {
        return Some(n);
    }
    let (user_id, app) = user.strip_prefix('u')?.split_once('_')?;
    number(user_id)?;
    let (base, id) = match (app.strip_prefix('a'), app.strip_prefix('i')) {
        (Some(id), _) => (FIRST_APP_ID, id),
        (_, Some(id)) => (99_000, id),
        _ => return None,
    };
    base.checked_add(number(id)?)
}

/// Whether `p` is an app's process (D9.1): its uid within its user is
/// 10000 or above.
pub fn is_app_process(p: &ProcessInfo) -> bool {
    uid_of_user(&p.user).is_some_and(|u| u % PER_USER >= FIRST_APP_ID)
}

/// What a memory search looks for (D9.2). `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum MemPattern {
    /// Text as UTF-8, and as UTF-16LE too when `utf16le` (ticked by
    /// default).
    Text { text: String, utf16le: bool },
    /// Bytes with `??` wildcards (the hex view's needle), neither first
    /// nor last a wildcard.
    Hex(HexNeedle),
    /// A literal prefix of at least [`MIN_PREFIX_BYTES`] scanned on the
    /// device; each hit's excerpt is checked against `regex` on this
    /// computer only.
    TextThenRegex { prefix: String, regex: String },
}

impl std::fmt::Debug for MemPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemPattern::Text { text, utf16le } => f
                .debug_struct("Text")
                .field("text_len", &text.len())
                .field("utf16le", utf16le)
                .finish(),
            MemPattern::Hex(n) => f.debug_tuple("Hex").field(n).finish(),
            MemPattern::TextThenRegex { prefix, regex } => f
                .debug_struct("TextThenRegex")
                .field("prefix_len", &prefix.len())
                .field("regex_len", &regex.len())
                .finish(),
        }
    }
}

/// `regex` built at the 1 MiB limits, or why not.
fn build_regex(regex: &str) -> Result<regex::Regex, &'static str> {
    regex::RegexBuilder::new(regex)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "This regex is too complex",
            _ => "This regex isn't valid",
        })
}

const EMPTY: &str = "Type something to search for";
const TOO_LONG: &str = "A search pattern can be at most 256 bytes";

impl MemPattern {
    /// "Text, then regex" with `prefix` and `regex`, if both can be used.
    pub fn text_then_regex(prefix: &str, regex: &str) -> Result<MemPattern, &'static str> {
        let p = MemPattern::TextThenRegex {
            prefix: prefix.to_owned(),
            regex: regex.to_owned(),
        };
        match p.problem() {
            Some(why) => Err(why),
            None => Ok(p),
        }
    }

    /// Why the pattern can't be searched for, or `None` when it can.
    pub fn problem(&self) -> Option<&'static str> {
        match self {
            MemPattern::Text { text, utf16le } => {
                let len = if *utf16le {
                    text.encode_utf16().count().saturating_mul(2)
                } else {
                    text.len()
                };
                if text.is_empty() {
                    Some(EMPTY)
                } else if len.max(text.len()) > MAX_PATTERN_BYTES {
                    Some(TOO_LONG)
                } else {
                    None
                }
            }
            MemPattern::Hex(HexNeedle::Bytes(b)) => match (b.first(), b.last()) {
                (None, _) | (_, None) => Some(EMPTY),
                _ if b.len() > MAX_PATTERN_BYTES => Some(TOO_LONG),
                (Some(None), _) | (_, Some(None)) => {
                    Some("A hex pattern can't start or end with ??")
                }
                _ => None,
            },
            MemPattern::Hex(_) => Some("A hex pattern is pairs of hex digits or ??"),
            MemPattern::TextThenRegex { prefix, regex } => {
                if prefix.len() < MIN_PREFIX_BYTES {
                    Some("The prefix needs at least 3 bytes")
                } else if prefix.len() > MAX_PATTERN_BYTES {
                    Some(TOO_LONG)
                } else if regex.is_empty() {
                    Some("Type a regex")
                } else if regex.len() > MAX_REGEX_BYTES {
                    Some("A regex can be at most 1 024 bytes")
                } else {
                    build_regex(regex).err()
                }
            }
        }
    }

    /// The byte patterns the device scans for (`None`: any byte).
    fn byte_patterns(&self) -> Vec<Vec<Option<u8>>> {
        let bytes = |s: &str| s.bytes().map(Some).collect::<Vec<_>>();
        match self {
            MemPattern::Text { text, utf16le } => {
                let mut out = vec![bytes(text)];
                if *utf16le {
                    out.push(
                        text.encode_utf16()
                            .flat_map(u16::to_le_bytes)
                            .map(Some)
                            .collect(),
                    );
                }
                out
            }
            MemPattern::Hex(HexNeedle::Bytes(b)) => vec![b.clone()],
            MemPattern::Hex(_) => Vec::new(),
            MemPattern::TextThenRegex { prefix, .. } => vec![bytes(prefix)],
        }
    }
}

/// The search's settings for the script: its byte patterns only, as
/// Frida's pattern text (`de ad ?? ef`). No regex and no text of the
/// user's beyond the bytes reach the device.
pub(crate) fn config_for(pattern: &MemPattern) -> String {
    let patterns: Vec<String> = pattern
        .byte_patterns()
        .iter()
        .map(|p| {
            p.iter()
                .map(|b| b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}")))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    json!({ "patterns": patterns }).to_string()
}

/// One hit (D9.4): where it is, the module and offset (`None`: anonymous
/// memory), the range's protection, and the excerpt with the hit at byte
/// `at` (up to [`EXCERPT_BEFORE`] bytes before it, up to [`EXCERPT_AFTER`]
/// from it, within its range). The excerpt is the app's memory: shown
/// only as hex and printable text, never logged; `Debug` shows lengths.
#[derive(Clone, PartialEq, Eq)]
pub struct MemHit {
    pub address: u64,
    pub module: Option<(String, u64)>,
    pub protection: String,
    pub excerpt: Vec<u8>,
    pub at: usize,
}

impl std::fmt::Debug for MemHit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemHit")
            .field("module_len", &self.module.as_ref().map(|(m, _)| m.len()))
            .field("excerpt_len", &self.excerpt.len())
            .field("at", &self.at)
            .finish()
    }
}

/// One search's result, kept in memory only until its run leaves the run
/// list. Every text is plain; `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct MemorySearch {
    /// The process searched, as the consent named it, and its pid.
    pub process: String,
    pub pid: u32,
    pub hits: Vec<MemHit>,
    /// Bytes scanned, as the device counted them.
    pub scanned: u64,
    /// What a cap, a fault or a loss left out, each "Partial: …".
    pub partial: Vec<String>,
    /// What the search left out by design (device mappings) or filtered
    /// (prefix hits the regex didn't match).
    pub notes: Vec<String>,
    /// The search never started (the attach failed): why, plain. Nothing
    /// else is set then.
    pub not_started: Option<String>,
}

impl std::fmt::Debug for MemorySearch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySearch")
            .field("process_len", &self.process.len())
            .field("hits", &self.hits.len())
            .field("partial", &self.partial.len())
            .field("notes", &self.notes.len())
            .field("not_started", &self.not_started.is_some())
            .finish()
    }
}

/// How a search's run ended, for its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The script said `done`.
    Done,
    /// The host's limit ended it.
    TimedOut,
    /// Stopped, the app closed, or the device side ended otherwise.
    Early,
    /// The script never got ready (the attach failed): the run's end text.
    NotStarted(String),
}

/// Longest "didn't start" reason kept, in chars.
const REASON_CHARS: usize = 500;

/// The parts of a hit as the script sends them.
fn hex_u64(v: &Value) -> Option<u64> {
    let s = v.as_str()?;
    (!s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| u64::from_str_radix(s, 16).ok())
        .flatten()
}

/// A range protection as Frida gives it (`rw-`, with an optional `p`/`s`).
fn protection(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let b = s.as_bytes();
    let ok = (3..=4).contains(&b.len())
        && b.iter()
            .zip([&b"r-"[..], b"w-", b"x-", b"ps-"])
            .all(|(c, allowed)| allowed.contains(c));
    ok.then(|| s.to_owned())
}

/// Hex text of at most `max` bytes, as bytes.
fn hex_bytes(v: &Value, max: usize) -> Option<Vec<u8>> {
    let s = v.as_str()?.as_bytes();
    if !s.len().is_multiple_of(2) || s.len() / 2 > max {
        return None;
    }
    let digit = |c: u8| char::from(c).to_digit(16);
    s.as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| u8::try_from(digit(hi)? * 16 + digit(lo)?).ok())
        .collect()
}

/// Gathers one search's payloads (the app's raw JSON): it keeps only hits
/// whose every part checks out, plain and within the caps, filters them by
/// the regex, and counts what it left out.
pub(crate) struct MemCollector {
    process: String,
    pid: u32,
    regex: Option<regex::Regex>,
    hits: Vec<MemHit>,
    /// Hits past [`MEM_HITS_MAX`].
    over: u64,
    /// Parts of the results that couldn't be read.
    unreadable: u64,
    /// Module names that had to be made plain or cut.
    names: u64,
    /// Payloads that never arrived (rate caps, cut lines).
    lost: u64,
    /// Prefix hits the regex didn't match.
    filtered: u64,
    summary: Option<Map<String, Value>>,
    timed_out: bool,
}

impl MemCollector {
    /// A collector for a search of `process` (pid `pid`) for `pattern`.
    pub(crate) fn new(
        process: String,
        pid: u32,
        pattern: &MemPattern,
    ) -> Result<MemCollector, &'static str> {
        if let Some(why) = pattern.problem() {
            return Err(why);
        }
        let regex = match pattern {
            MemPattern::TextThenRegex { regex, .. } => Some(build_regex(regex)?),
            MemPattern::Text { .. } | MemPattern::Hex(_) => None,
        };
        Ok(MemCollector {
            process,
            pid,
            regex,
            hits: Vec::new(),
            over: 0,
            unreadable: 0,
            names: 0,
            lost: 0,
            filtered: 0,
            summary: None,
            timed_out: false,
        })
    }

    /// `n` payloads never arrived.
    pub(crate) fn lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
    }

    /// The host's limit was reached: whatever comes after is late.
    pub(crate) fn timed_out(&mut self) {
        self.timed_out = true;
    }

    /// One payload.
    pub(crate) fn payload(&mut self, value: Value) {
        let Value::Object(mut map) = value else {
            self.unreadable += 1;
            return;
        };
        if let Some(hits) = map.remove("hits") {
            let Value::Array(items) = hits else {
                self.unreadable += 1;
                return;
            };
            for item in &items {
                match self.hit(item) {
                    Some(hit) => self.keep(hit),
                    None => self.unreadable += 1,
                }
            }
        } else if let Some(Value::Object(summary)) = map.remove("summary") {
            if self.summary.is_some() {
                self.unreadable += 1;
            } else {
                self.summary = Some(summary);
            }
        } else {
            self.unreadable += 1;
        }
    }

    /// One hit entry, if every part of it checks out.
    fn hit(&mut self, v: &Value) -> Option<MemHit> {
        let address = hex_u64(v.get("a")?)?;
        let protection = protection(v.get("p")?)?;
        let excerpt = hex_bytes(v.get("x")?, EXCERPT_BEFORE + EXCERPT_AFTER)?;
        let at = usize::try_from(v.get("at")?.as_u64()?).ok()?;
        if at > EXCERPT_BEFORE || at > excerpt.len() {
            return None;
        }
        let module = match v.get("m") {
            None | Some(Value::Null) => None,
            Some(m) => {
                let name = m.as_str()?;
                let offset = hex_u64(v.get("o")?)?;
                let cut: String = name.chars().take(MODULE_CHARS).collect();
                let plain = aemu_adb::sanitize_line(&cut, false);
                if plain != name {
                    self.names += 1;
                }
                Some((plain, offset))
            }
        };
        Some(MemHit {
            address,
            module,
            protection,
            excerpt,
            at,
        })
    }

    /// Keeps `hit` if the regex (if any) matches its text from the hit on,
    /// within the cap.
    fn keep(&mut self, hit: MemHit) {
        if let Some(re) = &self.regex {
            let from = hit.excerpt.get(hit.at..).unwrap_or_default();
            let text = String::from_utf8_lossy(from);
            if !re.find(&text).is_some_and(|m| m.start() == 0) {
                self.filtered += 1;
                return;
            }
        }
        if self.hits.len() >= MEM_HITS_MAX {
            self.over += 1;
            return;
        }
        self.hits.push(hit);
    }

    /// The result, with what was left out said.
    pub(crate) fn finish(self, ending: Ending) -> MemorySearch {
        if let Ending::NotStarted(reason) = &ending {
            let cut: String = reason.chars().take(REASON_CHARS).collect();
            return MemorySearch {
                process: self.process,
                pid: self.pid,
                not_started: Some(aemu_adb::sanitize_line(&cut, false)),
                ..MemorySearch::default()
            };
        }
        let got_summary = self.summary.is_some();
        let summary = self.summary.unwrap_or_default();
        let count = |field: &str| summary.get(field).and_then(Value::as_u64).unwrap_or(0);
        let ranges = |n: u64| counted(n, "range", "ranges");
        let mut partial = Vec::new();
        if ending == Ending::TimedOut || self.timed_out {
            partial.push(format!(
                "Partial: the search reached its time limit ({} s) before it finished; hits \
                 still on the way are missing.",
                MEM_LIMIT.as_secs()
            ));
        } else if ending == Ending::Early {
            partial.push("Partial: the search ended before it finished.".into());
        }
        if !got_summary && ending == Ending::Done {
            partial.push("Partial: the search's summary didn't arrive.".into());
        }
        if summary.contains_key("error") {
            partial.push("Partial: the search stopped early on the device.".into());
        }
        let big = count("big");
        if big > 0 {
            partial.push(format!(
                "Partial: {} over {} MiB weren't searched.",
                ranges(big),
                MEM_RANGE_MAX >> 20
            ));
        }
        let total_over = count("totalOver");
        if total_over > 0 {
            partial.push(format!(
                "Partial: the search stopped at {} GiB; {} weren't searched.",
                MEM_TOTAL_MAX >> 30,
                ranges(total_over)
            ));
        }
        let timed_out = count("timedOut");
        if timed_out > 0 {
            partial.push(format!(
                "Partial: the search reached its time limit; {} weren't searched.",
                ranges(timed_out)
            ));
        }
        if summary.get("hitsOver").and_then(Value::as_bool) == Some(true) {
            partial.push(format!(
                "Partial: the search stopped at {} hits.",
                grouped(MEM_HITS_MAX as u64)
            ));
        }
        let failed = count("failed");
        if failed > 0 {
            partial.push(format!(
                "Partial: {} couldn't be read to the end.",
                ranges(failed)
            ));
        }
        let unsent = count("unsent");
        if unsent > 0 {
            partial.push(format!(
                "Partial: {} couldn't be read on the device.",
                counted(unsent, "hit", "hits")
            ));
        }
        let names = self.names.saturating_add(count("names"));
        if names > 0 {
            partial.push(format!(
                "Partial: {} couldn't be shown exactly.",
                counted(names, "module name", "module names")
            ));
        }
        if self.over > 0 {
            partial.push(format!(
                "Partial: {} past {} weren't kept.",
                counted(self.over, "hit", "hits"),
                grouped(MEM_HITS_MAX as u64)
            ));
        }
        if self.unreadable > 0 {
            partial.push(format!(
                "Partial: {} of the results couldn't be read.",
                counted(self.unreadable, "part", "parts")
            ));
        }
        if self.lost > 0 {
            partial.push(format!(
                "Partial: {} of the results didn't arrive.",
                counted(self.lost, "part", "parts")
            ));
        }
        // Skipped by design (never the app's data): notes, not Partial.
        let mut notes = Vec::new();
        let devices = count("devices");
        if devices > 0 {
            notes.push(format!(
                "{} weren't searched (reading one can stall the device).",
                counted(devices, "device mapping", "device mappings")
            ));
        }
        let skipped = count("skipped");
        if skipped > 0 {
            notes.push(format!(
                "{} of our Frida agent weren't searched (its own memory).",
                ranges(skipped)
            ));
        }
        let noread = count("noread");
        if noread > 0 {
            partial.push(format!(
                "Partial: {} skipped (guard pages and the like).",
                counted(
                    noread,
                    "range that can't be read",
                    "ranges that can't be read"
                )
            ));
        }
        if self.filtered > 0 {
            notes.push(format!(
                "{} of the prefix didn't match the regex.",
                counted(self.filtered, "hit", "hits")
            ));
        }
        MemorySearch {
            process: self.process,
            pid: self.pid,
            hits: self.hits,
            scanned: count("scanned"),
            partial,
            notes,
            not_started: None,
        }
    }
}

/// The memory searches' results of one device, by run (memory only).
#[derive(Default)]
pub(crate) struct MemStore {
    runs: HashMap<RunId, MemorySearch>,
}

impl MemStore {
    /// Run `run` left the run list: its hits go with it.
    pub(crate) fn remove_run(&mut self, run: RunId) {
        self.runs.remove(&run);
    }
}

/// Keeps `result` as run `run`'s on `device` while the run is listed;
/// its counts.
pub(crate) fn store_result(
    core: &SharedCore,
    device: &str,
    run: RunId,
    result: MemorySearch,
) -> Option<InspectUpdate> {
    let mut devices = core.frida.devices();
    let d = devices.get_mut(device)?;
    if !d.runs.iter().any(|r| r.view.run == run) {
        return None;
    }
    let update = InspectUpdate::Memory {
        hits: u32::try_from(result.hits.len()).unwrap_or(u32::MAX),
        partial: !result.partial.is_empty(),
    };
    d.memory.runs.insert(run, result);
    Some(update)
}

/// Memory search run `run`'s result on `device`, if it is kept.
pub(crate) fn memory_hits(core: &SharedCore, device: &str, run: RunId) -> Option<MemorySearch> {
    core.frida
        .devices()
        .get(device)?
        .memory
        .runs
        .get(&run)
        .cloned()
}

/// The app of a process named `process` (`com.a:remote` is a process of
/// `com.a`), if the name is one an app's process can have.
fn app_of(process: &str) -> Option<&str> {
    let package = process.split(':').next()?;
    (process.chars().count() <= PROCESS_CHARS
        && !process.chars().any(char::is_whitespace)
        && aemu_adb::sanitize_line(process, false) == process
        && aemu_adb::valid_package_name(package))
    .then_some(package)
}

/// Where a memory search of `process` (pid `pid`) attaches: exactly that
/// pid, once the device confirmed it still runs `process`, with an app's
/// uid, and lists the named app for that uid; and that app. Anything else
/// is refused (the process ended, its pid was reused, or it isn't an
/// app's). `pidof` is never asked.
pub(crate) async fn consented_target(
    t: &Target,
    pid: u32,
    process: &str,
) -> Result<(String, InjectTarget), UserError> {
    let not_app = || {
        uerr(
            "Only app processes can be searched",
            "Choose a process of an app (user ID 10000 or above).",
            "",
        )
    };
    let package = app_of(process).ok_or_else(not_app)?;
    if !(1..=aemu_adb::MAX_PID).contains(&pid) {
        return Err(uerr(
            "That process can't be searched",
            "Choose another process.",
            "",
        ));
    }
    let marker = crate::tools::fresh_marker();
    let detail = t
        .adb
        .process_detail(&t.serial, pid, &marker)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't read process {pid}"),
                "It may have ended already. Refresh the list.",
                e.to_string(),
            )
        })?;
    if detail.cmdline.split_whitespace().next() != Some(process) {
        return Err(uerr(
            "The process changed",
            "It ended, or its pid now belongs to another process. Refresh the list, then try \
             again.",
            "",
        ));
    }
    if !detail.uid.is_some_and(|u| u % PER_USER >= FIRST_APP_ID) {
        return Err(not_app());
    }
    if detail.package.as_deref() != Some(package) {
        return Err(uerr(
            "The device didn't confirm this process's app",
            "Only a process the device lists as an app's can be searched.",
            "",
        ));
    }
    Ok((package.to_owned(), InjectTarget::Pid(pid)))
}

/// "Search memory…" (D9.3), after the user's consent naming `process` and
/// `pid`: a short attach-only run in exactly that process (Research
/// devices only).
pub(crate) async fn search_memory(
    core: &SharedCore,
    device: &str,
    pid: u32,
    process: String,
    pattern: MemPattern,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    let refused = |why: &str| uerr("The pattern can't be used", why, "");
    if let Some(why) = pattern.problem() {
        return Err(refused(why));
    }
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the search", "Try again.", ""))?;
    let shown = aemu_adb::sanitize_line(&process, false);
    let collector = MemCollector::new(shown, pid, &pattern).map_err(refused)?;
    let js = aemu_frida::inspect_bundle(InspectKind::Memory, &config_for(&pattern), &[], &nonce)
        .map_err(|e| uerr("Couldn't prepare the search", e.to_string(), ""))?;
    let mode = InspectMode::memory_search(nonce, collector);
    let t = crate::tools::target(core, device).await?;
    let (package, target) = consented_target(&t, pid, &process).await?;
    runs::start_run(
        core,
        device,
        package,
        target,
        Packed::inspect(js, mode),
        RunKind::Inspect(Inspect::Memory),
    )
    .await
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
