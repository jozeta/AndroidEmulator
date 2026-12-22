//! Inspection runs (M7 §9): the short `Inspect` runs (classes, memory,
//! keystore) and the long Watch and DEX dump runs, through the same run
//! machinery as M4 and M6 (`runs.rs`: reserve, push, `aemu-fi`, the
//! [`Pump`](super::runs) and every exit hook).
//!
//! Each run has its own [`RunNonce`], kept only in the packed script and the
//! run's [`InspectMode`]; `aemu-frida`'s `parse_inspect_line` takes an
//! event only with it. Payloads go to the kind's handler here
//! ([`InspectMode::on_payload`]); they are the app's data, so they are
//! never logged, saved or put in a workspace, and [`InspectUpdate`]'s
//! `Debug` shows lengths only. A short run ends itself after its script
//! sends `done`.

use super::runs::{AttachFor, Packed, RunKind, app_pid, check_package, start_run};
use super::supported;
use crate::state::{SharedCore, uerr};
pub use aemu_frida::{
    CLASS_BATCH, MAX_CLASS_NAMES, MAX_CLASSES_WITH_METHODS, MAX_METHODS_PER_CLASS,
    MAX_METHODS_TOTAL,
};
use aemu_frida::{InjectTarget, InspectKind, RunId, RunNonce};
use aemu_sdk::UserError;
use serde_json::Value;

mod dexdump;
mod keystore;
mod memory;
mod watch;
pub use dexdump::{
    DUMP_HOOKS, DUMP_OUTSIDE, DUMP_OVER_RUN, DUMP_STACK_FRAMES, DUMP_TOO_BIG, DumpMeta, DumpRow,
    DumpSource, DumpState, MAX_DUMP_BYTES_PER_RUN, MAX_DUMPS_PER_RUN, is_memory_dump_path,
    memory_dump_path, pullable_path,
};
pub(crate) use dexdump::{
    DumpStore, HOST_DIR_PREFIX as DUMP_HOST_PREFIX, dexdump, dump_meta, dumps,
    run_ended as dump_run_ended, sweep_device as sweep_dumps,
};
pub use keystore::{
    CertSummary, KEYSTORE_LIMIT, KEYSTORE_WATCH_LIMIT, KeyEntry, KeyUse, KeystoreRead, MAX_ALIASES,
    MAX_KEY_USES, UNKNOWN_ALIAS, keys_markdown,
};
pub(crate) use keystore::{KeystoreStore, keystore, read_keystore};
pub use memory::{
    EXCERPT_AFTER, EXCERPT_BEFORE, MAX_REGEX_BYTES, MEM_HITS_MAX, MEM_LIMIT, MEM_RANGE_MAX,
    MEM_TOTAL_MAX, MIN_PREFIX_BYTES, MemHit, MemPattern, MemorySearch, REGEX_SIZE_LIMIT,
    is_app_process, uid_of_user,
};
pub(crate) use memory::{MemStore, memory_hits, search_memory};
pub use watch::{
    MAX_WATCHED, OLDER_CALLS_REMOVED, TO_STRING_NOTE, WATCH_CALL_BYTES, WATCH_CALLS_KEPT,
    WATCH_CALLS_PER_SECOND, WATCH_DEVICE_BYTES, WatchCall, WatchMeta, WatchOutcome, WatchValue,
};
pub(crate) use watch::{WatchRequest, WatchStore, watch, watch_calls};

/// No constructor is needed, so the only possible error is the missing `Serialize` (pre-flight #20):
/// ```compile_fail
/// fn f(v: &aemu_core::WatchValue) { serde_json::to_string(v).unwrap(); }
/// ```
fn _watch_value_is_not_serialize() {}

/// What a short inspection run reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Inspect {
    /// Loaded classes and their methods (D8.1).
    Classes,
    /// A pattern in one process's memory (D9.3).
    Memory,
    /// The app's Android Keystore entries (D11.1).
    Keystore,
}

impl Inspect {
    /// The script that does it.
    pub fn kind(self) -> InspectKind {
        match self {
            Inspect::Classes => InspectKind::Classes,
            Inspect::Memory => InspectKind::Memory,
            Inspect::Keystore => InspectKind::Keystore,
        }
    }
}

/// What an inspection run reported (`RunUpdate::Inspect`). Each feature
/// adds its own variants; they carry counts, and values are pulled from
/// the core's memory-only stores. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum InspectUpdate {
    /// A class listing is complete: pull it with
    /// `CoreHandle::class_listing`.
    Classes {
        classes: u32,
        methods: u32,
        /// The listing says "Partial: …".
        partial: bool,
    },
    /// A watch run kept `new` calls (or its dropped count or hooks
    /// changed): pull them with `CoreHandle::watch_calls`. A count only:
    /// the values stay in the core.
    Watched { new: u32 },
    /// A DEX dump run's list changed (a dump listed, or one copied or
    /// settled): pull it with `CoreHandle::dumps`. Counts only.
    Dumped {
        rows: u32,
        /// Rows still being copied.
        pulling: u32,
        /// Something was refused or lost: the list says "Partial: …".
        partial: bool,
    },
    /// A memory search's result is kept (at its end): pull it with
    /// `CoreHandle::memory_hits`. Counts only.
    Memory {
        hits: u32,
        /// The result says "Partial: …".
        partial: bool,
    },
    /// A keystore read's listing is kept, or a watch's uses changed: pull
    /// it with `CoreHandle::keystore`. Counts only.
    Keystore {
        entries: u32,
        uses: u32,
        /// The result says "Partial: …".
        partial: bool,
    },
}

impl std::fmt::Debug for InspectUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InspectUpdate::Classes {
                classes,
                methods,
                partial,
            } => f
                .debug_struct("Classes")
                .field("classes", classes)
                .field("methods", methods)
                .field("partial", partial)
                .finish(),
            InspectUpdate::Watched { new } => f.debug_struct("Watched").field("new", new).finish(),
            InspectUpdate::Dumped {
                rows,
                pulling,
                partial,
            } => f
                .debug_struct("Dumped")
                .field("rows", rows)
                .field("pulling", pulling)
                .field("partial", partial)
                .finish(),
            InspectUpdate::Memory { hits, partial } => f
                .debug_struct("Memory")
                .field("hits", hits)
                .field("partial", partial)
                .finish(),
            InspectUpdate::Keystore {
                entries,
                uses,
                partial,
            } => f
                .debug_struct("Keystore")
                .field("entries", entries)
                .field("uses", uses)
                .field("partial", partial)
                .finish(),
        }
    }
}

/// One overload of a listed class (D8.2): its own row, ticked on its own.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveOverload {
    /// The method's key in smali form, `La/B;->m(I)V` (what a watch hooks).
    pub key: String,
    /// Its signature as Java reads it: `void m(int)`, `B(int)` for a
    /// constructor.
    pub display: String,
}

/// One loaded class of a listing.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveClass {
    /// Its binary name, `a.b.C$D`.
    pub name: String,
    /// Its declared constructors and methods, each overload a row (empty
    /// for a class past [`MAX_CLASSES_WITH_METHODS`] or one whose methods
    /// couldn't be read).
    pub methods: Vec<LiveOverload>,
    /// Not in the last listing of the app (under its prefix): the "New"
    /// badge.
    pub new_since_last: bool,
}

/// The classes an app had loaded under a prefix (D8.1), kept in memory
/// only, the last one per app. Every name is plain text; `Debug` shows
/// lengths only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ClassListing {
    /// The prefix it was listed with (empty: every class).
    pub prefix: String,
    /// By name.
    pub classes: Vec<LiveClass>,
    /// What a cap or a failure left out, each "Partial: …".
    pub partial: Vec<String>,
}

impl std::fmt::Debug for LiveOverload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveOverload")
            .field("key_len", &self.key.len())
            .field("display_len", &self.display.len())
            .finish()
    }
}

impl std::fmt::Debug for LiveClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveClass")
            .field("name_len", &self.name.len())
            .field("methods", &self.methods.len())
            .field("new_since_last", &self.new_since_last)
            .finish()
    }
}

impl std::fmt::Debug for ClassListing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassListing")
            .field("prefix_len", &self.prefix.len())
            .field("classes", &self.classes.len())
            .field("partial", &self.partial.len())
            .finish()
    }
}

/// The prefix a listing of `package` starts with (D8.1); the user can
/// edit it.
pub fn default_class_prefix(package: &str) -> String {
    package.to_owned()
}

/// Longest prefix, in chars.
const MAX_PREFIX_CHARS: usize = 255;
/// Longest class, method or type name kept, in chars (as the script's
/// `NAME_MAX`).
const MAX_NAME_CHARS: usize = 1024;
/// Most parameters of one method (the JVM's limit).
const MAX_PARAMS: usize = 255;
/// Longest key of one method, in bytes.
const MAX_KEY_BYTES: usize = 8 * 1024;
/// Most text one listing keeps, in bytes: past it nothing more is added.
const MAX_LISTING_BYTES: usize = 24 << 20;
/// Most apps per device whose last listing is kept (the oldest goes).
const MAX_LISTED_APPS: usize = 4;

/// The settings of a listing under `prefix` (empty: every class): one
/// JSON object with the prefix and our caps. A prefix longer than
/// [`MAX_PREFIX_CHARS`] or with text that isn't plain is refused.
pub(super) fn classes_config(prefix: &str) -> Result<String, UserError> {
    if prefix.chars().count() > MAX_PREFIX_CHARS || aemu_adb::sanitize_line(prefix, false) != prefix
    {
        return Err(uerr(
            "The prefix can't be used",
            "Use at most 255 characters, without line breaks or control characters.",
            "",
        ));
    }
    Ok(serde_json::json!({
        "prefix": prefix,
        "maxNames": MAX_CLASS_NAMES,
        "maxClasses": MAX_CLASSES_WITH_METHODS,
        "maxPerClass": MAX_METHODS_PER_CLASS,
        "maxTotal": MAX_METHODS_TOTAL,
        "batch": CLASS_BATCH,
    })
    .to_string())
}

/// Whether `name` (a class's binary name, or a method's with
/// `method`) can be kept as it came: plain text that
/// [`aemu_adb::sanitize_line`] leaves as it is, within
/// [`MAX_NAME_CHARS`], and nothing that would break a key.
fn keyable(name: &str, method: bool) -> bool {
    if method && name == "<init>" {
        return true;
    }
    !name.is_empty()
        && name.chars().count() <= MAX_NAME_CHARS
        && !name.chars().any(|c| {
            matches!(
                c,
                ';' | '/' | '[' | '(' | ')' | '<' | '>' | ',' | '\u{fffd}'
            ) || c.is_whitespace()
        })
        && !(method && name.contains('.'))
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && (method || primitive(name).is_none())
        && aemu_adb::sanitize_line(name, false) == name
}

/// A primitive type's descriptor letter (`void` included).
fn primitive(name: &str) -> Option<char> {
    Some(match name {
        "boolean" => 'Z',
        "byte" => 'B',
        "char" => 'C',
        "short" => 'S',
        "int" => 'I',
        "long" => 'J',
        "float" => 'F',
        "double" => 'D',
        "void" => 'V',
        _ => return None,
    })
}

/// The primitive type of descriptor letter `c` (not `void`).
fn primitive_name(c: char) -> Option<&'static str> {
    Some(match c {
        'Z' => "boolean",
        'B' => "byte",
        'C' => "char",
        'S' => "short",
        'I' => "int",
        'J' => "long",
        'F' => "float",
        'D' => "double",
        _ => return None,
    })
}

/// A class name `a.b.C` as a descriptor, `La/b/C;`.
fn class_desc(name: &str) -> String {
    format!("L{};", name.replace('.', "/"))
}

/// A type as `Class.getName()` gives it (`int`, `a.B`, `[I`,
/// `[[La.B;`) as its descriptor and its Java form; `None` if it isn't
/// one (`void` only where `void_ok`).
fn type_parts(name: &str, void_ok: bool) -> Option<(String, String)> {
    let element = name.trim_start_matches('[');
    let dims = name.len() - element.len();
    if dims == 0 {
        if let Some(c) = primitive(name) {
            return (c != 'V' || void_ok).then(|| (c.to_string(), name.to_owned()));
        }
        return keyable(name, false).then(|| (class_desc(name), name.to_owned()));
    }
    if dims > 255 {
        return None;
    }
    let mut chars = element.chars();
    let (desc, java) = match (chars.next(), chars.next()) {
        (Some(c), None) => (c.to_string(), primitive_name(c)?.to_owned()),
        (Some('L'), Some(_)) => {
            let inner = element.strip_prefix('L')?.strip_suffix(';')?;
            if !keyable(inner, false) {
                return None;
            }
            (class_desc(inner), inner.to_owned())
        }
        _ => return None,
    };
    Some((
        format!("{}{desc}", "[".repeat(dims)),
        format!("{java}{}", "[]".repeat(dims)),
    ))
}

/// One method entry `[name, [param type names], return type name]` of
/// class `class` as its row; `None` if any part isn't one.
fn overload(class: &str, entry: &Value) -> Option<LiveOverload> {
    let [name, params, ret] = entry.as_array()?.as_slice() else {
        return None;
    };
    let name = name.as_str()?;
    let params = params.as_array()?;
    if !keyable(name, true) || params.len() > MAX_PARAMS {
        return None;
    }
    let constructor = name == "<init>";
    let (ret_desc, ret_java) = type_parts(ret.as_str()?, true)?;
    if constructor && ret_desc != "V" {
        return None;
    }
    let mut descs = String::new();
    let mut javas = Vec::with_capacity(params.len());
    for p in params {
        let (d, j) = type_parts(p.as_str()?, false)?;
        descs.push_str(&d);
        javas.push(j);
    }
    let key = format!("{}->{name}({descs}){ret_desc}", class_desc(class));
    if key.len() > MAX_KEY_BYTES {
        return None;
    }
    let args = javas.join(", ");
    let display = if constructor {
        let simple = class.rsplit('.').next().unwrap_or(class);
        format!("{simple}({args})")
    } else {
        format!("{ret_java} {name}({args})")
    };
    if display.chars().count() > aemu_adb::LINE_LIMIT {
        return None;
    }
    Some(LiveOverload { key, display })
}

/// A count from the script's summary (`0` when it isn't one).
fn claimed(summary: &Value, field: &str) -> u64 {
    summary.get(field).and_then(Value::as_u64).unwrap_or(0)
}

/// `n` with a space between each group of three digits (`20 000`).
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// "1 class" or "N classes" (and so on).
fn counted(n: u64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{} {many}", grouped(n))
    }
}

/// Gathers one listing's payloads (each the app's JSON, still raw): it
/// keeps only plain names under the prefix, within every cap, and counts
/// what it left out.
pub(super) struct ClassCollector {
    package: String,
    prefix: String,
    classes: std::collections::BTreeMap<String, Vec<LiveOverload>>,
    /// Classes with methods so far.
    with_methods: usize,
    methods: usize,
    bytes: usize,
    names_over: u64,
    classes_over: u64,
    /// The classes counted in `classes_over`.
    unread: std::collections::HashSet<String>,
    per_class_over: u64,
    total_over: u64,
    left_out: u64,
    budget_over: bool,
    lost: u64,
    unreadable: u64,
    /// The script's summary, if it came.
    summary: Option<Value>,
}

impl ClassCollector {
    pub(super) fn new(package: String, prefix: String) -> ClassCollector {
        ClassCollector {
            package,
            prefix,
            classes: Default::default(),
            with_methods: 0,
            methods: 0,
            bytes: 0,
            names_over: 0,
            classes_over: 0,
            unread: Default::default(),
            per_class_over: 0,
            total_over: 0,
            left_out: 0,
            budget_over: false,
            lost: 0,
            unreadable: 0,
            summary: None,
        }
    }

    /// Payloads that never arrived (the rate caps).
    pub(super) fn lost(&mut self, n: u64) {
        self.lost = self.lost.saturating_add(n);
    }

    /// One payload of the listing.
    pub(super) fn payload(&mut self, value: Value) {
        let Value::Object(mut map) = value else {
            self.unreadable += 1;
            return;
        };
        if let Some(Value::Array(names)) = map.remove("names") {
            let mut n = 0usize;
            for name in names {
                if n >= CLASS_BATCH {
                    self.names_over += 1;
                    continue;
                }
                n += 1;
                match name.as_str() {
                    Some(name) => {
                        self.class(name);
                    }
                    None => self.left_out += 1,
                }
            }
        } else if let Some(Value::Array(classes)) = map.remove("classes") {
            for class in classes {
                self.methods_of(&class);
            }
        } else if let Some(summary @ Value::Object(_)) = map.remove("summary") {
            self.summary = Some(summary);
        } else {
            self.unreadable += 1;
        }
    }

    /// Adds class `name` (if it is new, keyable, under the prefix and
    /// within the caps); whether it is in the listing.
    fn class(&mut self, name: &str) -> bool {
        if self.classes.contains_key(name) {
            return true;
        }
        if !name.starts_with(&self.prefix) {
            return false;
        }
        if !keyable(name, false) {
            self.left_out += 1;
            return false;
        }
        if self.classes.len() >= MAX_CLASS_NAMES {
            self.names_over += 1;
            return false;
        }
        if !self.spend(name.len()) {
            return false;
        }
        self.classes.insert(name.to_owned(), Vec::new());
        true
    }

    /// Takes `n` bytes of the listing's budget, if there are.
    fn spend(&mut self, n: usize) -> bool {
        if self.bytes.saturating_add(n) > MAX_LISTING_BYTES {
            self.budget_over = true;
            return false;
        }
        self.bytes += n;
        true
    }

    /// One `{c, m, more}` entry: class `c`'s methods (one class may come
    /// in several entries).
    fn methods_of(&mut self, entry: &Value) {
        let Some(name) = entry.get("c").and_then(Value::as_str) else {
            self.unreadable += 1;
            return;
        };
        let Some(list) = entry.get("m").and_then(Value::as_array) else {
            self.unreadable += 1;
            return;
        };
        let more = entry.get("more").and_then(Value::as_u64).unwrap_or(0);
        self.per_class_over = self.per_class_over.saturating_add(more);
        let had = self.classes.get(name).is_some_and(|m| !m.is_empty());
        if !had && self.with_methods >= MAX_CLASSES_WITH_METHODS {
            // Counted once, however many entries the class comes in.
            if self.class(name) && !list.is_empty() && self.unread.insert(name.to_owned()) {
                self.classes_over += 1;
            }
            return;
        }
        if !self.class(name) {
            return;
        }
        for item in list {
            let Some(row) = overload(name, item) else {
                self.left_out += 1;
                continue;
            };
            let held = self.classes.get(name).map_or(0, Vec::len);
            if held >= MAX_METHODS_PER_CLASS {
                self.per_class_over += 1;
                continue;
            }
            if self.methods >= MAX_METHODS_TOTAL {
                self.total_over += 1;
                continue;
            }
            if self
                .classes
                .get(name)
                .is_some_and(|m| m.iter().any(|o| o.key == row.key))
            {
                continue;
            }
            if !self.spend(row.key.len() + row.display.len()) {
                return;
            }
            if let Some(rows) = self.classes.get_mut(name) {
                if rows.is_empty() {
                    self.with_methods += 1;
                }
                rows.push(row);
                self.methods += 1;
            }
        }
    }

    /// The listing, with the classes `previous` (the app's last listing)
    /// didn't have marked new where its prefix covered them.
    pub(super) fn finish(self, previous: Option<&ClassListing>) -> ClassListing {
        let mut partial = Vec::new();
        let summary = self.summary.unwrap_or(Value::Null);
        let unnamed = self.names_over.max(claimed(&summary, "namesOver"));
        if unnamed > 0 {
            let noun = if unnamed == 1 { "class" } else { "classes" };
            partial.push(format!(
                "Partial: {} more {noun} matched; at most {} are listed. Narrow the prefix.",
                grouped(unnamed),
                grouped(MAX_CLASS_NAMES as u64)
            ));
        }
        let classes_over = self.classes_over.max(claimed(&summary, "classesOver"));
        if classes_over > 0 {
            partial.push(format!(
                "Partial: methods are listed for {} classes at most; {} more weren't read.",
                grouped(MAX_CLASSES_WITH_METHODS as u64),
                counted(classes_over, "class", "classes")
            ));
        }
        let per_class = self.per_class_over.max(claimed(&summary, "methodsOver"));
        if per_class > 0 {
            partial.push(format!(
                "Partial: {} past {} in a class aren't listed.",
                counted(per_class, "method", "methods"),
                MAX_METHODS_PER_CLASS
            ));
        }
        let total_over = self.total_over.max(claimed(&summary, "totalOver"));
        if total_over > 0 {
            partial.push(format!(
                "Partial: {} past {} in all aren't listed.",
                counted(total_over, "method", "methods"),
                grouped(MAX_METHODS_TOTAL as u64)
            ));
        }
        let timed_out = claimed(&summary, "timedOut");
        if timed_out > 0 {
            partial.push(format!(
                "Partial: the listing reached its time limit; the methods of {} weren't read.",
                counted(timed_out, "class", "classes")
            ));
        }
        let skipped = claimed(&summary, "methodsSkipped");
        if skipped > 0 {
            partial.push(format!(
                "Partial: {} couldn't be read on the device and were left out.",
                counted(skipped, "method", "methods")
            ));
        }
        let failed = claimed(&summary, "failed");
        if failed > 0 {
            partial.push(format!(
                "Partial: the methods of {} couldn't be read.",
                counted(failed, "class", "classes")
            ));
        }
        let left_out = self.left_out.saturating_add(claimed(&summary, "skipped"));
        if left_out > 0 {
            partial.push(format!(
                "Partial: {} that can't be shown exactly were left out.",
                counted(left_out, "name", "names")
            ));
        }
        if self.unreadable > 0 {
            partial.push(format!(
                "Partial: {} of the listing couldn't be read.",
                counted(self.unreadable, "part", "parts")
            ));
        }
        if self.lost > 0 {
            partial.push(format!(
                "Partial: {} of the listing didn't arrive (over the rate limit).",
                counted(self.lost, "part", "parts")
            ));
        }
        if self.budget_over {
            partial
                .push("Partial: the listing reached its memory limit. Narrow the prefix.".into());
        }
        if summary.get("error").is_some() {
            partial.push("Partial: the listing stopped early on the device.".into());
        }
        let seen = previous.map(|p| {
            (
                p.prefix.as_str(),
                p.classes
                    .iter()
                    .map(|k| k.name.as_str())
                    .collect::<std::collections::HashSet<_>>(),
            )
        });
        let classes = self
            .classes
            .into_iter()
            .map(|(name, methods)| {
                let new_since_last = seen.as_ref().is_some_and(|(prefix, names)| {
                    name.starts_with(prefix) && !names.contains(name.as_str())
                });
                LiveClass {
                    name,
                    methods,
                    new_since_last,
                }
            })
            .collect();
        ClassListing {
            prefix: self.prefix,
            classes,
            partial,
        }
    }
}

/// Keeps `collector`'s listing as its app's last on `device` (memory
/// only; nothing when the device is gone); its counts.
pub(super) fn store_listing(
    core: &SharedCore,
    device: &str,
    collector: ClassCollector,
) -> Option<InspectUpdate> {
    let package = collector.package.clone();
    // The app's last listing is taken out, and the new one made without
    // holding the core's Frida lock.
    let (generation, previous) = {
        let mut devices = core.frida.devices();
        let d = devices.get_mut(device)?;
        let at = d.classes.iter().position(|(p, _)| *p == package);
        (d.generation, at.map(|i| d.classes.remove(i).1))
    };
    let listing = collector.finish(previous.as_ref());
    drop(previous);
    let mut devices = core.frida.devices();
    // Kept only for the same device run and window (a device that came
    // up again, or whose window closed, starts with none).
    let d = devices
        .get_mut(device)
        .filter(|d| d.generation == generation)?;
    d.classes.retain(|(p, _)| *p != package);
    let update = InspectUpdate::Classes {
        classes: u32::try_from(listing.classes.len()).unwrap_or(u32::MAX),
        methods: u32::try_from(
            listing
                .classes
                .iter()
                .map(|k| k.methods.len())
                .sum::<usize>(),
        )
        .unwrap_or(u32::MAX),
        partial: !listing.partial.is_empty(),
    };
    if d.classes.len() >= MAX_LISTED_APPS {
        d.classes.remove(0);
    }
    d.classes.push((package, listing));
    Some(update)
}

/// `package`'s last class listing on `device`, if one is kept.
pub(crate) fn class_listing(
    core: &SharedCore,
    device: &str,
    package: &str,
) -> Option<ClassListing> {
    core.frida
        .devices()
        .get(device)?
        .classes
        .iter()
        .find(|(p, _)| p == package)
        .map(|(_, l)| l.clone())
}

/// "List classes" (D8.1): a short attach-only run in `package` that lists
/// its loaded classes under `prefix` (Research devices only).
pub(super) async fn list_classes(
    core: &SharedCore,
    device: &str,
    package: String,
    prefix: String,
) -> Result<RunId, UserError> {
    let config = classes_config(&prefix)?;
    let collector = ClassCollector::new(package.clone(), prefix);
    start_inspect(
        core,
        device,
        package,
        Inspect::Classes,
        &config,
        Handler::Classes(Box::new(collector)),
    )
    .await
}

/// What the consent of a run names besides its app: the process and pid a
/// memory search reads (D9.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsentFacts {
    /// The process's name (the package when `None`).
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// A keystore read also watches key use (D11.3).
    pub watch_use: bool,
}

/// Longest package or process name in a consent, in chars.
const CONSENT_NAME_CHARS: usize = 255;

/// A name in a consent: plain and cut.
fn shown(name: &str) -> String {
    let cut: String = name.chars().take(CONSENT_NAME_CHARS).collect();
    aemu_adb::sanitize_line(&cut, false)
}

/// The question the consent dialog of a `kind` run in `package` asks
/// (every run, no "don't ask again"; M7 §9, D6, D8.6, D9.5, D11).
pub fn consent_text(kind: &RunKind, package: &str, extra: &ConsentFacts) -> String {
    let pkg = shown(package);
    match kind {
        RunKind::Bypass(_) => format!("Restart `{pkg}` with Frida's bypass hooks as root?"),
        RunKind::Trace(_) => format!("Record API calls of `{pkg}` as root?"),
        RunKind::Script { name, .. } => format!(
            "Run “{}” in `{pkg}` as root? The script runs inside the app with root rights.",
            shown(name)
        ),
        RunKind::Watch { methods, .. } => {
            let n = methods.len();
            let noun = if n == 1 { "method" } else { "methods" };
            format!(
                "Watch {n} {noun} in `{pkg}` as root? Arguments and return values are shown in \
                 full on screen and kept in memory only."
            )
        }
        RunKind::DexDump { .. } => format!(
            "Record code that `{pkg}` loads at runtime as root? Loaded files are copied to this \
             computer."
        ),
        RunKind::Inspect(Inspect::Classes) => format!(
            "List the classes loaded in `{pkg}` as root? Class and method names are shown on \
             screen and kept in memory only."
        ),
        RunKind::Inspect(Inspect::Memory) => {
            let process = extra.process.as_deref().map_or(pkg.clone(), shown);
            let pid = extra.pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
            format!(
                "Search the memory of `{process}`{pid} as root? Hits are shown on screen and kept \
                 in memory only."
            )
        }
        RunKind::Inspect(Inspect::Keystore) => {
            let watch = if extra.watch_use {
                format!(
                    " It then keeps watching which keys the app uses until you stop it or {} \
                     min pass.",
                    KEYSTORE_WATCH_LIMIT.as_secs() / 60
                )
            } else {
                String::new()
            };
            format!(
                "Read the Android Keystore entries of `{pkg}` as root? Key attributes are shown \
                 on screen and kept in memory only; key material is never read. If the app \
                 isn't running, it is started.{watch}"
            )
        }
    }
}

/// What a run's payloads are gathered into.
pub(super) enum Handler {
    /// Nothing: the kind has no handler yet.
    None,
    /// A class listing (D8.1).
    Classes(Box<ClassCollector>),
    /// A watch run's calls (D8.3).
    Watch(Box<watch::WatchCollector>),
    /// A DEX dump run's dumps (D6.1).
    DexDump(Box<dexdump::DumpCollector>),
    /// A memory search's hits (D9.3).
    Memory(Box<memory::MemCollector>),
    /// A keystore read's entries and key uses (D11.2, D11.3).
    Keystore(Box<keystore::KeystoreCollector>),
}

/// How a Watch, DEX dump or Inspect run's output is read: with its nonce,
/// its payloads handed to its kind's handler. The nonce is never shown,
/// logged or put into an event.
pub(super) struct InspectMode {
    pub(super) nonce: RunNonce,
    pub(super) kind: InspectKind,
    /// The run ends after its script's `done`.
    pub(super) short: bool,
    /// The host ends the run at this time limit if it is still going (a
    /// memory search's [`MEM_LIMIT`]).
    limit: Option<std::time::Duration>,
    handler: Handler,
}

impl InspectMode {
    /// The mode of a `kind` run with `nonce`; `None` for the kinds that
    /// aren't inspection runs.
    pub(super) fn for_run(kind: &RunKind, nonce: RunNonce) -> Option<InspectMode> {
        let inspect = match kind {
            RunKind::Watch { .. } => InspectKind::Watch,
            RunKind::DexDump { .. } => InspectKind::DexDump,
            RunKind::Inspect(i) => i.kind(),
            RunKind::Bypass(_) | RunKind::Trace(_) | RunKind::Script { .. } => return None,
        };
        Some(InspectMode {
            nonce,
            kind: inspect,
            short: kind.is_short(),
            limit: matches!(kind, RunKind::Inspect(Inspect::Memory)).then_some(MEM_LIMIT),
            handler: Handler::None,
        })
    }

    /// The host's time limit of the run, if it has one.
    pub(super) fn limit(&self) -> Option<std::time::Duration> {
        self.limit
    }

    /// This mode with the time limit `limit` (tests).
    #[cfg(test)]
    pub(super) fn with_limit(mut self, limit: std::time::Duration) -> InspectMode {
        self.limit = Some(limit);
        self
    }

    /// A memory search with `nonce`, its hits gathered by `collector`.
    pub(super) fn memory_search(nonce: RunNonce, collector: memory::MemCollector) -> InspectMode {
        InspectMode {
            nonce,
            kind: InspectKind::Memory,
            short: true,
            limit: Some(MEM_LIMIT),
            handler: Handler::Memory(Box::new(collector)),
        }
    }

    /// A keystore read with `nonce`, gathered by `collector`: a read ends
    /// at [`KEYSTORE_LIMIT`], a watch of key use at
    /// [`KEYSTORE_WATCH_LIMIT`].
    pub(super) fn keystore(nonce: RunNonce, collector: keystore::KeystoreCollector) -> InspectMode {
        let limit = if collector.watching() {
            KEYSTORE_WATCH_LIMIT
        } else {
            KEYSTORE_LIMIT
        };
        InspectMode {
            nonce,
            kind: InspectKind::Keystore,
            short: true,
            limit: Some(limit),
            handler: Handler::Keystore(Box::new(collector)),
        }
    }

    /// This mode with `handler`, if it is the handler of its kind (or
    /// none).
    fn with_handler(mut self, handler: Handler) -> Option<InspectMode> {
        let fits = match &handler {
            Handler::None => true,
            Handler::Classes(_) => self.kind == InspectKind::Classes,
            Handler::Watch(_) => self.kind == InspectKind::Watch,
            Handler::DexDump(_) => self.kind == InspectKind::DexDump,
            Handler::Memory(_) => self.kind == InspectKind::Memory,
            Handler::Keystore(_) => self.kind == InspectKind::Keystore,
        };
        fits.then(|| {
            self.handler = handler;
            self
        })
    }

    /// A class listing of `package` under `prefix`, with `nonce`.
    #[cfg(test)]
    pub(super) fn classes(nonce: RunNonce, package: String, prefix: String) -> InspectMode {
        InspectMode::for_run(&RunKind::Inspect(Inspect::Classes), nonce)
            .and_then(|m| {
                m.with_handler(Handler::Classes(Box::new(ClassCollector::new(
                    package, prefix,
                ))))
            })
            .expect("the listing's handler")
    }

    /// A watch of `methods` (keys), with `nonce`.
    #[cfg(test)]
    pub(super) fn watch(nonce: RunNonce, methods: Vec<String>) -> InspectMode {
        InspectMode::for_run(
            &RunKind::Watch {
                methods: methods.clone(),
                also: vec![],
            },
            nonce,
        )
        .and_then(|m| {
            m.with_handler(Handler::Watch(Box::new(watch::WatchCollector::new(
                methods,
            ))))
        })
        .expect("the watch's handler")
    }

    /// One payload of the run: its kind's handler keeps what it needs and
    /// says what changed. The value is the app's: never logged.
    pub(super) fn on_payload(&mut self, value: Value) -> Option<InspectUpdate> {
        match &mut self.handler {
            Handler::Classes(c) => {
                c.payload(value);
                None
            }
            Handler::Watch(w) => {
                w.payload(value, std::time::Instant::now());
                None
            }
            Handler::DexDump(d) => {
                d.payload(value);
                None
            }
            Handler::Memory(m) => {
                m.payload(value);
                None
            }
            Handler::Keystore(k) => {
                k.payload(value, now_ms());
                None
            }
            Handler::None => None,
        }
    }

    /// `n` payloads of the run never arrived (dropped over a rate cap).
    pub(super) fn on_lost(&mut self, n: u64) {
        match &mut self.handler {
            Handler::Classes(c) => c.lost(n),
            Handler::Watch(w) => w.lost(n),
            Handler::DexDump(d) => d.lost(n),
            Handler::Memory(m) => m.lost(n),
            Handler::Keystore(k) => k.lost(n),
            Handler::None => {}
        }
    }

    /// The run's output is flushed: what its handler gathered since the
    /// last flush is kept (a watch run's calls, in the device's
    /// `WatchStore`), and what changed is said.
    pub(super) fn on_flush(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
    ) -> Option<InspectUpdate> {
        match &mut self.handler {
            Handler::Watch(w) => watch::store_batch(core, device, run, w.take()),
            Handler::DexDump(d) => dexdump::store_batch(core, device, run, d),
            // A watch's listing and uses as they come (a read's at its end).
            Handler::Keystore(k) => k
                .take_update(std::time::Instant::now())
                .and_then(|r| keystore::store_result(core, device, run, r)),
            Handler::Classes(_) | Handler::Memory(_) | Handler::None => None,
        }
    }

    /// The results the run's handler kept so far, where it counts them
    /// itself (a watch run's calls, which come in parts).
    pub(super) fn results(&self) -> Option<u64> {
        match &self.handler {
            Handler::Watch(w) => Some(w.calls()),
            Handler::DexDump(d) => Some(d.dumps()),
            Handler::Classes(_) | Handler::Memory(_) | Handler::Keystore(_) | Handler::None => None,
        }
    }

    /// A DEX dump run's app and device folder, removed at its end.
    pub(super) fn dump_folder(&self) -> Option<(String, String)> {
        match &self.handler {
            Handler::DexDump(d) => {
                let (package, dir) = d.device_folder();
                Some((package.to_owned(), dir.to_owned()))
            }
            Handler::Watch(_)
            | Handler::Classes(_)
            | Handler::Memory(_)
            | Handler::Keystore(_)
            | Handler::None => None,
        }
    }

    /// The script said it is done: what it gathered is kept on `device`
    /// (a memory search's as run `run`'s).
    pub(super) fn on_done(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
    ) -> Option<InspectUpdate> {
        match &mut self.handler {
            Handler::Classes(_) | Handler::Memory(_) | Handler::Keystore(_) => {
                match std::mem::replace(&mut self.handler, Handler::None) {
                    Handler::Classes(c) => store_listing(core, device, *c),
                    Handler::Memory(m) => {
                        memory::store_result(core, device, run, m.finish(memory::Ending::Done))
                    }
                    Handler::Keystore(k) => keystore::store_result(
                        core,
                        device,
                        run,
                        k.snapshot(Some(&memory::Ending::Done)),
                    ),
                    Handler::Watch(_) | Handler::DexDump(_) | Handler::None => None,
                }
            }
            // A long run keeps going after a `done`.
            Handler::Watch(_) | Handler::DexDump(_) | Handler::None => None,
        }
    }

    /// The host's time limit ended the run: a memory search's result says
    /// so, whatever still arrives after.
    pub(super) fn on_timeout(&mut self) {
        match &mut self.handler {
            Handler::Memory(m) => m.timed_out(),
            Handler::Keystore(k) => k.timed_out(),
            _ => {}
        }
    }

    /// The run ended without its `done` (stopped, the app closed, the time
    /// limit): a memory search keeps what came, Partial; one whose script
    /// never got `ready` (`started` false) keeps why, `end` (the run's end
    /// text).
    pub(super) fn on_end(
        &mut self,
        core: &SharedCore,
        device: &str,
        run: RunId,
        started: bool,
        end: String,
    ) -> Option<InspectUpdate> {
        match std::mem::replace(&mut self.handler, Handler::None) {
            Handler::Memory(m) => {
                let ending = if started {
                    memory::Ending::Early
                } else {
                    memory::Ending::NotStarted(end)
                };
                memory::store_result(core, device, run, m.finish(ending))
            }
            Handler::Keystore(k) => {
                let ending = if started {
                    memory::Ending::Early
                } else {
                    memory::Ending::NotStarted(end)
                };
                keystore::store_result(core, device, run, k.snapshot(Some(&ending)))
            }
            other => {
                self.handler = other;
                None
            }
        }
    }
}

/// Now, in Unix milliseconds.
fn now_ms() -> i64 {
    i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or(i64::MAX)
}

/// Starts a short `inspect` run in `package`'s running process (attach
/// only) on the Research device `device`, with the settings `config_json`
/// (one JSON object), a nonce of its own and its payloads gathered by
/// `handler`.
pub(super) async fn start_inspect(
    core: &SharedCore,
    device: &str,
    package: String,
    inspect: Inspect,
    config_json: &str,
    handler: Handler,
) -> Result<RunId, UserError> {
    supported(core, device)?;
    check_package(&package)?;
    // One nonce per run: a failure refuses the run, never runs without one.
    let nonce = RunNonce::new_random()
        .map_err(|_| uerr("Couldn't prepare the inspection", "Try again.", ""))?;
    let kind = RunKind::Inspect(inspect);
    let js = aemu_frida::inspect_bundle(inspect.kind(), config_json, &[], &nonce)
        .map_err(|e| uerr("Couldn't prepare the inspection", e.to_string(), ""))?;
    let mode = InspectMode::for_run(&kind, nonce)
        .and_then(|m| m.with_handler(handler))
        .ok_or_else(|| uerr("Couldn't prepare the inspection", "Try again.", ""))?;
    let t = crate::tools::target(core, device).await?;
    let pid = app_pid(&t, &package, AttachFor::Inspect).await?;
    start_run(
        core,
        device,
        package,
        InjectTarget::Pid(pid),
        Packed::inspect(js, mode),
        kind,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FRIDA_NEEDS_ROOT;
    use aemu_frida::BypassPart;
    use aemu_platform::{AppPaths, ensure_private_dir};
    use serde_json::json;

    const DEV: &str = "dev_1";
    const PKG: &str = "com.example.app";

    fn collector(prefix: &str) -> ClassCollector {
        ClassCollector::new(PKG.into(), prefix.into())
    }

    /// Names `a.C0` … in payloads of `CLASS_BATCH`.
    fn feed_names(c: &mut ClassCollector, names: &[String]) {
        for chunk in names.chunks(CLASS_BATCH) {
            c.payload(json!({ "names": chunk }));
        }
    }

    fn core_with_device() -> (tempfile::TempDir, SharedCore) {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let (core, _events) = crate::test_core(paths);
        core.frida.devices().entry(DEV.to_owned()).or_default();
        (dir, core)
    }

    #[test]
    fn listing_caps_mark_partial() {
        let mut c = collector("");
        let names: Vec<String> = (0..=MAX_CLASS_NAMES)
            .map(|i| format!("a.C{i:05}"))
            .collect();
        assert_eq!(names.len(), 20_001);
        feed_names(&mut c, &names);
        let l = c.finish(None);
        assert_eq!(l.classes.len(), MAX_CLASS_NAMES);
        assert!(
            l.partial
                .iter()
                .any(|p| p.starts_with("Partial: ") && p.contains("20 000")),
            "{:?}",
            l.partial
        );
        // Sorted, and the last name is the one left out.
        assert_eq!(l.classes[0].name, "a.C00000");
        assert!(l.classes.iter().all(|k| k.name != "a.C20000"));
        // One payload holds at most a batch: the rest is counted.
        let mut c = collector("");
        let big: Vec<String> = (0..CLASS_BATCH + 3).map(|i| format!("b.D{i}")).collect();
        c.payload(json!({ "names": big }));
        let l = c.finish(None);
        assert_eq!(l.classes.len(), CLASS_BATCH);
        assert!(l.partial.iter().any(|p| p.starts_with("Partial: ")));
        // A complete listing says nothing.
        let mut c = collector("");
        feed_names(&mut c, &["a.B".to_owned()]);
        assert!(c.finish(None).partial.is_empty());
        // The script's own count of what it couldn't send is said too.
        let mut c = collector("");
        feed_names(&mut c, &["a.B".to_owned()]);
        c.payload(json!({ "summary": { "matched": 30_000, "namesOver": 29_999, "failed": 2 } }));
        let l = c.finish(None);
        assert!(
            l.partial.iter().any(|p| p.contains("29 999")),
            "{:?}",
            l.partial
        );
        assert!(
            l.partial.iter().any(|p| p.contains("2 classes")),
            "{:?}",
            l.partial
        );
        // Payloads lost on the way make it partial.
        let mut c = collector("");
        c.lost(3);
        assert!(!c.finish(None).partial.is_empty());
    }

    /// `n` methods `m<i>(int)` of class `cls`, in one class payload.
    fn methods_of(cls: &str, n: usize) -> Value {
        let m: Vec<Value> = (0..n)
            .map(|i| json!([format!("m{i}"), ["int"], "void"]))
            .collect();
        json!({ "classes": [{ "c": cls, "m": m, "more": 0 }] })
    }

    #[test]
    fn methods_capped_per_class_and_total() {
        let mut c = collector("");
        c.payload(methods_of("a.B", MAX_METHODS_PER_CLASS + 50));
        let l = c.finish(None);
        assert_eq!(l.classes.len(), 1);
        assert_eq!(l.classes[0].methods.len(), MAX_METHODS_PER_CLASS);
        assert!(
            l.partial.iter().any(|p| p.contains("50 methods")),
            "{:?}",
            l.partial
        );
        // A class's methods split over payloads still count toward its cap.
        let mut c = collector("");
        c.payload(methods_of("a.B", 150));
        let more: Vec<Value> = (150..260)
            .map(|i| json!([format!("m{i}"), [], "void"]))
            .collect();
        c.payload(json!({ "classes": [{ "c": "a.B", "m": more, "more": 4 }] }));
        let l = c.finish(None);
        assert_eq!(l.classes[0].methods.len(), MAX_METHODS_PER_CLASS);
        // 60 past the cap here, 4 more past it on the device.
        assert!(
            l.partial.iter().any(|p| p.contains("64 methods")),
            "{:?}",
            l.partial
        );
        // In all: 501 classes of 200 methods.
        let mut c = collector("");
        for k in 0..501 {
            c.payload(methods_of(&format!("a.K{k:03}"), MAX_METHODS_PER_CLASS));
        }
        let l = c.finish(None);
        let total: usize = l.classes.iter().map(|k| k.methods.len()).sum();
        assert_eq!(total, MAX_METHODS_TOTAL);
        assert!(
            l.partial.iter().any(|p| p.contains("100 000")),
            "{:?}",
            l.partial
        );
        // Classes with methods: at most 2 000.
        let mut c = collector("");
        for k in 0..=MAX_CLASSES_WITH_METHODS {
            c.payload(methods_of(&format!("a.K{k:05}"), 1));
        }
        let l = c.finish(None);
        let with = l.classes.iter().filter(|k| !k.methods.is_empty()).count();
        assert_eq!(with, MAX_CLASSES_WITH_METHODS);
        assert!(
            l.partial.iter().any(|p| p.contains("2 000")),
            "{:?}",
            l.partial
        );
    }

    #[test]
    fn prefix_default_is_package_editable() {
        assert_eq!(default_class_prefix(PKG), PKG);
        // The config carries the prefix the user typed, and our caps.
        let cfg: Value = serde_json::from_str(&classes_config("com.example").unwrap()).unwrap();
        assert_eq!(cfg["prefix"], "com.example");
        assert_eq!(cfg["maxNames"], MAX_CLASS_NAMES);
        assert_eq!(cfg["maxClasses"], MAX_CLASSES_WITH_METHODS);
        assert_eq!(cfg["maxPerClass"], MAX_METHODS_PER_CLASS);
        assert_eq!(cfg["maxTotal"], MAX_METHODS_TOTAL);
        assert_eq!(cfg["batch"], CLASS_BATCH);
        // Empty lists every class; a prefix with control text, or too
        // long, is refused.
        assert!(classes_config("").is_ok());
        assert!(classes_config("com.a\nb").is_err());
        assert!(classes_config("com.\u{202e}a").is_err());
        assert!(classes_config(&"a".repeat(256)).is_err());
        assert!(classes_config(&"a".repeat(255)).is_ok());
        // The host keeps only names under the prefix.
        let mut c = collector("com.example");
        feed_names(
            &mut c,
            &[
                "com.example.lib.X".into(),
                "org.other.Y".into(),
                "com.example".into(),
            ],
        );
        c.payload(methods_of("org.other.Z", 1));
        let l = c.finish(None);
        let names: Vec<&str> = l.classes.iter().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["com.example", "com.example.lib.X"]);
        assert_eq!(l.prefix, "com.example");
    }

    #[test]
    fn second_listing_marks_new_classes() {
        let (_dir, core) = core_with_device();
        let mut c = collector("com.example");
        feed_names(&mut c, &["com.example.A".into(), "com.example.B".into()]);
        store_listing(&core, DEV, c);
        let first = class_listing(&core, DEV, PKG).unwrap();
        assert!(first.classes.iter().all(|k| !k.new_since_last));
        let mut c = collector("com.example");
        feed_names(
            &mut c,
            &[
                "com.example.A".into(),
                "com.example.B".into(),
                "com.example.C".into(),
            ],
        );
        store_listing(&core, DEV, c);
        let second = class_listing(&core, DEV, PKG).unwrap();
        let new: Vec<&str> = second
            .classes
            .iter()
            .filter(|k| k.new_since_last)
            .map(|k| k.name.as_str())
            .collect();
        assert_eq!(new, ["com.example.C"]);
        // A third listing compares with the second.
        let mut c = collector("com.example");
        feed_names(
            &mut c,
            &[
                "com.example.A".into(),
                "com.example.C".into(),
                "com.example.D".into(),
            ],
        );
        store_listing(&core, DEV, c);
        let third = class_listing(&core, DEV, PKG).unwrap();
        let new: Vec<&str> = third
            .classes
            .iter()
            .filter(|k| k.new_since_last)
            .map(|k| k.name.as_str())
            .collect();
        assert_eq!(new, ["com.example.D"]);
        // A wider prefix doesn't call classes the last listing couldn't see new.
        let mut c = collector("com");
        feed_names(&mut c, &["com.example.A".into(), "com.other.Q".into()]);
        store_listing(&core, DEV, c);
        let wider = class_listing(&core, DEV, PKG).unwrap();
        assert!(wider.classes.iter().all(|k| !k.new_since_last));
        // Other apps and devices have none; the device's going drops them.
        assert!(class_listing(&core, DEV, "com.other").is_none());
        assert!(class_listing(&core, "dev_2", PKG).is_none());
        super::super::device_gone(&core, DEV);
        assert!(class_listing(&core, DEV, PKG).is_none());
        // A listing for a device that is gone isn't kept.
        let mut c = collector("");
        feed_names(&mut c, &["a.B".into()]);
        store_listing(&core, DEV, c);
        assert!(class_listing(&core, DEV, PKG).is_none());
    }

    #[test]
    fn overloads_are_separate_rows_with_full_signature() {
        let mut c = collector("");
        c.payload(json!({ "classes": [{ "c": "a.B", "m": [
            ["foo", ["int"], "void"],
            ["foo", ["java.lang.String", "[B"], "[I"],
            ["foo", ["int"], "void"],
            ["<init>", [], "void"],
            ["bar", ["[[Ljava.lang.Object;", "long", "a.B$Inner"], "java.util.List"],
        ], "more": 0 }] }));
        let l = c.finish(None);
        let rows: Vec<(&str, &str)> = l.classes[0]
            .methods
            .iter()
            .map(|m| (m.key.as_str(), m.display.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("La/B;->foo(I)V", "void foo(int)"),
                (
                    "La/B;->foo(Ljava/lang/String;[B)[I",
                    "int[] foo(java.lang.String, byte[])"
                ),
                ("La/B;-><init>()V", "B()"),
                (
                    "La/B;->bar([[Ljava/lang/Object;JLa/B$Inner;)Ljava/util/List;",
                    "java.util.List bar(java.lang.Object[][], long, a.B$Inner)"
                ),
            ]
        );
        // Names that can't be shown exactly, or can't be a key, are left
        // out and counted; nothing kept holds control or direction text.
        let mut c = collector("");
        c.payload(
            json!({ "names": ["a.\u{202e}X", "a.Y\n", "a;b", "a/b", "int", "[I", "", "a.Ok"] }),
        );
        c.payload(json!({ "classes": [{ "c": "a.Ok", "m": [
            ["x\u{0}", [], "void"],
            ["y", ["voi d"], "void"],
            ["z", ["void"], "void"],
            ["<clinit>", [], "void"],
            ["w", [], "[V"],
            ["ok", [], "boolean"],
        ], "more": 0 }] }));
        let l = c.finish(None);
        assert_eq!(l.classes.len(), 1);
        assert_eq!(l.classes[0].name, "a.Ok");
        let keys: Vec<&str> = l.classes[0]
            .methods
            .iter()
            .map(|m| m.key.as_str())
            .collect();
        assert_eq!(keys, ["La/Ok;->ok()Z"]);
        assert!(
            l.partial.iter().any(|p| p.contains("left out")),
            "{:?}",
            l.partial
        );
    }

    #[test]
    fn listing_debug_shows_lengths_only() {
        let mut c = collector("");
        c.payload(json!({ "classes": [{ "c": "a.SecretName", "m": [["secretMethod", [], "void"]], "more": 0 }] }));
        let l = c.finish(None);
        let text = format!("{l:?} {:?} {:?}", l.classes[0], l.classes[0].methods[0]);
        assert!(
            !text.contains("Secret") && !text.contains("secret"),
            "{text}"
        );
        let u = InspectUpdate::Classes {
            classes: 1,
            methods: 1,
            partial: false,
        };
        assert!(format!("{u:?}").contains("Classes"));
    }

    /// One send line of a run with `nonce`.
    fn ours(nonce: &RunNonce, body: &str) -> String {
        format!(
            r#"{{"type":"send","payload":{{"aemu":1,{body},"nonce":"{}"}}}}"#,
            nonce.expose()
        )
    }

    #[test]
    fn listing_run_ends_after_done() {
        let (_dir, core) = core_with_device();
        let nonce = RunNonce::new_random().unwrap();
        let mode = InspectMode::classes(nonce.clone(), PKG.into(), "a".into());
        let mut pump = super::super::runs::Pump::inspect(mode);
        let run = RunId(9);
        assert!(
            pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"ready""#))
                .is_none()
        );
        let names = ours(&nonce, r#""kind":"payload","data":{"names":["a.B","a.C"]}"#);
        assert!(pump.line(&core, DEV, run, &names).is_none());
        let methods = ours(
            &nonce,
            r#""kind":"payload","data":{"classes":[{"c":"a.B","m":[["f",["int"],"void"]],"more":0}]}"#,
        );
        assert!(pump.line(&core, DEV, run, &methods).is_none());
        // Nothing is kept before done.
        assert!(class_listing(&core, DEV, PKG).is_none());
        // A forged done ends nothing.
        let forged = r#"{"type":"send","payload":{"aemu":1,"kind":"done"}}"#;
        assert!(pump.line(&core, DEV, run, forged).is_none());
        let ended = pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        assert!(matches!(ended, Some(super::super::runs::Outcome::Done)));
        let l = class_listing(&core, DEV, PKG).unwrap();
        assert_eq!(l.classes.len(), 2);
        assert_eq!(l.classes[0].methods[0].key, "La/B;->f(I)V");
        assert!(l.partial.is_empty(), "{:?}", l.partial);
        // Payloads the script dropped over its rate make the next listing
        // partial.
        let nonce = RunNonce::new_random().unwrap();
        let mode = InspectMode::classes(nonce.clone(), PKG.into(), "a".into());
        let mut pump = super::super::runs::Pump::inspect(mode);
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"dropped","n":4"#));
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        assert!(!class_listing(&core, DEV, PKG).unwrap().partial.is_empty());
        // So do payloads the host's line cap dropped.
        let nonce = RunNonce::new_random().unwrap();
        let mode = InspectMode::classes(nonce.clone(), PKG.into(), "a".into());
        let mut pump = super::super::runs::Pump::inspect(mode);
        let names = ours(&nonce, r#""kind":"payload","data":{"names":["a.B"]}"#);
        for _ in 0..=crate::HOST_LINES_PER_SECOND {
            pump.line(&core, DEV, run, &names);
        }
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        let l = class_listing(&core, DEV, PKG).unwrap();
        assert!(
            l.partial.iter().any(|p| p.contains("1 part ")),
            "{:?}",
            l.partial
        );
    }

    #[test]
    fn dropped_method_entries_are_counted() {
        // Entries the script couldn't read or send are counted there and
        // said here.
        let mut c = collector("");
        c.payload(methods_of("a.B", 2));
        c.payload(json!({ "summary": { "methodsSkipped": 3 } }));
        let l = c.finish(None);
        assert!(
            l.partial
                .iter()
                .any(|p| p.starts_with("Partial: 3 methods couldn't be read")),
            "{:?}",
            l.partial
        );
        // The script's count of methods past the per-class cap is used
        // when it is the larger.
        let mut c = collector("");
        c.payload(methods_of("a.B", 2));
        c.payload(json!({ "summary": { "methodsOver": 7 } }));
        let l = c.finish(None);
        assert!(
            l.partial.iter().any(|p| p.contains("7 methods past 200")),
            "{:?}",
            l.partial
        );
        // A listing stopped by the script's time limit says so.
        let mut c = collector("");
        c.payload(json!({ "summary": { "timedOut": 12 } }));
        let l = c.finish(None);
        assert!(
            l.partial.iter().any(|p| p.contains("12 classes")),
            "{:?}",
            l.partial
        );
        // A name the parser had to repair (a lone surrogate became U+FFFD)
        // isn't the real name: left out, counted.
        let mut c = collector("");
        feed_names(&mut c, &["a.B\u{fffd}".into()]);
        c.payload(
            json!({ "classes": [{ "c": "a.C", "m": [["f\u{fffd}", [], "void"]], "more": 0 }] }),
        );
        let l = c.finish(None);
        assert_eq!(l.classes.len(), 1);
        assert!(l.classes[0].methods.is_empty());
        assert!(
            l.partial.iter().any(|p| p.contains("2 names")),
            "{:?}",
            l.partial
        );
    }

    /// A classes run's pump with its nonce.
    fn listing_pump() -> (super::super::runs::Pump, RunNonce) {
        let nonce = RunNonce::new_random().unwrap();
        let mode = InspectMode::classes(nonce.clone(), PKG.into(), "a".into());
        (super::super::runs::Pump::inspect(mode), nonce)
    }

    #[test]
    fn cut_payload_line_marks_partial() {
        let (_dir, core) = core_with_device();
        let run = RunId(9);
        let (mut pump, nonce) = listing_pump();
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"ready""#));
        // adb cut a payload line at its limit: unreadable, so the listing
        // is missing a part.
        let long = ours(
            &nonce,
            &format!(
                r#""kind":"payload","data":{{"names":["a.{}"]}}"#,
                "x".repeat(aemu_adb::MAX_LINE_BYTES)
            ),
        );
        let cut = format!("{}…", &long[..aemu_adb::MAX_LINE_BYTES]);
        assert!(pump.line(&core, DEV, run, &cut).is_none());
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        let l = class_listing(&core, DEV, PKG).unwrap();
        assert!(
            l.partial.iter().any(|p| p.contains("1 part ")),
            "{:?}",
            l.partial
        );
    }

    #[test]
    fn over_cap_line_marks_partial() {
        let (_dir, core) = core_with_device();
        let run = RunId(9);
        let (mut pump, nonce) = listing_pump();
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"ready""#));
        // An event line longer than the parser reads (not cut by adb).
        let huge = ours(
            &nonce,
            &format!(
                r#""kind":"payload","data":{{"names":["a.{}"]}}"#,
                "x".repeat(aemu_frida::MAX_LINE)
            ),
        );
        assert!(pump.line(&core, DEV, run, &huge).is_none());
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        let l = class_listing(&core, DEV, PKG).unwrap();
        assert!(
            l.partial.iter().any(|p| p.contains("1 part ")),
            "{:?}",
            l.partial
        );
        // Long console text that isn't event-shaped counts nothing.
        let (mut pump, nonce) = listing_pump();
        pump.line(&core, DEV, run, &"y".repeat(aemu_frida::MAX_LINE + 10));
        pump.line(&core, DEV, run, &ours(&nonce, r#""kind":"done""#));
        assert!(class_listing(&core, DEV, PKG).unwrap().partial.is_empty());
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
            (self.next() % n.max(1) as u64) as usize
        }
    }

    #[test]
    fn payload_mutations_never_panic() {
        let seeds = [
            r#"{"names":["a.B","a.C","com.x.Y$1"]}"#,
            r#"{"classes":[{"c":"a.B","m":[["f",["int","[Ljava.lang.String;"],"void"],["<init>",[],"void"]],"more":3}]}"#,
            r#"{"summary":{"matched":5,"namesOver":1,"skipped":1,"failed":2,"classesOver":1,"methodsOver":4,"totalOver":0}}"#,
        ];
        let mut rng = Rng(0x05ee_dc1a_55e5_u64);
        let mut c = collector("");
        for i in 0..20_000 {
            let seed = seeds[i % seeds.len()].as_bytes();
            let mut b = seed.to_vec();
            match rng.below(4) {
                0 => b.truncate(rng.below(b.len() + 1)),
                1 if !b.is_empty() => {
                    for _ in 0..=rng.below(4) {
                        let at = rng.below(b.len());
                        b[at] = rng.next() as u8;
                    }
                }
                2 => {
                    let at = rng.below(b.len() + 1);
                    let bytes = *b"[]{}\",1-\\";
                    b.insert(at, bytes[rng.below(bytes.len())]);
                }
                _ => {
                    b = (0..rng.below(64)).map(|_| rng.next() as u8).collect();
                }
            }
            if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                c.payload(v);
            }
            if i % 5_000 == 0 {
                c.lost(rng.next());
            }
        }
        // Odd shapes and huge numbers.
        for v in [
            json!(null),
            json!([]),
            json!({ "names": "a.B" }),
            json!({ "names": [1, null, {"a": 1}] }),
            json!({ "classes": [{ "c": 1 }] }),
            json!({ "classes": [{ "c": "a.B", "m": "x" }] }),
            json!({ "classes": [{ "c": "a.B", "m": [[], ["f"], ["f", "int", "void"], ["f", [1], "void"]] }] }),
            json!({ "summary": { "matched": u64::MAX, "failed": -1, "methodsOver": 1.5 } }),
        ] {
            c.payload(v);
        }
        c.lost(u64::MAX);
        let l = c.finish(None);
        assert!(l.classes.len() <= MAX_CLASS_NAMES);
        for k in &l.classes {
            assert!(k.methods.len() <= MAX_METHODS_PER_CLASS);
            assert_eq!(aemu_adb::sanitize_line(&k.name, false), k.name);
            for m in &k.methods {
                assert_eq!(aemu_adb::sanitize_line(&m.display, false), m.display);
            }
        }
    }

    #[test]
    fn consent_texts_exact() {
        assert_eq!(
            consent_text(
                &RunKind::DexDump { also: vec![] },
                "com.a",
                &ConsentFacts::default()
            ),
            "Record code that `com.a` loads at runtime as root? Loaded files are copied to this computer."
        );
        assert_eq!(
            consent_text(
                &RunKind::Watch {
                    methods: vec!["a".into(), "b".into(), "c".into()],
                    also: vec![BypassPart::Unpin],
                },
                "com.a",
                &ConsentFacts::default()
            ),
            "Watch 3 methods in `com.a` as root? Arguments and return values are shown in full \
             on screen and kept in memory only."
        );
        assert!(
            consent_text(
                &RunKind::Watch {
                    methods: vec!["a".into()],
                    also: vec![],
                },
                "com.a",
                &ConsentFacts::default()
            )
            .starts_with("Watch 1 method in `com.a` as root?")
        );
        assert_eq!(
            consent_text(
                &RunKind::Inspect(Inspect::Memory),
                "com.a",
                &ConsentFacts {
                    process: Some("com.a:remote".into()),
                    pid: Some(4242),
                    watch_use: false,
                }
            ),
            "Search the memory of `com.a:remote` (pid 4242) as root? Hits are shown on screen \
             and kept in memory only."
        );
        // Without facts the package is the process, and no pid is claimed.
        assert!(
            consent_text(
                &RunKind::Inspect(Inspect::Memory),
                "com.a",
                &ConsentFacts::default()
            )
            .starts_with("Search the memory of `com.a` as root?")
        );
        for i in [Inspect::Classes, Inspect::Keystore] {
            let t = consent_text(&RunKind::Inspect(i), "com.a", &ConsentFacts::default());
            assert!(t.contains("`com.a`") && t.contains("as root?"), "{t}");
            assert!(t.contains("kept in memory only"), "{t}");
        }
        // Names are made plain: a newline or direction override can't
        // reshape the question.
        let t = consent_text(
            &RunKind::Inspect(Inspect::Memory),
            "com.a",
            &ConsentFacts {
                process: Some("x\n\u{202e}y".into()),
                pid: None,
                watch_use: false,
            },
        );
        assert!(!t.contains('\n') && !t.contains('\u{202e}'), "{t:?}");
    }

    #[test]
    fn inspect_kinds_map_to_their_scripts() {
        assert_eq!(Inspect::Classes.kind(), InspectKind::Classes);
        assert_eq!(Inspect::Memory.kind(), InspectKind::Memory);
        assert_eq!(Inspect::Keystore.kind(), InspectKind::Keystore);
        let n = RunNonce::new_random().unwrap();
        let m = InspectMode::for_run(
            &RunKind::Watch {
                methods: vec![],
                also: vec![],
            },
            n.clone(),
        )
        .unwrap();
        assert_eq!((m.kind, m.short), (InspectKind::Watch, false));
        let m = InspectMode::for_run(&RunKind::Inspect(Inspect::Keystore), n.clone()).unwrap();
        assert_eq!((m.kind, m.short), (InspectKind::Keystore, true));
        // A kind takes only its own handler.
        let listing = || {
            Handler::Classes(Box::new(ClassCollector::new(
                "com.a".into(),
                "com.a".into(),
            )))
        };
        assert!(m.with_handler(listing()).is_none());
        let m = InspectMode::for_run(&RunKind::Inspect(Inspect::Classes), n).unwrap();
        assert!(m.with_handler(listing()).is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn inspect_attach_refuses_ambiguous_process() {
        // Review Focus 3: an attach-only Inspect on an app with two
        // processes of its name says so, and attaches to neither.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "echo '4242 4343'");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: aemu_avd::DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        let Err(e) = app_pid(&t, "com.example.app", AttachFor::Inspect).await else {
            panic!("an ambiguous process was attached")
        };
        assert_eq!(
            e.title,
            "The app runs in more than one process of that name"
        );
        assert_eq!(
            e.next_step,
            "An inspection attaches to one process. Close the app's other processes, then try again."
        );
        // One process: its pid.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "echo 4242");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            ..t
        };
        assert_eq!(
            app_pid(&t, "com.example.app", AttachFor::Inspect)
                .await
                .unwrap(),
            4242
        );
        // None running: an inspection only attaches.
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "exit 1");
        let t = crate::tools::Target {
            adb: aemu_adb::Adb::new(bin, 5137, vec![]),
            ..t
        };
        let Err(e) = app_pid(&t, "com.example.app", AttachFor::Inspect).await else {
            panic!("no process, but a pid")
        };
        assert_eq!(e.title, "The app isn't running");
        assert_eq!(e.next_step, "Open the app first, then try again.");
    }

    #[tokio::test]
    async fn play_store_device_refused_needs_research() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(dir.path().join("data"));
        ensure_private_dir(&paths.tmp).unwrap();
        let avd = paths.avd_home.join("play_1.avd");
        std::fs::create_dir_all(&avd).unwrap();
        std::fs::write(paths.avd_home.join("play_1.ini"), "path=x\n").unwrap();
        std::fs::write(
            avd.join("config.ini"),
            "tag.id=google_apis_playstore\nabi.type=arm64-v8a\n",
        )
        .unwrap();
        let (core, _events) = crate::test_core(paths);
        for inspect in [Inspect::Classes, Inspect::Memory, Inspect::Keystore] {
            let Err(e) = start_inspect(
                &core,
                "play_1",
                "com.example.app".into(),
                inspect,
                "{}",
                Handler::None,
            )
            .await
            else {
                panic!("an inspection started on a Play Store device")
            };
            assert_eq!(e.title, "Frida isn't available on this device");
            assert_eq!(e.next_step, FRIDA_NEEDS_ROOT);
        }
        assert!(FRIDA_NEEDS_ROOT.contains("Use a Research device"));
        // Nothing was reserved.
        assert!(
            core.frida
                .devices()
                .get("play_1")
                .is_none_or(|d| d.runs.is_empty())
        );
    }
}
