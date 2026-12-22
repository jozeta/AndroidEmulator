//! The workbench's DEX browser, manifest, resources and cross-references
//! (M6 T11; decisions 13, 16, 17, 19 to 21 of the M6 plan), over the
//! session's APK copies.
//!
//! - **DEX models** are read from the session's APK copies on demand and
//!   kept per session, weighed by their bytes plus `Dex::model_bytes` (the
//!   model and the strings read on request since), at most
//!   [`MAX_RESIDENT_DEX`] per session and within the process-wide
//!   workbench budget (`memory.rs`): the least recently used go first
//!   (across sessions for the budget) and are read again when asked. A
//!   file heavier than the cap alone is used and dropped.
//! - **The class index** (descriptors, Java names and packages) is built
//!   once per session, in Android's load order (`Session::loaded_dex_rows`:
//!   base APK first, then the splits; in each, `classes.dex`,
//!   `classes2.dex` … up to the first number missing), and every class and
//!   method view finds its class through it. A descriptor defined twice is
//!   served from its first definition in that order, as ART loads it. DEX
//!   entries found only by their magic (`assets/`, misnamed, past a gap)
//!   are never in it: they stay openable as entries, and the summary names
//!   them as not loaded by Android.
//! - **Memory:** every index build reserves its estimate from the shared
//!   budget before it starts (refused with "Not enough memory for this …"
//!   when it can't fit after evicting DEX models); the reservation stays
//!   with the build's job until the job really ends, even after Close; a
//!   build that succeeds shrinks it to what its result keeps (measured from
//!   the result), held until the session goes.
//! - **Views** print one class's methods (at most `MAX_METHODS_PER_REQUEST`
//!   per request) or one method, as smali or Java-like text, or point the
//!   hex view at a code item. Every text is made plain here
//!   ([`plain_code`]: line breaks and tabs kept, control characters shown
//!   as pictures, invisible format characters dropped), so the per-line
//!   records still match the lines.
//! - **The xref index** is built on the first xref request, from every
//!   loaded DEX file at once: their stated sizes must be at most
//!   [`MAX_XREF_INPUT`] (checked before anything is read; past it the build
//!   is refused with a message), their bytes and models are measured again
//!   as they are read, and the index itself is bounded by T5's caps
//!   (`MAX_XREF_EDGES`, `MAX_XREF_KEY_TEXT`). Its reservation counts the
//!   input and the index. One per session; the DEX models it read are
//!   dropped after the build.
//! - **Heavy builds** (the class, code and xref indexes and the native
//!   list) run one at a time per session; a second answers "Still building;
//!   try again in a moment". Builds have [`BUILD_LIMIT`], other requests
//!   [`REQUEST_LIMIT`]. A build past its limit still finishes and fills its
//!   cache; its answer is dropped.
//! - **The user's notes** (M7 F13): a view asked with `notes` prints the
//!   APK's renames and comments (`class_smali_with` and the like); a view
//!   without them is the plain print, the only one Copy as smali, hooks and
//!   the smali editor use, and links always carry real keys. The notes are
//!   read from the store by the base APK's SHA-256 (hashed once per
//!   session) and kept per session, read again when the file changed on
//!   disk (another window's change). A change reads, changes and writes
//!   the file under the store's lock. A `mapping.txt` is read as a plain
//!   file (never through a link) within `MAX_MAPPING_BYTES`, parsed
//!   against the class index, and its names only ever become map entries.
//! - **Hostile input:** names, places and notes come from the APK and are
//!   returned through `sanitize_line`; keys used for navigation stay raw
//!   and are never shown (their rows carry a plain form). Parser and
//!   printer calls run inside `catch_unwind`. Nothing here logs content;
//!   `Debug` shows lengths.
#![deny(clippy::indexing_slicing)]

use super::memory::{Budget, Reservation};
use super::session::Session;
use super::{WorkbenchId, WorkbenchUpdate, on_worker, send, session};
use crate::annotations::{AnnotationError, AnnotationStore, Annotations, Bookmark, RenameTarget};
use crate::hexdata::HexFile;
use crate::state::{SharedCore, uerr};
use aemu_apk::{
    Dex, LinkTarget, MAX_DEX_BYTES, MAX_KEY_TEXT, MAX_MANIFEST_BYTES, MAX_MANIFEST_TEXT,
    MAX_XREF_RESULTS, MethodPos, SmaliText, XrefIndex, XrefTarget, XrefUse, build_xrefs,
    java_class_name, parse_dex,
};
use aemu_apk::{MAX_MAPPING_BYTES, NoteTarget, PrintOptions};
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// Most bytes of DEX files and their models kept per session.
pub const MAX_RESIDENT_DEX: u64 = 256 << 20;
/// Most bytes of DEX files (as stated) the xref build reads at once.
pub const MAX_XREF_INPUT: u64 = 256 << 20;
/// The model bytes the xref build may hold per byte of DEX input.
const XREF_MODEL_FACTOR: u64 = 3;
const MIB: u64 = 1 << 20;
/// The longest an index build (class, code, xref, native list) runs.
pub const BUILD_LIMIT: Duration = Duration::from_secs(120);
/// The longest any other code request runs.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// Most classes the class index keeps (past it, a note).
pub const MAX_INDEXED_CLASSES: usize = 1_000_000;
/// Most bytes of class names the class index keeps.
const MAX_CLASS_NAME_BYTES: usize = 64 << 20;
/// Most rows one `Classes` or `Resources` request answers.
pub const MAX_CODE_ROWS: usize = 10_000;
/// Most resource values listed per session.
pub const MAX_RESOURCE_ROWS: usize = 200_000;
/// Most notes kept per index.
const MAX_NOTES: usize = 200;
/// Classes read between two looks at the build's deadline.
const TIME_EVERY: usize = 4_096;

/// How a class or method is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeView {
    Smali,
    JavaLike,
    /// Where the code item is, for the hex view (`CodeAt`).
    Hex,
}

/// One class of a package. `key` is the raw descriptor to send back in
/// `ClassView` (never shown); the other texts are plain.
#[derive(Clone, PartialEq, Eq)]
pub struct ClassRow {
    pub name: String,
    pub key: String,
    /// The DEX file defining it (`<apk>!/classes2.dex`).
    pub dex: String,
    pub methods: u32,
    pub fields: u32,
    pub access: u32,
    /// False when part of the class couldn't be read.
    pub complete: bool,
}

impl fmt::Debug for ClassRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClassRow(name: {} bytes, key: {} bytes, dex: {} bytes, methods: {}, fields: {})",
            self.name.len(),
            self.key.len(),
            self.dex.len(),
            self.methods,
            self.fields
        )
    }
}

/// One resource value (every configuration's distinct value), plain.
#[derive(Clone, PartialEq, Eq)]
pub struct ResourceRow {
    pub apk: String,
    pub id: u32,
    /// `type/key`, or the id in hex when a name can't be read.
    pub name: String,
    pub value: String,
}

impl fmt::Debug for ResourceRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ResourceRow({:#010x}, name: {} bytes, value: {} bytes)",
            self.id,
            self.name.len(),
            self.value.len()
        )
    }
}

/// One use found by an xref query. `site` is the raw key of the method
/// (or, with `on_field`, the field whose static initial value it is) to
/// open with `MethodView` (or the field's class); `shown` is its plain
/// form. `offset` is the instruction's offset in code units (0 for a
/// field).
#[derive(Clone, PartialEq, Eq)]
pub struct XrefRow {
    pub dex: String,
    pub site: String,
    pub shown: String,
    pub offset: u32,
    pub kind: XrefUse,
    pub on_field: bool,
}

impl fmt::Debug for XrefRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "XrefRow(dex: {} bytes, site: {} bytes, offset: {}, {:?}, on_field: {})",
            self.dex.len(),
            self.site.len(),
            self.offset,
            self.kind,
            self.on_field
        )
    }
}

/// The xref query a smali or Java-like link leads to (none for a label).
pub fn xref_target(link: &LinkTarget) -> Option<XrefTarget> {
    match link {
        LinkTarget::Class(k) => Some(XrefTarget::Class(k.clone())),
        LinkTarget::Method(k) => Some(XrefTarget::Method(k.clone())),
        LinkTarget::Field(k) => Some(XrefTarget::Field(k.clone())),
        LinkTarget::Str(k) => Some(XrefTarget::Str(k.clone())),
        LinkTarget::Label(_) => None,
    }
}

/// One parsed DEX entry: one file, or every file of a `041` container.
pub(super) struct DexFile {
    pub(super) dexes: Vec<Dex>,
    /// Set when the file is evicted from the cache while a request still
    /// uses it: it keeps the file counted until the last user drops it.
    pinned: OnceLock<Reservation>,
}

impl DexFile {
    /// Its bytes plus the model charged so far (the container's, shared).
    pub(super) fn weight(&self) -> u64 {
        let bytes = self.dexes.first().map_or(0, |d| d.bytes().len() as u64);
        let model = self.dexes.iter().map(Dex::model_bytes).max().unwrap_or(0);
        bytes.saturating_add(model)
    }

    /// Keeps `held` with the file; gives it back if the file has one.
    pub(super) fn pin(&self, held: Reservation) -> Result<(), Reservation> {
        self.pinned.set(held)
    }
}

struct Resident {
    row: usize,
    file: Arc<DexFile>,
    used: u64,
}

#[derive(Default)]
struct DexCache {
    files: Vec<Resident>,
}

/// A DEX file of the class index: an entry's row, its place in a `041`
/// container, its plain place text and its entry key.
struct Unit {
    row: usize,
    sub: usize,
    place: String,
    key: String,
}

struct ClassItem {
    unit: u32,
    def: u32,
    /// Its direct and virtual methods.
    methods: u32,
    desc: Box<str>,
    java: Box<str>,
}

/// Every class the app's DEX files define, by package.
pub(super) struct ClassIndex {
    units: Vec<Unit>,
    /// Sorted by package, then name.
    classes: Vec<ClassItem>,
    /// (package, first class, count), sorted.
    packages: Vec<(String, usize, usize)>,
    by_desc: HashMap<Box<str>, usize>,
    notes: Vec<String>,
}

/// A session's code caches and counters.
pub(crate) struct CodeState {
    dex: Mutex<DexCache>,
    classes: Mutex<Option<Arc<ClassIndex>>>,
    xrefs: Mutex<Option<Arc<XrefIndex>>>,
    resources: Mutex<Option<Arc<ResourceList>>>,
    pub(super) search: Mutex<Option<Arc<super::search::SearchIndex>>>,
    pub(super) native: Mutex<Option<Arc<super::native::NativeList>>>,
    pub(super) lib_strings: Mutex<super::native::LibStringsCache>,
    heavy: AtomicBool,
    cap: AtomicU64,
    xref_cap: AtomicU64,
    loads: AtomicU64,
    xref_builds: AtomicU64,
    /// The shared budget (a private one until the session is attached).
    budget: Mutex<Arc<Budget>>,
    /// What the kept indexes and lists hold against the budget.
    held: Mutex<Vec<Reservation>>,
    /// The base APK's SHA-256, once hashed (M7 F13).
    base_sha: Mutex<Option<String>>,
    /// The APK's notes as last read, with the file's size and time then.
    notes: Mutex<Option<NotesCache>>,
}

impl CodeState {
    /// Counts session `s` (whose state this is) against `budget`.
    pub(crate) fn attach(&self, budget: &Arc<Budget>, s: &Arc<Session>) {
        *lock(&self.budget) = Arc::clone(budget);
        budget.attach(s);
    }
}

/// Session `s`'s budget.
pub(super) fn budget(s: &Session) -> Arc<Budget> {
    lock(&s.code.budget).clone()
}

/// Reserves `bytes` of the shared budget for session `s`.
pub(crate) fn reserve(s: &Session, bytes: u64) -> Result<Reservation, UserError> {
    budget(s).reserve(bytes)
}

/// Keeps `held` with the session (released when it goes).
pub(super) fn keep(s: &Session, held: Reservation) {
    lock(&s.code.held).push(held);
}

impl Default for CodeState {
    fn default() -> Self {
        Self {
            dex: Mutex::default(),
            classes: Mutex::default(),
            xrefs: Mutex::default(),
            resources: Mutex::default(),
            search: Mutex::default(),
            native: Mutex::default(),
            lib_strings: Mutex::default(),
            heavy: AtomicBool::new(false),
            cap: AtomicU64::new(MAX_RESIDENT_DEX),
            xref_cap: AtomicU64::new(MAX_XREF_INPUT),
            loads: AtomicU64::new(0),
            xref_builds: AtomicU64::new(0),
            budget: Mutex::default(),
            held: Mutex::default(),
            base_sha: Mutex::default(),
            notes: Mutex::default(),
        }
    }
}

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs `f`, turning a panic in a parser or printer into an error.
pub(super) fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, UserError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|_| {
        uerr(
            "The workbench couldn't read this part of the APK",
            "The file may be damaged. Pull the app and look at it with another tool.",
            "",
        )
    })
}

/// `c` as shown in plain text, exactly as `sanitize_line` maps it, with
/// tabs and line breaks kept when `keep_breaks` is set (`None`: dropped).
pub(super) fn plain_char(c: char, keep_breaks: bool) -> Option<char> {
    if aemu_adb::is_invisible_format(c) {
        return None;
    }
    Some(match c {
        '\t' | '\n' if keep_breaks => c,
        '\u{7f}' => '\u{2421}',
        c if c.is_control() && (c as u32) < 0x20 => {
            char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}')
        }
        c if c.is_control() => '\u{fffd}',
        c => c,
    })
}

/// A multi-line text from the APK made plain, line for line (no line is
/// cut: the printers cap their texts).
pub(crate) fn plain_code(text: &str) -> String {
    text.chars().filter_map(|c| plain_char(c, true)).collect()
}

/// A single line from the APK made plain.
pub(super) fn plain(text: &str) -> String {
    aemu_adb::sanitize_line(text, false)
}

fn plain_notes(notes: &[String]) -> Vec<String> {
    notes.iter().take(MAX_NOTES).map(|n| plain(n)).collect()
}

fn busy() -> UserError {
    uerr("Still building; try again in a moment", "", "")
}

/// The session's one heavy build; released when dropped (with the job).
pub(super) struct Heavy(Arc<Session>);

impl Drop for Heavy {
    fn drop(&mut self) {
        self.0.code.heavy.store(false, Ordering::SeqCst);
    }
}

fn try_heavy(s: &Arc<Session>) -> Result<Heavy, UserError> {
    if s.is_closed() {
        return Err(super::gone());
    }
    s.code
        .heavy
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map(|_| Heavy(Arc::clone(s)))
        .map_err(|_| busy())
}

/// One heavy build: its slot, its `Progress` note, the memory it reserves
/// before it starts, and what its result keeps (measured from the result).
pub(super) struct Build<T: 'static> {
    pub(super) slot: fn(&CodeState) -> &Mutex<Option<Arc<T>>>,
    pub(super) note: &'static str,
    pub(super) estimate: u64,
    pub(super) kept: fn(&T) -> u64,
}

/// The value in `slot`, built first (as the session's heavy build, with a
/// `Progress` note) when it isn't there yet. The build reserves its
/// estimate first, runs on a blocking thread, fills the slot itself, and is
/// waited for up to `BUILD_LIMIT`. Its reservation is dropped with its job
/// (never before the build ends), or, on success, shrunk to what the result
/// keeps and kept with the session.
pub(super) async fn ensure<T: Send + Sync + 'static>(
    core: &SharedCore,
    s: &Arc<Session>,
    (id, request): (WorkbenchId, u64),
    Build {
        slot,
        note,
        estimate,
        kept,
    }: Build<T>,
    build: impl FnOnce(&Session, Instant) -> Result<T, UserError> + Send + 'static,
) -> Result<Arc<T>, UserError> {
    if let Some(v) = lock(slot(&s.code)).clone() {
        return Ok(v);
    }
    let heavy = try_heavy(s)?;
    if let Some(v) = lock(slot(&s.code)).clone() {
        return Ok(v);
    }
    let held = reserve(s, estimate)?;
    send(core, id, request, WorkbenchUpdate::Progress(note.into()));
    let deadline = Instant::now() + BUILD_LIMIT;
    #[cfg(test)]
    let hook = super::build_hook(core);
    let s = Arc::clone(s);
    on_worker(BUILD_LIMIT, move || {
        let _heavy = heavy;
        #[cfg(test)]
        if let Some(h) = hook {
            h(note);
        }
        let mut held = held;
        let built = Arc::new(guarded(|| build(&s, deadline))??);
        held.shrink_to(kept(&built));
        *lock(slot(&s.code)) = Some(Arc::clone(&built));
        keep(&s, held);
        Ok(built)
    })
    .await
}

/// `slot`'s value, built here when missing (inside a heavy build that
/// needs it), with its own reservation of `estimate`, shrunk to what the
/// result keeps.
pub(super) fn ensure_inline<T>(
    s: &Session,
    slot: fn(&CodeState) -> &Mutex<Option<Arc<T>>>,
    (estimate, kept): (u64, fn(&T) -> u64),
    build: impl FnOnce() -> Result<T, UserError>,
) -> Result<Arc<T>, UserError> {
    if let Some(v) = lock(slot(&s.code)).clone() {
        return Ok(v);
    }
    let mut held = reserve(s, estimate)?;
    let built = Arc::new(build()?);
    held.shrink_to(kept(&built));
    *lock(slot(&s.code)) = Some(Arc::clone(&built));
    keep(s, held);
    Ok(built)
}

// ---- what kept results hold (bytes, about) ----

/// Heap bytes of `texts` held as `String`s or boxed strings.
pub(super) fn text_bytes<'a>(texts: impl IntoIterator<Item = &'a str>) -> u64 {
    texts
        .into_iter()
        .map(|t| (t.len() + std::mem::size_of::<String>()) as u64)
        .sum()
}

fn class_index_bytes(index: &ClassIndex) -> u64 {
    use std::mem::size_of;
    let items = (index.classes.capacity() * size_of::<ClassItem>()) as u64
        + text_bytes(index.classes.iter().flat_map(|c| [&*c.desc, &*c.java]));
    // The map keeps its own copy of each descriptor.
    let map = (index.by_desc.capacity() * (size_of::<(Box<str>, usize)>() + 1)) as u64
        + text_bytes(index.by_desc.keys().map(|k| &**k));
    let units = (index.units.capacity() * size_of::<Unit>()) as u64
        + text_bytes(
            index
                .units
                .iter()
                .flat_map(|u| [u.place.as_str(), u.key.as_str()]),
        );
    let packages = text_bytes(index.packages.iter().map(|p| p.0.as_str()))
        + (index.packages.capacity() * size_of::<(String, usize, usize)>()) as u64;
    items + map + units + packages + text_bytes(index.notes.iter().map(String::as_str))
}

fn xref_index_bytes(index: &XrefIndex) -> u64 {
    index.heap_bytes()
}

fn resource_bytes(list: &ResourceList) -> u64 {
    (list.rows.capacity() * std::mem::size_of::<ResourceRow>()) as u64
        + text_bytes(
            list.rows
                .iter()
                .flat_map(|r| [r.apk.as_str(), r.name.as_str(), r.value.as_str()]),
        )
        + text_bytes(list.notes.iter().map(String::as_str))
}

// ---- estimates (bytes reserved before a build starts) ----

/// The loaded DEX files' stated sizes together.
fn loaded_dex_bytes(s: &Session) -> u64 {
    s.loaded_dex_rows()
        .iter()
        .filter_map(|(row, _, _)| s.row_size(*row))
        .fold(0u64, u64::saturating_add)
}

/// The class index: names and items, about twice the DEX bytes at most.
fn class_estimate(s: &Session) -> u64 {
    loaded_dex_bytes(s)
        .saturating_mul(2)
        .clamp(4 * MIB, 192 * MIB)
}

/// The xref build: the DEX input and its models, then the index.
fn xref_estimate(s: &Session) -> u64 {
    let dex = loaded_dex_bytes(s);
    dex.saturating_mul(XREF_MODEL_FACTOR + 1)
        .saturating_add(dex.saturating_mul(4).clamp(8 * MIB, 400 * MIB))
}

// ---- the DEX cache ----

fn dex_error(e: &aemu_apk::ApkError) -> UserError {
    uerr(
        "Couldn't read this DEX file",
        "It may be damaged, packed or encrypted; look at it in the hex view.",
        e.to_string(),
    )
}

/// Reads and parses entry `row` from its APK copy (at most `MAX_DEX_BYTES`).
fn load_dex(s: &Session, row: usize) -> Result<DexFile, UserError> {
    let (path, index) = s
        .place(row)
        .ok_or_else(|| uerr("That entry isn't in this APK", "", ""))?;
    let mut apk = aemu_apk::open_apk(path).map_err(|e| dex_error(&e))?;
    let mut bytes = Vec::new();
    apk.copy_entry_at(index, &mut bytes, MAX_DEX_BYTES as u64)
        .map_err(|e| dex_error(&e))?;
    s.code.loads.fetch_add(1, Ordering::Relaxed);
    let dexes = guarded(|| parse_dex(Arc::from(bytes)))?.map_err(|e| dex_error(&e))?;
    Ok(DexFile {
        dexes,
        pinned: OnceLock::new(),
    })
}

/// Entry `row`'s parsed DEX: from the cache, or read and kept (then the
/// cache is trimmed to its cap).
fn dex_file(s: &Session, row: usize) -> Result<Arc<DexFile>, UserError> {
    if let Some(f) = cached_dex(s, row) {
        return Ok(f);
    }
    let file = Arc::new(load_dex(s, row)?);
    {
        let used = budget(s).tick();
        let mut c = lock(&s.code.dex);
        if !c.files.iter().any(|r| r.row == row) {
            c.files.push(Resident {
                row,
                file: Arc::clone(&file),
                used,
            });
        }
    }
    trim(s);
    Ok(file)
}

fn cached_dex(s: &Session, row: usize) -> Option<Arc<DexFile>> {
    let tick = budget(s).tick();
    let mut c = lock(&s.code.dex);
    let r = c.files.iter_mut().find(|r| r.row == row)?;
    r.used = tick;
    Some(Arc::clone(&r.file))
}

/// Drops the least recently used DEX models until the rest fit the
/// session's cap, then until everything fits the shared budget (weights are
/// taken again: strings read on request add to them).
fn trim(s: &Session) {
    let mut removed = Vec::new();
    {
        let cap = s.code.cap.load(Ordering::Relaxed);
        let mut c = lock(&s.code.dex);
        let mut total: u64 = c.files.iter().map(|r| r.file.weight()).sum();
        while total > cap {
            let Some((at, _)) = c.files.iter().enumerate().min_by_key(|(_, r)| r.used) else {
                break;
            };
            let gone = c.files.swap_remove(at);
            total = total.saturating_sub(gone.file.weight());
            removed.push(gone.file);
        }
    }
    let budget = budget(s);
    // Still used by a request: counted until it ends.
    for file in &removed {
        budget.pin_if_used(file);
    }
    drop(removed);
    budget.settle();
}

/// Session `s`'s resident DEX bytes (for the budget).
pub(super) fn resident_of(s: &Session) -> u64 {
    lock(&s.code.dex)
        .files
        .iter()
        .map(|r| r.file.weight())
        .sum()
}

/// Session `s`'s least recently used resident DEX file: its row and tick.
pub(super) fn oldest_of(s: &Session) -> Option<(usize, u64)> {
    lock(&s.code.dex)
        .files
        .iter()
        .min_by_key(|r| r.used)
        .map(|r| (r.row, r.used))
}

/// Takes session `s`'s resident DEX file `row` out of its cache (the
/// budget's eviction); the caller drops it.
pub(super) fn take_resident(s: &Session, row: usize) -> Option<Arc<DexFile>> {
    let mut c = lock(&s.code.dex);
    let at = c.files.iter().position(|r| r.row == row)?;
    Some(c.files.swap_remove(at).file)
}

// ---- the class index ----

fn package_of(java: &str) -> &str {
    java.rsplit_once('.').map_or("", |(p, _)| p)
}

fn build_classes(s: &Session, deadline: Instant) -> Result<ClassIndex, UserError> {
    let mut units = Vec::new();
    let mut classes: Vec<ClassItem> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let mut name_bytes = 0usize;
    let mut unnamed = 0usize;
    let mut stopped = None;
    'files: for (row, place, key) in s.loaded_dex_rows() {
        if s.is_closed() {
            return Err(super::session::closed());
        }
        let file = match dex_file(s, row) {
            Ok(f) => f,
            Err(e) => {
                notes.push(format!("{place}: {}", e.title));
                continue;
            }
        };
        let many = file.dexes.len() > 1;
        for (sub, dex) in file.dexes.iter().enumerate() {
            let unit_place = if many {
                format!("{place} #{}", sub + 1)
            } else {
                place.clone()
            };
            for n in dex.notes() {
                notes.push(format!("{unit_place}: {n}"));
            }
            let Ok(unit) = u32::try_from(units.len()) else {
                break 'files;
            };
            units.push(Unit {
                row,
                sub,
                place: unit_place,
                key: key.clone(),
            });
            for i in 0..dex.class_def_count() {
                if i % TIME_EVERY == 0 && Instant::now() > deadline {
                    stopped = Some("The class list stopped at the time limit.");
                    break 'files;
                }
                let Ok(def_no) = u32::try_from(i) else { break };
                let Some((desc, methods)) = dex.class_def(def_no).and_then(|d| {
                    let methods = d.data.as_deref().map_or(0, |data| {
                        data.direct_methods.len() + data.virtual_methods.len()
                    });
                    Some((dex.type_descriptor(d.class)?, methods))
                }) else {
                    unnamed += 1;
                    continue;
                };
                let java = java_class_name(&desc).unwrap_or_else(|| desc.to_string());
                let more = desc.len().saturating_add(java.len());
                if classes.len() >= MAX_INDEXED_CLASSES
                    || name_bytes.saturating_add(more) > MAX_CLASS_NAME_BYTES
                {
                    stopped = Some("The class list was cut at its size limit.");
                    break 'files;
                }
                name_bytes += more;
                classes.push(ClassItem {
                    unit,
                    def: def_no,
                    methods: u32::try_from(methods).unwrap_or(u32::MAX),
                    desc: desc.as_ref().into(),
                    java: java.into_boxed_str(),
                });
            }
        }
    }
    if let Some(why) = stopped {
        notes.insert(0, why.to_string());
    }
    if unnamed > 0 {
        notes.push(format!(
            "{unnamed} classes whose name couldn't be read aren't listed."
        ));
    }
    classes.sort_by(|a, b| {
        (package_of(&a.java), &*a.java, a.unit, a.def).cmp(&(
            package_of(&b.java),
            &*b.java,
            b.unit,
            b.def,
        ))
    });
    let mut packages: Vec<(String, usize, usize)> = Vec::new();
    let mut by_desc: HashMap<Box<str>, usize> = HashMap::with_capacity(classes.len());
    let mut repeated = 0usize;
    let mut example: Option<(usize, usize)> = None;
    for (i, c) in classes.iter().enumerate() {
        let p = package_of(&c.java);
        match packages.last_mut() {
            Some(last) if last.0 == p => last.2 += 1,
            _ => packages.push((p.to_string(), i, 1)),
        }
        match by_desc.get(&c.desc) {
            // The first definition by file order wins, as Android loads it.
            // The first definition in load order wins, as ART loads it.
            Some(&j) => {
                repeated += 1;
                example.get_or_insert((j, i));
                let earlier = classes.get(j).is_some_and(|o| o.unit <= c.unit);
                if !earlier {
                    by_desc.insert(c.desc.clone(), i);
                }
            }
            None => {
                by_desc.insert(c.desc.clone(), i);
            }
        }
    }
    if repeated > 0 {
        let place = |i: usize| {
            classes
                .get(i)
                .and_then(|c| units.get(usize::try_from(c.unit).ok()?))
                .map_or("?", |u| u.place.as_str())
        };
        let named = example
            .and_then(|(j, i)| {
                let c = classes.get(i)?;
                Some(format!(
                    " (for example {} in {} and {})",
                    c.java,
                    place(j),
                    place(i)
                ))
            })
            .unwrap_or_default();
        notes.push(format!(
            "{repeated} classes are defined more than once; the first in Android's load order is shown{named}."
        ));
    }
    Ok(ClassIndex {
        units,
        classes,
        packages,
        by_desc,
        notes: plain_notes(&notes),
    })
}

fn class_slot(c: &CodeState) -> &Mutex<Option<Arc<ClassIndex>>> {
    &c.classes
}

pub(super) async fn class_index(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
) -> Result<Arc<ClassIndex>, UserError> {
    let build = Build {
        slot: class_slot,
        note: "Listing the app's classes",
        estimate: class_estimate(s),
        kept: class_index_bytes,
    };
    ensure(core, s, at, build, build_classes).await
}

impl ClassIndex {
    /// Loaded DEX files (each file of a `041` container counts).
    pub(super) fn dex_files(&self) -> usize {
        self.units.len()
    }

    /// Distinct classes the loaded files define.
    pub(super) fn class_count(&self) -> usize {
        self.by_desc.len()
    }

    /// The methods (direct and virtual) of the classes Android loads: each
    /// descriptor's winning definition.
    pub(super) fn method_count(&self) -> u64 {
        self.by_desc
            .values()
            .filter_map(|&i| self.classes.get(i))
            .map(|c| u64::from(c.methods))
            .sum()
    }
}

fn no_class() -> UserError {
    uerr("That class isn't in this app", "", "")
}

/// The class `desc` names: its unit and class definition.
fn find_class<'a>(index: &'a ClassIndex, desc: &str) -> Option<(&'a Unit, u32)> {
    let item = index.classes.get(*index.by_desc.get(desc)?)?;
    let unit = index.units.get(usize::try_from(item.unit).ok()?)?;
    Some((unit, item.def))
}

fn unit_dex(file: &DexFile, unit: &Unit) -> Result<usize, UserError> {
    (unit.sub < file.dexes.len())
        .then_some(unit.sub)
        .ok_or_else(no_class)
}

// ---- views ----

fn class_rows(
    s: &Session,
    index: &ClassIndex,
    package: &str,
    from: usize,
    n: usize,
) -> Result<Vec<ClassRow>, UserError> {
    let Ok(p) = index
        .packages
        .binary_search_by(|(name, _, _)| name.as_str().cmp(package))
    else {
        return Ok(Vec::new());
    };
    let Some(&(_, start, count)) = index.packages.get(p) else {
        return Ok(Vec::new());
    };
    let from = from.min(count);
    let end = from.saturating_add(n.min(MAX_CODE_ROWS)).min(count);
    let mut rows = Vec::with_capacity(end - from);
    // Only the file in use is held here; the others stay in the cache
    // (within its cap) or are read again.
    let mut current: Option<(usize, Arc<DexFile>)> = None;
    for item in index
        .classes
        .get(start.saturating_add(from)..start.saturating_add(end))
        .unwrap_or_default()
    {
        let Some(unit) = usize::try_from(item.unit)
            .ok()
            .and_then(|u| index.units.get(u))
        else {
            continue;
        };
        let file = match &current {
            Some((row, f)) if *row == unit.row => Arc::clone(f),
            _ => {
                drop(current.take());
                let f = dex_file(s, unit.row)?;
                current = Some((unit.row, Arc::clone(&f)));
                f
            }
        };
        let def = file
            .dexes
            .get(unit.sub)
            .and_then(|d| guarded(|| d.class_def(item.def)).ok().flatten());
        let (methods, fields, access, complete) = match &def {
            Some(d) => {
                let (m, f) = d.data.as_deref().map_or((0, 0), |data| {
                    (
                        data.direct_methods.len() + data.virtual_methods.len(),
                        data.static_fields.len() + data.instance_fields.len(),
                    )
                });
                (
                    u32::try_from(m).unwrap_or(u32::MAX),
                    u32::try_from(f).unwrap_or(u32::MAX),
                    d.access,
                    d.complete,
                )
            }
            None => (0, 0, 0, false),
        };
        rows.push(ClassRow {
            name: plain(&item.java),
            key: item.desc.to_string(),
            dex: plain(&unit.place),
            methods,
            fields,
            access,
            complete,
        });
    }
    trim(s);
    Ok(rows)
}

fn options(notes: Option<&Annotations>) -> PrintOptions<'_> {
    PrintOptions {
        renames: notes.map(|n| &n.renames),
        comments: notes.map(|n| &n.comments),
    }
}

fn smali_of(
    view: CodeView,
    dex: &Dex,
    class: usize,
    methods: Range<usize>,
    notes: Option<&Annotations>,
) -> SmaliText {
    let opts = options(notes);
    match view {
        CodeView::JavaLike => aemu_apk::class_javalike_with(dex, class, methods, &opts),
        _ => aemu_apk::class_smali_with(dex, class, methods, &opts),
    }
}

fn plain_smali(mut t: SmaliText) -> SmaliText {
    t.text = plain_code(&t.text);
    t
}

/// Where code item `code_off` is in its entry, for the hex view.
fn code_at(dex: &Dex, unit: &Unit, code_off: u32) -> Result<WorkbenchUpdate, UserError> {
    let item = guarded(|| dex.code_item(code_off))?.map_err(|e| dex_error(&e))?;
    let len = (item.insns.end as u64).saturating_sub(u64::from(code_off));
    Ok(WorkbenchUpdate::CodeAt {
        file: HexFile::Entry(unit.key.clone()),
        offset: u64::from(code_off),
        len,
    })
}

fn no_code() -> UserError {
    uerr(
        "This has no code to show in hex",
        "Abstract and native methods have no code item.",
        "",
    )
}

fn class_view(
    s: &Session,
    index: &ClassIndex,
    class: &str,
    view: CodeView,
    methods: Range<usize>,
    notes: Option<&Annotations>,
) -> Result<WorkbenchUpdate, UserError> {
    let (unit, def) = find_class(index, class).ok_or_else(no_class)?;
    let file = dex_file(s, unit.row)?;
    let sub = unit_dex(&file, unit)?;
    let dex = file.dexes.get(sub).ok_or_else(no_class)?;
    let class_no = def as usize;
    let update = match view {
        CodeView::Hex => {
            let d = guarded(|| dex.class_def(def))?.ok_or_else(no_class)?;
            let code_off = d.data.as_deref().and_then(|data| {
                data.direct_methods
                    .iter()
                    .chain(data.virtual_methods.iter())
                    .skip(methods.start)
                    .map(|m| m.code_off)
                    .find(|&off| off != 0)
            });
            code_at(dex, unit, code_off.ok_or_else(no_code)?)?
        }
        _ => WorkbenchUpdate::Code(plain_smali(guarded(|| {
            smali_of(view, dex, class_no, methods, notes)
        })?)),
    };
    drop(file);
    trim(s);
    Ok(update)
}

/// What a patch build (M7 F19) needs of one class: the APK (by its index
/// in the session) and exact entry name of the DEX that defines it as
/// Android loads it, that DEX's bytes, and the class's whole plain smali
/// (real names, no notes) as the editor shows it.
pub(crate) struct PatchSource {
    pub(crate) apk: usize,
    pub(crate) entry: String,
    pub(crate) dex: Vec<u8>,
    pub(crate) old_smali: String,
}

impl fmt::Debug for PatchSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PatchSource(apk: {}, entry: {} bytes, dex: {} bytes, smali: {} bytes)",
            self.apk,
            self.entry.len(),
            self.dex.len(),
            self.old_smali.len()
        )
    }
}

/// The whole plain smali of class `class` of `dex`: every method, asked
/// `MAX_METHODS_PER_REQUEST` at a time, the later parts without their
/// header lines.
pub(crate) fn whole_class_smali(dex: &Dex, class: usize) -> String {
    let opts = options(None);
    let first = aemu_apk::class_smali_with(dex, class, 0..aemu_apk::MAX_METHODS_PER_REQUEST, &opts);
    let mut text = first.text;
    let mut more = first.more_methods;
    let mut at = aemu_apk::MAX_METHODS_PER_REQUEST;
    while more && at < aemu_apk::MAX_CLASS_METHODS.saturating_add(aemu_apk::MAX_METHODS_PER_REQUEST)
    {
        let part = aemu_apk::class_smali_with(
            dex,
            class,
            at..at.saturating_add(aemu_apk::MAX_METHODS_PER_REQUEST),
            &opts,
        );
        if let Some(start) = part.text.find("\n.method ") {
            text.push_str(part.text.get(start..).unwrap_or_default());
        }
        more = part.more_methods;
        at = at.saturating_add(aemu_apk::MAX_METHODS_PER_REQUEST);
    }
    plain_code(&text)
}

/// [`PatchSource`] of class `class` (its descriptor).
pub(crate) async fn patch_source(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    class: String,
) -> Result<PatchSource, UserError> {
    let index = class_index(core, s, at).await?;
    on_session(s, move |s| {
        let (unit, def) = find_class(&index, &class).ok_or_else(no_class)?;
        let file = dex_file(s, unit.row)?;
        if file.dexes.len() != 1 {
            return Err(uerr(
                aemu_apk::WriteError::Container.to_string(),
                "Nothing was changed.",
                "",
            ));
        }
        let dex = file.dexes.first().ok_or_else(no_class)?;
        let old_smali = guarded(|| whole_class_smali(dex, def as usize))?;
        let (apk, entry) = s.patch_place(unit.row).ok_or_else(no_class)?;
        let bytes = dex.bytes().to_vec();
        drop(file);
        trim(s);
        Ok(PatchSource {
            apk,
            entry,
            dex: bytes,
            old_smali,
        })
    })
    .await
}

/// Method `idx`'s key (`Lcls;->name(params)ret`) when it is at most `max`
/// bytes; `None` past it (checked as it is built) or when unreadable.
fn method_key(dex: &Dex, idx: u32, max: usize) -> Option<String> {
    let m = dex.method(idx)?;
    let proto = m.proto?;
    let mut out = String::new();
    let parts = [m.class.as_ref(), "->", m.name.as_ref(), "("]
        .into_iter()
        .chain(proto.params.iter().map(|p| p.as_ref()))
        .chain([")", proto.ret.as_ref()]);
    for part in parts {
        if out.len().saturating_add(part.len()) > max {
            return None;
        }
        out.push_str(part);
    }
    Some(out)
}

fn no_method() -> UserError {
    uerr("That method isn't in this app", "", "")
}

fn method_view(
    s: &Session,
    index: &ClassIndex,
    key: &str,
    view: CodeView,
    notes: Option<&Annotations>,
) -> Result<WorkbenchUpdate, UserError> {
    if key.len() > MAX_KEY_TEXT {
        return Err(no_method());
    }
    let (desc, _) = key.split_once("->").ok_or_else(no_method)?;
    let (unit, def) = find_class(index, desc).ok_or_else(no_method)?;
    let file = dex_file(s, unit.row)?;
    let sub = unit_dex(&file, unit)?;
    let dex = file.dexes.get(sub).ok_or_else(no_method)?;
    let d = guarded(|| dex.class_def(def))?.ok_or_else(no_method)?;
    let data = d.data.as_deref().ok_or_else(no_method)?;
    let direct = data.direct_methods.len();
    let (pos, em) = data
        .direct_methods
        .iter()
        .chain(data.virtual_methods.iter())
        .enumerate()
        .find(|(_, m)| method_key(dex, m.method, key.len()).as_deref() == Some(key))
        .ok_or_else(no_method)?;
    let update = match view {
        CodeView::Hex if em.code_off == 0 => return Err(no_code()),
        CodeView::Hex => code_at(dex, unit, em.code_off)?,
        _ => {
            let at = if pos < direct {
                MethodPos::Direct(pos)
            } else {
                MethodPos::Virtual(pos - direct)
            };
            let class_no = def as usize;
            let opts = options(notes);
            WorkbenchUpdate::Code(plain_smali(guarded(|| match view {
                CodeView::JavaLike => aemu_apk::method_javalike_with(dex, class_no, at, &opts),
                _ => aemu_apk::method_smali_with(dex, class_no, at, &opts),
            })?))
        }
    };
    drop(file);
    trim(s);
    Ok(update)
}

// ---- xrefs ----

fn xref_slot(c: &CodeState) -> &Mutex<Option<Arc<XrefIndex>>> {
    &c.xrefs
}

fn too_much_code() -> UserError {
    uerr(
        "This app's code is too large for Find uses",
        format!(
            "Its DEX files are larger than {} MiB together.",
            MAX_XREF_INPUT >> 20
        ),
        "",
    )
}

/// Refuses the xref build when the loaded DEX files state more than the
/// input cap (before anything is read).
fn check_xref_input(s: &Session) -> Result<(), UserError> {
    if loaded_dex_bytes(s) > s.code.xref_cap.load(Ordering::Relaxed) {
        return Err(too_much_code());
    }
    Ok(())
}

/// Builds the xref index over every loaded DEX file, holding them all
/// (each from the cache or read again, never added to it): their stated
/// sizes within the input cap, and their bytes and models as measured
/// within `XREF_MODEL_FACTOR + 1` times that.
fn build_xref_index(s: &Session, deadline: Instant) -> Result<XrefIndex, UserError> {
    check_xref_input(s)?;
    let limit = s
        .code
        .xref_cap
        .load(Ordering::Relaxed)
        .saturating_mul(XREF_MODEL_FACTOR + 1);
    let mut files: Vec<(String, Arc<DexFile>)> = Vec::new();
    let mut held = 0u64;
    let mut notes = Vec::new();
    for (row, place, _) in s.loaded_dex_rows() {
        if s.is_closed() {
            return Err(super::session::closed());
        }
        if Instant::now() > deadline {
            return Err(uerr(
                "Reading the DEX files took too long",
                "Find uses isn't available for this app.",
                "",
            ));
        }
        let file = match cached_dex(s, row) {
            Some(f) => f,
            None => match load_dex(s, row) {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    notes.push(format!("{place}: {}", e.title));
                    continue;
                }
            },
        };
        held = held.saturating_add(file.weight());
        if held > limit {
            return Err(too_much_code());
        }
        files.push((place, file));
    }
    let mut list: Vec<(String, &Dex)> = Vec::new();
    for (place, file) in &files {
        let many = file.dexes.len() > 1;
        for (sub, dex) in file.dexes.iter().enumerate() {
            let name = if many {
                format!("{place} #{}", sub + 1)
            } else {
                place.clone()
            };
            list.push((name, dex));
        }
    }
    let mut index = build_xrefs(&list, deadline);
    s.code.xref_builds.fetch_add(1, Ordering::Relaxed);
    notes.append(&mut index.partial);
    index.partial = notes;
    Ok(index)
}

fn xref_rows(index: &XrefIndex, target: &XrefTarget) -> WorkbenchUpdate {
    let (sites, more) = index.query(target, MAX_XREF_RESULTS);
    let sites = sites
        .into_iter()
        .map(|site| {
            // `Lcls;->name(…)ret` is a method; `Lcls;->name:type` a field.
            let on_field = site
                .method
                .split_once("->")
                .and_then(|(_, rest)| rest.find(['(', ':']).and_then(|i| rest.get(i..)))
                .is_some_and(|rest| rest.starts_with(':'));
            XrefRow {
                dex: plain(&site.dex),
                shown: plain(&site.method),
                site: site.method,
                offset: site.offset,
                kind: site.kind,
                on_field,
            }
        })
        .collect();
    WorkbenchUpdate::Xrefs {
        sites,
        more,
        partial: plain_notes(&index.partial),
    }
}

// ---- manifest and resources ----

fn read_failed(what: &str, e: &aemu_apk::ApkError) -> UserError {
    uerr(
        format!("Couldn't read the {what}"),
        "The APK may be damaged. Pull it and look at it with another tool.",
        e.to_string(),
    )
}

fn manifest(s: &Session) -> Result<WorkbenchUpdate, UserError> {
    let apks = s.apk_files();
    let (_, path) = apks
        .first()
        .ok_or_else(|| uerr("This workbench has no APK", "", ""))?;
    let mut apk = aemu_apk::open_apk(path).map_err(|e| read_failed("APK", &e))?;
    let bytes = apk
        .read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)
        .map_err(|e| read_failed("manifest", &e))?;
    let root =
        guarded(|| aemu_apk::parse_axml(&bytes))?.map_err(|e| read_failed("manifest", &e))?;
    let (text, cut) = guarded(|| aemu_apk::render_xml(&root, MAX_MANIFEST_TEXT))?;
    Ok(WorkbenchUpdate::Manifest(plain_code(&text), cut))
}

/// Every APK's resource values, with notes on APKs that couldn't be read
/// and whether the list stopped at `MAX_RESOURCE_ROWS`.
pub(super) struct ResourceList {
    rows: Vec<ResourceRow>,
    notes: Vec<String>,
    cut: bool,
}

fn resource_slot(c: &CodeState) -> &Mutex<Option<Arc<ResourceList>>> {
    &c.resources
}

/// The values of one APK's `resources.arsc` (none when it has none).
fn apk_resources(
    path: &std::path::Path,
    left: usize,
) -> Result<Vec<(u32, Option<String>, String)>, UserError> {
    let mut apk = aemu_apk::open_apk(path).map_err(|e| read_failed("APK", &e))?;
    if !apk.entries().iter().any(|e| e.name == "resources.arsc") {
        return Ok(Vec::new());
    }
    let bytes = apk
        .read_entry("resources.arsc", aemu_apk::MAX_ARSC_BYTES)
        .map_err(|e| read_failed("resources", &e))?;
    let table =
        guarded(|| aemu_apk::parse_arsc(&bytes))?.map_err(|e| read_failed("resources", &e))?;
    guarded(|| table.named_values(left))
}

fn build_resources(s: &Session) -> ResourceList {
    let mut list = ResourceList {
        rows: Vec::new(),
        notes: Vec::new(),
        cut: false,
    };
    for (label, path) in s.apk_files() {
        let left = MAX_RESOURCE_ROWS.saturating_sub(list.rows.len());
        if left == 0 {
            list.cut = true;
            break;
        }
        let apk_label = plain(&label);
        match apk_resources(&path, left) {
            Ok(values) => {
                list.cut |= values.len() >= left;
                list.rows
                    .extend(values.into_iter().map(|(id, name, value)| ResourceRow {
                        apk: apk_label.clone(),
                        id,
                        name: name.map_or_else(|| format!("{id:#010x}"), |n| plain(&n)),
                        value: plain(&value),
                    }));
            }
            Err(e) => list.notes.push(format!("{apk_label}: {}", e.title)),
        }
    }
    list
}

/// Resource rows are small: room per row (texts are capped by T4).
const RESOURCE_ESTIMATE: u64 = 64 * MIB;

fn resources(s: &Session, from: usize, n: usize) -> Result<WorkbenchUpdate, UserError> {
    let all = ensure_inline(
        s,
        resource_slot,
        (RESOURCE_ESTIMATE, resource_bytes),
        || Ok(build_resources(s)),
    )?;
    let from = from.min(all.rows.len());
    let end = from
        .saturating_add(n.min(MAX_CODE_ROWS))
        .min(all.rows.len());
    Ok(WorkbenchUpdate::Resources {
        rows: all.rows.get(from..end).unwrap_or_default().to_vec(),
        total: all.rows.len(),
        notes: all.notes.clone(),
        cut: all.cut,
    })
}

// ---- requests ----

/// A blocking request on session `s` with `REQUEST_LIMIT`.
pub(super) async fn on_session<T: Send + 'static>(
    s: &Arc<Session>,
    job: impl FnOnce(&Session) -> Result<T, UserError> + Send + 'static,
) -> Result<T, UserError> {
    let s = Arc::clone(s);
    on_worker(REQUEST_LIMIT, move || guarded(|| job(&s))?).await
}

/// Answers one of T11's requests (the caller has matched it).
pub(super) async fn run(core: &SharedCore, cmd: super::WorkbenchCommand) {
    use super::WorkbenchCommand as C;
    let (id, request) = match &cmd {
        C::Manifest { id, request }
        | C::Resources { id, request, .. }
        | C::Packages { id, request }
        | C::Classes { id, request, .. }
        | C::ClassView { id, request, .. }
        | C::MethodView { id, request, .. }
        | C::Search { id, request, .. }
        | C::Xrefs { id, request, .. }
        | C::NativeLibs { id, request }
        | C::NativeView { id, request, .. }
        | C::Disassemble { id, request, .. }
        | C::NativeHook { id, request, .. }
        | C::OpenNativeAt { id, request, .. }
        | C::Rename { id, request, .. }
        | C::Comment { id, request, .. }
        | C::Bookmark { id, request, .. }
        | C::ImportMapping { id, request, .. }
        | C::Annotations { id, request }
        | C::Summary { id, request } => (*id, *request),
        // T10's requests are answered in mod.rs.
        C::Open { .. }
        | C::Close(_)
        | C::Tree { .. }
        | C::HexPage { .. }
        | C::HexOpen { .. }
        | C::HexSearch { .. }
        | C::CancelSearch(_) => return,
    };
    let update = match answer(core, cmd, (id, request)).await {
        Ok(u) => u,
        Err(e) => WorkbenchUpdate::Failed(e),
    };
    send(core, id, request, update);
}

async fn answer(
    core: &SharedCore,
    cmd: super::WorkbenchCommand,
    at: (WorkbenchId, u64),
) -> Result<WorkbenchUpdate, UserError> {
    use super::WorkbenchCommand as C;
    let s = session(core, at.0)?;
    match cmd {
        C::Manifest { .. } => on_session(&s, manifest).await,
        C::Resources { from, n, .. } => on_session(&s, move |s| resources(s, from, n)).await,
        C::Packages { .. } => {
            let index = class_index(core, &s, at).await?;
            Ok(WorkbenchUpdate::Packages {
                packages: index
                    .packages
                    .iter()
                    .map(|(p, _, n)| (plain(p), u32::try_from(*n).unwrap_or(u32::MAX)))
                    .collect(),
                notes: index.notes.clone(),
            })
        }
        C::Classes {
            package, from, n, ..
        } => {
            let index = class_index(core, &s, at).await?;
            on_session(&s, move |s| {
                class_rows(s, &index, &package, from, n).map(WorkbenchUpdate::Classes)
            })
            .await
        }
        C::ClassView {
            class,
            view,
            methods,
            notes,
            ..
        } => {
            let index = class_index(core, &s, at).await?;
            let store = notes.then(|| notes_store(core));
            on_session(&s, move |s| {
                let notes = store.map(|st| notes_of(s, &st)).transpose()?;
                class_view(s, &index, &class, view, methods, notes.as_deref())
            })
            .await
        }
        C::MethodView {
            method,
            view,
            notes,
            ..
        } => {
            let index = class_index(core, &s, at).await?;
            let store = notes.then(|| notes_store(core));
            on_session(&s, move |s| {
                let notes = store.map(|st| notes_of(s, &st)).transpose()?;
                method_view(s, &index, &method, view, notes.as_deref())
            })
            .await
        }
        C::Rename { target, name, .. } => {
            let index = class_index(core, &s, at).await?;
            let store = notes_store(core);
            on_session(&s, move |s| {
                let member = match &target {
                    RenameTarget::Class(_) => None,
                    RenameTarget::Method(k) => Some((k.as_str(), true)),
                    RenameTarget::Field(k) => Some((k.as_str(), false)),
                };
                known_target(s, &index, target.class(), member)?;
                change_notes(s, &store, |a| a.rename(&target, name.as_deref()))
                    .map(|((), a)| WorkbenchUpdate::Annotations(summary(&a)))
            })
            .await
        }
        C::Comment { target, text, .. } => {
            let index = class_index(core, &s, at).await?;
            let store = notes_store(core);
            on_session(&s, move |s| {
                known_note_target(s, &index, &target)?;
                change_notes(s, &store, |a| a.comment(target, text.as_deref()))
                    .map(|((), a)| WorkbenchUpdate::Annotations(summary(&a)))
            })
            .await
        }
        C::Bookmark { target, label, .. } => {
            let index = class_index(core, &s, at).await?;
            let store = notes_store(core);
            on_session(&s, move |s| {
                known_note_target(s, &index, &target)?;
                change_notes(s, &store, |a| a.bookmark(target, label.as_deref()))
                    .map(|((), a)| WorkbenchUpdate::Annotations(summary(&a)))
            })
            .await
        }
        C::ImportMapping { path, .. } => {
            let index = class_index(core, &s, at).await?;
            let store = notes_store(core);
            on_session(&s, move |s| import_mapping(s, &store, &index, &path)).await
        }
        C::Annotations { .. } => {
            let store = notes_store(core);
            on_session(&s, move |s| {
                notes_of(s, &store).map(|a| WorkbenchUpdate::Annotations(summary(&a)))
            })
            .await
        }
        C::Xrefs { target, .. } => {
            if lock(&s.code.xrefs).is_none() {
                check_xref_input(&s)?;
            }
            let build = Build {
                slot: xref_slot,
                note: "Building the cross-reference index (first time only)",
                estimate: xref_estimate(&s),
                kept: xref_index_bytes,
            };
            let index = ensure(core, &s, at, build, build_xref_index).await?;
            on_session(&s, move |_| Ok(xref_rows(&index, &target))).await
        }
        C::Search { search, .. } => super::search::run(core, &s, at, search).await,
        C::Summary { .. } => super::search::summary(core, &s, at).await,
        C::NativeLibs { .. } => super::native::libs(core, &s, at).await,
        C::NativeView {
            lib, view, from, n, ..
        } => super::native::view(core, &s, at, lib, view, from, n).await,
        C::Disassemble { lib, start, .. } => super::native::disasm(core, &s, at, lib, start).await,
        C::NativeHook {
            lib, vaddr, label, ..
        } => super::native::hook(core, &s, at, lib, vaddr, label).await,
        C::OpenNativeAt {
            lib_file, offset, ..
        } => super::native::open_at(core, &s, at, lib_file, offset).await,
        C::Open { .. }
        | C::Close(_)
        | C::Tree { .. }
        | C::HexPage { .. }
        | C::HexOpen { .. }
        | C::HexSearch { .. }
        | C::CancelSearch(_) => Err(uerr("The workbench can't answer that", "", "")),
    }
}

// ---- the user's notes (M7 F13) ----

/// The APK's notes in short. Bookmark labels are plain.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AnnotationSummary {
    pub user_renames: usize,
    pub mapped_renames: usize,
    pub comments: usize,
    pub bookmarks: Vec<Bookmark>,
    /// Comments, labels and names a secret rule matches.
    pub secret_looking: usize,
    /// Entries of the file that broke a rule and were left out.
    pub dropped: usize,
}

impl fmt::Debug for AnnotationSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnnotationSummary")
            .field("user_renames", &self.user_renames)
            .field("mapped_renames", &self.mapped_renames)
            .field("comments", &self.comments)
            .field("bookmarks", &self.bookmarks.len())
            .field("secret_looking", &self.secret_looking)
            .field("dropped", &self.dropped)
            .finish()
    }
}

/// What a mapping import did: renames added and left out at the cap,
/// lines skipped, and class lines naming classes not in this app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MappingSummary {
    pub added: usize,
    pub left_out: usize,
    pub skipped: u64,
    pub unknown_classes: u64,
}

/// The notes as last read and the file's size and time then (`None`: no
/// file).
struct NotesCache {
    stamp: Option<(u64, Option<std::time::SystemTime>)>,
    notes: Arc<Annotations>,
}

pub(super) fn notes_store(core: &SharedCore) -> AnnotationStore {
    AnnotationStore::new(core.paths.annotations.clone())
}

fn notes_error(e: &AnnotationError) -> UserError {
    uerr(e.to_string(), "", "")
}

/// The base APK's SHA-256 (the copy labelled `base.apk`, else the first),
/// hashed once per session. Blocking.
fn base_sha(s: &Session) -> Result<String, UserError> {
    if let Some(sha) = lock(&s.code.base_sha).clone() {
        return Ok(sha);
    }
    let apks = s.apk_files();
    let base = apks
        .iter()
        .find(|(label, _)| label == "base.apk")
        .or_else(|| apks.first())
        .ok_or_else(no_class)?;
    let file = crate::filebackup::open_plain(&base.1);
    let sha = file
        .and_then(crate::filebackup::sha256_stream)
        .map(|(_, sha)| sha)
        .map_err(|e| {
            uerr(
                "Couldn't read the APK to find its notes",
                "Open the APK in the workbench again.",
                e.to_string(),
            )
        })?;
    *lock(&s.code.base_sha) = Some(sha.clone());
    Ok(sha)
}

/// The size and time of the notes file, `None` when there is none.
fn notes_stamp(
    store: &AnnotationStore,
    sha: &str,
) -> Result<Option<(u64, Option<std::time::SystemTime>)>, UserError> {
    let path = store.path(sha).ok_or_else(no_class)?;
    match std::fs::symlink_metadata(&path) {
        Ok(m) => Ok(Some((m.len(), m.modified().ok()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(notes_error(&AnnotationError::Io(e.to_string()))),
    }
}

/// The session's notes, read again when the file changed. Blocking.
pub(super) fn notes_of(
    s: &Session,
    store: &AnnotationStore,
) -> Result<Arc<Annotations>, UserError> {
    let sha = base_sha(s)?;
    let stamp = notes_stamp(store, &sha)?;
    if let Some(c) = lock(&s.code.notes).as_ref()
        && c.stamp == stamp
    {
        return Ok(Arc::clone(&c.notes));
    }
    let notes = Arc::new(store.load(&sha).map_err(|e| notes_error(&e))?);
    *lock(&s.code.notes) = Some(NotesCache {
        stamp,
        notes: Arc::clone(&notes),
    });
    Ok(notes)
}

/// Changes the notes through the store and keeps what was written.
fn change_notes<T>(
    s: &Session,
    store: &AnnotationStore,
    f: impl FnOnce(&mut Annotations) -> Result<T, AnnotationError>,
) -> Result<(T, Arc<Annotations>), UserError> {
    let sha = base_sha(s)?;
    // The notes name their app, so an export can list it.
    let app = crate::annotations::app_label(s.title());
    let (answer, notes) = store
        .change(&sha, |a| {
            let answer = f(a)?;
            a.app = app;
            Ok(answer)
        })
        .map_err(|e| notes_error(&e))?;
    let notes = Arc::new(notes);
    *lock(&s.code.notes) = Some(NotesCache {
        stamp: notes_stamp(store, &sha)?,
        notes: Arc::clone(&notes),
    });
    Ok((answer, notes))
}

fn summary(a: &Annotations) -> AnnotationSummary {
    let (user_renames, mapped_renames) = a.rename_counts();
    AnnotationSummary {
        user_renames,
        mapped_renames,
        comments: a.comments.len(),
        bookmarks: a
            .bookmarks
            .iter()
            .map(|b| Bookmark {
                target: b.target.clone(),
                label: plain(&b.label),
            })
            .collect(),
        secret_looking: a.secret_looking(),
        dropped: a.dropped,
    }
}

/// The class a note target is in.
fn class_of(t: &NoteTarget) -> &str {
    let k = t.key();
    match t {
        NoteTarget::Class(_) => k,
        NoteTarget::Method(_) | NoteTarget::Insn(..) => k.split_once("->").map_or(k, |(c, _)| c),
    }
}

fn not_in_app() -> UserError {
    uerr("That isn't a class, method or field of this app", "", "")
}

/// Notes go only on classes of this app and on members their class
/// defines (`member`: the key, and whether it is a method). Blocking.
fn known_target(
    s: &Session,
    index: &ClassIndex,
    desc: &str,
    member: Option<(&str, bool)>,
) -> Result<(), UserError> {
    let (unit, def) = find_class(index, desc).ok_or_else(not_in_app)?;
    let Some((key, method)) = member else {
        return Ok(());
    };
    if key.len() > MAX_KEY_TEXT {
        return Err(not_in_app());
    }
    let file = dex_file(s, unit.row)?;
    let sub = unit_dex(&file, unit)?;
    let dex = file.dexes.get(sub).ok_or_else(not_in_app)?;
    let found = guarded(|| {
        let Some(data) = dex.class_def(def).and_then(|d| d.data) else {
            return false;
        };
        if method {
            data.direct_methods
                .iter()
                .chain(&data.virtual_methods)
                .any(|m| method_key(dex, m.method, key.len()).as_deref() == Some(key))
        } else {
            data.static_fields
                .iter()
                .chain(&data.instance_fields)
                .any(|f| dex.field(f.field).is_some_and(|r| field_is(&r, key)))
        }
    })?;
    drop(file);
    trim(s);
    if found { Ok(()) } else { Err(not_in_app()) }
}

/// Whether `f`'s key (`Lcls;->name:type`) is `key`.
fn field_is(f: &aemu_apk::FieldRef, key: &str) -> bool {
    let rest = key
        .strip_prefix(&*f.class)
        .and_then(|r| r.strip_prefix("->"));
    let rest = rest
        .and_then(|r| r.strip_prefix(&*f.name))
        .and_then(|r| r.strip_prefix(':'));
    rest == Some(&*f.ty)
}

fn known_note_target(s: &Session, index: &ClassIndex, t: &NoteTarget) -> Result<(), UserError> {
    let member = match t {
        NoteTarget::Class(_) => None,
        NoteTarget::Method(k) | NoteTarget::Insn(k, _) => Some((k.as_str(), true)),
    };
    known_target(s, index, class_of(t), member)
}

/// Reads the mapping at `path` (a plain file, never through a link, at
/// most `MAX_MAPPING_BYTES`), parses it against the class index and puts
/// its names in place of an earlier mapping's. Blocking.
fn import_mapping(
    s: &Session,
    store: &AnnotationStore,
    index: &ClassIndex,
    path: &std::path::Path,
) -> Result<WorkbenchUpdate, UserError> {
    use std::io::Read;
    let unreadable = |e: &dyn fmt::Display| {
        uerr(
            "Couldn't read the mapping file",
            "Pick the mapping.txt the app was built with.",
            e.to_string(),
        )
    };
    let file = crate::filebackup::open_plain(path).map_err(|e| unreadable(&e))?;
    let mut bytes = Vec::new();
    file.take(MAX_MAPPING_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| unreadable(&e))?;
    let read = aemu_apk::parse_mapping(&bytes, &|d| index.by_desc.contains_key(d))
        .map_err(|e| uerr(e.to_string(), "Pick a smaller mapping file.", ""))?;
    drop(bytes);
    let (skipped, unknown_classes, parse_left_out) =
        (read.skipped, read.unknown_classes, read.left_out);
    let (report, _) = change_notes(s, store, |a| Ok(a.merge_mapping(read.map)))?;
    Ok(WorkbenchUpdate::MappingImported(MappingSummary {
        added: report.added,
        left_out: report.left_out.saturating_add(parse_left_out as usize),
        skipped,
        unknown_classes,
    }))
}

/// For tests: the rename target of a link (classes, methods, fields).
#[cfg(test)]
pub(crate) fn rename_target(link: &LinkTarget) -> Option<RenameTarget> {
    match link {
        LinkTarget::Class(k) => Some(RenameTarget::Class(k.clone())),
        LinkTarget::Method(k) => Some(RenameTarget::Method(k.clone())),
        LinkTarget::Field(k) => Some(RenameTarget::Field(k.clone())),
        LinkTarget::Str(_) | LinkTarget::Label(_) => None,
    }
}

// ---- the AI connection's reads (M7 D20.6) ----
//
// Only what the session has built already: none of these starts an index
// build (the window's own requests do), and every print is without the
// user's notes, so names are the real ones (D13.2). Blocking: a method's
// DEX file may be read from the session's copy.

/// Why a read found nothing built yet.
pub(super) fn not_built(what: &str) -> UserError {
    uerr(
        format!("{what} isn't loaded in this workbench yet"),
        "Open that view in the workbench window first.",
        "",
    )
}

/// The class index, when built.
fn built_classes(s: &Session) -> Result<Arc<ClassIndex>, UserError> {
    lock(class_slot(&s.code))
        .clone()
        .ok_or_else(|| not_built("The class list"))
}

/// The loaded classes whose Java name starts with `prefix`, in the index's
/// order (package, then name): `(java name, descriptor)` from the
/// `from`th on, at most `n`, and how many match in all. Raw texts (the
/// caller makes them plain).
pub(super) fn mcp_classes(
    s: &Session,
    prefix: &str,
    from: usize,
    n: usize,
) -> Result<(Vec<(String, String)>, usize), UserError> {
    let index = built_classes(s)?;
    let mut rows = Vec::new();
    let mut total = 0usize;
    for (i, c) in index.classes.iter().enumerate() {
        // Only each descriptor's winning definition, as Android loads it.
        if !c.java.starts_with(prefix) || index.by_desc.get(&c.desc) != Some(&i) {
            continue;
        }
        if total >= from && rows.len() < n {
            rows.push((c.java.to_string(), c.desc.to_string()));
        }
        total += 1;
    }
    Ok((rows, total))
}

/// Method `key` printed as smali or Java-like text, real names only.
pub(super) fn mcp_method(s: &Session, key: &str, view: CodeView) -> Result<String, UserError> {
    let index = built_classes(s)?;
    match method_view(s, &index, key, view, None)? {
        WorkbenchUpdate::Code(t) => Ok(t.text),
        _ => Err(no_method()),
    }
}

/// The uses of `target`, when Find uses has built its index: at most
/// `MAX_XREF_RESULTS` rows, whether there were more, and the index's notes.
pub(super) fn mcp_xrefs(
    s: &Session,
    target: &XrefTarget,
) -> Result<(Vec<XrefRow>, bool, Vec<String>), UserError> {
    let index = lock(xref_slot(&s.code))
        .clone()
        .ok_or_else(|| not_built("Find uses"))?;
    match xref_rows(&index, target) {
        WorkbenchUpdate::Xrefs {
            sites,
            more,
            partial,
        } => Ok((sites, more, partial)),
        _ => Ok((Vec::new(), false, Vec::new())),
    }
}

// ---- test views of the caches ----

#[cfg(test)]
pub(crate) fn xref_builds(s: &Session) -> u64 {
    s.code.xref_builds.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn dex_loads(s: &Session) -> u64 {
    s.code.loads.load(Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) fn set_resident_cap(s: &Session, cap: u64) {
    s.code.cap.store(cap, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn resident_bytes(s: &Session) -> u64 {
    resident_of(s)
}

#[cfg(test)]
pub(crate) fn set_xref_input_cap(s: &Session, cap: u64) {
    s.code.xref_cap.store(cap, Ordering::Relaxed);
}

/// Each loaded DEX entry's weight (reading those not resident).
#[cfg(test)]
pub(crate) fn dex_weights(s: &Session) -> Vec<u64> {
    s.loaded_dex_rows()
        .into_iter()
        .map(|(row, _, _)| dex_file(s, row).unwrap().weight())
        .collect()
}

/// The peak a first Search reserves: the code index and the native list.
#[cfg(test)]
pub(crate) fn search_peak(s: &Session) -> u64 {
    super::search::index_estimate(s) + super::native::LIST_ESTIMATE
}

#[cfg(test)]
pub(crate) fn xref_estimate_of(s: &Session) -> u64 {
    xref_estimate(s)
}

/// What the session's kept indexes hold against the budget.
#[cfg(test)]
pub(crate) fn kept_bytes(s: &Session) -> u64 {
    lock(&s.code.held).iter().map(Reservation::bytes).sum()
}

/// A request's hold on a DEX model.
#[cfg(test)]
pub(crate) struct DexHold(Arc<DexFile>);

#[cfg(test)]
impl DexHold {
    pub(crate) fn weight(&self) -> u64 {
        self.0.weight()
    }
}

/// Holds the first loaded DEX file, as a request using it would.
#[cfg(test)]
pub(crate) fn hold_dex(s: &Session) -> DexHold {
    let (row, _, _) = s.loaded_dex_rows().into_iter().next().unwrap();
    DexHold(dex_file(s, row).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_char_maps_as_sanitize_line_does() {
        let samples = (0u32..0x3000)
            .chain(0xe0000..0xe0080)
            .chain([0xfeff, 0xfffb, 0x1d173, 0x110bd]);
        for c in samples.filter_map(char::from_u32) {
            let mut buf = [0u8; 4];
            let line = aemu_adb::sanitize_line(c.encode_utf8(&mut buf), false);
            let ours: String = plain_char(c, false).into_iter().collect();
            assert_eq!(ours, line, "{:#x}", c as u32);
        }
        assert_eq!(plain_code("a\tb\nc\u{1b}\u{202e}"), "a\tb\nc\u{241b}");
    }

    #[test]
    fn xref_target_from_links() {
        assert_eq!(
            xref_target(&LinkTarget::Str("s".into())),
            Some(XrefTarget::Str("s".into()))
        );
        assert_eq!(xref_target(&LinkTarget::Label(3)), None);
    }
}
