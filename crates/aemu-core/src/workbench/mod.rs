//! APK workbench sessions (decisions 16 and 18 of the M6 plan): one session
//! per workbench window owns an owner-only folder `<data>/tmp/apk-<hex>/`
//! with the app's pulled APKs (or a copy of a local file) as `apk/<n>.apk`
//! and the entries opened in hex as `entries/e-<index>.bin`. It answers
//! paged requests: the file tree, hex pages of an APK or an inflated entry,
//! and a streamed byte or text search.
//!
//! The folder goes on Close, at quit and (left by a crash) with the start-up
//! sweep of `apk-` folders. At most `MAX_WORKBENCHES` are open. Every answer
//! is an `Event::Workbench` carrying its request, so the UI can drop stale
//! ones; a search always ends with one final `SearchHits { done: true }` or
//! one `Failed`. Each workbench has its own search cancel flag. Entry names
//! and file bytes are hostile and never logged; `Debug` shows lengths only.
#![deny(clippy::indexing_slicing)]

mod code;
mod memory;
pub use memory::WORKBENCH_MEMORY_BUDGET;
#[cfg(test)]
mod code_tests;
pub(crate) mod hex;
mod hook;
pub use hook::{
    HookRefusal, HookTemplate, call_this, function_bytes, hook_offset, java_method_hook,
    native_address_hook, vaddr_of_offset,
};
mod native;
mod search;
mod session;
pub use session::{DUMP_ENTRY, DumpKind, NOT_A_DEX, check_dump};
#[cfg(test)]
mod tests;

use crate::Event;
pub use crate::annotations::{Bookmark, RenameTarget};
use crate::hexdata::{HexFile, HexNeedle, needle_problem};
use crate::state::{SharedCore, uerr};
use crate::tools::{RemoveOnDrop, Target};
use aemu_sdk::UserError;
use session::{Session, SessionApk};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub use aemu_apk::{
    ARM32_REFUSED, Arch, CodeKind, Disasm, DisasmLine, DisasmStart, LineInfo, LinkTarget,
    MAX_METHODS_PER_REQUEST, MAX_XREF_RESULTS, SmaliText, XrefTarget, XrefUse,
};
pub use aemu_apk::{LineMark, NoteTarget, PrintOptions, RenameOrigin};
pub use code::{
    AnnotationSummary, BUILD_LIMIT, ClassRow, CodeView, MAX_CODE_ROWS, MAX_INDEXED_CLASSES,
    MAX_RESIDENT_DEX, MAX_RESOURCE_ROWS, MAX_XREF_INPUT, MappingSummary, REQUEST_LIMIT,
    ResourceRow, XrefRow, xref_target,
};
pub use native::{
    MAX_CACHED_LIBS, MAX_NATIVE_ROWS, NativeLibRow, NativeRow, NativeRows, NativeViewKind,
};
pub use search::{
    CodeHit, CodeQuery, CodeResults, CodeSearch, MAX_CODE_HITS, MAX_HIT_KEY_BYTES,
    MAX_PATTERN_BYTES, MAX_SNIPPET_CHARS, SearchKinds, WorkbenchSummary,
};

/// The most workbenches open at once.
pub const MAX_WORKBENCHES: usize = 4;
/// The most dumped files one workbench opens (a DEX dump run's cap).
pub const MAX_DUMPED_FILES: usize = aemu_frida::MAX_DUMPS_PER_RUN;
/// The title of the `Failed` (request 0) a workbench of an installed app
/// gets when the app's report is refreshed for another install: its folder
/// is gone (decision 16).
pub const WORKBENCH_APP_CHANGED: &str = "The app changed on the device";
/// The largest entry opened in hex (its stated and its inflated size).
pub const MAX_HEX_ENTRY: u64 = 1 << 30;
/// The longest a hex search runs.
pub const HEX_SEARCH_LIMIT: Duration = Duration::from_secs(30);
/// The most tree rows one `Tree` request answers.
pub const MAX_TREE_ROWS: usize = 10_000;
/// The longest an open (copying or pulling excluded) reads the APKs.
const OPEN_LIMIT: Duration = Duration::from_secs(120);
/// The longest one entry is inflated.
const INFLATE_LIMIT: Duration = Duration::from_secs(300);
/// The longest one page is read.
const PAGE_LIMIT: Duration = Duration::from_secs(30);
/// The longest quit waits for opens still running before it removes their
/// folders itself (the start-up sweep is the backstop after that).
const QUIT_WAIT: Duration = Duration::from_secs(3);

/// One workbench window's session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WorkbenchId(pub u64);

/// What a workbench opens.
#[derive(Clone, PartialEq, Eq)]
pub enum WorkbenchSource {
    /// An installed app's APK files (base and splits), pulled.
    App { device: String, package: String },
    /// A local APK file, copied (never read in place).
    File(PathBuf),
    /// Files a DEX dump run of `package` on `device` copied (M7 D6.4), at
    /// most [`MAX_DUMPED_FILES`]: each is copied into the session and
    /// checked there ([`check_dump`]); a DEX opens directly, an archive
    /// like an APK, anything else in hex only.
    Dumped {
        device: String,
        package: String,
        files: Vec<PathBuf>,
    },
}

impl fmt::Debug for WorkbenchSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkbenchSource::App { device, package } => write!(
                f,
                "WorkbenchSource::App(device: {} bytes, package: {} bytes)",
                device.len(),
                package.len()
            ),
            WorkbenchSource::File(p) => {
                write!(f, "WorkbenchSource::File({} bytes)", p.as_os_str().len())
            }
            WorkbenchSource::Dumped {
                device,
                package,
                files,
            } => write!(
                f,
                "WorkbenchSource::Dumped(device: {} bytes, package: {} bytes, files: {})",
                device.len(),
                package.len(),
                files.len()
            ),
        }
    }
}

/// Workbench requests, each answered by `Event::Workbench` with its
/// `request` (Close and CancelSearch answer nothing).
#[derive(Clone)]
pub enum WorkbenchCommand {
    /// Opens a new session. The core picks its id: every answer to this
    /// request (the first `Progress`, then `Opened` or `Failed`, e.g.
    /// "Close a workbench window first") carries it, so the UI matches
    /// them by `request` and learns the id from the first. The UI must send
    /// `Close(id)` for any answer to an Open whose window is gone (closed
    /// before the id was known); a `Close` sent while the open still runs
    /// stops it, removes its folder, and nothing more is answered. A
    /// refused open has an id too, which names no session.
    Open {
        source: WorkbenchSource,
        request: u64,
    },
    /// Ends the session and removes its folder (also while it opens).
    Close(WorkbenchId),
    /// Tree rows `from..from + n` (at most `MAX_TREE_ROWS`).
    Tree {
        id: WorkbenchId,
        from: usize,
        n: usize,
        request: u64,
    },
    /// Page `page` (`HEX_PAGE` bytes) of an APK or an opened entry.
    HexPage {
        id: WorkbenchId,
        file: HexFile,
        page: u64,
        request: u64,
    },
    /// Inflates entry `entry` (`entry_key(apk, name)`) once, for paging:
    /// answered with `EntryReady`.
    HexOpen {
        id: WorkbenchId,
        entry: String,
        request: u64,
    },
    /// Searches `file` from offset `from`; a new search stops this
    /// workbench's previous one.
    HexSearch {
        id: WorkbenchId,
        file: HexFile,
        needle: HexNeedle,
        from: u64,
        request: u64,
    },
    /// Stops this workbench's search (it ends with `SearchHits { done }`).
    CancelSearch(WorkbenchId),
    /// The base APK's manifest as XML text: `Manifest`.
    Manifest { id: WorkbenchId, request: u64 },
    /// Resource values `from..from + n` (at most `MAX_CODE_ROWS`):
    /// `Resources`.
    Resources {
        id: WorkbenchId,
        from: usize,
        n: usize,
        request: u64,
    },
    /// Every package with its class count: `Packages` (builds the class
    /// index the first time).
    Packages { id: WorkbenchId, request: u64 },
    /// Classes `from..from + n` of `package` (a Java name, `""` for the
    /// default package): `Classes`.
    Classes {
        id: WorkbenchId,
        package: String,
        from: usize,
        n: usize,
        request: u64,
    },
    /// Class `class` (its descriptor, `ClassRow::key`) with its methods in
    /// `methods` (at most `MAX_METHODS_PER_REQUEST`): `Code`, or `CodeAt`
    /// for the first method with code from `methods.start`. With `notes`,
    /// the APK's renames and comments are shown (M7 F13); without, the
    /// plain print, which Copy as smali and the smali editor must use.
    ClassView {
        id: WorkbenchId,
        class: String,
        view: CodeView,
        methods: Range<usize>,
        notes: bool,
        request: u64,
    },
    /// One method by its key (`Lcls;->name(params)ret`): `Code` or
    /// `CodeAt`; `notes` as for `ClassView`.
    MethodView {
        id: WorkbenchId,
        method: String,
        view: CodeView,
        notes: bool,
        request: u64,
    },
    /// Searches the code index (built the first time): `SearchResults`.
    Search {
        id: WorkbenchId,
        search: CodeSearch,
        request: u64,
    },
    /// Who uses `target` (the xref index is built the first time, with a
    /// `Progress` note): `Xrefs`.
    Xrefs {
        id: WorkbenchId,
        target: XrefTarget,
        request: u64,
    },
    /// The native libraries: `Native`.
    NativeLibs { id: WorkbenchId, request: u64 },
    /// Rows `from..from + n` of one table of library `lib`
    /// (`NativeLibRow::key`): `NativeRows`.
    NativeView {
        id: WorkbenchId,
        lib: String,
        view: NativeViewKind,
        from: usize,
        n: usize,
        request: u64,
    },
    /// One function of library `lib`: `Disasm`.
    Disassemble {
        id: WorkbenchId,
        lib: String,
        start: DisasmStart,
        request: u64,
    },
    /// The counts for the summary and the App report: `Summary`.
    Summary { id: WorkbenchId, request: u64 },
    /// "Hook this" on the function at `vaddr` (an address from a symbol
    /// row or the disassembly, never typed) of library `lib`, named
    /// `label` in the script's output (M7 D4.2): `NativeHook`.
    NativeHook {
        id: WorkbenchId,
        lib: String,
        vaddr: u64,
        label: String,
        request: u64,
    },
    /// Renames a class (its new simple name), method or field of this APK,
    /// or takes its rename off (`name: None`): `Annotations` (M7 F13).
    Rename {
        id: WorkbenchId,
        target: RenameTarget,
        name: Option<String>,
        request: u64,
    },
    /// Sets or takes off (`None`) the comment on a class, method or
    /// instruction: `Annotations`.
    Comment {
        id: WorkbenchId,
        target: NoteTarget,
        text: Option<String>,
        request: u64,
    },
    /// Adds or relabels (`Some`) or takes off (`None`) a bookmark:
    /// `Annotations`.
    Bookmark {
        id: WorkbenchId,
        target: NoteTarget,
        label: Option<String>,
        request: u64,
    },
    /// Reads the R8/ProGuard `mapping.txt` at `path` (a plain file the
    /// user picked) into the APK's renames, in place of an earlier
    /// mapping's: `MappingImported`.
    ImportMapping {
        id: WorkbenchId,
        path: PathBuf,
        request: u64,
    },
    /// The APK's notes in short: `Annotations`.
    Annotations { id: WorkbenchId, request: u64 },
    /// A JNI registration's place (M7 D4.5): the library whose file name
    /// is `lib_file` (a trace's module name, untrusted) at runtime `offset`
    /// (the address − the module's `base`), mapped to its vaddr through the
    /// library's load bias (`vaddr_of_offset`): `NativeAt`.
    OpenNativeAt {
        id: WorkbenchId,
        lib_file: String,
        offset: u64,
        request: u64,
    },
}

impl fmt::Debug for WorkbenchCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkbenchCommand::Open { source, request } => {
                write!(f, "Open({source:?}, request: {request})")
            }
            WorkbenchCommand::Close(id) => write!(f, "Close({})", id.0),
            WorkbenchCommand::Tree {
                id,
                from,
                n,
                request,
            } => write!(f, "Tree({}, {from}+{n}, request: {request})", id.0),
            WorkbenchCommand::HexPage {
                id,
                file,
                page,
                request,
            } => write!(f, "HexPage({}, {file:?}, {page}, request: {request})", id.0),
            WorkbenchCommand::HexOpen { id, entry, request } => write!(
                f,
                "HexOpen({}, entry: {} bytes, request: {request})",
                id.0,
                entry.len()
            ),
            WorkbenchCommand::HexSearch {
                id,
                file,
                needle,
                from,
                request,
            } => write!(
                f,
                "HexSearch({}, {file:?}, {needle:?}, from: {from}, request: {request})",
                id.0
            ),
            WorkbenchCommand::CancelSearch(id) => write!(f, "CancelSearch({})", id.0),
            WorkbenchCommand::Manifest { id, request } => {
                write!(f, "Manifest({}, request: {request})", id.0)
            }
            WorkbenchCommand::Resources {
                id,
                from,
                n,
                request,
            } => write!(f, "Resources({}, {from}+{n}, request: {request})", id.0),
            WorkbenchCommand::Packages { id, request } => {
                write!(f, "Packages({}, request: {request})", id.0)
            }
            WorkbenchCommand::Classes {
                id,
                package,
                from,
                n,
                request,
            } => write!(
                f,
                "Classes({}, package: {} bytes, {from}+{n}, request: {request})",
                id.0,
                package.len()
            ),
            WorkbenchCommand::ClassView {
                id,
                class,
                view,
                methods,
                notes,
                request,
            } => write!(
                f,
                "ClassView({}, class: {} bytes, {view:?}, {methods:?}, notes: {notes}, request: {request})",
                id.0,
                class.len()
            ),
            WorkbenchCommand::MethodView {
                id,
                method,
                view,
                notes,
                request,
            } => write!(
                f,
                "MethodView({}, method: {} bytes, {view:?}, notes: {notes}, request: {request})",
                id.0,
                method.len()
            ),
            WorkbenchCommand::Rename {
                id,
                target,
                name,
                request,
            } => write!(
                f,
                "Rename({}, {target:?}, name: {:?} bytes, request: {request})",
                id.0,
                name.as_ref().map(String::len)
            ),
            WorkbenchCommand::Comment {
                id,
                target,
                text,
                request,
            } => write!(
                f,
                "Comment({}, {target:?}, text: {:?} bytes, request: {request})",
                id.0,
                text.as_ref().map(String::len)
            ),
            WorkbenchCommand::Bookmark {
                id,
                target,
                label,
                request,
            } => write!(
                f,
                "Bookmark({}, {target:?}, label: {:?} bytes, request: {request})",
                id.0,
                label.as_ref().map(String::len)
            ),
            WorkbenchCommand::ImportMapping { id, path, request } => write!(
                f,
                "ImportMapping({}, path: {} bytes, request: {request})",
                id.0,
                path.as_os_str().len()
            ),
            WorkbenchCommand::Annotations { id, request } => {
                write!(f, "Annotations({}, request: {request})", id.0)
            }
            WorkbenchCommand::Search {
                id,
                search,
                request,
            } => write!(f, "Search({}, {search:?}, request: {request})", id.0),
            WorkbenchCommand::Xrefs {
                id,
                target,
                request,
            } => write!(f, "Xrefs({}, {target:?}, request: {request})", id.0),
            WorkbenchCommand::NativeLibs { id, request } => {
                write!(f, "NativeLibs({}, request: {request})", id.0)
            }
            WorkbenchCommand::NativeView {
                id,
                lib,
                view,
                from,
                n,
                request,
            } => write!(
                f,
                "NativeView({}, lib: {} bytes, {view:?}, {from}+{n}, request: {request})",
                id.0,
                lib.len()
            ),
            WorkbenchCommand::Disassemble {
                id,
                lib,
                start,
                request,
            } => {
                let start = match start {
                    DisasmStart::Symbol(name) => format!("symbol of {} bytes", name.len()),
                    DisasmStart::Address(a) => format!("{a:#x}"),
                };
                write!(
                    f,
                    "Disassemble({}, lib: {} bytes, {start}, request: {request})",
                    id.0,
                    lib.len()
                )
            }
            WorkbenchCommand::Summary { id, request } => {
                write!(f, "Summary({}, request: {request})", id.0)
            }
            WorkbenchCommand::NativeHook {
                id,
                lib,
                vaddr,
                label,
                request,
            } => write!(
                f,
                "NativeHook({}, lib: {} bytes, {vaddr:#x}, label: {} bytes, request: {request})",
                id.0,
                lib.len(),
                label.len()
            ),
            WorkbenchCommand::OpenNativeAt {
                id,
                lib_file,
                offset,
                request,
            } => write!(
                f,
                "OpenNativeAt({}, lib_file: {} bytes, {offset:#x}, request: {request})",
                id.0,
                lib_file.len()
            ),
        }
    }
}

/// One entry of the file tree. `apk` and `name` are hostile text (shown
/// plain, never used as paths).
#[derive(Clone, PartialEq, Eq)]
pub struct TreeRow {
    /// The APK's label (`Opened`'s `apks`).
    pub apk: String,
    /// The name as shown (a lossy reading when the raw name isn't UTF-8).
    pub name: String,
    /// The entry's exact key, for `HexOpen` and `HexFile::Entry`: always
    /// use this one (two raw names can show as the same `name`).
    pub key: String,
    /// Stated uncompressed size.
    pub size: u64,
    /// Stated compressed size.
    pub compressed: u64,
    /// `classes*.dex`, or any entry starting with the DEX magic.
    pub dex: bool,
    /// The name is odd (`..`, absolute, control or invisible characters,
    /// invalid UTF-8, over 4 KiB).
    pub odd: bool,
}

impl fmt::Debug for TreeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TreeRow(apk: {} bytes, name: {} bytes, key: {} bytes, size: {}, compressed: {}, dex: {}, odd: {})",
            self.apk.len(),
            self.name.len(),
            self.key.len(),
            self.size,
            self.compressed,
            self.dex,
            self.odd
        )
    }
}

/// A workbench's answer to one request.
#[derive(Clone)]
pub enum WorkbenchUpdate {
    /// The session is open: its title (the package and version, or the file
    /// name), its APK labels, its listed entry count, the keys of entries
    /// outside `classes*.dex` that start with the DEX magic, and how many
    /// entries were left out of the tree at its row or name-byte cap
    /// (0 when the tree is whole).
    Opened {
        title: String,
        apks: Vec<String>,
        entries: usize,
        dex_magic: Vec<String>,
        left_out: usize,
    },
    Tree(Vec<TreeRow>),
    /// A page; only the file's last page is short.
    Page {
        file: HexFile,
        page: u64,
        bytes: Vec<u8>,
        total: u64,
    },
    /// The entry is inflated and can be paged as `file`.
    EntryReady {
        file: HexFile,
        size: u64,
    },
    /// A plain-text note while a request runs.
    Progress(String),
    /// Search hits (offsets); `done` once, last, with `more` when the search
    /// stopped before the end (the hit cap, a cancel or the time limit).
    SearchHits {
        hits: Vec<u64>,
        done: bool,
        more: bool,
    },
    Failed(UserError),
    /// The manifest as XML text (plain) and whether it was cut.
    Manifest(String, bool),
    /// One page of resource values (plain), how many there are in all,
    /// notes on APKs whose resources couldn't be read, and whether the
    /// list stopped at `MAX_RESOURCE_ROWS`.
    Resources {
        rows: Vec<ResourceRow>,
        total: usize,
        notes: Vec<String>,
        cut: bool,
    },
    /// (package, class count) in name order, and the class index's notes
    /// (plain: DEX files that couldn't be read, caps).
    Packages {
        packages: Vec<(String, u32)>,
        notes: Vec<String>,
    },
    Classes(Vec<ClassRow>),
    /// Smali or Java-like text (plain), one `LineInfo` per line.
    Code(SmaliText),
    /// Where a code item is, for the hex view (open `file` with `HexOpen`
    /// first).
    CodeAt {
        file: HexFile,
        offset: u64,
        len: u64,
    },
    SearchResults(CodeResults),
    /// An xref answer: at most `MAX_XREF_RESULTS` sites, `more` past it,
    /// and why it may miss uses (plain).
    Xrefs {
        sites: Vec<XrefRow>,
        more: bool,
        partial: Vec<String>,
    },
    /// The native libraries and the list's notes (plain).
    Native {
        libs: Vec<NativeLibRow>,
        notes: Vec<String>,
    },
    NativeRows(NativeRows),
    /// One function's disassembly (plain).
    Disasm(Disasm),
    Summary(WorkbenchSummary),
    /// The native hook template (or why none was made) and the library's
    /// ABI, for the device window's check.
    NativeHook {
        template: Result<HookTemplate, HookRefusal>,
        abi: String,
    },
    /// Where `OpenNativeAt` points: the library's key
    /// (`NativeLibRow::key`) and the vaddr to disassemble from.
    NativeAt {
        lib: String,
        vaddr: u64,
    },
    /// The APK's notes after a change or when asked (M7 F13).
    Annotations(AnnotationSummary),
    /// What a mapping import did.
    MappingImported(MappingSummary),
}

impl fmt::Debug for WorkbenchUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WorkbenchUpdate::Opened {
                title,
                apks,
                entries,
                dex_magic,
                left_out,
            } => write!(
                f,
                "Opened(title: {} bytes, apks: {}, entries: {entries}, dex_magic: {}, left_out: {left_out})",
                title.len(),
                apks.len(),
                dex_magic.len()
            ),
            WorkbenchUpdate::Tree(rows) => write!(f, "Tree({} rows)", rows.len()),
            WorkbenchUpdate::Page {
                file,
                page,
                bytes,
                total,
            } => write!(
                f,
                "Page({file:?}, page: {page}, {} bytes, total: {total})",
                bytes.len()
            ),
            WorkbenchUpdate::EntryReady { file, size } => {
                write!(f, "EntryReady({file:?}, size: {size})")
            }
            WorkbenchUpdate::Progress(t) => write!(f, "Progress({} bytes)", t.len()),
            WorkbenchUpdate::SearchHits { hits, done, more } => write!(
                f,
                "SearchHits({} hits, done: {done}, more: {more})",
                hits.len()
            ),
            WorkbenchUpdate::Failed(e) => write!(f, "Failed({} bytes)", e.title.len()),
            WorkbenchUpdate::Manifest(text, cut) => {
                write!(f, "Manifest({} bytes, cut: {cut})", text.len())
            }
            WorkbenchUpdate::Resources {
                rows,
                total,
                notes,
                cut,
            } => write!(
                f,
                "Resources({} rows of {total}, {} notes, cut: {cut})",
                rows.len(),
                notes.len()
            ),
            WorkbenchUpdate::Packages { packages, notes } => write!(
                f,
                "Packages({} packages, {} notes)",
                packages.len(),
                notes.len()
            ),
            WorkbenchUpdate::Classes(rows) => write!(f, "Classes({} rows)", rows.len()),
            WorkbenchUpdate::Code(t) => write!(f, "Code({t:?})"),
            WorkbenchUpdate::CodeAt { file, offset, len } => {
                write!(f, "CodeAt({file:?}, offset: {offset}, len: {len})")
            }
            WorkbenchUpdate::SearchResults(r) => write!(f, "SearchResults({r:?})"),
            WorkbenchUpdate::Xrefs {
                sites,
                more,
                partial,
            } => write!(
                f,
                "Xrefs({} sites, more: {more}, {} notes)",
                sites.len(),
                partial.len()
            ),
            WorkbenchUpdate::Native { libs, notes } => {
                write!(f, "Native({} libs, {} notes)", libs.len(), notes.len())
            }
            WorkbenchUpdate::NativeRows(rows) => write!(f, "{rows:?}"),
            WorkbenchUpdate::Disasm(d) => write!(
                f,
                "Disasm({:?}, start: {:#x}, {} lines, cut: {}, {} notes)",
                d.arch,
                d.start,
                d.lines.len(),
                d.cut,
                d.notes.len()
            ),
            WorkbenchUpdate::Summary(s) => write!(f, "{s:?}"),
            WorkbenchUpdate::NativeHook { template, abi } => {
                write!(f, "NativeHook({template:?}, abi: {} bytes)", abi.len())
            }
            WorkbenchUpdate::NativeAt { lib, vaddr } => {
                write!(f, "NativeAt(lib: {} bytes, {vaddr:#x})", lib.len())
            }
            WorkbenchUpdate::Annotations(a) => write!(f, "{a:?}"),
            WorkbenchUpdate::MappingImported(m) => write!(f, "{m:?}"),
        }
    }
}

/// The key of the entry whose raw name is exactly `name` (UTF-8) in the
/// APK labelled `apk`, for `HexOpen` and `HexFile::Entry`. Labels never
/// hold a `/` or a control character, so the key splits at the first `/`.
/// An entry whose raw name isn't UTF-8 has another key form (its row): take
/// keys from `TreeRow::key`.
pub fn entry_key(apk: &str, name: &str) -> String {
    format!("{apk}/{name}")
}

/// The APK label and entry name of `key`.
pub fn split_entry_key(key: &str) -> Option<(&str, &str)> {
    key.split_once('/')
}

/// Runs inside an open's blocking job, before its folder is filled
/// (tests hold an open there).
#[cfg(test)]
pub(crate) type OpenHook = Arc<dyn Fn(&CancellationToken) + Send + Sync>;

/// Runs at the start of each heavy build's blocking job, with its note
/// (tests hold a build there).
#[cfg(test)]
pub(crate) type BuildHook = Arc<dyn Fn(&str) + Send + Sync>;

/// The open sessions, those opening, and whether the app quits.
pub(crate) struct Workbenches {
    inner: Mutex<Inner>,
    next: AtomicU64,
    open_limit: Mutex<Duration>,
    /// The memory every workbench shares.
    budget: Arc<memory::Budget>,
    #[cfg(test)]
    open_hook: Mutex<Option<OpenHook>>,
    #[cfg(test)]
    build_hook: Mutex<Option<BuildHook>>,
}

impl Default for Workbenches {
    fn default() -> Self {
        Self {
            inner: Mutex::default(),
            next: AtomicU64::new(0),
            open_limit: Mutex::new(OPEN_LIMIT),
            budget: Arc::default(),
            #[cfg(test)]
            open_hook: Mutex::default(),
            #[cfg(test)]
            build_hook: Mutex::default(),
        }
    }
}

/// An open that runs: its cancel, and its folder once made.
struct Opening {
    stop: CancellationToken,
    root: Option<PathBuf>,
}

/// What an installed app's workbench was opened from: the device, the
/// package and its install (`None` when `dumpsys` looked forged or said
/// nothing).
struct AppOrigin {
    device: String,
    package: String,
    install: Option<Install>,
}

/// An install of an app as `dumpsys` names it: version code, last update
/// and code path (a reinstall of the same version code is another install).
pub(crate) type Install = (u64, String, String);

/// The install `info` names, or `None` when it can't be trusted.
pub(crate) fn install_of(info: &aemu_adb::AppInfo) -> Option<Install> {
    (!info.tampered && !info.last_update.is_empty() && !info.code_path.is_empty()).then(|| {
        (
            info.version_code,
            info.last_update.clone(),
            info.code_path.clone(),
        )
    })
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<u64, Arc<Session>>,
    /// The origin of each installed app's workbench (opening or open).
    apps: HashMap<u64, AppOrigin>,
    opening: HashMap<u64, Opening>,
    /// Closed while they opened: dropped, unanswered, when the open ends.
    closed_early: HashSet<u64>,
    quitting: bool,
}

#[cfg(test)]
pub(crate) fn set_open_hook(core: &SharedCore, hook: Option<OpenHook>) {
    *core
        .workbenches
        .open_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = hook;
}

#[cfg(test)]
pub(crate) fn set_build_hook(core: &SharedCore, hook: Option<BuildHook>) {
    *core
        .workbenches
        .build_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = hook;
}

#[cfg(test)]
pub(crate) fn budget_used(core: &SharedCore) -> u64 {
    core.workbenches.budget.used()
}

#[cfg(test)]
pub(crate) fn set_budget_cap(core: &SharedCore, cap: u64) {
    core.workbenches.budget.set_cap(cap);
}

#[cfg(test)]
fn build_hook(core: &SharedCore) -> Option<BuildHook> {
    core.workbenches
        .build_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(test)]
pub(crate) fn set_open_limit(core: &SharedCore, limit: Duration) {
    *core
        .workbenches
        .open_limit
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = limit;
}

fn open_limit(core: &SharedCore) -> Duration {
    *core
        .workbenches
        .open_limit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// The hook for an open's job (none outside tests).
#[cfg(test)]
fn open_hook(core: &SharedCore) -> Option<OpenHook> {
    core.workbenches
        .open_hook
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Records the folder of open `id`, for quit to remove if it can't wait.
fn set_root(core: &SharedCore, id: WorkbenchId, root: &std::path::Path) {
    if let Some(o) = inner(core).opening.get_mut(&id.0) {
        o.root = Some(root.to_path_buf());
    }
}

fn inner(core: &SharedCore) -> std::sync::MutexGuard<'_, Inner> {
    core.workbenches
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn send(core: &SharedCore, id: WorkbenchId, request: u64, update: WorkbenchUpdate) {
    core.emit(Event::Workbench {
        id,
        request,
        update,
    });
}

fn gone() -> UserError {
    uerr(
        "This workbench is closed",
        "Open the APK in the workbench again.",
        "",
    )
}

fn session(core: &SharedCore, id: WorkbenchId) -> Result<Arc<Session>, UserError> {
    inner(core).sessions.get(&id.0).cloned().ok_or_else(gone)
}

pub(crate) use code::{PatchSource, whole_class_smali};

// ---- the AI connection's reads (M7 D20.6) ----

/// An open workbench as the AI connection lists it: its id, title, the
/// device and package of an installed app's, and its APKs' labels. Raw
/// texts (the caller makes them plain).
pub(crate) struct OpenWorkbench {
    pub id: u64,
    pub title: String,
    pub device: Option<String>,
    pub package: Option<String>,
    pub apks: Vec<String>,
}

impl fmt::Debug for OpenWorkbench {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OpenWorkbench({}, title: {} bytes, apks: {})",
            self.id,
            self.title.len(),
            self.apks.len()
        )
    }
}

/// The open workbenches, by id.
pub(crate) fn open_workbenches(core: &SharedCore) -> Vec<OpenWorkbench> {
    let inner = inner(core);
    let mut out: Vec<OpenWorkbench> = inner
        .sessions
        .iter()
        .filter(|(_, s)| !s.is_closed())
        .map(|(id, s)| {
            let origin = inner.apps.get(id);
            OpenWorkbench {
                id: *id,
                title: s.title().to_owned(),
                device: origin.map(|o| o.device.clone()),
                package: origin.map(|o| o.package.clone()),
                apks: s.apk_files().into_iter().map(|(label, _)| label).collect(),
            }
        })
        .collect();
    out.sort_by_key(|w| w.id);
    out
}

/// Open workbench `id`'s session (closed ones are gone).
fn open_session(core: &SharedCore, id: u64) -> Result<Arc<Session>, UserError> {
    session(core, WorkbenchId(id)).and_then(|s| if s.is_closed() { Err(gone()) } else { Ok(s) })
}

/// See `code::mcp_classes`. Blocking.
pub(crate) fn read_classes(
    core: &SharedCore,
    id: u64,
    prefix: &str,
    from: usize,
    n: usize,
) -> Result<(Vec<(String, String)>, usize), UserError> {
    code::mcp_classes(&*open_session(core, id)?, prefix, from, n)
}

/// See `code::mcp_method`. Blocking.
pub(crate) fn read_method(
    core: &SharedCore,
    id: u64,
    key: &str,
    view: CodeView,
) -> Result<String, UserError> {
    let s = open_session(core, id)?;
    code::guarded(|| code::mcp_method(&s, key, view))?
}

/// See `code::mcp_xrefs`.
pub(crate) fn read_xrefs(
    core: &SharedCore,
    id: u64,
    target: &aemu_apk::XrefTarget,
) -> Result<(Vec<XrefRow>, bool, Vec<String>), UserError> {
    code::mcp_xrefs(&*open_session(core, id)?, target)
}

/// See `search::mcp_strings`. Blocking.
pub(crate) fn read_strings(
    core: &SharedCore,
    id: u64,
    pattern: &str,
    limit: Duration,
) -> Result<CodeResults, UserError> {
    search::mcp_strings(&*open_session(core, id)?, pattern, limit)
}

/// A workbench session as the patch flow (M7 F19) sees it: its APK copies
/// (read only, never changed), its folder, the last build and the turn
/// that keeps one build or create at a time.
pub(crate) struct PatchSession(Arc<Session>);

impl PatchSession {
    /// The APK copies in the session's order (base first).
    pub(crate) fn apk_paths(&self) -> Vec<PathBuf> {
        self.0.apk_files().into_iter().map(|(_, p)| p).collect()
    }

    /// The session's owner-only folder.
    pub(crate) fn root(&self) -> PathBuf {
        self.0.root.clone()
    }

    /// The last successful build.
    pub(crate) fn pending(&self) -> std::sync::MutexGuard<'_, Option<crate::patch::Pending>> {
        self.0.patch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One build or create at a time.
    pub(crate) async fn turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.patch_turn.lock().await
    }

    /// Whether Close or quit closed the session.
    pub(crate) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    /// The class `class`'s DEX and plain smali ([`PatchSource`]); the
    /// class index is built first when needed (its notes go to `request`).
    pub(crate) async fn source(
        &self,
        core: &SharedCore,
        id: WorkbenchId,
        request: u64,
        class: String,
    ) -> Result<PatchSource, UserError> {
        code::patch_source(core, &self.0, (id, request), class).await
    }
}

/// Workbench `id`'s session for the patch flow.
pub(crate) fn patch_session(core: &SharedCore, id: WorkbenchId) -> Result<PatchSession, UserError> {
    session(core, id).map(PatchSession)
}

/// Runs `job` on a blocking thread and waits at most `limit` for it (a job
/// past the limit is left to end on its own; its answer is dropped).
async fn on_worker<T: Send + 'static>(
    limit: Duration,
    job: impl FnOnce() -> Result<T, UserError> + Send + 'static,
) -> Result<T, UserError> {
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(job)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(uerr(
            "The workbench request stopped",
            "Try again.",
            e.to_string(),
        )),
        Err(_) => Err(uerr(
            "The workbench request took too long",
            "Try a smaller APK or entry.",
            format!("more than {} seconds", limit.as_secs()),
        )),
    }
}

/// Runs an open's blocking `job`, waiting for it to end whatever happens,
/// so the open keeps its slot until its folder is gone: at the time limit
/// or at `stop` (Close or quit) the job is cancelled and awaited (it stops
/// at its next step), and a session it made anyway is removed.
async fn run_open_job(
    core: &SharedCore,
    stop: &CancellationToken,
    job: impl FnOnce() -> Result<Session, UserError> + Send + 'static,
) -> Result<Session, UserError> {
    let limit = open_limit(core);
    let mut handle = tokio::task::spawn_blocking(job);
    let why = tokio::select! {
        done = &mut handle => {
            return match done {
                Ok(r) => r,
                Err(e) => Err(uerr("The workbench request stopped", "Try again.", e.to_string())),
            };
        }
        _ = tokio::time::sleep(limit) => uerr(
            "The workbench request took too long",
            "Try a smaller APK.",
            format!("more than {} seconds", limit.as_secs()),
        ),
        _ = stop.cancelled() => session::closed(),
    };
    stop.cancel();
    if let Ok(Ok(made)) = handle.await {
        remove_sessions(vec![Arc::new(made)]).await;
    }
    Err(why)
}

/// Handles a command from the UI. Close, CancelSearch and the start of a
/// search take effect here, in command order; the rest runs in a task.
pub(crate) fn handle(core: &SharedCore, cmd: WorkbenchCommand) {
    match cmd {
        WorkbenchCommand::CancelSearch(id) => cancel_search(core, id),
        WorkbenchCommand::Close(id) => {
            if let Some(s) = detach(core, id) {
                tokio::spawn(remove_sessions(vec![s]));
            }
        }
        WorkbenchCommand::HexSearch {
            id,
            file,
            needle,
            from,
            request,
        } => {
            if let Some(job) = start_search(core, id, file, needle, from, request) {
                tokio::spawn(job);
            }
        }
        other => {
            let c = core.clone();
            tokio::spawn(async move { run(&c, other).await });
        }
    }
}

/// Runs `cmd` to its end (the tests' way in; `handle` spawns it).
pub(crate) async fn run(core: &SharedCore, cmd: WorkbenchCommand) {
    match cmd {
        WorkbenchCommand::Open { source, request } => open(core, source, request).await,
        WorkbenchCommand::Close(id) => {
            if let Some(s) = detach(core, id) {
                remove_sessions(vec![s]).await;
            }
        }
        WorkbenchCommand::Tree {
            id,
            from,
            n,
            request,
        } => {
            let update = match session(core, id) {
                Ok(s) => WorkbenchUpdate::Tree(s.tree(from, n)),
                Err(e) => WorkbenchUpdate::Failed(e),
            };
            send(core, id, request, update);
        }
        WorkbenchCommand::HexPage {
            id,
            file,
            page,
            request,
        } => {
            let update = match hex_page(core, id, file, page).await {
                Ok(u) => u,
                Err(e) => WorkbenchUpdate::Failed(e),
            };
            send(core, id, request, update);
        }
        WorkbenchCommand::HexOpen { id, entry, request } => {
            let opened = match session(core, id) {
                Ok(s) => hex_open_on(core, s, id, &entry, request).await,
                Err(e) => Err(e),
            };
            let update = match opened {
                Ok(u) => u,
                Err(e) => WorkbenchUpdate::Failed(e),
            };
            send(core, id, request, update);
        }
        WorkbenchCommand::HexSearch {
            id,
            file,
            needle,
            from,
            request,
        } => {
            if let Some(job) = start_search(core, id, file, needle, from, request) {
                job.await;
            }
        }
        WorkbenchCommand::CancelSearch(id) => cancel_search(core, id),
        other => code::run(core, other).await,
    }
}

/// A new id, counted as opening, with its cancel; refused (with the id for
/// the answer) at `MAX_WORKBENCHES` or once the app quits.
fn reserve(
    core: &SharedCore,
) -> Result<(WorkbenchId, CancellationToken), (WorkbenchId, UserError)> {
    let id = WorkbenchId(core.workbenches.next.fetch_add(1, Ordering::Relaxed) + 1);
    let mut g = inner(core);
    if g.quitting {
        return Err((id, uerr("The app is quitting", "", "")));
    }
    if g.sessions.len() + g.opening.len() >= MAX_WORKBENCHES {
        return Err((
            id,
            uerr(
                "Close a workbench window first",
                format!("At most {MAX_WORKBENCHES} workbenches can be open."),
                "",
            ),
        ));
    }
    let stop = CancellationToken::new();
    g.opening.insert(
        id.0,
        Opening {
            stop: stop.clone(),
            root: None,
        },
    );
    Ok((id, stop))
}

/// Ends the open of `id`: the session is kept and announced, or dropped
/// (its folder removed) when the app quits; an open closed meanwhile is
/// dropped and answers nothing more.
async fn finish_open(
    core: &SharedCore,
    id: WorkbenchId,
    request: u64,
    result: Result<Session, UserError>,
) {
    let mut drop_it = None;
    let update = {
        let mut g = inner(core);
        g.opening.remove(&id.0);
        let early = g.closed_early.remove(&id.0);
        if early || g.quitting || result.is_err() {
            g.apps.remove(&id.0);
        }
        match result {
            Ok(s) if early => {
                drop_it = Some(Arc::new(s));
                None
            }
            Err(_) if early => None,
            Ok(s) if g.quitting => {
                drop_it = Some(Arc::new(s));
                Some(WorkbenchUpdate::Failed(uerr("The app is quitting", "", "")))
            }
            Ok(s) => {
                let s = Arc::new(s);
                s.code.attach(&core.workbenches.budget, &s);
                let update = s.opened();
                g.sessions.insert(id.0, s);
                Some(update)
            }
            Err(e) => Some(WorkbenchUpdate::Failed(e)),
        }
    };
    if let Some(s) = drop_it {
        remove_sessions(vec![s]).await;
    }
    if let Some(u) = update {
        send(core, id, request, u);
    }
}

async fn open(core: &SharedCore, source: WorkbenchSource, request: u64) {
    let (id, stop) = match reserve(core) {
        Ok(r) => r,
        Err((id, e)) => return send(core, id, request, WorkbenchUpdate::Failed(e)),
    };
    let result = match source {
        WorkbenchSource::App { device, package } => {
            match crate::tools::target(core, &device).await {
                Ok(t) => open_app(core, &t, &device, &package, id, request, &stop).await,
                Err(e) => Err(e),
            }
        }
        WorkbenchSource::File(path) => open_file(core, path, id, request, &stop).await,
        WorkbenchSource::Dumped { package, files, .. } => {
            open_dumped(core, &package, files, id, request, &stop).await
        }
    };
    finish_open(core, id, request, result).await;
}

/// `Open` of installed app `package` on the running device `t` (tests
/// bring their own target).
#[cfg(test)]
pub(crate) async fn open_app_with(core: &SharedCore, t: &Target, package: &str, request: u64) {
    let (id, stop) = match reserve(core) {
        Ok(r) => r,
        Err((id, e)) => return send(core, id, request, WorkbenchUpdate::Failed(e)),
    };
    let result = open_app(core, t, "test-device", package, id, request, &stop).await;
    finish_open(core, id, request, result).await;
}

async fn open_app(
    core: &SharedCore,
    t: &Target,
    device: &str,
    package: &str,
    id: WorkbenchId,
    request: u64,
    stop: &CancellationToken,
) -> Result<Session, UserError> {
    send(
        core,
        id,
        request,
        WorkbenchUpdate::Progress("Copying the app's APK files".into()),
    );
    // The version only names the window; without it, the package does.
    // The install is kept, so a report of another install closes this one.
    let info = match t.adb.app_dump(&t.serial, package).await {
        Ok(dump) => aemu_adb::parse_dumpsys_package(&dump.text, package),
        Err(_) => None,
    };
    inner(core).apps.insert(
        id.0,
        AppOrigin {
            device: device.to_owned(),
            package: package.to_owned(),
            install: info.as_ref().and_then(install_of),
        },
    );
    let version = info.map(|i| i.version_name).filter(|v| !v.is_empty());
    let title = match version {
        Some(v) => format!("{package} {v}"),
        None => package.to_owned(),
    };
    // A Close or quit drops the pull, and its folder with it.
    let pulled = tokio::select! {
        pulled = crate::apkscan::pull_app(core, t, package) => pulled?,
        _ = stop.cancelled() => return Err(session::closed()),
    };
    set_root(core, id, &pulled.run);
    let mut apks: Vec<SessionApk> = Vec::new();
    for f in pulled.files {
        let base = f.remote.rsplit('/').next().unwrap_or("app.apk");
        let label = session::unique_label(base, &apks);
        apks.push(SessionApk {
            label,
            path: f.local,
        });
    }
    let (folder, root) = (pulled.folder, pulled.run);
    #[cfg(test)]
    let hook = open_hook(core);
    let job_stop = stop.clone();
    run_open_job(core, stop, move || {
        #[cfg(test)]
        if let Some(h) = hook {
            h(&job_stop);
        }
        let caps = session::TreeCaps::DEFAULT;
        Session::build(folder, root, title, apks, caps, &job_stop)
    })
    .await
}

/// A new owner-only session folder `<data>/tmp/apk-<hex>/` (removed when
/// the guard drops, recorded for quit) and its `apk/` folder.
fn new_folder(
    core: &SharedCore,
    id: WorkbenchId,
) -> Result<(RemoveOnDrop, PathBuf, PathBuf), UserError> {
    let temp = |e: &std::io::Error| {
        uerr(
            "Couldn't make a temporary folder",
            "Check that the disk has free space and try again.",
            e.to_string(),
        )
    };
    let tmp = crate::tools::copies_dir(&core.paths.root);
    std::fs::create_dir_all(&tmp).map_err(|e| temp(&e))?;
    let root = crate::tools::new_private_dir(
        &tmp,
        &format!(
            "{}{}",
            crate::apkscan::APK_DIR_PREFIX,
            crate::tools::fresh_marker()
        ),
    )
    .map_err(|e| temp(&e))?;
    let folder = RemoveOnDrop::new(&root);
    set_root(core, id, &root);
    let apk_dir = root.join(crate::apkscan::PULLED_APK_DIR);
    crate::tools::create_private_dir(&apk_dir).map_err(|e| temp(&e))?;
    Ok((folder, root, apk_dir))
}

/// The refusal of a dumped file that isn't in a DEX dump run's own folder.
pub const DUMP_NOT_OURS: &str = "That file isn't one of this app's DEX dump copies";

/// Whether `path` is a plain file (not a link) right in a DEX dump run's
/// host folder `<tmp>/dexdump-<hex>/`, as both resolve on disk (final
/// review item 20: Open takes only those copies, never any host path).
fn dump_copy_of_ours(tmp: &Path, path: &Path) -> bool {
    let plain = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file());
    let (Ok(file), Ok(tmp)) = (path.canonicalize(), tmp.canonicalize()) else {
        return false;
    };
    let Some(folder) = file.parent() else {
        return false;
    };
    let ours = folder
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix(crate::frida::DUMP_HOST_PREFIX))
        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    plain && ours && folder.parent() == Some(tmp.as_path())
}

/// `Open` of the files a DEX dump run of `package` copied (M7 D6.4): each
/// is copied into the session's folder and checked there
/// ([`session::copy_dump`]), labelled by its file name.
async fn open_dumped(
    core: &SharedCore,
    package: &str,
    files: Vec<PathBuf>,
    id: WorkbenchId,
    request: u64,
    stop: &CancellationToken,
) -> Result<Session, UserError> {
    if files.is_empty() {
        return Err(uerr("No dumped file to open", "Choose a copied dump.", ""));
    }
    if files.len() > MAX_DUMPED_FILES {
        return Err(uerr(
            format!("At most {MAX_DUMPED_FILES} dumped files open in one workbench"),
            "Open fewer at once.",
            "",
        ));
    }
    if !files.iter().all(|f| dump_copy_of_ours(&core.paths.tmp, f)) {
        return Err(uerr(
            DUMP_NOT_OURS,
            "Open the copies from the DEX dump view.",
            "",
        ));
    }
    send(
        core,
        id,
        request,
        WorkbenchUpdate::Progress("Copying the dumped files".into()),
    );
    let (folder, root, apk_dir) = new_folder(core, id)?;
    let title = format!("{package} · loaded code");
    #[cfg(test)]
    let hook = open_hook(core);
    let job_stop = stop.clone();
    run_open_job(core, stop, move || {
        #[cfg(test)]
        if let Some(h) = hook {
            h(&job_stop);
        }
        let mut apks: Vec<SessionApk> = Vec::new();
        for (n, path) in files.iter().enumerate() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let label = session::unique_label(&name, &apks);
            let dest = apk_dir.join(format!("{n}.apk"));
            session::copy_dump(path, &dest, &aemu_platform::free_space, &job_stop)?;
            apks.push(SessionApk { label, path: dest });
        }
        let caps = session::TreeCaps::DEFAULT;
        Session::build(folder, root, title, apks, caps, &job_stop)
    })
    .await
}

async fn open_file(
    core: &SharedCore,
    path: PathBuf,
    id: WorkbenchId,
    request: u64,
    stop: &CancellationToken,
) -> Result<Session, UserError> {
    send(
        core,
        id,
        request,
        WorkbenchUpdate::Progress("Copying the APK file".into()),
    );
    let (folder, root, apk_dir) = new_folder(core, id)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let label = session::unique_label(&name, &[]);
    let title = label.clone();
    let dest = apk_dir.join("0.apk");
    #[cfg(test)]
    let hook = open_hook(core);
    let job_stop = stop.clone();
    run_open_job(core, stop, move || {
        #[cfg(test)]
        if let Some(h) = hook {
            h(&job_stop);
        }
        session::copy_local(&path, &dest, &aemu_platform::free_space, &job_stop)?;
        let apks = vec![SessionApk { label, path: dest }];
        let caps = session::TreeCaps::DEFAULT;
        Session::build(folder, root, title, apks, caps, &job_stop)
    })
    .await
}

async fn hex_page(
    core: &SharedCore,
    id: WorkbenchId,
    file: HexFile,
    page: u64,
) -> Result<WorkbenchUpdate, UserError> {
    let s = session(core, id)?;
    let path = s.file_path(&file)?;
    let (bytes, total) = on_worker(PAGE_LIMIT, move || {
        let r = hex::read_page(&path, page);
        drop(s);
        r
    })
    .await?;
    Ok(WorkbenchUpdate::Page {
        file,
        page,
        bytes,
        total,
    })
}

/// `HexOpen` on session `s` (which may have been closed since it was
/// looked up: then nothing starts).
async fn hex_open_on(
    core: &SharedCore,
    s: Arc<Session>,
    id: WorkbenchId,
    entry: &str,
    request: u64,
) -> Result<WorkbenchUpdate, UserError> {
    let row = s
        .find_entry(entry)
        .ok_or_else(|| uerr("That entry isn't in this APK", "", ""))?;
    let ready = |size| WorkbenchUpdate::EntryReady {
        file: HexFile::Entry(entry.to_owned()),
        size,
    };
    let _turn = s.inflate_turn.lock().await;
    if let Some(size) = s.inflated_size(row) {
        return Ok(ready(size));
    }
    if s.row_size(row).is_some_and(|size| size > MAX_HEX_ENTRY) {
        return Err(hex::too_large());
    }
    send(
        core,
        id,
        request,
        WorkbenchUpdate::Progress("Unpacking the entry".into()),
    );
    let (apk, index) = s
        .place(row)
        .map(|(p, i)| (p.to_path_buf(), i))
        .ok_or_else(|| uerr("That entry isn't in this APK", "", ""))?;
    let dest = s.entry_path(row);
    let stop = Arc::new(AtomicBool::new(false));
    if !s.register_inflate(Some(Arc::clone(&stop))) {
        return Err(session::closed());
    }
    let flag = Arc::clone(&stop);
    let mut job = tokio::task::spawn_blocking(move || {
        hex::inflate_entry(
            &apk,
            index,
            &dest,
            &aemu_platform::free_space,
            hex::FREE_CHECK_EVERY,
            &flag,
        )
    });
    let result = match tokio::time::timeout(INFLATE_LIMIT, &mut job).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => Err(uerr(
            "The workbench request stopped",
            "Try again.",
            e.to_string(),
        )),
        Err(_) => {
            // Stopped at its next write; the half-made file goes with it,
            // before another open of this entry can start.
            stop.store(true, Ordering::SeqCst);
            let _ = job.await;
            Err(uerr(
                "Unpacking the entry took too long",
                "Pull the app and look at this entry with another tool.",
                format!("more than {} seconds", INFLATE_LIMIT.as_secs()),
            ))
        }
    };
    s.register_inflate(None);
    let size = result?;
    s.inflated
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(row, size);
    Ok(ready(size))
}

/// Gives session `s` a fresh search cancel flag, stopping its previous
/// search. It can't fail: the caller already holds the session.
pub(crate) fn begin_search(s: &Session) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let old = s
        .search
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace(Arc::clone(&flag));
    if let Some(old) = old {
        old.store(true, Ordering::SeqCst);
    }
    flag
}

fn cancel_search(core: &SharedCore, id: WorkbenchId) {
    if let Ok(s) = session(core, id)
        && let Some(flag) = s.search.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
    {
        flag.store(true, Ordering::SeqCst);
    }
}

/// Registers the search (stopping the previous one) and returns the job
/// that runs it; a refusal is answered with `Failed` and no job.
fn start_search(
    core: &SharedCore,
    id: WorkbenchId,
    file: HexFile,
    needle: HexNeedle,
    from: u64,
    request: u64,
) -> Option<impl std::future::Future<Output = ()> + Send + 'static> {
    let refuse = |e: UserError| {
        send(core, id, request, WorkbenchUpdate::Failed(e));
        None
    };
    let s = match session(core, id) {
        Ok(s) => s,
        Err(e) => return refuse(e),
    };
    let path = match s.file_path(&file) {
        Ok(p) => p,
        Err(e) => return refuse(e),
    };
    if let Some(problem) = needle_problem(&needle) {
        return refuse(uerr(problem, "Change the search text.", ""));
    }
    let flag = begin_search(&s);
    let core = core.clone();
    Some(async move {
        let c = core.clone();
        let job = tokio::task::spawn_blocking(move || {
            use std::io::{Seek, SeekFrom};
            let mut emit = |u| send(&c, id, request, u);
            let opened = std::fs::File::open(&path)
                .and_then(|mut f| f.seek(SeekFrom::Start(from)).map(|_| f));
            match opened {
                Ok(f) => hex::search_reader(f, from, &needle, &flag, HEX_SEARCH_LIMIT, &mut emit),
                Err(e) => emit(WorkbenchUpdate::Failed(uerr(
                    "Couldn't read the workbench's copy",
                    "Close the workbench window and open it again.",
                    e.to_string(),
                ))),
            }
            drop(s);
        });
        if let Err(e) = job.await {
            send(
                &core,
                id,
                request,
                WorkbenchUpdate::Failed(uerr("The search stopped", "Try again.", e.to_string())),
            );
        }
    })
}

/// Takes workbench `id` out of the open ones and stops what it runs; one
/// still opening is cancelled, and dropped (unanswered) when its open ends.
fn detach(core: &SharedCore, id: WorkbenchId) -> Option<Arc<Session>> {
    let mut g = inner(core);
    g.apps.remove(&id.0);
    if let Some(o) = g.opening.get(&id.0) {
        o.stop.cancel();
        g.closed_early.insert(id.0);
        return None;
    }
    let s = g.sessions.remove(&id.0)?;
    s.stop_all();
    Some(s)
}

/// Removes the sessions' folders now, on a blocking thread (a search or an
/// inflate still holding one ends at its next step; the drop of the last
/// holder removes anything left).
async fn remove_sessions(sessions: Vec<Arc<Session>>) {
    let _ = tokio::task::spawn_blocking(move || {
        for s in sessions {
            s.stop_all();
            if let Err(e) = std::fs::remove_dir_all(&s.root)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %e, "could not remove a workbench folder");
            }
        }
    })
    .await;
}

/// The report of `package` on `device` was made again and `dumpsys` names
/// install `now` (decision 16): every open workbench of that app opened
/// from another install is closed and its folder removed, and its window
/// is told with a `Failed` titled [`WORKBENCH_APP_CHANGED`] (request 0).
/// A workbench whose install, or the new one, is unknown is kept (they
/// can't be told apart), and so is one still opening (its copy is being
/// made now). Returns the workbenches closed.
pub(crate) fn app_refreshed(
    core: &SharedCore,
    device: &str,
    package: &str,
    now: Option<&Install>,
) -> Vec<WorkbenchId> {
    let Some(now) = now else {
        return Vec::new();
    };
    let stale: Vec<u64> = {
        let g = inner(core);
        g.apps
            .iter()
            .filter(|(id, o)| {
                o.device == device
                    && o.package == package
                    && o.install.as_ref().is_some_and(|i| i != now)
                    && g.sessions.contains_key(id)
            })
            .map(|(id, _)| *id)
            .collect()
    };
    let mut gone = Vec::new();
    let mut closed = Vec::new();
    for raw in stale {
        let id = WorkbenchId(raw);
        if let Some(s) = detach(core, id) {
            gone.push(s);
            closed.push(id);
        }
    }
    if !gone.is_empty() {
        tokio::spawn(remove_sessions(gone));
    }
    for id in &closed {
        send(
            core,
            *id,
            0,
            WorkbenchUpdate::Failed(uerr(
                WORKBENCH_APP_CHANGED,
                "Its copy of the earlier install was removed. Open the app in the workbench again.",
                "",
            )),
        );
    }
    closed
}

/// Records that workbench `id` was opened from `package` on `device` at
/// `install` (tests make their sessions from files).
#[cfg(test)]
pub(crate) fn set_app_origin(
    core: &SharedCore,
    id: WorkbenchId,
    device: &str,
    package: &str,
    install: Option<Install>,
) {
    inner(core).apps.insert(
        id.0,
        AppOrigin {
            device: device.to_owned(),
            package: package.to_owned(),
            install,
        },
    );
}

/// At quit: no new session opens, and every open one is stopped and its
/// folder removed. Opens still running are cancelled and waited for up to
/// `QUIT_WAIT`; the folders of any still running after that are removed
/// here (the start-up sweep stays the backstop).
pub(crate) async fn quit(core: &SharedCore) {
    #[cfg(test)]
    {
        let gate = QUIT_GATES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(root, _)| *root == core.paths.root)
            .map(|(_, g)| Arc::clone(g));
        if let Some(g) = gate {
            let _ = g.acquire().await;
        }
    }
    quit_with(core, QUIT_WAIT).await;
}

/// Tests: a gate [`quit`] waits on first, per data folder.
#[cfg(test)]
pub(crate) static QUIT_GATES: Mutex<Vec<(PathBuf, Arc<tokio::sync::Semaphore>)>> =
    Mutex::new(Vec::new());

/// [`quit`] with its own wait.
pub(crate) async fn quit_with(core: &SharedCore, wait: Duration) {
    let all: Vec<Arc<Session>> = {
        let mut g = inner(core);
        g.quitting = true;
        g.apps.clear();
        for o in g.opening.values() {
            o.stop.cancel();
        }
        g.sessions.drain().map(|(_, s)| s).collect()
    };
    remove_sessions(all).await;
    let until = tokio::time::Instant::now() + wait;
    while !inner(core).opening.is_empty() && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let left: Vec<PathBuf> = inner(core)
        .opening
        .values()
        .filter_map(|o| o.root.clone())
        .collect();
    if !left.is_empty() {
        let _ = tokio::task::spawn_blocking(move || {
            for root in left {
                if let Err(e) = std::fs::remove_dir_all(&root)
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    tracing::warn!(error = %e, "could not remove a workbench folder");
                }
            }
        })
        .await;
    }
}
