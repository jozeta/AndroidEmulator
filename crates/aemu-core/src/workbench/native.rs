//! The workbench's native libraries (decisions 22 and 23 of the M6 plan):
//! the list (every `lib/<abi>/*.so`, parsed once per session as a heavy
//! build), paged sections, symbols, imports, exports and strings, and one
//! function's disassembly per request.
//!
//! - **Libraries are named by their entry key** (`entry_key(apk, entry)`).
//!   A library's bytes are read again from the session's APK copy for each
//!   strings scan or disassembly (at most `MAX_SO_BYTES`), never kept.
//! - **Strings** (`native_strings`, sorted by address for the view) and the
//!   disassembler's `DisasmStrings` are kept per library of this session,
//!   at most [`MAX_CACHED_LIBS`] (least recently used out), keyed by the
//!   library's entry key, so one library's strings never annotate another.
//! - **Unreadable is not empty:** a view whose table couldn't be read says
//!   `unreadable`, with the library's notes.
//! - **Disassembly** runs on a blocking thread inside `catch_unwind`; every
//!   text it returns (instructions, notes, names) is made plain.
#![deny(clippy::indexing_slicing)]

use super::code::{
    Build, CodeState, ensure, guarded, lock, on_session, plain, reserve, text_bytes,
};
use super::memory::Reservation;
use super::session::Session;
use super::{WorkbenchId, WorkbenchUpdate, entry_key};
use crate::state::{SharedCore, uerr};
use aemu_apk::{
    Disasm, DisasmStart, DisasmStrings, ElfInfo, MAX_SO_BYTES, NativeLib, SymKind, native_strings,
};
use aemu_sdk::UserError;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Most rows one `NativeView` request answers.
pub const MAX_NATIVE_ROWS: usize = 10_000;
/// Most libraries whose strings are kept per session.
pub const MAX_CACHED_LIBS: usize = 8;
/// What the library list reserves from the shared budget.
pub(super) const LIST_ESTIMATE: u64 = 16 << 20;

/// Which table of a library a `NativeView` pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeViewKind {
    Sections,
    Symbols,
    Imports,
    Exports,
    Strings,
}

/// One library of the list. `key` names it in `NativeView` and
/// `Disassemble`; the texts are plain. `error` says why it wasn't read
/// (its counts are then 0). The `*_unreadable` flags mean "unknown", never
/// "none".
#[derive(Clone, PartialEq, Eq)]
pub struct NativeLibRow {
    pub key: String,
    pub apk: String,
    pub abi: String,
    pub file: String,
    pub size: u64,
    pub error: Option<String>,
    pub exports: u32,
    pub imports: u32,
    pub jni: u32,
    pub jni_onload: bool,
    pub needed: u32,
    pub truncated: bool,
    pub sections_unreadable: bool,
    pub symbols_unreadable: bool,
    pub plt_unreadable: bool,
    pub notes: Vec<String>,
}

impl fmt::Debug for NativeLibRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NativeLibRow(key: {} bytes, size: {}, error: {}, exports: {}, imports: {}, jni: {}, notes: {})",
            self.key.len(),
            self.size,
            self.error.is_some(),
            self.exports,
            self.imports,
            self.jni,
            self.notes.len()
        )
    }
}

/// One row of a library table: an address (0 where none), a size, a name
/// and a detail line, all plain. `name_cut`: a symbol whose name the
/// reader cut (`Symbol::name_cut`), never hooked.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeRow {
    pub addr: u64,
    pub size: u64,
    pub name: String,
    pub detail: String,
    pub name_cut: bool,
}

impl fmt::Debug for NativeRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NativeRow({:#x}, size: {}, name: {} bytes, detail: {} bytes, name_cut: {})",
            self.addr,
            self.size,
            self.name.len(),
            self.detail.len(),
            self.name_cut
        )
    }
}

/// A page of a library table: `total` rows in all; `unreadable` when the
/// table couldn't be read (then no rows); `truncated` when something was
/// left out; the library's notes.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeRows {
    pub kind: NativeViewKind,
    pub total: usize,
    pub rows: Vec<NativeRow>,
    pub unreadable: bool,
    pub truncated: bool,
    pub notes: Vec<String>,
}

impl fmt::Debug for NativeRows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NativeRows({:?}, total: {}, {} rows, unreadable: {}, truncated: {}, {} notes)",
            self.kind,
            self.total,
            self.rows.len(),
            self.unreadable,
            self.truncated,
            self.notes.len()
        )
    }
}

/// The session's libraries, parsed once.
pub(crate) struct NativeList {
    pub(super) libs: Vec<NativeLib>,
    notes: Vec<String>,
}

/// One library's strings: for the Strings view (by address) and for the
/// disassembler's notes.
pub(crate) struct LibStrings {
    sorted: Vec<(u64, String)>,
    unreadable: bool,
    truncated: bool,
    disasm: DisasmStrings,
    /// What the strings hold against the budget: released when the last
    /// user (the cache or a request) drops them.
    _held: Reservation,
}

/// The strings of the libraries used last, by entry key.
#[derive(Default)]
pub(crate) struct LibStringsCache {
    /// (key, strings, last use).
    libs: Vec<(String, Arc<LibStrings>, u64)>,
    tick: u64,
}

pub(super) fn native_slot(c: &CodeState) -> &Mutex<Option<Arc<NativeList>>> {
    &c.native
}

/// Reads every library of the session's APKs (blocking).
pub(super) fn build_list(s: &Session) -> Result<NativeList, UserError> {
    let apks = s.apk_files();
    let list: Vec<(String, &Path)> = apks
        .iter()
        .map(|(label, path)| (label.clone(), path.as_path()))
        .collect();
    let (libs, notes) = guarded(|| aemu_apk::native_libs(&list))?;
    Ok(NativeList {
        libs,
        notes: notes.iter().map(|n| plain(n)).collect(),
    })
}

/// The session's library list, read first when needed (a heavy build).
pub(super) async fn list(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
) -> Result<Arc<NativeList>, UserError> {
    let build = Build {
        slot: native_slot,
        note: "Reading the native libraries (first time only)",
        estimate: LIST_ESTIMATE,
        kept: list_bytes,
    };
    ensure(core, s, at, build, |s, _: Instant| build_list(s)).await
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn lib_row(lib: &NativeLib) -> NativeLibRow {
    let mut row = NativeLibRow {
        key: entry_key(&lib.apk, &lib.entry),
        apk: plain(&lib.apk),
        abi: plain(&lib.abi),
        file: plain(&lib.file),
        size: lib.size,
        error: None,
        exports: 0,
        imports: 0,
        jni: 0,
        jni_onload: false,
        needed: 0,
        truncated: false,
        sections_unreadable: false,
        symbols_unreadable: false,
        plt_unreadable: false,
        notes: Vec::new(),
    };
    match &lib.info {
        Ok(info) => {
            row.exports = count(info.exports().count());
            row.imports = count(info.imports().count());
            row.jni = count(info.exports().filter(|s| s.jni.is_some()).count());
            row.jni_onload = info.has_jni_onload();
            row.needed = count(info.needed.len());
            row.truncated = info.truncated;
            row.sections_unreadable = info.sections_unreadable;
            row.symbols_unreadable = info.symbols_unreadable;
            row.plt_unreadable = info.plt_unreadable;
            row.notes = info.notes.iter().map(|n| plain(n)).collect();
        }
        Err(why) => row.error = Some(plain(why)),
    }
    row
}

/// Answers `NativeLibs`.
pub(super) async fn libs(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
) -> Result<WorkbenchUpdate, UserError> {
    let list = list(core, s, at).await?;
    Ok(WorkbenchUpdate::Native {
        libs: list.libs.iter().map(lib_row).collect(),
        notes: list.notes.clone(),
    })
}

fn no_lib() -> UserError {
    uerr("That library isn't in this app", "", "")
}

/// The library `key` names and its parsed model.
fn find_lib<'a>(
    list: &'a NativeList,
    key: &str,
) -> Result<(&'a NativeLib, &'a ElfInfo), UserError> {
    let lib = list
        .libs
        .iter()
        .find(|l| entry_key(&l.apk, &l.entry) == key)
        .ok_or_else(no_lib)?;
    match &lib.info {
        Ok(info) => Ok((lib, info)),
        Err(why) => Err(uerr("This library couldn't be read", "", plain(why))),
    }
}

/// The library's bytes, read again from its APK copy.
/// What reading library `lib` holds while it is in use.
pub(super) fn read_estimate(lib: &NativeLib) -> u64 {
    lib.size.min(MAX_SO_BYTES as u64)
}

pub(super) fn lib_bytes(s: &Session, lib: &NativeLib) -> Result<Vec<u8>, UserError> {
    let failed = |e: &aemu_apk::ApkError| {
        uerr(
            "Couldn't read this library",
            "Close the workbench window and open it again.",
            e.to_string(),
        )
    };
    let apks = s.apk_files();
    let (_, path) = apks
        .iter()
        .find(|(label, _)| *label == lib.apk)
        .ok_or_else(no_lib)?;
    let mut apk = aemu_apk::open_apk(path).map_err(|e| failed(&e))?;
    apk.read_entry(&lib.entry, MAX_SO_BYTES)
        .map_err(|e| failed(&e))
}

/// Library `key`'s strings: kept, or scanned now (from `bytes` when the
/// caller has them).
fn lib_strings(
    s: &Session,
    key: &str,
    lib: &NativeLib,
    info: &ElfInfo,
    bytes: Option<&[u8]>,
) -> Result<Arc<LibStrings>, UserError> {
    {
        let mut c = lock(&s.code.lib_strings);
        c.tick += 1;
        let tick = c.tick;
        if let Some(entry) = c.libs.iter_mut().find(|(k, _, _)| k == key) {
            entry.2 = tick;
            return Ok(Arc::clone(&entry.1));
        }
    }
    let read;
    let _reading;
    let bytes = match bytes {
        Some(b) => b,
        None => {
            _reading = reserve(s, read_estimate(lib))?;
            read = lib_bytes(s, lib)?;
            read.as_slice()
        }
    };
    // The strings (twice: by address and for the disassembler) can't
    // exceed the library's own bytes much; kept with the cache entry.
    let held = reserve(s, strings_estimate(bytes.len() as u64))?;
    let found = guarded(|| native_strings(bytes, info))?;
    let mut sorted = found.strings.clone();
    sorted.sort_by_key(|(addr, _)| *addr);
    let strings = Arc::new(LibStrings {
        sorted,
        unreadable: found.unreadable,
        truncated: found.truncated,
        disasm: guarded(|| DisasmStrings::from_native(found, info))?,
        _held: held,
    });
    let mut c = lock(&s.code.lib_strings);
    c.tick += 1;
    let tick = c.tick;
    c.libs.retain(|(k, _, _)| k != key);
    c.libs.push((key.to_string(), Arc::clone(&strings), tick));
    while c.libs.len() > MAX_CACHED_LIBS {
        let Some((oldest, _)) = c.libs.iter().enumerate().min_by_key(|(_, e)| e.2) else {
            break;
        };
        c.libs.swap_remove(oldest);
    }
    Ok(strings)
}

fn sym_kind(kind: SymKind) -> &'static str {
    match kind {
        SymKind::Func => "function",
        SymKind::IFunc => "indirect function",
        SymKind::Object => "object",
        SymKind::Other => "other",
    }
}

fn symbol_row(sym: &aemu_apk::Symbol) -> NativeRow {
    let mut detail = format!(
        "{}, {}{}{}",
        sym_kind(sym.kind),
        if sym.global { "global" } else { "local" },
        if sym.defined { "" } else { ", undefined" },
        if sym.from_symtab { ", .symtab" } else { "" },
    );
    if let Some(jni) = &sym.jni {
        detail.push_str(&format!(", JNI {}.{}", jni.class, jni.method));
        if let Some(sig) = &jni.signature {
            detail.push_str(sig);
        }
    }
    NativeRow {
        addr: sym.value,
        size: sym.size,
        name: plain(&sym.name),
        detail: plain(&detail),
        name_cut: sym.name_cut,
    }
}

/// Rows `from..from + n` of `rows` (an iterator over the whole table) and
/// the table's length.
fn page(rows: impl Iterator<Item = NativeRow>, from: usize, n: usize) -> (usize, Vec<NativeRow>) {
    let mut total = 0usize;
    let mut out = Vec::new();
    let n = n.min(MAX_NATIVE_ROWS);
    for row in rows {
        if total >= from && out.len() < n {
            out.push(row);
        }
        total += 1;
    }
    (total, out)
}

#[allow(clippy::too_many_arguments)]
fn view_rows(
    s: &Session,
    key: &str,
    lib: &NativeLib,
    info: &ElfInfo,
    kind: NativeViewKind,
    from: usize,
    n: usize,
) -> Result<NativeRows, UserError> {
    let mut truncated = info.truncated;
    let (unreadable, (total, rows)) = match kind {
        NativeViewKind::Sections => (
            info.sections_unreadable,
            page(
                info.sections.iter().map(|sec| NativeRow {
                    addr: sec.addr,
                    size: sec.size,
                    name: plain(&sec.name),
                    detail: format!(
                        "type {:#x}, flags {:#x}, offset {:#x}",
                        sec.kind, sec.flags, sec.offset
                    ),
                    name_cut: false,
                }),
                from,
                n,
            ),
        ),
        NativeViewKind::Symbols => (
            info.symbols_unreadable,
            page(info.symbols.iter().map(symbol_row), from, n),
        ),
        NativeViewKind::Exports => (
            info.symbols_unreadable,
            page(info.exports().map(symbol_row), from, n),
        ),
        NativeViewKind::Imports => (
            info.symbols_unreadable,
            page(
                info.needed
                    .iter()
                    .map(|lib| NativeRow {
                        addr: 0,
                        size: 0,
                        name: plain(lib),
                        detail: "needed library".to_string(),
                        name_cut: false,
                    })
                    .chain(info.imports().map(symbol_row)),
                from,
                n,
            ),
        ),
        NativeViewKind::Strings => {
            let strings = lib_strings(s, key, lib, info, None)?;
            truncated |= strings.truncated;
            (
                strings.unreadable,
                page(
                    strings.sorted.iter().map(|(addr, text)| NativeRow {
                        addr: *addr,
                        size: text.len() as u64,
                        name: plain(text),
                        detail: String::new(),
                        name_cut: false,
                    }),
                    from,
                    n,
                ),
            )
        }
    };
    // The needed libraries come from the dynamic section, not the symbols:
    // Imports still lists them when the symbols can't be read.
    let hide = unreadable && !matches!(kind, NativeViewKind::Imports);
    Ok(NativeRows {
        kind,
        total: if hide { 0 } else { total },
        rows: if hide { Vec::new() } else { rows },
        unreadable,
        truncated,
        notes: info.notes.iter().map(|n| plain(n)).collect(),
    })
}

/// Answers `NativeView`.
pub(super) async fn view(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    key: String,
    kind: NativeViewKind,
    from: usize,
    n: usize,
) -> Result<WorkbenchUpdate, UserError> {
    let list = list(core, s, at).await?;
    on_session(s, move |s| {
        let (lib, info) = find_lib(&list, &key)?;
        view_rows(s, &key, lib, info, kind, from, n).map(WorkbenchUpdate::NativeRows)
    })
    .await
}

/// What a library's kept strings reserve, for a library of `size` bytes:
/// the strings (at most `MAX_NATIVE_STRING_BYTES`) twice, by address and
/// for the disassembler, and never more than three times a small library.
pub(super) fn strings_estimate(size: u64) -> u64 {
    size.saturating_mul(3)
        .min(2 * aemu_apk::MAX_NATIVE_STRING_BYTES as u64)
}

/// What the library list keeps: each library's names, sections, symbols,
/// needed libraries, PLT slots and notes.
pub(super) fn list_bytes(list: &NativeList) -> u64 {
    use std::mem::size_of;
    let libs: u64 = list
        .libs
        .iter()
        .map(|lib| {
            let names = text_bytes([
                lib.apk.as_str(),
                lib.entry.as_str(),
                lib.abi.as_str(),
                lib.file.as_str(),
            ]);
            let info = match &lib.info {
                Ok(i) => {
                    (i.sections.capacity() * size_of::<aemu_apk::Section>()
                        + i.segments.capacity() * size_of::<aemu_apk::Segment>()
                        + i.symbols.capacity() * size_of::<aemu_apk::Symbol>()
                        + i.plt.capacity() * size_of::<aemu_apk::PltSlot>()) as u64
                        + text_bytes(i.sections.iter().map(|s| s.name.as_str()))
                        // A JNI name is read from the symbol's: about as long again.
                        + 2 * text_bytes(i.symbols.iter().map(|s| s.name.as_str()))
                        + text_bytes(i.needed.iter().map(String::as_str))
                        + text_bytes(i.plt.iter().map(|p| p.symbol.as_str()))
                        + text_bytes(i.notes.iter().map(String::as_str))
                }
                Err(why) => text_bytes([why.as_str()]),
            };
            size_of::<NativeLib>() as u64 + names + info
        })
        .sum();
    libs + text_bytes(list.notes.iter().map(String::as_str))
}

#[cfg(test)]
pub(crate) fn cached_strings(s: &Session, key: &str) -> Option<Arc<LibStrings>> {
    lock(&s.code.lib_strings)
        .libs
        .iter()
        .find(|e| e.0 == key)
        .map(|e| Arc::clone(&e.1))
}

#[cfg(test)]
pub(crate) fn clear_strings(s: &Session) {
    let gone = std::mem::take(&mut lock(&s.code.lib_strings).libs);
    drop(gone);
}

fn plain_disasm(mut d: Disasm) -> Disasm {
    for line in &mut d.lines {
        line.bytes = plain(&line.bytes);
        line.text = plain(&line.text);
        line.note = line.note.as_deref().map(plain);
    }
    d.notes = d.notes.iter().map(|n| plain(n)).collect();
    d
}

/// Answers `Disassemble`: one function of library `key`.
pub(super) async fn disasm(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    key: String,
    start: DisasmStart,
) -> Result<WorkbenchUpdate, UserError> {
    let list = list(core, s, at).await?;
    on_session(s, move |s| {
        let (lib, info) = find_lib(&list, &key)?;
        let _reading = reserve(s, read_estimate(lib))?;
        let bytes = lib_bytes(s, lib)?;
        let strings = lib_strings(s, &key, lib, info, Some(&bytes))?;
        let d = guarded(|| aemu_apk::disassemble_with(&bytes, info, start, &strings.disasm))?
            .map_err(|why| uerr("Couldn't disassemble that", plain(&why), ""))?;
        Ok(WorkbenchUpdate::Disasm(plain_disasm(d)))
    })
    .await
}

/// Answers `NativeHook`: the native hook of the function at `vaddr` of
/// library `key` (D4.2), from the library's model and its bytes read again
/// from the session's copy.
pub(super) async fn hook(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    key: String,
    vaddr: u64,
    label: String,
) -> Result<WorkbenchUpdate, UserError> {
    let list = list(core, s, at).await?;
    on_session(s, move |s| {
        let (lib, info) = find_lib(&list, &key)?;
        let _reading = reserve(s, read_estimate(lib))?;
        let bytes = lib_bytes(s, lib)?;
        let template = guarded(|| {
            super::hook::native_address_hook(&key, &lib.abi, vaddr, &label, info, &bytes)
        })?;
        Ok(WorkbenchUpdate::NativeHook {
            template,
            abi: plain(&lib.abi),
        })
    })
    .await
}

/// How well a library of `abi` fits the device a JNI row came from: the
/// emulator runs the host's ABI (`arm64-v8a` on Apple Silicon, `x86_64`
/// on x64), so that one first (0), its 32-bit partner next (1), any other
/// last (2).
fn abi_rank(abi: &str, host_arch: &str) -> u8 {
    let (own, partner) = match host_arch {
        "aarch64" => ("arm64-v8a", "armeabi-v7a"),
        "x86_64" => ("x86_64", "x86"),
        _ => return 2,
    };
    if abi == own {
        0
    } else if abi == partner {
        1
    } else {
        2
    }
}

/// The library whose file name is exactly `file` (never a path), of the
/// best-fitting ABI ([`abi_rank`]); the first in list order among equals.
fn pick_lib<'a>(libs: &'a [NativeLib], file: &str, host_arch: &str) -> Option<&'a NativeLib> {
    libs.iter()
        .filter(|l| l.file == file)
        .min_by_key(|l| abi_rank(&l.abi, host_arch))
}

/// Answers `OpenNativeAt`: the library named `file` (a trace's module
/// name, untrusted: only compared with the list's names) and the vaddr of
/// runtime `offset` in it (T9's `vaddr_of_offset`), when that lies in an
/// executable `PT_LOAD` of the file.
pub(super) async fn open_at(
    core: &SharedCore,
    s: &Arc<Session>,
    at: (WorkbenchId, u64),
    file: String,
    offset: u64,
) -> Result<WorkbenchUpdate, UserError> {
    let list = list(core, s, at).await?;
    on_session(s, move |_| {
        let lib = pick_lib(&list.libs, &file, std::env::consts::ARCH).ok_or_else(no_lib)?;
        let key = entry_key(&lib.apk, &lib.entry);
        let (_, info) = find_lib(&list, &key)?;
        let outside = || uerr("That offset isn't in this library's code", "", "");
        let vaddr = super::hook::vaddr_of_offset(info, offset).ok_or_else(outside)?;
        let in_code = info
            .segments
            .iter()
            .any(|seg| seg.exec && vaddr >= seg.vaddr && vaddr - seg.vaddr < seg.filesz);
        if !in_code {
            return Err(outside());
        }
        Ok(WorkbenchUpdate::NativeAt { lib: key, vaddr })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib(abi: &str, file: &str) -> NativeLib {
        NativeLib {
            apk: "base.apk".into(),
            entry: format!("lib/{abi}/{file}"),
            abi: abi.into(),
            file: file.into(),
            size: 0,
            info: Err(String::new()),
        }
    }

    #[test]
    fn jni_library_prefers_the_host_abi() {
        let libs = [
            lib("arm64-v8a", "libfoo.so"),
            lib("armeabi-v7a", "libfoo.so"),
            lib("x86", "libfoo.so"),
            lib("x86_64", "libfoo.so"),
            lib("x86_64", "libbar.so"),
        ];
        let abi = |host| pick_lib(&libs, "libfoo.so", host).map(|l| l.abi.as_str());
        assert_eq!(abi("aarch64"), Some("arm64-v8a"));
        assert_eq!(abi("x86_64"), Some("x86_64"));
        assert_eq!(abi("riscv64"), Some("arm64-v8a"), "first in list order");
        // A 32-bit-only app on an arm64 host: its partner ABI.
        let only32 = [lib("x86", "libfoo.so"), lib("armeabi-v7a", "libfoo.so")];
        assert_eq!(
            pick_lib(&only32, "libfoo.so", "aarch64").map(|l| l.abi.as_str()),
            Some("armeabi-v7a")
        );
        // Exact file names only: never a path or a case-folded match.
        for name in [
            "libFOO.so",
            "arm64-v8a/libfoo.so",
            "lib/arm64-v8a/libfoo.so",
            "",
        ] {
            assert!(pick_lib(&libs, name, "aarch64").is_none(), "{name}");
        }
    }

    #[test]
    fn symbol_row_carries_name_cut() {
        let sym = aemu_apk::Symbol {
            name: "zapq".into(),
            value: 0x200,
            size: 16,
            kind: SymKind::Func,
            global: true,
            defined: true,
            from_symtab: false,
            jni: None,
            name_cut: true,
        };
        assert!(symbol_row(&sym).name_cut);
        let whole = aemu_apk::Symbol {
            name_cut: false,
            ..sym
        };
        assert!(!symbol_row(&whole).name_cut);
    }
}
