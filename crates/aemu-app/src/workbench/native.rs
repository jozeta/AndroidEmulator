//! The workbench's Native tab (M6 decisions 22, 23 and 25): the native
//! libraries, then one library's Sections, Symbols, Imports, Exports and
//! Strings (paged tables with a filter) and one function's Disassembly.
//!
//! - **The list** puts the device's own ABI first, marked "this device",
//!   with each library's counts, or why it couldn't be read; a table the
//!   core couldn't read says so, never shows as empty.
//! - **A table** is asked of the core in pages of [`NATIVE_PAGE`] rows; the
//!   filter looks at the page shown (name, detail and hex address). `Java_*`
//!   exports show their decoded `class.method` and `JNI_OnLoad` is marked.
//!   Strings are sorted by address; one that crosses a segment boundary
//!   comes out in parts, which the view says.
//! - **Disassembly** starts from a symbol row's Disassemble or an address
//!   typed in hex. Branch and call targets are links: a click opens the
//!   target (a step in the history). ARM32 isn't disassembled, and says so.
//! - **Hook this** (every symbol row with a code address and the
//!   disassembly header, M7 D4.2) asks the core for the Native hook of that
//!   function by offset (`WorkbenchCommand::NativeHook`), exported or not.
//!   The address is the row's or the disassembly's own, never a typed
//!   one: the core reads the function's bytes from its copy of the library
//!   and refuses an address outside its code. It is off, with its reason
//!   as small text, for a library of another ABI than the device's and for
//!   ARM32 (said once, in the header).
//! - **"◀ All native libraries"** is a place (`Place::NativeLibs`), so Back
//!   returns to the library.
//!
//! Everything from the library is drawn as plain text through `clean`,
//! nothing is hover-only, and `Debug` shows lengths only.

use super::nav::{Place, view_label};
use super::{Ask, StepReasons, step_buttons};
use crate::panels::app_report::clean;
use crate::panels::menu::small_note;
use crate::theme::palette_of;
use aemu_core::{
    ARM32_REFUSED, Arch, Disasm, DisasmStart, NativeLibRow, NativeRow, NativeRows, NativeViewKind,
    WorkbenchCommand, WorkbenchId, WorkbenchUpdate,
};
use egui::{Button, Grid, Label, RichText, ScrollArea, TextEdit, Ui};
use std::fmt;

/// Rows asked of the core per page of a table.
pub const NATIVE_PAGE: usize = 5_000;
/// Characters of a name, a detail or a disassembly line shown.
const NAME_LIMIT: usize = 300;
const LINE_LIMIT: usize = 400;
const NOTE_LIMIT: usize = 400;

pub const THIS_DEVICE: &str = "this device";
pub const JNI_ONLOAD_MARK: &str = "JNI_OnLoad: runs when the library is loaded";
pub const FILTER_PAGE: &str = "The filter looks at the rows of this page.";
pub const TRUNCATED: &str = "Something was left out at a limit; the notes say what.";
pub const SPLIT_STRINGS: &str =
    "A string that crosses a segment boundary is shown in parts, one per segment.";
pub const SECTIONS_UNREADABLE: &str = "The section list couldn't be read, so no sections are listed (the library may still have some).";
pub const SYMBOLS_UNREADABLE: &str =
    "The symbols couldn't be read, so none are listed (that doesn't mean there are none).";
pub const IMPORTS_UNREADABLE: &str =
    "The symbols couldn't be read: only the needed libraries are listed.";
pub const STRINGS_UNREADABLE: &str = "The library's strings couldn't be read.";
pub const PLT_UNREADABLE: &str =
    "The import stubs couldn't be read, so calls into the PLT aren't named.";
pub const DISASM_NEEDS_START: &str = "Choose Disassemble on a symbol, or type an address below";
pub const NOT_CODE: &str = "Not code";
pub const TYPE_AN_ADDRESS: &str = "Type an address in hex, such as 0x1a2c";
pub const NOT_AN_ADDRESS: &str = "Not a hex address";
pub const DISASM_CUT: &str = "… cut at 64 KiB";
pub const HOOK_WAITS: &str = "Hook this is ready once the disassembly is shown";
/// The list's place in the breadcrumb.
pub const NATIVE_LIBS_LABEL: &str = "Native libraries";
const DISASM_CUT_OTHER: &str = "… the rest isn't shown (see the notes above)";
const CUT_NOTE: &str = "Cut at 64 KiB";
const PAGES: StepReasons = StepReasons {
    back: "Previous",
    forward: "Next",
    no_back: "First page",
    no_forward: "Last page",
    neither: "All rows are on this page",
};

/// What the Native tab asks its window to do.
#[derive(Clone, PartialEq, Eq)]
pub enum NativeAction {
    Go(Place),
    /// "Hook this" on the function at `vaddr` of library `lib` (its entry
    /// key): an address from a row or the disassembly, never typed;
    /// `label` names it in the script's output.
    Hook {
        lib: String,
        vaddr: u64,
        label: String,
    },
}

impl fmt::Debug for NativeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NativeAction::Go(p) => write!(f, "Go({p:?})"),
            NativeAction::Hook { lib, vaddr, label } => write!(
                f,
                "Hook(lib: {} bytes, {vaddr:#x}, label: {} bytes)",
                lib.len(),
                label.len()
            ),
        }
    }
}

/// Whether `abi` is 32-bit ARM, which isn't disassembled.
pub fn is_arm32(abi: &str) -> bool {
    abi.starts_with("armeabi")
}

/// The libraries with the device's ABI first (stable otherwise); with no
/// device, as the APK lists them.
pub fn ordered_libs<'a>(
    libs: &'a [NativeLibRow],
    device_abi: Option<&str>,
) -> Vec<&'a NativeLibRow> {
    let mut out: Vec<&NativeLibRow> = libs.iter().collect();
    if let Some(abi) = device_abi {
        out.sort_by_key(|l| l.abi != abi);
    }
    out
}

/// Why a library of `lib_abi` can't be hooked on the device, if it can't.
fn abi_reason(lib_abi: &str, device_abi: Option<&str>) -> Option<String> {
    device_abi.filter(|d| *d != lib_abi).map(|d| {
        format!(
            "This library is for {}; the device runs {}",
            clean(lib_abi, 40),
            clean(d, 40)
        )
    })
}

/// Why "Hook this" on a function of `lib` is off, if it is: another ABI
/// than the device's, or ARM32. Only checks: the core checks the address
/// and makes the template.
pub fn native_hook_problem(lib: &NativeLibRow, device_abi: Option<&str>) -> Option<String> {
    if let Some(reason) = abi_reason(&lib.abi, device_abi) {
        return Some(reason);
    }
    is_arm32(&lib.abi).then(|| super::code::HOOK_ARM32.to_owned())
}

/// The name a hook from the disassembly gives its function: the symbol it
/// started from, else `sub_<address>`.
fn hook_label(start: &DisasmStart, vaddr: u64) -> String {
    match start {
        DisasmStart::Symbol(s) => s.clone(),
        DisasmStart::Address(_) => format!("sub_{vaddr:x}"),
    }
}

/// "Hook this" on the disassembly header: the function at the address the
/// disassembly shown starts at (`shown_start`, the core's answer, `None`
/// until it is shown), never the typed text.
pub fn disasm_hook(
    lib: &NativeLibRow,
    start: &DisasmStart,
    shown_start: Option<u64>,
    device_abi: Option<&str>,
) -> Result<NativeAction, String> {
    if let Some(reason) = native_hook_problem(lib, device_abi) {
        return Err(reason);
    }
    let Some(vaddr) = shown_start else {
        return Err(HOOK_WAITS.to_owned());
    };
    Ok(NativeAction::Hook {
        lib: lib.key.clone(),
        vaddr,
        label: hook_label(start, vaddr),
    })
}

/// "Hook this" on a symbol row: the function at the row's own address,
/// for a defined function with one (`None` otherwise).
pub fn row_hook(lib: &str, row: &NativeRow) -> Option<NativeAction> {
    (is_code(row) && row.addr != 0).then(|| NativeAction::Hook {
        lib: lib.to_owned(),
        vaddr: row.addr,
        label: row.name.clone(),
    })
}

/// "◀ All native libraries": the list, as a step in the history.
pub fn all_libraries_action() -> NativeAction {
    NativeAction::Go(Place::NativeLibs)
}

/// The part of a symbol row's detail the core writes from its own words
/// (kind, binding, flags); a JNI name follows it.
fn detail_head(detail: &str) -> &str {
    detail.split_once(", JNI ").map_or(detail, |(head, _)| head)
}

/// The decoded `class.method` (and signature) of a `Java_*` symbol row.
pub fn jni_name(row: &NativeRow) -> Option<String> {
    row.detail
        .split_once(", JNI ")
        .map(|(_, name)| name.to_owned())
}

/// Whether a symbol row is defined code (a function), so it can be
/// disassembled and hooked.
fn is_code(row: &NativeRow) -> bool {
    let head = detail_head(&row.detail);
    (head.starts_with("function") || head.starts_with("indirect function"))
        && !head.contains(", undefined")
}

/// An address typed in hex (`0x` optional).
pub fn parse_address(text: &str) -> Result<u64, &'static str> {
    let t = text.trim();
    if t.is_empty() {
        return Err(TYPE_AN_ADDRESS);
    }
    let digits = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    u64::from_str_radix(digits, 16).map_err(|_| NOT_AN_ADDRESS)
}

/// A branch or call target's link: opens the disassembly there.
pub fn target_action(lib: &str, target: u64) -> NativeAction {
    NativeAction::Go(Place::Disasm(lib.to_owned(), DisasmStart::Address(target)))
}

fn arch_label(arch: Arch) -> &'static str {
    match arch {
        Arch::Arm64 => "AArch64",
        Arch::X86_64 => "x86-64",
        Arch::X86 => "x86",
    }
}

fn start_label(start: &DisasmStart) -> String {
    match start {
        DisasmStart::Symbol(s) => clean(s, NAME_LIMIT),
        DisasmStart::Address(a) => format!("{a:#x}"),
    }
}

/// What the tab shows.
#[derive(Clone, PartialEq, Eq, Default)]
enum Shown {
    #[default]
    List,
    Lib(String, NativeViewKind),
    Disasm(String, DisasmStart),
}

/// One page of a table.
struct Table {
    lib: String,
    kind: NativeViewKind,
    from: usize,
    rows: NativeRows,
    /// Counts answers, so the filter's cache knows a new page.
    generation: u64,
}

/// The Native tab.
#[derive(Default)]
pub struct NativePane {
    list_ask: Ask,
    pub(super) libs: Option<(Vec<NativeLibRow>, Vec<String>)>,
    shown: Shown,
    table_ask: Ask,
    /// The page asked for last (kept for Retry).
    table_want: Option<(String, NativeViewKind, usize)>,
    table: Option<Table>,
    generation: u64,
    pub(super) filter: String,
    /// The filter text, the page's generation and the rows it keeps.
    filtered: Option<(String, u64, Vec<usize>)>,
    disasm_ask: Ask,
    disasm_want: Option<(String, DisasmStart)>,
    disasm: Option<(String, DisasmStart, Disasm)>,
    pub(super) address: String,
    pub(super) address_problem: Option<&'static str>,
}

impl fmt::Debug for NativePane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NativePane(libs: {:?}, table: {:?}, disasm lines: {:?}, filter: {} bytes, address: {} bytes)",
            self.libs.as_ref().map(|(l, _)| l.len()),
            self.table.as_ref().map(|t| t.rows.rows.len()),
            self.disasm.as_ref().map(|(_, _, d)| d.lines.len()),
            self.filter.len(),
            self.address.len()
        )
    }
}

impl NativePane {
    /// Asks for the library list the first time it is needed.
    pub fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.libs.is_none() && self.list_ask.idle() {
            let request = self.list_ask.begin();
            out.push(WorkbenchCommand::NativeLibs { id, request });
        }
    }

    /// The library `key` names, once the list is in.
    pub fn lib(&self, key: &str) -> Option<&NativeLibRow> {
        self.libs
            .as_ref()
            .and_then(|(libs, _)| libs.iter().find(|l| l.key == key))
    }

    fn ask_page(
        &mut self,
        id: WorkbenchId,
        lib: String,
        kind: NativeViewKind,
        from: usize,
        out: &mut Vec<WorkbenchCommand>,
    ) {
        let request = self.table_ask.begin();
        self.table_want = Some((lib.clone(), kind, from));
        out.push(WorkbenchCommand::NativeView {
            id,
            lib,
            view: kind,
            from,
            n: NATIVE_PAGE,
            request,
        });
    }

    /// Shows table `kind` of library `key` (its first page, unless that
    /// table is already shown or asked for).
    pub fn show_lib(
        &mut self,
        id: WorkbenchId,
        key: String,
        kind: NativeViewKind,
        out: &mut Vec<WorkbenchCommand>,
    ) {
        self.ensure(id, out);
        self.shown = Shown::Lib(key.clone(), kind);
        let held = self
            .table
            .as_ref()
            .is_some_and(|t| t.lib == key && t.kind == kind);
        let asked = self.table_ask.waiting()
            && self
                .table_want
                .as_ref()
                .is_some_and(|(l, k, _)| *l == key && *k == kind);
        if !held && !asked {
            self.filter.clear();
            self.ask_page(id, key, kind, 0, out);
        }
    }

    /// Shows the library list (a place of its own in the history).
    pub fn show_list(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.shown = Shown::List;
    }

    /// Shows the disassembly from `start` in library `key` (asked unless
    /// it is shown or asked for).
    pub fn show_disasm(
        &mut self,
        id: WorkbenchId,
        key: String,
        start: DisasmStart,
        out: &mut Vec<WorkbenchCommand>,
    ) {
        self.ensure(id, out);
        self.shown = Shown::Disasm(key.clone(), start.clone());
        let held = self
            .disasm
            .as_ref()
            .is_some_and(|(l, s, _)| *l == key && *s == start);
        let want = (key, start);
        let asked = self.disasm_ask.waiting() && self.disasm_want.as_ref() == Some(&want);
        if !held && !asked {
            self.ask_disasm(id, want, out);
        }
    }

    fn ask_disasm(
        &mut self,
        id: WorkbenchId,
        (lib, start): (String, DisasmStart),
        out: &mut Vec<WorkbenchCommand>,
    ) {
        let request = self.disasm_ask.begin();
        self.disasm_want = Some((lib.clone(), start.clone()));
        out.push(WorkbenchCommand::Disassemble {
            id,
            lib,
            start,
            request,
        });
    }

    /// Page `step` (-1 or 1) of the table shown.
    pub fn page(&mut self, id: WorkbenchId, step: i8, out: &mut Vec<WorkbenchCommand>) {
        let Some(t) = &self.table else {
            return;
        };
        let from = if step < 0 {
            t.from.saturating_sub(NATIVE_PAGE)
        } else {
            t.from + t.rows.rows.len()
        };
        let (lib, kind) = (t.lib.clone(), t.kind);
        self.ask_page(id, lib, kind, from, out);
    }

    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        let update = match self.list_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Native { libs, notes })) => {
                self.libs = Some((libs, notes));
                return Ok(());
            }
            Ok(_) => return Ok(()),
            Err(u) => u,
        };
        let update = match self.table_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::NativeRows(mut rows))) => {
                if let Some((lib, kind, from)) = self.table_want.clone()
                    && kind == rows.kind
                {
                    if kind == NativeViewKind::Strings {
                        rows.rows.sort_by_key(|r| r.addr);
                    }
                    self.generation += 1;
                    self.table = Some(Table {
                        lib,
                        kind,
                        from,
                        rows,
                        generation: self.generation,
                    });
                }
                return Ok(());
            }
            Ok(_) => return Ok(()),
            Err(u) => u,
        };
        match self.disasm_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Disasm(d))) => {
                if let Some((lib, start)) = self.disasm_want.clone() {
                    self.disasm = Some((lib, start, d));
                }
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(u) => Err(u),
        }
    }

    /// The indices of the shown page's rows the filter keeps (case
    /// ignored: name, detail and the address in hex).
    pub fn visible_rows(&mut self) -> Vec<usize> {
        let Some(t) = &self.table else {
            return Vec::new();
        };
        let needle = self.filter.trim().to_lowercase();
        if let Some((f, generation, rows)) = &self.filtered
            && *f == needle
            && *generation == t.generation
        {
            return rows.clone();
        }
        let rows: Vec<usize> = t
            .rows
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                needle.is_empty()
                    || r.name.to_lowercase().contains(&needle)
                    || r.detail.to_lowercase().contains(&needle)
                    || format!("{:#x}", r.addr).contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();
        self.filtered = Some((needle, t.generation, rows.clone()));
        rows
    }

    /// The library shown (a table or a disassembly).
    fn shown_lib(&self) -> Option<&str> {
        match &self.shown {
            Shown::List => None,
            Shown::Lib(key, _) | Shown::Disasm(key, _) => Some(key),
        }
    }

    /// Disassemble on a symbol row of the library shown: `None` for a row
    /// that isn't defined code, or an ARM32 library.
    pub fn disassemble_row(&self, row: &NativeRow) -> Option<NativeAction> {
        let key = self.shown_lib()?;
        if !is_code(row) || self.lib(key).is_some_and(|l| is_arm32(&l.abi)) {
            return None;
        }
        Some(NativeAction::Go(Place::Disasm(
            key.to_owned(),
            DisasmStart::Symbol(row.name.clone()),
        )))
    }

    /// Disassemble at the address typed, or why not (kept to show).
    pub fn address_action(&mut self) -> Option<NativeAction> {
        let key = self.shown_lib()?.to_owned();
        if self.lib(&key).is_some_and(|l| is_arm32(&l.abi)) {
            return None;
        }
        match parse_address(&self.address) {
            Ok(at) => {
                self.address_problem = None;
                Some(NativeAction::Go(Place::Disasm(
                    key,
                    DisasmStart::Address(at),
                )))
            }
            Err(why) => {
                self.address_problem = Some(why);
                None
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        device_abi: Option<&str>,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<NativeAction> {
        self.ensure(id, out);
        self.list_ask.status_ui(ui, "Reading the native libraries…");
        if self.list_ask.failed.is_some() && ui.button("Retry").clicked() {
            self.list_ask.clear();
        }
        self.libs.as_ref()?;
        match self.shown.clone() {
            Shown::List => self.list_ui(ui, device_abi),
            Shown::Lib(key, kind) => {
                let mut action = None;
                let Some(lib) = self.lib_or_note(ui, &key, &mut action) else {
                    return action;
                };
                let mut action = self.header_ui(ui, &lib, Some(kind), device_abi);
                if let Some(a) = self.table_ui(ui, id, &lib, kind, device_abi, out) {
                    action = Some(a);
                }
                action
            }
            Shown::Disasm(key, start) => {
                let mut action = None;
                let Some(lib) = self.lib_or_note(ui, &key, &mut action) else {
                    return action;
                };
                let mut action = self.header_ui(ui, &lib, None, device_abi);
                if let Some(a) = self.disasm_ui(ui, id, &lib, &start, device_abi, out) {
                    action = Some(a);
                }
                action
            }
        }
    }

    /// The library `key` (cloned), or a note that it isn't in the list
    /// with a link to the list (into `action`).
    fn lib_or_note(
        &self,
        ui: &mut Ui,
        key: &str,
        action: &mut Option<NativeAction>,
    ) -> Option<NativeLibRow> {
        let lib = self.lib(key).cloned();
        if lib.is_none() {
            small_note(ui, "That library isn't in this app.");
            if ui.link("All native libraries").clicked() {
                *action = Some(all_libraries_action());
            }
        }
        lib
    }

    fn list_ui(&mut self, ui: &mut Ui, device_abi: Option<&str>) -> Option<NativeAction> {
        let (libs, notes) = self.libs.as_ref()?;
        let mut action = None;
        for note in notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        if libs.is_empty() {
            small_note(ui, "This APK has no native libraries.");
            return None;
        }
        let p = palette_of(ui);
        ScrollArea::vertical()
            .id_salt("wb-native")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for lib in ordered_libs(libs, device_abi) {
                    let file = clean(&lib.file, NAME_LIMIT);
                    if lib.error.is_none() {
                        if ui.link(RichText::new(file).strong()).clicked() {
                            action = Some(NativeAction::Go(Place::Lib(
                                lib.key.clone(),
                                NativeViewKind::Exports,
                            )));
                        }
                    } else {
                        ui.label(RichText::new(file).strong());
                    }
                    ui.label(
                        RichText::new(lib_meta(lib, device_abi))
                            .small()
                            .color(p.muted),
                    );
                    match &lib.error {
                        Some(e) => {
                            ui.colored_label(p.warn_text, clean(e, NOTE_LIMIT));
                        }
                        None => {
                            let onload = if lib.jni_onload { ", JNI_OnLoad" } else { "" };
                            small_note(
                                ui,
                                &format!(
                                    "{} exports, {} imports, {} needed libraries, {} JNI functions{onload}",
                                    lib.exports, lib.imports, lib.needed, lib.jni
                                ),
                            );
                        }
                    }
                    for text in lib_flags(lib) {
                        small_note(ui, text);
                    }
                    for note in &lib.notes {
                        small_note(ui, &clean(note, NOTE_LIMIT));
                    }
                    ui.separator();
                }
            });
        action
    }

    /// The library's name, ABI and the view switch (`kind` `None` for the
    /// disassembly), and the address field.
    fn header_ui(
        &mut self,
        ui: &mut Ui,
        lib: &NativeLibRow,
        kind: Option<NativeViewKind>,
        device_abi: Option<&str>,
    ) -> Option<NativeAction> {
        let mut action = None;
        if ui.link("◀ All native libraries").clicked() {
            action = Some(all_libraries_action());
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(clean(&lib.file, NAME_LIMIT)).strong());
            ui.label(
                RichText::new(lib_meta(lib, device_abi))
                    .small()
                    .color(palette_of(ui).muted),
            );
        });
        let arm32 = is_arm32(&lib.abi);
        let last = self
            .disasm
            .as_ref()
            .filter(|(l, _, _)| *l == lib.key)
            .map(|(_, s, _)| s.clone());
        let mut disasm_reason = None;
        ui.horizontal_wrapped(|ui| {
            for k in [
                NativeViewKind::Sections,
                NativeViewKind::Symbols,
                NativeViewKind::Imports,
                NativeViewKind::Exports,
                NativeViewKind::Strings,
            ] {
                if ui
                    .selectable_label(kind == Some(k), view_label(k))
                    .clicked()
                    && kind != Some(k)
                {
                    action = Some(NativeAction::Go(Place::Lib(lib.key.clone(), k)));
                }
            }
            let enabled = kind.is_none() || (!arm32 && last.is_some());
            let clicked = ui
                .add_enabled(enabled, Button::selectable(kind.is_none(), "Disassembly"))
                .clicked();
            if clicked
                && kind.is_some()
                && let Some(start) = &last
            {
                action = Some(NativeAction::Go(Place::Disasm(
                    lib.key.clone(),
                    start.clone(),
                )));
            }
            // ARM32's reason is said once, under the address field.
            if !enabled && !arm32 {
                disasm_reason = Some(DISASM_NEEDS_START);
            }
        });
        if let Some(reason) = disasm_reason {
            small_note(ui, reason);
        }
        ui.horizontal(|ui| {
            ui.label("Disassemble at");
            ui.add_enabled(
                !arm32,
                TextEdit::singleline(&mut self.address)
                    .hint_text("0x…")
                    .desired_width(140.0),
            );
            if ui.add_enabled(!arm32, Button::new("Disassemble")).clicked()
                && let Some(a) = self.address_action()
            {
                action = Some(a);
            }
        });
        if arm32 {
            small_note(ui, ARM32_REFUSED);
        } else if let Some(why) = self.address_problem {
            small_note(ui, why);
        } else {
            small_note(ui, "The address in hex, as the tables show it.");
        }
        ui.separator();
        action
    }

    fn table_ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        lib: &NativeLibRow,
        kind: NativeViewKind,
        device_abi: Option<&str>,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<NativeAction> {
        self.table_ask.status_ui(ui, "Reading the table…");
        if self.table_ask.failed.is_some()
            && ui.button("Retry").clicked()
            && let Some((l, k, from)) = self.table_want.clone()
        {
            self.ask_page(id, l, k, from, out);
        }
        if kind == NativeViewKind::Imports && lib.plt_unreadable {
            small_note(ui, PLT_UNREADABLE);
        }
        let held = self
            .table
            .as_ref()
            .is_some_and(|t| t.lib == lib.key && t.kind == kind);
        if !held {
            return None;
        }
        let visible = self.visible_rows();
        let t = self.table.as_ref()?;
        for note in &t.rows.notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        if t.rows.truncated {
            small_note(ui, TRUNCATED);
        }
        if t.rows.unreadable {
            let reason = match kind {
                NativeViewKind::Sections => SECTIONS_UNREADABLE,
                NativeViewKind::Symbols | NativeViewKind::Exports => SYMBOLS_UNREADABLE,
                NativeViewKind::Imports => IMPORTS_UNREADABLE,
                NativeViewKind::Strings => STRINGS_UNREADABLE,
            };
            ui.colored_label(palette_of(ui).warn_text, reason);
            if kind != NativeViewKind::Imports {
                return None;
            }
        }
        if kind == NativeViewKind::Strings {
            small_note(ui, SPLIT_STRINGS);
        }
        if t.rows.total == 0 {
            if !t.rows.unreadable {
                small_note(ui, &format!("No {}.", view_label(kind).to_lowercase()));
            }
            return None;
        }
        let (from, shown, total) = (t.from, t.rows.rows.len(), t.rows.total);
        let end = (from + shown).min(total);
        let mut step = 0;
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("Rows {}–{} of {}", from + 1, end, total));
            step = step_buttons(ui, &PAGES, from > 0, end < total);
        });
        if step != 0 {
            self.page(id, step, out);
        }
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(TextEdit::singleline(&mut self.filter).desired_width(240.0));
        });
        small_note(ui, FILTER_PAGE);
        let t = self.table.as_ref()?;
        let symbols = matches!(kind, NativeViewKind::Symbols | NativeViewKind::Exports);
        let arm32 = is_arm32(&lib.abi);
        let lib_hook_reason = abi_reason(&lib.abi, device_abi);
        if symbols && let Some(reason) = &lib_hook_reason {
            small_note(ui, reason);
        }
        if visible.is_empty() {
            small_note(ui, "No row on this page matches the filter.");
            return None;
        }
        let mut action = None;
        let p = palette_of(ui);
        let row_h = ui.spacing().interact_size.y;
        let key = lib.key.clone();
        ScrollArea::both()
            .id_salt("wb-native-table")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, visible.len(), |ui, range| {
                Grid::new("wb-native-grid")
                    .striped(true)
                    .num_columns(4)
                    .show(ui, |ui| {
                        for &i in visible.get(range).unwrap_or(&[]) {
                            let Some(r) = t.rows.rows.get(i) else {
                                continue;
                            };
                            let addr = if r.addr == 0 && kind == NativeViewKind::Imports {
                                "—".to_owned()
                            } else {
                                format!("{:#x}", r.addr)
                            };
                            ui.label(RichText::new(addr).monospace());
                            let name = clean(&r.name, NAME_LIMIT);
                            let jni = symbols.then(|| jni_name(r)).flatten();
                            let onload = symbols && r.name == "JNI_OnLoad";
                            let name = RichText::new(name).monospace();
                            ui.add(
                                Label::new(if jni.is_some() || onload {
                                    name.color(p.accent).strong()
                                } else {
                                    name
                                })
                                .extend(),
                            );
                            ui.horizontal(|ui| {
                                if let Some(jni) = &jni {
                                    ui.label(
                                        RichText::new(format!("JNI {}", clean(jni, NAME_LIMIT)))
                                            .color(p.accent),
                                    );
                                }
                                if onload {
                                    ui.label(RichText::new(JNI_ONLOAD_MARK).color(p.accent));
                                }
                                let detail = if jni.is_some() {
                                    detail_head(&r.detail)
                                } else {
                                    &r.detail
                                };
                                ui.add(
                                    Label::new(
                                        RichText::new(clean(detail, LINE_LIMIT))
                                            .small()
                                            .color(p.muted),
                                    )
                                    .extend(),
                                );
                            });
                            ui.horizontal(|ui| {
                                if !symbols {
                                    return;
                                }
                                let code = is_code(r);
                                if code
                                    && ui.add_enabled(!arm32, Button::new("Disassemble")).clicked()
                                    && let Some(a) = self.disassemble_row(r)
                                {
                                    action = Some(a);
                                }
                                let hook = row_hook(&key, r);
                                match (hook, &lib_hook_reason) {
                                    (Some(a), None) if !arm32 => {
                                        if ui.button("Hook this").clicked() {
                                            action = Some(a);
                                        }
                                    }
                                    (Some(_), _) => {
                                        // The library-wide reason (ABI or
                                        // ARM32) is said once above.
                                        ui.add_enabled(false, Button::new("Hook this"));
                                    }
                                    (None, _) => {
                                        // Only a defined function with an
                                        // address is hooked; Exports says
                                        // why for its other rows.
                                        if kind == NativeViewKind::Exports {
                                            ui.add_enabled(false, Button::new("Hook this"));
                                            small_note(ui, NOT_CODE);
                                        }
                                    }
                                }
                            });
                            ui.end_row();
                        }
                    });
            });
        action
    }

    fn disasm_ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        lib: &NativeLibRow,
        start: &DisasmStart,
        device_abi: Option<&str>,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<NativeAction> {
        let mut action = None;
        let shown = self
            .disasm
            .as_ref()
            .filter(|(l, s, _)| *l == lib.key && s == start)
            .map(|(_, _, d)| d);
        let arch = shown.map(|d| arch_label(d.arch));
        let shown_start = shown.map(|d| d.start);
        ui.horizontal_wrapped(|ui| {
            let what = match arch {
                Some(a) => format!("Disassembly of {} ({a})", start_label(start)),
                None => format!("Disassembly of {}", start_label(start)),
            };
            ui.label(RichText::new(what).strong());
            if is_arm32(&lib.abi) {
                // Its reason (ARM32) is said once, in the header above.
                ui.add_enabled(false, Button::new("Hook this"));
                return;
            }
            match disasm_hook(lib, start, shown_start, device_abi) {
                Ok(a) => {
                    if ui.button("Hook this").clicked() {
                        action = Some(a);
                    }
                }
                Err(reason) => {
                    ui.add_enabled(false, Button::new("Hook this"));
                    small_note(ui, &reason);
                }
            }
        });
        if lib.plt_unreadable {
            small_note(ui, PLT_UNREADABLE);
        }
        self.disasm_ask.status_ui(ui, "Disassembling…");
        if self.disasm_ask.failed.is_some()
            && ui.button("Retry").clicked()
            && let Some(want) = self.disasm_want.clone()
        {
            self.ask_disasm(id, want, out);
        }
        let Some((_, _, d)) = self
            .disasm
            .as_ref()
            .filter(|(l, s, _)| *l == lib.key && s == start)
        else {
            return action;
        };
        for note in &d.notes {
            small_note(ui, &clean(note, NOTE_LIMIT));
        }
        let p = palette_of(ui);
        let row_h = ui.spacing().interact_size.y;
        let cut = d.cut.then(|| {
            if d.notes.iter().any(|n| n == CUT_NOTE) {
                DISASM_CUT
            } else {
                DISASM_CUT_OTHER
            }
        });
        let rows = d.lines.len() + usize::from(cut.is_some());
        ScrollArea::both()
            .id_salt("wb-native-disasm")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, rows, |ui, range| {
                for i in range {
                    let Some(line) = d.lines.get(i) else {
                        if let Some(cut) = cut {
                            ui.label(RichText::new(cut).monospace().color(p.muted));
                        }
                        continue;
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:#010x}", line.addr)).monospace());
                        ui.label(
                            RichText::new(format!("{:<24}", clean(&line.bytes, 64)))
                                .monospace()
                                .color(p.muted),
                        );
                        ui.add(
                            Label::new(RichText::new(clean(&line.text, LINE_LIMIT)).monospace())
                                .extend(),
                        );
                        let note = line.note.as_deref().map(|n| clean(n, LINE_LIMIT));
                        match (line.target, note) {
                            (Some(t), note) => {
                                let text = note.unwrap_or_else(|| format!("{t:#x}"));
                                if ui.link(RichText::new(text).monospace()).clicked() {
                                    action = Some(target_action(&lib.key, t));
                                }
                            }
                            (None, Some(note)) => {
                                ui.add(
                                    Label::new(RichText::new(note).monospace().color(p.muted))
                                        .extend(),
                                );
                            }
                            (None, None) => {}
                        }
                    });
                }
            });
        action
    }
}

/// A library's ABI (marked when it is the device's), size and APK.
fn lib_meta(lib: &NativeLibRow, device_abi: Option<&str>) -> String {
    let abi = clean(&lib.abi, 40);
    let abi = if device_abi == Some(lib.abi.as_str()) {
        format!("{abi} ({THIS_DEVICE})")
    } else {
        abi
    };
    format!(
        "{abi} · {} · {}",
        crate::model::format_bytes(lib.size),
        clean(&lib.apk, 120)
    )
}

/// What couldn't be read of a library, as reasons.
fn lib_flags(lib: &NativeLibRow) -> Vec<&'static str> {
    [
        (lib.truncated, TRUNCATED),
        (lib.sections_unreadable, SECTIONS_UNREADABLE),
        (lib.symbols_unreadable, SYMBOLS_UNREADABLE),
        (lib.plt_unreadable, PLT_UNREADABLE),
    ]
    .into_iter()
    .filter_map(|(on, text)| on.then_some(text))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::super::HOOK_MAKING;
    use super::super::code::tests::{draw, window};
    use super::super::code::{HOOK_ARM32, HOOK_OUTSIDE_CODE};
    use super::super::{TEMPLATE_COPIED, TEMPLATE_SENT, WbTab, WorkbenchAction, WorkbenchWindow};
    use super::*;
    use aemu_core::{Arch, DisasmLine, NativeRow, WorkbenchSource};
    use aemu_core::{HookRefusal, HookTemplate, UserError};

    const ID: WorkbenchId = WorkbenchId(5);
    const ARM: &str = "base.apk/lib/arm64-v8a/libnative.so";
    const X86: &str = "base.apk/lib/x86_64/libnative.so";
    const V7: &str = "base.apk/lib/armeabi-v7a/libold.so";

    fn lib(key: &str, abi: &str) -> NativeLibRow {
        NativeLibRow {
            key: key.into(),
            apk: "base.apk".into(),
            abi: abi.into(),
            file: key.rsplit('/').next().unwrap_or(key).into(),
            size: 4096,
            error: None,
            exports: 3,
            imports: 2,
            jni: 1,
            jni_onload: true,
            needed: 1,
            truncated: false,
            sections_unreadable: false,
            symbols_unreadable: false,
            plt_unreadable: false,
            notes: vec![],
        }
    }

    fn libs() -> WorkbenchUpdate {
        WorkbenchUpdate::Native {
            libs: vec![
                lib(X86, "x86_64"),
                lib(ARM, "arm64-v8a"),
                lib(V7, "armeabi-v7a"),
            ],
            notes: vec![],
        }
    }

    fn row(addr: u64, name: &str, detail: &str) -> NativeRow {
        NativeRow {
            addr,
            size: 16,
            name: name.into(),
            detail: detail.into(),
            name_cut: false,
        }
    }

    fn exports() -> Vec<NativeRow> {
        vec![
            row(
                0x1000,
                "Java_com_ex_Native_check",
                "function, global, JNI com.ex.Native.check",
            ),
            row(0x1100, "JNI_OnLoad", "function, global"),
            row(0x2000, "g_table", "object, global"),
        ]
    }

    fn rows(kind: NativeViewKind, rows: Vec<NativeRow>) -> WorkbenchUpdate {
        WorkbenchUpdate::NativeRows(NativeRows {
            kind,
            total: rows.len(),
            rows,
            unreadable: false,
            truncated: false,
            notes: vec![],
        })
    }

    fn requests(out: &[WorkbenchCommand]) -> (Option<u64>, Option<u64>, Option<u64>) {
        let mut found = (None, None, None);
        for c in out {
            match c {
                WorkbenchCommand::NativeLibs { request, .. } => found.0 = Some(*request),
                WorkbenchCommand::NativeView { request, .. } => found.1 = Some(*request),
                WorkbenchCommand::Disassemble { request, .. } => found.2 = Some(*request),
                _ => {}
            }
        }
        found
    }

    /// A pane showing `key`'s `kind` table with `table` as its rows.
    fn pane_on(key: &str, kind: NativeViewKind, table: WorkbenchUpdate) -> NativePane {
        let mut p = NativePane::default();
        let mut out = vec![];
        p.show_lib(ID, key.into(), kind, &mut out);
        let (list, view, _) = requests(&out);
        assert!(p.answer(list.expect("the list is asked"), libs()).is_ok());
        assert!(p.answer(view.expect("the table is asked"), table).is_ok());
        p
    }

    fn disasm(lines: Vec<DisasmLine>, cut: bool, notes: Vec<String>) -> WorkbenchUpdate {
        WorkbenchUpdate::Disasm(aemu_core::Disasm {
            arch: Arch::Arm64,
            start: 0x1000,
            lines,
            cut,
            notes,
            symbol_cut: false,
        })
    }

    fn line(addr: u64, text: &str, note: Option<&str>, target: Option<u64>) -> DisasmLine {
        DisasmLine {
            addr,
            bytes: "1f 20 03 d5".into(),
            text: text.into(),
            note: note.map(str::to_owned),
            target,
        }
    }

    /// A window on `source` whose device runs `abi`, showing `key`'s
    /// Exports.
    fn window_on(source: WorkbenchSource, abi: Option<&str>, key: &str) -> WorkbenchWindow {
        let mut w = window(source);
        w.set_device_abi(abi.map(str::to_owned));
        w.go(Place::Lib(key.into(), NativeViewKind::Exports));
        let (list, view, _) = requests(&w.out);
        w.out.clear();
        w.apply(ID, list.expect("list"), libs());
        w.apply(
            ID,
            view.expect("view"),
            rows(NativeViewKind::Exports, exports()),
        );
        w
    }

    fn app() -> WorkbenchSource {
        WorkbenchSource::App {
            device: "dev-1".into(),
            package: "com.ex".into(),
        }
    }

    #[test]
    fn device_abi_listed_first() {
        let mut p = NativePane::default();
        let mut out = vec![];
        p.ensure(ID, &mut out);
        let (list, _, _) = requests(&out);
        assert!(p.answer(list.expect("asked"), libs()).is_ok());
        let Some((all, _)) = &p.libs else {
            panic!("libs kept")
        };
        let order: Vec<&str> = ordered_libs(all, Some("arm64-v8a"))
            .iter()
            .map(|l| l.abi.as_str())
            .collect();
        assert_eq!(order, ["arm64-v8a", "x86_64", "armeabi-v7a"]);
        // No device: the APK's order.
        let order: Vec<&str> = ordered_libs(all, None)
            .iter()
            .map(|l| l.abi.as_str())
            .collect();
        assert_eq!(order, ["x86_64", "arm64-v8a", "armeabi-v7a"]);
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Some("arm64-v8a"), &mut vec![]);
        });
        let first = shown
            .iter()
            .position(|t| t == "libnative.so")
            .expect("listed");
        assert!(
            shown.iter().any(|t| t.contains(THIS_DEVICE)),
            "marked: {shown:?}"
        );
        let marked = shown
            .iter()
            .position(|t| t.contains(THIS_DEVICE))
            .expect("marked");
        assert!(marked > first && marked < first + 3, "{shown:?}");
        assert!(
            shown
                .iter()
                .any(|t| t.contains("3 exports, 2 imports, 1 needed libraries, 1 JNI functions")),
            "counts: {shown:?}"
        );
    }

    #[test]
    fn jni_exports_highlighted_with_decoded_name() {
        let mut p = pane_on(
            ARM,
            NativeViewKind::Exports,
            rows(NativeViewKind::Exports, exports()),
        );
        assert_eq!(
            jni_name(&exports()[0]).as_deref(),
            Some("com.ex.Native.check")
        );
        assert_eq!(jni_name(&exports()[1]), None);
        // A class name can't fake the marker: only the first ", JNI " counts.
        let tricky = row(0, "Java_x", "function, global, JNI a, JNI b.c");
        assert_eq!(jni_name(&tricky).as_deref(), Some("a, JNI b.c"));
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Some("arm64-v8a"), &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == "JNI com.ex.Native.check"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == JNI_ONLOAD_MARK), "{shown:?}");
    }

    #[test]
    fn disassemble_from_symbol_and_address() {
        let mut p = pane_on(
            ARM,
            NativeViewKind::Symbols,
            rows(NativeViewKind::Symbols, exports()),
        );
        // A function row disassembles; an object row doesn't.
        assert_eq!(
            p.disassemble_row(&exports()[0]),
            Some(NativeAction::Go(Place::Disasm(
                ARM.into(),
                DisasmStart::Symbol("Java_com_ex_Native_check".into())
            )))
        );
        assert_eq!(p.disassemble_row(&exports()[2]), None);
        // An address typed in hex, with or without 0x.
        p.address = "0x1a2C".into();
        assert_eq!(
            p.address_action(),
            Some(NativeAction::Go(Place::Disasm(
                ARM.into(),
                DisasmStart::Address(0x1a2c)
            )))
        );
        p.address = "zz".into();
        assert_eq!(p.address_action(), None);
        assert_eq!(p.address_problem, Some(NOT_AN_ADDRESS));
        assert_eq!(parse_address("1000"), Ok(0x1000));
        assert_eq!(parse_address(""), Err(TYPE_AN_ADDRESS));
        // Going there asks the core once.
        let mut w = window_on(WorkbenchSource::File("/x/a.apk".into()), None, ARM);
        w.native_action(NativeAction::Go(Place::Disasm(
            ARM.into(),
            DisasmStart::Symbol("JNI_OnLoad".into()),
        )));
        assert_eq!(w.tab(), WbTab::Native);
        let sent: Vec<_> = w
            .out
            .iter()
            .filter_map(|c| match c {
                WorkbenchCommand::Disassemble { id, lib, start, .. } => {
                    Some((WorkbenchId(id.0), lib.clone(), start.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            sent,
            [(ID, ARM.to_owned(), DisasmStart::Symbol("JNI_OnLoad".into()))]
        );
    }

    #[test]
    fn branch_target_link_navigates() {
        let mut w = window_on(WorkbenchSource::File("/x/a.apk".into()), None, ARM);
        let start = DisasmStart::Symbol("JNI_OnLoad".into());
        w.go(Place::Disasm(ARM.into(), start.clone()));
        let (_, _, d) = requests(&w.out);
        w.out.clear();
        w.apply(
            ID,
            d.expect("asked"),
            disasm(
                vec![
                    line(0x1100, "bl 0x1200", Some("<helper>"), Some(0x1200)),
                    line(0x1104, "ret", None, None),
                ],
                true,
                vec!["Cut at 64 KiB".into()],
            ),
        );
        let (shown, _) = draw(|ui| {
            let action = w.native.ui(ui, ID, None, &mut vec![]);
            assert_eq!(action, None, "nothing clicked");
        });
        assert!(shown.iter().any(|t| t == "<helper>"), "the link: {shown:?}");
        assert!(shown.iter().any(|t| t == DISASM_CUT), "{shown:?}");
        assert_eq!(
            target_action(ARM, 0x1200),
            NativeAction::Go(Place::Disasm(ARM.into(), DisasmStart::Address(0x1200)))
        );
        w.native_action(target_action(ARM, 0x1200));
        assert_eq!(
            w.nav().current(),
            Some(&Place::Disasm(ARM.into(), DisasmStart::Address(0x1200)))
        );
        assert!(w.nav().can_back());
        assert!(
            w.out.iter().any(|c| matches!(
                c,
                WorkbenchCommand::Disassemble {
                    start: DisasmStart::Address(0x1200),
                    ..
                }
            )),
            "{:?}",
            w.out
        );
        w.back();
        assert_eq!(w.nav().current(), Some(&Place::Disasm(ARM.into(), start)));
    }

    /// The `NativeHook` request the window sent last.
    fn hook_request(w: &WorkbenchWindow) -> Option<(String, u64, String, u64)> {
        w.out.iter().rev().find_map(|c| match c {
            WorkbenchCommand::NativeHook {
                lib,
                vaddr,
                label,
                request,
                ..
            } => Some((lib.clone(), *vaddr, label.clone(), *request)),
            _ => None,
        })
    }

    fn template(text: &str) -> WorkbenchUpdate {
        WorkbenchUpdate::NativeHook {
            template: Ok(HookTemplate {
                name_hint: "hook-java-com-ex-native-check".into(),
                text: text.into(),
            }),
            abi: "arm64-v8a".into(),
        }
    }

    #[test]
    fn hook_disabled_for_other_abi_with_reason() {
        let x86 = lib(X86, "x86_64");
        let reason = "This library is for x86_64; the device runs arm64-v8a";
        assert_eq!(
            native_hook_problem(&x86, Some("arm64-v8a")).as_deref(),
            Some(reason)
        );
        assert_eq!(
            native_hook_problem(&x86, None),
            None,
            "no device: nothing to compare"
        );
        let mut w = window_on(app(), Some("arm64-v8a"), X86);
        let (shown, _) = draw(|ui| {
            w.native.ui(ui, ID, Some("arm64-v8a"), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == reason), "{shown:?}");
        // Asked anyway, nothing is asked or sent and the reason is said.
        w.native_action(NativeAction::Hook {
            lib: X86.into(),
            vaddr: 0x1000,
            label: "Java_com_ex_Native_check".into(),
        });
        assert!(w.actions.is_empty());
        assert_eq!(hook_request(&w), None);
        assert_eq!(w.notice.as_deref(), Some(reason));
    }

    #[test]
    fn hook_this_produces_native_template_action() {
        let mut w = window_on(app(), Some("arm64-v8a"), ARM);
        // Every function row of the table offers Hook this, from its address.
        assert_eq!(
            row_hook(ARM, &exports()[0]),
            Some(NativeAction::Hook {
                lib: ARM.into(),
                vaddr: 0x1000,
                label: "Java_com_ex_Native_check".into(),
            })
        );
        assert_eq!(row_hook(ARM, &exports()[2]), None, "an object isn't code");
        w.native_action(row_hook(ARM, &exports()[0]).expect("a function"));
        let (lib_key, vaddr, label, request) = hook_request(&w).expect("asked of the core");
        assert_eq!(
            (lib_key.as_str(), vaddr, label.as_str()),
            (ARM, 0x1000, "Java_com_ex_Native_check")
        );
        assert_eq!(w.notice.as_deref(), Some(HOOK_MAKING));
        assert!(w.actions.is_empty(), "nothing until the core answers");
        w.apply(ID, request, template("const OFFSET = 0x1000;"));
        assert_eq!(w.notice.as_deref(), Some(TEMPLATE_SENT));
        let [
            WorkbenchAction::HookTemplate {
                name_hint,
                text,
                abi,
            },
        ] = w.actions.as_slice()
        else {
            panic!("{:?}", w.actions);
        };
        assert_eq!(name_hint, "hook-java-com-ex-native-check");
        assert_eq!(abi.as_deref(), Some("arm64-v8a"));
        assert_eq!(text, "const OFFSET = 0x1000;");
        // The disassembly header hooks the address the core answered, from
        // a symbol or an address start alike.
        let arm = lib(ARM, "arm64-v8a");
        assert_eq!(
            disasm_hook(&arm, &DisasmStart::Symbol("f".into()), Some(0x1230), None),
            Ok(NativeAction::Hook {
                lib: ARM.into(),
                vaddr: 0x1230,
                label: "f".into(),
            })
        );
        assert_eq!(
            disasm_hook(&arm, &DisasmStart::Address(0x10), Some(0x10), None),
            Ok(NativeAction::Hook {
                lib: ARM.into(),
                vaddr: 0x10,
                label: "sub_10".into(),
            })
        );
        assert_eq!(
            disasm_hook(&arm, &DisasmStart::Address(0x10), None, None),
            Err(HOOK_WAITS.to_owned())
        );
        // No device: copied.
        let mut w = window_on(WorkbenchSource::File("/x/a.apk".into()), None, ARM);
        w.native_action(row_hook(ARM, &exports()[1]).expect("a function"));
        let (.., request) = hook_request(&w).expect("asked");
        w.apply(ID, request, template("const LABEL = \"JNI_OnLoad\";"));
        assert!(w.actions.is_empty());
        assert_eq!(w.notice.as_deref(), Some(TEMPLATE_COPIED));
        assert!(
            w.clipboard
                .as_deref()
                .is_some_and(|t| t.contains(r#"const LABEL = "JNI_OnLoad";"#))
        );
        // A refusal from the core makes no template, and says why.
        w.clipboard = None;
        w.native_action(row_hook(ARM, &exports()[1]).expect("a function"));
        let (.., request) = hook_request(&w).expect("asked");
        w.apply(
            ID,
            request,
            WorkbenchUpdate::NativeHook {
                template: Err(HookRefusal::OutsideCode),
                abi: "arm64-v8a".into(),
            },
        );
        assert_eq!(w.notice.as_deref(), Some(HOOK_OUTSIDE_CODE));
        assert!(w.clipboard.is_none() && w.actions.is_empty());
        // A failure (the library couldn't be read) is said too.
        w.native_action(row_hook(ARM, &exports()[1]).expect("a function"));
        let (.., request) = hook_request(&w).expect("asked");
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Failed(UserError {
                title: "Couldn't read this library".into(),
                next_step: String::new(),
                details: String::new(),
            }),
        );
        assert_eq!(w.notice.as_deref(), Some("Couldn't read this library"));
    }

    /// The hooked address is always one the core gave (a row's or the
    /// disassembly's), never the text typed in "Disassemble at".
    #[test]
    fn offset_never_typed_by_user() {
        let mut w = window_on(app(), Some("arm64-v8a"), ARM);
        w.native.address = "0x1004".into();
        let typed = w.native.address_action().expect("a place");
        assert!(
            matches!(
                typed,
                NativeAction::Go(Place::Disasm(_, DisasmStart::Address(0x1004)))
            ),
            "typing only opens the disassembly: {typed:?}"
        );
        w.native_action(typed);
        let (.., d) = requests(&w.out);
        // The core answers the disassembly from where the function starts.
        let WorkbenchUpdate::Disasm(mut answer) = disasm(vec![], false, vec![]) else {
            unreachable!()
        };
        answer.start = 0x1000;
        w.apply(ID, d.expect("asked"), WorkbenchUpdate::Disasm(answer));
        w.out.clear();
        let arm = lib(ARM, "arm64-v8a");
        let start = DisasmStart::Address(0x1004);
        let Ok(NativeAction::Hook { vaddr, .. }) = disasm_hook(&arm, &start, Some(0x1000), None)
        else {
            panic!("hookable");
        };
        assert_eq!(
            vaddr, 0x1000,
            "the shown disassembly's start, not the typed text"
        );
        // The window sends exactly the action's address.
        w.native_action(NativeAction::Hook {
            lib: ARM.into(),
            vaddr,
            label: "sub_1000".into(),
        });
        assert_eq!(hook_request(&w).map(|h| h.1), Some(0x1000));
    }

    #[test]
    fn arm32_lib_refused_with_reason() {
        let v7 = lib(V7, "armeabi-v7a");
        assert_eq!(native_hook_problem(&v7, None).as_deref(), Some(HOOK_ARM32));
        assert_eq!(
            disasm_hook(&v7, &DisasmStart::Address(0x10), Some(0x10), None),
            Err(HOOK_ARM32.to_owned())
        );
        let mut w = window_on(app(), Some("armeabi-v7a"), V7);
        w.native_action(NativeAction::Hook {
            lib: V7.into(),
            vaddr: 0x1000,
            label: "f".into(),
        });
        assert_eq!(hook_request(&w), None);
        assert_eq!(w.notice.as_deref(), Some(HOOK_ARM32));
        // The core's refusal has its own words too.
        assert_eq!(
            super::super::code::refusal_text(HookRefusal::Arm32),
            HOOK_ARM32
        );
    }

    #[test]
    fn arm32_shows_reason() {
        assert!(is_arm32("armeabi-v7a") && is_arm32("armeabi"));
        assert!(!is_arm32("arm64-v8a") && !is_arm32("x86"));
        let mut p = pane_on(
            V7,
            NativeViewKind::Symbols,
            rows(NativeViewKind::Symbols, exports()),
        );
        assert_eq!(p.disassemble_row(&exports()[0]), None);
        p.address = "0x1000".into();
        assert_eq!(p.address_action(), None);
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Some("armeabi-v7a"), &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == aemu_core::ARM32_REFUSED),
            "{shown:?}"
        );
    }

    #[test]
    fn tables_filter_and_page() {
        let many: Vec<NativeRow> = (0..NATIVE_PAGE)
            .map(|i| row(i as u64 * 16, &format!("sym_{i}"), "function, global"))
            .collect();
        let mut p = pane_on(
            ARM,
            NativeViewKind::Symbols,
            WorkbenchUpdate::NativeRows(NativeRows {
                kind: NativeViewKind::Symbols,
                total: NATIVE_PAGE + 7,
                rows: many,
                unreadable: false,
                truncated: true,
                notes: vec!["Symbols were cut at 100000".into()],
            }),
        );
        p.filter = "SYM_12".into();
        let shown_rows = p.visible_rows();
        assert_eq!(shown_rows.len(), 1 + 10 + 100, "sym_12, sym_12x, sym_12xx");
        p.filter = "0x40".into();
        assert!(
            p.visible_rows().contains(&4),
            "addresses are filtered in hex"
        );
        p.filter.clear();
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, None, &mut vec![]);
        });
        let range = format!("Rows 1–{NATIVE_PAGE} of {}", NATIVE_PAGE + 7);
        assert!(shown.contains(&range), "{shown:?}");
        assert!(shown.iter().any(|t| t == FILTER_PAGE), "{shown:?}");
        assert!(shown.iter().any(|t| t == TRUNCATED), "{shown:?}");
        assert!(
            shown.iter().any(|t| t == "Symbols were cut at 100000"),
            "{shown:?}"
        );
        let mut out = vec![];
        p.page(ID, 1, &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [WorkbenchCommand::NativeView { from, n, view: NativeViewKind::Symbols, .. }]
                    if *from == NATIVE_PAGE && *n == NATIVE_PAGE
            ),
            "{out:?}"
        );
        // Unreadable is a reason, never an empty table.
        let mut p = pane_on(
            ARM,
            NativeViewKind::Exports,
            WorkbenchUpdate::NativeRows(NativeRows {
                kind: NativeViewKind::Exports,
                total: 0,
                rows: vec![],
                unreadable: true,
                truncated: false,
                notes: vec![],
            }),
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, None, &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == SYMBOLS_UNREADABLE), "{shown:?}");
        // Strings: sorted by address, with the split note.
        let mut p = pane_on(
            ARM,
            NativeViewKind::Strings,
            rows(
                NativeViewKind::Strings,
                vec![row(0x30, "late", ""), row(0x10, "early", "")],
            ),
        );
        assert_eq!(p.visible_rows(), [0, 1]);
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, None, &mut vec![]);
        });
        let early = shown.iter().position(|t| t == "early").expect("shown");
        let late = shown.iter().position(|t| t == "late").expect("shown");
        assert!(early < late, "{shown:?}");
        assert!(shown.iter().any(|t| t == SPLIT_STRINGS), "{shown:?}");
    }

    #[test]
    fn values_sanitized() {
        let mut hostile = lib(ARM, "arm64-v8a");
        hostile.file = "lib\u{202e}evil\u{7}.so".into();
        hostile.notes = vec!["note\u{202e}x".into()];
        hostile.plt_unreadable = true;
        let mut p = NativePane::default();
        let mut out = vec![];
        p.ensure(ID, &mut out);
        let (list, _, _) = requests(&out);
        assert!(
            p.answer(
                list.expect("asked"),
                WorkbenchUpdate::Native {
                    libs: vec![hostile],
                    notes: vec![],
                },
            )
            .is_ok()
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, None, &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "libevil\u{2407}.so"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "notex"), "{shown:?}");
        assert!(shown.iter().any(|t| t == PLT_UNREADABLE), "{shown:?}");
        assert!(!shown.iter().any(|t| t.contains('\u{202e}')), "{shown:?}");
        let mut p = pane_on(
            ARM,
            NativeViewKind::Symbols,
            rows(
                NativeViewKind::Symbols,
                vec![row(0x10, "na\u{202e}me\u{1}", "function, global")],
            ),
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, None, &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "name\u{2401}"), "{shown:?}");
        // Debug shows lengths only.
        let dbg = format!(
            "{p:?} {:?}",
            NativeAction::Hook {
                lib: ARM.into(),
                vaddr: 0x10,
                label: "secret_name".into(),
            }
        );
        assert!(
            !dbg.contains("libnative") && !dbg.contains("secret_name"),
            "{dbg}"
        );
    }

    // ---- Fix round 1 (T19 review Minors 1, 2, 5 and 6) ----

    /// A symbol whose name the reader cut is still hooked by its address;
    /// the name only labels the output.
    #[test]
    fn cut_name_still_hooked_by_address() {
        let mut cut = row(0x200, "zapq", "function, global");
        cut.name_cut = true;
        assert_eq!(
            row_hook(ARM, &cut),
            Some(NativeAction::Hook {
                lib: ARM.into(),
                vaddr: 0x200,
                label: "zapq".into(),
            })
        );
        let mut p = pane_on(
            ARM,
            NativeViewKind::Symbols,
            rows(NativeViewKind::Symbols, vec![cut]),
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Some("arm64-v8a"), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "Hook this"), "{shown:?}");
    }

    #[test]
    fn empty_device_abi_is_unknown() {
        let mut set = super::super::WorkbenchWindows::default();
        set.windows.push(super::super::Handle {
            viewport: egui::ViewportId::from_hash_of("t"),
            state: std::sync::Arc::new(std::sync::Mutex::new(window(app()))),
        });
        set.set_device_abis(|_| Some(String::new()));
        set.with(0, |w| assert_eq!(w.device_abi, None));
        set.set_device_abis(|_| Some("arm64-v8a".into()));
        set.with(0, |w| {
            assert_eq!(w.device_abi.as_deref(), Some("arm64-v8a"))
        });
    }

    #[test]
    fn arm32_reason_said_once() {
        for kind in [NativeViewKind::Symbols, NativeViewKind::Exports] {
            let mut p = pane_on(V7, kind, rows(kind, exports()));
            let (shown, _) = draw(|ui| {
                p.ui(ui, ID, Some("armeabi-v7a"), &mut vec![]);
            });
            let n = shown
                .iter()
                .filter(|t| *t == aemu_core::ARM32_REFUSED)
                .count();
            assert_eq!(n, 1, "{kind:?}: {shown:?}");
        }
        // The disassembly of an ARM32 library (the core refuses it) too.
        let mut p = NativePane::default();
        let mut out = vec![];
        p.show_disasm(ID, V7.into(), DisasmStart::Address(0x1000), &mut out);
        let (list, _, _) = requests(&out);
        assert!(p.answer(list.expect("asked"), libs()).is_ok());
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Some("armeabi-v7a"), &mut vec![]);
        });
        let n = shown
            .iter()
            .filter(|t| *t == aemu_core::ARM32_REFUSED)
            .count();
        assert_eq!(n, 1, "{shown:?}");
    }

    #[test]
    fn all_libraries_link_is_a_nav_step() {
        let mut w = window_on(WorkbenchSource::File("/x/a.apk".into()), None, ARM);
        let lib_place = Place::Lib(ARM.into(), NativeViewKind::Exports);
        assert_eq!(w.nav().current(), Some(&lib_place));
        let crumbs = w.nav().breadcrumb();
        assert_eq!(crumbs[0], (NATIVE_LIBS_LABEL.to_owned(), Place::NativeLibs));
        assert_eq!(all_libraries_action(), NativeAction::Go(Place::NativeLibs));
        w.native_action(all_libraries_action());
        assert_eq!(w.nav().current(), Some(&Place::NativeLibs));
        assert_eq!(w.tab(), WbTab::Native);
        let (shown, _) = draw(|ui| {
            w.native.ui(ui, ID, None, &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == "libold.so"),
            "the list: {shown:?}"
        );
        w.back();
        assert_eq!(w.nav().current(), Some(&lib_place));
        let (shown, _) = draw(|ui| {
            w.native.ui(ui, ID, None, &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == "Exports"),
            "the library again: {shown:?}"
        );
    }
}
