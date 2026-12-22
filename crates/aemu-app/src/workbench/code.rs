//! The workbench's Code tab (M6 decision 25): the DEX browser. Packages,
//! then a package's classes (in pages of [`CLASS_PAGE`]), then a class (its
//! header and its methods in pages of `MAX_METHODS_PER_REQUEST`) or one
//! method as Smali, Java-like or Hex (the method's code item in a hex view).
//! A class's bar and its row's right-click menu have "Edit smali…" (M7
//! F19), which the window opens in its patch pane.
//!
//! Code text is monospace, selectable and plain: the core makes it plain and
//! each line goes through `clean` again here. A line's reference
//! (`LinkTarget`) is drawn as a link: a click opens the class or method
//! (a step in the history), a string's uses, or scrolls to a label in the
//! same method; its right-click menu has Find uses and Copy. A method's
//! header has Who calls this, Hook this, Call this… and Copy as smali. Switching a
//! method between Smali, Java-like and Hex keeps the place in the code:
//! the first line shown is matched by its instruction offset (a Java-like
//! line also stands for the offset in `LineInfo::also`). Nothing is
//! hover-only; `Debug` shows lengths only.

use super::files::HexPane;
use super::nav::{self, Place};
use super::{Ask, StepReasons, step_buttons};
use crate::panels::app_report::clean;
use crate::panels::menu::{MenuLog, menu_item, small_note};
use crate::panels::patch::EDIT_SMALI;
use crate::theme::{Palette, palette_of};
use aemu_core::{
    ClassRow, CodeView, HookRefusal, LineInfo, LineMark, LinkTarget, MAX_BOOKMARK_CHARS,
    MAX_COMMENT_BYTES, MAX_METHODS_PER_REQUEST, NoteTarget, RENAMES_STOPPED, RenameTarget,
    WorkbenchCommand, WorkbenchId, WorkbenchUpdate, XrefTarget, call_this, java_method_hook,
    valid_rename, xref_target,
};
use egui::{Color32, Id, Label, Link, RichText, ScrollArea, Sense, TextEdit, Ui};
use std::fmt;

/// Classes listed per page of a package.
pub const CLASS_PAGE: usize = 2_000;
/// Characters of a code line, a name or a note shown.
const LINE_LIMIT: usize = 2_000;
const NAME_LIMIT: usize = 300;
const NOTE_LIMIT: usize = 400;
/// Bytes before a code item's first instruction (its header).
const CODE_ITEM_HEADER: u64 = 16;

pub const LINK_HELP: &str = "Click a link to open it; right-click it for Find uses and Copy.";
pub const LABEL_NO_USES: &str = "A label is a place in this method; it has no uses elsewhere";
pub const NOT_HOOKABLE: &str = "This method's name can't be made into a hook";
pub const CLINIT_NOT_HOOKABLE: &str = "A static initializer runs once, before a hook can be placed";
/// Said after Copy as smali. The copy is the smali as printed here: the
/// core makes control characters visible and leaves direction and other
/// invisible characters out, so a hostile name isn't byte for byte the
/// DEX's.
pub const COPIED_SMALI: &str =
    "Copied as smali (as printed: control characters shown as symbols, invisible ones left out)";
pub const HOOK_AMBIGUOUS: &str = "This method's name can't be hooked exactly";
pub const HOOK_TOO_LONG: &str = "A name is too long for a hook template";
/// Why a native function makes no hook template (M7 D4.2).
pub const HOOK_ARM32: &str = "ARM32 libraries aren't hooked";
pub const HOOK_UNKNOWN_ABI: &str = "Frida doesn't run this library's ABI";
pub const HOOK_ABI_MISMATCH: &str =
    "The library's code is for another ABI than its folder says, so it isn't hooked";
pub const HOOK_OUTSIDE_CODE: &str = "That address isn't code the library loads";
pub const COPIED: &str = "Copied";
/// The method header's button that makes the call template (M7 D5.2).
pub const CALL_THIS: &str = "Call this…";
pub const CONSTRUCTOR_NOT_CALLABLE: &str = "A constructor can't be called on its own";
/// Why a new name can't be saved (the core's rename rule).
pub const RENAME_RULE: &str =
    "A name starts with a letter, _ or $, then letters, digits, _ or $ (at most 128)";
pub const COMMENT_EMPTY: &str = "Write the comment first";
pub const COMMENT_TOO_LONG: &str = "A comment can be at most 4 KiB";
pub const LABEL_TOO_LONG: &str = "A bookmark label can be at most 200 characters";
/// Why "Rename…" is off on a constructor or static initializer.
pub const NOT_RENAMABLE: &str = "Constructors and static initializers keep their names";
/// Said above a print whose renames stopped at the core's work budget
/// (the print's own `RENAMES_STOPPED` line marks the place).
pub const RENAMES_STOPPED_NOTE: &str = "Renames stop part-way through this code: it is too large \
     to show them all. From the marked line on, real names are shown.";
/// Said under the notes view: what the colour means, and that note lines
/// aren't smali.
pub const NOTES_HELP: &str = "Your renames and notes are in green. Renamed lines end with the \
     real name; \"// note:\" lines are yours and are never part of the smali (Copy as smali has \
     none). Right-click a name or line to rename, comment or bookmark it.";
const CLASS_PAGES: StepReasons = StepReasons {
    back: "Previous",
    forward: "Next",
    no_back: "First page",
    no_forward: "Last page",
    neither: "All on this page",
};

/// What the Code tab asks its window to do.
#[derive(Clone, PartialEq, Eq)]
pub enum CodeAction {
    Go(Place),
    /// "Hook this" on the method with this key.
    Hook(String),
    /// "Call this…" on the method with this key.
    Call(String),
    /// Puts plain text on the clipboard and says the note.
    Copy(String, &'static str),
    /// Saves one of the user's notes (M7 F13).
    Note(NoteChange),
    /// "Edit smali…" on the class with this descriptor (M7 F19).
    EditSmali(String),
}

impl fmt::Debug for CodeAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CodeAction::Go(p) => write!(f, "Go({p:?})"),
            CodeAction::Hook(k) => write!(f, "Hook({} bytes)", k.len()),
            CodeAction::Call(k) => write!(f, "Call({} bytes)", k.len()),
            CodeAction::Copy(t, _) => write!(f, "Copy({} bytes)", t.len()),
            CodeAction::Note(n) => write!(f, "Note({n:?})"),
            CodeAction::EditSmali(c) => write!(f, "EditSmali({} bytes)", c.len()),
        }
    }
}

/// What the user's notes are put on, and the change: a new name, a comment
/// or a bookmark label, or `None` to take it off.
#[derive(Clone, PartialEq, Eq)]
pub enum NoteChange {
    Rename(RenameTarget, Option<String>),
    Comment(NoteTarget, Option<String>),
    Bookmark(NoteTarget, Option<String>),
}

impl fmt::Debug for NoteChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |t: &Option<String>| t.as_ref().map(String::len);
        match self {
            NoteChange::Rename(t, n) => write!(f, "Rename({t:?}, {:?} bytes)", len(n)),
            NoteChange::Comment(t, n) => write!(f, "Comment({t:?}, {:?} bytes)", len(n)),
            NoteChange::Bookmark(t, n) => write!(f, "Bookmark({t:?}, {:?} bytes)", len(n)),
        }
    }
}

impl NoteChange {
    /// The command that makes the change.
    pub fn command(self, id: WorkbenchId, request: u64) -> WorkbenchCommand {
        match self {
            NoteChange::Rename(target, name) => WorkbenchCommand::Rename {
                id,
                target,
                name,
                request,
            },
            NoteChange::Comment(target, text) => WorkbenchCommand::Comment {
                id,
                target,
                text,
                request,
            },
            NoteChange::Bookmark(target, label) => WorkbenchCommand::Bookmark {
                id,
                target,
                label,
                request,
            },
        }
    }
}

/// What the note editor edits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditKind {
    Rename(RenameTarget),
    Comment(NoteTarget),
    Bookmark(NoteTarget),
}

/// The note editor above the code: what it edits, its text and its target
/// as a plain name.
struct NoteEditor {
    kind: EditKind,
    text: String,
    what: String,
}

/// The colour of the user's own additions: renamed lines and notes.
pub fn user_colour(p: &Palette) -> Color32 {
    p.ok_text
}

/// Why `text` can't be saved for `kind`, if it can't.
pub fn save_problem(kind: &EditKind, text: &str) -> Option<&'static str> {
    match kind {
        EditKind::Rename(_) => (!valid_rename(text)).then_some(RENAME_RULE),
        EditKind::Comment(_) if text.trim().is_empty() => Some(COMMENT_EMPTY),
        EditKind::Comment(_) => (text.len() > MAX_COMMENT_BYTES).then_some(COMMENT_TOO_LONG),
        EditKind::Bookmark(_) => {
            (text.chars().count() > MAX_BOOKMARK_CHARS).then_some(LABEL_TOO_LONG)
        }
    }
}

/// Why a member can't be renamed (constructors and static initializers).
fn rename_problem(t: &RenameTarget) -> Option<&'static str> {
    match t {
        RenameTarget::Method(k) if k.contains("-><") => Some(NOT_RENAMABLE),
        _ => None,
    }
}

/// The plain name of a rename target (what the editor names).
fn rename_name(t: &RenameTarget) -> String {
    match t {
        RenameTarget::Class(k) => clean(&nav::class_parts(k).1, NAME_LIMIT),
        RenameTarget::Method(k) => method_label(k),
        RenameTarget::Field(k) => {
            let (class, rest) = k.split_once("->").unwrap_or((k, ""));
            let name = rest.split(':').next().unwrap_or(rest);
            clean(&format!("{}.{name}", nav::class_parts(class).1), NAME_LIMIT)
        }
    }
}

/// The real name a rename starts from: a class's simple name, a member's
/// name.
fn real_name(t: &RenameTarget) -> String {
    let name = match t {
        RenameTarget::Class(k) => nav::class_parts(k).1,
        RenameTarget::Method(k) | RenameTarget::Field(k) => {
            let rest = k.split_once("->").map_or(k.as_str(), |(_, r)| r);
            rest.split(['(', ':']).next().unwrap_or(rest).to_owned()
        }
    };
    clean(&name, NAME_LIMIT)
}

/// What a link may be renamed as: a class of the app (an array's element
/// class), a method or a field.
fn link_rename(link: &LinkTarget) -> Option<RenameTarget> {
    match link {
        LinkTarget::Class(k) => class_of(k).map(RenameTarget::Class),
        LinkTarget::Method(k) => Some(RenameTarget::Method(k.clone())),
        LinkTarget::Field(k) => Some(RenameTarget::Field(k.clone())),
        LinkTarget::Str(_) | LinkTarget::Label(_) => None,
    }
}

/// The key of the method line `i` is in: its own header's link (the line
/// of that method with a method link and no offset).
fn method_key_of(info: &[LineInfo], i: usize) -> Option<String> {
    let pos = info.get(i)?.method?;
    info.get(..=i)?.iter().rev().find_map(|l| match &l.link {
        Some(LinkTarget::Method(k)) if l.method == Some(pos) && l.offset.is_none() => {
            Some(k.clone())
        }
        _ => None,
    })
}

/// Packages with their class counts.
type Packages = Vec<(String, u32)>;

/// One page of a package's classes.
struct ClassPage {
    package: String,
    from: usize,
    rows: Vec<ClassRow>,
}

/// Code asked for: the place, how it is shown, the class's first method
/// and the instruction offset to scroll to once it comes (a method view
/// matches any of its lines; a class view the method at `method`).
#[derive(Clone, PartialEq, Eq)]
struct Asked {
    place: Place,
    view: CodeView,
    page: usize,
    anchor: Option<Anchor>,
}

/// A place in printed code: a method (its position in the class) and an
/// instruction offset in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub method: Option<usize>,
    pub offset: Option<u32>,
}

/// Code shown: what was asked and its plain lines with their infos (no
/// lines for a method's hex view).
struct Shown {
    asked: Asked,
    lines: Vec<String>,
    info: Vec<LineInfo>,
    more: bool,
    /// A method's smali as the core printed it (within its
    /// `MAX_SMALI_BYTES`), for Copy as smali; kept only for that view and
    /// only when the user's notes changed nothing in it (then it is the
    /// plain print).
    smali: Option<String>,
    /// Each line's mark from the user's notes (M7 F13).
    marks: Vec<Option<LineMark>>,
    /// The print's renames stopped at the core's work budget.
    stopped: bool,
}

/// The Code tab.
pub struct CodePane {
    id: Option<WorkbenchId>,
    pub(super) packages_ask: Ask,
    packages: Option<(Packages, Vec<String>)>,
    pub(super) classes_ask: Ask,
    classes: Option<ClassPage>,
    asked_classes: Option<(String, usize)>,
    pub(super) code_ask: Ask,
    asked: Option<Asked>,
    shown: Option<Shown>,
    /// How a class is shown (Smali or Java-like).
    class_view: CodeView,
    /// A row to scroll to in the next pass, and the first row shown last.
    pub(super) scroll_row: Option<usize>,
    pub(super) top_row: usize,
    /// A method's hex view.
    hex: Option<HexPane>,
    /// "Copy as smali" of a method shown Java-like waits for this.
    copy_ask: Ask,
    /// The method whose smali the copy waits for (asked again by Retry).
    copy_key: Option<String>,
    /// The note editor, while one is open.
    editor: Option<NoteEditor>,
    /// The APK's bookmarked targets (the window keeps them current).
    pub(super) bookmarked: Vec<NoteTarget>,
}

impl Default for CodePane {
    fn default() -> Self {
        CodePane {
            id: None,
            packages_ask: Ask::default(),
            packages: None,
            classes_ask: Ask::default(),
            classes: None,
            asked_classes: None,
            code_ask: Ask::default(),
            asked: None,
            shown: None,
            class_view: CodeView::Smali,
            scroll_row: None,
            top_row: 0,
            hex: None,
            copy_ask: Ask::default(),
            copy_key: None,
            editor: None,
            bookmarked: Vec::new(),
        }
    }
}

impl fmt::Debug for CodePane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CodePane(packages: {:?}, classes: {:?}, shown: {:?} lines, {:?})",
            self.packages.as_ref().map(|(p, _)| p.len()),
            self.classes.as_ref().map(|c| c.rows.len()),
            self.shown.as_ref().map(|s| s.lines.len()),
            self.hex
        )
    }
}

/// The row that shows `anchor`: the first line of its method (any method
/// when it names none) at its offset, or that also stands for it (a folded
/// `move-result` or `<init>`); else the first line past the offset; else
/// the method's first line.
pub fn row_for(info: &[LineInfo], anchor: Anchor) -> Option<usize> {
    let in_method = |l: &LineInfo| anchor.method.is_none() || l.method == anchor.method;
    let Some(off) = anchor.offset else {
        return info
            .iter()
            .position(|l| anchor.method.is_some() && in_method(l));
    };
    info.iter()
        .position(|l| in_method(l) && (l.offset == Some(off) || l.also == Some(off)))
        .or_else(|| {
            info.iter()
                .position(|l| in_method(l) && l.offset.is_some_and(|o| o > off))
        })
        .or_else(|| {
            info.iter()
                .position(|l| anchor.method.is_some() && in_method(l))
        })
}

/// The part of `line` the link is drawn on: the reference's text where it
/// is found in the line, else the line without its indent.
pub fn link_span(line: &str, link: &LinkTarget) -> std::ops::Range<usize> {
    let start = line.len() - line.trim_start().len();
    let whole = start..line.trim_end().len().max(start);
    let found = |needle: &str| {
        (!needle.is_empty())
            .then(|| line.rfind(needle).map(|at| at..at + needle.len()))
            .flatten()
    };
    let span = match link {
        LinkTarget::Class(k) | LinkTarget::Method(k) | LinkTarget::Field(k) => found(k),
        LinkTarget::Str(_) => match (line.find('"'), line.rfind('"')) {
            (Some(a), Some(b)) if b > a => Some(a..b + 1),
            _ => None,
        },
        LinkTarget::Label(_) => line
            .rfind(':')
            .filter(|at| *at >= start)
            .map(|at| at..line.trim_end().len().max(at)),
    };
    span.filter(|r| line.get(r.clone()).is_some())
        .unwrap_or(whole)
}

/// The class a type descriptor names (an array's element class), if any.
fn class_of(descriptor: &str) -> Option<String> {
    let base = descriptor.trim_start_matches('[');
    (base.starts_with('L') && base.ends_with(';') && base.len() > 2).then(|| base.to_owned())
}

/// Why "Hook this" can't make a template of method `key`.
pub fn hook_problem(key: &str) -> Option<&'static str> {
    java_method_hook(key).err().map(refusal_text)
}

/// Why the core made no template, in the words shown.
pub fn refusal_text(r: HookRefusal) -> &'static str {
    match r {
        HookRefusal::Malformed => NOT_HOOKABLE,
        HookRefusal::Ambiguous => HOOK_AMBIGUOUS,
        HookRefusal::TooLong => HOOK_TOO_LONG,
        HookRefusal::StaticInitializer => CLINIT_NOT_HOOKABLE,
        HookRefusal::Constructor => CONSTRUCTOR_NOT_CALLABLE,
        HookRefusal::Arm32 => HOOK_ARM32,
        HookRefusal::UnknownAbi => HOOK_UNKNOWN_ABI,
        HookRefusal::AbiMismatch => HOOK_ABI_MISMATCH,
        HookRefusal::OutsideCode => HOOK_OUTSIDE_CODE,
    }
}

/// Why "Call this…" can't make a template of method `key`.
pub fn call_problem(key: &str) -> Option<&'static str> {
    call_this(key).err().map(refusal_text)
}

impl CodePane {
    /// Asks for the packages the first time the tab shows.
    pub fn ensure(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.packages.is_none() && self.packages_ask.idle() {
            let request = self.packages_ask.begin();
            out.push(WorkbenchCommand::Packages { id, request });
        }
    }

    /// Shows package `package`'s classes (its first page).
    pub fn package(&mut self, id: WorkbenchId, package: String, out: &mut Vec<WorkbenchCommand>) {
        self.ensure(id, out);
        self.shown = None;
        self.asked = None;
        self.code_ask = Ask::default();
        if self.classes.as_ref().is_some_and(|c| c.package == package)
            || self
                .asked_classes
                .as_ref()
                .is_some_and(|(p, _)| *p == package && self.classes_ask.waiting())
        {
            return;
        }
        self.ask_classes(id, package, 0, out);
    }

    fn ask_classes(
        &mut self,
        id: WorkbenchId,
        package: String,
        from: usize,
        out: &mut Vec<WorkbenchCommand>,
    ) {
        let request = self.classes_ask.begin();
        self.asked_classes = Some((package.clone(), from));
        out.push(WorkbenchCommand::Classes {
            id,
            package,
            from,
            n: CLASS_PAGE,
            request,
        });
    }

    /// The package whose classes are listed (or asked for).
    fn package_shown(&self) -> Option<&str> {
        self.classes
            .as_ref()
            .map(|c| c.package.as_str())
            .or(self.asked_classes.as_ref().map(|(p, _)| p.as_str()))
    }

    /// The method shown (its key and view), if a method is.
    pub fn method_shown(&self) -> Option<(&str, CodeView)> {
        match &self.shown.as_ref()?.asked.place {
            Place::Method(k, v) => Some((k.as_str(), *v)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub fn lines(&self) -> &[String] {
        self.shown.as_ref().map_or(&[], |s| s.lines.as_slice())
    }

    /// Opens a class or method (a class from its first page).
    pub fn open(&mut self, id: WorkbenchId, place: Place, out: &mut Vec<WorkbenchCommand>) {
        let view = match &place {
            Place::Class(_) => self.class_view,
            Place::Method(_, v) => *v,
            _ => return,
        };
        let anchor = self.keep_anchor(&place);
        self.ask_code(
            id,
            Asked {
                place,
                view,
                page: 0,
                anchor,
            },
            out,
        );
    }

    /// Asks for `asked` unless it is shown or on its way (an anchor then
    /// applies to it).
    fn ask_code(&mut self, id: WorkbenchId, asked: Asked, out: &mut Vec<WorkbenchCommand>) {
        self.id = Some(id);
        let same =
            |a: &Asked| a.place == asked.place && a.view == asked.view && a.page == asked.page;
        if let Some(s) = &self.shown
            && same(&s.asked)
            && !self.code_ask.waiting()
        {
            self.asked = None;
            self.code_ask = Ask::default();
            if let Some(anchor) = asked.anchor {
                self.scroll_to(anchor);
            }
            return;
        }
        if let Some(a) = &mut self.asked
            && same(a)
            && self.code_ask.waiting()
        {
            if asked.anchor.is_some() {
                a.anchor = asked.anchor;
            }
            return;
        }
        let request = self.code_ask.begin();
        out.push(command(id, &asked, request));
        self.asked = Some(asked);
    }

    /// Scrolls the code shown to `anchor`, or once the code asked for comes.
    pub fn scroll_to(&mut self, anchor: Anchor) {
        if let Some(a) = &mut self.asked
            && self.code_ask.waiting()
        {
            a.anchor = Some(anchor);
            return;
        }
        if let Some(s) = &self.shown {
            match s.asked.view {
                CodeView::Hex => {}
                _ => self.scroll_row = row_for(&s.info, anchor),
            }
        }
    }

    /// Where the code shown is, kept for `place` when it shows the same
    /// method (or class) another way: the first line shown with an offset
    /// (or a method) from the top row on.
    fn keep_anchor(&self, place: &Place) -> Option<Anchor> {
        let s = self.shown.as_ref()?;
        let same = match (&s.asked.place, place) {
            (Place::Method(a, _), Place::Method(b, _)) => a == b,
            (Place::Class(a), Place::Class(b)) => a == b,
            _ => false,
        };
        if !same {
            return None;
        }
        let at = s.info.get(self.top_row..)?;
        let line = at.iter().find(|l| l.offset.is_some()).or(at.first())?;
        Some(Anchor {
            method: line.method,
            offset: line.offset,
        })
    }

    /// A class page (its first method) or another class view.
    fn class_again(&mut self, page: usize, view: CodeView, out: &mut Vec<WorkbenchCommand>) {
        let (Some(id), Some(s)) = (self.id, &self.shown) else {
            return;
        };
        let place = s.asked.place.clone();
        self.class_view = view;
        let anchor = if page == s.asked.page {
            self.keep_anchor(&place)
        } else {
            None
        };
        self.ask_code(
            id,
            Asked {
                place,
                view,
                page,
                anchor,
            },
            out,
        );
    }

    /// An answer for this tab (with something for the window to do), or
    /// the update back.
    pub fn answer(
        &mut self,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<Option<CodeAction>, WorkbenchUpdate> {
        let update = match &mut self.hex {
            Some(h) => match h.answer(request, update) {
                Ok(()) => return Ok(None),
                Err(u) => u,
            },
            None => update,
        };
        let update = match self.packages_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Packages { packages, notes })) => {
                self.packages = Some((packages, notes));
                return Ok(None);
            }
            Ok(_) => return Ok(None),
            Err(u) => u,
        };
        let update = match self.classes_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Classes(rows))) => {
                if let Some((package, from)) = self.asked_classes.take() {
                    self.classes = Some(ClassPage {
                        package,
                        from,
                        rows,
                    });
                }
                return Ok(None);
            }
            Ok(_) => return Ok(None),
            Err(u) => u,
        };
        let update = match self.copy_ask.take(request, update) {
            Ok(Some(WorkbenchUpdate::Code(text))) => {
                self.copy_key = None;
                return Ok(Some(CodeAction::Copy(text.text, COPIED_SMALI)));
            }
            Ok(_) => return Ok(None),
            Err(u) => u,
        };
        match self.code_ask.take(request, update)? {
            Some(WorkbenchUpdate::Code(text)) => {
                if let Some(asked) = self.asked.take() {
                    let lines = text.text.lines().map(|l| clean(l, LINE_LIMIT)).collect();
                    self.scroll_row = asked.anchor.and_then(|a| row_for(&text.lines, a));
                    if self.scroll_row.is_none() {
                        self.scroll_row = Some(0);
                    }
                    let mut marks = vec![None; text.lines.len()];
                    for (n, m) in &text.marks {
                        if let Some(slot) = marks.get_mut(*n) {
                            *slot = Some(*m);
                        }
                    }
                    let stopped = text.text.lines().any(|l| l == RENAMES_STOPPED);
                    // Only a print the notes changed nothing in is the
                    // plain one Copy as smali may use.
                    let smali = (matches!(asked.place, Place::Method(_, CodeView::Smali))
                        && text.marks.is_empty())
                    .then_some(text.text);
                    self.shown = Some(Shown {
                        asked,
                        lines,
                        info: text.lines,
                        more: text.more_methods,
                        smali,
                        marks,
                        stopped,
                    });
                }
                Ok(None)
            }
            Some(WorkbenchUpdate::CodeAt { file, offset, .. }) => {
                if let (Some(asked), Some(id)) = (self.asked.take(), self.id) {
                    let units = asked.anchor.and_then(|a| a.offset).unwrap_or(0);
                    let at = offset
                        .saturating_add(CODE_ITEM_HEADER)
                        .saturating_add(u64::from(units).saturating_mul(2));
                    let label = match &asked.place {
                        Place::Method(key, _) => method_label(key),
                        _ => String::new(),
                    };
                    self.hex
                        .get_or_insert_with(|| HexPane::new(id))
                        .open(file, at, label);
                    self.shown = Some(Shown {
                        asked,
                        lines: Vec::new(),
                        info: Vec::new(),
                        more: false,
                        smali: None,
                        marks: Vec::new(),
                        stopped: false,
                    });
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// The hex view's commands.
    pub fn take_commands(&mut self) -> Vec<WorkbenchCommand> {
        self.hex
            .as_mut()
            .map_or_else(Vec::new, HexPane::take_commands)
    }

    pub fn release_keys(&mut self) {
        if let Some(h) = &mut self.hex {
            h.release_keys();
        }
    }

    /// The method hex view, if a method was shown in hex.
    #[cfg(test)]
    pub fn hex(&self) -> Option<&HexPane> {
        self.hex.as_ref()
    }

    /// A click on line `i`'s link: where it leads (a label scrolls here).
    pub fn click_line(&mut self, i: usize) -> Option<CodeAction> {
        let s = self.shown.as_ref()?;
        let line = s.info.get(i)?;
        let view = match s.asked.view {
            CodeView::JavaLike => CodeView::JavaLike,
            _ => CodeView::Smali,
        };
        match line.link.as_ref()? {
            LinkTarget::Class(k) => Some(CodeAction::Go(match class_of(k) {
                Some(class) => Place::Class(class),
                None => Place::Xrefs(XrefTarget::Class(k.clone())),
            })),
            LinkTarget::Method(k) => Some(CodeAction::Go(Place::Method(k.clone(), view))),
            LinkTarget::Field(k) => {
                let class = k.split_once("->").map_or(k.as_str(), |(c, _)| c);
                Some(CodeAction::Go(match class_of(class) {
                    Some(class) => Place::Class(class),
                    None => Place::Xrefs(XrefTarget::Field(k.clone())),
                }))
            }
            LinkTarget::Str(s) => Some(CodeAction::Go(Place::Xrefs(XrefTarget::Str(s.clone())))),
            LinkTarget::Label(off) => {
                let anchor = Anchor {
                    method: line.method,
                    offset: Some(*off),
                };
                self.scroll_row = row_for(&s.info, anchor);
                None
            }
        }
    }

    /// "Who calls this" on the method shown.
    pub fn who_calls(&self) -> Option<CodeAction> {
        let (key, _) = self.method_shown()?;
        Some(CodeAction::Go(Place::Xrefs(XrefTarget::Method(
            key.to_owned(),
        ))))
    }

    /// "Hook this" on the method shown.
    pub fn hook_this(&self) -> Option<CodeAction> {
        let (key, _) = self.method_shown()?;
        Some(CodeAction::Hook(key.to_owned()))
    }

    /// "Call this…" on the method shown.
    pub fn call_this(&self) -> Option<CodeAction> {
        let (key, _) = self.method_shown()?;
        Some(CodeAction::Call(key.to_owned()))
    }

    /// "Copy as smali" on the method shown: its lines, or (shown otherwise)
    /// its smali asked for and copied when it comes.
    pub fn copy_as_smali(&mut self, out: &mut Vec<WorkbenchCommand>) -> Option<CodeAction> {
        let s = self.shown.as_ref()?;
        let Place::Method(key, view) = &s.asked.place else {
            return None;
        };
        if let (CodeView::Smali, Some(text)) = (view, &s.smali) {
            return Some(CodeAction::Copy(text.clone(), COPIED_SMALI));
        }
        let key = key.clone();
        self.ask_copy(key, out);
        None
    }

    /// Asks for method `key`'s smali, to copy when it comes.
    fn ask_copy(&mut self, key: String, out: &mut Vec<WorkbenchCommand>) {
        let Some(id) = self.id else {
            return;
        };
        let request = self.copy_ask.begin();
        out.push(WorkbenchCommand::MethodView {
            id,
            method: key.clone(),
            view: CodeView::Smali,
            notes: false,
            request,
        });
        self.copy_key = Some(key);
    }

    /// Asks again for the code shown (the user's notes changed), keeping
    /// the place in it.
    pub fn refresh(&mut self, out: &mut Vec<WorkbenchCommand>) {
        let Some(id) = self.id else {
            return;
        };
        // Code on its way was printed before the change: asked again too.
        let asked = match (&self.asked, &self.shown) {
            (Some(a), _) if self.code_ask.waiting() => a.clone(),
            (_, Some(s)) => Asked {
                anchor: self.keep_anchor(&s.asked.place),
                ..s.asked.clone()
            },
            _ => return,
        };
        if asked.view == CodeView::Hex {
            return;
        }
        let request = self.code_ask.begin();
        out.push(command(id, &asked, request));
        self.asked = Some(asked);
    }

    /// Opens the note editor on `kind`, its text `text` to start from.
    pub fn edit(&mut self, kind: EditKind, text: &str) {
        let what = match &kind {
            EditKind::Rename(t) => format!("Rename {}", rename_name(t)),
            EditKind::Comment(t) => format!("Comment on {}", nav::target_name(t)),
            EditKind::Bookmark(t) => format!("Bookmark {}", nav::target_name(t)),
        };
        self.editor = Some(NoteEditor {
            kind,
            text: text.to_owned(),
            what,
        });
    }

    #[cfg(test)]
    pub fn set_edit_text(&mut self, text: &str) {
        if let Some(e) = &mut self.editor {
            e.text = text.to_owned();
        }
    }

    /// Save in the note editor: the change (the editor closes), or why it
    /// can't be saved (it stays open).
    pub fn save_edit(&mut self) -> Result<CodeAction, &'static str> {
        let Some(e) = &self.editor else {
            return Err(COMMENT_EMPTY);
        };
        if let Some(reason) = save_problem(&e.kind, &e.text) {
            return Err(reason);
        }
        let e = self.editor.take().ok_or(COMMENT_EMPTY)?;
        let text = Some(e.text);
        Ok(CodeAction::Note(match e.kind {
            EditKind::Rename(t) => NoteChange::Rename(t, text),
            EditKind::Comment(t) => NoteChange::Comment(t, text),
            EditKind::Bookmark(t) => NoteChange::Bookmark(t, text.map(|l| l.trim().to_owned())),
        }))
    }

    /// The editor's Remove: the rename, comment or bookmark taken off.
    pub fn remove_edit(&mut self) -> Option<CodeAction> {
        let e = self.editor.take()?;
        Some(CodeAction::Note(match e.kind {
            EditKind::Rename(t) => NoteChange::Rename(t, None),
            EditKind::Comment(t) => NoteChange::Comment(t, None),
            EditKind::Bookmark(t) => NoteChange::Bookmark(t, None),
        }))
    }

    /// Retries what failed (each list or the code).
    pub fn retry_failed(&mut self, id: WorkbenchId, out: &mut Vec<WorkbenchCommand>) {
        if self.packages_ask.failed.is_some() {
            self.packages_ask.clear();
            self.ensure(id, out);
        }
        if self.classes_ask.failed.is_some() {
            self.classes_ask.clear();
            if let Some((package, from)) = self.asked_classes.clone() {
                self.ask_classes(id, package, from, out);
            }
        }
        if self.code_ask.failed.is_some() {
            self.code_ask.clear();
            if let Some(asked) = self.asked.take() {
                self.ask_code(id, asked, out);
            }
        }
        if self.copy_ask.failed.is_some() {
            self.copy_ask.clear();
            if let Some(key) = self.copy_key.take() {
                self.ask_copy(key, out);
            }
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        hex_id: Id,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<CodeAction> {
        self.id = Some(id);
        self.ensure(id, out);
        self.packages_ask.status_ui(ui, "Reading the classes…");
        self.classes_ask.status_ui(ui, "Listing the classes…");
        self.code_ask.status_ui(ui, "Printing the code…");
        self.copy_ask.status_ui(ui, "Printing the smali to copy…");
        let failed = [
            &self.packages_ask,
            &self.classes_ask,
            &self.code_ask,
            &self.copy_ask,
        ]
        .iter()
        .any(|a| a.failed.is_some());
        if failed && ui.button("Retry").clicked() {
            self.retry_failed(id, out);
        }
        if let Some((_, notes)) = &self.packages {
            for note in notes {
                small_note(ui, &clean(note, NOTE_LIMIT));
            }
        }
        if self.shown.is_some() {
            return self.code_ui(ui, hex_id, out);
        }
        self.lists_ui(ui, id, out)
    }

    fn lists_ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<CodeAction> {
        let Some((packages, _)) = &self.packages else {
            return None;
        };
        if packages.is_empty() {
            small_note(ui, "No classes were found in this APK's DEX files.");
            return None;
        }
        let mut go = None;
        let mut page = 0;
        let chosen_pkg = self.package_shown().map(str::to_owned);
        ui.columns(2, |cols| {
            let [left, right] = cols else {
                return;
            };
            let row_h = left.spacing().interact_size.y;
            ScrollArea::vertical()
                .id_salt("wb-packages")
                .auto_shrink([false, false])
                .show_rows(left, row_h, packages.len(), |ui, range| {
                    for (pkg, count) in packages.get(range).unwrap_or(&[]) {
                        let chosen = chosen_pkg.as_deref() == Some(pkg.as_str());
                        let text = format!("{} ({count})", nav::package_label(pkg));
                        if ui.selectable_label(chosen, text).clicked() {
                            go = Some(CodeAction::Go(Place::Package(pkg.clone())));
                        }
                    }
                });
            let Some(c) = &self.classes else {
                small_note(right, "Choose a package to list its classes.");
                return;
            };
            let total = packages
                .iter()
                .find(|(p, _)| *p == c.package)
                .map_or(c.rows.len(), |(_, n)| *n as usize);
            if c.rows.is_empty() {
                small_note(right, "No classes on this page.");
            } else {
                let end = c.from + c.rows.len();
                right.horizontal_wrapped(|ui| {
                    ui.label(format!(
                        "Classes {}–{end} of {}",
                        c.from + 1,
                        total.max(end)
                    ));
                    page = step_buttons(ui, &CLASS_PAGES, c.from > 0, end < total);
                });
            }
            let row_h = right.spacing().interact_size.y;
            ScrollArea::vertical()
                .id_salt("wb-classes")
                .auto_shrink([false, false])
                .show_rows(right, row_h, c.rows.len(), |ui, range| {
                    for row in c.rows.get(range).unwrap_or(&[]) {
                        let mut text = clean(&row.name, NAME_LIMIT);
                        if !row.complete {
                            text.push_str(" (partly unreadable)");
                        }
                        let r = ui.selectable_label(false, text);
                        if r.clicked() {
                            go = Some(CodeAction::Go(Place::Class(row.key.clone())));
                        }
                        r.context_menu(|ui| {
                            if ui.button(EDIT_SMALI).clicked() {
                                go = Some(CodeAction::EditSmali(row.key.clone()));
                                ui.close();
                            }
                        });
                    }
                });
        });
        if page != 0 {
            self.classes_page(id, page > 0, out);
        }
        go
    }

    /// Asks for the next or previous page of the package's classes.
    pub fn classes_page(
        &mut self,
        id: WorkbenchId,
        forward: bool,
        out: &mut Vec<WorkbenchCommand>,
    ) {
        let Some(c) = &self.classes else {
            return;
        };
        let from = if forward {
            c.from.saturating_add(c.rows.len())
        } else {
            c.from.saturating_sub(CLASS_PAGE)
        };
        let package = c.package.clone();
        self.ask_classes(id, package, from, out);
    }

    /// Asks for the next or previous class page of the class shown.
    pub fn class_page(&mut self, forward: bool, out: &mut Vec<WorkbenchCommand>) {
        let Some(s) = &self.shown else {
            return;
        };
        if !matches!(s.asked.place, Place::Class(_)) {
            return;
        }
        let page = if forward {
            s.asked.page.saturating_add(MAX_METHODS_PER_REQUEST)
        } else {
            s.asked.page.saturating_sub(MAX_METHODS_PER_REQUEST)
        };
        let view = s.asked.view;
        self.class_again(page, view, out);
    }

    /// Shows the class in another way (Smali or Java-like), keeping its
    /// place.
    pub fn class_view_as(&mut self, view: CodeView, out: &mut Vec<WorkbenchCommand>) {
        let Some(s) = &self.shown else {
            return;
        };
        if !matches!(s.asked.place, Place::Class(_)) || s.asked.view == view {
            return;
        }
        let page = s.asked.page;
        self.class_again(page, view, out);
    }

    fn code_ui(
        &mut self,
        ui: &mut Ui,
        hex_id: Id,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<CodeAction> {
        let mut action = None;
        let Some(s) = &self.shown else {
            return None;
        };
        let asked = s.asked.clone();
        let more = s.more;
        let stopped = s.stopped;
        let mut edit = None;
        match &asked.place {
            Place::Method(key, view) => {
                ui.horizontal_wrapped(|ui| {
                    for (v, label) in [
                        (CodeView::Smali, "Smali"),
                        (CodeView::JavaLike, "Java-like"),
                        (CodeView::Hex, "Hex"),
                    ] {
                        if ui.selectable_label(*view == v, label).clicked() && *view != v {
                            action = Some(CodeAction::Go(Place::Method(key.clone(), v)));
                        }
                    }
                    ui.separator();
                    if ui.button("Who calls this").clicked() {
                        action = self.who_calls();
                    }
                    match hook_problem(key) {
                        None => {
                            if ui.button("Hook this").clicked() {
                                action = self.hook_this();
                            }
                        }
                        Some(reason) => {
                            ui.add_enabled(false, egui::Button::new("Hook this"));
                            small_note(ui, reason);
                        }
                    }
                    match call_problem(key) {
                        None => {
                            if ui.button(CALL_THIS).clicked() {
                                action = self.call_this();
                            }
                        }
                        Some(reason) => {
                            ui.add_enabled(false, egui::Button::new(CALL_THIS));
                            small_note(ui, reason);
                        }
                    }
                    if ui.button("Copy as smali").clicked()
                        && let Some(a) = self.copy_as_smali(out)
                    {
                        action = Some(a);
                    }
                });
                if *view != CodeView::Hex {
                    let rename = RenameTarget::Method(key.clone());
                    let note = NoteTarget::Method(key.clone());
                    let bookmarked = self.bookmarked.contains(&note);
                    if let Some(e) = notes_bar(ui, rename, note, bookmarked) {
                        edit = Some(e);
                    }
                }
                if *view == CodeView::Hex {
                    small_note(
                        ui,
                        "The method's code item: a 16-byte header, then its instructions.",
                    );
                    if let Some(h) = &mut self.hex {
                        h.ui(ui, hex_id);
                    }
                    return action;
                }
            }
            Place::Class(class) => {
                let mut view_to = None;
                let mut step = 0;
                ui.horizontal_wrapped(|ui| {
                    for (v, label) in [
                        (CodeView::Smali, "Smali"),
                        (CodeView::JavaLike, "Java-like"),
                    ] {
                        if ui.selectable_label(asked.view == v, label).clicked() {
                            view_to = Some(v);
                        }
                    }
                    ui.separator();
                    ui.label(format!(
                        "Methods from {} ({} a page)",
                        asked.page + 1,
                        MAX_METHODS_PER_REQUEST
                    ));
                    let methods = StepReasons {
                        back: "Previous methods",
                        forward: "Next methods",
                        ..CLASS_PAGES
                    };
                    step = step_buttons(ui, &methods, asked.page > 0, more);
                    ui.separator();
                    if ui.button(EDIT_SMALI).clicked() {
                        action = Some(CodeAction::EditSmali(class.clone()));
                    }
                });
                let note = NoteTarget::Class(class.clone());
                let bookmarked = self.bookmarked.contains(&note);
                if let Some(e) = notes_bar(ui, RenameTarget::Class(class.clone()), note, bookmarked)
                {
                    edit = Some(e);
                }
                if let Some(v) = view_to {
                    self.class_view_as(v, out);
                }
                if step != 0 {
                    self.class_page(step > 0, out);
                }
            }
            _ => {}
        }
        if let Some(e) = edit {
            match e {
                BarAsk::Edit(kind, text) => self.edit(kind, &text),
                BarAsk::Unbookmark(t) => {
                    action = Some(CodeAction::Note(NoteChange::Bookmark(t, None)))
                }
            }
        }
        if let Some(a) = self.editor_ui(ui) {
            action = Some(a);
        }
        if asked.view == CodeView::JavaLike {
            small_note(ui, "Java-like is a reading aid; smali is exact.");
        }
        if stopped {
            let warn = palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(RENAMES_STOPPED_NOTE).small().color(warn)).wrap());
        }
        small_note(ui, LINK_HELP);
        small_note(ui, NOTES_HELP);
        if let Some(a) = self.lines_ui(ui) {
            action = Some(a);
        }
        action
    }

    /// The note editor, when one is open: its field, Save (off with its
    /// reason as small text), Remove and Cancel.
    fn editor_ui(&mut self, ui: &mut Ui) -> Option<CodeAction> {
        let e = self.editor.as_mut()?;
        let mut action = None;
        let (mut save, mut remove, mut cancel) = (false, false, false);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new(&e.what).strong());
            let (field, remove_label) = match &e.kind {
                EditKind::Rename(_) => (
                    ui.add(
                        TextEdit::singleline(&mut e.text)
                            .hint_text("New name")
                            .char_limit(128)
                            .desired_width(320.0),
                    ),
                    "Use the real name",
                ),
                EditKind::Comment(_) => (
                    ui.add(
                        TextEdit::multiline(&mut e.text)
                            .hint_text("Your comment")
                            .desired_rows(3)
                            .desired_width(420.0),
                    ),
                    "Remove comment",
                ),
                EditKind::Bookmark(_) => (
                    ui.add(
                        TextEdit::singleline(&mut e.text)
                            .hint_text("Label (optional)")
                            .char_limit(MAX_BOOKMARK_CHARS)
                            .desired_width(320.0),
                    ),
                    "Remove bookmark",
                ),
            };
            let single = !matches!(e.kind, EditKind::Comment(_));
            let enter =
                single && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let problem = save_problem(&e.kind, &e.text);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(problem.is_none(), egui::Button::new("Save"))
                    .clicked()
                    || (enter && problem.is_none())
                {
                    save = true;
                }
                if ui.button(remove_label).clicked() {
                    remove = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel = true;
                }
                if let Some(reason) = problem {
                    small_note(ui, reason);
                }
            });
            if matches!(e.kind, EditKind::Rename(_)) {
                small_note(ui, "Hooks, Copy as smali and Find uses keep the real name.");
            }
        });
        if save {
            action = self.save_edit().ok();
        } else if remove {
            action = self.remove_edit();
        } else if cancel {
            self.editor = None;
        }
        action
    }

    fn lines_ui(&mut self, ui: &mut Ui) -> Option<CodeAction> {
        let s = self.shown.as_ref()?;
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace);
        let step = row_h + ui.spacing().item_spacing.y;
        let mut area = ScrollArea::both()
            .id_salt("wb-code")
            .auto_shrink([false, false]);
        if let Some(row) = self.scroll_row.take() {
            area = area.vertical_scroll_offset(row as f32 * step);
        }
        let mut clicked = None;
        let mut action = None;
        let mut edit = None;
        let mut top = 0;
        let p = palette_of(ui);
        let link_color = p.accent;
        let mine = user_colour(&p);
        area.show_rows(ui, row_h, s.lines.len(), |ui, range| {
            // A row holding a link is laid out horizontally, which takes at
            // least the interact height: keep it to the text's, so every
            // row is the height `show_rows` counts with.
            ui.spacing_mut().interact_size.y = row_h;
            top = range.start;
            for i in range {
                let Some(line) = s.lines.get(i) else {
                    continue;
                };
                let mark = s.marks.get(i).copied().flatten();
                // The user's lines in their colour; where renames stopped
                // in the warning colour.
                let colour = if line == RENAMES_STOPPED {
                    Some(p.warn_text)
                } else {
                    mark.map(|_| mine)
                };
                let text = |t: &str| {
                    let r = RichText::new(t).monospace();
                    match colour {
                        Some(c) => r.color(c),
                        None => r,
                    }
                };
                // An instruction line takes a comment or a bookmark.
                let insn = s.info.get(i).and_then(|l| l.offset).and_then(|at| {
                    let key = match &s.asked.place {
                        Place::Method(k, _) => Some(k.clone()),
                        _ => method_key_of(&s.info, i),
                    };
                    key.map(|k| NoteTarget::Insn(k, at))
                });
                let insn = insn.filter(|_| mark != Some(LineMark::Note));
                let link = s.info.get(i).and_then(|l| l.link.as_ref());
                let Some(link) = link else {
                    // A note line is never selectable: a selection copied
                    // from the code can't take one along.
                    let mut label = Label::new(text(line))
                        .extend()
                        .selectable(mark != Some(LineMark::Note));
                    if insn.is_some() {
                        label = label.sense(Sense::click());
                    }
                    let r = ui.add(label);
                    if let Some(t) = &insn {
                        r.context_menu(|ui| {
                            let mut log = MenuLog::default();
                            if let Some(e) = line_menu(ui, None, Some(t), &mut log) {
                                edit = Some(e);
                            }
                        });
                    }
                    continue;
                };
                let span = link_span(line, link);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let (pre, mid, post) = (
                        line.get(..span.start).unwrap_or(""),
                        line.get(span.clone()).unwrap_or(line),
                        line.get(span.end..).unwrap_or(""),
                    );
                    if !pre.is_empty() {
                        ui.add(Label::new(text(pre)).extend());
                    }
                    let link_colour = match mark {
                        Some(LineMark::Renamed) => mine,
                        _ => link_color,
                    };
                    let r = ui.add(Link::new(
                        RichText::new(mid)
                            .monospace()
                            .color(link_colour)
                            .underline(),
                    ));
                    if r.clicked() {
                        clicked = Some(i);
                    }
                    r.context_menu(|ui| {
                        let mut log = MenuLog::default();
                        let uses = xref_target(link).ok_or(LABEL_NO_USES);
                        if menu_item(
                            ui,
                            "Find uses",
                            uses.as_ref().map(|_| ()).map_err(|e| *e),
                            &mut log,
                        ) && let Ok(t) = uses
                        {
                            action = Some(CodeAction::Go(Place::Xrefs(t)));
                        }
                        if menu_item(ui, "Copy", Ok(()), &mut log) {
                            action = Some(CodeAction::Copy(mid.to_owned(), COPIED));
                        }
                        let rename = link_rename(link);
                        if let Some(e) = line_menu(ui, rename.as_ref(), insn.as_ref(), &mut log) {
                            edit = Some(e);
                        }
                    });
                    if !post.is_empty() {
                        ui.add(Label::new(text(post)).extend());
                    }
                });
            }
        });
        self.top_row = top;
        if let Some((kind, text)) = edit {
            self.edit(kind, &text);
        }
        if let Some(i) = clicked
            && let Some(a) = self.click_line(i)
        {
            action = Some(a);
        }
        action
    }
}

/// What a class's or method's notes bar asks for.
enum BarAsk {
    /// The editor on this, starting from this text.
    Edit(EditKind, String),
    /// The bookmark taken off.
    Unbookmark(NoteTarget),
}

/// The notes bar of the class or method shown: Rename… (off with its
/// reason for a constructor), Comment…, and Bookmark… or Remove bookmark.
fn notes_bar(
    ui: &mut Ui,
    rename: RenameTarget,
    note: NoteTarget,
    bookmarked: bool,
) -> Option<BarAsk> {
    let mut ask = None;
    ui.horizontal_wrapped(|ui| {
        match rename_problem(&rename) {
            None => {
                if ui.button("Rename…").clicked() {
                    let real = real_name(&rename);
                    ask = Some(BarAsk::Edit(EditKind::Rename(rename.clone()), real));
                }
            }
            Some(reason) => {
                ui.add_enabled(false, egui::Button::new("Rename…"));
                small_note(ui, reason);
            }
        }
        if ui.button("Comment…").clicked() {
            ask = Some(BarAsk::Edit(EditKind::Comment(note.clone()), String::new()));
        }
        if bookmarked {
            if ui.button("Remove bookmark").clicked() {
                ask = Some(BarAsk::Unbookmark(note.clone()));
            }
        } else if ui.button("Bookmark…").clicked() {
            ask = Some(BarAsk::Edit(
                EditKind::Bookmark(note.clone()),
                String::new(),
            ));
        }
    });
    ask
}

/// A code line's note items: Rename… on its link's class, method or field
/// (off with its reason for a constructor), and Comment and Bookmark on
/// its instruction. The editor to open, if one was chosen.
fn line_menu(
    ui: &mut Ui,
    rename: Option<&RenameTarget>,
    insn: Option<&NoteTarget>,
    log: &mut MenuLog,
) -> Option<(EditKind, String)> {
    let mut chosen = None;
    if let Some(t) = rename {
        let allowed = rename_problem(t).map_or(Ok(()), Err);
        if menu_item(ui, "Rename…", allowed, log) {
            chosen = Some((EditKind::Rename(t.clone()), real_name(t)));
        }
    }
    if let Some(t) = insn {
        if menu_item(ui, "Comment on this line…", Ok(()), log) {
            chosen = Some((EditKind::Comment(t.clone()), String::new()));
        }
        if menu_item(ui, "Bookmark this line…", Ok(()), log) {
            chosen = Some((EditKind::Bookmark(t.clone()), String::new()));
        }
    }
    chosen
}

/// The command that asks for `asked`: the notes view (the user's renames
/// and comments shown, M7 F13) for smali and Java-like; Copy as smali asks
/// its own plain print (`ask_copy`).
fn command(id: WorkbenchId, asked: &Asked, request: u64) -> WorkbenchCommand {
    match &asked.place {
        Place::Method(method, view) => WorkbenchCommand::MethodView {
            id,
            method: method.clone(),
            view: *view,
            notes: *view != CodeView::Hex,
            request,
        },
        Place::Class(class) => WorkbenchCommand::ClassView {
            id,
            class: class.clone(),
            view: asked.view,
            methods: asked.page..asked.page.saturating_add(MAX_METHODS_PER_REQUEST),
            notes: true,
            request,
        },
        // Only classes and methods are asked for.
        _ => WorkbenchCommand::Packages { id, request },
    }
}

/// A method's label: `Class.name`, plain.
fn method_label(key: &str) -> String {
    let (class, rest) = key.split_once("->").unwrap_or((key, ""));
    let name = rest.split('(').next().unwrap_or(rest);
    let (_, simple) = nav::class_parts(class);
    clean(&format!("{simple}.{name}"), NAME_LIMIT)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn info(method: Option<usize>, offset: Option<u32>, also: Option<u32>) -> LineInfo {
        LineInfo {
            method,
            offset,
            link: None,
            also,
        }
    }

    #[test]
    fn rows_match_offset_or_also() {
        let lines = vec![
            info(None, None, None),
            info(Some(0), None, None),
            info(Some(0), Some(0), None),
            info(Some(0), Some(3), Some(6)),
            info(Some(1), Some(3), None),
        ];
        let at = |method, offset| row_for(&lines, Anchor { method, offset });
        assert_eq!(at(Some(0), Some(6)), Some(3), "a folded instruction");
        assert_eq!(at(Some(1), Some(3)), Some(4), "the method's own line");
        assert_eq!(at(None, Some(3)), Some(3));
        assert_eq!(at(Some(0), Some(1)), Some(3), "the next line past it");
        assert_eq!(at(Some(1), None), Some(4), "the method's first line");
        assert_eq!(at(None, Some(99)), None);
    }

    #[test]
    fn link_spans_find_the_reference() {
        let key = "Lcom/ex/A;->m(I)V";
        let line = format!("    invoke-static {{v0}}, {key}");
        let span = link_span(&line, &LinkTarget::Method(key.into()));
        assert_eq!(&line[span], key);
        let line = "    const-string v0, \"api\"";
        let span = link_span(line, &LinkTarget::Str("api".into()));
        assert_eq!(&line[span], "\"api\"");
        let line = "    goto :goto_0";
        assert_eq!(&line[link_span(line, &LinkTarget::Label(4))], ":goto_0");
        // Not found: the line without its indent.
        let line = "  x = A.m(1);";
        let span = link_span(line, &LinkTarget::Method(key.into()));
        assert_eq!(&line[span], "x = A.m(1);");
    }

    // ---- The brief's tests (M6 T18) ----

    use super::super::{
        TEMPLATE_COPIED, TEMPLATE_SENT, WbTab, WorkbenchAction, WorkbenchWindow, WorkbenchWindows,
    };
    use aemu_core::{HexFile, SmaliText, WorkbenchSource};

    pub(in super::super) const KEY: &str = "Lcom/ex/Login;->check(Ljava/lang/String;[BI)Z";
    const UTIL: &str = "Lcom/ex/Util;->log(Ljava/lang/String;)V";

    fn line(method: Option<usize>, offset: Option<u32>, link: Option<LinkTarget>) -> LineInfo {
        LineInfo {
            method,
            offset,
            link,
            also: None,
        }
    }

    /// One method as smali: line 4 calls Util.log at 2, line 5 is the
    /// move-result at 5, line 6 jumps to :cond_0 (9), line 9 is :cond_0.
    pub(in super::super) fn smali() -> SmaliText {
        let m = Some(0);
        let rows = vec![
            (
                ".method public check(Ljava/lang/String;[BI)Z".to_owned(),
                line(m, None, Some(LinkTarget::Method(KEY.into()))),
            ),
            ("    .locals 2".into(), line(m, None, None)),
            (
                "    const-string v0, \"api_key\"".into(),
                line(m, Some(0), Some(LinkTarget::Str("api_key".into()))),
            ),
            (
                "    new-instance v1, Lcom/ex/Other;".into(),
                line(m, Some(1), Some(LinkTarget::Class("Lcom/ex/Other;".into()))),
            ),
            (
                format!("    invoke-static {{v0}}, {UTIL}"),
                line(m, Some(2), Some(LinkTarget::Method(UTIL.into()))),
            ),
            ("    move-result v0".into(), line(m, Some(5), None)),
            (
                "    if-eqz p1, :cond_0".into(),
                line(m, Some(6), Some(LinkTarget::Label(9))),
            ),
            (
                "    sget v1, Lcom/ex/Cfg;->debug:I".into(),
                line(
                    m,
                    Some(8),
                    Some(LinkTarget::Field("Lcom/ex/Cfg;->debug:I".into())),
                ),
            ),
            ("".into(), line(m, None, None)),
            ("    :cond_0".into(), line(m, Some(9), None)),
            ("    return v0".into(), line(m, Some(9), None)),
            (".end method".into(), line(m, None, None)),
        ];
        text_of(rows, false)
    }

    /// The same method Java-like: the call at 2 also stands for the
    /// move-result at 5.
    fn javalike() -> SmaliText {
        let m = Some(0);
        let rows = vec![
            (
                "// Java-like view: not compilable".to_owned(),
                line(None, None, None),
            ),
            (
                "public boolean check(String p1, byte[] p2, int p3) {".into(),
                line(m, None, Some(LinkTarget::Method(KEY.into()))),
            ),
            ("    v0 = \"api_key\";".into(), line(m, Some(0), None)),
            (
                "    v0 = Util.log(v0);".into(),
                LineInfo {
                    method: m,
                    offset: Some(2),
                    link: Some(LinkTarget::Method(UTIL.into())),
                    also: Some(5),
                },
            ),
            ("    return v0;".into(), line(m, Some(9), None)),
            ("}".into(), line(m, None, None)),
        ];
        text_of(rows, false)
    }

    fn text_of(rows: Vec<(String, LineInfo)>, more: bool) -> SmaliText {
        let mut text = String::new();
        let mut lines = Vec::new();
        for (t, i) in rows {
            text.push_str(&t);
            text.push('\n');
            lines.push(i);
        }
        SmaliText {
            text,
            lines,
            more_methods: more,
            marks: Vec::new(),
        }
    }

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    /// Two passes of `f`; the second's texts and its output.
    pub(in super::super) fn draw(mut f: impl FnMut(&mut Ui)) -> (Vec<String>, egui::FullOutput) {
        let ctx = egui::Context::default();
        let input = || egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1100.0, 800.0),
            )),
            ..Default::default()
        };
        // The second pass's shapes, with both passes' output commands.
        let mut commands = vec![];
        let mut last = None;
        for _ in 0..2 {
            let mut o = ctx.run_ui(input(), |ui| f(ui));
            o.textures_delta.clear();
            commands.append(&mut o.platform_output.commands);
            last = Some(o);
        }
        let mut o = last.expect("two passes");
        o.platform_output.commands = commands;
        (texts_in(&o.shapes), o)
    }

    const ID: WorkbenchId = WorkbenchId(5);

    /// A window open on `source` with id 5 and nothing sent yet.
    pub(in super::super) fn window(source: WorkbenchSource) -> WorkbenchWindow {
        let mut w = WorkbenchWindow::new(source, 1, Default::default());
        w.apply(
            ID,
            1,
            WorkbenchUpdate::Opened {
                title: "com.ex 1.0".into(),
                apks: vec!["base.apk".into()],
                entries: 1,
                dex_magic: vec![],
                left_out: 0,
            },
        );
        w.out.clear();
        w
    }

    fn file_window() -> WorkbenchWindow {
        window(WorkbenchSource::File("/x/app.apk".into()))
    }

    /// The request of the last `MethodView` (or `ClassView`) sent.
    fn code_request(out: &[WorkbenchCommand]) -> u64 {
        out.iter()
            .rev()
            .find_map(|c| match c {
                WorkbenchCommand::MethodView { request, .. }
                | WorkbenchCommand::ClassView { request, .. } => Some(*request),
                _ => None,
            })
            .expect("code asked for")
    }

    /// A window showing method KEY as smali.
    pub(in super::super) fn showing_method(source: WorkbenchSource) -> WorkbenchWindow {
        let mut w = window(source);
        w.go(Place::Method(KEY.into(), CodeView::Smali));
        let request = code_request(&w.out);
        w.out.clear();
        w.apply(ID, request, WorkbenchUpdate::Code(smali()));
        w
    }

    fn class_row(n: usize) -> ClassRow {
        ClassRow {
            name: format!("com.ex.C{n}"),
            key: format!("Lcom/ex/C{n};"),
            dex: "base.apk!/classes.dex".into(),
            methods: 1,
            fields: 0,
            access: 1,
            complete: true,
        }
    }

    #[test]
    fn package_tree_and_class_pages() {
        let mut p = CodePane::default();
        let mut out = vec![];
        p.ensure(ID, &mut out);
        let request = match out.as_slice() {
            [WorkbenchCommand::Packages { request, .. }] => *request,
            other => panic!("{other:?}"),
        };
        assert!(
            p.answer(
                request,
                WorkbenchUpdate::Packages {
                    packages: vec![("com.ex".into(), 2_500), (String::new(), 1)],
                    notes: vec!["classes2.dex couldn't be read".into()],
                },
            )
            .is_ok()
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "com.ex (2500)"), "{shown:?}");
        assert!(
            shown.iter().any(|t| t == "(default package) (1)"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.contains("couldn't be read")),
            "{shown:?}"
        );
        // A package: its first page of classes.
        let mut out = vec![];
        p.package(ID, "com.ex".into(), &mut out);
        let request = match out.as_slice() {
            [
                WorkbenchCommand::Classes {
                    package,
                    from: 0,
                    n: CLASS_PAGE,
                    request,
                    ..
                },
            ] if package == "com.ex" => *request,
            other => panic!("{other:?}"),
        };
        let rows: Vec<ClassRow> = (0..CLASS_PAGE).map(class_row).collect();
        assert!(p.answer(request, WorkbenchUpdate::Classes(rows)).is_ok());
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == "Classes 1–2000 of 2500"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t == "First page"),
            "Previous is off with its reason: {shown:?}"
        );
        // The next page starts past this one.
        let mut out = vec![];
        p.classes_page(ID, true, &mut out);
        let request = match out.as_slice() {
            [
                WorkbenchCommand::Classes {
                    from: CLASS_PAGE,
                    request,
                    ..
                },
            ] => *request,
            other => panic!("{other:?}"),
        };
        let rows: Vec<ClassRow> = (CLASS_PAGE..2_500).map(class_row).collect();
        assert!(p.answer(request, WorkbenchUpdate::Classes(rows)).is_ok());
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        assert!(
            shown.iter().any(|t| t == "Classes 2001–2500 of 2500"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == "Last page"), "{shown:?}");
        // A class: its methods in pages of 64.
        let mut out = vec![];
        p.open(ID, Place::Class("Lcom/ex/C1;".into()), &mut out);
        let request = match out.as_slice() {
            [
                WorkbenchCommand::ClassView {
                    class,
                    view: CodeView::Smali,
                    methods,
                    request,
                    ..
                },
            ] if class == "Lcom/ex/C1;" && *methods == (0..MAX_METHODS_PER_REQUEST) => *request,
            other => panic!("{other:?}"),
        };
        assert!(
            p.answer(
                request,
                WorkbenchUpdate::Code(text_of(
                    vec![(".class public Lcom/ex/C1;".into(), line(None, None, None))],
                    true
                ))
            )
            .is_ok()
        );
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "Next methods"), "{shown:?}");
        assert!(shown.iter().any(|t| t == "First page"), "{shown:?}");
        let mut out = vec![];
        p.class_page(true, &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [WorkbenchCommand::ClassView { methods, .. }]
                    if *methods == (MAX_METHODS_PER_REQUEST..2 * MAX_METHODS_PER_REQUEST)
            ),
            "{out:?}"
        );
    }

    #[test]
    fn method_views_switch_and_keep_scroll() {
        let mut p = CodePane::default();
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Smali), &mut out);
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(smali()))
                .is_ok()
        );
        // The move-result at 5 is at the top.
        p.top_row = 5;
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::JavaLike), &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [WorkbenchCommand::MethodView { method, view: CodeView::JavaLike, .. }] if method == KEY
            ),
            "{out:?}"
        );
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(javalike()))
                .is_ok()
        );
        assert_eq!(
            p.scroll_row,
            Some(3),
            "the Java-like line that also stands for offset 5"
        );
        assert_eq!(p.method_shown(), Some((KEY, CodeView::JavaLike)));
        // To hex: the code item at the instruction shown at the top.
        p.scroll_row = None;
        p.top_row = 3;
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Hex), &mut out);
        let entry = HexFile::Entry("base.apk/classes.dex".into());
        assert!(
            p.answer(
                code_request(&out),
                WorkbenchUpdate::CodeAt {
                    file: entry.clone(),
                    offset: 0x100,
                    len: 40,
                },
            )
            .is_ok()
        );
        let (file, jump) = p.hex().and_then(|h| h.opening()).expect("hex opens");
        assert_eq!(file, &entry);
        assert_eq!(jump, 0x100 + 16 + 2 * 2, "header, then 2 code units");
        assert!(
            p.take_commands()
                .iter()
                .any(|c| matches!(c, WorkbenchCommand::HexOpen { entry, .. } if entry == "base.apk/classes.dex")),
            "the entry is opened for paging"
        );
        // And back to smali: the same method, at the top.
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Smali), &mut out);
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(smali()))
                .is_ok()
        );
        assert_eq!(p.method_shown(), Some((KEY, CodeView::Smali)));
    }

    #[test]
    fn link_click_navigates_and_pushes_nav() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        assert!(!w.nav.can_back());
        // The call's link: Util.log, a step in the history.
        let action = w.code.click_line(4).expect("a method link");
        w.code_action(action);
        assert_eq!(
            w.nav.current(),
            Some(&Place::Method(UTIL.into(), CodeView::Smali))
        );
        assert!(w.nav.can_back());
        assert!(
            w.out.iter().any(|c| matches!(
                c,
                WorkbenchCommand::MethodView { method, view: CodeView::Smali, .. } if method == UTIL
            )),
            "{:?}",
            w.out
        );
        // A class link opens the class; a field link its class; a string
        // link its uses.
        assert_eq!(
            w.code.click_line(3),
            Some(CodeAction::Go(Place::Class("Lcom/ex/Other;".into())))
        );
        assert_eq!(
            w.code.click_line(7),
            Some(CodeAction::Go(Place::Class("Lcom/ex/Cfg;".into())))
        );
        assert_eq!(
            w.code.click_line(2),
            Some(CodeAction::Go(Place::Xrefs(XrefTarget::Str(
                "api_key".into()
            ))))
        );
        // Back returns to the method.
        w.back();
        assert_eq!(
            w.nav.current(),
            Some(&Place::Method(KEY.into(), CodeView::Smali))
        );
        assert_eq!(w.tab, WbTab::Code);
    }

    #[test]
    fn label_link_scrolls_within_method() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        w.code.scroll_row = None;
        let before = w.nav.current().cloned();
        assert_eq!(w.code.click_line(6), None, "a label is no step");
        assert_eq!(w.code.scroll_row, Some(9), "the :cond_0 line");
        assert_eq!(w.nav.current().cloned(), before);
        // A drawn pass takes the scroll.
        let (shown, _) = draw(|ui| w.ui(ui));
        assert_eq!(w.code.scroll_row, None);
        assert!(
            shown.iter().any(|t| t == ":cond_0"),
            "the label is a link: {shown:?}"
        );
        assert!(shown.iter().any(|t| t == LINK_HELP), "{shown:?}");
    }

    #[test]
    fn who_calls_opens_xrefs() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        let action = w.code.who_calls().expect("a method is shown");
        w.code_action(action);
        let target = XrefTarget::Method(KEY.into());
        assert_eq!(w.tab, WbTab::Xrefs);
        assert_eq!(w.nav.current(), Some(&Place::Xrefs(target.clone())));
        assert!(
            w.out.iter().any(|c| matches!(
                c,
                WorkbenchCommand::Xrefs { id: ID, target: t, .. } if *t == target
            )),
            "{:?}",
            w.out
        );
        // The header shows the three buttons.
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        let (shown, _) = draw(|ui| w.ui(ui));
        for label in [
            "Who calls this",
            "Hook this",
            "Copy as smali",
            "Smali",
            "Java-like",
            "Hex",
        ] {
            assert!(shown.iter().any(|t| t == label), "{label}: {shown:?}");
        }
    }

    #[test]
    fn hook_method_uses_exact_overload() {
        let mut set = WorkbenchWindows::default();
        let source = WorkbenchSource::App {
            device: "dev-1".into(),
            package: "com.ex".into(),
        };
        set.windows.push(super::super::Handle {
            viewport: egui::ViewportId::from_hash_of("t"),
            state: std::sync::Arc::new(std::sync::Mutex::new(showing_method(source))),
        });
        set.with(0, |w| {
            let action = w.code.hook_this().expect("a method is shown");
            w.code_action(action);
            assert_eq!(w.notice.as_deref(), Some(TEMPLATE_SENT));
            assert_eq!(w.clipboard, None, "a device takes it, not the clipboard");
        });
        let actions = set.take_actions();
        let [
            (
                request,
                device,
                WorkbenchAction::HookTemplate {
                    name_hint,
                    text,
                    abi,
                },
            ),
        ] = actions.as_slice()
        else {
            panic!("{actions:?}");
        };
        assert_eq!(*request, 1);
        assert_eq!(device, "dev-1");
        assert_eq!(name_hint, "hook-login-check");
        assert_eq!(*abi, None);
        assert!(
            text.contains(r#"const PARAMS = ["java.lang.String","[B","int"];"#),
            "{text}"
        );
        assert!(
            text.contains(r#"const CLASS_NAME = "com.ex.Login";"#),
            "{text}"
        );
        assert!(set.take_actions().is_empty(), "taken once");
        // A static initializer has no hook, and says why.
        assert_eq!(
            hook_problem("Lcom/ex/A;-><clinit>()V"),
            Some(CLINIT_NOT_HOOKABLE)
        );
        assert_eq!(hook_problem(KEY), None);
    }

    /// M7 D5.2: "Call this…" sends the call template of the exact overload,
    /// prefilled; a constructor says why it is off.
    #[test]
    fn call_this_sends_the_prefilled_call_template() {
        let mut w = showing_method(WorkbenchSource::App {
            device: "dev-1".into(),
            package: "com.ex".into(),
        });
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == CALL_THIS), "{shown:?}");
        let action = w.code.call_this().expect("a method is shown");
        w.code_action(action);
        assert_eq!(w.notice.as_deref(), Some(TEMPLATE_SENT));
        let [
            WorkbenchAction::HookTemplate {
                name_hint, text, ..
            },
        ] = w.actions.as_slice()
        else {
            panic!("{:?}", w.actions);
        };
        assert_eq!(name_hint, "call-login-check");
        assert!(
            text.contains(r#"const ARGS_JSON = "[\"\", null, 0]";"#),
            "{text}"
        );
        assert!(text.contains(r#"const MODE = "instance";"#), "{text}");
        assert_eq!(call_problem(KEY), None);
        assert_eq!(
            call_problem("Lcom/ex/A;-><init>()V"),
            Some(CONSTRUCTOR_NOT_CALLABLE)
        );
        assert_eq!(
            call_problem("Lcom/ex/A;-><clinit>()V"),
            Some(CLINIT_NOT_HOOKABLE)
        );
        assert!(!format!("{:?}", CodeAction::Call(KEY.into())).contains("Login"));
    }

    #[test]
    fn no_device_copies_template() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        let action = w.code.hook_this().expect("a method is shown");
        w.code_action(action);
        assert!(w.actions.is_empty(), "no device to send it to");
        let (shown, out) = draw(|ui| w.ui(ui));
        let copied: Vec<&String> = out
            .platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(copied.len(), 1, "{copied:?}");
        assert!(copied[0].contains(r#"const CLASS_NAME = "com.ex.Login";"#));
        assert!(shown.iter().any(|t| t == TEMPLATE_COPIED), "{shown:?}");
        // Copy as smali of the smali shown: its lines.
        let action = w.code.copy_as_smali(&mut vec![]).expect("smali is shown");
        let CodeAction::Copy(text, note) = action else {
            panic!("{action:?}");
        };
        assert_eq!(note, COPIED_SMALI);
        assert!(text.starts_with(".method public check"), "{text}");
    }

    #[test]
    fn copy_as_smali_of_java_like_asks_for_the_smali() {
        let mut w = file_window();
        w.go(Place::Method(KEY.into(), CodeView::JavaLike));
        let request = code_request(&w.out);
        w.apply(ID, request, WorkbenchUpdate::Code(javalike()));
        let mut out = vec![];
        assert_eq!(w.code.copy_as_smali(&mut out), None, "asked first");
        let request = code_request(&out);
        w.apply(ID, request, WorkbenchUpdate::Code(smali()));
        assert_eq!(w.notice.as_deref(), Some(COPIED_SMALI));
        assert!(
            w.clipboard
                .as_deref()
                .is_some_and(|t| t.contains("invoke-static")),
            "{:?}",
            w.clipboard
        );
        assert_eq!(
            w.code.method_shown(),
            Some((KEY, CodeView::JavaLike)),
            "the view stays Java-like"
        );
    }

    #[test]
    fn smali_text_sanitized() {
        let mut p = CodePane::default();
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Smali), &mut out);
        let hostile = text_of(
            vec![
                (
                    "    const-string v0, \"a\u{202e}b\u{7}c\u{1b}[31m\"".into(),
                    line(Some(0), Some(0), Some(LinkTarget::Str("a\u{202e}b".into()))),
                ),
                (
                    "    # bad string index 0x99\u{200f}".into(),
                    line(Some(0), Some(2), None),
                ),
            ],
            false,
        );
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(hostile))
                .is_ok()
        );
        assert_eq!(p.lines().len(), 2);
        for l in p.lines() {
            assert!(
                !l.chars()
                    .any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200f}'),
                "{l:?}"
            );
        }
        let (shown, _) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        for t in &shown {
            assert!(
                !t.chars()
                    .any(|c| c.is_control() && c != '\n' || c == '\u{202e}'),
                "{t:?}"
            );
        }
        assert!(
            shown.iter().any(|t| t.contains("\"ab")),
            "the string is a link, plain: {shown:?}"
        );
        // Debug shows no text.
        assert!(!format!("{p:?}").contains("bad string"));
        assert!(!format!("{:?}", CodeAction::Hook(KEY.into())).contains("Login"));
        assert!(!format!("{:?}", CodeAction::Copy("secret".into(), COPIED)).contains("secret"));
    }

    // ---- Fix round 1 ----

    #[test]
    fn hook_this_is_off_with_its_reason_for_inexact_keys() {
        let ambiguous = "Lc;->a(I)V(J)V";
        let long = format!("Lcom/ex/{};->m()V", "a".repeat(2_000));
        assert_eq!(hook_problem(ambiguous), Some(HOOK_AMBIGUOUS));
        assert_eq!(hook_problem("La;->x(I)V;->m(J)V"), Some(HOOK_AMBIGUOUS));
        assert_eq!(hook_problem(&long), Some(HOOK_TOO_LONG));
        // Shown: Hook this is off and says why; asking anyway sends nothing.
        let mut w = window(WorkbenchSource::App {
            device: "dev-1".into(),
            package: "com.ex".into(),
        });
        w.go(Place::Method(ambiguous.into(), CodeView::Smali));
        let request = code_request(&w.out);
        w.apply(ID, request, WorkbenchUpdate::Code(smali()));
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == HOOK_AMBIGUOUS), "{shown:?}");
        w.code_action(CodeAction::Hook(ambiguous.into()));
        assert!(w.actions.is_empty());
        assert_eq!(w.clipboard, None);
        assert_eq!(w.notice.as_deref(), Some(HOOK_AMBIGUOUS));
    }

    #[test]
    fn failed_copy_as_smali_is_asked_again_on_retry() {
        let mut w = file_window();
        w.go(Place::Method(KEY.into(), CodeView::JavaLike));
        let request = code_request(&w.out);
        w.apply(ID, request, WorkbenchUpdate::Code(javalike()));
        let mut out = vec![];
        assert_eq!(w.code.copy_as_smali(&mut out), None);
        w.apply(
            ID,
            code_request(&out),
            WorkbenchUpdate::Failed(aemu_core::UserError {
                title: "Printing took too long".into(),
                next_step: String::new(),
                details: String::new(),
            }),
        );
        let mut out = vec![];
        w.code.retry_failed(ID, &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [WorkbenchCommand::MethodView { method, view: CodeView::Smali, .. }] if method == KEY
            ),
            "the copy is asked again: {out:?}"
        );
        w.apply(ID, code_request(&out), WorkbenchUpdate::Code(smali()));
        assert_eq!(w.notice.as_deref(), Some(COPIED_SMALI));
        assert_eq!(w.clipboard.as_deref(), Some(smali().text.as_str()));
    }

    #[test]
    fn copy_as_smali_is_the_printed_smali_whole() {
        let long = format!("    const-string v0, \"{}\"", "x".repeat(3_000));
        let mut text = smali();
        text.text.push_str(&long);
        text.text.push('\n');
        text.lines.push(line(Some(0), Some(20), None));
        let mut p = CodePane::default();
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Smali), &mut out);
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(text.clone()))
                .is_ok()
        );
        assert!(p.lines().iter().any(|l| l.ends_with('…')), "display is cut");
        let Some(CodeAction::Copy(copied, note)) = p.copy_as_smali(&mut vec![]) else {
            panic!("smali is shown");
        };
        assert_eq!(copied, text.text, "the printed smali, not the display");
        assert_eq!(note, COPIED_SMALI);
        assert!(COPIED_SMALI.contains("as printed"), "{COPIED_SMALI}");
    }

    #[test]
    fn link_rows_are_as_tall_as_plain_rows() {
        let mut p = CodePane::default();
        let mut out = vec![];
        p.open(ID, Place::Method(KEY.into(), CodeView::Smali), &mut out);
        assert!(
            p.answer(code_request(&out), WorkbenchUpdate::Code(smali()))
                .is_ok()
        );
        let (_, o) = draw(|ui| {
            p.ui(ui, ID, Id::unique("hex"), &mut vec![]);
        });
        let top_of = |needle: &str| {
            o.shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == needle => {
                        Some(t.visual_bounding_rect().top())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{needle} drawn"))
        };
        // Rows 1 (plain), 2, 3, 4 (links) and 5 (plain) are evenly spaced.
        let rows = [
            "    .locals 2",
            "\"api_key\"",
            "Lcom/ex/Other;",
            UTIL,
            "    move-result v0",
        ];
        let tops: Vec<f32> = rows.iter().map(|r| top_of(r)).collect();
        let step = (tops[4] - tops[0]) / 4.0;
        for (i, top) in tops.iter().enumerate() {
            let want = tops[0] + step * i as f32;
            assert!((top - want).abs() < 0.6, "row {i}: {tops:?}");
        }
    }

    // ---- M7 T24: the user's notes (F13) ----

    use aemu_core::{
        AnnotationSummary, Bookmark, LineMark, MappingSummary, NoteTarget, RENAMES_STOPPED,
        RenameTarget,
    };

    const RENAMED: &str =
        "    invoke-static {v0}, Lcom/ex/Util;->print(Ljava/lang/String;)V    # was log";

    /// The method as the notes view prints it: line 1 a note, line 4 the
    /// renamed call.
    fn noted() -> SmaliText {
        let mut t = smali();
        let mut lines: Vec<String> = t.text.lines().map(str::to_owned).collect();
        lines[1] = "    // note: checks the key".into();
        lines[4] = RENAMED.into();
        t.text = lines.iter().map(|l| format!("{l}\n")).collect();
        t.marks = vec![(1, LineMark::Note), (4, LineMark::Renamed)];
        t
    }

    fn sent_notes(out: &[WorkbenchCommand]) -> Vec<(bool, CodeView)> {
        out.iter()
            .filter_map(|c| match c {
                WorkbenchCommand::MethodView { notes, view, .. }
                | WorkbenchCommand::ClassView { notes, view, .. } => Some((*notes, *view)),
                _ => None,
            })
            .collect()
    }

    /// The colours a drawn text uses.
    fn colours_of(o: &egui::FullOutput, needle: &str) -> Vec<egui::Color32> {
        o.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains(needle) => Some(t),
                _ => None,
            })
            .flat_map(|t| {
                t.galley
                    .job
                    .sections
                    .iter()
                    .map(|s| s.format.color)
                    .chain(t.override_text_color)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// D13.2: the notes view is asked with notes; a renamed line and a
    /// note line are drawn in the user's colour, the renamed one with its
    /// real name as visible text; Copy as smali of it asks for the plain
    /// print, never the notes view.
    #[test]
    fn rename_in_user_colour_with_real_name_visible() {
        let mut w = file_window();
        w.go(Place::Method(KEY.into(), CodeView::Smali));
        assert_eq!(sent_notes(&w.out), [(true, CodeView::Smali)]);
        let request = code_request(&w.out);
        w.out.clear();
        w.apply(ID, request, WorkbenchUpdate::Code(noted()));
        let (shown, o) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t.contains("# was log")), "{shown:?}");
        let users = [
            user_colour(&crate::theme::DARK),
            user_colour(&crate::theme::LIGHT),
        ];
        for needle in ["# was log", "// note: checks the key"] {
            let colours = colours_of(&o, needle);
            assert!(
                colours.iter().any(|c| users.contains(c)),
                "{needle}: {colours:?}"
            );
        }
        let plain = colours_of(&o, ".end method");
        assert!(!plain.iter().any(|c| users.contains(c)), "{plain:?}");
        // Copy as smali: the plain print, asked for.
        let mut out = vec![];
        assert_eq!(w.code.copy_as_smali(&mut out), None, "asked first");
        assert_eq!(sent_notes(&out), [(false, CodeView::Smali)]);
        w.apply(ID, code_request(&out), WorkbenchUpdate::Code(smali()));
        assert_eq!(w.clipboard.as_deref(), Some(smali().text.as_str()));
        // Java-like and class views ask with notes too; hex doesn't.
        w.go(Place::Method(KEY.into(), CodeView::JavaLike));
        w.go(Place::Class("Lcom/ex/Login;".into()));
        w.go(Place::Method(KEY.into(), CodeView::Hex));
        assert_eq!(
            sent_notes(&w.out),
            [
                (true, CodeView::JavaLike),
                (true, CodeView::Smali),
                (false, CodeView::Hex)
            ]
        );
    }

    /// Past the work budget the print says so in a line of its own; the
    /// tab says it plainly too.
    #[test]
    fn renames_stopped_line_said_plainly() {
        let mut w = file_window();
        w.go(Place::Method(KEY.into(), CodeView::Smali));
        let request = code_request(&w.out);
        let mut t = noted();
        let mut lines: Vec<String> = t.text.lines().map(str::to_owned).collect();
        lines[2] = RENAMES_STOPPED.into();
        t.text = lines.iter().map(|l| format!("{l}\n")).collect();
        // As the core prints it: a line of its own, with no link.
        t.lines[2] = LineInfo::default();
        t.marks.push((2, LineMark::Note));
        w.apply(ID, request, WorkbenchUpdate::Code(t));
        let (shown, o) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == RENAMES_STOPPED_NOTE), "{shown:?}");
        let warn = [crate::theme::DARK.warn_text, crate::theme::LIGHT.warn_text];
        assert!(
            colours_of(&o, RENAMES_STOPPED)
                .iter()
                .any(|c| warn.contains(c))
        );
    }

    fn summary(bookmarks: Vec<Bookmark>) -> AnnotationSummary {
        AnnotationSummary {
            user_renames: 1,
            bookmarks,
            ..AnnotationSummary::default()
        }
    }

    /// Rename, Comment and Bookmark go to the core; its answer refreshes
    /// the code and the bookmarks; a refusal is said; a bad name is caught
    /// before anything is sent, with its reason.
    #[test]
    fn notes_saved_refresh_code_and_refusals_shown() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        w.code
            .edit(EditKind::Rename(RenameTarget::Method(KEY.into())), "check");
        w.code.set_edit_text("2x");
        assert_eq!(w.code.save_edit(), Err(RENAME_RULE));
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == RENAME_RULE), "{shown:?}");
        w.code.set_edit_text("verify");
        let action = w.code.save_edit().expect("a good name");
        w.code_action(action);
        let request = match w.out.last() {
            Some(WorkbenchCommand::Rename {
                target: RenameTarget::Method(k),
                name: Some(n),
                request,
                ..
            }) if k == KEY && n == "verify" => *request,
            other => panic!("{other:?}"),
        };
        w.out.clear();
        let mark = Bookmark {
            target: NoteTarget::Method(KEY.into()),
            label: "PIN".into(),
        };
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Annotations(summary(vec![mark])),
        );
        assert_eq!(sent_notes(&w.out), [(true, CodeView::Smali)], "refreshed");
        assert_eq!(w.nav().bookmarks().len(), 1);
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == "Remove bookmark"), "{shown:?}");
        // A comment on an instruction, then the core's refusal.
        w.code
            .edit(EditKind::Comment(NoteTarget::Insn(KEY.into(), 2)), "");
        w.code.set_edit_text("the call");
        let action = w.code.save_edit().expect("a comment");
        w.code_action(action);
        let request = match w.out.last() {
            Some(WorkbenchCommand::Comment {
                target: NoteTarget::Insn(k, 2),
                text: Some(t),
                request,
                ..
            }) if k == KEY && t == "the call" => *request,
            other => panic!("{other:?}"),
        };
        let refusal = "That isn't a class, method or field of this app";
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Failed(aemu_core::UserError {
                title: refusal.into(),
                next_step: String::new(),
                details: String::new(),
            }),
        );
        assert_eq!(w.notice.as_deref(), Some(refusal));
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == refusal), "{shown:?}");
        // Remove: the bookmark goes with `None`.
        w.code
            .edit(EditKind::Bookmark(NoteTarget::Method(KEY.into())), "PIN");
        let action = w.code.remove_edit().expect("remove");
        w.code_action(action);
        assert!(matches!(
            w.out.last(),
            Some(WorkbenchCommand::Bookmark { label: None, .. })
        ));
        // A going bookmark from the list opens it as a step.
        w.nav.go(Place::Manifest);
        w.go_bookmark(0);
        assert_eq!(
            w.nav().current(),
            Some(&Place::Method(KEY.into(), CodeView::Smali))
        );
    }

    /// The notes panel: keyed by the build (said), counts, and a mapping
    /// import's result with what the caps left out.
    #[test]
    fn notes_panel_says_per_build_and_mapping_left_out() {
        let mut w = WorkbenchWindow::new(
            WorkbenchSource::File("/x/app.apk".into()),
            1,
            Default::default(),
        );
        w.apply(
            ID,
            1,
            WorkbenchUpdate::Opened {
                title: "com.ex 1.0".into(),
                apks: vec!["base.apk".into()],
                entries: 1,
                dex_magic: vec![],
                left_out: 0,
            },
        );
        let request = w
            .out
            .iter()
            .find_map(|c| match c {
                WorkbenchCommand::Annotations { request, .. } => Some(*request),
                _ => None,
            })
            .expect("the notes asked for");
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Annotations(AnnotationSummary {
                user_renames: 2,
                mapped_renames: 30,
                comments: 1,
                dropped: 3,
                ..AnnotationSummary::default()
            }),
        );
        w.out.clear();
        w.import_mapping("/x/mapping.txt".into());
        let request = match w.out.last() {
            Some(WorkbenchCommand::ImportMapping { request, .. }) => *request,
            other => panic!("{other:?}"),
        };
        w.out.clear();
        w.apply(
            ID,
            request,
            WorkbenchUpdate::MappingImported(MappingSummary {
                added: 30,
                left_out: 7,
                skipped: 2,
                unknown_classes: 1,
            }),
        );
        assert!(
            w.out
                .iter()
                .any(|c| matches!(c, WorkbenchCommand::Annotations { .. })),
            "the counts asked again: {:?}",
            w.out
        );
        let (shown, _) = draw(|ui| w.ui(ui));
        for want in [
            super::super::NOTES_PER_BUILD,
            "2 renames · 30 from a mapping · 1 comment · 0 bookmarks",
            "3 entries of the notes file broke a rule and were left out.",
            "Mapping: 30 renames added.",
            "7 left out: an app keeps at most 10000 renames.",
            "2 lines couldn't be read and were skipped.",
            "1 class in the mapping isn't in this app.",
        ] {
            assert!(shown.iter().any(|t| t == want), "{want}: {shown:?}");
        }
    }
}
