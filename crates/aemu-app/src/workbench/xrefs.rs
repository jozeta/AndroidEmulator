//! The workbench's Xrefs tab (M6 decisions 17 and 25): the uses of one
//! method, field, class or string. Each row names the using method (drawn
//! as a link), the instruction's offset and how it uses the target; a click
//! opens that method at that offset (a static value opens its field's
//! class). When the index stopped at a cap, every answer's notes are shown
//! as "Partial: …". Everything is plain text through `clean`; nothing is
//! hover-only; `Debug` shows lengths only.

use super::Ask;
use super::code::Anchor;
use super::nav::{self, Place};
use crate::panels::app_report::clean;
use crate::panels::menu::small_note;
use crate::theme::palette_of;
use aemu_core::{
    CodeView, MAX_XREF_RESULTS, WorkbenchCommand, WorkbenchId, WorkbenchUpdate, XrefRow,
    XrefTarget, XrefUse,
};
use egui::{Link, RichText, ScrollArea, Ui};
use std::fmt;

const NAME_LIMIT: usize = 300;
const NOTE_LIMIT: usize = 400;
const DEX_LIMIT: usize = 120;
/// Most rows "Copy all" copies (on Strings too; M7 D13.5).
pub const COPY_ALL_ROWS: usize = 2_000;
/// The "Copy all" button.
pub const COPY_ALL: &str = "Copy all";

pub const NO_TARGET: &str = "Choose Find uses on a hit in the Strings tab, a link in the Code tab, or Who calls this on a method to list where it is used.";

/// Where a row leads: a place and the instruction to scroll to there.
#[derive(Clone, PartialEq, Eq)]
pub struct XrefOpen {
    pub place: Place,
    pub anchor: Option<Anchor>,
}

impl fmt::Debug for XrefOpen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XrefOpen({:?}, {:?})", self.place, self.anchor)
    }
}

/// Where opening `row` leads: its method at its offset (in smali), or for
/// a field's static value, the field's class.
pub fn open_row(row: &XrefRow) -> XrefOpen {
    if row.on_field {
        let class = row
            .site
            .split_once("->")
            .map_or(row.site.as_str(), |(c, _)| c);
        return XrefOpen {
            place: Place::Class(class.to_owned()),
            anchor: None,
        };
    }
    XrefOpen {
        place: Place::Method(row.site.clone(), CodeView::Smali),
        anchor: Some(Anchor {
            method: None,
            offset: Some(row.offset),
        }),
    }
}

/// What the Xrefs tab asks its window to do.
#[derive(Clone, PartialEq, Eq)]
pub enum XrefsAction {
    Open(XrefOpen),
    /// "Copy all": the rows as shown, and how many.
    Copy(String, usize),
}

impl fmt::Debug for XrefsAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            XrefsAction::Open(o) => write!(f, "Open({o:?})"),
            XrefsAction::Copy(t, n) => write!(f, "Copy({} bytes, {n} rows)", t.len()),
        }
    }
}

/// A row's place as shown: "static value" or "at 0x…".
fn at_text(s: &XrefRow) -> String {
    if s.on_field {
        "static value".to_owned()
    } else {
        format!("at {:#x}", s.offset)
    }
}

/// The rows as the tab shows them, one per line (how it is used, the using
/// method, where, the DEX file), plain, at most [`COPY_ALL_ROWS`] (M7
/// D13.5).
pub fn copy_all_text(sites: &[XrefRow]) -> String {
    let mut out = String::new();
    for s in sites.iter().take(COPY_ALL_ROWS) {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\n",
            use_label(s.kind),
            clean(&s.shown, NAME_LIMIT),
            at_text(s),
            clean(&s.dex, DEX_LIMIT)
        ));
    }
    out
}

fn use_label(kind: XrefUse) -> &'static str {
    match kind {
        XrefUse::Call => "calls",
        XrefUse::Read => "reads",
        XrefUse::Write => "writes",
        XrefUse::Uses => "uses",
    }
}

/// The Xrefs tab.
#[derive(Default)]
pub struct XrefsPane {
    pub(super) ask: Ask,
    target: Option<XrefTarget>,
    sites: Vec<XrefRow>,
    more: bool,
    partial: Vec<String>,
    loaded: bool,
}

impl fmt::Debug for XrefsPane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "XrefsPane({:?}, {} sites, more: {}, {} notes)",
            self.target,
            self.sites.len(),
            self.more,
            self.partial.len()
        )
    }
}

impl XrefsPane {
    /// Lists the uses of `target` (asked unless they are listed or asked).
    pub fn find(&mut self, id: WorkbenchId, target: XrefTarget, out: &mut Vec<WorkbenchCommand>) {
        if self.target.as_ref() == Some(&target) && (self.loaded || self.ask.waiting()) {
            return;
        }
        let request = self.ask.begin();
        self.target = Some(target.clone());
        self.loaded = false;
        self.sites.clear();
        self.partial.clear();
        self.more = false;
        out.push(WorkbenchCommand::Xrefs {
            id,
            target,
            request,
        });
    }

    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(WorkbenchUpdate::Xrefs {
            sites,
            more,
            partial,
        }) = self.ask.take(request, update)?
        {
            self.sites = sites;
            self.more = more;
            self.partial = partial;
            self.loaded = true;
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn sites(&self) -> &[XrefRow] {
        &self.sites
    }

    /// "Copy all" on the rows listed (none: nothing).
    pub fn copy_all(&self) -> Option<XrefsAction> {
        (!self.sites.is_empty()).then(|| {
            XrefsAction::Copy(
                copy_all_text(&self.sites),
                self.sites.len().min(COPY_ALL_ROWS),
            )
        })
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: WorkbenchId,
        out: &mut Vec<WorkbenchCommand>,
    ) -> Option<XrefsAction> {
        let Some(target) = self.target.clone() else {
            small_note(ui, NO_TARGET);
            return None;
        };
        ui.label(RichText::new(nav::target_label(&target)).strong());
        self.ask
            .status_ui(ui, "Finding uses (the first time builds the index)…");
        if self.ask.failed.is_some() && ui.button("Retry").clicked() {
            self.ask.clear();
            self.target = None;
            self.find(id, target, out);
        }
        for note in &self.partial {
            small_note(ui, &format!("Partial: {}", clean(note, NOTE_LIMIT)));
        }
        if !self.loaded {
            return None;
        }
        if self.sites.is_empty() {
            small_note(ui, "No uses were found in this APK's code.");
            return None;
        }
        let mut copy = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(format!("{} uses", self.sites.len()));
            if ui.button(COPY_ALL).clicked() {
                copy = self.copy_all();
            }
        });
        if self.sites.len() > COPY_ALL_ROWS {
            small_note(
                ui,
                &format!("Copy all copies the first {COPY_ALL_ROWS} rows."),
            );
        }
        if self.more {
            small_note(
                ui,
                &format!("Only the first {MAX_XREF_RESULTS} uses are listed."),
            );
        }
        small_note(ui, "Click a method to open it at the use.");
        let p = palette_of(ui);
        let mut open = None;
        let row_h = ui.spacing().interact_size.y;
        ScrollArea::both()
            .id_salt("wb-xrefs")
            .auto_shrink([false, false])
            .show_rows(ui, row_h, self.sites.len(), |ui, range| {
                for s in self.sites.get(range).unwrap_or(&[]) {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(use_label(s.kind)).small().color(p.muted));
                        let shown = RichText::new(clean(&s.shown, NAME_LIMIT))
                            .monospace()
                            .color(p.accent)
                            .underline();
                        if ui.add(Link::new(shown)).clicked() {
                            open = Some(open_row(s));
                        }
                        let at = at_text(s);
                        ui.label(
                            RichText::new(format!("{at} · {}", clean(&s.dex, DEX_LIMIT)))
                                .small()
                                .color(p.muted),
                        );
                    });
                }
            });
        open.map(XrefsAction::Open).or(copy)
    }
}

#[cfg(test)]
mod tests {
    use super::super::WbTab;
    use super::super::code::tests::{KEY, draw, showing_method, smali, window};
    use super::*;
    use aemu_core::WorkbenchSource;

    const ID: WorkbenchId = WorkbenchId(5);
    const CALLER: &str = "Lcom/ex/Main;->onCreate(Landroid/os/Bundle;)V";

    fn row(site: &str, offset: u32, on_field: bool) -> XrefRow {
        XrefRow {
            dex: "base.apk!/classes.dex".into(),
            site: site.into(),
            shown: "com.ex.Main.onCreate(android.os.Bundle): void".into(),
            offset,
            kind: XrefUse::Call,
            on_field,
        }
    }

    fn xrefs_request(out: &[WorkbenchCommand]) -> u64 {
        out.iter()
            .rev()
            .find_map(|c| match c {
                WorkbenchCommand::Xrefs { request, .. } => Some(*request),
                _ => None,
            })
            .expect("xrefs asked for")
    }

    #[test]
    fn xref_row_opens_caller_at_offset() {
        let mut w = window(WorkbenchSource::File("/x/app.apk".into()));
        w.go(Place::Xrefs(XrefTarget::Method(KEY.into())));
        let request = xrefs_request(&w.out);
        w.out.clear();
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Xrefs {
                sites: vec![row(KEY, 5, false), row("Lcom/ex/Cfg;->debug:I", 0, true)],
                more: false,
                partial: vec![],
            },
        );
        assert_eq!(w.xrefs.sites().len(), 2);
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(
            shown
                .iter()
                .any(|t| t == "com.ex.Main.onCreate(android.os.Bundle): void"),
            "the caller is a link: {shown:?}"
        );
        assert!(shown.iter().any(|t| t.contains("at 0x5")), "{shown:?}");
        // Opening the row: the caller in smali, scrolled to offset 5 (the
        // move-result line) once its code comes.
        let open = open_row(&w.xrefs.sites()[0]);
        w.open_xref(open);
        assert_eq!(w.tab, WbTab::Code);
        assert_eq!(
            w.nav.current(),
            Some(&Place::Method(KEY.into(), CodeView::Smali))
        );
        assert!(w.nav.can_back(), "a step in the history");
        let request = w
            .out
            .iter()
            .find_map(|c| match c {
                WorkbenchCommand::MethodView {
                    method, request, ..
                } if method == KEY => Some(*request),
                _ => None,
            })
            .expect("the caller asked for");
        w.apply(ID, request, WorkbenchUpdate::Code(smali()));
        assert_eq!(w.code.scroll_row, Some(5));
        // A static value's row opens its field's class.
        assert_eq!(
            open_row(&w.xrefs.sites()[1]).place,
            Place::Class("Lcom/ex/Cfg;".into())
        );
    }

    #[test]
    fn xref_row_on_the_method_shown_scrolls_at_once() {
        let mut w = showing_method(WorkbenchSource::File("/x/app.apk".into()));
        w.code.scroll_row = None;
        w.out.clear();
        w.open_xref(open_row(&row(KEY, 9, false)));
        assert_eq!(w.code.scroll_row, Some(9), "the :cond_0 line");
        assert!(
            !w.out
                .iter()
                .any(|c| matches!(c, WorkbenchCommand::MethodView { .. })),
            "shown already: {:?}",
            w.out
        );
        // Another caller's row while this one shows: asked, then scrolled.
        w.open_xref(open_row(&row(CALLER, 0x40, false)));
        assert!(
            w.out.iter().any(
                |c| matches!(c, WorkbenchCommand::MethodView { method, .. } if method == CALLER)
            ),
            "{:?}",
            w.out
        );
    }

    #[test]
    fn partial_note_shown() {
        let mut x = XrefsPane::default();
        let mut out = vec![];
        x.find(ID, XrefTarget::Str("api_key".into()), &mut out);
        let request = xrefs_request(&out);
        assert!(
            x.answer(
                request,
                WorkbenchUpdate::Xrefs {
                    sites: vec![row(CALLER, 2, false)],
                    more: true,
                    partial: vec!["classes2.dex: stopped at the edge limit\u{202e}".into()],
                },
            )
            .is_ok()
        );
        let (shown, _) = draw(|ui| {
            x.ui(ui, ID, &mut vec![]);
        });
        assert!(
            shown
                .iter()
                .any(|t| t == "Partial: classes2.dex: stopped at the edge limit"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t.contains("Only the first 2000 uses")),
            "{shown:?}"
        );
        // A failed query can be asked again.
        let mut x = XrefsPane::default();
        let mut out = vec![];
        x.find(ID, XrefTarget::Str("k".into()), &mut out);
        let request = xrefs_request(&out);
        assert!(
            x.answer(
                request,
                WorkbenchUpdate::Failed(aemu_core::UserError {
                    title: "Building the index took too long".into(),
                    next_step: String::new(),
                    details: String::new(),
                }),
            )
            .is_ok()
        );
        let (shown, _) = draw(|ui| {
            x.ui(ui, ID, &mut vec![]);
        });
        assert!(shown.iter().any(|t| t == "Retry"), "{shown:?}");
    }

    /// M7 T24 (D13.5): "Copy all" puts the rows of the Strings and Xrefs
    /// results on the clipboard as they are shown (plain, one per line), at
    /// most 2 000 of them.
    #[test]
    fn copy_all_strings_and_xrefs_as_shown_max_2000() {
        use super::super::strings;
        use aemu_core::{CodeHit, CodeKind};
        let hit = |n: usize| CodeHit {
            kind: CodeKind::String,
            snippet: format!("api_key_{n}\u{202e}"),
            place: "base.apk!/classes.dex".into(),
            defined: true,
            matches: vec![],
            secrets: vec![],
            start_cut: n == 0,
            end_cut: false,
            key: None,
        };
        let hits: Vec<CodeHit> = (0..2_500).map(hit).collect();
        let text = strings::copy_all_text(&hits);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), COPY_ALL_ROWS);
        assert_eq!(COPY_ALL_ROWS, 2_000);
        assert_eq!(lines[0], "String\t…api_key_0\tbase.apk!/classes.dex");
        assert_eq!(lines[1999], "String\tapi_key_1999\tbase.apk!/classes.dex");
        assert!(!text.contains('\u{202e}'));
        let sites: Vec<XrefRow> = (0..2_100).map(|n| row(CALLER, n, n == 1)).collect();
        let text = copy_all_text(&sites);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), COPY_ALL_ROWS);
        assert_eq!(
            lines[0],
            "calls\tcom.ex.Main.onCreate(android.os.Bundle): void\tat 0x0\tbase.apk!/classes.dex"
        );
        assert_eq!(
            lines[1],
            "calls\tcom.ex.Main.onCreate(android.os.Bundle): void\tstatic value\tbase.apk!/classes.dex"
        );
        // The button is on the tab, and its copy reaches the clipboard.
        let mut w = window(WorkbenchSource::File("/x/app.apk".into()));
        w.go(Place::Xrefs(XrefTarget::Method(KEY.into())));
        let request = xrefs_request(&w.out);
        w.apply(
            ID,
            request,
            WorkbenchUpdate::Xrefs {
                sites: vec![row(CALLER, 5, false)],
                more: false,
                partial: vec![],
            },
        );
        let (shown, _) = draw(|ui| w.ui(ui));
        assert!(shown.iter().any(|t| t == COPY_ALL), "{shown:?}");
        let action = w.xrefs.copy_all().expect("rows to copy");
        w.xrefs_action(action);
        assert_eq!(
            w.clipboard.as_deref(),
            Some(copy_all_text(w.xrefs.sites()).as_str())
        );
        assert_eq!(w.notice.as_deref(), Some("Copied 1 row"));
    }
}
