//! The workbench's file tree and Hex tab.
//!
//! The tree is virtualised: only the rows on screen ask for their page of
//! `Tree` rows ([`TREE_PAGE`] each), and at most [`TREE_PAGES_KEPT`] pages
//! are kept, the least recently used going first. Entry keys come only from
//! `TreeRow::key`; names are drawn through `clean`.
//!
//! [`WorkbenchHexSource`] reads the hex view's pages and runs its searches
//! over `WorkbenchCommand::{HexPage, HexSearch, CancelSearch}`, as the Files
//! viewer's `DeviceHexSource` does on the device: every page and search has
//! its own request number (one sequence for the whole app), an answer of a
//! request it no longer waits for is dropped, and a failed page shows the
//! hex view's Retry. The hex view itself keeps at most 16 pages.

use super::user_text;
use crate::model::format_bytes;
use crate::panels::app_report::clean;
use crate::panels::hexview::{HexSource, HexView};
use crate::panels::menu::small_note;
use crate::panels::viewer::next_request;
use crate::theme::palette_of;
use aemu_core::{HexFile, HexNeedle, TreeRow, WorkbenchCommand, WorkbenchId, WorkbenchUpdate};
use egui::{Id, RichText, ScrollArea, Ui};
use std::collections::VecDeque;
use std::fmt;
use std::ops::Range;

/// Rows per `Tree` request.
pub const TREE_PAGE: usize = 256;
/// The most tree pages kept.
pub const TREE_PAGES_KEPT: usize = 16;
/// The most tree requests waited for at once (older ones are asked again
/// if their rows are still on screen).
const TREE_PENDING: usize = 8;
/// The most hex page requests waited for at once.
const PAGES_PENDING: usize = 32;
/// Characters of an entry name shown.
const NAME_LIMIT: usize = 300;
/// Said under hex rows whose page couldn't be read.
pub const PAGE_FAILED: &str = "Couldn't read this part of the file";
/// Said when a hex search ended early with an error.
pub const SEARCH_STOPPED: &str = "The search stopped";

/// The tree rows kept, by page.
#[derive(Default)]
pub struct TreeCache {
    total: usize,
    /// (page, rows), the most recently used last.
    pages: VecDeque<(usize, Vec<TreeRow>)>,
    /// (request, page) on their way, the oldest first.
    pending: VecDeque<(u64, usize)>,
    /// Why the last page couldn't be read: nothing more is asked until
    /// Retry.
    failed: Option<String>,
}

impl fmt::Debug for TreeCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TreeCache(total: {}, pages: {}, pending: {}, failed: {})",
            self.total,
            self.pages.len(),
            self.pending.len(),
            self.failed.is_some()
        )
    }
}

impl TreeCache {
    pub fn new(total: usize) -> TreeCache {
        TreeCache {
            total,
            ..TreeCache::default()
        }
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// The requests `(request, from, n)` the rows `rows` need: each page
    /// not kept and not on its way, once.
    pub fn want(&mut self, rows: Range<usize>) -> Vec<(u64, usize, usize)> {
        let end = rows.end.min(self.total);
        if rows.start >= end || self.failed.is_some() {
            return Vec::new();
        }
        let mut asks = Vec::new();
        for page in rows.start / TREE_PAGE..=(end - 1) / TREE_PAGE {
            let kept = self.pages.iter().any(|(p, _)| *p == page);
            let asked = self.pending.iter().any(|(_, p)| *p == page);
            if kept || asked {
                continue;
            }
            let from = page * TREE_PAGE;
            let n = TREE_PAGE.min(self.total - from);
            let request = next_request();
            self.pending.push_back((request, page));
            if self.pending.len() > TREE_PENDING {
                self.pending.pop_front();
            }
            asks.push((request, from, n));
        }
        asks
    }

    /// A `Tree` answer: false when it isn't one this cache waits for.
    pub fn answer(&mut self, request: u64, rows: Vec<TreeRow>) -> bool {
        let Some(at) = self.pending.iter().position(|(r, _)| *r == request) else {
            return false;
        };
        let page = self.pending.remove(at).map_or(0, |(_, p)| p);
        self.pages.retain(|(p, _)| *p != page);
        self.pages.push_back((page, rows));
        while self.pages.len() > TREE_PAGES_KEPT {
            self.pages.pop_front();
        }
        true
    }

    /// A failed `Tree` request: false when it isn't one this cache waits
    /// for.
    pub fn fail(&mut self, request: u64, reason: String) -> bool {
        let Some(at) = self.pending.iter().position(|(r, _)| *r == request) else {
            return false;
        };
        self.pending.remove(at);
        self.failed = Some(reason);
        true
    }

    /// Forgets the failure, so the rows on screen are asked again.
    pub fn retry(&mut self) {
        self.failed = None;
    }

    /// Row `i`, if its page is kept (it becomes the most recently used).
    pub fn row(&mut self, i: usize) -> Option<&TreeRow> {
        let page = i / TREE_PAGE;
        let at = self.pages.iter().position(|(p, _)| *p == page)?;
        if at + 1 != self.pages.len() {
            let entry = self.pages.remove(at)?;
            self.pages.push_back(entry);
        }
        self.pages.back()?.1.get(i - page * TREE_PAGE)
    }

    #[cfg(test)]
    pub fn rows_kept(&self) -> usize {
        self.pages.iter().map(|(_, r)| r.len()).sum()
    }
}

/// What a click in the tree asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeClick {
    /// An entry, by its row (its key opens it).
    Entry(TreeRow),
    /// An APK's raw bytes, by its label.
    Apk(String),
}

/// Draws the APKs and the tree's rows on screen (asking for the pages
/// they need); returns what was clicked.
pub fn tree_ui(
    ui: &mut Ui,
    tree: &mut TreeCache,
    apks: &[String],
    selected: Option<&str>,
    id: WorkbenchId,
    out: &mut Vec<WorkbenchCommand>,
) -> Option<TreeClick> {
    let mut click = None;
    for apk in apks {
        if ui
            .link(format!("{} (raw bytes)", clean(apk, NAME_LIMIT)))
            .clicked()
        {
            click = Some(TreeClick::Apk(apk.clone()));
        }
    }
    if let Some(reason) = tree.failed.clone() {
        ui.colored_label(palette_of(ui).warn_text, reason);
        if ui.button("Retry").clicked() {
            tree.retry();
        }
    }
    ui.separator();
    let row_h = ui.spacing().interact_size.y;
    let total = tree.total();
    ScrollArea::vertical()
        .id_salt("wb-tree")
        .auto_shrink([false, false])
        .show_rows(ui, row_h, total, |ui, range| {
            for (request, from, n) in tree.want(range.clone()) {
                out.push(WorkbenchCommand::Tree {
                    id,
                    from,
                    n,
                    request,
                });
            }
            for i in range {
                let Some(row) = tree.row(i).cloned() else {
                    ui.label(RichText::new("…").small());
                    continue;
                };
                ui.horizontal(|ui| {
                    let p = palette_of(ui);
                    let chosen = selected == Some(row.key.as_str());
                    if ui
                        .selectable_label(chosen, clean(&row.name, NAME_LIMIT))
                        .clicked()
                    {
                        click = Some(TreeClick::Entry(row.clone()));
                    }
                    if row.dex {
                        ui.label(RichText::new("DEX").small().strong().color(p.accent));
                    }
                    if row.odd {
                        ui.label(RichText::new("odd name").small().color(p.warn_text));
                    }
                    ui.label(RichText::new(format_bytes(row.size)).small().color(p.muted));
                });
            }
        });
    click
}

/// What a hex answer means for the hex view.
#[derive(Debug, PartialEq, Eq)]
pub enum HexAnswer {
    Page {
        page: u64,
        bytes: Vec<u8>,
        total: u64,
    },
    PageFailed(u64),
    Hits {
        hits: Vec<u64>,
        done: bool,
        more: bool,
    },
    SearchFailed,
}

/// The hex view's source in a workbench.
#[derive(Default)]
pub struct WorkbenchHexSource {
    id: Option<WorkbenchId>,
    commands: Vec<WorkbenchCommand>,
    /// (request, file, page) on their way, the oldest first.
    pages: VecDeque<(u64, HexFile, u64)>,
    /// The running search's request.
    search: Option<u64>,
}

impl fmt::Debug for WorkbenchHexSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "WorkbenchHexSource(commands: {}, pages: {}, search: {})",
            self.commands.len(),
            self.pages.len(),
            self.search.is_some()
        )
    }
}

impl WorkbenchHexSource {
    pub fn new(id: WorkbenchId) -> WorkbenchHexSource {
        WorkbenchHexSource {
            id: Some(id),
            ..WorkbenchHexSource::default()
        }
    }

    pub fn take_commands(&mut self) -> Vec<WorkbenchCommand> {
        std::mem::take(&mut self.commands)
    }

    /// Another file is shown: nothing asked for the old one is waited for,
    /// and its search stops.
    pub fn reset(&mut self) {
        self.pages.clear();
        if self.search.take().is_some()
            && let Some(id) = self.id
        {
            self.commands.push(WorkbenchCommand::CancelSearch(id));
        }
    }

    /// The answer `update` to `request`, if it is one this source waits
    /// for; otherwise the update back.
    pub fn answer(
        &mut self,
        request: u64,
        update: WorkbenchUpdate,
    ) -> Result<HexAnswer, WorkbenchUpdate> {
        if let Some(at) = self.pages.iter().position(|(r, ..)| *r == request) {
            return match update {
                WorkbenchUpdate::Page {
                    file,
                    page,
                    bytes,
                    total,
                } => {
                    let asked = self.pages.remove(at);
                    match asked {
                        Some((_, f, p)) if f == file && p == page => {
                            Ok(HexAnswer::Page { page, bytes, total })
                        }
                        Some((_, _, p)) => Ok(HexAnswer::PageFailed(p)),
                        None => Err(WorkbenchUpdate::Page {
                            file,
                            page,
                            bytes,
                            total,
                        }),
                    }
                }
                WorkbenchUpdate::Failed(e) => match self.pages.remove(at) {
                    Some((_, _, p)) => Ok(HexAnswer::PageFailed(p)),
                    None => Err(WorkbenchUpdate::Failed(e)),
                },
                other => Err(other),
            };
        }
        if self.search == Some(request) {
            return match update {
                WorkbenchUpdate::SearchHits { hits, done, more } => {
                    if done {
                        self.search = None;
                    }
                    Ok(HexAnswer::Hits { hits, done, more })
                }
                WorkbenchUpdate::Failed(_) => {
                    self.search = None;
                    Ok(HexAnswer::SearchFailed)
                }
                other => Err(other),
            };
        }
        Err(update)
    }
}

impl HexSource for WorkbenchHexSource {
    fn request_page(&mut self, file: &HexFile, page: u64) {
        let Some(id) = self.id else {
            return;
        };
        if self.pages.iter().any(|(_, f, p)| f == file && *p == page) {
            return;
        }
        let request = next_request();
        self.commands.push(WorkbenchCommand::HexPage {
            id,
            file: file.clone(),
            page,
            request,
        });
        self.pages.push_back((request, file.clone(), page));
        if self.pages.len() > PAGES_PENDING {
            self.pages.pop_front();
        }
    }

    fn search(&mut self, file: &HexFile, needle: &HexNeedle, from: u64) {
        let Some(id) = self.id else {
            return;
        };
        // Its own request: the hits of a search stopped before are dropped.
        let request = next_request();
        self.search = Some(request);
        self.commands.push(WorkbenchCommand::HexSearch {
            id,
            file: file.clone(),
            needle: needle.clone(),
            from,
            request,
        });
    }

    fn cancel_search(&mut self, _file: &HexFile) {
        if self.search.take().is_some()
            && let Some(id) = self.id
        {
            self.commands.push(WorkbenchCommand::CancelSearch(id));
        }
    }
}

/// Hands one answer to the view.
pub fn feed(view: &mut HexView, answer: HexAnswer) {
    match answer {
        HexAnswer::Page { page, bytes, .. } => view.page_arrived(page, bytes),
        HexAnswer::PageFailed(page) => view.page_failed(page, PAGE_FAILED),
        HexAnswer::Hits { hits, done, more } => view.search_hits(&hits, done, more),
        HexAnswer::SearchFailed => view.search_failed(SEARCH_STOPPED),
    }
}

/// A file being opened in hex: its request, where to go once it is open
/// and its label.
struct Opening {
    request: u64,
    file: HexFile,
    jump: u64,
    label: String,
}

/// The Hex tab: one hex view at a time.
pub struct HexPane {
    id: WorkbenchId,
    view: Option<HexView>,
    pub src: WorkbenchHexSource,
    shown: Option<HexFile>,
    label: String,
    opening: Option<Opening>,
    progress: Option<String>,
    failed: Option<String>,
    commands: Vec<WorkbenchCommand>,
}

impl fmt::Debug for HexPane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "HexPane(shown: {:?}, opening: {}, {:?})",
            self.shown,
            self.opening.is_some(),
            self.src
        )
    }
}

impl HexPane {
    pub fn new(id: WorkbenchId) -> HexPane {
        HexPane {
            id,
            view: None,
            src: WorkbenchHexSource::new(id),
            shown: None,
            label: String::new(),
            opening: None,
            progress: None,
            failed: None,
            commands: Vec::new(),
        }
    }

    /// The file shown.
    #[cfg(test)]
    pub fn file(&self) -> Option<&HexFile> {
        self.shown.as_ref()
    }

    /// The file being opened and where it will go, while it opens.
    #[cfg(test)]
    pub fn opening(&self) -> Option<(&HexFile, u64)> {
        self.opening.as_ref().map(|o| (&o.file, o.jump))
    }

    pub fn release_keys(&mut self) {
        if let Some(v) = &mut self.view {
            v.release_keys();
        }
    }

    /// Shows `file` at `jump` (`label` names it, plain): at once when it is
    /// shown, else once it is open (an entry is inflated first; an APK's
    /// size comes with its first page).
    pub fn open(&mut self, file: HexFile, jump: u64, label: String) {
        if self.shown.as_ref() == Some(&file)
            && let Some(view) = &mut self.view
        {
            self.opening = None;
            if jump > 0 {
                view.jump_to(jump, 0);
            }
            return;
        }
        if self.opening.as_ref().is_some_and(|o| o.file == file) {
            // Already on its way: only where to go changes.
            if let Some(o) = &mut self.opening {
                o.jump = jump;
            }
            return;
        }
        let request = next_request();
        match &file {
            HexFile::Entry(key) => self.commands.push(WorkbenchCommand::HexOpen {
                id: self.id,
                entry: key.clone(),
                request,
            }),
            HexFile::Apk(_) => self.commands.push(WorkbenchCommand::HexPage {
                id: self.id,
                file: file.clone(),
                page: 0,
                request,
            }),
            HexFile::Device { .. } => return,
        }
        self.failed = None;
        self.progress = None;
        self.opening = Some(Opening {
            request,
            file,
            jump,
            label,
        });
    }

    fn install(&mut self, size: u64, first: Option<Vec<u8>>) {
        let Some(o) = self.opening.take() else {
            return;
        };
        self.src.reset();
        let mut view = HexView::paged(o.file.clone(), size);
        if let Some(bytes) = first {
            view.page_arrived(0, bytes);
        }
        if o.jump > 0 {
            view.jump_to(o.jump, 0);
        }
        self.view = Some(view);
        self.shown = Some(o.file);
        self.label = o.label;
        self.progress = None;
    }

    /// An answer for this tab, or the update back.
    pub fn answer(&mut self, request: u64, update: WorkbenchUpdate) -> Result<(), WorkbenchUpdate> {
        if let Some(o) = &self.opening
            && o.request == request
        {
            match update {
                WorkbenchUpdate::Progress(t) => self.progress = Some(clean(&t, 200)),
                WorkbenchUpdate::EntryReady { file, size } if file == o.file => {
                    self.install(size, None);
                }
                WorkbenchUpdate::Page {
                    file,
                    page: 0,
                    bytes,
                    total,
                } if file == o.file => self.install(total, Some(bytes)),
                WorkbenchUpdate::Failed(e) => {
                    self.opening = None;
                    self.progress = None;
                    self.failed = Some(user_text(&e));
                }
                other => return Err(other),
            }
            return Ok(());
        }
        match self.src.answer(request, update) {
            Ok(a) => {
                if let Some(view) = &mut self.view {
                    feed(view, a);
                }
                Ok(())
            }
            Err(u) => Err(u),
        }
    }

    pub fn take_commands(&mut self) -> Vec<WorkbenchCommand> {
        let mut all = std::mem::take(&mut self.commands);
        all.extend(self.src.take_commands());
        all
    }

    pub fn ui(&mut self, ui: &mut Ui, view_id: Id) {
        if let Some(o) = &self.opening {
            ui.horizontal(|ui| {
                ui.spinner();
                let note = self.progress.as_deref().unwrap_or("Opening the file…");
                ui.label(format!("{} — {note}", o.label));
            });
        }
        if let Some(reason) = &self.failed {
            ui.colored_label(palette_of(ui).warn_text, reason);
        }
        match &mut self.view {
            Some(view) => {
                ui.label(RichText::new(&self.label).strong());
                view.show(ui, view_id, &mut self.src);
            }
            None if self.opening.is_none() => {
                small_note(
                    ui,
                    "Choose an entry in the list on the left to see its bytes, or an APK's raw bytes.",
                );
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::HEX_PAGE;

    fn row(i: usize) -> TreeRow {
        TreeRow {
            apk: "base.apk".into(),
            name: format!("res/{i}"),
            key: format!("base.apk/res/{i}"),
            size: 10,
            compressed: 5,
            dex: false,
            odd: false,
        }
    }

    fn rows(from: usize, n: usize) -> Vec<TreeRow> {
        (from..from + n).map(row).collect()
    }

    #[test]
    fn tree_rows_virtualised() {
        let mut t = TreeCache::new(50_000);
        let asked = t.want(800..830);
        assert_eq!(asked.len(), 1, "{asked:?}");
        let (request, from, n) = asked[0];
        assert_eq!((from, n), (768, TREE_PAGE), "the page holding the rows");
        // Asked once while it is on its way.
        assert!(t.want(800..830).is_empty());
        assert!(t.row(800).is_none());
        assert!(!t.answer(request + 999, rows(768, TREE_PAGE)), "stale");
        assert!(t.answer(request, rows(768, TREE_PAGE)));
        assert_eq!(
            t.row(800).map(|r| r.key.clone()),
            Some("base.apk/res/800".into())
        );
        // Rows across two pages ask only the missing one.
        let asked = t.want(1_020..1_040);
        assert_eq!(asked.iter().map(|a| a.1).collect::<Vec<_>>(), [1_024]);
        // Scrolling far keeps at most TREE_PAGES_KEPT pages.
        for p in 0..100 {
            let start = p * TREE_PAGE;
            for (request, from, n) in t.want(start..start + 10) {
                assert!(t.answer(request, rows(from, n)));
            }
        }
        assert!(
            t.rows_kept() <= TREE_PAGES_KEPT * TREE_PAGE,
            "{}",
            t.rows_kept()
        );
        // The last page is asked only as far as the list goes.
        let asked = t.want(49_990..50_000);
        assert_eq!(asked.last().map(|a| (a.1, a.2)), Some((49_920, 80)));
        // Nothing past the end.
        assert!(t.want(50_000..50_100).is_empty());
    }

    #[test]
    fn stale_hex_answers_are_dropped_and_a_failed_page_retries() {
        let id = WorkbenchId(3);
        let mut s = WorkbenchHexSource::new(id);
        let file = HexFile::Entry("base.apk/classes.dex".into());
        s.request_page(&file, 2);
        s.request_page(&file, 2);
        let cmds = s.take_commands();
        assert_eq!(cmds.len(), 1, "one request per page on its way");
        let WorkbenchCommand::HexPage {
            request, page: 2, ..
        } = cmds[0]
        else {
            panic!("{cmds:?}");
        };
        let page = |bytes: Vec<u8>| WorkbenchUpdate::Page {
            file: file.clone(),
            page: 2,
            bytes,
            total: 10 * HEX_PAGE,
        };
        // Another request's page is not ours.
        assert!(s.answer(request + 1, page(vec![1])).is_err());
        // A failed read fails the page; Retry asks again with a new request.
        let failed = WorkbenchUpdate::Failed(aemu_core::UserError {
            title: "x".into(),
            next_step: String::new(),
            details: String::new(),
        });
        assert_eq!(
            s.answer(request, failed).ok(),
            Some(HexAnswer::PageFailed(2))
        );
        s.request_page(&file, 2);
        let WorkbenchCommand::HexPage { request: again, .. } = s.take_commands()[0] else {
            panic!("asked again");
        };
        assert_ne!(again, request);
        assert!(
            s.answer(request, page(vec![1])).is_err(),
            "the old one is stale"
        );
        assert!(matches!(
            s.answer(again, page(vec![7; HEX_PAGE as usize])),
            Ok(HexAnswer::Page { page: 2, .. })
        ));
    }

    #[test]
    fn two_searches_never_share_a_request() {
        let mut s = WorkbenchHexSource::new(WorkbenchId(1));
        let file = HexFile::Apk("base.apk".into());
        let needle = HexNeedle::Utf8("key".into());
        s.search(&file, &needle, 0);
        s.cancel_search(&file);
        s.search(&file, &needle, 0);
        let cmds = s.take_commands();
        let requests: Vec<u64> = cmds
            .iter()
            .filter_map(|c| match c {
                WorkbenchCommand::HexSearch { request, .. } => Some(*request),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 2);
        assert_ne!(requests[0], requests[1]);
        assert!(
            cmds.iter()
                .any(|c| matches!(c, WorkbenchCommand::CancelSearch(WorkbenchId(1))))
        );
        let hits = |done| WorkbenchUpdate::SearchHits {
            hits: vec![5],
            done,
            more: false,
        };
        // The cancelled search's hits are dropped.
        assert!(s.answer(requests[0], hits(true)).is_err());
        assert_eq!(
            s.answer(requests[1], hits(true)).ok(),
            Some(HexAnswer::Hits {
                hits: vec![5],
                done: true,
                more: false
            })
        );
        assert!(s.answer(requests[1], hits(true)).is_err(), "ended");
    }

    #[test]
    fn hex_view_keeps_at_most_16_pages() {
        let file = HexFile::Entry("base.apk/big.bin".into());
        let mut view = HexView::paged(file.clone(), 100 * HEX_PAGE);
        let mut s = WorkbenchHexSource::new(WorkbenchId(1));
        for p in 0..40 {
            s.request_page(&file, p);
        }
        for c in s.take_commands() {
            let WorkbenchCommand::HexPage { request, page, .. } = c else {
                continue;
            };
            let update = WorkbenchUpdate::Page {
                file: file.clone(),
                page,
                bytes: vec![0; HEX_PAGE as usize],
                total: 100 * HEX_PAGE,
            };
            if let Ok(a) = s.answer(request, update) {
                feed(&mut view, a);
            }
        }
        assert!(view.pages_kept() > 0);
        assert!(view.pages_kept() <= 16, "{}", view.pages_kept());
    }
}
