//! Files over the edit cap open read-only and paged (plan decision 1; the
//! spec's call 3): the hex view reads its pages from the device through
//! [`DeviceHexSource`] (`ReadPages`, groups of up to 16 pages of 64 KiB, a
//! group never asked twice while it is on its way), and the text view shows
//! one page at a time, read as UTF-8 with the broken parts replaced. At
//! most 16 pages (1 MiB) are kept here, the least recently used going first.
//!
//! Searches and strings lists of a paged file run on the device
//! (`SearchFiles` with the file as the root, `FileStrings`). Their answers
//! carry no file, only the request number: the source keeps its own, and
//! drops every answer of another request, a cancelled one included (the
//! hex view's search has no id of its own).

use crate::panels::hexview::{HexSource, MAX_PAGES};
use aemu_core::{
    FileMatch, FileSearchSpec, HEX_PAGE, HexFile, HexNeedle, MAX_HEX_HITS, MAX_PAGES_PER_READ,
    SearchKind, SearchLimits, SearchStats, StringRun, ToolCommand, keys,
};
use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

/// Pages per read request (plan decision 1).
const GROUP: u64 = MAX_PAGES_PER_READ as u64;
/// Said under rows whose read failed.
pub const PAGE_FAILED: &str = "Couldn't read this part of the file";
/// Why the text view's page didn't come: the read ended before it.
pub const SHORT_READ: &str = "Short read";

/// Request numbers of searches and strings lists: one sequence for the
/// whole app, so no two requests share one.
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_request() -> u64 {
    NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
}

/// What a search answer means for the hex view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchAnswer {
    Hits {
        hits: Vec<u64>,
        done: bool,
        more: bool,
    },
    /// The search stopped early: the hits so far, then the reason.
    Failed {
        hits: Vec<u64>,
        reason: &'static str,
    },
}

/// What a strings answer means for the hex view.
#[derive(Debug)]
pub enum StringsAnswer {
    Runs {
        runs: Vec<StringRun>,
        done: bool,
        more: bool,
    },
    Failed {
        runs: Vec<StringRun>,
        reason: &'static str,
    },
}

/// The device side of a paged hex view. The hex view calls it while it
/// draws; it only queues commands and pages, which the viewer sends and
/// hands on after the pass.
pub struct DeviceHexSource {
    path: String,
    /// The file's size, once the first pages came.
    pub total: Option<u64>,
    /// Pages kept, the most recently used last.
    cache: VecDeque<(u64, Vec<u8>)>,
    /// The first pages of the reads on their way.
    in_flight: BTreeSet<u64>,
    /// Pages the hex view asked for and hasn't had.
    wanted: BTreeSet<u64>,
    /// Pages to hand to the hex view.
    deliver: Vec<(u64, Vec<u8>)>,
    /// Pages whose read failed, for the hex view.
    failed: Vec<u64>,
    commands: Vec<ToolCommand>,
    search: Option<u64>,
    /// Hits of the running search so far.
    search_hits: usize,
    strings: Option<u64>,
    /// The page the text view waits for (its group's read is on its way).
    text_wanted: Option<u64>,
    /// The text view's page whose read failed, and why: never asked again
    /// until Retry.
    text_failed: Option<(u64, String)>,
}

impl std::fmt::Debug for DeviceHexSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceHexSource")
            .field("path_len", &self.path.len())
            .field("total", &self.total)
            .field("cached", &self.cache.len())
            .field("in_flight", &self.in_flight.len())
            .finish()
    }
}

impl DeviceHexSource {
    pub fn new(path: String) -> DeviceHexSource {
        DeviceHexSource {
            path,
            total: None,
            cache: VecDeque::new(),
            in_flight: BTreeSet::new(),
            wanted: BTreeSet::new(),
            deliver: Vec::new(),
            failed: Vec::new(),
            commands: Vec::new(),
            search: None,
            search_hits: 0,
            strings: None,
            text_wanted: None,
            text_failed: None,
        }
    }

    pub fn file(&self) -> HexFile {
        HexFile::Device {
            path: self.path.clone(),
        }
    }

    /// Asks for the first pages (the size comes with them).
    pub fn start(&mut self) {
        self.ask_group(0);
    }

    /// The commands to send.
    pub fn take_commands(&mut self) -> Vec<ToolCommand> {
        std::mem::take(&mut self.commands)
    }

    /// The pages read for the hex view, and the pages that failed.
    pub fn take_pages(&mut self) -> (Vec<(u64, Vec<u8>)>, Vec<u64>) {
        (
            std::mem::take(&mut self.deliver),
            std::mem::take(&mut self.failed),
        )
    }

    fn pages_total(&self) -> Option<u64> {
        self.total.map(|t| t.div_ceil(HEX_PAGE))
    }

    fn ask_group(&mut self, first: u64) {
        if self.in_flight.contains(&first) {
            return;
        }
        let count = match self.pages_total() {
            Some(n) if first >= n => return,
            Some(n) => (n - first).min(GROUP),
            None => GROUP,
        };
        self.in_flight.insert(first);
        self.commands.push(ToolCommand::ReadPages {
            path: self.path.clone(),
            first,
            count: count as u32,
        });
    }

    /// A page kept here (it moves to the most recently used end).
    pub fn page(&mut self, page: u64) -> Option<&[u8]> {
        let at = self.cache.iter().position(|(p, _)| *p == page)?;
        let entry = self.cache.remove(at)?;
        self.cache.push_back(entry);
        self.cache.back().map(|(_, b)| b.as_slice())
    }

    /// Asks for `page` for the text view (no hex view waits for it). A
    /// page whose read failed is not asked again: only Retry asks.
    pub fn want_text_page(&mut self, page: u64) {
        if self.cache.iter().any(|(p, _)| *p == page) {
            return;
        }
        if self.text_failed.as_ref().is_some_and(|(p, _)| *p == page) {
            return;
        }
        self.text_wanted = Some(page);
        self.ask_group(page - page % GROUP);
    }

    /// Why the text view's `page` couldn't be read, while it isn't kept.
    pub fn text_failure(&self, page: u64) -> Option<&str> {
        match &self.text_failed {
            Some((p, reason)) if *p == page => Some(reason),
            _ => None,
        }
    }

    /// Retry: forgets the failure of `page` and asks for it once.
    pub fn retry_text_page(&mut self, page: u64) {
        if self.text_failure(page).is_some() {
            self.text_failed = None;
            self.want_text_page(page);
        }
    }

    fn keep(&mut self, page: u64, bytes: Vec<u8>) {
        self.cache.retain(|(p, _)| *p != page);
        self.cache.push_back((page, bytes));
        while self.cache.len() > MAX_PAGES {
            self.cache.pop_front();
        }
    }

    /// Pages from `first` on arrived; `total` is the file's size then.
    pub fn arrived(&mut self, first: u64, bytes: &[u8], total: u64) {
        self.total = Some(total);
        let group = first - first % GROUP;
        self.in_flight.remove(&first);
        self.in_flight.remove(&group);
        let mut got = 0;
        for (i, chunk) in bytes.chunks(HEX_PAGE as usize).enumerate() {
            let page = first + i as u64;
            got += 1;
            if self.wanted.remove(&page) {
                self.deliver.push((page, chunk.to_vec()));
            }
            self.keep(page, chunk.to_vec());
        }
        if let Some(page) = self.text_wanted {
            if (first..first + got).contains(&page) {
                self.text_wanted = None;
                self.text_failed = None;
            } else if page >= first && page < first.saturating_add(GROUP) {
                // Its read came back without it.
                self.text_wanted = None;
                self.text_failed = Some((page, SHORT_READ.to_owned()));
            }
        }
        // A page asked for that didn't come: a short read.
        let last = first + GROUP.max(got);
        let missing: Vec<u64> = self.wanted.range(first + got..last).copied().collect();
        for page in missing {
            self.wanted.remove(&page);
            self.failed.push(page);
        }
    }

    /// A read of this file failed: every page on its way failed (the
    /// answer doesn't say which read it was).
    pub fn read_failed(&mut self, reason: &str) {
        if let Some(page) = self.text_wanted
            && self.in_flight.contains(&(page - page % GROUP))
        {
            self.text_wanted = None;
            self.text_failed = Some((page, reason.to_owned()));
        }
        self.in_flight.clear();
        self.failed.extend(std::mem::take(&mut self.wanted));
    }

    /// The running search's request.
    #[cfg(test)]
    pub fn search_request(&self) -> Option<u64> {
        self.search
    }

    /// An answer of `SearchFiles`: `None` when it is another request's.
    pub fn search_answer(
        &mut self,
        request: u64,
        matches: &[FileMatch],
        done: Option<&SearchStats>,
    ) -> Option<SearchAnswer> {
        if self.search != Some(request) {
            return None;
        }
        let hits: Vec<u64> = matches.iter().map(|m| m.offset).collect();
        self.search_hits += hits.len();
        let Some(stats) = done else {
            return Some(SearchAnswer::Hits {
                hits,
                done: false,
                more: false,
            });
        };
        self.search = None;
        let capped = self.search_hits >= MAX_HEX_HITS || stats.files_capped > 0;
        Some(match stats.stopped {
            Some(reason) if !capped => SearchAnswer::Failed { hits, reason },
            _ => SearchAnswer::Hits {
                hits,
                done: true,
                more: capped,
            },
        })
    }

    /// An answer of `FileStrings`: `None` when it is another request's.
    pub fn strings_answer(
        &mut self,
        request: u64,
        runs: Vec<StringRun>,
        done: bool,
        more: bool,
        stopped: Option<&'static str>,
    ) -> Option<StringsAnswer> {
        if self.strings != Some(request) {
            return None;
        }
        if done {
            self.strings = None;
        }
        Some(match stopped {
            Some(reason) if done => StringsAnswer::Failed { runs, reason },
            _ => StringsAnswer::Runs { runs, done, more },
        })
    }
}

/// A search pattern in `SearchFiles`' hex form: bytes as two digits, `??`
/// for any byte, separated by spaces.
pub fn hex_pattern(needle: &HexNeedle) -> String {
    let bytes: Vec<Option<u8>> = match needle {
        HexNeedle::Bytes(b) => b.clone(),
        HexNeedle::Utf8(s) => s.bytes().map(Some).collect(),
        HexNeedle::Utf16le(s) => s
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .map(Some)
            .collect(),
    };
    bytes
        .iter()
        .map(|b| b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}")))
        .collect::<Vec<_>>()
        .join(" ")
}

impl HexSource for DeviceHexSource {
    fn request_page(&mut self, _file: &HexFile, page: u64) {
        if let Some(bytes) = self.page(page).map(<[u8]>::to_vec) {
            self.deliver.push((page, bytes));
            return;
        }
        self.wanted.insert(page);
        self.ask_group(page - page % GROUP);
    }

    fn search(&mut self, _file: &HexFile, needle: &HexNeedle, _from: u64) {
        let request = next_request();
        self.search = Some(request);
        self.search_hits = 0;
        let spec = FileSearchSpec {
            root: self.path.clone(),
            pattern: hex_pattern(needle),
            kind: SearchKind::Hex,
            limits: SearchLimits {
                max_matches: MAX_HEX_HITS,
                max_per_file: MAX_HEX_HITS,
                largest_file: SearchLimits::CEILING.largest_file,
                max_bytes: SearchLimits::CEILING.max_bytes,
                ..SearchLimits::DEFAULT
            },
            ..FileSearchSpec::default()
        };
        self.commands
            .push(ToolCommand::SearchFiles { spec, request });
    }

    fn cancel_search(&mut self, _file: &HexFile) {
        // Its own stop: a Search in files of the panel keeps running.
        if let Some(request) = self.search.take() {
            self.commands
                .push(ToolCommand::CancelAction(keys::search_files_for(request)));
        }
    }

    fn strings(&mut self, _file: &HexFile, min_len: usize) {
        let request = next_request();
        self.strings = Some(request);
        self.commands.push(ToolCommand::FileStrings {
            path: self.path.clone(),
            min_len,
            request,
        });
    }

    fn cancel_strings(&mut self, _file: &HexFile) {
        if self.strings.take().is_some() {
            self.commands
                .push(ToolCommand::CancelAction(keys::file_strings()));
        }
    }

    fn supports_strings(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_are_asked_once_per_group_and_handed_on_when_they_come() {
        let mut s = DeviceHexSource::new("/x/big".into());
        let f = s.file();
        s.start();
        s.request_page(&f, 3);
        s.request_page(&f, 4);
        let cmds = s.take_commands();
        assert!(
            matches!(
                &cmds[..],
                [ToolCommand::ReadPages {
                    first: 0,
                    count: 16,
                    ..
                }]
            ),
            "{cmds:?}"
        );
        s.arrived(0, &vec![7u8; 16 * HEX_PAGE as usize], 100 * HEX_PAGE);
        let (pages, failed) = s.take_pages();
        assert_eq!(pages.iter().map(|p| p.0).collect::<Vec<_>>(), [3, 4]);
        assert!(failed.is_empty());
        // Kept: asked again, it comes from here.
        s.request_page(&f, 3);
        assert!(s.take_commands().is_empty());
        assert_eq!(s.take_pages().0.len(), 1);
        // The last group is asked only as far as the file goes.
        s.request_page(&f, 99);
        let cmds = s.take_commands();
        assert!(
            matches!(
                &cmds[..],
                [ToolCommand::ReadPages {
                    first: 96,
                    count: 4,
                    ..
                }]
            ),
            "{cmds:?}"
        );
    }

    #[test]
    fn a_short_or_failed_read_fails_the_pages_waiting() {
        let mut s = DeviceHexSource::new("/x/big".into());
        let f = s.file();
        s.start();
        s.request_page(&f, 2);
        s.arrived(0, &vec![0u8; HEX_PAGE as usize], 16 * HEX_PAGE);
        assert_eq!(s.take_pages().1, [2], "page 2 never came");
        s.request_page(&f, 20);
        s.read_failed(PAGE_FAILED);
        assert_eq!(s.take_pages().1, [20]);
    }

    #[test]
    fn hex_patterns_spell_every_needle() {
        assert_eq!(
            hex_pattern(&HexNeedle::Bytes(vec![Some(0xde), None, Some(1)])),
            "de ?? 01"
        );
        assert_eq!(hex_pattern(&HexNeedle::Utf8("Ab".into())), "41 62");
        assert_eq!(hex_pattern(&HexNeedle::Utf16le("A".into())), "41 00");
    }

    #[test]
    fn strings_of_another_request_are_dropped() {
        let mut s = DeviceHexSource::new("/x/big".into());
        let f = s.file();
        s.strings(&f, 4);
        let Some(ToolCommand::FileStrings { request, .. }) = s.take_commands().pop() else {
            panic!("asked");
        };
        assert!(
            s.strings_answer(request + 1, vec![], true, false, None)
                .is_none()
        );
        assert!(matches!(
            s.strings_answer(request, vec![], true, false, Some("cut")),
            Some(StringsAnswer::Failed { reason: "cut", .. })
        ));
        assert!(
            s.strings_answer(request, vec![], true, false, None)
                .is_none(),
            "ended"
        );
    }
}
