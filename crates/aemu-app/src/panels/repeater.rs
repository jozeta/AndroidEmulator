//! The Traffic tab's Repeater view: named tabs, each with a Target field
//! (the only place the server is named), the raw request (head and body),
//! "Update Content-Length", a timeout, Send / Cancel, and the response of
//! the send shown, with the last [`MAX_HISTORY`] sends behind ◀ ▶.
//!
//! Tabs live in this window's memory only (lost when it closes or the app
//! quits); the core keeps the rates and records each send as a flow with
//! origin "Repeater" on the window's device.
//!
//! Responses came from the network and are untrusted: heads and bodies are
//! cut, made plain (`sanitize_line`) and drawn as plain labels only; a
//! binary body shows only its size. The request fields hold the user's own
//! text, shown only inside their text fields.

use super::compare::{CompareSource, CompareView, ResponseCopy};
use super::inspector::{is_http_request, is_text, plain_body};
use super::intercept::{invisible_count, invisible_note};
use super::intruder::{ATTACK, Intruder, NEEDS_TEXT_BODY};
use super::rawedit::RawEditor;
use crate::model::format_bytes;
use crate::pickers::Pick;
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    ANALYSIS_BODY, BodyDecoding, BodyForm, CUT_NOT_DECODED, Command, Event, FlowDetail, FlowId,
    FlowStore, MAX_EDIT_BODY, Protocol, RepeaterBody, RepeaterCommand, RepeaterRequest,
    RepeaterResponse, RequestHead, Side, curl_parts, editable_text, parse_target,
    pretty_json_checked, render_request_head, sanitize_line,
};
use egui::{Button, Id, Key, Label, Modifiers, RichText, ScrollArea, TextEdit, Ui, vec2};
use std::fmt;
use std::sync::Arc;

/// Tabs per window at most.
pub const MAX_TABS: usize = 20;
/// Sends a tab remembers at most.
pub const MAX_HISTORY: usize = 20;
/// Why a 21st tab isn't opened.
pub const TOO_MANY_TABS: &str = "A window has at most 20 Repeater tabs; close one to open another";
/// Why a flow can't be sent to the Repeater.
pub const NOT_HTTP: &str = "Only HTTP requests can be sent to the Repeater";
/// The flow to send is no longer stored.
pub const FLOW_GONE: &str = "That flow is no longer stored";
/// The view with no tab.
pub const NO_TABS: &str = "No Repeater tabs yet. In Flows, right-click a request and choose Send to Repeater, or start a new tab.";
/// The response pane before the first send.
pub const NOT_SENT: &str = "Send the request to see the server's response here.";
/// While a send waits for its answer.
pub const WAITING: &str = "Waiting for the server…";
/// A send cancelled by the user.
pub const CANCELLED: &str = "Cancelled (the server may have received it)";
/// The button that compares the send shown with the one before.
pub const COMPARE_PREVIOUS: &str = "Compare with previous";
/// The Target field's hint.
pub const TARGET_HINT: &str = "https://api.example.com";
/// The head of a new tab.
const NEW_HEAD: &str = "GET / HTTP/1.1\r\n";
/// The timeout of a new tab, in seconds, and its range.
const DEFAULT_TIMEOUT: u16 = 30;
const MAX_TIMEOUT: u16 = 180;
/// Response body bytes a tab's history keeps in all (older bodies are let
/// go first).
const HISTORY_BYTES: usize = 8 * 1024 * 1024;
/// Response body bytes drawn at most.
const SHOWN_BODY: usize = 256 * 1024;
/// Characters of a tab name at most.
const NAME_CHARS: usize = 40;
/// Characters of a response head line drawn at most.
const LINE_CHARS: usize = 2000;
/// Characters of a host drawn in the mismatch line.
const HOST_CHARS: usize = 120;

/// A binary request body kept in the flow store: flow `flow` of the store
/// of epoch `epoch`, `len` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredBody {
    pub flow: FlowId,
    pub epoch: u64,
    pub len: u64,
}

/// What became of a send.
#[derive(Clone, PartialEq, Eq)]
enum Outcome {
    Waiting,
    Answered(RepeaterResponse),
    /// Why it wasn't sent or failed (one plain line).
    Failed(String),
    Cancelled,
}

/// One send of a tab: the request as sent and what became of it.
#[derive(Clone)]
struct Sent {
    request: RepeaterRequest,
    stored_len: u64,
    outcome: Outcome,
    /// The response body was let go to keep the history small.
    body_dropped: bool,
}

impl Sent {
    /// Response bytes this send holds: its body and its decoded copy.
    fn held(&self) -> usize {
        match &self.outcome {
            Outcome::Answered(r) => {
                r.body.len()
                    + match &r.decoded {
                        BodyDecoding::Decoded { body, .. } => body.len(),
                        _ => 0,
                    }
            }
            _ => 0,
        }
    }
}

/// "Copy as cURL" of a send: the request as a flow and its body, or why
/// it can't be made.
pub type CurlParts = Result<(FlowDetail, Option<Vec<u8>>), String>;

/// A response made ready to draw.
struct ResponseView {
    /// The history entry and Pretty JSON it was made for.
    key: (usize, bool),
    status: String,
    facts: String,
    /// Headers, a blank line and the body's lines, plain.
    lines: Vec<String>,
    note: Option<String>,
}

pub struct RepeaterTab {
    /// The tab's number in its window (the core's `tab`).
    pub id: u64,
    pub name: String,
    pub target: String,
    pub editor: RawEditor,
    /// The body to send is a stored flow's (a binary one), not the text.
    pub stored: Option<StoredBody>,
    pub update_length: bool,
    pub timeout_secs: u16,
    /// Show a JSON response body indented.
    pub pretty: bool,
    busy: bool,
    /// The token of the send waiting (only its answer is taken).
    send_id: u64,
    history: Vec<Sent>,
    /// The history entry shown.
    at: Option<usize>,
    view: Option<ResponseView>,
    /// The request as the tab opened (closing an unchanged, never-sent
    /// tab doesn't ask).
    opened: RepeaterRequest,
    /// "Compare with previous" was clicked (the view opens it).
    compare_asked: bool,
    /// The tab is in Intruder mode ("Attack…").
    pub attacking: bool,
    pub intruder: Intruder,
}

/// Lengths only: the request may hold credentials.
impl fmt::Debug for RepeaterTab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepeaterTab")
            .field("id", &self.id)
            .field("target", &format_args!("<{} bytes>", self.target.len()))
            .field("editor", &self.editor)
            .field("stored", &self.stored)
            .field("busy", &self.busy)
            .field("history", &self.history.len())
            .field("attacking", &self.attacking)
            .field("intruder", &self.intruder)
            .finish_non_exhaustive()
    }
}

/// The note that stands for a stored body.
fn stored_note(s: &StoredBody) -> String {
    format!(
        "The stored body of flow {} ({} bytes) is sent as it is",
        s.flow.0, s.len
    )
}

/// "Binary body, N bytes".
fn binary_note(len: u64) -> String {
    format!("Binary body, {len} bytes")
}

/// The question before closing tab `name`.
fn close_question(name: &str) -> String {
    format!("Close \u{201c}{name}\u{201d}? Its history will be lost.")
}

impl RepeaterTab {
    fn new(id: u64, name: String) -> RepeaterTab {
        let mut t = RepeaterTab {
            id,
            name,
            target: String::new(),
            editor: RawEditor {
                head: NEW_HEAD.into(),
                body: Some(String::new()),
                body_note: None,
            },
            stored: None,
            update_length: true,
            timeout_secs: DEFAULT_TIMEOUT,
            pretty: false,
            busy: false,
            send_id: 0,
            history: Vec::new(),
            at: None,
            view: None,
            compare_asked: false,
            attacking: false,
            intruder: Intruder::default(),
            opened: RepeaterRequest {
                target: String::new(),
                head: String::new(),
                body: RepeaterBody::Text(String::new()),
                update_length: true,
                timeout_secs: DEFAULT_TIMEOUT,
            },
        };
        t.opened = t.request();
        t
    }

    /// Closing asks first: the tab has sends or Intruder results, or a
    /// request changed from how it opened.
    fn asks_before_closing(&self) -> bool {
        !self.history.is_empty() || self.intruder.has_results() || self.request() != self.opened
    }

    /// The request as the tab holds it now.
    pub fn request(&self) -> RepeaterRequest {
        RepeaterRequest {
            target: self.target.trim().to_string(),
            head: self.editor.head.clone(),
            body: match self.stored {
                Some(s) => RepeaterBody::Stored {
                    flow: s.flow,
                    epoch: s.epoch,
                },
                None => RepeaterBody::Text(self.editor.body.clone().unwrap_or_default()),
            },
            update_length: self.update_length,
            timeout_secs: self.timeout_secs.clamp(1, MAX_TIMEOUT),
        }
    }

    /// The send shown and how many there are, counted from 1 (tests).
    #[cfg(test)]
    pub fn position(&self) -> Option<(usize, usize)> {
        self.at.map(|i| (i + 1, self.history.len()))
    }

    /// Response bytes the history holds, raw and decoded (tests).
    #[cfg(test)]
    pub fn held_bytes(&self) -> usize {
        self.history.iter().map(Sent::held).sum()
    }

    /// The status line of the response shown, plain (tests).
    #[cfg(test)]
    pub fn shown_status(&self) -> Option<String> {
        match &self.history.get(self.at?)?.outcome {
            Outcome::Answered(r) => Some(status_line(r)),
            _ => None,
        }
    }

    /// Shows the send before the one shown (and its request); whether
    /// there was one.
    pub fn back(&mut self) -> bool {
        match self.at {
            Some(i) if i > 0 && !self.busy => {
                self.show(i - 1);
                true
            }
            _ => false,
        }
    }

    /// Shows the send after the one shown; whether there was one.
    pub fn forward(&mut self) -> bool {
        match self.at {
            Some(i) if i + 1 < self.history.len() && !self.busy => {
                self.show(i + 1);
                true
            }
            _ => false,
        }
    }

    /// Shows history entry `i` with its request in the fields.
    fn show(&mut self, i: usize) {
        let Some(sent) = self.history.get(i) else {
            return;
        };
        let r = &sent.request;
        self.target.clone_from(&r.target);
        self.editor.head.clone_from(&r.head);
        self.update_length = r.update_length;
        self.timeout_secs = r.timeout_secs;
        match &r.body {
            RepeaterBody::Text(t) => {
                self.stored = None;
                self.editor.body = Some(t.clone());
                self.editor.body_note = None;
            }
            RepeaterBody::Stored { flow, epoch } => {
                let s = StoredBody {
                    flow: *flow,
                    epoch: *epoch,
                    len: sent.stored_len,
                };
                self.editor.body = None;
                self.editor.body_note = Some(stored_note(&s));
                self.stored = Some(s);
            }
        }
        self.at = Some(i);
        self.view = None;
    }

    /// Sends the request as it stands (once at a time), as send
    /// `send_id`.
    fn send(&mut self, window: &str, send_id: u64, out: &mut Vec<Command>) {
        if self.busy {
            return;
        }
        self.send_id = send_id;
        let request = self.request();
        self.history.push(Sent {
            request: request.clone(),
            stored_len: self.stored.map_or(0, |s| s.len),
            outcome: Outcome::Waiting,
            body_dropped: false,
        });
        if self.history.len() > MAX_HISTORY {
            let extra = self.history.len() - MAX_HISTORY;
            self.history.drain(..extra);
        }
        self.at = Some(self.history.len() - 1);
        self.view = None;
        self.busy = true;
        out.push(Command::Repeater(RepeaterCommand::Send {
            window: window.to_string(),
            tab: self.id,
            send_id,
            request,
        }));
    }

    /// Cancels the send waiting (the core sends nothing back for it).
    fn cancel(&mut self, window: &str, out: &mut Vec<Command>) {
        if !self.busy {
            return;
        }
        self.busy = false;
        self.settle(Outcome::Cancelled);
        out.push(Command::Repeater(RepeaterCommand::Cancel {
            window: window.to_string(),
            tab: self.id,
        }));
    }

    /// The waiting send's end.
    fn settle(&mut self, outcome: Outcome) {
        if let Some(last) = self.history.last_mut()
            && last.outcome == Outcome::Waiting
        {
            last.outcome = outcome;
        }
        self.at = self.history.len().checked_sub(1);
        self.view = None;
        self.keep_history_small();
    }

    /// The core's answer to send `send_id` of this tab (ignored unless
    /// that send still waits: a cancelled one may still answer, also after
    /// the next send started).
    fn answer(&mut self, send_id: u64, result: &Result<RepeaterResponse, aemu_core::UserError>) {
        if !self.busy || send_id != self.send_id {
            return;
        }
        self.busy = false;
        self.settle(match result {
            Ok(r) => Outcome::Answered(r.clone()),
            Err(e) => Outcome::Failed(super::traffic::error_line(e)),
        });
    }

    /// Lets the oldest response bodies go, each with its decoded copy,
    /// while the history holds more than [`HISTORY_BYTES`] of both (the
    /// newest stays).
    fn keep_history_small(&mut self) {
        let mut total: usize = self.history.iter().map(Sent::held).sum();
        let last = self.history.len().saturating_sub(1);
        for (i, s) in self.history.iter_mut().enumerate() {
            if total <= HISTORY_BYTES || i == last {
                break;
            }
            let held = s.held();
            if held > 0
                && let Outcome::Answered(r) = &mut s.outcome
            {
                // The raw body and its decoded copy go together.
                total -= held;
                r.body = Vec::new();
                r.decoded = BodyDecoding::Plain;
                s.body_dropped = true;
            }
        }
    }

    /// Compare with previous: the response of the send shown against the
    /// one before, when both were answered.
    pub fn compare_previous(&self) -> Option<CompareView> {
        let at = self.at?;
        let before = at.checked_sub(1)?;
        let side = |i: usize| -> Option<(String, Arc<ResponseCopy>)> {
            let sent = self.history.get(i)?;
            let Outcome::Answered(r) = &sent.outcome else {
                return None;
            };
            // The body as shown: decoded when it was; an older body let go
            // is said in the title and in place of the body.
            let body = match &r.decoded {
                _ if sent.body_dropped => Vec::new(),
                BodyDecoding::Decoded { body, .. } => body.clone(),
                _ => r.body.clone(),
            };
            let mut title = format!("{} · send {}", self.name, i + 1);
            if sent.body_dropped {
                title.push_str(" (body not kept)");
            }
            let copy = ResponseCopy {
                head: r.head.clone(),
                body,
                dropped: sent.body_dropped,
            };
            Some((title, Arc::new(copy)))
        };
        let ((ta, a), (tb, b)) = (side(before)?, side(at)?);
        Some(CompareView::new(
            [ta, tb],
            CompareSource::Responses { a, b },
        ))
    }

    /// Uses a text body instead of the stored one.
    fn use_text_body(&mut self) {
        self.stored = None;
        self.editor.body = Some(String::new());
        self.editor.body_note = None;
    }
}

/// The status line of `r`, plain.
fn status_line(r: &RepeaterResponse) -> String {
    let first = r.head.split("\r\n").next().unwrap_or_default();
    sanitize_line(&truncate(first, LINE_CHARS), false)
}

impl ResponseView {
    fn of(sent: &Sent, key: (usize, bool)) -> Option<ResponseView> {
        let Outcome::Answered(r) = &sent.outcome else {
            return None;
        };
        let mut lines: Vec<String> = r
            .head
            .split("\r\n")
            .skip(1)
            .filter(|l| !l.is_empty())
            .map(|l| sanitize_line(&truncate(l, LINE_CHARS), false))
            .collect();
        let protocol = match r.protocol {
            Protocol::Http2 => "HTTP/2",
            Protocol::Http1 => "HTTP/1.1",
        };
        let mut facts = format!(
            "{} · {} ms · {protocol}",
            format_bytes(r.body_len),
            r.elapsed_ms
        );
        if let Some(f) = r.flow {
            facts.push_str(&format!(" · flow {}", f.0));
        }
        // A gzip or deflate body is shown decoded (at most 1 MiB of it);
        // another encoding stays binary, with the reason.
        let (body, total, decoded, not_decoded) = match &r.decoded {
            BodyDecoding::Decoded { encoding, body } if !sent.body_dropped => {
                facts.push_str(&format!(
                    " · {}-decoded",
                    sanitize_line(&truncate(encoding, 20), false)
                ));
                (body.as_slice(), body.len() as u64, true, None)
            }
            BodyDecoding::Cut { .. } => (
                r.body.as_slice(),
                r.body_len,
                false,
                Some(CUT_NOT_DECODED.to_string()),
            ),
            BodyDecoding::NotDecoded { encoding, why } => (
                r.body.as_slice(),
                r.body_len,
                false,
                Some(format!(
                    "{}: not decoded, {why}",
                    sanitize_line(&truncate(encoding, 20), false)
                )),
            ),
            _ => (r.body.as_slice(), r.body_len, false, None),
        };
        let shown = body.get(..body.len().min(SHOWN_BODY)).unwrap_or_default();
        let mut note = None;
        if sent.body_dropped {
            note = Some(match r.flow {
                Some(f) => format!(
                    "This older body isn't kept here; flow {} of the live traffic has it",
                    f.0
                ),
                None => "This older body isn't kept here".to_string(),
            });
        } else if matches!(r.decoded, BodyDecoding::Cut { .. }) {
            note = not_decoded;
        } else if let Some(why) = not_decoded {
            note = Some(format!("{} ({why})", binary_note(r.body_len)));
        } else if !shown.is_empty() {
            if is_text(shown) {
                let text = match std::str::from_utf8(shown) {
                    Ok(t) => t,
                    Err(e) => std::str::from_utf8(&shown[..e.valid_up_to()]).unwrap_or(""),
                };
                let pretty = if key.1 {
                    pretty_json_checked(text)
                } else {
                    None
                };
                lines.push(String::new());
                lines.extend(
                    plain_body(pretty.as_deref().unwrap_or(text))
                        .split('\n')
                        .map(str::to_owned),
                );
                if total > shown.len() as u64 {
                    // The decoder stops at 1 MiB: its length is then a
                    // floor, not the body's size.
                    let of = match decoded {
                        true if total >= ANALYSIS_BODY as u64 => {
                            format!("the first {} decoded", format_bytes(total))
                        }
                        true => format!("{} decoded", format_bytes(total)),
                        false => format_bytes(total),
                    };
                    note = Some(format!(
                        "Showing the first {} of {of}",
                        format_bytes(shown.len() as u64)
                    ));
                }
            } else if decoded {
                note = Some(format!("{} (decoded: binary)", binary_note(total)));
            } else {
                note = Some(binary_note(r.body_len));
            }
        }
        Some(ResponseView {
            key,
            status: status_line(r),
            facts,
            lines,
            note,
        })
    }
}

/// The line that says the `Host` header names another server than the
/// target, if it does (plain text).
pub fn host_mismatch(target: &str, head: &str) -> Option<String> {
    let t = parse_target(target).ok()?;
    let host = head
        .split('\n')
        .skip(1)
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .take_while(|l| !l.is_empty())
        .find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("host")
                .then(|| value.trim().to_string())
        })?;
    let default = if t.scheme == "https" { 443 } else { 80 };
    let name = if t.host.contains(':') {
        format!("[{}]", t.host)
    } else {
        t.host.clone()
    };
    let goes_to = if t.port == default {
        name.clone()
    } else {
        format!("{name}:{}", t.port)
    };
    let given = host.to_ascii_lowercase();
    let given = given.strip_suffix(&format!(":{default}")).unwrap_or(&given);
    if given == goes_to.to_ascii_lowercase() {
        return None;
    }
    let plain = |s: &str| sanitize_line(&truncate(s, HOST_CHARS), false);
    Some(format!(
        "The Host header says {}; the request goes to {}",
        plain(&host),
        plain(&goes_to)
    ))
}

/// The target of flow `d`: its scheme and host, and the port its `Host`
/// header names for that host (none for the scheme's own port).
fn target_of(d: &FlowDetail) -> String {
    let s = &d.summary;
    let scheme = s.scheme.to_ascii_lowercase();
    let default = if scheme == "https" { 443 } else { 80 };
    let host = if s.host.contains(':') && !s.host.starts_with('[') {
        format!("[{}]", s.host)
    } else {
        s.host.clone()
    };
    let port = d
        .req_headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
        .and_then(|v| v.trim().rsplit_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case(&host))
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .unwrap_or(default);
    if port == default {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}

/// The Repeater view of a window: its tabs (in memory only).
#[derive(Debug, Default)]
pub struct RepeaterView {
    tabs: Vec<RepeaterTab>,
    /// The open tab's index.
    open: usize,
    next_id: u64,
    /// Why the last tab wasn't opened, plain.
    refusal: Option<String>,
    /// The tab being renamed and its new name.
    renaming: Option<(u64, String)>,
    /// "Copy as cURL" was asked for this send's request (the Traffic tab
    /// copies it).
    curl: Option<CurlParts>,
    /// The tab whose close waits for an answer.
    closing: Option<u64>,
    /// "Compare with previous" made this comparison (the Traffic tab
    /// opens it).
    compare: Option<CompareView>,
    /// The last send's token (each send has its own).
    sends: u64,
    /// The highest Intruder run number given to a tab (an older run's late
    /// events never go to a new run).
    runs_seen: u64,
    /// The tab whose Intruder run is on: the window's only run (the core
    /// keeps one per window). Its events go to it alone.
    run_owner: Option<u64>,
    /// The payload file picker asked for.
    pick: Option<Pick>,
}

impl RepeaterView {
    #[cfg(test)]
    pub fn tab_count(&self) -> usize {
        self.tabs.len()
    }

    #[cfg(test)]
    pub fn open_tab(&self) -> Option<&RepeaterTab> {
        self.tabs.get(self.open)
    }

    #[cfg(test)]
    pub fn tab(&self, id: u64) -> Option<&RepeaterTab> {
        self.tabs.iter().find(|t| t.id == id)
    }

    #[cfg(test)]
    pub fn show_tab(&mut self, i: usize) {
        if i < self.tabs.len() {
            self.open = i;
        }
    }

    /// Who owns the window's run: the tab running one (only one can).
    fn sync_owner(&mut self) {
        let running = |id: u64| self.tabs.iter().any(|t| t.id == id && t.intruder.running());
        if !self.run_owner.is_some_and(running) {
            self.run_owner = self
                .tabs
                .iter()
                .find(|t| t.intruder.running())
                .map(|t| t.id);
        }
    }

    #[cfg(test)]
    pub fn open_tab_mut(&mut self) -> Option<&mut RepeaterTab> {
        self.tabs.get_mut(self.open)
    }

    /// The comparison "Compare with previous" made (once).
    pub fn take_compare(&mut self) -> Option<CompareView> {
        self.compare.take()
    }

    /// The request whose "Copy as cURL" was clicked (once): built from
    /// the send itself, never looked up in a store.
    pub fn take_curl(&mut self) -> Option<CurlParts> {
        self.curl.take()
    }

    fn add(&mut self, mut tab: RepeaterTab) -> Result<(), String> {
        if self.tabs.len() >= MAX_TABS {
            self.refusal = Some(TOO_MANY_TABS.to_string());
            return Err(TOO_MANY_TABS.to_string());
        }
        self.next_id += 1;
        tab.id = self.next_id;
        self.tabs.push(tab);
        self.open = self.tabs.len() - 1;
        self.refusal = None;
        Ok(())
    }

    /// The picker a tab asked for (once).
    pub fn take_pick(&mut self) -> Option<Pick> {
        self.pick.take()
    }

    /// The payload file chosen for tab `tab` (none: cancelled).
    pub fn payload_file_chosen(&mut self, tab: u64, path: Option<std::path::PathBuf>) {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) {
            t.intruder.file_chosen(path);
        }
    }

    /// A new Repeater tab with an Intruder result's request (target, head
    /// and text body), named after its tab.
    fn open_expanded(&mut self, name: &str, (target, head, body): (String, String, String)) {
        let mut tab = RepeaterTab::new(0, truncate(name, NAME_CHARS));
        tab.target = target;
        tab.editor.head = head;
        tab.editor.body = Some(body);
        let _ = self.add(tab);
    }

    /// Opens an empty tab.
    pub fn new_tab(&mut self) -> Result<(), String> {
        let name = format!("Tab {}", self.next_id + 1);
        self.add(RepeaterTab::new(0, name))
    }

    /// Send to Repeater: a new tab with flow `id` of `store` (whose epoch
    /// is `epoch`): its target, its request head as sent, and its body as
    /// text, or (binary, or not stored whole) as a reference to the stored
    /// body.
    pub fn open_flow(&mut self, store: &FlowStore, epoch: u64, id: FlowId) -> Result<(), String> {
        if self.tabs.len() >= MAX_TABS {
            self.refusal = Some(TOO_MANY_TABS.to_string());
            return Err(TOO_MANY_TABS.to_string());
        }
        let d = store.detail(id).ok_or_else(|| FLOW_GONE.to_string())?;
        let s = &d.summary;
        if !is_http_request(s) {
            return Err(NOT_HTTP.to_string());
        }
        let head = render_request_head(&RequestHead {
            method: s.method.clone(),
            target: s.path.clone(),
            headers: d.req_headers.clone(),
        });
        let info = &d.req_body;
        let text = if info.len == 0 {
            Some(String::new())
        } else if !info.truncated && info.len <= MAX_EDIT_BODY as u64 {
            store
                .body(id, Side::Request, BodyForm::Raw, 0, MAX_EDIT_BODY)
                .filter(|b| b.len() as u64 == info.len)
                .and_then(|b| editable_text(&b).map(str::to_owned))
        } else {
            None
        };
        let name = sanitize_line(
            &truncate(&format!("{} {}", s.method, s.host), NAME_CHARS),
            false,
        );
        let mut tab = RepeaterTab::new(0, name);
        tab.target = target_of(&d);
        tab.editor.head = head;
        match text {
            Some(t) => tab.editor.body = Some(t),
            None => {
                let stored = StoredBody {
                    flow: id,
                    epoch,
                    len: info.len,
                };
                tab.editor.body = None;
                tab.editor.body_note = Some(stored_note(&stored));
                tab.stored = Some(stored);
            }
        }
        self.add(tab)
    }

    /// Sends the open tab (tests; the view's Send does it).
    #[cfg(test)]
    pub fn send_open(&mut self, window: &str, out: &mut Vec<Command>) {
        if let Some(t) = self.tabs.get_mut(self.open) {
            self.sends += 1;
            t.send(window, self.sends, out);
        }
    }

    /// Cancels the open tab's send (tests; the view's Cancel does it).
    #[cfg(test)]
    pub fn cancel_open(&mut self, window: &str, out: &mut Vec<Command>) {
        if let Some(t) = self.tabs.get_mut(self.open) {
            t.cancel(window, out);
        }
    }

    /// Asks to close tab `id`: at once when it is blank and never sent,
    /// else after the user confirms.
    fn ask_close(&mut self, id: u64, window: &str, out: &mut Vec<Command>) {
        match self.tabs.iter().find(|t| t.id == id) {
            Some(t) if t.asks_before_closing() => self.closing = Some(id),
            Some(_) => self.close_tab(id, window, out),
            None => {}
        }
    }

    /// Closes tab `id`; a send it waits for is cancelled.
    pub fn close_tab(&mut self, id: u64, window: &str, out: &mut Vec<Command>) {
        let Some(i) = self.tabs.iter().position(|t| t.id == id) else {
            return;
        };
        self.tabs[i].cancel(window, out);
        self.tabs[i].intruder.stop(window, out);
        self.tabs.remove(i);
        self.sync_owner();
        if self.open > i || self.open >= self.tabs.len() {
            self.open = self.open.saturating_sub(1);
        }
        self.refusal = None;
        if self.renaming.as_ref().is_some_and(|(r, _)| *r == id) {
            self.renaming = None;
        }
        if self.closing == Some(id) {
            self.closing = None;
        }
    }

    /// A core event for this window (`device`).
    pub fn on_event(&mut self, device: &str, e: &Event) {
        match e {
            Event::RepeaterResult {
                window,
                tab,
                send_id,
                result,
            } if window == device => {
                if let Some(t) = self.tabs.iter_mut().find(|t| t.id == *tab) {
                    t.answer(*send_id, result);
                }
            }
            // A window runs one attack at a time, owned by the tab that
            // started it: its events go to that tab alone (its run's
            // number, or while it waits, a new run's first event or a
            // refusal, run 0). An older run's late events go nowhere.
            Event::IntruderProgress { window, run, .. } if window == device => {
                let owner = self.run_owner;
                if let Some(t) = self.tabs.iter_mut().find(|t| Some(t.id) == owner) {
                    if *run != 0 && t.intruder.run_id() == Some(*run) {
                        t.intruder.on_progress(e);
                    } else if t.intruder.awaiting() && (*run == 0 || *run > self.runs_seen) {
                        self.runs_seen = self.runs_seen.max(*run);
                        t.intruder.on_progress(e);
                    }
                }
                self.sync_owner();
            }
            Event::IntruderFileCounted {
                window,
                path,
                result,
            } if window == device => {
                for t in &mut self.tabs {
                    t.intruder.on_file_counted(path, result);
                }
            }
            _ => {}
        }
    }

    /// The view: the tab strip, then the open tab.
    pub fn ui(&mut self, ui: &mut Ui, window: &str, out: &mut Vec<Command>) {
        self.strip(ui, window, out);
        self.close_question_ui(ui, window, out);
        if let Some(why) = &self.refusal {
            let p = theme::palette_of(ui);
            ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
        }
        if self.tabs.is_empty() {
            ui.add_space(8.0);
            ui.add(Label::new(RichText::new(NO_TABS).color(theme::palette_of(ui).muted)).wrap());
            return;
        }
        let open = self.open;
        let owner = self.run_owner;
        let Some(t) = self.tabs.get_mut(open) else {
            return;
        };
        let other_runs = owner.is_some_and(|o| o != t.id);
        if let Some(parts) = tab_ui(ui, window, t, &mut self.sends, other_runs, out) {
            self.curl = Some(parts);
        }
        if std::mem::take(&mut t.compare_asked) {
            self.compare = t.compare_previous();
        }
        if t.intruder.take_want_file() {
            self.pick = Some(Pick::PayloadFile { tab: t.id });
        }
        if t.intruder.running() && self.run_owner.is_none() {
            self.run_owner = Some(t.id);
        }
        if let Some(request) = t.intruder.take_to_repeater() {
            let name = format!("{} · result", t.name);
            self.open_expanded(&name, request);
        }
    }

    /// "Close “name”? Its history will be lost." with Close tab and Keep
    /// it, while a close waits for an answer.
    fn close_question_ui(&mut self, ui: &mut Ui, window: &str, out: &mut Vec<Command>) {
        let Some(id) = self.closing else {
            return;
        };
        let Some(t) = self.tabs.iter().find(|t| t.id == id) else {
            self.closing = None;
            return;
        };
        let question = close_question(&t.name);
        let mut answer = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(question).color(theme::palette_of(ui).warn_text));
            if ui.button("Close tab").clicked() {
                answer = Some(true);
            }
            if ui.button("Keep it").clicked() {
                answer = Some(false);
            }
        });
        match answer {
            Some(true) => self.close_tab(id, window, out),
            Some(false) => self.closing = None,
            None => {}
        }
    }

    /// The tabs (a double-click or the menu renames one; × closes it) and
    /// New tab.
    fn strip(&mut self, ui: &mut Ui, window: &str, out: &mut Vec<Command>) {
        let mut close = None;
        let mut pick = None;
        let mut rename = None;
        let mut commit = false;
        let mut new = false;
        ui.horizontal_wrapped(|ui| {
            for (i, t) in self.tabs.iter().enumerate() {
                if let Some((id, name)) = &mut self.renaming
                    && *id == t.id
                {
                    let r = ui.add(
                        TextEdit::singleline(name)
                            .id(Id::unique(("repeater-rename", window, t.id)))
                            .desired_width(140.0)
                            .char_limit(NAME_CHARS),
                    );
                    if !r.has_focus() && !r.lost_focus() {
                        r.request_focus();
                    }
                    if r.lost_focus() {
                        commit = !ui.input(|i| i.key_pressed(Key::Escape));
                        if !commit {
                            rename = Some(None);
                        }
                    }
                    continue;
                }
                let label = if t.busy || t.intruder.running() {
                    format!("{} …", t.name)
                } else {
                    t.name.clone()
                };
                let r = ui.add(Button::selectable(i == self.open, label));
                if r.double_clicked() {
                    rename = Some(Some((t.id, t.name.clone())));
                } else if r.clicked() {
                    pick = Some(i);
                }
                r.context_menu(|ui| {
                    if ui.button("Rename").clicked() {
                        rename = Some(Some((t.id, t.name.clone())));
                        ui.close();
                    }
                    if ui.button("Close tab").clicked() {
                        close = Some(t.id);
                        ui.close();
                    }
                });
                if ui
                    .small_button("×")
                    .on_hover_text("Close this tab (a send under way is cancelled; asks first when it has sends or edits)")
                    .clicked()
                {
                    close = Some(t.id);
                }
            }
            if ui
                .button("New tab")
                .on_hover_text("Open an empty Repeater tab")
                .clicked()
            {
                new = true;
            }
        });
        if commit && let Some((id, name)) = self.renaming.take() {
            let name = sanitize_line(name.trim(), false);
            if !name.is_empty()
                && let Some(t) = self.tabs.iter_mut().find(|t| t.id == id)
            {
                t.name = truncate(&name, NAME_CHARS);
            }
        }
        if let Some(r) = rename {
            self.renaming = r;
        }
        if let Some(i) = pick {
            self.open = i;
        }
        if let Some(id) = close {
            self.ask_close(id, window, out);
        }
        if new {
            let _ = self.new_tab();
        }
    }
}

/// The open tab: target, switches, request and response; `sends` counts
/// the window's sends (each gets its own token). The request whose "Copy
/// as cURL" was clicked, if any.
fn tab_ui(
    ui: &mut Ui,
    window: &str,
    t: &mut RepeaterTab,
    sends: &mut u64,
    other_runs: bool,
    out: &mut Vec<Command>,
) -> Option<CurlParts> {
    let p = theme::palette_of(ui);
    let ids = (
        Id::unique(("repeater-target", window, t.id)),
        Id::unique(("repeater-editor", window, t.id)),
    );
    // ⌘/Ctrl+Enter alone sends, with the focus in this tab's fields or
    // nowhere.
    let focus = ui.memory(|m| m.focused());
    let in_tab = focus.is_none_or(|f| {
        f == ids.0 || f == RawEditor::head_id(ids.1) || f == RawEditor::body_id(ids.1)
    });
    let shortcut = !t.busy
        && !t.attacking
        && in_tab
        && ui.input_mut(|i| {
            let alone = i.events.iter().any(|e| {
                matches!(e, egui::Event::Key { key: Key::Enter, pressed: true, modifiers, .. }
                    if modifiers.command_only())
            });
            alone && i.consume_key(Modifiers::COMMAND, Key::Enter)
        });
    let mut send = shortcut;
    let mut cancel = false;
    ui.horizontal(|ui| {
        ui.label("Target");
        let width = (ui.available_width() - 90.0).max(120.0);
        ui.add_enabled(
            !t.busy && !t.intruder.asking(),
            TextEdit::singleline(&mut t.target)
                .id(ids.0)
                .hint_text(TARGET_HINT)
                .desired_width(width),
        );
        if t.attacking {
            // Intruder mode: its own Start… below.
        } else if t.busy {
            if ui
                .button("Cancel")
                .on_hover_text("Stop waiting (the server may have received it)")
                .clicked()
            {
                cancel = true;
            }
            ui.spinner();
        } else if ui
            .add(Button::new("Send"))
            .on_hover_text("Send the request to the target (⌘/Ctrl+Enter)")
            .clicked()
        {
            send = true;
        }
    });
    let target = t.target.trim();
    if !target.is_empty()
        && let Err(why) = parse_target(target)
    {
        ui.add(Label::new(RichText::new(why).color(p.bad_text).small()).wrap());
    }
    if let Some(line) = host_mismatch(target, &t.editor.head) {
        ui.add(Label::new(RichText::new(line).color(p.warn_text).small()).wrap());
    }
    if t.attacking {
        if t.intruder.toolbar_ui(ui, &mut t.editor, ids.1) {
            t.attacking = false;
        }
    } else {
        let mut attack = false;
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(
                !t.busy,
                egui::Checkbox::new(&mut t.update_length, "Update Content-Length"),
            )
            .on_hover_text("Set Content-Length to the body's length when sending");
            ui.label("Timeout");
            ui.add_enabled(
                !t.busy,
                egui::DragValue::new(&mut t.timeout_secs)
                    .range(1..=MAX_TIMEOUT)
                    .suffix(" s"),
            );
            let can_attack = !t.busy && t.stored.is_none();
            if ui
                .add_enabled(can_attack, Button::new(ATTACK))
                .on_hover_text("Intruder-lite: send variations of this request")
                .clicked()
            {
                attack = true;
            }
            if t.stored.is_some() {
                muted(ui, NEEDS_TEXT_BODY);
            }
        });
        if attack {
            t.attacking = true;
        }
    }
    ui.add_space(2.0);
    // The request takes the upper part, the response (or the attack) the
    // rest.
    let room = ui.available_height();
    let share = if t.attacking { 0.3 } else { 0.42 };
    let request_height = (room * share).max(80.0);
    let mut text_body = false;
    ScrollArea::vertical()
        .id_salt(("repeater-request", window, t.id))
        .auto_shrink([false, true])
        .max_height(request_height)
        .show(ui, |ui| {
            let locked = t.busy || t.intruder.asking();
            t.editor.head_ui(ui, ids.1, locked);
            let hidden = invisible_count(&t.editor.head)
                + t.editor.body.as_deref().map_or(0, invisible_count);
            if hidden > 0 {
                ui.label(
                    RichText::new(invisible_note(hidden))
                        .color(p.warn_text)
                        .small(),
                );
            }
            t.editor.body_ui(ui, ids.1, locked);
            if t.stored.is_some()
                && ui
                    .add_enabled(!t.busy, Button::new("Use a text body instead"))
                    .clicked()
            {
                text_body = true;
            }
        });
    if text_body {
        t.use_text_body();
    }
    ui.separator();
    if t.attacking {
        let body = t.editor.body.clone().unwrap_or_default();
        let request = (t.target.as_str(), t.editor.head.as_str(), body.as_str());
        t.intruder.ui(ui, (window, t.id), request, other_runs, out);
        return None;
    }
    let curl = response_ui(ui, window, t);
    if cancel {
        t.cancel(window, out);
    } else if send && !t.busy {
        *sends += 1;
        t.send(window, *sends, out);
    }
    curl
}

/// The response pane: ◀ ▶ over the sends, the status, the facts, Pretty
/// JSON and Copy as cURL, then the headers and the body.
fn response_ui(ui: &mut Ui, window: &str, t: &mut RepeaterTab) -> Option<CurlParts> {
    let p = theme::palette_of(ui);
    let mut curl = None;
    let Some(at) = t.at else {
        muted(ui, NOT_SENT);
        return None;
    };
    let mut step = 0i8;
    ui.horizontal_wrapped(|ui| {
        let (n, total) = (at + 1, t.history.len());
        if ui
            .add_enabled(!t.busy && at > 0, Button::new("◀"))
            .on_hover_text("The send before")
            .clicked()
        {
            step = -1;
        }
        if ui
            .add_enabled(!t.busy && n < total, Button::new("▶"))
            .on_hover_text("The send after")
            .clicked()
        {
            step = 1;
        }
        ui.label(format!("Send {n} of {total}"));
        ui.checkbox(&mut t.pretty, "Pretty JSON")
            .on_hover_text("Indent a JSON body");
        if let Some(sent) = t.history.get(at)
            && ui
                .button("Copy as cURL")
                .on_hover_text("Copy this send's request as a curl command (bash/zsh)")
                .clicked()
        {
            curl = Some(curl_parts(&sent.request, sent.stored_len));
        }
        let answered = |i: usize| {
            t.history
                .get(i)
                .is_some_and(|s| matches!(s.outcome, Outcome::Answered(_)))
        };
        let can_compare = !t.busy && at > 0 && answered(at) && answered(at - 1);
        if ui
            .add_enabled(can_compare, Button::new(COMPARE_PREVIOUS))
            .on_hover_text("Compare this response with the one of the send before")
            .on_disabled_hover_text("Needs this send and the one before it answered")
            .clicked()
        {
            t.compare_asked = true;
        }
    });
    match step {
        -1 => {
            t.back();
        }
        1 => {
            t.forward();
        }
        _ => {}
    }
    let Some(at) = t.at else {
        return curl;
    };
    let key = (at, t.pretty);
    if t.view.as_ref().is_none_or(|v| v.key != key) {
        t.view = t.history.get(at).and_then(|s| ResponseView::of(s, key));
    }
    match t.history.get(at).map(|s| &s.outcome) {
        Some(Outcome::Waiting) => {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, WAITING);
            });
        }
        Some(Outcome::Failed(why)) => {
            ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
        }
        Some(Outcome::Cancelled) => muted(ui, CANCELLED),
        Some(Outcome::Answered(_)) => {
            if let Some(v) = &t.view {
                ui.add(
                    Label::new(RichText::new(v.status.as_str()).monospace().strong()).truncate(),
                );
                muted(ui, v.facts.as_str());
                if let Some(note) = &v.note {
                    muted(ui, note.as_str());
                }
                let height = ui.available_height().max(40.0);
                super::list_background(ui, height);
                lines_ui(ui, (window, t.id), &v.lines, height);
            }
        }
        None => {}
    }
    curl
}

/// Plain lines in a scrolling list, monospace.
fn lines_ui(ui: &mut Ui, salt: (&str, u64), lines: &[String], height: f32) {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let row = ui.fonts_mut(|f| f.row_height(&font));
    ScrollArea::both()
        .id_salt(("repeater-response", salt.0, salt.1))
        .max_height(height)
        .auto_shrink([false, true])
        .show_rows(ui, row, lines.len(), |ui, range| {
            for line in lines.get(range).unwrap_or_default() {
                ui.allocate_ui(vec2(ui.available_width(), row), |ui| {
                    ui.add(Label::new(RichText::new(line.as_str()).monospace()).extend());
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use aemu_core::{
        BodyDecoding, CUT_NOT_DECODED, FlowStore, Header, NewFlow, OffsetDateTime, Origin,
        Protocol, RepeaterBody, RepeaterCommand, RepeaterResponse, Side, StoreLimits, Transport,
        UserError,
    };

    /// A store with one flow: `method` `https://api.test` `path`, the
    /// request headers and body given.
    fn store_with(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (tempfile::TempDir, FlowStore, FlowId) {
        let dir = tempfile::tempdir().unwrap();
        let store = FlowStore::new(dir.path().join("flows"), StoreLimits::default());
        let id = store.begin(
            NewFlow {
                started: OffsetDateTime::now_utc(),
                device: "dev".into(),
                conn: 1,
                method: method.into(),
                scheme: "https".into(),
                host: "api.test".into(),
                path: path.into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            headers
                .iter()
                .map(|(n, v)| Header {
                    name: (*n).into(),
                    value: v.as_bytes().to_vec(),
                })
                .collect(),
        );
        let mut sink = store.body_sink(id, Side::Request);
        sink.write(body);
        sink.close();
        store.sync();
        (dir, store, id)
    }

    fn response(status_line: &str, body: &[u8]) -> RepeaterResponse {
        RepeaterResponse {
            flow: Some(FlowId(41)),
            head: format!("{status_line}\r\ncontent-type: application/json\r\n"),
            body: body.to_vec(),
            body_len: body.len() as u64,
            truncated: false,
            elapsed_ms: 12,
            protocol: Protocol::Http1,
            decoded: BodyDecoding::Plain,
        }
    }

    /// One pass of the view: the commands and the texts drawn.
    fn pass(ctx: &egui::Context, v: &mut RepeaterView) -> (Vec<Command>, Vec<String>) {
        let mut out = vec![];
        let input = table::testing::input((900.0, 900.0), vec![]);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "dev", &mut out));
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        (out, texts)
    }

    fn texts(v: &mut RepeaterView) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, v);
        pass(&ctx, v).1
    }

    /// Sends the open tab and answers it with `result`.
    fn send_and_answer(v: &mut RepeaterView, result: Result<RepeaterResponse, UserError>) {
        let mut out = vec![];
        v.send_open("dev", &mut out);
        let [Command::Repeater(RepeaterCommand::Send { tab, send_id, .. })] = out.as_slice() else {
            panic!("{out:?}");
        };
        v.on_event(
            "dev",
            &Event::RepeaterResult {
                window: "dev".into(),
                tab: *tab,
                send_id: *send_id,
                result,
            },
        );
    }

    /// Sends the open tab; its tab and send token.
    fn send_only(v: &mut RepeaterView) -> (u64, u64) {
        let mut out = vec![];
        v.send_open("dev", &mut out);
        let [Command::Repeater(RepeaterCommand::Send { tab, send_id, .. })] = out.as_slice() else {
            panic!("{out:?}");
        };
        (*tab, *send_id)
    }

    fn result_for(tab: u64, send_id: u64, status: &str) -> Event {
        Event::RepeaterResult {
            window: "dev".into(),
            tab,
            send_id,
            result: Ok(response(status, b"")),
        }
    }

    #[test]
    fn answer_after_cancel_never_shows_as_the_next_send() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        let (tab, first) = send_only(&mut v);
        let mut out = vec![];
        v.cancel_open("dev", &mut out);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Repeater(RepeaterCommand::Cancel { .. })]
            ),
            "{out:?}"
        );
        let (_, second) = send_only(&mut v);
        assert_ne!(first, second);
        // The cancelled send's late answer is not the new send's.
        v.on_event("dev", &result_for(tab, first, "HTTP/1.1 200 OLD"));
        let t = v.open_tab().unwrap();
        assert_eq!(t.shown_status(), None, "still waiting");
        let shown = texts(&mut v);
        assert!(shown.contains(&WAITING.to_owned()), "{shown:?}");
        // The new send's own answer shows.
        v.on_event("dev", &result_for(tab, second, "HTTP/1.1 201 NEW"));
        assert_eq!(
            v.open_tab().unwrap().shown_status().as_deref(),
            Some("HTTP/1.1 201 NEW")
        );
        // The cancelled send says the server may have it.
        assert!(v.open_tab_mut().unwrap().back());
        let shown = texts(&mut v);
        assert!(shown.contains(&CANCELLED.to_owned()), "{shown:?}");
        assert!(CANCELLED.contains("may have received it"));
    }

    #[test]
    fn gzip_response_shows_as_text() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        let mut r = response("HTTP/1.1 200 OK", &[0x1f, 0x8b, 8, 0, 0xff, 0xfe]);
        r.decoded = BodyDecoding::Decoded {
            encoding: "gzip".into(),
            body: b"{\"a\":\"\x1b1\"}".to_vec(),
        };
        send_and_answer(&mut v, Ok(r));
        let shown = texts(&mut v);
        assert!(shown.contains(&r#"{"a":"␛1"}"#.to_owned()), "{shown:?}");
        assert!(
            shown.iter().any(|s| s.contains("gzip-decoded")),
            "{shown:?}"
        );
        assert!(
            !shown.iter().any(|s| s.starts_with("Binary body")),
            "{shown:?}"
        );
        // Pretty JSON indents the decoded text.
        v.open_tab_mut().unwrap().pretty = true;
        let shown = texts(&mut v);
        assert!(shown.iter().any(|s| s.starts_with("  \"a\"")), "{shown:?}");
        // br stays binary, with the reason.
        let mut r = response("HTTP/1.1 200 OK", &[0x0b, 0x02, 0x80]);
        r.decoded = BodyDecoding::NotDecoded {
            encoding: "br".into(),
            why: "compressed with an encoding other than gzip or deflate".into(),
        };
        send_and_answer(&mut v, Ok(r));
        let shown = texts(&mut v);
        assert!(
            shown
                .iter()
                .any(|s| s.starts_with("Binary body, 3 bytes") && s.contains("br")),
            "{shown:?}"
        );
    }

    #[test]
    fn closing_a_tab_with_history_asks_first() {
        let mut v = RepeaterView::default();
        // A blank, never-sent tab closes at once.
        v.new_tab().unwrap();
        let ctx = egui::Context::default();
        pass(&ctx, &mut v);
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        let x = at(&drawn, "×");
        pass_at(&ctx, &mut v, Some(x));
        assert_eq!(v.tab_count(), 0);
        // A tab with a send asks, and Keep it keeps it.
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"")));
        let name = v.open_tab().unwrap().name.clone();
        let question = format!("Close \u{201c}{name}\u{201d}? Its history will be lost.");
        let ctx = egui::Context::default();
        pass(&ctx, &mut v);
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        pass_at(&ctx, &mut v, Some(at(&drawn, "×")));
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        assert!(drawn.iter().any(|(t, _)| *t == question), "{drawn:?}");
        assert_eq!(v.tab_count(), 1);
        pass_at(&ctx, &mut v, Some(at(&drawn, "Keep it")));
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        assert!(!drawn.iter().any(|(t, _)| *t == question), "{drawn:?}");
        assert_eq!(v.tab_count(), 1);
        // Close tab closes it.
        pass_at(&ctx, &mut v, Some(at(&drawn, "×")));
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        pass_at(&ctx, &mut v, Some(at(&drawn, "Close tab")));
        assert_eq!(v.tab_count(), 0);
        // Unsent edits ask too.
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().editor.head = "POST / HTTP/1.1\r\n".into();
        let ctx = egui::Context::default();
        pass(&ctx, &mut v);
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        pass_at(&ctx, &mut v, Some(at(&drawn, "×")));
        assert_eq!(v.tab_count(), 1);
        let (_, drawn) = pass_at(&ctx, &mut v, None);
        assert!(
            drawn
                .iter()
                .any(|(t, _)| t.ends_with("Its history will be lost.")),
            "{drawn:?}"
        );
    }

    /// One pass with a click at `click` (down and up in two passes); the
    /// commands and the texts drawn with where.
    fn pass_at(
        ctx: &egui::Context,
        v: &mut RepeaterView,
        click: Option<egui::Pos2>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let events = match click {
            Some(p) => {
                let [down, up] = table::testing::click_at(p);
                let mut out = vec![];
                one(ctx, v, down, &mut out);
                let drawn = one(ctx, v, up, &mut out);
                return (out, drawn);
            }
            None => vec![],
        };
        let mut out = vec![];
        let drawn = one(ctx, v, events, &mut out);
        (out, drawn)
    }

    fn one(
        ctx: &egui::Context,
        v: &mut RepeaterView,
        events: Vec<egui::Event>,
        out: &mut Vec<Command>,
    ) -> Vec<(String, egui::Rect)> {
        let input = table::testing::input((900.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "dev", out));
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect()
    }

    fn at(drawn: &[(String, egui::Rect)], label: &str) -> egui::Pos2 {
        drawn
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {drawn:?}"))
            .1
            .center()
    }

    #[test]
    fn send_to_repeater_copies_target_head_and_text_body() {
        let (_dir, store, id) = store_with(
            "POST",
            "/login?next=%2F",
            &[
                ("host", "api.test:8443"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            b"user=a&pass=b",
        );
        let mut v = RepeaterView::default();
        v.open_flow(&store, 7, id).expect("a tab");
        let t = v.open_tab().expect("open");
        assert_eq!(t.target, "https://api.test:8443");
        assert_eq!(
            t.editor.head,
            "POST /login?next=%2F HTTP/1.1\r\nhost: api.test:8443\r\ncontent-type: application/x-www-form-urlencoded\r\n\r\n"
        );
        assert_eq!(t.editor.body.as_deref(), Some("user=a&pass=b"));
        assert!(t.update_length);
        assert_eq!(t.timeout_secs, 30);
        let req = t.request();
        assert_eq!(req.body, RepeaterBody::Text("user=a&pass=b".into()));
        assert_eq!(req.target, "https://api.test:8443");
        // A Host on the default port, or none, leaves the port out.
        let (_dir, store, id) = store_with("GET", "/", &[("Host", "API.test:443")], b"");
        v.open_flow(&store, 7, id).unwrap();
        let t = v.open_tab().unwrap();
        assert_eq!(t.target, "https://api.test");
        assert_eq!(t.editor.body.as_deref(), Some(""));
        // A tunnel isn't a request to resend.
        let (_dir, store, id) = store_with("CONNECT", "", &[], b"");
        assert_eq!(v.open_flow(&store, 7, id).unwrap_err(), NOT_HTTP);
    }

    #[test]
    fn binary_body_becomes_a_stored_reference() {
        let (_dir, store, id) = store_with("PUT", "/blob", &[], &[0, 1, 2, 0xff]);
        let mut v = RepeaterView::default();
        v.open_flow(&store, 9, id).unwrap();
        let t = v.open_tab().unwrap();
        assert_eq!(t.editor.body, None);
        let note = t.editor.body_note.clone().expect("a note");
        assert!(
            note.contains(&format!("stored body of flow {}", id.0)),
            "{note}"
        );
        assert!(note.contains("4 bytes"), "{note}");
        assert_eq!(
            t.request().body,
            RepeaterBody::Stored { flow: id, epoch: 9 }
        );
        let shown = texts(&mut v);
        assert!(shown.contains(&note), "{shown:?}");
    }

    #[test]
    fn decoded_bodies_count_toward_the_history_cap() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        // Small raw bodies, each decoding to 1 MiB: 12 sends would hold
        // 12 MiB of decoded copies.
        for _ in 0..12 {
            let mut r = response("HTTP/1.1 200 OK", b"\x1f\x8b small");
            r.decoded = BodyDecoding::Decoded {
                encoding: "gzip".into(),
                body: vec![b'a'; 1024 * 1024],
            };
            send_and_answer(&mut v, Ok(r));
        }
        let t = v.open_tab().unwrap();
        assert!(
            t.held_bytes() <= HISTORY_BYTES,
            "{} bytes held",
            t.held_bytes()
        );
        // The newest keeps its decoded copy.
        assert_eq!(t.shown_status().as_deref(), Some("HTTP/1.1 200 OK"));
        let shown = texts(&mut v);
        assert!(
            shown.iter().any(|s| s.contains("gzip-decoded")),
            "{shown:?}"
        );
        // An older one says its body went (raw and decoded alike).
        assert!(v.open_tab_mut().unwrap().back());
        let mut first = v.open_tab_mut().unwrap().back();
        while first {
            first = v.open_tab_mut().unwrap().back();
        }
        let shown = texts(&mut v);
        assert!(
            shown
                .iter()
                .any(|s| s.starts_with("This older body isn't kept here")),
            "{shown:?}"
        );
    }

    #[test]
    fn cut_compressed_body_says_so() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        let mut r = response("HTTP/1.1 200 OK", &[0x1f, 0x8b, 8, 0]);
        r.decoded = BodyDecoding::Cut {
            encoding: "gzip".into(),
        };
        send_and_answer(&mut v, Ok(r));
        let shown = texts(&mut v);
        assert!(shown.contains(&CUT_NOT_DECODED.to_owned()), "{shown:?}");
    }

    #[test]
    fn history_arrows_walk_sends() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        for n in 1..=3 {
            let t = v.open_tab_mut().unwrap();
            t.target = "https://api.test".into();
            t.editor.head = format!("GET /{n} HTTP/1.1\r\n");
            send_and_answer(&mut v, Ok(response(&format!("HTTP/1.1 20{n} X"), b"{}")));
        }
        let t = v.open_tab_mut().unwrap();
        assert_eq!(t.position(), Some((3, 3)));
        assert!(t.back());
        assert_eq!(t.position(), Some((2, 3)));
        assert_eq!(t.editor.head, "GET /2 HTTP/1.1\r\n");
        assert_eq!(t.shown_status().as_deref(), Some("HTTP/1.1 202 X"));
        assert!(t.back());
        assert!(!t.back(), "the first send is the oldest");
        assert_eq!(t.editor.head, "GET /1 HTTP/1.1\r\n");
        assert!(t.forward());
        assert!(t.forward());
        assert!(!t.forward());
        assert_eq!(t.editor.head, "GET /3 HTTP/1.1\r\n");
        assert_eq!(t.shown_status().as_deref(), Some("HTTP/1.1 203 X"));
        let shown = texts(&mut v);
        assert!(shown.contains(&"Send 3 of 3".to_owned()), "{shown:?}");
        // At most 20 sends are kept.
        for n in 4..=25 {
            v.open_tab_mut().unwrap().editor.head = format!("GET /{n} HTTP/1.1\r\n");
            send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"")));
        }
        let t = v.open_tab_mut().unwrap();
        assert_eq!(t.position(), Some((MAX_HISTORY, MAX_HISTORY)));
        while t.back() {}
        assert_eq!(t.editor.head, "GET /6 HTTP/1.1\r\n");
        // A failed send is in the history with its reason.
        let failed = UserError {
            title: "Couldn't send the request".into(),
            next_step: String::new(),
            details: "The server didn't answer in time".into(),
        };
        send_and_answer(&mut v, Err(failed));
        let shown = texts(&mut v);
        assert!(
            shown.iter().any(|s| s.contains("didn't answer in time")),
            "{shown:?}"
        );
    }

    #[test]
    fn pretty_json_leaves_plain_text_alone() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        v.open_tab_mut().unwrap().pretty = true;
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"[INFO] a\n  b c")));
        let shown = texts(&mut v);
        assert!(shown.contains(&"[INFO] a".to_owned()), "{shown:?}");
        assert!(shown.contains(&"  b c".to_owned()), "{shown:?}");
        // JSON is still indented.
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"{\"k\":[1]}")));
        let shown = texts(&mut v);
        assert!(shown.contains(&"  \"k\": [".to_owned()), "{shown:?}");
    }

    #[test]
    fn compare_with_previous_uses_the_send_shown_and_the_one_before() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"{\"n\":1}")));
        // One send: nothing to compare with.
        assert!(v.open_tab().unwrap().compare_previous().is_none());
        let shown = texts(&mut v);
        assert!(shown.contains(&COMPARE_PREVIOUS.to_owned()), "{shown:?}");
        send_and_answer(&mut v, Ok(response("HTTP/1.1 500 Oops", b"{\"n\":2}")));
        let mut c = v.open_tab().unwrap().compare_previous().expect("two sends");
        c.wait();
        assert_eq!(c.changes(), 2, "the status line and the body");
        // The button asks the Traffic tab to open it.
        let ctx = egui::Context::default();
        pass(&ctx, &mut v);
        assert!(v.take_compare().is_none(), "not clicked");
        v.open_tab_mut().unwrap().compare_asked = true;
        pass(&ctx, &mut v);
        assert!(v.take_compare().is_some());
        assert!(v.take_compare().is_none(), "once");
    }

    #[test]
    fn twenty_first_tab_is_refused_with_a_reason() {
        let mut v = RepeaterView::default();
        for _ in 0..MAX_TABS {
            v.new_tab().expect("room");
        }
        assert_eq!(v.new_tab().unwrap_err(), TOO_MANY_TABS);
        let (_dir, store, id) = store_with("GET", "/", &[], b"");
        assert_eq!(v.open_flow(&store, 1, id).unwrap_err(), TOO_MANY_TABS);
        assert_eq!(v.tab_count(), MAX_TABS);
        let shown = texts(&mut v);
        assert!(shown.contains(&TOO_MANY_TABS.to_owned()), "{shown:?}");
    }

    #[test]
    fn closing_a_busy_tab_cancels_its_send() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        let mut out = vec![];
        v.send_open("dev", &mut out);
        let tab = v.open_tab().unwrap().id;
        out.clear();
        v.close_tab(tab, "dev", &mut out);
        assert!(
            matches!(out.as_slice(), [Command::Repeater(RepeaterCommand::Cancel { window, tab: t })] if window == "dev" && *t == tab),
            "{out:?}"
        );
        assert_eq!(v.tab_count(), 0);
    }

    #[test]
    fn host_mismatch_line_shows() {
        let head = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n");
        assert_eq!(
            host_mismatch("https://api.test", &head("other.test")).as_deref(),
            Some("The Host header says other.test; the request goes to api.test")
        );
        assert_eq!(
            host_mismatch("https://api.test:8443", &head("api.test")).as_deref(),
            Some("The Host header says api.test; the request goes to api.test:8443")
        );
        assert_eq!(
            host_mismatch("https://api.test", &head("API.test:443")),
            None
        );
        assert_eq!(
            host_mismatch("http://[::1]:8080", &head("[::1]:8080")),
            None
        );
        assert_eq!(
            host_mismatch("https://api.test", "GET / HTTP/1.1\r\n"),
            None
        );
        assert_eq!(host_mismatch("not a target", &head("x")), None);
        // Drawn under the target.
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        let t = v.open_tab_mut().unwrap();
        t.target = "https://api.test".into();
        t.editor.head = head("evil\u{202e}.test");
        let shown = texts(&mut v);
        assert!(
            shown.contains(
                &"The Host header says evil.test; the request goes to api.test".to_owned()
            ),
            "{shown:?}"
        );
    }

    #[test]
    fn response_body_drawn_plain() {
        let mut v = RepeaterView::default();
        v.new_tab().unwrap();
        v.open_tab_mut().unwrap().target = "https://api.test".into();
        send_and_answer(
            &mut v,
            Ok(response(
                "HTTP/1.1 200 OK",
                b"{\"a\":\"\x1b[31mred\xe2\x80\xae\"}",
            )),
        );
        let shown = texts(&mut v);
        assert!(
            shown
                .iter()
                .all(|s| !s.contains('\x1b') && !s.contains('\u{202e}')),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|s| s.contains("\u{241b}[31mred")),
            "{shown:?}"
        );
        assert!(shown.contains(&"HTTP/1.1 200 OK".to_owned()), "{shown:?}");
        // Pretty JSON indents it, still plain.
        v.open_tab_mut().unwrap().pretty = true;
        let shown = texts(&mut v);
        assert!(shown.iter().any(|s| s.starts_with("  \"a\"")), "{shown:?}");
        assert!(shown.iter().all(|s| !s.contains('\x1b')), "{shown:?}");
        // Not JSON: shown as it is.
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", b"{not json")));
        let shown = texts(&mut v);
        assert!(shown.contains(&"{not json".to_owned()), "{shown:?}");
        // Binary: a note, not the bytes.
        send_and_answer(&mut v, Ok(response("HTTP/1.1 200 OK", &[0, 159, 146, 150])));
        let shown = texts(&mut v);
        assert!(
            shown.iter().any(|s| s.starts_with("Binary body, 4 bytes")),
            "{shown:?}"
        );
    }
}
