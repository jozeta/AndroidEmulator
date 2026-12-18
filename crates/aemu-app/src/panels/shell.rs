//! The Shell tab: terminals on the device's shell (root on Research devices,
//! the shell user on Play Store devices), up to [`MAX_SHELLS`] sessions in
//! tabs of their own, each its own adb child, screen and search.
//!
//! The device's output is untrusted and goes to [`Terminal`], which decides
//! what it may do (see its docs); the grid is drawn as text runs per row.
//! While the terminal has the keyboard, keys go to the shell as the bytes an
//! xterm would send, and nothing typed is interpreted here (only ⌘C, ⌘V, ⌘K
//! and ⌘F, or Ctrl+Shift+F where Ctrl is the command key, are the app's).
//!
//! History: the line typed before Enter is followed from the keys (printable
//! text, Backspace, Ctrl-U). It is kept only when nothing else was typed on
//! it (arrows, Tab, Ctrl-R, Escape make it unknown), the screen isn't the
//! alternate one, and the screen echoed it (a password typed with echo off
//! is not shown, so it is never kept). The History menu pastes a line; it
//! never runs one.

use super::highlights::clock_now;
use super::keys::{key_bytes, paste_bytes, text_bytes};
use super::lines::tool;
use super::marks::{run_background, text_on};
use super::terminal::{
    ContentKey, DEFAULT_BG, FRAME_BYTES, Line, LineReader, MAX_QUERY_CHARS, Run, SearchState,
    Terminal, search_budgeted, transcript_text,
};
use crate::theme;
use crate::widgets::muted;
use aemu_core::{
    Command, DeviceKind, HighlightSource, Highlighter, History, HistoryOp, JumpTarget,
    MAX_MATCH_TEXT, MAX_SHELLS, MatchList, ShellId, ToolCommand, UserError, WordKey,
};
use egui::{Event, EventFilter, Id, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// The terminal's font size.
pub const FONT_SIZE: f32 = 12.5;
/// A size change reaches the shell once it has stayed the same this long (s).
const RESIZE_SETTLE: f64 = 0.12;
/// The most bytes sent to the shell in one command.
const SEND_CHUNK: usize = 16 * 1024;
/// The longest line followed for the history (characters); a longer one is
/// not kept.
const MAX_TRACKED_CHARS: usize = 4096;
/// The most history lines the menu lists (the newest).
const HISTORY_MENU_LINES: usize = 100;

/// The header of a root shell.
pub const ROOT_HEADER: &str = "Root shell \u{2014} commands run as root";
/// The header of a shell that runs as the shell user (Play Store devices).
pub const USER_HEADER: &str =
    "Shell \u{2014} commands run as the shell user (no root on Play Store devices)";
/// The header of a Research device's shell that turned out not to be root.
pub const NOT_ROOT_HEADER: &str =
    "Shell \u{2014} commands run as the shell user (this session isn't root)";

/// The height kept under the buttons for a notice.
pub const NOTICE_BAND: f32 = 40.0;

/// What the stall notice says in full (its hover text).
pub const SHELL_STALLED_DETAILS: &str = "Input typed from now on is dropped; the last chunk you typed may still arrive. Restart the shell if it stays stuck.";

/// The notice title when the shell stops taking input.
/// The notice title when session `title` stops taking input.
pub fn stall_title(title: &str) -> String {
    format!("Shell {title} isn't reading input.")
}

/// Whether a notice title is a stall notice.
pub fn is_stall_title(title: &str) -> bool {
    title.starts_with("Shell ") && title.ends_with(" isn't reading input.")
}

/// Why there is no transcript while a full-screen program shows.
pub const NO_TRANSCRIPT_ON_ALT: &str = "Leave the full-screen program to save the scrollback";

/// How long the search waits after the last edit of its text (s).
pub const SEARCH_DEBOUNCE: f64 = 0.15;
/// How long the hits wait to be found again after new output (s).
pub const SEARCH_REFRESH: f64 = 0.5;

/// Shown under the header.
pub const SHELL_HINT: &str = "Click the terminal to type. Ctrl-C interrupts a command, and Escape goes to the shell; click the device screen to leave.";

/// Why no session can be added.
pub const TOO_MANY_SESSIONS: &str = "Close a session first";

/// The id of device `device`'s terminal, which has the keyboard while it is
/// focused.
pub fn terminal_id(device: &str) -> Id {
    Id::unique(("shell-terminal", device))
}

/// The id of device `device`'s search field.
pub fn search_id(device: &str) -> Id {
    Id::unique(("shell-search", device))
}

/// A number for each open, never repeated, so a late answer to an open of a
/// closed tab never matches a new tab that took its session.
fn next_request() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The line being typed, followed from the bytes sent (see the module docs).
#[derive(Default)]
struct LineTracker {
    line: String,
    /// Something was typed on this line that the tracker can't follow.
    unknown: bool,
}

// The typed line may hold a secret: Debug shows its size only.
impl std::fmt::Debug for LineTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineTracker")
            .field("line_bytes", &self.line.len())
            .field("unknown", &self.unknown)
            .finish()
    }
}

impl LineTracker {
    /// Follows `bytes`; the lines Enter ended (unknown ones as `None`).
    fn feed(&mut self, bytes: &[u8]) -> Vec<Option<String>> {
        let mut ended = Vec::new();
        for c in String::from_utf8_lossy(bytes).chars() {
            match c {
                '\r' | '\n' => {
                    let line = std::mem::take(&mut self.line);
                    let known = !std::mem::take(&mut self.unknown);
                    ended.push(known.then_some(line));
                }
                // Backspace.
                '\u{7f}' | '\u{8}' => {
                    self.line.pop();
                }
                // Ctrl-U: the line is erased.
                '\u{15}' => self.line.clear(),
                // Ctrl-C: the line is abandoned.
                '\u{3}' => {
                    self.line.clear();
                    self.unknown = false;
                }
                c if c.is_control() || c == '\u{fffd}' => self.unknown = true,
                c => {
                    if self.line.chars().count() >= MAX_TRACKED_CHARS {
                        self.unknown = true;
                    } else {
                        self.line.push(c);
                    }
                }
            }
        }
        ended
    }
}

/// One shell session: its terminal, search and state.
pub struct TerminalTab {
    pub id: ShellId,
    pub title: String,
    pub terminal: Terminal,
    pub search: SearchState,
    /// The search bar shows.
    pub searching: bool,
    /// An `OpenShell` was sent and the session hasn't ended.
    pub open: bool,
    /// The session ended (or couldn't start) while the device runs.
    pub ended: bool,
    /// Why the session couldn't start, if it couldn't.
    pub failure: Option<String>,
    /// The session runs as the shell user, not root (what the core reported
    /// once it opened, else what the device kind promises).
    pub plain_user: bool,
    /// The core reported what the session really is.
    pub confirmed: bool,
    /// Ctrl is also the command key (Windows and Linux): Ctrl+C, Ctrl+X and
    /// Ctrl+V arrive as copy, cut and paste events as well as keys.
    pub ctrl_is_command: bool,
    /// The session the core opened for this tab (until it says, none).
    epoch: Option<u64>,
    /// The number of the latest open this tab asked for; the core echoes it
    /// in `ShellOpened`, and only that answer is taken.
    request: u64,
    /// A session was started since the last [`take_started`](Self::take_started).
    started: bool,
    /// A size the shell hasn't been told yet, and since when (window time).
    resize_wanted: Option<(u16, u16, f64)>,
    /// A button was used: the terminal takes the keyboard back on the next pass.
    refocus: bool,
    /// ⌘F (Ctrl+Shift+F) was pressed in the terminal.
    search_asked: bool,
    /// The lines last read for a search, and what they were read from.
    lines: Option<(ContentKey, Vec<Line>)>,
    /// What the hits were found in.
    hits_key: Option<ContentKey>,
    /// When the edited search text is searched (window time).
    search_due: Option<f64>,
    /// When the hits are found again after new output (window time).
    refresh_due: Option<f64>,
    /// How often the lines were read (for tests).
    walks: usize,
    /// How often the lines were read for a highlight listing (for tests).
    listings: usize,
    /// The highlight listing of the session's lines.
    listing: Listing,
    /// The line being typed, and the complete ones not yet taken.
    line: LineTracker,
    typed: Vec<String>,
}

// The screen, the search text and the typed lines may hold secrets: Debug
// shows sizes and state only.
impl std::fmt::Debug for TerminalTab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalTab")
            .field("id", &self.id)
            .field("terminal", &self.terminal)
            .field("search_bytes", &self.search.query.len())
            .field("hits", &self.search.hits.len())
            .field("searching", &self.searching)
            .field("open", &self.open)
            .field("ended", &self.ended)
            .field("failed", &self.failure.is_some())
            .field("plain_user", &self.plain_user)
            .field("confirmed", &self.confirmed)
            .field("epoch", &self.epoch)
            .field("request", &self.request)
            .field("line", &self.line)
            .field("typed_lines", &self.typed.len())
            .finish_non_exhaustive()
    }
}

impl Default for TerminalTab {
    fn default() -> Self {
        TerminalTab::new(ShellId(0))
    }
}

impl TerminalTab {
    /// A tab for session `id`, named by its number from 1.
    pub fn new(id: ShellId) -> Self {
        TerminalTab {
            id,
            title: (u16::from(id.0) + 1).to_string(),
            terminal: Terminal::default(),
            search: SearchState::default(),
            searching: false,
            open: false,
            ended: false,
            failure: None,
            plain_user: false,
            confirmed: false,
            ctrl_is_command: false,
            epoch: None,
            request: 0,
            started: false,
            resize_wanted: None,
            refocus: false,
            search_asked: false,
            lines: None,
            hits_key: None,
            search_due: None,
            refresh_due: None,
            walks: 0,
            listings: 0,
            listing: Listing::default(),
            line: LineTracker::default(),
            typed: Vec::new(),
        }
    }

    /// Until the core says what the session is, it is what the device kind
    /// promises: root on a Research device, the shell user on a Play Store one.
    pub fn expect(&mut self, device: DeviceKind) {
        if !self.confirmed {
            self.plain_user = device == DeviceKind::PlayStore;
        }
    }

    /// The core opened session `epoch` and checked who it runs as.
    pub fn opened(&mut self, root: bool, epoch: u64) {
        self.plain_user = !root;
        self.confirmed = true;
        self.epoch = Some(epoch);
    }

    /// The number of the latest open asked for.
    #[cfg(test)]
    pub fn request(&self) -> u64 {
        self.request
    }

    /// Whether `request` is the answer to the latest open asked for (an
    /// older open's late answer is not).
    pub fn is_request(&self, request: u64) -> bool {
        self.request == request
    }

    /// Whether a session was started (or restarted) since the last call.
    pub fn take_started(&mut self) -> bool {
        std::mem::take(&mut self.started)
    }

    /// Whether output of session `epoch` is this tab's (the one the core
    /// opened last for it); output of an older session is not.
    pub fn is_session(&self, epoch: u64) -> bool {
        self.epoch == Some(epoch)
    }

    /// The header line: says what the session really is.
    pub fn header(&self, device: DeviceKind) -> &'static str {
        match (self.plain_user, device) {
            (false, _) => ROOT_HEADER,
            (true, DeviceKind::Research) if self.confirmed => NOT_ROOT_HEADER,
            (true, _) => USER_HEADER,
        }
    }

    /// The session ended on its own.
    pub fn session_ended(&mut self) {
        self.open = false;
        self.ended = true;
    }

    /// `OpenShell` failed: nothing runs, and the tab says why.
    pub fn failed(&mut self, e: &UserError) {
        self.session_ended();
        self.failure = Some(format!("{} {}", e.title, e.next_step).trim().to_string());
    }

    /// The device stopped: a session opens again when the tab shows on a
    /// running device.
    pub fn device_stopped(&mut self) {
        self.open = false;
        self.ended = false;
        self.failure = None;
        self.confirmed = false;
        self.epoch = None;
        self.resize_wanted = None;
        self.line = LineTracker::default();
    }

    /// The panel or the tab closed: the session closes (the screen is
    /// dropped when a new one opens, see [`start`](Self::start)).
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.open {
            out.push(tool(id, ToolCommand::CloseShell { session: self.id }));
        }
        self.device_stopped();
    }

    /// Opens a session with a fresh screen at the terminal's size.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) {
        let (rows, cols) = self.terminal.size();
        self.terminal = Terminal::new(rows, cols);
        self.search.hits.clear();
        self.search.current = 0;
        self.open = true;
        self.ended = false;
        self.failure = None;
        self.confirmed = false;
        self.epoch = None;
        self.request = next_request();
        self.started = true;
        self.resize_wanted = None;
        self.line = LineTracker::default();
        out.push(tool(
            id,
            ToolCommand::OpenShell {
                session: self.id,
                rows,
                cols,
                request: self.request,
            },
        ));
    }

    /// Opens a session if the tab is showing and none runs.
    pub fn ensure_started(&mut self, id: &str, out: &mut Vec<Command>) {
        if !self.open && !self.ended {
            self.start(id, out);
        }
    }

    /// Opens a new session after the last one ended.
    pub fn restart_ended(&mut self, id: &str, out: &mut Vec<Command>) {
        self.start(id, out);
        self.refocus = true;
    }

    /// Closes the session and opens a new one.
    pub fn restart(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.open {
            out.push(tool(id, ToolCommand::CloseShell { session: self.id }));
        }
        self.start(id, out);
        self.refocus = true;
    }

    /// Output bytes from the session.
    pub fn push_data(&mut self, bytes: Vec<u8>) {
        self.terminal.feed(bytes);
    }

    /// Clears the scrollback, and asks the shell to redraw its prompt.
    pub fn clear(&mut self, id: &str, out: &mut Vec<Command>) {
        self.terminal.clear_scrollback();
        self.search.hits.clear();
        self.refocus = true;
        if self.open {
            out.push(send(id, self.id, vec![0x0c]));
        }
    }

    /// The grid the panel has room for is `rows` x `cols`. The screen follows
    /// at once; the shell is told once the size has settled (a panel being
    /// dragged wider is many sizes).
    pub fn note_size(&mut self, id: &str, rows: u16, cols: u16, now: f64, out: &mut Vec<Command>) {
        if (rows, cols) != self.terminal.size() {
            self.terminal.resize(rows, cols);
            self.resize_wanted = Some((rows, cols, now));
        }
        if let Some((r, c, since)) = self.resize_wanted
            && now - since >= RESIZE_SETTLE
        {
            self.resize_wanted = None;
            if self.open {
                out.push(tool(
                    id,
                    ToolCommand::ShellResize {
                        session: self.id,
                        rows: r,
                        cols: c,
                    },
                ));
            }
        }
    }

    /// Whether a size change is waiting to reach the shell.
    pub fn resize_pending(&self) -> bool {
        self.resize_wanted.is_some()
    }

    /// Takes the keyboard and paste events the focused terminal got: the
    /// bytes go to the shell. Returns the text to copy, if ⌘C asked for it.
    pub fn handle_events(
        &mut self,
        id: &str,
        events: &[Event],
        out: &mut Vec<Command>,
    ) -> Option<String> {
        let mut copy = None;
        // Where Ctrl is the command key, one Ctrl+C press is a key and a
        // copy event (Ctrl+X: a key and a cut event): it copies a selection
        // and otherwise interrupts, once (never both, never twice).
        let mut interrupted = false;
        let mut cancelled = false;
        for event in events {
            match event {
                Event::Text(text) => self.type_bytes(id, text_bytes(text), out),
                Event::Paste(text) => {
                    let bytes = paste_bytes(text, self.terminal.bracketed_paste());
                    self.type_bytes(id, bytes, out);
                }
                Event::Copy if self.ctrl_is_command => {
                    self.ctrl_c(&mut interrupted, &mut copy, id, out);
                }
                Event::Copy => copy = copy.or_else(|| self.terminal.selected_text()),
                Event::Cut if self.ctrl_is_command && !cancelled => {
                    cancelled = true;
                    self.type_bytes(id, vec![0x18], out);
                }
                Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } => {
                    if modifiers.mac_cmd && *key == egui::Key::K {
                        self.clear(id, out);
                    } else if modifiers.mac_cmd && *key == egui::Key::F {
                        self.search_asked = true;
                    } else if self.ctrl_is_command && modifiers.ctrl && !modifiers.alt {
                        match key {
                            // Ctrl+Shift+F is the search (Ctrl+F stays the shell's).
                            egui::Key::F if modifiers.shift => self.search_asked = true,
                            // Ctrl+Shift+C is copy only; Ctrl+C copies or interrupts.
                            egui::Key::C if modifiers.shift => {
                                copy = copy.or_else(|| self.terminal.selected_text());
                            }
                            egui::Key::C => self.ctrl_c(&mut interrupted, &mut copy, id, out),
                            egui::Key::X if !cancelled => {
                                cancelled = true;
                                self.type_bytes(id, vec![0x18], out);
                            }
                            // The paste event brings the text (no ^V next to it).
                            egui::Key::X | egui::Key::V => {}
                            _ => self.type_key(id, *key, *modifiers, out),
                        }
                    } else {
                        self.type_key(id, *key, *modifiers, out);
                    }
                }
                _ => {}
            }
        }
        copy
    }

    /// One Ctrl+C press where Ctrl is the command key: copies the selection,
    /// or interrupts the program when nothing is selected.
    fn ctrl_c(
        &mut self,
        done: &mut bool,
        copy: &mut Option<String>,
        id: &str,
        out: &mut Vec<Command>,
    ) {
        if std::mem::replace(done, true) {
            return;
        }
        match self.terminal.selected_text() {
            Some(text) => *copy = copy.take().or(Some(text)),
            None => self.type_bytes(id, vec![3], out),
        }
    }

    fn type_key(&mut self, id: &str, key: egui::Key, m: egui::Modifiers, out: &mut Vec<Command>) {
        if let Some(bytes) = key_bytes(key, m, self.terminal.app_cursor()) {
            self.type_bytes(id, bytes, out);
        }
    }

    /// Typing goes to the end of the output; nothing is sent to a session
    /// that isn't open. A line it ends goes to the history if it can be
    /// trusted to be what was typed (see the module docs).
    fn type_bytes(&mut self, id: &str, bytes: Vec<u8>, out: &mut Vec<Command>) {
        if bytes.is_empty() || !self.open {
            return;
        }
        self.terminal.scroll_to_bottom();
        self.terminal.selection = None;
        for line in self.line.feed(&bytes).into_iter().flatten() {
            let line = line.trim();
            if !line.is_empty()
                && !self.terminal.alternate_screen()
                && self
                    .terminal
                    .text_before_cursor()
                    .trim_end()
                    .ends_with(line)
            {
                self.typed.push(line.to_string());
            }
        }
        for part in bytes.chunks(SEND_CHUNK) {
            out.push(send(id, self.id, part.to_vec()));
        }
    }

    /// The lines typed since the last call that may go to the history.
    pub fn take_typed(&mut self) -> Vec<String> {
        std::mem::take(&mut self.typed)
    }

    /// Pastes `line` (from the history) at the prompt, without running it:
    /// control characters are dropped, so it never holds an Enter.
    pub fn paste_line(&mut self, id: &str, line: &str, out: &mut Vec<Command>) {
        let plain: String = line.chars().filter(|c| !c.is_control()).collect();
        let bytes = paste_bytes(&plain, self.terminal.bracketed_paste());
        self.type_bytes(id, bytes, out);
        self.refocus = true;
    }

    /// Parses up to `budget` waiting bytes and sends the answers to the
    /// shell's queries. Returns the bytes parsed and whether more wait.
    pub fn pump_budget(
        &mut self,
        id: &str,
        budget: usize,
        out: &mut Vec<Command>,
    ) -> (usize, bool) {
        let before = self.terminal.pending_len();
        let more = self.terminal.pump(budget);
        let used = before.saturating_sub(self.terminal.pending_len());
        let replies = self.terminal.take_replies();
        if self.open && !replies.is_empty() {
            out.push(send(id, self.id, replies));
        }
        (used, more)
    }

    /// [`pump_budget`](Self::pump_budget) with a whole frame's budget.
    #[cfg(test)]
    pub fn pump(&mut self, id: &str, out: &mut Vec<Command>) -> bool {
        self.pump_budget(id, FRAME_BYTES, out).1
    }

    /// Opens the search bar.
    pub fn open_search(&mut self) {
        self.searching = true;
    }

    /// Closes the search bar; the terminal takes the keyboard back.
    pub fn close_search(&mut self) {
        self.searching = false;
        self.search.hits.clear();
        self.search.stopped_early = false;
        self.hits_key = None;
        self.search_due = None;
        self.refresh_due = None;
        self.lines = None;
        self.refocus = true;
    }

    /// The search text was edited at window time `now`: it is searched
    /// once the typing has paused for [`SEARCH_DEBOUNCE`].
    pub fn query_edited(&mut self, now: f64) {
        self.search_due = Some(now + SEARCH_DEBOUNCE);
    }

    /// Runs a search that is due at window time `now`, and finds the hits
    /// again a while after new output. True while one is waiting (ask for
    /// a pass then).
    pub fn search_tick(&mut self, now: f64) -> bool {
        if let Some(due) = self.search_due {
            if now < due {
                return true;
            }
            self.search_changed();
            return false;
        }
        let stale = self.searching
            && !self.search.query.is_empty()
            && self
                .hits_key
                .is_some_and(|k| k != self.terminal.content_key());
        if !stale {
            self.refresh_due = None;
            return false;
        }
        let due = *self.refresh_due.get_or_insert(now + SEARCH_REFRESH);
        if now < due {
            return true;
        }
        self.refresh_due = None;
        // The same hit stays current where it can; nothing scrolls.
        self.refind();
        false
    }

    /// Searches the text now and shows the newest hit.
    pub fn search_changed(&mut self) {
        self.search_due = None;
        self.refind();
        self.search.current = self.search.hits.len().saturating_sub(1);
        self.show_current_hit();
    }

    /// Enter in the search field: searches an edit still waiting, else
    /// goes to the next (or, `forward` false, the previous) hit.
    pub fn search_enter(&mut self, forward: bool) {
        if self.search_due.is_some() {
            self.search_changed();
        } else {
            self.search_step(forward);
        }
    }

    /// Shows the next hit (`forward`: further down the output), wrapping.
    /// The lines are read again only when the output changed.
    pub fn search_step(&mut self, forward: bool) {
        if self.hits_key != Some(self.terminal.content_key()) {
            self.refind();
        }
        if self.search.step(forward).is_some() {
            self.show_current_hit();
        }
    }

    /// Finds the hits in the lines (read again only when the output, size
    /// or screen changed), as column ranges.
    fn refind(&mut self) {
        let key = self.terminal.content_key();
        if self.lines.as_ref().is_none_or(|(k, _)| *k != key) {
            self.lines = Some((key, self.terminal.all_lines()));
            self.walks += 1;
        }
        let Some((_, lines)) = &self.lines else {
            return;
        };
        let found = search_budgeted(lines, &self.search.query);
        self.search.hits = found
            .hits
            .into_iter()
            .filter_map(|(n, chars)| lines.get(n).map(|l| (n, l.columns(chars))))
            .collect();
        self.search.stopped_early = found.stopped_early;
        self.hits_key = Some(key);
        if self.search.current >= self.search.hits.len() {
            self.search.current = self.search.hits.len().saturating_sub(1);
        }
    }

    fn show_current_hit(&mut self) {
        if let Some((line, _)) = self.search.hits.get(self.search.current) {
            self.terminal.scroll_to_line(*line);
        }
    }

    /// The command that saves the scrollback and screen as a text file;
    /// refused while a full-screen program shows (its screen has no
    /// scrollback).
    pub fn transcript_command(&self, id: &str) -> Result<Command, &'static str> {
        if self.terminal.alternate_screen() {
            return Err(NO_TRANSCRIPT_ON_ALT);
        }
        Ok(tool(
            id,
            ToolCommand::SaveText {
                stem: "shell".into(),
                ext: "txt".into(),
                text: transcript_text(&self.terminal),
            },
        ))
    }
}

#[derive(Debug)]
pub struct ShellView {
    /// The sessions, in the order of their tabs (at least one).
    pub sessions: Vec<TerminalTab>,
    /// The tab that shows.
    pub active: usize,
    /// The lines typed in any session (the core keeps them in a file only
    /// when "Remember command history" is on).
    pub history: History,
    /// The saved history was asked for (once).
    history_requested: bool,
    /// The session whose stall the notice tells of.
    stalled: Option<ShellId>,
    /// Where the button rows end (the notice band starts), for tests.
    pub(crate) buttons_bottom: f32,
    /// Wheel movement not yet worth a row.
    scroll_rest: f32,
    /// The search field takes the keyboard on the next pass.
    focus_search: bool,
    /// Clear history was chosen and waits for the answer.
    confirm_clear: bool,
    /// The highlight words the sessions are matched with.
    hl: Option<Arc<Highlighter>>,
    /// Matches new to a listing (not in the one before), for the badge.
    pub added: u64,
    /// The marks of the rows in view, and what they were found in.
    view_marks: Option<(ViewKey, ViewMarks)>,
    /// The work the last listing step did (for tests).
    last_work: usize,
}

/// The most work a listing does per frame: cells read plus bytes matched.
const LIST_WORK: usize = 100_000;

/// How often at most a session is listed again while its text changes.
const LIST_EVERY: f64 = 1.0;
/// What reading one cell may add to the text: its bytes (a character is at
/// most 4); a line read is paid for with its cells and these.
const BYTES_PER_CELL: usize = 4;

/// What [`ShellView::refresh_highlights`] left to do.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Refresh {
    /// Every session's listing is up to date.
    Idle,
    /// A listing is under way: call again next frame.
    Working,
    /// A session's text changed; its turn comes in this many seconds.
    WaitFor(f64),
}

/// A session's highlight listing.
#[derive(Debug, Default)]
pub(super) struct Listing {
    /// The last complete listing, the one the tab shows.
    shown: MatchList,
    /// What it was made from (the text and the matcher's generation), and
    /// when (window time).
    made: Option<(ContentKey, u64, f64)>,
    /// A listing under way.
    building: Option<Building>,
}

/// A listing under way: the session's lines read from a copy of its screen
/// a frame's work at a time.
struct Building {
    key: ContentKey,
    generation: u64,
    reader: LineReader,
    /// The start of a line that wraps into rows not read yet.
    pending: String,
    list: MatchList,
    /// The times of the shown listing's kept entries by word and snippet,
    /// oldest first: a match listed before keeps its time.
    before: HashMap<(WordKey, String), VecDeque<String>>,
    /// The shown listing's matches per word, those that fell off included.
    totals_before: HashMap<WordKey, u64>,
    /// The time a new match gets.
    now: String,
}

impl std::fmt::Debug for Building {
    /// Sizes only: the lines may hold secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Building")
            .field("reader", &self.reader)
            .field("list", &self.list)
            .finish_non_exhaustive()
    }
}

impl Building {
    fn new(terminal: &Terminal, generation: u64, shown: &MatchList, hl: &Highlighter) -> Self {
        let mut before: HashMap<(WordKey, String), VecDeque<String>> = HashMap::new();
        let mut totals_before = HashMap::new();
        for word in hl.keys() {
            totals_before.insert(word, shown.total(word));
            if let Some(b) = shown.bucket(word, HighlightSource::Shell) {
                for e in &b.entries {
                    before
                        .entry((word, e.snippet.shown(true).text))
                        .or_default()
                        .push_back(e.time.clone());
                }
            }
        }
        Building {
            key: terminal.content_key(),
            generation,
            reader: terminal.line_reader(),
            pending: String::new(),
            list: MatchList::default(),
            before,
            totals_before,
            now: clock_now(),
        }
    }

    /// Reads and lists lines for at most `budget` work (cells read plus
    /// bytes of text); returns the work done.
    fn step(&mut self, hl: &Highlighter, budget: usize) -> usize {
        let per_line = self.reader.line_cost() * (1 + BYTES_PER_CELL);
        let mut used = 0;
        while !self.reader.is_done() && budget.saturating_sub(used) >= per_line {
            let lines = budget.saturating_sub(used) / per_line;
            for (line, wrapped) in self.reader.read(lines * self.reader.line_cost()) {
                used += self.reader.line_cost() + line.text.len();
                // The matcher reads no more than this of a text.
                if self.pending.len() < MAX_MATCH_TEXT {
                    self.pending.push_str(&line.text);
                }
                if !wrapped {
                    let text = std::mem::take(&mut self.pending);
                    self.list_line(hl, text.trim_end_matches(' '));
                }
            }
        }
        if self.reader.is_done() && !self.pending.is_empty() {
            let text = std::mem::take(&mut self.pending);
            self.list_line(hl, text.trim_end_matches(' '));
        }
        used
    }

    fn list_line(&mut self, hl: &Highlighter, text: &str) {
        if text.is_empty() {
            return;
        }
        self.list
            .add_text(hl, HighlightSource::Shell, &self.now, text, || {
                JumpTarget::Shell
            });
    }

    /// The finished listing, and how many of its matches are new: those
    /// kept that the shown listing didn't have, or as many as the total
    /// grew by when more than that (new matches past the kept ones). A kept
    /// match the shown listing had gets its time back, oldest first.
    fn finish(mut self, hl: &Highlighter) -> (MatchList, u64) {
        let mut new = 0u64;
        for word in hl.keys() {
            let mut kept_new = 0u64;
            let before = &mut self.before;
            self.list.retime(word, HighlightSource::Shell, |e| {
                let old = before
                    .get_mut(&(word, e.snippet.shown(true).text))
                    .and_then(VecDeque::pop_front);
                if old.is_none() {
                    kept_new += 1;
                }
                old
            });
            let total_before = self.totals_before.get(&word).copied().unwrap_or(0);
            let grew = self.list.total(word).saturating_sub(total_before);
            new = new.saturating_add(kept_new.max(grew));
        }
        (self.list, new)
    }
}

/// The pieces of `run`'s text (byte ranges) with their text colour: on a
/// highlight mark (`marks`: columns and background) the readable colour on
/// it, else the run's own.
fn run_sections(
    run: &Run,
    marks: &[(std::ops::Range<usize>, egui::Color32)],
) -> Vec<(std::ops::Range<usize>, egui::Color32)> {
    let color_at = |col: usize| {
        marks
            .iter()
            .find(|(cols, _)| cols.contains(&col))
            .map_or(run.fg, |(_, bg)| text_on(*bg))
    };
    let col = usize::from(run.col);
    // A run of plain ASCII has one byte per cell; any other run is one cell.
    let one_per_cell = run.text.len() == usize::from(run.cells) && run.text.is_ascii();
    if !one_per_cell {
        return vec![(0..run.text.len(), color_at(col))];
    }
    let mut out: Vec<(std::ops::Range<usize>, egui::Color32)> = Vec::new();
    for i in 0..run.text.len() {
        let color = color_at(col + i);
        match out.last_mut() {
            Some((r, c)) if *c == color => r.end = i + 1,
            _ => out.push((i..i + 1, color)),
        }
    }
    out
}

/// The highlight marks of each row in view (see [`Terminal::view_marks`]).
type ViewMarks = Vec<Vec<(std::ops::Range<usize>, u16)>>;

/// What the marks in view depend on: the session, its text, the line at
/// the top of the view and the matcher.
type ViewKey = (ShellId, ContentKey, usize, u64);

impl Default for ShellView {
    fn default() -> Self {
        ShellView {
            sessions: vec![TerminalTab::new(ShellId(0))],
            active: 0,
            history: History::in_memory(),
            history_requested: false,
            stalled: None,
            buttons_bottom: 0.0,
            scroll_rest: 0.0,
            focus_search: false,
            confirm_clear: false,
            hl: None,
            added: 0,
            view_marks: None,
            last_work: 0,
        }
    }
}

impl ShellView {
    /// The highlight words changed: the sessions are listed again at once.
    pub fn set_highlighter(&mut self, hl: &Arc<Highlighter>) {
        if self
            .hl
            .as_ref()
            .is_some_and(|old| old.generation() == hl.generation())
        {
            return;
        }
        self.hl = Some(Arc::clone(hl));
    }

    /// Keeps only the matches of the words in `keys` (a word removed or
    /// switched off goes at once).
    pub fn retain_words(&mut self, keys: &[WordKey]) {
        for t in &mut self.sessions {
            t.listing.shown.retain_words(keys);
            if let Some(b) = &mut t.listing.building {
                b.list.retain_words(keys);
            }
        }
    }

    /// Lists a session's matches again when its text changed: at most once
    /// a second (a word change lists at once), only the sessions that
    /// changed, and over frames, at most [`LIST_WORK`] cells and bytes a
    /// call. Each session's listing replaces its last one when complete;
    /// only matches it didn't have count as new, and the others keep their
    /// time.
    pub fn refresh_highlights(&mut self, now: f64) -> Refresh {
        self.last_work = 0;
        let Some(hl) = self.hl.clone() else {
            return Refresh::Idle;
        };
        let generation = hl.generation();
        let mut budget = LIST_WORK;
        let mut state = Refresh::Idle;
        for t in &mut self.sessions {
            let key = t.terminal.content_key();
            let l = &mut t.listing;
            if l.building
                .as_ref()
                .is_some_and(|b| b.generation != generation)
            {
                l.building = None;
            }
            if l.building.is_none() {
                match l.made {
                    Some((k, g, _)) if k == key && g == generation => continue,
                    Some((_, g, at)) if g == generation && now - at < LIST_EVERY => {
                        let wait = LIST_EVERY - (now - at);
                        state = match state {
                            Refresh::Working => Refresh::Working,
                            Refresh::WaitFor(w) => Refresh::WaitFor(w.min(wait)),
                            Refresh::Idle => Refresh::WaitFor(wait),
                        };
                        continue;
                    }
                    _ => {}
                }
                if hl.is_empty() {
                    l.shown = MatchList::default();
                    l.made = Some((key, generation, now));
                    continue;
                }
                t.listings += 1;
                l.building = Some(Building::new(&t.terminal, generation, &l.shown, &hl));
            }
            let Some(b) = l.building.as_mut() else {
                continue;
            };
            let used = b.step(&hl, budget);
            budget = budget.saturating_sub(used);
            self.last_work += used;
            if b.reader.is_done() {
                if let Some(b) = l.building.take() {
                    let made = b.key;
                    let (list, new) = b.finish(&hl);
                    self.added = self.added.saturating_add(new);
                    l.shown = list;
                    l.made = Some((made, generation, now));
                }
            } else {
                state = Refresh::Working;
            }
        }
        state
    }

    /// The Shell's match lists (one per session).
    pub fn lists(&self) -> Vec<&MatchList> {
        self.sessions.iter().map(|t| &t.listing.shown).collect()
    }

    /// Gives each session's listed matches the times `time` makes from
    /// their place in their word's list, oldest first (tests).
    #[cfg(test)]
    fn retime_for_test(&mut self, time: impl Fn(usize) -> String) {
        let Some(hl) = self.hl.clone() else { return };
        for t in &mut self.sessions {
            let mut list = MatchList::default();
            for key in hl.keys() {
                if let Some(b) = t.listing.shown.bucket(key, HighlightSource::Shell) {
                    for (i, e) in b.entries.iter().enumerate() {
                        let mut e = e.clone();
                        e.time = time(i);
                        list.push(e);
                    }
                }
            }
            t.listing.shown = list;
        }
    }

    /// Finds the highlight marks of the rows in view when the view, its
    /// text or the words changed.
    fn update_view_marks(&mut self) {
        let Some(hl) = self.hl.clone() else {
            self.view_marks = None;
            return;
        };
        let tab = self.active();
        let key = (
            tab.id,
            tab.terminal.content_key(),
            tab.terminal.top_line(),
            hl.generation(),
        );
        if self.view_marks.as_ref().is_none_or(|(k, _)| *k != key) {
            self.view_marks = Some((key, tab.terminal.view_marks(&hl)));
        }
    }

    /// The tab that shows.
    pub fn active(&self) -> &TerminalTab {
        let last = self.sessions.len().saturating_sub(1);
        &self.sessions[self.active.min(last)]
    }

    pub fn active_mut(&mut self) -> &mut TerminalTab {
        let last = self.sessions.len().saturating_sub(1);
        &mut self.sessions[self.active.min(last)]
    }

    /// The tab of session `session`, if it is still open here.
    pub fn tab_mut(&mut self, session: ShellId) -> Option<&mut TerminalTab> {
        self.sessions.iter_mut().find(|t| t.id == session)
    }

    /// The tab of session `session` while it runs session `epoch` (output
    /// of a closed, replaced or older session has none).
    pub fn live_tab(&mut self, session: ShellId, epoch: u64) -> Option<&mut TerminalTab> {
        self.tab_mut(session)
            .filter(|t| t.open && t.is_session(epoch))
    }

    /// Whether another session can be added.
    pub fn can_add(&self) -> bool {
        self.sessions.len() < MAX_SHELLS
    }

    /// Adds a session tab (on the lowest free session number) and shows it;
    /// its shell opens when it shows. Refused past [`MAX_SHELLS`].
    pub fn add_session(&mut self) -> Result<ShellId, &'static str> {
        let free = (0..MAX_SHELLS as u8)
            .filter_map(ShellId::new)
            .find(|s| self.sessions.iter().all(|t| t.id != *s));
        match free {
            Some(session) if self.can_add() => {
                let mut tab = TerminalTab::new(session);
                // The new screen starts at the size the others have.
                let (rows, cols) = self.active().terminal.size();
                tab.terminal.resize(rows, cols);
                tab.refocus = true;
                self.sessions.push(tab);
                self.active = self.sessions.len() - 1;
                Ok(session)
            }
            _ => Err(TOO_MANY_SESSIONS),
        }
    }

    /// Closes the tab at `index` and its session (its adb child ends); the
    /// last tab stays (Restart shell starts it again).
    pub fn close_session(&mut self, index: usize, id: &str, out: &mut Vec<Command>) {
        if self.sessions.len() <= 1 || index >= self.sessions.len() {
            return;
        }
        let mut tab = self.sessions.remove(index);
        tab.panel_closed(id, out);
        if self.stalled == Some(tab.id) {
            self.stalled = None;
        }
        if self.active > index || self.active >= self.sessions.len() {
            self.active = self.active.saturating_sub(1);
        }
        self.active_mut().refocus = true;
    }

    /// Shows the tab at `index`.
    pub fn select(&mut self, index: usize) {
        if index < self.sessions.len() {
            self.active = index;
            self.active_mut().refocus = true;
        }
    }

    /// Session `session` stopped taking input: the notice's title, which
    /// names its tab (none for a session without one).
    pub fn stalled(&mut self, session: ShellId) -> Option<String> {
        let title = stall_title(&self.tab_mut(session)?.title);
        self.stalled = Some(session);
        Some(title)
    }

    /// Session `session` reads input again: true if its stall was the one
    /// the notice tells of (which then goes).
    pub fn recovered(&mut self, session: ShellId) -> bool {
        let mine = self.stalled == Some(session);
        if mine {
            self.stalled = None;
        }
        mine
    }

    /// The session whose stall the notice tells of.
    pub fn stalled_session(&self) -> Option<ShellId> {
        self.stalled
    }

    /// The notice's Restart: restarts the session that stalled.
    pub fn restart_stalled(&mut self, id: &str, out: &mut Vec<Command>) {
        let session = self.stalled.take().unwrap_or(self.active().id);
        if let Some(tab) = self.tab_mut(session) {
            tab.restart(id, out);
        }
    }

    /// Whether the stalled session was started again since the last call
    /// (its stall is then over).
    pub fn take_started(&mut self) -> bool {
        let mut restarted = false;
        for t in &mut self.sessions {
            if t.take_started() && self.stalled == Some(t.id) {
                restarted = true;
            }
        }
        if restarted {
            self.stalled = None;
        }
        restarted
    }

    /// Parses waiting output within one frame's budget shared by all tabs,
    /// the one that shows first. True if more is waiting anywhere.
    pub fn pump_all(&mut self, id: &str, out: &mut Vec<Command>) -> bool {
        let active = self.active.min(self.sessions.len().saturating_sub(1));
        let order =
            std::iter::once(active).chain((0..self.sessions.len()).filter(|i| *i != active));
        let mut budget = FRAME_BYTES;
        let mut more = false;
        for i in order.collect::<Vec<_>>() {
            let t = &mut self.sessions[i];
            if budget == 0 {
                more |= t.terminal.pending_len() > 0;
                continue;
            }
            let (used, left) = t.pump_budget(id, budget, out);
            budget = budget.saturating_sub(used);
            more |= left;
        }
        more
    }

    /// The panel closed: every session closes.
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        for t in &mut self.sessions {
            t.panel_closed(id, out);
        }
        self.stalled = None;
    }

    /// The device stopped: every session ended with it.
    pub fn device_stopped(&mut self) {
        for t in &mut self.sessions {
            t.device_stopped();
        }
        self.stalled = None;
    }

    /// Takes the typed lines of every session into the history (and offers
    /// them to the core's).
    pub fn collect_history(&mut self, id: &str, out: &mut Vec<Command>) {
        for tab in &mut self.sessions {
            for line in tab.take_typed() {
                self.history.add(&line);
                out.push(tool(
                    id,
                    ToolCommand::ShellHistory(HistoryOp::Add(line.into())),
                ));
            }
        }
    }

    /// Asks the core for the saved history, once.
    pub fn request_history(&mut self, id: &str, out: &mut Vec<Command>) {
        if !std::mem::replace(&mut self.history_requested, true) {
            out.push(tool(id, ToolCommand::ShellHistory(HistoryOp::Load)));
        }
    }

    /// The saved lines arrived: they go before what was typed meanwhile.
    pub fn history_loaded(&mut self, saved: Vec<String>) {
        let typed = self.history.lines().to_vec();
        let mut merged = History::in_memory();
        for l in saved.iter().chain(typed.iter()) {
            merged.add(l);
        }
        self.history = merged;
    }

    /// Forgets the history here and in the core's file.
    /// Clear history was chosen: it asks first (the saved file is deleted).
    pub fn clear_history(&mut self) {
        self.confirm_clear = true;
    }

    /// The answer to "Clear history?": yes forgets the lines and deletes
    /// the saved file; no keeps everything.
    pub fn answer_clear_history(&mut self, yes: bool, id: &str, out: &mut Vec<Command>) {
        if std::mem::take(&mut self.confirm_clear) && yes {
            self.history.clear();
            out.push(tool(id, ToolCommand::ShellHistory(HistoryOp::Clear)));
        }
    }

    /// Takes ⌘F / Ctrl+Shift+F of the active terminal: the search opens.
    fn take_search_request(&mut self) {
        let tab = self.active_mut();
        if std::mem::take(&mut tab.search_asked) {
            tab.open_search();
            self.focus_search = true;
        }
    }

    pub fn ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        device: DeviceKind,
        focus_input: bool,
        band: &mut dyn FnMut(&mut Ui),
        out: &mut Vec<Command>,
    ) {
        self.request_history(id, out);
        for t in &mut self.sessions {
            t.expect(device);
        }
        self.tab_strip(ui, id, out);
        let p = theme::palette_of(ui);
        let tab = self.active();
        let header = RichText::new(tab.header(device)).strong();
        ui.label(if tab.plain_user {
            header
        } else {
            header.color(p.bad_text)
        });
        self.hint_or_search(ui, id);
        self.toolbar(ui, id, out);
        if self.confirm_clear
            && let Some(yes) = super::adb::clear_history_strip(ui)
        {
            self.answer_clear_history(yes, id, out);
        }
        if self.active().ended {
            ui.horizontal(|ui| {
                ui.label(self.active().failure.as_deref().unwrap_or("Session ended."));
                if ui.button("Restart").clicked() {
                    self.active_mut().restart_ended(id, out);
                }
            });
        }
        self.buttons_bottom = ui.min_rect().bottom();
        // A band of its own for notices: always there, so a notice never
        // changes the grid and never covers the buttons above.
        let band_rect = Rect::from_min_size(
            ui.cursor().min,
            Vec2::new(ui.available_width(), NOTICE_BAND),
        );
        ui.allocate_rect(band_rect, Sense::hover());
        band(&mut ui.new_child(egui::UiBuilder::new().max_rect(band_rect)));
        ui.add_space(2.0);
        let font = egui::FontId::monospace(FONT_SIZE);
        let cell = ui.fonts_mut(|f| Vec2::new(f.glyph_width(&font, 'M'), f.row_height(&font)));
        let room = ui.available_size();
        let (rows, cols) = Terminal::fit(room.x, room.y, cell);
        let now = ui.input(|i| i.time);
        let tab = self.active_mut();
        // The first pass sizes the screen before the session opens.
        if !tab.open && !tab.ended {
            tab.terminal.resize(rows, cols);
        }
        tab.ensure_started(id, out);
        // Every session follows the panel's size, and its output is parsed
        // (and its queries answered) also while its tab is hidden.
        let mut pending = false;
        for t in &mut self.sessions {
            if t.open || t.ended {
                t.note_size(id, rows, cols, now, out);
            }
            pending |= t.resize_pending();
        }
        let more = self.pump_all(id, out);
        if self.active_mut().search_tick(now) {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(SEARCH_DEBOUNCE));
        }
        if pending {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(RESIZE_SETTLE));
        }
        if more {
            ui.ctx().request_repaint();
        }
        self.terminal_ui(ui, id, cell, room, focus_input, out);
        self.take_search_request();
        self.collect_history(id, out);
    }

    /// The session tabs ("1", "2", ...) with a close button each (while
    /// there is more than one), and "+" for another session.
    fn tab_strip(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let mut select = None;
        let mut close = None;
        let mut add = false;
        ui.horizontal(|ui| {
            let several = self.sessions.len() > 1;
            for (i, t) in self.sessions.iter().enumerate() {
                let label = format!("Session {}", t.title);
                if ui
                    .selectable_label(i == self.active, &t.title)
                    .on_hover_text(&label)
                    .clicked()
                {
                    select = Some(i);
                }
                if several
                    && ui
                        .small_button("\u{d7}")
                        .on_hover_text(format!("Close session {}", t.title))
                        .clicked()
                {
                    close = Some(i);
                }
            }
            let plus = ui.add_enabled(self.can_add(), egui::Button::new("+"));
            let plus = if self.can_add() {
                plus.on_hover_text("New session")
            } else {
                plus.on_disabled_hover_text(TOO_MANY_SESSIONS)
            };
            add = plus.clicked();
        });
        if let Some(i) = select {
            self.select(i);
        }
        if let Some(i) = close {
            self.close_session(i, id, out);
        }
        if add {
            let _ = self.add_session();
        }
    }

    /// One row of fixed height: the hint, or the search bar while it shows
    /// (so opening the search never changes the grid's size).
    fn hint_or_search(&mut self, ui: &mut Ui, id: &str) {
        let height = ui.spacing().interact_size.y;
        let size = Vec2::new(ui.available_width(), height);
        let focus = std::mem::take(&mut self.focus_search);
        ui.allocate_ui_with_layout(
            size,
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(size);
                let tab = self.active_mut();
                if !tab.searching {
                    muted(ui, SHELL_HINT);
                    return;
                }
                let field = egui::TextEdit::singleline(&mut tab.search.query)
                    .id(search_id(id))
                    .hint_text("Search the output")
                    .char_limit(MAX_QUERY_CHARS)
                    .desired_width((ui.available_width() - 220.0).max(80.0));
                let r = ui.add(field);
                if focus {
                    r.request_focus();
                }
                if r.changed() {
                    tab.query_edited(ui.input(|i| i.time));
                }
                let (enter, escape, shift) = ui.input(|i| {
                    (
                        i.key_pressed(egui::Key::Enter),
                        i.key_pressed(egui::Key::Escape),
                        i.modifiers.shift,
                    )
                });
                if r.lost_focus() && escape {
                    // The terminal takes the keyboard back in this pass: the
                    // Escape that closed the search is not its.
                    ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
                    tab.close_search();
                    return;
                }
                if r.lost_focus() && enter {
                    tab.search_enter(!shift);
                    r.request_focus();
                }
                ui.label(tab.search.status());
                let has = !tab.search.hits.is_empty();
                if ui
                    .add_enabled(has, egui::Button::new("\u{2191}"))
                    .on_hover_text("Previous match (Shift+Enter)")
                    .clicked()
                {
                    tab.search_enter(false);
                }
                if ui
                    .add_enabled(has, egui::Button::new("\u{2193}"))
                    .on_hover_text("Next match (Enter)")
                    .clicked()
                {
                    tab.search_enter(true);
                }
                if ui
                    .button("Done")
                    .on_hover_text("Close the search (Escape)")
                    .clicked()
                {
                    tab.close_search();
                }
            },
        );
    }

    /// Restart shell, Clear, Search, Save transcript and History.
    /// The buttons over the terminal; returns where they were drawn.
    fn toolbar(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) -> egui::Rect {
        ui.horizontal_wrapped(|ui| {
            if ui.button("Restart shell").clicked() {
                self.active_mut().restart(id, out);
            }
            if ui.button("Clear").clicked() {
                self.active_mut().clear(id, out);
            }
            let shortcut = if ui.ctx().os() == egui::os::OperatingSystem::Mac {
                "\u{2318}F"
            } else {
                "Ctrl+Shift+F"
            };
            if ui
                .button("Search")
                .on_hover_text(format!("Search the output ({shortcut})"))
                .clicked()
            {
                self.active_mut().open_search();
                self.focus_search = true;
            }
            // Built only on a click (it reads the whole scrollback).
            let alternate = self.active().terminal.alternate_screen();
            let button = ui.add_enabled(!alternate, egui::Button::new("Save transcript"));
            let button = if alternate {
                button.on_disabled_hover_text(NO_TRANSCRIPT_ON_ALT)
            } else {
                button.on_hover_text("Save the output of this session as a text file")
            };
            if button.clicked()
                && let Ok(cmd) = self.active().transcript_command(id)
            {
                out.push(cmd);
            }
            self.history_menu(ui, id, out);
        })
        .response
        .rect
    }

    /// The History menu: a click pastes the line at the prompt (it never
    /// runs it).
    fn history_menu(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let mut paste = None;
        let mut forget = false;
        ui.menu_button("History", |ui| {
            let lines = self.history.lines();
            if lines.is_empty() {
                muted(ui, "No commands yet.");
            }
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    for line in lines.iter().rev().take(HISTORY_MENU_LINES) {
                        let shown = aemu_core::sanitize_line(line, false);
                        if ui.button(shown).clicked() {
                            paste = Some(line.clone());
                            ui.close();
                        }
                    }
                });
            ui.separator();
            if ui
                .add_enabled(!lines.is_empty(), egui::Button::new("Clear history"))
                .clicked()
            {
                forget = true;
                ui.close();
            }
        })
        .response
        .on_hover_text("Paste an earlier command (it isn't run)");
        if let Some(line) = paste {
            self.active_mut().paste_line(id, &line, out);
        }
        if forget {
            self.clear_history();
        }
    }

    fn terminal_ui(
        &mut self,
        ui: &mut Ui,
        id: &str,
        cell: Vec2,
        room: Vec2,
        focus_input: bool,
        out: &mut Vec<Command>,
    ) {
        // The panel's whole room is the terminal's; the grid fills what it can.
        let (rect, _) = ui.allocate_exact_size(room, Sense::hover());
        let tid = terminal_id(id);
        let response = ui.interact(rect, tid, Sense::click_and_drag().union(Sense::FOCUSABLE));
        let tab = self.active_mut();
        let refocus = std::mem::take(&mut tab.refocus);
        if (focus_input && tab.open) || refocus || response.clicked() || response.drag_started() {
            ui.memory_mut(|m| m.request_focus(tid));
        }
        let focused = ui.memory(|m| m.has_focus(tid));
        if focused {
            // Tab, the arrows and Escape are the shell's, not focus moves.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    tid,
                    EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
            let ctrl_is_command = ui.ctx().os() != egui::os::OperatingSystem::Mac;
            for t in &mut self.sessions {
                t.ctrl_is_command = ctrl_is_command;
            }
            let events: Vec<Event> = ui.input_mut(|i| {
                let is_mine = |e: &Event| match e {
                    Event::Text(_) | Event::Paste(_) | Event::Copy | Event::Cut => true,
                    // ⌘ keys are the app's, except ⌘K and ⌘F.
                    Event::Key { key, modifiers, .. } => {
                        !modifiers.mac_cmd || matches!(key, egui::Key::K | egui::Key::F)
                    }
                    _ => false,
                };
                let mine = i.events.iter().filter(|e| is_mine(e)).cloned().collect();
                i.events.retain(|e| !is_mine(e));
                mine
            });
            if let Some(text) = self.active_mut().handle_events(id, &events, out) {
                ui.ctx().copy_text(text);
            }
        }
        self.mouse(ui, &response, rect, cell, id, out);
        self.update_view_marks();
        self.paint(ui, rect, cell, focused);
    }

    /// Selection with the mouse, and the wheel (the scrollback; the arrows
    /// on the alternate screen, where there is none).
    fn mouse(
        &mut self,
        ui: &Ui,
        response: &egui::Response,
        rect: Rect,
        cell: Vec2,
        id: &str,
        out: &mut Vec<Command>,
    ) {
        let mut scroll_rest = self.scroll_rest;
        let tab = self.active_mut();
        let (rows, cols) = tab.terminal.size();
        let at = |pos: Pos2| -> (u16, u16) {
            let col = ((pos.x - rect.min.x) / cell.x)
                .floor()
                .clamp(0.0, f32::from(cols - 1));
            let row = ((pos.y - rect.min.y) / cell.y)
                .floor()
                .clamp(0.0, f32::from(rows - 1));
            (row as u16, col as u16)
        };
        if let Some(pos) = response.interact_pointer_pos() {
            if response.drag_started() || response.clicked() {
                tab.terminal.selection = None;
            }
            if response.dragged() {
                let head = at(pos);
                let origin = ui.input(|i| i.pointer.press_origin()).unwrap_or(pos);
                let anchor = tab.terminal.selection.map_or_else(|| at(origin), |s| s.0);
                tab.terminal.selection = Some((anchor, head));
            }
        }
        if response.hovered() {
            let dy = ui.input(|i| i.smooth_scroll_delta.y);
            scroll_rest += dy;
            let rows_moved = (scroll_rest / cell.y).trunc() as i32;
            if rows_moved != 0 {
                scroll_rest -= rows_moved as f32 * cell.y;
                if tab.terminal.alternate_screen() {
                    let key = if rows_moved > 0 {
                        egui::Key::ArrowUp
                    } else {
                        egui::Key::ArrowDown
                    };
                    if let Some(one) =
                        key_bytes(key, egui::Modifiers::NONE, tab.terminal.app_cursor())
                    {
                        let n = rows_moved.unsigned_abs().min(5) as usize;
                        tab.type_bytes(id, one.repeat(n), out);
                    }
                } else {
                    tab.terminal.scroll_by(rows_moved);
                }
            }
        }
        self.scroll_rest = scroll_rest;
    }

    fn paint(&self, ui: &Ui, rect: Rect, cell: Vec2, focused: bool) {
        let painter = ui.painter_at(rect);
        let p = theme::palette_of(ui);
        let tab = self.active();
        let term = &tab.terminal;
        painter.rect_filled(rect, 4.0, DEFAULT_BG);
        let font = egui::FontId::monospace(FONT_SIZE);
        let (rows, cols) = term.size();
        let selected = term
            .selection
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        let top = term.top_line();
        let hits = if tab.searching {
            tab.search.hits.as_slice()
        } else {
            &[]
        };
        // The highlight marks in view, with their backgrounds.
        let view_marks = match (&self.view_marks, self.hl.as_deref()) {
            (Some((key, marks)), Some(hl)) if key.0 == tab.id => Some((marks, hl)),
            _ => None,
        };
        for row in 0..rows {
            let y = rect.min.y + f32::from(row) * cell.y;
            let marks: Vec<(std::ops::Range<usize>, egui::Color32)> = view_marks
                .and_then(|(marks, hl)| {
                    let row = marks.get(usize::from(row))?;
                    Some(
                        row.iter()
                            .filter_map(|(cols, word)| {
                                Some((cols.clone(), run_background(hl, Some(*word))?))
                            })
                            .collect(),
                    )
                })
                .unwrap_or_default();
            let runs = term.row_runs(row);
            for run in &runs {
                if let Some(bg) = run.bg {
                    let x = rect.min.x + f32::from(run.col) * cell.x;
                    let width = f32::from(run.cells) * cell.x;
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(x, y), Vec2::new(width, cell.y)),
                        0.0,
                        bg,
                    );
                }
            }
            // Marks go over the cells' own background, under their text.
            for (cols, bg) in &marks {
                let r = Rect::from_min_size(
                    Pos2::new(rect.min.x + cols.start as f32 * cell.x, y),
                    Vec2::new(cols.len() as f32 * cell.x, cell.y),
                );
                painter.rect_filled(r, 0.0, *bg);
            }
            for run in &runs {
                if run.text.trim().is_empty() && !run.underline {
                    continue;
                }
                let x = rect.min.x + f32::from(run.col) * cell.x;
                let mut job = egui::text::LayoutJob::default();
                for (bytes, color) in run_sections(run, &marks) {
                    let Some(piece) = run.text.get(bytes) else {
                        continue;
                    };
                    job.append(
                        piece,
                        0.0,
                        egui::TextFormat {
                            font_id: font.clone(),
                            color,
                            italics: run.italic,
                            underline: if run.underline {
                                Stroke::new(1.0, color)
                            } else {
                                Stroke::NONE
                            },
                            ..Default::default()
                        },
                    );
                }
                let galley = painter.layout_job(job);
                painter.galley(Pos2::new(x, y), galley, run.fg);
            }
            // Search hits on this row (character positions as columns).
            let line = top + usize::from(row);
            let first = hits.partition_point(|h| h.0 < line);
            for (n, (_, range)) in hits[first..]
                .iter()
                .enumerate()
                .take_while(|(_, h)| h.0 == line)
            {
                let current = first + n == tab.search.current;
                let r = Rect::from_min_size(
                    Pos2::new(rect.min.x + range.start as f32 * cell.x, y),
                    Vec2::new(range.len() as f32 * cell.x, cell.y),
                );
                if current {
                    painter.rect_stroke(
                        r,
                        1.0,
                        Stroke::new(2.0, p.accent),
                        egui::StrokeKind::Inside,
                    );
                } else {
                    painter.rect_filled(r, 0.0, p.accent.gamma_multiply(0.25));
                }
            }
            if let Some((start, end)) = selected {
                let from = if row == start.0 { start.1 } else { 0 };
                let to = if row == end.0 { end.1 } else { cols - 1 };
                if row >= start.0 && row <= end.0 && from <= to {
                    let r = Rect::from_min_size(
                        Pos2::new(rect.min.x + f32::from(from) * cell.x, y),
                        Vec2::new(f32::from(to - from + 1) * cell.x, cell.y),
                    );
                    painter.rect_filled(r, 0.0, p.accent.gamma_multiply(0.35));
                }
            }
        }
        let screen = term.screen();
        if screen.scrollback() == 0 && !screen.hide_cursor() {
            let (row, col) = screen.cursor_position();
            let r = Rect::from_min_size(
                Pos2::new(
                    rect.min.x + f32::from(col) * cell.x,
                    rect.min.y + f32::from(row) * cell.y,
                ),
                cell,
            );
            if focused && tab.open {
                painter.rect_filled(r, 0.0, p.accent.gamma_multiply(0.8));
            } else {
                painter.rect_stroke(r, 0.0, Stroke::new(1.0, p.accent), egui::StrokeKind::Inside);
            }
        }
    }
}

/// Bytes for the input of session `session`.
fn send(id: &str, session: ShellId, bytes: Vec<u8>) -> Command {
    tool(
        id,
        ToolCommand::ShellInput {
            session,
            bytes: bytes.into(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Key, Modifiers};

    #[test]
    fn clear_history_asks_first() {
        let mut v = ShellView::default();
        let mut out = vec![];
        v.history.add("ls");
        v.clear_history();
        assert!(out.is_empty(), "nothing before the answer: {out:?}");
        assert_eq!(v.history.lines(), ["ls"]);
        v.answer_clear_history(false, "d", &mut out);
        assert!(out.is_empty() && v.history.lines() == ["ls"]);
        v.clear_history();
        v.answer_clear_history(true, "d", &mut out);
        assert!(v.history.lines().is_empty());
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::ShellHistory(HistoryOp::Clear),
                ..
            }]
        ));
    }

    #[test]
    fn debug_shows_sizes_not_typed_text() {
        let mut v = ShellView::default();
        v.history.add("cat hunter2");
        v.sessions[0].typed.push("echo hunter2".into());
        v.sessions[0].line.line = "export T=hunter2".into();
        let shown = format!("{v:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    /// The toolbar wraps rather than running past a narrow panel (the
    /// window's smallest panel leaves about 300 pt).
    #[test]
    fn the_toolbar_fits_a_narrow_panel() {
        for width in [300.0, 420.0] {
            let mut v = ShellView::default();
            let ctx = egui::Context::default();
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 400.0));
            let mut row = egui::Rect::NOTHING;
            for _ in 0..2 {
                let input = egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                };
                let mut out = vec![];
                let mut output = ctx.run_ui(input, |ui| {
                    row = v.toolbar(ui, "dev", &mut out);
                });
                output.textures_delta.clear();
            }
            assert!(row.right() <= width + 0.5, "{width}: {row:?}");
        }
    }

    fn open_view() -> TerminalTab {
        let mut v = TerminalTab::default();
        v.start("d", &mut vec![]);
        v
    }

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn sent(out: &[Command]) -> Vec<u8> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd:
                        ToolCommand::ShellInput {
                            session: _,
                            bytes: b,
                        },
                    ..
                } => Some(b.clone().into_inner()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn typing_becomes_bytes_for_the_shell() {
        let mut v = open_view();
        let mut out = vec![];
        v.handle_events(
            "d",
            &[
                Event::Text("ls".into()),
                key(Key::Enter, Modifiers::NONE),
                key(Key::C, Modifiers::CTRL),
                key(Key::ArrowUp, Modifiers::NONE),
                key(Key::Escape, Modifiers::NONE),
                key(Key::Tab, Modifiers::NONE),
            ],
            &mut out,
        );
        assert_eq!(sent(&out), b"ls\r\x03\x1b[A\x1b\t");
    }

    #[test]
    fn paste_is_bracketed_only_when_the_program_asked() {
        let mut v = open_view();
        let mut out = vec![];
        v.handle_events("d", &[Event::Paste("a\nb".into())], &mut out);
        assert_eq!(sent(&out), b"a\rb");
        v.terminal.process(b"\x1b[?2004h");
        let mut out = vec![];
        v.handle_events("d", &[Event::Paste("x".into())], &mut out);
        assert_eq!(sent(&out), b"\x1b[200~x\x1b[201~");
    }

    #[test]
    fn a_big_paste_is_sent_in_parts_within_the_cap() {
        let mut v = open_view();
        let mut out = vec![];
        v.handle_events("d", &[Event::Paste("a".repeat(100_000))], &mut out);
        assert!(out.len() >= 7);
        for c in &out {
            let Command::Tool {
                cmd:
                    ToolCommand::ShellInput {
                        session: _,
                        bytes: b,
                    },
                ..
            } = c
            else {
                panic!("{c:?}")
            };
            assert!(b.len() <= SEND_CHUNK);
        }
        assert_eq!(sent(&out).len(), 100_000);
    }

    #[test]
    fn command_keys_are_not_typed_into_the_shell() {
        let mut v = open_view();
        let mut out = vec![];
        let cmd = Modifiers {
            mac_cmd: true,
            command: true,
            ..Modifiers::NONE
        };
        v.handle_events(
            "d",
            &[key(Key::D, cmd), key(Key::L, cmd), key(Key::C, cmd)],
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn cmd_k_clears_the_scrollback_and_asks_for_a_new_prompt() {
        let mut v = open_view();
        for i in 0..100 {
            v.terminal.process(format!("l{i}\r\n").as_bytes());
        }
        assert!(v.terminal.screen().scrollback_len() > 0);
        let mut out = vec![];
        let cmd = Modifiers {
            mac_cmd: true,
            command: true,
            ..Modifiers::NONE
        };
        v.handle_events("d", &[key(Key::K, cmd)], &mut out);
        assert_eq!(v.terminal.screen().scrollback_len(), 0);
        assert_eq!(sent(&out), [0x0c]);
    }

    fn win_ctrl() -> Modifiers {
        Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        }
    }

    fn windows_view() -> TerminalTab {
        let mut v = open_view();
        v.ctrl_is_command = true;
        v.terminal.process(b"hello world");
        v
    }

    #[test]
    fn ctrl_c_with_a_selection_copies_and_never_interrupts() {
        let mut v = windows_view();
        v.terminal.selection = Some(((0, 0), (0, 4)));
        let mut out = vec![];
        // egui reports the press as a key and as a copy event.
        let copied = v.handle_events("d", &[key(Key::C, win_ctrl()), Event::Copy], &mut out);
        assert_eq!(copied.as_deref(), Some("hello"));
        assert!(out.is_empty(), "no ^C: {out:?}");
    }

    #[test]
    fn ctrl_c_without_a_selection_sends_one_interrupt() {
        for events in [
            vec![key(Key::C, win_ctrl()), Event::Copy],
            vec![key(Key::C, win_ctrl())],
            vec![Event::Copy],
        ] {
            let mut v = windows_view();
            let mut out = vec![];
            let copied = v.handle_events("d", &events, &mut out);
            assert_eq!(copied, None, "{events:?}");
            assert_eq!(sent(&out), [3], "{events:?}");
        }
    }

    #[test]
    fn ctrl_v_pastes_once_and_ctrl_x_is_one_cancel() {
        let mut v = windows_view();
        let mut out = vec![];
        v.handle_events(
            "d",
            &[key(Key::V, win_ctrl()), Event::Paste("hi".into())],
            &mut out,
        );
        assert_eq!(sent(&out), b"hi", "no ^V next to the paste");
        let mut out = vec![];
        v.handle_events("d", &[key(Key::X, win_ctrl()), Event::Cut], &mut out);
        assert_eq!(sent(&out), [0x18]);
    }

    #[test]
    fn on_a_mac_copy_and_cut_events_never_reach_the_shell() {
        let mut v = open_view();
        v.terminal.process(b"hello");
        let mut out = vec![];
        assert_eq!(
            v.handle_events("d", &[Event::Copy, Event::Cut], &mut out),
            None
        );
        assert!(out.is_empty(), "{out:?}");
        // Ctrl+C is the interrupt on its own.
        v.handle_events("d", &[key(Key::C, Modifiers::CTRL)], &mut out);
        assert_eq!(sent(&out), [3]);
    }

    #[test]
    fn copy_gives_the_selection() {
        let mut v = open_view();
        v.terminal.process(b"hello world");
        let mut out = vec![];
        assert_eq!(v.handle_events("d", &[Event::Copy], &mut out), None);
        v.terminal.selection = Some(((0, 0), (0, 4)));
        assert_eq!(
            v.handle_events("d", &[Event::Copy], &mut out).as_deref(),
            Some("hello")
        );
        assert!(out.is_empty(), "copying sends nothing to the shell");
    }

    #[test]
    fn nothing_is_sent_to_a_session_that_isnt_open() {
        let mut v = TerminalTab::default();
        let mut out = vec![];
        v.handle_events(
            "d",
            &[Event::Text("x".into()), key(Key::Enter, Modifiers::NONE)],
            &mut out,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn typing_follows_the_output_to_the_end() {
        let mut v = open_view();
        for i in 0..100 {
            v.terminal.process(format!("l{i}\r\n").as_bytes());
        }
        v.terminal.scroll_by(10);
        assert_eq!(v.terminal.screen().scrollback(), 10);
        v.handle_events("d", &[Event::Text("x".into())], &mut vec![]);
        assert_eq!(v.terminal.screen().scrollback(), 0);
    }

    #[test]
    fn the_shells_questions_are_answered_once_parsed() {
        let mut v = open_view();
        v.push_data(b"\x1b[6n".to_vec());
        let mut out = vec![];
        v.pump("d", &mut out);
        assert_eq!(sent(&out), b"\x1b[1;1R");
    }

    #[test]
    fn a_flood_is_parsed_a_frame_at_a_time() {
        let mut v = open_view();
        v.push_data(vec![b'x'; FRAME_BYTES * 2 + 1]);
        let mut out = vec![];
        assert!(v.pump("d", &mut out));
        assert!(v.pump("d", &mut out));
        assert!(!v.pump("d", &mut out));
    }

    #[test]
    fn a_new_size_reaches_the_shell_once_it_has_settled() {
        let mut v = open_view();
        let mut out = vec![];
        // Dragged through three sizes: only the last is sent, after a pause.
        v.note_size("d", 30, 100, 1.0, &mut out);
        v.note_size("d", 31, 110, 1.05, &mut out);
        v.note_size("d", 32, 120, 1.1, &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(v.terminal.size(), (32, 120), "the screen follows at once");
        assert!(v.resize_pending());
        v.note_size("d", 32, 120, 1.3, &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::ShellResize {
                    session: _,
                    rows: 32,
                    cols: 120
                },
                ..
            }]
        ));
        assert!(!v.resize_pending());
        v.note_size("d", 32, 120, 2.0, &mut out);
        assert_eq!(out.len(), 1, "an unchanged size sends nothing");
    }

    #[test]
    fn the_session_opens_at_the_screens_size() {
        let mut v = TerminalTab::default();
        v.terminal.resize(33, 101);
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::OpenShell {
                    session: _,
                    rows: 33,
                    cols: 101,
                    ..
                },
                ..
            }]
        ));
    }

    #[test]
    fn header_says_what_the_session_is() {
        let mut v = TerminalTab::default();
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), ROOT_HEADER);
        v.expect(DeviceKind::PlayStore);
        assert_eq!(v.header(DeviceKind::PlayStore), USER_HEADER);
        assert!(USER_HEADER.contains("no root on Play Store devices"));
        // The core's answer wins over what the device kind promises.
        v.opened(true, 1);
        v.expect(DeviceKind::PlayStore);
        assert_eq!(v.header(DeviceKind::PlayStore), ROOT_HEADER);
        v.opened(false, 1);
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), NOT_ROOT_HEADER);
        // A new session starts from the device kind again.
        v.start("d", &mut vec![]);
        v.expect(DeviceKind::Research);
        assert_eq!(v.header(DeviceKind::Research), ROOT_HEADER);
    }

    #[test]
    fn session_lifecycle_commands() {
        let mut v = TerminalTab::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.ensure_started("d", &mut out);
        assert_eq!(out.len(), 1, "opened once: {out:?}");
        v.terminal.process(b"old");
        v.restart("d", &mut out);
        assert!(
            v.terminal.screen().contents().trim().is_empty(),
            "a fresh screen"
        );
        assert_eq!(out.len(), 3, "close and open: {out:?}");
        let mut out = vec![];
        v.session_ended();
        v.ensure_started("d", &mut out);
        assert!(out.is_empty(), "an ended shell waits for Restart");
        v.panel_closed("d", &mut out);
        assert!(out.is_empty(), "nothing to close");
        v.ensure_started("d", &mut out);
        out.clear();
        v.panel_closed("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::CloseShell { session: _ },
                ..
            }]
        ));
        assert!(!v.open && !v.ended);
    }

    fn run_ui(
        v: &mut ShellView,
        ctx: &egui::Context,
        events: Vec<Event>,
        time: f64,
        out: &mut Vec<Command>,
    ) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(700.0, 500.0))),
            events,
            time: Some(time),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui, "d", DeviceKind::Research, false, &mut |_| {}, out);
        });
        output.textures_delta.clear();
    }

    #[test]
    fn the_panel_fills_with_a_grid_and_opens_the_session_at_that_size() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        let Some(Command::Tool {
            cmd:
                ToolCommand::OpenShell {
                    session: _,
                    rows,
                    cols,
                    ..
                },
            ..
        }) = out.iter().find(|c| {
            matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::OpenShell { .. },
                    ..
                }
            )
        })
        else {
            panic!("{out:?}")
        };
        assert!(*cols > 60 && *cols < 120, "{cols}");
        assert!(*rows > 10 && *rows < 40, "{rows}");
        assert_eq!(v.active().terminal.size(), (*rows, *cols));
    }

    #[test]
    fn a_focused_terminal_takes_the_keys_and_an_unfocused_one_doesnt() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        out.clear();
        run_ui(&mut v, &ctx, vec![Event::Text("x".into())], 1.1, &mut out);
        assert!(sent(&out).is_empty(), "not focused: {out:?}");
        ctx.memory_mut(|m| m.request_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.2, &mut out);
        run_ui(
            &mut v,
            &ctx,
            vec![Event::Text("x".into()), key(Key::Escape, Modifiers::NONE)],
            1.3,
            &mut out,
        );
        assert_eq!(sent(&out), b"x\x1b", "Escape goes to the shell");
        assert!(
            ctx.memory(|m| m.has_focus(terminal_id("d"))),
            "and doesn't leave the terminal"
        );
    }

    #[test]
    fn restart_and_clear_hand_the_keyboard_back_to_the_terminal() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        let has_focus = |ctx: &egui::Context| ctx.memory(|m| m.has_focus(terminal_id("d")));
        assert!(!has_focus(&ctx));
        // A click on a button takes the focus away from the terminal.
        v.active_mut().clear("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.1, &mut out);
        assert!(has_focus(&ctx), "after Clear");
        ctx.memory_mut(|m| m.surrender_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.2, &mut out);
        assert!(!has_focus(&ctx), "only once");
        v.active_mut().restart("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.3, &mut out);
        assert!(has_focus(&ctx), "after Restart shell");
        // The Restart of an ended session too.
        ctx.memory_mut(|m| m.surrender_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.4, &mut out);
        v.active_mut().session_ended();
        v.active_mut().restart_ended("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.5, &mut out);
        assert!(has_focus(&ctx), "after Restart");
        assert!(v.active().open);
    }

    fn hl(words: &[&str], generation: u64) -> Arc<Highlighter> {
        let words: Vec<aemu_core::HighlightWord> = words
            .iter()
            .map(|w| aemu_core::HighlightWord {
                pattern: (*w).into(),
                regex: false,
                match_case: false,
                color: aemu_core::HighlightColor::Preset(aemu_core::PresetColor::Yellow),
                on: true,
                session_only: false,
            })
            .collect();
        Arc::new(Highlighter::compile(&words, generation).0)
    }

    fn listed(v: &ShellView, h: &Highlighter, word: u16) -> Vec<String> {
        let key = h.key(word).expect("a word");
        v.lists()
            .into_iter()
            .filter_map(|l| l.bucket(key, aemu_core::HighlightSource::Shell))
            .flat_map(|b| b.entries.iter())
            .inspect(|e| assert_eq!(e.target, aemu_core::JumpTarget::Shell))
            .map(|e| e.snippet.shown(true).text)
            .collect()
    }

    fn times(v: &ShellView, h: &Highlighter, word: u16) -> Vec<String> {
        let key = h.key(word).expect("a word");
        v.lists()
            .into_iter()
            .filter_map(|l| l.bucket(key, aemu_core::HighlightSource::Shell))
            .flat_map(|b| b.entries.iter())
            .map(|e| e.time.clone())
            .collect()
    }

    #[test]
    fn shell_listing_work_per_call_stays_within_budget() {
        let mut v = ShellView::default();
        let h = hl(&["line"], 1);
        v.set_highlighter(&h);
        v.active_mut().terminal.resize(50, 200);
        for i in 0..6_000 {
            let line = format!("{} line {i}\r\n", "y".repeat(150));
            v.active_mut().terminal.process(line.as_bytes());
        }
        let mut calls = 0;
        while v.refresh_highlights(10.0) == Refresh::Working {
            calls += 1;
            assert!(v.last_work <= LIST_WORK, "{} > {LIST_WORK}", v.last_work);
            assert!(calls < 1_000, "the listing ends");
        }
        assert!(v.last_work <= LIST_WORK);
        assert!(calls > 1, "a full scrollback is listed over several frames");
        let all = listed(&v, &h, 0);
        assert_eq!(all.len(), aemu_core::MAX_KEPT);
        assert!(
            all.last().unwrap().contains("line 5999"),
            "{:?}",
            all.last()
        );
    }

    #[test]
    fn a_change_in_one_session_does_not_reread_the_others() {
        let mut v = ShellView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        v.active_mut().terminal.process(b"apple one\r\n");
        v.add_session().expect("a second session");
        v.sessions[1].terminal.process(b"apple two\r\n");
        while v.refresh_highlights(10.0) == Refresh::Working {}
        assert_eq!(listed(&v, &h, 0), ["apple one", "apple two"]);
        let read = (v.sessions[0].listings, v.sessions[1].listings);
        v.sessions[1].terminal.process(b"apple three\r\n");
        while v.refresh_highlights(12.0) == Refresh::Working {}
        assert_eq!(
            v.sessions[0].listings, read.0,
            "the unchanged session isn't read"
        );
        assert_eq!(v.sessions[1].listings, read.1 + 1);
        assert_eq!(listed(&v, &h, 0), ["apple one", "apple two", "apple three"]);
        assert_eq!(v.added, 3);
    }

    #[test]
    fn a_relisted_match_keeps_its_time() {
        let mut v = ShellView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        v.active_mut().terminal.process(b"apple one\r\n");
        while v.refresh_highlights(10.0) == Refresh::Working {}
        let first = times(&v, &h, 0);
        // The time a listing gives is the clock's; mark the old one.
        v.retime_for_test(|_| "old".into());
        v.active_mut().terminal.process(b"apple two\r\n");
        while v.refresh_highlights(12.0) == Refresh::Working {}
        let now = times(&v, &h, 0);
        assert_eq!(now.len(), 2);
        assert_eq!(now[0], "old", "{first:?} -> {now:?}");
        assert_ne!(now[1], "old");
    }

    #[test]
    fn relisting_past_the_kept_matches_counts_only_new_ones() {
        let mut v = ShellView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        let mut out = Vec::new();
        for i in 0..600 {
            out.extend_from_slice(format!("apple {i}\r\n").as_bytes());
        }
        v.active_mut().terminal.process(&out);
        let mut now = 10.0;
        while v.refresh_highlights(now) == Refresh::Working {}
        assert_eq!(v.added, 600);
        // Output that doesn't match changes the text: nothing is new.
        for round in 0..3 {
            now += 2.0;
            v.active_mut().terminal.process(b"no match here\r\n");
            while v.refresh_highlights(now) == Refresh::Working {}
            assert_eq!(v.added, 600, "round {round}");
        }
        // One new match counts once.
        now += 2.0;
        v.active_mut().terminal.process(b"apple new\r\n");
        while v.refresh_highlights(now) == Refresh::Working {}
        assert_eq!(v.added, 601);
    }

    #[test]
    fn repeated_snippets_keep_their_times_in_order() {
        let mut v = ShellView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        v.active_mut().terminal.process(b"apple\r\napple\r\n");
        while v.refresh_highlights(10.0) == Refresh::Working {}
        v.retime_for_test(|i| format!("t{i}"));
        v.active_mut().terminal.process(b"pear\r\n");
        while v.refresh_highlights(12.0) == Refresh::Working {}
        assert_eq!(times(&v, &h, 0), ["t0", "t1"]);
    }

    #[test]
    fn shell_entries_replaced_on_change_at_most_once_a_second() {
        let mut v = ShellView::default();
        let h = hl(&["apple"], 1);
        v.set_highlighter(&h);
        v.active_mut().terminal.process(b"an apple\r\n");
        assert_eq!(v.refresh_highlights(10.0), Refresh::Idle);
        assert_eq!(listed(&v, &h, 0), ["an apple"]);
        assert_eq!(v.added, 1);
        // New output within the second waits.
        v.active_mut().terminal.process(b"apple pie\r\n");
        assert_eq!(v.refresh_highlights(10.5), Refresh::WaitFor(0.5));
        assert_eq!(listed(&v, &h, 0), ["an apple"]);
        // Then the listing is replaced: the old match isn't listed twice,
        // and only the new one counts for the badge.
        assert_eq!(v.refresh_highlights(11.1), Refresh::Idle);
        assert_eq!(listed(&v, &h, 0), ["an apple", "apple pie"]);
        assert_eq!(v.added, 2);
        // Nothing changed: nothing is done.
        assert_eq!(v.refresh_highlights(20.0), Refresh::Idle);
        assert_eq!(v.added, 2);
        // A second session counts too, and a word change lists at once.
        v.add_session().expect("a second session");
        v.sessions[1].terminal.process(b"pie again\r\n");
        let h2 = hl(&["pie"], 2);
        v.set_highlighter(&h2);
        assert_eq!(v.refresh_highlights(20.1), Refresh::Idle);
        assert_eq!(listed(&v, &h2, 0), ["apple pie", "pie again"]);
        assert!(listed(&v, &h, 0).is_empty());
    }

    #[test]
    fn shell_marks_are_painted_under_the_cells() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        v.set_highlighter(&hl(&["apple"], 1));
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        v.active_mut().push_data(b"an apple".to_vec());
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(700.0, 500.0))),
            time: Some(1.1),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| {
            v.ui(ui, "d", DeviceKind::Research, false, &mut |_| {}, &mut out);
        });
        output.textures_delta.clear();
        let bg = super::super::marks::background(aemu_core::HighlightColor::Preset(
            aemu_core::PresetColor::Yellow,
        ));
        fn walk(shape: &egui::Shape, f: &mut dyn FnMut(&egui::Shape)) {
            match shape {
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, f)),
                s => f(s),
            }
        }
        let mut fills = vec![];
        let mut text_color = None;
        for c in &output.shapes {
            walk(&c.shape, &mut |s| match s {
                egui::Shape::Rect(r) if r.fill == bg => fills.push(r.rect),
                egui::Shape::Text(t) => {
                    let job = &t.galley.job;
                    if let Some(at) = job.text.find("apple") {
                        text_color = job
                            .sections
                            .iter()
                            .find(|s| s.byte_range.start.0 <= at && at < s.byte_range.end.0)
                            .map(|s| s.format.color);
                    }
                }
                _ => {}
            });
        }
        assert_eq!(fills.len(), 1, "one mark under five cells: {fills:?}");
        assert_eq!(text_color, Some(super::super::marks::text_on(bg)));
    }

    #[test]
    fn drawing_a_screen_of_hostile_output_does_not_panic() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        v.active_mut().push_data("\x1b[31;44mred\x1b[0m \u{202e}x\u{200b}日本\x1b]52;c;aGk=\x07\x1b[?1049h\x1b[7mhi\x1b[0m".as_bytes().to_vec());
        run_ui(&mut v, &ctx, vec![], 1.1, &mut out);
        let text = v.active().terminal.screen().contents();
        assert!(text.contains("hi"));
    }

    fn mac_cmd() -> Modifiers {
        Modifiers {
            mac_cmd: true,
            command: true,
            ..Modifiers::NONE
        }
    }

    #[test]
    fn search_next_wraps_and_scrolls_the_hit_into_view() {
        let mut v = open_view();
        v.terminal.resize(10, 40);
        for i in 0..200 {
            let word = if i == 20 || i == 150 { " NEEDLE" } else { "" };
            v.terminal.process(format!("Line {i}{word}\r\n").as_bytes());
        }
        v.open_search();
        v.search.query = "needle".into();
        v.search_changed();
        assert_eq!(v.search.hits.len(), 2);
        assert_eq!(v.search.current, 1, "the newest hit first");
        let row_of = |v: &TerminalTab, line: usize| {
            let top = v.terminal.top_line();
            assert!(
                top <= line && line < top + 10,
                "line {line} not in view at {top}"
            );
            v.terminal
                .row_runs((line - top) as u16)
                .iter()
                .map(|r| r.text.as_str())
                .collect::<String>()
        };
        let line = v.search.hits[1].0;
        assert!(row_of(&v, line).starts_with("Line 150 NEEDLE"));
        // Next from the last wraps to the first, and scrolls it into view.
        v.search_step(true);
        assert_eq!(v.search.current, 0);
        let line = v.search.hits[0].0;
        assert!(row_of(&v, line).starts_with("Line 20 NEEDLE"));
        assert!(v.terminal.screen().scrollback() > 0);
        // Previous from the first wraps to the last.
        v.search_step(false);
        assert_eq!(v.search.current, 1);
        assert_eq!(v.search.status(), "2 of 2");
        // Nothing found: nothing moves.
        v.search.query = "absent".into();
        v.search_changed();
        assert!(v.search.hits.is_empty());
        assert_eq!(v.search.status(), "No matches");
        v.search_step(true);
        // Closing the search gives the keyboard back to the terminal.
        v.close_search();
        assert!(!v.searching && v.refocus);
    }

    #[test]
    fn transcript_saves_through_save_text() {
        let mut v = open_view();
        for i in 0..50 {
            v.terminal
                .process(format!("\x1b[32mline {i}\x1b[0m\r\n").as_bytes());
        }
        let Command::Tool {
            cmd: ToolCommand::SaveText { stem, ext, text },
            ..
        } = v.transcript_command("d").unwrap()
        else {
            panic!("expected SaveText");
        };
        assert_eq!((stem.as_str(), ext.as_str()), ("shell", "txt"));
        assert!(text.starts_with("line 0\nline 1\n"), "{text:?}");
        assert!(text.contains("line 49\n"));
        assert!(!text.contains('\u{1b}'));
        // On a full-screen program's screen there is no scrollback to save.
        v.terminal.process(b"\x1b[?1049hvi");
        assert_eq!(v.transcript_command("d").err(), Some(NO_TRANSCRIPT_ON_ALT));
        assert_eq!(
            NO_TRANSCRIPT_ON_ALT,
            "Leave the full-screen program to save the scrollback"
        );
    }

    #[test]
    fn typing_a_search_is_debounced_and_next_uses_the_cache() {
        let mut v = open_view();
        v.terminal.resize(10, 40);
        for i in 0..100 {
            v.terminal.process(format!("row {i} ab\r\n").as_bytes());
        }
        v.open_search();
        v.search.query = "ab".into();
        v.query_edited(1.0);
        assert!(v.search.hits.is_empty(), "not yet");
        assert!(v.search_tick(1.1), "still waiting");
        assert!(v.search.hits.is_empty());
        assert!(!v.search_tick(1.0 + SEARCH_DEBOUNCE + 0.01));
        assert_eq!(v.search.hits.len(), 100);
        assert_eq!(v.walks, 1);
        // Next and previous without new output don't read the rows again.
        v.search_step(true);
        v.search_step(false);
        assert_eq!(v.walks, 1);
        // New output: the hits are found again (once, after a pause).
        v.terminal.process(b"one more ab\r\n");
        v.search_tick(3.0);
        v.search_tick(3.0 + SEARCH_REFRESH + 0.01);
        assert_eq!(v.search.hits.len(), 101);
        assert_eq!(v.walks, 2);
        v.search_step(true);
        assert_eq!(v.walks, 2);
        // The hits are columns on the screen.
        let (line, cols) = v.search.hits[0].clone();
        let text = v.terminal.all_rows()[line].clone();
        assert_eq!(&text[cols], "ab");
    }

    #[test]
    fn one_parse_budget_is_shared_by_the_tabs_active_first() {
        let mut v = ShellView::default();
        v.add_session().unwrap();
        for t in &mut v.sessions {
            t.start("d", &mut vec![]);
            t.push_data(vec![b'x'; FRAME_BYTES]);
        }
        // Tab 2 (index 1) shows: it is parsed first and takes the frame.
        assert!(v.pump_all("d", &mut vec![]));
        assert!(!v.sessions[1].terminal.has_pending());
        assert!(v.sessions[0].terminal.has_pending());
        assert!(!v.pump_all("d", &mut vec![]));
        assert!(!v.sessions[0].terminal.has_pending());
    }

    #[test]
    fn search_box_takes_cmd_f_without_sending_bytes_to_the_device() {
        // In the terminal: ⌘F and Ctrl+Shift+F ask for the search, no bytes.
        let mut v = open_view();
        let mut out = vec![];
        v.handle_events("d", &[key(Key::F, mac_cmd())], &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert!(std::mem::take(&mut v.search_asked));
        let mut w = windows_view();
        let ctrl_shift = Modifiers {
            shift: true,
            ..win_ctrl()
        };
        w.handle_events("d", &[key(Key::F, ctrl_shift)], &mut out);
        assert!(out.is_empty(), "{out:?}");
        assert!(w.search_asked);
        // Ctrl+F alone stays the shell's (readline: forward a character).
        w.handle_events("d", &[key(Key::F, win_ctrl())], &mut out);
        assert_eq!(sent(&out), [6]);
        // Through the panel: ⌘F opens the bar, typing goes to the search
        // field, Escape there closes it; nothing reaches the device.
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        ctx.memory_mut(|m| m.request_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.1, &mut out);
        out.clear();
        run_ui(&mut v, &ctx, vec![key(Key::F, mac_cmd())], 1.2, &mut out);
        assert!(v.active().searching);
        run_ui(&mut v, &ctx, vec![], 1.3, &mut out);
        assert!(ctx.memory(|m| m.has_focus(search_id("d"))));
        run_ui(&mut v, &ctx, vec![Event::Text("abc".into())], 1.4, &mut out);
        assert_eq!(v.active().search.query, "abc");
        run_ui(
            &mut v,
            &ctx,
            vec![key(Key::Escape, Modifiers::NONE)],
            1.5,
            &mut out,
        );
        assert!(
            !v.active().searching,
            "Escape in the search field closes it"
        );
        assert!(sent(&out).is_empty(), "nothing went to the device: {out:?}");
        run_ui(&mut v, &ctx, vec![], 1.6, &mut out);
        assert!(
            ctx.memory(|m| m.has_focus(terminal_id("d"))),
            "the terminal has the keyboard again"
        );
    }

    #[test]
    fn typed_lines_reach_history_but_password_lines_do_not() {
        let mut v = open_view();
        let mut out = vec![];
        // A command the shell echoes.
        v.terminal.process(b"$ ");
        v.handle_events("d", &[Event::Text("lx -l".into())], &mut out);
        v.handle_events("d", &[key(Key::Backspace, Modifiers::NONE)], &mut out);
        v.handle_events("d", &[key(Key::Backspace, Modifiers::NONE)], &mut out);
        v.handle_events("d", &[key(Key::Backspace, Modifiers::NONE)], &mut out);
        v.handle_events("d", &[key(Key::Backspace, Modifiers::NONE)], &mut out);
        v.handle_events("d", &[Event::Text("s -l".into())], &mut out);
        v.terminal.process(b"ls -l");
        v.handle_events("d", &[key(Key::Enter, Modifiers::NONE)], &mut out);
        assert_eq!(v.take_typed(), ["ls -l"]);
        // A password at a prompt with echo off never shows, so it isn't kept.
        v.terminal.process(b"\r\nPassword: ");
        v.handle_events("d", &[Event::Text("hunter2".into())], &mut out);
        v.handle_events("d", &[key(Key::Enter, Modifiers::NONE)], &mut out);
        assert!(v.take_typed().is_empty());
        // A line edited with keys the tracker can't follow isn't kept.
        v.terminal.process(b"\r\n$ ");
        v.handle_events("d", &[key(Key::ArrowUp, Modifiers::NONE)], &mut out);
        v.terminal.process(b"ls -l");
        v.handle_events("d", &[key(Key::Enter, Modifiers::NONE)], &mut out);
        assert!(v.take_typed().is_empty());
        // Nor one typed on the alternate screen (vi).
        v.terminal.process(b"\x1b[?1049h:wq");
        v.handle_events("d", &[Event::Text(":wq".into())], &mut out);
        v.handle_events("d", &[key(Key::Enter, Modifiers::NONE)], &mut out);
        assert!(v.take_typed().is_empty());
        v.terminal.process(b"\x1b[?1049l");
        // Ctrl-U erases what was typed.
        v.terminal.process(b"\r\n$ ");
        v.handle_events("d", &[Event::Text("rm x".into())], &mut out);
        v.handle_events("d", &[key(Key::U, Modifiers::CTRL)], &mut out);
        v.handle_events("d", &[Event::Text("id".into())], &mut out);
        v.terminal.process(b"id");
        v.handle_events("d", &[key(Key::Enter, Modifiers::NONE)], &mut out);
        assert_eq!(v.take_typed(), ["id"]);
        // The view takes the lines into its history and offers them to the
        // core (which writes only lines without secrets).
        let mut view = ShellView::default();
        view.sessions[0] = v;
        view.sessions[0].typed.push("ls -l".into());
        let mut out = vec![];
        view.collect_history("d", &mut out);
        assert_eq!(view.history.lines(), ["ls -l"]);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::ShellHistory(HistoryOp::Add(l)),
                ..
            }] if l.as_str() == "ls -l"
        ));
    }

    #[test]
    fn a_history_line_is_pasted_and_never_run() {
        let mut v = open_view();
        let mut out = vec![];
        v.paste_line("d", "ls -l\r\nreboot", &mut out);
        assert_eq!(sent(&out), b"ls -lreboot");
    }

    #[test]
    fn fifth_session_is_refused() {
        let mut v = ShellView::default();
        for n in 1..4u8 {
            assert_eq!(v.add_session(), Ok(ShellId(n)));
            assert_eq!(v.active, usize::from(n), "the new tab shows");
        }
        assert!(!v.can_add());
        assert_eq!(v.add_session(), Err(TOO_MANY_SESSIONS));
        assert_eq!(TOO_MANY_SESSIONS, "Close a session first");
        assert_eq!(v.sessions.len(), 4);
        let titles: Vec<&str> = v.sessions.iter().map(|t| t.title.as_str()).collect();
        assert_eq!(titles, ["1", "2", "3", "4"]);
        // A closed session's number is free again.
        v.close_session(1, "d", &mut vec![]);
        assert_eq!(v.add_session(), Ok(ShellId(1)));
    }

    #[test]
    fn closing_a_session_stops_only_its_adb_child() {
        let mut v = ShellView::default();
        v.add_session().unwrap();
        v.add_session().unwrap();
        let mut out = vec![];
        for t in &mut v.sessions {
            t.start("d", &mut out);
        }
        out.clear();
        v.select(2);
        v.close_session(1, "d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::CloseShell {
                    session: ShellId(1)
                },
                ..
            }]
        ));
        let ids: Vec<ShellId> = v.sessions.iter().map(|t| t.id).collect();
        assert_eq!(ids, [ShellId(0), ShellId(2)]);
        assert_eq!(v.active().id, ShellId(2), "the same tab still shows");
        assert!(v.sessions.iter().all(|t| t.open));
        // The last tab stays.
        v.close_session(1, "d", &mut out);
        v.close_session(0, "d", &mut out);
        assert_eq!(v.sessions.len(), 1);
    }

    #[test]
    fn device_stop_ends_all_sessions() {
        let mut v = ShellView::default();
        v.add_session().unwrap();
        let mut out = vec![];
        for t in &mut v.sessions {
            t.start("d", &mut out);
        }
        out.clear();
        v.panel_closed("d", &mut out);
        let closed: Vec<ShellId> = out
            .iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::CloseShell { session },
                    ..
                } => Some(*session),
                _ => None,
            })
            .collect();
        assert_eq!(closed, [ShellId(0), ShellId(1)]);
        for t in &mut v.sessions {
            t.start("d", &mut out);
        }
        v.device_stopped();
        assert!(v.sessions.iter().all(|t| !t.open && !t.ended));
    }

    #[test]
    fn each_session_opens_with_its_own_id_and_a_request_never_reused() {
        let mut v = ShellView::default();
        v.add_session().unwrap();
        let mut out = vec![];
        for t in &mut v.sessions {
            t.start("d", &mut out);
        }
        let opens: Vec<(ShellId, u64)> = out
            .iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd:
                        ToolCommand::OpenShell {
                            session, request, ..
                        },
                    ..
                } => Some((*session, *request)),
                _ => None,
            })
            .collect();
        assert_eq!(opens.len(), 2);
        assert_eq!((opens[0].0, opens[1].0), (ShellId(0), ShellId(1)));
        assert_ne!(opens[0].1, opens[1].1);
        // Typing goes to the session of its tab.
        let mut out = vec![];
        v.sessions[1].handle_events("d", &[Event::Text("x".into())], &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::ShellInput {
                    session: ShellId(1),
                    ..
                },
                ..
            }]
        ));
    }
}
