//! The Shell tab: a terminal on the device's shell (root on Research devices,
//! the shell user on Play Store devices).
//!
//! The device's output is untrusted and goes to [`Terminal`], which decides
//! what it may do (see its docs); the grid is drawn as text runs per row.
//! While the terminal has the keyboard, keys go to the shell as the bytes an
//! xterm would send, and nothing typed is interpreted here (only ⌘C, ⌘V and
//! ⌘K are the app's).

use super::keys::{key_bytes, paste_bytes, text_bytes};
use super::lines::tool;
use super::terminal::{DEFAULT_BG, FRAME_BYTES, Terminal};
use crate::theme;
use crate::widgets::muted;
use aemu_core::{Command, DeviceKind, ToolCommand, UserError};
use egui::{Event, EventFilter, Id, Pos2, Rect, RichText, Sense, Stroke, Ui, Vec2};

/// The terminal's font size.
pub const FONT_SIZE: f32 = 12.5;
/// A size change reaches the shell once it has stayed the same this long (s).
const RESIZE_SETTLE: f64 = 0.12;
/// The most bytes sent to the shell in one command.
const SEND_CHUNK: usize = 16 * 1024;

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
pub const SHELL_STALLED: &str = "The shell isn't reading input.";

/// Shown under the header.
pub const SHELL_HINT: &str = "Click the terminal to type. Ctrl-C interrupts a command, and Escape goes to the shell; click the device screen to leave.";

/// The id of device `device`'s terminal, which has the keyboard while it is
/// focused.
pub fn terminal_id(device: &str) -> Id {
    Id::unique(("shell-terminal", device))
}

#[derive(Debug, Default)]
pub struct ShellView {
    pub term: Terminal,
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
    /// Where the button rows end (the notice band starts), for tests.
    pub(crate) buttons_bottom: f32,
    /// A button was used: the terminal takes the keyboard back on the next pass.
    refocus: bool,
    /// The session the core opened for this tab (until it says, none).
    epoch: Option<u64>,
    /// The number of the latest open this tab asked for; the core echoes it
    /// in `ShellOpened`, and only that answer is taken.
    request: u64,
    /// A session was started since the last [`take_started`](Self::take_started).
    started: bool,
    /// A size the shell hasn't been told yet, and since when (window time).
    resize_wanted: Option<(u16, u16, f64)>,
    /// Wheel movement not yet worth a row.
    scroll_rest: f32,
}

impl ShellView {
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
    }

    /// The panel closed: the session closes (the screen is dropped when a
    /// new one opens, see [`start`](Self::start)).
    pub fn panel_closed(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.open {
            out.push(tool(id, ToolCommand::CloseShell));
        }
        self.device_stopped();
    }

    /// Opens a session with a fresh screen at the terminal's size.
    pub fn start(&mut self, id: &str, out: &mut Vec<Command>) {
        let (rows, cols) = self.term.size();
        self.term = Terminal::new(rows, cols);
        self.open = true;
        self.ended = false;
        self.failure = None;
        self.confirmed = false;
        self.epoch = None;
        self.request += 1;
        self.started = true;
        self.resize_wanted = None;
        out.push(tool(
            id,
            ToolCommand::OpenShell {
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
            out.push(tool(id, ToolCommand::CloseShell));
        }
        self.start(id, out);
        self.refocus = true;
    }

    /// Output bytes from the session.
    pub fn push_data(&mut self, bytes: Vec<u8>) {
        self.term.feed(bytes);
    }

    /// Clears the scrollback, and asks the shell to redraw its prompt.
    pub fn clear(&mut self, id: &str, out: &mut Vec<Command>) {
        self.term.clear_scrollback();
        self.refocus = true;
        if self.open {
            out.push(send(id, vec![0x0c]));
        }
    }

    /// The grid the panel has room for is `rows` x `cols`. The screen follows
    /// at once; the shell is told once the size has settled (a panel being
    /// dragged wider is many sizes).
    pub fn note_size(&mut self, id: &str, rows: u16, cols: u16, now: f64, out: &mut Vec<Command>) {
        if (rows, cols) != self.term.size() {
            self.term.resize(rows, cols);
            self.resize_wanted = Some((rows, cols, now));
        }
        if let Some((r, c, since)) = self.resize_wanted
            && now - since >= RESIZE_SETTLE
        {
            self.resize_wanted = None;
            if self.open {
                out.push(tool(id, ToolCommand::ShellResize { rows: r, cols: c }));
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
                    let bytes = paste_bytes(text, self.term.bracketed_paste());
                    self.type_bytes(id, bytes, out);
                }
                Event::Copy if self.ctrl_is_command => {
                    self.ctrl_c(&mut interrupted, &mut copy, id, out);
                }
                Event::Copy => copy = copy.or_else(|| self.term.selected_text()),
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
                    } else if self.ctrl_is_command && modifiers.ctrl && !modifiers.alt {
                        match key {
                            // Ctrl+Shift+C is copy only; Ctrl+C copies or interrupts.
                            egui::Key::C if modifiers.shift => {
                                copy = copy.or_else(|| self.term.selected_text());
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
        match self.term.selected_text() {
            Some(text) => *copy = copy.take().or(Some(text)),
            None => self.type_bytes(id, vec![3], out),
        }
    }

    fn type_key(&mut self, id: &str, key: egui::Key, m: egui::Modifiers, out: &mut Vec<Command>) {
        if let Some(bytes) = key_bytes(key, m, self.term.app_cursor()) {
            self.type_bytes(id, bytes, out);
        }
    }

    /// Typing goes to the end of the output; nothing is sent to a session
    /// that isn't open.
    fn type_bytes(&mut self, id: &str, bytes: Vec<u8>, out: &mut Vec<Command>) {
        if bytes.is_empty() || !self.open {
            return;
        }
        self.term.scroll_to_bottom();
        self.term.selection = None;
        for part in bytes.chunks(SEND_CHUNK) {
            out.push(send(id, part.to_vec()));
        }
    }

    /// Parses what is waiting (up to the per-frame cap) and sends the answers
    /// to the shell's queries. True if more is waiting.
    pub fn pump(&mut self, id: &str, out: &mut Vec<Command>) -> bool {
        let more = self.term.pump(FRAME_BYTES);
        let replies = self.term.take_replies();
        if self.open && !replies.is_empty() {
            out.push(send(id, replies));
        }
        more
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
        self.expect(device);
        let p = theme::palette_of(ui);
        let header = RichText::new(self.header(device)).strong();
        ui.label(if self.plain_user {
            header
        } else {
            header.color(p.bad_text)
        });
        muted(ui, SHELL_HINT);
        ui.horizontal(|ui| {
            if ui.button("Restart shell").clicked() {
                self.restart(id, out);
            }
            if ui.button("Clear").clicked() {
                self.clear(id, out);
            }
        });
        if self.ended {
            ui.horizontal(|ui| {
                ui.label(self.failure.as_deref().unwrap_or("Session ended."));
                if ui.button("Restart").clicked() {
                    self.restart_ended(id, out);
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
        // The first pass sizes the screen before the session opens.
        if !self.open && !self.ended {
            self.term.resize(rows, cols);
        }
        self.ensure_started(id, out);
        self.note_size(id, rows, cols, now, out);
        if self.resize_pending() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_secs_f64(RESIZE_SETTLE));
        }
        if self.pump(id, out) {
            ui.ctx().request_repaint();
        }
        self.terminal_ui(ui, id, cell, room, focus_input, out);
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
        let refocus = std::mem::take(&mut self.refocus);
        if (focus_input && self.open) || refocus || response.clicked() || response.drag_started() {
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
            self.ctrl_is_command = ui.ctx().os() != egui::os::OperatingSystem::Mac;
            let events: Vec<Event> = ui.input_mut(|i| {
                let is_mine = |e: &Event| match e {
                    Event::Text(_) | Event::Paste(_) | Event::Copy | Event::Cut => true,
                    // ⌘ keys are the app's, except ⌘K.
                    Event::Key { key, modifiers, .. } => !modifiers.mac_cmd || *key == egui::Key::K,
                    _ => false,
                };
                let mine = i.events.iter().filter(|e| is_mine(e)).cloned().collect();
                i.events.retain(|e| !is_mine(e));
                mine
            });
            if let Some(text) = self.handle_events(id, &events, out) {
                ui.ctx().copy_text(text);
            }
        }
        self.mouse(ui, &response, rect, cell, id, out);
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
        let (rows, cols) = self.term.size();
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
                self.term.selection = None;
            }
            if response.dragged() {
                let head = at(pos);
                let origin = ui.input(|i| i.pointer.press_origin()).unwrap_or(pos);
                let anchor = self.term.selection.map_or_else(|| at(origin), |s| s.0);
                self.term.selection = Some((anchor, head));
            }
        }
        if response.hovered() {
            let dy = ui.input(|i| i.smooth_scroll_delta.y);
            self.scroll_rest += dy;
            let rows_moved = (self.scroll_rest / cell.y).trunc() as i32;
            if rows_moved != 0 {
                self.scroll_rest -= rows_moved as f32 * cell.y;
                if self.term.alternate_screen() {
                    let key = if rows_moved > 0 {
                        egui::Key::ArrowUp
                    } else {
                        egui::Key::ArrowDown
                    };
                    if let Some(one) = key_bytes(key, egui::Modifiers::NONE, self.term.app_cursor())
                    {
                        let n = rows_moved.unsigned_abs().min(5) as usize;
                        self.type_bytes(id, one.repeat(n), out);
                    }
                } else {
                    self.term.scroll_by(rows_moved);
                }
            }
        }
    }

    fn paint(&self, ui: &Ui, rect: Rect, cell: Vec2, focused: bool) {
        let painter = ui.painter_at(rect);
        let p = theme::palette_of(ui);
        painter.rect_filled(rect, 4.0, DEFAULT_BG);
        let font = egui::FontId::monospace(FONT_SIZE);
        let (rows, cols) = self.term.size();
        let selected = self
            .term
            .selection
            .map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        for row in 0..rows {
            let y = rect.min.y + f32::from(row) * cell.y;
            for run in self.term.row_runs(row) {
                let x = rect.min.x + f32::from(run.col) * cell.x;
                let width = f32::from(run.cells) * cell.x;
                if let Some(bg) = run.bg {
                    painter.rect_filled(
                        Rect::from_min_size(Pos2::new(x, y), Vec2::new(width, cell.y)),
                        0.0,
                        bg,
                    );
                }
                if run.text.trim().is_empty() && !run.underline {
                    continue;
                }
                let mut job = egui::text::LayoutJob::default();
                job.append(
                    &run.text,
                    0.0,
                    egui::TextFormat {
                        font_id: font.clone(),
                        color: run.fg,
                        italics: run.italic,
                        underline: if run.underline {
                            Stroke::new(1.0, run.fg)
                        } else {
                            Stroke::NONE
                        },
                        ..Default::default()
                    },
                );
                let galley = painter.layout_job(job);
                painter.galley(Pos2::new(x, y), galley, run.fg);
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
        let screen = self.term.screen();
        if screen.scrollback() == 0 && !screen.hide_cursor() {
            let (row, col) = screen.cursor_position();
            let r = Rect::from_min_size(
                Pos2::new(
                    rect.min.x + f32::from(col) * cell.x,
                    rect.min.y + f32::from(row) * cell.y,
                ),
                cell,
            );
            if focused && self.open {
                painter.rect_filled(r, 0.0, p.accent.gamma_multiply(0.8));
            } else {
                painter.rect_stroke(r, 0.0, Stroke::new(1.0, p.accent), egui::StrokeKind::Inside);
            }
        }
    }
}

/// Bytes for the shell's input.
fn send(id: &str, bytes: Vec<u8>) -> Command {
    tool(id, ToolCommand::ShellInput(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Key, Modifiers};

    fn open_view() -> ShellView {
        let mut v = ShellView::default();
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
                    cmd: ToolCommand::ShellInput(b),
                    ..
                } => Some(b.clone()),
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
        v.term.process(b"\x1b[?2004h");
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
                cmd: ToolCommand::ShellInput(b),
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
            v.term.process(format!("l{i}\r\n").as_bytes());
        }
        assert!(v.term.screen().scrollback_len() > 0);
        let mut out = vec![];
        let cmd = Modifiers {
            mac_cmd: true,
            command: true,
            ..Modifiers::NONE
        };
        v.handle_events("d", &[key(Key::K, cmd)], &mut out);
        assert_eq!(v.term.screen().scrollback_len(), 0);
        assert_eq!(sent(&out), [0x0c]);
    }

    fn win_ctrl() -> Modifiers {
        Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        }
    }

    fn windows_view() -> ShellView {
        let mut v = open_view();
        v.ctrl_is_command = true;
        v.term.process(b"hello world");
        v
    }

    #[test]
    fn ctrl_c_with_a_selection_copies_and_never_interrupts() {
        let mut v = windows_view();
        v.term.selection = Some(((0, 0), (0, 4)));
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
        v.term.process(b"hello");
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
        v.term.process(b"hello world");
        let mut out = vec![];
        assert_eq!(v.handle_events("d", &[Event::Copy], &mut out), None);
        v.term.selection = Some(((0, 0), (0, 4)));
        assert_eq!(
            v.handle_events("d", &[Event::Copy], &mut out).as_deref(),
            Some("hello")
        );
        assert!(out.is_empty(), "copying sends nothing to the shell");
    }

    #[test]
    fn nothing_is_sent_to_a_session_that_isnt_open() {
        let mut v = ShellView::default();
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
            v.term.process(format!("l{i}\r\n").as_bytes());
        }
        v.term.scroll_by(10);
        assert_eq!(v.term.screen().scrollback(), 10);
        v.handle_events("d", &[Event::Text("x".into())], &mut vec![]);
        assert_eq!(v.term.screen().scrollback(), 0);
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
        assert_eq!(v.term.size(), (32, 120), "the screen follows at once");
        assert!(v.resize_pending());
        v.note_size("d", 32, 120, 1.3, &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::ShellResize {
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
        let mut v = ShellView::default();
        v.term.resize(33, 101);
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Tool {
                cmd: ToolCommand::OpenShell {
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
        let mut v = ShellView::default();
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
        let mut v = ShellView::default();
        let mut out = vec![];
        v.ensure_started("d", &mut out);
        v.ensure_started("d", &mut out);
        assert_eq!(out.len(), 1, "opened once: {out:?}");
        v.term.process(b"old");
        v.restart("d", &mut out);
        assert!(
            v.term.screen().contents().trim().is_empty(),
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
                cmd: ToolCommand::CloseShell,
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
            cmd: ToolCommand::OpenShell { rows, cols, .. },
            ..
        }) = out.first()
        else {
            panic!("{out:?}")
        };
        assert!(*cols > 60 && *cols < 120, "{cols}");
        assert!(*rows > 10 && *rows < 40, "{rows}");
        assert_eq!(v.term.size(), (*rows, *cols));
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
        v.clear("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.1, &mut out);
        assert!(has_focus(&ctx), "after Clear");
        ctx.memory_mut(|m| m.surrender_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.2, &mut out);
        assert!(!has_focus(&ctx), "only once");
        v.restart("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.3, &mut out);
        assert!(has_focus(&ctx), "after Restart shell");
        // The Restart of an ended session too.
        ctx.memory_mut(|m| m.surrender_focus(terminal_id("d")));
        run_ui(&mut v, &ctx, vec![], 1.4, &mut out);
        v.session_ended();
        v.restart_ended("d", &mut out);
        run_ui(&mut v, &ctx, vec![], 1.5, &mut out);
        assert!(has_focus(&ctx), "after Restart");
        assert!(v.open);
    }

    #[test]
    fn drawing_a_screen_of_hostile_output_does_not_panic() {
        let ctx = egui::Context::default();
        let mut v = ShellView::default();
        let mut out = vec![];
        run_ui(&mut v, &ctx, vec![], 1.0, &mut out);
        v.push_data("\x1b[31;44mred\x1b[0m \u{202e}x\u{200b}日本\x1b]52;c;aGk=\x07\x1b[?1049h\x1b[7mhi\x1b[0m".as_bytes().to_vec());
        run_ui(&mut v, &ctx, vec![], 1.1, &mut out);
        let text = v.term.screen().contents();
        assert!(text.contains("hi"));
    }
}
