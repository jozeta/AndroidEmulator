//! The Clipboard section of the adb tab: shows the device clipboard as plain
//! text and sets it from text typed here. The device is only asked when the
//! section opens, on Refresh and on "Set on device"; nothing runs on a timer
//! and the host's clipboard is never read or synced.

use super::lines::tool;
use super::text::sanitize;
use crate::widgets::muted;
use aemu_core::{ClipboardState, Command, ToolCommand};
use egui::{RichText, ScrollArea, TextEdit, Ui};

/// Most bytes the device clipboard is set to (the core refuses more).
pub const SET_MAX_BYTES: usize = 4 * 1024;

#[derive(Debug, Default)]
pub struct ClipboardView {
    open: bool,
    /// What the device last answered (none before the first answer).
    pub state: Option<ClipboardState>,
    /// A read or set was sent and hasn't been answered.
    pub waiting: bool,
    /// The text to set on the device.
    pub input: String,
}

impl ClipboardView {
    /// Why Refresh is off, if it is.
    pub fn refresh_blocked(&self) -> Option<&str> {
        match &self.state {
            Some(ClipboardState::Unavailable(why)) => Some(why),
            _ if self.waiting => Some("Waiting for the device."),
            _ => None,
        }
    }

    /// Why "Set on device" is off, if it is.
    pub fn set_blocked(&self) -> Option<String> {
        if let Some(why) = self.refresh_blocked() {
            return Some(why.to_string());
        }
        if self.input.is_empty() {
            return Some("Type the text to set first.".into());
        }
        if self.input.len() > SET_MAX_BYTES {
            return Some(format!(
                "The text is over 4 KiB ({} bytes); shorten it.",
                self.input.len()
            ));
        }
        if self.input.contains('\0') {
            return Some("The text can't hold a NUL character.".into());
        }
        None
    }

    /// Asks the device for its clipboard.
    pub fn refresh(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.refresh_blocked().is_none() {
            self.waiting = true;
            out.push(tool(id, ToolCommand::ClipboardGet));
        }
    }

    /// Sets the device clipboard to the typed text (only from a click).
    pub fn set(&mut self, id: &str, out: &mut Vec<Command>) {
        if self.set_blocked().is_none() {
            self.waiting = true;
            out.push(tool(id, ToolCommand::ClipboardSet(self.input.clone())));
        }
    }

    pub fn answered(&mut self, state: ClipboardState) {
        self.waiting = false;
        self.state = Some(state);
    }

    /// A command failed: nothing is awaited any more.
    pub fn failed(&mut self) {
        self.waiting = false;
    }

    /// The device stopped: what was read is out of date.
    pub fn device_stopped(&mut self) {
        self.state = None;
        self.waiting = false;
    }

    /// The section closed: the next opening reads again.
    fn toggled(&mut self, id: &str, out: &mut Vec<Command>) {
        self.open = !self.open;
        if self.open {
            self.refresh(id, out);
        }
    }

    pub fn ui(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let header = egui::CollapsingHeader::new("Clipboard")
            .id_salt(("adb-clipboard", id))
            .open(Some(self.open))
            .show(ui, |ui| self.body(ui, id, out));
        if header.header_response.clicked() {
            self.toggled(id, out);
        }
    }

    fn body(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        match &self.state {
            Some(ClipboardState::Unavailable(why)) => {
                let p = crate::theme::palette_of(ui);
                ui.colored_label(p.bad_text, sanitize(why.clone()));
            }
            Some(ClipboardState::Empty) => muted(ui, "The device clipboard is empty."),
            Some(ClipboardState::Text(text)) => {
                muted(ui, "On the device (plain text, shown as sent):");
                ScrollArea::vertical()
                    .id_salt(("adb-clipboard-text", id))
                    .max_height(110.0)
                    .show(ui, |ui| {
                        // Read-only: a `&str` can't be edited.
                        let mut shown: &str = text;
                        ui.add(
                            TextEdit::multiline(&mut shown)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );
                    });
            }
            None if self.waiting => muted(ui, "Reading\u{2026}"),
            None => {}
        }
        let refresh = ui.add_enabled(
            self.refresh_blocked().is_none(),
            egui::Button::new("Refresh"),
        );
        let refresh = match self.refresh_blocked() {
            Some(why) => refresh.on_disabled_hover_text(why),
            None => refresh,
        };
        if refresh.clicked() {
            self.refresh(id, out);
        }
        ui.add_space(4.0);
        ui.label(RichText::new("Set the device clipboard").strong());
        ui.add(
            TextEdit::multiline(&mut self.input)
                .font(egui::TextStyle::Monospace)
                .desired_rows(2)
                .hint_text("Text to put on the device clipboard")
                .desired_width(f32::INFINITY),
        );
        let blocked = self.set_blocked();
        let set = ui.add_enabled(blocked.is_none(), egui::Button::new("Set on device"));
        let set = match &blocked {
            Some(why) => set.on_disabled_hover_text(why.as_str()),
            None => set.on_hover_text("Replaces what is on the device clipboard with this text."),
        };
        if set.clicked() {
            self.set(id, out);
        }
        if let Some(why) = &blocked {
            muted(ui, why.as_str());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::CLIPBOARD_UNAVAILABLE;

    fn sent(out: &[Command]) -> Vec<&ToolCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool { cmd, .. } => Some(cmd),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn unavailable_state_disables_the_buttons_with_the_reason() {
        let mut v = ClipboardView {
            input: "hello".into(),
            ..Default::default()
        };
        assert_eq!(v.set_blocked(), None);
        v.answered(ClipboardState::Unavailable(CLIPBOARD_UNAVAILABLE.into()));
        assert_eq!(v.refresh_blocked(), Some(CLIPBOARD_UNAVAILABLE));
        assert_eq!(v.set_blocked().as_deref(), Some(CLIPBOARD_UNAVAILABLE));
        let mut out = vec![];
        v.refresh("d", &mut out);
        v.set("d", &mut out);
        assert!(out.is_empty(), "nothing is sent: {out:?}");
    }

    #[test]
    fn set_needs_text_within_4_kib_and_sends_it_once_per_click() {
        let mut v = ClipboardView::default();
        assert!(v.set_blocked().is_some(), "empty text");
        v.input = "a".repeat(SET_MAX_BYTES + 1);
        assert!(v.set_blocked().unwrap().contains("4 KiB"));
        v.input = "a".repeat(SET_MAX_BYTES);
        assert_eq!(v.set_blocked(), None);
        v.input = "a\0b".into();
        assert!(v.set_blocked().is_some(), "NUL");
        v.input = "it's \"x\"\nnext".into();
        let mut out = vec![];
        v.set("d", &mut out);
        assert!(matches!(
            sent(&out)[..],
            [ToolCommand::ClipboardSet(t)] if t == "it's \"x\"\nnext"
        ));
        assert!(v.waiting);
        assert!(v.set_blocked().is_some(), "waiting for the answer");
    }

    #[test]
    fn opening_reads_once_and_nothing_else_reads_by_itself() {
        let mut v = ClipboardView::default();
        let mut out = vec![];
        v.toggled("d", &mut out);
        assert!(matches!(sent(&out)[..], [ToolCommand::ClipboardGet]));
        v.answered(ClipboardState::Text("x".into()));
        out.clear();
        // Closing sends nothing, and an answer never triggers a read.
        v.toggled("d", &mut out);
        assert!(out.is_empty());
        v.answered(ClipboardState::Empty);
        assert!(out.is_empty());
        v.toggled("d", &mut out);
        assert!(matches!(sent(&out)[..], [ToolCommand::ClipboardGet]));
    }

    #[test]
    fn a_stopped_device_forgets_the_clipboard() {
        let mut v = ClipboardView::default();
        v.answered(ClipboardState::Text("secret".into()));
        v.device_stopped();
        assert!(v.state.is_none() && !v.waiting);
    }

    #[test]
    fn a_failure_ends_the_wait() {
        let mut v = ClipboardView::default();
        let mut out = vec![];
        v.refresh("d", &mut out);
        assert!(v.waiting);
        v.failed();
        assert!(!v.waiting);
    }
}
