//! The Phone group (D1.6): an incoming call and what the user does with it,
//! an incoming SMS, and the device's own number. Numbers and SMS text are
//! user data: never logged, and the SMS text is never saved (only the last
//! senders are, for reuse).

use super::{Cx, Note, WAITING, button, show_note, show_reason};
use aemu_core::{
    MAX_SENDERS, PhoneOp, PhoneResult, SimCommand, SimCommandKind, check_number, check_sms_sender,
    check_sms_text, redact_secrets, sanitize_line,
};
use egui::{ComboBox, RichText, TextEdit, Ui};
use std::borrow::Cow;

pub const NUMBER_ERROR: &str = "Number: 3 to 20 digits, with an optional leading +";
pub const OWN_NUMBER_ERROR: &str = "Own number: 3 to 20 digits, with an optional leading +";
pub const SENDER_ERROR: &str = "Sender: 1 to 20 letters, digits, spaces or +";
pub const TEXT_ERROR: &str = "Message: 1 to 1 600 characters";

/// The incoming call as the last answers left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallState {
    /// No call (or it ended).
    #[default]
    None,
    Ringing,
    Active,
    Held,
    /// The emulator said "No call in that state": every action is offered.
    Unknown,
}

/// The call actions, in their order on screen.
pub const CALL_ACTIONS: [(PhoneOp, &str); 5] = [
    (PhoneOp::Answer, "Answer"),
    (PhoneOp::Hold, "Hold"),
    (PhoneOp::Resume, "Resume"),
    (PhoneOp::End, "End"),
    (PhoneOp::RejectBusy, "Busy"),
];

/// Whether `op` fits the call as it is (Ring always does).
pub fn op_fits(state: CallState, op: PhoneOp) -> bool {
    use CallState as S;
    match op {
        PhoneOp::Ring => true,
        PhoneOp::Answer | PhoneOp::RejectBusy | PhoneOp::RejectExplicit => {
            matches!(state, S::Ringing | S::Unknown)
        }
        PhoneOp::Hold => matches!(state, S::Ringing | S::Active | S::Unknown),
        PhoneOp::Resume => matches!(state, S::Held | S::Unknown),
        PhoneOp::End => !matches!(state, S::None),
    }
}

/// The line under the call buttons: the call's state, which is also why
/// the others are off.
pub fn call_line(state: CallState) -> &'static str {
    match state {
        CallState::None => "No call yet. Ring first to turn on Answer, Hold, End and Busy.",
        CallState::Ringing => "Ringing: Answer, Hold, End or Busy. Resume needs a call on hold.",
        CallState::Active => "In a call: Hold or End. Answer and Busy need a ringing call.",
        CallState::Held => "On hold: Resume or End.",
        CallState::Unknown => "The call's state isn't known: every action is offered.",
    }
}

/// The Phone group.
#[derive(Default)]
pub struct PhoneGroup {
    pub number: String,
    pub call: CallState,
    pub call_note: Option<Note>,
    pub sender: String,
    pub text: String,
    pub sms_note: Option<Note>,
    pub own: String,
    pub own_note: Option<Note>,
    /// The last SMS senders, newest first (kept in the view settings).
    pub senders: Vec<String>,
    /// The phone command waiting for its answer: its kind, the call
    /// action, and the SMS sender.
    sent: Option<(SimCommandKind, Option<PhoneOp>, String)>,
}

// Numbers, senders and SMS text are user data: lengths only.
impl std::fmt::Debug for PhoneGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = |s: &str| s.chars().count();
        f.debug_struct("PhoneGroup")
            .field("number_len", &len(&self.number))
            .field("call", &self.call)
            .field("sender_len", &len(&self.sender))
            .field("text_len", &len(&self.text))
            .field("own_len", &len(&self.own))
            .field("senders", &self.senders.len())
            .field("waiting", &self.sent.as_ref().map(|s| s.0))
            .finish_non_exhaustive()
    }
}

impl PhoneGroup {
    /// Why call action `op` can't be sent now, or `Ok`.
    pub fn availability(&self, op: PhoneOp, waiting: bool) -> Result<(), &'static str> {
        if waiting {
            return Err(WAITING);
        }
        check_number(self.number.trim()).map_err(|_| NUMBER_ERROR)?;
        if op_fits(self.call, op) {
            Ok(())
        } else {
            Err(call_line(self.call))
        }
    }

    /// Why Send SMS can't be pressed, or `Ok`.
    pub fn sms_availability(&self, waiting: bool) -> Result<(), &'static str> {
        check_sms_sender(self.sender.trim()).map_err(|_| SENDER_ERROR)?;
        check_sms_text(&self.text).map_err(|_| TEXT_ERROR)?;
        if waiting { Err(WAITING) } else { Ok(()) }
    }

    fn own_availability(&self, waiting: bool) -> Result<(), &'static str> {
        check_number(self.own.trim()).map_err(|_| OWN_NUMBER_ERROR)?;
        if waiting { Err(WAITING) } else { Ok(()) }
    }

    /// Keeps `sender` first in the recent senders (unless it looks like a
    /// secret), at most [`MAX_SENDERS`].
    pub fn remember_sender(&mut self, sender: &str) {
        if check_sms_sender(sender).is_err() || matches!(redact_secrets(sender), Cow::Owned(_)) {
            return;
        }
        self.senders.retain(|s| s != sender);
        self.senders.insert(0, sender.to_owned());
        self.senders.truncate(MAX_SENDERS);
    }

    /// The emulator's answer to the phone command waiting; the kind whose
    /// wait it ends when no `Done` follows (an answer other than `Ok`).
    pub(super) fn reply(&mut self, result: PhoneResult) -> Option<SimCommandKind> {
        let (kind, op, _) = self.sent.clone()?;
        let ok = result == PhoneResult::Ok;
        let note = match result.message() {
            Some(m) => Note::bad(m),
            None => Note::ok(match (kind, op) {
                (SimCommandKind::Sms, _) => "SMS sent.",
                (SimCommandKind::SetOwnNumber, _) => "Number set.",
                (_, Some(PhoneOp::Ring)) => "Ringing.",
                (_, Some(PhoneOp::Answer)) => "Answered.",
                (_, Some(PhoneOp::Hold)) => "On hold.",
                (_, Some(PhoneOp::Resume)) => "Resumed.",
                _ => "Call ended.",
            }),
        };
        match kind {
            SimCommandKind::Sms => self.sms_note = Some(note),
            SimCommandKind::SetOwnNumber => self.own_note = Some(note),
            _ => {
                self.call_note = Some(note);
                if let Some(op) = op {
                    self.call = match (ok, result) {
                        (true, _) => after(op),
                        (false, PhoneResult::InvalidAction) => CallState::Unknown,
                        (false, _) => self.call,
                    };
                }
            }
        }
        if ok {
            None
        } else {
            self.sent = None;
            Some(kind)
        }
    }

    pub(super) fn done(&mut self, kind: SimCommandKind) {
        if let Some((k, _, sender)) = self.sent.take()
            && k == SimCommandKind::Sms
            && kind == SimCommandKind::Sms
        {
            self.remember_sender(&sender);
        }
    }

    pub(super) fn failed(&mut self, kind: SimCommandKind, note: Note) {
        self.sent = None;
        match kind {
            SimCommandKind::Sms => self.sms_note = Some(note),
            SimCommandKind::SetOwnNumber => self.own_note = Some(note),
            _ => self.call_note = Some(note),
        }
    }

    pub(super) fn device_stopped(&mut self) {
        self.sent = None;
        self.call = CallState::None;
    }

    fn send(&mut self, cx: &mut Cx<'_>, cmd: SimCommand, op: Option<PhoneOp>, sender: String) {
        self.sent = Some((cmd.kind(), op, sender));
        cx.sim(cmd);
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        let waiting = cx.sim_waiting(&[
            SimCommandKind::Phone,
            SimCommandKind::Sms,
            SimCommandKind::SetOwnNumber,
        ]);
        ui.label(RichText::new("Incoming call").strong());
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.number)
                    .hint_text("+15551234567")
                    .char_limit(24)
                    .desired_width(140.0),
            );
            let ring = self.availability(PhoneOp::Ring, waiting);
            if button(ui, "Ring", ring) {
                self.call_note = None;
                let number = self.number.trim().to_owned();
                self.send(
                    cx,
                    SimCommand::Phone {
                        op: PhoneOp::Ring,
                        number,
                    },
                    Some(PhoneOp::Ring),
                    String::new(),
                );
            }
        });
        ui.horizontal_wrapped(|ui| {
            for (op, label) in CALL_ACTIONS {
                if button(ui, label, self.availability(op, waiting)) {
                    self.call_note = None;
                    let number = self.number.trim().to_owned();
                    self.send(
                        cx,
                        SimCommand::Phone { op, number },
                        Some(op),
                        String::new(),
                    );
                }
            }
        });
        match self.availability(PhoneOp::Ring, waiting) {
            Err(reason) => show_reason(ui, reason),
            Ok(()) => show_reason(ui, call_line(self.call)),
        }
        show_note(ui, self.call_note.as_ref());

        ui.add_space(6.0);
        ui.label(RichText::new("SMS").strong());
        ui.horizontal_wrapped(|ui| {
            ui.label("From");
            ui.add(
                TextEdit::singleline(&mut self.sender)
                    .hint_text("BANK or +15551234567")
                    .char_limit(24)
                    .desired_width(140.0),
            );
            if !self.senders.is_empty() {
                ComboBox::from_id_salt("sms-senders")
                    .selected_text("Recent")
                    .show_ui(ui, |ui| {
                        for s in &self.senders {
                            let shown = sanitize_line(s, false);
                            if ui.selectable_label(false, shown).clicked() {
                                self.sender.clone_from(s);
                            }
                        }
                    });
            }
        });
        ui.add(
            TextEdit::multiline(&mut self.text)
                .hint_text("Message")
                .desired_rows(3)
                .char_limit(1_700)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal_wrapped(|ui| {
            let can = self.sms_availability(waiting);
            if button(ui, "Send SMS", can) {
                self.sms_note = None;
                let sender = self.sender.trim().to_owned();
                let cmd = SimCommand::Sms {
                    sender: sender.clone(),
                    text: self.text.clone(),
                };
                self.send(cx, cmd, None, sender);
            }
            ui.label(
                RichText::new(format!("{} / 1 600", self.text.chars().count()))
                    .small()
                    .monospace(),
            );
        });
        if let Err(reason) = self.sms_availability(waiting) {
            show_reason(ui, reason);
        }
        show_note(ui, self.sms_note.as_ref());

        ui.add_space(6.0);
        ui.label(RichText::new("Own number").strong());
        ui.horizontal_wrapped(|ui| {
            ui.add(
                TextEdit::singleline(&mut self.own)
                    .hint_text("+15551234567")
                    .char_limit(24)
                    .desired_width(140.0),
            );
            if button(ui, "Set number", self.own_availability(waiting)) {
                self.own_note = None;
                let number = self.own.trim().to_owned();
                self.send(cx, SimCommand::SetOwnNumber(number), None, String::new());
            }
        });
        if let Err(reason) = self.own_availability(waiting) {
            show_reason(ui, reason);
        }
        show_note(ui, self.own_note.as_ref());
    }
}

/// The call after `op` went through.
fn after(op: PhoneOp) -> CallState {
    match op {
        PhoneOp::Ring => CallState::Ringing,
        PhoneOp::Answer | PhoneOp::Resume => CallState::Active,
        PhoneOp::Hold => CallState::Held,
        PhoneOp::End | PhoneOp::RejectBusy | PhoneOp::RejectExplicit => CallState::None,
    }
}
