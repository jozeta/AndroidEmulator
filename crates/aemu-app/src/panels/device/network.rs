//! The Network group (D7.1, D7.2): network speed and delay through the
//! emulator console, and the cellular state. Only typed values reach the
//! console. The note on Wi-Fi always shows.

use super::{Cx, Note, WAITING, button, show_note, show_reason};
use aemu_core::{
    DelayPreset, GsmState, NOTE_WIFI, NetCommand, NetDelay, NetSpeed, SpeedPreset, UserError,
    sanitize_text,
};
use egui::{ComboBox, RichText, TextEdit, Ui};

pub const UP_ERROR: &str = "Upload: 1 to 1 000 000 kbps";
pub const DOWN_ERROR: &str = "Download: 1 to 1 000 000 kbps";
pub const MIN_ERROR: &str = "Shortest delay: 0 to 60 000 ms";
pub const MAX_ERROR: &str = "Longest delay: 0 to 60 000 ms";
pub const ORDER_ERROR: &str = "Shortest delay: at most the longest";
/// Characters of the status reply shown.
const STATUS_CHARS: usize = 4_000;

const SPEEDS: [(SpeedPreset, &str); 9] = [
    (SpeedPreset::Gsm, "GSM"),
    (SpeedPreset::Hscsd, "HSCSD"),
    (SpeedPreset::Gprs, "GPRS"),
    (SpeedPreset::Edge, "EDGE"),
    (SpeedPreset::Umts, "UMTS"),
    (SpeedPreset::Hsdpa, "HSDPA"),
    (SpeedPreset::Lte, "LTE"),
    (SpeedPreset::Evdo, "EVDO"),
    (SpeedPreset::Full, "Full speed"),
];
const DELAYS: [(DelayPreset, &str); 4] = [
    (DelayPreset::Gprs, "GPRS"),
    (DelayPreset::Edge, "EDGE"),
    (DelayPreset::Umts, "UMTS"),
    (DelayPreset::None, "None"),
];
const GSM_STATES: [(GsmState, &str); 7] = [
    (GsmState::Home, "Home"),
    (GsmState::Roaming, "Roaming"),
    (GsmState::Searching, "Searching"),
    (GsmState::Denied, "Denied"),
    (GsmState::Unregistered, "Unregistered"),
    (GsmState::Off, "Off"),
    (GsmState::On, "On"),
];
const PROFILES: [(u8, &str); 5] = [
    (0, "0 (none)"),
    (1, "1 (poor)"),
    (2, "2 (moderate)"),
    (3, "3 (good)"),
    (4, "4 (great)"),
];

/// A preset, or the user's own numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice<T> {
    Preset(T),
    Custom,
}

fn label_of<T: PartialEq + Copy>(all: &[(T, &'static str)], v: T) -> &'static str {
    all.iter().find(|(x, _)| *x == v).map_or("", |(_, l)| l)
}

fn whole(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok()
}

/// The Network group.
#[derive(Debug)]
pub struct NetworkGroup {
    pub speed: Choice<SpeedPreset>,
    pub up: String,
    pub down: String,
    pub delay: Choice<DelayPreset>,
    pub min: String,
    pub max: String,
    pub data: GsmState,
    pub voice: GsmState,
    pub profile: u8,
    pub note: Option<Note>,
    pub cell_note: Option<Note>,
    /// The last `network status` reply, plain.
    pub status: Option<String>,
}

impl Default for NetworkGroup {
    fn default() -> Self {
        NetworkGroup {
            speed: Choice::Preset(SpeedPreset::Full),
            up: "1000".into(),
            down: "10000".into(),
            delay: Choice::Preset(DelayPreset::None),
            min: "40".into(),
            max: "100".into(),
            data: GsmState::Home,
            voice: GsmState::Home,
            profile: 4,
            note: None,
            cell_note: None,
            status: None,
        }
    }
}

impl NetworkGroup {
    /// The speed chosen, or the first field error.
    pub fn speed_value(&self) -> Result<NetSpeed, &'static str> {
        match self.speed {
            Choice::Preset(p) => Ok(NetSpeed::Preset(p)),
            Choice::Custom => {
                let up = whole(&self.up).ok_or(UP_ERROR)?;
                let down = whole(&self.down).ok_or(DOWN_ERROR)?;
                NetSpeed::kbps(up).map_err(|_| UP_ERROR)?;
                NetSpeed::kbps(down).map_err(|_| DOWN_ERROR)?;
                NetSpeed::up_down(up, down).map_err(|_| UP_ERROR)
            }
        }
    }

    /// The delay chosen, or the first field error.
    pub fn delay_value(&self) -> Result<NetDelay, &'static str> {
        match self.delay {
            Choice::Preset(p) => Ok(NetDelay::Preset(p)),
            Choice::Custom => {
                let min = whole(&self.min).ok_or(MIN_ERROR)?;
                let max = whole(&self.max).ok_or(MAX_ERROR)?;
                NetDelay::ms(min).map_err(|_| MIN_ERROR)?;
                NetDelay::ms(max).map_err(|_| MAX_ERROR)?;
                NetDelay::min_max(min, max).map_err(|_| ORDER_ERROR)
            }
        }
    }

    pub(super) fn answer(&mut self, cmd: &NetCommand, result: Result<String, UserError>) {
        let text = match result {
            Err(e) => {
                let note = Note::failed(&e);
                match cmd {
                    NetCommand::Speed(_) | NetCommand::Delay(_) | NetCommand::Status => {
                        self.note = Some(note);
                    }
                    _ => self.cell_note = Some(note),
                }
                return;
            }
            Ok(text) => text,
        };
        match cmd {
            NetCommand::Speed(_) => self.note = Some(Note::ok("Speed set.")),
            NetCommand::Delay(_) => self.note = Some(Note::ok("Delay set.")),
            NetCommand::Status => {
                self.note = None;
                self.status = Some(crate::widgets::truncate(
                    &sanitize_text(&text),
                    STATUS_CHARS,
                ));
            }
            NetCommand::GsmData(_) => self.cell_note = Some(Note::ok("Data state set.")),
            NetCommand::GsmVoice(_) => self.cell_note = Some(Note::ok("Voice state set.")),
            NetCommand::GsmSignal { .. } | NetCommand::GsmProfile(_) => {
                self.cell_note = Some(Note::ok("Signal set."));
            }
            _ => {}
        }
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        show_reason(ui, NOTE_WIFI);
        let waiting = cx.net_waiting(|c| {
            !matches!(
                c,
                NetCommand::EnterDoze
                    | NetCommand::LeaveDoze
                    | NetCommand::SetInactive { .. }
                    | NetCommand::GetInactive(_)
            )
        });
        let ready = |r: Result<(), &'static str>| match r {
            Ok(()) if waiting => Err(WAITING),
            other => other,
        };
        let mut reasons = vec![];

        ui.horizontal_wrapped(|ui| {
            ui.label("Speed");
            ComboBox::from_id_salt("net-speed")
                .selected_text(match self.speed {
                    Choice::Preset(p) => label_of(&SPEEDS, p),
                    Choice::Custom => "Custom",
                })
                .show_ui(ui, |ui| {
                    for (p, label) in SPEEDS {
                        ui.selectable_value(&mut self.speed, Choice::Preset(p), label);
                    }
                    ui.selectable_value(&mut self.speed, Choice::Custom, "Custom");
                });
            if self.speed == Choice::Custom {
                ui.label("Up");
                ui.add(TextEdit::singleline(&mut self.up).desired_width(70.0));
                ui.label("Down");
                ui.add(TextEdit::singleline(&mut self.down).desired_width(70.0));
                ui.label("kbps");
            }
            let v = self.speed_value();
            let can = ready(v.map(|_| ()));
            if button(ui, "Set speed", can)
                && let Ok(speed) = v
            {
                self.note = None;
                cx.net(NetCommand::Speed(speed));
            }
            if let Err(e) = can {
                reasons.push(e);
            }
        });

        ui.horizontal_wrapped(|ui| {
            ui.label("Delay");
            ComboBox::from_id_salt("net-delay")
                .selected_text(match self.delay {
                    Choice::Preset(p) => label_of(&DELAYS, p),
                    Choice::Custom => "Custom",
                })
                .show_ui(ui, |ui| {
                    for (p, label) in DELAYS {
                        ui.selectable_value(&mut self.delay, Choice::Preset(p), label);
                    }
                    ui.selectable_value(&mut self.delay, Choice::Custom, "Custom");
                });
            if self.delay == Choice::Custom {
                ui.label("From");
                ui.add(TextEdit::singleline(&mut self.min).desired_width(60.0));
                ui.label("to");
                ui.add(TextEdit::singleline(&mut self.max).desired_width(60.0));
                ui.label("ms");
            }
            let v = self.delay_value();
            let can = ready(v.map(|_| ()));
            if button(ui, "Set delay", can)
                && let Ok(delay) = v
            {
                self.note = None;
                cx.net(NetCommand::Delay(delay));
            }
            if let Err(e) = can
                && !reasons.contains(&e)
            {
                reasons.push(e);
            }
        });
        for r in reasons {
            show_reason(ui, r);
        }
        ui.horizontal_wrapped(|ui| {
            if button(ui, "Show status", ready(Ok(()))) {
                cx.net(NetCommand::Status);
            }
        });
        show_note(ui, self.note.as_ref());
        if let Some(status) = &self.status {
            ui.label(RichText::new(status).small().monospace());
        }

        egui::CollapsingHeader::new("Cellular")
            .id_salt("net-cellular")
            .default_open(false)
            .show(ui, |ui| {
                egui::Grid::new("net-cell")
                    .num_columns(3)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Data");
                        pick(ui, "gsm-data", &GSM_STATES, &mut self.data);
                        if button(ui, "Set data", ready(Ok(()))) {
                            self.cell_note = None;
                            cx.net(NetCommand::GsmData(self.data));
                        }
                        ui.end_row();
                        ui.label("Voice");
                        pick(ui, "gsm-voice", &GSM_STATES, &mut self.voice);
                        if button(ui, "Set voice", ready(Ok(()))) {
                            self.cell_note = None;
                            cx.net(NetCommand::GsmVoice(self.voice));
                        }
                        ui.end_row();
                        ui.label("Signal");
                        pick(ui, "gsm-profile", &PROFILES, &mut self.profile);
                        if button(ui, "Set signal", ready(Ok(()))) {
                            self.cell_note = None;
                            cx.net(NetCommand::GsmProfile(self.profile));
                        }
                        ui.end_row();
                    });
                show_note(ui, self.cell_note.as_ref());
            });
        if waiting {
            show_reason(ui, WAITING);
        }
    }
}

fn pick<T: PartialEq + Copy>(ui: &mut Ui, id: &str, all: &[(T, &'static str)], value: &mut T) {
    ComboBox::from_id_salt(id)
        .selected_text(label_of(all, *value))
        .show_ui(ui, |ui| {
            for (v, label) in all {
                ui.selectable_value(value, *v, *label);
            }
        });
}
