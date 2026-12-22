//! The Battery and power group (D1.8, D7.3): the battery's level, charger,
//! status, health and presence, each change sent as the whole state; Reset
//! battery restores the state this run's first change replaced; and Doze.

use super::{Cx, Note, WAITING, button, show_note, show_reason};
use aemu_core::{
    BatteryHealth, BatteryState, BatteryStatus, Charger, NetCommand, SimCommand, SimCommandKind,
    UserError, sanitize_text,
};
use egui::{ComboBox, Label, RichText, Slider, Ui};

/// Why Reset battery is off before any change in this run.
pub const NOTHING_TO_RESET: &str = "Nothing to reset: the battery hasn't been changed in this run.";
/// Characters of a Doze reply shown.
const REPLY_CHARS: usize = 2_000;

const CHARGERS: [(Charger, &str); 4] = [
    (Charger::None, "None"),
    (Charger::Ac, "AC"),
    (Charger::Usb, "USB"),
    (Charger::Wireless, "Wireless"),
];
const STATUSES: [(BatteryStatus, &str); 5] = [
    (BatteryStatus::Unknown, "Unknown"),
    (BatteryStatus::Charging, "Charging"),
    (BatteryStatus::Discharging, "Discharging"),
    (BatteryStatus::NotCharging, "Not charging"),
    (BatteryStatus::Full, "Full"),
];
const HEALTHS: [(BatteryHealth, &str); 5] = [
    (BatteryHealth::Good, "Good"),
    (BatteryHealth::Failed, "Failed"),
    (BatteryHealth::Dead, "Dead"),
    (BatteryHealth::Overvoltage, "Overvoltage"),
    (BatteryHealth::Overheated, "Overheated"),
];

fn label_of<T: PartialEq + Copy>(all: &[(T, &'static str)], v: T) -> &'static str {
    all.iter().find(|(x, _)| *x == v).map_or("", |(_, l)| l)
}

/// The Battery and power group.
#[derive(Debug)]
pub struct PowerGroup {
    pub state: BatteryState,
    /// The battery as this run's first change found it.
    pub baseline: Option<BatteryState>,
    pub note: Option<Note>,
    pub doze_note: Option<Note>,
    /// Reset was the last battery command (its `Done` puts the baseline in
    /// the form).
    resetting: bool,
}

impl Default for PowerGroup {
    fn default() -> Self {
        PowerGroup {
            state: BatteryState {
                has_battery: true,
                present: true,
                charger: Charger::Ac,
                level: 100,
                health: BatteryHealth::Good,
                status: BatteryStatus::Charging,
            },
            baseline: None,
            note: None,
            doze_note: None,
            resetting: false,
        }
    }
}

impl PowerGroup {
    /// Why Reset battery is off, or `Ok`.
    pub fn reset_availability(&self, waiting: bool) -> Result<(), &'static str> {
        if self.baseline.is_none() {
            Err(NOTHING_TO_RESET)
        } else if waiting {
            Err(WAITING)
        } else {
            Ok(())
        }
    }

    pub(super) fn done(&mut self, kind: SimCommandKind) {
        if kind == SimCommandKind::ResetBattery && std::mem::take(&mut self.resetting) {
            if let Some(b) = self.baseline {
                self.state = b;
            }
            self.note = Some(Note::ok("Battery reset."));
        } else {
            self.note = Some(Note::ok("Battery set."));
        }
    }

    pub(super) fn doze_answer(&mut self, cmd: &NetCommand, result: Result<String, UserError>) {
        self.doze_note = Some(match result {
            Ok(text) => {
                let what = if *cmd == NetCommand::EnterDoze {
                    "In Doze."
                } else {
                    "Out of Doze; the battery is reset."
                };
                let text = crate::widgets::truncate(&sanitize_text(&text), REPLY_CHARS);
                if text.trim().is_empty() {
                    Note::ok(what)
                } else {
                    Note::ok(format!("{what} The device said: {text}"))
                }
            }
            Err(e) => Note::failed(&e),
        });
    }

    pub(super) fn device_stopped(&mut self) {
        // The next run's first change takes a new snapshot.
        self.baseline = None;
        self.resetting = false;
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        let waiting = cx.sim_waiting(&[SimCommandKind::SetBattery, SimCommandKind::ResetBattery]);
        let before = self.state;
        let mut level_done = false;
        ui.add_enabled_ui(!waiting, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Level");
                let r = ui.add(Slider::new(&mut self.state.level, 0..=100).suffix(" %"));
                // A drag sends once, when it ends; a click or a key at once.
                level_done = r.drag_stopped() || (r.changed() && !r.dragged());
            });
            egui::Grid::new("device-battery")
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label("Charger");
                    pick(ui, "battery-charger", &CHARGERS, &mut self.state.charger);
                    ui.end_row();
                    ui.label("Status");
                    pick(ui, "battery-status", &STATUSES, &mut self.state.status);
                    ui.end_row();
                    ui.label("Health");
                    pick(ui, "battery-health", &HEALTHS, &mut self.state.health);
                    ui.end_row();
                });
            ui.checkbox(&mut self.state.present, "Battery present");
        });
        let others_changed = BatteryState {
            level: self.state.level,
            ..before
        } != self.state;
        if level_done || others_changed {
            self.send(cx, self.state);
        }
        if waiting {
            show_reason(ui, WAITING);
        }
        show_reason(
            ui,
            "The form starts from defaults. The first change saves the battery as it was; \
             Reset battery restores it.",
        );
        let reset = self.reset_availability(waiting);
        if button(ui, "Reset battery", reset) {
            self.resetting = true;
            self.note = None;
            cx.sim(SimCommand::ResetBattery);
        }
        if let Err(reason) = reset {
            show_reason(ui, reason);
        }
        show_note(ui, self.note.as_ref());

        ui.add_space(6.0);
        ui.label(RichText::new("Doze").strong());
        let doze_waiting =
            cx.net_waiting(|c| matches!(c, NetCommand::EnterDoze | NetCommand::LeaveDoze));
        let can = if doze_waiting { Err(WAITING) } else { Ok(()) };
        ui.horizontal_wrapped(|ui| {
            if button(ui, "Enter Doze", can) {
                self.doze_note = None;
                cx.net(NetCommand::EnterDoze);
            }
            if button(ui, "Leave Doze", can) {
                self.doze_note = None;
                cx.net(NetCommand::LeaveDoze);
            }
        });
        if doze_waiting {
            show_reason(ui, WAITING);
        }
        ui.add(
            Label::new(
                RichText::new(
                    "Enter Doze forces the device idle at once. Leave Doze ends it and resets \
                     the battery to the emulator's own.",
                )
                .small()
                .color(crate::theme::palette_of(ui).muted),
            )
            .wrap(),
        );
        show_note(ui, self.doze_note.as_ref());
    }

    fn send(&mut self, cx: &mut Cx<'_>, state: BatteryState) {
        self.note = None;
        self.resetting = false;
        cx.sim(SimCommand::SetBattery(state));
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
