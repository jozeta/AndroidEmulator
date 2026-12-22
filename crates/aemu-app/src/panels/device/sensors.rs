//! The Biometrics group (D1.7: a fingerprint touch) and the Sensors and
//! pose group (D1.9: ambient sensors, the device's rotation, and a
//! foldable's posture, shown only when the device has a hinge).

use super::{Cx, Note, WAITING, button, show_note, show_reason};
use aemu_core::{Posture, SensorTarget, SimCommand, SimCommandKind, check_sensor};
use egui::{ComboBox, RichText, TextEdit, Ui};

/// Shown in place of the posture controls on a device without a hinge.
pub const NO_HINGE: &str = "This device has no hinge.";

/// The note on enrolment for finger `id`.
pub fn enrol_note(id: u8) -> String {
    format!(
        "Finger {id} must be enrolled first: on the device, open Settings › Security › \
         Fingerprint and press Touch sensor with finger {id} each time it asks."
    )
}

/// The Biometrics group.
#[derive(Debug)]
pub struct BiometricsGroup {
    pub finger: u8,
    pub note: Option<Note>,
}

impl Default for BiometricsGroup {
    fn default() -> Self {
        BiometricsGroup {
            finger: 1,
            note: None,
        }
    }
}

impl BiometricsGroup {
    pub(super) fn done(&mut self) {
        self.note = Some(Note::ok(format!("Touched with finger {}.", self.finger)));
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        let waiting = cx.sim_waiting(&[SimCommandKind::Fingerprint]);
        ui.horizontal_wrapped(|ui| {
            ComboBox::from_id_salt("finger")
                .selected_text(format!("Finger {}", self.finger))
                .show_ui(ui, |ui| {
                    for id in 1..=10u8 {
                        ui.selectable_value(&mut self.finger, id, format!("Finger {id}"));
                    }
                });
            let can = if waiting { Err(WAITING) } else { Ok(()) };
            if button(ui, "Touch sensor", can) {
                self.note = None;
                cx.sim(SimCommand::Fingerprint(self.finger));
            }
        });
        if waiting {
            show_reason(ui, WAITING);
        }
        show_reason(ui, &enrol_note(self.finger));
        show_note(ui, self.note.as_ref());
    }
}

/// One ambient sensor's row: its target, label, unit and field error.
const AMBIENT: [(SensorTarget, &str, &str, &str); 5] = [
    (
        SensorTarget::Temperature,
        "Temperature",
        "°C",
        "Temperature: −273.1 to 100 °C",
    ),
    (
        SensorTarget::Proximity,
        "Proximity",
        "cm",
        "Proximity: 0 to 10 cm",
    ),
    (SensorTarget::Light, "Light", "lx", "Light: 0 to 100 000 lx"),
    (
        SensorTarget::Pressure,
        "Pressure",
        "hPa",
        "Pressure: 300 to 1 100 hPa",
    ),
    (
        SensorTarget::Humidity,
        "Humidity",
        "%",
        "Humidity: 0 to 100 %",
    ),
];

pub const ROTATION_ERROR: &str = "Rotation: −180 to 180 degrees on each axis";

/// The postures offered, with their labels.
pub const POSTURES: [(Posture, &str); 5] = [
    (Posture::Closed, "Closed"),
    (Posture::HalfOpened, "Half open"),
    (Posture::Opened, "Open"),
    (Posture::Flipped, "Flipped"),
    (Posture::Tent, "Tent"),
];

/// The Sensors and pose group.
#[derive(Debug)]
pub struct SensorsGroup {
    /// The ambient fields, in [`AMBIENT`]'s order.
    pub ambient: [String; 5],
    /// Rotation x, y and z in degrees.
    pub rotation: [String; 3],
    pub note: Option<Note>,
    /// Whether the device has a hinge (asked once per run).
    pub hinge: Option<bool>,
    /// Asking for the hinge failed in this run: not asked again until the
    /// user presses Check again or the device restarts.
    pub hinge_failed: bool,
    pub posture_note: Option<Note>,
    /// What the last sensor change set (for its note).
    sent: Option<&'static str>,
}

impl Default for SensorsGroup {
    fn default() -> Self {
        SensorsGroup {
            ambient: ["25", "5", "400", "1013.25", "40"].map(str::to_owned),
            rotation: ["0", "0", "0"].map(str::to_owned),
            note: None,
            hinge: None,
            hinge_failed: false,
            posture_note: None,
            sent: None,
        }
    }
}

fn value(text: &str) -> Option<f32> {
    text.trim().parse::<f32>().ok()
}

impl SensorsGroup {
    /// The value of ambient row `i`, or its field error.
    pub fn ambient_value(&self, i: usize) -> Result<f32, &'static str> {
        let (target, _, _, error) = AMBIENT.get(i).copied().ok_or(ROTATION_ERROR)?;
        let v = self.ambient.get(i).and_then(|t| value(t)).ok_or(error)?;
        check_sensor(target, &[v]).map_err(|_| error)?;
        Ok(v)
    }

    /// The rotation's three values, or the field error.
    pub fn rotation_values(&self) -> Result<Vec<f32>, &'static str> {
        let values = self
            .rotation
            .iter()
            .map(|t| value(t))
            .collect::<Option<Vec<f32>>>()
            .ok_or(ROTATION_ERROR)?;
        check_sensor(SensorTarget::Rotation, &values).map_err(|_| ROTATION_ERROR)?;
        Ok(values)
    }

    pub(super) fn done(&mut self, kind: SimCommandKind) {
        match kind {
            SimCommandKind::SetSensor => {
                let what = self.sent.take().unwrap_or("Sensor");
                self.note = Some(Note::ok(format!("{what} set.")));
            }
            SimCommandKind::SetPosture => self.posture_note = Some(Note::ok("Posture set.")),
            _ => {}
        }
    }

    pub(super) fn failed(&mut self, kind: SimCommandKind, note: Note) {
        match kind {
            SimCommandKind::ProbeHinge => {
                self.hinge_failed = true;
                self.posture_note = Some(note);
            }
            SimCommandKind::SetPosture => self.posture_note = Some(note),
            _ => self.note = Some(note),
        }
    }

    pub(super) fn device_stopped(&mut self) {
        self.hinge = None;
        self.hinge_failed = false;
        self.sent = None;
    }

    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        let waiting = cx.sim_waiting(&[SimCommandKind::SetSensor]);
        let busy = |ok: Result<(), &'static str>| match ok {
            Ok(()) if waiting => Err(WAITING),
            other => other,
        };
        ui.label(RichText::new("Ambient").strong());
        let mut errors = vec![];
        egui::Grid::new("device-ambient")
            .num_columns(4)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                for (i, (target, label, unit, _)) in AMBIENT.into_iter().enumerate() {
                    ui.label(label);
                    if let Some(text) = self.ambient.get_mut(i) {
                        ui.add(TextEdit::singleline(text).desired_width(70.0));
                    }
                    ui.label(unit);
                    let v = self.ambient_value(i);
                    if let Err(e) = v {
                        errors.push(e);
                    }
                    if button(
                        ui,
                        &format!("Set {}", label.to_lowercase()),
                        busy(v.map(|_| ())),
                    ) && let Ok(v) = v
                    {
                        self.note = None;
                        self.sent = Some(label);
                        cx.sim(SimCommand::SetSensor {
                            target,
                            values: vec![v],
                        });
                    }
                    ui.end_row();
                }
            });
        for e in errors {
            show_reason(ui, e);
        }
        ui.add_space(4.0);
        ui.label(RichText::new("Rotation (degrees)").strong());
        ui.horizontal_wrapped(|ui| {
            for (axis, text) in ["x", "y", "z"].iter().zip(self.rotation.iter_mut()) {
                ui.label(*axis);
                ui.add(TextEdit::singleline(text).desired_width(50.0));
            }
            let v = self.rotation_values();
            if button(
                ui,
                "Set rotation",
                busy(v.as_ref().map(|_| ()).map_err(|e| *e)),
            ) && let Ok(values) = v
            {
                self.note = None;
                self.sent = Some("Rotation");
                cx.sim(SimCommand::SetSensor {
                    target: SensorTarget::Rotation,
                    values,
                });
            }
        });
        if let Err(e) = self.rotation_values() {
            show_reason(ui, e);
        }
        if waiting {
            show_reason(ui, WAITING);
        }
        show_note(ui, self.note.as_ref());
        ui.add_space(4.0);
        self.posture_ui(ui, cx);
    }

    fn posture_ui(&mut self, ui: &mut Ui, cx: &mut Cx<'_>) {
        match self.hinge {
            None if self.hinge_failed => {
                show_reason(ui, "Couldn't tell whether the device has a hinge.");
                if ui.button("Check again").clicked() {
                    self.hinge_failed = false;
                    self.posture_note = None;
                }
            }
            None => show_reason(ui, "Checking whether the device has a hinge…"),
            Some(false) => show_reason(ui, NO_HINGE),
            Some(true) => {
                ui.label(RichText::new("Posture").strong());
                let waiting = cx.sim_waiting(&[SimCommandKind::SetPosture]);
                let can = if waiting { Err(WAITING) } else { Ok(()) };
                ui.horizontal_wrapped(|ui| {
                    for (posture, label) in POSTURES {
                        if button(ui, label, can) {
                            self.posture_note = None;
                            cx.sim(SimCommand::SetPosture(posture));
                        }
                    }
                });
                if waiting {
                    show_reason(ui, WAITING);
                }
            }
        }
        show_note(ui, self.posture_note.as_ref());
    }
}
