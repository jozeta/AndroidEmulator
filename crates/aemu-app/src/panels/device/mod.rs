//! The Device tab (F1, F7 and F14): simulated location and routes, phone
//! calls and SMS, the fingerprint sensor, battery and Doze, sensors and
//! posture, network conditions, and the screen's UI hierarchy. It works on both kinds of device, only while the
//! device runs; its groups are collapsible, all closed except Location
//! until the user changes it (kept in the device's view settings).
//!
//! Every command goes to the core as a `ToolCommand::Sim` or
//! `ToolCommand::Net`; each answer names its command, so it lands in its own
//! group as small text. A control that can't be used says why as small text
//! under it: nothing is hover-only.

pub mod location;
pub mod network;
pub mod phone;
pub mod power;
pub mod screen;
pub mod sensors;

use crate::panels::menu::small_note;
use crate::pickers::Pick;
use aemu_core::{
    Command, DeviceTabUi, NetCommand, SimCommand, SimCommandKind, SimUpdate, ToolCommand, UserError,
};
use egui::{CollapsingHeader, Label, RichText, ScrollArea, Ui};

/// The tab's label.
pub const TAB: &str = "Device";
/// Shown over the groups while the device isn't running.
pub const NOT_RUNNING: &str = "Start the device to use these controls.";
/// Why a control waits: its last command has no answer yet.
pub const WAITING: &str = "Waiting for the emulator's answer…";

/// The tab's groups, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    Location,
    Phone,
    Biometrics,
    Power,
    Sensors,
    Network,
    Screen,
}

impl Group {
    pub const ALL: [Group; 7] = [
        Group::Location,
        Group::Phone,
        Group::Biometrics,
        Group::Power,
        Group::Sensors,
        Group::Network,
        Group::Screen,
    ];

    /// The id kept in the view settings.
    pub fn id(self) -> &'static str {
        match self {
            Group::Location => "location",
            Group::Phone => "phone",
            Group::Biometrics => "biometrics",
            Group::Power => "power",
            Group::Sensors => "sensors",
            Group::Network => "network",
            Group::Screen => "screen",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Group::Location => "Location",
            Group::Phone => "Phone",
            Group::Biometrics => "Biometrics",
            Group::Power => "Battery and power",
            Group::Sensors => "Sensors and pose",
            Group::Network => "Network",
            Group::Screen => "Screen",
        }
    }

    fn from_id(id: &str) -> Option<Group> {
        Group::ALL.into_iter().find(|g| g.id() == id)
    }
}

/// An answer shown under a control as small text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub text: String,
    /// A refusal or a failure (drawn in the error colour).
    pub bad: bool,
}

impl Note {
    pub fn ok(text: impl Into<String>) -> Note {
        Note {
            text: text.into(),
            bad: false,
        }
    }

    pub fn bad(text: impl Into<String>) -> Note {
        Note {
            text: text.into(),
            bad: true,
        }
    }

    /// A refusal or failure from the core: its title, then what to do.
    pub fn failed(e: &UserError) -> Note {
        let text = if e.next_step.is_empty() {
            e.title.clone()
        } else {
            format!("{} {}", e.title, e.next_step)
        };
        Note::bad(aemu_core::sanitize_line(&text, false))
    }
}

/// Draws `note` (if any) as small text.
pub(crate) fn show_note(ui: &mut Ui, note: Option<&Note>) {
    let Some(note) = note else {
        return;
    };
    let p = crate::theme::palette_of(ui);
    let color = if note.bad { p.bad_text } else { p.muted };
    ui.add(Label::new(RichText::new(&note.text).small().color(color)).wrap());
}

/// Draws a field error or a reason as small text.
pub(crate) fn show_reason(ui: &mut Ui, reason: &str) {
    small_note(ui, reason);
}

/// A button that is on only when `availability` is `Ok`; its reason shows
/// as small text by the caller (see [`show_reason`]). Whether it was clicked.
pub(crate) fn button(ui: &mut Ui, text: &str, availability: Result<(), &str>) -> bool {
    ui.add_enabled(availability.is_ok(), egui::Button::new(text))
        .clicked()
}

/// What the groups send through, and what waits for an answer.
pub struct Cx<'a> {
    id: &'a str,
    out: &'a mut Vec<Command>,
    sim_wait: &'a mut Vec<SimCommandKind>,
    net_wait: &'a mut Vec<NetCommand>,
    /// A file picker a group asked for.
    pub pick: &'a mut Option<Pick>,
}

impl Cx<'_> {
    /// Sends a simulation command; its kind waits for its answer.
    pub fn sim(&mut self, cmd: SimCommand) {
        self.sim_wait.push(cmd.kind());
        self.out.push(Command::Tool {
            id: self.id.to_owned(),
            cmd: ToolCommand::Sim(cmd),
        });
    }

    /// Sends a network, Doze or Standby command; it waits for its answer.
    pub fn net(&mut self, cmd: NetCommand) {
        self.net_wait.push(cmd.clone());
        self.out.push(Command::Tool {
            id: self.id.to_owned(),
            cmd: ToolCommand::Net(cmd),
        });
    }

    /// Sends a tool command whose answer the group waits for itself (the
    /// Screen group's `InspectScreen`).
    pub fn tool(&mut self, cmd: ToolCommand) {
        self.out.push(Command::Tool {
            id: self.id.to_owned(),
            cmd,
        });
    }

    /// Whether a command of `kind` waits for its answer.
    pub fn sim_waiting(&self, kinds: &[SimCommandKind]) -> bool {
        self.sim_wait.iter().any(|k| kinds.contains(k))
    }

    /// Whether a network command `pred` takes waits for its answer.
    pub fn net_waiting(&self, pred: impl Fn(&NetCommand) -> bool) -> bool {
        self.net_wait.iter().any(pred)
    }
}

/// The Device tab of one device window.
#[derive(Debug)]
pub struct DeviceTab {
    /// The device runs (set by the panel each pass).
    pub running: bool,
    open: Vec<Group>,
    pub location: location::LocationGroup,
    pub phone: phone::PhoneGroup,
    pub biometrics: sensors::BiometricsGroup,
    pub power: power::PowerGroup,
    pub sensors: sensors::SensorsGroup,
    pub network: network::NetworkGroup,
    pub screen: screen::ScreenGroup,
    /// The simulation commands sent and not yet answered, by kind.
    sim_wait: Vec<SimCommandKind>,
    /// The network commands sent and not yet answered.
    net_wait: Vec<NetCommand>,
}

impl Default for DeviceTab {
    fn default() -> Self {
        let mut tab = DeviceTab {
            running: false,
            open: vec![],
            location: Default::default(),
            phone: Default::default(),
            biometrics: Default::default(),
            power: Default::default(),
            sensors: Default::default(),
            network: Default::default(),
            screen: Default::default(),
            sim_wait: vec![],
            net_wait: vec![],
        };
        tab.restore_ui(&DeviceTabUi::default());
        tab
    }
}

impl DeviceTab {
    pub fn is_open(&self, group: Group) -> bool {
        self.open.contains(&group)
    }

    pub fn set_open(&mut self, group: Group, open: bool) {
        self.open.retain(|g| *g != group);
        if open {
            self.open.push(group);
        }
    }

    /// The tab's choices for the view settings: saved points, the last
    /// senders and the open groups. Never an SMS text, a number or a reply.
    pub fn ui_state(&self) -> DeviceTabUi {
        DeviceTabUi {
            points: self.location.points.clone(),
            senders: self.phone.senders.clone(),
            open: Group::ALL
                .into_iter()
                .filter(|g| self.is_open(*g))
                .map(|g| g.id().to_owned())
                .collect(),
        }
    }

    /// Takes back the saved choices (unknown group ids are dropped).
    pub fn restore_ui(&mut self, s: &DeviceTabUi) {
        self.open = s.open.iter().filter_map(|id| Group::from_id(id)).collect();
        self.open.dedup();
        self.location.points = s
            .points
            .iter()
            .filter(|p| p.is_valid())
            .take(aemu_core::MAX_SAVED_POINTS)
            .cloned()
            .collect();
        self.phone.senders = s
            .senders
            .iter()
            .filter(|s| aemu_core::check_sms_sender(s).is_ok())
            .take(aemu_core::MAX_SENDERS)
            .cloned()
            .collect();
    }

    /// The device stopped: answers won't come, and what the device had is
    /// out of date (the battery snapshot, the hinge, the call, the route).
    /// Cheap and repeatable: called on every pass while stopped.
    pub fn device_stopped(&mut self) {
        self.sim_wait.clear();
        self.net_wait.clear();
        self.location.device_stopped();
        self.phone.device_stopped();
        self.power.device_stopped();
        self.sensors.device_stopped();
        self.screen.device_stopped();
    }

    /// One answer `kind` waited for came.
    fn settle(&mut self, kind: SimCommandKind) {
        if let Some(at) = self.sim_wait.iter().position(|k| *k == kind) {
            self.sim_wait.remove(at);
        }
    }

    /// An answer to a simulation command.
    pub fn apply_sim(&mut self, update: SimUpdate) {
        use SimCommandKind as K;
        match update {
            SimUpdate::Done(kind) => {
                self.settle(kind);
                match kind {
                    K::SetLocation | K::PlayRoute | K::PauseRoute | K::StopRoute => {
                        self.location.done(kind);
                    }
                    K::Phone | K::Sms | K::SetOwnNumber => self.phone.done(kind),
                    K::Fingerprint => self.biometrics.done(),
                    K::SetBattery | K::ResetBattery => self.power.done(kind),
                    K::SetSensor | K::SetPosture | K::ProbeHinge => self.sensors.done(kind),
                }
            }
            SimUpdate::Failed { kind, error } => {
                self.settle(kind);
                let note = Note::failed(&error);
                match kind {
                    K::SetLocation | K::PlayRoute | K::PauseRoute | K::StopRoute => {
                        self.location.failed(kind, note);
                    }
                    K::Phone | K::Sms | K::SetOwnNumber => self.phone.failed(kind, note),
                    K::Fingerprint => self.biometrics.note = Some(note),
                    K::SetBattery | K::ResetBattery => self.power.note = Some(note),
                    K::SetSensor | K::SetPosture | K::ProbeHinge => {
                        self.sensors.failed(kind, note);
                    }
                }
            }
            SimUpdate::PhoneReply(result) => {
                // Not `Ok`: no `Done` follows, so the wait ends here.
                if let Some(kind) = self.phone.reply(result) {
                    self.settle(kind);
                }
            }
            SimUpdate::HingePresent(present) => {
                self.settle(K::ProbeHinge);
                self.sensors.hinge = Some(present);
            }
            SimUpdate::BatteryBaseline(state) => self.power.baseline = Some(state),
            SimUpdate::RouteAt { index, playing } => self.location.route_at(index, playing),
        }
    }

    /// An answer to a network or Doze command (`result`: its reply text or
    /// the failure). App Standby's go to the app detail instead.
    pub fn apply_net(&mut self, cmd: NetCommand, result: Result<String, UserError>) {
        if let Some(at) = self.net_wait.iter().position(|c| *c == cmd) {
            self.net_wait.remove(at);
        }
        match cmd {
            NetCommand::EnterDoze | NetCommand::LeaveDoze => self.power.doze_answer(&cmd, result),
            NetCommand::SetInactive { .. } | NetCommand::GetInactive(_) => {}
            other => self.network.answer(&other, result),
        }
    }

    /// Draws the tab; commands go to `out`, a picker to `pick`.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, pick: &mut Option<Pick>, out: &mut Vec<Command>) {
        if !self.running {
            show_reason(ui, NOT_RUNNING);
        }
        // The hinge is asked for once per run, when Sensors and pose opens;
        // after a failure only when the user asks again.
        if self.running
            && self.is_open(Group::Sensors)
            && self.sensors.hinge.is_none()
            && !self.sensors.hinge_failed
            && !self.sim_wait.contains(&SimCommandKind::ProbeHinge)
        {
            self.sim_wait.push(SimCommandKind::ProbeHinge);
            out.push(Command::Tool {
                id: id.to_owned(),
                cmd: ToolCommand::Sim(SimCommand::ProbeHinge),
            });
        }
        let running = self.running;
        let mut toggled = vec![];
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_enabled_ui(running, |ui| {
                    for group in Group::ALL {
                        let open = self.is_open(group);
                        let r = CollapsingHeader::new(RichText::new(group.label()).strong())
                            .id_salt(("device-group", group.id()))
                            .open(Some(open))
                            .show(ui, |ui| {
                                let mut cx = Cx {
                                    id,
                                    out: &mut *out,
                                    sim_wait: &mut self.sim_wait,
                                    net_wait: &mut self.net_wait,
                                    pick: &mut *pick,
                                };
                                match group {
                                    Group::Location => self.location.ui(ui, &mut cx),
                                    Group::Phone => self.phone.ui(ui, &mut cx),
                                    Group::Biometrics => self.biometrics.ui(ui, &mut cx),
                                    Group::Power => self.power.ui(ui, &mut cx),
                                    Group::Sensors => self.sensors.ui(ui, &mut cx),
                                    Group::Network => self.network.ui(ui, &mut cx),
                                    Group::Screen => self.screen.ui(ui, &mut cx),
                                }
                            });
                        if r.header_response.clicked() {
                            toggled.push((group, !open));
                        }
                    }
                });
            });
        for (group, open) in toggled {
            self.set_open(group, open);
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Draws the tab for the tests.

    use super::*;

    /// One pass of `tab` with its commands.
    pub fn draw(ctx: &egui::Context, tab: &mut DeviceTab) -> (Vec<String>, Vec<Command>) {
        let mut out = vec![];
        let mut pick = None;
        let texts = crate::workspaces::testing::texts(ctx, |ui| {
            tab.ui(ui, "d", &mut pick, &mut out);
        });
        (texts, out)
    }

    /// Clicks `text` in `tab`; the commands of the passes.
    pub fn click(ctx: &egui::Context, tab: &mut DeviceTab, text: &str) -> Vec<Command> {
        let mut out = vec![];
        let mut pick = None;
        crate::workspaces::testing::click(ctx, text, |ui| {
            tab.ui(ui, "d", &mut pick, &mut out);
        });
        out
    }

    /// The simulation commands in `out`.
    pub fn sims(out: &[Command]) -> Vec<SimCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::Sim(s),
                    ..
                } => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    /// The network commands in `out`.
    pub fn nets(out: &[Command]) -> Vec<NetCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::Net(n),
                    ..
                } => Some(n.clone()),
                _ => None,
            })
            .collect()
    }

    /// A running tab with only `group` open.
    pub fn running_with(group: Group) -> DeviceTab {
        let mut tab = DeviceTab {
            running: true,
            ..DeviceTab::default()
        };
        tab.open = vec![group];
        tab
    }
}

#[cfg(test)]
mod tests;
