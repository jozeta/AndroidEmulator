//! The reopen dialog: what opening a workspace would do, one check box per
//! step (decision 6: the Open click is the consent), then each step's
//! progress. The plan comes from the core (`WorkspaceCommand::Plan`) and is
//! never filtered or reordered here: a step's `depends_on` is an index into
//! it. The CA install and Turn the proxy on rows are drawn as
//! `install_step_for` and `proxy_step_for` give them for the current ticks.
//!
//! Every text in a plan may come from someone else's workspace file, so it
//! is drawn through [`plain`] (cut, no control or bidi characters).

use crate::app::Action;
use crate::theme;
use crate::widgets::{muted, primary_button};
use crate::wizard::WizardPreset;
use crate::workspaces::plain;
use aemu_core::{
    Command, DeviceMatch, DeviceRef, DeviceSummary, ReopenPlan, ReopenStep, StepKind, StepState,
    UserError, WorkspaceCommand, install_step_for, proxy_step_for,
};
use egui::{Checkbox, CollapsingHeader, RichText, ScrollArea, Ui};

pub const OPEN: &str = "Open";
pub const CANCEL: &str = "Cancel";
pub const CLOSE: &str = "Close";
pub const DETAILS: &str = "Details";
pub const USE_ANYWAY: &str = "Use it anyway";
pub const CREATE_MATCHING: &str = "Create a matching device…";
pub const OPEN_WITHOUT_DEVICE: &str = "Open without a device";
/// Open's reason while a differing device isn't confirmed.
pub const NEEDS_USE_ANYWAY: &str = "Tick Use it anyway to open the workspace on this device";
/// Open's reason while a missing device has no stand-in.
pub const NEEDS_TARGET: &str = "Choose a device, or open without one";
/// Open's reason while the plan for another device is on its way.
pub const WAITING_PLAN: &str = "Checking what opening on this device would do…";
/// A workspace that records no device (the core's reason, as a line).
pub const NO_DEVICE_LINE: &str = "This workspace has no device; only its saved traffic opens";
/// Said under the steps: what a reopen never turns on.
pub const STAYS_OFF: &str =
    "Match & Replace, Intercept and Remove HSTS stay off; turn them on yourself when needed.";
/// The latest plan asked for came for another device (the one chosen
/// can't be used): the plan shown stays.
pub const TARGET_REFUSED: &str =
    "That device can't be used for this workspace; the plan shown is unchanged.";

/// The number of the next `WorkspaceCommand::Plan`: unique in this run, so
/// a reply is matched to the request it answers (replies come in any
/// order).
pub fn next_plan_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The text of a core error: its next step, else its details.
fn error_text(e: &UserError) -> String {
    let text = match e.next_step.is_empty() {
        true => &e.details,
        false => &e.next_step,
    };
    plain(text, TEXT_CHARS)
}

/// Characters of a step's text, reason or note shown.
const TEXT_CHARS: usize = 400;
/// Characters of a name shown.
const NAME_CHARS: usize = 80;

pub struct ReopenDialog {
    pub plan: ReopenPlan,
    /// Each step's tick, by its index in `plan.steps`.
    pub checked: Vec<bool>,
    /// The last state the core reported for each step that ran.
    pub progress: Vec<(StepKind, StepState)>,
    /// Open was clicked: the rows show their progress (see [`finished`]).
    ///
    /// [`finished`]: ReopenDialog::finished
    pub running: bool,
    /// The recorded device's facts (for Create a matching device…).
    recorded: Option<DeviceRef>,
    /// "Pixel 9 (Research, Android 16)" for the plan's target.
    target_line: Option<String>,
    use_anyway: bool,
    /// A plan for another device was asked for; Open waits for it.
    waiting: bool,
    /// The device that plan is for (shown chosen meanwhile).
    asked: Option<String>,
    /// The number of the latest plan asked for: only its reply counts.
    seq: u64,
    /// The core said the run is over (`Event::WorkspaceReopenEnded`).
    ended: bool,
    /// The steps sent with Open: the run is finished when each has ended.
    sent: Vec<StepKind>,
    /// The device whose window opens (its Boot step is done).
    open_device: Option<String>,
    /// Why the core refused the run, or couldn't make a plan.
    error: Option<String>,
    closed: bool,
}

impl ReopenDialog {
    /// The dialog for `plan`, with the recorded device's facts (from the
    /// library's list) and the devices on this computer.
    pub fn new(
        plan: ReopenPlan,
        recorded: Option<DeviceRef>,
        devices: &[DeviceSummary],
    ) -> ReopenDialog {
        let mut d = ReopenDialog {
            checked: vec![],
            plan: plan.clone(),
            progress: vec![],
            running: false,
            recorded,
            target_line: None,
            use_anyway: false,
            waiting: false,
            asked: None,
            seq: 0,
            ended: false,
            sent: vec![],
            open_device: None,
            error: None,
            closed: false,
        };
        d.set_plan(plan, devices);
        d
    }

    /// A new plan (another device chosen): its ticks start as it says.
    fn set_plan(&mut self, plan: ReopenPlan, devices: &[DeviceSummary]) {
        if plan.device != self.plan.device {
            self.use_anyway = false;
        }
        self.checked = plan.steps.iter().map(|s| s.checked).collect();
        self.target_line = plan
            .target
            .as_ref()
            .and_then(|t| devices.iter().find(|d| &d.id == t))
            .map(|d| {
                format!(
                    "{} ({}, Android {})",
                    plain(&d.display_name, NAME_CHARS),
                    d.kind.label(),
                    plain(&d.android_version, 16)
                )
            });
        self.plan = plan;
        self.waiting = false;
        self.error = None;
    }

    /// Whether this dialog is for workspace `id`.
    pub fn is_for(&self, id: &str) -> bool {
        self.plan.workspace == id
    }

    /// How a step of the run went (`Event::WorkspaceStep`).
    pub fn on_step(&mut self, workspace: &str, step: &StepKind, state: StepState) {
        if !self.running || !self.is_for(workspace) {
            return;
        }
        if matches!(step, StepKind::Boot { .. }) && state == StepState::Done {
            self.open_device = self.plan.target.clone();
        }
        match self.progress.iter_mut().find(|(k, _)| same_step(k, step)) {
            Some((_, s)) => *s = state,
            None => self.progress.push((step.clone(), state)),
        }
    }

    /// A reply to a `Plan` request. Taken only while waiting, only the
    /// reply to the latest request (`seq`), and only for the device asked
    /// for; any other is stale and changes nothing.
    pub fn on_plan(
        &mut self,
        seq: u64,
        plan: Result<ReopenPlan, UserError>,
        devices: &[DeviceSummary],
    ) {
        if self.running || !self.waiting || seq != self.seq {
            return;
        }
        self.waiting = false;
        match plan {
            Ok(p) if p.workspace == self.plan.workspace && p.target == self.asked => {
                self.set_plan(p, devices);
            }
            Ok(_) => self.error = Some(TARGET_REFUSED.to_owned()),
            Err(e) => self.error = Some(error_text(&e)),
        }
    }

    /// The core's end of the run of workspace `id`, with the reason when
    /// it was refused or failed before its steps.
    pub fn on_ended(&mut self, id: &str, error: Option<UserError>) {
        if !self.running || !self.is_for(id) {
            return;
        }
        self.ended = true;
        if let Some(e) = error {
            self.error = Some(error_text(&e));
        }
    }

    /// The core said the run is over, or every step sent has ended.
    pub fn finished(&self) -> bool {
        self.running
            && (self.ended
                || self.sent.iter().all(|k| {
                    self.state_of(k)
                        .is_some_and(|s| !matches!(s, StepState::Running))
                }))
    }

    /// Cancel, Close or Create a matching device… was clicked.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether Escape or a click outside may close it (not while it runs).
    pub fn may_close(&self) -> bool {
        !self.running || self.finished()
    }

    fn state_of(&self, kind: &StepKind) -> Option<&StepState> {
        self.progress
            .iter()
            .find(|(k, _)| same_step(k, kind))
            .map(|(_, s)| s)
    }

    /// Whether step `i` is ticked and may run.
    fn runs(&self, i: usize) -> bool {
        self.checked.get(i).copied().unwrap_or(false)
            && self.plan.steps.get(i).is_some_and(|s| s.enabled.is_ok())
    }

    /// Step `i` as it reads with the current ticks: the CA install names
    /// the identity it would install (the Identity step ticked or not),
    /// and Turn the proxy on says whether it installs a certificate.
    fn shown(&self, i: usize) -> Option<ReopenStep> {
        let step = self.plan.steps.get(i)?;
        Some(match step.kind {
            StepKind::InstallCa { .. } => {
                let identity = self
                    .plan
                    .ca_variants
                    .as_ref()
                    .and_then(|v| v.with_identity.depends_on)
                    .or(step.depends_on);
                let ticked = identity.is_none_or(|at| self.runs(at));
                install_step_for(&self.plan, ticked).unwrap_or_else(|| step.clone())
            }
            StepKind::ProxyOn => {
                let install_runs = self.plan.steps.iter().enumerate().any(|(at, s)| {
                    matches!(s.kind, StepKind::InstallCa { .. })
                        && self.checked.get(at).copied().unwrap_or(false)
                        && self.shown(at).is_some_and(|ca| ca.enabled.is_ok())
                        && !matches!(
                            self.state_of(&s.kind),
                            Some(StepState::Failed(_) | StepState::Skipped(_))
                        )
                });
                proxy_step_for(&self.plan, install_runs).unwrap_or_else(|| step.clone())
            }
            _ => step.clone(),
        })
    }

    /// As after Open with `sent` (tests elsewhere).
    #[cfg(test)]
    pub fn set_running(&mut self, sent: Vec<StepKind>) {
        self.sent = sent;
        self.running = true;
    }

    /// The steps Open sends: ticked and enabled, as they read now.
    pub fn choices(&self) -> Vec<StepKind> {
        (0..self.plan.steps.len())
            .filter(|&i| self.checked.get(i).copied().unwrap_or(false))
            .filter_map(|i| self.shown(i))
            .filter(|s| s.enabled.is_ok())
            .map(|s| s.kind)
            .collect()
    }

    /// Why Open is off, if it is.
    fn open_blocked(&self) -> Option<&'static str> {
        if self.waiting {
            return Some(WAITING_PLAN);
        }
        match &self.plan.device {
            DeviceMatch::Differs(_) if !self.use_anyway => Some(NEEDS_USE_ANYWAY),
            DeviceMatch::Missing if self.plan.target.is_none() => Some(NEEDS_TARGET),
            _ => None,
        }
    }

    fn send_reopen(
        &mut self,
        target: Option<String>,
        choices: Vec<StepKind>,
        out: &mut Vec<Action>,
    ) {
        out.push(Action::Send(Command::Workspace(WorkspaceCommand::Reopen {
            id: self.plan.workspace.clone(),
            target,
            choices: choices.clone(),
        })));
        self.sent = choices;
        self.running = true;
    }

    pub fn show(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        if let Some(id) = self.open_device.take() {
            out.push(Action::OpenDevice(id));
        }
        ui.set_max_width(560.0);
        ui.heading(format!("Open {}", plain(&self.plan.name, NAME_CHARS)));
        ui.add_space(6.0);
        if !self.running {
            self.device_section(ui, out);
            ui.add_space(8.0);
        }
        ScrollArea::vertical()
            .id_salt("reopen-steps")
            .max_height(360.0)
            .show(ui, |ui| {
                for i in 0..self.plan.steps.len() {
                    ui.push_id(i, |ui| self.step_row(ui, i));
                }
                if self.running {
                    self.other_progress(ui);
                }
            });
        if !self.running {
            muted(ui, STAYS_OFF);
            self.details(ui);
        }
        if let Some(error) = &self.error {
            let color = theme::palette_of(ui).bad_text;
            ui.add(egui::Label::new(RichText::new(error.as_str()).color(color)).wrap());
        }
        ui.add_space(8.0);
        self.buttons(ui, out);
    }

    fn device_section(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        let recorded_name = self.recorded.as_ref().map(|d| {
            format!(
                "{} ({})",
                plain(&d.display_name, NAME_CHARS),
                d.kind.label()
            )
        });
        match self.plan.device.clone() {
            DeviceMatch::Same => {
                let line = self
                    .target_line
                    .clone()
                    .or(recorded_name)
                    .unwrap_or_default();
                ui.label(RichText::new(line).strong());
            }
            DeviceMatch::Differs(diffs) => {
                if let Some(line) = self.target_line.clone().or(recorded_name) {
                    ui.label(RichText::new(line).strong());
                }
                let color = theme::palette_of(ui).warn_text;
                ui.label(
                    RichText::new("This device differs from the one the workspace recorded:")
                        .color(color),
                );
                for diff in &diffs {
                    ui.label(plain(diff, TEXT_CHARS));
                }
                ui.checkbox(&mut self.use_anyway, USE_ANYWAY);
            }
            DeviceMatch::Missing => self.missing_section(ui, recorded_name, out),
            DeviceMatch::NoDevice => muted(ui, NO_DEVICE_LINE),
        }
    }

    fn missing_section(
        &mut self,
        ui: &mut Ui,
        recorded_name: Option<String>,
        out: &mut Vec<Action>,
    ) {
        let color = theme::palette_of(ui).warn_text;
        let missing = match recorded_name {
            Some(name) => format!("The recorded device {name} isn't on this computer."),
            None => "The recorded device isn't on this computer.".to_owned(),
        };
        ui.add(egui::Label::new(RichText::new(missing).color(color)).wrap());
        if self.plan.candidates.is_empty() {
            muted(ui, "No other device of its kind is on this computer.");
        } else {
            ui.label("Open it on another device of the same kind:");
            let shown = match self.waiting {
                true => self.asked.clone(),
                false => self.plan.target.clone(),
            };
            let mut chosen = shown.clone();
            for (id, name, diffs) in &self.plan.candidates {
                ui.push_id(id, |ui| {
                    ui.radio_value(&mut chosen, Some(id.clone()), plain(name, NAME_CHARS));
                    let diffs = match diffs.is_empty() {
                        true => "Same API level and ABI".to_owned(),
                        false => plain(&diffs.join(" · "), TEXT_CHARS),
                    };
                    ui.indent("diffs", |ui| muted(ui, diffs));
                });
            }
            if chosen != shown {
                self.waiting = true;
                self.asked = chosen.clone();
                self.seq = next_plan_seq();
                self.error = None;
                out.push(Action::Send(Command::Workspace(WorkspaceCommand::Plan {
                    id: self.plan.workspace.clone(),
                    target: chosen,
                    seq: self.seq,
                })));
            }
        }
        ui.horizontal_wrapped(|ui| {
            let preset = self.recorded.as_ref().map(|d| WizardPreset {
                kind: d.kind,
                profile_id: d.profile_id.clone(),
                api_level: d.api_level.clone(),
                abi: d.abi.clone(),
            });
            if ui
                .add_enabled(preset.is_some(), egui::Button::new(CREATE_MATCHING))
                .clicked()
                && let Some(preset) = preset
            {
                out.push(Action::OpenWizardWith(preset));
                self.closed = true;
            }
            if ui.button(OPEN_WITHOUT_DEVICE).clicked() {
                // Only what needs no device: the saved traffic.
                let choices = self
                    .choices()
                    .into_iter()
                    .filter(|k| matches!(k, StepKind::ShowTraffic(_)))
                    .collect();
                self.send_reopen(None, choices, out);
            }
        });
    }

    fn step_row(&mut self, ui: &mut Ui, i: usize) {
        let Some(step) = self.shown(i) else {
            return;
        };
        let p = theme::palette_of(ui);
        let text = plain(&step.text, TEXT_CHARS);
        if self.running {
            let sent = self.sent.iter().any(|k| same_step(k, &step.kind));
            ui.label(RichText::new(text).strong());
            let (line, color) = match self.state_of(&step.kind) {
                Some(state) => state_line(state, &p),
                None if sent && !self.ended => ("Waiting".to_owned(), p.muted),
                None => ("Not run".to_owned(), p.muted),
            };
            ui.indent("state", |ui| {
                ui.add(egui::Label::new(RichText::new(line).color(color)).wrap());
                // Turn the proxy on says so when the CA install didn't run.
                if let Some(note) = &step.note {
                    ui.add(
                        egui::Label::new(RichText::new(plain(note, TEXT_CHARS)).color(p.muted))
                            .wrap(),
                    );
                }
            });
        } else {
            let enabled = step.enabled.is_ok();
            let mut ticked = self.checked.get(i).copied().unwrap_or(false) && enabled;
            if ui
                .add_enabled(enabled, Checkbox::new(&mut ticked, text))
                .changed()
                && let Some(c) = self.checked.get_mut(i)
            {
                *c = ticked;
            }
            ui.indent("why", |ui| {
                if let Err(reason) = &step.enabled {
                    ui.add(
                        egui::Label::new(
                            RichText::new(plain(reason, TEXT_CHARS)).color(p.warn_text),
                        )
                        .wrap(),
                    );
                }
                if let Some(note) = &step.note {
                    ui.add(
                        egui::Label::new(RichText::new(plain(note, TEXT_CHARS)).color(p.muted))
                            .wrap(),
                    );
                }
            });
        }
        ui.add_space(4.0);
    }

    /// States of steps the plan shown doesn't list (a step that no longer
    /// applies in the fresh plan).
    fn other_progress(&self, ui: &mut Ui) {
        let p = theme::palette_of(ui);
        let listed: Vec<StepKind> = (0..self.plan.steps.len())
            .filter_map(|i| self.shown(i).map(|s| s.kind))
            .collect();
        for (kind, state) in &self.progress {
            if !listed.iter().any(|k| same_step(k, kind)) {
                let (line, color) = state_line(state, &p);
                let line = format!("{}: {line}", step_name(kind));
                ui.add(egui::Label::new(RichText::new(line).color(color)).wrap());
            }
        }
    }

    fn details(&self, ui: &mut Ui) {
        let d = &self.plan.details;
        if d.rules.is_empty() && d.more_rules == 0 && d.pause_when.is_none() && d.upstream.is_none()
        {
            return;
        }
        CollapsingHeader::new(DETAILS)
            .id_salt("reopen-details")
            .default_open(false)
            .show(ui, |ui| {
                if let Some((before, after)) = &d.upstream {
                    ui.add(
                        egui::Label::new(format!(
                            "Upstream proxy: {} → {}",
                            plain(before, TEXT_CHARS),
                            plain(after, TEXT_CHARS)
                        ))
                        .wrap(),
                    );
                }
                if !d.rules.is_empty() || d.more_rules > 0 {
                    ui.label("Match & Replace rules:");
                    ui.indent("rules", |ui| {
                        for (i, name) in d.rules.iter().enumerate() {
                            let name = match name.trim().is_empty() {
                                true => "(no name)".to_owned(),
                                false => plain(name, NAME_CHARS),
                            };
                            ui.push_id(i, |ui| ui.label(name));
                        }
                        if d.more_rules > 0 {
                            muted(ui, format!("… {} more rules", d.more_rules));
                        }
                    });
                }
                if let Some(pause) = &d.pause_when {
                    let line = match pause.trim().is_empty() {
                        true => "Intercept pauses everything (no condition)".to_owned(),
                        false => format!("Intercept pauses: {}", plain(pause, TEXT_CHARS)),
                    };
                    ui.add(egui::Label::new(line).wrap());
                }
            });
    }

    fn buttons(&mut self, ui: &mut Ui, out: &mut Vec<Action>) {
        if self.running {
            if self.finished() && ui.button(CLOSE).clicked() {
                self.closed = true;
            }
            return;
        }
        let blocked = self.open_blocked();
        ui.horizontal(|ui| {
            if primary_button(ui, blocked.is_none(), OPEN).clicked() && blocked.is_none() {
                let choices = self.choices();
                self.send_reopen(self.plan.target.clone(), choices, out);
            }
            if ui.button(CANCEL).clicked() {
                self.closed = true;
            }
        });
        if let Some(reason) = blocked {
            muted(ui, reason);
        }
    }
}

/// Whether a reported step is the row's step. The core reports a CA install
/// under the identity its fresh plan names, which may not be the one sent
/// (then it fails as changed and doesn't run): any CA install is the CA row.
fn same_step(a: &StepKind, b: &StepKind) -> bool {
    match (a, b) {
        (StepKind::InstallCa { .. }, StepKind::InstallCa { .. }) => true,
        _ => a == b,
    }
}

/// A step's short name, for a state the rows shown don't list.
fn step_name(kind: &StepKind) -> String {
    match kind {
        StepKind::Upstream => "Upstream proxy".into(),
        StepKind::Rules => "Match & Replace rules".into(),
        StepKind::Intercept => "Intercept settings".into(),
        StepKind::Identity => "Certificate identity".into(),
        StepKind::Boot { .. } => "Start the device".into(),
        StepKind::LoadSnapshot(name) => format!("Load the snapshot {}", plain(name, NAME_CHARS)),
        StepKind::InstallCa { .. } => "Install the certificate".into(),
        StepKind::ProxyOn => "Turn the proxy on".into(),
        StepKind::ShowTraffic(part) => {
            format!("Show the saved traffic ({})", plain(part, NAME_CHARS))
        }
    }
}

/// A step's state as a line, with its colour: a skip shows its reason as
/// the core gave it.
fn state_line(state: &StepState, p: &theme::Palette) -> (String, egui::Color32) {
    match state {
        StepState::Running => ("Running…".to_owned(), p.muted),
        StepState::Done => ("Done".to_owned(), p.ok),
        StepState::Skipped(why) => (plain(why, TEXT_CHARS), p.warn_text),
        StepState::Failed(why) => (format!("Failed: {}", plain(why, TEXT_CHARS)), p.bad_text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Action;
    use crate::workspaces::testing::{click, texts};
    use aemu_core::{
        CaVariants, Command, DeviceKind, DeviceMatch, DeviceRef, DeviceSummary, FormFactor,
        PROXY_INSTALLS_CA, ReopenDetails, ReopenPlan, ReopenStep, RunState, StepKind, StepState,
        UserError, WorkspaceCommand,
    };

    const WS: &str = "00112233aabbccdd";

    fn step(kind: StepKind, text: &str, checked: bool) -> ReopenStep {
        ReopenStep {
            kind,
            text: text.into(),
            checked,
            enabled: Ok(()),
            note: None,
            depends_on: None,
        }
    }

    fn boot() -> StepKind {
        StepKind::Boot {
            snapshot: Some("clean".into()),
        }
    }

    fn traffic() -> StepKind {
        StepKind::ShowTraffic("t-first".into())
    }

    fn ca(id: &str) -> StepKind {
        StepKind::InstallCa {
            identity: Some(id.into()),
        }
    }

    /// A local workspace on its recorded device: every step ticked.
    fn plan() -> ReopenPlan {
        ReopenPlan {
            workspace: WS.into(),
            name: "Bank app".into(),
            target: Some("Pixel_9".into()),
            device: DeviceMatch::Same,
            candidates: vec![],
            steps: vec![
                step(
                    StepKind::Rules,
                    "Use the workspace's 3 Match & Replace rules (replaces your 5 rules; Match \
                     & Replace stays off)",
                    true,
                ),
                step(boot(), "Start from the snapshot clean", true),
                step(StepKind::ProxyOn, "Turn the proxy on", true),
                step(
                    traffic(),
                    "Show the saved traffic (t-first, 12 flows)",
                    true,
                ),
            ],
            ca_variants: None,
            proxy_installs_ca: false,
            details: ReopenDetails::default(),
        }
    }

    fn recorded() -> DeviceRef {
        DeviceRef {
            avd_id: "Pixel_9".into(),
            display_name: "Pixel 9".into(),
            kind: DeviceKind::Research,
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            profile_id: "pixel_9".into(),
        }
    }

    fn device(id: &str, name: &str) -> DeviceSummary {
        DeviceSummary {
            id: id.into(),
            display_name: name.into(),
            kind: DeviceKind::Research,
            form_factor: FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2424),
            state: RunState::Stopped,
            last_used: None,
            disk_bytes: 0,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        }
    }

    fn dialog(plan: ReopenPlan) -> ReopenDialog {
        ReopenDialog::new(plan, Some(recorded()), &[device("Pixel_9", "Pixel 9")])
    }

    fn drawn(d: &mut ReopenDialog) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        texts(&ctx, |ui| d.show(ui, &mut out))
    }

    /// Clicks `text` in the dialog; the actions it sent.
    fn click_in(d: &mut ReopenDialog, text: &str) -> Vec<Action> {
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, text, |ui| d.show(ui, &mut out));
        out
    }

    fn reopen_sent(actions: &[Action]) -> Option<(Option<String>, Vec<StepKind>)> {
        actions.iter().find_map(|a| match a {
            Action::Send(Command::Workspace(WorkspaceCommand::Reopen {
                id,
                target,
                choices,
            })) if id == WS => Some((target.clone(), choices.clone())),
            _ => None,
        })
    }

    #[test]
    fn dialog_shows_steps_with_reasons() {
        let mut p = plan();
        p.steps[2].enabled = Err("Choose a device first".into());
        p.steps[2].checked = false;
        p.steps[1].note = Some("The snapshot clean is gone; the device starts normally".into());
        let mut d = dialog(p);
        let t = drawn(&mut d);
        for want in [
            "Open Bank app",
            "Pixel 9 (Research, Android 16)",
            "Start from the snapshot clean",
            "Turn the proxy on",
            "Choose a device first",
            "The snapshot clean is gone; the device starts normally",
            "Show the saved traffic (t-first, 12 flows)",
            OPEN,
            CANCEL,
        ] {
            assert!(t.iter().any(|s| s == want), "{want} in {t:#?}");
        }
        // The Details section: only when a setting changes, collapsed.
        assert!(!t.iter().any(|s| s == DETAILS));
        let mut p = plan();
        p.details = ReopenDetails {
            rules: vec!["Strip pinning header".into()],
            more_rules: 2,
            pause_when: Some(String::new()),
            upstream: Some(("None".into(), "203.0.113.5:8080".into())),
        };
        let mut d = dialog(p);
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == DETAILS));
        assert!(!t.iter().any(|s| s == "Strip pinning header"), "collapsed");
        // The section's state lives in the context: one for both passes.
        let ctx = egui::Context::default();
        let mut out = vec![];
        click(&ctx, DETAILS, |ui| d.show(ui, &mut out));
        // Past the opening animation.
        for _ in 0..30 {
            texts(&ctx, |ui| d.show(ui, &mut out));
        }
        let t = texts(&ctx, |ui| d.show(ui, &mut out));
        for want in [
            "Strip pinning header",
            "… 2 more rules",
            "Upstream proxy: None → 203.0.113.5:8080",
            "Intercept pauses everything (no condition)",
        ] {
            assert!(t.iter().any(|s| s == want), "{want} in {t:#?}");
        }
    }

    #[test]
    fn unchecking_removes_from_choices() {
        let mut d = dialog(plan());
        assert_eq!(
            d.choices(),
            [StepKind::Rules, boot(), StepKind::ProxyOn, traffic()]
        );
        click_in(&mut d, "Turn the proxy on");
        assert_eq!(d.choices(), [StepKind::Rules, boot(), traffic()]);
        assert!(!d.checked[2]);
        // Open sends exactly the choices, for the plan's target.
        let sent = click_in(&mut d, OPEN);
        assert_eq!(
            reopen_sent(&sent),
            Some((
                Some("Pixel_9".into()),
                vec![StepKind::Rules, boot(), traffic()]
            ))
        );
        assert!(d.running);
    }

    #[test]
    fn disabled_steps_are_never_in_choices() {
        let mut p = plan();
        p.steps[0].enabled = Err("Choose a device first".into());
        let mut d = dialog(p);
        // Even ticked (a stale tick), a disabled step isn't chosen.
        d.checked = vec![true; 4];
        assert_eq!(d.choices(), [boot(), StepKind::ProxyOn, traffic()]);
        // And its box can't be ticked off or on.
        click_in(
            &mut d,
            "Use the workspace's 3 Match & Replace rules (replaces your 5 rules; Match & Replace stays off)",
        );
        assert_eq!(d.choices(), [boot(), StepKind::ProxyOn, traffic()]);
    }

    #[test]
    fn imported_workspace_steps_start_unchecked() {
        // An imported plan ticks only Boot and Show traffic.
        let mut p = plan();
        for s in &mut p.steps {
            s.checked = matches!(s.kind, StepKind::Boot { .. } | StepKind::ShowTraffic(_));
        }
        let mut d = dialog(p);
        assert_eq!(d.checked, [false, true, false, true]);
        assert_eq!(d.choices(), [boot(), traffic()]);
        let sent = click_in(&mut d, OPEN);
        assert_eq!(
            reopen_sent(&sent).map(|(_, c)| c),
            Some(vec![boot(), traffic()])
        );
    }

    #[test]
    fn differs_needs_use_it_anyway_before_open() {
        let mut p = plan();
        p.device = DeviceMatch::Differs(vec!["API level 36, recorded 35".into()]);
        let mut d = dialog(p);
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == "API level 36, recorded 35"));
        assert!(t.iter().any(|s| s == USE_ANYWAY));
        assert!(
            t.iter().any(|s| s == NEEDS_USE_ANYWAY),
            "the reason as text"
        );
        assert!(reopen_sent(&click_in(&mut d, OPEN)).is_none());
        assert!(!d.running);
        click_in(&mut d, USE_ANYWAY);
        assert!(reopen_sent(&click_in(&mut d, OPEN)).is_some());
    }

    #[test]
    fn changing_target_requests_new_plan() {
        let mut p = plan();
        p.device = DeviceMatch::Missing;
        p.target = None;
        p.candidates = vec![
            ("Pixel_8".into(), "Pixel 8".into(), vec![]),
            (
                "Tablet".into(),
                "Pixel Tablet".into(),
                vec!["API level 35, recorded 36".into()],
            ),
        ];
        for s in &mut p.steps[..3] {
            s.enabled = Err("Choose a device first".into());
            s.checked = false;
        }
        let devices = [
            device("Pixel_8", "Pixel 8"),
            device("Tablet", "Pixel Tablet"),
        ];
        let mut d = ReopenDialog::new(p.clone(), Some(recorded()), &devices);
        let t = drawn(&mut d);
        for want in [
            "Pixel 8",
            "Pixel Tablet",
            "API level 35, recorded 36",
            CREATE_MATCHING,
            OPEN_WITHOUT_DEVICE,
            NEEDS_TARGET,
        ] {
            assert!(t.iter().any(|s| s == want), "{want} in {t:#?}");
        }
        assert!(
            reopen_sent(&click_in(&mut d, OPEN)).is_none(),
            "no target yet"
        );
        let sent = click_in(&mut d, "Pixel Tablet");
        let Some(tablet_seq) = plan_asked(&sent, "Tablet") else {
            panic!("a plan for the tablet");
        };
        // Open waits for the new plan.
        assert!(drawn(&mut d).iter().any(|s| s == WAITING_PLAN));
        assert!(reopen_sent(&click_in(&mut d, OPEN)).is_none());
        let mut fresh = p;
        fresh.target = Some("Tablet".into());
        for s in &mut fresh.steps {
            s.enabled = Ok(());
            s.checked = true;
        }
        d.on_plan(tablet_seq, Ok(fresh), &devices);
        let sent = click_in(&mut d, OPEN);
        assert_eq!(
            reopen_sent(&sent).map(|(t, _)| t),
            Some(Some("Tablet".into()))
        );
        // Create a matching device opens the wizard with the record.
        let mut p = plan();
        p.device = DeviceMatch::Missing;
        p.target = None;
        let mut d = ReopenDialog::new(p, Some(recorded()), &[]);
        let sent = click_in(&mut d, CREATE_MATCHING);
        assert!(matches!(
            sent.as_slice(),
            [Action::OpenWizardWith(w)] if w.kind == DeviceKind::Research
                && w.profile_id == "pixel_9" && w.api_level == "36" && w.abi == "arm64-v8a"
        ));
        assert!(d.is_closed());
    }

    #[test]
    fn progress_rows_update_from_events() {
        let mut d = dialog(plan());
        click_in(&mut d, OPEN);
        let t = drawn(&mut d);
        assert!(!t.iter().any(|s| s == OPEN) && !t.iter().any(|s| s == CLOSE));
        assert!(t.iter().filter(|s| *s == "Waiting").count() == 4);
        // Another workspace's step changes nothing.
        d.on_step("ffffffffffffffff", &boot(), StepState::Done);
        d.on_step(WS, &StepKind::Rules, StepState::Done);
        d.on_step(WS, &boot(), StepState::Running);
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == "Done") && t.iter().any(|s| s == "Running…"));
        // The device window opens once its Boot step is done.
        d.on_step(WS, &boot(), StepState::Done);
        let ctx = egui::Context::default();
        let mut out = vec![];
        texts(&ctx, |ui| d.show(ui, &mut out));
        texts(&ctx, |ui| d.show(ui, &mut out));
        assert!(
            matches!(out.as_slice(), [Action::OpenDevice(id)] if id == "Pixel_9"),
            "once"
        );
        // A skipped step shows its own reason; a failed one says so.
        d.on_step(
            WS,
            &StepKind::ProxyOn,
            StepState::Skipped("The workspace was closed".into()),
        );
        assert!(!d.finished());
        d.on_step(
            WS,
            &traffic(),
            StepState::Failed("The file is damaged".into()),
        );
        assert!(d.finished());
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == "The workspace was closed"));
        assert!(!t.iter().any(|s| s == "Skipped"));
        assert!(t.iter().any(|s| s == "Failed: The file is damaged"));
        assert!(t.iter().any(|s| s == CLOSE));
        click_in(&mut d, CLOSE);
        assert!(d.is_closed());
    }

    fn plan_asked(actions: &[Action], want: &str) -> Option<u64> {
        actions.iter().find_map(|a| match a {
            Action::Send(Command::Workspace(WorkspaceCommand::Plan { id, target, seq }))
                if id == WS && target.as_deref() == Some(want) =>
            {
                Some(*seq)
            }
            _ => None,
        })
    }

    fn error(text: &str) -> UserError {
        UserError {
            title: aemu_core::REOPEN_FAILED.into(),
            next_step: text.into(),
            details: String::new(),
        }
    }

    #[test]
    fn every_way_out_ends_the_run() {
        // Refused (Busy) or failed before its steps: the reason shows.
        for why in [
            "This workspace is open on another device",
            "The workspace's files can't be read",
        ] {
            let mut d = dialog(plan());
            click_in(&mut d, OPEN);
            assert!(!d.finished());
            d.on_ended("ffffffffffffffff", Some(error(why)));
            assert!(!d.finished(), "another workspace's end");
            d.on_ended(WS, Some(error(why)));
            assert!(d.finished());
            let t = drawn(&mut d);
            assert!(t.iter().any(|s| s == why), "{why}");
            assert!(t.iter().any(|s| s == CLOSE));
        }
        // Cancelled (steps skipped, some never reported) or done: it ends.
        let mut d = dialog(plan());
        click_in(&mut d, OPEN);
        d.on_step(WS, &StepKind::Rules, StepState::Done);
        d.on_ended(WS, None);
        assert!(d.finished());
        assert!(drawn(&mut d).iter().any(|s| s == CLOSE));
        // An end before Open is nobody's.
        let mut d = dialog(plan());
        d.on_ended(WS, None);
        assert!(!d.running && !d.finished());
    }

    #[test]
    fn stale_plan_replies_change_nothing() {
        let mut p = plan();
        p.device = DeviceMatch::Missing;
        p.target = None;
        p.candidates = vec![
            ("Pixel_8".into(), "Pixel 8".into(), vec![]),
            ("Tablet".into(), "Pixel Tablet".into(), vec![]),
        ];
        let devices = [
            device("Pixel_8", "Pixel 8"),
            device("Tablet", "Pixel Tablet"),
        ];
        let mut d = ReopenDialog::new(p.clone(), Some(recorded()), &devices);
        let first = plan_asked(&click_in(&mut d, "Pixel 8"), "Pixel_8").unwrap();
        let second = plan_asked(&click_in(&mut d, "Pixel Tablet"), "Tablet").unwrap();
        assert_ne!(first, second);
        let for_target = |t: &str| {
            let mut fresh = p.clone();
            fresh.target = Some(t.into());
            fresh
        };
        // The user unticks a step meanwhile.
        click_in(&mut d, "Show the saved traffic (t-first, 12 flows)");
        let ticks = d.checked.clone();
        // A late reply for the device chosen first changes nothing.
        d.on_plan(first, Ok(for_target("Pixel_8")), &devices);
        assert_eq!(d.plan.target, None);
        assert_eq!(d.checked, ticks);
        assert!(drawn(&mut d).iter().any(|s| s == WAITING_PLAN));
        // Nor does a late failure end the wait.
        d.on_plan(first, Err(error("gone")), &devices);
        assert!(drawn(&mut d).iter().any(|s| s == WAITING_PLAN));
        assert!(!drawn(&mut d).iter().any(|s| s == "gone"));
        // The reply to the latest request, for the device shown, is taken.
        d.on_plan(second, Ok(for_target("Tablet")), &devices);
        assert_eq!(d.plan.target.as_deref(), Some("Tablet"));
        assert!(!drawn(&mut d).iter().any(|s| s == WAITING_PLAN));
        // A reply no request waits for, even a numbered one, is ignored.
        d.on_plan(second, Ok(for_target("Pixel_8")), &devices);
        assert_eq!(d.plan.target.as_deref(), Some("Tablet"));
        // The latest reply for another device (the one asked for can't be
        // used) keeps the plan shown and says so.
        let third = plan_asked(&click_in(&mut d, "Pixel 8"), "Pixel_8").unwrap();
        let mut none = p.clone();
        none.target = None;
        d.on_plan(third, Ok(none), &devices);
        assert_eq!(d.plan.target.as_deref(), Some("Tablet"));
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == TARGET_REFUSED));
        assert!(!t.iter().any(|s| s == WAITING_PLAN));
        // The latest failure ends the wait with its reason.
        let fourth = plan_asked(&click_in(&mut d, "Pixel 8"), "Pixel_8").unwrap();
        d.on_plan(
            fourth,
            Err(error("The device list couldn't be read")),
            &devices,
        );
        assert!(
            drawn(&mut d)
                .iter()
                .any(|s| s == "The device list couldn't be read")
        );
    }

    #[test]
    fn steps_not_in_the_shown_plan_are_named() {
        let mut d = dialog(plan());
        click_in(&mut d, OPEN);
        d.on_step(
            WS,
            &StepKind::LoadSnapshot("clean".into()),
            StepState::Skipped("This step no longer applies".into()),
        );
        assert!(
            drawn(&mut d)
                .iter()
                .any(|s| s == "Load the snapshot clean: This step no longer applies")
        );
    }

    #[test]
    fn ca_step_text_names_identity() {
        let identity = step(
            StepKind::Identity,
            "Use the certificate identity Lab CA",
            true,
        );
        let with = ReopenStep {
            depends_on: Some(1),
            ..step(
                ca("lab"),
                "Install the certificate of Lab CA on this device",
                true,
            )
        };
        let without = ReopenStep {
            note: Some("Traffic in this workspace was intercepted with another certificate".into()),
            ..step(
                ca("own"),
                "Install the certificate of My CA on this device",
                true,
            )
        };
        let mut p = plan();
        p.proxy_installs_ca = true;
        p.steps = vec![
            step(StepKind::Rules, "Rules", true),
            identity,
            step(boot(), "Start from the snapshot clean", true),
            with.clone(),
            step(StepKind::ProxyOn, "Turn the proxy on", true),
            step(
                traffic(),
                "Show the saved traffic (t-first, 12 flows)",
                true,
            ),
        ];
        p.ca_variants = Some(Box::new(CaVariants {
            with_identity: with,
            without_identity: without,
        }));
        let mut d = dialog(p);
        let t = drawn(&mut d);
        assert!(
            t.iter()
                .any(|s| s == "Install the certificate of Lab CA on this device")
        );
        assert!(!t.iter().any(|s| s == PROXY_INSTALLS_CA));
        assert!(d.choices().contains(&ca("lab")));
        // Without the identity, the row names the device's own one.
        click_in(&mut d, "Use the certificate identity Lab CA");
        let t = drawn(&mut d);
        assert!(
            t.iter()
                .any(|s| s == "Install the certificate of My CA on this device")
        );
        assert!(
            !t.iter()
                .any(|s| s == "Install the certificate of Lab CA on this device")
        );
        assert!(
            t.iter()
                .any(|s| s == "Traffic in this workspace was intercepted with another certificate")
        );
        assert!(d.choices().contains(&ca("own")) && !d.choices().contains(&ca("lab")));
        // With the CA install unticked, ProxyOn says it installs one.
        click_in(&mut d, "Install the certificate of My CA on this device");
        assert!(drawn(&mut d).iter().any(|s| s == PROXY_INSTALLS_CA));
        assert!(
            !d.choices()
                .iter()
                .any(|k| matches!(k, StepKind::InstallCa { .. }))
        );
        // A CA install the core refuses as changed is reported under the
        // fresh plan's identity: the CA row still shows it, and it ends.
        click_in(&mut d, "Install the certificate of My CA on this device");
        click_in(&mut d, OPEN);
        let changed = "The certificate this step would install has changed";
        for k in d.sent.clone() {
            if !matches!(k, StepKind::InstallCa { .. }) {
                d.on_step(WS, &k, StepState::Done);
            }
        }
        assert!(!d.finished());
        d.on_step(WS, &ca("fresh"), StepState::Failed(changed.into()));
        assert!(d.finished());
        // The proxy switch then installs the device's own certificate.
        assert!(drawn(&mut d).iter().any(|s| s == PROXY_INSTALLS_CA));
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| *s == format!("Failed: {changed}")));
        assert!(!t.iter().any(|s| s == "Waiting"));
    }

    #[test]
    fn open_without_device_sends_traffic_only() {
        let mut p = plan();
        p.device = DeviceMatch::Missing;
        p.target = Some("Pixel_8".into());
        p.candidates = vec![("Pixel_8".into(), "Pixel 8".into(), vec![])];
        let mut d = ReopenDialog::new(p, Some(recorded()), &[device("Pixel_8", "Pixel 8")]);
        let sent = click_in(&mut d, OPEN_WITHOUT_DEVICE);
        assert_eq!(reopen_sent(&sent), Some((None, vec![traffic()])));
        assert!(d.running);
        // A workspace without a device: no picker, the core's reason.
        let mut p = plan();
        p.device = DeviceMatch::NoDevice;
        p.target = None;
        p.steps = vec![step(
            traffic(),
            "Show the saved traffic (t-first, 12 flows)",
            true,
        )];
        let mut d = ReopenDialog::new(p, None, &[]);
        let t = drawn(&mut d);
        assert!(t.iter().any(|s| s == NO_DEVICE_LINE));
        assert!(
            !t.iter()
                .any(|s| s == CREATE_MATCHING || s == OPEN_WITHOUT_DEVICE)
        );
        assert_eq!(
            reopen_sent(&click_in(&mut d, OPEN)),
            Some((None, vec![traffic()]))
        );
    }

    #[test]
    fn untrusted_texts_are_plain() {
        let mut p = plan();
        p.name = "Bank\u{202e}app".into();
        p.steps[0].text = format!("evil\u{7}{}", "x".repeat(5000));
        let mut d = dialog(p);
        for s in drawn(&mut d) {
            assert!(!s.contains(['\u{202e}', '\u{7}']), "{s:?}");
            assert!(s.chars().count() <= 600, "{} characters", s.chars().count());
        }
    }
}
