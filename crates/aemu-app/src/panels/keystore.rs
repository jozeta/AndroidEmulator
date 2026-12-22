//! The app detail view's Keystore section (M7 F11, D11.1–D11.4), Research
//! devices only: "Read keys" lists the app's AndroidKeyStore entries (each
//! key's attributes, each certificate's subject, issuer and not-after),
//! and with "Also watch key use" the run stays alive and lists which key
//! each encrypt, decrypt, sign, verify or MAC uses.
//!
//! Every run asks for consent (no "don't ask again"). What is shown is
//! the core's memory-only result, plain text; it is never logged, saved or
//! kept past the detail view. "Copy as Markdown" copies the entries with
//! the app's text escaped (attributes aren't secret, D11.4).

use super::scripts::CANCEL_LABEL;
use crate::model::Availability;
use crate::widgets::{muted, primary_button};
use aemu_core::{
    Command, ConsentFacts, FridaCommand, FridaRunState, Inspect, KeyEntry, KeyUse, KeystoreRead,
    RunId, RunKind, RunView, consent_text, keys_markdown, output_clock,
};
use egui::{CollapsingHeader, Grid, Id, Label, Modal, RichText, Ui};

/// The section's title.
pub const SECTION: &str = "Keystore";
/// The read button.
pub const READ_LABEL: &str = "Read keys";
/// The watch tick.
pub const WATCH_LABEL: &str = "Also watch key use";
/// The consent's run button.
pub const CONSENT_RUN: &str = "Run as root";
/// The copy button.
pub const COPY_MARKDOWN: &str = "Copy as Markdown";
/// The stop button of a watch.
pub const STOP_LABEL: &str = "Stop watching";
/// The stop button of a read still on its way.
pub const STOP_READ: &str = "Stop";
/// Why "Read keys" is off while a keystore run of the app is active (the
/// core runs one inspection per app).
pub const RUNS_REASON: &str = "A keystore read runs in this app";
/// Said under the button, always.
pub const NOTE: &str =
    "Shows key attributes only; key material is never read. Kept in memory only.";
/// How long a read may take to show up in the run list (seconds).
const START_WAIT: f64 = 15.0;
/// How long an ended run's result may take to arrive (seconds).
const RESULT_WAIT: f64 = 3.0;
/// How often a followed run's result is asked for before it shows
/// (seconds).
const PULL_EVERY: f64 = 1.0;
/// Most key uses drawn (the newest).
const USES_SHOWN: usize = 200;

/// Where the section's read is.
#[derive(Debug, Default)]
enum Phase {
    #[default]
    Idle,
    /// Sent at `since`; `run` once it shows in the run list, `ended` when
    /// that run ended (window time).
    Waiting {
        since: f64,
        before: Vec<RunId>,
        run: Option<RunId>,
        ended: Option<(f64, String)>,
    },
    /// It didn't start, or ended without a result.
    Failed(String),
    /// The result of run `run` (memory only), updated while it watches.
    Shown { run: RunId, read: Box<KeystoreRead> },
}

/// The Keystore section of one app's detail view.
#[derive(Debug)]
pub struct KeystoreView {
    package: String,
    /// "Also watch key use".
    pub watch_use: bool,
    consent: bool,
    phase: Phase,
    /// When the followed run's result was last asked for (window time).
    last_pull: Option<f64>,
}

/// What the section needs of its window each pass.
pub struct KeystoreCtx<'a> {
    pub device: &'a str,
    /// Whether a Frida run can start now, or why not.
    pub frida: Availability,
    pub runs: &'a [RunView],
    /// Window time, in seconds.
    pub now: f64,
}

/// What the Apps tab hands its detail view each pass (owned, so the view
/// can keep it while it draws).
#[derive(Debug, Default)]
pub struct KeystoreInputs {
    pub device: String,
    /// Why a Frida run can't start now, if it can't.
    pub frida: Option<&'static str>,
    pub runs: Vec<RunView>,
    /// Window time, in seconds.
    pub now: f64,
}

impl KeystoreInputs {
    /// As the section reads it.
    pub fn ctx(&self) -> KeystoreCtx<'_> {
        KeystoreCtx {
            device: &self.device,
            frida: self.frida.map_or(Ok(()), Err),
            runs: &self.runs,
            now: self.now,
        }
    }
}

/// One entry's heading: its alias and type.
pub fn entry_heading(e: &KeyEntry) -> String {
    format!("{} · {}", e.alias, e.kind)
}

/// One key use's row, 24-hour local time first.
pub fn use_row(u: &KeyUse) -> String {
    format!(
        "{}  {}  {}  {}",
        output_clock(u.at_ms),
        u.op,
        if u.transformation.is_empty() {
            "–"
        } else {
            u.transformation.as_str()
        },
        u.alias
    )
}

impl KeystoreView {
    /// The section for `package`.
    pub fn new(package: &str) -> KeystoreView {
        KeystoreView {
            package: package.to_owned(),
            watch_use: false,
            consent: false,
            phase: Phase::Idle,
            last_pull: None,
        }
    }

    /// The app's active keystore run in `runs`, if any.
    fn app_run(&self, runs: &[RunView]) -> Option<RunId> {
        runs.iter()
            .find(|r| {
                r.kind == RunKind::Inspect(Inspect::Keystore)
                    && r.package == self.package
                    && !matches!(r.state, FridaRunState::Ended(_))
            })
            .map(|r| r.run)
    }

    /// The run whose result the section should ask the core for now, at
    /// most once every [`PULL_EVERY`] while it waits for one (a run taken
    /// up after the view was left has no event on its way).
    pub fn take_pull(&mut self, now: f64) -> Option<RunId> {
        let Phase::Waiting { run: Some(run), .. } = &self.phase else {
            return None;
        };
        if self.last_pull.is_some_and(|at| now - at < PULL_EVERY) {
            return None;
        }
        self.last_pull = Some(now);
        Some(*run)
    }

    /// The run this section follows, if any.
    pub fn run(&self) -> Option<RunId> {
        match &self.phase {
            Phase::Waiting { run, .. } => *run,
            Phase::Shown { run, .. } => Some(*run),
            Phase::Idle | Phase::Failed(_) => None,
        }
    }

    /// The result shown, if any.
    #[cfg(test)]
    pub fn shown(&self) -> Option<&KeystoreRead> {
        match &self.phase {
            Phase::Shown { read, .. } => Some(read),
            _ => None,
        }
    }

    /// The text of a failure shown, if any.
    #[cfg(test)]
    pub fn failure(&self) -> Option<&str> {
        match &self.phase {
            Phase::Failed(t) => Some(t),
            _ => None,
        }
    }

    /// A keystore run's result changed (pulled from the core): taken only
    /// for this app's run the section follows.
    pub fn result_ready(&mut self, run: RunId, result: Option<KeystoreRead>) {
        let Some(result) = result else {
            return;
        };
        if result.package != self.package || self.run().is_some_and(|r| r != run) {
            return;
        }
        if !matches!(self.phase, Phase::Waiting { .. } | Phase::Shown { .. }) {
            return;
        }
        // A failed attach or spawn says why, never an empty listing.
        if let Some(why) = &result.not_started {
            self.phase = Phase::Failed(format!(
                "The read didn't start: {}",
                aemu_core::sanitize_line(why, false)
            ));
            return;
        }
        self.phase = Phase::Shown {
            run,
            read: Box::new(result),
        };
    }

    /// Follows the run list while a read is on its way. With nothing
    /// followed, the app's active keystore run (a watch started before the
    /// view was left) is taken up: shown, asked for and stoppable.
    fn follow(&mut self, runs: &[RunView], now: f64) {
        if matches!(self.phase, Phase::Idle | Phase::Failed(_))
            && let Some(run) = self.app_run(runs)
        {
            self.phase = Phase::Waiting {
                since: now,
                before: Vec::new(),
                run: Some(run),
                ended: None,
            };
            self.last_pull = None;
        }
        let package = self.package.clone();
        let Phase::Waiting {
            since,
            before,
            run,
            ended,
        } = &mut self.phase
        else {
            return;
        };
        if run.is_none() {
            *run = runs
                .iter()
                .find(|r| {
                    r.kind == RunKind::Inspect(Inspect::Keystore)
                        && r.package == package
                        && !before.contains(&r.run)
                })
                .map(|r| r.run);
        }
        match run.and_then(|id| runs.iter().find(|r| r.run == id)) {
            Some(r) => {
                if let (FridaRunState::Ended(text), None) = (&r.state, &ended) {
                    *ended = Some((now, aemu_core::sanitize_line(text, false)));
                }
            }
            None if run.is_some() && ended.is_none() => {
                *ended = Some((now, "The run left the list".to_owned()));
            }
            None => {}
        }
        if let Some((at, text)) = ended
            && now - *at > RESULT_WAIT
        {
            self.phase = Phase::Failed(format!("The read ended without a result: {text}."));
        } else if run.is_none() && now - *since > START_WAIT {
            self.phase = Phase::Failed(
                "The read didn't start. The message in the panel says why.".to_owned(),
            );
        }
    }

    /// Whether the followed run is still active (a watch keeps going).
    fn active(&self, runs: &[RunView]) -> Option<RunId> {
        let run = self.run()?;
        runs.iter()
            .find(|r| r.run == run)
            .filter(|r| !matches!(r.state, FridaRunState::Ended(_)))
            .map(|r| r.run)
    }

    /// Why "Read keys" is off now, if it is.
    pub fn read_reason(&self, ctx: &KeystoreCtx) -> Option<&'static str> {
        if let Err(why) = ctx.frida {
            return Some(why);
        }
        if matches!(self.phase, Phase::Waiting { .. })
            || self.active(ctx.runs).is_some()
            || self.app_run(ctx.runs).is_some()
        {
            return Some(RUNS_REASON);
        }
        None
    }

    /// Whether Stop is offered: the followed run is still active.
    pub fn stop_offered(&self, ctx: &KeystoreCtx) -> bool {
        self.active(ctx.runs).is_some()
    }

    /// The consent's question for this app and tick.
    pub fn question(&self) -> String {
        consent_text(
            &RunKind::Inspect(Inspect::Keystore),
            &self.package,
            &ConsentFacts {
                watch_use: self.watch_use,
                ..ConsentFacts::default()
            },
        )
    }

    /// Draws the section (collapsed at first).
    pub fn ui(&mut self, ui: &mut Ui, ctx: &KeystoreCtx, out: &mut Vec<Command>) {
        self.follow(ctx.runs, ctx.now);
        if matches!(self.phase, Phase::Waiting { .. }) {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
        }
        CollapsingHeader::new(SECTION)
            .id_salt(("keystore", &self.package))
            .default_open(false)
            .show(ui, |ui| self.body(ui, ctx, out));
        if self.consent {
            self.consent_ui(ui.ctx(), ctx, out);
        }
    }

    fn body(&mut self, ui: &mut Ui, ctx: &KeystoreCtx, out: &mut Vec<Command>) {
        let why = self.read_reason(ctx);
        ui.checkbox(&mut self.watch_use, WATCH_LABEL);
        ui.horizontal_wrapped(|ui| {
            if primary_button(ui, why.is_none(), READ_LABEL).clicked() && why.is_none() {
                self.consent = true;
            }
            let label = if matches!(&self.phase, Phase::Shown { read, .. } if read.watching) {
                STOP_LABEL
            } else {
                STOP_READ
            };
            if self.stop_offered(ctx)
                && let Some(run) = self.active(ctx.runs)
                && ui.button(label).clicked()
            {
                out.push(Command::Frida(FridaCommand::StopRun {
                    device: ctx.device.to_owned(),
                    run,
                }));
            }
        });
        if let Some(why) = why {
            super::menu::small_note(ui, why);
        }
        super::menu::small_note(ui, NOTE);
        match &self.phase {
            Phase::Idle => {}
            Phase::Waiting { since, .. } => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    muted(
                        ui,
                        format!(
                            "Reading the keystore… {} s",
                            (ctx.now - since).max(0.0) as u64
                        ),
                    );
                });
            }
            Phase::Failed(text) => {
                ui.add(Label::new(RichText::new(text.as_str()).strong()).wrap());
            }
            Phase::Shown { read, .. } => {
                let watching = self.active(ctx.runs).is_some() && read.watching;
                show_read(ui, read, watching);
            }
        }
    }

    /// The consent (every run; no "don't ask again"): the read goes only
    /// from "Run as root", and the consent is used once.
    fn consent_ui(&mut self, egui_ctx: &egui::Context, ctx: &KeystoreCtx, out: &mut Vec<Command>) {
        let question = self.question();
        let mut close = false;
        let mut run = false;
        let response =
            Modal::new(Id::unique(("keystore-consent", ctx.device))).show(egui_ctx, |ui| {
                ui.set_width(460.0);
                ui.heading("Read the keystore as root?");
                ui.add_space(4.0);
                ui.add(Label::new(question.as_str()).wrap());
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(CONSENT_RUN).clicked() {
                        run = true;
                        close = true;
                    }
                    if primary_button(ui, true, CANCEL_LABEL).clicked() {
                        close = true;
                    }
                });
            });
        if run {
            self.start(ctx, out);
        }
        if close || response.should_close() {
            self.consent = false;
        }
    }

    /// Sends the read the user consented to.
    pub fn start(&mut self, ctx: &KeystoreCtx, out: &mut Vec<Command>) {
        out.push(Command::Frida(FridaCommand::ReadKeystore {
            device: ctx.device.to_owned(),
            package: self.package.clone(),
            watch_use: self.watch_use,
        }));
        self.phase = Phase::Waiting {
            since: ctx.now,
            before: ctx
                .runs
                .iter()
                .filter(|r| r.kind == RunKind::Inspect(Inspect::Keystore))
                .map(|r| r.run)
                .collect(),
            run: None,
            ended: None,
        };
        self.last_pull = None;
    }
}

/// The result: counts, what was left out, the entries and the key uses.
fn show_read(ui: &mut Ui, read: &KeystoreRead, watching: bool) {
    let n = read.entries.len();
    ui.horizontal_wrapped(|ui| {
        let text = if read.listed {
            format!("{n} {}", if n == 1 { "entry" } else { "entries" })
        } else {
            "Listing…".to_owned()
        };
        ui.label(RichText::new(text).strong());
        if n > 0 && ui.button(COPY_MARKDOWN).clicked() {
            ui.ctx().copy_text(keys_markdown(&read.entries));
        }
    });
    for line in read.partial.iter().chain(&read.notes) {
        super::menu::small_note(ui, line);
    }
    for e in &read.entries {
        CollapsingHeader::new(entry_heading(e))
            .id_salt(("keystore-entry", &e.alias))
            .default_open(false)
            .show(ui, |ui| {
                Grid::new(("keystore-attrs", &e.alias))
                    .num_columns(2)
                    .spacing([12.0, 2.0])
                    .show(ui, |ui| {
                        for (label, value) in &e.attrs {
                            muted(ui, label.as_str());
                            ui.add(Label::new(value.as_str()).wrap());
                            ui.end_row();
                        }
                        for (i, c) in e.chain.iter().enumerate() {
                            muted(ui, format!("Certificate {}", i + 1));
                            ui.add(
                                Label::new(format!(
                                    "Subject: {}\nIssuer: {}\nNot after: {}",
                                    c.subject, c.issuer, c.not_after
                                ))
                                .wrap(),
                            );
                            ui.end_row();
                        }
                    });
            });
    }
    if read.watching {
        ui.add_space(4.0);
        ui.label(RichText::new("Key use").strong());
        if watching {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Watching…");
            });
        }
        if read.uses.is_empty() {
            muted(ui, "No key use yet.");
        }
        for u in read.uses.iter().rev().take(USES_SHOWN) {
            ui.add(Label::new(RichText::new(use_row(u)).monospace().small()).wrap());
        }
        if read.uses.len() > USES_SHOWN {
            super::menu::small_note(
                ui,
                &format!(
                    "The newest {USES_SHOWN} of {} uses are shown.",
                    read.uses.len()
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::{CertSummary, UNKNOWN_ALIAS};

    const DEV: &str = "dev_1";
    const PKG: &str = "com.example.app";

    fn run_view(run: u64, state: FridaRunState) -> RunView {
        RunView {
            run: RunId(run),
            package: PKG.into(),
            kind: RunKind::Inspect(Inspect::Keystore),
            started: aemu_core::OffsetDateTime::UNIX_EPOCH,
            spawned: None,
            ended: None,
            state,
            ready_parts: vec![],
            hooked: vec![],
            missing: vec![],
            hits: 0,
            events: 0,
            dropped: 0,
            too_long: 0,
            errors: 0,
            output_lines: 0,
        }
    }

    fn ctx<'a>(runs: &'a [RunView], now: f64) -> KeystoreCtx<'a> {
        KeystoreCtx {
            device: DEV,
            frida: Ok(()),
            runs,
            now,
        }
    }

    fn read(watching: bool) -> KeystoreRead {
        KeystoreRead {
            package: PKG.into(),
            listed: true,
            watching,
            entries: vec![KeyEntry {
                alias: "my-aes".into(),
                kind: "Secret key".into(),
                attrs: vec![("Algorithm".into(), "AES".into())],
                chain: vec![CertSummary {
                    subject: "CN=a".into(),
                    issuer: "CN=b".into(),
                    not_after: "2100-01-01 00:00 UTC".into(),
                }],
            }],
            uses: vec![KeyUse {
                at_ms: 0,
                op: "encrypt".into(),
                transformation: "AES/GCM/NoPadding".into(),
                alias: UNKNOWN_ALIAS.into(),
            }],
            ..KeystoreRead::default()
        }
    }

    #[test]
    fn read_sends_the_consented_command_and_follows_its_run() {
        let mut v = KeystoreView::new(PKG);
        v.watch_use = true;
        assert!(v.question().contains("keeps watching which keys"));
        let mut out = Vec::new();
        v.start(&ctx(&[], 0.0), &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Frida(FridaCommand::ReadKeystore { device, package, watch_use: true })]
                if device == DEV && package == PKG
        ));
        // Another read waits for this one.
        assert_eq!(v.read_reason(&ctx(&[], 1.0)), Some(RUNS_REASON));
        let runs = [run_view(7, FridaRunState::Running)];
        v.follow(&runs, 1.0);
        assert_eq!(v.run(), Some(RunId(7)));
        // Another app's result, or another run's, is not taken.
        let mut other = read(true);
        other.package = "com.other".into();
        v.result_ready(RunId(7), Some(other));
        assert!(v.shown().is_none());
        v.result_ready(RunId(8), Some(read(true)));
        assert!(v.shown().is_none());
        v.result_ready(RunId(7), Some(read(true)));
        assert_eq!(v.shown().unwrap().entries.len(), 1);
        // A watch's later results replace it.
        let mut more = read(true);
        more.uses.push(more.uses[0].clone());
        v.result_ready(RunId(7), Some(more));
        assert_eq!(v.shown().unwrap().uses.len(), 2);
    }

    #[test]
    fn attach_failure_shows_its_reason() {
        let mut v = KeystoreView::new(PKG);
        v.start(&ctx(&[], 0.0), &mut Vec::new());
        let failed = KeystoreRead {
            package: PKG.into(),
            not_started: Some("Frida couldn't start: unable to attach".into()),
            ..KeystoreRead::default()
        };
        v.result_ready(RunId(3), Some(failed));
        assert_eq!(
            v.failure(),
            Some("The read didn't start: Frida couldn't start: unable to attach")
        );
        // A read that never shows in the run list says so.
        let mut v = KeystoreView::new(PKG);
        v.start(&ctx(&[], 0.0), &mut Vec::new());
        v.follow(&[], START_WAIT + 1.0);
        assert!(v.failure().unwrap().starts_with("The read didn't start"));
        // One that ended without a result too.
        let mut v = KeystoreView::new(PKG);
        v.start(&ctx(&[], 0.0), &mut Vec::new());
        let runs = [run_view(4, FridaRunState::Ended("Stopped".into()))];
        v.follow(&runs, 1.0);
        v.follow(&runs, 1.0 + RESULT_WAIT + 0.5);
        assert_eq!(
            v.failure(),
            Some("The read ended without a result: Stopped.")
        );
    }

    #[test]
    fn section_adopts_the_apps_active_keystore_run() {
        // Fix round 1: a watch left running when the detail view closed is
        // taken up again when the section opens: shown, pulled and
        // stoppable, with "Read keys" off while it runs.
        let mut other = run_view(9, FridaRunState::Running);
        other.package = "com.other".into();
        let mut classes = run_view(8, FridaRunState::Running);
        classes.kind = RunKind::Inspect(Inspect::Classes);
        let runs = [other, classes, run_view(7, FridaRunState::Running)];
        let mut v = KeystoreView::new(PKG);
        assert_eq!(v.read_reason(&ctx(&runs, 0.0)), Some(RUNS_REASON));
        v.follow(&runs, 0.0);
        assert_eq!(v.run(), Some(RunId(7)));
        assert_eq!(v.active(&runs), Some(RunId(7)));
        // Its result is asked for at once, then at most once a second.
        assert_eq!(v.take_pull(0.0), Some(RunId(7)));
        assert_eq!(v.take_pull(0.5), None);
        assert_eq!(v.take_pull(1.5), Some(RunId(7)));
        v.result_ready(RunId(7), Some(read(true)));
        assert!(v.shown().is_some());
        assert_eq!(v.take_pull(9.0), None, "shown: updates come by event");
        // Stop is offered and sends the run's stop.
        let ctx_e = egui::Context::default();
        let mut out = Vec::new();
        let mut o = ctx_e.run_ui(egui::RawInput::default(), |ui| {
            v.body(ui, &ctx(&runs, 2.0), &mut out);
        });
        o.textures_delta.clear();
        assert!(v.stop_offered(&ctx(&runs, 2.0)));
        // An ended run is not taken up.
        let ended = [run_view(5, FridaRunState::Ended("Stopped".into()))];
        let mut v = KeystoreView::new(PKG);
        v.follow(&ended, 0.0);
        assert_eq!(v.run(), None);
        assert_eq!(v.read_reason(&ctx(&ended, 0.0)), None);
    }

    #[test]
    fn frida_reason_is_said() {
        let v = KeystoreView::new(PKG);
        let c = KeystoreCtx {
            device: DEV,
            frida: Err("Download Frida first"),
            runs: &[],
            now: 0.0,
        };
        assert_eq!(v.read_reason(&c), Some("Download Frida first"));
        assert_eq!(v.read_reason(&ctx(&[], 0.0)), None);
    }

    #[test]
    fn rows_are_plain_with_a_24_hour_time() {
        let r = read(true);
        assert_eq!(entry_heading(&r.entries[0]), "my-aes · Secret key");
        let row = use_row(&r.uses[0]);
        assert!(
            row.ends_with("  encrypt  AES/GCM/NoPadding  unknown alias"),
            "{row}"
        );
        let clock = row.split_whitespace().next().unwrap();
        assert_eq!(clock.len(), "HH:MM:SS.mmm".len());
        assert!(!row.contains("AM") && !row.contains("PM"));
    }

    #[test]
    fn section_draws_in_every_state() {
        let ctx_e = egui::Context::default();
        let runs = [run_view(7, FridaRunState::Running)];
        let mut v = KeystoreView::new(PKG);
        for step in 0..4 {
            let mut out = Vec::new();
            let mut o = ctx_e.run_ui(egui::RawInput::default(), |ui| {
                v.ui(ui, &ctx(&runs, step as f64), &mut out);
            });
            o.textures_delta.clear();
            match step {
                0 => v.start(&ctx(&[], 0.0), &mut Vec::new()),
                1 => v.result_ready(RunId(7), Some(read(true))),
                _ => {}
            }
        }
        assert!(v.shown().is_some());
    }
}
