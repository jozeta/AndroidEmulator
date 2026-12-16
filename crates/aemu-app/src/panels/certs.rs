//! The Traffic tab's **Certificate** section: which identity the device
//! uses, whether it trusts it, and the ways to make it: Install or Re-apply
//! on a Research device, the guided user-CA install on a Play Store device,
//! and Verify through the device's browser; on Research devices also
//! Forget HSTS in Chrome. Also the warning line over the traffic table while
//! the proxy is on and the device doesn't trust it.
//!
//! Everything shown comes from core events (`DeviceCert`, `CertFailed`,
//! `Identities`), cached here; nothing is read from disk or the keystore
//! while drawing. Texts from the core are made plain by `sanitize_line`.

use crate::widgets::{self, MessageKind, muted, truncate};
use aemu_core::{
    CHROME_HSTS_NEEDS_ROOT, CertCommand, CertCurrency, CertStatus, Command, DeviceKind,
    IdentityStatus, IdentityView, ProxyCommand, TrustStore, UserError, sanitize_line,
};
use egui::{Label, RichText, Ui};

/// The warning over the traffic table while the proxy is on and the device
/// doesn't trust the proxy's certificate.
pub const UNTRUSTED_WARNING: &str = "Apps and the browser will show certificate errors until this device trusts the proxy's certificate.";
/// Research devices: install the certificate as a system CA.
pub const INSTALL_LABEL: &str = "Install certificate";
/// Research devices that already trust it: install it again.
pub const REAPPLY_LABEL: &str = "Re-apply";
/// Play Store devices: the guided user-CA install.
pub const GUIDE_LABEL: &str = "Install guide";
pub const VERIFY_LABEL: &str = "Verify";
/// After an install that worked: Chrome keeps its trust decisions.
pub const RESTART_NOTE: &str = "Restart the browser or app to pick up the new certificate.";
/// Research devices: withdraw the choice that Install (or the proxy) made.
pub const STOP_LABEL: &str = "Stop trusting on this device";
/// The question before Stop trusting.
pub const STOP_CONFIRM: &str = "Stop trusting the proxy's certificate on this device? It is removed now and not installed again after a restart. Turning the proxy on installs it again.";
pub const STOP_YES: &str = "Stop trusting";
/// After Stop trusting on a running device.
pub const STOPPED_NOTE: &str =
    "This device no longer trusts the proxy's certificate and won't get it again after a restart.";
/// After Stop trusting on a stopped device (it holds no certificate while
/// stopped: the install lasts until the device stops).
pub const STOPPED_OFF_NOTE: &str =
    "This device won't get the proxy's certificate again when it starts.";
/// Install and Re-apply on a Research device: the choice is kept.
const INSTALL_HOVER: &str = "Installs the certificate as a system CA for apps and as a user CA for Chrome (Chrome uses its own root store and honours only CAs the user added, so Android shows \"Network may be monitored\"), now and again after every restart of this device, until you choose Stop trusting on this device. Chrome is restarted when its copy changes";
const STOP_HOVER: &str = "Remove the proxy's certificate from this device (the system CA and the user CA for Chrome) and don't install it again after a restart";
/// Verify needs the proxy (it watches for the check page).
pub const VERIFY_NEEDS_PROXY: &str = "Turn the proxy on to verify";
pub const CERT_NOT_RUNNING: &str = "Start the device first";
pub const CERT_BUSY: &str = "Wait for the certificate action under way";
/// Apps targeting Android 17 (API 37) need Certificate Transparency.
pub const CT_NOTE: &str =
    "Apps that target Android 17 require Certificate Transparency and won't accept this CA.";
/// The guided user-CA install on a Play Store device, after the app copied
/// the certificate into Download and opened the security settings.
pub const PLAY_GUIDE_STEPS: [&str; 7] = [
    "On the device, Settings is open at its security page. Choose Security & privacy if it isn't open yet.",
    "Open More security & privacy, then Encryption & credentials.",
    "Choose Install a certificate, then CA certificate.",
    "Read Android's warning and choose Install anyway.",
    "If the device asks for a screen lock, set one: Android needs it to install a certificate.",
    "In Download, choose the file whose name starts with AndroidEmulator-CA.",
    "Back here, turn the proxy on if it is off and press Verify.",
];
/// What a user CA can and can't do, said plainly.
pub const PLAY_HONEST_NOTE: &str = "A Play Store device can only trust this certificate as a user CA. Chrome trusts it, and so do apps built to trust user CAs (debug builds, or a network security config that allows them); most other apps don't and will refuse the proxy. Use a Research device to see their traffic.";
/// Before the first status from the core.
const NOT_CHECKED: &str = "Not checked yet";
/// Next to the busy spinner.
const INSTALLING: &str = "Installing the certificate…";
const VERIFYING: &str = "Opening the check page in the device's browser…";
const GUIDING: &str = "Copying the certificate to the device and opening Settings…";
const WITHDRAWING: &str = "Removing the certificate from the device…";
/// Research devices: stop Chrome and remove the HSTS list it learned.
pub const FORGET_HSTS_LABEL: &str = "Forget HSTS in Chrome…";
/// The question before Forget HSTS in Chrome.
pub const FORGET_HSTS_CONFIRM: &str = "Forget HSTS in Chrome? Chrome is stopped and forgets which sites told it to use HTTPS only. Sites built into Chrome's preload list stay HTTPS-only.";
pub const FORGET_HSTS_YES: &str = "Forget HSTS";
pub const FORGET_HSTS_BUSY: &str = "Wait for Chrome to forget its HSTS list";
const FORGET_HSTS_HOVER: &str =
    "Stop Chrome and remove the list of sites that told it to use HTTPS only";
const FORGETTING: &str = "Stopping Chrome and removing its HSTS list…";
/// Characters of a core text shown.
const TEXT_CHARS: usize = 500;

/// How a status reads: its colour (never the only cue: the text says it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good,
    Caution,
    Bad,
    Neutral,
}

/// The dot colour of a tone.
pub fn tone_dot(p: &crate::theme::Palette, tone: Tone) -> egui::Color32 {
    match tone {
        Tone::Good => p.ok,
        Tone::Caution => p.warn,
        Tone::Bad => p.bad,
        Tone::Neutral => p.muted,
    }
}

/// The readable text colour of a tone, for a status said in words.
pub fn tone_text(p: &crate::theme::Palette, tone: Tone) -> egui::Color32 {
    match tone {
        Tone::Good => p.ok_text,
        Tone::Caution => p.warn_text,
        Tone::Bad => p.bad_text,
        Tone::Neutral => p.muted,
    }
}

/// A core text as one plain, cut line.
fn plain(text: &str) -> String {
    sanitize_line(&truncate(text, TEXT_CHARS), false)
}

/// The status line of a device's certificate.
pub fn status_text(
    status: &CertStatus,
    currency: &CertCurrency,
    kind: DeviceKind,
    api: u32,
) -> (String, Tone) {
    let again = match kind {
        DeviceKind::Research => "re-apply",
        DeviceKind::PlayStore => "install the current one",
    };
    match (status, currency) {
        (CertStatus::Trusted(_), CertCurrency::Revoked) => {
            ("Revoked certificate still present".to_string(), Tone::Bad)
        }
        (CertStatus::Trusted(_), CertCurrency::Rotated) => {
            (format!("Trusted, but rotated: {again}"), Tone::Caution)
        }
        (CertStatus::Trusted(_), CertCurrency::Foreign) => (
            format!("Trusted, but not this app's current certificate: {again}"),
            Tone::Caution,
        ),
        // A Research device gets the system CA (apps) and a user CA
        // (Chrome, which ignores the system store); a Play Store device only
        // the user CA the user installed.
        (CertStatus::Trusted(TrustStore::SystemAndUser), CertCurrency::Current) => (
            "Trusted by apps and Chrome".to_string(),
            // Apps that target Android 17 want Certificate Transparency.
            if api >= 37 { Tone::Caution } else { Tone::Good },
        ),
        (CertStatus::Trusted(TrustStore::System), CertCurrency::Current) => match kind {
            DeviceKind::Research => (
                "Trusted by apps; Chrome doesn't trust it yet".to_string(),
                Tone::Caution,
            ),
            DeviceKind::PlayStore => (
                "Trusted as a system CA".to_string(),
                if api >= 37 { Tone::Caution } else { Tone::Good },
            ),
        },
        (CertStatus::Trusted(TrustStore::User), CertCurrency::Current) => match kind {
            DeviceKind::Research => ("Trusted by Chrome only".to_string(), Tone::Caution),
            DeviceKind::PlayStore => (
                "Trusted as a user CA by the browser".to_string(),
                Tone::Good,
            ),
        },
        (CertStatus::NotTrusted, _) => ("Not trusted".to_string(), Tone::Bad),
        (CertStatus::Unknown(why), _) => {
            let why = plain(why);
            let text = if why.trim().is_empty() {
                NOT_CHECKED.to_string()
            } else {
                why
            };
            (text, Tone::Neutral)
        }
    }
}

/// Whether the device trusts the certificate the proxy signs with.
fn is_trusted(s: &DeviceCertView) -> bool {
    matches!(s.status, CertStatus::Trusted(_)) && s.currency == CertCurrency::Current
}

/// What the core last said about a device's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertView {
    pub status: CertStatus,
    pub currency: CertCurrency,
    pub identity: Option<String>,
    /// A note from the core, plain text.
    pub detail: Option<String>,
}

/// The device facts the section needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceFacts {
    pub kind: DeviceKind,
    pub api: u32,
    pub running: bool,
    pub proxy_on: bool,
}

/// The certificate action under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Install,
    Verify,
    Guide,
    /// Stop trusting on a running device.
    Withdraw,
}

/// The main action's hover text.
fn primary_hover(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::PlayStore => {
            "Copy the certificate to the device's Download folder, open Settings and show the steps"
        }
        DeviceKind::Research => INSTALL_HOVER,
    }
}

/// Whether Install, Re-apply or the guide can be used.
fn action_availability(running: bool, busy: bool) -> Result<(), &'static str> {
    if !running {
        Err(CERT_NOT_RUNNING)
    } else if busy {
        Err(CERT_BUSY)
    } else {
        Ok(())
    }
}

/// Whether Verify can be used.
pub fn verify_availability(running: bool, proxy_on: bool, busy: bool) -> Result<(), &'static str> {
    action_availability(running, busy)?;
    if proxy_on {
        Ok(())
    } else {
        Err(VERIFY_NEEDS_PROXY)
    }
}

/// Whether Forget HSTS in Chrome can be used: Research devices (root)
/// that run, one at a time.
pub fn forget_hsts_availability(
    kind: DeviceKind,
    running: bool,
    forgetting: bool,
) -> Result<(), &'static str> {
    if kind != DeviceKind::Research {
        Err(CHROME_HSTS_NEEDS_ROOT)
    } else if !running {
        Err(CERT_NOT_RUNNING)
    } else if forgetting {
        Err(FORGET_HSTS_BUSY)
    } else {
        Ok(())
    }
}

/// A core error as one plain line (title and next step).
fn error_line(e: &UserError) -> String {
    if e.next_step.is_empty() {
        plain(&e.title)
    } else {
        plain(&format!("{} {}", e.title, e.next_step))
    }
}

/// The section's state, from core events.
#[derive(Debug, Default)]
pub struct CertSection {
    /// The section is expanded.
    pub open: bool,
    pub status: Option<DeviceCertView>,
    pub identities: Vec<IdentityView>,
    busy: Option<Busy>,
    /// Why the last action failed, plain text.
    error: Option<String>,
    /// Said after an install that worked.
    note: Option<&'static str>,
    /// The Play Store guide's steps are shown.
    guide: bool,
    /// The warning showed in the last pass (the section opens when it
    /// appears, not again while it stays).
    warned: bool,
    /// Stop trusting was pressed: the question shows.
    confirm_stop: bool,
    /// Forget HSTS in Chrome was pressed: the question shows.
    confirm_forget: bool,
    /// Forget HSTS in Chrome is under way.
    forgetting: bool,
    /// Its last outcome: worked, and the text (plain).
    forgot: Option<(bool, String)>,
}

impl CertSection {
    /// The core's `DeviceCert` for this device: ends the action under way.
    pub fn set_status(&mut self, mut status: DeviceCertView) {
        status.detail = status.detail.as_deref().map(plain);
        let was = self.busy.take();
        if was == Some(Busy::Install) && is_trusted(&status) {
            self.note = Some(RESTART_NOTE);
        }
        if was == Some(Busy::Withdraw) {
            self.note = Some(STOPPED_NOTE);
        }
        self.status = Some(status);
    }

    /// The core's `CertFailed` for this device (as text).
    pub fn failed(&mut self, text: String) {
        self.busy = None;
        self.note = None;
        self.error = Some(plain(&text));
    }

    /// Whether the warning over the table shows.
    pub fn warning(&self, proxy_on: bool) -> bool {
        proxy_on && !self.status.as_ref().is_some_and(is_trusted)
    }

    /// Opens the section when the warning appears.
    pub fn sync_open(&mut self, proxy_on: bool) {
        let warn = self.warning(proxy_on);
        if warn && !self.warned {
            self.open = true;
        }
        self.warned = warn;
    }

    /// The device stopped: nothing is under way any more.
    pub fn device_stopped(&mut self) {
        self.busy = None;
        self.forgetting = false;
        self.confirm_forget = false;
    }

    /// The core's answer to Forget HSTS in Chrome for this device.
    pub fn chrome_hsts(&mut self, result: Result<String, UserError>) {
        self.forgetting = false;
        self.forgot = Some(match result {
            Ok(text) => (true, plain(&text)),
            Err(e) => (false, error_line(&e)),
        });
    }

    /// Forget HSTS in Chrome, behind a question (off with the reason on a
    /// Play Store device or a stopped one), and its outcome.
    fn forget_hsts(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        let available = forget_hsts_availability(d.kind, d.running, self.forgetting);
        if available.is_err() {
            self.confirm_forget = false;
        }
        if !self.confirm_forget {
            if button(ui, FORGET_HSTS_LABEL, FORGET_HSTS_HOVER, available) {
                self.confirm_forget = true;
            }
        } else {
            let mut answer = None;
            ui.horizontal_wrapped(|ui| {
                ui.add(Label::new(FORGET_HSTS_CONFIRM).wrap());
                if ui.button(FORGET_HSTS_YES).clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
            match answer {
                Some(true) => {
                    self.confirm_forget = false;
                    self.forgetting = true;
                    self.forgot = None;
                    out.push(Command::Proxy(ProxyCommand::ForgetChromeHsts {
                        device: id.to_string(),
                    }));
                }
                Some(false) => self.confirm_forget = false,
                None => {}
            }
        }
        let p = crate::theme::palette_of(ui);
        if self.forgetting {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, FORGETTING);
            });
        } else if let Some((ok, text)) = &self.forgot {
            let color = if *ok { p.ok_text } else { p.bad_text };
            ui.add(Label::new(RichText::new(text.as_str()).color(color)).wrap());
        }
    }

    /// Stop trusting (Research devices), behind a question. A running
    /// device shows the spinner until its new status; a stopped one has no
    /// certificate to remove, so the note shows at once.
    fn stop_trusting(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        if !self.confirm_stop {
            let available = if self.busy.is_some() {
                Err(CERT_BUSY)
            } else {
                Ok(())
            };
            if button(ui, STOP_LABEL, STOP_HOVER, available) {
                self.confirm_stop = true;
            }
            return;
        }
        let mut answer = None;
        ui.horizontal_wrapped(|ui| {
            ui.add(Label::new(STOP_CONFIRM).wrap());
            if ui.button(STOP_YES).clicked() {
                answer = Some(true);
            }
            if ui.button("Cancel").clicked() {
                answer = Some(false);
            }
        });
        match answer {
            Some(true) => {
                self.confirm_stop = false;
                let command = CertCommand::StopTrusting(id.to_string());
                if d.running {
                    self.start(Busy::Withdraw, command, out);
                } else {
                    self.error = None;
                    self.note = Some(STOPPED_OFF_NOTE);
                    out.push(Command::Certs(command));
                }
            }
            Some(false) => self.confirm_stop = false,
            None => {}
        }
    }

    /// The identity device `id` chose itself (`None`: the default).
    fn own_identity(&self, id: &str) -> Option<&IdentityView> {
        self.identities
            .iter()
            .find(|i| i.devices.iter().any(|d| d == id))
    }

    /// Gives device `id` its own identity, or the default (`None`).
    pub fn choose(&mut self, id: &str, identity: Option<&str>, out: &mut Vec<Command>) {
        out.push(Command::Certs(CertCommand::AssignDevice {
            device: id.to_string(),
            identity: identity.map(str::to_string),
        }));
    }

    fn start(&mut self, busy: Busy, command: CertCommand, out: &mut Vec<Command>) {
        self.busy = Some(busy);
        self.error = None;
        self.note = None;
        if busy == Busy::Guide {
            self.guide = true;
        }
        out.push(Command::Certs(command));
    }

    /// The device's main action: its label, what is under way and the command.
    fn primary(&self, id: &str, kind: DeviceKind) -> (&'static str, Busy, CertCommand) {
        match kind {
            DeviceKind::PlayStore => (
                GUIDE_LABEL,
                Busy::Guide,
                CertCommand::PlayGuide(id.to_string()),
            ),
            DeviceKind::Research => {
                let system = self.status.as_ref().is_some_and(|s| {
                    matches!(
                        s.status,
                        CertStatus::Trusted(TrustStore::System | TrustStore::SystemAndUser)
                    )
                });
                let label = if system { REAPPLY_LABEL } else { INSTALL_LABEL };
                (label, Busy::Install, CertCommand::Install(id.to_string()))
            }
        }
    }

    /// The main action's button (Install certificate, Re-apply or Install
    /// guide).
    fn primary_button(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        let (label, busy, command) = self.primary(id, d.kind);
        let available = action_availability(d.running, self.busy.is_some());
        if button(ui, label, primary_hover(d.kind), available) {
            self.start(busy, command, out);
        }
    }

    /// The spinner of the action under way, the error and the note.
    fn outcome(&self, ui: &mut Ui) {
        let p = crate::theme::palette_of(ui);
        if let Some(busy) = self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(
                    ui,
                    match busy {
                        Busy::Install => INSTALLING,
                        Busy::Verify => VERIFYING,
                        Busy::Guide => GUIDING,
                        Busy::Withdraw => WITHDRAWING,
                    },
                );
            });
        }
        if let Some(e) = &self.error {
            ui.add(Label::new(RichText::new(e.as_str()).color(p.bad_text)).wrap());
        }
        if let Some(note) = self.note {
            ui.add(Label::new(RichText::new(note).color(p.ok_text)).wrap());
        }
    }

    /// The warning line over the table, with the way to fix it; after an
    /// install that worked, the restart note in its place (dismissible).
    pub fn warning_line(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        self.sync_open(d.proxy_on);
        if !self.warning(d.proxy_on) {
            if let Some(note) = self.note {
                let buttons = widgets::StripButtons {
                    dismiss: true,
                    ..Default::default()
                };
                if widgets::strip(ui, note, "", MessageKind::Info, buttons).dismissed {
                    self.note = None;
                }
                ui.add_space(4.0);
            }
            return;
        }
        let p = crate::theme::palette_of(ui);
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.warn))
            .corner_radius(crate::theme::card_radius())
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(Label::new(RichText::new(UNTRUSTED_WARNING).color(p.warn_text)).wrap());
                ui.horizontal_wrapped(|ui| self.primary_button(ui, id, d, out));
                self.outcome(ui);
            });
        ui.add_space(4.0);
    }

    /// The status the section's header shows, and its tone.
    pub fn header_status(&self, d: DeviceFacts) -> (String, Tone) {
        self.status.as_ref().map_or_else(
            || (NOT_CHECKED.to_string(), Tone::Neutral),
            |s| status_text(&s.status, &s.currency, d.kind, d.api),
        )
    }

    /// The section on its own: its header, and when open its body (the
    /// Traffic tab draws the header in its footer instead).
    #[cfg(test)]
    pub fn section(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        let (text, _) = self.header_status(d);
        ui.horizontal(|ui| {
            let open = self.open;
            let mut toggle = super::table::disclosure(ui, open);
            toggle |= ui
                .add(Label::new(RichText::new("Certificate").strong()).sense(egui::Sense::click()))
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .clicked();
            if !open {
                ui.add(Label::new(RichText::new(text.as_str()).color(p.muted)).truncate());
            }
            if toggle {
                self.open = !open;
            }
        });
        if self.open {
            self.body(ui, id, d, out);
        }
    }

    /// The open section: which identity the device uses, what it trusts
    /// and the actions.
    pub fn body(&mut self, ui: &mut Ui, id: &str, d: DeviceFacts, out: &mut Vec<Command>) {
        let p = crate::theme::palette_of(ui);
        let (text, tone) = self.header_status(d);
        self.identity_row(ui, id, out);
        ui.horizontal(|ui| {
            widgets::status_dot(ui, tone_dot(&p, tone));
            ui.add(Label::new(text.as_str()).wrap());
        });
        if let Some(detail) = self.status.as_ref().and_then(|s| s.detail.clone()) {
            muted(ui, detail);
        }
        let busy = self.busy.is_some();
        let verify = verify_availability(d.running, d.proxy_on, busy);
        ui.horizontal_wrapped(|ui| {
            self.primary_button(ui, id, d, out);
            let hover =
                "Open a check page in the device's browser and see whether it trusts the proxy";
            if button(ui, VERIFY_LABEL, hover, verify) {
                self.start(Busy::Verify, CertCommand::Verify(id.to_string()), out);
            }
        });
        // Why a button is off, also without hovering (the spinner says
        // what is under way).
        if !busy && let Err(reason) = verify {
            muted(ui, reason);
        }
        if d.kind == DeviceKind::Research {
            self.stop_trusting(ui, id, d, out);
        }
        self.outcome(ui);
        self.forget_hsts(ui, id, d, out);
        if d.kind == DeviceKind::PlayStore {
            if self.guide {
                for (n, step) in PLAY_GUIDE_STEPS.iter().enumerate() {
                    ui.add(Label::new(format!("{}. {step}", n + 1)).wrap());
                }
            }
            muted(ui, PLAY_HONEST_NOTE);
        }
        if d.api >= 37 {
            ui.add(Label::new(RichText::new(CT_NOTE).color(p.warn_text)).wrap());
        }
    }

    /// Which identity the device uses: the default, or one of its own.
    fn identity_row(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let default_label = match self.identities.iter().find(|i| i.is_default) {
            Some(i) => format!("Default ({})", plain(&i.name)),
            None => "Default (none yet)".to_string(),
        };
        let own = self
            .own_identity(id)
            .map(|i| (i.id.clone(), plain(&i.name)));
        let selected = own
            .as_ref()
            .map_or_else(|| default_label.clone(), |(_, name)| name.clone());
        let choices: Vec<(String, String)> = self
            .identities
            .iter()
            .filter(|i| i.status == IdentityStatus::Active)
            .map(|i| (i.id.clone(), plain(&i.name)))
            .collect();
        let mut picked: Option<Option<String>> = None;
        ui.horizontal(|ui| {
            ui.label("Identity");
            egui::ComboBox::from_id_salt(("cert-identity", id))
                .selected_text(selected)
                .width(220.0)
                .show_ui(ui, |ui| {
                    if ui.selectable_label(own.is_none(), &default_label).clicked() {
                        picked = Some(None);
                    }
                    for (choice, name) in &choices {
                        let on = own.as_ref().is_some_and(|(o, _)| o == choice);
                        if ui.selectable_label(on, name).clicked() {
                            picked = Some(Some(choice.clone()));
                        }
                    }
                })
                .response
                .on_hover_text("The certificate identity the proxy signs with for this device");
        });
        if let Some(choice) = picked
            && choice != own.map(|(o, _)| o)
        {
            self.choose(id, choice.as_deref(), out);
        }
    }
}

/// A button with its hover text, or disabled with the reason on hover.
fn button(ui: &mut Ui, label: &str, hover: &str, available: Result<(), &'static str>) -> bool {
    let response = ui.add_enabled(available.is_ok(), egui::Button::new(label));
    match available {
        Ok(()) => response.on_hover_text(hover).clicked(),
        Err(reason) => {
            response.on_disabled_hover_text(reason);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::table::testing;
    use super::*;
    use aemu_core::{IdentityStatus, TrustStore};

    fn research(proxy_on: bool) -> DeviceFacts {
        DeviceFacts {
            kind: DeviceKind::Research,
            api: 36,
            running: true,
            proxy_on,
        }
    }

    fn play(proxy_on: bool) -> DeviceFacts {
        DeviceFacts {
            kind: DeviceKind::PlayStore,
            ..research(proxy_on)
        }
    }

    fn view(status: CertStatus, currency: CertCurrency) -> DeviceCertView {
        DeviceCertView {
            status,
            currency,
            identity: Some("0123456789abcdef".into()),
            detail: None,
        }
    }

    fn identity(id: &str, name: &str, default: bool) -> IdentityView {
        IdentityView {
            id: id.into(),
            name: name.into(),
            created: "2026-12-16".into(),
            expires: "2028-12-16".into(),
            fingerprint: "ab".repeat(32),
            status: IdentityStatus::Active,
            is_default: default,
            devices: vec![],
        }
    }

    /// One pass of the open section: its commands and the texts drawn.
    fn pass(
        ctx: &egui::Context,
        s: &mut CertSection,
        d: DeviceFacts,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let input = testing::input((900.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| s.section(ui, "d", d, &mut out));
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                _ => None,
            })
            .collect();
        (out, texts)
    }

    fn drawn(s: &mut CertSection, d: DeviceFacts) -> Vec<String> {
        let ctx = egui::Context::default();
        pass(&ctx, s, d, vec![]);
        pass(&ctx, s, d, vec![])
            .1
            .into_iter()
            .map(|t| t.0)
            .collect()
    }

    fn click(s: &mut CertSection, d: DeviceFacts, label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        pass(&ctx, s, d, vec![]);
        let (_, texts) = pass(&ctx, s, d, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = testing::click_at(at);
        let mut out = pass(&ctx, s, d, down).0;
        out.extend(pass(&ctx, s, d, up).0);
        out
    }

    fn opened() -> CertSection {
        CertSection {
            open: true,
            identities: vec![identity("0123456789abcdef", "Default", true)],
            ..CertSection::default()
        }
    }

    #[test]
    fn status_texts_cover_every_combination() {
        let statuses = [
            CertStatus::Trusted(TrustStore::SystemAndUser),
            CertStatus::Trusted(TrustStore::System),
            CertStatus::Trusted(TrustStore::User),
            CertStatus::NotTrusted,
            CertStatus::Unknown("Use Verify to check".into()),
        ];
        let currencies = [
            CertCurrency::Current,
            CertCurrency::Rotated,
            CertCurrency::Revoked,
            CertCurrency::Foreign,
        ];
        for s in &statuses {
            for c in &currencies {
                for kind in [DeviceKind::Research, DeviceKind::PlayStore] {
                    for api in [34, 36, 37] {
                        let (text, _) = status_text(s, c, kind, api);
                        assert!(!text.trim().is_empty(), "{s:?} {c:?} {kind:?} {api}");
                    }
                }
            }
        }
        let r = DeviceKind::Research;
        let sys = CertStatus::Trusted(TrustStore::SystemAndUser);
        assert_eq!(
            status_text(&sys, &CertCurrency::Current, r, 36),
            ("Trusted by apps and Chrome".to_string(), Tone::Good)
        );
        assert_eq!(
            status_text(
                &CertStatus::Trusted(TrustStore::User),
                &CertCurrency::Current,
                DeviceKind::PlayStore,
                36
            ),
            (
                "Trusted as a user CA by the browser".to_string(),
                Tone::Good
            )
        );
        assert_eq!(
            status_text(&CertStatus::NotTrusted, &CertCurrency::Current, r, 36),
            ("Not trusted".to_string(), Tone::Bad)
        );
        assert_eq!(
            status_text(&sys, &CertCurrency::Rotated, r, 36),
            ("Trusted, but rotated: re-apply".to_string(), Tone::Caution)
        );
        assert_eq!(
            status_text(&sys, &CertCurrency::Revoked, r, 36),
            ("Revoked certificate still present".to_string(), Tone::Bad)
        );
        // On Android 17 a system CA isn't enough for every app.
        assert_eq!(
            status_text(&sys, &CertCurrency::Current, r, 37).1,
            Tone::Caution
        );
        // Unknown says why, plainly.
        let (text, tone) = status_text(
            &CertStatus::Unknown("Use Verify\u{1b}[2J to check".into()),
            &CertCurrency::Current,
            DeviceKind::PlayStore,
            36,
        );
        assert!(
            text.contains("Use Verify") && !text.contains('\u{1b}'),
            "{text}"
        );
        assert_eq!(tone, Tone::Neutral);
    }

    #[test]
    fn status_system_only_says_chrome_doesnt_trust_it_yet() {
        let sys = CertStatus::Trusted(TrustStore::System);
        assert_eq!(
            status_text(&sys, &CertCurrency::Current, DeviceKind::Research, 36),
            (
                "Trusted by apps; Chrome doesn't trust it yet".to_string(),
                Tone::Caution
            )
        );
        // The action is Re-apply.
        let mut s = opened();
        s.set_status(view(sys, CertCurrency::Current));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == REAPPLY_LABEL), "{texts:?}");
        // User store only, on a Research device.
        assert_eq!(
            status_text(
                &CertStatus::Trusted(TrustStore::User),
                &CertCurrency::Current,
                DeviceKind::Research,
                36
            ),
            ("Trusted by Chrome only".to_string(), Tone::Caution)
        );
    }

    #[test]
    fn status_both_says_trusted_by_apps_and_chrome() {
        let both = CertStatus::Trusted(TrustStore::SystemAndUser);
        assert_eq!(
            status_text(&both, &CertCurrency::Current, DeviceKind::Research, 36),
            ("Trusted by apps and Chrome".to_string(), Tone::Good)
        );
        // Android 17 apps want Certificate Transparency.
        assert_eq!(
            status_text(&both, &CertCurrency::Current, DeviceKind::Research, 37).1,
            Tone::Caution
        );
        let mut s = opened();
        s.set_status(view(both, CertCurrency::Current));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == REAPPLY_LABEL), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Trusted by apps and Chrome"));
        // The hover says why Chrome needs the user copy.
        assert!(INSTALL_HOVER.contains("Chrome"), "{INSTALL_HOVER}");
        assert!(INSTALL_HOVER.contains("Network may be monitored"));
    }

    #[test]
    fn research_section_offers_reapply_and_play_offers_the_guide() {
        // Research, trusted: Re-apply, no guide.
        let mut s = opened();
        s.set_status(view(
            CertStatus::Trusted(TrustStore::SystemAndUser),
            CertCurrency::Current,
        ));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == REAPPLY_LABEL), "{texts:?}");
        assert!(!texts.iter().any(|t| t == GUIDE_LABEL || t == INSTALL_LABEL));
        assert!(texts.iter().any(|t| t == "Trusted by apps and Chrome"));
        let out = click(&mut s, research(true), REAPPLY_LABEL);
        assert!(matches!(
            out.as_slice(),
            [Command::Certs(CertCommand::Install(d))] if d == "d"
        ));
        // Research, not trusted: Install certificate.
        let mut s = opened();
        s.set_status(view(CertStatus::NotTrusted, CertCurrency::Current));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == INSTALL_LABEL), "{texts:?}");
        // Play Store: the guide and the honest note, never an install.
        let mut s = opened();
        s.set_status(view(
            CertStatus::Unknown("Use Verify to check".into()),
            CertCurrency::Current,
        ));
        let texts = drawn(&mut s, play(true));
        assert!(texts.iter().any(|t| t == GUIDE_LABEL), "{texts:?}");
        assert!(texts.iter().any(|t| t == PLAY_HONEST_NOTE));
        assert!(
            !texts
                .iter()
                .any(|t| t == INSTALL_LABEL || t == REAPPLY_LABEL)
        );
        assert!(!texts.iter().any(|t| t.contains(PLAY_GUIDE_STEPS[0])));
        let out = click(&mut s, play(true), GUIDE_LABEL);
        assert!(matches!(
            out.as_slice(),
            [Command::Certs(CertCommand::PlayGuide(d))] if d == "d"
        ));
        // Then the numbered steps.
        let texts = drawn(&mut s, play(true));
        for (n, step) in PLAY_GUIDE_STEPS.iter().enumerate() {
            let line = format!("{}. {step}", n + 1);
            assert!(texts.contains(&line), "{line} in {texts:?}");
        }
        // The steps are real text.
        assert!(PLAY_GUIDE_STEPS.iter().all(|s| s.len() > 10));
        assert!(PLAY_HONEST_NOTE.len() > 40);
    }

    #[test]
    fn ct_note_only_on_api_37_and_newer() {
        let mut s = opened();
        s.set_status(view(
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Current,
        ));
        let texts = drawn(&mut s, research(true));
        assert!(!texts.iter().any(|t| t == CT_NOTE), "{texts:?}");
        for api in [37, 38] {
            let d = DeviceFacts {
                api,
                ..research(true)
            };
            let texts = drawn(&mut s, d);
            assert!(texts.iter().any(|t| t == CT_NOTE), "{api}: {texts:?}");
        }
    }

    #[test]
    fn verify_button_disabled_without_proxy_with_reason() {
        assert_eq!(
            verify_availability(true, false, false),
            Err(VERIFY_NEEDS_PROXY)
        );
        assert_eq!(
            verify_availability(false, false, false),
            Err(CERT_NOT_RUNNING)
        );
        assert_eq!(verify_availability(true, true, true), Err(CERT_BUSY));
        assert_eq!(verify_availability(true, true, false), Ok(()));
        // The reason is a visible line too, not only on hover.
        let mut s = opened();
        s.set_status(view(CertStatus::NotTrusted, CertCurrency::Current));
        let texts = drawn(&mut s, research(false));
        assert!(texts.iter().any(|t| t == VERIFY_NEEDS_PROXY), "{texts:?}");
        // A click on the disabled button sends nothing.
        assert!(click(&mut s, research(false), VERIFY_LABEL).is_empty());
        let out = click(&mut s, research(true), VERIFY_LABEL);
        assert!(matches!(
            out.as_slice(),
            [Command::Certs(CertCommand::Verify(d))] if d == "d"
        ));
    }

    #[test]
    fn certs_install_shows_progress_then_the_result_or_the_error() {
        let mut s = opened();
        s.set_status(view(CertStatus::NotTrusted, CertCurrency::Current));
        let out = click(&mut s, research(true), INSTALL_LABEL);
        assert_eq!(out.len(), 1);
        // While it runs the button is off with the reason.
        let ctx = egui::Context::default();
        pass(&ctx, &mut s, research(true), vec![]);
        assert!(click(&mut s, research(true), INSTALL_LABEL).is_empty());
        // A failure shows where the button is, as plain text.
        s.failed("Couldn't bind the certificate folder into zygote64\u{7}".into());
        let texts = drawn(&mut s, research(true));
        assert!(
            texts.iter().any(|t| t
                .starts_with("Couldn't bind the certificate folder into zygote64")
                && !t.contains('\u{7}')),
            "{texts:?}"
        );
        // Again, and this time it works: the restart note.
        click(&mut s, research(true), INSTALL_LABEL);
        s.set_status(view(
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Current,
        ));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == RESTART_NOTE), "{texts:?}");
        assert!(!texts.iter().any(|t| t.starts_with("Couldn't bind")));
    }

    #[test]
    fn certs_identity_combo_assigns_the_device() {
        let mut s = opened();
        s.identities
            .push(identity("fedcba9876543210", "Work", false));
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == "Default (Default)"), "{texts:?}");
        let mut out = vec![];
        s.choose("d", Some("fedcba9876543210"), &mut out);
        s.choose("d", None, &mut out);
        assert!(matches!(
            out.as_slice(),
            [
                Command::Certs(CertCommand::AssignDevice { device: a, identity: Some(i) }),
                Command::Certs(CertCommand::AssignDevice { device: b, identity: None }),
            ] if a == "d" && b == "d" && i == "fedcba9876543210"
        ));
        // A device of its own shows that identity.
        s.identities[1].devices = vec!["d".into()];
        let texts = drawn(&mut s, research(true));
        assert!(texts.iter().any(|t| t == "Work"), "{texts:?}");
    }

    #[test]
    fn the_install_hover_says_it_lasts_until_stop_trusting() {
        let hover = primary_hover(DeviceKind::Research);
        assert!(
            hover.contains(
                "now and again after every restart of this device, until you choose Stop trusting on this device"
            ),
            "{hover}"
        );
        assert!(hover.contains(STOP_LABEL));
        assert!(!primary_hover(DeviceKind::PlayStore).contains(STOP_LABEL));
    }

    #[test]
    fn stop_trusting_asks_first_then_sends_the_command() {
        let mut s = opened();
        s.set_status(view(
            CertStatus::Trusted(TrustStore::System),
            CertCurrency::Current,
        ));
        // The first click only asks.
        assert!(click(&mut s, research(false), STOP_LABEL).is_empty());
        let texts = drawn(&mut s, research(false));
        assert!(texts.iter().any(|t| t == STOP_CONFIRM), "{texts:?}");
        // Cancel: nothing sent, the question goes.
        assert!(click(&mut s, research(false), "Cancel").is_empty());
        assert!(!drawn(&mut s, research(false)).contains(&STOP_CONFIRM.to_owned()));
        // Asked again and confirmed: the command, the spinner, then the note.
        click(&mut s, research(false), STOP_LABEL);
        let out = click(&mut s, research(false), STOP_YES);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Certs(CertCommand::StopTrusting(d))] if d == "d"
            ),
            "{out:?}"
        );
        assert!(!drawn(&mut s, research(false)).contains(&STOP_CONFIRM.to_owned()));
        s.set_status(view(CertStatus::NotTrusted, CertCurrency::Current));
        let texts = drawn(&mut s, research(false));
        assert!(texts.iter().any(|t| t == STOPPED_NOTE), "{texts:?}");
    }

    #[test]
    fn stop_trusting_a_stopped_device_says_it_wont_come_back() {
        let mut s = opened();
        let stopped = DeviceFacts {
            running: false,
            ..research(false)
        };
        click(&mut s, stopped, STOP_LABEL);
        let out = click(&mut s, stopped, STOP_YES);
        assert!(matches!(
            out.as_slice(),
            [Command::Certs(CertCommand::StopTrusting(_))]
        ));
        // No status comes from a stopped device: the note shows at once.
        let texts = drawn(&mut s, stopped);
        assert!(texts.iter().any(|t| t == STOPPED_OFF_NOTE), "{texts:?}");
    }

    #[test]
    fn forget_hsts_asks_first() {
        let mut s = opened();
        // The first click only asks.
        assert!(click(&mut s, research(false), FORGET_HSTS_LABEL).is_empty());
        let texts = drawn(&mut s, research(false));
        assert!(texts.iter().any(|t| t == FORGET_HSTS_CONFIRM), "{texts:?}");
        assert_eq!(
            FORGET_HSTS_CONFIRM,
            "Forget HSTS in Chrome? Chrome is stopped and forgets which sites told it to use HTTPS only. Sites built into Chrome's preload list stay HTTPS-only."
        );
        // Cancel: nothing sent, the question goes.
        assert!(click(&mut s, research(false), "Cancel").is_empty());
        assert!(!drawn(&mut s, research(false)).contains(&FORGET_HSTS_CONFIRM.to_owned()));
        // Asked again and confirmed: the command, then the outcome.
        click(&mut s, research(false), FORGET_HSTS_LABEL);
        let out = click(&mut s, research(false), FORGET_HSTS_YES);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Proxy(ProxyCommand::ForgetChromeHsts { device })] if device == "d"
            ),
            "{out:?}"
        );
        // While it runs the button is off.
        assert!(click(&mut s, research(false), FORGET_HSTS_LABEL).is_empty());
        s.chrome_hsts(Ok(aemu_core::CHROME_HSTS_FORGOTTEN.to_owned()));
        let texts = drawn(&mut s, research(false));
        assert!(
            texts.iter().any(|t| t == aemu_core::CHROME_HSTS_FORGOTTEN),
            "{texts:?}"
        );
        // A failure shows as plain text.
        click(&mut s, research(false), FORGET_HSTS_LABEL);
        click(&mut s, research(false), FORGET_HSTS_YES);
        s.chrome_hsts(Err(aemu_core::UserError {
            title: "Couldn't forget HSTS in Chrome\u{7}".into(),
            next_step: "Try again.".into(),
            details: String::new(),
        }));
        let texts = drawn(&mut s, research(false));
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("Couldn't forget HSTS in Chrome")
                    && t.ends_with(" Try again.")
                    && !t.contains('\u{7}')),
            "{texts:?}"
        );
    }

    #[test]
    fn forget_hsts_hidden_or_disabled_on_play_store() {
        assert_eq!(
            forget_hsts_availability(DeviceKind::PlayStore, true, false),
            Err(aemu_core::CHROME_HSTS_NEEDS_ROOT)
        );
        assert_eq!(
            forget_hsts_availability(DeviceKind::Research, false, false),
            Err(CERT_NOT_RUNNING)
        );
        assert_eq!(
            forget_hsts_availability(DeviceKind::Research, true, true),
            Err(FORGET_HSTS_BUSY)
        );
        assert_eq!(
            forget_hsts_availability(DeviceKind::Research, true, false),
            Ok(())
        );
        // Play Store: off with the reason, and a click asks nothing.
        let mut s = opened();
        let texts = drawn(&mut s, play(true));
        assert!(texts.iter().any(|t| t == FORGET_HSTS_LABEL), "{texts:?}");
        assert!(click(&mut s, play(true), FORGET_HSTS_LABEL).is_empty());
        assert!(!drawn(&mut s, play(true)).contains(&FORGET_HSTS_CONFIRM.to_owned()));
        // A stopped Research device: off too.
        let stopped = DeviceFacts {
            running: false,
            ..research(false)
        };
        assert!(click(&mut s, stopped, FORGET_HSTS_LABEL).is_empty());
        assert!(!drawn(&mut s, stopped).contains(&FORGET_HSTS_CONFIRM.to_owned()));
    }

    #[test]
    fn play_store_devices_have_no_stop_trusting() {
        let mut s = opened();
        let texts = drawn(&mut s, play(true));
        assert!(!texts.iter().any(|t| t == STOP_LABEL), "{texts:?}");
    }
}
