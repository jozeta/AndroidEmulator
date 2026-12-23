//! The per-app redirect (M7 F21, D21.1–D21.9) as the device window shows
//! it: the switch's availability, the consent every switch-on asks
//! (D21.2), and the texts the app detail view and the Traffic tab share.
//!
//! The rows are the core's memory-only `Event::Redirect` rows; package
//! names in them come from the device and are shown through
//! `sanitize_line` only. Nothing here is saved.

use super::app_report::clean;
use super::scripts::CANCEL_LABEL;
use crate::model::Availability;
use crate::widgets::primary_button;
use aemu_core::{
    Command, DeviceKind, REDIRECT_NEEDS_PROXY, REDIRECT_NEEDS_ROOT, RedirectCommand, RedirectRow,
    redirect_consent,
};
use egui::{Id, Label, Modal, RichText};
use std::collections::BTreeSet;

/// The app detail view's section.
pub const SECTION: &str = "Proxy redirect";
/// The switch (D21.1).
pub const SWITCH_LABEL: &str = "Send all web traffic through the proxy";
/// The consent's title.
pub const CONSENT_TITLE: &str = "Send the app's web traffic through the proxy?";
/// The consent's switch-on button.
pub const CONSENT_RUN: &str = "Turn on";
/// Turns a failed entry's rules off.
pub const TURN_OFF: &str = "Turn off";
/// Opens Traffic on the app's flows.
pub const SHOW_TRAFFIC: &str = "Show its traffic";
/// Opens Traffic on the connections that couldn't be redirected.
pub const SHOW_REFUSED: &str = "Show connections it couldn't redirect";
/// Why the switch is off while the device isn't running.
pub const NOT_RUNNING: &str = "Start the device first.";
/// Why the switch is off on Linux, where the proxy can't prove a redirected
/// connection came from the emulator and so refuses every one.
pub const NOT_ON_LINUX: &str = "Not available on Linux: the proxy can't tell whether a \
     redirected connection comes from the emulator, so it would refuse every one.";
/// Said on Windows, where that check is built but untested.
pub const NOTE_WINDOWS: &str = "On Windows, the check that a redirected connection comes \
     from the emulator is untested: a connection it can't place is refused.";
/// A shared uid's redirect (D21.8).
pub const NOTE_SHARED: &str = "This app shares its user id with other apps: the redirect \
     covers every package of that user id.";
/// What is redirected (D21.4, D21.5).
pub const NOTE_SCOPE: &str = "TCP ports 80 and 443 go to the proxy; other ports pass \
     through and are counted. IPv6 to ports 80 and 443 is refused, so the app uses IPv4.";
/// Where a connection without a server name is (D21.7): a failed CONNECT
/// row, which the default Flows filter hides.
pub const NOTE_NO_SNI: &str = "A connection whose TLS hello names no server can't be \
     redirected: it is closed and listed as a failed CONNECT row, which Traffic hides until \
     CONNECT is ticked under Filters.";
/// The original address isn't known (slirp), so the host name is resolved.
pub const NOTE_HOST: &str = "The proxy connects to the host name the app sent; the \
     address the app looked up isn't known.";
/// The Traffic query of the rows no redirect could take.
pub const REFUSED_QUERY: &str = "method:connect is:error";
/// How long a switch waits for its answer before it can be used again
/// (seconds; the core's rule scripts stop at 30 s).
const WAIT_LIMIT: f64 = 35.0;
/// Most characters of a package label shown.
const LABEL_CHARS: usize = 300;

/// Whether the switch can be turned on, or why not (D21.1, D21.9).
pub fn availability(kind: DeviceKind, running: bool, proxy_on: bool) -> Availability {
    if kind == DeviceKind::PlayStore {
        Err(REDIRECT_NEEDS_ROOT)
    } else if !running {
        Err(NOT_RUNNING)
    } else if !proxy_on {
        Err(REDIRECT_NEEDS_PROXY)
    } else if cfg!(target_os = "linux") {
        Err(NOT_ON_LINUX)
    } else {
        Ok(())
    }
}

/// The platform's note, where it has one.
pub fn platform_note() -> Option<&'static str> {
    cfg!(windows).then_some(NOTE_WINDOWS)
}

/// D21.4's count.
pub fn other_ports_line(n: u64) -> String {
    if n == 1 {
        "1 connection on other ports not captured".to_owned()
    } else {
        format!("{n} connections on other ports not captured")
    }
}

/// The row whose uid `package` belongs to.
pub fn row_of<'a>(rows: &'a [RedirectRow], package: &str) -> Option<&'a RedirectRow> {
    rows.iter()
        .find(|r| r.package == package || r.packages.iter().any(|p| p == package))
}

/// Every package whose redirect works (a failed entry's rules may be
/// missing, so it doesn't count).
pub fn redirected(rows: &[RedirectRow]) -> BTreeSet<String> {
    rows.iter()
        .filter(|r| !r.failed)
        .flat_map(|r| r.packages.iter().chain(std::iter::once(&r.package)))
        .cloned()
        .collect()
}

/// A row's App label as shown (plain).
pub fn shown_label(row: &RedirectRow) -> String {
    clean(&row.label(), LABEL_CHARS)
}

/// The Traffic query of a row's flows (the flows' exact label).
pub fn traffic_query(row: &RedirectRow) -> String {
    super::traffic_filters::package_token(&row.label())
}

/// The Traffic query of a row's connections that couldn't be redirected.
pub fn refused_query(row: &RedirectRow) -> String {
    format!("{} {REFUSED_QUERY}", traffic_query(row))
}

/// What the app detail view's section needs. `Debug` shows counts only.
#[derive(Clone)]
pub struct RedirectInputs {
    pub rows: Vec<RedirectRow>,
    /// Whether the switch can be turned on, or why not.
    pub availability: Availability,
    /// A switch of this app waits for its answer.
    pub waiting: bool,
}

/// One device window's redirect state: the rows as last sent, the consent
/// asked and the switch waiting for its answer. Memory only; `Debug` shows
/// lengths and counts only.
#[derive(Default)]
pub struct RedirectState {
    pub rows: Vec<RedirectRow>,
    /// The device's name, as the consent says it.
    pub device_name: String,
    /// The package whose consent is open.
    ask: Option<String>,
    /// The package whose switch was sent, and when (window time).
    pending: Option<(String, f64)>,
}

impl std::fmt::Debug for RedirectInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectInputs")
            .field("rows", &self.rows.len())
            .field("available", &self.availability.is_ok())
            .field("waiting", &self.waiting)
            .finish()
    }
}

impl std::fmt::Debug for RedirectState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedirectState")
            .field("rows", &self.rows.len())
            .field("device_name_len", &self.device_name.len())
            .field("ask_len", &self.ask.as_ref().map(String::len))
            .field("pending_len", &self.pending.as_ref().map(|(p, _)| p.len()))
            .finish()
    }
}

impl RedirectState {
    /// New rows from the core: any switch has its answer.
    pub fn set_rows(&mut self, rows: Vec<RedirectRow>) {
        self.rows = rows;
        self.pending = None;
    }

    /// A switch of `package`: on opens the consent (every time, D21.2),
    /// off goes at once.
    pub fn request(&mut self, id: &str, package: &str, on: bool, now: f64, out: &mut Vec<Command>) {
        if on {
            self.ask = Some(package.to_owned());
        } else {
            out.push(Command::Redirect(RedirectCommand::Off {
                device: id.to_owned(),
                package: package.to_owned(),
            }));
            self.pending = Some((package.to_owned(), now));
        }
    }

    /// The package whose consent is open.
    #[cfg(test)]
    pub fn asking(&self) -> Option<&str> {
        self.ask.as_deref()
    }

    /// What the app detail view of `package` needs.
    pub fn inputs(&self, package: &str, availability: Availability, now: f64) -> RedirectInputs {
        RedirectInputs {
            rows: self.rows.clone(),
            availability,
            waiting: self
                .pending
                .as_ref()
                .is_some_and(|(p, since)| p == package && now - since < WAIT_LIMIT),
        }
    }

    /// The consent (D21.2), while asked: Turn on sends the switch-on;
    /// `availability` off keeps Turn on off, with its reason as text.
    pub fn consent_ui(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        availability: Availability,
        now: f64,
        out: &mut Vec<Command>,
    ) {
        let Some(package) = self.ask.clone() else {
            return;
        };
        let question = redirect_consent(
            &clean(&package, LABEL_CHARS),
            &clean(&self.device_name, LABEL_CHARS),
        );
        let mut close = false;
        let mut run = false;
        let response = Modal::new(Id::unique(("redirect-consent", id))).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading(CONSENT_TITLE);
            ui.add_space(4.0);
            ui.add(Label::new(question.as_str()).wrap());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(availability.is_ok(), egui::Button::new(CONSENT_RUN))
                    .clicked()
                {
                    run = true;
                    close = true;
                }
                if primary_button(ui, true, CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
            if let Err(why) = availability {
                let color = crate::theme::palette_of(ui).muted;
                ui.add(Label::new(RichText::new(why).small().color(color)).wrap());
            }
        });
        if run {
            out.push(Command::Redirect(RedirectCommand::On {
                device: id.to_owned(),
                package: package.clone(),
            }));
            self.pending = Some((package, now));
        }
        if close || response.should_close() {
            self.ask = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Final review item 16: `Debug` shows lengths and counts, never a
    /// package or device name.
    #[test]
    fn debug_shows_no_names() {
        let row = RedirectRow {
            package: "com.secret.pkg".into(),
            packages: vec!["com.secret.pkg".into()],
            uid: 10_123,
            other_ports: 0,
            failed: false,
        };
        let inputs = RedirectInputs {
            rows: vec![row.clone()],
            availability: Ok(()),
            waiting: false,
        };
        let mut state = RedirectState {
            rows: vec![row],
            device_name: "Pixel Secret".into(),
            ..RedirectState::default()
        };
        state.request("dev", "com.secret.pkg", true, 0.0, &mut vec![]);
        state.request("dev", "com.secret.pkg", false, 0.0, &mut vec![]);
        for shown in [format!("{inputs:?}"), format!("{state:?}")] {
            assert!(!shown.contains("com.secret"), "{shown}");
            assert!(!shown.contains("Pixel Secret"), "{shown}");
        }
    }
}
