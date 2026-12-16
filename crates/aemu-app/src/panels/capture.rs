//! The Traffic tab's Raw capture section: a device's capture files (made by
//! Start with capture), newest first, with Summarize, Show in Finder and
//! Delete; and the summary of one file in two tables, conversations and
//! DNS queries. The tab places it (`CaptureView::ui`) and passes it the
//! core's capture events (`CaptureView::on_event`).
//!
//! Capture contents are untrusted: DNS names, endpoints and errors are drawn
//! as plain, truncated labels only.

use super::listnav::ListNav;
use super::table::{self, Col, Spec, mono};
use crate::library::START_WITH_CAPTURE;
use crate::model::{Availability, format_bytes};
use crate::widgets::{REVEAL_LABEL, action_button, muted, truncate};
use aemu_core::{
    CaptureCommand, CaptureFile, Command, Conversation, DnsQuery, Endpoint, Event, Proto, Summary,
    sanitize_line,
};
use egui::{Id, Label, RichText, Ui, vec2};
use std::path::{Path, PathBuf};

/// The conversations table's columns.
pub const CONV_COLUMNS: [Col<'static>; 7] = [
    Col::new("Protocol", 150.0).priority(1),
    Col::fill("From"),
    Col::new("To", 190.0).priority(1),
    Col::new("Packets", 70.0).numeric().priority(3),
    Col::new("Bytes", 80.0).numeric().priority(2),
    Col::new("First", 70.0)
        .priority(5)
        .hover("When the first packet was seen (local time)"),
    Col::new("Last", 70.0)
        .priority(4)
        .hover("When the last packet was seen (local time)"),
];

/// The DNS table's columns.
pub const DNS_COLUMNS: [Col<'static>; 4] = [
    Col::fill("Name"),
    Col::new("Type", 60.0).priority(2),
    Col::new("Count", 60.0).numeric().priority(3),
    Col::new("First answer", 160.0)
        .priority(1)
        .hover("The first address a response gave"),
];

/// UDP port 443 is QUIC: its contents stay encrypted.
pub const QUIC_LABEL: &str = "QUIC (not decrypted)";
/// Shown on a file whose device writes it now.
pub const CAPTURING: &str = "Capturing";
const RUNNING_DELETE: &str = "The device is writing this capture: stop it first";
const RUNNING_SUMMARIZE: &str = "The device is still writing this capture";
/// A file whose device was already running when the app started: it may
/// still be written.
pub const MAYBE_RECORDING: &str = "May still be recording; stop the device first";
const NAME_CHARS: usize = 120;
const DNS_CHARS: usize = 120;

/// "TCP", "UDP" or [`QUIC_LABEL`].
pub fn proto_label(c: &Conversation) -> &'static str {
    match (c.proto, c.quic) {
        (Proto::Udp, true) => QUIC_LABEL,
        (Proto::Udp, false) => "UDP",
        (Proto::Tcp, _) => "TCP",
    }
}

/// `10.0.2.15:443` or `[2001:db8::1]:443`.
pub fn endpoint_label(e: &Endpoint) -> String {
    let text = match e.addr {
        std::net::IpAddr::V4(a) => format!("{a}:{}", e.port),
        std::net::IpAddr::V6(a) => format!("[{a}]:{}", e.port),
    };
    sanitize_line(&text, false)
}

/// `HH:MM:SS` in local time for seconds since the Unix epoch.
fn clock(secs: f64) -> String {
    if !secs.is_finite() {
        return String::new();
    }
    let unix = secs.floor() as i64;
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let s = local.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

/// The text of each conversation column, in [`CONV_COLUMNS`] order.
pub fn conversation_cells(c: &Conversation) -> [String; 7] {
    [
        proto_label(c).to_string(),
        endpoint_label(&c.a),
        endpoint_label(&c.b),
        c.packets.to_string(),
        format_bytes(c.bytes),
        clock(c.first),
        clock(c.last),
    ]
}

/// A DNS record type by name (`A`, `AAAA`…), or `TYPE<n>`.
pub fn dns_type(qtype: u16) -> String {
    match qtype {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        64 => "SVCB".into(),
        65 => "HTTPS".into(),
        255 => "ANY".into(),
        n => format!("TYPE{n}"),
    }
}

/// The text of each DNS column, in [`DNS_COLUMNS`] order.
pub fn dns_cells(q: &DnsQuery) -> [String; 4] {
    [
        truncate(&sanitize_line(&q.name, false), DNS_CHARS),
        dns_type(q.qtype),
        q.count.to_string(),
        q.first_answer
            .map(|a| sanitize_line(&a.to_string(), false))
            .unwrap_or_default(),
    ]
}

fn file_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    truncate(&sanitize_line(&name, false), NAME_CHARS)
}

/// A file's line: its name, size and, while its device writes it, that.
pub fn file_label(f: &CaptureFile) -> String {
    let base = format!("{} · {}", file_name(&f.path), format_bytes(f.size));
    if f.running {
        format!("{base} · {CAPTURING}")
    } else {
        base
    }
}

/// Delete is off for a capture its device still (or may still) writes.
pub fn delete_availability(f: &CaptureFile) -> Availability {
    if f.running {
        Err(RUNNING_DELETE)
    } else if f.maybe_running {
        Err(MAYBE_RECORDING)
    } else {
        Ok(())
    }
}

/// Summarize is off for a capture its device still (or may still) writes.
pub fn summarize_availability(f: &CaptureFile) -> Availability {
    if f.running {
        Err(RUNNING_SUMMARIZE)
    } else if f.maybe_running {
        Err(MAYBE_RECORDING)
    } else {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct CaptureView {
    files: Vec<CaptureFile>,
    /// The core answered a list request.
    loaded: bool,
    /// A list was asked for since the view was made.
    requested: bool,
    /// The file whose summary runs.
    summarizing: Option<PathBuf>,
    summary: Option<(PathBuf, Summary)>,
    /// The last failure, plain text.
    error: Option<String>,
    /// Delete asked for this file; waiting for the confirmation.
    confirm_delete: Option<PathBuf>,
    conv_nav: ListNav,
    dns_nav: ListNav,
}

impl CaptureView {
    pub fn new() -> CaptureView {
        CaptureView::default()
    }

    /// The files, newest first.
    #[cfg(test)]
    pub fn files(&self) -> &[CaptureFile] {
        &self.files
    }

    #[cfg(test)]
    pub fn summary(&self) -> Option<&Summary> {
        self.summary.as_ref().map(|(_, s)| s)
    }

    #[cfg(test)]
    pub fn summarizing(&self) -> Option<&Path> {
        self.summarizing.as_deref()
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    fn set_files(&mut self, mut files: Vec<CaptureFile>) {
        files.sort_by(|a, b| b.modified.cmp(&a.modified).then(b.path.cmp(&a.path)));
        self.loaded = true;
        let known = |p: &PathBuf| files.iter().any(|f| f.path == *p);
        if self.confirm_delete.as_ref().is_some_and(|p| !known(p)) {
            self.confirm_delete = None;
        }
        if self.summary.as_ref().is_some_and(|(p, _)| !known(p)) {
            self.summary = None;
        }
        self.files = files;
    }

    /// Takes a capture event of the core; events for other devices are
    /// left alone.
    pub fn on_event(&mut self, device: &str, event: &Event) {
        match event {
            Event::Captures { device: d, files } if d == device => self.set_files(files.clone()),
            Event::CaptureSummary { path, summary } if self.summarizing.as_ref() == Some(path) => {
                self.summarizing = None;
                self.error = None;
                self.conv_nav = ListNav::default();
                self.dns_nav = ListNav::default();
                self.summary = Some((path.clone(), summary.clone()));
            }
            Event::CaptureFailed { path, error }
                if self.summarizing.as_ref() == Some(path)
                    || self.files.iter().any(|f| f.path == *path) =>
            {
                if self.summarizing.as_ref() == Some(path) {
                    self.summarizing = None;
                }
                self.error = Some(sanitize_line(
                    &truncate(&format!("{} {}", error.title, error.next_step), 300),
                    false,
                ));
            }
            _ => {}
        }
    }

    fn summarize(&mut self, path: &Path, out: &mut Vec<Command>) {
        self.summarizing = Some(path.to_path_buf());
        self.error = None;
        out.push(Command::Capture(CaptureCommand::Summarize(
            path.to_path_buf(),
        )));
    }

    fn cancel(&mut self, out: &mut Vec<Command>) {
        self.summarizing = None;
        out.push(Command::Capture(CaptureCommand::Cancel));
    }

    /// The section's contents (the Traffic tab draws its title): Refresh,
    /// the files with their buttons, then the summary.
    pub fn ui(&mut self, ui: &mut Ui, device: &str, out: &mut Vec<Command>) {
        if !self.requested {
            self.requested = true;
            out.push(Command::Capture(CaptureCommand::List(device.to_string())));
        }
        ui.horizontal(|ui| {
            if ui
                .small_button("Refresh")
                .on_hover_text("List this device's captures again")
                .clicked()
            {
                out.push(Command::Capture(CaptureCommand::List(device.to_string())));
            }
        });
        if let Some(e) = &self.error {
            let color = crate::theme::palette_of(ui).bad_text;
            ui.add(Label::new(RichText::new(e.as_str()).color(color)).wrap());
        }
        if !self.loaded {
            ui.horizontal(|ui| {
                ui.spinner();
                muted(ui, "Loading captures…");
            });
            return;
        }
        if self.files.is_empty() {
            ui.label(RichText::new("Capture this boot").strong());
            muted(
                ui,
                format!(
                    "No captures yet. To record this device's raw traffic from boot, stop it \
                     and choose {START_WITH_CAPTURE}."
                ),
            );
            return;
        }
        self.confirm_ui(ui, out);
        let files = self.files.clone();
        for f in &files {
            ui.horizontal_wrapped(|ui| self.file_row(ui, f, out));
        }
        ui.add_space(6.0);
        self.summary_ui(ui, out);
    }

    fn file_row(&mut self, ui: &mut Ui, f: &CaptureFile, out: &mut Vec<Command>) {
        ui.add(Label::new(mono(file_label(f))).truncate());
        let busy = self.summarizing.as_ref() == Some(&f.path);
        if busy {
            ui.spinner();
            if ui.button("Cancel").clicked() {
                self.cancel(out);
            }
        } else {
            if action_button(ui, "Summarize", summarize_availability(f)) {
                self.summarize(&f.path, out);
            }
        }
        if ui.button(REVEAL_LABEL).clicked() {
            out.push(Command::Capture(CaptureCommand::Reveal(f.path.clone())));
        }
        if action_button(ui, "Delete…", delete_availability(f)) {
            self.confirm_delete = Some(f.path.clone());
        }
    }

    fn confirm_ui(&mut self, ui: &mut Ui, out: &mut Vec<Command>) {
        let Some(path) = self.confirm_delete.clone() else {
            return;
        };
        let mut answer = None;
        ui.horizontal_wrapped(|ui| {
            ui.add(
                Label::new(format!(
                    "Delete {}? This can't be undone.",
                    file_name(&path)
                ))
                .truncate(),
            );
            if ui.button("Delete").clicked() {
                answer = Some(true);
            }
            if ui.button("Cancel").clicked() {
                answer = Some(false);
            }
        });
        match answer {
            Some(true) => {
                if self.summarizing.as_ref() == Some(&path) {
                    self.cancel(out);
                }
                out.push(Command::Capture(CaptureCommand::Delete(path)));
                self.confirm_delete = None;
            }
            Some(false) => self.confirm_delete = None,
            None => {}
        }
        ui.add_space(4.0);
    }

    fn summary_ui(&mut self, ui: &mut Ui, _out: &mut Vec<Command>) {
        let Some((path, s)) = &self.summary else {
            return;
        };
        let mut line = format!(
            "{} · {} packets · {} conversations · {} DNS queries",
            file_name(path),
            s.packets,
            s.conversations.len(),
            s.dns.len()
        );
        if s.skipped > 0 {
            line.push_str(&format!(" · {} skipped", s.skipped));
        }
        if s.truncated {
            line.push_str(" · stopped early (a limit or a cut-off file)");
        }
        muted(ui, line);
        let half = ((ui.available_height() - 60.0) / 2.0).max(120.0);
        ui.label(RichText::new("Conversations").strong());
        if s.conversations.is_empty() {
            muted(ui, "No conversations.");
        } else {
            let fit = table::fit(ui, &CONV_COLUMNS);
            let spec = Spec {
                id: Id::unique(("capture-conversations", path)),
                columns: &CONV_COLUMNS,
                fit: &fit,
                sort: None,
                rows: s.conversations.len(),
                keyboard: false,
                scroll_top: false,
                scroll_bottom: false,
            };
            let rows = &s.conversations;
            ui.allocate_ui(vec2(ui.available_width(), half), |ui| {
                table::show(ui, &spec, &mut self.conv_nav, |ui, row, col| {
                    if let Some(text) = rows.get(row).map(conversation_cells) {
                        ui.add(Label::new(mono(text[col].clone())).truncate());
                    }
                })
            });
        }
        ui.add_space(6.0);
        ui.label(RichText::new("DNS queries").strong());
        if s.dns.is_empty() {
            muted(ui, "No DNS queries.");
        } else {
            let fit = table::fit(ui, &DNS_COLUMNS);
            let spec = Spec {
                id: Id::unique(("capture-dns", path)),
                columns: &DNS_COLUMNS,
                fit: &fit,
                sort: None,
                rows: s.dns.len(),
                keyboard: false,
                scroll_top: false,
                scroll_bottom: false,
            };
            let rows = &s.dns;
            ui.allocate_ui(vec2(ui.available_width(), half), |ui| {
                table::show(ui, &spec, &mut self.dns_nav, |ui, row, col| {
                    if let Some(text) = rows.get(row).map(dns_cells) {
                        ui.add(Label::new(mono(text[col].clone())).truncate());
                    }
                })
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn file(name: &str, modified: i64, running: bool) -> CaptureFile {
        CaptureFile {
            path: PathBuf::from("/caps").join(name),
            size: 2048,
            modified,
            running,
            maybe_running: false,
        }
    }

    fn conv(proto: Proto, quic: bool) -> Conversation {
        Conversation {
            proto,
            a: Endpoint {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 15)),
                port: 40000,
            },
            b: Endpoint {
                addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: 443,
            },
            packets: 3,
            bytes: 1500,
            first: 0.0,
            last: 1.0,
            quic,
        }
    }

    /// One pass of the section; returns its commands and the texts drawn.
    fn pass(
        ctx: &egui::Context,
        v: &mut CaptureView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let input = table::testing::input((900.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "d", &mut out));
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

    fn click(ctx: &egui::Context, v: &mut CaptureView, at: egui::Pos2) -> Vec<Command> {
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(ctx, v, down).0;
        out.extend(pass(ctx, v, up).0);
        out
    }

    fn listed(v: &mut CaptureView, files: Vec<CaptureFile>) {
        v.on_event(
            "d",
            &Event::Captures {
                device: "d".into(),
                files,
            },
        );
    }

    #[test]
    fn capture_section_lists_files_newest_first() {
        let ctx = egui::Context::default();
        let mut v = CaptureView::new();
        // The first pass asks for the list, once.
        let (out, _) = pass(&ctx, &mut v, vec![]);
        assert!(matches!(
            out.as_slice(),
            [Command::Capture(CaptureCommand::List(d))] if d == "d"
        ));
        assert!(pass(&ctx, &mut v, vec![]).0.is_empty());
        // No file yet: the hint.
        listed(&mut v, vec![]);
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        assert!(
            texts.iter().any(|(t, _)| t == "Capture this boot"),
            "{texts:?}"
        );
        // Another device's list is not ours.
        v.on_event(
            "d",
            &Event::Captures {
                device: "other".into(),
                files: vec![file("other-20261216-000000.pcap", 9, false)],
            },
        );
        assert!(v.files().is_empty());
        listed(
            &mut v,
            vec![
                file("d-20261214-100000.pcap", 100, false),
                file("d-20261216-100000.pcap", 300, false),
                file("d-20261215-100000.pcap", 200, false),
            ],
        );
        let names: Vec<String> = v.files().iter().map(|f| file_name(&f.path)).collect();
        assert_eq!(
            names,
            [
                "d-20261216-100000.pcap",
                "d-20261215-100000.pcap",
                "d-20261214-100000.pcap"
            ]
        );
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let y = |name: &str| {
            texts
                .iter()
                .find(|(t, _)| t.starts_with(name))
                .unwrap_or_else(|| panic!("{name} in {texts:?}"))
                .1
                .top()
        };
        assert!(y("d-20261216") < y("d-20261215"));
        assert!(y("d-20261215") < y("d-20261214"));
    }

    #[test]
    fn running_capture_is_labelled() {
        let running = file("d-20261216-100000.pcap", 300, true);
        assert!(
            file_label(&running).ends_with(CAPTURING),
            "{}",
            file_label(&running)
        );
        assert_eq!(delete_availability(&running), Err(RUNNING_DELETE));
        let done = file("d-20261215-100000.pcap", 200, false);
        assert!(!file_label(&done).contains(CAPTURING));
        assert_eq!(delete_availability(&done), Ok(()));

        // Delete of the running file does nothing; of the other it asks first.
        let ctx = egui::Context::default();
        let mut v = CaptureView::new();
        pass(&ctx, &mut v, vec![]);
        listed(&mut v, vec![running.clone(), done.clone()]);
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        assert!(
            texts.iter().any(|(t, _)| t.ends_with(CAPTURING)),
            "{texts:?}"
        );
        let deletes: Vec<egui::Rect> = texts
            .iter()
            .filter(|(t, _)| t == "Delete…")
            .map(|(_, r)| *r)
            .collect();
        assert_eq!(deletes.len(), 2);
        let out = click(&ctx, &mut v, deletes[0].center());
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(v.confirm_delete, None);
        let out = click(&ctx, &mut v, deletes[1].center());
        assert!(out.is_empty(), "nothing is deleted before the confirmation");
        assert_eq!(v.confirm_delete.as_ref(), Some(&done.path));
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let confirm = texts
            .iter()
            .find(|(t, _)| t == "Delete")
            .expect("the confirmation")
            .1;
        let out = click(&ctx, &mut v, confirm.center());
        assert!(
            matches!(out.as_slice(), [Command::Capture(CaptureCommand::Delete(p))] if *p == done.path),
            "{out:?}"
        );
    }

    #[test]
    fn a_capture_that_may_still_be_recording_is_off_until_the_device_stops() {
        let mut maybe = file("d-20261216-100000.pcap", 300, false);
        maybe.maybe_running = true;
        assert_eq!(summarize_availability(&maybe), Err(MAYBE_RECORDING));
        assert_eq!(delete_availability(&maybe), Err(MAYBE_RECORDING));
        assert_eq!(
            MAYBE_RECORDING,
            "May still be recording; stop the device first"
        );
        let running = file("d-20261215-100000.pcap", 200, true);
        assert!(summarize_availability(&running).is_err());

        // Neither button does anything while the list says so.
        let ctx = egui::Context::default();
        let mut v = CaptureView::new();
        pass(&ctx, &mut v, vec![]);
        listed(&mut v, vec![maybe.clone()]);
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let at = |texts: &[(String, egui::Rect)], label: &str| {
            texts
                .iter()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {texts:?}"))
                .1
                .center()
        };
        assert!(click(&ctx, &mut v, at(&texts, "Summarize")).is_empty());
        assert!(click(&ctx, &mut v, at(&texts, "Delete…")).is_empty());
        assert_eq!(v.confirm_delete, None);

        // After the device stops the core lists it again, no longer busy.
        let mut done = maybe.clone();
        done.maybe_running = false;
        listed(&mut v, vec![done.clone()]);
        assert_eq!(summarize_availability(&v.files()[0]), Ok(()));
        assert_eq!(delete_availability(&v.files()[0]), Ok(()));
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let out = click(&ctx, &mut v, at(&texts, "Summarize"));
        assert!(
            matches!(out.as_slice(), [Command::Capture(CaptureCommand::Summarize(p))] if *p == done.path),
            "{out:?}"
        );
    }

    #[test]
    fn conversation_columns_and_quic_label() {
        let titles: Vec<&str> = CONV_COLUMNS.iter().map(|c| c.title).collect();
        assert_eq!(
            titles,
            [
                "Protocol", "From", "To", "Packets", "Bytes", "First", "Last"
            ]
        );
        let titles: Vec<&str> = DNS_COLUMNS.iter().map(|c| c.title).collect();
        assert_eq!(titles, ["Name", "Type", "Count", "First answer"]);
        let quic = conversation_cells(&conv(Proto::Udp, true));
        assert_eq!(quic[0], QUIC_LABEL);
        assert_eq!(quic[0], "QUIC (not decrypted)");
        assert_eq!(quic[1], "10.0.2.15:40000");
        assert_eq!(quic[2], "[::1]:443");
        assert_eq!(quic[3], "3");
        assert_eq!(conversation_cells(&conv(Proto::Udp, false))[0], "UDP");
        assert_eq!(conversation_cells(&conv(Proto::Tcp, false))[0], "TCP");
        // DNS names are plain text.
        let q = DnsQuery {
            name: "evil\u{202e}.example\u{1b}[31m".into(),
            qtype: 28,
            count: 2,
            first_answer: Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
        };
        let cells = dns_cells(&q);
        assert!(
            !cells[0].contains('\u{202e}') && !cells[0].contains('\u{1b}'),
            "{cells:?}"
        );
        assert_eq!(&cells[1..], ["AAAA", "2", "1.2.3.4"]);
        assert_eq!(dns_type(999), "TYPE999");
    }

    #[test]
    fn capture_summary_comes_and_cancels() {
        let ctx = egui::Context::default();
        let mut v = CaptureView::new();
        pass(&ctx, &mut v, vec![]);
        let f = file("d-20261215-100000.pcap", 200, false);
        listed(&mut v, vec![f.clone()]);
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let at = texts.iter().find(|(t, _)| t == "Summarize").unwrap().1;
        let out = click(&ctx, &mut v, at.center());
        assert!(
            matches!(out.as_slice(), [Command::Capture(CaptureCommand::Summarize(p))] if *p == f.path),
            "{out:?}"
        );
        assert_eq!(v.summarizing(), Some(f.path.as_path()));
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        let at = texts.iter().find(|(t, _)| t == "Cancel").unwrap().1;
        let out = click(&ctx, &mut v, at.center());
        assert!(matches!(
            out.as_slice(),
            [Command::Capture(CaptureCommand::Cancel)]
        ));
        assert_eq!(v.summarizing(), None);
        // A summary that was not asked for (cancelled) is not shown.
        let summary = Summary {
            conversations: vec![conv(Proto::Udp, true)],
            dns: vec![],
            packets: 3,
            skipped: 0,
            truncated: false,
            link_type: 1,
        };
        let ev = Event::CaptureSummary {
            path: f.path.clone(),
            summary,
        };
        v.on_event("d", &ev);
        assert!(v.summary().is_none());
        // One asked for is, with its tables.
        v.summarize(&f.path, &mut vec![]);
        v.on_event("d", &ev);
        assert_eq!(v.summary().map(|s| s.packets), Some(3));
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        assert!(texts.iter().any(|(t, _)| t == QUIC_LABEL), "{texts:?}");
        assert!(texts.iter().any(|(t, _)| t == "No DNS queries."));
        // A failure is shown as plain text.
        v.on_event(
            "d",
            &Event::CaptureFailed {
                path: f.path.clone(),
                error: aemu_core::UserError {
                    title: "Couldn't\u{1b}[2J use".into(),
                    next_step: "Try again.".into(),
                    details: String::new(),
                },
            },
        );
        assert!(!v.error().unwrap().contains('\u{1b}'));
    }
}
