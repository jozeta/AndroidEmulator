//! The Traffic tab's Intercept view: the switch and its settings, the
//! queue of held requests and responses, and the editor of the selected
//! one with Forward, Drop and Forward all.
//!
//! Held heads and bodies came from the device or the network and are
//! untrusted: the queue and every note draw them cut and made plain by
//! `sanitize_line`; the editor holds the text the user may change and send,
//! shown only inside its text fields, never rendered.

use super::rawedit::RawEditor;
use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, Event, HeldBody, HeldId, HeldKind, HeldView, InterceptCommand, InterceptSettings,
    MAX_QUERY_CHARS, is_invisible_format, sanitize_line,
};
use egui::{Button, Id, Key, Label, Modifiers, RichText, TextEdit, Ui, vec2};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The view strip's switch, and its hover while off.
pub const INTERCEPT_LABEL: &str = "Intercept";
pub const INTERCEPT_HOVER_OFF: &str =
    "Pause matching requests so you can edit, forward or drop them";
pub const INTERCEPT_HOVER_ON: &str =
    "Stop pausing; what is waiting goes on, with the edits you made to it";
pub const PAUSE_HINT: &str = "Pause only when… (empty: every request)";
pub const REQUESTS: &str = "Requests";
pub const RESPONSES: &str = "Responses";
pub const SKIP_STATIC: &str = "Skip images, fonts, CSS, scripts and media";
pub const FORWARD: &str = "Forward";
pub const DROP: &str = "Drop";
pub const FORWARD_ALL: &str = "Forward all";
pub const EMPTY_QUEUE: &str = "Nothing paused. Matching requests wait here.";
/// Decision 6: a changed Host header doesn't change the destination.
pub const HOST_NOTE: &str = "Host follows the destination; to send elsewhere, use the Repeater.";
/// Decision 2: a body that can't be edited.
pub const TOO_LARGE_NOTE: &str =
    "Body larger than 1 MiB: forwarded unchanged; only the head can be edited";
/// The item in the editor went away (forwarded on time, or its app left).
pub const GONE_NOTE: &str = "The item you were editing isn't held any more";
/// Why the switch is off.
pub const NOT_RUNNING: &str = "Start the device to use Intercept";
/// Intercept is on but nothing reaches it.
pub const PROXY_OFF_NOTE: &str = "Turn the proxy on: only traffic through it can be paused";

/// The body note while an item's text body is fetched.
pub const LOADING_NOTE: &str = "Loading the body…";
/// How long a settings change of ours is shown before the live settings
/// win again (the core refused it, with its own error).
const PENDING_FOR: Duration = Duration::from_secs(5);

/// Characters of a queue row's host and path at most.
const URL_CHARS: usize = 200;
/// Characters of a refusal or problem shown at most.
const REASON_CHARS: usize = 300;
/// The queue's share of the room under the settings, and its least height.
const QUEUE_SHARE: f32 = 0.35;
const QUEUE_MIN: f32 = 72.0;
/// A queue row's height and its text's inset.
const ROW_HEIGHT: f32 = 24.0;
const ROW_PAD: f32 = 8.0;
/// Room kept under the fields for a refusal.
const REFUSED_ROOM: f32 = 40.0;

/// "Binary body, N bytes, kept".
pub fn binary_note(len: u64) -> String {
    format!("Binary body, {len} bytes, kept")
}

/// A countdown as minutes and seconds (`1:32`), whole seconds rounded up.
pub fn countdown_text(d: Duration) -> String {
    let secs = d.as_millis().div_ceil(1000);
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// The auto-forward time in minutes as the setting shows it.
fn minutes_text(secs: u16) -> String {
    if secs.is_multiple_of(60) {
        (secs / 60).to_string()
    } else {
        format!("{:.1}", f32::from(secs) / 60.0)
    }
}

/// The editor for a held item: its head, and its body when that can be
/// edited as text (an empty one too), else the note that says why not. A
/// text body left out of a light view shows as loading until it arrives.
pub fn editor_for(h: &HeldView) -> RawEditor {
    let (body, body_note) = match &h.body {
        HeldBody::Empty => (Some(String::new()), None),
        HeldBody::Text(t) => (Some(t.to_string()), None),
        HeldBody::TextLen { .. } => (None, Some(LOADING_NOTE.to_string())),
        HeldBody::Binary { len } => (None, Some(binary_note(*len))),
        HeldBody::TooLarge => (None, Some(TOO_LARGE_NOTE.to_string())),
    };
    RawEditor {
        head: h.head.to_string(),
        body,
        body_note,
    }
}

/// Characters that don't show but are sent: invisible format characters
/// (direction overrides, zero-width) and control characters other than
/// line ends and tabs.
pub(super) fn invisible_count(text: &str) -> usize {
    text.chars()
        .filter(|&c| is_invisible_format(c) || (c.is_control() && !matches!(c, '\r' | '\n' | '\t')))
        .count()
}

/// "Holds N invisible characters".
pub fn invisible_note(n: usize) -> String {
    if n == 1 {
        "Holds 1 invisible character".to_string()
    } else {
        format!("Holds {n} invisible characters")
    }
}

/// A response's status code from its head (`HTTP/1.1 200 OK`).
fn status_of_head(head: &str) -> Option<String> {
    head.split_whitespace()
        .nth(1)
        .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_string)
}

/// What a held item is, plain and cut: `→ GET host/path · app` or
/// `← 200 host/path`.
fn item_title(h: &HeldView) -> String {
    let s = &h.summary;
    let sep = if s.path.is_empty() || s.path.starts_with('/') {
        ""
    } else {
        "/"
    };
    let url = truncate(&format!("{}{sep}{}", s.host, s.path), URL_CHARS);
    let text = match h.kind {
        HeldKind::Request => {
            let method = truncate(&s.method, 20);
            match s.package.as_deref().filter(|p| *p != "unknown") {
                Some(app) => format!("→ {method} {url} · {}", truncate(app, 80)),
                None => format!("→ {method} {url}"),
            }
        }
        HeldKind::Response => {
            let status = s
                .status
                .map(|c| c.to_string())
                .or_else(|| status_of_head(&h.head))
                .unwrap_or_else(|| "—".to_string());
            format!("← {status} {url}")
        }
    };
    sanitize_line(&text, false)
}

/// A queue row: what it is and when it goes on by itself (`elapsed`
/// since the pull).
pub fn queue_row(h: &HeldView, elapsed: Duration) -> String {
    format!(
        "{} · forwards in {}",
        item_title(h),
        countdown_text(h.forwards_in.saturating_sub(elapsed))
    )
}

/// The held item in the editor.
struct Editing {
    id: HeldId,
    kind: HeldKind,
    editor: RawEditor,
    /// The head and body as held (an unchanged item is forwarded as is).
    head0: Arc<str>,
    body0: Option<Arc<str>>,
    /// Its text body is still to be fetched (`HeldBody::TextLen`).
    loading: bool,
    /// Invisible characters in the head and body.
    invisible: usize,
    /// What it is (plain) and its countdown, from the last pull.
    title: String,
    forwards_in: Duration,
}

impl Editing {
    /// A copy of the edit (what `forward` reads).
    fn clone_of(e: &Editing) -> Editing {
        Editing {
            id: e.id,
            kind: e.kind,
            editor: e.editor.clone(),
            head0: Arc::clone(&e.head0),
            body0: e.body0.clone(),
            loading: e.loading,
            invisible: e.invisible,
            title: e.title.clone(),
            forwards_in: e.forwards_in,
        }
    }

    fn of(h: &HeldView) -> Self {
        let editor = editor_for(h);
        let mut e = Editing {
            id: h.id,
            kind: h.kind,
            body0: editor.body.as_deref().map(Arc::from),
            head0: Arc::clone(&h.head),
            loading: matches!(h.body, HeldBody::TextLen { .. }),
            invisible: 0,
            editor,
            title: item_title(h),
            forwards_in: h.forwards_in,
        };
        e.count_invisible();
        e
    }

    fn count_invisible(&mut self) {
        self.invisible = invisible_count(&self.editor.head)
            + self.editor.body.as_deref().map_or(0, invisible_count);
    }

    /// Whether the user changed the head or the body.
    fn changed(&self) -> bool {
        *self.editor.head != *self.head0 || self.editor.body.as_deref() != self.body0.as_deref()
    }

    /// Forward, or ForwardEdited with what changed (`body: None` keeps the
    /// body as held).
    fn forward(&self, device: &str) -> InterceptCommand {
        let head_changed = *self.editor.head != *self.head0;
        let body_changed = self.editor.body.as_deref() != self.body0.as_deref();
        if !head_changed && !body_changed {
            return InterceptCommand::Forward {
                device: device.to_string(),
                id: self.id,
            };
        }
        InterceptCommand::ForwardEdited {
            device: device.to_string(),
            id: self.id,
            head: self.editor.head.clone(),
            body: if body_changed {
                self.editor.body.clone()
            } else {
                None
            },
        }
    }
}

/// Lengths only: the edited text may hold credentials.
impl fmt::Debug for Editing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Editing")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("editor", &self.editor)
            .finish_non_exhaustive()
    }
}

/// A verdict asked for this pass.
enum Verdict {
    Forward,
    Drop,
}

#[derive(Debug, Default)]
pub struct InterceptView {
    /// Intercept is on for the device (as the core last said).
    pub on: bool,
    /// The device runs.
    pub running: bool,
    /// The device's proxy is on.
    pub proxy_on: bool,
    /// Why the last switch on failed, plain text.
    error: Option<String>,
    /// The held items changed: pull them again.
    stale: bool,
    /// The settings in use (from the live settings).
    settings: InterceptSettings,
    /// A change sent to the core and not yet in the live settings, and
    /// when: shown instead of them until it is there (or for
    /// [`PENDING_FOR`], when the core refused it).
    pending: Option<(InterceptSettings, Instant)>,
    /// The pause condition being typed (sent when the field is left).
    pause_text: Option<String>,
    /// Held items at the last pull (or count).
    waiting: usize,
    /// When the list was last pulled (the countdown ticks from it).
    pulled_at: Option<Instant>,
    editing: Option<Editing>,
    /// The item whose editor was drawn in the last pass: the shortcut acts
    /// only on that one.
    shown: Option<HeldId>,
    /// The item whose editor was on screen when the pointer was last
    /// pressed: a button click acts only on that one (so a press made on
    /// another item's button never lands on one that opened meanwhile).
    armed: Option<HeldId>,
    /// The Forward button's id in the last pass (tests focus it).
    #[cfg(test)]
    forward_id: Option<Id>,
    /// The open item's body text is wanted from the core.
    want_body: Option<HeldId>,
    /// Why the core refused the last verdict on the item in the editor,
    /// plain text.
    refused: Option<String>,
    /// The item that was in the editor went away without a verdict.
    gone: bool,
    /// A verdict was sent for this item; its answer is awaited.
    sent: Option<HeldId>,
    /// Edits of held items that aren't open: kept while the user looks at
    /// another item, until the item goes or is sent.
    stash: HashMap<HeldId, Editing>,
    /// Edits sent with Forward all or the switch going off; a refusal of
    /// one of them is counted in `bulk_failed`.
    bulk: HashSet<HeldId>,
    /// Edits sent with Forward all or the switch that couldn't be applied
    /// (they went on unchanged), and the last reason, plain text.
    bulk_failed: Option<(usize, String)>,
}

impl InterceptView {
    /// A core event (each window gets every one; `device` is this
    /// window's device).
    pub fn on_event(&mut self, device: &str, e: &Event) {
        match e {
            Event::InterceptState {
                device: d,
                on,
                error,
            } if d == device => {
                self.on = *on;
                self.error = error.as_ref().map(super::traffic::error_line);
                self.stale = true;
            }
            Event::InterceptChanged { device: d } if d == device => self.stale = true,
            Event::InterceptRefused {
                device: d,
                id,
                reason,
            } if d == device => {
                if self.sent == Some(*id) {
                    self.sent = None;
                }
                if self.bulk.remove(id) {
                    // Sent with Forward all or the switch: the item went on
                    // unchanged after it.
                    let reason = sanitize_line(&truncate(reason, REASON_CHARS), false);
                    let n = self.bulk_failed.as_ref().map_or(0, |(n, _)| *n);
                    self.bulk_failed = Some((n + 1, reason));
                    return;
                }
                if self.editing.as_ref().is_some_and(|e| e.id == *id) {
                    self.refused = Some(sanitize_line(&truncate(reason, REASON_CHARS), false));
                }
            }
            Event::InterceptSettings(s) => self.set_settings(s),
            _ => {}
        }
    }

    /// The live settings (every pass, and the core's echo). A change of
    /// ours not in them yet stays shown until it is (or it times out).
    pub fn set_settings(&mut self, s: &InterceptSettings) {
        if let Some((mine, at)) = &self.pending {
            if mine != s && at.elapsed() < PENDING_FOR {
                return;
            }
            self.pending = None;
        }
        if self.settings != *s {
            if self.pause_text.as_deref() == Some(s.pause_when.as_str()) {
                self.pause_text = None;
            }
            self.settings = s.clone();
        }
    }

    /// Sends new settings; they show until the live ones have them.
    pub fn send_settings(&mut self, s: InterceptSettings, out: &mut Vec<Command>) {
        self.settings = s.clone();
        self.pending = Some((s.clone(), Instant::now()));
        out.push(Command::Intercept(InterceptCommand::SetSettings(s)));
    }

    /// The settings in use.
    pub fn settings(&self) -> InterceptSettings {
        self.settings.clone()
    }

    /// Whether the held items changed since this was last asked.
    pub fn take_stale(&mut self) -> bool {
        std::mem::take(&mut self.stale)
    }

    /// The number of held items (pulled without the list).
    pub fn set_waiting(&mut self, n: usize) {
        self.waiting = n;
    }

    /// The device's held items (light views), pulled at `now`: the editor
    /// follows them. An item that went away by itself leaves the editor
    /// empty with a note (nothing else opens until a row is picked); after
    /// the user's own verdict, or with nothing open before, the oldest
    /// opens.
    pub fn held_changed(&mut self, held: &[HeldView], now: Instant) {
        self.pulled_at = Some(now);
        self.follow(held);
    }

    /// The editor follows `held` (see [`held_changed`](Self::held_changed)).
    fn follow(&mut self, held: &[HeldView]) {
        self.waiting = held.len();
        if !self.stash.is_empty() {
            self.stash.retain(|id, _| held.iter().any(|h| h.id == *id));
        }
        if let Some(e) = &mut self.editing {
            match held.iter().find(|h| h.id == e.id) {
                Some(h) => {
                    e.title = item_title(h);
                    e.forwards_in = h.forwards_in;
                }
                None => {
                    self.gone = self.sent != Some(e.id);
                    self.editing = None;
                    self.want_body = None;
                    self.refused = None;
                    self.sent = None;
                }
            }
        }
        if self.editing.is_none()
            && !self.gone
            && let Some(h) = held.first()
        {
            self.open(h);
        }
    }

    /// Opens `h` in the editor. The open item's edit is kept (an item the
    /// user changed and then left keeps its change), and an item opened
    /// again gets its kept edit back.
    fn open(&mut self, h: &HeldView) {
        if let Some(cur) = self.editing.take()
            && cur.changed()
            && self.sent != Some(cur.id)
        {
            self.stash.insert(cur.id, cur);
        }
        let e = match self.stash.remove(&h.id) {
            Some(mut kept) => {
                kept.title = item_title(h);
                kept.forwards_in = h.forwards_in;
                kept
            }
            None => Editing::of(h),
        };
        self.want_body = e.loading.then_some(e.id);
        self.editing = Some(e);
        self.refused = None;
        self.sent = None;
        self.gone = false;
    }

    /// The open item whose body text should be fetched (once).
    pub fn take_body_wanted(&mut self) -> Option<HeldId> {
        self.want_body.take()
    }

    /// Whether a body fetch waits.
    pub fn body_wanted(&self) -> bool {
        self.want_body.is_some()
    }

    /// The open item with its body (`None`: it is gone; the next pull
    /// says so).
    pub fn body_arrived(&mut self, id: HeldId, full: Option<HeldView>) {
        let Some(e) = self.editing.as_mut().filter(|e| e.id == id && e.loading) else {
            return;
        };
        let Some(full) = full else {
            return;
        };
        e.loading = false;
        let text: Option<Arc<str>> = match &full.body {
            HeldBody::Text(t) => Some(Arc::clone(t)),
            HeldBody::Empty => Some(Arc::from("")),
            _ => None,
        };
        let fresh = editor_for(&full);
        e.editor.body_note = fresh.body_note;
        e.editor.body = text.as_deref().map(str::to_string);
        e.body0 = text;
        e.count_invisible();
    }

    /// Held items at the last pull (or count).
    pub fn waiting(&self) -> usize {
        self.waiting
    }

    /// The device stopped: Intercept is off and nothing is held.
    pub fn device_stopped(&mut self) {
        self.on = false;
        self.waiting = 0;
        self.editing = None;
        self.shown = None;
        self.armed = None;
        self.want_body = None;
        self.refused = None;
        self.gone = false;
        self.sent = None;
        self.stash.clear();
        self.bulk.clear();
    }

    /// The edits made to held items (the open one and those kept), as the
    /// commands that send them, each marked as sent in bulk: Forward all
    /// and the switch going off send them first, so each goes on with its
    /// edit, checked as Forward checks it (a refused one stays held and so
    /// goes on unchanged with the rest, and is counted for the note). Only
    /// these two do: the other ways out (proxy off, window close, device
    /// stop, quit) release every held item unchanged, in the core.
    fn pending_edits(&mut self, device: &str) -> Vec<Command> {
        let mut edits: Vec<Editing> = self.stash.drain().map(|(_, e)| e).collect();
        if let Some(e) = &self.editing
            && self.sent != Some(e.id)
            && e.changed()
        {
            edits.push(Editing::clone_of(e));
        }
        edits.sort_by_key(|e| e.id.0);
        self.bulk.clear();
        self.bulk_failed = None;
        edits
            .iter()
            .filter(|e| e.changed())
            .map(|e| {
                self.bulk.insert(e.id);
                Command::Intercept(e.forward(device))
            })
            .collect()
    }

    /// "N edits couldn't be applied: <reason>" after Forward all or the
    /// switch, when the core refused some of the edits sent with it.
    pub fn bulk_note(&self) -> Option<String> {
        self.bulk_failed.as_ref().map(|(n, reason)| {
            let edits = if *n == 1 { "edit" } else { "edits" };
            format!("{n} {edits} couldn't be applied: {reason}")
        })
    }

    /// The editor of the open item.
    #[cfg(test)]
    pub fn editor(&mut self) -> Option<&mut RawEditor> {
        self.editing.as_mut().map(|e| &mut e.editor)
    }

    /// The view: switch, settings, queue and editor. `held` are the
    /// device's held items (light views), oldest first.
    pub fn ui(&mut self, ui: &mut Ui, id: &str, held: &[HeldView], out: &mut Vec<Command>) {
        if !held.is_empty() {
            // The countdown ticks locally.
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        self.follow(held);
        self.controls(ui, id, out);
        ui.add_space(4.0);
        let room = ui.available_height();
        let queue = (room * QUEUE_SHARE).max(QUEUE_MIN).min(room);
        self.queue(ui, id, held, queue);
        ui.add_space(6.0);
        self.editor_card(ui, id, out);
    }

    /// Time since the list was pulled.
    fn elapsed(&self) -> Duration {
        self.pulled_at.map_or(Duration::ZERO, |t| t.elapsed())
    }

    /// The switch, Forward all, the pause condition and the choices.
    fn controls(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let p = theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            let response =
                ui.add_enabled(self.running, Button::selectable(self.on, INTERCEPT_LABEL));
            if self.running {
                let hover = if self.on {
                    INTERCEPT_HOVER_ON
                } else {
                    INTERCEPT_HOVER_OFF
                };
                if response.on_hover_text(hover).clicked() {
                    self.error = None;
                    let device = id.to_string();
                    if self.on {
                        // What the user edited goes on with the edit.
                        out.extend(self.pending_edits(id));
                        out.push(Command::Intercept(InterceptCommand::Off(device)));
                    } else {
                        self.bulk_failed = None;
                        out.push(Command::Intercept(InterceptCommand::On(device)));
                    }
                }
            } else {
                response.on_disabled_hover_text(NOT_RUNNING);
            }
            if self.on {
                ui.label(
                    RichText::new(format!("On · {} waiting", self.waiting)).color(p.warn_text),
                );
            }
            let all = ui
                .add_enabled(self.waiting > 0, Button::new(FORWARD_ALL))
                .on_hover_text("Send everything waiting on, with the edits you made to it")
                .on_disabled_hover_text("Nothing is waiting");
            if all.clicked() {
                out.extend(self.pending_edits(id));
                out.push(Command::Intercept(InterceptCommand::ForwardAll(
                    id.to_string(),
                )));
            }
        });
        if let Some(note) = self.bulk_note() {
            ui.add(Label::new(RichText::new(note).color(p.warn_text)).wrap());
        }
        if let Some(e) = &self.error {
            ui.add(Label::new(RichText::new(e.as_str()).color(p.bad_text)).wrap());
        }
        if self.on && !self.proxy_on {
            muted(ui, PROXY_OFF_NOTE);
        }
        // The pause condition: the traffic filter's language, sent when
        // the field is left (Enter, Tab or a click elsewhere).
        let mut text = self
            .pause_text
            .clone()
            .unwrap_or_else(|| self.settings.pause_when.clone());
        let left = ui
            .horizontal(|ui| {
                let icon = super::logquery_bar::info_icon_width(ui);
                let r = ui.add(
                    TextEdit::singleline(&mut text)
                        .id(Id::unique(("intercept-pause", id)))
                        .hint_text(PAUSE_HINT)
                        .char_limit(MAX_QUERY_CHARS)
                        .desired_width((ui.available_width() - icon).max(120.0)),
                );
                super::logquery_bar::info_icon(ui, &super::traffic::traffic_help_text());
                if r.changed() {
                    self.pause_text = Some(text.clone());
                }
                r.lost_focus()
            })
            .inner;
        let problem = self.pause_text.as_ref().and_then(|t| {
            InterceptSettings {
                pause_when: t.clone(),
                ..self.settings.clone()
            }
            .problem()
        });
        if let Some(problem) = &problem {
            let line = sanitize_line(&truncate(problem, REASON_CHARS), false);
            ui.label(RichText::new(line).color(p.bad_text).small());
        }
        if left
            && problem.is_none()
            && let Some(t) = self.pause_text.take()
            && t != self.settings.pause_when
        {
            let s = InterceptSettings {
                pause_when: t,
                ..self.settings.clone()
            };
            self.send_settings(s, out);
        }
        let mut s = self.settings.clone();
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            changed |= ui.checkbox(&mut s.requests, REQUESTS).changed();
            changed |= ui.checkbox(&mut s.responses, RESPONSES).changed();
            changed |= ui.checkbox(&mut s.skip_static, SKIP_STATIC).changed();
            ui.horizontal(|ui| {
                ui.label("Forward automatically after");
                egui::ComboBox::from_id_salt(("intercept-auto", id))
                    .width(44.0)
                    .selected_text(minutes_text(s.auto_forward_secs))
                    .show_ui(ui, |ui| {
                        for m in 1u16..=4 {
                            if ui
                                .selectable_label(s.auto_forward_secs == m * 60, m.to_string())
                                .clicked()
                            {
                                s.auto_forward_secs = m * 60;
                                changed = true;
                            }
                        }
                    });
                ui.label("min");
            });
        });
        if changed && s != self.settings {
            self.send_settings(s, out);
        }
    }

    /// The held items, oldest first; a click opens one in the editor.
    fn queue(&mut self, ui: &mut Ui, id: &str, held: &[HeldView], height: f32) {
        let p = theme::palette_of(ui);
        let open = self.editing.as_ref().map(|e| e.id);
        let elapsed = self.elapsed();
        let mut clicked = None;
        ui.allocate_ui(vec2(ui.available_width(), height), |ui| {
            super::list_background(ui, height);
            if held.is_empty() {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(8.0);
                    muted(ui, EMPTY_QUEUE);
                });
                ui.allocate_space(ui.available_size());
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt(("intercept-queue", id))
                .auto_shrink([false, false])
                .max_height(height)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for h in held {
                        let row = ui.spacing().interact_size.y.max(ROW_HEIGHT);
                        let (rect, r) = ui.allocate_exact_size(
                            vec2(ui.available_width(), row),
                            egui::Sense::click(),
                        );
                        let selected = open == Some(h.id);
                        if selected {
                            ui.painter().rect_filled(rect, 4.0, p.accent);
                        } else if r.hovered() {
                            ui.painter().rect_filled(rect, 4.0, p.elevated);
                        }
                        let color = if selected { p.on_accent } else { p.text };
                        let galley = egui::WidgetText::from(
                            RichText::new(queue_row(h, elapsed))
                                .monospace()
                                .color(color),
                        )
                        .into_galley(
                            ui,
                            Some(egui::TextWrapMode::Truncate),
                            (rect.width() - 2.0 * ROW_PAD).max(0.0),
                            egui::TextStyle::Monospace,
                        );
                        let at = egui::pos2(
                            rect.left() + ROW_PAD,
                            rect.center().y - galley.size().y / 2.0,
                        );
                        ui.painter().galley(at, galley, color);
                        if r.clicked() {
                            clicked = Some(h);
                        }
                    }
                });
        });
        if let Some(h) = clicked
            && open != Some(h.id)
        {
            self.open(h);
        }
    }

    /// The open item: what it is, its countdown, Forward and Drop, and
    /// its head and body. A verdict (button or ⌘/Ctrl+Enter) is taken only
    /// for the item whose editor was already drawn in the last pass, so it
    /// never lands on one that just opened.
    fn editor_card(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let p = theme::palette_of(ui);
        let shown_before = self.shown.take();
        if ui.input(|i| i.pointer.any_pressed()) {
            self.armed = shown_before;
        }
        let elapsed = self.elapsed();
        let Some(e) = &mut self.editing else {
            if self.gone {
                muted(ui, GONE_NOTE);
            }
            return;
        };
        let busy = self.sent == Some(e.id);
        let seen = shown_before == Some(e.id);
        let armed = self.armed == Some(e.id);
        let mut mouse = false;
        let mut forward_id = None;
        let editor_id = Id::unique(("intercept-editor", id, e.id.0));
        // ⌘/Ctrl+Enter alone, with the focus in the editor or nowhere.
        let focus = ui.memory(|m| m.focused());
        let in_editor = focus.is_none_or(|f| {
            f == RawEditor::head_id(editor_id) || f == RawEditor::body_id(editor_id)
        });
        let shortcut = !busy
            && in_editor
            && ui.input_mut(|i| {
                // `consume_key` alone would also take ⌘⇧Enter.
                let alone = i.events.iter().any(|e| {
                    matches!(e, egui::Event::Key { key: Key::Enter, pressed: true, modifiers, .. }
                        if modifiers.command_only())
                });
                alone && i.consume_key(Modifiers::COMMAND, Key::Enter)
            });
        let mut verdict = shortcut.then_some(Verdict::Forward);
        let mut edited = false;
        let refused = self.refused.clone();
        egui::Frame::new()
            .fill(p.elevated)
            .stroke(egui::Stroke::new(1.0, p.border))
            .corner_radius(theme::card_radius())
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let left = e.forwards_in.saturating_sub(elapsed);
                    let countdown = format!("Forwards in {}", countdown_text(left));
                    let layout = egui::Layout::right_to_left(egui::Align::Center);
                    ui.with_layout(layout, |ui| {
                        ui.label(RichText::new(countdown).color(p.warn_text));
                        ui.add(
                            Label::new(RichText::new(e.title.as_str()).monospace().strong())
                                .truncate(),
                        );
                    });
                });
                ui.horizontal(|ui| {
                    let forward = ui
                        .add_enabled(!busy, Button::new(FORWARD))
                        .on_hover_text("Send it on, with your changes (⌘/Ctrl+Enter)");
                    let drop = ui
                        .add_enabled(!busy, Button::new(DROP))
                        .on_hover_text("Don't send it on; the device gets a 502 (Bad Gateway)");
                    if busy {
                        ui.spinner();
                    }
                    forward_id = Some(forward.id);
                    // A mouse click must have begun on this item; a
                    // keyboard or screen reader press needs only that it
                    // was shown (`seen`).
                    let by_mouse = |r: &egui::Response| r.clicked_by(egui::PointerButton::Primary);
                    if forward.clicked() {
                        verdict = Some(Verdict::Forward);
                        mouse = by_mouse(&forward);
                    }
                    if drop.clicked() {
                        verdict = Some(Verdict::Drop);
                        mouse = by_mouse(&drop);
                    }
                });
                ui.add_space(4.0);
                // The reason of a refused edit stays in view under the
                // fields.
                let reserve = if refused.is_some() { REFUSED_ROOM } else { 0.0 };
                egui::ScrollArea::vertical()
                    .id_salt(("intercept-editor-scroll", id))
                    .auto_shrink([false, true])
                    .max_height((ui.available_height() - reserve).max(60.0))
                    .show(ui, |ui| {
                        edited |= e.editor.head_ui(ui, editor_id, busy);
                        if e.kind == HeldKind::Request {
                            ui.label(RichText::new(HOST_NOTE).color(p.muted).small());
                        }
                        if e.invisible > 0 {
                            ui.label(
                                RichText::new(invisible_note(e.invisible))
                                    .color(p.warn_text)
                                    .small(),
                            );
                        }
                        edited |= e.editor.body_ui(ui, editor_id, busy);
                    });
                if let Some(reason) = &refused {
                    ui.add(Label::new(RichText::new(reason.as_str()).color(p.bad_text)).wrap());
                }
            });
        if edited {
            e.count_invisible();
        }
        let command = match verdict {
            Some(_) if busy || !seen || (mouse && !armed) => None,
            Some(Verdict::Forward) => Some(e.forward(id)),
            Some(Verdict::Drop) => Some(InterceptCommand::Drop {
                device: id.to_string(),
                id: e.id,
            }),
            None => None,
        };
        let held_id = e.id;
        self.shown = Some(held_id);
        #[cfg(test)]
        {
            self.forward_id = forward_id;
        }
        #[cfg(not(test))]
        let _ = forward_id;
        if edited {
            self.refused = None;
        }
        if let Some(command) = command {
            out.push(Command::Intercept(command));
            self.sent = Some(held_id);
            self.refused = None;
        }
    }
}

#[cfg(test)]
pub mod testing {
    //! Held items for the tests.

    use aemu_core::{
        FlowStore, HeldBody, HeldId, HeldKind, HeldView, NewFlow, OffsetDateTime, Origin, Protocol,
        StoreLimits, Transport,
    };
    use std::time::Duration;

    /// A held request (or response, `status`) to `host` and `path`.
    pub fn held(id: u64, kind: HeldKind, host: &str, path: &str, body: HeldBody) -> HeldView {
        let dir = tempfile::tempdir().expect("dir");
        let store = FlowStore::new(dir.path().join("spill"), StoreLimits::default());
        let flow = store.begin(
            NewFlow {
                started: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: host.into(),
                path: path.into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: Origin::Device,
            },
            vec![],
        );
        let mut summary = store.summaries_since(0, 10).rows.remove(0);
        summary.package = Some("com.example.app".into());
        let head = match kind {
            HeldKind::Request => {
                summary.status = None;
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n")
            }
            HeldKind::Response => {
                summary.status = Some(200);
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n".to_string()
            }
        };
        HeldView {
            id: HeldId(id),
            kind,
            flow,
            summary,
            head: head.into(),
            body,
            held_for: Duration::from_secs(28),
            forwards_in: Duration::from_secs(92),
        }
    }

    pub fn request(id: u64) -> HeldView {
        held(
            id,
            HeldKind::Request,
            "api.test",
            "/v1/items?page=2",
            HeldBody::Empty,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{held, request};
    use super::*;
    use crate::panels::table;
    use aemu_core::InterceptCommand;

    /// One pass of the view: its commands and the texts drawn (with where).
    fn pass(
        ctx: &egui::Context,
        v: &mut InterceptView,
        held: &[HeldView],
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let input = table::testing::input((900.0, 900.0), events);
        let mut output = ctx.run_ui(input, |ui| v.ui(ui, "d", held, &mut out));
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

    fn drawn(v: &mut InterceptView, held: &[HeldView]) -> Vec<(String, egui::Rect)> {
        let ctx = egui::Context::default();
        pass(&ctx, v, held, vec![]);
        pass(&ctx, v, held, vec![]).1
    }

    fn texts(v: &mut InterceptView, held: &[HeldView]) -> Vec<String> {
        drawn(v, held).into_iter().map(|(t, _)| t).collect()
    }

    /// Clicks the text `label`; the commands it sent.
    fn click(v: &mut InterceptView, held: &[HeldView], label: &str) -> Vec<Command> {
        let ctx = egui::Context::default();
        pass(&ctx, v, held, vec![]);
        let (_, texts) = pass(&ctx, v, held, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(&ctx, v, held, down).0;
        out.extend(pass(&ctx, v, held, up).0);
        out
    }

    fn view() -> InterceptView {
        InterceptView {
            on: true,
            running: true,
            proxy_on: true,
            ..InterceptView::default()
        }
    }

    #[test]
    fn forward_sends_forward_edited_only_when_changed() {
        let held = [request(1)];
        // Unchanged: a plain Forward.
        let mut v = view();
        let out = click(&mut v, &held, FORWARD);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Forward { device, id: HeldId(1) })] if device == "d"
            ),
            "{out:?}"
        );
        // A changed head: ForwardEdited with the head, the body kept.
        let mut v = view();
        v.held_changed(&held, std::time::Instant::now());
        v.editor().expect("editor").head.push_str("X-Test: 1\r\n");
        let out = click(&mut v, &held, FORWARD);
        match out.as_slice() {
            [
                Command::Intercept(InterceptCommand::ForwardEdited {
                    device,
                    id: HeldId(1),
                    head,
                    body: None,
                }),
            ] => {
                assert_eq!(device, "d");
                assert!(head.ends_with("X-Test: 1\r\n"));
            }
            other => panic!("{other:?}"),
        }
        // A changed body is sent too.
        let mut v = view();
        v.held_changed(&held, std::time::Instant::now());
        *v.editor().expect("editor").body.as_mut().expect("body") = "a=1".into();
        let out = click(&mut v, &held, FORWARD);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::ForwardEdited { body: Some(b), .. })] if b == "a=1"
            ),
            "{out:?}"
        );
        // ⌘/Ctrl+Enter forwards too.
        let mut v = view();
        let ctx = egui::Context::default();
        pass(&ctx, &mut v, &held, vec![]);
        let key = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        };
        let (out, _) = pass(&ctx, &mut v, &held, vec![key]);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Forward {
                    id: HeldId(1),
                    ..
                })]
            ),
            "{out:?}"
        );
    }

    #[test]
    fn drop_sends_drop() {
        let held = [request(4)];
        let mut v = view();
        let out = click(&mut v, &held, DROP);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Drop { device, id: HeldId(4) })] if device == "d"
            ),
            "{out:?}"
        );
    }

    /// Changes the open item's path in its editor, as the user types it.
    fn edit_path(v: &mut InterceptView, to: &str) {
        let e = v.editor().expect("an item is open");
        e.head = e.head.replace("/v1/items?page=2", to);
    }

    /// The edits sent (held id and head) and the last command.
    fn edits_then(out: &[Command]) -> (Vec<(u64, String)>, Option<&Command>) {
        let edits = out
            .iter()
            .filter_map(|c| match c {
                Command::Intercept(InterceptCommand::ForwardEdited { id, head, .. }) => {
                    Some((id.0, head.clone()))
                }
                _ => None,
            })
            .collect();
        (edits, out.last())
    }

    #[test]
    fn switching_held_items_keeps_each_edit() {
        let held = [request(1), request(2)];
        let mut v = view();
        drawn(&mut v, &held);
        edit_path(&mut v, "/one");
        v.open(&held[1]);
        assert!(v.editor().is_some_and(|e| e.head.contains("/v1/items")));
        edit_path(&mut v, "/two");
        v.open(&held[0]);
        assert!(v.editor().is_some_and(|e| e.head.starts_with("GET /one ")));
        v.open(&held[1]);
        assert!(v.editor().is_some_and(|e| e.head.starts_with("GET /two ")));
        // Forward sends the open item's own edit.
        let out = click(&mut v, &held, FORWARD);
        let (edits, _) = edits_then(&out);
        assert_eq!(edits.len(), 1, "{out:?}");
        assert_eq!(edits[0].0, 2);
        assert!(edits[0].1.starts_with("GET /two "));
        // An item that went away takes its kept edit with it.
        v.held_changed(&held[1..], Instant::now());
        assert!(v.stash.is_empty());
    }

    #[test]
    fn forward_all_applies_pending_edits() {
        let held = [request(1), request(2), request(3)];
        let mut v = view();
        drawn(&mut v, &held);
        edit_path(&mut v, "/one");
        v.open(&held[1]);
        edit_path(&mut v, "/two");
        // The third is open, unchanged.
        v.open(&held[2]);
        let out = click(&mut v, &held, FORWARD_ALL);
        let (edits, last) = edits_then(&out);
        assert_eq!(
            edits.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [1, 2],
            "{out:?}"
        );
        assert!(edits[0].1.starts_with("GET /one ") && edits[1].1.starts_with("GET /two "));
        assert!(
            matches!(last, Some(Command::Intercept(InterceptCommand::ForwardAll(d))) if d == "d"),
            "{out:?}"
        );
        assert_eq!(out.len(), 3, "the edits, then Forward all: {out:?}");
        // The open item's edit goes too.
        let mut v = view();
        drawn(&mut v, &held);
        edit_path(&mut v, "/open");
        let (edits, _) = edits_then(&click(&mut v, &held, FORWARD_ALL));
        assert_eq!(edits.len(), 1);
        assert!(edits[0].1.starts_with("GET /open "));
    }

    #[test]
    fn intercept_off_applies_pending_edits() {
        let held = [request(1), request(2)];
        let mut v = view();
        drawn(&mut v, &held);
        edit_path(&mut v, "/one");
        v.open(&held[1]);
        let out = click(&mut v, &held, INTERCEPT_LABEL);
        let (edits, last) = edits_then(&out);
        assert_eq!(edits.len(), 1, "{out:?}");
        assert_eq!(edits[0].0, 1);
        assert!(
            matches!(last, Some(Command::Intercept(InterceptCommand::Off(d))) if d == "d"),
            "{out:?}"
        );
        // Turning it on sends no edits.
        let mut off = InterceptView {
            on: false,
            ..view()
        };
        let out = click(&mut off, &[], INTERCEPT_LABEL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::On(_))]
            ),
            "{out:?}"
        );
    }

    #[test]
    fn invalid_pending_edit_goes_unchanged_with_a_note() {
        let held = [request(1), request(2)];
        let mut v = view();
        drawn(&mut v, &held);
        edit_path(&mut v, "/one");
        v.open(&held[1]);
        edit_path(&mut v, "/two");
        let out = click(&mut v, &held, FORWARD_ALL);
        assert_eq!(edits_then(&out).0.len(), 2);
        // The core refused the first edit: that item stayed held and went
        // on unchanged with Forward all (the core's test checks that).
        let refused = |id| Event::InterceptRefused {
            device: "d".into(),
            id: HeldId(id),
            reason: "Line 3 has a lone CR\u{1b}".into(),
        };
        v.on_event("d", &refused(1));
        let note = "1 edit couldn't be applied: Line 3 has a lone CR␛";
        let shown = texts(&mut v, &[]);
        assert!(shown.iter().any(|t| t == note), "{shown:?}");
        v.on_event("d", &refused(2));
        assert_eq!(
            v.bulk_note().as_deref(),
            Some("2 edits couldn't be applied: Line 3 has a lone CR␛")
        );
        // A refusal of an item that wasn't sent in bulk isn't counted.
        v.on_event("d", &refused(9));
        assert!(v.bulk_note().is_some_and(|n| n.starts_with("2 edits")));
        // The next Forward all starts afresh.
        click(&mut v, &held, FORWARD_ALL);
        assert_eq!(v.bulk_note(), None);
    }

    #[test]
    fn forward_all_sends_forward_all() {
        let held = [request(1), request(2)];
        let mut v = view();
        let out = click(&mut v, &held, FORWARD_ALL);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::ForwardAll(device))] if device == "d"
            ),
            "{out:?}"
        );
        // Nothing waiting: nothing to send.
        let mut v = view();
        assert!(click(&mut v, &[], FORWARD_ALL).is_empty());
    }

    #[test]
    fn refused_edit_shows_the_reason_under_the_editor() {
        let held = [request(1)];
        let mut v = view();
        v.held_changed(&held, std::time::Instant::now());
        v.editor().expect("editor").head.push_str("broken\r\n");
        click(&mut v, &held, FORWARD);
        let reason = "Line 3 isn't a header (name: value)";
        let refused = |device: &str| Event::InterceptRefused {
            device: device.into(),
            id: HeldId(1),
            reason: reason.into(),
        };
        v.on_event("d", &refused("other"));
        assert!(!texts(&mut v, &held).contains(&reason.to_owned()));
        v.on_event("d", &refused("d"));
        let shown = drawn(&mut v, &held);
        let at = |label: &str| {
            shown
                .iter()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
        };
        assert!(at(reason).min.y > at(FORWARD).max.y, "under the editor");
        // The editor keeps the edit, and Forward can be used again.
        assert!(v.editor().expect("editor").head.ends_with("broken\r\n"));
        let out = click(&mut v, &held, FORWARD);
        assert!(matches!(
            out.as_slice(),
            [Command::Intercept(InterceptCommand::ForwardEdited { .. })]
        ));
    }

    #[test]
    fn binary_body_shows_a_note_not_an_editor() {
        let h = held(
            1,
            HeldKind::Request,
            "api.test",
            "/upload",
            HeldBody::Binary { len: 2048 },
        );
        assert_eq!(binary_note(2048), "Binary body, 2048 bytes, kept");
        let e = editor_for(&h);
        assert_eq!(e.body, None);
        assert_eq!(
            e.body_note.as_deref(),
            Some("Binary body, 2048 bytes, kept")
        );
        let mut v = view();
        assert!(texts(&mut v, &[h]).contains(&binary_note(2048)));
        // A text body is editable; an empty one too.
        let t = held(
            2,
            HeldKind::Request,
            "a.test",
            "/",
            HeldBody::Text("x=1".into()),
        );
        assert_eq!(editor_for(&t).body.as_deref(), Some("x=1"));
        assert_eq!(editor_for(&request(3)).body.as_deref(), Some(""));
    }

    #[test]
    fn large_body_says_head_only() {
        let h = held(
            1,
            HeldKind::Response,
            "cdn.test",
            "/big",
            HeldBody::TooLarge,
        );
        let e = editor_for(&h);
        assert_eq!(e.body, None);
        assert_eq!(e.body_note.as_deref(), Some(TOO_LARGE_NOTE));
        let mut v = view();
        let shown = texts(&mut v, &[h]);
        assert!(shown.contains(&TOO_LARGE_NOTE.to_owned()), "{shown:?}");
        // A response has no Host note.
        assert!(!shown.contains(&HOST_NOTE.to_owned()));
        // A request has.
        let mut v = view();
        assert!(texts(&mut v, &[request(2)]).contains(&HOST_NOTE.to_owned()));
    }

    #[test]
    fn countdown_text_formats_minutes_and_seconds() {
        assert_eq!(countdown_text(Duration::from_secs(92)), "1:32");
        assert_eq!(countdown_text(Duration::from_secs(240)), "4:00");
        assert_eq!(countdown_text(Duration::from_secs(9)), "0:09");
        assert_eq!(countdown_text(Duration::from_millis(91_200)), "1:32");
        assert_eq!(countdown_text(Duration::ZERO), "0:00");
        // The queue rows say it.
        let mut v = view();
        let response = held(2, HeldKind::Response, "api.test", "/v1", HeldBody::Empty);
        let shown = texts(&mut v, &[request(1), response]);
        assert!(
            shown.contains(
                &"→ GET api.test/v1/items?page=2 · com.example.app · forwards in 1:32".to_owned()
            ),
            "{shown:?}"
        );
        assert!(
            shown.contains(&"← 200 api.test/v1 · forwards in 1:32".to_owned()),
            "{shown:?}"
        );
    }

    #[test]
    fn item_gone_clears_the_editor() {
        let held = [request(1)];
        let mut v = view();
        assert!(!texts(&mut v, &held).contains(&EMPTY_QUEUE.to_owned()));
        assert!(v.editor().is_some());
        // Its app went away: the core says the held items changed.
        v.on_event("d", &Event::InterceptChanged { device: "d".into() });
        assert!(v.take_stale());
        assert!(!v.take_stale(), "taken once");
        let shown = texts(&mut v, &[]);
        assert!(v.editor().is_none());
        assert!(shown.contains(&EMPTY_QUEUE.to_owned()), "{shown:?}");
        assert!(shown.contains(&GONE_NOTE.to_owned()), "{shown:?}");
        // A verdict answered after it left changes nothing.
        v.on_event(
            "d",
            &Event::InterceptRefused {
                device: "d".into(),
                id: HeldId(1),
                reason: GONE_NOTE.into(),
            },
        );
        assert!(v.editor().is_none());
        // One forwarded by the user goes without the note, and the next
        // one opens.
        let two = [request(1), request(2)];
        let mut v = view();
        click(&mut v, &two, FORWARD);
        let shown = texts(&mut v, &two[1..]);
        assert!(!shown.contains(&GONE_NOTE.to_owned()), "{shown:?}");
        assert_eq!(v.waiting(), 1);
        assert!(v.editor().is_some());
    }

    fn at(texts: &[(String, egui::Rect)], label: &str) -> egui::Pos2 {
        texts
            .iter()
            .find(|(t, _)| t == label)
            .unwrap_or_else(|| panic!("{label} in {texts:?}"))
            .1
            .center()
    }

    fn cmd_enter(modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn a_verdict_never_lands_on_an_item_the_user_did_not_open() {
        let two = [request(1), request(2)];
        let ctx = egui::Context::default();
        let mut v = view();
        pass(&ctx, &mut v, &two, vec![]);
        let (_, texts) = pass(&ctx, &mut v, &two, vec![]);
        let forward = at(&texts, FORWARD);
        // Item 1 leaves by itself: nothing else opens, the note says so.
        let rest = &two[1..];
        v.held_changed(rest, Instant::now());
        let (_, texts) = pass(&ctx, &mut v, rest, vec![]);
        assert!(v.editor().is_none());
        assert!(texts.iter().any(|(t, _)| t == GONE_NOTE), "{texts:?}");
        assert!(!texts.iter().any(|(t, _)| t == FORWARD), "{texts:?}");
        // Forward clicked where it was, and the shortcut: nothing is sent.
        let [down, up] = table::testing::click_at(forward);
        assert!(pass(&ctx, &mut v, rest, down).0.is_empty());
        assert!(pass(&ctx, &mut v, rest, up).0.is_empty());
        let (out, _) = pass(
            &ctx,
            &mut v,
            rest,
            vec![cmd_enter(egui::Modifiers::COMMAND)],
        );
        assert!(out.is_empty(), "{out:?}");
        // The user picks the row: then Forward acts on it.
        let row = queue_row(&two[1], Duration::ZERO);
        let (_, texts) = pass(&ctx, &mut v, rest, vec![]);
        let [down, up] = table::testing::click_at(at(&texts, &row));
        pass(&ctx, &mut v, rest, down);
        pass(&ctx, &mut v, rest, up);
        assert!(!texts_of(pass(&ctx, &mut v, rest, vec![]).1).contains(&GONE_NOTE.to_owned()));
        let (out, _) = pass(
            &ctx,
            &mut v,
            rest,
            vec![cmd_enter(egui::Modifiers::COMMAND)],
        );
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Forward {
                    id: HeldId(2),
                    ..
                })]
            ),
            "{out:?}"
        );

        // After the user's own Forward the next item opens, but a click in
        // the pass it appears doesn't act on it.
        let ctx = egui::Context::default();
        let mut v = view();
        let one = [request(1)];
        pass(&ctx, &mut v, &one, vec![]);
        let (_, texts) = pass(&ctx, &mut v, &one, vec![]);
        let forward = at(&texts, FORWARD);
        let [down, up] = table::testing::click_at(forward);
        pass(&ctx, &mut v, &one, down);
        assert_eq!(pass(&ctx, &mut v, &one, up).0.len(), 1, "item 1 forwarded");
        let next = [request(3)];
        let [down, up] = table::testing::click_at(forward);
        assert!(pass(&ctx, &mut v, &next, down).0.is_empty());
        assert!(
            pass(&ctx, &mut v, &next, up).0.is_empty(),
            "item 3 just opened"
        );
        assert!(v.editor().is_some());
        let [down, up] = table::testing::click_at(forward);
        pass(&ctx, &mut v, &next, down);
        let (out, _) = pass(&ctx, &mut v, &next, up);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Forward {
                    id: HeldId(3),
                    ..
                })]
            ),
            "{out:?}"
        );
    }

    #[test]
    fn forward_and_drop_work_from_the_keyboard_after_a_row_pick() {
        let two = [request(1), request(2)];
        let ctx = egui::Context::default();
        let mut v = view();
        pass(&ctx, &mut v, &two, vec![]);
        // Item 1 leaves by itself; the user picks row 2 with the mouse.
        let rest = &two[1..];
        v.held_changed(rest, Instant::now());
        let (_, texts) = pass(&ctx, &mut v, rest, vec![]);
        let row = queue_row(&two[1], Duration::ZERO);
        let [down, up] = table::testing::click_at(at(&texts, &row));
        pass(&ctx, &mut v, rest, down);
        pass(&ctx, &mut v, rest, up);
        pass(&ctx, &mut v, rest, vec![]);
        // Then Space on the focused Forward button (as Tab, or VoiceOver,
        // would press it).
        let forward = v.forward_id.expect("Forward drawn");
        ctx.memory_mut(|m| m.request_focus(forward));
        pass(&ctx, &mut v, rest, vec![]);
        let space = |pressed| egui::Event::Key {
            key: egui::Key::Space,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let mut out = pass(&ctx, &mut v, rest, vec![space(true)]).0;
        out.extend(pass(&ctx, &mut v, rest, vec![space(false)]).0);
        assert!(
            matches!(
                out.as_slice(),
                [Command::Intercept(InterceptCommand::Forward {
                    id: HeldId(2),
                    ..
                })]
            ),
            "{out:?}"
        );
    }

    fn texts_of(texts: Vec<(String, egui::Rect)>) -> Vec<String> {
        texts.into_iter().map(|(t, _)| t).collect()
    }

    #[test]
    fn the_shortcut_needs_the_editor_or_no_focus_and_only_the_command_key() {
        let held = [request(1)];
        let ctx = egui::Context::default();
        let mut v = view();
        pass(&ctx, &mut v, &held, vec![]);
        pass(&ctx, &mut v, &held, vec![]);
        let shift = egui::Modifiers {
            shift: true,
            ..egui::Modifiers::COMMAND
        };
        assert!(
            pass(&ctx, &mut v, &held, vec![cmd_enter(shift)])
                .0
                .is_empty()
        );
        // Typing in the pause condition: ⌘/Ctrl+Enter doesn't forward.
        ctx.memory_mut(|m| m.request_focus(Id::unique(("intercept-pause", "d"))));
        pass(&ctx, &mut v, &held, vec![]);
        let (out, _) = pass(
            &ctx,
            &mut v,
            &held,
            vec![cmd_enter(egui::Modifiers::COMMAND)],
        );
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn a_settings_change_shows_until_the_live_settings_have_it() {
        let mut v = view();
        let out = click(&mut v, &[], RESPONSES);
        let sent = match out.as_slice() {
            [Command::Intercept(InterceptCommand::SetSettings(s))] => s.clone(),
            other => panic!("{other:?}"),
        };
        assert!(sent.responses);
        // The live settings haven't got it yet: the choice stays.
        v.set_settings(&InterceptSettings::default());
        assert!(v.settings().responses);
        // Now they have it; later live settings count again.
        v.set_settings(&sent);
        v.set_settings(&InterceptSettings::default());
        assert!(!v.settings().responses);
    }

    #[test]
    fn invisible_characters_in_a_held_item_are_counted() {
        let mut h = request(1);
        h.head = "GET /\u{202e}x HTTP/1.1\r\nHost: a\u{200b}\r\n".into();
        let mut v = view();
        let shown = texts(&mut v, &[h]);
        assert!(shown.contains(&invisible_note(2)), "{shown:?}");
        assert_eq!(invisible_note(1), "Holds 1 invisible character");
        let mut v = view();
        assert!(
            !texts(&mut v, &[request(2)])
                .iter()
                .any(|t| t.starts_with("Holds"))
        );
    }
}
