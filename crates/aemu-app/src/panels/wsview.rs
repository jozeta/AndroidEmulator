//! The inspector's Messages tab for a WebSocket flow: the recorded messages
//! (direction, time, kind, size), a text filter, and the selected message as
//! plain text or hex.
//!
//! Every message is untrusted: text is read lossily and made plain
//! (`sanitize_text`), anything else is a hex dump, both cut to the stored
//! 64 KiB. The store is asked for a page of [`PAGE`] messages only when the
//! flow, the page or the flow's message count changed, never every frame.

use crate::widgets::muted;
use aemu_core::{
    FlowId, FlowStore, WsDir, WsKind, WsMessage, hex_rows, sanitize_line, sanitize_text,
};
use egui::{Button, RichText, ScrollArea, TextEdit, Ui};

/// Messages read from the store at a time.
pub const PAGE: usize = 500;
/// Characters of one body line drawn (a long line is cut).
const LINE_CHARS: usize = 2000;
/// Rows of hex shown: the stored 64 KiB of a message.
const HEX_ROWS: usize = 4096;

/// The direction as a mark and a word (never colour alone).
pub fn dir_label(dir: WsDir) -> &'static str {
    match dir {
        WsDir::ToServer => "↑ Sent",
        WsDir::ToClient => "↓ Received",
    }
}

/// The kind as the list shows it; a close with a code says it.
pub fn kind_label(kind: WsKind) -> String {
    match kind {
        WsKind::Close(Some(code)) => format!("close {code}"),
        other => other.label().to_string(),
    }
}

/// A message's list row: `↑ Sent · 12:00:01.123 · text · 12 B`.
pub fn row_text(m: &WsMessage) -> String {
    let unix = m.at.unix_timestamp();
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let t = local.rem_euclid(86_400);
    format!(
        "{} · {:02}:{:02}:{:02}.{:03} · {} · {}",
        dir_label(m.dir),
        t / 3600,
        t % 3600 / 60,
        t % 60,
        m.at.millisecond(),
        kind_label(m.kind),
        crate::model::format_bytes(m.len),
    )
}

/// Whether `m` matches the filter `needle` (case-insensitive): in the
/// direction or kind words, or in the text of a text message or close
/// reason. Binary data is only matched by its kind. An empty filter matches.
pub fn matches(m: &WsMessage, needle: &str) -> bool {
    let needle = needle.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    if dir_label(m.dir).to_lowercase().contains(&needle)
        || kind_label(m.kind).to_lowercase().contains(&needle)
    {
        return true;
    }
    m.kind.is_text()
        && String::from_utf8_lossy(&m.data)
            .to_lowercase()
            .contains(&needle)
}

/// The lines of a message's body and whether they are a hex dump. A text
/// message (or close reason) is text unless `hex` asks for the dump; every
/// other kind is always a dump.
pub fn body_lines(m: &WsMessage, hex: bool) -> (Vec<String>, bool) {
    if m.kind.is_text() && !hex {
        let text = sanitize_text(&String::from_utf8_lossy(&m.data));
        let lines = text
            .split('\n')
            .map(|l| crate::widgets::truncate(l, LINE_CHARS))
            .collect();
        return (lines, false);
    }
    let lines = hex_rows(&m.data, 0, HEX_ROWS)
        .iter()
        .map(|r| format!("{:08x}  {}  {}", r.offset, r.hex, r.ascii))
        .collect();
    (lines, true)
}

/// What the Messages tab holds for the flow shown.
#[derive(Debug, Default)]
pub struct WsView {
    flow: Option<FlowId>,
    /// The page shown (0-based, [`PAGE`] messages each).
    page: usize,
    /// `ws_messages` of the flow when the page was read.
    read_at: Option<u32>,
    messages: Vec<WsMessage>,
    total: u64,
    kept: usize,
    dropped: u64,
    filter: String,
    /// Indices into `messages` that match the filter.
    shown: Vec<usize>,
    selected: Option<usize>,
    hex: bool,
    /// The selected message's lines: `(index, hex asked, lines, is hex)`.
    body: Option<(usize, bool, Vec<String>, bool)>,
    /// Reads from the store (tests).
    #[cfg(test)]
    pub loads: usize,
}

impl WsView {
    /// Forgets everything (another flow, or the store changed).
    pub fn reset(&mut self) {
        *self = WsView {
            filter: std::mem::take(&mut self.filter),
            #[cfg(test)]
            loads: self.loads,
            ..WsView::default()
        };
    }

    /// Reads the page again only when the flow, the page or the flow's
    /// message count (`count`) is not what was read.
    pub fn sync(&mut self, store: &FlowStore, id: FlowId, count: u32) {
        if self.flow != Some(id) {
            self.reset();
            self.flow = Some(id);
        }
        if self.read_at == Some(count) {
            return;
        }
        let mut page = store.ws_page(id, self.page * PAGE, PAGE);
        // Older messages may have been dropped under the page.
        if page.messages.is_empty() && self.page > 0 {
            self.page = page.kept.saturating_sub(1) / PAGE;
            page = store.ws_page(id, self.page * PAGE, PAGE);
        }
        #[cfg(test)]
        {
            self.loads += 1;
        }
        self.read_at = Some(count);
        self.messages = page.messages;
        self.total = page.total;
        self.kept = page.kept;
        self.dropped = page.dropped;
        self.body = None;
        if self.selected.is_some_and(|i| i >= self.messages.len()) {
            self.selected = None;
        }
        self.refilter();
    }

    fn refilter(&mut self) {
        self.shown = self
            .messages
            .iter()
            .enumerate()
            .filter(|(_, m)| matches(m, &self.filter))
            .map(|(i, _)| i)
            .collect();
    }

    fn go_to(&mut self, page: usize) {
        self.page = page;
        self.read_at = None;
        self.selected = None;
    }

    /// Draws the tab in `height`.
    pub fn ui(&mut self, ui: &mut Ui, salt: &str, height: f32) {
        ui.horizontal_wrapped(|ui| {
            let edit = TextEdit::singleline(&mut self.filter)
                .hint_text("Filter messages")
                .desired_width(200.0);
            if ui.add(edit).changed() {
                self.refilter();
            }
            let pages = self.kept.div_ceil(PAGE).max(1);
            if pages > 1 {
                if ui
                    .add_enabled(self.page > 0, Button::new("Previous 500"))
                    .clicked()
                {
                    self.go_to(self.page - 1);
                }
                ui.label(format!("Page {} of {pages}", self.page + 1));
                if ui
                    .add_enabled(self.page + 1 < pages, Button::new("Next 500"))
                    .clicked()
                {
                    self.go_to(self.page + 1);
                }
            }
        });
        let mut note = format!("{} messages", self.total);
        if self.dropped > 0 {
            note.push_str(&format!(
                ", the oldest {} weren't kept (a cap of {} per request)",
                self.dropped,
                aemu_core::MAX_WS_MESSAGES
            ));
        }
        if !self.filter.trim().is_empty() {
            note.push_str(&format!(
                "; {} of {} on this page match",
                self.shown.len(),
                self.messages.len()
            ));
        }
        muted(ui, note);
        if self.messages.is_empty() {
            muted(ui, "No messages yet");
            return;
        }
        let list_height = (height * 0.4).clamp(60.0, 240.0);
        let row = ui.text_style_height(&egui::TextStyle::Monospace) + 6.0;
        ScrollArea::vertical()
            .id_salt(("ws-list", salt))
            .max_height(list_height)
            .auto_shrink([false, true])
            .show_rows(ui, row, self.shown.len(), |ui, range| {
                for n in range {
                    let Some(&i) = self.shown.get(n) else {
                        continue;
                    };
                    let Some(m) = self.messages.get(i) else {
                        continue;
                    };
                    let text = RichText::new(row_text(m)).monospace();
                    if ui
                        .selectable_label(self.selected == Some(i), text)
                        .clicked()
                    {
                        self.selected = Some(i);
                    }
                }
            });
        ui.separator();
        let Some(m) = self.selected.and_then(|i| self.messages.get(i)) else {
            muted(ui, "Select a message to see it");
            return;
        };
        let i = self.selected.unwrap_or(0);
        if self
            .body
            .as_ref()
            .is_none_or(|b| (b.0, b.1) != (i, self.hex))
        {
            let (lines, is_hex) = body_lines(m, self.hex);
            self.body = Some((i, self.hex, lines, is_hex));
        }
        let can_toggle = m.kind.is_text();
        let truncated = (m.data.len() as u64) < m.len && !matches!(m.kind, WsKind::Close(_));
        ui.horizontal_wrapped(|ui| {
            if can_toggle {
                for (to, label) in [(false, "Text"), (true, "Hex")] {
                    if ui.add(Button::selectable(self.hex == to, label)).clicked() {
                        self.hex = to;
                    }
                }
            } else {
                muted(ui, "Shown as hex");
            }
            if truncated {
                muted(
                    ui,
                    format!(
                        "First {} of {} stored",
                        crate::model::format_bytes(m.data.len() as u64),
                        crate::model::format_bytes(m.len)
                    ),
                );
            }
        });
        let Some((_, _, lines, _)) = &self.body else {
            return;
        };
        let font_row = ui.text_style_height(&egui::TextStyle::Monospace);
        ScrollArea::both()
            .id_salt(("ws-body", salt))
            .auto_shrink([false, false])
            .show_rows(ui, font_row, lines.len(), |ui, range| {
                for line in lines.iter().skip(range.start).take(range.len()) {
                    ui.label(RichText::new(sanitize_line(line, true)).monospace());
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_core::OffsetDateTime;

    fn msg(kind: WsKind, dir: WsDir, data: &[u8]) -> WsMessage {
        WsMessage {
            at: OffsetDateTime::UNIX_EPOCH,
            dir,
            kind,
            len: data.len() as u64,
            data: data.to_vec(),
        }
    }

    #[test]
    fn message_filter_matches_text() {
        let hello = msg(WsKind::Text, WsDir::ToServer, b"Hello World");
        let blob = msg(WsKind::Binary, WsDir::ToClient, b"hello");
        assert!(matches(&hello, ""));
        assert!(matches(&hello, "  "));
        assert!(matches(&hello, "world"), "case-insensitive text");
        assert!(!matches(&hello, "nope"));
        // Direction and kind words match; binary data does not.
        assert!(matches(&hello, "sent"));
        assert!(matches(&blob, "received"));
        assert!(matches(&blob, "binary"));
        assert!(!matches(&blob, "hello"));
        // A close reason is text.
        let close = msg(WsKind::Close(Some(1000)), WsDir::ToClient, b"bye now");
        assert!(matches(&close, "bye"));
        assert!(matches(&close, "1000"));
    }

    #[test]
    fn binary_message_shows_hex() {
        let blob = msg(WsKind::Binary, WsDir::ToClient, &[0, 1, 0xff, b'A']);
        for ask in [false, true] {
            let (lines, is_hex) = body_lines(&blob, ask);
            assert!(is_hex);
            assert!(lines[0].contains("00 01 ff 41"), "{lines:?}");
            assert!(lines[0].ends_with("...A"), "{lines:?}");
        }
        // A text message is text, plain, until hex is asked for.
        let text = msg(WsKind::Text, WsDir::ToServer, b"a\x1b[31mb\nc");
        let (lines, is_hex) = body_lines(&text, false);
        assert!(!is_hex);
        assert_eq!(lines, ["a\u{241b}[31mb", "c"]);
        assert!(body_lines(&text, true).1);
    }

    #[test]
    fn rows_say_direction_in_words() {
        let up = row_text(&msg(WsKind::Text, WsDir::ToServer, b"x"));
        let down = row_text(&msg(WsKind::Close(Some(1001)), WsDir::ToClient, b""));
        assert!(up.starts_with("↑ Sent"), "{up}");
        assert!(down.starts_with("↓ Received"), "{down}");
        assert!(down.contains("close 1001"), "{down}");
    }

    fn ws_flow(store: &FlowStore) -> FlowId {
        store.begin(
            aemu_core::NewFlow {
                started: OffsetDateTime::UNIX_EPOCH,
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "wss".into(),
                host: "a.test".into(),
                path: "/ws".into(),
                protocol: Some(aemu_core::Protocol::Http1),
                transport: aemu_core::Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        )
    }

    #[test]
    fn the_store_is_read_only_when_the_count_changes_and_paged_by_500() {
        let dir = tempfile::tempdir().expect("dir");
        let store = FlowStore::new(dir.path().join("spill"), aemu_core::StoreLimits::default());
        let id = ws_flow(&store);
        for i in 0..1200 {
            store.push_ws(
                id,
                msg(WsKind::Text, WsDir::ToServer, format!("m{i}").as_bytes()),
            );
        }
        let mut v = WsView::default();
        v.sync(&store, id, 1200);
        v.sync(&store, id, 1200);
        v.sync(&store, id, 1200);
        assert_eq!(v.loads, 1, "unchanged count: no second read");
        assert_eq!(v.messages.len(), PAGE);
        // One more message: read again.
        store.push_ws(id, msg(WsKind::Text, WsDir::ToClient, b"last"));
        v.sync(&store, id, 1201);
        assert_eq!(v.loads, 2);
        // The next page starts at message 500.
        v.go_to(1);
        v.sync(&store, id, 1201);
        assert_eq!(v.loads, 3);
        assert_eq!(v.messages[0].data, b"m500");
        v.go_to(2);
        v.sync(&store, id, 1201);
        assert_eq!(v.messages.len(), 201);
        // Another flow starts over; the filter stays.
        v.filter = "m7".into();
        let other = ws_flow(&store);
        v.sync(&store, other, 0);
        assert_eq!(v.page, 0);
        assert_eq!(v.filter, "m7");
    }

    #[test]
    fn the_tab_draws_messages_and_the_selected_one() {
        let dir = tempfile::tempdir().expect("dir");
        let store = FlowStore::new(dir.path().join("spill"), aemu_core::StoreLimits::default());
        let id = ws_flow(&store);
        store.push_ws(id, msg(WsKind::Text, WsDir::ToServer, b"hello there"));
        store.push_ws(id, msg(WsKind::Binary, WsDir::ToClient, &[1, 2, 3]));
        let mut v = WsView::default();
        v.sync(&store, id, 2);
        v.selected = Some(1);
        let ctx = egui::Context::default();
        let mut texts = Vec::new();
        for _ in 0..2 {
            let input = crate::panels::table::testing::input((800.0, 600.0), vec![]);
            let mut out = ctx.run_ui(input, |ui| v.ui(ui, "d", 500.0));
            out.textures_delta.clear();
            texts.clear();
            fn walk(shape: &egui::Shape, texts: &mut Vec<String>) {
                match shape {
                    egui::Shape::Text(t) => texts.push(t.galley.text().to_string()),
                    egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                    _ => {}
                }
            }
            for c in &out.shapes {
                walk(&c.shape, &mut texts);
            }
        }
        assert!(texts.iter().any(|t| t.starts_with("↑ Sent")), "{texts:?}");
        assert!(
            texts.iter().any(|t| t.starts_with("↓ Received")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("01 02 03")), "{texts:?}");
        assert!(texts.iter().any(|t| t == "Shown as hex"), "{texts:?}");
    }
}
