//! A raw HTTP message editor: the head (start line and headers) and, for a
//! text body, the body, as monospace multi-line fields. A body that can't
//! be edited (binary, too large) shows its note instead.
//!
//! The fields hold text the user may change and send; it is shown as plain
//! text in the text field only, never rendered as markup.

use egui::{Id, TextEdit, TextStyle, Ui};

/// Rows the head field shows at least.
const HEAD_ROWS: usize = 6;
/// Rows the body field shows at least.
const BODY_ROWS: usize = 4;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct RawEditor {
    /// The start line and the headers.
    pub head: String,
    /// The body, when it can be edited as text.
    pub body: Option<String>,
    /// Why the body isn't editable (shown instead of its field), plain text.
    pub body_note: Option<String>,
}

/// Lengths only: the text may hold credentials.
impl std::fmt::Debug for RawEditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawEditor")
            .field("head", &format_args!("<{} bytes>", self.head.len()))
            .field("body", &self.body.as_ref().map(String::len))
            .field("body_note", &self.body_note)
            .finish()
    }
}

impl RawEditor {
    /// The head field, then the body field (or its note); whether the text
    /// changed this pass. (Intercept draws the two parts itself, with its
    /// Host note between them; the Repeater uses this.)
    #[allow(dead_code)]
    pub fn ui(&mut self, ui: &mut Ui, id: Id, read_only: bool) -> bool {
        let head = self.head_ui(ui, id, read_only);
        let body = self.body_ui(ui, id, read_only);
        head || body
    }

    /// The head field's id for editor `id`.
    pub fn head_id(id: Id) -> Id {
        id.with("head")
    }

    /// The body field's id for editor `id`.
    pub fn body_id(id: Id) -> Id {
        id.with("body")
    }

    /// The head field alone; whether it changed.
    pub fn head_ui(&mut self, ui: &mut Ui, id: Id, read_only: bool) -> bool {
        field(ui, Self::head_id(id), &mut self.head, HEAD_ROWS, read_only)
    }

    /// The body field (or the note that stands for it); whether it changed.
    pub fn body_ui(&mut self, ui: &mut Ui, id: Id, read_only: bool) -> bool {
        let mut changed = false;
        if let Some(body) = &mut self.body {
            ui.add_space(4.0);
            changed = field(ui, Self::body_id(id), body, BODY_ROWS, read_only);
        }
        if let Some(note) = &self.body_note {
            ui.add_space(4.0);
            crate::widgets::muted(ui, note.as_str());
        }
        changed
    }
}

fn field(ui: &mut Ui, id: Id, text: &mut String, rows: usize, read_only: bool) -> bool {
    ui.add(
        TextEdit::multiline(text)
            .id(id)
            .font(TextStyle::Monospace)
            .desired_rows(rows)
            .desired_width(f32::INFINITY)
            .lock_focus(true)
            .interactive(!read_only),
    )
    .changed()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The texts one pass draws, and whether the editor said it changed.
    fn texts(e: &mut RawEditor) -> (Vec<String>, bool) {
        let ctx = egui::Context::default();
        let mut changed = false;
        let mut output = ctx.run_ui(Default::default(), |ui| {
            changed = e.ui(ui, Id::unique("raw"), false);
        });
        output.textures_delta.clear();
        let texts = output
            .shapes
            .iter()
            .filter_map(|c| match &c.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect();
        (texts, changed)
    }

    #[test]
    fn the_editor_shows_head_and_body_or_the_note_and_hides_text_from_debug() {
        let mut e = RawEditor {
            head: "GET / HTTP/1.1\r\nAuthorization: Bearer abc\r\n".into(),
            body: Some("token=secret".into()),
            body_note: None,
        };
        let (shown, changed) = texts(&mut e);
        assert!(!changed);
        assert!(
            shown.iter().any(|t| t.contains("Authorization")),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == "token=secret"), "{shown:?}");
        let debug = format!("{e:?}");
        assert!(
            !debug.contains("abc") && !debug.contains("secret"),
            "{debug}"
        );
        let mut binary = RawEditor {
            head: "POST / HTTP/1.1\r\n".into(),
            body: None,
            body_note: Some("Binary body, 3 bytes, kept".into()),
        };
        let (shown, _) = texts(&mut binary);
        assert!(shown.contains(&"Binary body, 3 bytes, kept".to_owned()));
    }
}
