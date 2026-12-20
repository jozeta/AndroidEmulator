//! The viewer's Decode panel: the selection decoded as Base64, hex, URL
//! encoding, gzip or zlib (`aemu_core::decode`), shown as text or as hex in
//! a read-only hex view. Decoded output is data: drawn as plain text by the
//! editor (control and direction characters visible), never run. Input and
//! output are capped at 4 MiB by the decoder; a cut output says so.

use super::facts::small;
use crate::panels::editor::TextEditor;
use crate::panels::hexview::{HexView, NoSource};
use crate::panels::highlight::Lang;
use aemu_core::{DecodeKind, Decoded, HexFile, Highlighter, decode};
use egui::{Id, Ui};

const KINDS: [(DecodeKind, &str); 5] = [
    (DecodeKind::Base64, "Base64"),
    (DecodeKind::Hex, "Hex"),
    (DecodeKind::Url, "URL"),
    (DecodeKind::Gzip, "gzip"),
    (DecodeKind::Zlib, "zlib"),
];

/// Said when nothing is selected.
pub const SELECT_FIRST: &str = "Select text or bytes to decode them";
/// Said when the output was cut.
pub const DECODE_CUT: &str = "The output is cut at 4 MiB";

/// One decode's output and its two views.
struct Output {
    decoded: Decoded,
    text: Option<TextEditor>,
    hex: HexView,
}

/// The Decode panel.
pub struct DecodePanel {
    pub open: bool,
    kind: DecodeKind,
    /// Show the output as hex even when it is text.
    as_hex: bool,
    result: Option<Result<Output, String>>,
}

impl std::fmt::Debug for DecodePanel {
    /// Lengths only: the output is file content.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodePanel")
            .field("open", &self.open)
            .field("kind", &self.kind)
            .field(
                "output",
                &self
                    .result
                    .as_ref()
                    .map(|r| r.as_ref().map(|o| o.decoded.bytes.len())),
            )
            .finish()
    }
}

impl Default for DecodePanel {
    fn default() -> Self {
        DecodePanel {
            open: false,
            kind: DecodeKind::Base64,
            as_hex: false,
            result: None,
        }
    }
}

impl DecodePanel {
    /// Decodes `input` (the selection; `None` when nothing is selected) as
    /// `kind`.
    pub fn run(&mut self, kind: DecodeKind, input: Result<Vec<u8>, &'static str>) {
        self.open = true;
        self.kind = kind;
        self.result = Some(match input {
            Err(why) => Err(why.to_owned()),
            Ok(bytes) => decode(&bytes, kind).map(|decoded| {
                let text = decoded
                    .text
                    .clone()
                    .map(|t| TextEditor::new(t, Lang::Plain, true));
                let hex = HexView::in_memory(
                    HexFile::Device {
                        path: String::new(),
                    },
                    decoded.bytes.clone(),
                );
                Output { decoded, text, hex }
            }),
        });
    }

    /// The decoded text, when the output is UTF-8.
    #[cfg(test)]
    pub fn text(&self) -> Option<&str> {
        match &self.result {
            Some(Ok(o)) => o.decoded.text.as_deref(),
            _ => None,
        }
    }

    /// The output's hex view has the keyboard.
    pub fn has_keys(&self) -> bool {
        matches!(&self.result, Some(Ok(o)) if o.hex.has_keys())
    }

    pub fn release_keys(&mut self) {
        if let Some(Ok(o)) = &mut self.result {
            o.hex.release_keys();
        }
    }

    /// Decodes `input` again with the kind picked in the panel.
    pub fn rerun(&mut self, input: Result<Vec<u8>, &'static str>) {
        let kind = self.kind;
        self.run(kind, input);
    }

    /// The panel; whether "Decode selection" was clicked (the host then
    /// hands the selection to [`DecodePanel::rerun`]).
    pub fn ui(&mut self, ui: &mut Ui, id: Id, hl: &Highlighter) -> bool {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Decode");
            for (kind, label) in KINDS {
                ui.selectable_value(&mut self.kind, kind, label);
            }
        });
        let mut run = false;
        ui.horizontal_wrapped(|ui| {
            run = ui.button("Decode selection").clicked();
            if ui.button("Close").clicked() {
                self.open = false;
            }
        });
        match &mut self.result {
            None => small(ui, SELECT_FIRST),
            Some(Err(why)) => small(ui, &format!("Couldn't decode: {why}")),
            Some(Ok(o)) => {
                ui.horizontal_wrapped(|ui| {
                    let text_ok = o.text.is_some();
                    let mut as_hex = self.as_hex || !text_ok;
                    ui.add_enabled_ui(text_ok, |ui| {
                        ui.selectable_value(&mut as_hex, false, "Text");
                    });
                    ui.selectable_value(&mut as_hex, true, "Hex");
                    if text_ok {
                        self.as_hex = as_hex;
                    }
                });
                if o.text.is_none() {
                    small(ui, "The output isn't UTF-8 text: shown as hex");
                }
                if o.decoded.cut {
                    small(ui, DECODE_CUT);
                }
                small(ui, &format!("{} bytes", o.decoded.bytes.len()));
                match (&mut o.text, self.as_hex) {
                    (Some(ed), false) => {
                        ed.show(ui, id.with("text"), hl);
                    }
                    _ => {
                        o.hex.show(ui, id.with("hex"), &mut NoSource);
                    }
                }
            }
        }
        run
    }
}
