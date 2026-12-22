//! The Screen group (F14, spec D14.4): "Inspect screen" dumps the screen's
//! UI hierarchy (any app's) and lists it as a tree beside the device
//! screen, with each window's flags (secure, overlay). Selecting a node
//! outlines its bounds on our screen view, mapped through the current
//! rotation; nothing is sent to the device (no touch, no key). Copy node
//! copies the node's text as shown.
//!
//! Everything from the dump is device text, shown plain through the core's
//! `UiNode` helpers. A password field's text and anything that looks like a
//! secret stay hidden until "Show secret text" (per window, never saved).

use super::{Cx, Note, WAITING, button, show_note, show_reason};
use crate::panels::highlights::{SHOW_SECRET, clock_now};
use crate::widgets;
use aemu_core::{
    Orientation, ToolCommand, UiNode, WindowNote, WindowReport, map_bounds, window_label,
};
use egui::{Label, RichText, ScrollArea, Ui};
use std::fmt;

/// The button that dumps the screen.
pub const INSPECT: &str = "Inspect screen";
/// Copies the selected node's text as shown.
pub const COPY_NODE: &str = "Copy node";
/// Shown under the tree while no node is selected.
pub const SELECT_NODE: &str = "Select a node to outline it on the screen and see its details.";
/// The windows' heading.
pub const WINDOWS: &str = "Windows";
/// The tree's height in points.
const TREE_HEIGHT: f32 = 320.0;
/// Indentation per level, in points, and the deepest level indented.
const INDENT: f32 = 10.0;
const MAX_INDENT_LEVELS: u16 = 32;

/// One answered dump.
struct Dump {
    nodes: Vec<UiNode>,
    /// Each window's line and whether it is marked (secure or overlay),
    /// made once when the answer came.
    windows: Vec<(String, bool)>,
    /// What to say about the window list (altered, cut, appops).
    notes: Vec<WindowNote>,
    /// Nodes with something hidden until "Show secret text", counted once
    /// when the answer came (never by each frame).
    hidden: usize,
    /// The device's display (current orientation) when it was asked for.
    display: (u32, u32),
    /// When the answer came (this computer's time, `HH:MM:SS`).
    at: String,
}

/// The Screen group of one device window.
#[derive(Default)]
pub struct ScreenGroup {
    /// The device's display in its current orientation, in device pixels
    /// (set by the window each pass while the screen is drawn).
    pub display: (u32, u32),
    /// A dump was asked for (with the display then) and has no answer yet.
    waiting: Option<(u32, u32)>,
    dump: Option<Dump>,
    /// The last failure, as returned.
    pub note: Option<Note>,
    /// The selected node (an index into the dump's nodes).
    selected: Option<usize>,
    /// "Show secret text": this window only, never saved.
    show_secret: bool,
}

// Screen text: counts only.
impl fmt::Debug for ScreenGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenGroup")
            .field("waiting", &self.waiting.is_some())
            .field("nodes", &self.dump.as_ref().map(|d| d.nodes.len()))
            .field("windows", &self.dump.as_ref().map(|d| d.windows.len()))
            .field("selected", &self.selected)
            .field("show_secret", &self.show_secret)
            .finish()
    }
}

/// The orientation of a display of this size.
fn orientation_of(display: (u32, u32)) -> Orientation {
    if display.0 > display.1 {
        Orientation::Landscape
    } else {
        Orientation::Portrait
    }
}

impl ScreenGroup {
    /// The answer of `InspectScreen`; dropped unless one was asked for (a
    /// device stop forgets the request).
    pub fn answer(&mut self, result: Result<(Vec<UiNode>, WindowReport), String>) {
        let Some(display) = self.waiting.take() else {
            return;
        };
        match result {
            Ok((nodes, report)) => {
                let windows = report
                    .windows
                    .iter()
                    .map(|w| {
                        let marked = w.secure == Some(true) || w.overlay == Some(true);
                        (window_label(w), marked)
                    })
                    .collect();
                self.dump = Some(Dump {
                    hidden: nodes.iter().filter(|n| n.secret_hidden()).count(),
                    notes: report.notes(),
                    nodes,
                    windows,
                    display,
                    at: clock_now(),
                });
                self.selected = None;
                self.note = None;
            }
            Err(why) => self.note = Some(Note::bad(aemu_core::sanitize_text(&why))),
        }
    }

    /// The device stopped: the request and the dump are out of date.
    pub fn device_stopped(&mut self) {
        self.waiting = None;
        self.dump = None;
        self.selected = None;
    }

    /// A dump as if asked for at `display` and answered (for the window's
    /// tests).
    #[cfg(test)]
    pub(crate) fn answered(
        &mut self,
        display: (u32, u32),
        nodes: Vec<UiNode>,
        windows: Vec<aemu_core::WindowFacts>,
    ) {
        self.waiting = Some(display);
        let report = WindowReport {
            windows,
            ..WindowReport::default()
        };
        self.answer(Ok((nodes, report)));
    }

    /// How many of the dump's nodes have something hidden until "Show
    /// secret text" (counted when the answer came).
    #[cfg(test)]
    pub(crate) fn hidden_count(&self) -> Option<usize> {
        self.dump.as_ref().map(|d| d.hidden)
    }

    /// Whether a dump waits for its answer.
    pub fn waiting(&self) -> bool {
        self.waiting.is_some()
    }

    /// Selects node `index` of the dump (if there is one).
    pub fn select(&mut self, index: usize) {
        if self.dump.as_ref().is_some_and(|d| index < d.nodes.len()) {
            self.selected = Some(index);
        }
    }

    /// The selected node's outline as fractions `[left, top, right,
    /// bottom]` of the screen picture shown now at `display` (the device's
    /// display in its current orientation); `None` without a selected node
    /// with bounds.
    pub fn outline(&self, display: (u32, u32)) -> Option<[f32; 4]> {
        let dump = self.dump.as_ref()?;
        let node = dump.nodes.get(self.selected?)?;
        let bounds = node.bounds?;
        if dump.display.0 == 0 || dump.display.1 == 0 {
            return None;
        }
        Some(map_bounds(bounds, dump.display, orientation_of(display)))
    }

    /// The selected node's text as shown (what Copy node copies).
    pub fn copy_text(&self) -> Option<String> {
        let dump = self.dump.as_ref()?;
        Some(dump.nodes.get(self.selected?)?.details(self.show_secret))
    }

    /// Draws the group.
    pub(super) fn ui(&mut self, ui: &mut Ui, cx: &mut Cx) {
        show_reason(ui, aemu_core::INSPECT_NOTE);
        let availability = if self.waiting() { Err(WAITING) } else { Ok(()) };
        if button(ui, INSPECT, availability) {
            self.waiting = Some(self.display);
            self.note = None;
            cx.tool(ToolCommand::InspectScreen);
        }
        if let Err(reason) = availability {
            show_reason(ui, reason);
        }
        show_note(ui, self.note.as_ref());
        let Some(dump) = self.dump.as_ref() else {
            return;
        };
        let p = crate::theme::palette_of(ui);
        ui.label(
            RichText::new(format!(
                "{} {} · taken at {}",
                dump.nodes.len(),
                if dump.nodes.len() == 1 {
                    "node"
                } else {
                    "nodes"
                },
                dump.at
            ))
            .strong(),
        );
        ui.label(RichText::new(WINDOWS).small().strong());
        for (label, marked) in &dump.windows {
            let text = RichText::new(label.as_str()).small();
            let text = if *marked {
                text.color(p.accent)
            } else {
                text.color(p.muted)
            };
            ui.add(Label::new(text).wrap());
        }
        for n in &dump.notes {
            let text = RichText::new(n.text.as_str()).small();
            let text = if n.warn {
                text.color(p.warn_text)
            } else {
                text.color(p.muted)
            };
            ui.add(Label::new(text).wrap());
        }
        let hidden = dump.hidden;
        let mut reveal = self.show_secret;
        ui.horizontal_wrapped(|ui| {
            if widgets::switch(ui, reveal, SHOW_SECRET, true).clicked() {
                reveal = !reveal;
            }
            if hidden > 0 && !reveal {
                show_reason(
                    ui,
                    &format!(
                        "{hidden} {} hidden: password fields or text that looks like a secret",
                        if hidden == 1 { "node" } else { "nodes" }
                    ),
                );
            }
        });
        self.show_secret = reveal;
        let mut clicked = None;
        let row = ui.text_style_height(&egui::TextStyle::Body) + ui.spacing().item_spacing.y;
        ScrollArea::vertical()
            .id_salt("ui-tree")
            .max_height(TREE_HEIGHT)
            .auto_shrink([false, true])
            .show_rows(ui, row, dump.nodes.len(), |ui, range| {
                for i in range {
                    let Some(node) = dump.nodes.get(i) else {
                        continue;
                    };
                    ui.horizontal(|ui| {
                        ui.add_space(f32::from(node.depth.min(MAX_INDENT_LEVELS)) * INDENT);
                        let label = node.row_label(reveal);
                        if ui
                            .selectable_label(self.selected == Some(i), label)
                            .clicked()
                        {
                            clicked = Some(i);
                        }
                    });
                }
            });
        if let Some(i) = clicked {
            self.select(i);
        }
        match self.copy_text() {
            Some(text) => {
                ui.add(Label::new(RichText::new(text.as_str()).monospace().small()).wrap());
                if ui.button(COPY_NODE).clicked() {
                    ui.ctx().copy_text(text);
                }
            }
            None => show_reason(ui, SELECT_NODE),
        }
    }
}
