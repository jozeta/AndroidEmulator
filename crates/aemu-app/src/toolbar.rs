//! The device window's toolbar: which buttons, what they do, and their
//! icons. Icons are drawn with the painter, so they don't depend on which
//! symbol fonts the system has (egui's own fonts have almost none).

use aemu_core::{Command, KeyPress};
use egui::{Color32, Painter, Pos2, Rect, Shape, Stroke, Vec2, vec2};
use std::f32::consts::{PI, TAU};

/// Width of the toolbar on the right of the screen, in points.
pub const TOOLBAR_WIDTH: f32 = 44.0;
/// Height of the navigation bar under the screen, in points.
pub const NAV_BAR_HEIGHT: f32 = 40.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Power,
    VolumeUp,
    VolumeDown,
    Rotate,
    Back,
    Home,
    Recents,
    Screenshot,
    Record,
    Snapshot,
    Settings,
    Library,
}

/// Where a toolbar button sits: from the top, or in the stack at the bottom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Top,
    Bottom,
}

pub struct ToolButton {
    pub tool: Tool,
    pub tooltip: &'static str,
    pub slot: Slot,
    /// Buttons of one group sit together; a gap separates groups.
    pub group: u8,
}

const fn button(tool: Tool, tooltip: &'static str, slot: Slot, group: u8) -> ToolButton {
    ToolButton {
        tool,
        tooltip,
        slot,
        group,
    }
}

/// The toolbar on the right, top to bottom: the `Top` buttons from the top,
/// the `Bottom` ones as a stack at the bottom. Volume up/down have no
/// button, only shortcuts.
pub const TOOLBAR: &[ToolButton] = &[
    button(Tool::Library, "Library", Slot::Top, 0),
    button(Tool::Rotate, "Rotate", Slot::Bottom, 1),
    button(
        Tool::Screenshot,
        "Screenshot (saved to Pictures)",
        Slot::Bottom,
        2,
    ),
    button(Tool::Record, "Record the screen", Slot::Bottom, 2),
    button(Tool::Snapshot, "Snapshots", Slot::Bottom, 3),
    button(Tool::Settings, "Android settings", Slot::Bottom, 4),
    button(Tool::Power, "Power", Slot::Bottom, 4),
];

/// The navigation bar under the screen, left to right (Android's order).
pub const NAV_BAR: &[ToolButton] = &[
    button(Tool::Back, "Back", Slot::Bottom, 0),
    button(Tool::Home, "Home", Slot::Bottom, 0),
    button(Tool::Recents, "Recents", Slot::Bottom, 0),
];

/// Tooltip of the Record button while a recording runs.
pub const STOP_RECORDING: &str = "Stop recording";

/// What a click on a toolbar button does.
#[derive(Debug, Clone)]
pub enum ToolAction {
    Send(Command),
    ToggleSnapshots,
    ShowLibrary,
}

/// The action of `tool` for device `id`; `recording` is whether a screen
/// recording is running (Record then stops it).
pub fn action_for(tool: Tool, id: &str, recording: bool) -> ToolAction {
    let id = id.to_string();
    let key = |key| {
        ToolAction::Send(Command::Key {
            id: id.clone(),
            key,
        })
    };
    match tool {
        Tool::Power => key(KeyPress::Power),
        Tool::VolumeUp => key(KeyPress::VolumeUp),
        Tool::VolumeDown => key(KeyPress::VolumeDown),
        Tool::Back => key(KeyPress::Back),
        Tool::Home => key(KeyPress::Home),
        Tool::Recents => key(KeyPress::AppSwitch),
        Tool::Rotate => ToolAction::Send(Command::Rotate(id)),
        Tool::Screenshot => ToolAction::Send(Command::Screenshot(id)),
        Tool::Record if recording => ToolAction::Send(Command::StopRecording(id)),
        Tool::Record => ToolAction::Send(Command::StartRecording(id)),
        Tool::Snapshot => ToolAction::ToggleSnapshots,
        Tool::Settings => ToolAction::Send(Command::OpenAndroidSettings(id)),
        Tool::Library => ToolAction::ShowLibrary,
    }
}

/// A button's tooltip with its shortcut, e.g. "Power (⌘P)".
pub fn tooltip(tool: Tool, text: &str) -> String {
    match crate::shortcuts::shortcut_for(tool) {
        Some(s) => format!("{text} ({})", crate::shortcuts::shortcut_text(s)),
        None => text.to_string(),
    }
}

/// Whether the button works only while the device is running.
pub fn needs_running(tool: Tool) -> bool {
    tool != Tool::Library
}

/// Points on a circle arc from angle `a0` to `a1` (radians, 0 = right,
/// clockwise because screen y points down).
fn arc(center: Pos2, radius: f32, a0: f32, a1: f32) -> Vec<Pos2> {
    const STEPS: usize = 24;
    (0..=STEPS)
        .map(|i| {
            let a = a0 + (a1 - a0) * i as f32 / STEPS as f32;
            center + radius * Vec2::angled(a)
        })
        .collect()
}

/// Draws the icon of `tool` centred in `rect` (an 18-point design grid).
/// `recording` turns the Record icon into a red dot with "REC".
pub fn paint_icon(painter: &Painter, rect: Rect, tool: Tool, color: Color32, recording: bool) {
    let c = rect.center();
    let s = rect.width().min(rect.height()) / 18.0;
    let p = |x: f32, y: f32| c + vec2(x, y) * s;
    let stroke = Stroke::new(1.5 * s.max(0.8), color);
    match tool {
        Tool::Power => {
            painter.add(Shape::line(
                arc(c, 6.5 * s, -PI / 2.0 + 0.7, 1.5 * PI - 0.7),
                stroke,
            ));
            painter.line_segment([p(0.0, -8.0), p(0.0, -1.5)], stroke);
        }
        Tool::VolumeUp | Tool::VolumeDown => {
            let speaker = vec![
                p(-8.0, -2.5),
                p(-5.0, -2.5),
                p(-1.0, -6.5),
                p(-1.0, 6.5),
                p(-5.0, 2.5),
                p(-8.0, 2.5),
            ];
            painter.add(Shape::closed_line(speaker, stroke));
            painter.line_segment([p(3.0, 0.0), p(8.0, 0.0)], stroke);
            if tool == Tool::VolumeUp {
                painter.line_segment([p(5.5, -2.5), p(5.5, 2.5)], stroke);
            }
        }
        Tool::Rotate => {
            let r = 6.5 * s;
            let (a0, a1) = (-PI / 2.0, PI);
            painter.add(Shape::line(arc(c, r, a0, a1), stroke));
            // Arrow head at the end of the arc, pointing on (clockwise).
            let tip = c + r * Vec2::angled(a1);
            let dir = Vec2::angled(a1 + PI / 2.0);
            let side = dir.rot90();
            painter.add(Shape::convex_polygon(
                vec![
                    tip + dir * 3.0 * s,
                    tip - side * 3.0 * s,
                    tip + side * 3.0 * s,
                ],
                color,
                Stroke::NONE,
            ));
        }
        Tool::Back => {
            painter.add(Shape::closed_line(
                vec![p(-6.0, 0.0), p(5.0, -6.5), p(5.0, 6.5)],
                stroke,
            ));
        }
        Tool::Home => {
            painter.circle_stroke(c, 6.5 * s, stroke);
        }
        Tool::Recents => {
            painter.rect_stroke(
                Rect::from_center_size(c, Vec2::splat(12.0 * s)),
                2.0 * s,
                stroke,
                egui::StrokeKind::Middle,
            );
        }
        Tool::Screenshot => {
            let body = Rect::from_min_max(p(-8.0, -4.5), p(8.0, 6.5));
            painter.rect_stroke(body, 2.0 * s, stroke, egui::StrokeKind::Middle);
            painter.add(Shape::line(
                vec![p(-3.5, -4.5), p(-2.0, -7.0), p(2.0, -7.0), p(3.5, -4.5)],
                stroke,
            ));
            painter.circle_stroke(p(0.0, 1.0), 3.2 * s, stroke);
        }
        Tool::Record if recording => {
            let red = Color32::from_rgb(0xE0, 0x3A, 0x3A);
            painter.circle_filled(p(0.0, -4.0), 4.0 * s, red);
            painter.text(
                p(0.0, 5.5),
                egui::Align2::CENTER_CENTER,
                "REC",
                egui::FontId::proportional(9.0 * s.max(0.8)),
                red,
            );
        }
        Tool::Record => {
            painter.circle_stroke(c, 7.0 * s, stroke);
            painter.circle_filled(c, 4.0 * s, color);
        }
        Tool::Snapshot => {
            // Two stacked frames: a saved state behind the current one.
            let back = Rect::from_min_max(p(-4.5, -7.5), p(7.5, 3.5));
            painter.add(Shape::line(
                vec![
                    back.left_bottom() + vec2(0.0, -2.0 * s),
                    back.left_top(),
                    back.right_top(),
                    back.right_bottom(),
                    back.right_bottom() + vec2(-2.0 * s, 0.0),
                ],
                stroke,
            ));
            let front = Rect::from_min_max(p(-7.5, -3.5), p(4.5, 7.5));
            painter.rect_stroke(front, 1.5 * s, stroke, egui::StrokeKind::Middle);
        }
        Tool::Settings => {
            const TEETH: usize = 8;
            for i in 0..TEETH {
                let a = i as f32 * TAU / TEETH as f32;
                painter.line_segment(
                    [c + 5.0 * s * Vec2::angled(a), c + 8.0 * s * Vec2::angled(a)],
                    Stroke::new(2.6 * s, color),
                );
            }
            painter.circle_stroke(c, 5.2 * s, stroke);
            painter.circle_stroke(c, 2.2 * s, stroke);
        }
        Tool::Library => {
            for (x, y) in [(-4.0, -4.0), (4.0, -4.0), (-4.0, 4.0), (4.0, 4.0)] {
                painter.rect_stroke(
                    Rect::from_center_size(p(x, y), Vec2::splat(5.5 * s)),
                    1.0 * s,
                    stroke,
                    egui::StrokeKind::Middle,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolbar_buttons_have_tooltips() {
        for b in TOOLBAR.iter().chain(NAV_BAR) {
            assert!(!b.tooltip.trim().is_empty(), "{:?} has no tooltip", b.tool);
            let shortcut = crate::shortcuts::shortcut_for(b.tool).expect("shortcut");
            let text = tooltip(b.tool, b.tooltip);
            assert!(
                text.starts_with(b.tooltip)
                    && text.ends_with(&format!(" ({})", crate::shortcuts::shortcut_text(shortcut))),
                "{text}"
            );
        }
        assert!(!STOP_RECORDING.is_empty());
    }

    #[test]
    fn toolbar_order_matches_the_owner_layout() {
        let layout = |bar: &[ToolButton]| -> Vec<(Slot, u8, Tool)> {
            bar.iter().map(|b| (b.slot, b.group, b.tool)).collect()
        };
        let top: Vec<Tool> = TOOLBAR
            .iter()
            .filter(|b| b.slot == Slot::Top)
            .map(|b| b.tool)
            .collect();
        assert_eq!(top, [Tool::Library]);
        // The bottom stack, top to bottom; a new group number is a gap.
        let bottom: Vec<Vec<Tool>> = TOOLBAR
            .iter()
            .filter(|b| b.slot == Slot::Bottom)
            .fold(Vec::<(u8, Vec<Tool>)>::new(), |mut groups, b| {
                match groups.last_mut() {
                    Some((g, tools)) if *g == b.group => tools.push(b.tool),
                    _ => groups.push((b.group, vec![b.tool])),
                }
                groups
            })
            .into_iter()
            .map(|(_, tools)| tools)
            .collect();
        assert_eq!(
            bottom,
            [
                vec![Tool::Rotate],
                vec![Tool::Screenshot, Tool::Record],
                vec![Tool::Snapshot],
                vec![Tool::Settings, Tool::Power],
            ]
        );
        // Top slot first, so the toolbar reads top to bottom.
        let slots: Vec<Slot> = layout(TOOLBAR).iter().map(|l| l.0).collect();
        assert!(
            slots
                .windows(2)
                .all(|w| !(w[0] == Slot::Bottom && w[1] == Slot::Top))
        );
        assert!(
            TOOLBAR
                .iter()
                .all(|b| !matches!(b.tool, Tool::VolumeUp | Tool::VolumeDown)),
            "volume has shortcuts only"
        );
        let nav: Vec<Tool> = NAV_BAR.iter().map(|b| b.tool).collect();
        assert_eq!(nav, [Tool::Back, Tool::Home, Tool::Recents]);
    }

    #[test]
    fn every_tool_appears_once_and_groups_are_contiguous() {
        let tools: Vec<Tool> = TOOLBAR.iter().chain(NAV_BAR).map(|b| b.tool).collect();
        for (i, t) in tools.iter().enumerate() {
            assert!(!tools[i + 1..].contains(t), "{t:?} twice");
        }
        assert!(TOOLBAR.windows(2).all(|w| w[0].group <= w[1].group));
    }

    #[test]
    fn record_toggles_and_keys_map_to_the_right_presses() {
        let cmd = |tool, recording| match action_for(tool, "d", recording) {
            ToolAction::Send(c) => format!("{c:?}"),
            other => format!("{other:?}"),
        };
        assert!(cmd(Tool::Record, false).starts_with("StartRecording"));
        assert!(cmd(Tool::Record, true).starts_with("StopRecording"));
        assert!(cmd(Tool::Recents, false).contains("AppSwitch"));
        assert!(cmd(Tool::Back, false).contains("Back"));
        assert!(cmd(Tool::Rotate, false).starts_with("Rotate"));
        assert!(cmd(Tool::Settings, false).starts_with("OpenAndroidSettings"));
        assert!(matches!(
            action_for(Tool::Snapshot, "d", false),
            ToolAction::ToggleSnapshots
        ));
        assert!(matches!(
            action_for(Tool::Library, "d", false),
            ToolAction::ShowLibrary
        ));
        assert!(!needs_running(Tool::Library));
        assert!(needs_running(Tool::Power));
    }

    #[test]
    fn the_rec_label_renders_in_the_default_fonts() {
        // The only text the toolbar draws; everything else is painted.
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        assert!(view.has_glyphs(&egui::FontId::proportional(9.0), "REC"));
    }
}
