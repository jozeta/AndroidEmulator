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
/// Size of a toolbar button when the window is tall enough (nav bar buttons
/// always have it).
pub const BUTTON_SIZE: f32 = 36.0;
/// The smallest toolbar button a short (landscape) window shrinks to.
pub const MIN_BUTTON_SIZE: f32 = 28.0;
/// Gap between groups of buttons, and the least space between the top and
/// bottom stacks.
pub const GROUP_GAP: f32 = 10.0;
pub const MIN_GROUP_GAP: f32 = 4.0;
/// Space between buttons of one group.
pub const BUTTON_SPACING: f32 = 2.0;
/// Space above the top stack and below the bottom stack.
pub const TOOLBAR_MARGIN: f32 = 6.0;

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
    InstallApk,
    /// Switches this device onto the traffic proxy, or off it.
    Proxy,
    Tools,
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
    button(
        Tool::InstallApk,
        "Install APK (or drop an .apk on the screen)",
        Slot::Top,
        1,
    ),
    button(Tool::Proxy, "Proxy on/off", Slot::Top, 1),
    button(Tool::Tools, "Developer tools", Slot::Top, 1),
    button(Tool::Rotate, "Rotate (portrait/landscape)", Slot::Bottom, 2),
    button(
        Tool::Screenshot,
        "Screenshot (saved to Pictures)",
        Slot::Bottom,
        3,
    ),
    button(Tool::Record, "Record the screen", Slot::Bottom, 3),
    button(Tool::Snapshot, "Snapshots", Slot::Bottom, 4),
    button(Tool::Settings, "Android settings", Slot::Bottom, 5),
    button(Tool::Power, "Power", Slot::Bottom, 5),
];

/// The navigation bar under the screen, left to right (Android's order).
pub const NAV_BAR: &[ToolButton] = &[
    button(Tool::Back, "Back", Slot::Bottom, 0),
    button(Tool::Home, "Home", Slot::Bottom, 0),
    button(Tool::Recents, "Recents", Slot::Bottom, 0),
];

/// Tooltip of the Record button while a recording runs.
pub const STOP_RECORDING: &str = "Stop recording";
/// Added to the Proxy button's tooltip on Research devices, where turning
/// the proxy on installs the certificate (and records that choice).
pub const PROXY_TRUSTS: &str =
    "Turning the proxy on also makes this device trust the proxy's certificate";

/// A button's tooltip before its shortcut: Stop recording while a
/// recording runs (`recording`), and on a Research device (`research`) the
/// Proxy button says that it installs the certificate.
pub fn tooltip_text(b: &ToolButton, recording: bool, research: bool) -> String {
    match b.tool {
        Tool::Record if recording => STOP_RECORDING.to_owned(),
        Tool::Proxy if research => format!("{}. {PROXY_TRUSTS}", b.tooltip),
        _ => b.tooltip.to_owned(),
    }
}

/// What a toolbar button does depends on: whether a screen recording runs
/// (Record stops it) and whether the device is on the proxy (Proxy turns it
/// off).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ToolState {
    pub recording: bool,
    pub proxy_on: bool,
}

/// What a click on a toolbar button does.
#[derive(Debug, Clone)]
pub enum ToolAction {
    /// Boxed: a `Command` can be large (`UpdateSettings`).
    Send(Box<Command>),
    ToggleSnapshots,
    ShowLibrary,
    /// Open the file picker for APKs to install.
    PickApks,
    /// Open or close the developer tools panel.
    TogglePanel,
}

/// The action of `tool` for device `id` in state `state`.
pub fn action_for(tool: Tool, id: &str, state: ToolState) -> ToolAction {
    let recording = state.recording;
    let id = id.to_string();
    let send = |c: Command| ToolAction::Send(Box::new(c));
    let key = |key| {
        send(Command::Key {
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
        Tool::Rotate => send(Command::Rotate(id)),
        Tool::Screenshot => send(Command::Screenshot(id)),
        Tool::Record if recording => send(Command::StopRecording(id)),
        Tool::Record => send(Command::StartRecording(id)),
        Tool::Snapshot => ToolAction::ToggleSnapshots,
        Tool::Settings => send(Command::OpenAndroidSettings(id)),
        Tool::Library => ToolAction::ShowLibrary,
        Tool::InstallApk => ToolAction::PickApks,
        Tool::Proxy => send(crate::panels::traffic::proxy_command(&id, !state.proxy_on)),
        Tool::Tools => ToolAction::TogglePanel,
    }
}

/// Button size and group gap of the toolbar.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ToolbarMetrics {
    pub button: f32,
    pub gap: f32,
}

/// Height the toolbar needs with `m`: margins, buttons, the spacing inside
/// groups and one gap per group change (the change from the top to the
/// bottom stack is the least space between them).
pub fn toolbar_height(m: ToolbarMetrics) -> f32 {
    let (buttons, spacings, gaps) = toolbar_counts();
    2.0 * TOOLBAR_MARGIN + buttons * m.button + spacings * BUTTON_SPACING + gaps * m.gap
}

/// Buttons, spacings inside groups and group changes of [`TOOLBAR`].
fn toolbar_counts() -> (f32, f32, f32) {
    let changes = TOOLBAR
        .windows(2)
        .filter(|w| w[0].group != w[1].group)
        .count();
    let n = TOOLBAR.len();
    (
        n as f32,
        (n.saturating_sub(1) - changes) as f32,
        changes as f32,
    )
}

/// The least height the toolbar fits in (smallest buttons and gaps); the
/// device window is never lower.
pub fn min_toolbar_height() -> f32 {
    toolbar_height(ToolbarMetrics {
        button: MIN_BUTTON_SIZE,
        gap: MIN_GROUP_GAP,
    })
}

/// The largest metrics that fit a toolbar of `height` points: full size if
/// it fits, else smaller gaps first, then smaller buttons (never below
/// [`MIN_BUTTON_SIZE`]).
pub fn toolbar_metrics(height: f32) -> ToolbarMetrics {
    let (buttons, _, gaps) = toolbar_counts();
    let full = ToolbarMetrics {
        button: BUTTON_SIZE,
        gap: GROUP_GAP,
    };
    if toolbar_height(full) <= height || gaps == 0.0 {
        return full;
    }
    let no_gaps = toolbar_height(ToolbarMetrics {
        button: BUTTON_SIZE,
        gap: 0.0,
    });
    let gap = ((height - no_gaps) / gaps).floor().max(MIN_GROUP_GAP);
    if gap <= GROUP_GAP && toolbar_height(ToolbarMetrics { gap, ..full }) <= height {
        return ToolbarMetrics { gap, ..full };
    }
    let no_buttons = toolbar_height(ToolbarMetrics {
        button: 0.0,
        gap: MIN_GROUP_GAP,
    });
    ToolbarMetrics {
        button: ((height - no_buttons) / buttons)
            .floor()
            .clamp(MIN_BUTTON_SIZE, BUTTON_SIZE),
        gap: MIN_GROUP_GAP,
    }
}

/// Where each toolbar button goes in a toolbar occupying `rect`: the `Top`
/// buttons from the top, the `Bottom` stack from the bottom.
pub fn toolbar_layout(rect: Rect) -> Vec<(&'static ToolButton, Rect)> {
    let m = toolbar_metrics(rect.height());
    let x = rect.center().x - m.button / 2.0;
    // Space before a button: a gap where the group changes, else spacing.
    let space = |prev: Option<u8>, group: u8| match prev {
        None => 0.0,
        Some(g) if g != group => m.gap,
        Some(_) => BUTTON_SPACING,
    };
    let mut layout = vec![];
    let (mut y, mut prev) = (rect.top() + TOOLBAR_MARGIN, None);
    for b in TOOLBAR.iter().filter(|b| b.slot == Slot::Top) {
        y += space(prev, b.group);
        layout.push((
            b,
            Rect::from_min_size(Pos2::new(x, y), Vec2::splat(m.button)),
        ));
        y += m.button;
        prev = Some(b.group);
    }
    let mut bottom = vec![];
    let (mut y, mut prev) = (rect.bottom() - TOOLBAR_MARGIN, None);
    for b in TOOLBAR.iter().filter(|b| b.slot == Slot::Bottom).rev() {
        y -= space(prev, b.group);
        bottom.push((
            b,
            Rect::from_min_size(Pos2::new(x, y - m.button), Vec2::splat(m.button)),
        ));
        y -= m.button;
        prev = Some(b.group);
    }
    layout.extend(bottom.into_iter().rev());
    layout
}

/// A button's tooltip with its shortcut, e.g. "Power (⌘P)". Library's and
/// Rotate's say what their keys do while the Files list shows (the Files
/// tab's own ⌘L and ⌘R; the Shortcuts window says it too).
pub fn tooltip(tool: Tool, text: &str) -> String {
    let Some(s) = crate::shortcuts::shortcut_for(tool) else {
        return text.to_string();
    };
    let keys = crate::shortcuts::shortcut_text(s);
    match tool {
        Tool::Library => format!("{text} ({keys}; in Files, {keys} edits the path)"),
        Tool::Rotate => format!("{text} ({keys}; in Files, {keys} refreshes)"),
        _ => format!("{text} ({keys})"),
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

/// The colour a tool's icon is drawn in: `color`, except that Proxy takes the
/// `muted` token while the proxy is off (`active` false; an error leaves it
/// off too). The button stays clickable.
fn icon_color(tool: Tool, active: bool, color: Color32, muted: Color32) -> Color32 {
    if tool == Tool::Proxy && !active {
        muted
    } else {
        color
    }
}

/// Draws the icon of `tool` centred in `rect` (an 18-point design grid).
/// `active` turns the Record icon into a red dot with "REC" (a recording
/// runs) and fills the Proxy icon (the device is on the proxy); the Proxy icon
/// is drawn in the muted colour while it is off.
pub fn paint_icon(painter: &Painter, rect: Rect, tool: Tool, color: Color32, active: bool) {
    let recording = active;
    let muted = crate::theme::palette(painter.ctx().theme()).muted;
    let color = icon_color(tool, active, color, muted);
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
        Tool::InstallApk => {
            // A down arrow into a tray.
            painter.line_segment([p(0.0, -8.0), p(0.0, 2.0)], stroke);
            painter.add(Shape::line(
                vec![p(-4.0, -2.0), p(0.0, 2.5), p(4.0, -2.0)],
                stroke,
            ));
            painter.add(Shape::line(
                vec![p(-8.0, 2.0), p(-8.0, 7.5), p(8.0, 7.5), p(8.0, 2.0)],
                stroke,
            ));
        }
        Tool::Proxy => {
            // A globe (the network) with a meridian and the equator; filled
            // while the device is on the proxy.
            let r = 7.5 * s;
            if active {
                painter.circle_filled(c, r, color.gamma_multiply(0.45));
            }
            painter.circle_stroke(c, r, stroke);
            painter.line_segment([p(-7.5, 0.0), p(7.5, 0.0)], stroke);
            let meridian = arc(c, r, -PI / 2.0, PI / 2.0)
                .into_iter()
                .map(|q| c + vec2((q.x - c.x) * 0.45, q.y - c.y))
                .chain(
                    arc(c, r, PI / 2.0, 1.5 * PI)
                        .into_iter()
                        .map(|q| c + vec2((q.x - c.x) * 0.45, q.y - c.y)),
                )
                .collect();
            painter.add(Shape::closed_line(meridian, stroke));
        }
        Tool::Tools => {
            // A window with a filled side panel on the right.
            let frame = Rect::from_min_max(p(-8.0, -7.0), p(8.0, 7.0));
            painter.rect_stroke(frame, 1.5 * s, stroke, egui::StrokeKind::Middle);
            painter.rect_filled(
                Rect::from_min_max(p(2.5, -7.0), p(8.0, 7.0)),
                1.5 * s,
                color,
            );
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
    fn rotate_says_it_toggles() {
        let rotate = TOOLBAR.iter().find(|b| b.tool == Tool::Rotate).unwrap();
        assert_eq!(rotate.tooltip, "Rotate (portrait/landscape)");
    }

    /// ⌘L and ⌘R are the Files list's while it shows: the tooltips say so.
    #[test]
    fn library_and_rotate_tooltips_name_the_files_keys() {
        let key = |t| crate::shortcuts::shortcut_text(crate::shortcuts::shortcut_for(t).unwrap());
        assert_eq!(
            tooltip(Tool::Library, "Library"),
            format!(
                "Library ({}; in Files, {} edits the path)",
                key(Tool::Library),
                key(Tool::Library)
            )
        );
        assert_eq!(
            tooltip(Tool::Rotate, "Rotate (portrait/landscape)"),
            format!(
                "Rotate (portrait/landscape) ({}; in Files, {} refreshes)",
                key(Tool::Rotate),
                key(Tool::Rotate)
            )
        );
        assert_eq!(
            tooltip(Tool::Power, "Power"),
            format!("Power ({})", key(Tool::Power))
        );
    }

    #[test]
    fn toolbar_buttons_have_tooltips() {
        for b in TOOLBAR.iter().chain(NAV_BAR) {
            assert!(!b.tooltip.trim().is_empty(), "{:?} has no tooltip", b.tool);
            let shortcut = crate::shortcuts::shortcut_for(b.tool).expect("shortcut");
            let text = tooltip(b.tool, b.tooltip);
            let keys = crate::shortcuts::shortcut_text(shortcut);
            assert!(
                text.starts_with(b.tooltip)
                    && (text.ends_with(&format!(" ({keys})"))
                        || text.contains(&format!(" ({keys}; in Files, "))),
                "{text}"
            );
        }
        assert!(!STOP_RECORDING.is_empty());
        // Library, Install APK, Proxy, Developer tools and the six bottom
        // buttons.
        assert_eq!(TOOLBAR.len(), 10);
        assert_eq!(NAV_BAR.len(), 3);
    }

    #[test]
    fn install_and_tools_buttons_map_to_their_actions() {
        assert!(matches!(
            action_for(Tool::InstallApk, "d", ToolState::default()),
            ToolAction::PickApks
        ));
        assert!(matches!(
            action_for(Tool::Tools, "d", ToolState::default()),
            ToolAction::TogglePanel
        ));
        assert!(needs_running(Tool::InstallApk));
        assert!(needs_running(Tool::Tools));
    }

    #[test]
    fn the_toolbar_fits_every_window_height() {
        let full = toolbar_metrics(1000.0);
        assert_eq!(
            full,
            ToolbarMetrics {
                button: BUTTON_SIZE,
                gap: GROUP_GAP
            }
        );
        // 6 + 10 x 36 + 4 x 2 (inside groups) + 5 x 10 (group changes) + 6.
        assert_eq!(toolbar_height(full), 430.0);
        // The device window is at least 320 points high.
        for h in 320..=500 {
            let h = h as f32;
            let m = toolbar_metrics(h);
            assert!(toolbar_height(m) <= h + 0.01, "{h}: {m:?}");
            assert!(m.button >= MIN_BUTTON_SIZE && m.button <= BUTTON_SIZE);
            assert!(m.gap >= MIN_GROUP_GAP && m.gap <= GROUP_GAP);
        }
        // A landscape phone (342-point screen + nav bar): since the Proxy
        // button came, the smallest gaps and buttons two points smaller.
        let m = toolbar_metrics(382.0);
        assert_eq!(
            m,
            ToolbarMetrics {
                button: 34.0,
                gap: MIN_GROUP_GAP
            }
        );
        // A little taller and the buttons are full size again.
        let m = toolbar_metrics(400.0);
        assert_eq!(m.button, BUTTON_SIZE);
        assert!(m.gap < GROUP_GAP, "{m:?}");
    }

    #[test]
    fn toolbar_buttons_never_overlap_or_leave_the_toolbar() {
        for h in [320.0, 344.0, 382.0, 800.0] {
            let rect = Rect::from_min_size(Pos2::new(400.0, 0.0), vec2(TOOLBAR_WIDTH, h));
            let layout = toolbar_layout(rect);
            assert_eq!(layout.len(), TOOLBAR.len());
            // Top to bottom in table order.
            let tools: Vec<Tool> = layout.iter().map(|(b, _)| b.tool).collect();
            let want: Vec<Tool> = TOOLBAR.iter().map(|b| b.tool).collect();
            assert_eq!(tools, want);
            for (b, r) in &layout {
                assert!(rect.contains_rect(*r), "{h}: {:?} at {r:?}", b.tool);
            }
            for w in layout.windows(2) {
                assert!(
                    w[0].1.bottom() <= w[1].1.top(),
                    "{h}: {:?} overlaps {:?}",
                    w[0].0.tool,
                    w[1].0.tool
                );
            }
        }
        // Full size: Power is the lowest button, 6 points above the bottom.
        let rect = Rect::from_min_size(Pos2::ZERO, vec2(TOOLBAR_WIDTH, 800.0));
        let layout = toolbar_layout(rect);
        let (b, r) = layout.last().expect("buttons");
        assert_eq!(b.tool, Tool::Power);
        assert_eq!(r.bottom(), 794.0);
        assert_eq!(r.height(), BUTTON_SIZE);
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
        assert_eq!(
            top,
            [Tool::Library, Tool::InstallApk, Tool::Proxy, Tool::Tools]
        );
        // Install APK, Proxy and Developer tools are one group.
        let group = |tool| TOOLBAR.iter().find(|b| b.tool == tool).map(|b| b.group);
        assert_eq!(group(Tool::Proxy), group(Tool::InstallApk));
        assert_eq!(group(Tool::Proxy), group(Tool::Tools));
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
    fn toolbar_proxy_toggle_maps_to_enable_and_disable() {
        use aemu_core::ProxyCommand;
        let b = TOOLBAR
            .iter()
            .find(|b| b.tool == Tool::Proxy)
            .expect("proxy");
        assert_eq!(b.tooltip, "Proxy on/off");
        let off = ToolState::default();
        let on = ToolState {
            proxy_on: true,
            ..off
        };
        assert!(matches!(
            action_for(Tool::Proxy, "d", off),
            ToolAction::Send(c) if matches!(&*c, Command::Proxy(ProxyCommand::Enable(d)) if d == "d")
        ));
        assert!(matches!(
            action_for(Tool::Proxy, "d", on),
            ToolAction::Send(c) if matches!(&*c, Command::Proxy(ProxyCommand::Disable(d)) if d == "d")
        ));
        assert!(needs_running(Tool::Proxy));
    }

    #[test]
    fn the_proxy_tooltip_says_it_installs_the_certificate_on_research_devices() {
        let proxy = TOOLBAR.iter().find(|b| b.tool == Tool::Proxy).unwrap();
        let research = tooltip_text(proxy, false, true);
        assert!(research.starts_with("Proxy on/off"), "{research}");
        assert!(research.contains(PROXY_TRUSTS), "{research}");
        assert_eq!(tooltip_text(proxy, false, false), "Proxy on/off");
        let record = TOOLBAR.iter().find(|b| b.tool == Tool::Record).unwrap();
        assert_eq!(tooltip_text(record, true, true), STOP_RECORDING);
        assert_eq!(tooltip_text(record, false, true), record.tooltip);
    }

    #[test]
    fn proxy_icon_is_dimmed_while_the_proxy_is_off() {
        let text = Color32::WHITE;
        let muted = Color32::GRAY;
        // On: the normal colour. Off: the muted token. Both stay clickable.
        assert_eq!(icon_color(Tool::Proxy, true, text, muted), text);
        assert_eq!(icon_color(Tool::Proxy, false, text, muted), muted);
        // Other tools are not affected by `active`.
        assert_eq!(icon_color(Tool::Record, false, text, muted), text);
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
        let cmd = |tool, recording| match action_for(
            tool,
            "d",
            ToolState {
                recording,
                ..ToolState::default()
            },
        ) {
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
            action_for(Tool::Snapshot, "d", ToolState::default()),
            ToolAction::ToggleSnapshots
        ));
        assert!(matches!(
            action_for(Tool::Library, "d", ToolState::default()),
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
