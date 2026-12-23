//! Keyboard shortcuts of the device window: ⌘ on macOS, Ctrl on Windows
//! (egui's `Modifiers::COMMAND`). A matched shortcut is consumed, so it never
//! reaches the device as typing.

use crate::toolbar::Tool;
use egui::Key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutAction {
    /// What the toolbar button of the tool does (volume up/down have no
    /// button, only their shortcut).
    Tool(Tool),
    /// Opens the Shortcuts window.
    ShowShortcuts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shortcut {
    pub action: ShortcutAction,
    pub key: Key,
    pub shift: bool,
    pub label: &'static str,
}

const fn tool(tool: Tool, key: Key, shift: bool, label: &'static str) -> Shortcut {
    Shortcut {
        action: ShortcutAction::Tool(tool),
        key,
        shift,
        label,
    }
}

/// Every shortcut, in the order the Shortcuts window lists them.
pub const SHORTCUTS: &[Shortcut] = &[
    tool(Tool::Power, Key::P, false, "Power"),
    tool(Tool::VolumeUp, Key::ArrowUp, false, "Volume up"),
    tool(Tool::VolumeDown, Key::ArrowDown, false, "Volume down"),
    tool(Tool::Rotate, Key::R, false, "Rotate (portrait/landscape)"),
    tool(Tool::Back, Key::Backspace, false, "Back"),
    tool(Tool::Home, Key::H, true, "Home"),
    tool(Tool::Recents, Key::O, false, "Recents"),
    tool(Tool::Screenshot, Key::S, false, "Screenshot"),
    tool(Tool::Record, Key::R, true, "Record / stop recording"),
    tool(Tool::Snapshot, Key::S, true, "Snapshots"),
    tool(Tool::Settings, Key::A, true, "Android settings"),
    tool(Tool::Library, Key::L, false, "Library"),
    tool(Tool::InstallApk, Key::I, false, "Install APK"),
    tool(Tool::Proxy, Key::P, true, "Proxy on/off"),
    tool(Tool::Tools, Key::D, false, "Developer tools"),
    Shortcut {
        action: ShortcutAction::ShowShortcuts,
        key: Key::Slash,
        shift: false,
        label: "Shortcuts",
    },
];

/// The shortcut as the platform writes it.
pub fn shortcut_text(s: &Shortcut) -> String {
    text_for(s, cfg!(target_os = "macos"))
}

pub(crate) fn text_for(s: &Shortcut, mac: bool) -> String {
    let key = match (s.key, mac) {
        (Key::ArrowUp, true) => "↑",
        (Key::ArrowDown, true) => "↓",
        (Key::Backspace, true) => "⌫",
        (Key::ArrowUp, false) => "Up",
        (Key::ArrowDown, false) => "Down",
        (key, _) => key.symbol_or_name(),
    };
    match (mac, s.shift) {
        (true, false) => format!("⌘{key}"),
        (true, true) => format!("⌘⇧{key}"),
        (false, false) => format!("Ctrl+{key}"),
        (false, true) => format!("Ctrl+Shift+{key}"),
    }
}

/// The rows of the Shortcuts window: what it does and its keys.
pub fn shortcut_rows() -> Vec<(&'static str, String)> {
    SHORTCUTS
        .iter()
        .map(|s| (s.label, shortcut_text(s)))
        .collect()
}

/// The Files tab's own keys (plan decision 6), as the platform writes
/// them: what it does and its keys. Alt+arrows and the list keys work while
/// the list has the keyboard (a row was clicked).
pub fn files_rows_for(mac: bool) -> Vec<(&'static str, String)> {
    let cmd = if mac { "⌘" } else { "Ctrl+" };
    let (back, forward) = files_history_keys(mac);
    vec![
        ("Back", back),
        ("Forward", forward),
        ("Up", if mac { "⌫" } else { "Backspace" }.to_owned()),
        ("Refresh", format!("F5 · {cmd}R")),
        ("Edit path", format!("{cmd}L")),
        ("Move in the list", "↑ ↓ Home End PgUp PgDn".to_owned()),
        (
            "Open",
            if mac {
                "Return · double-click"
            } else {
                "Enter · double-click"
            }
            .to_owned(),
        ),
        (
            "Choose several",
            if mac {
                "⇧-click · ⌘-click"
            } else {
                "Shift+click · Ctrl+click"
            }
            .to_owned(),
        ),
        ("Select all", format!("{cmd}A")),
        ("Jump to a name", "type its first letters".to_owned()),
        ("Rename", "F2 · click the selected name again".to_owned()),
        (
            "Delete",
            if mac {
                "Delete · ⌘⌫"
            } else {
                "Delete · Ctrl+Backspace"
            }
            .to_owned(),
        ),
        ("Item menu", "right-click · Menu key · Shift+F10".to_owned()),
        ("Leave the list", "Esc".to_owned()),
    ]
}

/// Back's and Forward's keys: ⌘[ / ⌘] on macOS, Alt+Left / Alt+Right on
/// Windows, and the mouse's back and forward buttons.
fn files_history_keys(mac: bool) -> (String, String) {
    if mac {
        (
            "⌘[ · mouse back".to_owned(),
            "⌘] · mouse forward".to_owned(),
        )
    } else {
        (
            "Alt+Left · mouse back".to_owned(),
            "Alt+Right · mouse forward".to_owned(),
        )
    }
}

/// Back's keys on this platform (shown beside the Files menu's Back).
pub fn files_back_keys() -> String {
    files_history_keys(cfg!(target_os = "macos")).0
}

/// Forward's keys on this platform.
pub fn files_forward_keys() -> String {
    files_history_keys(cfg!(target_os = "macos")).1
}

/// The line on ⌘L and ⌘R, which are the Files list's while it shows.
pub fn files_note_for(mac: bool) -> String {
    let cmd = if mac { "⌘" } else { "Ctrl+" };
    format!(
        "While the Files list shows, {cmd}L edits the path and {cmd}R refreshes; elsewhere they open the Library and rotate."
    )
}

/// [`files_note_for`] on this platform.
pub fn files_note() -> String {
    files_note_for(cfg!(target_os = "macos"))
}

/// [`files_rows_for`] on this platform.
pub fn files_rows() -> Vec<(&'static str, String)> {
    files_rows_for(cfg!(target_os = "macos"))
}

/// The Shortcuts window's contents: the window's shortcuts, then the Files
/// tab's keys and the note on ⌘L and ⌘R.
pub fn shortcut_list(ui: &mut egui::Ui) {
    let rows = |ui: &mut egui::Ui, salt: &str, rows: Vec<(&'static str, String)>| {
        egui::Grid::new(salt)
            .num_columns(2)
            .spacing([24.0, 8.0])
            .show(ui, |ui| {
                for (label, keys) in rows {
                    ui.label(label);
                    ui.label(egui::RichText::new(keys).monospace().strong());
                    ui.end_row();
                }
            });
    };
    rows(ui, "shortcut_rows", shortcut_rows());
    ui.add_space(12.0);
    ui.strong("Files tab");
    ui.add_space(4.0);
    rows(ui, "files_shortcut_rows", files_rows());
    ui.add_space(6.0);
    ui.add(egui::Label::new(egui::RichText::new(files_note()).small()).wrap());
}

/// The viewport of the Shortcuts window.
pub fn viewport() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("shortcuts")
}

/// Shows the Shortcuts window (its own window, so it stays in front of
/// whichever window asked for it); true once the user closed it.
pub fn show_window(ctx: &egui::Context) -> bool {
    let builder = crate::icon::with_app_icon(egui::ViewportBuilder::default())
        .with_title("Keyboard shortcuts — AndroidEmulator")
        .with_inner_size([380.0, 640.0])
        .with_resizable(false);
    ctx.show_viewport_immediate(viewport(), builder, |ui, _class| {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(4.0);
            egui::ScrollArea::vertical().show(ui, shortcut_list);
        });
        ui.ctx()
            .input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape))
    })
}

/// The shortcut of a tool, if it has one.
pub fn shortcut_for(tool: Tool) -> Option<&'static Shortcut> {
    SHORTCUTS
        .iter()
        .find(|s| s.action == ShortcutAction::Tool(tool))
}

/// The shortcut of a key event: pressed, ⌘/Ctrl held, Alt not held and
/// Shift exactly as the shortcut wants.
pub fn of_event(event: &egui::Event) -> Option<&'static Shortcut> {
    let egui::Event::Key {
        key,
        pressed: true,
        modifiers,
        ..
    } = event
    else {
        return None;
    };
    SHORTCUTS.iter().find(|s| {
        let mut want = egui::Modifiers::COMMAND;
        want.shift = s.shift;
        s.key == *key && modifiers.matches_exact(want)
    })
}

/// Whether holding the keys repeats the shortcut (only the volume keys do;
/// a held ⌘S must not take a screenshot per key repeat).
fn repeats(s: &Shortcut) -> bool {
    matches!(
        s.action,
        ShortcutAction::Tool(Tool::VolumeUp | Tool::VolumeDown)
    )
}

/// The first shortcut pressed in this pass, if any.
pub fn matched(input: &egui::InputState) -> Option<ShortcutAction> {
    input.events.iter().find_map(|e| {
        let s = of_event(e)?;
        let repeat = matches!(e, egui::Event::Key { repeat: true, .. });
        (!repeat || repeats(s)).then_some(s.action)
    })
}

/// Whether a text field uses the key of `s` itself with ⌘ (to move the
/// cursor by a line or delete a line): such a shortcut stays the field's.
fn edits_text(s: &Shortcut) -> bool {
    matches!(s.key, Key::ArrowUp | Key::ArrowDown | Key::Backspace)
}

/// [`take`] while a text field has the keyboard: the app's commands (⌘D,
/// ⌘L, ⌘I, ⌘/, ...) work as in any desktop app; the ⌘ keys that edit text
/// (⌘⌫, ⌘↑, ⌘↓) stay with the field, and so do plain typing and ⌘C/V/X/A.
///
/// `owned` are the keys the focused widget claims ([`claimed_keys`]): their
/// ⌘ shortcuts (without Shift) stay the widget's too.
pub fn take_in_text(input: &mut egui::InputState, owned: &[Key]) -> Option<ShortcutAction> {
    let claimed = |e: &egui::Event| of_event(e).is_some_and(|s| !s.shift && owned.contains(&s.key));
    let action = input.events.iter().find_map(|e| {
        let s = of_event(e).filter(|s| !edits_text(s) && !claimed(e))?;
        let repeat = matches!(e, egui::Event::Key { repeat: true, .. });
        (!repeat || repeats(s)).then_some(s.action)
    });
    input
        .events
        .retain(|e| of_event(e).is_none_or(edits_text) || claimed(e));
    action
}

/// The ⌘ keys a widget uses itself (the text editor's ⌘L, Go to line).
#[derive(Clone, Copy)]
struct Claimed(&'static [Key]);

/// The widget `id` uses `keys` with ⌘ itself while it has the focus; when
/// it hasn't, they stay the app's shortcuts (⌘L is Library). Called each
/// pass the widget is drawn.
pub fn claim_keys(ctx: &egui::Context, id: egui::Id, keys: &'static [Key]) {
    ctx.data_mut(|d| d.insert_temp(id, Claimed(keys)));
}

/// The keys the focused widget claims ([`claim_keys`]); none when nothing
/// has the focus or the focused widget claims none.
pub fn claimed_keys(ctx: &egui::Context) -> &'static [Key] {
    let Some(focused) = ctx.memory(|m| m.focused()) else {
        return &[];
    };
    ctx.data(|d| d.get_temp::<Claimed>(focused))
        .map_or(&[], |c| c.0)
}

/// [`take_in_text`] while the Shell tab's terminal has the keyboard. Where
/// Ctrl is the command key (Windows, Linux) the shell has every Ctrl+letter
/// (Ctrl+D ends input, Ctrl+L clears, Ctrl+I is Tab): the app's shortcuts
/// stay reachable through the toolbar. ⌘ on a Mac is still the app's.
pub fn take_in_terminal(input: &mut egui::InputState) -> Option<ShortcutAction> {
    let ctrl_event = |e: &egui::Event| matches!(e, egui::Event::Key { modifiers, .. } if modifiers.ctrl && !modifiers.mac_cmd);
    let action = input.events.iter().find_map(|e| {
        let s = of_event(e).filter(|s| !edits_text(s) && !ctrl_event(e))?;
        let repeat = matches!(e, egui::Event::Key { repeat: true, .. });
        (!repeat || repeats(s)).then_some(s.action)
    });
    input
        .events
        .retain(|e| of_event(e).is_none_or(edits_text) || ctrl_event(e));
    action
}

/// [`take`], except the ⌘ keys (without Shift) in `owned`: those stay in
/// the pass for the view on show to use (the Files browser's ⌘L and ⌘R
/// while no text field has the keyboard). Every other shortcut works and is
/// removed as in [`take`].
pub fn take_except(input: &mut egui::InputState, owned: &[Key]) -> Option<ShortcutAction> {
    let kept = |e: &egui::Event| of_event(e).is_some_and(|s| !s.shift && owned.contains(&s.key));
    let action = input.events.iter().find_map(|e| {
        let s = of_event(e).filter(|_| !kept(e))?;
        let repeat = matches!(e, egui::Event::Key { repeat: true, .. });
        (!repeat || repeats(s)).then_some(s.action)
    });
    input.events.retain(|e| of_event(e).is_none() || kept(e));
    action
}

/// [`matched`], and removes every shortcut key event of this pass (key
/// repeats included) so none of them reaches a widget or the device.
pub fn take(input: &mut egui::InputState) -> Option<ShortcutAction> {
    let action = matched(input);
    input.events.retain(|e| of_event(e).is_none());
    action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolbar::{NAV_BAR, TOOLBAR};

    fn command_key(key: Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::COMMAND,
        }
    }

    fn input_with(events: Vec<egui::Event>) -> egui::InputState {
        egui::InputState::default().begin_pass(
            egui::RawInput {
                events,
                ..Default::default()
            },
            false,
            1.0,
            Default::default(),
        )
    }

    #[test]
    fn app_commands_work_in_a_text_field_but_text_editing_keys_stay_the_fields() {
        let mut i = input_with(vec![command_key(Key::D), command_key(Key::Backspace)]);
        assert_eq!(
            take_in_text(&mut i, &[]),
            Some(ShortcutAction::Tool(Tool::Tools))
        );
        // The ⌘D is taken; the field's own ⌘⌫ is left in the events.
        assert_eq!(i.events.len(), 1);
        let mut i = input_with(vec![command_key(Key::ArrowUp)]);
        assert_eq!(take_in_text(&mut i, &[]), None);
        assert_eq!(i.events.len(), 1);
        let mut i = input_with(vec![command_key(Key::C), command_key(Key::V)]);
        assert_eq!(
            take_in_text(&mut i, &[]),
            None,
            "copy and paste are not shortcuts"
        );
        assert_eq!(i.events.len(), 2);
    }

    #[test]
    fn a_focused_widget_keeps_the_command_keys_it_claims() {
        let mut i = input_with(vec![command_key(Key::L), command_key(Key::D)]);
        assert_eq!(
            take_in_text(&mut i, &[Key::L]),
            Some(ShortcutAction::Tool(Tool::Tools)),
            "⌘L is the widget's, ⌘D still the app's"
        );
        assert_eq!(i.events.len(), 1);
        let mut i = input_with(vec![command_key(Key::L)]);
        assert_eq!(
            take_in_text(&mut i, &[]),
            Some(ShortcutAction::Tool(Tool::Library)),
            "unclaimed, ⌘L opens the Library"
        );
        // A claim counts only while its widget has the focus.
        let ctx = egui::Context::default();
        let id = egui::Id::unique("w");
        claim_keys(&ctx, id, &[Key::L]);
        assert!(claimed_keys(&ctx).is_empty());
        ctx.memory_mut(|m| m.request_focus(id));
        assert_eq!(claimed_keys(&ctx), [Key::L]);
    }

    #[test]
    fn a_terminal_keeps_ctrl_letters_where_ctrl_is_the_command_key() {
        // Windows and Linux: Ctrl is both `ctrl` and `command`.
        let key_with = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let win = egui::Modifiers {
            ctrl: true,
            command: true,
            ..Default::default()
        };
        let mut i = input_with(vec![
            key_with(Key::D, win),
            key_with(Key::I, win),
            key_with(Key::L, win),
        ]);
        assert_eq!(take_in_terminal(&mut i), None, "Ctrl+D is the shell's");
        assert_eq!(i.events.len(), 3, "and stays in the events for the shell");
        // On a Mac the command key is still the app's.
        let mac = egui::Modifiers {
            mac_cmd: true,
            command: true,
            ..Default::default()
        };
        let mut i = input_with(vec![key_with(Key::D, mac)]);
        assert_eq!(
            take_in_terminal(&mut i),
            Some(ShortcutAction::Tool(Tool::Tools))
        );
        assert!(i.events.is_empty());
    }

    #[test]
    fn every_button_has_a_shortcut() {
        for b in TOOLBAR.iter().chain(NAV_BAR) {
            assert!(
                shortcut_for(b.tool).is_some(),
                "{:?} has no shortcut",
                b.tool
            );
        }
        assert!(shortcut_for(Tool::VolumeUp).is_some());
        assert!(shortcut_for(Tool::VolumeDown).is_some());
        assert!(
            SHORTCUTS
                .iter()
                .any(|s| s.action == ShortcutAction::ShowShortcuts)
        );
        for (i, a) in SHORTCUTS.iter().enumerate() {
            assert!(!a.label.is_empty());
            for b in &SHORTCUTS[i + 1..] {
                assert!(
                    (a.key, a.shift) != (b.key, b.shift),
                    "{} and {} share a key",
                    a.label,
                    b.label
                );
                assert_ne!(a.action, b.action, "{} twice", a.label);
            }
        }
    }

    #[test]
    fn shortcuts_window_lists_files_keys() {
        let mac = files_rows_for(true);
        let keys = |rows: &[(&str, String)], label: &str| {
            rows.iter()
                .find(|(l, _)| *l == label)
                .map(|(_, k)| k.clone())
                .unwrap_or_else(|| panic!("{label} listed: {rows:?}"))
        };
        assert!(keys(&mac, "Back").contains("⌘["));
        assert!(keys(&mac, "Back").contains("mouse"));
        assert!(keys(&mac, "Forward").contains("⌘]"));
        assert!(keys(&mac, "Forward").contains("mouse"));
        assert_eq!(keys(&mac, "Up"), "⌫");
        assert!(keys(&mac, "Refresh").contains("F5") && keys(&mac, "Refresh").contains("⌘R"));
        assert_eq!(keys(&mac, "Edit path"), "⌘L");
        for label in [
            "Move in the list",
            "Open",
            "Choose several",
            "Leave the list",
        ] {
            keys(&mac, label);
        }
        let win = files_rows_for(false);
        assert!(keys(&win, "Back").contains("Alt+Left"));
        assert!(keys(&win, "Forward").contains("Alt+Right"));
        assert_eq!(keys(&win, "Up"), "Backspace");
        assert!(keys(&win, "Refresh").contains("Ctrl+R"));
        assert_eq!(keys(&win, "Edit path"), "Ctrl+L");
        // The list's own keys (T20).
        assert_eq!(keys(&mac, "Select all"), "⌘A");
        assert_eq!(keys(&win, "Select all"), "Ctrl+A");
        assert_eq!(keys(&mac, "Rename"), "F2 · click the selected name again");
        assert_eq!(keys(&mac, "Delete"), "Delete · ⌘⌫");
        assert_eq!(keys(&win, "Delete"), "Delete · Ctrl+Backspace");
        assert_eq!(keys(&mac, "Jump to a name"), "type its first letters");
        assert_eq!(
            keys(&win, "Item menu"),
            "right-click · Menu key · Shift+F10"
        );
        assert_eq!(
            files_note_for(true),
            "While the Files list shows, ⌘L edits the path and ⌘R refreshes; elsewhere they open the Library and rotate."
        );
        // The window draws the group, its rows and the note.
        let ctx = egui::Context::default();
        let mut texts = vec![];
        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), shortcut_list);
            output.textures_delta.clear();
            texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>();
        }
        for want in ["Files tab", "Edit path", files_note().as_str()] {
            assert!(texts.iter().any(|t| t == want), "{want:?} in {texts:?}");
        }
    }

    #[test]
    fn shortcuts_window_lists_every_shortcut() {
        let rows = shortcut_rows();
        assert_eq!(rows.len(), SHORTCUTS.len());
        for (s, (label, keys)) in SHORTCUTS.iter().zip(&rows) {
            assert_eq!(*label, s.label);
            assert_eq!(*keys, shortcut_text(s));
        }
    }

    #[test]
    fn the_table_matches_the_decisions() {
        let got: Vec<(&str, String)> = SHORTCUTS
            .iter()
            .map(|s| (s.label, text_for(s, true)))
            .collect();
        let want = [
            ("Power", "⌘P"),
            ("Volume up", "⌘↑"),
            ("Volume down", "⌘↓"),
            ("Rotate (portrait/landscape)", "⌘R"),
            ("Back", "⌘⌫"),
            ("Home", "⌘⇧H"),
            ("Recents", "⌘O"),
            ("Screenshot", "⌘S"),
            ("Record / stop recording", "⌘⇧R"),
            ("Snapshots", "⌘⇧S"),
            ("Android settings", "⌘⇧A"),
            ("Library", "⌘L"),
            ("Install APK", "⌘I"),
            ("Proxy on/off", "⌘⇧P"),
            ("Developer tools", "⌘D"),
            ("Shortcuts", "⌘/"),
        ];
        let want: Vec<(&str, String)> = want.iter().map(|(l, t)| (*l, t.to_string())).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn shortcut_text_per_platform() {
        let record = shortcut_for(Tool::Record).expect("record");
        assert_eq!(text_for(record, true), "⌘⇧R");
        assert_eq!(text_for(record, false), "Ctrl+Shift+R");
        let back = shortcut_for(Tool::Back).expect("back");
        assert_eq!(text_for(back, true), "⌘⌫");
        assert_eq!(text_for(back, false), "Ctrl+Backspace");
        let up = shortcut_for(Tool::VolumeUp).expect("volume up");
        assert_eq!(text_for(up, false), "Ctrl+Up");
        assert_eq!(
            shortcut_text(back),
            text_for(back, cfg!(target_os = "macos"))
        );
    }

    #[test]
    fn windows_shortcut_texts_render_in_the_default_fonts() {
        // The macOS symbols (⌘ ⇧ ⌫ ↑ ↓) are in none of egui's own fonts;
        // eframe's system font provider (its default `system_fonts`
        // feature) finds them in the macOS system fonts.
        use egui::epaint::text::{FontDefinitions, Fonts, TextOptions};
        let mut fonts = Fonts::new(TextOptions::default(), FontDefinitions::default());
        let mut view = fonts.with_pixels_per_point(1.0);
        for s in SHORTCUTS {
            let text = text_for(s, false);
            assert!(
                view.has_glyphs(&egui::FontId::proportional(13.0), &text),
                "{text}"
            );
        }
    }

    fn event(key: Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn events_match_with_the_exact_shift_state() {
        use egui::Modifiers as M;
        let action = |e| of_event(&e).map(|s| s.action);
        assert_eq!(
            action(event(Key::S, M::COMMAND)),
            Some(ShortcutAction::Tool(Tool::Screenshot))
        );
        assert_eq!(
            action(event(Key::S, M::COMMAND | M::SHIFT)),
            Some(ShortcutAction::Tool(Tool::Snapshot))
        );
        assert_eq!(action(event(Key::S, M::NONE)), None, "plain typing");
        assert_eq!(action(event(Key::S, M::SHIFT)), None);
        assert_eq!(action(event(Key::P, M::COMMAND | M::ALT)), None);
        assert_eq!(action(event(Key::H, M::COMMAND)), None, "⌘H is not Home");
        assert_eq!(action(event(Key::Q, M::COMMAND)), None);
        assert_eq!(action(event(Key::W, M::COMMAND)), None);
        let released = egui::Event::Key {
            key: Key::P,
            physical_key: None,
            pressed: false,
            repeat: false,
            modifiers: M::COMMAND,
        };
        assert_eq!(action(released), None);
    }

    #[test]
    fn take_consumes_shortcuts_and_only_volume_repeats() {
        use egui::Modifiers as M;
        let repeat = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: true,
            modifiers: M::COMMAND,
        };
        let mut input = egui::InputState::default();
        input.events = vec![repeat(Key::S), egui::Event::Text("x".into())];
        assert_eq!(take(&mut input), None, "a held ⌘S takes one screenshot");
        assert_eq!(input.events, vec![egui::Event::Text("x".into())]);
        input.events = vec![repeat(Key::ArrowUp)];
        assert_eq!(take(&mut input), Some(ShortcutAction::Tool(Tool::VolumeUp)));
        assert!(input.events.is_empty());
    }
}
