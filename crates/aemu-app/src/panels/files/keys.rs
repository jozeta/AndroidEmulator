//! The Files list's own keys (plan decision 6), taken only while the list
//! has the keyboard and no text field has it: ⌘A (Ctrl+A) chooses every
//! item, F2 renames, Delete and ⌘⌫ (Ctrl+Backspace) ask to delete, the
//! Menu key and Shift+F10 open the selected row's menu, and letters typed
//! close together jump to the first name that starts with them, and ⌘X,
//! ⌘C and ⌘V (Ctrl on Windows) cut, copy and paste device files. The app
//! gets those three as Cut, Copy and Paste events (the Paste carries the
//! host clipboard's text, which is dropped: it never reaches the device).
//! Each key taken is consumed, so none reaches the device.

use egui::{Event, InputState, Key, Modifiers};

/// What the list's keys asked for in one pass.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ListKeys {
    pub select_all: bool,
    pub rename: bool,
    pub delete: bool,
    /// The Menu key or Shift+F10: the selected row's menu.
    pub menu: bool,
    /// ⌘X, ⌘C and ⌘V.
    pub cut: bool,
    pub copy: bool,
    pub paste: bool,
    /// Text typed this pass (for type-to-select).
    pub typed: String,
    /// The pass's time, in seconds.
    pub time: f64,
}

/// Most characters type-to-select keeps.
const TYPED_LIMIT: usize = 255;
/// Letters typed further apart than this (in seconds) start a new search.
pub const TYPE_PAUSE: f64 = 1.0;

/// Takes the list's keys of this pass from `input` (call only while the
/// list has the keyboard and no text field has it): each is consumed.
pub fn take(input: &mut InputState) -> ListKeys {
    let cmd = Modifiers::COMMAND;
    let mut keys = ListKeys {
        select_all: input.consume_key(cmd, Key::A),
        rename: input.consume_key(Modifiers::NONE, Key::F2),
        time: input.time,
        ..ListKeys::default()
    };
    // ⌘⌫ before Backspace (Up) can take it.
    keys.delete = input.consume_key(cmd, Key::Backspace);
    keys.delete |= input.consume_key(Modifiers::NONE, Key::Delete);
    keys.menu = input.consume_key(Modifiers::NONE, Key::Menu);
    keys.menu |= input.consume_key(Modifiers::SHIFT, Key::F10);
    keys.cut = input.consume_key(cmd, Key::X);
    keys.copy = input.consume_key(cmd, Key::C);
    keys.paste = input.consume_key(cmd, Key::V);
    let (mut cut, mut copy, mut paste) = (false, false, false);
    let typed = &mut keys.typed;
    input.events.retain(|e| match e {
        Event::Text(t) => {
            typed.extend(t.chars().filter(|c| !c.is_control()).take(TYPED_LIMIT));
            false
        }
        Event::Cut => {
            cut = true;
            false
        }
        Event::Copy => {
            copy = true;
            false
        }
        Event::Paste(_) | Event::PasteImage(_) => {
            paste = true;
            false
        }
        _ => true,
    });
    keys.cut |= cut;
    keys.copy |= copy;
    keys.paste |= paste;
    keys
}

/// The letters typed for type-to-select.
#[derive(Debug, Default, Clone)]
pub struct TypeSelect {
    typed: String,
    at: f64,
}

impl TypeSelect {
    /// Adds `text` typed at `now` (seconds): the prefix to look for. Letters
    /// typed more than [`TYPE_PAUSE`] after the last start a new prefix.
    pub fn push(&mut self, text: &str, now: f64) -> &str {
        if now - self.at > TYPE_PAUSE || now < self.at {
            self.typed.clear();
        }
        self.at = now;
        let room = TYPED_LIMIT.saturating_sub(self.typed.chars().count());
        self.typed.extend(text.chars().take(room));
        &self.typed
    }
}

/// The position of the first of `names` that starts with `prefix`, in any
/// case; ".." is never a match.
pub fn first_starting<'a>(names: impl IntoIterator<Item = &'a str>, prefix: &str) -> Option<usize> {
    if prefix.is_empty() {
        return None;
    }
    let prefix = prefix.to_lowercase();
    names
        .into_iter()
        .position(|n| n != ".." && n.to_lowercase().starts_with(&prefix))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{key_with, listed, mixed_view, pass, settled, shown_view};
    use super::*;
    use aemu_core::{Command, FileKind, FileOpRequest, ToolCommand};
    use egui::{Key, Modifiers};

    fn text_at(t: f64, s: &str) -> egui::RawInput {
        let mut raw =
            crate::panels::table::testing::input((700.0, 600.0), vec![egui::Event::Text(s.into())]);
        raw.time = Some(t);
        raw
    }

    fn run(ctx: &egui::Context, v: &mut super::super::FilesView, raw: egui::RawInput) {
        let mut out = vec![];
        let mut pick = None;
        let busy = crate::panels::Busy::default();
        let mut output = ctx.run_ui(raw, |ui| {
            v.ui(
                ui,
                "d",
                aemu_core::DeviceKind::Research,
                &busy,
                &mut pick,
                &mut out,
            );
        });
        output.textures_delta.clear();
    }

    fn selected_name(v: &super::super::FilesView) -> Option<String> {
        v.selected_entry().map(|e| e.name.clone())
    }

    #[test]
    fn type_to_select_jumps() {
        let mut t = TypeSelect::default();
        assert_eq!(t.push("b", 10.0), "b");
        assert_eq!(t.push("E", 10.5), "bE");
        assert_eq!(t.push("x", 11.6), "x", "more than 1 s later starts again");
        let names = ["..", "alpha", "Zeta", "a.log"];
        assert_eq!(first_starting(names, "z"), Some(2), "any case");
        assert_eq!(first_starting(names, "a."), Some(3));
        assert_eq!(first_starting(names, "q"), None);
        // In the list: letters jump, ".." is never a match.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(1, Modifiers::NONE);
        run(&ctx, &mut v, text_at(20.0, "z"));
        assert_eq!(selected_name(&v).as_deref(), Some("Zeta"));
        run(&ctx, &mut v, text_at(21.5, "a"));
        assert_eq!(selected_name(&v).as_deref(), Some("alpha"), "the first a");
        run(&ctx, &mut v, text_at(21.9, "."));
        assert_eq!(selected_name(&v).as_deref(), Some("a.log"), "a. within 1 s");
        run(&ctx, &mut v, text_at(23.5, "."));
        assert_eq!(
            selected_name(&v).as_deref(),
            Some("a.log"),
            "no match stays"
        );
        assert!(v.nav.focused);
        // Without the keyboard the list leaves the letters alone.
        v.nav.release();
        run(&ctx, &mut v, text_at(30.0, "l"));
        assert_eq!(selected_name(&v).as_deref(), Some("a.log"));
    }

    #[test]
    fn f2_renames() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // b.txt: "..", alpha, Zeta, a.log, b.txt.
        v.nav.click(4, Modifiers::NONE);
        pass(&ctx, &mut v, key_with(Key::F2, Modifiers::NONE));
        let edit = v.rename.as_ref().expect("the field opens in the row");
        assert_eq!(edit.name, "b.txt");
        pass(&ctx, &mut v, vec![]);
        pass(&ctx, &mut v, vec![]);
        assert!(ctx.text_edit_focused(), "the field has the keyboard");
        // A name already in the folder is refused before anything is sent.
        v.rename.as_mut().expect("field").text = "a.log".into();
        let out = pass(&ctx, &mut v, key_with(Key::Enter, Modifiers::NONE));
        assert!(
            !out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::FileOp(_),
                    ..
                }
            )),
            "{out:?}"
        );
        assert!(v.rename.is_some(), "the field stays open");
        let texts = super::super::tests::texts_of(&ctx, &mut v);
        assert!(
            texts
                .iter()
                .any(|(t, _)| t == "An item named a.log is already in this folder."),
            "said as text"
        );
        // A new name goes out as a rename.
        pass(&ctx, &mut v, vec![]);
        v.rename.as_mut().expect("field").text = "c.txt".into();
        let out = pass(&ctx, &mut v, key_with(Key::Enter, Modifiers::NONE));
        assert!(
            out.iter().any(|c| matches!(
                c,
                Command::Tool {
                    cmd: ToolCommand::FileOp(FileOpRequest::Rename { path, new_name }),
                    ..
                } if path == "/sdcard/b.txt" && new_name == "c.txt"
            )),
            "{out:?}"
        );
        // Without the keyboard F2 does nothing.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.selected = Some(4);
        pass(&ctx, &mut v, key_with(Key::F2, Modifiers::NONE));
        assert!(v.rename.is_none());
    }

    fn seven() -> super::super::FilesView {
        shown_view(&["f1", "f2", "f3", "f4", "f5", "f6", "f7"])
    }

    #[test]
    fn delete_and_cmd_backspace_ask_for_all_selected() {
        for delete in [
            key_with(Key::Delete, Modifiers::NONE),
            key_with(Key::Backspace, Modifiers::COMMAND),
        ] {
            let mut v = seven();
            let ctx = settled(&mut v);
            v.nav.click(1, Modifiers::NONE);
            pass(&ctx, &mut v, key_with(Key::A, Modifiers::COMMAND));
            let out = pass(&ctx, &mut v, delete);
            assert!(listed(&out).is_empty(), "⌘⌫ isn't Up: {out:?}");
            let asked = v.confirm_delete.clone().expect("asks");
            assert_eq!(asked.len(), 7, "every selected item");
            assert!(
                out.iter().all(|c| !matches!(
                    c,
                    Command::Tool {
                        cmd: ToolCommand::FileOp(_),
                        ..
                    }
                )),
                "only asks: {out:?}"
            );
            let texts = super::super::tests::texts_of(&ctx, &mut v);
            let prompt = texts
                .iter()
                .map(|(t, _)| t.as_str())
                .find(|t| t.starts_with("Delete these 7 items"))
                .expect("the prompt");
            for name in ["f1", "f2", "f3", "f4", "f5"] {
                assert!(prompt.contains(name), "{prompt}");
            }
            assert!(
                !prompt.contains("f6") && prompt.contains("and 2 more"),
                "{prompt}"
            );
            let (out, _) = super::super::tests::click_text(&ctx, &mut v, "Delete");
            let deleted: Vec<&str> = out
                .iter()
                .filter_map(|c| match c {
                    Command::Tool {
                        cmd: ToolCommand::FileOp(FileOpRequest::Delete(p)),
                        ..
                    } => Some(p.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(
                deleted,
                [
                    "/sdcard/f1",
                    "/sdcard/f2",
                    "/sdcard/f3",
                    "/sdcard/f4",
                    "/sdcard/f5",
                    "/sdcard/f6",
                    "/sdcard/f7"
                ]
            );
        }
        // One item keeps the one-item question.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(1, Modifiers::NONE);
        pass(&ctx, &mut v, key_with(Key::Delete, Modifiers::NONE));
        assert_eq!(
            v.confirm_delete,
            Some(vec![("alpha".to_owned(), FileKind::Dir)])
        );
        let texts = super::super::tests::texts_of(&ctx, &mut v);
        assert!(
            texts
                .iter()
                .any(|(t, _)| t.starts_with("Delete the folder alpha and everything inside it?")),
            "{texts:?}"
        );
    }

    #[test]
    fn backspace_goes_up() {
        let mut v = super::super::FilesView::default();
        v.go("d", "/sdcard/a".into(), &mut vec![]);
        v.set_listing("/sdcard/a", super::super::tests::listing(&["b"]));
        let ctx = settled(&mut v);
        v.nav.click(1, Modifiers::NONE);
        let out = pass(&ctx, &mut v, key_with(Key::Backspace, Modifiers::NONE));
        assert_eq!(listed(&out), ["/sdcard"]);
        assert!(v.confirm_delete.is_none(), "Backspace alone never deletes");
        // ⌘⌫ with nothing but ".." chosen does nothing at all.
        v.set_listing("/sdcard", super::super::tests::listing(&["a"]));
        pass(&ctx, &mut v, vec![]);
        v.nav.click(0, Modifiers::NONE);
        let out = pass(&ctx, &mut v, key_with(Key::Backspace, Modifiers::COMMAND));
        assert!(
            listed(&out).is_empty() && v.confirm_delete.is_none(),
            "{out:?}"
        );
    }
}
