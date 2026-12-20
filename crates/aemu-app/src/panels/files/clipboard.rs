//! Cut, Copy and Paste of device files (plan decisions 7 and 8). Cut and
//! Copy mark the selected items in this window (never across devices); both
//! (keys and menu) also put their paths on the host clipboard as plain
//! text, one per line (the ⌘V that follows a ⌘X needs text there to reach
//! the app at all). Paste asks the device first (`PastePlan`:
//! which names exist, or why it can't be done), then a confirm names the
//! items, the folder and what would be replaced; nothing is written before
//! the click. A move's marks are gone once its paste is sent, and every
//! mark is gone when the device stops.

use super::*;
use aemu_core::PasteMode;

/// Said when Paste has nothing marked.
pub(super) const NOTHING_TO_PASTE: &str = "Nothing to paste: Cut or Copy items first.";
/// Why Paste is off in a menu while nothing is marked.
pub(super) const MARK_FIRST: &str = "Cut or Copy items first.";
/// Why Paste waits while a paste into the same folder runs.
pub(super) const PASTING: &str = "A paste into this folder is running.";
/// Under every paste question.
const NO_UNDO: &str = "This can't be undone.";
/// Names a paste question shows before it counts the rest.
const NAMES_SHOWN: usize = 5;

/// The items marked by Cut or Copy in one device window.
#[derive(Clone, PartialEq, Eq)]
pub struct FileClipboard {
    /// The device window they were marked in.
    pub(super) device: String,
    pub(super) mode: PasteMode,
    /// Absolute device paths, in the order shown.
    pub(super) items: Vec<String>,
}

impl std::fmt::Debug for FileClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileClipboard")
            .field("mode", &self.mode)
            .field("items", &self.items.len())
            .finish()
    }
}

/// Where a paste question is.
#[derive(Clone, PartialEq, Eq)]
pub(super) enum PasteStep {
    /// The device is asked which names exist.
    Checking,
    /// The question, with the names that would be replaced.
    Confirm { existing: Vec<String> },
    /// Why the paste can't be done (plain text).
    Refused(String),
}

/// A paste (or a drag onto a folder) waiting for the user.
#[derive(Clone)]
pub(super) struct PasteAsk {
    pub(super) dest: String,
    pub(super) mode: PasteMode,
    pub(super) items: Vec<String>,
    pub(super) step: PasteStep,
    /// It came from the marks (a move's paste clears them).
    pub(super) from_marks: bool,
}

impl std::fmt::Debug for PasteAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasteAsk")
            .field("mode", &self.mode)
            .field("items", &self.items.len())
            .finish()
    }
}

/// "a, b, c and 2 more": the last part of each path (plain, cut).
fn names_text<'a>(names: impl ExactSizeIterator<Item = &'a str>) -> String {
    let n = names.len();
    let mut list = names
        .take(NAMES_SHOWN)
        .map(|p| {
            let name = p.rsplit('/').next().unwrap_or(p);
            truncate(&aemu_core::sanitize_line(name, false), 40)
        })
        .collect::<Vec<_>>()
        .join(", ");
    if n > NAMES_SHOWN {
        list.push_str(&format!(" and {} more", n - NAMES_SHOWN));
    }
    list
}

/// "Copy 2 items to /sdcard/x?"
fn question(mode: PasteMode, n: usize, dest: &str) -> String {
    let noun = if n == 1 { "item" } else { "items" };
    format!(
        "{} {n} {noun} to {}?",
        verb(mode),
        truncate(&aemu_core::sanitize_line(dest, false), 80)
    )
}

fn verb(mode: PasteMode) -> &'static str {
    match mode {
        PasteMode::Copy => "Copy",
        PasteMode::Move => "Move",
    }
}

impl FilesView {
    /// Marks `names` (entries of the folder on show) for a Paste, and puts
    /// their paths on the host clipboard, one per line.
    pub(super) fn mark_items(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        mode: PasteMode,
        names: &[String],
    ) {
        if names.is_empty() {
            return;
        }
        let items: Vec<String> = names.iter().map(|n| join(&self.shown, n)).collect();
        // The user's own Cut or Copy: the paths as they are, plain text.
        // (On a Cut too, so the host clipboard holds text and the ⌘V that
        // follows reaches the app.)
        ctx.copy_text(items.join("\n"));
        let n = items.len();
        let noun = if n == 1 { "item" } else { "items" };
        self.list_note = Some(match mode {
            PasteMode::Copy => {
                format!("{n} {noun} copied: Paste copies them into the folder on show.")
            }
            PasteMode::Move => format!("{n} {noun} cut: Paste moves them into the folder on show."),
        });
        self.clipboard = Some(FileClipboard {
            device: id.to_owned(),
            mode,
            items,
        });
    }

    /// Cut or Copy of the selected entries (".." never is one); a name that
    /// can't be read reliably stops it with a note.
    pub(super) fn mark_selected(&mut self, ctx: &egui::Context, id: &str, mode: PasteMode) {
        let entries = self.selected_entries();
        if let Some(bad) = entries.iter().find(|e| !is_usable(e)) {
            self.list_note = Some(format!(
                "{} can't be cut or copied: {UNUSABLE_NAME}",
                truncate(&bad.display_name, 40)
            ));
            return;
        }
        let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
        self.mark_items(ctx, id, mode, &names);
    }

    /// Whether Paste into `dest` can be asked, or why not.
    pub(super) fn paste_state(
        &self,
        id: &str,
        dest: &str,
        busy: &Busy,
    ) -> Result<(), &'static str> {
        if !self.clipboard.as_ref().is_some_and(|c| c.device == id) {
            Err(MARK_FIRST)
        } else if busy.is(&aemu_core::keys::paste(dest)) {
            Err(PASTING)
        } else {
            Ok(())
        }
    }

    /// Paste of the marked items into `dest`: asks the device first.
    pub(super) fn begin_paste(
        &mut self,
        id: &str,
        dest: String,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) {
        if let Err(reason) = self.paste_state(id, &dest, busy) {
            self.list_note = Some(if reason == MARK_FIRST {
                NOTHING_TO_PASTE.to_owned()
            } else {
                reason.to_owned()
            });
            return;
        }
        let Some(c) = self.clipboard.clone() else {
            return;
        };
        self.ask_paste(id, c.mode, c.items, dest, true, out);
    }

    /// Asks the device whether `items` can be pasted into `dest`; the
    /// question shows once it answers.
    pub(super) fn ask_paste(
        &mut self,
        id: &str,
        mode: PasteMode,
        items: Vec<String>,
        dest: String,
        from_marks: bool,
        out: &mut Vec<Command>,
    ) {
        self.list_note = None;
        self.confirm_delete = None;
        out.push(Command::Tool {
            id: id.to_string(),
            cmd: ToolCommand::PastePlan {
                items: items.clone(),
                dest: dest.clone(),
                mode,
            },
        });
        self.paste = Some(PasteAsk {
            dest,
            mode,
            items,
            step: PasteStep::Checking,
            from_marks,
        });
    }

    /// The device's answer to a `PastePlan`: the question (or the refusal)
    /// of the paste it was asked for; any other answer is ignored.
    pub fn paste_plan(
        &mut self,
        dest: &str,
        mode: PasteMode,
        items: &[String],
        existing: &[String],
        refusal: Option<String>,
    ) {
        let Some(ask) = self.paste.as_mut() else {
            return;
        };
        if ask.step != PasteStep::Checking
            || ask.dest != dest
            || ask.mode != mode
            || ask.items != items
        {
            return;
        }
        ask.step = match refusal {
            Some(reason) => PasteStep::Refused(reason),
            None => PasteStep::Confirm {
                existing: existing.to_vec(),
            },
        };
    }

    /// The paste question: "Copy 2 items to …?" with the items named and
    /// what would be replaced; or the refusal with only Close.
    pub(super) fn paste_question(&mut self, ui: &mut Ui, id: &str, out: &mut Vec<Command>) {
        let Some(ask) = self.paste.clone() else {
            return;
        };
        let mut answer = None;
        match &ask.step {
            PasteStep::Checking => {
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    muted(
                        ui,
                        format!(
                            "Checking {}…",
                            truncate(&aemu_core::sanitize_line(&ask.dest, false), 80)
                        ),
                    );
                    if ui.button("Cancel").clicked() {
                        answer = Some(false);
                    }
                });
            }
            PasteStep::Refused(reason) => {
                ui.horizontal_wrapped(|ui| {
                    ui.add(Label::new(aemu_core::sanitize_line(reason, false)).wrap());
                    if ui.button("Close").clicked() {
                        answer = Some(false);
                    }
                });
            }
            PasteStep::Confirm { existing } => {
                ui.add(Label::new(question(ask.mode, ask.items.len(), &ask.dest)).wrap());
                ui.add(Label::new(names_text(ask.items.iter().map(String::as_str))).wrap());
                if !existing.is_empty() {
                    ui.add(
                        Label::new(format!(
                            "These will be replaced: {}",
                            names_text(existing.iter().map(String::as_str))
                        ))
                        .wrap(),
                    );
                }
                ui.add(Label::new(NO_UNDO).wrap());
                ui.horizontal(|ui| {
                    if ui.button(verb(ask.mode)).clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        answer = Some(false);
                    }
                });
            }
        }
        if let Some(yes) = answer {
            self.paste = None;
            if let (true, PasteStep::Confirm { existing }) = (yes, ask.step) {
                out.push(Command::Tool {
                    id: id.to_string(),
                    cmd: ToolCommand::Paste {
                        items: ask.items,
                        dest: ask.dest,
                        mode: ask.mode,
                        // Exactly the names the confirm showed as replaced;
                        // any other name found at paste time stops it.
                        replace: existing,
                    },
                });
                if ask.mode == PasteMode::Move && ask.from_marks {
                    self.clipboard = None;
                }
            }
        }
        ui.add_space(4.0);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        click_text, key_with, listing, mixed_view, pass, settled, texts_of, tools_of,
    };
    use super::super::{FilesView, filter_id};
    use super::*;
    use aemu_core::{Command, PasteMode, ToolCommand};
    use egui::{Key, Modifiers};

    /// One pass of the tab with `events`; the commands and the text put on
    /// the host clipboard, if any.
    fn pass_copied(
        ctx: &egui::Context,
        v: &mut FilesView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Option<String>) {
        let mut out = vec![];
        let mut pick = None;
        let busy = crate::panels::Busy::default();
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((700.0, 600.0), events),
            |ui| {
                v.ui(
                    ui,
                    "d",
                    aemu_core::DeviceKind::Research,
                    &busy,
                    &mut pick,
                    &mut out,
                );
            },
        );
        output.textures_delta.clear();
        let copied = output
            .platform_output
            .commands
            .iter()
            .find_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            });
        (out, copied)
    }

    fn plans(out: &[Command]) -> Vec<(Vec<String>, String, PasteMode)> {
        tools_of(out)
            .into_iter()
            .filter_map(|c| match c {
                ToolCommand::PastePlan { items, dest, mode } => {
                    Some((items.clone(), dest.clone(), *mode))
                }
                _ => None,
            })
            .collect()
    }

    fn pastes(out: &[Command]) -> Vec<(Vec<String>, String, PasteMode, Vec<String>)> {
        tools_of(out)
            .into_iter()
            .filter_map(|c| match c {
                ToolCommand::Paste {
                    items,
                    dest,
                    mode,
                    replace,
                } => Some((items.clone(), dest.clone(), *mode, replace.clone())),
                _ => None,
            })
            .collect()
    }

    fn has_text(ctx: &egui::Context, v: &mut FilesView, text: &str) -> bool {
        texts_of(ctx, v).iter().any(|(t, _)| t == text)
    }

    /// a.log (row 3) and b.txt (row 4) of the mixed view, selected.
    fn two_selected() -> (FilesView, egui::Context) {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(3, Modifiers::NONE);
        v.nav.click(4, Modifiers::COMMAND);
        (v, ctx)
    }

    /// Shows `/sdcard/alpha` (one file in it) with the list's keyboard.
    fn into_alpha(ctx: &egui::Context, v: &mut FilesView) {
        v.go("d", "/sdcard/alpha".into(), &mut vec![]);
        v.set_listing("/sdcard/alpha", listing(&["c"]));
        pass(ctx, v, vec![]);
        v.nav.click(1, Modifiers::NONE);
    }

    fn two_items() -> Vec<String> {
        vec!["/sdcard/a.log".to_owned(), "/sdcard/b.txt".to_owned()]
    }

    #[test]
    fn cut_then_paste_moves_after_plan_and_confirm() {
        let (mut v, ctx) = two_selected();
        let (out, copied) = pass_copied(&ctx, &mut v, key_with(Key::X, Modifiers::COMMAND));
        assert!(tools_of(&out).is_empty(), "Cut only marks: {out:?}");
        assert_eq!(
            copied.as_deref(),
            Some("/sdcard/a.log\n/sdcard/b.txt"),
            "the paths are on the host clipboard, so the ⌘V that follows arrives"
        );
        let clip = v.clipboard.as_ref().expect("marked");
        assert_eq!(clip.mode, PasteMode::Move);
        assert_eq!(clip.items, two_items());
        assert_eq!(clip.device, "d");
        // ⌘V in another folder (the app gets it as a Paste event) asks the
        // device first; nothing is moved yet.
        into_alpha(&ctx, &mut v);
        let out = pass(&ctx, &mut v, vec![egui::Event::Paste("text".into())]);
        assert_eq!(
            plans(&out),
            [(two_items(), "/sdcard/alpha".to_owned(), PasteMode::Move)]
        );
        assert!(pastes(&out).is_empty(), "{out:?}");
        // The device's answer: the confirm names the items and the folder.
        v.paste_plan("/sdcard/alpha", PasteMode::Move, &two_items(), &[], None);
        assert!(has_text(&ctx, &mut v, "Move 2 items to /sdcard/alpha?"));
        assert!(has_text(&ctx, &mut v, "a.log, b.txt"));
        assert!(has_text(&ctx, &mut v, "This can't be undone."));
        let (out, _) = click_text(&ctx, &mut v, "Move");
        assert_eq!(
            pastes(&out),
            [(
                two_items(),
                "/sdcard/alpha".to_owned(),
                PasteMode::Move,
                Vec::<String>::new()
            )]
        );
        assert!(v.paste.is_none(), "the question is gone");
        assert!(v.clipboard.is_none(), "a move's paste clears the marks");
    }

    #[test]
    fn copy_shortcut_also_copies_paths_text() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        // alpha (row 1) and a.log (row 3), in the order shown.
        v.nav.click(3, Modifiers::NONE);
        v.nav.click(1, Modifiers::COMMAND);
        let (out, copied) = pass_copied(&ctx, &mut v, vec![egui::Event::Copy]);
        assert!(tools_of(&out).is_empty(), "{out:?}");
        assert_eq!(copied.as_deref(), Some("/sdcard/alpha\n/sdcard/a.log"));
        let clip = v.clipboard.as_ref().expect("marked");
        assert_eq!(clip.mode, PasteMode::Copy);
        assert_eq!(clip.items, ["/sdcard/alpha", "/sdcard/a.log"]);
        // The key itself does the same (where the platform sends it so).
        v.nav.click(4, Modifiers::NONE);
        let (_, copied) = pass_copied(&ctx, &mut v, key_with(Key::C, Modifiers::COMMAND));
        assert_eq!(copied.as_deref(), Some("/sdcard/b.txt"));
        assert_eq!(
            v.clipboard.as_ref().map(|c| c.items.clone()),
            Some(vec!["/sdcard/b.txt".to_owned()])
        );
        // ".." alone is nothing to copy.
        v.nav.click(0, Modifiers::NONE);
        let (_, copied) = pass_copied(&ctx, &mut v, vec![egui::Event::Copy]);
        assert_eq!(copied, None);
    }

    #[test]
    fn cut_shortcut_also_copies_paths_text() {
        let (mut v, ctx) = two_selected();
        let (_, copied) = pass_copied(&ctx, &mut v, vec![egui::Event::Cut]);
        assert_eq!(copied.as_deref(), Some("/sdcard/a.log\n/sdcard/b.txt"));
        assert_eq!(v.clipboard.as_ref().map(|c| c.mode), Some(PasteMode::Move));
        // The key itself does the same.
        v.nav.click(1, Modifiers::NONE);
        let (_, copied) = pass_copied(&ctx, &mut v, key_with(Key::X, Modifiers::COMMAND));
        assert_eq!(copied.as_deref(), Some("/sdcard/alpha"));
        assert_eq!(v.clipboard.as_ref().map(|c| c.mode), Some(PasteMode::Move));
    }

    #[test]
    fn other_tool_failure_keeps_pending_paste() {
        use aemu_core::{ToolUpdate, UserError};
        let mut t = crate::panels::Tools {
            files: mixed_view(),
            ..Default::default()
        };
        let ctx = settled(&mut t.files);
        t.files.nav.click(3, Modifiers::NONE);
        t.files.nav.click(4, Modifiers::COMMAND);
        pass(&ctx, &mut t.files, vec![egui::Event::Copy]);
        into_alpha(&ctx, &mut t.files);
        let out = pass(&ctx, &mut t.files, vec![egui::Event::Paste("x".into())]);
        assert_eq!(plans(&out).len(), 1);
        // Another tool fails while the device is asked.
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't read the clipboard".into(),
            next_step: String::new(),
            details: String::new(),
        }));
        assert!(t.files.paste.is_some(), "the paste is still asked");
        t.apply(ToolUpdate::PastePlan {
            dest: "/sdcard/alpha".into(),
            mode: PasteMode::Copy,
            items: two_items(),
            existing: vec![],
            refusal: None,
        });
        assert!(has_text(
            &ctx,
            &mut t.files,
            "Copy 2 items to /sdcard/alpha?"
        ));
        // The check's own failure comes on its answer: a refusal with Close.
        t.files.paste = None;
        pass(&ctx, &mut t.files, vec![egui::Event::Paste("x".into())]);
        t.apply(ToolUpdate::PastePlan {
            dest: "/sdcard/alpha".into(),
            mode: PasteMode::Copy,
            items: two_items(),
            existing: vec![],
            refusal: Some("Couldn't check the folder. Try again in a moment.".into()),
        });
        assert!(has_text(
            &ctx,
            &mut t.files,
            "Couldn't check the folder. Try again in a moment."
        ));
        assert!(has_text(&ctx, &mut t.files, "Close"));
    }

    #[test]
    fn paste_confirm_lists_replacements_and_no_undo() {
        let (mut v, ctx) = two_selected();
        pass(&ctx, &mut v, vec![egui::Event::Copy]);
        into_alpha(&ctx, &mut v);
        let out = pass(&ctx, &mut v, key_with(Key::V, Modifiers::COMMAND));
        assert_eq!(
            plans(&out),
            [(two_items(), "/sdcard/alpha".to_owned(), PasteMode::Copy)]
        );
        // An answer for another paste is not this one's.
        v.paste_plan("/sdcard/other", PasteMode::Copy, &two_items(), &[], None);
        assert!(!has_text(&ctx, &mut v, "Copy 2 items to /sdcard/other?"));
        v.paste_plan(
            "/sdcard/alpha",
            PasteMode::Copy,
            &two_items(),
            &["b.txt".to_owned()],
            None,
        );
        assert!(has_text(&ctx, &mut v, "Copy 2 items to /sdcard/alpha?"));
        assert!(has_text(&ctx, &mut v, "These will be replaced: b.txt"));
        assert!(has_text(&ctx, &mut v, "This can't be undone."));
        let (out, _) = click_text(&ctx, &mut v, "Copy");
        assert_eq!(
            pastes(&out),
            [(
                two_items(),
                "/sdcard/alpha".to_owned(),
                PasteMode::Copy,
                vec!["b.txt".to_owned()]
            )]
        );
        assert!(v.clipboard.is_some(), "a copy can be pasted again");
        // Cancel sends nothing.
        let out = pass(&ctx, &mut v, key_with(Key::V, Modifiers::COMMAND));
        assert_eq!(plans(&out).len(), 1);
        v.paste_plan("/sdcard/alpha", PasteMode::Copy, &two_items(), &[], None);
        let (out, _) = click_text(&ctx, &mut v, "Cancel");
        assert!(tools_of(&out).is_empty(), "{out:?}");
        assert!(v.paste.is_none());
    }

    #[test]
    fn confirm_sends_exact_existing_list() {
        // The confirm replaces by name: exactly the names the plan showed
        // (as the device answered them), never every pasted item.
        let (mut v, ctx) = two_selected();
        pass(&ctx, &mut v, vec![egui::Event::Copy]);
        into_alpha(&ctx, &mut v);
        pass(&ctx, &mut v, key_with(Key::V, Modifiers::COMMAND));
        v.paste_plan(
            "/sdcard/alpha",
            PasteMode::Copy,
            &two_items(),
            &["A.LOG".to_owned()],
            None,
        );
        assert!(has_text(&ctx, &mut v, "These will be replaced: A.LOG"));
        let (out, _) = click_text(&ctx, &mut v, "Copy");
        let sent = pastes(&out);
        assert_eq!(sent.len(), 1, "{out:?}");
        assert_eq!(sent[0].3, ["A.LOG"], "only the confirmed name");
        // Nothing shown as replaced: nothing may be replaced.
        pass(&ctx, &mut v, key_with(Key::V, Modifiers::COMMAND));
        v.paste_plan("/sdcard/alpha", PasteMode::Copy, &two_items(), &[], None);
        let (out, _) = click_text(&ctx, &mut v, "Copy");
        let sent = pastes(&out);
        assert_eq!(sent.len(), 1, "{out:?}");
        assert!(sent[0].3.is_empty(), "{:?}", sent[0].3);
    }

    #[test]
    fn paste_refusal_shows_reason_only() {
        let (mut v, ctx) = two_selected();
        pass(&ctx, &mut v, vec![egui::Event::Copy]);
        // Into the folder the items came from: the device refuses.
        let out = pass(&ctx, &mut v, vec![egui::Event::Paste("x".into())]);
        assert_eq!(plans(&out).len(), 1);
        v.paste_plan(
            "/sdcard",
            PasteMode::Copy,
            &two_items(),
            &[],
            Some("Paste into another folder".to_owned()),
        );
        let texts = texts_of(&ctx, &mut v);
        let has = |t: &str| texts.iter().any(|(x, _)| x == t);
        assert!(has("Paste into another folder"), "the reason");
        assert!(has("Close"));
        assert!(!has("Copy 2 items to /sdcard?"), "no question");
        assert!(!has("This can't be undone."));
        assert!(!has("Copy") && !has("Cancel"), "only Close");
        let (out, _) = click_text(&ctx, &mut v, "Close");
        assert!(tools_of(&out).is_empty(), "{out:?}");
        assert!(v.paste.is_none());
        // Nothing marked: ⌘V says so instead of asking.
        v.clipboard = None;
        let out = pass(&ctx, &mut v, key_with(Key::V, Modifiers::COMMAND));
        assert!(plans(&out).is_empty());
        assert!(has_text(&ctx, &mut v, NOTHING_TO_PASTE));
    }

    #[test]
    fn shortcuts_ignored_while_text_field_focused() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.nav.click(4, Modifiers::NONE);
        ctx.memory_mut(|m| m.request_focus(filter_id("d")));
        pass(&ctx, &mut v, vec![]);
        assert!(ctx.text_edit_focused());
        let mut events = key_with(Key::C, Modifiers::COMMAND);
        events.push(egui::Event::Copy);
        events.extend(key_with(Key::X, Modifiers::COMMAND));
        events.push(egui::Event::Cut);
        let (out, copied) = pass_copied(&ctx, &mut v, events);
        assert!(v.clipboard.is_none(), "the field's keys");
        assert_eq!(copied, None);
        assert!(tools_of(&out).is_empty());
        v.clipboard = Some(FileClipboard {
            device: "d".into(),
            mode: PasteMode::Copy,
            items: vec!["/sdcard/b.txt".into()],
        });
        let mut events = key_with(Key::V, Modifiers::COMMAND);
        events.push(egui::Event::Paste("zz".into()));
        let out = pass(&ctx, &mut v, events);
        assert!(plans(&out).is_empty(), "{out:?}");
        assert_eq!(v.filter, "zz", "the field got the paste");
    }

    #[test]
    fn a_move_reads_both_folders_and_a_failure_shows_after_it() {
        use aemu_core::{ToolUpdate, UserError};
        let mut t = crate::panels::Tools {
            files: mixed_view(),
            ..Default::default()
        };
        let ctx = settled(&mut t.files);
        into_alpha(&ctx, &mut t.files);
        // The core's answer to a move that stopped after one item: the
        // folder pasted into, the folder the item left, then the failure.
        t.apply(ToolUpdate::FileOpDone {
            parent: "/sdcard/alpha".into(),
            summary: "Moved 1 item to alpha".into(),
        });
        t.apply(ToolUpdate::FileOpDone {
            parent: "/sdcard".into(),
            summary: "Moved items out of sdcard".into(),
        });
        t.apply(ToolUpdate::Failed(UserError {
            title: "Couldn't paste b.txt".into(),
            next_step: "1 of 2 items were pasted; the rest were not.".into(),
            details: String::new(),
        }));
        let out = pass(&ctx, &mut t.files, vec![]);
        assert_eq!(
            super::super::tests::listed(&out),
            ["/sdcard/alpha"],
            "the folder on show is read again"
        );
        assert_eq!(
            t.notice(0.0).map(|m| m.title.as_str()),
            Some("Couldn't paste b.txt"),
            "the failure wins over the done notices"
        );
        // Shown in the folder the item left, that one is read again too.
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        v.op_done("/sdcard/alpha");
        v.op_done("/sdcard");
        let out = pass(&ctx, &mut v, vec![]);
        assert_eq!(super::super::tests::listed(&out), ["/sdcard"]);
    }

    #[test]
    fn clipboard_cleared_after_move_and_on_stop() {
        let (mut v, ctx) = two_selected();
        pass(&ctx, &mut v, vec![egui::Event::Copy]);
        assert!(v.clipboard.is_some());
        v.device_stopped();
        assert!(v.clipboard.is_none(), "a stop forgets the marks");
        // A move's paste clears them once confirmed, not before.
        let (mut v, ctx) = two_selected();
        pass(&ctx, &mut v, vec![egui::Event::Cut]);
        into_alpha(&ctx, &mut v);
        pass(&ctx, &mut v, vec![egui::Event::Paste("x".into())]);
        assert!(v.clipboard.is_some(), "still marked while asking");
        v.paste_plan("/sdcard/alpha", PasteMode::Move, &two_items(), &[], None);
        let (_, _) = click_text(&ctx, &mut v, "Cancel");
        assert!(v.clipboard.is_some(), "Cancel keeps them");
        pass(&ctx, &mut v, vec![egui::Event::Paste("x".into())]);
        v.paste_plan("/sdcard/alpha", PasteMode::Move, &two_items(), &[], None);
        click_text(&ctx, &mut v, "Move");
        assert!(v.clipboard.is_none());
    }
}
