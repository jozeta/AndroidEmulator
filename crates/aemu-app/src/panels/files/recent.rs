//! "Recently modified…": a small window with quick choices (5 min, 1 h,
//! 1 day) and a minutes field for the files under a folder changed lately
//! (`RecentFiles`). The answer shows in the results panel below the list.

use super::search::name_of;
use crate::panels::Busy;
use crate::panels::find::{PRESETS, custom_minutes};
use crate::panels::menu::small_note;
use aemu_core::{Command, FIND_RECENT_KEY, ToolCommand};
use egui::{Button, TextEdit};

/// The minutes field's button.
pub const SHOW: &str = "Show";
/// Why the minutes field's text isn't taken.
pub const MINUTES_RANGE: &str = "Enter 1 to 10 080 minutes.";

/// The Recently modified window of one folder.
#[derive(Clone)]
pub struct RecentWindow {
    pub folder: String,
    /// The minutes field's text.
    pub custom: String,
}

impl std::fmt::Debug for RecentWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecentWindow")
            .field("folder_len", &self.folder.len())
            .finish_non_exhaustive()
    }
}

impl RecentWindow {
    pub fn new(folder: String) -> Self {
        Self {
            folder,
            custom: "30".to_owned(),
        }
    }

    /// The minutes typed, or why they aren't taken.
    pub fn minutes(&self) -> Result<u32, &'static str> {
        custom_minutes(&self.custom).ok_or(MINUTES_RANGE)
    }

    fn ask(&self, id: &str, minutes: u32, out: &mut Vec<Command>) {
        out.push(Command::Tool {
            id: id.to_owned(),
            cmd: ToolCommand::RecentFiles {
                dir: self.folder.clone(),
                minutes,
            },
        });
    }

    /// Draws the window; false once it was closed. `access` is
    /// `find_access`'s verdict for the folder.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        id: &str,
        access: Result<(), &'static str>,
        busy: &Busy,
        out: &mut Vec<Command>,
    ) -> bool {
        let mut open = true;
        let looking = busy.is(FIND_RECENT_KEY);
        let can = access.is_ok() && !looking;
        let mut asked = None;
        egui::Window::new(format!("Recently modified in {}", name_of(&self.folder)))
            .id(egui::Id::unique(("files-recent", id)))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("Modified in the last");
                ui.horizontal_wrapped(|ui| {
                    for (label, minutes) in PRESETS {
                        if ui.add_enabled(can, Button::new(label)).clicked() {
                            asked = Some(minutes);
                        }
                    }
                });
                let minutes = self.minutes();
                ui.horizontal(|ui| {
                    let field = ui.add(
                        TextEdit::singleline(&mut self.custom)
                            .char_limit(5)
                            .desired_width(56.0),
                    );
                    ui.label("min");
                    let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let go = ui.add_enabled(can && minutes.is_ok(), Button::new(SHOW));
                    if (go.clicked() || enter)
                        && can
                        && let Ok(m) = minutes
                    {
                        asked = Some(m);
                    }
                    if looking {
                        ui.spinner();
                    }
                });
                if let Err(why) = minutes {
                    small_note(ui, why);
                }
                if let Err(why) = access {
                    small_note(ui, why);
                }
                small_note(ui, "The files show in the results below the list.");
            });
        if let Some(m) = asked {
            self.ask(id, m, out);
        }
        open
    }
}

#[cfg(test)]
mod tests {
    use super::super::FilesView;
    use super::super::tests::{click_text, mixed_view, settled};
    use super::*;
    use crate::panels::Busy;
    use aemu_core::{Command, DeviceKind, ToolCommand};

    fn recent_of(out: &[Command]) -> Vec<(String, u32)> {
        out.iter()
            .filter_map(|c| match c {
                Command::Tool {
                    cmd: ToolCommand::RecentFiles { dir, minutes },
                    ..
                } => Some((dir.clone(), *minutes)),
                _ => None,
            })
            .collect()
    }

    /// Draws the windows once with `events`; the commands and the texts
    /// drawn with where.
    fn pass(
        ctx: &egui::Context,
        v: &mut FilesView,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let busy = Busy::default();
        let mut output = ctx.run_ui(
            crate::panels::table::testing::input((900.0, 700.0), events),
            |ui| v.search_windows(ui.ctx(), "d", DeviceKind::Research, &busy, &mut out),
        );
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => texts.push((
                    t.galley.text().to_owned(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()),
                )),
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for s in &output.shapes {
            walk(&s.shape, &mut texts);
        }
        (out, texts)
    }

    fn click(ctx: &egui::Context, v: &mut FilesView, text: &str) -> Vec<Command> {
        let (_, texts) = pass(ctx, v, vec![]);
        let at = texts
            .iter()
            .find(|(t, _)| t == text)
            .map(|(_, r)| r.center())
            .unwrap_or_else(|| panic!("{text:?} in {texts:?}"));
        let [press, release] = crate::panels::table::testing::click_at(at);
        let mut out = pass(ctx, v, press).0;
        out.extend(pass(ctx, v, release).0);
        out
    }

    #[test]
    fn recent_presets_and_field() {
        let mut v = mixed_view();
        let ctx = settled(&mut v);
        click_text(&ctx, &mut v, "⋯");
        click_text(&ctx, &mut v, "Recently modified…");
        let w = v.recent.as_ref().expect("the window opens");
        assert_eq!(w.folder, "/sdcard");
        let ctx = egui::Context::default();
        for _ in 0..2 {
            pass(&ctx, &mut v, vec![]);
        }
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        for label in ["5 min", "1 h", "1 day", "Recently modified in sdcard"] {
            assert!(texts.iter().any(|(t, _)| t == label), "{label}: {texts:?}");
        }
        assert_eq!(
            recent_of(&click(&ctx, &mut v, "1 h")),
            [("/sdcard".to_owned(), 60)]
        );
        // The field: 30 minutes by default; a bad value says why and asks
        // for nothing.
        let w = v.recent.as_mut().expect("still open");
        assert_eq!(w.custom, "30");
        assert_eq!(w.minutes(), Ok(30));
        w.custom = "abc".into();
        assert_eq!(w.minutes(), Err(MINUTES_RANGE));
        let (_, texts) = pass(&ctx, &mut v, vec![]);
        assert!(texts.iter().any(|(t, _)| t == MINUTES_RANGE), "{texts:?}");
        assert!(recent_of(&click(&ctx, &mut v, SHOW)).is_empty());
        v.recent.as_mut().unwrap().custom = "90".into();
        assert_eq!(
            recent_of(&click(&ctx, &mut v, SHOW)),
            [("/sdcard".to_owned(), 90)]
        );
        // The answer shows in the results panel below the list.
        v.find.set_recent(
            "/sdcard".into(),
            90,
            aemu_core::RecentListing {
                entries: vec![],
                truncated: false,
                hidden: 0,
            },
        );
        assert!(v.find.has_results());
    }
}
