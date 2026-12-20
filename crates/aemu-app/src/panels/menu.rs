//! Menu items shared by the list menus (the Processes and Files tabs): an
//! item that can't run is drawn disabled with its reason as small text
//! under it, never only on hover.

use egui::{Button, Label, RichText, Ui};

/// One item of a menu as drawn (tests click them): its label, where,
/// whether enabled, and the reason shown when it is not.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct MenuItem {
    pub label: &'static str,
    pub rect: egui::Rect,
    pub enabled: bool,
    pub reason: Option<&'static str>,
}

/// The items a menu drew this pass (tests read them; nothing is kept
/// outside tests).
#[cfg(test)]
pub type MenuLog = Vec<MenuItem>;
#[cfg(not(test))]
#[derive(Debug, Default)]
pub struct MenuLog(());

/// Draws one menu item; returns whether it was clicked (and closes the
/// menu then). A disabled item says why in small text under it.
pub fn menu_item(
    ui: &mut Ui,
    label: &'static str,
    allowed: Result<(), &'static str>,
    items: &mut MenuLog,
) -> bool {
    let b = ui.add_enabled(allowed.is_ok(), Button::new(label));
    #[cfg(test)]
    items.push(MenuItem {
        label,
        rect: b.rect,
        enabled: allowed.is_ok(),
        reason: allowed.err(),
    });
    #[cfg(not(test))]
    let _ = items;
    let clicked = match allowed {
        Err(reason) => {
            b.on_disabled_hover_text(reason);
            // Shown, not only on hover.
            small_note(ui, reason);
            false
        }
        Ok(()) => b.clicked(),
    };
    if clicked {
        ui.close();
    }
    clicked
}

/// A reason in small muted text, under what it explains.
pub fn small_note(ui: &mut Ui, text: &str) {
    let color = crate::theme::palette_of(ui).muted;
    ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Processes tab's menu draws through these (its own tests run
    /// unchanged); here the shared item itself.
    #[test]
    fn processes_menu_still_works() {
        let ctx = egui::Context::default();
        let mut items = MenuLog::default();
        let t = crate::workspaces::testing::texts(&ctx, |ui| {
            items.clear();
            menu_item(ui, "Kill…", Err("It is being stopped."), &mut items);
            menu_item(ui, "Copy", Ok(()), &mut items);
            small_note(ui, "a note");
        });
        assert!(t.iter().any(|s| s == "It is being stopped."), "{t:?}");
        assert!(t.iter().any(|s| s == "a note"), "{t:?}");
        let labels: Vec<(&str, bool)> = items.iter().map(|i| (i.label, i.enabled)).collect();
        assert_eq!(labels, [("Kill…", false), ("Copy", true)]);
        assert_eq!(items[0].reason, Some("It is being stopped."));
    }
}
