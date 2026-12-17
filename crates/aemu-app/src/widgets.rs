//! Small shared widgets. Text from the core and from devices is always shown
//! as plain text (labels), never rendered as markup.

use crate::model::Availability;
use crate::theme::{self, Palette};
use aemu_core::{RunState, UserError};
use egui::{Button, Frame, Margin, RichText, Sense, Stroke, Ui, Vec2};

/// A message banner at the top of the window.
#[derive(Debug, Clone)]
pub struct Message {
    pub kind: MessageKind,
    pub title: String,
    pub next_step: String,
    pub details: String,
    /// The device a device error is about (a certificate check, say): it
    /// goes when that device stops or restarts, or its next check succeeds.
    pub device: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Error,
    Info,
}

impl Message {
    pub fn error(e: UserError) -> Message {
        Message {
            kind: MessageKind::Error,
            title: e.title,
            next_step: e.next_step,
            details: e.details,
            device: None,
        }
    }

    /// An error about device `id` (see [`Message::device`]).
    pub fn device_error(id: String, e: UserError) -> Message {
        Message {
            device: Some(id),
            ..Message::error(e)
        }
    }

    pub fn info(title: impl Into<String>) -> Message {
        Message {
            kind: MessageKind::Info,
            title: title.into(),
            next_step: String::new(),
            details: String::new(),
            device: None,
        }
    }
}

/// Cuts text to `max` characters (adds an ellipsis), for untrusted strings.
pub fn truncate(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &text[..i]),
        None => text.to_string(),
    }
}

pub fn muted(ui: &mut Ui, text: impl Into<String>) {
    let color = theme::palette_of(ui).muted;
    ui.label(RichText::new(text.into()).color(color));
}

/// A rounded panel on the surface colour.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = theme::palette_of(ui);
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(theme::card_radius())
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

/// The one accent-coloured button of a screen.
pub fn primary_button(ui: &mut Ui, enabled: bool, text: &str) -> egui::Response {
    let p = theme::palette_of(ui);
    ui.add_enabled(
        enabled,
        Button::new(RichText::new(text).color(p.on_accent).strong()).fill(p.accent),
    )
}

/// A button that explains why it is disabled.
pub fn action_button(ui: &mut Ui, text: &str, availability: Availability) -> bool {
    let response = ui.add_enabled(availability.is_ok(), Button::new(text));
    match availability {
        Ok(()) => response.clicked(),
        Err(reason) => {
            response.on_disabled_hover_text(reason);
            false
        }
    }
}

/// How every popup or menu holding a text field closes: on a click outside
/// it, Escape, or the `ui.close()` of a choice made in it. egui's default
/// closes on any click, the one that puts the cursor in the field too, so
/// the field went away at the first key and the rest reached the device.
pub const TEXT_POPUP_CLOSE: egui::PopupCloseBehavior =
    egui::PopupCloseBehavior::CloseOnClickOutside;

/// `ui.menu_button` for a menu with a text field in it (see
/// [`TEXT_POPUP_CLOSE`]): its entries close it with `ui.close()`.
pub fn text_menu_button<R>(
    ui: &mut Ui,
    text: &str,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> egui::InnerResponse<Option<R>> {
    let (response, inner) = egui::containers::menu::MenuButton::new(text)
        .config(egui::containers::menu::MenuConfig::new().close_behavior(TEXT_POPUP_CLOSE))
        .ui(ui, add_contents);
    egui::InnerResponse::new(inner.map(|i| i.inner), response)
}

/// A menu entry that explains why it is disabled; closes the menu on click.
pub fn menu_item(ui: &mut Ui, text: &str, availability: Availability) -> bool {
    let clicked = action_button_wide(ui, text, availability);
    if clicked {
        ui.close();
    }
    clicked
}

fn action_button_wide(ui: &mut Ui, text: &str, availability: Availability) -> bool {
    let response = ui.add_enabled(
        availability.is_ok(),
        Button::new(text).min_size(Vec2::new(ui.available_width().max(180.0), 28.0)),
    );
    match availability {
        Ok(()) => response.clicked(),
        Err(reason) => {
            response.on_disabled_hover_text(reason);
            false
        }
    }
}

/// An on/off switch with its label on the right; a click on either turns
/// it. Returns the response (`clicked()`: the user asked for the other
/// state; the caller sends it, the switch shows what is, not what was
/// asked).
pub fn switch(ui: &mut Ui, on: bool, label: &str, enabled: bool) -> egui::Response {
    let p = theme::palette_of(ui);
    let track = Vec2::new(30.0, 16.0);
    let galley = egui::WidgetText::from(label).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let gap = ui.spacing().item_spacing.x;
    let height = ui.spacing().interact_size.y.max(track.y);
    let size = Vec2::new(track.x + gap + galley.size().x, height);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    response.widget_info(|| egui::WidgetInfo::selected(egui::Role::Switch, enabled, on, label));
    if ui.is_rect_visible(rect) {
        let t = egui::Rect::from_min_size(
            egui::pos2(rect.min.x, rect.center().y - track.y / 2.0),
            track,
        );
        let fill = match (enabled, on) {
            (false, _) => p.border,
            (true, true) => p.accent,
            (true, false) => p.muted.gamma_multiply(0.6),
        };
        let painter = ui.painter();
        painter.rect_filled(t, egui::CornerRadius::same(8), fill);
        let x = if on { t.max.x - 8.0 } else { t.min.x + 8.0 };
        painter.circle_filled(egui::pos2(x, t.center().y), 6.0, p.on_accent);
        if response.has_focus() {
            painter.rect_stroke(
                t.expand(2.0),
                egui::CornerRadius::same(10),
                Stroke::new(1.0, p.accent),
                egui::StrokeKind::Outside,
            );
        }
        let color = if enabled { p.text } else { p.muted };
        painter.galley(
            egui::pos2(t.max.x + gap, rect.center().y - galley.size().y / 2.0),
            galley,
            color,
        );
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// A small filled circle, next to a status text (colour is never the only cue).
pub fn status_dot(ui: &mut Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

pub fn state_color(p: &Palette, state: &RunState) -> egui::Color32 {
    match state {
        RunState::Running => p.ok,
        RunState::Starting | RunState::Booting | RunState::Stopping => p.warn,
        RunState::Failed(_) => p.bad,
        RunState::Stopped => p.muted,
    }
}

/// Shows one banner; returns true when the user dismisses it.
pub fn banner(ui: &mut Ui, message: &Message) -> bool {
    let p = theme::palette_of(ui);
    let accent = match message.kind {
        MessageKind::Error => p.bad,
        MessageKind::Info => p.accent,
    };
    let mut dismissed = false;
    Frame::new()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0, accent))
        .corner_radius(theme::card_radius())
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(&message.title).strong());
                    if !message.next_step.is_empty() {
                        ui.label(&message.next_step);
                    }
                    if !message.details.is_empty() {
                        ui.collapsing("Details", |ui| {
                            ui.label(
                                RichText::new(truncate(&message.details, 2000))
                                    .monospace()
                                    .small(),
                            );
                        });
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    if ui
                        .add(Button::new("Dismiss").min_size(Vec2::new(0.0, 28.0)))
                        .clicked()
                    {
                        dismissed = true;
                    }
                });
            });
        });
    dismissed
}

/// What a [`strip`] was used for.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StripAction {
    pub dismissed: bool,
    pub reveal: bool,
    pub cancel: bool,
    pub restart: bool,
}

/// What the strip offers besides its text.
#[derive(Debug, Default, Clone, Copy)]
pub struct StripButtons {
    pub dismiss: bool,
    pub reveal: bool,
    pub cancel: bool,
    /// "Restart shell" (the stalled-shell notice).
    pub restart: bool,
}

/// The label of the button that shows a file in the system's file manager.
pub const REVEAL_LABEL: &str = if cfg!(target_os = "windows") {
    "Show in Explorer"
} else {
    "Show in Finder"
};

/// One slim line of status at the bottom of the panel: `text`, and buttons.
/// Meant to be placed over the panel's contents (see `Tools::overlay`), so
/// showing and hiding it moves nothing.
pub fn strip(
    ui: &mut Ui,
    text: &str,
    hover: &str,
    kind: MessageKind,
    buttons: StripButtons,
) -> StripAction {
    let p = theme::palette_of(ui);
    let accent = match kind {
        MessageKind::Error => p.bad,
        MessageKind::Info => p.accent,
    };
    let mut action = StripAction::default();
    Frame::new()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0, accent))
        .corner_radius(theme::card_radius())
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let mut label = ui.add(egui::Label::new(text).truncate());
                if !hover.is_empty() {
                    label = label.on_hover_text(truncate(hover, 2000));
                }
                let _ = label;
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let button = |ui: &mut Ui, label: &str| {
                        ui.add(Button::new(label).min_size(Vec2::new(0.0, 28.0)))
                            .clicked()
                    };
                    if buttons.dismiss && button(ui, "Dismiss") {
                        action.dismissed = true;
                    }
                    if buttons.cancel && button(ui, "Cancel") {
                        action.cancel = true;
                    }
                    if buttons.reveal && button(ui, REVEAL_LABEL) {
                        action.reveal = true;
                    }
                    if buttons.restart && button(ui, "Restart shell") {
                        action.restart = true;
                    }
                });
            });
        });
    action
}

#[cfg(test)]
mod tests {
    use super::truncate;

    #[test]
    fn truncate_counts_characters() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("åäöxyz", 3), "åäö…");
    }
}
