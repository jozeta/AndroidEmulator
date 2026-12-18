//! Låda Glass colour tokens (from `tools/design/lada-glass.css`) applied to
//! egui's own widgets: restrained, rounded, generous spacing, system fonts.

use egui::{Color32, CornerRadius, Margin, Stroke, Theme, Vec2};

/// One theme's colours.
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    pub sidebar: Color32,
    pub surface: Color32,
    pub elevated: Color32,
    pub code: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub border: Color32,
    pub ok: Color32,
    pub bad: Color32,
    pub warn: Color32,
    /// Readable text colours for status messages.
    pub ok_text: Color32,
    pub bad_text: Color32,
    pub warn_text: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

pub const DARK: Palette = Palette {
    bg: rgb(0x141619),
    sidebar: rgb(0x1B1E23),
    surface: rgb(0x1E2127),
    elevated: rgb(0x252930),
    code: rgb(0x0F1217),
    text: rgb(0xECEEEF),
    muted: rgb(0x8E96A2),
    border: rgb(0x2C313A),
    ok: rgb(0x47B577),
    bad: rgb(0xE05A5A),
    warn: rgb(0xE09B3D),
    ok_text: rgb(0x50B97E),
    bad_text: rgb(0xE78282),
    warn_text: rgb(0xE09B3D),
    accent: rgb(0x5A93C4),
    on_accent: rgb(0x0F1217),
};

pub const LIGHT: Palette = Palette {
    bg: rgb(0xF7F6F3),
    sidebar: rgb(0xEFECE6),
    surface: rgb(0xFCFBF9),
    elevated: rgb(0xFFFFFF),
    code: rgb(0xF5F7FA),
    text: rgb(0x1A1D21),
    muted: rgb(0x5C646E),
    border: rgb(0xDFDDD7),
    ok: rgb(0x2C8C58),
    bad: rgb(0xB83B3B),
    warn: rgb(0xB8741A),
    ok_text: rgb(0x216A43),
    bad_text: rgb(0xA23434),
    warn_text: rgb(0x845413),
    accent: rgb(0x2B5B84),
    on_accent: rgb(0xFFFFFF),
};

/// Corner radii from the tokens (`--lg-radius-control` and `-card`).
const CONTROL_RADIUS: u8 = 9;
const CARD_RADIUS: u8 = 12;

pub fn palette(theme: Theme) -> Palette {
    match theme {
        Theme::Dark => DARK,
        Theme::Light => LIGHT,
    }
}

/// The palette of the theme `ui` is drawn in.
pub fn palette_of(ui: &egui::Ui) -> Palette {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

/// The radius of controls and chips (`--lg-radius-control`).
pub fn control_radius() -> CornerRadius {
    CornerRadius::same(CONTROL_RADIUS)
}

pub fn card_radius() -> CornerRadius {
    CornerRadius::same(CARD_RADIUS)
}

/// Installs both themes; egui picks one from the OS setting.
pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::System);
    for theme in [Theme::Dark, Theme::Light] {
        ctx.style_mut_of(theme, |style| {
            style.visuals = visuals(theme);
            let s = &mut style.spacing;
            s.item_spacing = Vec2::new(10.0, 8.0);
            s.button_padding = Vec2::new(12.0, 6.0);
            s.interact_size = Vec2::new(40.0, 28.0);
            s.window_margin = Margin::same(16);
            s.menu_margin = Margin::same(8);
        });
    }
}

fn visuals(theme: Theme) -> egui::Visuals {
    let p = palette(theme);
    let mut v = match theme {
        Theme::Dark => egui::Visuals::dark(),
        Theme::Light => egui::Visuals::light(),
    };
    let control = CornerRadius::same(CONTROL_RADIUS);
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    v.menu_corner_radius = control;
    v.faint_bg_color = p.sidebar;
    v.extreme_bg_color = p.code;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn_text;
    v.error_fg_color = p.bad_text;
    v.selection.bg_fill = p.accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, p.accent);

    let hover = p.elevated.lerp_to_gamma(p.accent, 0.14);
    let pressed = p.elevated.lerp_to_gamma(p.accent, 0.28);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    for (state, fill) in [
        (&mut w.inactive, p.elevated),
        (&mut w.hovered, hover),
        (&mut w.active, pressed),
        (&mut w.open, hover),
    ] {
        state.bg_fill = fill;
        state.weak_bg_fill = fill;
        state.fg_stroke = Stroke::new(1.0, p.text);
    }
    w.inactive.bg_stroke = Stroke::new(1.0, p.border);
    w.hovered.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.open.bg_stroke = Stroke::new(1.0, p.border);
    for state in [
        &mut w.noninteractive,
        &mut w.inactive,
        &mut w.hovered,
        &mut w.active,
        &mut w.open,
    ] {
        state.corner_radius = control;
    }
    v
}

/// WCAG relative luminance of an opaque colour.
pub(crate) fn luminance(c: Color32) -> f64 {
    let f = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
}

/// WCAG contrast ratio of two opaque colours.
pub(crate) fn contrast(a: Color32, b: Color32) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_and_status_text_is_readable() {
        for p in [DARK, LIGHT] {
            assert!(contrast(p.text, p.bg) >= 7.0);
            assert!(contrast(p.text, p.surface) >= 7.0);
            assert!(contrast(p.muted, p.surface) >= 4.5);
            assert!(contrast(p.ok_text, p.surface) >= 4.5);
            assert!(contrast(p.bad_text, p.surface) >= 4.5);
            assert!(contrast(p.warn_text, p.surface) >= 4.5);
            assert!(contrast(p.on_accent, p.accent) >= 4.5);
        }
    }
}
