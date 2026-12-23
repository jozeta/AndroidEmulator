//! The app's own icon for its windows (DES-ICON-1), so a run from source
//! shows it too. The bundles take `assets/icon.icns` and `assets/icon.ico`.

use std::sync::Arc;

/// The 512 px PNG drawn from `assets/icon.svg`.
const ICON_PNG: &[u8] = include_bytes!("../../../assets/icon.png");

/// The icon as egui wants it, or `None` if it can't be decoded (the window
/// then shows the system's default rather than failing to open).
pub fn app_icon() -> Option<Arc<egui::IconData>> {
    let rgba = image::load_from_memory_with_format(ICON_PNG, image::ImageFormat::Png)
        .ok()?
        .into_rgba8();
    let (width, height) = rgba.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    }))
}

/// `builder` with the app's icon, decoded once per process.
pub fn with_app_icon(builder: egui::ViewportBuilder) -> egui::ViewportBuilder {
    static ICON: std::sync::OnceLock<Option<Arc<egui::IconData>>> = std::sync::OnceLock::new();
    match ICON.get_or_init(app_icon) {
        Some(icon) => builder.with_icon(Arc::clone(icon)),
        None => builder,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_icon_decodes_to_a_square_rgba_image() {
        let icon = app_icon().expect("the icon decodes");
        assert_eq!((icon.width, icon.height), (512, 512));
        assert_eq!(icon.rgba.len(), 512 * 512 * 4);
    }
}
