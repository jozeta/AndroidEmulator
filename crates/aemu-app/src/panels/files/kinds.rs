//! The kind of an item in the Files list (plan decision 15): taken from the
//! name only (no reads), drawn as a small icon made of egui shapes and as
//! the Kind column's text.

use aemu_core::{FileEntry, FileKind};
use egui::{Rect, Sense, Stroke, StrokeKind, Ui, pos2, vec2};

/// The icon of an item's kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindIcon {
    Folder,
    Link,
    Text,
    Code,
    Image,
    Archive,
    Database,
    Binary,
    Unknown,
}

/// Extensions by kind (lower case; the part after the last dot).
const TEXT: &[&str] = &[
    "txt",
    "log",
    "md",
    "csv",
    "tsv",
    "ini",
    "cfg",
    "conf",
    "prop",
    "properties",
    "rc",
    "env",
];
const CODE: &[&str] = &[
    "json", "xml", "html", "htm", "css", "js", "mjs", "ts", "jsx", "tsx", "kt", "kts", "java",
    "py", "sh", "rs", "c", "h", "cc", "cpp", "hpp", "yaml", "yml", "toml", "smali", "gradle",
    "sql", "go", "swift", "lua", "rb", "pl", "php", "aidl", "proto",
];
const IMAGE: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "svg", "heic", "heif", "avif",
];
const ARCHIVE: &[&str] = &[
    "apk", "apks", "xapk", "apex", "aab", "aar", "jar", "zip", "tar", "gz", "tgz", "bz2", "xz",
    "7z", "rar", "zst", "lz4", "obb",
];
const DATABASE: &[&str] = &[
    "db",
    "sqlite",
    "sqlite3",
    "db3",
    "realm",
    "db-wal",
    "db-shm",
    "db-journal",
];
const BINARY: &[&str] = &[
    "so", "dex", "odex", "vdex", "oat", "art", "bin", "elf", "o", "a", "ko", "img",
];

/// The extension of `name` in lower case: the part after the last dot, when
/// that dot is neither the first nor the last character.
fn extension(name: &str) -> Option<String> {
    let dot = name.rfind('.')?;
    let ext = name.get(dot + 1..)?;
    (dot > 0 && !ext.is_empty()).then(|| ext.to_lowercase())
}

/// The icon and the Kind column's text of `entry`, from its kind and name
/// only (no reads). A link's text names its target, drawn plain.
pub fn kind_of(entry: &FileEntry) -> (KindIcon, String) {
    match entry.kind {
        FileKind::Dir => return (KindIcon::Folder, "Folder".to_owned()),
        FileKind::Symlink => {
            let text = match &entry.link_target {
                Some(target) => format!(
                    "Link to {}",
                    crate::widgets::truncate(&aemu_core::sanitize_line(target, false), 120)
                ),
                None => "Link".to_owned(),
            };
            return (KindIcon::Link, text);
        }
        FileKind::Other => {
            let text = match entry.mode.chars().next() {
                Some('p') => "Pipe",
                Some('s') => "Socket",
                Some('c') => "Character device",
                Some('b') => "Block device",
                _ => "Device, pipe or socket",
            };
            return (KindIcon::Unknown, text.to_owned());
        }
        FileKind::File => {}
    }
    let Some(ext) = extension(&entry.name) else {
        return (KindIcon::Unknown, "File".to_owned());
    };
    let e = ext.as_str();
    let (icon, text) = if TEXT.contains(&e) {
        (KindIcon::Text, "Text")
    } else if CODE.contains(&e) {
        (KindIcon::Code, "Code")
    } else if IMAGE.contains(&e) {
        (KindIcon::Image, "Image")
    } else if ARCHIVE.contains(&e) {
        let text = match e {
            "apk" | "apks" | "xapk" | "apex" | "aab" => "APK package",
            "jar" | "aar" => "Java archive",
            _ => "Archive",
        };
        (KindIcon::Archive, text)
    } else if DATABASE.contains(&e) {
        (KindIcon::Database, "Database")
    } else if BINARY.contains(&e) {
        let text = match e {
            "so" => "Shared library",
            "dex" | "odex" | "vdex" => "Dalvik code",
            _ => "Binary",
        };
        (KindIcon::Binary, text)
    } else {
        // An unknown extension is named (plain, cut): "QQQ file".
        let shown = aemu_core::sanitize_line(&ext.to_uppercase(), false);
        return (
            KindIcon::Unknown,
            format!("{} file", crate::widgets::truncate(&shown, 12)),
        );
    };
    (icon, text.to_owned())
}

/// Draws `icon` in a small square as high as a row, with egui shapes only
/// (no image assets). The Kind column says the same in words, so nothing
/// here is told by hover alone.
pub fn kind_icon(ui: &mut Ui, icon: KindIcon) {
    let (rect, _) = ui.allocate_exact_size(vec2(16.0, 12.0), Sense::hover());
    let p = crate::theme::palette_of(ui);
    let painter = ui.painter();
    let r = rect.shrink2(vec2(2.0, 0.5));
    let thin = Stroke::new(1.1, p.muted);
    // A page: the shape of every file kind, with a mark inside.
    let page = Rect::from_center_size(r.center(), vec2(r.height() * 0.8, r.height()));
    let line = |painter: &egui::Painter, y: f32, w: f32, stroke: Stroke| {
        let left = page.left() + 2.0;
        painter.line_segment(
            [pos2(left, y), pos2(left + (page.width() - 4.0) * w, y)],
            stroke,
        );
    };
    match icon {
        KindIcon::Folder => {
            let body = Rect::from_min_max(pos2(r.left(), r.top() + 2.0), r.max);
            let tab = Rect::from_min_size(r.min, vec2(r.width() * 0.45, 3.0));
            let fill = p.accent.gamma_multiply(0.85);
            painter.rect_filled(tab, 1.0, fill);
            painter.rect_filled(body, 1.5, fill);
        }
        KindIcon::Link => {
            let (a, b) = (r.left_bottom(), r.right_top());
            let accent = Stroke::new(1.4, p.accent);
            painter.line_segment([a, b], accent);
            painter.line_segment([b, pos2(b.x - 4.0, b.y)], accent);
            painter.line_segment([b, pos2(b.x, b.y + 4.0)], accent);
        }
        KindIcon::Unknown => {
            painter.rect_stroke(page, 1.0, thin, StrokeKind::Inside);
        }
        KindIcon::Text => {
            painter.rect_stroke(page, 1.0, thin, StrokeKind::Inside);
            for (i, w) in [1.0, 0.8, 1.0].into_iter().enumerate() {
                line(painter, page.top() + 3.0 + i as f32 * 2.5, w, thin);
            }
        }
        KindIcon::Code => {
            let c = Stroke::new(1.2, p.accent);
            let (m, h) = (r.center(), r.height() * 0.35);
            painter.line_segment([pos2(m.x - 2.0, m.y - h), pos2(m.x - 5.0, m.y)], c);
            painter.line_segment([pos2(m.x - 5.0, m.y), pos2(m.x - 2.0, m.y + h)], c);
            painter.line_segment([pos2(m.x + 2.0, m.y - h), pos2(m.x + 5.0, m.y)], c);
            painter.line_segment([pos2(m.x + 5.0, m.y), pos2(m.x + 2.0, m.y + h)], c);
        }
        KindIcon::Image => {
            painter.rect_stroke(r, 1.0, thin, StrokeKind::Inside);
            let fill = p.accent.gamma_multiply(0.85);
            let hill = vec![
                pos2(r.left() + 1.5, r.bottom() - 1.5),
                pos2(r.left() + r.width() * 0.4, r.top() + r.height() * 0.45),
                pos2(r.right() - 1.5, r.bottom() - 1.5),
            ];
            painter.add(egui::Shape::convex_polygon(hill, fill, Stroke::NONE));
            painter.circle_filled(pos2(r.right() - 3.5, r.top() + 3.0), 1.3, fill);
        }
        KindIcon::Archive => {
            painter.rect_stroke(page, 1.0, thin, StrokeKind::Inside);
            // A zip's teeth down the middle.
            let x = page.center().x;
            let mut y = page.top() + 1.5;
            while y < page.bottom() - 1.5 {
                painter.line_segment([pos2(x - 1.2, y), pos2(x + 1.2, y)], thin);
                y += 2.0;
            }
        }
        KindIcon::Database => {
            let c = r.center();
            let (w, h) = (r.height() * 0.45, r.height() * 0.4);
            for dy in [-h, 0.0, h] {
                painter.add(egui::Shape::ellipse_stroke(
                    pos2(c.x, c.y + dy * 0.8),
                    vec2(w, 1.6),
                    thin,
                ));
            }
            painter.line_segment(
                [pos2(c.x - w, c.y - h * 0.8), pos2(c.x - w, c.y + h * 0.8)],
                thin,
            );
            painter.line_segment(
                [pos2(c.x + w, c.y - h * 0.8), pos2(c.x + w, c.y + h * 0.8)],
                thin,
            );
        }
        KindIcon::Binary => {
            let fill = p.muted.gamma_multiply(0.6);
            painter.rect_filled(page, 1.0, fill);
            for i in 0..2 {
                line(
                    painter,
                    page.top() + 3.5 + i as f32 * 3.0,
                    0.7,
                    Stroke::new(1.0, p.bg),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str, kind: FileKind) -> FileEntry {
        FileEntry {
            name: name.into(),
            display_name: name.into(),
            kind,
            size: Some(1),
            mode: "-rw-r--r--".into(),
            owner: "root".into(),
            group: "root".into(),
            context: None,
            modified: "2026-12-15 10:02".into(),
            link_target: None,
            exact: true,
        }
    }

    #[test]
    fn kind_of_extensions_and_link() {
        let icon = |name: &str| kind_of(&named(name, FileKind::File)).0;
        assert_eq!(icon("a.apk"), KindIcon::Archive);
        assert_eq!(icon("x.db"), KindIcon::Database);
        assert_eq!(icon("lib.so"), KindIcon::Binary);
        assert_eq!(icon("notes.TXT"), KindIcon::Text);
        assert_eq!(icon("app.json"), KindIcon::Code);
        assert_eq!(icon("photo.jpeg"), KindIcon::Image);
        assert_eq!(icon("data.tar.gz"), KindIcon::Archive);
        assert_eq!(icon("x.db-wal"), KindIcon::Database);
        assert_eq!(icon("README"), KindIcon::Unknown);
        assert_eq!(
            icon(".bashrc"),
            KindIcon::Unknown,
            "a dot name has no extension"
        );
        assert_eq!(icon("odd."), KindIcon::Unknown);
        let dir = kind_of(&named("DCIM.zip", FileKind::Dir));
        assert_eq!(
            dir,
            (KindIcon::Folder, "Folder".to_owned()),
            "by kind first"
        );
        let mut link = named("sdcard", FileKind::Symlink);
        link.link_target = Some("/sdcard".into());
        assert_eq!(
            kind_of(&link),
            (KindIcon::Link, "Link to /sdcard".to_owned())
        );
        link.link_target = None;
        assert_eq!(kind_of(&link), (KindIcon::Link, "Link".to_owned()));
        // A hostile target is drawn plain.
        link.link_target = Some("/x/\u{202e}y\u{1b}z".into());
        let (_, text) = kind_of(&link);
        assert!(
            !text.contains('\u{202e}') && !text.contains('\u{1b}'),
            "{text:?}"
        );
        // The text names the kind; every file has some text.
        assert_eq!(kind_of(&named("a.apk", FileKind::File)).1, "APK package");
        assert_eq!(
            kind_of(&named("lib.so", FileKind::File)).1,
            "Shared library"
        );
        assert_eq!(kind_of(&named("README", FileKind::File)).1, "File");
        assert_eq!(kind_of(&named("x.qqq", FileKind::File)).1, "QQQ file");
        let mut pipe = named("fifo", FileKind::Other);
        pipe.mode = "prw-------".into();
        assert_eq!(kind_of(&pipe), (KindIcon::Unknown, "Pipe".to_owned()));
    }

    #[test]
    fn every_icon_draws_without_text() {
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            for icon in [
                KindIcon::Folder,
                KindIcon::Link,
                KindIcon::Text,
                KindIcon::Code,
                KindIcon::Image,
                KindIcon::Archive,
                KindIcon::Database,
                KindIcon::Binary,
                KindIcon::Unknown,
            ] {
                let before = ui.cursor().min;
                kind_icon(ui, icon);
                assert!(ui.cursor().min != before, "{icon:?} takes room");
            }
        });
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty(), "shapes are drawn");
    }
}
