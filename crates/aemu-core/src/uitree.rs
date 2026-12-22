//! The UI hierarchy dump (F14, spec D14): "Inspect screen" runs our fixed
//! dump script as the shell user (through the `su 2000` guard where adbd is
//! root), reads `dumpsys window windows` the same way, and parses the XML
//! here: hostile device text, read by `quick-xml`'s pull reader with an
//! explicit stack (no recursion), capped, no DOCTYPE, shown only as plain
//! text. Nothing is sent to the screen: no touch, no key.
//!
//! Text from the screen that looks secret stays hidden until "Show secret
//! text": a password field's text whole, anything else matching a secret
//! rule redacted (`UiNode::shown_text`, `shown_desc`, `details`).

use crate::state::SharedCore;
use crate::tools::Target;
use aemu_adb::{AdbError, WindowFacts, sanitize_line, sanitize_text};
use aemu_emulator::Orientation;
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event as Xml};
use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

/// The largest dump read (D14.2).
pub const MAX_UI_XML: usize = 8 << 20;
/// The most nodes read.
pub const MAX_UI_NODES: usize = 20_000;
/// The deepest element nesting, the `hierarchy` element being level 1.
pub const MAX_UI_DEPTH: usize = 128;
/// The longest attribute value kept, in bytes (a longer text or
/// description is cut on a character boundary).
pub const MAX_UI_ATTR: usize = 8 * 1024;
/// How long the dump may take (uiautomator waits for an idle screen).
pub const UI_DUMP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long `dumpsys window windows` may take.
pub const DUMPSYS_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest failure text shown, in bytes.
const MAX_FAILURE_TEXT: usize = 4096;
/// The longest text or description in a tree row, in characters.
const ROW_TEXT: usize = 80;

/// The `TooLarge` reasons, each completing "The screen's hierarchy is too
/// large: …".
pub const TOO_LARGE_XML: &str = "the dump is over 8 MiB";
pub const TOO_MANY_NODES: &str = "it has over 20 000 nodes";
pub const TOO_DEEP: &str = "its elements nest over 128 levels deep";

/// A password field's text while "Show secret text" is off.
pub const PASSWORD_HIDDEN: &str = "[hidden: password field]";
/// What an overlay window is labelled (D14.3).
pub const OVERLAY_LABEL: &str = "Overlay (tapjacking relevant)";
/// A window with `FLAG_SECURE`.
pub const SECURE_LABEL: &str = "Secure (FLAG_SECURE)";
pub const NOT_SECURE_LABEL: &str = "Not secure";
/// Facts a window block didn't give.
pub const UNKNOWN_PACKAGE: &str = "Unknown package";
pub const SECURE_UNKNOWN: &str = "Secure: Unknown";
pub const OVERLAY_UNKNOWN: &str = "Overlay: Unknown";
/// What Inspect screen does, shown beside it.
pub const INSPECT_NOTE: &str = "Reads what the screen shows now (uiautomator dump) as the shell user. Nothing is tapped or typed.";
/// Nothing came back from the dump.
pub const NOTHING_BACK: &str = "The device sent nothing back. Try again in a moment.";
/// Nothing came back where the dump ran through `su 2000`.
pub const NOTHING_BACK_SU: &str = "The device sent nothing back: su may not have switched to the shell user (uid 2000). Nothing was run as root.";

/// One node of the dump (D14.2). Text, description, class and resource id
/// are the device's text as read (capped, entities resolved); show them
/// only through [`UiNode::shown_text`], [`UiNode::shown_desc`],
/// [`UiNode::row_label`] and [`UiNode::details`], which make them plain and
/// hide what looks secret.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UiNode {
    pub class: String,
    pub resource_id: String,
    pub text: String,
    pub desc: String,
    /// `[left, top, right, bottom]` in the screen's pixels at the dump.
    pub bounds: Option<[i32; 4]>,
    pub clickable: bool,
    pub password: bool,
    pub focused: bool,
    pub enabled: bool,
    pub scrollable: bool,
    /// Elements above it, below the `hierarchy` element (0: a window's root).
    pub depth: u16,
}

// Screen text: lengths only.
impl fmt::Debug for UiNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiNode")
            .field("class_len", &self.class.len())
            .field("resource_id_len", &self.resource_id.len())
            .field("text_len", &self.text.len())
            .field("desc_len", &self.desc.len())
            .field("bounds", &self.bounds.is_some())
            .field("password", &self.password)
            .field("depth", &self.depth)
            .finish()
    }
}

/// `text` cut to `max` characters (with `…`).
fn cut_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", text.get(..i).unwrap_or_default()),
        None => text.to_owned(),
    }
}

/// `text` without invisible format characters (zero-width spaces, soft
/// hyphens, bidi marks: what `sanitize_line` drops). Done before redaction
/// so they can't split a secret past the rules; line breaks stay, so the
/// several-line PEM rule still sees them (the full `sanitize_line`, which
/// turns them into `␊`, comes after redaction).
fn visible(text: &str) -> Cow<'_, str> {
    if text.chars().any(aemu_adb::is_invisible_format) {
        Cow::Owned(
            text.chars()
                .filter(|c| !aemu_adb::is_invisible_format(*c))
                .collect(),
        )
    } else {
        Cow::Borrowed(text)
    }
}

/// Device text as shown: invisible characters dropped, then redacted unless
/// `show`, then plain on one line.
fn shown(text: &str, show: bool) -> String {
    let text = visible(text);
    let t = if show {
        Cow::Borrowed(text.as_ref())
    } else {
        crate::secrets::redact_secrets(&text)
    };
    sanitize_line(&t, false)
}

/// Whether redaction would hide part of `text` (as [`shown`] reads it).
fn has_hidden(text: &str) -> bool {
    matches!(
        crate::secrets::redact_secrets(&visible(text)),
        Cow::Owned(_)
    )
}

impl UiNode {
    /// Whether anything of the node is hidden while "Show secret text" is
    /// off: a password field's text, or text that looks secret.
    pub fn secret_hidden(&self) -> bool {
        (self.password && !self.text.is_empty())
            || [&self.text, &self.desc, &self.resource_id]
                .iter()
                .any(|t| has_hidden(t))
    }

    /// The node's text as shown: a password field's hidden whole, secrets
    /// redacted, unless `show`; plain, on one line.
    pub fn shown_text(&self, show: bool) -> String {
        if !show && self.password && !self.text.is_empty() {
            return PASSWORD_HIDDEN.to_owned();
        }
        shown(&self.text, show)
    }

    /// The content description as shown (secrets redacted unless `show`).
    pub fn shown_desc(&self, show: bool) -> String {
        shown(&self.desc, show)
    }

    /// The last part of the class name (`EditText`).
    pub fn short_class(&self) -> String {
        let short = self.class.rsplit('.').next().unwrap_or_default();
        sanitize_line(if short.is_empty() { "node" } else { short }, false)
    }

    /// The node's flags in words, set ones only, `disabled` for a node that
    /// isn't enabled.
    pub fn flag_words(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.password {
            out.push("password");
        }
        if self.clickable {
            out.push("clickable");
        }
        if self.scrollable {
            out.push("scrollable");
        }
        if self.focused {
            out.push("focused");
        }
        if !self.enabled {
            out.push("disabled");
        }
        out
    }

    /// One tree row: the short class, the text, the description, the id's
    /// own name and the flags, as shown.
    pub fn row_label(&self, show: bool) -> String {
        let mut row = self.short_class();
        let text = self.shown_text(show);
        if !text.is_empty() {
            row.push_str(&format!(" “{}”", cut_chars(&text, ROW_TEXT)));
        }
        let desc = self.shown_desc(show);
        if !desc.is_empty() {
            row.push_str(&format!(" ({})", cut_chars(&desc, ROW_TEXT)));
        }
        if !self.resource_id.is_empty() {
            let id = shown(&self.resource_id, show);
            let name = id.rsplit_once(":id/").map_or(id.as_str(), |(_, n)| n);
            row.push_str(&format!(" #{}", cut_chars(name, ROW_TEXT)));
        }
        let flags = self.flag_words();
        if !flags.is_empty() {
            row.push_str(&format!(" · {}", flags.join(", ")));
        }
        row
    }

    /// The node as plain lines, as shown (what Copy node copies).
    pub fn details(&self, show: bool) -> String {
        let bounds = self.bounds.map_or_else(
            || "unknown".to_owned(),
            |[l, t, r, b]| format!("[{l},{t}][{r},{b}]"),
        );
        let flags = self.flag_words();
        format!(
            "Class: {}\nResource id: {}\nText: {}\nDescription: {}\nBounds: {}\nFlags: {}",
            sanitize_line(&self.class, false),
            shown(&self.resource_id, show),
            self.shown_text(show),
            self.shown_desc(show),
            bounds,
            if flags.is_empty() {
                "none".to_owned()
            } else {
                flags.join(", ")
            }
        )
    }
}

/// Why a dump was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiTreeError {
    /// A `<!DOCTYPE` or an entity declaration (never expanded).
    Doctype,
    /// Past a cap; one of the `TOO_*` reasons above.
    TooLarge(&'static str),
    /// No `hierarchy` root: not a UI dump at all.
    NotADump,
    /// Not well-formed, or cut short, at this byte offset.
    Malformed { offset: u64 },
}

impl UiTreeError {
    /// A plain sentence for the UI.
    pub fn text(&self) -> String {
        match self {
            UiTreeError::Doctype => {
                "The dump declares a DOCTYPE or entities, which a UI dump never has, so it wasn't read."
                    .to_owned()
            }
            UiTreeError::TooLarge(why) => format!("The screen's hierarchy is too large: {why}."),
            UiTreeError::NotADump => "The device's answer isn't a UI dump.".to_owned(),
            UiTreeError::Malformed { offset } => {
                format!("The UI dump isn't valid XML: see byte {offset}.")
            }
        }
    }
}

/// Whether `needle` (which starts with `<`) is in `hay`, ignoring ASCII case.
fn contains_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    hay.iter().enumerate().any(|(i, &b)| {
        b == b'<'
            && hay
                .get(i..i + needle.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(needle))
    })
}

/// `[l,t][r,b]`, or `None` when it isn't exactly that.
fn parse_bounds(v: &str) -> Option<[i32; 4]> {
    let inner = v.strip_prefix('[')?.strip_suffix(']')?;
    let (a, b) = inner.split_once("][")?;
    let (l, t) = a.split_once(',')?;
    let (r, bottom) = b.split_once(',')?;
    let n = |s: &str| -> Option<i32> {
        let digits = s.strip_prefix('-').unwrap_or(s);
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    Some([n(l)?, n(t)?, n(r)?, n(bottom)?])
}

/// `value` with its entities resolved (the five XML ones and character
/// references only) and invisible format characters dropped, cut to
/// [`MAX_UI_ATTR`] bytes. The cut comes after redaction is worked out on
/// the whole value: it never splits a secret, moving to the secret's start
/// instead (a cut-off part no rule would match again).
fn attr_text(value: &str, offset: u64) -> Result<String, UiTreeError> {
    let unescaped =
        quick_xml::escape::unescape(value).map_err(|_| UiTreeError::Malformed { offset })?;
    let mut text = visible(&unescaped).into_owned();
    if text.len() > MAX_UI_ATTR {
        let mut end = MAX_UI_ATTR;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        if let Some((start, _)) = crate::secrets::redaction_ranges(&text)
            .into_iter()
            .find(|(s, e)| *s < end && end < *e)
        {
            end = start;
        }
        text.truncate(end);
    }
    Ok(text)
}

/// One `node` element's attributes.
fn read_node(e: &BytesStart, depth: usize, offset: u64) -> Result<UiNode, UiTreeError> {
    let mut node = UiNode {
        depth: u16::try_from(depth).unwrap_or(u16::MAX),
        ..UiNode::default()
    };
    for attr in e.attributes() {
        let attr = attr.map_err(|_| UiTreeError::Malformed { offset })?;
        let key = attr.key.local_name();
        let value = &attr.value;
        let flag = || value.as_ref() == "true";
        match key.as_ref().as_bytes() {
            b"class" => node.class = attr_text(value, offset)?,
            b"resource-id" => node.resource_id = attr_text(value, offset)?,
            b"text" => node.text = attr_text(value, offset)?,
            b"content-desc" => node.desc = attr_text(value, offset)?,
            b"bounds" => node.bounds = parse_bounds(&attr_text(value, offset)?),
            b"clickable" => node.clickable = flag(),
            b"password" => node.password = flag(),
            b"focused" => node.focused = flag(),
            b"enabled" => node.enabled = flag(),
            b"scrollable" => node.scrollable = flag(),
            _ => {}
        }
    }
    Ok(node)
}

/// The pull parser's state: the open elements (whether each is a node is
/// not needed: depth is the stack's length), the nodes read.
struct TreeReader {
    open: usize,
    saw_root: bool,
    nodes: Vec<UiNode>,
}

impl TreeReader {
    fn element(&mut self, e: &BytesStart, offset: u64, empty: bool) -> Result<(), UiTreeError> {
        let local = e.local_name();
        let name = local.as_ref().as_bytes();
        if self.open == 0 {
            if self.saw_root {
                return Err(UiTreeError::Malformed { offset });
            }
            if name != b"hierarchy" {
                return Err(UiTreeError::NotADump);
            }
            self.saw_root = true;
        } else {
            if self.open >= MAX_UI_DEPTH {
                return Err(UiTreeError::TooLarge(TOO_DEEP));
            }
            if name == b"node" {
                if self.nodes.len() >= MAX_UI_NODES {
                    return Err(UiTreeError::TooLarge(TOO_MANY_NODES));
                }
                let node = read_node(e, self.open - 1, offset)?;
                self.nodes.push(node);
            }
        }
        if !empty {
            self.open += 1;
        }
        Ok(())
    }
}

/// Reads a `uiautomator dump` file into its nodes in document order (each
/// with its depth), with the caps of D14.2. The whole dump is refused at
/// the first cap or error.
pub fn parse_ui_tree(xml: &[u8]) -> Result<Vec<UiNode>, UiTreeError> {
    if xml.len() > MAX_UI_XML {
        return Err(UiTreeError::TooLarge(TOO_LARGE_XML));
    }
    // Refused before parsing, wherever they are: no entity is ever expanded.
    if contains_ignore_case(xml, b"<!DOCTYPE") || contains_ignore_case(xml, b"<!ENTITY") {
        return Err(UiTreeError::Doctype);
    }
    let mut r = TreeReader {
        open: 0,
        saw_root: false,
        nodes: Vec::new(),
    };
    let mut reader = Reader::from_reader(xml);
    loop {
        let start = reader.buffer_position();
        let event = match reader.read_event() {
            Ok(e) => e,
            Err(_) => {
                return Err(if r.saw_root {
                    UiTreeError::Malformed {
                        offset: reader.error_position(),
                    }
                } else {
                    UiTreeError::NotADump
                });
            }
        };
        match event {
            Xml::Start(e) => r.element(&e, start, false)?,
            Xml::Empty(e) => r.element(&e, start, true)?,
            Xml::End(_) => {
                if r.open == 0 {
                    return Err(UiTreeError::Malformed { offset: start });
                }
                r.open -= 1;
            }
            Xml::DocType(_) => return Err(UiTreeError::Doctype),
            // A dump has no element text; whatever there is goes unread
            // (references included: never expanded).
            Xml::Text(_)
            | Xml::CData(_)
            | Xml::GeneralRef(_)
            | Xml::Decl(_)
            | Xml::PI(_)
            | Xml::Comment(_) => {}
            Xml::Eof => break,
        }
    }
    if !r.saw_root {
        return Err(UiTreeError::NotADump);
    }
    if r.open != 0 {
        return Err(UiTreeError::Malformed {
            offset: reader.buffer_position(),
        });
    }
    Ok(r.nodes)
}

/// One window's facts in words (D14.3): its package, whether it is secure,
/// and "Overlay (tapjacking relevant)" for an overlay; "Unknown" for what
/// its block didn't say.
pub fn window_label(w: &WindowFacts) -> String {
    let mut parts = vec![
        w.package
            .as_deref()
            .map_or_else(|| UNKNOWN_PACKAGE.to_owned(), |p| sanitize_line(p, false)),
    ];
    parts.push(
        match w.secure {
            Some(true) => SECURE_LABEL,
            Some(false) => NOT_SECURE_LABEL,
            None => SECURE_UNKNOWN,
        }
        .to_owned(),
    );
    match w.overlay {
        Some(true) => parts.push(OVERLAY_LABEL.to_owned()),
        Some(false) => {}
        None => parts.push(OVERLAY_UNKNOWN.to_owned()),
    }
    parts.join(" · ")
}

/// A node's bounds as fractions `[left, top, right, bottom]` (0 to 1) of
/// the screen as it is shown now in orientation `o`. `b` is in the pixels
/// of the dump, whose screen was `screen` (width, height; wider than tall
/// is landscape). Taken in one orientation and shown in the other, the
/// bounds turn a quarter as Android's `ROTATION_90` does (the emulator's
/// landscape: the natural top edge to the left): `x' = y`, `y' = W - x`.
pub fn map_bounds(b: [i32; 4], screen: (u32, u32), o: Orientation) -> [f32; 4] {
    let (w, h) = (f64::from(screen.0), f64::from(screen.1));
    if screen.0 == 0 || screen.1 == 0 {
        return [0.0; 4];
    }
    let taken = if screen.0 > screen.1 {
        Orientation::Landscape
    } else {
        Orientation::Portrait
    };
    let [x0, y0, x1, y1] = b.map(f64::from);
    let (l, r) = (x0.min(x1), x0.max(x1));
    let (t, bottom) = (y0.min(y1), y0.max(y1));
    let (l, t, r, bottom, fw, fh) = match (taken, o) {
        _ if screen.0 == screen.1 || taken == o => (l, t, r, bottom, w, h),
        // Natural width W is the portrait width.
        (Orientation::Portrait, _) => (t, w - r, bottom, w - l, h, w),
        // Natural width W is the landscape height.
        (Orientation::Landscape, _) => (h - bottom, l, h - t, r, h, w),
    };
    let frac = |v: f64, size: f64| (v / size).clamp(0.0, 1.0) as f32;
    [frac(l, fw), frac(t, fh), frac(r, fw), frac(bottom, fh)]
}

/// The device words of the dump of file `aemu-ui-<hex>.xml`, through the
/// `su 2000` guard when `as_shell_user` (where adbd is root).
pub(crate) fn dump_argv(hex: &str, as_shell_user: bool) -> Option<Vec<String>> {
    let mut argv = if as_shell_user {
        aemu_adb::shell_user_prefix()
    } else {
        Vec::new()
    };
    argv.extend(aemu_adb::ui_dump_argv(hex)?);
    Some(argv)
}

/// The device words of `dumpsys window windows`, as [`dump_argv`]'s user.
pub(crate) fn windows_argv(as_shell_user: bool) -> Vec<String> {
    let mut argv = if as_shell_user {
        aemu_adb::shell_user_prefix()
    } else {
        Vec::new()
    };
    argv.extend(aemu_adb::DUMPSYS_WINDOWS_ARGV.map(str::to_owned));
    argv
}

/// `uiautomator`'s failure text as shown: plain, capped; a reason when it
/// said nothing.
fn failure_text(why: &str) -> String {
    let mut text = sanitize_text(why.trim());
    if text.is_empty() {
        return "uiautomator couldn't dump the screen and didn't say why.".to_owned();
    }
    if text.len() > MAX_FAILURE_TEXT {
        let mut end = MAX_FAILURE_TEXT;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

fn adb_failure(e: &AdbError, limit: Duration) -> String {
    match e {
        AdbError::Timeout => format!(
            "The device didn't answer in {} s. Try again when the screen is still.",
            limit.as_secs()
        ),
        e => failure_text(&format!("Couldn't run the dump: {e}")),
    }
}

/// Said once, instead of any window's facts, when the window list's
/// structure shows an app's title wrote lines into it.
pub const TAMPERED_NOTE: &str = "Window list looks altered by an app title; facts not trusted";
/// Said when appops couldn't be read.
pub const OVERLAY_APPS_UNKNOWN: &str =
    "Apps allowed to draw over other apps: Unknown (appops didn't answer)";
/// How long the appops read may take.
const APPOPS_TIMEOUT: Duration = Duration::from_secs(10);
/// The most packages named in one note.
const NOTE_APPS: usize = 20;

/// Which cap cut the window list before its end. A cut list is never
/// trusted: the cut is what would keep forged lines away from the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCut {
    /// `dumpsys` output past [`aemu_adb::MAX_DUMPSYS_BYTES`] (4 MiB).
    Bytes,
    /// More lines than the reader reads.
    Lines,
    /// This many window headers past [`aemu_adb::MAX_WINDOWS`].
    Windows(usize),
}

impl WindowCut {
    /// The one warning said for it.
    pub fn text(self) -> String {
        let why = match self {
            Self::Bytes => "over 4 MiB".to_owned(),
            Self::Lines => format!("over {} lines", aemu_adb::MAX_WINDOW_LINES),
            Self::Windows(n) => format!(
                "{n} {} past the limit of {}",
                if n == 1 { "window" } else { "windows" },
                aemu_adb::MAX_WINDOWS
            ),
        };
        format!("The window list was cut before its end ({why}), so its facts aren't trusted.")
    }
}

/// The windows of one Inspect screen, and what checks them (D14.3, fix
/// rounds 1 and 2 of I1): whether the list was altered or cut, and the apps
/// appops allows to draw over other apps (validated package names no window
/// title can write).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WindowReport {
    /// One entry per window read; every fact unknown unless
    /// [`WindowReport::trusted`].
    pub windows: Vec<WindowFacts>,
    pub tampered: bool,
    /// The cap that cut the list, if one did.
    pub cut: Option<WindowCut>,
    /// `appops query-op SYSTEM_ALERT_WINDOW allow`; `None`: unknown.
    pub overlay_apps: Option<Vec<String>>,
}

// Device text: counts only.
impl fmt::Debug for WindowReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowReport")
            .field("windows", &self.windows.len())
            .field("tampered", &self.tampered)
            .field("cut", &self.cut)
            .field("overlay_apps", &self.overlay_apps.as_ref().map(Vec::len))
            .finish()
    }
}

/// One line under the window list; `warn` ones are drawn as warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowNote {
    pub text: String,
    pub warn: bool,
}

fn note(text: impl Into<String>, warn: bool) -> WindowNote {
    WindowNote {
        text: text.into(),
        warn,
    }
}

/// Package names (already validated) as one plain, capped list.
fn app_list(apps: &[String]) -> String {
    let mut list = apps
        .iter()
        .take(NOTE_APPS)
        .map(|a| sanitize_line(a, false))
        .collect::<Vec<_>>()
        .join(", ");
    if apps.len() > NOTE_APPS {
        list.push_str(&format!(" and {} more", apps.len() - NOTE_APPS));
    }
    list
}

impl WindowReport {
    /// Whether the window facts can be trusted: read to the end, within
    /// every cap, and not altered.
    pub fn trusted(&self) -> bool {
        !self.tampered && self.cut.is_none()
    }

    /// What to say under the windows, in order: the list altered, the list
    /// cut, the apps allowed to draw over other apps, and each way the
    /// window list and appops disagree.
    pub fn notes(&self) -> Vec<WindowNote> {
        let mut out = Vec::new();
        if self.tampered {
            out.push(note(TAMPERED_NOTE, true));
        }
        if let Some(cut) = self.cut {
            out.push(note(cut.text(), true));
        }
        let Some(allowed) = &self.overlay_apps else {
            out.push(note(OVERLAY_APPS_UNKNOWN, false));
            return out;
        };
        out.push(note(
            if allowed.is_empty() {
                "No app is allowed to draw over other apps (appops).".to_owned()
            } else {
                format!(
                    "Apps allowed to draw over other apps: {}",
                    app_list(allowed)
                )
            },
            false,
        ));
        let trusted = self.trusted();
        let mut overlays: Vec<String> = Vec::new();
        for w in self.windows.iter().filter(|_| trusted) {
            if w.overlay == Some(true)
                && let Some(p) = &w.package
                && !overlays.contains(p)
            {
                overlays.push(p.clone());
            }
        }
        let not_allowed: Vec<String> = overlays
            .iter()
            .filter(|p| !allowed.contains(p))
            .cloned()
            .collect();
        if !not_allowed.is_empty() {
            out.push(note(
                format!(
                    "Warning: the window list shows an overlay from {}, which appops doesn't list as allowed to draw over other apps; the two disagree (an app granted it by default isn't listed).",
                    app_list(&not_allowed)
                ),
                true,
            ));
        }
        // An allowed app with no overlay window in the list: always said,
        // so appops still shows an overlay a title hid.
        let unseen: Vec<String> = allowed
            .iter()
            .filter(|p| !overlays.contains(p))
            .cloned()
            .collect();
        if !unseen.is_empty() {
            let text = if trusted {
                format!(
                    "Warning: appops allows {} to draw over other apps, but the window list shows no overlay from it. It may draw nothing now, or a window title may hide its overlay.",
                    app_list(&unseen)
                )
            } else {
                format!(
                    "Warning: appops allows {} to draw over other apps, and the window list is incomplete or altered, so it can't show whether an overlay from it is on the screen now.",
                    app_list(&unseen)
                )
            };
            out.push(note(text, true));
        }
        out
    }
}

/// Runs the dump and the window list on `t` (the shell user, through
/// `su 2000` where adbd is root): the nodes and the windows, or why not.
/// The windows are one "Unknown" entry when `dumpsys` can't be read; the
/// tree still comes.
pub(crate) async fn inspect_on(t: &Target) -> Result<(Vec<UiNode>, WindowReport), String> {
    let su = crate::launcher::shell_user_for(t.kind, t.root);
    let hex = crate::proxy::random_hex();
    let argv = dump_argv(&hex, su).ok_or_else(|| NOTHING_BACK.to_owned())?;
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    // A byte past the cap tells a dump that is too large.
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &words, MAX_UI_XML + 1, UI_DUMP_TIMEOUT)
        .await
        .map_err(|e| adb_failure(&e, UI_DUMP_TIMEOUT))?;
    if out.truncated || out.bytes.len() > MAX_UI_XML {
        return Err(UiTreeError::TooLarge(TOO_LARGE_XML).text());
    }
    let text = String::from_utf8_lossy(&out.bytes);
    let xml = aemu_adb::dump_result(&text).map_err(|why| failure_text(&why))?;
    if xml.trim().is_empty() {
        return Err(if su { NOTHING_BACK_SU } else { NOTHING_BACK }.to_owned());
    }
    let nodes = parse_ui_tree(xml.as_bytes()).map_err(|e| match e {
        UiTreeError::NotADump => {
            let first = xml.lines().map(str::trim).find(|l| !l.is_empty());
            format!(
                "{} The device said: {}",
                e.text(),
                cut_chars(&sanitize_line(first.unwrap_or_default(), false), 200)
            )
        }
        e => e.text(),
    })?;
    Ok((nodes, read_windows(t, su).await))
}

/// The device words of the appops overlay list, as [`dump_argv`]'s user.
pub(crate) fn appops_argv(as_shell_user: bool) -> Vec<String> {
    let mut argv = if as_shell_user {
        aemu_adb::shell_user_prefix()
    } else {
        Vec::new()
    };
    argv.extend(aemu_adb::OVERLAY_APPOPS_ARGV.map(str::to_owned));
    argv
}

/// `dumpsys window windows` read and checked, and appops' overlay list;
/// one "Unknown" window when the list can't be read or lists nothing. A
/// list cut by any cap is untrusted: every window Unknown, and the cap
/// named.
async fn read_windows(t: &Target, su: bool) -> WindowReport {
    let argv = windows_argv(su);
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut report = match t
        .adb
        .exec_out_bytes(
            &t.serial,
            &words,
            aemu_adb::MAX_DUMPSYS_BYTES,
            DUMPSYS_TIMEOUT,
        )
        .await
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.bytes);
            let list = if out.truncated {
                aemu_adb::read_cut_window_list(&text)
            } else {
                aemu_adb::read_window_list(&text)
            };
            let cut = if out.truncated {
                Some(WindowCut::Bytes)
            } else if list.cut {
                Some(WindowCut::Lines)
            } else if list.left_out > 0 {
                Some(WindowCut::Windows(list.left_out))
            } else {
                None
            };
            let mut report = WindowReport {
                windows: list.windows,
                tampered: list.tampered,
                cut,
                overlay_apps: None,
            };
            if !report.trusted() {
                // Already so from the reader; never trust a cut list here.
                for w in &mut report.windows {
                    *w = WindowFacts::default();
                }
            }
            report
        }
        Err(_) => WindowReport::default(),
    };
    if report.windows.is_empty() {
        report.windows.push(WindowFacts::default());
    }
    let argv = appops_argv(su);
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    report.overlay_apps = match t
        .adb
        .exec_out_bytes(
            &t.serial,
            &words,
            aemu_adb::MAX_APPOPS_BYTES,
            APPOPS_TIMEOUT,
        )
        .await
    {
        // A cut list could miss an app: unknown.
        Ok(out) if !out.truncated => {
            aemu_adb::parse_overlay_apps(&String::from_utf8_lossy(&out.bytes))
        }
        _ => None,
    };
    report
}

/// `ToolCommand::InspectScreen` on device `id`: the leftover sweep of the
/// device's run first (old dump files go with it), then the dump.
pub(crate) async fn inspect(
    core: &SharedCore,
    id: &str,
) -> Result<(Vec<UiNode>, WindowReport), String> {
    let t = crate::tools::target(core, id).await.map_err(|e| {
        if e.next_step.is_empty() {
            e.title
        } else {
            format!("{} {}", e.title, e.next_step)
        }
    })?;
    core.edit_sweeps.ensure_swept(&t, id).await;
    inspect_on(&t).await
}

#[cfg(test)]
#[path = "uitree_tests.rs"]
mod tests;
