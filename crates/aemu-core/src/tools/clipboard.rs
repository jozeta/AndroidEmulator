//! The device clipboard: read it, and set it from text the user typed.
//!
//! Only the emulator's own gRPC clipboard is used: on current images
//! `cmd clipboard` has no shell implementation, so there is no adb fallback.
//! The text on the device is untrusted: it is shown as plain text (control
//! and invisible characters made visible) and cut at [`MAX_SHOWN_BYTES`].
//! Nothing here reads the host's clipboard, runs on a timer, or logs text.

use super::ToolUpdate;
use crate::state::{SharedCore, uerr};
use aemu_emulator::{EmuError, MAX_CLIPBOARD_SET};
use aemu_sdk::UserError;

/// Shown when the emulator has no clipboard service for this device.
pub const UNAVAILABLE: &str = "The clipboard isn't available on this image";
/// Shown when the device's clipboard is bigger than the app will read.
pub const TOO_LARGE: &str = "The clipboard is too large to show (over 1 MiB)";
/// Shown with the text the device returned after a set it didn't keep.
pub const NOT_CONFIRMED: &str = "Set, but the device returned different text";
/// Bytes of device clipboard text shown; the rest is cut.
pub const MAX_SHOWN_BYTES: usize = 16 * 1024;

/// What the device clipboard holds, as the UI shows it.
#[derive(Clone, PartialEq, Eq)]
pub enum ClipboardState {
    /// Plain, size-capped text.
    Text(String),
    /// The clipboard is empty.
    Empty,
    /// The emulator has no clipboard to read or set; a plain sentence.
    Unavailable(String),
    /// The device's clipboard is bigger than the app reads; a plain sentence.
    TooLarge(String),
    /// A set went through but the device returned other text (shown here):
    /// it was not confirmed.
    NotConfirmed(String),
}

/// Text to set on the device. Its `Debug` shows only the size: the text may
/// be a secret and commands can end up in a debug print.
#[derive(Clone, PartialEq, Eq)]
pub struct ClipText(String);

impl ClipText {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ClipText {
    fn from(s: &str) -> Self {
        ClipText(s.to_string())
    }
}

impl From<String> for ClipText {
    fn from(s: String) -> Self {
        ClipText(s)
    }
}

impl std::fmt::Debug for ClipText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClipText({} bytes)", self.0.len())
    }
}

// The text may be a secret: Debug shows its size only.
impl std::fmt::Debug for ClipboardState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipboardState::Text(t) => write!(f, "Text({} bytes)", t.len()),
            ClipboardState::Empty => f.write_str("Empty"),
            ClipboardState::Unavailable(why) | ClipboardState::TooLarge(why) => {
                write!(f, "Unavailable({why:?})")
            }
            ClipboardState::NotConfirmed(t) => write!(f, "NotConfirmed({} bytes)", t.len()),
        }
    }
}

/// The state for text the device sent: made plain and capped.
pub(crate) fn shown(raw: &str) -> ClipboardState {
    if raw.is_empty() {
        return ClipboardState::Empty;
    }
    let mut end = raw.len().min(MAX_SHOWN_BYTES);
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mut text = aemu_adb::sanitize_text(&raw[..end]);
    // `lines()` drops a final line break; keep what the device had.
    if end == raw.len() && raw.ends_with('\n') {
        text.push('\n');
    }
    if end < raw.len() {
        text.push('\u{2026}');
    }
    ClipboardState::Text(text)
}

fn unavailable() -> ClipboardState {
    ClipboardState::Unavailable(UNAVAILABLE.into())
}

/// The gRPC status name of a failed call ("Unavailable"), never the
/// emulator's message; "timed out" for a deadline.
pub(crate) fn code_of(e: &EmuError) -> String {
    match e {
        EmuError::Grpc(m) => m
            .split(':')
            .next()
            .filter(|c| !c.is_empty() && c.len() <= 20 && c.chars().all(char::is_alphabetic))
            .unwrap_or("error")
            .to_string(),
        EmuError::Deadline => "timed out".into(),
        _ => "error".into(),
    }
}

/// A failure that is neither a missing service nor a too-large answer: it
/// may pass, so it is a notice and the buttons stay on.
fn failed(what: &str, e: &EmuError) -> UserError {
    uerr(
        format!("Couldn't {what} the clipboard: {}", code_of(e)),
        "Try again.",
        "",
    )
}

/// The state a read that failed stands for, if it is one.
fn state_of(e: &EmuError) -> Option<ClipboardState> {
    match e {
        EmuError::ClipboardUnsupported => Some(unavailable()),
        EmuError::ClipboardTooLarge => Some(ClipboardState::TooLarge(TOO_LARGE.into())),
        _ => None,
    }
}

/// Reads the device clipboard (on request only).
pub(crate) async fn get(core: &SharedCore, id: &str) -> Result<Vec<ToolUpdate>, UserError> {
    let client = core.client(id)?;
    let state = match client.get_clipboard().await {
        Ok(text) => shown(&text),
        Err(e) => state_of(&e).ok_or_else(|| failed("read", &e))?,
    };
    Ok(vec![ToolUpdate::Clipboard(state)])
}

/// Sets the device clipboard to `text` and reads it back: it only counts as
/// set when the device answers with the same text; otherwise what came back
/// is shown as not confirmed.
pub(crate) async fn set(
    core: &SharedCore,
    id: &str,
    text: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    if text.len() > MAX_CLIPBOARD_SET {
        return Err(uerr(
            "That text is too long for the clipboard",
            format!("Use at most {MAX_CLIPBOARD_SET} bytes (about 4 000 characters)."),
            "",
        ));
    }
    if text.contains('\0') {
        return Err(uerr(
            "That text can't be set",
            "Remove the NUL characters.",
            "",
        ));
    }
    let client = core.client(id)?;
    if let Err(e) = client.set_clipboard(text).await {
        return match state_of(&e) {
            Some(state) => Ok(vec![ToolUpdate::Clipboard(state)]),
            None => Err(failed("set", &e)),
        };
    }
    let back = match client.get_clipboard().await {
        Ok(back) => back,
        Err(e) => {
            return match state_of(&e) {
                Some(state) => Ok(vec![ToolUpdate::Clipboard(state)]),
                None => Err(uerr(
                    format!("Set, but couldn't read it back: {}", code_of(&e)),
                    "Press Refresh to check.",
                    "",
                )),
            };
        }
    };
    Ok(if back == text {
        vec![
            ToolUpdate::Clipboard(shown(&back)),
            ToolUpdate::Done("Set the device clipboard".into()),
        ]
    } else {
        let shown_back = match shown(&back) {
            ClipboardState::Text(t) => t,
            _ => String::new(),
        };
        vec![ToolUpdate::Clipboard(ClipboardState::NotConfirmed(
            shown_back,
        ))]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_text_is_sanitized_and_capped() {
        assert_eq!(shown(""), ClipboardState::Empty);
        assert_eq!(
            shown("one\ntwo"),
            ClipboardState::Text("one\ntwo".into()),
            "line breaks stay"
        );
        // ESC, a bidi override, a zero-width space and a NUL.
        let ClipboardState::Text(t) = shown("a\u{1b}[31mb\u{202e}c\u{200b}d\0e") else {
            panic!("expected text");
        };
        assert_eq!(t, "a\u{241b}[31mbcd\u{2400}e");
        let ClipboardState::Text(big) = shown(&"x".repeat(MAX_SHOWN_BYTES * 2)) else {
            panic!("expected text");
        };
        assert!(big.len() <= MAX_SHOWN_BYTES + 4, "{}", big.len());
        assert!(big.ends_with('\u{2026}'), "a cut is marked");
        // A cut inside a multi-byte character stays valid text.
        let ClipboardState::Text(euros) = shown(&"\u{20ac}".repeat(MAX_SHOWN_BYTES)) else {
            panic!("expected text");
        };
        assert!(euros.len() <= MAX_SHOWN_BYTES + 4);
    }

    #[test]
    fn debug_output_never_holds_the_text() {
        let s = format!("{:?}", ClipboardState::Text("hunter2-secret".into()));
        assert!(!s.contains("hunter2"), "{s}");
    }
}
