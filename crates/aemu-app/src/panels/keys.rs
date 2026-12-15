//! What the terminal sends for a key: the bytes an xterm would send. Nothing
//! typed is interpreted by the app; these bytes go only to the shell.

use egui::{Key, Modifiers};

/// The bytes for key `key` pressed with `m`, or `None` when the key is typed
/// text (those come as text events), or isn't one a terminal sends.
/// `app_cursor` is the terminal's application cursor mode (`ESC [ ? 1 h`),
/// which `vi` and `less` turn on.
pub fn key_bytes(key: Key, m: Modifiers, app_cursor: bool) -> Option<Vec<u8>> {
    // Command keys stay with the app (and copy/paste/clear with the terminal).
    if m.mac_cmd {
        return None;
    }
    if m.ctrl
        && !m.alt
        && let Some(b) = control_byte(key)
    {
        return Some(vec![b]);
    }
    let modifier = 1 + u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.ctrl);
    let csi = |final_byte: char| -> Vec<u8> {
        if modifier == 1 {
            format!("\x1b[{final_byte}").into_bytes()
        } else {
            format!("\x1b[1;{modifier}{final_byte}").into_bytes()
        }
    };
    let cursor = |final_byte: char| -> Vec<u8> {
        if app_cursor && modifier == 1 {
            format!("\x1bO{final_byte}").into_bytes()
        } else {
            csi(final_byte)
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if modifier == 1 {
            format!("\x1b[{n}~").into_bytes()
        } else {
            format!("\x1b[{n};{modifier}~").into_bytes()
        }
    };
    let ss3 = |final_byte: char| -> Vec<u8> {
        if modifier == 1 {
            format!("\x1bO{final_byte}").into_bytes()
        } else {
            csi(final_byte)
        }
    };
    Some(match key {
        Key::Enter => b"\r".to_vec(),
        // Alt+Backspace deletes a word: ESC in front, as xterm sends it.
        Key::Backspace if m.alt => vec![0x1b, 0x7f],
        Key::Backspace => vec![0x7f],
        Key::Tab if m.shift => b"\x1b[Z".to_vec(),
        Key::Tab => b"\t".to_vec(),
        Key::Escape => vec![0x1b],
        Key::ArrowUp => cursor('A'),
        Key::ArrowDown => cursor('B'),
        Key::ArrowRight => cursor('C'),
        Key::ArrowLeft => cursor('D'),
        Key::Home => cursor('H'),
        Key::End => cursor('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F1 => ss3('P'),
        Key::F2 => ss3('Q'),
        Key::F3 => ss3('R'),
        Key::F4 => ss3('S'),
        Key::F5 => tilde(15),
        Key::F6 => tilde(17),
        Key::F7 => tilde(18),
        Key::F8 => tilde(19),
        Key::F9 => tilde(20),
        Key::F10 => tilde(21),
        Key::F11 => tilde(23),
        Key::F12 => tilde(24),
        _ => return None,
    })
}

/// Ctrl+letter and the few other control keys: the C0 byte.
fn control_byte(key: Key) -> Option<u8> {
    let letter = match key {
        Key::A => 1,
        Key::B => 2,
        Key::C => 3,
        Key::D => 4,
        Key::E => 5,
        Key::F => 6,
        Key::G => 7,
        Key::H => 8,
        Key::I => 9,
        Key::J => 10,
        Key::K => 11,
        Key::L => 12,
        Key::M => 13,
        Key::N => 14,
        Key::O => 15,
        Key::P => 16,
        Key::Q => 17,
        Key::R => 18,
        Key::S => 19,
        Key::T => 20,
        Key::U => 21,
        Key::V => 22,
        Key::W => 23,
        Key::X => 24,
        Key::Y => 25,
        Key::Z => 26,
        Key::Space => 0,
        Key::OpenBracket => 0x1b,
        Key::Backslash => 0x1c,
        Key::CloseBracket => 0x1d,
        Key::Slash => 0x1f,
        _ => return None,
    };
    Some(letter)
}

/// Typed text as bytes: control characters never pass (a newline is Enter,
/// a tab is Tab; ESC, DEL and the rest are dropped), so text can't smuggle
/// in escape sequences.
pub fn text_bytes(text: &str) -> Vec<u8> {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\r' => out.push('\r'),
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.into_bytes()
}

/// Pasted text: like [`text_bytes`], wrapped in the bracketed-paste markers
/// when the program asked for them. The markers can't be forged from the
/// text, since ESC never passes.
pub fn paste_bytes(text: &str, bracketed: bool) -> Vec<u8> {
    let body = text_bytes(&text.replace("\r\n", "\n"));
    if !bracketed {
        return body;
    }
    let mut out = b"\x1b[200~".to_vec();
    out.extend(body);
    out.extend(b"\x1b[201~");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(key: Key) -> Option<Vec<u8>> {
        key_bytes(key, Modifiers::NONE, false)
    }

    fn ctrl(key: Key) -> Option<Vec<u8>> {
        key_bytes(key, Modifiers::CTRL, false)
    }

    #[test]
    fn editing_keys() {
        assert_eq!(plain(Key::Enter), Some(b"\r".to_vec()));
        assert_eq!(plain(Key::Backspace), Some(vec![0x7f]));
        assert_eq!(plain(Key::Tab), Some(b"\t".to_vec()));
        assert_eq!(
            key_bytes(Key::Tab, Modifiers::SHIFT, false),
            Some(b"\x1b[Z".to_vec())
        );
        assert_eq!(plain(Key::Escape), Some(vec![0x1b]));
        assert_eq!(plain(Key::Delete), Some(b"\x1b[3~".to_vec()));
        assert_eq!(plain(Key::PageUp), Some(b"\x1b[5~".to_vec()));
        assert_eq!(plain(Key::PageDown), Some(b"\x1b[6~".to_vec()));
    }

    #[test]
    fn arrows_follow_the_cursor_mode() {
        assert_eq!(plain(Key::ArrowUp), Some(b"\x1b[A".to_vec()));
        assert_eq!(plain(Key::ArrowLeft), Some(b"\x1b[D".to_vec()));
        assert_eq!(plain(Key::Home), Some(b"\x1b[H".to_vec()));
        assert_eq!(
            key_bytes(Key::ArrowUp, Modifiers::NONE, true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            key_bytes(Key::End, Modifiers::NONE, true),
            Some(b"\x1bOF".to_vec())
        );
        // A modified arrow is always the CSI form, with the modifier number.
        assert_eq!(
            key_bytes(Key::ArrowRight, Modifiers::CTRL, true),
            Some(b"\x1b[1;5C".to_vec())
        );
        assert_eq!(
            key_bytes(Key::ArrowLeft, Modifiers::SHIFT, false),
            Some(b"\x1b[1;2D".to_vec())
        );
    }

    #[test]
    fn control_letters_become_control_bytes() {
        assert_eq!(ctrl(Key::C), Some(vec![3]));
        assert_eq!(ctrl(Key::D), Some(vec![4]));
        assert_eq!(ctrl(Key::Z), Some(vec![26]));
        assert_eq!(ctrl(Key::L), Some(vec![12]));
        assert_eq!(ctrl(Key::A), Some(vec![1]));
        assert_eq!(ctrl(Key::OpenBracket), Some(vec![0x1b]));
    }

    #[test]
    fn alt_backspace_deletes_a_word_and_the_other_control_letters_stay() {
        assert_eq!(
            key_bytes(Key::Backspace, Modifiers::ALT, false),
            Some(b"\x1b\x7f".to_vec())
        );
        assert_eq!(plain(Key::Backspace), Some(vec![0x7f]));
        // Ctrl as Windows and Linux report it (also the command key there).
        let win_ctrl = Modifiers {
            ctrl: true,
            command: true,
            ..Modifiers::NONE
        };
        for (key, byte) in [(Key::D, 4), (Key::I, 9), (Key::L, 12), (Key::C, 3)] {
            assert_eq!(key_bytes(key, win_ctrl, false), Some(vec![byte]), "{key:?}");
        }
    }

    #[test]
    fn function_keys() {
        assert_eq!(plain(Key::F1), Some(b"\x1bOP".to_vec()));
        assert_eq!(plain(Key::F4), Some(b"\x1bOS".to_vec()));
        assert_eq!(plain(Key::F5), Some(b"\x1b[15~".to_vec()));
        assert_eq!(plain(Key::F10), Some(b"\x1b[21~".to_vec()));
        assert_eq!(plain(Key::F12), Some(b"\x1b[24~".to_vec()));
    }

    #[test]
    fn typed_characters_and_command_keys_send_nothing_here() {
        // Typed text comes as a text event.
        assert_eq!(plain(Key::A), None);
        assert_eq!(plain(Key::Space), None);
        // ⌘ keys stay with the app.
        let cmd = Modifiers {
            mac_cmd: true,
            command: true,
            ..Modifiers::NONE
        };
        assert_eq!(key_bytes(Key::C, cmd, false), None);
        assert_eq!(key_bytes(Key::Enter, cmd, false), None);
    }

    #[test]
    fn text_never_carries_control_characters() {
        assert_eq!(text_bytes("ls -l"), b"ls -l");
        assert_eq!(text_bytes("åäö €"), "åäö €".as_bytes());
        assert_eq!(text_bytes("a\u{1b}[31mb\u{7f}\0c"), b"a[31mbc");
        assert_eq!(text_bytes("a\nb\r\nc"), b"a\rb\r\rc");
    }

    #[test]
    fn paste_is_bracketed_when_asked_and_cannot_forge_the_end_marker() {
        assert_eq!(paste_bytes("x\ny", false), b"x\ry");
        assert_eq!(paste_bytes("x\r\ny", false), b"x\ry");
        assert_eq!(paste_bytes("hi", true), b"\x1b[200~hi\x1b[201~");
        let forged = paste_bytes("a\u{1b}[201~rm -rf /", true);
        let text = String::from_utf8(forged).unwrap();
        assert_eq!(text.matches("\u{1b}[201~").count(), 1, "{text:?}");
        assert!(text.ends_with("\u{1b}[201~"));
    }
}
