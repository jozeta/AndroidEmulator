//! The UI hierarchy dump (F14, spec D14.1 and D14.3): the fixed device
//! script that runs `uiautomator dump` into a file of ours in
//! `/data/local/tmp`, prints it and removes it, in one device line; and a
//! bounded parser of `dumpsys window windows`, read per window block for
//! `FLAG_SECURE`, overlay types and the owning package.
//!
//! Both outputs are hostile device text. The XML itself is parsed in
//! `aemu-core` (`uitree.rs`).

use crate::valid_package_name;
use std::fmt;

/// The dump script (plan call 15), run as `sh -c <script> aemu-ui <file>`
/// by the shell user: `uiautomator dump` into `$1`, then the file's bytes
/// and its removal. A failure prints [`UI_FAIL_MARKER`] followed by what
/// `uiautomator` said; so does a 0 exit that left no file (it can exit 0
/// without writing one, for example "null root node"; pre-flight #29).
/// Every way through removes the file.
pub const UI_DUMP_SH: &str = r#"out=$(uiautomator dump "$1" 2>&1) || { echo "aemu-ui-fail:$out"; rm -f "$1"; exit 0; }
[ -f "$1" ] || { echo "aemu-ui-fail:$out"; exit 0; }
cat "$1"; rm -f "$1""#;
/// What the dump script prints before `uiautomator`'s text on a failure.
pub const UI_FAIL_MARKER: &str = "aemu-ui-fail:";
/// `$0` of [`UI_DUMP_SH`].
const UI_DUMP_NAME: &str = "aemu-ui";
/// The dump files' folder and name prefix: `/data/local/tmp/aemu-ui-<hex>.xml`.
pub const UI_DUMP_PREFIX: &str = "/data/local/tmp/aemu-ui-";
/// The longest hex part of a dump file's name.
const MAX_HEX: usize = 64;

/// The device words that dump the screen into
/// `/data/local/tmp/aemu-ui-<hex>.xml`, print it and remove it (one line
/// through `device_argv`); `None` unless `hex` is 1 to 64 lower-case hex
/// digits (the caller's own random name, never device or user text).
pub fn ui_dump_argv(hex: &str) -> Option<Vec<String>> {
    let ok = !hex.is_empty()
        && hex.len() <= MAX_HEX
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| {
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            UI_DUMP_SH.to_owned(),
            UI_DUMP_NAME.to_owned(),
            format!("{UI_DUMP_PREFIX}{hex}.xml"),
        ]
    })
}

/// The dump script's output: the XML, or (after [`UI_FAIL_MARKER`] at its
/// start) the failure text as `uiautomator` returned it, line ends at its
/// end removed. The caller makes that text plain before showing it.
pub fn dump_result(out: &str) -> Result<&str, String> {
    match out.strip_prefix(UI_FAIL_MARKER) {
        Some(text) => Err(text.trim_end_matches(['\n', '\r']).to_owned()),
        None => Ok(out),
    }
}

/// The device words that list the windows (read for [`parse_windows`]).
pub const DUMPSYS_WINDOWS_ARGV: [&str; 3] = ["dumpsys", "window", "windows"];
/// The most `dumpsys window windows` output read; the rest is cut.
pub const MAX_DUMPSYS_BYTES: usize = 4 << 20;
/// Windows read; later blocks are left out.
pub const MAX_WINDOWS: usize = 512;
/// A line this long or longer is skipped (and its block's absent facts
/// become unknown).
pub const MAX_WINDOW_LINE: usize = 4096;
/// Lines read in all.
const MAX_LINES: usize = 200_000;
/// `FLAG_SECURE`.
const FLAG_SECURE: u32 = 0x2000;
/// `TYPE_APPLICATION_OVERLAY`.
const TYPE_APPLICATION_OVERLAY: &str = "2038";

/// What one window block of `dumpsys window windows` says (D14.3). `None`
/// is "Unknown": the block didn't say, never a guess.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WindowFacts {
    /// The owning package (`package=`), when it is a package name.
    pub package: Option<String>,
    /// `FLAG_SECURE` (the `SECURE` token of its `fl=` line).
    pub secure: Option<bool>,
    /// An overlay type (`ty=APPLICATION_OVERLAY` or
    /// `TYPE_APPLICATION_OVERLAY`).
    pub overlay: Option<bool>,
}

// Device text: lengths only.
impl fmt::Debug for WindowFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowFacts")
            .field("package_len", &self.package.as_ref().map(String::len))
            .field("secure", &self.secure)
            .field("overlay", &self.overlay)
            .finish()
    }
}

/// One block being read.
#[derive(Default)]
struct Block {
    /// The header's indentation: a line indented no deeper ends the block.
    indent: usize,
    facts: WindowFacts,
    /// `mAttrs={` was seen, and whether its closing `}` came.
    attrs_open: bool,
    attrs_closed: bool,
    /// A `fl=` line was read.
    flags_seen: bool,
    /// A line of the block was skipped (too long).
    skipped: bool,
}

impl Block {
    fn finish(self) -> WindowFacts {
        let mut facts = self.facts;
        if !self.flags_seen {
            // No `fl=` line: flags 0 (not secure) only when the attributes
            // were read to their end and nothing was skipped.
            facts.secure = (self.attrs_closed && !self.skipped).then_some(false);
        }
        facts
    }

    fn line(&mut self, line: &str) {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("fl=") {
            self.flags_seen = true;
            let secure = rest
                .split_whitespace()
                .take_while(|t| !t.contains('='))
                .any(|t| {
                    let t = t.trim_end_matches('}');
                    t == "SECURE"
                        || t.strip_prefix('#').is_some_and(|hex| {
                            u32::from_str_radix(hex, 16).is_ok_and(|v| v & FLAG_SECURE != 0)
                        })
                });
            // Several `fl=` lines: any one with SECURE counts.
            self.facts.secure = Some(self.facts.secure == Some(true) || secure);
        }
        if trimmed.contains("mAttrs={") {
            self.attrs_open = true;
        }
        for token in trimmed.split_whitespace() {
            if let Some(p) = token.strip_prefix("package=") {
                if self.facts.package.is_none() {
                    self.facts.package = valid_package_name(p).then(|| p.to_owned());
                }
            } else if let Some(ty) = token.strip_prefix("ty=") {
                let ty = ty.trim_end_matches('}');
                let overlay = matches!(
                    ty,
                    "APPLICATION_OVERLAY" | "TYPE_APPLICATION_OVERLAY" | TYPE_APPLICATION_OVERLAY
                );
                self.facts.overlay = Some(self.facts.overlay == Some(true) || overlay);
            } else if token == "TYPE_APPLICATION_OVERLAY" {
                self.facts.overlay = Some(true);
            }
        }
        if self.attrs_open && !self.attrs_closed && trimmed.ends_with('}') {
            self.attrs_closed = true;
        }
    }
}

/// The header of a window block: `Window #<n> Window{…}:`.
fn is_header(trimmed: &str) -> bool {
    trimmed
        .strip_prefix("Window #")
        .and_then(|rest| rest.split_once(' '))
        .is_some_and(|(n, rest)| {
            !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && rest.starts_with("Window{")
                && rest.ends_with("}:")
        })
}

/// Reads `dumpsys window windows`: one [`WindowFacts`] per `Window #<n>`
/// block, in the order listed (at most [`MAX_WINDOWS`]). Tokens are matched
/// loosely across releases; a fact the block doesn't give is `None`.
pub fn parse_windows(dumpsys: &str) -> Vec<WindowFacts> {
    let mut out = Vec::new();
    let mut block: Option<Block> = None;
    for line in dumpsys.lines().take(MAX_LINES) {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if line.len() >= MAX_WINDOW_LINE {
            if let Some(b) = block.as_mut() {
                b.skipped = true;
            }
            continue;
        }
        if is_header(trimmed.trim_end()) {
            if let Some(b) = block.take() {
                out.push(b.finish());
            }
            if out.len() >= MAX_WINDOWS {
                return out;
            }
            block = Some(Block {
                indent,
                ..Block::default()
            });
            continue;
        }
        let ends = block
            .as_ref()
            .is_some_and(|b| !trimmed.is_empty() && indent <= b.indent);
        if ends {
            if let Some(b) = block.take() {
                out.push(b.finish());
            }
            continue;
        }
        if let Some(b) = block.as_mut() {
            b.line(line);
        }
    }
    if let Some(b) = block.take()
        && out.len() < MAX_WINDOWS
    {
        out.push(b.finish());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::scripts::{
        DUMPSYS_WINDOW_API30, DUMPSYS_WINDOW_API34, DUMPSYS_WINDOW_API36, UIAUTOMATOR_DUMP_LOGIN,
        UIAUTOMATOR_FAIL_IDLE,
    };

    fn fixtures() -> [(u32, &'static str); 3] {
        [
            (30, DUMPSYS_WINDOW_API30),
            (34, DUMPSYS_WINDOW_API34),
            (36, DUMPSYS_WINDOW_API36),
        ]
    }

    #[test]
    fn failure_marker_shown_as_returned() {
        assert_eq!(
            dump_result("aemu-ui-fail:ERROR: could not get idle state.\n"),
            Err("ERROR: could not get idle state.".into())
        );
        assert_eq!(
            dump_result(UIAUTOMATOR_FAIL_IDLE),
            Err("ERROR: could not get idle state.".into())
        );
        // Several lines are kept as they came.
        assert_eq!(
            dump_result(
                "aemu-ui-fail:Killed\nnull root node returned by UiTestAutomationBridge.\n"
            ),
            Err("Killed\nnull root node returned by UiTestAutomationBridge.".into())
        );
        // An empty failure is still a failure.
        assert_eq!(dump_result("aemu-ui-fail:\n"), Err(String::new()));
        assert_eq!(
            dump_result(UIAUTOMATOR_DUMP_LOGIN),
            Ok(UIAUTOMATOR_DUMP_LOGIN)
        );
        // The marker counts only at the start: the XML may hold it as text.
        let xml = r#"<hierarchy><node text="aemu-ui-fail:x" /></hierarchy>"#;
        assert_eq!(dump_result(xml), Ok(xml));
    }

    #[test]
    fn secure_and_overlay_tokens_per_api() {
        for (api, fixture) in fixtures() {
            let w = parse_windows(fixture);
            assert!(w.iter().any(|f| f.secure == Some(true)), "api {api}");
        }
        // API 30 names the overlay `APPLICATION_OVERLAY`, API 34's fixture
        // its full name; both count.
        for fixture in [DUMPSYS_WINDOW_API30, DUMPSYS_WINDOW_API34] {
            let w = parse_windows(fixture);
            assert!(w.iter().any(|f| f.overlay == Some(true)), "{w:?}");
        }
        let w = parse_windows(DUMPSYS_WINDOW_API30);
        assert_eq!(
            w,
            vec![
                WindowFacts {
                    package: Some("com.android.inputmethod.latin".into()),
                    secure: Some(false),
                    overlay: Some(false),
                },
                WindowFacts {
                    package: Some("com.example.overlay".into()),
                    secure: Some(false),
                    overlay: Some(true),
                },
                WindowFacts {
                    package: Some("com.example.bank".into()),
                    secure: Some(true),
                    overlay: Some(false),
                },
                WindowFacts {
                    package: None,
                    secure: None,
                    overlay: None,
                },
            ]
        );
    }

    #[test]
    fn flags_zero_is_not_secure_and_numeric_forms_count() {
        // API 36's wallpaper has flags 0: no `fl=` line, its attributes
        // closed: not secure (read, not guessed).
        let w = parse_windows(DUMPSYS_WINDOW_API36);
        assert_eq!(w.len(), 3);
        assert_eq!(w[0].secure, Some(false));
        assert_eq!(w[0].overlay, Some(false));
        assert_eq!(w[1].package.as_deref(), Some("com.example.wallet"));
        assert_eq!(w[1].secure, Some(true));
        // Flags and type as numbers.
        let numeric = "  Window #0 Window{1 u0 x}:
    mOwnerUid=1 package=com.a appop=NONE
    mAttrs={(0,0)(fillxfill) ty=2038
      fl=#2000}
  Window #1 Window{2 u0 y}:
    mOwnerUid=1 package=com.b appop=NONE
    mAttrs={(0,0)(fillxfill) ty=1
      fl=#100}
";
        let w = parse_windows(numeric);
        assert_eq!(
            (w[0].secure, w[0].overlay, w[1].secure, w[1].overlay),
            (Some(true), Some(true), Some(false), Some(false))
        );
    }

    #[test]
    fn unparsable_block_unknown_not_guessed() {
        // No attributes at all: every fact is unknown.
        let w = parse_windows("  Window #0 Window{1 u0 x}:\n    garbage\n");
        assert_eq!(
            w,
            vec![WindowFacts {
                package: None,
                secure: None,
                overlay: None
            }]
        );
        // Attributes that never close (cut output): no `fl=` line seen, so
        // secure is unknown, not "no".
        let cut = "  Window #0 Window{1 u0 x}:
    mOwnerUid=1 package=com.a appop=NONE
    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION
";
        let w = parse_windows(cut);
        assert_eq!(w[0].secure, None);
        assert_eq!(w[0].overlay, Some(false));
        assert_eq!(w[0].package.as_deref(), Some("com.a"));
        // A package that isn't a package name is unknown.
        let odd = "  Window #0 Window{1 u0 x}:\n    package=$(reboot) ty=X\n";
        assert_eq!(parse_windows(odd)[0].package, None);
        // A skipped (too long) line in the block makes absence unreadable.
        let long = format!(
            "  Window #0 Window{{1 u0 x}}:\n    mAttrs={{(0,0) ty=BASE_APPLICATION {}\n      pfl=X}}\n",
            "a".repeat(MAX_WINDOW_LINE)
        );
        assert_eq!(parse_windows(&long)[0].secure, None);
        // An empty or headerless output has no windows.
        assert!(parse_windows("").is_empty());
        assert!(parse_windows("Can't find service: window\n").is_empty());
    }

    #[test]
    fn secure_only_from_the_flags_line() {
        // `SECURE` elsewhere (a title, the private flags) is not FLAG_SECURE.
        let text = "  Window #0 Window{1 u0 SECURE}:
    mOwnerUid=1 package=com.a appop=NONE
    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION
      fl=LAYOUT_IN_SCREEN SECURE_WINDOW_X
      pfl=SECURE}
";
        assert_eq!(parse_windows(text)[0].secure, Some(false));
    }

    #[test]
    fn windows_capped() {
        let mut text = String::new();
        for i in 0..(MAX_WINDOWS + 10) {
            text.push_str(&format!(
                "  Window #{i} Window{{1 u0 x}}:\n    package=com.a ty=X\n"
            ));
        }
        assert_eq!(parse_windows(&text).len(), MAX_WINDOWS);
    }

    #[test]
    fn file_removed_in_same_line() {
        let argv = ui_dump_argv("0123abcd0123abcd").expect("hex");
        let path = "/data/local/tmp/aemu-ui-0123abcd0123abcd.xml";
        assert_eq!(argv, vec!["sh", "-c", UI_DUMP_SH, "aemu-ui", path]);
        // One device line: the dump, the cat and the rm of the same file.
        let line = crate::device_line(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(line.contains("uiautomator dump \"$1\""), "{line}");
        assert!(line.contains("cat \"$1\"; rm -f \"$1\""), "{line}");
        // The failure path removes it too.
        assert!(
            UI_DUMP_SH
                .lines()
                .next()
                .is_some_and(|l| l.contains("rm -f \"$1\""))
        );
        // Only our own hex makes a file name.
        for bad in ["", "../x", "ABCD", "0123 4", &"a".repeat(65), "x;rm"] {
            assert!(ui_dump_argv(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn missing_file_after_zero_exit_gives_marker() {
        let lines: Vec<&str> = UI_DUMP_SH.lines().collect();
        assert_eq!(lines.len(), 3, "{UI_DUMP_SH}");
        assert_eq!(
            lines[1],
            r#"[ -f "$1" ] || { echo "aemu-ui-fail:$out"; exit 0; }"#
        );
        // The check comes before the cat.
        assert!(lines[2].starts_with("cat \"$1\""));
    }

    /// Runs the script in the host's `sh` with a fake `uiautomator`
    /// (`body`), the way the device runs it.
    #[cfg(unix)]
    fn run_script(body: &str) -> (String, bool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("uiautomator");
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).expect("write");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let file = dir.path().join("aemu-ui-ab.xml");
        let path = format!("{}:/usr/bin:/bin", dir.path().display());
        let out = std::process::Command::new("sh")
            .args(["-c", UI_DUMP_SH, "aemu-ui"])
            .arg(&file)
            .env("PATH", path)
            .output()
            .expect("sh");
        (
            String::from_utf8_lossy(&out.stdout).into_owned(),
            file.exists(),
        )
    }

    #[cfg(unix)]
    #[test]
    fn the_script_prints_the_file_or_the_marker_and_leaves_nothing() {
        // Success: the XML only, and the file is gone.
        let (out, left) =
            run_script(r#"printf '<hierarchy/>' > "$2"; echo "UI hierchary dumped to: $2""#);
        assert_eq!((out.as_str(), left), ("<hierarchy/>", false));
        // A failure exit: the marker with what it said, the file gone.
        let (out, left) =
            run_script(r#"printf 'half' > "$2"; echo "ERROR: could not get idle state."; exit 1"#);
        assert_eq!(
            (dump_result(&out), left),
            (Err("ERROR: could not get idle state.".into()), false)
        );
        // Exit 0 without a file: the marker too.
        let (out, left) =
            run_script(r#"echo "null root node returned by UiTestAutomationBridge.""#);
        assert_eq!(
            (dump_result(&out), left),
            (
                Err("null root node returned by UiTestAutomationBridge.".into()),
                false
            )
        );
    }

    #[test]
    fn dumpsys_argv_is_fixed() {
        assert_eq!(DUMPSYS_WINDOWS_ARGV, ["dumpsys", "window", "windows"]);
    }

    #[test]
    fn window_facts_debug_shows_lengths_only() {
        let f = WindowFacts {
            package: Some("com.example.secretname".into()),
            secure: Some(true),
            overlay: None,
        };
        let d = format!("{f:?}");
        assert!(!d.contains("secretname"), "{d}");
    }

    #[test]
    fn ui_xml_and_dumpsys_mutations_never_panic() {
        // Seeded, so a failure repeats.
        let mut seed: u64 = 0x5eed_7a5c_0025_0001;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let bases: Vec<&[u8]> = fixtures()
            .iter()
            .map(|(_, f)| f.as_bytes())
            .chain([
                UIAUTOMATOR_DUMP_LOGIN.as_bytes(),
                UIAUTOMATOR_FAIL_IDLE.as_bytes(),
            ])
            .collect();
        for base in &bases {
            // Every truncation.
            for cut in 0..=base.len() {
                let text = String::from_utf8_lossy(&base[..cut]);
                let w = parse_windows(&text);
                assert!(w.len() <= MAX_WINDOWS);
                let _ = dump_result(&text);
            }
            // Random byte changes, insertions and deletions.
            for _ in 0..400 {
                let mut b = base.to_vec();
                for _ in 0..(1 + next() % 8) {
                    let at = (next() as usize) % (b.len() + 1);
                    match next() % 3 {
                        0 if at < b.len() => b[at] = next() as u8,
                        1 => b.insert(at, b"\n= {}#SECURE\x00\xff"[(next() % 13) as usize]),
                        _ if at < b.len() => {
                            b.remove(at);
                        }
                        _ => {}
                    }
                }
                let text = String::from_utf8_lossy(&b);
                let _ = parse_windows(&text);
                let _ = dump_result(&text);
            }
        }
        // Random text.
        for _ in 0..200 {
            let n = (next() % 4096) as usize;
            let b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            let _ = parse_windows(&String::from_utf8_lossy(&b));
        }
    }
}
