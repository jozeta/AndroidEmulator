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
pub const MAX_WINDOW_LINES: usize = 200_000;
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

/// The whole window list as read: the windows, and whether it can be
/// trusted at all.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct WindowList {
    /// One entry per window read, in the order listed (at most
    /// [`MAX_WINDOWS`]); every fact `None` unless [`WindowList::trusted`].
    pub windows: Vec<WindowFacts>,
    /// The list's structure is broken in a way only text inside it (an
    /// app's window title) can cause: no fact of it is trusted.
    pub tampered: bool,
    /// Window headers past [`MAX_WINDOWS`], counted, not read.
    pub left_out: usize,
    /// The output had more than [`MAX_WINDOW_LINES`] lines; the rest wasn't read.
    pub cut: bool,
}

impl WindowList {
    /// Whether the list's facts can be trusted: read to its end, within
    /// every cap, and not altered.
    pub fn trusted(&self) -> bool {
        !self.tampered && !self.cut && self.left_out == 0
    }
}

impl fmt::Debug for WindowList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowList")
            .field("windows", &self.windows.len())
            .field("tampered", &self.tampered)
            .field("left_out", &self.left_out)
            .field("cut", &self.cut)
            .finish()
    }
}

/// One block being read.
#[derive(Default)]
struct Block {
    /// The header's indentation: a line indented no deeper ends the block.
    indent: usize,
    /// Kept (not past [`MAX_WINDOWS`]).
    kept: bool,
    facts: WindowFacts,
    /// The framework's own lines were seen: `mOwnerUid=` and `mAttrs={`.
    owner_seen: bool,
    attrs_seen: bool,
    /// Inside the `mAttrs={…}` span, and whether its closing `}` came.
    attrs_open: bool,
    attrs_closed: bool,
    /// A `fl=` line was read in the span.
    flags_seen: bool,
    /// A line of the block was skipped (too long).
    skipped: bool,
    /// `mOwnerUid=` or `mAttrs=` came twice: forged lines.
    repeated: bool,
}

/// Whether a `fl=` line's tokens hold `FLAG_SECURE`, by name or number.
fn flags_secure(rest: &str) -> bool {
    rest.split_whitespace()
        .take_while(|t| !t.contains('='))
        .any(|t| {
            let t = t.trim_end_matches('}');
            t == "SECURE"
                || t.strip_prefix('#').is_some_and(|hex| {
                    u32::from_str_radix(hex, 16).is_ok_and(|v| v & FLAG_SECURE != 0)
                })
        })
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

    /// One line of the block. Each fact comes only from the framework's
    /// own line for it: the package from `mOwnerUid=`, the type and flags
    /// from the `mAttrs={…}` span.
    fn line(&mut self, line: &str) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("mOwnerUid=") {
            if self.owner_seen {
                self.repeated = true;
            }
            self.owner_seen = true;
            if let Some(p) = trimmed
                .split_whitespace()
                .find_map(|t| t.strip_prefix("package="))
            {
                self.facts.package = valid_package_name(p).then(|| p.to_owned());
            }
        }
        if trimmed.starts_with("mAttrs=") {
            if self.attrs_seen {
                self.repeated = true;
            }
            self.attrs_seen = true;
            self.attrs_open = true;
        }
        if !self.attrs_open || self.attrs_closed {
            return;
        }
        if let Some(rest) = trimmed.strip_prefix("fl=") {
            self.flags_seen = true;
            let secure = flags_secure(rest);
            // Several `fl=` lines: any one with SECURE counts.
            self.facts.secure = Some(self.facts.secure == Some(true) || secure);
        }
        for token in trimmed.split_whitespace() {
            if let Some(ty) = token.strip_prefix("ty=") {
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
        if trimmed.ends_with('}') {
            self.attrs_closed = true;
        }
    }
}

/// The index of a window block's header `Window #<n> Window{…}:`.
fn header_index(trimmed: &str) -> Option<usize> {
    let (n, rest) = trimmed.strip_prefix("Window #")?.split_once(' ')?;
    let ok = !n.is_empty()
        && n.len() <= 9
        && n.bytes().all(|b| b.is_ascii_digit())
        && rest.starts_with("Window{")
        && rest.ends_with("}:");
    if ok { n.parse().ok() } else { None }
}

/// The list being read.
#[derive(Default)]
struct ListReader {
    list: WindowList,
    block: Option<Block>,
    /// The first header's indentation: every header must have it.
    header_indent: Option<usize>,
    /// The index the next header must have.
    next_index: usize,
    /// A non-header line at header indent ended the list.
    ended: bool,
}

/// The lines the framework prints in every window block, which only a
/// block holds: one outside a block was moved there by a title.
const FRAMEWORK_LINES: [&str; 3] = ["mOwnerUid=", "mAttrs=", "mDisplayId="];

impl ListReader {
    fn close_block(&mut self) {
        if let Some(b) = self.block.take() {
            // The framework prints exactly one owner line and one
            // attribute span per window; a title can add lines, never
            // remove the real ones.
            if b.repeated || !b.owner_seen || !b.attrs_seen {
                self.list.tampered = true;
            }
            if b.kept {
                self.list.windows.push(b.finish());
            }
        }
    }

    fn header(&mut self, trimmed: &str, indent: usize) {
        let index = header_index(trimmed.trim_end());
        let indent_ok = *self.header_indent.get_or_insert(indent) == indent;
        // Text inside a title can add or reshape headers, never without
        // breaking one of these: the shape, the indent, the running index
        // from 0, or the list's end.
        if index != Some(self.next_index) || !indent_ok || self.ended {
            self.list.tampered = true;
        }
        self.next_index = index.map_or(self.next_index + 1, |n| n.saturating_add(1));
        self.close_block();
        let kept = self.list.windows.len() < MAX_WINDOWS;
        if !kept {
            self.list.left_out += 1;
        }
        self.block = Some(Block {
            indent,
            kept,
            ..Block::default()
        });
    }

    fn line(&mut self, line: &str) {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if trimmed.starts_with("Window #") {
            self.header(trimmed, indent);
            return;
        }
        if line.len() >= MAX_WINDOW_LINE {
            if let Some(b) = self.block.as_mut() {
                b.skipped = true;
            }
            return;
        }
        if trimmed.is_empty() {
            return;
        }
        let ends = self.block.as_ref().is_some_and(|b| indent <= b.indent);
        if ends {
            self.close_block();
            self.ended = true;
        }
        match self.block.as_mut() {
            Some(b) => b.line(line),
            // Before the first header or after the list's end: every line
            // is checked, not only the first (a title can end in several
            // lines at header indent).
            None => {
                if FRAMEWORK_LINES.iter().any(|f| trimmed.starts_with(f)) {
                    self.list.tampered = true;
                }
            }
        }
    }
}

/// Reads `dumpsys window windows` (D14.3): one [`WindowFacts`] per
/// `Window #<n>` block, in the order listed. Any window's title is app text
/// that can hold line breaks, so the list's structure is checked (headers
/// of one shape at one indent, indexes from 0 without gaps or repeats, no
/// header after the list's end, exactly one owner line and one attribute
/// span per block, no framework line outside a block); when any check fails
/// the whole list is `tampered` and every fact is unknown. A list cut by a
/// cap (lines or windows) is not trusted either: the cut is what would keep
/// forged lines away from those checks. A fact the block doesn't give is
/// `None`.
pub fn read_window_list(dumpsys: &str) -> WindowList {
    read_list(dumpsys, false)
}

/// [`read_window_list`] for output the byte cap cut ([`MAX_DUMPSYS_BYTES`]):
/// its last line may be partial and its last block unfinished, so that
/// block isn't checked; the caller says the list was cut and trusts none
/// of it.
pub fn read_cut_window_list(dumpsys: &str) -> WindowList {
    let text = match dumpsys.rfind('\n') {
        Some(end) => dumpsys.get(..end).unwrap_or_default(),
        None => "",
    };
    read_list(text, true)
}

fn read_list(dumpsys: &str, bytes_cut: bool) -> WindowList {
    let mut r = ListReader::default();
    let mut lines = dumpsys.lines();
    for line in lines.by_ref().take(MAX_WINDOW_LINES) {
        r.line(line);
    }
    r.list.cut = lines.next().is_some();
    if r.list.cut || bytes_cut {
        // The last block's end wasn't read: no structure check on it (the
        // list is untrusted anyway).
        if let Some(b) = r.block.take()
            && b.kept
        {
            r.list.windows.push(b.finish());
        }
    } else {
        r.close_block();
    }
    if !r.list.trusted() || bytes_cut {
        for w in &mut r.list.windows {
            *w = WindowFacts::default();
        }
    }
    r.list
}

/// [`read_window_list`]'s windows.
pub fn parse_windows(dumpsys: &str) -> Vec<WindowFacts> {
    read_window_list(dumpsys).windows
}

/// The device words that list the apps the user allowed to draw over
/// other apps (`SYSTEM_ALERT_WINDOW` in mode allow): package names an app
/// can't write into, a cross-check of the window list's overlays.
pub const OVERLAY_APPOPS_ARGV: [&str; 5] =
    ["cmd", "appops", "query-op", "SYSTEM_ALERT_WINDOW", "allow"];
/// The most `appops` output read.
pub const MAX_APPOPS_BYTES: usize = 256 * 1024;
/// Packages kept from it.
pub const MAX_OVERLAY_APPS: usize = 1_000;

/// The packages `appops query-op` printed, one per line ("No operations.":
/// none); `None` for no answer at all (su refused, the command didn't run)
/// or any other line (an error, a release without the command): unknown,
/// never a guess.
pub fn parse_overlay_apps(out: &str) -> Option<Vec<String>> {
    let mut apps = Vec::new();
    let mut answered = false;
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        answered = true;
        if line == "No operations." {
            continue;
        }
        if !valid_package_name(line) {
            return None;
        }
        if apps.len() < MAX_OVERLAY_APPS && !apps.iter().any(|a| a == line) {
            apps.push(line.to_owned());
        }
    }
    answered.then_some(apps)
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
        // No owner line or attributes at all: the framework always prints
        // them, so the list is altered and every fact is unknown.
        let list = read_window_list("  Window #0 Window{1 u0 x}:\n    garbage\n");
        assert!(list.tampered);
        assert_eq!(
            list.windows,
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
        let odd = "  Window #0 Window{1 u0 x}:
    mOwnerUid=1 package=$(reboot) appop=NONE
    mAttrs={(0,0) ty=X}
";
        let list = read_window_list(odd);
        assert!(!list.tampered);
        assert_eq!(list.windows[0].package, None);
        // A skipped (too long) line in the block makes absence unreadable.
        let long = format!(
            "  Window #0 Window{{1 u0 x}}:\n    mOwnerUid=1 package=com.a appop=NONE\n    mAttrs={{(0,0) ty=BASE_APPLICATION\n      fl=X {}\n      pfl=X}}\n",
            "a".repeat(MAX_WINDOW_LINE)
        );
        let list = read_window_list(&long);
        assert!(!list.tampered);
        assert_eq!(list.windows[0].secure, None);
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
            text.push_str(&block(i, "x", "com.a", "BASE_APPLICATION", "SECURE"));
        }
        assert_eq!(parse_windows(&text).len(), MAX_WINDOWS);
        // The ones past the cap are counted, never dropped silently, and a
        // list cut short is not trusted: every fact unknown.
        let list = read_window_list(&text);
        assert_eq!((list.windows.len(), list.left_out), (MAX_WINDOWS, 10));
        assert!(!list.tampered && !list.cut);
        assert!(!list.trusted());
        assert!(list.windows.iter().all(|w| *w == WindowFacts::default()));
    }

    // ---- Fix round 2: a cut list and lines outside a block --------------

    #[test]
    fn forged_block_then_blank_lines_to_the_line_cap_is_not_trusted() {
        // The reviewer's title, padded with blank lines up to the line cap:
        // no repeat or index check is reached, so the cut itself must
        // untrust the list.
        let pad = "\n".repeat(MAX_WINDOW_LINES);
        for title in [
            format!("{FORGED_TITLE}{pad}"),
            // A forged bare `#2` header after a forged block: resetting only
            // the last window would leave the forged `#1` standing.
            format!(
                "x}}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={{(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}}
  Window #2 Window{{f u0 y}}:{pad}"
            ),
        ] {
            let list = read_window_list(&with_overlay_at(1, &title, 2));
            assert!(list.cut, "the line cap was hit");
            assert!(!list.trusted());
            assert!(
                list.windows.iter().all(|w| *w == WindowFacts::default()),
                "{:?}",
                list.windows
            );
        }
    }

    #[test]
    fn a_byte_cut_list_is_untrusted_but_not_called_altered() {
        // An honest list cut mid-block (and mid-line) by the byte cap.
        let full = with_overlay_at(1, "t", 2);
        let cut_at = full
            .find("      fl=SPLIT_TOUCH\n      pfl")
            .expect("a victim's flags")
            + 9;
        let list = read_cut_window_list(full.get(..cut_at).expect("ascii"));
        assert!(!list.tampered, "a cut isn't tampering");
        assert!(!list.windows.is_empty());
        assert!(list.windows.iter().all(|w| *w == WindowFacts::default()));
        // Forged lines in it are still caught.
        let forged = with_overlay_at(1, FORGED_TITLE, 2);
        assert!(read_cut_window_list(&forged[..forged.len() - 3]).tampered);
        assert!(read_cut_window_list("").windows.is_empty());
    }

    #[test]
    fn header_indent_lines_ending_a_title_are_caught() {
        // `  z` ends the block and `  q` (also at header indent) used to
        // clear the one-line check; the real lines then fell outside any
        // block. On the last window and mid-list.
        let title = "x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}
  z
  q
  r";
        for after in [0, 2] {
            let list = read_window_list(&with_overlay_at(1, title, after));
            assert!(list.tampered, "after {after}");
            assert!(list.windows.iter().all(|w| *w == WindowFacts::default()));
        }
    }

    #[test]
    fn framework_lines_outside_a_block_are_tampered() {
        for line in [
            "    mOwnerUid=10150 package=com.evil appop=NONE",
            "    mAttrs={(0,0) ty=APPLICATION_OVERLAY}",
            "    mDisplayId=0 rootTaskId=1",
            "mOwnerUid=1 package=com.evil appop=NONE",
        ] {
            // After the list, and before its first header.
            let after = format!("{}  mX=1\n{line}\n", with_overlay_at(1, "t", 1));
            assert!(read_window_list(&after).tampered, "{line}");
            let before = format!("{line}\n{}", with_overlay_at(1, "t", 1));
            assert!(read_window_list(&before).tampered, "{line}");
        }
    }

    #[test]
    fn a_block_needs_one_owner_line_and_one_attrs_span() {
        let good = with_overlay_at(1, "t", 1);
        assert!(!read_window_list(&good).tampered);
        let no_owner = good.replace(
            "    mOwnerUid=10002 showForAllUsers=false package=com.victim appop=NONE\n",
            "",
        );
        assert_ne!(no_owner, good);
        assert!(read_window_list(&no_owner).tampered);
        let no_attrs = good.replace(
            "    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION",
            "    xAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION",
        );
        assert!(read_window_list(&no_attrs).tampered);
    }

    // ---- Fix round 1, I1: a window title that forges the list ----------

    /// One honest block: header `#n`, then the owner and attribute lines.
    fn block(n: usize, title: &str, package: &str, ty: &str, flags: &str) -> String {
        format!(
            "  Window #{n} Window{{a{n} u0 {title}}}:
    mDisplayId=0 rootTaskId=1 mSession=Session{{1 2:u0a1}} mClient=android.os.BinderProxy@1
    mOwnerUid=10{n:03} showForAllUsers=false package={package} appop=NONE
    mAttrs={{(0,0)(fillxfill) ty={ty} fmt=TRANSPARENT
      fl={flags}
      pfl=USE_BLAST}}
    Requested w=1080 h=2400 mLayoutSeq=1
"
        )
    }

    const TAIL: &str = "  mGlobalConfiguration={1.0 ?mcc0mnc [en_US]}\n  mHasPermanentDpad=false\n";

    /// The reviewer's title: it ends its own header, forges an owner and
    /// attribute lines naming systemui and SECURE, then a line at header
    /// indent ends the block, so the app's real lines fall outside it.
    const FORGED_TITLE: &str = "x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}
  z";

    fn with_overlay_at(n_before: usize, title: &str, after: usize) -> String {
        let mut text = String::from("WINDOW MANAGER WINDOWS (dumpsys window windows)\n");
        for n in 0..n_before {
            text.push_str(&block(
                n,
                "com.a/.Main",
                "com.a",
                "BASE_APPLICATION",
                "SPLIT_TOUCH",
            ));
        }
        text.push_str(&block(
            n_before,
            title,
            "com.evil.overlay",
            "APPLICATION_OVERLAY",
            "NOT_FOCUSABLE",
        ));
        for n in (n_before + 1)..(n_before + 1 + after) {
            text.push_str(&block(
                n,
                "com.victim/.Login",
                "com.victim",
                "BASE_APPLICATION",
                "SPLIT_TOUCH",
            ));
        }
        text.push_str(TAIL);
        text
    }

    #[test]
    fn honest_list_is_not_tampered() {
        for (api, f) in fixtures() {
            let list = read_window_list(f);
            assert!(!list.tampered, "api {api}");
            assert_eq!((list.left_out, list.cut), (0, false), "api {api}");
        }
        let list = read_window_list(&with_overlay_at(1, "com.evil.overlay", 2));
        assert!(!list.tampered);
        assert_eq!(list.windows.len(), 4);
        assert_eq!(list.windows[1].overlay, Some(true));
        assert_eq!(list.windows[1].package.as_deref(), Some("com.evil.overlay"));
    }

    #[test]
    fn forged_systemui_block_marks_the_list_tampered() {
        // The overlay among other windows, and as the last window.
        for after in [2, 0] {
            let text = with_overlay_at(1, FORGED_TITLE, after);
            let list = read_window_list(&text);
            assert!(list.tampered, "after {after}");
            // Every fact Unknown, never a mix.
            assert!(
                list.windows.iter().all(|w| *w == WindowFacts::default()),
                "{:?}",
                list.windows
            );
            assert!(
                !parse_windows(&text)
                    .iter()
                    .any(|w| w.package.as_deref() == Some("com.android.systemui")),
            );
        }
    }

    #[test]
    fn six_hundred_forged_headers_mark_the_list_tampered() {
        // The title forges headers #2 to #601: the real #2 repeats an index,
        // even though it comes after the window cap.
        let mut title = String::from("x}:");
        for n in 2..602 {
            title.push_str(&format!("\n  Window #{n} Window{{f u0 com.victim/.Login"));
            title.push_str("}:\n    mOwnerUid=1 package=com.victim appop=NONE\n    mAttrs={(0,0) ty=BASE_APPLICATION\n      fl=SECURE}");
        }
        title.push_str("\n  Window #602 Window{f u0 y");
        let text = with_overlay_at(1, &title, 3);
        let list = read_window_list(&text);
        assert!(list.tampered);
        assert!(list.left_out > 0, "the cut is said: {}", list.left_out);
        assert!(list.windows.iter().all(|w| *w == WindowFacts::default()));
    }

    #[test]
    fn repeated_owner_or_attrs_in_a_block_is_tampered() {
        // The forged lines come first, the real ones after: one block with
        // two `mAttrs` (or two `mOwnerUid`).
        let title = "x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}";
        let list = read_window_list(&with_overlay_at(1, title, 2));
        assert!(list.tampered);
        let attrs_only = "x}:
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}";
        assert!(read_window_list(&with_overlay_at(0, attrs_only, 1)).tampered);
    }

    #[test]
    fn header_shape_index_and_place_checked() {
        let good = with_overlay_at(1, "t", 1);
        // A malformed `Window #` line.
        let bad = good.replace(
            "  Window #2 Window{a2 u0 com.victim/.Login}:",
            "  Window #2 nope",
        );
        assert!(read_window_list(&bad).tampered);
        // A header at another indent.
        let bad = good.replace("  Window #2 ", "      Window #2 ");
        assert!(read_window_list(&bad).tampered);
        // An index gap, or a list that doesn't start at 0.
        assert!(read_window_list(&good.replace("Window #2 ", "Window #3 ")).tampered);
        assert!(read_window_list(&good.replace("Window #0 ", "Window #5 ")).tampered);
        // A header after the list ended.
        let late = format!(
            "{good}  Window #3 Window{{x u0 y}}:\n    mOwnerUid=1 package=com.b appop=NONE\n"
        );
        assert!(read_window_list(&late).tampered);
    }

    #[test]
    fn facts_only_from_their_own_lines() {
        let text = "  Window #0 Window{1 u0 x}:
    mDisplayId=0 package=com.fake ty=APPLICATION_OVERLAY
    mOwnerUid=1 package=com.real appop=NONE
    something ty=APPLICATION_OVERLAY TYPE_APPLICATION_OVERLAY
    fl=SECURE
    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION
      fl=SPLIT_TOUCH}
    after fl=SECURE ty=APPLICATION_OVERLAY
";
        let w = parse_windows(text);
        assert_eq!(
            w,
            vec![WindowFacts {
                package: Some("com.real".into()),
                secure: Some(false),
                overlay: Some(false),
            }]
        );
    }

    #[test]
    fn last_window_title_can_only_append_whole_blocks() {
        // Known limit: on the last window a title can append whole
        // well-formed blocks (next index, its own header end) that no
        // structural check can tell apart. It can't drop or move the real
        // lines: the framework prints them after the title, a framework
        // line outside a block is tampering, and every block needs exactly
        // one of each, so they land in the last appended block, under the
        // app's own (forged) header. The overlay stays an overlay, named.
        // Mid-list the index check catches the same.
        let title = "x}:
    mOwnerUid=10099 package=com.android.systemui appop=NONE
    mAttrs={(0,0)(fillxfill) ty=STATUS_BAR
      fl=SECURE}
  Window #2 Window{f u0 y";
        let list = read_window_list(&with_overlay_at(1, title, 0));
        assert!(!list.tampered);
        assert_eq!(list.windows.len(), 3);
        assert_eq!(
            list.windows[2],
            WindowFacts {
                package: Some("com.evil.overlay".into()),
                secure: Some(false),
                overlay: Some(true),
            }
        );
    }

    #[test]
    fn line_cap_is_said() {
        let mut text = String::from("  Window #0 Window{1 u0 x}:\n");
        for _ in 0..(MAX_WINDOW_LINES + 5) {
            text.push_str("    x\n");
        }
        assert!(read_window_list(&text).cut);
    }

    #[test]
    fn overlay_apps_from_appops() {
        assert_eq!(
            OVERLAY_APPOPS_ARGV,
            ["cmd", "appops", "query-op", "SYSTEM_ALERT_WINDOW", "allow"]
        );
        assert_eq!(
            parse_overlay_apps("com.evil.overlay\ncom.example.bubble\n"),
            Some(vec![
                "com.evil.overlay".to_owned(),
                "com.example.bubble".to_owned()
            ])
        );
        assert_eq!(parse_overlay_apps("No operations.\n"), Some(vec![]));
        assert_eq!(parse_overlay_apps(""), None);
        // Anything that isn't a package list is unknown, not a guess.
        assert_eq!(parse_overlay_apps("Unknown command: query-op\n"), None);
        assert_eq!(parse_overlay_apps("com.a\n$(reboot)\n"), None);
        // Capped.
        let many: String = (0..MAX_OVERLAY_APPS + 10)
            .map(|i| format!("com.a{i}\n"))
            .collect();
        assert_eq!(
            parse_overlay_apps(&many).map(|v| v.len()),
            Some(MAX_OVERLAY_APPS)
        );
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
                let _ = parse_overlay_apps(&text);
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
