//! Find in the Files tab: files changed in the last minutes, and a search of
//! a folder for secrets. The device's `grep` only pre-filters (its rules are
//! case-insensitive and look at whole lines); every hit is checked again here
//! with the exact rules, and what a secret looks like is shown only in the
//! finding's excerpt, never in a notice, an error or a log.
//!
//! The device script frames its output per file (`NUL path NUL rows`), so a
//! file name can't forge another file's hit: no path is ever read out of
//! free text, and no text of the device's own errors is shown.

use super::access::DataAccess;
use super::files::{bad_path, fresh_marker, list_failure_next, name_for_text, read_marked};
use super::{ToolUpdate, target};
use crate::secrets;
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, MAX_RECENT_MINUTES, validate_remote_path};
use aemu_sdk::UserError;

/// Most findings of one search.
pub const MAX_FINDINGS: usize = 2000;
/// Most findings of one file.
const MAX_PER_FILE: usize = 50;
/// Longest excerpt, in characters.
const EXCERPT_CHARS: usize = 120;
/// The rule of a finding the host can't confirm: its line is longer than
/// the part the host rules read, and the device's rules matched. Its
/// excerpt is the start of the line.
pub const LIKELY_RULE: &str = "likely";

/// One line of a file that looks like a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretFinding {
    /// The file's device path, exactly as the device named it. Never draw it
    /// as it is.
    pub path: String,
    /// Whether `path` is safe to open: an absolute path of plain characters
    /// (a name with control characters or invalid UTF-8 is not).
    pub openable: bool,
    /// The line number in the file, from 1.
    pub line: u32,
    /// The id of the rule that matched (one of `SECRET_RULES`), or
    /// [`LIKELY_RULE`].
    pub rule: &'static str,
    /// The line cut to 120 characters around the first hit (the start of the
    /// line for a likely one), as plain text. This is the secret in its
    /// context: it is shown only in the findings list.
    pub excerpt: String,
}

impl std::fmt::Debug for SecretFinding {
    /// Never prints the excerpt: a `{:?}` of an update must not leak a secret
    /// into a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFinding")
            .field("path", &self.path)
            .field("openable", &self.openable)
            .field("line", &self.line)
            .field("rule", &self.rule)
            .field(
                "excerpt",
                &format_args!("<{} chars>", self.excerpt.chars().count()),
            )
            .finish()
    }
}

/// Whether `dir` is a place a search never starts in: the root, `/proc`,
/// `/sys` and `/dev` (and below). The device script checks the resolved
/// folder again, so a link can't lead there.
pub fn search_root_refused(dir: &str) -> bool {
    match dir.split('/').find(|p| !p.is_empty()) {
        None => true,
        Some(first) => matches!(first, "proc" | "sys" | "dev"),
    }
}

/// The findings in the output of the search script (`NUL path NUL` and the
/// file's `line:text` rows, per file), at most [`MAX_FINDINGS`]. Every row is
/// checked again with the host rules; rows they refuse are dropped.
pub fn parse_grep_hits(out: &[u8]) -> Vec<SecretFinding> {
    parse_hits(out).0
}

/// [`parse_grep_hits`], and whether more findings were left out.
fn parse_hits(out: &[u8]) -> (Vec<SecretFinding>, bool) {
    let mut found = Vec::new();
    let mut more = false;
    let mut parts = out.split(|b| *b == 0);
    // What comes before the first frame is not a file's.
    parts.next();
    while let (Some(path), Some(body)) = (parts.next(), parts.next()) {
        let path = String::from_utf8_lossy(path).into_owned();
        if !path.starts_with('/') || path.len() > 4096 {
            continue;
        }
        let openable = validate_remote_path(&path).is_ok()
            && !path.chars().any(|c| c.is_control() || c == '\u{fffd}');
        let mut in_file = 0;
        for row in body.split(|b| *b == b'\n') {
            let Some((number, text)) = split_row(row) else {
                continue;
            };
            let Some((rule, excerpt)) = confirm(&text) else {
                continue;
            };
            if in_file == MAX_PER_FILE || found.len() == MAX_FINDINGS {
                more = true;
                break;
            }
            in_file += 1;
            found.push(SecretFinding {
                path: path.clone(),
                openable,
                line: number,
                rule,
                excerpt,
            });
        }
    }
    (found, more)
}

/// One `line:text` row of grep's output.
fn split_row(row: &[u8]) -> Option<(u32, String)> {
    let colon = row.iter().position(|b| *b == b':')?;
    let digits = &row[..colon];
    if digits.is_empty() || digits.len() > 9 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number: u32 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let text = String::from_utf8_lossy(&row[colon + 1..]);
    let text = text.strip_suffix('\r').unwrap_or(&text).to_owned();
    (number > 0).then_some((number, text))
}

/// The rule and excerpt for one row of the device's `grep`, or `None` when
/// the host rules don't confirm it. A line longer than the part of it the host
/// rules read is "likely" instead: the device matched, and the host can't tell.
fn confirm(text: &str) -> Option<(&'static str, String)> {
    match secrets::scan(text).first() {
        Some(hit) => Some((hit.rule, excerpt(text, hit.start))),
        None if text.len() > secrets::SCAN_LIMIT => Some((LIKELY_RULE, excerpt(text, 0))),
        None => None,
    }
}

/// Characters shown before the hit in an excerpt.
const EXCERPT_LEAD: usize = 40;

/// `text` cut to [`EXCERPT_CHARS`] characters from a little before byte `at`,
/// with `…` where it was cut, as plain text.
fn excerpt(text: &str, at: usize) -> String {
    let before = text[..at].chars().count();
    let skip = before.saturating_sub(EXCERPT_LEAD);
    let mut window: Vec<char> = text.chars().skip(skip).take(EXCERPT_CHARS + 1).collect();
    let cut_right = window.len() > EXCERPT_CHARS;
    window.truncate(EXCERPT_CHARS);
    let mut s: String = window.into_iter().collect::<String>().trim().to_owned();
    if skip > 0 {
        s.insert(0, '\u{2026}');
    }
    if cut_right {
        s.push('\u{2026}');
    }
    aemu_adb::sanitize_line(&s, false)
}

/// Said when a search would start in `/`, `/proc`, `/sys` or `/dev`.
pub(super) fn root_refused() -> UserError {
    uerr(
        "Pick a folder with app or user files",
        "A search doesn't run on /, /proc, /sys or /dev.",
        "",
    )
}

pub(crate) async fn recent_files(
    core: &SharedCore,
    id: &str,
    dir: &str,
    minutes: u32,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(dir).map_err(|_| bad_path())?;
    if !(1..=MAX_RECENT_MINUTES).contains(&minutes) {
        return Err(uerr(
            "That time isn't one the search can use",
            "Use 1 minute to 1 week (10 080 minutes).",
            "",
        ));
    }
    if search_root_refused(dir) {
        return Err(root_refused());
    }
    let t = target(core, id).await?;
    let prefix = DataAccess::for_path(&t, dir).prefix();
    let name = name_for_text(dir);
    match t.adb.find_recent(&t.serial, &prefix, dir, minutes).await {
        Ok(listing) => Ok(vec![ToolUpdate::Recent {
            dir: dir.to_owned(),
            minutes,
            listing,
        }]),
        Err(AdbError::DeviceRefused { reason }) => Err(uerr(
            format!("Couldn't search {name}"),
            list_failure_next(t.kind, dir),
            reason,
        )),
        Err(AdbError::ProtectedPath) => Err(root_refused()),
        Err(e) => Err(uerr(
            format!("Couldn't search {name}"),
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

/// The text after the marker of a finished script: the script's exit status.
fn marked_status(bytes: &[u8], marker: &str) -> Option<(Vec<u8>, u32)> {
    // The status is one to three digits. The marker itself may end in
    // digits, so each length is tried against the marker's exact position.
    (1..=3).find_map(|k| {
        let at = bytes.len().checked_sub(k)?;
        let digits = std::str::from_utf8(&bytes[at..]).ok()?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let body = read_marked(bytes[..at].to_vec(), marker)?;
        Some((body, digits.parse().ok()?))
    })
}

/// The folder named by the script's first frame (`NUL folder NUL`), and the
/// rest of the output after it.
fn split_root_frame(body: &[u8]) -> Option<(String, &[u8])> {
    let rest = body.strip_prefix(&[0u8])?;
    let end = rest.iter().position(|b| *b == 0)?;
    let root = std::str::from_utf8(&rest[..end]).ok()?;
    root.starts_with('/')
        .then(|| (root.to_owned(), &rest[end + 1..]))
}

/// Whether `path` is `root` or below it.
fn under_root(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|r| root.ends_with('/') || r.starts_with('/'))
}

/// Exit statuses of the search script (see `GREP_SCRIPT` in aemu-adb).
const STATUS_NO_FOLDER: u32 = aemu_adb::GREP_STATUS_NO_FOLDER;
const STATUS_REFUSED: u32 = aemu_adb::GREP_STATUS_REFUSED;
const STATUS_TIMED_OUT: u32 = 124;

pub(crate) async fn search_secrets(
    core: &SharedCore,
    id: &str,
    dir: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(dir).map_err(|_| bad_path())?;
    if search_root_refused(dir) {
        return Err(root_refused());
    }
    let t = target(core, id).await?;
    let prefix = DataAccess::for_path(&t, dir).prefix();
    let name = name_for_text(dir);
    // No text of the device's own output is ever put in an error: it holds
    // the files' contents.
    let failed = |next: &str, details: &str| uerr(format!("Couldn't search {name}"), next, details);
    let marker = fresh_marker();
    let out = t
        .adb
        .grep_secrets(&t.serial, &prefix, dir, &secrets::grep_args(), &marker)
        .await
        .map_err(|e| match e {
            AdbError::Timeout => failed(
                "The search stops after 60 seconds. Search a smaller folder.",
                "",
            ),
            AdbError::Failed { .. } => {
                failed("Try again in a moment.", "adb couldn't run the search.")
            }
            AdbError::Spawn(_) => failed("Try again in a moment.", "adb couldn't be started."),
            _ => failed("Try again in a moment.", "The search couldn't be started."),
        })?;
    // Without a marker the script never ran to its end (`run-as` refusing,
    // for one), unless the output was cut at its limit.
    let (body, status) = match marked_status(&out.bytes, &marker) {
        Some((body, status)) => (body, Some(status)),
        None if out.truncated => (out.bytes.clone(), None),
        None => {
            let next = if prefix.is_empty() {
                "Check that the folder exists and may be read."
            } else {
                "Only debuggable apps' data can be searched on a Play Store device."
            };
            return Err(failed(next, "The search stopped before it finished."));
        }
    };
    match status {
        Some(STATUS_NO_FOLDER) => {
            return Err(failed(
                "Check that the folder exists and may be read.",
                "The folder couldn't be opened on the device.",
            ));
        }
        Some(STATUS_REFUSED) => {
            return Err(uerr(
                "Pick a folder with app or user files",
                "That folder is on /, /proc, /sys or /dev.",
                "",
            ));
        }
        Some(0 | 1 | STATUS_TIMED_OUT) | None => {}
        Some(code) => {
            return Err(failed(
                "Try again in a moment.",
                &format!("The search stopped before it finished (status {code})."),
            ));
        }
    }
    let mut body = body;
    if out.truncated {
        // The last row was cut off.
        body.truncate(body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1));
    }
    // The script's first frame names the folder it resolved. Without it the
    // shell isn't one the script works on: "no findings" would be a guess.
    let Some((root, files)) = split_root_frame(&body) else {
        return Err(uerr(
            "This device's shell isn't supported for the secret search",
            "Search with the Shell tab instead.",
            "",
        ));
    };
    let (mut findings, more) = parse_hits(files);
    findings.retain(|f| under_root(&f.path, &root));
    let timed_out = status == Some(STATUS_TIMED_OUT);
    let mut updates = vec![ToolUpdate::SecretFindings {
        dir: dir.to_owned(),
        findings,
        truncated: more || out.truncated || timed_out,
    }];
    if timed_out {
        updates.push(ToolUpdate::Done(
            "The search stopped after 55 seconds; the results may be incomplete".to_owned(),
        ));
    } else if status == Some(1) {
        updates.push(ToolUpdate::Done(
            "Some files couldn't be read, so the search may be incomplete".to_owned(),
        ));
    }
    Ok(updates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::GREP_SECRET_OUT;

    fn hits(out: &str) -> Vec<SecretFinding> {
        parse_grep_hits(out.as_bytes())
    }

    #[test]
    fn grep_hits_are_rechecked_on_the_host() {
        let f = hits(GREP_SECRET_OUT);
        let at = |p: &str| f.iter().find(|x| x.path == p);
        let json = at("/sdcard/Download/config.json").expect("password hit");
        assert_eq!((json.line, json.rule), (12, "password"));
        // The device's `-i` lets the lower-case AWS-looking text through;
        // the host rule is exact and drops it.
        assert!(at("/sdcard/Download/log.txt").is_none(), "{f:?}");
        assert_eq!(f.len(), 3, "{f:?}");
    }

    #[test]
    fn paths_come_from_the_frame_never_from_the_text() {
        let f = hits(GREP_SECRET_OUT);
        let colon = f
            .iter()
            .find(|x| x.path == "/sdcard/Download/a:b.txt")
            .expect("path with a colon");
        assert_eq!(colon.line, 7);
        assert!(colon.excerpt.contains("api_key=abcd1234efgh"));
        // A name that looks like a log time keeps its whole path and the
        // right line number.
        let f = hits("\0/sdcard/2026-12-15 10:30:45.log\x003:password=abcdefgh\n");
        assert_eq!(
            (f[0].path.as_str(), f[0].line),
            ("/sdcard/2026-12-15 10:30:45.log", 3)
        );
        // A name with a line break and a forged hit line in it forges nothing:
        // one finding, whose path is the whole name, and it can't be opened.
        let forged = "\0/sdcard/x\n/sdcard/secret.txt:1:password=abcdefgh\x002:password=abcdefgh\n";
        let f = hits(forged);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].line, 2);
        assert!(f[0].path.starts_with("/sdcard/x\n"));
        assert!(!f[0].openable);
        assert!(f.iter().all(|x| x.path != "/sdcard/secret.txt"));
        // A line of the text that looks like a hit of another file is not one.
        let f = hits("\0/sdcard/a.txt\x001:password=abcdefgh\n/sdcard/s.txt:2:password=abcdefgh\n");
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].path, "/sdcard/a.txt");
        // Text before the first frame, and a relative path, are not findings.
        assert!(hits("junk 1:password=abcdefgh\n").is_empty());
        assert!(hits("\0rel/p.txt\x001:password=abcdefgh\n").is_empty());
        // A normal name can be opened.
        assert!(hits("\0/sdcard/a.txt\x001:password=abcdefgh\n")[0].openable);
    }

    #[test]
    fn excerpt_is_bounded_and_sanitized() {
        let f = hits(GREP_SECRET_OUT);
        let blob = f
            .iter()
            .find(|x| x.path == "/sdcard/Download/blob.dat")
            .expect("binary-looking line");
        assert!(
            !blob.excerpt.chars().any(char::is_control),
            "{:?}",
            blob.excerpt
        );
        assert!(blob.excerpt.contains("token=abcdef123456"));
        // A long line is cut around the hit, with marks where it was cut.
        let long = format!(
            "\0/sdcard/l.txt\x001:{}password=abcdefgh{}\n",
            "a".repeat(500),
            "b".repeat(500)
        );
        let f = hits(&long);
        let e = &f[0].excerpt;
        assert!(
            e.chars().count() <= EXCERPT_CHARS + 2,
            "{}",
            e.chars().count()
        );
        assert!(e.contains("password=abcdefgh"), "{e}");
        assert!(e.starts_with('\u{2026}') && e.ends_with('\u{2026}'), "{e}");
    }

    #[test]
    fn search_caps_at_2000_findings() {
        let mut out = String::new();
        for n in 1..=2500 {
            out.push_str(&format!("\0/sdcard/f{n}.txt\x001:password=abcdefgh\n"));
        }
        assert_eq!(parse_grep_hits(out.as_bytes()).len(), MAX_FINDINGS);
        assert!(parse_hits(out.as_bytes()).1);
        assert!(!parse_hits(b"\0/sdcard/f.txt\x001:password=abcdefgh\n").1);
    }

    #[test]
    fn one_file_gives_at_most_fifty_findings() {
        let mut out = String::from("\0/sdcard/f.txt\0");
        for n in 1..=80 {
            out.push_str(&format!("{n}:password=abcdefgh\n"));
        }
        let (f, more) = parse_hits(out.as_bytes());
        assert_eq!(f.len(), MAX_PER_FILE);
        assert!(more);
    }

    #[test]
    fn a_hit_beyond_the_host_window_is_likely_and_shows_the_line_start() {
        let line = format!(
            "\0/sdcard/min.js\x004:{}password=abcdefgh\n",
            "x".repeat(5000)
        );
        let f = hits(&line);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule, LIKELY_RULE);
        assert!(f[0].excerpt.starts_with("xxx"));
        assert!(f[0].excerpt.chars().count() <= EXCERPT_CHARS + 2);
        // A short line the host rules refuse stays dropped.
        assert!(hits("\0/sdcard/a.txt\x001:nothing here\n").is_empty());
    }

    #[test]
    fn empty_output_means_no_findings_not_an_error() {
        assert!(hits("").is_empty());
        assert_eq!(parse_hits(b"\n\n"), (vec![], false));
        // A file with no hit rows is no finding either.
        assert!(hits("\0/sdcard/a.txt\0").is_empty());
    }

    #[test]
    fn the_first_frame_names_the_folder_and_findings_stay_under_it() {
        let (root, rest) =
            split_root_frame(b"\x00/sdcard\x00\x00/sdcard/a\x001:x\n").expect("frame");
        assert_eq!(root, "/sdcard");
        assert_eq!(rest, b"\x00/sdcard/a\x001:x\n");
        assert!(split_root_frame(b"").is_none());
        assert!(split_root_frame(b"/sdcard\x00").is_none());
        assert!(split_root_frame(b"\x00rel\x00").is_none());
        assert!(under_root("/sdcard", "/sdcard"));
        assert!(under_root("/sdcard/a/b", "/sdcard"));
        assert!(!under_root("/sdcard2/a", "/sdcard"));
        assert!(!under_root("/data/x", "/sdcard"));
    }

    #[test]
    fn debug_output_never_holds_the_excerpt() {
        let f = hits("\0/sdcard/a.txt\x001:password=hunter2hunter2\n");
        let text = format!("{f:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("chars"), "{text}");
    }

    #[test]
    fn roots_and_system_folders_are_not_search_roots() {
        for dir in [
            "/",
            "//",
            "/proc",
            "/proc/1/fd",
            "/sys/",
            "/dev",
            "/dev/block",
        ] {
            assert!(search_root_refused(dir), "{dir}");
        }
        for dir in [
            "/sdcard",
            "/data/data/com.x",
            "/processing",
            "/system",
            "/data",
        ] {
            assert!(!search_root_refused(dir), "{dir}");
        }
    }
}
