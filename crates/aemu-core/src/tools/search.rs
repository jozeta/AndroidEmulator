//! Find in the Files tab: files changed in the last minutes, and a search of
//! a folder for secrets. The device's `grep` only pre-filters (its rules are
//! case-insensitive and look at whole lines); every hit is checked again here
//! with the exact rules, and what a secret looks like is shown only in the
//! finding's excerpt, never in a notice, an error or a log.

use super::access::DataAccess;
use super::files::{bad_path, fresh_marker, list_failure_next, name_for_text, read_marked};
use super::{ToolUpdate, target};
use crate::secrets;
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, MAX_RECENT_MINUTES, validate_remote_path};
use aemu_sdk::UserError;

/// Most findings of one search.
pub const MAX_FINDINGS: usize = 2000;
/// Longest excerpt, in characters.
const EXCERPT_CHARS: usize = 120;
/// The rule of a finding the host can't confirm: its line is longer than
/// the part the host rules read, and the device's rules matched.
pub const LIKELY_RULE: &str = "likely";

/// One line of a file that looks like a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretFinding {
    /// The file's device path, as grep printed it. Never draw it as it is.
    pub path: String,
    /// The line number in the file, from 1.
    pub line: u32,
    /// The id of the rule that matched (one of `SECRET_RULES`), or
    /// [`LIKELY_RULE`].
    pub rule: &'static str,
    /// The line cut to 120 characters around the first hit, as plain text.
    /// This is the secret in its context: it is shown only in the findings
    /// list.
    pub excerpt: String,
}

/// The findings in the output of the device's `grep -rIniEH`
/// (`path:line:text`), at most [`MAX_FINDINGS`]. Every line is checked again
/// with the host rules; lines they refuse are dropped.
pub fn parse_grep_hits(out: &str) -> Vec<SecretFinding> {
    parse_hits(out).0
}

/// [`parse_grep_hits`], and whether more findings were left out.
fn parse_hits(out: &str) -> (Vec<SecretFinding>, bool) {
    let mut found = Vec::new();
    for line in out.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some((path, number, text)) = split_hit(line) else {
            continue;
        };
        let Some(finding) = confirm(path, number, text) else {
            continue;
        };
        if found.len() == MAX_FINDINGS {
            return (found, true);
        }
        found.push(finding);
    }
    (found, false)
}

/// `path:line:text` as (path, line, text). The line number is the first
/// all-digit field between two colons, so a colon in the path stays in the
/// path and a colon in the text stays in the text. The path must be an
/// absolute device path.
fn split_hit(line: &str) -> Option<(&str, u32, &str)> {
    for (colon, _) in line.match_indices(':').skip_while(|(i, _)| *i == 0) {
        let rest = &line[colon + 1..];
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 9 || rest.as_bytes().get(digits) != Some(&b':') {
            continue;
        }
        let number: u32 = rest[..digits].parse().ok()?;
        let path = &line[..colon];
        if number == 0 || validate_remote_path(path).is_err() {
            return None;
        }
        return Some((path, number, &rest[digits + 1..]));
    }
    None
}

/// The finding for one hit line of the device's `grep`, or `None` when the
/// host rules don't confirm it. A line longer than the part of it the host
/// rules read is "likely" instead: the device matched, and the host can't tell.
fn confirm(path: &str, line: u32, text: &str) -> Option<SecretFinding> {
    let (rule, at) = match secrets::scan(text).first() {
        Some(hit) => (hit.rule, hit.start),
        None if text.len() > secrets::SCAN_LIMIT => (LIKELY_RULE, 0),
        None => return None,
    };
    Some(SecretFinding {
        path: path.to_owned(),
        line,
        rule,
        excerpt: excerpt(text, at),
    })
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
        Err(e) => Err(uerr(
            format!("Couldn't search {name}"),
            "Try again in a moment.",
            e.to_string(),
        )),
    }
}

/// The text after the marker of a finished script: grep's exit status.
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

/// The first line of the device's error text: a line that isn't a hit (hits
/// start with the folder's path, so they can never be this line).
fn first_error_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('/'))
        .map(|l| l.chars().take(200).collect())
        .unwrap_or_default()
}

pub(crate) async fn search_secrets(
    core: &SharedCore,
    id: &str,
    dir: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(dir).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let prefix = DataAccess::for_path(&t, dir).prefix();
    let name = name_for_text(dir);
    let failed =
        |next: &str, details: String| uerr(format!("Couldn't search {name}"), next, details);
    let marker = fresh_marker();
    let out = t
        .adb
        .grep_secrets(&t.serial, &prefix, dir, &secrets::grep_args(), &marker)
        .await
        .map_err(|e| match e {
            AdbError::Timeout => failed(
                "The search stops after 60 seconds. Search a smaller folder.",
                String::new(),
            ),
            e => failed("Try again in a moment.", e.to_string()),
        })?;
    // Without a marker the script never ran to its end: what came is the
    // device's error text (`run-as` refusing, for one), unless the output
    // was cut at its limit.
    let (body, status) = match marked_status(&out.bytes, &marker) {
        Some((body, status)) => (body, Some(status)),
        None if out.truncated => (out.bytes.clone(), None),
        None => {
            let next = if prefix.is_empty() {
                "Check that the folder exists and may be read."
            } else {
                "Only debuggable apps' data can be searched on a Play Store device."
            };
            return Err(failed(next, first_error_line(&out.bytes)));
        }
    };
    // grep: 0 hits, 1 none, 2 some files unreadable. A script that couldn't
    // start grep ends with 126 or 127.
    if let Some(code) = status.filter(|c| *c > 2) {
        return Err(failed(
            "The device's search tool didn't run.",
            format!("Exit status {code}. {}", first_error_line(&body)),
        ));
    }
    let mut text = String::from_utf8_lossy(&body).into_owned();
    if out.truncated {
        // The last line was cut off.
        text.truncate(text.rfind('\n').map_or(0, |i| i + 1));
    }
    let (findings, more) = parse_hits(&text);
    let mut updates = vec![ToolUpdate::SecretFindings {
        dir: dir.to_owned(),
        findings,
        truncated: more || out.truncated,
    }];
    if status == Some(2) {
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

    #[test]
    fn grep_hits_are_rechecked_on_the_host() {
        let f = parse_grep_hits(GREP_SECRET_OUT);
        let at = |p: &str| f.iter().find(|x| x.path == p);
        let json = at("/sdcard/Download/config.json").expect("password hit");
        assert_eq!((json.line, json.rule), (12, "password"));
        // The device's `-i` lets the lower-case AWS-looking text through;
        // the host rule is exact and drops it.
        assert!(at("/sdcard/Download/log.txt").is_none(), "{f:?}");
        assert_eq!(f.len(), 3, "{f:?}");
    }

    #[test]
    fn grep_paths_with_colons_split_from_the_right_of_the_line_number() {
        let f = parse_grep_hits(GREP_SECRET_OUT);
        let colon = f
            .iter()
            .find(|x| x.path == "/sdcard/Download/a:b.txt")
            .expect("path with a colon");
        assert_eq!(colon.line, 7);
        assert!(colon.excerpt.contains("api_key=abcd1234efgh"));
        // A colon and digits in the text don't move the split.
        let f = parse_grep_hits("/sdcard/x/y.txt:3:host:8080:password=abcdefgh\n");
        assert_eq!((f[0].path.as_str(), f[0].line), ("/sdcard/x/y.txt", 3));
        // Lines that aren't `path:number:text` are not findings.
        let none = parse_grep_hits(
            "grep: /sdcard/x: Permission denied\n/sdcard/a:notanumber:password=abcdefgh\nrel/p.txt:1:password=abcdefgh\n:1:password=abcdefgh\n",
        );
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn excerpt_is_bounded_and_sanitized() {
        let f = parse_grep_hits(GREP_SECRET_OUT);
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
            "/sdcard/l.txt:1:{}password=abcdefgh{}\n",
            "a".repeat(500),
            "b".repeat(500)
        );
        let f = parse_grep_hits(&long);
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
            out.push_str(&format!("/sdcard/f.txt:{n}:password=abcdefgh\n"));
        }
        assert_eq!(parse_grep_hits(&out).len(), MAX_FINDINGS);
        let (_, more) = parse_hits(&out);
        assert!(more);
        let (_, more) = parse_hits("/sdcard/f.txt:1:password=abcdefgh\n");
        assert!(!more);
    }

    #[test]
    fn a_hit_beyond_the_host_window_is_likely_not_dropped() {
        let line = format!("/sdcard/min.js:4:{}password=abcdefgh\n", "x".repeat(5000));
        let f = parse_grep_hits(&line);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].rule, LIKELY_RULE);
        assert!(f[0].excerpt.chars().count() <= EXCERPT_CHARS + 2);
        // A short line the host rules refuse stays dropped.
        assert!(parse_grep_hits("/sdcard/a.txt:1:nothing here\n").is_empty());
    }

    #[test]
    fn empty_output_means_no_findings_not_an_error() {
        assert!(parse_grep_hits("").is_empty());
        assert_eq!(parse_hits("\n\n"), (vec![], false));
    }
}
