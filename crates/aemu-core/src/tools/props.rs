//! The Properties window's data: a file's facts, its type from the first
//! 4 KiB and, on request, its hashes (device `md5sum`, `sha1sum` and
//! `sha256sum`) or a folder's totals (decision 18). Everything a device
//! prints is hostile: only digits and hex are taken from it, and what is
//! shown is plain text, cut.
#![deny(clippy::indexing_slicing)]

use super::access::{AccessKind, DataAccess, access_kind};
use super::fileread::{
    FACTS_OUTPUT_CAP, FACTS_TIMEOUT, FileFacts, FileType, error_line, facts_args, file_type,
    parse_facts,
};
use super::files::{bad_path, name_for_text};
use super::{Target, ToolUpdate, target};
use crate::state::{SharedCore, uerr};
use crate::tools::{fresh_marker, read_marked};
use aemu_adb::validate_remote_path;
use aemu_sdk::UserError;
use std::time::Duration;

/// Most items a folder's total counts; more is shown as "1 000 000 or more".
pub const MAX_TOTAL_ITEMS: u64 = 1_000_000;

/// How much of a file's start tells its type.
const HEAD_BYTES: usize = 4096;
/// Longest a hash may take on the device.
const HASH_TIMEOUT: Duration = Duration::from_secs(120);
/// Longest a count or `du` may take on the device.
const TOTALS_TIMEOUT: Duration = Duration::from_secs(60);
/// What a hash, count or `du` answer may hold (a hash line carries the path).
const SMALL_OUTPUT_CAP: usize = 16 * 1024;
/// Digits of a count or size that still fit a `u64`.
const MAX_DIGITS: usize = 20;

/// The three hashes of a file, lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
}

/// What a folder holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderTotals {
    /// Entries below the folder, at most [`MAX_TOTAL_ITEMS`].
    pub items: u64,
    /// There are more than [`MAX_TOTAL_ITEMS`] (`items` is the cap).
    pub items_capped: bool,
    /// Disk use in KiB (`du -sk`); `None` when capped or `du` gave none.
    pub kib: Option<u64>,
}

/// The answer of `FileProperties`. The facts are a snapshot: the bytes of
/// the file come from other device calls and may differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProperties {
    pub path: String,
    pub facts: FileFacts,
    /// The type from the file's first 4 KiB (`Unknown` for a folder).
    pub head_type: FileType,
    pub hashes: Option<Hashes>,
    pub hashes_error: Option<String>,
    pub totals: Option<FolderTotals>,
    pub totals_error: Option<String>,
    pub access: AccessKind,
}

/// `$1` is the tool (one of ours), `$2` the path (after `--` it can't be an
/// option), `$3` the marker, printed only when the tool worked. A path that
/// isn't a regular file (through links) is refused, so a pipe is never read.
const HASH_SCRIPT: &str = r#"[ -f "$2" ] && "$1" -- "$2" && printf %s "$3""#;
/// The start of a file, read only when the path (through links) is a regular
/// file, so a link to a pipe is never opened: `$1` the path, `$2` the byte
/// count, `$3` the marker (printed only when the read worked).
const HEAD_SCRIPT: &str = r#"[ -f "$1" ] && head -c "$2" -- "$1" && printf %s "$3""#;
/// Counts what is below the folder `$1` (at most one more than the cap),
/// from inside it (`cd`, so the path is never a `find` argument; `$1` is
/// absolute). `find`'s stderr is kept apart from the count: any text on it
/// means the walk was partial. It prints `<0|1> <count>` (1: partial) and
/// then the marker `$2`. A folder that can't be entered prints a message and
/// no marker. A link prints `L` and the marker: `cd` would follow it to a
/// folder that may lie outside the chosen path.
const COUNT_SCRIPT: &str = r#"[ -L "$1" ] && { printf L; printf %s "$2"; exit 0; }
cd "$1" 2>/dev/null || { echo "can't read the folder"; exit 1; }
r=$( { find . -mindepth 1 2>&3 | head -n 1000001 | wc -l; } 3>&1 )
n=$(printf %s "$r" | tail -n 1)
w=0
case $r in *[!0-9\ ]*) w=1;; esac
printf '%s %s' "$w" "$n"
printf %s "$2""#;
/// The folder's disk use in KiB: `<du's exit status> <KiB>`, then the marker
/// `$2` always (the reader judges the answer). `$1` is absolute.
const DU_SCRIPT: &str = r#"d=$(du -sk "$1" 2>/dev/null)
printf '%s %s' "$?" "$d"
printf %s "$2""#;

const HASH_TOOLS: [(&str, usize); 3] = [("md5sum", 32), ("sha1sum", 40), ("sha256sum", 64)];

/// The first token of a hash tool's answer when it is exactly `len`
/// lower-case hex digits; the rest of the line (the path) is never read.
pub(crate) fn parse_hash(tool: &str, out: &[u8], len: usize) -> Result<String, String> {
    let bad = || format!("{tool} gave no hash");
    let token = out
        .split(u8::is_ascii_whitespace)
        .next()
        .filter(|t| t.len() == len && t.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or_else(bad)?;
    String::from_utf8(token.to_vec()).map_err(|_| bad())
}

/// A number from the first token of `out` (digits only, at most
/// [`MAX_DIGITS`]).
pub(crate) fn parse_number(out: &[u8]) -> Option<u64> {
    let token = out.split(u8::is_ascii_whitespace).find(|t| !t.is_empty())?;
    if token.len() > MAX_DIGITS || !token.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse().ok()
}

/// Shown when totals are asked of a link (never followed).
const LINK_NOTE: &str = "This is a link; totals count only real folders";

/// The count script's answer: whether the walk was partial and the count.
pub(crate) fn parse_count_answer(out: &[u8]) -> Option<(bool, u64)> {
    let mut tokens = out.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty());
    let partial = match tokens.next()? {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    Some((partial, parse_number(tokens.next()?)?))
}

/// The `du` script's answer: whether `du` exited non-zero and the size, when
/// it gave one.
pub(crate) fn parse_du_answer(out: &[u8]) -> Option<(bool, Option<u64>)> {
    let mut tokens = out.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty());
    let status = tokens.next()?;
    if status.len() > 3 || !status.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let kib = tokens.next().and_then(parse_number);
    Some((status != b"0", kib))
}

/// One device call: `Ok(Ok(body))` when the marker came, `Ok(Err(output))`
/// when the command failed (its output is an error text), `Err` when adb
/// failed.
async fn run(
    t: &Target,
    access: &DataAccess,
    words: &[&str],
    cap: usize,
    timeout: Duration,
    marker: &str,
) -> Result<Result<Vec<u8>, Vec<u8>>, aemu_adb::AdbError> {
    let argv = access.wrap(words);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = t.adb.exec_out_bytes(&t.serial, &args, cap, timeout).await?;
    Ok(read_marked(out.bytes.clone(), marker).ok_or(out.bytes))
}

/// The three hashes, or the first tool's failure as a short plain text.
async fn hash_file(t: &Target, access: &DataAccess, path: &str) -> Result<Hashes, String> {
    let mut found = Vec::new();
    for (tool, len) in HASH_TOOLS {
        let marker = fresh_marker();
        let words = ["sh", "-c", HASH_SCRIPT, "sh", tool, path, marker.as_str()];
        let body = match run(t, access, &words, SMALL_OUTPUT_CAP, HASH_TIMEOUT, &marker).await {
            Ok(Ok(body)) => body,
            Ok(Err(out)) => {
                let line = error_line(&out);
                return Err(if line.is_empty() {
                    format!("{tool} failed")
                } else {
                    format!("{tool} failed: {line}")
                });
            }
            Err(_) => return Err(format!("{tool} failed")),
        };
        found.push(parse_hash(tool, &body, len)?);
    }
    let mut it = found.into_iter();
    match (it.next(), it.next(), it.next()) {
        (Some(md5), Some(sha1), Some(sha256)) => Ok(Hashes { md5, sha1, sha256 }),
        _ => Err("The hashes are incomplete".to_owned()),
    }
}

/// A folder's totals: the count first, `du` only below the cap. A failed
/// count is the error; a failed `du` keeps the count and says so.
async fn folder_totals(
    t: &Target,
    access: &DataAccess,
    path: &str,
) -> Result<(FolderTotals, Option<String>), String> {
    let marker = fresh_marker();
    let words = ["sh", "-c", COUNT_SCRIPT, "sh", path, marker.as_str()];
    let body = match run(t, access, &words, SMALL_OUTPUT_CAP, TOTALS_TIMEOUT, &marker).await {
        Ok(Ok(body)) => body,
        Ok(Err(out)) => return Err(format!("The count failed: {}", error_line(&out))),
        Err(_) => return Err("The count failed".to_owned()),
    };
    if body == b"L" {
        return Err(LINK_NOTE.to_owned());
    }
    let (count_partial, n) =
        parse_count_answer(&body).ok_or_else(|| "The count gave no number".to_owned())?;
    let mut notes = Vec::new();
    if count_partial && n <= MAX_TOTAL_ITEMS {
        notes.push("Some folders couldn't be read; the count is a lower bound");
    }
    if n > MAX_TOTAL_ITEMS {
        let totals = FolderTotals {
            items: MAX_TOTAL_ITEMS,
            items_capped: true,
            kib: None,
        };
        return Ok((totals, None));
    }
    let marker = fresh_marker();
    let words = ["sh", "-c", DU_SCRIPT, "sh", path, marker.as_str()];
    let answer = match run(t, access, &words, SMALL_OUTPUT_CAP, TOTALS_TIMEOUT, &marker).await {
        Ok(Ok(body)) => parse_du_answer(&body),
        _ => None,
    };
    let kib = answer.and_then(|(_, kib)| kib);
    if kib.is_none() {
        notes.push("du gave no size");
    } else if answer.is_some_and(|(partial, _)| partial) {
        notes.push("Some folders couldn't be read; the size is a lower bound");
    }
    let note = (!notes.is_empty()).then(|| notes.join("; "));
    let totals = FolderTotals {
        items: n,
        items_capped: false,
        kib,
    };
    Ok((totals, note))
}

/// Answers `FileProperties` for `path`: its facts, its type and, when asked,
/// hashes (files only) and totals (not for a regular file).
pub(crate) async fn file_properties(
    core: &SharedCore,
    id: &str,
    request: u64,
    path: &str,
    hashes: bool,
    totals: bool,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let access = DataAccess::for_path(&t, path);
    let name = name_for_text(path);
    let failed = |e: aemu_adb::AdbError| {
        uerr(
            format!("Couldn't read the properties of {name}"),
            "Try again in a moment.",
            e.to_string(),
        )
    };

    let marker = fresh_marker();
    let words = facts_args(path, &marker);
    let raw = match run(
        &t,
        &access,
        &words,
        FACTS_OUTPUT_CAP,
        FACTS_TIMEOUT,
        &marker,
    )
    .await
    .map_err(failed)?
    {
        Ok(raw) => raw,
        Err(out) => {
            return Err(uerr(
                format!("Couldn't read the properties of {name}"),
                "The device couldn't read that item. Check that it exists and may be read.",
                error_line(&out),
            ));
        }
    };
    let mut facts = parse_facts(&raw).map_err(|_| {
        uerr(
            format!("Couldn't read the properties of {name}"),
            "The device's answer about that item couldn't be read. Try again in a moment.",
            "",
        )
    })?;
    // A folder, device or pipe has no first bytes worth reading.
    let readable = facts.regular || facts.link_target.is_some();

    let mut head_type = FileType::Unknown;
    if readable {
        let cap = HEAD_BYTES.to_string();
        let marker = fresh_marker();
        let words = [
            "sh",
            "-c",
            HEAD_SCRIPT,
            "sh",
            path,
            cap.as_str(),
            marker.as_str(),
        ];
        let cap = HEAD_BYTES + marker.len();
        if let Ok(Ok(bytes)) = run(&t, &access, &words, cap, FACTS_TIMEOUT, &marker).await {
            head_type = file_type(&bytes);
        }
    }
    facts.file_type = head_type;

    let (mut hashes_out, mut hashes_error) = (None, None);
    if hashes {
        if readable {
            match hash_file(&t, &access, path).await {
                Ok(h) => hashes_out = Some(h),
                Err(e) => hashes_error = Some(e),
            }
        } else {
            hashes_error = Some("Only files have hashes".to_owned());
        }
    }
    let (mut totals_out, mut totals_error) = (None, None);
    if totals && facts.link_target.is_some() {
        totals_error = Some(LINK_NOTE.to_owned());
    } else if totals && !facts.regular {
        match folder_totals(&t, &access, path).await {
            Ok((tot, note)) => (totals_out, totals_error) = (Some(tot), note),
            Err(e) => totals_error = Some(e),
        }
    }
    let props = FileProperties {
        path: path.to_owned(),
        facts,
        head_type,
        hashes: hashes_out,
        hashes_error,
        totals: totals_out,
        totals_error,
        access: access_kind(t.root, path),
    };
    Ok(vec![ToolUpdate::FileProperties {
        request,
        props: Box::new(props),
    }])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn hashes_parsed_by_length() {
        let md5 = parse_hash("md5sum", b"d41d8cd98f00b204e9800998ecf8427e  /x\n", 32);
        assert_eq!(md5.as_deref(), Ok("d41d8cd98f00b204e9800998ecf8427e"));
        // 31 digits.
        let short = parse_hash("md5sum", b"d41d8cd98f00b204e9800998ecf8427  /x\n", 32);
        assert_eq!(short, Err("md5sum gave no hash".to_owned()));
        // Upper case, 33 digits, non-hex and empty answers are no hash.
        for bad in [
            &b"D41D8CD98F00B204E9800998ECF8427E  /x"[..],
            b"d41d8cd98f00b204e9800998ecf8427e0  /x",
            b"g41d8cd98f00b204e9800998ecf8427e  /x",
            b"",
            b"   \n",
        ] {
            assert!(parse_hash("md5sum", bad, 32).is_err(), "{bad:?}");
        }
        let sha1 = "a".repeat(40);
        assert_eq!(parse_hash("sha1sum", sha1.as_bytes(), 40), Ok(sha1));
        assert!(parse_hash("sha256sum", "b".repeat(63).as_bytes(), 64).is_err());
    }

    #[test]
    fn hash_line_with_hostile_path_reads_only_first_token() {
        let line = "d41d8cd98f00b204e9800998ecf8427e  /sdcard/\u{1b}[2J\u{202e}a\nb c\n";
        assert_eq!(
            parse_hash("md5sum", line.as_bytes(), 32).as_deref(),
            Ok("d41d8cd98f00b204e9800998ecf8427e")
        );
        // A token glued to hostile bytes is not a hash.
        let glued = "d41d8cd98f00b204e9800998ecf8427e\u{1b}[2J  /x";
        assert!(parse_hash("md5sum", glued.as_bytes(), 32).is_err());
    }

    #[test]
    fn numbers_come_from_the_first_token_only() {
        assert_eq!(parse_number(b"  42\n"), Some(42));
        assert_eq!(parse_number(b"128\t/data/x\n"), Some(128));
        assert_eq!(parse_number(b"1000001"), Some(1_000_001));
        for bad in [&b""[..], b"x", b"-1", b"4x", b"123456789012345678901234"] {
            assert_eq!(parse_number(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn totals_answers_carry_a_status_and_a_number() {
        assert_eq!(parse_count_answer(b"0 42"), Some((false, 42)));
        assert_eq!(parse_count_answer(b"1 17\n"), Some((true, 17)));
        for bad in [&b""[..], b"0", b"2 5", b"x 5", b"0 y", b"0 -1"] {
            assert_eq!(parse_count_answer(bad), None, "{bad:?}");
        }
        assert_eq!(parse_du_answer(b"0 128\t."), Some((false, Some(128))));
        assert_eq!(parse_du_answer(b"1 96\t.\n"), Some((true, Some(96))));
        // No size: the status alone, or a size that isn't digits.
        assert_eq!(parse_du_answer(b"1"), Some((true, None)));
        assert_eq!(parse_du_answer(b"0 x"), Some((false, None)));
        assert_eq!(parse_du_answer(b"du: bad"), None);
        assert_eq!(parse_du_answer(b""), None);
    }

    #[test]
    fn parsers_never_panic_on_random_bytes() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"0123456789abcdefABCDEF \t\n\0\xff-/x";
        for _ in 0..2000 {
            let len = (next() % 150) as usize;
            let v: Vec<u8> = (0..len)
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let _ = parse_hash("md5sum", &v, 32);
            let _ = parse_number(&v);
            let _ = parse_count_answer(&v);
            let _ = parse_du_answer(&v);
        }
    }
}
