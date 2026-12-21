//! The viewer's reads: a file's facts (`stat`), its first [`EDIT_CAP`] bytes
//! with a SHA-256 when the whole file came, and pages of a bigger file read
//! by offset with `dd`. Everything the device answers is hostile input: the
//! parsers here are bounded, never index, and refuse what they don't expect.
#![deny(clippy::indexing_slicing)]

use super::access::DataAccess;
use super::files::{bad_path, name_for_text};
use super::{ToolUpdate, target};
use crate::state::{SharedCore, uerr};
use crate::tools::{fresh_marker, read_marked};
use aemu_adb::{is_invisible_format, sanitize_line, validate_remote_path};
use aemu_sdk::UserError;
use std::time::Duration;

/// Files up to this size open whole (and can be edited); bigger ones open
/// read-only, paged.
pub const EDIT_CAP: usize = 4 * 1024 * 1024;
/// How much of a file the viewer reads when it opens it (the same as
/// [`EDIT_CAP`]).
pub const VIEW_CAP: usize = EDIT_CAP;
/// One page of a paged file.
pub const HEX_PAGE: u64 = 64 * 1024;
/// Most pages one `ReadPages` reads.
pub const MAX_PAGES_PER_READ: u32 = 16;
/// Each fact (owner, group, label, link target, ...) is cut to this many
/// bytes.
pub const MAX_FACT_BYTES: usize = 4096;

/// The longest the facts of a file may take to come.
pub(crate) const FACTS_TIMEOUT: Duration = Duration::from_secs(20);
/// The most output the facts script may give (three facts and the marker).
pub(crate) const FACTS_OUTPUT_CAP: usize = 64 * 1024;
/// The longest a read of the viewer's part of a file, or of its pages, may
/// take.
const VIEW_TIMEOUT: Duration = Duration::from_secs(60);
/// The longest total size line (`u64::MAX` has 20 digits).
const MAX_TOTAL_DIGITS: usize = 20;
/// Only the first this many bytes decide whether a file is text.
const TEXT_SNIFF: usize = 8 * 1024;

/// What a file is, from its first bytes (see [`file_type`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileType {
    Elf,
    Dex,
    Png,
    Jpeg,
    Gif,
    Webp,
    Sqlite,
    Zip,
    Gzip,
    /// Android's compiled XML in APKs (`03 00 08 00`).
    Axml,
    /// Android 12's binary XML in `/data/system` (`ABX\0`).
    Abx,
    /// No NUL in the first 8 KiB, and they decode as UTF-8.
    Text,
    #[default]
    Unknown,
}

impl FileType {
    /// The type in words, for the file facts.
    pub fn label(self) -> &'static str {
        match self {
            FileType::Elf => "ELF executable or library",
            FileType::Dex => "DEX bytecode",
            FileType::Png => "PNG image",
            FileType::Jpeg => "JPEG image",
            FileType::Gif => "GIF image",
            FileType::Webp => "WebP image",
            FileType::Sqlite => "SQLite database",
            FileType::Zip => "ZIP archive (or APK, JAR)",
            FileType::Gzip => "gzip data",
            FileType::Axml => "Android binary XML",
            FileType::Abx => "Android binary XML (ABX)",
            FileType::Text => "Text",
            FileType::Unknown => "Unknown",
        }
    }
}

/// The first bytes of every SQLite database file.
pub(crate) const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

/// Whether `path` names a database's companion file (`-wal`, `-shm` or
/// `-journal`).
pub fn is_db_companion(path: &str) -> bool {
    ["-wal", "-shm", "-journal"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

/// Whether `path` and its first bytes `head` make a database file or one of
/// its companions: only the Database view may write those.
pub fn is_database_file(path: &str, head: &[u8]) -> bool {
    is_db_companion(path) || head.starts_with(SQLITE_MAGIC)
}

/// The type of a file whose first bytes are `head`, by its magic number;
/// text when its first 8 KiB hold no NUL and decode as UTF-8 (a character
/// cut by the end of that window doesn't count against it).
pub fn file_type(head: &[u8]) -> FileType {
    const MAGICS: [(&[u8], FileType); 10] = [
        (b"\x7fELF", FileType::Elf),
        (b"dex\n", FileType::Dex),
        (b"\x89PNG", FileType::Png),
        (b"\xff\xd8\xff", FileType::Jpeg),
        (b"GIF8", FileType::Gif),
        (b"SQLite format 3\0", FileType::Sqlite),
        (b"PK\x03\x04", FileType::Zip),
        (b"\x1f\x8b", FileType::Gzip),
        (b"\x03\x00\x08\x00", FileType::Axml),
        (b"ABX\0", FileType::Abx),
    ];
    if let Some((_, t)) = MAGICS.iter().find(|(m, _)| head.starts_with(m)) {
        return *t;
    }
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP".as_slice()) {
        return FileType::Webp;
    }
    let sniff = head.get(..head.len().min(TEXT_SNIFF)).unwrap_or_default();
    if sniff.contains(&0) {
        return FileType::Unknown;
    }
    match std::str::from_utf8(sniff) {
        Ok(_) => FileType::Text,
        // Only an incomplete character at the very end (`error_len` none)
        // is the window's cut, and only when the file goes on past it.
        Err(e) if e.error_len().is_none() && head.len() > TEXT_SNIFF => FileType::Text,
        Err(_) => FileType::Unknown,
    }
}

/// What `stat` says about a file. Every text is plain (control and
/// direction characters made visible) and cut to [`MAX_FACT_BYTES`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileFacts {
    /// Bytes (for a link: the link's own size).
    pub size: u64,
    /// The target, when the path is a symbolic link.
    pub link_target: Option<String>,
    /// A regular file (not a link, folder or device).
    pub regular: bool,
    /// The permission bits in octal (`660`).
    pub mode: String,
    pub owner: String,
    pub group: String,
    /// The SELinux label; `None` when the device didn't give one.
    pub label: Option<String>,
    /// The last change in seconds since 1970; `None` when it is past what
    /// can be shown (the app shows it in local time, or "—").
    pub modified_unix: Option<i64>,
    /// From the first bytes read (set after the read; `Unknown` before).
    pub file_type: FileType,
}

/// The device script that tells a file's facts: `$1` is the path (after
/// `--` it can't be an option), `$2` the marker. It prints the `stat` line,
/// the SELinux label (empty when `stat` can't tell it) and the link target
/// (empty for anything but a link), each followed by a NUL, then the marker.
/// `$0` is the placeholder `sh`.
pub(crate) const FACTS_SCRIPT: &str = r#"f=$(stat -c '%s/%F/%a/%U/%G/%Y' -- "$1") || exit 1
l=$(stat -c %C -- "$1" 2>/dev/null) || l=
t=
if [ -L "$1" ]; then t=$(readlink -- "$1") || t=; fi
printf '%s\0%s\0%s\0%s' "$f" "$l" "$t" "$2""#;

/// The `exec-out` arguments of [`FACTS_SCRIPT`] for `path`.
pub(crate) fn facts_args<'a>(path: &'a str, marker: &'a str) -> Vec<&'a str> {
    vec!["sh", "-c", FACTS_SCRIPT, "sh", path, marker]
}

/// The facts script's answer could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BadFacts;

/// `s` cut to at most `max` bytes at a character boundary.
fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    }
    s
}

/// A fact as plain text, cut.
fn plain_fact(text: &str) -> String {
    cut(sanitize_line(text, false), MAX_FACT_BYTES)
}

/// A link target as plain text where every invisible format character (a
/// direction override, a zero-width space) is written out as `\u{...}`, so
/// a target can't hide what it points at.
fn plain_target(text: &str) -> String {
    let mut shown = String::with_capacity(text.len().min(MAX_FACT_BYTES * 2));
    for c in text.chars() {
        if shown.len() > MAX_FACT_BYTES {
            break;
        }
        if is_invisible_format(c) {
            shown.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            shown.push(c);
        }
    }
    plain_fact(&shown)
}

/// A number of up to `max` ASCII digits.
fn digits(text: &str, max: usize) -> Option<&str> {
    (!text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_digit()))
        .then_some(text)
}

/// Reads the facts script's answer (without its marker): the `stat` line
/// `size/type/mode/owner/group/mtime`, the label and the link target, each
/// ended by a NUL. Anything else is [`BadFacts`].
pub(crate) fn parse_facts(out: &[u8]) -> Result<FileFacts, BadFacts> {
    let mut parts = out.split(|b| *b == 0);
    let (Some(line), Some(label), Some(target), Some(end), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(BadFacts);
    };
    if !end.is_empty() {
        return Err(BadFacts);
    }
    let line = std::str::from_utf8(line).map_err(|_| BadFacts)?;
    let mut fields = line.trim_end_matches('\n').split('/');
    let (Some(size), Some(kind), Some(mode), Some(owner), Some(group), Some(mtime), None) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
    ) else {
        return Err(BadFacts);
    };
    let size: u64 = digits(size, MAX_TOTAL_DIGITS)
        .and_then(|s| s.parse().ok())
        .ok_or(BadFacts)?;
    if mode.is_empty() || mode.len() > 4 || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(BadFacts);
    }
    if kind.is_empty() || owner.is_empty() || group.is_empty() {
        return Err(BadFacts);
    }
    let (negative, secs) = match mtime.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, mtime),
    };
    let secs: i64 = digits(secs, 19)
        .and_then(|s| s.parse().ok())
        .ok_or(BadFacts)?;
    // A file's owner sets its time, and the device can store more than
    // `time` can hold: such a time is unknown, never a reason to refuse.
    let secs = if negative { -secs } else { secs };
    let modified_unix = time::OffsetDateTime::from_unix_timestamp(secs)
        .is_ok()
        .then_some(secs);
    let label = String::from_utf8_lossy(label);
    let label = label.trim();
    let target = String::from_utf8_lossy(target);
    Ok(FileFacts {
        size,
        link_target: (!target.is_empty()).then(|| plain_target(&target)),
        regular: matches!(kind, "regular file" | "regular empty file"),
        mode: mode.to_owned(),
        owner: plain_fact(owner),
        group: plain_fact(group),
        label: (!label.is_empty()).then(|| plain_fact(label)),
        modified_unix,
        file_type: FileType::Unknown,
    })
}

/// What the read scripts print, without their marker, for a path that
/// isn't a regular file (through links): a pipe, socket or device would
/// block the read and take data another reader waits for.
pub(crate) const NOT_REGULAR_LINE: &str = "not a regular file";

/// The device script that reads the start of a file: `$1` is the path (after
/// `--` it can't be an option), `$2` the byte count, `$3` the marker printed
/// only when `head` succeeded (`$0` is the placeholder `sh`). A path that
/// isn't a regular file (through links) prints [`NOT_REGULAR_LINE`] and is
/// never opened.
pub(crate) const FILE_HEAD_SCRIPT: &str = r#"[ -f "$1" ] || { echo "not a regular file"; exit 1; }
head -c "$2" -- "$1" && printf %s "$3""#;

/// The `exec-out` arguments that read the first `cap` bytes of `path` (see
/// [`FILE_HEAD_SCRIPT`]).
pub(super) fn file_head_args<'a>(path: &'a str, cap: &'a str, marker: &'a str) -> Vec<&'a str> {
    vec!["sh", "-c", FILE_HEAD_SCRIPT, "sh", path, cap, marker]
}

/// The device script that reads pages of a file: `$1` is the path (always
/// absolute, so `if=$1` is never an operand of another kind), `$2` the first
/// page, `$3` the page count, `$4` the marker. It prints the file's size
/// (through a link, as `dd` reads it) on its own line, then the pages, then
/// the marker only when `dd` worked. A path that isn't a regular file
/// (through links) prints [`NOT_REGULAR_LINE`] and is never opened.
/// `dd`'s record counts go to /dev/null,
/// since `exec-out` would mix them into the bytes. `$0` is the placeholder
/// `sh`. The block size is [`HEX_PAGE`].
pub(crate) const FILE_PAGES_SCRIPT: &str = r#"s=$(stat -L -c %s -- "$1") || exit 1
[ -f "$1" ] || { echo "not a regular file"; exit 1; }
case $s in ''|*[!0-9]*) echo "no size: $s"; exit 1;; esac
printf '%s\n' "$s"
dd if="$1" bs=65536 skip="$2" count="$3" 2>/dev/null && printf %s "$4""#;

/// The `exec-out` arguments of [`FILE_PAGES_SCRIPT`]: `count` pages of
/// `path` from page `first`.
pub(crate) fn pages_args(path: &str, first: u64, count: u32, marker: &str) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        FILE_PAGES_SCRIPT.to_owned(),
        "sh".to_owned(),
        path.to_owned(),
        first.to_string(),
        count.to_string(),
        marker.to_owned(),
    ]
}

/// Refuses a page read of no pages, more than [`MAX_PAGES_PER_READ`], or
/// beyond the largest offset.
pub(crate) fn check_pages(first: u64, count: u32) -> Result<(), UserError> {
    let in_range = first
        .checked_add(u64::from(count))
        .and_then(|end| end.checked_mul(HEX_PAGE))
        .is_some();
    if count == 0 || count > MAX_PAGES_PER_READ || !in_range {
        return Err(uerr(
            "Couldn't read that part of the file",
            format!("Read 1 to {MAX_PAGES_PER_READ} pages at a time."),
            "",
        ));
    }
    Ok(())
}

/// The pages script's answer could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BadPages;

/// Reads the pages script's answer (without its marker): the size line,
/// then at most `count` pages of bytes. Returns `(size, bytes)`.
pub(crate) fn parse_pages(mut body: Vec<u8>, count: u32) -> Result<(u64, Vec<u8>), BadPages> {
    let end = body
        .iter()
        .take(MAX_TOTAL_DIGITS + 1)
        .position(|b| *b == b'\n')
        .ok_or(BadPages)?;
    let line = body.get(..end).ok_or(BadPages)?;
    let total: u64 = std::str::from_utf8(line)
        .ok()
        .and_then(|l| digits(l, MAX_TOTAL_DIGITS))
        .and_then(|l| l.parse().ok())
        .ok_or(BadPages)?;
    let bytes = body.split_off(end + 1);
    if bytes.len() as u64 > u64::from(count) * HEX_PAGE {
        return Err(BadPages);
    }
    Ok((total, bytes))
}

/// The first line of a device's error answer, plain, for a failure's
/// details.
pub(crate) fn error_line(out: &[u8]) -> String {
    let head = out.get(..out.len().min(400)).unwrap_or_default();
    String::from_utf8_lossy(head)
        .lines()
        .next()
        .map(|l| sanitize_line(l, false))
        .unwrap_or_default()
}

/// The read scripts refused the path in band (an answer without the
/// marker): it isn't a regular file.
fn says_not_regular(out: &[u8]) -> bool {
    out.strip_suffix(b"\n").unwrap_or(out) == NOT_REGULAR_LINE.as_bytes()
}

/// The refusal of a path that isn't a regular file, under `title`.
fn not_regular(title: String) -> UserError {
    uerr(
        title,
        "Only regular files can be opened. This is a folder, pipe, socket or device.",
        "",
    )
}

/// The answer of `ReadFile` for `bytes` read with up to [`EDIT_CAP`] + 1:
/// cut to the cap, `truncated` when it was longer, the SHA-256 only when
/// the whole file came, and the facts' type from the bytes.
pub(crate) fn file_content(path: &str, mut facts: FileFacts, mut bytes: Vec<u8>) -> ToolUpdate {
    let truncated = bytes.len() > EDIT_CAP;
    bytes.truncate(EDIT_CAP);
    facts.file_type = file_type(&bytes);
    let sha256 = (!truncated).then(|| crate::sha256_hex(&bytes));
    ToolUpdate::FileContent {
        path: path.to_owned(),
        facts,
        bytes: bytes.into(),
        truncated,
        sha256,
    }
}

/// Opens `path` for the viewer: its facts first, then its first
/// [`EDIT_CAP`] bytes, as the access that fits the path (`run-as` inside an
/// app's data on Play Store).
pub(crate) async fn read_file(
    core: &SharedCore,
    id: &str,
    path: &str,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    let t = target(core, id).await?;
    let access = DataAccess::for_path(&t, path);
    let name = name_for_text(path);
    let failed = |e: aemu_adb::AdbError| {
        uerr(
            format!("Couldn't open {name}"),
            "Try again in a moment.",
            e.to_string(),
        )
    };
    let unreadable = |out: &[u8]| {
        if says_not_regular(out) {
            return not_regular(format!("Couldn't open {name}"));
        }
        uerr(
            format!("Couldn't open {name}"),
            "The device couldn't read that file. Check that it exists, isn't a folder, and may be read.",
            error_line(out),
        )
    };

    let marker = fresh_marker();
    let argv = access.wrap(&facts_args(path, &marker));
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &args, FACTS_OUTPUT_CAP, FACTS_TIMEOUT)
        .await
        .map_err(failed)?;
    let Some(raw) = read_marked(out.bytes.clone(), &marker) else {
        return Err(unreadable(&out.bytes));
    };
    let facts = parse_facts(&raw).map_err(|_| {
        uerr(
            format!("Couldn't open {name}"),
            "The device's answer about that file couldn't be read. Try again in a moment.",
            "",
        )
    })?;
    // A pipe, socket or device would block the read and take data another
    // reader waits for. A link is followed by the head script's own guard.
    if !facts.regular && facts.link_target.is_none() {
        return Err(not_regular(format!("Couldn't open {name}")));
    }

    // One byte more than shown: a file of exactly the cap isn't "cut".
    let cap = (EDIT_CAP + 1).to_string();
    let marker = fresh_marker();
    let argv = access.wrap(&file_head_args(path, &cap, &marker));
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &args, EDIT_CAP + 1 + marker.len(), VIEW_TIMEOUT)
        .await
        .map_err(failed)?;
    let Some(bytes) = read_marked(out.bytes.clone(), &marker) else {
        // What came is the device's error message, not the file.
        return Err(unreadable(&out.bytes));
    };
    Ok(vec![file_content(path, facts, bytes)])
}

/// Reads `count` pages of `path` from page `first` (read-only paging of a
/// file over [`EDIT_CAP`]); answers `FilePages`.
pub(crate) async fn read_pages(
    core: &SharedCore,
    id: &str,
    path: &str,
    first: u64,
    count: u32,
) -> Result<Vec<ToolUpdate>, UserError> {
    validate_remote_path(path).map_err(|_| bad_path())?;
    check_pages(first, count)?;
    let t = target(core, id).await?;
    let name = name_for_text(path);
    let marker = fresh_marker();
    let script = pages_args(path, first, count, &marker);
    let script: Vec<&str> = script.iter().map(String::as_str).collect();
    let argv = DataAccess::for_path(&t, path).wrap(&script);
    let args: Vec<&str> = argv.iter().map(String::as_str).collect();
    // The size line, the pages (at most 1 MiB), the marker, and one byte to
    // tell "more".
    let pages = usize::try_from(u64::from(count) * HEX_PAGE).unwrap_or(usize::MAX);
    let cap = (MAX_TOTAL_DIGITS + 1)
        .saturating_add(pages)
        .saturating_add(marker.len() + 1);
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &args, cap, VIEW_TIMEOUT)
        .await
        .map_err(|e| {
            uerr(
                format!("Couldn't read {name}"),
                "Try again in a moment.",
                e.to_string(),
            )
        })?;
    let Some(body) = read_marked(out.bytes.clone(), &marker) else {
        if says_not_regular(&out.bytes) {
            return Err(not_regular(format!("Couldn't read {name}")));
        }
        return Err(uerr(
            format!("Couldn't read {name}"),
            "The device couldn't read that part of the file. Check that it still exists and may be read.",
            error_line(&out.bytes),
        ));
    };
    let (total, bytes) = parse_pages(body, count).map_err(|_| {
        uerr(
            format!("Couldn't read {name}"),
            "The device's answer couldn't be read. Try again in a moment.",
            "",
        )
    })?;
    Ok(vec![ToolUpdate::FilePages {
        path: path.to_owned(),
        first,
        bytes: bytes.into(),
        total,
    }])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::sha256_hex;
    use crate::tools::ToolUpdate;

    #[test]
    fn file_type_magics() {
        let cases: [(&[u8], FileType); 11] = [
            (b"\x7fELF\x02\x01\x01", FileType::Elf),
            (b"dex\n035\0", FileType::Dex),
            (b"\x89PNG\r\n\x1a\n", FileType::Png),
            (b"\xff\xd8\xff\xe0", FileType::Jpeg),
            (b"GIF89a", FileType::Gif),
            (b"RIFF\x10\0\0\0WEBPVP8 ", FileType::Webp),
            (b"SQLite format 3\0rest", FileType::Sqlite),
            (b"PK\x03\x04\x14\0", FileType::Zip),
            (b"\x1f\x8b\x08\0", FileType::Gzip),
            (b"\x03\x00\x08\x00\x10\0\0\0", FileType::Axml),
            (b"ABX\0\x01\x02", FileType::Abx),
        ];
        for (head, want) in cases {
            assert_eq!(file_type(head), want, "{head:?}");
            assert!(!want.label().is_empty());
        }
        assert_eq!(file_type(b"hello"), FileType::Text);
        assert_eq!(file_type(b""), FileType::Text);
        assert_eq!(file_type(&[0, 1]), FileType::Unknown);
        // RIFF without WEBP is not WebP.
        assert_eq!(file_type(b"RIFF\x10\0\0\0WAVEfmt "), FileType::Unknown);
        // Invalid UTF-8 is not text.
        assert_eq!(file_type(b"caf\xe9 au lait"), FileType::Unknown);
        // A multi-byte character cut by the 8 KiB window is still text.
        let mut cut = "a".repeat(8 * 1024 - 1).into_bytes();
        cut.extend("é and more".as_bytes());
        assert_eq!(file_type(&cut), FileType::Text);
        // A NUL past the first 8 KiB doesn't count.
        let mut late = vec![b'a'; 8 * 1024];
        late.push(0);
        assert_eq!(file_type(&late), FileType::Text);
    }

    #[test]
    fn abx_is_not_axml() {
        assert_eq!(file_type(b"ABX\0\x01"), FileType::Abx);
        assert_ne!(file_type(b"ABX\0\x01"), FileType::Axml);
        assert_eq!(file_type(b"\x03\x00\x08\x00"), FileType::Axml);
        assert_ne!(FileType::Abx.label(), FileType::Axml.label());
        // "ABX" without its NUL is just text.
        assert_eq!(file_type(b"ABX"), FileType::Text);
    }

    fn facts_out(first: &str, label: &str, target: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for part in [first, label, target] {
            v.extend(part.as_bytes());
            v.push(0);
        }
        v
    }

    #[test]
    fn facts_parse_regular_file() {
        let out = facts_out(
            "1234/regular file/660/u0_a123/u0_a123_cache/1700000000",
            "u:object_r:app_data_file:s0:c123",
            "",
        );
        let f = parse_facts(&out).expect("facts");
        assert_eq!(f.size, 1234);
        assert!(f.regular);
        assert_eq!(f.mode, "660");
        assert_eq!(f.owner, "u0_a123");
        assert_eq!(f.group, "u0_a123_cache");
        assert_eq!(f.label.as_deref(), Some("u:object_r:app_data_file:s0:c123"));
        assert_eq!(f.link_target, None);
        assert_eq!(
            f.modified_unix,
            Some(1_700_000_000),
            "shown in local time by the app"
        );
        assert_eq!(f.file_type, FileType::Unknown, "set from the bytes later");
        // An empty regular file is regular too.
        let empty = facts_out("0/regular empty file/600/root/root/0", "", "");
        let f = parse_facts(&empty).expect("facts");
        assert!(f.regular);
        assert_eq!(f.size, 0);
        assert_eq!(f.modified_unix, Some(0));
        // A folder is not regular.
        let dir = facts_out("4096/directory/771/system/system/1700000000", "", "");
        assert!(!parse_facts(&dir).expect("facts").regular);
    }

    #[test]
    fn facts_parse_link_keeps_target_plain() {
        let out = facts_out(
            "12/symbolic link/777/root/root/1700000000",
            "u:object_r:system_file:s0",
            "/data/x\u{202e}gnp.exe\u{1b}[2J",
        );
        let f = parse_facts(&out).expect("facts");
        assert!(!f.regular);
        let t = f.link_target.expect("a link has a target");
        assert_eq!(t, "/data/x\\u{202e}gnp.exe\u{241b}[2J");
        assert!(!t.contains('\u{202e}') && !t.contains('\u{1b}'));
    }

    #[test]
    fn facts_missing_label_is_none() {
        let out = facts_out("5/regular file/644/shell/shell/1700000000", "", "");
        let f = parse_facts(&out).expect("facts");
        assert_eq!(f.label, None);
        // Whitespace only is no label either.
        let out = facts_out("5/regular file/644/shell/shell/1700000000", "  \n", "");
        assert_eq!(parse_facts(&out).expect("facts").label, None);
    }

    #[test]
    fn facts_values_are_plain_and_cut() {
        let long = "a".repeat(10_000);
        let out = facts_out(
            &format!("5/regular file/644/{long}/sh\u{7}ell/1700000000"),
            &long,
            "",
        );
        let f = parse_facts(&out).expect("facts");
        assert!(f.owner.len() <= MAX_FACT_BYTES, "{}", f.owner.len());
        assert!(f.label.as_deref().unwrap_or_default().len() <= MAX_FACT_BYTES);
        assert_eq!(f.group, "sh\u{2407}ell");
    }

    fn xorshift(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn facts_garbage_is_an_error_not_a_panic() {
        let alphabet: &[u8] = b"0123456789/\0 abcfilregu:_\n\xff\xc3-";
        let valid = facts_out("1234/regular file/660/u0_a1/u0_a1/1700000000", "u:r", "");
        let mut seed = 0x5eed_f11e_0bad_cafe_u64;
        let mut errors = 0;
        for n in 0..2_000 {
            let input: Vec<u8> = if n % 2 == 0 {
                let len = (xorshift(&mut seed) % 120) as usize;
                (0..len)
                    .map(|_| alphabet[(xorshift(&mut seed) % alphabet.len() as u64) as usize])
                    .collect()
            } else {
                // A valid answer with a few bytes changed, cut or added.
                let mut v = valid.clone();
                for _ in 0..1 + xorshift(&mut seed) % 4 {
                    let at = (xorshift(&mut seed) % (v.len() as u64 + 1)) as usize;
                    let b = alphabet[(xorshift(&mut seed) % alphabet.len() as u64) as usize];
                    match xorshift(&mut seed) % 3 {
                        0 if at < v.len() => v[at] = b,
                        1 => v.truncate(at),
                        _ => v.insert(at.min(v.len()), b),
                    }
                }
                v
            };
            if parse_facts(&input).is_err() {
                errors += 1;
            }
        }
        assert!(errors > 1_000, "most garbage is refused: {errors}");
        // Each of these is refused outright.
        for bad in [
            &b""[..],
            b"\0\0\0",
            b"1234/regular file/660/u/g/1700000000\0\0",
            b"1234/regular file/660/u/g/1700000000\0\0\0\0",
            b"x/regular file/660/u/g/1700000000\0\0\0",
            b"1234/regular file/9z9/u/g/1700000000\0\0\0",
            b"1234/regular file/660/u/g\0\0\0",
            b"1234/regular file/660/u/g/1/extra\0\0\0",
            b"99999999999999999999999/regular file/660/u/g/1\0\0\0",
            b"1234/regular file/660/u/g/99999999999999999999\0\0\0",
        ] {
            assert!(parse_facts(bad).is_err(), "{bad:?}");
        }
    }

    /// A time the device can store but `time` can't show doesn't fail the
    /// facts: the file still opens, saves and shows its Properties.
    #[test]
    fn facts_far_mtime_is_unknown() {
        for mtime in ["99999999999999", "-99999999999999"] {
            let out = facts_out(&format!("5/regular file/644/u/g/{mtime}"), "", "");
            let f = parse_facts(&out).expect("facts");
            assert_eq!(f.size, 5);
            assert!(f.regular);
            assert_eq!(f.modified_unix, None, "{mtime}: unknown, shown as —");
        }
        let f = parse_facts(&facts_out("5/regular file/644/u/g/-60", "", "")).expect("facts");
        assert_eq!(f.modified_unix, Some(-60), "before 1970 is still a time");
    }

    /// Runs device-script arguments with the local shell; `None` when it
    /// was still running after 5 seconds (it is then killed, and a reader
    /// blocked on `fifo` is let go).
    #[cfg(unix)]
    fn run_bounded(args: &[&str], fifo: &std::path::Path) -> Option<std::process::Output> {
        use std::process::{Command, Stdio};
        let mut child = Command::new(args[0])
            .args(&args[1..])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < until {
            if child.try_wait().unwrap().is_some() {
                return Some(child.wait_with_output().unwrap());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = child.kill();
        // Opening the pipe for writing and closing it ends a blocked reader.
        let _ = std::fs::OpenOptions::new().write(true).open(fifo);
        let _ = child.wait();
        None
    }

    #[cfg(unix)]
    fn fifo_and_link(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let fifo = dir.join("p");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let link = dir.join("l");
        std::os::unix::fs::symlink(&fifo, &link).unwrap();
        (fifo, link)
    }

    #[cfg(unix)]
    #[test]
    fn head_script_refuses_a_fifo_and_a_link_to_one() {
        let dir = tempfile::tempdir().unwrap();
        let (fifo, link) = fifo_and_link(dir.path());
        for path in [&fifo, &link] {
            let p = path.to_str().unwrap();
            let out = run_bounded(&file_head_args(p, "10", "MK"), &fifo)
                .unwrap_or_else(|| panic!("{p}: the read blocked on the pipe"));
            assert!(!out.stdout.ends_with(b"MK"), "{p}: no marker");
            assert!(
                String::from_utf8_lossy(&out.stdout).contains(NOT_REGULAR_LINE),
                "{p}: {out:?}"
            );
        }
        // A regular file still reads.
        let file = dir.path().join("f");
        std::fs::write(&file, b"hello").unwrap();
        let out = run_bounded(&file_head_args(file.to_str().unwrap(), "10", "MK"), &fifo)
            .expect("a file reads");
        assert_eq!(out.stdout, b"helloMK");
    }

    #[cfg(unix)]
    #[test]
    fn pages_script_refuses_a_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let (fifo, link) = fifo_and_link(dir.path());
        for path in [&fifo, &link] {
            let p = path.to_str().unwrap();
            let args = pages_args(p, 0, 1, "MK");
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_bounded(&args, &fifo)
                .unwrap_or_else(|| panic!("{p}: the read blocked on the pipe"));
            assert!(!out.stdout.ends_with(b"MK"), "{p}: no marker");
        }
        // The guard comes before `dd`, on every device (`stat -L` may fail
        // on this computer before it).
        let guard = FILE_PAGES_SCRIPT.find(NOT_REGULAR_LINE).expect("guarded");
        assert!(guard < FILE_PAGES_SCRIPT.find("dd if=").unwrap());
        assert!(FILE_PAGES_SCRIPT.contains(r#"[ -f "$1" ] ||"#));
    }

    #[test]
    fn read_pages_uses_dd_with_page_numbers() {
        let args = pages_args("/sdcard/a b'; reboot", 3, 2, "MK");
        assert_eq!(
            args,
            [
                "sh",
                "-c",
                FILE_PAGES_SCRIPT,
                "sh",
                "/sdcard/a b'; reboot",
                "3",
                "2",
                "MK"
            ]
        );
        assert!(!args.iter().any(|a| a.starts_with("if=")), "{args:?}");
        assert!(
            FILE_PAGES_SCRIPT
                .contains(&format!(r#"dd if="$1" bs={HEX_PAGE} skip="$2" count="$3""#)),
            "{FILE_PAGES_SCRIPT}"
        );
        assert!(!FILE_PAGES_SCRIPT.contains("$0"));
    }

    #[test]
    fn read_pages_over_16_refused() {
        assert!(check_pages(0, MAX_PAGES_PER_READ).is_ok());
        assert!(check_pages(1_000, 1).is_ok());
        assert!(check_pages(0, MAX_PAGES_PER_READ + 1).is_err());
        assert!(check_pages(0, 0).is_err());
        assert!(check_pages(u64::MAX / HEX_PAGE + 1, 1).is_err());
    }

    /// The pages script run with the host's shell and `dd`; `stat` is a
    /// stand-in that prints the size, since macOS has no `stat -c`.
    #[cfg(unix)]
    #[test]
    fn read_pages_last_page_short() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let stat = bin.join("stat");
        std::fs::write(
            &stat,
            "#!/bin/sh\nfor a; do :; done\nwc -c < \"$a\" | tr -d ' '\n",
        )
        .unwrap();
        std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let file = dir.path().join("big.bin");
        let total = 3 * HEX_PAGE + 10;
        let data: Vec<u8> = (0..total).map(|n| (n % 251) as u8).collect();
        std::fs::write(&file, &data).unwrap();
        let path = file.to_str().unwrap();
        let args = pages_args(path, 3, 2, "MK0123");
        let out = std::process::Command::new(&args[0])
            .args(&args[1..])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let body = read_marked(out.stdout, "MK0123").expect("the marker came");
        let (got_total, bytes) = parse_pages(body, 2).expect("pages");
        assert_eq!(got_total, total);
        assert_eq!(bytes.len(), 10, "the last page is short");
        assert_eq!(bytes, &data[(3 * HEX_PAGE) as usize..]);
        // Page 1 of 2 reads both whole pages.
        let args = pages_args(path, 1, 2, "MK0123");
        let out = std::process::Command::new(&args[0])
            .args(&args[1..])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let (_, bytes) = parse_pages(read_marked(out.stdout, "MK0123").unwrap(), 2).unwrap();
        assert_eq!(bytes, &data[HEX_PAGE as usize..(3 * HEX_PAGE) as usize]);
        // Answers that aren't pages are refused.
        assert!(parse_pages(b"10\n".to_vec(), 1).is_ok());
        assert!(parse_pages(b"x\nabc".to_vec(), 1).is_err());
        assert!(parse_pages(b"10".to_vec(), 1).is_err());
        assert!(parse_pages(b"\nabc".to_vec(), 1).is_err());
        let mut over = b"999999\n".to_vec();
        over.extend(vec![0u8; HEX_PAGE as usize + 1]);
        assert!(parse_pages(over, 1).is_err(), "more than was asked for");
    }

    #[test]
    fn read_file_sends_sha256_only_when_whole() {
        let small = b"0123456789".to_vec();
        match file_content("/sdcard/a", FileFacts::default(), small.clone()) {
            ToolUpdate::FileContent {
                path,
                facts,
                bytes,
                truncated,
                sha256,
            } => {
                assert_eq!(path, "/sdcard/a");
                assert_eq!(bytes.as_slice(), small.as_slice());
                assert!(!truncated);
                assert_eq!(sha256.as_deref(), Some(sha256_hex(&small).as_str()));
                assert_eq!(facts.file_type, FileType::Text);
            }
            other => panic!("expected FileContent, got {other:?}"),
        }
        let big = vec![b'x'; EDIT_CAP + 1];
        match file_content("/sdcard/b", FileFacts::default(), big) {
            ToolUpdate::FileContent {
                bytes,
                truncated,
                sha256,
                ..
            } => {
                assert_eq!(bytes.len(), EDIT_CAP);
                assert!(truncated);
                assert_eq!(sha256, None);
            }
            other => panic!("expected FileContent, got {other:?}"),
        }
    }

    #[test]
    fn the_facts_script_is_one_shell_line_with_the_marker_last() {
        let args = facts_args("/sdcard/a", "MK");
        assert_eq!(args, ["sh", "-c", FACTS_SCRIPT, "sh", "/sdcard/a", "MK"]);
        assert!(FACTS_SCRIPT.contains(r#"stat -c '%s/%F/%a/%U/%G/%Y' -- "$1""#));
        assert!(FACTS_SCRIPT.contains("stat -c %C"));
        assert!(FACTS_SCRIPT.contains(r#"readlink -- "$1""#));
        assert!(!FACTS_SCRIPT.contains("$0"));
        // It parses as shell.
        for script in [FACTS_SCRIPT, FILE_PAGES_SCRIPT] {
            let out = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        }
    }

    /// The facts script run with the host's shell and `readlink` on a link;
    /// `stat` is a stand-in (macOS has no `stat -c`) that answers the label
    /// request with nothing and fails, as a device without labels would.
    #[cfg(unix)]
    #[test]
    fn the_facts_script_runs_with_a_stand_in_stat() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let stat = bin.join("stat");
        std::fs::write(
            &stat,
            "#!/bin/sh\n[ \"$2\" = %C ] && exit 1\necho '12/symbolic link/777/root/root/1700000000'\n",
        )
        .unwrap();
        std::fs::set_permissions(&stat, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("-link");
        std::os::unix::fs::symlink("/data/target file", &link).unwrap();
        let args = facts_args(link.to_str().unwrap(), "MK42");
        let out = std::process::Command::new(args[0])
            .args(&args[1..])
            .env(
                "PATH",
                format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let raw = read_marked(out.stdout, "MK42").expect("the marker came");
        let f = parse_facts(&raw).expect("facts");
        assert_eq!(f.link_target.as_deref(), Some("/data/target file"));
        assert_eq!(f.label, None);
        assert_eq!(f.size, 12);
        assert!(!f.regular);
    }

    #[test]
    fn facts_debug_is_plain() {
        let f = FileFacts::default();
        assert!(format!("{f:?}").contains("FileFacts"));
    }

    #[test]
    fn new_file_request_checks_name() {
        use crate::tools::FileOpRequest;
        use aemu_adb::FsOp;
        for bad in ["a/b", "..", ".", "", "x\ry", "a\u{202e}b"] {
            let e = crate::tools::files::op_plan(FileOpRequest::NewFile {
                parent: "/sdcard".into(),
                name: bad.into(),
            })
            .expect_err(bad);
            assert_eq!(e.title, "That name can't be used", "{bad:?}");
        }
        let e = crate::tools::files::op_plan(FileOpRequest::NewFile {
            parent: "-x".into(),
            name: "a.txt".into(),
        })
        .expect_err("not a path");
        assert_eq!(e.title, "That isn't a device path");
        let plan = crate::tools::files::op_plan(FileOpRequest::NewFile {
            parent: "/sdcard/".into(),
            name: "notes.txt".into(),
        })
        .expect("a good name");
        assert_eq!(plan.op, FsOp::NewFile("/sdcard/notes.txt".into()));
        assert_eq!(plan.at, "/sdcard/notes.txt");
        assert_eq!(plan.summary, "Created the file notes.txt");
        let req = FileOpRequest::NewFile {
            parent: "/sdcard".into(),
            name: "n".into(),
        };
        assert_eq!(
            crate::tools::ToolCommand::FileOp(req).action_key(),
            crate::tools::ToolCommand::FileOp(FileOpRequest::Delete("/sdcard/n".into()))
                .action_key(),
            "one change to a name at a time"
        );
    }
}
