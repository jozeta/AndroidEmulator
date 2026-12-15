//! Parsers for untrusted device output (`pm`, `ps`, `ls -la`, logcat, install
//! messages). Pure functions over `&str`: they never panic and cap every
//! parsed string at [`MAX_LINE_BYTES`].

/// Every parsed string is cut to at most this many bytes (on a char boundary).
pub const MAX_LINE_BYTES: usize = 4096;

use crate::plain::sanitize_line;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    pub package: String,
    pub apk_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    /// The state letter of `ps` (R running, S sleeping, ...).
    pub state: String,
    pub name: String,
    /// Resident memory in KiB (`RSS`), when the device reported it.
    pub rss_kb: Option<u64>,
    /// CPU use averaged since the process started (`%CPU`), in tenths of a
    /// percent (`125` is 12.5 %), when the device reported it.
    pub cpu_tenths: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Dir,
    File,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The name as the device sent it (cut to [`MAX_LINE_BYTES`]): the only
    /// form to build a device path from. Never draw it.
    pub name: String,
    /// `name` made plain text, for drawing only.
    pub display_name: String,
    pub kind: FileKind,
    pub size: Option<u64>,
    pub mode: String,
    pub owner: String,
    pub group: String,
    /// The SELinux label (`ls -Z`), when the listing had one: `None` for
    /// listings without the column and for the `?` the device prints for an
    /// unreadable label.
    pub context: Option<String>,
    pub modified: String,
    pub link_target: Option<String>,
    /// Whether `name` is certain. A link whose line holds more than one
    /// ` -> ` can't be split into name and target, so the name could be
    /// wrong: such an entry must not be opened or pulled.
    pub exact: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Verbose,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn from_char(c: char) -> Option<Self> {
        Some(match c {
            'V' => Self::Verbose,
            'D' => Self::Debug,
            'I' => Self::Info,
            'W' => Self::Warn,
            'E' => Self::Error,
            'F' => Self::Fatal,
            _ => return None,
        })
    }

    pub fn as_char(self) -> char {
        match self {
            Self::Verbose => 'V',
            Self::Debug => 'D',
            Self::Info => 'I',
            Self::Warn => 'W',
            Self::Error => 'E',
            Self::Fatal => 'F',
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub time: String,
    pub pid: u32,
    pub tid: u32,
    pub level: LogLevel,
    pub tag: String,
    pub message: String,
    pub process: Option<String>,
}

/// Whether `s` is a valid Android package name (see the global constraints).
pub fn valid_package_name(s: &str) -> bool {
    if s.len() > 255 {
        return false;
    }
    let mut segments = s.split('.');
    let Some(first) = segments.next() else {
        return false;
    };
    let mut chars = first.chars();
    let head_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
    if !head_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let mut rest = 0;
    for seg in segments {
        rest += 1;
        if seg.is_empty() || !seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    rest > 0
}

/// `s` cut to at most [`MAX_LINE_BYTES`] bytes on a char boundary and made
/// plain single-line text (see [`sanitize_line`]): every device string
/// parsed here goes through it, once, when it arrives.
fn cap(s: &str) -> String {
    cap_to(s, MAX_LINE_BYTES)
}

/// `s` cut like [`cap`] but left as the device sent it.
fn cap_raw(s: &str) -> String {
    s[..floor_boundary(s, MAX_LINE_BYTES)].to_owned()
}

fn floor_boundary(s: &str, max: usize) -> usize {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn cap_to(s: &str, max: usize) -> String {
    sanitize_line(&s[..floor_boundary(s, max)], false)
}

/// Splits off the first whitespace-delimited field; the rest keeps its text
/// after the separating whitespace.
fn next_field(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    Some((&s[..end], s[end..].trim_start()))
}

/// Parses `pm list packages -f` output, sorted by package.
pub fn parse_package_list(out: &str) -> Vec<PackageInfo> {
    let mut v: Vec<PackageInfo> = out
        .lines()
        .filter_map(|l| {
            let (path, pkg) = l.trim_end().strip_prefix("package:")?.rsplit_once('=')?;
            valid_package_name(pkg).then(|| PackageInfo {
                package: pkg.to_owned(),
                apk_path: cap(path),
            })
        })
        .collect();
    v.sort_by(|a, b| a.package.cmp(&b.package));
    v
}

/// Parses `pm path` output (`package:<abs path>` lines).
pub fn parse_apk_paths(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let p = l.trim_end().strip_prefix("package:")?;
            p.starts_with('/').then(|| cap(p))
        })
        .collect()
}

/// The columns of a `ps` listing, in the order the device printed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PsCol {
    Pid,
    Ppid,
    User,
    State,
    Rss,
    Cpu,
    /// A column this parser doesn't read (its value is skipped).
    Other,
}

/// The column order of the old listing (`PID PPID USER S NAME`), used when
/// no header line came.
const PS_OLD_COLUMNS: [PsCol; 4] = [PsCol::Pid, PsCol::Ppid, PsCol::User, PsCol::State];

/// The columns a header line names (all but the last, `NAME`, which keeps
/// its spaces), or `None` if `line` isn't a `ps` header.
fn ps_header(line: &str) -> Option<Vec<PsCol>> {
    let names: Vec<&str> = line.split_whitespace().collect();
    if names.first() != Some(&"PID") || names.last() != Some(&"NAME") || names.len() > 16 {
        return None;
    }
    let cols: Vec<PsCol> = names[..names.len() - 1]
        .iter()
        .map(|n| match *n {
            "PID" => PsCol::Pid,
            "PPID" => PsCol::Ppid,
            "USER" => PsCol::User,
            "S" => PsCol::State,
            "RSS" => PsCol::Rss,
            "%CPU" => PsCol::Cpu,
            _ => PsCol::Other,
        })
        .collect();
    let has = |c| cols.contains(&c);
    (has(PsCol::Ppid) && has(PsCol::User) && has(PsCol::State)).then_some(cols)
}

/// A memory size as `ps` prints it, in KiB: plain digits are KiB; toybox
/// shortens wide values with a unit (`1.5M`). `None` for anything else.
fn parse_kib(t: &str) -> Option<u64> {
    let (number, unit) = match t.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&t[..i], c),
        _ => (t, 'K'),
    };
    let scale: u64 = match unit.to_ascii_uppercase() {
        'K' => 1,
        'M' => 1 << 10,
        'G' => 1 << 20,
        'T' => 1 << 30,
        _ => return None,
    };
    let tenths = parse_tenths(number)?;
    u64::from(tenths).checked_mul(scale).map(|v| v / 10)
}

/// A non-negative decimal (`12.5`, `100`) in tenths (`125`, `1000`); further
/// digits are cut. `None` for anything else or a value past `u32`.
fn parse_tenths(t: &str) -> Option<u32> {
    let (whole, frac) = t.split_once('.').unwrap_or((t, ""));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !(frac.is_empty() || digits(frac)) {
        return None;
    }
    let tenth = frac.bytes().next().map_or(0, |b| u32::from(b - b'0'));
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(10)?
        .checked_add(tenth)
}

/// Parses `ps -A -o PID,PPID,USER,S,RSS,%CPU,NAME` output, or the old
/// `-o PID,PPID,USER,S,NAME` one: a header line before the first row says
/// which columns came (without one, rows are read in the old order). `RSS` and
/// `%CPU` that can't be read stay unknown; a row without a pid, parent or
/// name is skipped.
pub fn parse_ps(out: &str) -> Vec<ProcessInfo> {
    let mut cols: Vec<PsCol> = PS_OLD_COLUMNS.to_vec();
    // Only a header before the first process row counts: a later "header"
    // can't change how the rows are read (noise lines before it don't count
    // as rows).
    let mut rows_seen = false;
    out.lines()
        .filter_map(|l| {
            if !rows_seen && let Some(header) = ps_header(l) {
                cols = header;
                return None;
            }
            let row = ps_row(l, &cols)?;
            rows_seen = true;
            Some(row)
        })
        .collect()
}

/// One `ps` row read in the order of `cols`; `None` for a line that isn't one.
fn ps_row(l: &str, cols: &[PsCol]) -> Option<ProcessInfo> {
    let mut rest = l;
    let (mut pid, mut ppid, mut user, mut state) = (None, None, "", "");
    let (mut rss_kb, mut cpu_tenths) = (None, None);
    for col in cols {
        let (value, r) = next_field(rest)?;
        rest = r;
        match col {
            PsCol::Pid => pid = value.parse::<u32>().ok(),
            PsCol::Ppid => ppid = value.parse::<u32>().ok(),
            PsCol::User => user = value,
            PsCol::State => state = value,
            PsCol::Rss => rss_kb = parse_kib(value),
            PsCol::Cpu => cpu_tenths = parse_tenths(value),
            PsCol::Other => {}
        }
    }
    let name = rest.trim();
    if name.is_empty() {
        return None;
    }
    Some(ProcessInfo {
        pid: pid?,
        ppid: ppid?,
        user: cap(user),
        state: cap(state),
        name: cap(name),
        rss_kb,
        cpu_tenths,
    })
}

/// Whether `t` is what `ls -l` prints as the size column: digits, or
/// `major,` of a device node.
fn is_size_token(t: &str) -> bool {
    let digits = t.strip_suffix(',').unwrap_or(t);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn parse_ls_line(l: &str) -> Option<FileEntry> {
    let (mode, r) = next_field(l)?;
    let kind = match mode.chars().next()? {
        'd' => FileKind::Dir,
        '-' => FileKind::File,
        'l' => FileKind::Symlink,
        'c' | 'b' | 'p' | 's' => FileKind::Other,
        _ => return None,
    };
    let (links, r) = next_field(r)?;
    // A links column that isn't a number means another column order (or an
    // `ls` without it): the row can't be read reliably.
    if !links.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (owner, r) = next_field(r)?;
    let (group, r) = next_field(r)?;
    // `ls -lZ` puts the SELinux label between the group and the size. The
    // size is all digits (or `major,` of a device node), so any other token
    // there is the label; `?` is the device's "unknown".
    let (token, after) = next_field(r)?;
    let (context, r) = if is_size_token(token) {
        (None, r)
    } else {
        ((token != "?").then(|| cap(token)), after)
    };
    let (size, mut r) = next_field(r)?;
    let size = if size.ends_with(',') {
        // Device node: "major," then the minor number.
        r = next_field(r)?.1;
        None
    } else {
        Some(size.parse::<u64>().ok()?)
    };
    let (date, r) = next_field(r)?;
    // The name starts one separator after the time and is kept exactly,
    // leading spaces included.
    let r = r.trim_start();
    let time_end = r.find(char::is_whitespace)?;
    let (time, rest) = (&r[..time_end], &r[time_end..]);
    let mut chars = rest.chars();
    chars.next();
    let rest = chars.as_str().trim_end_matches(['\r', '\n']);
    if rest.is_empty() {
        return None;
    }
    // `name -> target` only splits unambiguously with one arrow.
    let (name, link_target, exact) = match (kind, rest.matches(" -> ").count()) {
        (FileKind::Symlink, 1) => {
            let (n, t) = rest.split_once(" -> ")?;
            (n, Some(cap(t)), true)
        }
        (FileKind::Symlink, 0) => (rest, None, true),
        (FileKind::Symlink, _) => (rest, None, false),
        _ => (rest, None, true),
    };
    if name == "." || name == ".." {
        return None;
    }
    Some(FileEntry {
        name: cap_raw(name),
        display_name: cap(name),
        kind,
        size,
        mode: cap(mode),
        owner: cap(owner),
        group: cap(group),
        context,
        modified: cap(&format!("{date} {time}")),
        link_target,
        exact,
    })
}

/// The number of lines of `ls -l` output that look like entries (a mode
/// column such as `drwxr-xr-x`) but could not be read, so their rows would be
/// missing: the label in another place, or an `ls` without the links column.
/// The `.` and `..` rows are skipped on purpose and don't count.
pub fn dropped_ls_rows(out: &str) -> usize {
    out.lines()
        .filter(|l| {
            let mode = l.split_whitespace().next().unwrap_or("");
            let b = mode.as_bytes();
            let looks = (10..=11).contains(&b.len())
                && b"-dlcbps".contains(&b[0])
                && b[1..10].iter().all(|c| b"rwxsStT-".contains(c));
            let dot = l.trim_end().ends_with(" .") || l.trim_end().ends_with(" ..");
            looks && !dot && parse_ls_line(l).is_none()
        })
        .count()
}

/// Parses toybox `ls -la` or `ls -laZ` output: directories first, then by name.
pub fn parse_ls_la(out: &str) -> Vec<FileEntry> {
    let mut v: Vec<FileEntry> = out.lines().filter_map(parse_ls_line).collect();
    v.sort_by(|a, b| (a.kind != FileKind::Dir, &a.name).cmp(&(b.kind != FileKind::Dir, &b.name)));
    v
}

/// A file found by a search of a whole folder tree: the `ls` row, and the
/// file's full path (a row's `name` is one path part, so a search result
/// can't be a plain [`FileEntry`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEntry {
    /// The full device path, as the device printed it with `ls -b`'s
    /// backslash escapes undone. Never draw it.
    pub path: String,
    /// The row. `name` is the last part of `path` only; `exact` is false
    /// when the path holds an escape that isn't understood (the path could
    /// be wrong, so the file must not be opened).
    pub entry: FileEntry,
}

/// Undoes the `\ ` and `\\` escapes of `ls -b`; the second value says whether
/// every backslash was one of those (otherwise the path is not certain).
fn unescape_ls(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len());
    let mut certain = true;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(' ') => out.push(' '),
            Some('\\') => out.push('\\'),
            other => {
                // Not understood: kept as printed, and the path is uncertain.
                certain = false;
                out.push('\\');
                out.extend(other);
            }
        }
    }
    (out, certain)
}

/// Parses the output of `ls -lab` or `ls -labZ` over files named by their
/// full paths (`find ... -exec ls -labZ {} +`): newest first, then by path.
/// Rows whose name isn't an absolute path are left out.
pub fn parse_recent_ls(out: &str) -> Vec<RecentEntry> {
    let mut v: Vec<RecentEntry> = out
        .lines()
        .filter_map(parse_ls_line)
        .filter_map(|mut entry| {
            let (path, certain) = unescape_ls(&entry.name);
            if !path.starts_with('/') {
                return None;
            }
            let last = path.rsplit('/').next().unwrap_or("").to_owned();
            entry.display_name = cap(&last);
            entry.name = last;
            entry.exact = entry.exact && certain;
            Some(RecentEntry { path, entry })
        })
        .collect();
    v.sort_by(|a, b| {
        (std::cmp::Reverse(&a.entry.modified), &a.path)
            .cmp(&(std::cmp::Reverse(&b.entry.modified), &b.path))
    });
    v
}

/// Parses one `logcat -v threadtime` line.
pub fn parse_threadtime(line: &str) -> Option<LogLine> {
    let (date, r) = next_field(line)?;
    let (clock, r) = next_field(r)?;
    let (pid, r) = next_field(r)?;
    let (tid, r) = next_field(r)?;
    let (level, r) = next_field(r)?;
    let mut lc = level.chars();
    let level = LogLevel::from_char(lc.next()?)?;
    if lc.next().is_some() {
        return None;
    }
    let (tag, message) = r.split_once(':')?;
    let message = message.strip_prefix(' ').unwrap_or(message);
    let message = message.trim_end_matches(['\r', '\n']);
    Some(LogLine {
        time: cap(&format!("{date} {clock}")),
        pid: pid.parse().ok()?,
        tid: tid.parse().ok()?,
        level,
        tag: cap(tag.trim()),
        message: cap(message),
        process: None,
    })
}

/// The inverse of [`parse_threadtime`].
pub fn format_threadtime(l: &LogLine) -> String {
    format!(
        "{} {:>5} {:>5} {} {}: {}",
        l.time,
        l.pid,
        l.tid,
        l.level.as_char(),
        l.tag,
        l.message
    )
}

/// A short reason for a failed `adb install` output.
pub fn install_failure_reason(text: &str) -> String {
    if let Some((_, after)) = text.split_once("Failure [") {
        let end = after.find([':', ']']).unwrap_or(after.len());
        let code = after[..end].trim();
        if !code.is_empty() {
            return cap_to(code, 200);
        }
    }
    let last = text
        .lines()
        .map(str::trim)
        .rfind(|l| !l.is_empty())
        .unwrap_or("");
    cap_to(last, 200)
}

/// Whether the screen is on, from `dumpsys power` output: the
/// `mWakefulness=` line (`Awake` is on; `Asleep`, `Dozing` and `Dreaming`
/// are off). `None` if the line or its value is missing or unknown.
pub fn parse_wakefulness(out: &str) -> Option<bool> {
    let value = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("mWakefulness="))?;
    match value.trim() {
        "Awake" => Some(true),
        "Asleep" | "Dozing" | "Dreaming" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::*;

    #[test]
    fn device_strings_are_plain_when_they_arrive() {
        // Process names and users.
        let ps = parse_ps("  12   1 ro\x1bot S evil\u{202e}gpj\x07 \n");
        assert_eq!(ps.len(), 1, "{ps:?}");
        assert_eq!(ps[0].user, "ro\u{241b}ot");
        assert_eq!(ps[0].name, "evilgpj\u{2407}");
        // File names, link targets and the other columns.
        let ls = parse_ls_la(
            "lrwxrwxrwx 1 ro\x1bot root 7 2024-01-01 10:00 a\x1b[2Jb\u{202e}c -> /x\ty\u{200b}z\n",
        );
        assert_eq!(ls.len(), 1, "{ls:?}");
        assert_eq!(ls[0].display_name, "a\u{241b}[2Jbc");
        assert_eq!(ls[0].name, "a\x1b[2Jb\u{202e}c");
        assert_eq!(ls[0].owner, "ro\u{241b}ot");
        assert_eq!(ls[0].link_target.as_deref(), Some("/x\u{2409}yz"));
        // A log line's tag and message.
        let l = parse_threadtime("12-15 10:00:00.000  1  2 I Ta\x1bg: m\u{0}sg").unwrap();
        assert_eq!(
            (l.tag.as_str(), l.message.as_str()),
            ("Ta\u{241b}g", "m\u{2400}sg")
        );
        // The reason of a failed install.
        assert_eq!(install_failure_reason("bo\x1bom\n"), "bo\u{241b}om");
    }

    #[test]
    fn leading_spaces_stay_part_of_the_name() {
        let ls = parse_ls_la(
            "-rw-r--r-- 1 root root 3 2024-01-01 10:00   two lead\n-rw-r--r-- 1 root root 3 2024-01-01 10:00 plain\n",
        );
        let names: Vec<_> = ls.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["  two lead", "plain"]);
        assert!(ls.iter().all(|e| e.exact));
    }

    #[test]
    fn a_link_line_with_two_arrows_has_no_certain_name() {
        let ls = parse_ls_la(
            "lrwxrwxrwx 1 root root 7 2024-01-01 10:00 a -> b -> /x\nlrwxrwxrwx 1 root root 7 2024-01-01 10:00 ok -> /x\n-rw-r--r-- 1 root root 3 2024-01-01 10:00 f -> g\n",
        );
        let by = |n: &str| ls.iter().find(|e| e.name.starts_with(n)).unwrap();
        assert!(!by("a").exact, "{ls:?}");
        assert!(by("ok").exact && by("ok").link_target.as_deref() == Some("/x"));
        // A plain file's name is the whole rest of the line, arrow or not.
        assert!(by("f").exact && by("f").name == "f -> g");
    }

    #[test]
    fn an_escaped_newline_in_a_name_stays_one_entry() {
        // What `ls -lab` prints for a file named
        // "x<LF>-rwxr-xr-x 1 root root 5 2024-01-01 10:00 fake".
        let out = "-rw-r--r-- 1 root root 3 2024-01-01 10:00 x\\n-rwxr-xr-x 1 root root 5 2024-01-01 10:00 fake\n";
        let ls = parse_ls_la(out);
        assert_eq!(ls.len(), 1, "{ls:?}");
        assert!(ls[0].name.starts_with("x\\n-rwxr"));
    }

    #[test]
    fn recent_listing_parses_full_paths() {
        let r = parse_recent_ls(FIND_RECENT_LS);
        let paths: Vec<&str> = r.iter().map(|e| e.path.as_str()).collect();
        // Newest first; `\ ` is a space again; a colon stays in the path.
        assert_eq!(
            paths,
            [
                "/sdcard/Download/x\\101y.txt",
                "/sdcard/Download/a:b.txt",
                "/sdcard/My Documents/to do.txt",
                "/sdcard/Download/notes.txt",
            ]
        );
        let todo = &r[2];
        assert_eq!(todo.entry.name, "to do.txt");
        assert!(!todo.entry.name.contains('/'));
        assert!(todo.entry.exact);
        assert_eq!(todo.entry.size, Some(412));
        assert_eq!(
            todo.entry.context.as_deref(),
            Some("u:object_r:sdcardfs:s0")
        );
        // An escape that isn't understood makes the path uncertain.
        assert!(!r[0].entry.exact, "{:?}", r[0]);
        // Rows that don't name an absolute path are dropped.
        assert!(parse_recent_ls("-rw-r--r-- 1 root root 3 2026-12-15 10:00 rel.txt\n").is_empty());
    }

    #[test]
    fn screen_on_parses_wakefulness() {
        let dump = |v: &str| {
            format!(
                "Power Manager State:\n  mWakefulnessChanging=false\n  mWakefulness={v}\n  mWakeLockSummary=0x0\n"
            )
        };
        assert_eq!(parse_wakefulness(&dump("Awake")), Some(true));
        assert_eq!(parse_wakefulness(&dump("Asleep")), Some(false));
        assert_eq!(parse_wakefulness(&dump("Dozing")), Some(false));
        assert_eq!(parse_wakefulness(&dump("Dreaming")), Some(false));
        assert_eq!(parse_wakefulness("  mWakefulness=Awake"), Some(true));
        assert_eq!(parse_wakefulness(&dump("Sideways")), None);
        assert_eq!(parse_wakefulness("  mWakefulnessChanging=false\n"), None);
        assert_eq!(parse_wakefulness(""), None);
    }

    #[test]
    fn packages_split_at_the_last_equals() {
        let p = parse_package_list(PM_LIST_PACKAGES_F);
        assert_eq!(p.len(), 3);
        let weird = p
            .iter()
            .find(|x| x.package == "org.example.weird")
            .expect("weird");
        assert_eq!(
            weird.apk_path,
            "/data/app/~~aGVsbG8=/org.example.weird=name-1/base.apk"
        );
        let names: Vec<_> = p.iter().map(|x| x.package.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[test]
    fn package_names_are_validated() {
        for ok in ["com.example.notes", "a.b_c", "A1.b"] {
            assert!(valid_package_name(ok), "{ok}");
        }
        let exact = format!("{}.b", "a".repeat(253));
        assert_eq!(exact.len(), 255);
        assert!(valid_package_name(&exact));
        let long = format!("{}.b", "a".repeat(256));
        for bad in ["", "com", "com.x;rm", "-x.y", ".a.b", "a..b", "a.b ", &long] {
            assert!(!valid_package_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn apk_paths_parse() {
        let p = parse_apk_paths(PM_PATH_SPLIT);
        assert_eq!(p.len(), 2);
        assert!(p[0].ends_with("base.apk"));
        assert!(p[1].ends_with("split_config.arm64_v8a.apk"));
    }

    #[test]
    fn ps_extended_columns_parse() {
        let p = parse_ps(PS_A_EXTENDED);
        assert_eq!(p.len(), 6, "{p:?}");
        let s = p.iter().find(|x| x.pid == 1830).expect("1830");
        assert_eq!(
            (s.ppid, s.user.as_str(), s.state.as_str()),
            (412, "system", "S")
        );
        assert_eq!(s.name, "system_server");
        assert_eq!(s.rss_kb, Some(312_448));
        assert_eq!(s.cpu_tenths, Some(125));
        let n = p.iter().find(|x| x.pid == 4100).expect("4100");
        assert_eq!(n.name, "com.example.notes:sync");
        assert_eq!((n.rss_kb, n.cpu_tenths), (Some(51_200), Some(0)));
        // Odd values stay unknown; the row stays.
        let odd = parse_ps(
            "PID PPID USER S RSS %CPU NAME\n 7 1 root S 1.5M 100 a b\n 8 1 root S x -3 c\n 9 1 root S 99999999999999999999 1.25 d\n",
        );
        assert_eq!(odd.len(), 3, "{odd:?}");
        assert_eq!(odd[0].name, "a b");
        assert_eq!((odd[0].rss_kb, odd[0].cpu_tenths), (Some(1536), Some(1000)));
        assert_eq!((odd[1].rss_kb, odd[1].cpu_tenths), (None, None));
        assert_eq!((odd[2].rss_kb, odd[2].cpu_tenths), (None, Some(12)));
    }

    #[test]
    fn noise_before_the_header_does_not_hide_it() {
        let out = format!("WARNING: linker: libfoo.so has text relocations\n{PS_A_EXTENDED}");
        let p = parse_ps(&out);
        assert_eq!(p.len(), parse_ps(PS_A_EXTENDED).len());
        let init = p.iter().find(|x| x.pid == 1).expect("init");
        assert_eq!((init.rss_kb, init.name.as_str()), (Some(11204), "init"));
    }

    #[test]
    fn a_header_after_the_first_row_is_not_a_header() {
        // A forged header further down (a process can't print one, but the
        // parser must not trust it) changes no column.
        let out = format!("{PS_A_EXTENDED} PID PPID USER S NAME\n 9 1 root S 100 1.0 x\n");
        let p = parse_ps(&out);
        let x = p.iter().find(|x| x.pid == 9).expect("9");
        assert_eq!(
            (x.rss_kb, x.cpu_tenths, x.name.as_str()),
            (Some(100), Some(10), "x")
        );
        // Before any row a header is still read.
        let p = parse_ps("\n PID PPID USER S NAME\n 9 1 root S x y\n");
        assert_eq!(p[0].name, "x y");
    }

    #[test]
    fn ps_old_columns_still_parse() {
        let p = parse_ps(PS_A);
        assert_eq!(p.len(), 6);
        assert!(
            p.iter()
                .all(|x| x.rss_kb.is_none() && x.cpu_tenths.is_none())
        );
        // Without any header, rows are read in the old column order.
        let p = parse_ps("  12   1 root S adbd\n");
        assert_eq!((p[0].pid, p[0].name.as_str()), (12, "adbd"));
    }

    #[test]
    fn ps_parses_rows_and_skips_header() {
        let p = parse_ps(PS_A);
        assert_eq!(p.len(), 6);
        let n = p.iter().find(|x| x.pid == 4021).expect("4021");
        assert_eq!(n.ppid, 412);
        assert_eq!(n.user, "u0_a190");
        assert_eq!(n.state, "R");
        assert_eq!(n.name, "com.example.notes");
        assert!(parse_ps("garbage\n").is_empty());
    }

    #[test]
    fn ls_handles_spaces_symlinks_and_devices() {
        let e = parse_ls_la(LS_LA_SDCARD);
        assert_eq!(e.len(), 6);
        let first: Vec<_> = e[..3].iter().map(|x| (x.kind, x.name.as_str())).collect();
        assert_eq!(
            first,
            [
                (FileKind::Dir, "Alarms"),
                (FileKind::Dir, "Android"),
                (FileKind::Dir, "My Documents")
            ]
        );
        let notes = e.iter().find(|x| x.name == "notes.txt").expect("notes");
        assert_eq!(notes.kind, FileKind::File);
        assert_eq!(notes.size, Some(18234));
        assert_eq!(notes.modified, "2026-12-15 10:02");
        let link = e.iter().find(|x| x.name == "sdcard").expect("sdcard");
        assert_eq!(link.kind, FileKind::Symlink);
        assert_eq!(link.link_target.as_deref(), Some("/storage/self/primary"));
        let null = e.iter().find(|x| x.name == "null").expect("null");
        assert_eq!(null.kind, FileKind::Other);
        assert_eq!(null.size, None);
    }

    #[test]
    fn logcat_threadtime_lines_parse() {
        let lines: Vec<&str> = LOGCAT_THREADTIME.lines().collect();
        let l = parse_threadtime(lines[1]).expect("line");
        assert_eq!(l.time, "12-15 10:23:45.678");
        assert_eq!((l.pid, l.tid), (1830, 1851));
        assert_eq!(l.level, LogLevel::Info);
        assert_eq!(l.tag, "ActivityManager");
        assert!(l.message.starts_with("Start proc 4021"));
        assert_eq!(l.process, None);
        let libc = parse_threadtime(lines[5]).expect("libc");
        assert_eq!(libc.tag, "libc");
        assert_eq!(libc.level, LogLevel::Fatal);
        assert!(parse_threadtime(lines[0]).is_none());
        assert!(LogLevel::Verbose < LogLevel::Debug);
        assert!(LogLevel::Debug < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Warn);
        assert!(LogLevel::Warn < LogLevel::Error);
        assert!(LogLevel::Error < LogLevel::Fatal);
        for c in "VDIWEF".chars() {
            assert_eq!(LogLevel::from_char(c).map(LogLevel::as_char), Some(c));
        }
        for i in [2, 3, 4] {
            assert_eq!(
                format_threadtime(&parse_threadtime(lines[i]).expect("p")),
                lines[i]
            );
        }
    }

    #[test]
    fn install_failure_reason_is_extracted() {
        assert_eq!(
            install_failure_reason(INSTALL_NO_ABIS),
            "INSTALL_FAILED_NO_MATCHING_ABIS"
        );
        assert_eq!(install_failure_reason("boom\n"), "boom");
    }

    #[test]
    fn hostile_input_never_panics_and_is_capped() {
        // 1 ASCII byte + 3-byte chars: byte 4096 falls inside a char.
        let huge = format!("a{}", "€".repeat(MAX_LINE_BYTES));
        let line = format!("-rw-r--r-- 1 a b 5 2026-12-15 10:02 {huge}");
        let e = parse_ls_la(&line);
        assert_eq!(e.len(), 1);
        assert!(e[0].name.len() <= MAX_LINE_BYTES && e[0].name.len() > MAX_LINE_BYTES - 3);
        for s in ["", " ", "package:", "package:=", "1 2", "12-15", "x\0y\r\n"] {
            let _ = parse_package_list(s);
            let _ = parse_apk_paths(s);
            let _ = parse_ps(s);
            let _ = parse_ls_la(s);
            let _ = parse_threadtime(s);
            let _ = install_failure_reason(s);
        }
        let t = format!("12-15 10:23:45.678 1 2 I {huge}: {huge}");
        let l = parse_threadtime(&t).expect("parse");
        assert!(l.tag.len() <= MAX_LINE_BYTES && l.message.len() <= MAX_LINE_BYTES);
    }

    #[test]
    fn parse_reads_selinux_context_after_group() {
        let e = parse_ls_la(LS_LABZ_APPDATA);
        let by = |n: &str| e.iter().find(|x| x.name == n).expect(n);
        let db = by("notes.db");
        assert_eq!(db.context.as_deref(), Some("u:object_r:app_data_file:s0"));
        assert_eq!(
            (db.owner.as_str(), db.group.as_str()),
            ("u0_a190", "u0_a190")
        );
        assert_eq!(db.size, Some(8192));
        assert_eq!(db.modified, "2026-12-15 10:02");
        assert_eq!(db.mode, "-rw-rw----");
        assert_eq!(by("databases").kind, FileKind::Dir);
        let link = by("current");
        assert_eq!(link.link_target.as_deref(), Some("notes.db"));
        assert_eq!(link.context.as_deref(), Some("u:object_r:app_data_file:s0"));
        assert!(e.iter().all(|x| x.name != "." && x.name != ".."));
    }

    #[test]
    fn parse_old_rows_still_work() {
        let e = parse_ls_la(LS_LA_SDCARD);
        assert_eq!(e.len(), 6);
        assert!(e.iter().all(|x| x.context.is_none()), "{e:?}");
        let null = e.iter().find(|x| x.name == "null").expect("null");
        assert_eq!(null.size, None);
        assert_eq!(null.context, None);
    }

    #[test]
    fn parse_question_mark_context_is_none() {
        let e = parse_ls_la(LS_LABZ_APPDATA);
        let odd = e.iter().find(|x| x.name == "odd label.txt").expect("odd");
        assert_eq!(odd.context, None);
        assert_eq!(odd.size, Some(17));
        assert_eq!(odd.modified, "2026-12-15 10:03");
    }

    #[test]
    fn a_device_node_with_a_context_keeps_its_size_split() {
        let e = parse_ls_la(
            "crw-rw-rw- 1 root root u:object_r:null_device:s0 1, 3 2026-12-15 09:58 null\n",
        );
        assert_eq!(e.len(), 1, "{e:?}");
        assert_eq!(e[0].context.as_deref(), Some("u:object_r:null_device:s0"));
        assert_eq!(e[0].size, None);
        assert_eq!(e[0].name, "null");
    }

    #[test]
    fn a_hostile_context_is_plain_text() {
        let e = parse_ls_la("-rw-r--r-- 1 root root u:obj\x1b[2Ject 3 2024-01-01 10:00 f\n");
        assert_eq!(e[0].context.as_deref(), Some("u:obj\u{241b}[2Ject"));
    }
}
