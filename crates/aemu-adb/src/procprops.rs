//! The properties of one process (the Processes tab's Properties window):
//! its state, owner, times, memory, SELinux context, executable, working
//! directory and root, read from `/proc` with one fixed device script. As
//! in [`crate::procdetail`], everything `/proc` says comes from an untrusted
//! guest: each field is parsed strictly, capped and kept as plain text; a
//! field the device would not show stays `None`.

use crate::{Adb, AdbError, MAX_PID, plain, validate_serial};
use std::time::Duration;

/// Most output bytes of [`Adb::process_properties`] kept.
pub const PROPS_CAP: usize = 64 * 1024;
/// Longest [`Adb::process_properties`] runs.
pub const PROPS_TIMEOUT: Duration = Duration::from_secs(15);
/// Most characters of a short field (a name, a user, an SELinux label).
pub const SHORT_FIELD: usize = 256;
/// Most characters of a path.
pub const PATH_FIELD: usize = 4096;

/// A path the device gave: `shown` is its plain text; `exact` is the path
/// itself, only when it is absolute and holds nothing that plain text would
/// change (so the Files tab may go there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePath {
    pub shown: String,
    pub exact: Option<String>,
}

/// The facts of a process's executable file (`stat -L` of `/proc/<pid>/exe`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExeFacts {
    pub size: Option<u64>,
    /// The permission bits, special bits included (`0o755`).
    pub mode: Option<u32>,
    /// The mode as `ls` writes it (`-rwxr-xr-x`).
    pub mode_text: Option<String>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// The modification time, as the device's local time.
    pub modified: Option<String>,
    /// The file's SELinux label.
    pub label: Option<String>,
}

/// The properties of one process (see the module notes).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcessProperties {
    pub pid: u32,
    /// The kernel's name of the process (`comm`, at most 15 bytes).
    pub name: Option<String>,
    /// The state letter (`R`, `S`, `D`, `Z`, `T`, ...).
    pub state: Option<String>,
    pub ppid: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// The owner's user name.
    pub user: Option<String>,
    pub threads: Option<u32>,
    /// When it started, as the device's local time
    /// (`2026-12-18 09:10:00 +0100`).
    pub started: Option<String>,
    /// Seconds after the device booted that it started.
    pub started_after_boot: Option<u64>,
    /// Seconds the device has been up.
    pub uptime: Option<u64>,
    /// CPU time used (user and system), in milliseconds.
    pub cpu_ms: Option<u64>,
    /// Resident and virtual memory, KiB.
    pub rss_kib: Option<u64>,
    pub vsz_kib: Option<u64>,
    pub priority: Option<i64>,
    pub nice: Option<i64>,
    /// The process's SELinux context.
    pub selinux: Option<String>,
    pub exe: Option<DevicePath>,
    pub exe_facts: Option<ExeFacts>,
    pub cwd: Option<DevicePath>,
    pub root: Option<DevicePath>,
    /// Open descriptors.
    pub fds: Option<u32>,
    /// The device would not list the descriptors (no root).
    pub fds_denied: bool,
    /// The device's answer ended early; what was read is shown.
    pub cut: bool,
}

/// The device script: `$1` is the pid, `$2` the marker (`$0` is the
/// placeholder `sh`). Each section is preceded by a newline, the marker and
/// its name; `end` closes the output, so cut-off output is noticed. The
/// executable is looked at through `/proc/<pid>/exe` itself (`stat -L`), so
/// no path the process chose is ever put on a command line.
const PROPS_SCRIPT: &str = r#"p="$1"; m="$2"
s() { printf '\n%s%s\n' "$m" "$1"; }
s stat; head -c 1024 "/proc/$p/stat" 2>/dev/null
s status; grep -E '^(Name|State|PPid|Uid|Gid|Threads|VmSize|VmRSS):' "/proc/$p/status" 2>/dev/null | head -n 12
s user; stat -c '%U' "/proc/$p" 2>/dev/null
s clock; getconf CLK_TCK 2>/dev/null; grep '^btime' /proc/stat 2>/dev/null; head -c 64 /proc/uptime 2>/dev/null; date +%z 2>/dev/null
s label; head -c 256 "/proc/$p/attr/current" 2>/dev/null
s exe; readlink "/proc/$p/exe" 2>/dev/null | head -c 4096
s exestat; stat -L -c '%s|%a|%A|%U|%G|%u|%g|%Y|%C' "/proc/$p/exe" 2>/dev/null
s cwd; readlink "/proc/$p/cwd" 2>/dev/null | head -c 4096
s root; readlink "/proc/$p/root" 2>/dev/null | head -c 4096
s fds; if ls "/proc/$p/fd" >/dev/null 2>&1; then ls "/proc/$p/fd" 2>/dev/null | grep -c .; else printf denied; fi
s end"#;

const SECTION_NAMES: [&str; 11] = [
    "stat", "status", "user", "clock", "label", "exe", "exestat", "cwd", "root", "fds", "end",
];

/// Most bytes of one section read.
const SECTION_CAP: usize = 16 * 1024;

/// The sections' bodies in order, and whether `end` was missing. `None`
/// when a section is out of order or repeated, or there is none.
fn sections<'a>(out: &'a str, marker: &str) -> Option<(Vec<&'a str>, bool)> {
    let delimiter = format!("\n{marker}");
    let mut pieces = out.split(delimiter.as_str());
    pieces.next()?;
    let mut bodies = Vec::with_capacity(SECTION_NAMES.len());
    for (piece, want) in pieces.zip(SECTION_NAMES) {
        // A cut output may end in the name of a section without its newline.
        let (name, body) = piece.split_once('\n').unwrap_or((piece, ""));
        if name != want {
            return None;
        }
        bodies.push(head(body, SECTION_CAP));
    }
    let seen = out.matches(delimiter.as_str()).count();
    if bodies.is_empty() || seen != bodies.len() {
        return None;
    }
    let cut = bodies.len() < SECTION_NAMES.len();
    Some((bodies, cut))
}

/// At most `cap` bytes of `text`, cut at a character boundary.
fn head(text: &str, cap: usize) -> &str {
    let mut end = cap.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

/// A short field: the first line without NULs and spaces around it, as
/// plain text of at most [`SHORT_FIELD`] characters; `None` when empty.
fn short(text: &str) -> Option<String> {
    let line = text.lines().next().unwrap_or_default();
    let line = line.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    capped(line, SHORT_FIELD)
}

/// `text` as plain text cut to `cap` characters (with `…`); `None` when
/// empty.
fn capped(text: &str, cap: usize) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let mut plain = plain::sanitize_line(text, false);
    if plain.chars().count() > cap {
        plain = plain.chars().take(cap).collect();
        plain.push('…');
    }
    Some(plain)
}

/// A `readlink` answer: the body without its final line end. It is exact
/// only when absolute, whole and unchanged by plain text.
fn device_path(body: &str) -> Option<DevicePath> {
    let raw = body.strip_suffix('\n').unwrap_or(body);
    let shown = capped(raw, PATH_FIELD)?;
    let exact =
        (raw.starts_with('/') && raw.len() < PATH_FIELD && shown == raw).then(|| raw.to_owned());
    Some(DevicePath { shown, exact })
}

/// The fields of a `/proc/<pid>/stat` line after the name (the name is in
/// parentheses and may hold spaces and parentheses itself): the state is
/// field 0 here, the parent 1.
fn stat_fields(line: &str) -> Vec<&str> {
    line.rsplit_once(')')
        .map(|(_, rest)| rest.split_whitespace().take(64).collect())
        .unwrap_or_default()
}

/// The value of a `Key:` line of `/proc/<pid>/status`.
fn status_value<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(str::trim)
}

/// The first number of a status value (`10199\t10199...`, `299716 kB`).
fn first_number<T: std::str::FromStr>(value: Option<&str>) -> Option<T> {
    value?.split_whitespace().next()?.parse().ok()
}

/// The clock section: clock ticks a second, boot time, uptime and the
/// device's UTC offset.
#[derive(Default)]
struct Clock {
    ticks: Option<u64>,
    btime: Option<i64>,
    uptime: Option<u64>,
    offset: Option<i32>,
}

fn clock(body: &str) -> Clock {
    let mut c = Clock::default();
    for line in body.lines().take(8) {
        let line = line.trim();
        if let Some(b) = line.strip_prefix("btime ") {
            c.btime = b.trim().parse().ok().filter(|b: &i64| *b > 0);
        } else if line.starts_with(['+', '-']) {
            c.offset = parse_offset(line);
        } else if line.contains(' ') {
            // `/proc/uptime`: seconds up, then idle seconds.
            let up = line.split_whitespace().next().unwrap_or_default();
            c.uptime = up.split('.').next().and_then(|s| s.parse().ok());
        } else {
            c.ticks = line
                .parse()
                .ok()
                .filter(|t: &u64| (1..=100_000).contains(t));
        }
    }
    c
}

/// The `stat -L -c '%s|%a|%A|%U|%G|%u|%g|%Y|%C'` line of the executable.
fn exe_facts(body: &str, offset: i32) -> Option<ExeFacts> {
    let line = body.lines().next()?.trim_end();
    let f: Vec<&str> = line.splitn(9, '|').collect();
    if f.len() != 9 {
        return None;
    }
    let field = |i: usize| f.get(i).copied().unwrap_or_default();
    let mode = u32::from_str_radix(field(1), 8)
        .ok()
        .filter(|m| *m <= 0o7777);
    let mode_text = Some(field(2))
        .filter(|m| m.len() == 10 && m.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned);
    Some(ExeFacts {
        size: field(0).parse().ok(),
        mode,
        mode_text,
        owner: short(field(3)),
        group: short(field(4)),
        uid: field(5).parse().ok(),
        gid: field(6).parse().ok(),
        modified: field(7)
            .parse::<i64>()
            .ok()
            .filter(|t| *t >= 0)
            .map(|t| format_time(t, offset)),
        label: short(field(8)).filter(|l| l != "?"),
    })
}

/// Builds the properties of process `pid` from the device's output; `None`
/// when the output isn't the script's (no sections, or out of order).
pub fn assemble_properties(pid: u32, out: &str, marker: &str) -> Option<ProcessProperties> {
    let (bodies, cut) = sections(out, marker)?;
    let body = |i: usize| bodies.get(i).copied().unwrap_or_default();
    let stat = stat_fields(body(0).lines().next().unwrap_or_default());
    let num = |i: usize| stat.get(i).and_then(|v| v.parse::<u64>().ok());
    let signed = |i: usize| stat.get(i).and_then(|v| v.parse::<i64>().ok());
    let small = |i: usize| num(i).and_then(|v| u32::try_from(v).ok());
    let status = body(1);
    let clock = clock(body(3));
    let offset = clock.offset.unwrap_or(0);
    let state = status_value(status, "State")
        .and_then(|s| s.split_whitespace().next())
        .or_else(|| stat.first().copied())
        .filter(|s| s.len() <= 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_owned);
    let started_after_boot = clock.ticks.zip(num(19)).map(|(hz, t)| t / hz);
    let started = clock
        .btime
        .zip(started_after_boot)
        .and_then(|(b, s)| b.checked_add(i64::try_from(s).ok()?))
        .map(|t| format_time(t, offset));
    let cpu_ms = clock
        .ticks
        .zip(num(11).zip(num(12)))
        .and_then(|(hz, (u, s))| u.checked_add(s)?.checked_mul(1000).map(|ms| ms / hz));
    let kib = |key: &str| {
        status_value(status, key)
            .filter(|v| v.ends_with("kB"))
            .and_then(|v| first_number::<u64>(Some(v)))
    };
    let fds_text = body(9).trim();
    Some(ProcessProperties {
        pid,
        name: status_value(status, "Name").and_then(short),
        state,
        ppid: first_number(status_value(status, "PPid")).or_else(|| small(1)),
        uid: first_number(status_value(status, "Uid")),
        gid: first_number(status_value(status, "Gid")),
        user: short(body(2)),
        threads: first_number(status_value(status, "Threads")).or_else(|| small(17)),
        started,
        started_after_boot,
        uptime: clock.uptime,
        cpu_ms,
        rss_kib: kib("VmRSS"),
        vsz_kib: kib("VmSize").or_else(|| num(20).map(|b| b / 1024)),
        priority: signed(15),
        nice: signed(16),
        selinux: short(body(4)),
        exe: device_path(body(5)),
        exe_facts: exe_facts(body(6), offset),
        cwd: device_path(body(7)),
        root: device_path(body(8)),
        fds: fds_text.parse().ok(),
        fds_denied: fds_text == "denied",
        cut,
    })
}

/// `secs` after the epoch as `YYYY-MM-DD HH:MM:SS +hhmm` at `offset`
/// seconds east of UTC.
pub fn format_time(secs: i64, offset: i32) -> String {
    let local = secs.saturating_add(i64::from(offset));
    let (days, rem) = (local.div_euclid(86_400), local.rem_euclid(86_400));
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let sign = if offset < 0 { '-' } else { '+' };
    let off = offset.unsigned_abs();
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} {sign}{:02}{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        off / 3600,
        off % 3600 / 60
    )
}

/// A `date +%z` offset (`+0100`) in seconds east of UTC.
pub fn parse_offset(text: &str) -> Option<i32> {
    let text = text.trim();
    let (sign, digits) = match text.split_at_checked(1)? {
        ("+", d) => (1, d),
        ("-", d) => (-1, d),
        _ => return None,
    };
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits.get(..2)?.parse().ok()?;
    let minutes: i32 = digits.get(2..)?.parse().ok()?;
    (hours <= 18 && minutes < 60).then_some(sign * (hours * 3600 + minutes * 60))
}

impl Adb {
    /// The properties of process `pid`, read with one `exec-out sh -c`. The
    /// pid must be 1 to [`MAX_PID`]; `marker` is 1 to 64 letters and digits,
    /// new at every call.
    pub async fn process_properties(
        &self,
        serial: &str,
        pid: u32,
        marker: &str,
    ) -> Result<ProcessProperties, AdbError> {
        validate_serial(serial)?;
        let marker_ok = !marker.is_empty()
            && marker.len() <= 64
            && marker.bytes().all(|b| b.is_ascii_alphanumeric());
        if !(1..=MAX_PID).contains(&pid) || !marker_ok {
            return Err(AdbError::InvalidArgument);
        }
        let pid_arg = pid.to_string();
        let out = self
            .exec_out_bytes(
                serial,
                &["sh", "-c", PROPS_SCRIPT, "sh", &pid_arg, marker],
                PROPS_CAP,
                PROPS_TIMEOUT,
            )
            .await?;
        let text = String::from_utf8_lossy(&out.bytes);
        let mut props =
            assemble_properties(pid, &text, marker).ok_or_else(|| AdbError::DeviceRefused {
                reason: "the device's answer wasn't understood".to_owned(),
            })?;
        props.cut |= out.truncated;
        Ok(props)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Captured from an Android 16 (API 37) Research emulator as root, for
    /// `com.android.systemui` (the marker replaced).
    const ROOT_SAMPLE: &str = "\nMARK0123stat
921 (ndroid.systemui) S 434 434 0 0 -1 4194624 72853 0 351 0 148 280 0 0 20 0 77 0 425 18166767616 74825 18446744073709551615 373189410816 373189414800 548801391376 0 0 0 4612 1 1073775864 0 0 0 17 0 0 0 0 0 0 373189443584 373189443608 373947899904 548801395008 548801395107 548801395107 548801400798 0

MARK0123status
Name:\tndroid.systemui
State:\tS (sleeping)
PPid:\t434
Uid:\t10199\t10199\t10199\t10199
Gid:\t10199\t10199\t10199\t10199
VmSize:\t17740984 kB
VmRSS:\t  299716 kB
Threads:\t77

MARK0123user
u0_a199

MARK0123clock
100
btime 1797553056
577.91 2092.93
+0100

MARK0123label
u:r:platform_app:s0:c512,c768\0
MARK0123exe
/system/bin/app_process64

MARK0123exestat
51776|755|-rwxr-xr-x|root|shell|0|2000|1791781689|u:object_r:zygote_exec:s0

MARK0123cwd
/

MARK0123root
/

MARK0123fds
513

MARK0123end";

    /// The same process read as the shell user (a Play Store device): the
    /// links and the descriptors are refused.
    const SHELL_SAMPLE: &str = "\nMARK0123stat
921 (ndroid.systemui) S 434 434 0 0 -1 4194624 72875 0 351 0 148 281 0 0 20 0 77 0 425 18166767616 74825 18446744073709551615 1 1 0 0 0 0 4612 1 1073775864 0 0 0 17 1 0 0 0 0 0 0 0 0 0 0 0 0 0

MARK0123status
Name:\tndroid.systemui
State:\tS (sleeping)
PPid:\t434
Uid:\t10199\t10199\t10199\t10199
Gid:\t10199\t10199\t10199\t10199
VmSize:\t17740984 kB
VmRSS:\t  299804 kB
Threads:\t77

MARK0123user
u0_a199

MARK0123clock
100
btime 1797553056
581.90 2108.15
+0100

MARK0123label
u:r:platform_app:s0:c512,c768\0
MARK0123exe

MARK0123exestat

MARK0123cwd

MARK0123root

MARK0123fds
denied
MARK0123end";

    const M: &str = "MARK0123";

    #[test]
    fn a_root_answer_gives_every_field() {
        let p = assemble_properties(921, ROOT_SAMPLE, M).expect("properties");
        assert_eq!(p.pid, 921);
        assert_eq!(p.name.as_deref(), Some("ndroid.systemui"));
        assert_eq!(p.state.as_deref(), Some("S"));
        assert_eq!(p.ppid, Some(434));
        assert_eq!((p.uid, p.gid), (Some(10199), Some(10199)));
        assert_eq!(p.user.as_deref(), Some("u0_a199"));
        assert_eq!(p.threads, Some(77));
        // starttime 425 ticks at 100 Hz after btime 1797553056, at +0100.
        assert_eq!(p.started_after_boot, Some(4));
        assert_eq!(p.started.as_deref(), Some("2026-12-18 01:17:40 +0100"));
        assert_eq!(p.uptime, Some(577));
        // utime 148 + stime 280 ticks.
        assert_eq!(p.cpu_ms, Some(4280));
        assert_eq!((p.rss_kib, p.vsz_kib), (Some(299_716), Some(17_740_984)));
        assert_eq!((p.priority, p.nice), (Some(20), Some(0)));
        assert_eq!(p.selinux.as_deref(), Some("u:r:platform_app:s0:c512,c768"));
        let exe = p.exe.expect("exe");
        assert_eq!(exe.exact.as_deref(), Some("/system/bin/app_process64"));
        assert_eq!(exe.shown, "/system/bin/app_process64");
        let f = p.exe_facts.expect("facts");
        assert_eq!(f.size, Some(51776));
        assert_eq!(f.mode, Some(0o755));
        assert_eq!(f.mode_text.as_deref(), Some("-rwxr-xr-x"));
        assert_eq!(
            (f.owner.as_deref(), f.group.as_deref()),
            (Some("root"), Some("shell"))
        );
        assert_eq!((f.uid, f.gid), (Some(0), Some(2000)));
        assert_eq!(f.modified.as_deref(), Some("2026-10-12 06:08:09 +0100"));
        assert_eq!(f.label.as_deref(), Some("u:object_r:zygote_exec:s0"));
        assert_eq!(p.cwd.and_then(|c| c.exact).as_deref(), Some("/"));
        assert_eq!(p.root.and_then(|c| c.exact).as_deref(), Some("/"));
        assert_eq!(p.fds, Some(513));
        assert!(!p.fds_denied && !p.cut);
    }

    #[test]
    fn a_shell_answer_leaves_what_needs_root_empty() {
        let p = assemble_properties(921, SHELL_SAMPLE, M).expect("properties");
        assert_eq!(p.name.as_deref(), Some("ndroid.systemui"));
        assert_eq!(p.user.as_deref(), Some("u0_a199"));
        assert_eq!(p.rss_kib, Some(299_804));
        assert_eq!(p.exe, None);
        assert_eq!(p.exe_facts, None);
        assert_eq!((p.cwd, p.root), (None, None));
        assert_eq!(p.fds, None);
        assert!(p.fds_denied);
    }

    #[test]
    fn a_name_with_spaces_and_parentheses_does_not_shift_the_stat_fields() {
        let o = ROOT_SAMPLE.replace("(ndroid.systemui) S 434", "(a) b) (c) R 434");
        let p = assemble_properties(921, &o, M).expect("properties");
        assert_eq!(p.ppid, Some(434));
        assert_eq!(p.threads, Some(77));
        assert_eq!(p.started_after_boot, Some(4));
    }

    #[test]
    fn paths_that_plain_text_would_change_are_shown_but_not_exact() {
        let o = ROOT_SAMPLE.replace(
            "/system/bin/app_process64\n",
            "/data/local/tmp/x\u{1b}[31m\u{202e}y\n",
        );
        let exe = assemble_properties(921, &o, M).unwrap().exe.unwrap();
        assert_eq!(exe.exact, None);
        assert!(!exe.shown.contains('\u{1b}') && !exe.shown.contains('\u{202e}'));
        let o = ROOT_SAMPLE.replace("/system/bin/app_process64\n", "relative/x\n");
        let exe = assemble_properties(921, &o, M).unwrap().exe.unwrap();
        assert_eq!((exe.shown.as_str(), exe.exact), ("relative/x", None));
        // A deleted executable keeps its exact path (the folder is real).
        let o = ROOT_SAMPLE.replace(
            "/system/bin/app_process64\n",
            "/data/local/tmp/tool (deleted)\n",
        );
        let exe = assemble_properties(921, &o, M).unwrap().exe.unwrap();
        assert_eq!(exe.exact.as_deref(), Some("/data/local/tmp/tool (deleted)"));
    }

    #[test]
    fn sections_use_the_marker_and_a_cut_answer_is_marked() {
        assert!(assemble_properties(921, ROOT_SAMPLE, "OTHER").is_none());
        assert!(assemble_properties(921, "junk", M).is_none());
        let dup = format!("{ROOT_SAMPLE}\n{M}stat\n1 (x) S 1");
        assert!(assemble_properties(921, &dup, M).is_none());
        let cut = ROOT_SAMPLE.split("\nMARK0123cwd").next().unwrap();
        let p = assemble_properties(921, cut, M).expect("cut");
        assert!(p.cut);
        assert!(p.exe.is_some() && p.cwd.is_none());
        // A process name can't open a section: the marker is per call.
        let o = ROOT_SAMPLE.replace("u0_a199", "x\nMARK9999exe\n/evil");
        let p = assemble_properties(921, &o, M).unwrap();
        assert_eq!(
            p.exe.unwrap().exact.as_deref(),
            Some("/system/bin/app_process64")
        );
    }

    #[test]
    fn fields_are_capped_and_plain() {
        let long = "n".repeat(20_000);
        let o = ROOT_SAMPLE
            .replace("u0_a199", &long)
            .replace("u:r:platform_app:s0:c512,c768", &format!("{long}\u{1b}"))
            .replace("/system/bin/app_process64\n", &format!("/{long}\n"));
        let p = assemble_properties(921, &o, M).unwrap();
        assert!(p.user.unwrap().chars().count() <= SHORT_FIELD + 1);
        let label = p.selinux.unwrap();
        assert!(label.chars().count() <= SHORT_FIELD + 1 && !label.contains('\u{1b}'));
        let exe = p.exe.unwrap();
        assert!(exe.shown.chars().count() <= PATH_FIELD + 1);
        assert_eq!(exe.exact, None, "a cut path isn't exact");
    }

    #[test]
    fn bad_numbers_are_left_out() {
        let o = ROOT_SAMPLE
            .replace("Threads:\t77", "Threads:\tmany")
            .replace("\n100\nbtime", "\n0\nbtime")
            .replace("51776|755|", "-5|9z9|");
        let p = assemble_properties(921, &o, M).unwrap();
        assert_eq!(p.threads, Some(77), "the stat line still says 77");
        assert_eq!(p.started, None, "no clock rate: no start time");
        assert_eq!(p.cpu_ms, None);
        let f = p.exe_facts.unwrap();
        assert_eq!((f.size, f.mode), (None, None));
        assert_eq!(f.owner.as_deref(), Some("root"));
    }

    #[test]
    fn times_format_as_the_device_clock_with_its_offset() {
        assert_eq!(format_time(0, 0), "1970-01-01 00:00:00 +0000");
        assert_eq!(
            format_time(1_797_553_060, 3600),
            "2026-12-18 01:17:40 +0100"
        );
        assert_eq!(
            format_time(951_782_400, -19_800),
            "2000-02-28 18:30:00 -0530"
        );
        assert_eq!(parse_offset("+0530"), Some(19_800));
        assert_eq!(parse_offset("-0800"), Some(-28_800));
        for bad in ["", "0100", "+01", "+2500", "+01x0"] {
            assert_eq!(parse_offset(bad), None, "{bad}");
        }
    }

    /// Random and hostile answers never panic, and fields stay capped.
    #[test]
    fn random_input_never_panics() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet: Vec<char> = "MARK0123statusendexe|()\n\t :-0123456789/\u{0}\u{1b}€é"
            .chars()
            .collect();
        for _ in 0..2_000 {
            let len = (next() % 400) as usize;
            let mut s = String::new();
            for _ in 0..len {
                s.push(alphabet[(next() % alphabet.len() as u64) as usize]);
            }
            let _ = assemble_properties(1, &s, M);
            // Real sections with random bodies.
            let mut o = String::new();
            for name in SECTION_NAMES {
                o.push_str(&format!("\n{M}{name}\n"));
                let body: String = (0..(next() % 60))
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect();
                o.push_str(&body);
            }
            if let Some(p) = assemble_properties(1, &o, M) {
                assert!(p.name.map_or(0, |n| n.chars().count()) <= SHORT_FIELD + 1);
            }
        }
        // Cut inside every byte of the real sample.
        for i in 0..ROOT_SAMPLE.len() {
            if ROOT_SAMPLE.is_char_boundary(i) {
                let _ = assemble_properties(921, &ROOT_SAMPLE[..i], M);
            }
        }
    }

    #[tokio::test]
    async fn pid_zero_huge_and_bad_markers_are_refused() {
        let adb = Adb::new(PathBuf::from("/nonexistent/adb"), 5137, vec![]);
        for pid in [0, MAX_PID + 1, u32::MAX] {
            let r = adb.process_properties("emulator-5554", pid, M).await;
            assert!(matches!(r, Err(AdbError::InvalidArgument)), "{pid}: {r:?}");
        }
        for marker in ["", "a b", "x\ny", "a'b"] {
            let r = adb.process_properties("emulator-5554", 5, marker).await;
            assert!(matches!(r, Err(AdbError::InvalidArgument)), "{marker:?}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_script_gets_a_placeholder_name_the_pid_and_the_marker() {
        use aemu_testkit::scripts::{argv_words as argv, scripted_adb};
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log) = scripted_adb(tmp.path(), &[]);
        let adb = Adb::new(bin, 5137, vec![]);
        let _ = adb.process_properties("emulator-5554", 921, M).await;
        let a = argv(&log);
        let marker = format!("'{M}'");
        assert!(
            a.ends_with(&["'sh'".into(), "'921'".into(), marker]),
            "{a:?}"
        );
        assert!(PROPS_SCRIPT.contains(r#"p="$1"; m="$2""#));
        assert!(!PROPS_SCRIPT.contains("$0"));
        assert!(
            PROPS_SCRIPT.contains("stat -L -c"),
            "the exe through its link"
        );
    }
}
