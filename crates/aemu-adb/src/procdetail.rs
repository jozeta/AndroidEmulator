//! What one process has open: its command line, owner, parent, network
//! sockets and files, read from `/proc` with one device script. Everything
//! `/proc` says comes from an untrusted guest: it is parsed strictly,
//! capped and shown as plain text.

use crate::{Adb, AdbError, plain, valid_package_name, validate_serial};
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The highest process id Linux hands out (`pid_max` at its largest).
pub const MAX_PID: u32 = 4_194_304;
/// Most files [`open_files`] returns.
pub const MAX_OPEN_FILES: usize = 500;
/// Most ports a detail lists.
pub const MAX_PORTS: usize = 200;
/// Most descriptors and most lines of a net table the script reads.
pub const SCRIPT_CAP: usize = 3000;
/// Most apps listed for a uid.
pub const MAX_UID_PACKAGES: usize = 20;
/// Most output bytes of [`Adb::process_detail`] kept.
pub const DETAIL_CAP: usize = 2 * 1024 * 1024;
/// Longest [`Adb::process_detail`] runs.
pub const DETAIL_TIMEOUT: Duration = Duration::from_secs(20);
/// Shown when the device would not let the shell look at the process's
/// sockets and files.
pub const ROOT_ONLY_NOTE: &str =
    "Open ports and files need root; this device doesn't let the shell read them.";

/// A network socket a process has open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPort {
    /// `tcp`, `tcp6`, `udp` or `udp6`.
    pub proto: &'static str,
    /// The local address (`127.0.0.1`, `::1`, `0.0.0.0`, ...).
    pub address: String,
    /// The local port.
    pub port: u16,
    /// `LISTEN`, `ESTABLISHED` or `state <hex>`.
    pub state: String,
}

/// What one process has open (see the module notes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessDetail {
    pub pid: u32,
    /// The command line, arguments joined by spaces (plain text).
    pub cmdline: String,
    /// The owner's numeric uid.
    pub uid: Option<u32>,
    /// The app package, when the uid is an app's and the name is a package.
    pub package: Option<String>,
    /// The parent's pid and its name.
    pub parent: Option<(u32, String)>,
    /// Sockets (listening and connected) of the process.
    pub ports: Vec<OpenPort>,
    /// Files it has open (not sockets, pipes or anonymous inodes).
    pub files: Vec<String>,
    /// Set when the ports and files could not be read.
    pub root_only_note: Option<String>,
    /// The process name claims this package, but the device says the uid
    /// is not its app's (or could not say).
    pub claimed_package: Option<String>,
    /// The apps the device lists for the process's uid (at most 20).
    pub uid_packages: Vec<String>,
    /// Open files before the cap of [`MAX_OPEN_FILES`].
    pub files_total: usize,
    /// Open descriptors the process has, as the device counted them.
    pub fds_total: Option<u32>,
    /// Sockets of the process found before the cap of [`MAX_PORTS`].
    pub ports_total: usize,
    /// The ports list may miss sockets (a table or the fd list was cut).
    pub ports_incomplete: bool,
    /// The device's answer ended early; what was read is shown.
    pub cut: bool,
}

/// The sections of the device script's output, as text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcSections {
    pub cmdline: String,
    pub status: String,
    pub parent: String,
    /// `ok` when the process's fd folder could be listed.
    pub fd_access: String,
    /// The number of open descriptors, as the device counted them.
    pub fd_total: String,
    pub fd: String,
    /// `package:<name> uid:<uid>` lines of `cmd package list packages -U`.
    pub uid_packages: String,
    pub tcp: String,
    pub tcp6: String,
    pub udp: String,
    pub udp6: String,
    /// The output ended before its `end` section.
    pub cut: bool,
}

/// The device script: `$1` is the pid, `$2` the most fds and net-table lines
/// read ([`SCRIPT_CAP`]), `$3` the marker (`$0` is the placeholder `sh`, as
/// in every device script). Each section is
/// preceded by a newline, the marker and its name; `end` closes the output,
/// so cut-off output is noticed. The command line has its NULs turned into
/// spaces; open files are read one by one and framed with NULs (a file name
/// can hold a newline, never a NUL), so no name can forge another entry.
const DETAIL_SCRIPT: &str = r#"p="$1"; k="$2"; m="$3"
s() { printf '\n%s%s\n' "$m" "$1"; }
nm() { x=$(tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline" | head -c 4096); [ -n "$x" ] || x=$(head -c 256 "/proc/$1/comm" 2>/dev/null); printf %s "$x"; }
s cmdline; nm "$p"
s status; grep -E '^(Uid|PPid):' "/proc/$p/status" 2>/dev/null | head -n 4
s parent; pp=$(grep '^PPid:' "/proc/$p/status" 2>/dev/null | tr -dc '0-9'); [ -n "$pp" ] && nm "$pp"
s fdacc; if ls "/proc/$p/fd" >/dev/null 2>&1; then printf ok; else printf denied; fi
fds=$(ls "/proc/$p/fd" 2>/dev/null | sort -n 2>/dev/null || ls "/proc/$p/fd" 2>/dev/null)
s fdtotal; printf '%s\n' "$fds" | grep -c .
s fd; c=0; for n in $fds; do c=$((c+1)); [ "$c" -gt "$k" ] && break; f="/proc/$p/fd/$n"; [ -L "$f" ] || continue; printf '%s -> %s\000' "$n" "$(readlink "$f")"; done
s uidpk; u=$(sed -n 's/^Uid:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "/proc/$p/status" 2>/dev/null | head -n 1); [ -n "$u" ] && cmd package list packages -U --uid "$u" 2>/dev/null | head -n 40
for t in tcp tcp6 udp udp6; do s $t; head -n "$k" "/proc/$p/net/$t" 2>/dev/null; done
s end"#;

/// Most lines of a net table read.
const MAX_TABLE_LINES: usize = 5_000;

const SECTION_NAMES: [&str; 12] = [
    "cmdline", "status", "parent", "fdacc", "fdtotal", "fd", "uidpk", "tcp", "tcp6", "udp", "udp6",
    "end",
];

/// The `N -> target` records of the fd listing (NUL-separated, `N` digits).
fn fd_records(fd_ls: &str) -> impl Iterator<Item = (&str, &str)> {
    fd_ls.split('\0').filter_map(|record| {
        let (fd, target) = record.split_once(" -> ")?;
        (!fd.is_empty() && fd.bytes().all(|b| b.is_ascii_digit())).then_some((fd, target))
    })
}

/// A local address of a net table: `0100007F` (IPv4) or 32 hex digits
/// (IPv6), each 32-bit word printed in the machine's byte order.
fn net_address(hex: &str) -> Option<String> {
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let word = |i: usize| u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok();
    match hex.len() {
        8 => Some(Ipv4Addr::from(word(0)?.to_le_bytes()).to_string()),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(i)?.to_le_bytes());
            }
            Some(Ipv6Addr::from(bytes).to_string())
        }
        _ => None,
    }
}

fn net_row(proto: &'static str, line: &str) -> Option<(u64, OpenPort)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let numbered = f
        .first()
        .and_then(|n| n.strip_suffix(':'))
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()));
    if f.len() < 10 || !numbered {
        return None;
    }
    let (addr, port) = f[1].split_once(':')?;
    let address = net_address(addr)?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if f[3].len() != 2 || !f[3].bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let state = match f[3].to_ascii_uppercase().as_str() {
        "0A" => "LISTEN".to_owned(),
        "01" => "ESTABLISHED".to_owned(),
        other => format!("state {other}"),
    };
    let inode = f[9].parse().ok()?;
    Some((
        inode,
        OpenPort {
            proto,
            address,
            port,
            state,
        },
    ))
}

/// Splits the script's output at `marker` + section name. The marker is new
/// at every call, so nothing a process prints (its command line, a file
/// name) can start a section. `None` when a section is missing, repeated or
/// out of order, or the output was cut before `end`.
pub fn parse_proc_sections(out: &str, marker: &str) -> Option<ProcSections> {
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
        bodies.push(body);
    }
    let seen = out.matches(delimiter.as_str()).count();
    // The first two sections are needed; a repeated section is refused.
    if bodies.len() < 2 || seen != bodies.len() {
        return None;
    }
    let text = |i: usize| bodies.get(i).map(|b| (*b).to_owned()).unwrap_or_default();
    Some(ProcSections {
        cmdline: text(0),
        status: text(1),
        parent: text(2),
        fd_access: text(3),
        fd_total: text(4),
        fd: text(5),
        uid_packages: text(6),
        tcp: text(7),
        tcp6: text(8),
        udp: text(9),
        udp6: text(10),
        cut: bodies.len() < SECTION_NAMES.len(),
    })
}

/// The sockets of one `/proc/<pid>/net/<proto>` table with their inodes.
pub fn parse_net_table(proto: &'static str, text: &str) -> Vec<(u64, OpenPort)> {
    text.lines()
        .take(MAX_TABLE_LINES)
        .filter_map(|line| net_row(proto, line))
        .collect()
}

/// The inodes of the sockets in the fd listing (`N -> socket:[inode]`
/// records, NUL-separated).
pub fn socket_inodes(fd_ls: &str) -> Vec<u64> {
    fd_records(fd_ls)
        .filter_map(|(_, target)| {
            let inode = target.strip_prefix("socket:[")?.strip_suffix(']')?;
            inode.parse().ok()
        })
        .collect()
}

/// The files in the fd listing: link targets that are not sockets, pipes or
/// anonymous inodes, as plain text, at most [`MAX_OPEN_FILES`].
pub fn open_files(fd_ls: &str) -> Vec<String> {
    file_targets(fd_ls)
        .take(MAX_OPEN_FILES)
        .map(|t| plain::sanitize_line(t, false))
        .collect()
}

/// The link targets of the fd listing that are files (not sockets, pipes or
/// anonymous inodes).
fn file_targets(fd_ls: &str) -> impl Iterator<Item = &str> {
    fd_records(fd_ls).map(|(_, target)| target).filter(|t| {
        !t.is_empty()
            && !["socket:", "pipe:", "anon_inode:"]
                .iter()
                .any(|p| t.starts_with(p))
    })
}

/// Builds the detail of process `pid` from the device's output.
pub fn assemble_detail(pid: u32, out: &str, marker: &str) -> Option<ProcessDetail> {
    let sections = parse_proc_sections(out, marker)?;
    let mut uid = None;
    let mut ppid = None;
    for line in sections.status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = uid.or_else(|| rest.split_whitespace().next()?.parse::<u32>().ok());
        } else if let Some(rest) = line.strip_prefix("PPid:") {
            ppid = ppid.or_else(|| rest.trim().parse::<u32>().ok());
        }
    }
    let cmdline = plain::sanitize_line(sections.cmdline.trim(), false);
    // The device lists the apps of the uid; the name a process gives itself
    // counts only when it is one of them.
    let uid_packages = uid.map_or_else(Vec::new, |u| uid_apps(&sections.uid_packages, u));
    let named = cmdline
        .split_whitespace()
        .next()
        .and_then(|n| n.split(':').next())
        .filter(|n| valid_package_name(n))
        .map(str::to_owned);
    let (package, claimed_package) = match named {
        Some(n) if uid_packages.contains(&n) => (Some(n), None),
        other => (None, other),
    };
    let parent = ppid
        .filter(|p| *p > 0)
        .map(|p| (p, plain::sanitize_line(sections.parent.trim(), false)));
    let readable = sections.fd_access.trim() == "ok";
    let fds_total = sections.fd_total.trim().parse::<u32>().ok();
    let mut ports_incomplete = sections.cut || fds_total.is_some_and(|n| n as usize > SCRIPT_CAP);
    let (mut ports, mut files, mut files_total) = (Vec::new(), Vec::new(), 0);
    if readable {
        let mine: HashSet<u64> = socket_inodes(&sections.fd).into_iter().collect();
        let tables = [
            ("tcp", &sections.tcp),
            ("tcp6", &sections.tcp6),
            ("udp", &sections.udp),
            ("udp6", &sections.udp6),
        ];
        // A table with as many lines as the script reads was cut.
        ports_incomplete |= tables
            .iter()
            .any(|(_, text)| text.lines().count() >= SCRIPT_CAP);
        ports = tables
            .into_iter()
            .flat_map(|(proto, text)| parse_net_table(proto, text))
            .filter(|(inode, _)| *inode != 0 && mine.contains(inode))
            .map(|(_, port)| port)
            .collect();
        files = open_files(&sections.fd);
        files_total = file_targets(&sections.fd).count();
    }
    let ports_total = ports.len();
    ports.truncate(MAX_PORTS);
    Some(ProcessDetail {
        pid,
        cmdline,
        uid,
        package,
        parent,
        ports,
        files,
        root_only_note: (!readable).then(|| ROOT_ONLY_NOTE.to_owned()),
        claimed_package,
        uid_packages,
        files_total,
        fds_total,
        ports_total,
        ports_incomplete,
        cut: sections.cut,
    })
}

/// The apps `cmd package list packages -U --uid <uid>` printed for `uid`
/// (`package:<name> uid:<uid>` lines): valid names with that uid, each once,
/// at most [`MAX_UID_PACKAGES`].
fn uid_apps(text: &str, uid: u32) -> Vec<String> {
    let mut apps: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("package:") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let (Some(name), Some(listed), None) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        let same_uid = listed
            .strip_prefix("uid:")
            .and_then(|u| u.parse::<u32>().ok())
            == Some(uid);
        if same_uid && valid_package_name(name) && !apps.iter().any(|a| a == name) {
            apps.push(name.to_owned());
            if apps.len() == MAX_UID_PACKAGES {
                break;
            }
        }
    }
    apps
}

impl Adb {
    /// What process `pid` has open, read with one `exec-out sh -c`. The pid
    /// must be 1 to [`MAX_PID`]; `marker` is 1 to 64 letters and digits, new
    /// at every call.
    pub async fn process_detail(
        &self,
        serial: &str,
        pid: u32,
        marker: &str,
    ) -> Result<ProcessDetail, AdbError> {
        validate_serial(serial)?;
        let marker_ok = !marker.is_empty()
            && marker.len() <= 64
            && marker.bytes().all(|b| b.is_ascii_alphanumeric());
        if !(1..=MAX_PID).contains(&pid) || !marker_ok {
            return Err(AdbError::InvalidArgument);
        }
        let pid_arg = pid.to_string();
        let cap_arg = SCRIPT_CAP.to_string();
        let out = self
            .exec_out_bytes(
                serial,
                &["sh", "-c", DETAIL_SCRIPT, "sh", &pid_arg, &cap_arg, marker],
                DETAIL_CAP,
                DETAIL_TIMEOUT,
            )
            .await?;
        let text = String::from_utf8_lossy(&out.bytes);
        let mut detail =
            assemble_detail(pid, &text, marker).ok_or_else(|| AdbError::DeviceRefused {
                reason: "the device's answer wasn't understood".to_owned(),
            })?;
        if out.truncated {
            detail.cut = true;
            detail.ports_incomplete = true;
        }
        Ok(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const M: &str = "0123456789abcdef";

    fn out(parts: &[(&str, &str)]) -> String {
        let mut s = String::from("junk");
        for (name, body) in parts {
            s.push_str(&format!("\n{M}{name}\n{body}"));
        }
        s
    }

    fn full(cmd: &str, status: &str, parent: &str, fdacc: &str, fd: &str, tcp: &str) -> String {
        full_with(cmd, status, parent, fdacc, fd, tcp, "", "")
    }

    #[allow(clippy::too_many_arguments)]
    fn full_with(
        cmd: &str,
        status: &str,
        parent: &str,
        fdacc: &str,
        fd: &str,
        tcp: &str,
        fdtotal: &str,
        uidpk: &str,
    ) -> String {
        out(&[
            ("cmdline", cmd),
            ("status", status),
            ("parent", parent),
            ("fdacc", fdacc),
            ("fdtotal", fdtotal),
            ("fd", fd),
            ("uidpk", uidpk),
            ("tcp", tcp),
            ("tcp6", ""),
            ("udp", ""),
            ("udp6", ""),
            ("end", ""),
        ])
    }

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10190        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:C350 5DB8D822:01BB 01 00000000:00000000 00:00000000 00000000 10190        0 777 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0035 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 888 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn net_table_parses_ipv4_listen() {
        let rows = parse_net_table("tcp", TCP);
        assert_eq!(rows.len(), 3);
        assert_eq!(
            rows[0],
            (
                12345,
                OpenPort {
                    proto: "tcp",
                    address: "127.0.0.1".into(),
                    port: 8080,
                    state: "LISTEN".into()
                }
            )
        );
        assert_eq!(rows[1].1.address, "10.0.2.15");
        assert_eq!(rows[1].1.port, 50000);
        assert_eq!(rows[1].1.state, "ESTABLISHED");
        assert_eq!(rows[2].1.state, "state 06");
    }

    #[test]
    fn net_table_parses_ipv6_and_udp() {
        let text = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0 100 0 0 10 0
   1: 0000000000000000FFFF00000F02000A:1F90 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4243 2 0 0 0 0 0
bad line
   2: ZZZZ:1F90 00000000:0000 0A 0:0 0:0 0 0 0 5 1
";
        let rows = parse_net_table("udp6", text);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].1.address, "::1");
        assert_eq!(rows[0].1.port, 80);
        assert_eq!(rows[0].1.proto, "udp6");
        assert_eq!(rows[1].1.address, "::ffff:10.0.2.15");
        assert_eq!(rows[1].1.state, "state 07");
    }

    #[test]
    fn ports_are_joined_to_the_pids_socket_inodes() {
        let fd = "0 -> /dev/null\u{0}3 -> socket:[12345]\u{0}";
        let o = full(
            "app",
            "Uid:\t10190\t10190\t10190\t10190\nPPid:\t300\n",
            "zygote64",
            "ok",
            fd,
            TCP,
        );
        let d = assemble_detail(4021, &o, M).expect("detail");
        assert_eq!(d.ports.len(), 1, "only the process's own inode");
        assert_eq!(d.ports[0].port, 8080);
        assert_eq!(d.root_only_note, None);
        assert_eq!(socket_inodes(fd), vec![12345]);
    }

    #[test]
    fn open_files_skip_sockets_and_pipes_and_cap_at_500() {
        let mut fd = String::from(
            "0 -> /dev/null\u{0}1 -> pipe:[55]\u{0}2 -> socket:[9]\u{0}3 -> anon_inode:[eventpoll]\u{0}4 -> /data/data/com.example.notes/databases/n.db\u{0}",
        );
        assert_eq!(
            open_files(&fd),
            vec!["/dev/null", "/data/data/com.example.notes/databases/n.db"]
        );
        for i in 0..800 {
            fd.push_str(&format!("{} -> /data/f{i}\u{0}", 10 + i));
        }
        assert_eq!(open_files(&fd).len(), MAX_OPEN_FILES);
    }

    #[test]
    fn a_file_name_cannot_forge_an_fd_entry() {
        let fd = "4 -> /tmp/x\n9 -> socket:[12345]\u{0}";
        assert!(socket_inodes(fd).is_empty());
        assert_eq!(open_files(fd).len(), 1);
        assert!(
            open_files(fd)[0].contains('\u{240a}'),
            "newline shown as a picture"
        );
    }

    #[test]
    fn sections_use_the_per_call_marker() {
        let o = full(
            "evil\n---status\nUid:\t0\n",
            "Uid:\t10190\t0\t0\t0\n",
            "",
            "ok",
            "",
            "",
        );
        let s = parse_proc_sections(&o, M).expect("sections");
        assert!(s.cmdline.contains("---status"));
        assert!(s.status.starts_with("Uid:\t10190"));
        // A repeated or missing section, or no end, is refused.
        let dup = format!("{o}\n{M}status\nUid:\t0\n");
        assert!(parse_proc_sections(&dup, M).is_none());
        // Output cut before `end` still gives what was read, marked as cut.
        let cut = o.split(&format!("\n{M}end")).next().unwrap().to_owned();
        assert!(parse_proc_sections(&cut, M).expect("cut").cut);
        assert!(!s.cut);
        let early = o.split(&format!("\n{M}fd\n")).next().unwrap().to_owned();
        assert!(assemble_detail(5, &early, M).expect("early").cut);
        assert!(parse_proc_sections("junk", M).is_none());
        assert!(parse_proc_sections(&o, "ffffffffffffffff").is_none());
    }

    #[test]
    fn cmdline_is_sanitized() {
        let o = full(
            "com.example\u{1b}[31m \u{202e}x\n",
            "Uid:\t10190\n",
            "",
            "ok",
            "",
            "",
        );
        let d = assemble_detail(5, &o, M).unwrap();
        assert!(!d.cmdline.contains('\u{1b}'));
        assert!(!d.cmdline.contains('\u{202e}'));
        let long = full(&"a".repeat(10_000), "Uid:\t1\n", "", "ok", "", "");
        assert!(
            assemble_detail(5, &long, M)
                .unwrap()
                .cmdline
                .chars()
                .count()
                <= plain::LINE_LIMIT + 1
        );
    }

    fn app_detail(cmd: &str, uid: u32, uidpk: &str) -> ProcessDetail {
        let status = format!("Uid:\t{uid}\t{uid}\nPPid:\t300\n");
        let o = full_with(cmd, &status, "zygote64", "ok", "", "", "0", uidpk);
        assemble_detail(4021, &o, M).unwrap()
    }

    #[test]
    fn uid_maps_to_package_when_the_name_matches() {
        let list = "package:com.example.notes uid:10190\n";
        let d = app_detail("com.example.notes:sync ", 10190, list);
        assert_eq!(d.uid, Some(10190));
        assert_eq!(d.package.as_deref(), Some("com.example.notes"));
        assert_eq!(d.claimed_package, None);
        assert_eq!(d.uid_packages, ["com.example.notes"]);
        assert_eq!(d.parent, Some((300, "zygote64".to_owned())));
    }

    #[test]
    fn a_name_that_claims_another_apps_package_is_not_verified() {
        let list = "package:com.example.notes uid:10190\n";
        let d = app_detail("com.victim.bank ", 10190, list);
        assert_eq!(d.package, None, "the uid belongs to another app");
        assert_eq!(d.claimed_package.as_deref(), Some("com.victim.bank"));
        assert_eq!(d.uid_packages, ["com.example.notes"]);
        // No answer from the device: nothing is verified.
        let d = app_detail("com.victim.bank ", 10190, "");
        assert_eq!(
            (d.package, d.claimed_package.as_deref()),
            (None, Some("com.victim.bank"))
        );
        // A system uid with no app listed has no package.
        let d = app_detail("/system/bin/adbd ", 1000, "");
        assert_eq!((d.package, d.claimed_package), (None, None));
        assert!(app_detail("com.example.notes ", 1000, "").package.is_none());
    }

    #[test]
    fn a_shared_uid_verifies_every_app_in_the_list_and_bad_lines_are_ignored() {
        let list = "package:com.a.one uid:10200\npackage:com.a.two uid:10200\n\
package:com.other.app uid:10999\npackage:bad name uid:10200\npackage:../x uid:10200\n\
junk\npackage:com.a.one uid:10200\n";
        let d = app_detail("com.a.two:remote ", 10200, list);
        assert_eq!(d.package.as_deref(), Some("com.a.two"));
        assert_eq!(
            d.uid_packages,
            ["com.a.one", "com.a.two"],
            "right uid, valid, once"
        );
        let many: String = (0..40)
            .map(|i| format!("package:com.many.p{i} uid:10300\n"))
            .collect();
        assert_eq!(
            app_detail("x ", 10300, &many).uid_packages.len(),
            MAX_UID_PACKAGES
        );
    }

    #[test]
    fn caps_are_reported_not_hidden() {
        let mut fd = String::new();
        for i in 0..800 {
            fd.push_str(&format!("{i} -> /data/f{i}\u{0}"));
        }
        let o = full_with("a ", "Uid:\t1\n", "", "ok", &fd, "", "812", "");
        let d = assemble_detail(5, &o, M).unwrap();
        assert_eq!(d.files.len(), MAX_OPEN_FILES);
        assert_eq!(d.files_total, 800);
        assert_eq!(d.fds_total, Some(812));
        assert!(!d.ports_incomplete);
        // An fd list or a net table that hit the script's cap may miss sockets.
        let o = full_with("a ", "Uid:\t1\n", "", "ok", "", "", "5000", "");
        assert!(assemble_detail(5, &o, M).unwrap().ports_incomplete);
        let table = "x\n".repeat(SCRIPT_CAP);
        let o = full_with("a ", "Uid:\t1\n", "", "ok", "", &table, "3", "");
        assert!(assemble_detail(5, &o, M).unwrap().ports_incomplete);
        // Sockets above the ports cap are counted.
        let fd: String = (0..300)
            .map(|i| format!("{i} -> socket:[{}]\u{0}", 1000 + i))
            .collect();
        let rows: String = (0..300)
            .map(|i| {
                format!(
                    "   {i}: 0100007F:1F90 00000000:0000 0A 0:0 0:0 0 0 0 {} 1\n",
                    1000 + i
                )
            })
            .collect();
        let o = full_with("a ", "Uid:\t1\n", "", "ok", &fd, &rows, "300", "");
        let d = assemble_detail(5, &o, M).unwrap();
        assert_eq!((d.ports.len(), d.ports_total), (MAX_PORTS, 300));
    }

    #[test]
    fn play_store_detail_degrades_with_a_note() {
        let o = full(
            "com.example.notes ",
            "Uid:\t2000\nPPid:\t300\n",
            "zygote64",
            "denied",
            "",
            "",
        );
        let d = assemble_detail(4021, &o, M).unwrap();
        assert!(d.ports.is_empty() && d.files.is_empty());
        assert_eq!(d.root_only_note.as_deref(), Some(ROOT_ONLY_NOTE));
        assert_eq!(d.cmdline, "com.example.notes");
        assert_eq!(d.uid, Some(2000));
    }

    #[tokio::test]
    async fn pid_zero_and_huge_are_refused() {
        let adb = Adb::new(PathBuf::from("/nonexistent/adb"), 5137, vec![]);
        for pid in [0, MAX_PID + 1, u32::MAX] {
            let r = adb.process_detail("emulator-5554", pid, M).await;
            assert!(matches!(r, Err(AdbError::InvalidArgument)), "{pid}: {r:?}");
        }
        for marker in ["", "a b", "x\ny"] {
            let r = adb.process_detail("emulator-5554", 5, marker).await;
            assert!(
                matches!(r, Err(AdbError::InvalidArgument)),
                "{marker:?}: {r:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_script_gets_a_placeholder_name_the_pid_the_cap_and_the_marker() {
        use aemu_testkit::scripts::{argv_words as argv, scripted_adb};
        let tmp = tempfile::tempdir().expect("tempdir");
        let (bin, log) = scripted_adb(tmp.path(), &[]);
        let adb = Adb::new(bin, 5137, vec![]);
        let _ = adb.process_detail("emulator-5554", 5, M).await;
        let a = argv(&log);
        let cap = format!("'{SCRIPT_CAP}'");
        let marker = format!("'{M}'");
        assert!(
            a.ends_with(&["'sh'".into(), "'5'".into(), cap, marker]),
            "{a:?}"
        );
        assert!(!DETAIL_SCRIPT.contains(&SCRIPT_CAP.to_string()));
        assert!(!DETAIL_SCRIPT.contains("$0"));
    }

    #[test]
    fn the_script_takes_pid_and_marker_as_arguments() {
        assert!(DETAIL_SCRIPT.contains(r#"p="$1"; k="$2"; m="$3""#));
        assert!(SECTION_NAMES.len() == 12);
        assert!(
            DETAIL_SCRIPT.contains("sort -n"),
            "numeric order, with a fallback"
        );
        assert!(DETAIL_SCRIPT.contains("|| ls"));
    }
}
