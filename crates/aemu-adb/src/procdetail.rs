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
}

/// The sections of the device script's output, as text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcSections {
    pub cmdline: String,
    pub status: String,
    pub parent: String,
    /// `ok` when the process's fd folder could be listed.
    pub fd_access: String,
    pub fd: String,
    pub tcp: String,
    pub tcp6: String,
    pub udp: String,
    pub udp6: String,
}

/// The device script: `$0` is the pid, `$1` the marker. Each section is
/// preceded by a newline, the marker and its name; `end` closes the output,
/// so cut-off output is noticed. The command line has its NULs turned into
/// spaces; open files are read one by one and framed with NULs (a file name
/// can hold a newline, never a NUL), so no name can forge another entry.
const DETAIL_SCRIPT: &str = r#"p="$0"; m="$1"
s() { printf '\n%s%s\n' "$m" "$1"; }
nm() { x=$(tr '\0' ' ' 2>/dev/null < "/proc/$1/cmdline" | head -c 4096); [ -n "$x" ] || x=$(head -c 256 "/proc/$1/comm" 2>/dev/null); printf %s "$x"; }
s cmdline; nm "$p"
s status; grep -E '^(Uid|PPid):' "/proc/$p/status" 2>/dev/null | head -n 4
s parent; pp=$(grep '^PPid:' "/proc/$p/status" 2>/dev/null | tr -dc '0-9'); [ -n "$pp" ] && nm "$pp"
s fdacc; if ls "/proc/$p/fd" >/dev/null 2>&1; then printf ok; else printf denied; fi
s fd; c=0; for f in "/proc/$p/fd/"*; do [ -L "$f" ] || continue; c=$((c+1)); [ "$c" -gt 3000 ] && break; printf '%s -> %s\000' "${f##*/}" "$(readlink "$f")"; done
for t in tcp tcp6 udp udp6; do s $t; head -n 3000 "/proc/$p/net/$t" 2>/dev/null; done
s end"#;

/// Most lines of a net table read.
const MAX_TABLE_LINES: usize = 5_000;

const SECTION_NAMES: [&str; 10] = [
    "cmdline", "status", "parent", "fdacc", "fd", "tcp", "tcp6", "udp", "udp6", "end",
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
        let (name, body) = piece.split_once('\n')?;
        if name != want {
            return None;
        }
        bodies.push(body);
    }
    let seen = out.matches(delimiter.as_str()).count();
    if bodies.len() != SECTION_NAMES.len() || seen != SECTION_NAMES.len() {
        return None;
    }
    let text = |i: usize| bodies[i].to_owned();
    Some(ProcSections {
        cmdline: text(0),
        status: text(1),
        parent: text(2),
        fd_access: text(3),
        fd: text(4),
        tcp: text(5),
        tcp6: text(6),
        udp: text(7),
        udp6: text(8),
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
    fd_records(fd_ls)
        .map(|(_, target)| target)
        .filter(|t| {
            !t.is_empty()
                && !["socket:", "pipe:", "anon_inode:"]
                    .iter()
                    .any(|p| t.starts_with(p))
        })
        .take(MAX_OPEN_FILES)
        .map(|t| plain::sanitize_line(t, false))
        .collect()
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
    // An app's uid is 10000 to 19999 in its user (user n adds n * 100000).
    let package = uid
        .filter(|u| (10_000..=19_999).contains(&(u % 100_000)))
        .and_then(|_| {
            let name = cmdline.split_whitespace().next()?;
            let package = name.split(':').next()?;
            valid_package_name(package).then(|| package.to_owned())
        });
    let parent = ppid
        .filter(|p| *p > 0)
        .map(|p| (p, plain::sanitize_line(sections.parent.trim(), false)));
    let readable = sections.fd_access.trim() == "ok";
    let (ports, files) = if readable {
        let mine: HashSet<u64> = socket_inodes(&sections.fd).into_iter().collect();
        let tables = [
            ("tcp", &sections.tcp),
            ("tcp6", &sections.tcp6),
            ("udp", &sections.udp),
            ("udp6", &sections.udp6),
        ];
        let ports = tables
            .into_iter()
            .flat_map(|(proto, text)| parse_net_table(proto, text))
            .filter(|(inode, _)| *inode != 0 && mine.contains(inode))
            .map(|(_, port)| port)
            .take(MAX_PORTS)
            .collect();
        (ports, open_files(&sections.fd))
    } else {
        (Vec::new(), Vec::new())
    };
    Some(ProcessDetail {
        pid,
        cmdline,
        uid,
        package,
        parent,
        ports,
        files,
        root_only_note: (!readable).then(|| ROOT_ONLY_NOTE.to_owned()),
    })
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
        let out = self
            .exec_out_bytes(
                serial,
                &["sh", "-c", DETAIL_SCRIPT, &pid_arg, marker],
                DETAIL_CAP,
                DETAIL_TIMEOUT,
            )
            .await?;
        let text = String::from_utf8_lossy(&out.bytes);
        assemble_detail(pid, &text, marker).ok_or_else(|| AdbError::DeviceRefused {
            reason: "the device's answer wasn't understood".to_owned(),
        })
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
        out(&[
            ("cmdline", cmd),
            ("status", status),
            ("parent", parent),
            ("fdacc", fdacc),
            ("fd", fd),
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
        let cut = o.split(&format!("\n{M}end")).next().unwrap().to_owned();
        assert!(parse_proc_sections(&cut, M).is_none());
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

    #[test]
    fn uid_maps_to_package_when_the_name_matches() {
        let app = |cmd: &str, uid: u32| {
            let status = format!("Uid:\t{uid}\t{uid}\nPPid:\t300\n");
            let o = full(cmd, &status, "zygote64", "ok", "", "");
            assemble_detail(4021, &o, M).unwrap()
        };
        let d = app("com.example.notes:sync ", 10190);
        assert_eq!(d.uid, Some(10190));
        assert_eq!(d.package.as_deref(), Some("com.example.notes"));
        assert_eq!(d.parent, Some((300, "zygote64".to_owned())));
        assert_eq!(app("com.example.notes ", 1000).package, None, "system uid");
        assert_eq!(
            app("/system/bin/adbd ", 10190).package,
            None,
            "not a package name"
        );
        assert_eq!(
            app("com.example.notes ", 1_010_190).package.as_deref(),
            Some("com.example.notes"),
            "second user"
        );
        assert!(valid_package_name("com.example.notes"));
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

    #[test]
    fn the_script_takes_pid_and_marker_as_arguments() {
        assert!(DETAIL_SCRIPT.contains(r#"p="$0"; m="$1""#));
        assert!(SECTION_NAMES.len() == 10);
    }
}
