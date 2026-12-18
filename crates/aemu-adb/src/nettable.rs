//! The device's TCP sockets (`/proc/net/tcp` and `/proc/net/tcp6`) and its
//! packages with their uids (`pm list packages -U`): what maps a proxied
//! connection to the app that opened it. Device output is untrusted: rows
//! that don't parse are skipped, at most [`MAX_NET_ROWS`] are kept, nothing
//! panics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// At most this many sockets (per table) or packages are parsed.
pub const MAX_NET_ROWS: usize = 10_000;
/// The longest package name kept (longer ones are skipped).
pub const MAX_PACKAGE_NAME: usize = 256;
/// The most output of [`NET_SCRIPT`] read.
pub const NET_CAP: usize = 2 * 1024 * 1024;

/// Section markers of [`NET_SCRIPT`]'s output.
pub(crate) const TCP4_MARK: &str = "AEMU_TCP4";
pub(crate) const TCP6_MARK: &str = "AEMU_TCP6";
pub(crate) const END_MARK: &str = "AEMU_NET_END";

/// Prints both tables, each after its marker, then the end marker. Fixed
/// text, no values.
pub(crate) const NET_SCRIPT: &str =
    "echo AEMU_TCP4; cat /proc/net/tcp; echo AEMU_TCP6; cat /proc/net/tcp6; echo AEMU_NET_END";

/// One row of `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestSocket {
    pub local_port: u16,
    /// The peer; an IPv4-mapped IPv6 address is given as IPv4.
    pub remote: SocketAddr,
    pub uid: u32,
    /// The kernel's TCP state (`01` established, `06` time-wait, `0A`
    /// listen, ...).
    pub state: u8,
    /// The socket's inode: another socket on the same ports has another
    /// one. 0 when no process holds it (`TIME_WAIT`, orphans).
    pub inode: u64,
}

/// The rows of one table (`v6`: `/proc/net/tcp6`). The header and rows
/// that don't parse are skipped; at most [`MAX_NET_ROWS`].
pub fn parse_proc_net_tcp(text: &str, v6: bool) -> Vec<GuestSocket> {
    text.lines()
        .filter_map(|l| parse_row(l, v6))
        .take(MAX_NET_ROWS)
        .collect()
}

/// Both tables from [`NET_SCRIPT`]'s output (rows outside a section are
/// ignored), at most [`MAX_NET_ROWS`] from each.
pub fn parse_guest_sockets(text: &str) -> Vec<GuestSocket> {
    parse_guest_sockets_checked(text).0
}

/// [`parse_guest_sockets`], and whether the read was complete: both
/// sections and the end marker were there and no section hit the row cap.
pub fn parse_guest_sockets_checked(text: &str) -> (Vec<GuestSocket>, bool) {
    let mut out = Vec::new();
    // `None` outside a section, else whether it is the IPv6 one; and how
    // many rows the section gave.
    let mut section: Option<bool> = None;
    let mut n = 0;
    let (mut v4, mut v6_seen, mut end, mut capped) = (false, false, false, false);
    for line in text.lines() {
        match line.trim() {
            TCP4_MARK => (section, n, v4) = (Some(false), 0, true),
            TCP6_MARK => (section, n, v6_seen) = (Some(true), 0, true),
            END_MARK => {
                end = true;
                break;
            }
            _ => {
                if let Some(v6) = section
                    && let Some(s) = parse_row(line, v6)
                {
                    if n < MAX_NET_ROWS {
                        out.push(s);
                        n += 1;
                    } else {
                        capped = true;
                    }
                }
            }
        }
    }
    (out, v4 && v6_seen && end && !capped)
}

/// `sl: local remote st tx:rx tr:when retrnsmt uid timeout inode ...`; the
/// inode must be there (a row cut short may have a cut uid).
fn parse_row(line: &str, v6: bool) -> Option<GuestSocket> {
    let f: Vec<&str> = line.split_whitespace().take(10).collect();
    if f.len() < 10 {
        return None;
    }
    let sl = f[0].strip_suffix(':')?;
    if !all_digits(sl) || !all_digits(f[7]) || !all_digits(f[9]) {
        return None;
    }
    let (_, local_port) = parse_addr(f[1], v6)?;
    let (ip, port) = parse_addr(f[2], v6)?;
    if f[3].len() != 2 || !f[3].bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let state = u8::from_str_radix(f[3], 16).ok()?;
    let uid = f[7].parse::<u32>().ok()?;
    let inode = f[9].parse::<u64>().ok()?;
    Some(GuestSocket {
        local_port,
        remote: SocketAddr::new(ip, port),
        uid,
        state,
        inode,
    })
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// One 32-bit word as the kernel prints it (`%08X` of the value in the
/// device's byte order, little-endian on every emulator ABI).
fn word(hex: &str) -> Option<[u8; 4]> {
    if hex.len() != 8 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(hex, 16).ok().map(u32::to_le_bytes)
}

/// `ADDR:PORT` in hex; an IPv4-mapped IPv6 address comes back as IPv4.
fn parse_addr(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    if port.len() != 4 || !port.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if v6 {
        if addr.len() != 32 || !addr.is_ascii() {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (i, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            *chunk = word(addr.get(i * 8..i * 8 + 8)?)?;
        }
        let ip = Ipv6Addr::from(bytes);
        match ip.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(ip),
        }
    } else {
        IpAddr::V4(Ipv4Addr::from(word(addr)?))
    };
    Some((ip, port))
}

/// `(package, uid)` from `pm list packages -U` (`package:com.x uid:10190`;
/// an app installed for several users lists several uids, comma-separated:
/// one pair each). Rows whose name isn't a plain package name (letters,
/// digits, `.` and `_`, at most [`MAX_PACKAGE_NAME`] bytes) or whose uids
/// don't all parse are skipped. At most [`MAX_NET_ROWS`] pairs.
pub fn parse_packages_with_uid(text: &str) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("package:") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let Some(name) = words.next() else { continue };
        let plain = name.len() <= MAX_PACKAGE_NAME
            && !name.starts_with("uid:")
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_');
        if !plain {
            continue;
        }
        let Some(uids) = words.find_map(|w| w.strip_prefix("uid:")) else {
            continue;
        };
        let parsed: Option<Vec<u32>> = uids
            .split(',')
            .map(|u| if all_digits(u) { u.parse().ok() } else { None })
            .collect();
        for uid in parsed.unwrap_or_default() {
            if out.len() >= MAX_NET_ROWS {
                return out;
            }
            out.push((name.to_owned(), uid));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::{PM_LIST_PACKAGES_U, PROC_NET_TCP, PROC_NET_TCP6};

    fn v4(a: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((a, port))
    }

    #[test]
    fn parses_ipv4_and_v6_mapped_rows() {
        let rows = parse_proc_net_tcp(PROC_NET_TCP, false);
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert_eq!(
            rows[0],
            GuestSocket {
                local_port: 5037,
                remote: v4([0, 0, 0, 0], 0),
                uid: 0,
                state: 0x0A,
                inode: 11111,
            }
        );
        assert_eq!(
            rows[1],
            GuestSocket {
                local_port: 50000,
                remote: v4([10, 0, 2, 2], 0xA0B2),
                uid: 10190,
                state: 1,
                inode: 54321,
            }
        );
        assert_eq!((rows[2].state, rows[2].inode), (6, 0));
        assert_eq!(rows[3].remote, v4([8, 8, 8, 8], 443));
        let six = parse_proc_net_tcp(PROC_NET_TCP6, true);
        assert_eq!(
            six,
            [GuestSocket {
                local_port: 0xC351,
                remote: v4([10, 0, 2, 2], 41138),
                uid: 10200,
                state: 1,
                inode: 54322,
            }]
        );
        // A plain IPv6 peer stays IPv6 (fec0::2, the host alias).
        let row = "   0: 00000000000000000000000001000000:C351 0000C0FE000000000000000002000000:A0B2 01 00000000:00000000 00:00000000 00000000 10200        0 1 1\n";
        let r = parse_proc_net_tcp(row, true);
        assert_eq!(
            r[0].remote,
            SocketAddr::new("fec0::2".parse().unwrap(), 41138)
        );
        // Both sections of the script's output.
        let out = format!("{TCP4_MARK}\n{PROC_NET_TCP}{TCP6_MARK}\n{PROC_NET_TCP6}{END_MARK}\n");
        let all = parse_guest_sockets(&out);
        assert_eq!(all.len(), 5);
        assert_eq!(all[4].uid, 10200);
        // Rows before the first marker (error text) are not read.
        assert!(parse_guest_sockets(PROC_NET_TCP).is_empty());
        // Complete only with both sections and the end marker, under the cap.
        assert!(parse_guest_sockets_checked(&out).1);
        let cut = format!("{TCP4_MARK}\n{PROC_NET_TCP}{TCP6_MARK}\n{PROC_NET_TCP6}");
        assert_eq!(parse_guest_sockets_checked(&cut), (all.clone(), false));
        let no_six = format!("{TCP4_MARK}\n{PROC_NET_TCP}{END_MARK}\n");
        assert!(!parse_guest_sockets_checked(&no_six).1);
        let row = "   1: 0F02000A:C350 0202000A:A0B2 01 0:0 0:0 0 10190 0 1\n";
        let huge = format!(
            "{TCP4_MARK}\n{}{TCP6_MARK}\n{END_MARK}\n",
            row.repeat(MAX_NET_ROWS + 1)
        );
        let (rows, complete) = parse_guest_sockets_checked(&huge);
        assert_eq!((rows.len(), complete), (MAX_NET_ROWS, false));
    }

    #[test]
    fn skips_malformed_rows() {
        let good = "   1: 0F02000A:C350 0202000A:A0B2 01 00000000:00000000 00:00000000 00000000 10190        0 54321 1";
        let text = [
            "",
            "garbage",
            // Short address, bad hex, bad port, bad state, bad uid.
            "   1: 0F0200A:C350 0202000A:A0B2 01 0:0 0:0 0 10190 0 1",
            "   1: 0F02000G:C350 0202000A:A0B2 01 0:0 0:0 0 10190 0 1",
            "   1: 0F02000A:C3501 0202000A:A0B2 01 0:0 0:0 0 10190 0 1",
            "   1: 0F02000A:C350 0202000A:A0B2 1FF 0:0 0:0 0 10190 0 1",
            "   1: 0F02000A:C350 0202000A:A0B2 01 0:0 0:0 0 -5 0 1",
            "   1: 0F02000A:C350 0202000A:A0B2 01 0:0 0:0 0 99999999999 0 1",
            // A row cut short (no inode): its uid may be cut too.
            "   1: 0F02000A:C350 0202000A:A0B2 01 00000000:00000000 00:00000000 00000000 101",
            // An IPv6 row in the IPv4 table.
            "   0: 0000000000000000FFFF00000F02000A:C351 0000000000000000FFFF00000202000A:A0B2 01 0:0 0:0 0 10200 0 1",
            "\u{0}\u{7f}é:é é é",
            good,
        ]
        .join("\n");
        let rows = parse_proc_net_tcp(&text, false);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].uid, 10190);
        // An IPv4 row in the IPv6 table is skipped too.
        assert!(parse_proc_net_tcp(good, true).is_empty());
        // At most MAX_NET_ROWS.
        let many = format!("{good}\n").repeat(MAX_NET_ROWS + 5);
        assert_eq!(parse_proc_net_tcp(&many, false).len(), MAX_NET_ROWS);
        // Hostile bytes never panic.
        for t in ["\u{0}:", ":::::", "1: :", "1: a:b c:d e f g h i j"] {
            let _ = parse_proc_net_tcp(t, false);
            let _ = parse_proc_net_tcp(t, true);
            let _ = parse_guest_sockets(t);
        }
    }

    #[test]
    fn packages_with_uid_are_parsed() {
        assert_eq!(
            parse_packages_with_uid(PM_LIST_PACKAGES_U),
            [
                ("com.example.notes".to_owned(), 10190),
                ("com.android.settings".to_owned(), 1000),
                ("com.android.providers.settings".to_owned(), 1000),
                ("com.example.chat".to_owned(), 10200),
                ("com.example.chat".to_owned(), 1010200),
            ]
        );
        let long = "a".repeat(MAX_PACKAGE_NAME + 1);
        let odd = format!(
            "package:com.x\npackage: uid:1\nuid:5\npackage:com.y uid:x\npackage:{long} uid:7\npackage:com.z versionCode:3 uid:10300\npackage:com\u{1b}[31m uid:9\n"
        );
        assert_eq!(parse_packages_with_uid(&odd), [("com.z".to_owned(), 10300)]);
        let many = "package:com.a uid:10001\n".repeat(MAX_NET_ROWS + 3);
        assert_eq!(parse_packages_with_uid(&many).len(), MAX_NET_ROWS);
    }
}
