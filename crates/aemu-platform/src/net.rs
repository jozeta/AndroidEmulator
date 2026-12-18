//! Socket helpers.

use std::io;

/// A second, nonblocking handle to the same connected TCP socket (the
/// socket stays open while either handle is).
///
/// On Unix the handle is a `dup` of the descriptor, which shares the open
/// file description and so its status flags: setting it nonblocking makes
/// the original socket nonblocking too. Callers pass a socket that already
/// is (a tokio one), so nothing changes for them; a blocking socket would
/// not stay blocking.
#[cfg(unix)]
pub fn tcp_handle(socket: &impl std::os::fd::AsFd) -> io::Result<std::net::TcpStream> {
    let handle = std::net::TcpStream::from(socket.as_fd().try_clone_to_owned()?);
    handle.set_nonblocking(true)?;
    Ok(handle)
}

/// A second, nonblocking handle to the same connected TCP socket (the
/// socket stays open while either handle is).
#[cfg(windows)]
pub fn tcp_handle(socket: &impl std::os::windows::io::AsSocket) -> io::Result<std::net::TcpStream> {
    let handle = std::net::TcpStream::from(socket.as_socket().try_clone_to_owned()?);
    handle.set_nonblocking(true)?;
    Ok(handle)
}

/// Whether process `pid` holds an open TCP socket connected from `peer` to
/// `listener` (`peer` is that socket's own address, as an accepting side
/// sees it), both on the loopback interface. Only sockets in the
/// established or close-wait state count.
///
/// `Ok(false)` only after every socket of the process was looked at and
/// none matched. Any error, or anything this can't be sure of (a listing
/// that may be cut, a record of another size than expected, an address
/// that isn't loopback, a platform without support), is an `Err`: "can't
/// tell".
pub fn loopback_peer_owned_by(
    pid: u32,
    peer: std::net::SocketAddr,
    listener: std::net::SocketAddr,
) -> io::Result<bool> {
    let loopback = |a: &std::net::SocketAddr| a.ip().to_canonical().is_loopback();
    if !loopback(&peer) || !loopback(&listener) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    owner::owned_by(pid, peer, listener)
}

/// The two ends of a connection, compared as the kernel keeps them (an
/// IPv4-mapped IPv6 address equals its IPv4 address).
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
fn same_end(a: std::net::SocketAddr, ip: std::net::IpAddr, port: u16) -> bool {
    a.port() == port && a.ip().to_canonical() == ip.to_canonical()
}

#[cfg(not(any(target_os = "macos", windows)))]
mod owner {
    use std::io;
    use std::net::SocketAddr;

    pub(super) fn owned_by(
        _pid: u32,
        _peer: SocketAddr,
        _listener: SocketAddr,
    ) -> io::Result<bool> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// macOS: the process's open files (`PROC_PIDLISTFDS`), then each socket's
/// record (`PROC_PIDFDSOCKETINFO`), both from `<sys/proc_info.h>`.
#[cfg(target_os = "macos")]
mod owner {
    use std::io;
    use std::mem::{MaybeUninit, offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// `<sys/proc_info.h>` (not in the `libc` crate).
    const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    /// `soi_kind` of a TCP socket (`SOCKINFO_TCP`).
    const SOCKINFO_TCP: i32 = 2;
    /// `tcpsi_state` values (`TSI_S_ESTABLISHED`, `TSI_S__CLOSE_WAIT`).
    const TSI_S_ESTABLISHED: i32 = 4;
    const TSI_S_CLOSE_WAIT: i32 = 5;
    /// `insi_vflag` bits.
    const INI_IPV4: u8 = 0x1;
    const INI_IPV6: u8 = 0x2;
    /// More open files than this is not a process we look through.
    const MAX_FDS: usize = 1 << 18;

    /// `struct proc_fileinfo`.
    #[repr(C)]
    struct ProcFileInfo {
        _openflags: u32,
        _status: u32,
        _offset: i64,
        _type: i32,
        _guardflags: u32,
    }

    /// `struct sockbuf_info`.
    #[repr(C)]
    struct SockbufInfo {
        _cc: u32,
        _hiwat: u32,
        _mbcnt: u32,
        _mbmax: u32,
        _lowat: u32,
        _flags: i16,
        _timeo: i16,
    }

    /// `struct in_sockinfo`.
    #[repr(C)]
    struct InSockInfo {
        fport: i32,
        lport: i32,
        _gencnt: u64,
        _flags: u32,
        _flow: u32,
        vflag: u8,
        _ip_ttl: u8,
        _rfu_1: u32,
        /// `insi_faddr`: `in4in6_addr` (IPv4 in the last four bytes) or
        /// `in6_addr`, by `vflag`.
        faddr: [u8; 16],
        laddr: [u8; 16],
        _v4_tos: u8,
        _v6: InV6,
    }

    /// `insi_v6`.
    #[repr(C)]
    struct InV6 {
        _hlim: u8,
        _cksum: i32,
        _ifindex: u16,
        _hops: i16,
    }

    /// `struct tcp_sockinfo`.
    #[repr(C)]
    struct TcpSockInfo {
        ini: InSockInfo,
        state: i32,
        _timer: [i32; 4],
        _mss: i32,
        _flags: u32,
        _rfu_1: u32,
        _tp: u64,
    }

    /// `soi_proto`, a union of which only the TCP member is read (and only
    /// when `soi_kind` says it is the TCP member).
    #[repr(C)]
    struct Proto {
        tcp: TcpSockInfo,
        _rest: [u8; 528 - size_of::<TcpSockInfo>()],
    }

    /// `struct socket_info`.
    #[repr(C)]
    struct SocketInfo {
        /// `struct vinfo_stat`, not read.
        _stat: [u64; 17],
        _so: u64,
        _pcb: u64,
        _type: i32,
        _protocol: i32,
        family: i32,
        _options: i16,
        _linger: i16,
        _state: i16,
        _qlen: i16,
        _incqlen: i16,
        _qlimit: i16,
        _timeo: i16,
        _error: u16,
        _oobmark: u32,
        _rcv: SockbufInfo,
        _snd: SockbufInfo,
        kind: i32,
        _rfu_1: u32,
        proto: Proto,
    }

    /// `struct socket_fdinfo`.
    #[repr(C)]
    struct SocketFdInfo {
        _pfi: ProcFileInfo,
        psi: SocketInfo,
    }

    // The layout of the macOS SDK's `<sys/proc_info.h>` (sizes and offsets
    // measured with the C compiler); the kernel also returns the record's
    // size, which is checked on every call.
    const _: () = {
        assert!(size_of::<SocketFdInfo>() == 792);
        assert!(size_of::<SocketInfo>() == 768);
        assert!(size_of::<InSockInfo>() == 80);
        assert!(size_of::<TcpSockInfo>() == 120);
        assert!(offset_of!(SocketFdInfo, psi) == 24);
        assert!(offset_of!(SocketInfo, family) == 160);
        assert!(offset_of!(SocketInfo, kind) == 232);
        assert!(offset_of!(SocketInfo, proto) == 240);
        assert!(offset_of!(InSockInfo, lport) == 4);
        assert!(offset_of!(InSockInfo, vflag) == 24);
        assert!(offset_of!(InSockInfo, faddr) == 32);
        assert!(offset_of!(InSockInfo, laddr) == 48);
        assert!(offset_of!(TcpSockInfo, state) == 80);
        assert!(size_of::<libc::proc_fdinfo>() == 8);
    };

    pub(super) fn owned_by(pid: u32, peer: SocketAddr, listener: SocketAddr) -> io::Result<bool> {
        let pid =
            libc::c_int::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        for fd in list_fds(pid)? {
            if fd.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
                continue;
            }
            if let Some(info) = socket_info(pid, fd.proc_fd)?
                && matches(&info.psi, peer, listener)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Every open file of `pid`, or an error when the list may be cut.
    fn list_fds(pid: libc::c_int) -> io::Result<Vec<libc::proc_fdinfo>> {
        let entry = size_of::<libc::proc_fdinfo>();
        // SAFETY: a null buffer of size 0 only asks for the size needed.
        let need =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        let need = usize::try_from(need).map_err(|_| io::Error::last_os_error())?;
        if need == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut room = need / entry + 32;
        loop {
            if room > MAX_FDS {
                return Err(io::Error::other("too many open files to look through"));
            }
            let mut buf: Vec<libc::proc_fdinfo> = Vec::with_capacity(room);
            let bytes = libc::c_int::try_from(room * entry).map_err(io::Error::other)?;
            // SAFETY: `buf` has room for `bytes` bytes of `proc_fdinfo`
            // records, which the kernel fills (plain integers).
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    buf.as_mut_ptr().cast(),
                    bytes,
                )
            };
            let got = usize::try_from(got).map_err(|_| io::Error::last_os_error())?;
            if got == 0 {
                return Err(io::Error::last_os_error());
            }
            if got % entry != 0 || got > room * entry {
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            if got == room * entry {
                // Full: there may be more. Ask again with more room.
                room *= 2;
                continue;
            }
            // SAFETY: the kernel wrote `got / entry` whole records.
            unsafe { buf.set_len(got / entry) };
            return Ok(buf);
        }
    }

    /// The record of socket `fd` of `pid`; `None` when the file was closed
    /// since the listing.
    fn socket_info(pid: libc::c_int, fd: i32) -> io::Result<Option<SocketFdInfo>> {
        let size = size_of::<SocketFdInfo>();
        let mut info = MaybeUninit::<SocketFdInfo>::zeroed();
        // SAFETY: `info` has room for `size` bytes, the size the kernel
        // writes for `PROC_PIDFDSOCKETINFO`.
        let got = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                info.as_mut_ptr().cast(),
                size as libc::c_int,
            )
        };
        if got <= 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EBADF) => Ok(None),
                _ => Err(e),
            };
        }
        if usize::try_from(got).ok() != Some(size) {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        // SAFETY: zeroed, then fully written by the kernel; every field is
        // a plain integer, valid for any bytes.
        Ok(Some(unsafe { info.assume_init() }))
    }

    fn matches(si: &SocketInfo, peer: SocketAddr, listener: SocketAddr) -> bool {
        if si.kind != SOCKINFO_TCP || !matches!(si.family, libc::AF_INET | libc::AF_INET6) {
            return false;
        }
        let tcp = &si.proto.tcp;
        if !matches!(tcp.state, TSI_S_ESTABLISHED | TSI_S_CLOSE_WAIT) {
            return false;
        }
        let ini = &tcp.ini;
        let (Some(lport), Some(fport)) = (port(ini.lport), port(ini.fport)) else {
            return false;
        };
        let (Some(laddr), Some(faddr)) = (addr(ini.vflag, &ini.laddr), addr(ini.vflag, &ini.faddr))
        else {
            return false;
        };
        super::same_end(peer, laddr, lport) && super::same_end(listener, faddr, fport)
    }

    /// A port as kept: network order in an `int`.
    fn port(raw: i32) -> Option<u16> {
        u16::try_from(raw).ok().map(u16::from_be)
    }

    fn addr(vflag: u8, raw: &[u8; 16]) -> Option<IpAddr> {
        if vflag & INI_IPV4 != 0 {
            let [.., a, b, c, d] = *raw;
            Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
        } else if vflag & INI_IPV6 != 0 {
            Some(IpAddr::V6(Ipv6Addr::from(*raw)))
        } else {
            None
        }
    }
}

/// Windows: the IPv4 TCP connections with their owning process
/// (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_CONNECTIONS`).
#[cfg(windows)]
mod owner {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, MIB_TCPROW_OWNER_PID,
        TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    /// More than this is not a table we look through.
    const MAX_TABLE: usize = 64 << 20;
    const ROW: usize = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();

    pub(super) fn owned_by(pid: u32, peer: SocketAddr, listener: SocketAddr) -> io::Result<bool> {
        if !peer.ip().to_canonical().is_ipv4() || !listener.ip().to_canonical().is_ipv4() {
            // Only the IPv4 table is read; the proxy listens on 127.0.0.1.
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let table = table()?;
        let count = table
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_ne_bytes)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let count = usize::try_from(count).map_err(io::Error::other)?;
        let rows = table
            .get(4..)
            .filter(|r| r.len() / ROW >= count)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
        let (rows, _) = rows.as_chunks::<ROW>();
        for row in rows.iter().take(count) {
            let field = |i: usize| {
                row.get(i * 4..i * 4 + 4)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_ne_bytes)
                    .unwrap_or(0)
            };
            let (state, laddr, lport, raddr, rport, owner) =
                (field(0), field(1), field(2), field(3), field(4), field(5));
            if owner != pid
                || !matches!(
                    i32::try_from(state),
                    Ok(MIB_TCP_STATE_ESTAB | MIB_TCP_STATE_CLOSE_WAIT)
                )
            {
                continue;
            }
            // Addresses and ports are kept in network order (ports in the
            // low 16 bits).
            let ip = |a: u32| IpAddr::V4(Ipv4Addr::from(a.to_ne_bytes()));
            let port = |p: u32| u16::try_from(p & 0xffff).map(u16::from_be).unwrap_or(0);
            if super::same_end(peer, ip(laddr), port(lport))
                && super::same_end(listener, ip(raddr), port(rport))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The whole table's bytes.
    fn table() -> io::Result<Vec<u8>> {
        let mut size: u32 = 0;
        for _ in 0..8 {
            let mut buf = vec![0u8; usize::try_from(size).map_err(io::Error::other)?.max(4)];
            let mut len = u32::try_from(buf.len()).map_err(io::Error::other)?;
            // SAFETY: `buf` has `len` writable bytes; the call writes at
            // most `len` bytes and sets `len` to the size needed or used.
            let r = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            match r {
                NO_ERROR => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => {
                    // Room for what it needs now and some new rows.
                    size = len.saturating_add(u32::try_from(16 * ROW).unwrap_or(0));
                    if usize::try_from(size).map_err(io::Error::other)? > MAX_TABLE {
                        return Err(io::Error::other("the connection table is too large"));
                    }
                }
                e => return Err(io::Error::from_raw_os_error(i32::try_from(e).unwrap_or(-1))),
            }
        }
        Err(io::Error::other("the connection table kept growing"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener, TcpStream};

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn would_block(s: &TcpStream) -> bool {
        matches!(s.peek(&mut [0u8; 1]), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }

    #[test]
    fn a_handle_sees_the_same_socket() {
        let (mut peer, ours) = pair();
        let handle = tcp_handle(&ours).unwrap();
        assert!(would_block(&handle), "nothing sent yet");
        peer.write_all(b"x").unwrap();
        peer.flush().unwrap();
        // Data waiting: a peek returns it (and leaves it).
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(handle.peek(&mut [0u8; 1]).unwrap(), 1);
        let mut b = [0u8; 1];
        assert_eq!(std::io::Read::read(&mut &ours, &mut b).unwrap(), 1);
        assert!(would_block(&handle));
        // The peer's close reaches the handle.
        peer.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(handle.peek(&mut [0u8; 1]).unwrap(), 0);
    }

    #[test]
    fn dropping_the_handle_keeps_the_socket_open() {
        let (peer, ours) = pair();
        drop(tcp_handle(&ours).unwrap());
        peer.set_nonblocking(true).unwrap();
        assert!(would_block(&peer), "no close reached the peer");
        drop(ours);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(peer.peek(&mut [0u8; 1]).unwrap(), 0);
    }

    /// A connected pair: (the connecting side, the accepted side, the
    /// listener's address).
    fn pair_with_listener() -> (TcpStream, TcpStream, std::net::SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let a = TcpStream::connect(at).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b, at)
    }

    /// A process that is not this one and holds no socket of ours.
    #[cfg(any(target_os = "macos", windows))]
    fn other_process() -> std::process::Child {
        #[cfg(unix)]
        let c = std::process::Command::new("sleep").arg("10").spawn();
        #[cfg(windows)]
        let c = std::process::Command::new("ping")
            .args(["-n", "10", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn();
        c.unwrap()
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn a_connection_is_found_by_its_owner_only() {
        let (ours, _accepted, listener) = pair_with_listener();
        let peer = ours.local_addr().unwrap();
        assert!(loopback_peer_owned_by(std::process::id(), peer, listener).unwrap());
        // Another port is another connection.
        let other = std::net::SocketAddr::new(peer.ip(), peer.port().wrapping_add(1));
        assert!(!loopback_peer_owned_by(std::process::id(), other, listener).unwrap());
        let mut child = other_process();
        let found = loopback_peer_owned_by(child.id(), peer, listener);
        let _ = child.kill();
        let _ = child.wait();
        assert!(!found.unwrap(), "another process never owns our socket");
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn a_closed_connection_is_not_found() {
        let (ours, accepted, listener) = pair_with_listener();
        let peer = ours.local_addr().unwrap();
        drop(ours);
        drop(accepted);
        assert!(!loopback_peer_owned_by(std::process::id(), peer, listener).unwrap());
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn a_gone_process_owns_nothing() {
        let (ours, _accepted, listener) = pair_with_listener();
        let mut child = other_process();
        let pid = child.id();
        child.kill().unwrap();
        child.wait().unwrap();
        let r = loopback_peer_owned_by(pid, ours.local_addr().unwrap(), listener);
        assert!(!matches!(r, Ok(true)), "{r:?}");
    }

    /// A running emulator's connection to the proxy:
    /// `AEMU_LIVE_PID=<emulator pid> AEMU_LIVE_PEER=127.0.0.1:<port>
    /// AEMU_LIVE_LISTENER=127.0.0.1:<listener port> cargo test -p
    /// aemu-platform live_emulator -- --ignored` (pick a pair from `lsof
    /// -nP -a -p <pid> -iTCP`).
    #[test]
    #[ignore = "needs a running emulator with the proxy on"]
    fn live_emulator_connection_is_found() {
        let var = |k: &str| std::env::var(k).unwrap();
        let pid: u32 = var("AEMU_LIVE_PID").parse().unwrap();
        let peer = var("AEMU_LIVE_PEER").parse().unwrap();
        let listener = var("AEMU_LIVE_LISTENER").parse().unwrap();
        assert!(loopback_peer_owned_by(pid, peer, listener).unwrap());
        assert!(!loopback_peer_owned_by(std::process::id(), peer, listener).unwrap());
    }

    #[test]
    fn only_loopback_is_looked_up() {
        let any: std::net::SocketAddr = "192.0.2.1:5000".parse().unwrap();
        let lo: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(loopback_peer_owned_by(std::process::id(), any, lo).is_err());
        assert!(loopback_peer_owned_by(std::process::id(), lo, any).is_err());
    }

    #[test]
    fn mapped_addresses_are_the_same_end() {
        let v4: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let mapped: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(same_end(v4, mapped, 5000));
        assert!(!same_end(v4, mapped, 5001));
        assert!(!same_end(v4, "::1".parse().unwrap(), 5000));
    }
}
