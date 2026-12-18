//! Socket helpers.

use std::io;

/// A second, nonblocking handle to the same connected TCP socket (the
/// socket stays open while either handle is).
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
    fn a_reset_reaches_the_handle() {
        let (peer, ours) = pair();
        let handle = tcp_handle(&ours).unwrap();
        // A zero linger makes the close a reset.
        let peer = zero_linger(peer);
        drop(peer);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(!would_block(&handle), "a reset never reads as open");
        drop(ours);
    }

    /// `s` with a zero linger, so its close is a reset (std has no stable
    /// setter; tokio's is used on a converted stream).
    fn zero_linger(s: TcpStream) -> TcpStream {
        s.set_nonblocking(true).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let t = tokio::net::TcpStream::from_std(s).unwrap();
        t.set_zero_linger().unwrap();
        t.into_std().unwrap()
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
}
