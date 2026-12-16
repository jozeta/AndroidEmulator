//! Where the proxy may connect: never to the host computer itself.
//!
//! An app on the device must not reach the host's own services through our
//! proxy (the private adb server, the emulator's gRPC and console, our own
//! listeners, anything else bound to loopback). So the proxy refuses
//! loopback (127.0.0.0/8, ::1, `localhost`), the unspecified addresses
//! (0.0.0.0/8, ::, which reach the host on macOS and Linux), link-local
//! (169.254.0.0/16, fe80::/10, which includes cloud metadata services), and
//! the same in IPv4-mapped form. Loopback can be allowed explicitly (tests,
//! a local development server); the engine's own ports stay refused then.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// How long a name lookup for the check may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a destination was refused (shown in the flow's error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    ThisComputer,
    LinkLocal,
    OwnPort,
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::ThisComputer => {
                "The proxy refused it: the destination is this computer (loopback), which apps must not reach"
            }
            Refusal::LinkLocal => {
                "The proxy refused it: the destination is a link-local address (169.254.0.0/16, fe80::/10)"
            }
            Refusal::OwnPort => "The proxy refused it: the destination is the proxy itself",
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Policy {
    allow_loopback: AtomicBool,
    own_ports: Mutex<HashSet<u16>>,
}

impl Policy {
    pub fn set_allow_loopback(&self, allow: bool) {
        self.allow_loopback.store(allow, Ordering::SeqCst);
    }

    pub fn add_own_port(&self, port: u16) {
        self.ports().insert(port);
    }

    pub fn remove_own_port(&self, port: u16) {
        self.ports().remove(&port);
    }

    fn ports(&self) -> std::sync::MutexGuard<'_, HashSet<u16>> {
        self.own_ports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks one address the proxy is about to connect to.
    pub fn check_ip(&self, ip: IpAddr, port: u16) -> Result<(), Refusal> {
        match classify(ip) {
            Class::LinkLocal => Err(Refusal::LinkLocal),
            Class::Unspecified => Err(Refusal::ThisComputer),
            Class::Loopback if !self.allow_loopback.load(Ordering::SeqCst) => {
                Err(Refusal::ThisComputer)
            }
            Class::Loopback if self.ports().contains(&port) => Err(Refusal::OwnPort),
            Class::Loopback | Class::Other => Ok(()),
        }
    }

    /// Checks a host as written in a request (before any lookup): an IP
    /// literal (IPv6 with or without brackets) or a `localhost` name.
    /// Other names pass; their addresses are checked when resolved.
    pub fn check_host(&self, host: &str, port: u16) -> Result<(), Refusal> {
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return self.check_ip(ip, port);
        }
        let name = bare.trim_end_matches('.').to_ascii_lowercase();
        if name == "localhost" || name.ends_with(".localhost") {
            return self.check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        }
        Ok(())
    }

    /// The addresses `host` resolves to, with the refused ones removed.
    /// `Err` when every address was refused (the first reason).
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
        self.check_host(host, port).map_err(ResolveError::Refused)?;
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let found: Vec<SocketAddr> =
            match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((bare, port))).await
            {
                Ok(Ok(addrs)) => addrs.collect(),
                Ok(Err(e)) => return Err(ResolveError::Lookup(e.to_string())),
                Err(_) => return Err(ResolveError::Lookup("the name lookup timed out".into())),
            };
        let mut first_refusal = None;
        let allowed: Vec<SocketAddr> = found
            .into_iter()
            .filter(|a| match self.check_ip(a.ip(), a.port()) {
                Ok(()) => true,
                Err(r) => {
                    first_refusal.get_or_insert(r);
                    false
                }
            })
            .collect();
        match (allowed.is_empty(), first_refusal) {
            (true, Some(r)) => Err(ResolveError::Refused(r)),
            (true, None) => Err(ResolveError::Lookup("the name has no address".into())),
            (false, _) => Ok(allowed),
        }
    }

    /// For paths that connect without our connector (hudsucker's raw
    /// CONNECT tunnel and WebSocket upgrades): refused when any address
    /// of `host` is. A failed lookup passes (that connection fails anyway).
    pub async fn check_resolved(&self, host: &str, port: u16) -> Result<(), Refusal> {
        self.check_host(host, port)?;
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let Ok(Ok(addrs)) =
            tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((bare, port))).await
        else {
            return Ok(());
        };
        for a in addrs {
            self.check_ip(a.ip(), a.port())?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolveError {
    Refused(Refusal),
    Lookup(String),
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolveError::Refused(r) => f.write_str(r.text()),
            ResolveError::Lookup(e) => write!(f, "The name could not be resolved: {e}"),
        }
    }
}

impl std::error::Error for ResolveError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Loopback,
    Unspecified,
    LinkLocal,
    Other,
}

fn classify(ip: IpAddr) -> Class {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> Class {
    if ip.is_loopback() {
        Class::Loopback
    } else if ip.octets()[0] == 0 {
        // 0.0.0.0/8 "this network": 0.0.0.0 reaches the host itself.
        Class::Unspecified
    } else if ip.is_link_local() {
        Class::LinkLocal
    } else {
        Class::Other
    }
}

fn classify_v6(ip: Ipv6Addr) -> Class {
    if ip.is_loopback() {
        return Class::Loopback;
    }
    if ip.is_unspecified() {
        return Class::Unspecified;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let seg = ip.segments();
    // The deprecated IPv4-compatible form ::a.b.c.d.
    if seg[..6].iter().all(|s| *s == 0) {
        return classify_v4(Ipv4Addr::from(ip.to_bits() as u32));
    }
    if seg[0] & 0xffc0 == 0xfe80 {
        return Class::LinkLocal;
    }
    Class::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn host_addresses_are_refused() {
        let p = Policy::default();
        for (host, want) in [
            ("127.0.0.1", Refusal::ThisComputer),
            ("127.200.0.9", Refusal::ThisComputer),
            ("::1", Refusal::ThisComputer),
            ("[::1]", Refusal::ThisComputer),
            ("0.0.0.0", Refusal::ThisComputer),
            ("0.1.2.3", Refusal::ThisComputer),
            ("::", Refusal::ThisComputer),
            ("::ffff:127.0.0.1", Refusal::ThisComputer),
            ("::127.0.0.1", Refusal::ThisComputer),
            ("localhost", Refusal::ThisComputer),
            ("LocalHost.", Refusal::ThisComputer),
            ("adb.localhost", Refusal::ThisComputer),
            ("169.254.169.254", Refusal::LinkLocal),
            ("fe80::1", Refusal::LinkLocal),
            ("[fe80::1]", Refusal::LinkLocal),
            ("::ffff:169.254.1.1", Refusal::LinkLocal),
        ] {
            assert_eq!(p.check_host(host, 5037), Err(want), "{host}");
        }
    }

    #[test]
    fn other_addresses_and_names_pass() {
        let p = Policy::default();
        for host in [
            "10.0.2.2",
            "192.168.1.5",
            "93.184.216.34",
            "2001:db8::1",
            "example.com",
            "notlocalhost",
            "localhost.example.com",
        ] {
            assert_eq!(p.check_host(host, 443), Ok(()), "{host}");
        }
    }

    #[test]
    fn allowed_loopback_still_refuses_own_ports() {
        let p = Policy::default();
        p.set_allow_loopback(true);
        p.add_own_port(8081);
        assert_eq!(p.check_ip(ip("127.0.0.1"), 9000), Ok(()));
        assert_eq!(p.check_ip(ip("127.0.0.1"), 8081), Err(Refusal::OwnPort));
        assert_eq!(p.check_host("localhost", 8081), Err(Refusal::OwnPort));
        // Unspecified and link-local stay refused.
        assert_eq!(p.check_ip(ip("0.0.0.0"), 9000), Err(Refusal::ThisComputer));
        assert_eq!(p.check_ip(ip("169.254.1.1"), 80), Err(Refusal::LinkLocal));
        p.remove_own_port(8081);
        assert_eq!(p.check_ip(ip("127.0.0.1"), 8081), Ok(()));
    }

    #[tokio::test]
    async fn resolved_loopback_names_are_refused() {
        let p = Policy::default();
        assert_eq!(
            p.resolve("localhost", 80).await,
            Err(ResolveError::Refused(Refusal::ThisComputer))
        );
        assert_eq!(
            p.check_resolved("127.0.0.1", 80).await,
            Err(Refusal::ThisComputer)
        );
        p.set_allow_loopback(true);
        let addrs = p.resolve("127.0.0.1", 80).await.unwrap();
        assert_eq!(addrs, vec![SocketAddr::from(([127, 0, 0, 1], 80))]);
    }
}
