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

use std::collections::{HashMap, HashSet};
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
    NonCanonical,
}

impl Refusal {
    pub fn text(self) -> &'static str {
        match self {
            Refusal::NonCanonical => {
                "The proxy refused it: the host is a number in a non-standard form (only a.b.c.d is accepted)"
            }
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
    /// Test knob: when set, names resolve only through this table (no
    /// real lookups at all).
    test_hosts: Mutex<Option<HashMap<String, Vec<IpAddr>>>>,
    /// Test knob: a test-hosts lookup takes this long (milliseconds).
    test_delay_ms: std::sync::atomic::AtomicU64,
}

impl Policy {
    #[cfg(any(test, feature = "test-knobs"))]
    pub fn set_test_lookup_delay(&self, delay: std::time::Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.test_delay_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-knobs"))]
    /// How many of the engine's own ports are open (listeners, inner ports
    /// and pinned dials).
    pub fn own_port_count(&self) -> usize {
        self.ports().len()
    }

    #[cfg(any(test, feature = "test-knobs"))]
    pub fn set_test_hosts(&self, hosts: Option<Vec<(String, Vec<IpAddr>)>>) {
        *self
            .test_hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = hosts.map(|h| {
            h.into_iter()
                .map(|(n, a)| (n.to_ascii_lowercase(), a))
                .collect()
        });
    }

    pub fn set_allow_loopback(&self, allow: bool) {
        self.allow_loopback.store(allow, Ordering::SeqCst);
    }

    pub fn add_own_port(&self, port: u16) {
        self.ports().insert(port);
    }

    pub fn remove_own_port(&self, port: u16) {
        self.ports().remove(&port);
    }

    pub fn has_own_port(&self, port: u16) -> bool {
        self.ports().contains(&port)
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
    /// literal (IPv6 with or without brackets, one trailing dot allowed), a
    /// `localhost` name, or a number in a non-standard form (refused: other
    /// parsers, an upstream proxy among them, read `127.1` or `2130706433`
    /// as 127.0.0.1). Other names pass; their addresses are checked when
    /// resolved.
    pub fn check_host(&self, host: &str, port: u16) -> Result<(), Refusal> {
        let bare = strip_brackets(host);
        let undotted = bare.strip_suffix('.').unwrap_or(bare);
        if let Ok(ip) = undotted.parse::<IpAddr>() {
            return self.check_ip(ip, port);
        }
        if is_numeric_host(undotted) {
            return Err(Refusal::NonCanonical);
        }
        let name = undotted.to_ascii_lowercase();
        if name == "localhost" || name.ends_with(".localhost") {
            return self.check_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        }
        Ok(())
    }

    /// Every address of `host` (the test table instead, when set).
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
        let bare = strip_brackets(host);
        if let Ok(ip) = bare.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let table = self
            .test_hosts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|t| {
                t.get(&bare.trim_end_matches('.').to_ascii_lowercase())
                    .cloned()
            });
        if let Some(found) = table {
            let delay = self
                .test_delay_ms
                .load(std::sync::atomic::Ordering::Relaxed);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            return found
                .map(|ips| {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                })
                .ok_or_else(|| ResolveError::Lookup("not in the test hosts".into()));
        }
        match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((bare, port))).await {
            Ok(Ok(addrs)) => Ok(addrs.collect()),
            Ok(Err(e)) => Err(ResolveError::Lookup(e.to_string())),
            Err(_) => Err(ResolveError::Lookup("the name lookup timed out".into())),
        }
    }

    /// The addresses `host` resolves to, with the refused ones removed,
    /// IPv4 first. Fails closed: `Err` on a failed or timed-out lookup, and when every
    /// address was refused (the first reason).
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, ResolveError> {
        self.check_host(host, port).map_err(ResolveError::Refused)?;
        let found = self.lookup(host, port).await?;
        let mut first_refusal = None;
        let mut allowed: Vec<SocketAddr> = found
            .into_iter()
            .filter(|a| match self.check_ip(a.ip(), a.port()) {
                Ok(()) => true,
                Err(r) => {
                    first_refusal.get_or_insert(r);
                    false
                }
            })
            .collect();
        // IPv4 first (stable): a host without IPv6 routing still connects
        // on the first try.
        allowed.sort_by_key(SocketAddr::is_ipv6);
        match (allowed.is_empty(), first_refusal) {
            (true, Some(r)) => Err(ResolveError::Refused(r)),
            (true, None) => Err(ResolveError::Lookup("the name has no address".into())),
            (false, _) => Ok(allowed),
        }
    }
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// A host made only of numbers: dot-separated parts that are decimal
/// digits or `0x` hex (what inet_aton-style parsers accept as an address).
fn is_numeric_host(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|part| {
            let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
            match hex {
                Some(h) => h.bytes().all(|b| b.is_ascii_hexdigit()),
                None => !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            }
        })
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
    fn non_canonical_numeric_hosts_are_refused() {
        let p = Policy::default();
        p.set_allow_loopback(true);
        for host in [
            "2130706433",
            "0177.0.0.1",
            "0x7f.1",
            "0x7f000001",
            "127.1",
            "1.2.3",
            "010.0.0.1",
            "1.2.3.4.5",
        ] {
            assert_eq!(p.check_host(host, 80), Err(Refusal::NonCanonical), "{host}");
        }
        // Canonical quads and real names pass.
        for host in [
            "127.0.0.1",
            "8.8.8.8",
            "1x.example",
            "0xdead.example",
            "123abc",
        ] {
            assert_eq!(p.check_host(host, 80), Ok(()), "{host}");
        }
    }

    #[test]
    fn a_trailing_dot_does_not_hide_an_ip_literal() {
        let p = Policy::default();
        assert_eq!(p.check_host("127.0.0.1.", 80), Err(Refusal::ThisComputer));
        assert_eq!(
            p.check_host("169.254.169.254.", 80),
            Err(Refusal::LinkLocal)
        );
    }

    #[tokio::test]
    async fn test_hosts_replace_real_lookups() {
        let p = Policy::default();
        p.set_allow_loopback(true);
        p.set_test_hosts(Some(vec![("a.test".into(), vec![ip("127.0.0.1")])]));
        assert_eq!(
            p.resolve("a.test", 80).await.unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 80))]
        );
        assert!(matches!(
            p.resolve("b.test", 80).await,
            Err(ResolveError::Lookup(_))
        ));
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
            p.resolve("127.0.0.1", 80).await,
            Err(ResolveError::Refused(Refusal::ThisComputer))
        );
        p.set_allow_loopback(true);
        let addrs = p.resolve("127.0.0.1", 80).await.unwrap();
        assert_eq!(addrs, vec![SocketAddr::from(([127, 0, 0, 1], 80))]);
    }

    #[tokio::test]
    async fn ipv4_addresses_come_first() {
        let p = Policy::default();
        p.set_allow_loopback(true);
        p.set_test_hosts(Some(vec![(
            "both.test".into(),
            vec![
                ip("::1"),
                ip("127.0.0.1"),
                ip("2001:db8::1"),
                ip("127.0.0.2"),
            ],
        )]));
        let addrs = p.resolve("both.test", 80).await.unwrap();
        let ips: Vec<IpAddr> = addrs.iter().map(SocketAddr::ip).collect();
        assert_eq!(
            ips,
            vec![
                ip("127.0.0.1"),
                ip("127.0.0.2"),
                ip("::1"),
                ip("2001:db8::1")
            ]
        );
    }
}
