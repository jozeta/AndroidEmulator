//! Console/gRPC port selection.

use std::net::TcpListener;

const FIRST_CONSOLE: u16 = 5554;
const LAST_CONSOLE: u16 = 5682;
const FIRST_GRPC: u16 = 8554;

/// Every console and emulator-adb port the app ever gives a device
/// (inclusive): console ports 5554..=5682 and their adb ports (console + 1).
pub const CONSOLE_PORT_RANGE: (u16, u16) = (FIRST_CONSOLE, LAST_CONSOLE + 1);
/// Every gRPC port the app ever gives a device (inclusive).
pub const GRPC_PORT_RANGE: (u16, u16) = (FIRST_GRPC, FIRST_GRPC + (LAST_CONSOLE - FIRST_CONSOLE));

fn is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// First even console port in 5554..=5682 where the console and adb (console+1)
/// ports and the gRPC port (same offset from 8554) are free and not in `in_use`.
///
/// The ports are only bind-tested, so another program can still take one before
/// the emulator does. That surfaces as `EmuError::ExitedEarly`; the caller
/// retries with the failed console port added to `in_use`.
pub fn pick_ports(in_use: &[u16]) -> Option<(u16, u16)> {
    pick_ports_with(in_use, is_free)
}

/// Whether every port in `ports` can be bound on loopback right now.
pub fn ports_free(ports: &[u16]) -> bool {
    ports.iter().all(|p| is_free(*p))
}

/// [`pick_ports`] with the "is this port free" check injected.
fn pick_ports_with(in_use: &[u16], free: impl Fn(u16) -> bool) -> Option<(u16, u16)> {
    (FIRST_CONSOLE..=LAST_CONSOLE).step_by(2).find_map(|c| {
        let g = FIRST_GRPC + (c - FIRST_CONSOLE);
        let ports = [c, c + 1, g];
        (!ports.iter().any(|p| in_use.contains(p) || !free(*p))).then_some((c, g))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn pick_ports_smoke_on_real_ports() {
        let (c, g) = pick_ports(&[]).expect("a free pair");
        assert_eq!(c % 2, 0);
        assert!((5554..=5682).contains(&c));
        assert_eq!(g, 8554 + (c - 5554));
    }

    #[test]
    fn picked_ports_stay_inside_the_published_ranges() {
        let all_free = |_: u16| true;
        let mut used = vec![];
        while let Some((c, g)) = pick_ports_with(&used, all_free) {
            assert!((CONSOLE_PORT_RANGE.0..=CONSOLE_PORT_RANGE.1).contains(&c));
            assert!((CONSOLE_PORT_RANGE.0..=CONSOLE_PORT_RANGE.1).contains(&(c + 1)));
            assert!((GRPC_PORT_RANGE.0..=GRPC_PORT_RANGE.1).contains(&g));
            used.push(c);
        }
        assert_eq!(used.len(), 65);
    }

    #[test]
    fn pick_ports_skips_used() {
        let all_free = |_: u16| true;
        assert_eq!(pick_ports_with(&[], all_free), Some((5554, 8554)));
        assert_eq!(pick_ports_with(&[5554], all_free), Some((5556, 8556)));
        // The adb port (console + 1) counts too.
        assert_eq!(pick_ports_with(&[5555], all_free), Some((5556, 8556)));
    }

    #[test]
    fn pick_ports_skips_busy_or_reserved_grpc_port() {
        let all_free = |_: u16| true;
        // in_use covers the gRPC port
        assert_eq!(pick_ports_with(&[8554], all_free), Some((5556, 8556)));
        // something else listens on the gRPC port
        let busy: HashSet<u16> = [8554].into();
        assert_eq!(
            pick_ports_with(&[], |p| !busy.contains(&p)),
            Some((5556, 8556))
        );
    }

    #[test]
    fn ports_free_sees_a_bound_port() {
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(!ports_free(&[port]));
        drop(held);
        assert!(ports_free(&[port]));
    }

    #[test]
    fn pick_ports_none_when_all_used() {
        let all: Vec<u16> = (5554..=5683).collect();
        assert_eq!(pick_ports_with(&all, |_| true), None);
        assert_eq!(pick_ports_with(&[], |_| false), None);
    }
}
