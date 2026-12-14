//! Console/gRPC port selection.

use std::net::TcpListener;

const FIRST_CONSOLE: u16 = 5554;
const LAST_CONSOLE: u16 = 5682;
const FIRST_GRPC: u16 = 8554;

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
    (FIRST_CONSOLE..=LAST_CONSOLE).step_by(2).find_map(|c| {
        let g = FIRST_GRPC + (c - FIRST_CONSOLE);
        let ports = [c, c + 1, g];
        (!ports.iter().any(|p| in_use.contains(p) || !is_free(*p))).then_some((c, g))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_ports_skips_used() {
        let (c, g) = pick_ports(&[]).expect("a free pair");
        assert_eq!(c % 2, 0);
        assert!((5554..=5682).contains(&c));
        assert_eq!(g, 8554 + (c - 5554));
        let (c2, _) = pick_ports(&[c]).expect("another pair");
        assert_ne!(c, c2);
        assert!(c2 > c);
    }

    #[test]
    fn pick_ports_skips_busy_or_reserved_grpc_port() {
        let (c, _) = pick_ports(&[]).expect("a free pair");
        let g = FIRST_GRPC + (c - FIRST_CONSOLE);
        // in_use covers the gRPC port
        assert_ne!(pick_ports(&[g]).map(|p| p.0), Some(c));
        // a listener holds the gRPC port
        if let Ok(_l) = TcpListener::bind(("127.0.0.1", g)) {
            assert_ne!(pick_ports(&[]).map(|p| p.0), Some(c));
        }
    }

    #[test]
    fn pick_ports_none_when_all_used() {
        let all: Vec<u16> = (5554..=5683).collect();
        assert_eq!(pick_ports(&all), None);
    }
}
