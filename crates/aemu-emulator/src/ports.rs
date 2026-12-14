//! Console/gRPC port selection.

use std::net::TcpListener;

const FIRST_CONSOLE: u16 = 5554;
const LAST_CONSOLE: u16 = 5682;
const FIRST_GRPC: u16 = 8554;

fn is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// First even console port in 5554..=5682 where the console and adb (console+1)
/// ports are free, with the gRPC port at the same offset from 8554.
pub fn pick_ports(in_use: &[u16]) -> Option<(u16, u16)> {
    (FIRST_CONSOLE..=LAST_CONSOLE)
        .step_by(2)
        .find(|&c| {
            !in_use.contains(&c) && !in_use.contains(&(c + 1)) && is_free(c) && is_free(c + 1)
        })
        .map(|c| (c, FIRST_GRPC + (c - FIRST_CONSOLE)))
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
    fn pick_ports_none_when_all_used() {
        let all: Vec<u16> = (5554..=5683).collect();
        assert_eq!(pick_ports(&all), None);
    }
}
