#![allow(clippy::indexing_slicing)]
mod support;

use aemu_capture::*;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicBool;
use support::*;

const A: [u8; 4] = [10, 0, 2, 15];
const B: [u8; 4] = [93, 184, 216, 34];

fn run(bytes: Vec<u8>) -> Result<Summary, CaptureError> {
    run_with(bytes, &Limits::default())
}

fn run_with(bytes: Vec<u8>, l: &Limits) -> Result<Summary, CaptureError> {
    summarize(Cursor::new(bytes), l, &AtomicBool::new(false))
}

fn rec(d: Vec<u8>) -> (u32, u32, Vec<u8>) {
    (1, 0, d)
}

#[test]
fn tcp_and_udp_conversations_are_counted_both_ways() {
    let f = pcap(
        ETH,
        &[
            (1, 0, eth4(&tcp4(A, B, 40000, 80, b"hello"))),
            (2, 500_000, eth4(&tcp4(B, A, 80, 40000, b"world!"))),
            (3, 0, eth4(&udp4(A, B, 5000, 6000, b"x"))),
        ],
    );
    let s = run(f).unwrap();
    assert_eq!(s.packets, 3);
    assert_eq!(s.skipped, 0);
    assert!(!s.truncated);
    assert_eq!(s.link_type, 1);
    assert_eq!(s.conversations.len(), 2);
    let t = s
        .conversations
        .iter()
        .find(|c| matches!(c.proto, Proto::Tcp))
        .unwrap();
    assert_eq!(t.packets, 2);
    assert_eq!(t.a.addr, IpAddr::V4(Ipv4Addr::from(A)));
    assert_eq!(t.a.port, 40000);
    assert_eq!(t.b.port, 80);
    assert_eq!(t.first, 1.0);
    assert_eq!(t.last, 2.5);
    assert!(t.bytes > 0);
    assert!(!t.quic);
}

#[test]
fn dns_query_and_answer_are_read() {
    let f = pcap(
        ETH,
        &[
            rec(eth4(&udp4(
                A,
                [10, 0, 2, 3],
                5353,
                53,
                &dns_query(7, "example.com", 1),
            ))),
            rec(eth4(&udp4(
                [10, 0, 2, 3],
                A,
                53,
                5353,
                &dns_response_a(7, "example.com", B),
            ))),
            rec(eth4(&udp4(
                A,
                [10, 0, 2, 3],
                5354,
                53,
                &dns_query(8, "example.com", 1),
            ))),
        ],
    );
    let s = run(f).unwrap();
    assert_eq!(s.dns.len(), 1);
    let d = &s.dns[0];
    assert_eq!(d.name, "example.com");
    assert_eq!(d.qtype, 1);
    assert_eq!(d.count, 2);
    assert_eq!(d.first_answer, Some(IpAddr::V4(Ipv4Addr::from(B))));
}

#[test]
fn dns_names_are_sanitized() {
    // Label bytes: BEL, 'x', ESC, then a bidi override (U+202E) and invalid UTF-8.
    let mut q = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.push(8);
    q.extend([0x07, b'x', 0x1b, 0xe2, 0x80, 0xae, 0xff, b'y']);
    q.push(0);
    q.extend([0, 1, 0, 1]);
    let m = parse_dns(&q).unwrap();
    let name = &m.questions[0].name;
    assert!(
        name.chars()
            .all(|c| !c.is_control() && c != '\u{202e}' && c != '\u{fffd}')
    );
    assert!(name.contains('x') && name.contains('y'));
    assert!(name.len() <= 255);
}

#[test]
fn udp_443_is_marked_quic() {
    let f = pcap(ETH, &[rec(eth4(&udp4(A, B, 50000, 443, &[0u8; 20])))]);
    let s = run(f).unwrap();
    assert!(s.conversations[0].quic);
}

#[test]
fn pcapng_is_read_too() {
    let f = pcapng(
        &[1],
        &[
            (0, 1_000_000, eth4(&tcp4(A, B, 40000, 80, b"a"))),
            (0, 2_000_000, eth4(&tcp4(B, A, 80, 40000, b"b"))),
        ],
    );
    let s = run(f).unwrap();
    assert_eq!(s.packets, 2);
    assert_eq!(s.conversations.len(), 1);
    assert_eq!(s.conversations[0].packets, 2);
    assert_eq!(s.conversations[0].first, 1.0);
    assert_eq!(s.conversations[0].last, 2.0);
    assert_eq!(s.link_type, 1);
}

#[test]
fn pcapng_second_interface_with_other_link_type_is_skipped() {
    let raw = tcp4(A, B, 1, 2, b"z");
    let f = pcapng(
        &[1, 101],
        &[
            (0, 1_000_000, eth4(&tcp4(A, B, 40000, 80, b"a"))),
            (1, 1_000_000, raw),
        ],
    );
    let s = run(f).unwrap();
    assert_eq!(s.packets, 2);
    assert_eq!(s.skipped, 1);
    assert_eq!(s.conversations.len(), 1);
    assert_eq!(s.link_type, 1);
}

#[test]
fn raw_ip_link_type_works() {
    for link in [101, 228] {
        let f = pcap(link, &[rec(tcp4(A, B, 40000, 80, b"a"))]);
        let s = run(f).unwrap();
        assert_eq!(s.conversations.len(), 1, "link {link}");
        assert_eq!(s.link_type, link);
    }
}

#[test]
fn unsupported_link_type_is_reported() {
    let f = pcap(105, &[rec(vec![0; 40])]);
    assert!(matches!(run(f), Err(CaptureError::UnsupportedLink(105))));
    let g = pcapng(&[105], &[]);
    assert!(matches!(run(g), Err(CaptureError::UnsupportedLink(105))));
    assert_eq!(
        CaptureError::UnsupportedLink(105).to_string(),
        "Unsupported link type 105"
    );
}

#[test]
fn not_a_capture_is_reported() {
    assert!(matches!(
        run((1..=40).collect()),
        Err(CaptureError::NotPcap)
    ));
    assert!(matches!(run(Vec::new()), Err(CaptureError::NotPcap)));
}

#[test]
fn oversize_record_is_an_error_not_a_panic() {
    // A 4 GiB snaplen and a record whose caplen is 4 GiB - 1.
    let mut f = pcap_header(ETH, u32::MAX);
    f.extend(1u32.to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(u32::MAX.to_le_bytes());
    f.extend(u32::MAX.to_le_bytes());
    f.extend([0u8; 64]);
    assert!(matches!(run(f), Err(CaptureError::Corrupt(_))));
}

#[test]
fn record_length_past_the_end_is_not_a_panic() {
    let mut f = pcap_header(ETH, 65535);
    f.extend(1u32.to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(5000u32.to_le_bytes());
    f.extend(5000u32.to_le_bytes());
    f.extend([0u8; 64]);
    if let Ok(s) = run(f) {
        assert!(s.truncated);
    }
}

#[test]
fn truncated_file_keeps_partial_summary() {
    let mut f = pcap(
        ETH,
        &[
            rec(eth4(&tcp4(A, B, 40000, 80, b"a"))),
            rec(eth4(&tcp4(B, A, 80, 40000, b"b"))),
        ],
    );
    f.truncate(f.len() - 10);
    let s = run(f).unwrap();
    assert!(s.truncated);
    assert_eq!(s.packets, 1);
    assert_eq!(s.conversations.len(), 1);
}

#[test]
fn dns_pointer_loop_stops() {
    // The question name is a pointer to itself.
    let mut m = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    m.extend([0xc0, 12, 0, 1, 0, 1]);
    assert!(parse_dns(&m).is_none());
    // End to end it is only a packet, with no DNS entry.
    let f = pcap(ETH, &[rec(eth4(&udp4(A, B, 5000, 53, &m)))]);
    let s = run(f).unwrap();
    assert!(s.dns.is_empty());
    assert_eq!(s.conversations.len(), 1);
}

#[test]
fn dns_name_too_long_is_refused() {
    let mut m = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for _ in 0..10 {
        m.push(40);
        m.extend([b'a'; 40]);
    }
    m.extend([0, 0, 1, 0, 1]);
    assert!(parse_dns(&m).is_none());
}

#[test]
fn ipv6_extension_chain_is_bounded() {
    let s6 = [1u8; 16];
    let d6 = [2u8; 16];
    let tcp_hdr = {
        let mut t = vec![0, 80, 1, 187];
        t.extend([0u8; 8]);
        t.push(5 << 4);
        t.extend([0u8; 7]);
        t
    };
    let chain = |n: usize| {
        let mut body = Vec::new();
        for i in 0..n {
            body.push(if i + 1 == n { 6 } else { 0 });
            body.extend([0u8; 7]);
        }
        body.extend(&tcp_hdr);
        eth(0x86dd, &ip6(0, s6, d6, &body))
    };
    assert!(parse_packet(1, &chain(3)).is_some());
    assert!(parse_packet(1, &chain(8)).is_some());
    assert!(parse_packet(1, &chain(9)).is_none());
    // A long chain of hop-by-hop headers that all say "next is hop-by-hop".
    let mut body = Vec::new();
    for _ in 0..1000 {
        body.extend([0u8; 8]);
    }
    assert!(parse_packet(1, &eth(0x86dd, &ip6(0, s6, d6, &body))).is_none());
}

#[test]
fn vlan_tags_are_skipped_but_only_two() {
    let ip = tcp4(A, B, 1, 2, b"");
    let mut one = vec![0u8; 12];
    one.extend([0x81, 0x00, 0, 5, 0x08, 0x00]);
    one.extend(&ip);
    assert!(parse_packet(1, &one).is_some());
    let mut two = vec![0u8; 12];
    two.extend([0x81, 0x00, 0, 5, 0x81, 0x00, 0, 6, 0x08, 0x00]);
    two.extend(&ip);
    assert!(parse_packet(1, &two).is_some());
    let mut three = vec![0u8; 12];
    three.extend([
        0x81, 0x00, 0, 5, 0x81, 0x00, 0, 6, 0x81, 0x00, 0, 7, 0x08, 0x00,
    ]);
    three.extend(&ip);
    assert!(parse_packet(1, &three).is_none());
}

#[test]
fn bad_ipv4_header_lengths_are_refused() {
    let mut p = tcp4(A, B, 1, 2, b"abc");
    p[0] = 0x41; // IHL 1
    assert!(parse_packet(101, &p).is_none());
    let mut p = tcp4(A, B, 1, 2, b"abc");
    p[0] = 0x4f; // IHL 60, more than the packet holds
    assert!(parse_packet(101, &p[..40]).is_none());
}

#[test]
fn caps_are_respected() {
    let recs: Vec<_> = (0..10u16)
        .map(|i| rec(eth4(&tcp4(A, B, 40000 + i, 80, b"a"))))
        .collect();
    let f = pcap(ETH, &recs);
    let l = Limits {
        max_conversations: 3,
        ..Limits::default()
    };
    let s = run_with(f.clone(), &l).unwrap();
    assert_eq!(s.conversations.len(), 3);
    assert_eq!(s.packets, 10);
    assert_eq!(s.skipped, 7);

    let l = Limits {
        max_packets: 4,
        ..Limits::default()
    };
    let s = run_with(f.clone(), &l).unwrap();
    assert_eq!(s.packets, 4);
    assert!(s.truncated);

    let l = Limits {
        max_bytes: 200,
        ..Limits::default()
    };
    let s = run_with(f, &l).unwrap();
    assert!(s.truncated);
    assert!(s.packets < 10);

    let q: Vec<_> = (0..10)
        .map(|i| {
            rec(eth4(&udp4(
                A,
                B,
                5000,
                53,
                &dns_query(1, &format!("h{i}.example"), 1),
            )))
        })
        .collect();
    let l = Limits {
        max_dns: 2,
        ..Limits::default()
    };
    let s = run_with(pcap(ETH, &q), &l).unwrap();
    assert_eq!(s.dns.len(), 2);
}

#[test]
fn default_limits_are_the_documented_ones() {
    let l = Limits::default();
    assert_eq!(l.max_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(l.max_packets, 5_000_000);
    assert_eq!(l.max_conversations, 50_000);
    assert_eq!(l.max_dns, 20_000);
}

#[test]
fn cancel_stops_early() {
    let recs: Vec<_> = (0..5000u16)
        .map(|i| rec(eth4(&tcp4(A, B, 1000 + i, 80, b"a"))))
        .collect();
    let f = pcap(ETH, &recs);
    let cancel = AtomicBool::new(true);
    let s = summarize(Cursor::new(f), &Limits::default(), &cancel).unwrap();
    assert!(s.truncated);
    assert!(s.packets < 5000);
}

#[test]
fn fuzz_like_random_bytes_never_panic() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let valid = pcap(
        ETH,
        &[
            rec(eth4(&udp4(A, B, 5000, 53, &dns_query(1, "example.com", 1)))),
            rec(eth4(&tcp4(A, B, 5000, 80, b"abc"))),
        ],
    );
    let valid_ng = pcapng(&[1], &[(0, 5, eth4(&tcp4(A, B, 5000, 80, b"abc")))]);
    let l = Limits::default();
    for i in 0..10_000 {
        let n = (rng.next() % 300) as usize;
        let b = rng.bytes(n);
        let _ = parse_packet(1, &b);
        let _ = parse_packet(101, &b);
        let _ = parse_dns(&b);
        let _ = run_with(b.clone(), &l);
        // Valid headers with a random tail, and mutated valid files.
        let mut h = pcap_header(ETH, 65535);
        h.extend(&b);
        let _ = run_with(h, &l);
        let src = if i % 2 == 0 { &valid } else { &valid_ng };
        let mut m = src.clone();
        for _ in 0..3 {
            let at = (rng.next() as usize) % m.len();
            m[at] = rng.next() as u8;
        }
        let _ = run_with(m, &l);
    }
}

#[test]
fn error_text_is_short_and_holds_none_of_the_file() {
    // A pcapng with a zero-length block followed by a recognisable tail.
    let mut f = pcapng(&[1], &[]);
    f.extend([0u8; 12]);
    f.extend(vec![0xAB; 64 * 1024]);
    let Err(e) = run(f) else {
        panic!("expected an error")
    };
    let text = e.to_string();
    assert!(text.len() < 256, "{} bytes", text.len());
    assert!(!text.contains("171") && !text.contains("0xAB"));
    assert!(!text.contains("[0, 0"));
}

struct Counting {
    data: Cursor<Vec<u8>>,
    read: std::sync::Arc<std::sync::atomic::AtomicU64>,
    cancel: std::sync::Arc<AtomicBool>,
    cancel_after: u64,
}

impl std::io::Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.read(buf)?;
        let total = self
            .read
            .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed)
            + n as u64;
        if total >= self.cancel_after {
            self.cancel
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(n)
    }
}

#[test]
fn cancel_lands_within_a_bounded_read() {
    // About 90 MB of large packets; cancel is raised once the second MiB is read, after blocks were handled.
    let big = vec![0u8; 60_000];
    let recs: Vec<_> = (0..1_500u32)
        .map(|i| rec(eth4(&udp4(A, B, 1000 + (i % 60000) as u16, 80, &big))))
        .collect();
    let f = pcap(ETH, &recs);
    assert!(f.len() > 80_000_000);
    let read = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let r = Counting {
        data: Cursor::new(f),
        read: read.clone(),
        cancel: cancel.clone(),
        cancel_after: 2 << 20,
    };
    let s = summarize(r, &Limits::default(), &cancel).unwrap();
    assert!(s.truncated);
    let n = read.load(std::sync::atomic::Ordering::Relaxed);
    assert!(n <= 4 << 20, "read {n} bytes after cancel");
}
