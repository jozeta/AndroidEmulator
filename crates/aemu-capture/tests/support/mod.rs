//! Builders for capture files and packets (no binary blobs are checked in).
#![allow(dead_code, clippy::indexing_slicing)]

pub const ETH: u32 = 1;

pub fn pcap(link: u32, records: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut v = pcap_header(link, 65535);
    for (s, us, d) in records {
        v.extend(s.to_le_bytes());
        v.extend(us.to_le_bytes());
        v.extend((d.len() as u32).to_le_bytes());
        v.extend((d.len() as u32).to_le_bytes());
        v.extend(d);
    }
    v
}

pub fn pcap_header(link: u32, snaplen: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(0xa1b2_c3d4u32.to_le_bytes());
    v.extend(2u16.to_le_bytes());
    v.extend(4u16.to_le_bytes());
    v.extend(0i32.to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(snaplen.to_le_bytes());
    v.extend(link.to_le_bytes());
    v
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut b = body.to_vec();
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let total = (b.len() + 12) as u32;
    let mut v = Vec::new();
    v.extend(kind.to_le_bytes());
    v.extend(total.to_le_bytes());
    v.extend(b);
    v.extend(total.to_le_bytes());
    v
}

/// pcapng with one interface per entry of `links`; packets are
/// `(interface, microseconds, data)`.
pub fn pcapng(links: &[u32], packets: &[(u32, u64, Vec<u8>)]) -> Vec<u8> {
    let mut shb = Vec::new();
    shb.extend(0x1A2B_3C4Du32.to_le_bytes());
    shb.extend(1u16.to_le_bytes());
    shb.extend(0u16.to_le_bytes());
    shb.extend((-1i64).to_le_bytes());
    let mut v = block(0x0A0D_0D0A, &shb);
    for l in links {
        let mut idb = Vec::new();
        idb.extend((*l as u16).to_le_bytes());
        idb.extend(0u16.to_le_bytes());
        idb.extend(65535u32.to_le_bytes());
        v.extend(block(1, &idb));
    }
    for (i, us, d) in packets {
        let mut e = Vec::new();
        e.extend(i.to_le_bytes());
        e.extend(((*us >> 32) as u32).to_le_bytes());
        e.extend((*us as u32).to_le_bytes());
        e.extend((d.len() as u32).to_le_bytes());
        e.extend((d.len() as u32).to_le_bytes());
        e.extend(d);
        v.extend(block(6, &e));
    }
    v
}

pub fn udp4(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend(sp.to_be_bytes());
    u.extend(dp.to_be_bytes());
    u.extend(((payload.len() + 8) as u16).to_be_bytes());
    u.extend([0, 0]);
    u.extend(payload);
    ip4(17, src, dst, &u)
}

pub fn tcp4(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(sp.to_be_bytes());
    t.extend(dp.to_be_bytes());
    t.extend([0u8; 8]);
    t.push(5 << 4);
    t.extend([0x18, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend(payload);
    ip4(6, src, dst, &t)
}

pub fn ip4(proto: u8, src: [u8; 4], dst: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x45, 0];
    v.extend(((body.len() + 20) as u16).to_be_bytes());
    v.extend([0, 0, 0, 0, 64, proto, 0, 0]);
    v.extend(src);
    v.extend(dst);
    v.extend(body);
    v
}

pub fn eth(ethertype: u16, ip: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; 12];
    v.extend(ethertype.to_be_bytes());
    v.extend(ip);
    v
}

pub fn eth4(ip: &[u8]) -> Vec<u8> {
    eth(0x0800, ip)
}

/// IPv6 packet whose payload is `body` behind the given next-header value.
pub fn ip6(next: u8, src: [u8; 16], dst: [u8; 16], body: &[u8]) -> Vec<u8> {
    let mut v = vec![0x60, 0, 0, 0];
    v.extend((body.len() as u16).to_be_bytes());
    v.push(next);
    v.push(64);
    v.extend(src);
    v.extend(dst);
    v.extend(body);
    v
}

pub fn dns_name(name: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in name.split('.') {
        v.push(l.len() as u8);
        v.extend(l.as_bytes());
    }
    v.push(0);
    v
}

pub fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(id.to_be_bytes());
    v.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    v.extend(dns_name(name));
    v.extend(qtype.to_be_bytes());
    v.extend(1u16.to_be_bytes());
    v
}

/// A response with one A answer that points back at the question name.
pub fn dns_response_a(id: u16, name: &str, addr: [u8; 4]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(id.to_be_bytes());
    v.extend([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    v.extend(dns_name(name));
    v.extend(1u16.to_be_bytes());
    v.extend(1u16.to_be_bytes());
    v.extend([0xc0, 12]);
    v.extend(1u16.to_be_bytes());
    v.extend(1u16.to_be_bytes());
    v.extend(60u32.to_be_bytes());
    v.extend(4u16.to_be_bytes());
    v.extend(addr);
    v
}

/// Deterministic xorshift64.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}
