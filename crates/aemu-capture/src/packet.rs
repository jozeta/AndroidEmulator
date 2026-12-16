//! Link, IP and transport headers. Packet bytes are hostile: every read goes
//! through `get`, nothing is indexed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One side of a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    pub addr: IpAddr,
    pub port: u16,
}

/// Transport protocols that are summarised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// The ports and addresses of one packet, and its transport payload.
#[derive(Debug, Clone)]
pub struct Parsed<'a> {
    pub proto: Proto,
    pub src: Endpoint,
    pub dst: Endpoint,
    pub payload: &'a [u8],
}

const MAX_EXT_HEADERS: usize = 8;
const MAX_VLAN_TAGS: usize = 2;

fn byte(d: &[u8], o: usize) -> Option<u8> {
    d.get(o).copied()
}

fn be16(d: &[u8], o: usize) -> Option<u16> {
    let end = o.checked_add(2)?;
    let b: [u8; 2] = d.get(o..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(b))
}

pub(crate) fn be16_at(d: &[u8], o: usize) -> Option<u16> {
    be16(d, o)
}

fn v4(d: &[u8], o: usize) -> Option<IpAddr> {
    let end = o.checked_add(4)?;
    let b: [u8; 4] = d.get(o..end)?.try_into().ok()?;
    Some(IpAddr::V4(Ipv4Addr::from(b)))
}

fn v6(d: &[u8], o: usize) -> Option<IpAddr> {
    let end = o.checked_add(16)?;
    let b: [u8; 16] = d.get(o..end)?.try_into().ok()?;
    Some(IpAddr::V6(Ipv6Addr::from(b)))
}

/// Parse one captured packet of the given link type (1 Ethernet; 101, 228
/// and 229 raw IP). `None` for anything else, for fragments after the first,
/// for other transports and for anything malformed.
pub fn parse_packet(link: u32, data: &[u8]) -> Option<Parsed<'_>> {
    match link {
        1 => ethernet(data),
        101 | 228 | 229 => ip(data),
        _ => None,
    }
}

fn ethernet(d: &[u8]) -> Option<Parsed<'_>> {
    let mut ethertype = be16(d, 12)?;
    let mut off = 14usize;
    let mut tags = 0;
    while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
        if tags == MAX_VLAN_TAGS {
            return None;
        }
        tags += 1;
        ethertype = be16(d, off.checked_add(2)?)?;
        off = off.checked_add(4)?;
    }
    let rest = d.get(off..)?;
    match ethertype {
        0x0800 => ipv4(rest),
        0x86dd => ipv6(rest),
        _ => None,
    }
}

fn ip(d: &[u8]) -> Option<Parsed<'_>> {
    match byte(d, 0)? >> 4 {
        4 => ipv4(d),
        6 => ipv6(d),
        _ => None,
    }
}

fn ipv4(d: &[u8]) -> Option<Parsed<'_>> {
    let ihl = usize::from(byte(d, 0)? & 0x0f) * 4;
    if byte(d, 0)? >> 4 != 4 || ihl < 20 || ihl > d.len() {
        return None;
    }
    let total = usize::from(be16(d, 2)?);
    if total < ihl {
        return None;
    }
    // Fragments after the first carry no transport header.
    if be16(d, 6)? & 0x1fff != 0 {
        return None;
    }
    let src = v4(d, 12)?;
    let dst = v4(d, 16)?;
    let end = total.min(d.len());
    let seg = d.get(ihl..end)?;
    transport(byte(d, 9)?, seg, src, dst)
}

fn ipv6(d: &[u8]) -> Option<Parsed<'_>> {
    if byte(d, 0)? >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(be16(d, 4)?);
    let src = v6(d, 8)?;
    let dst = v6(d, 24)?;
    let end = if payload_len == 0 {
        d.len()
    } else {
        payload_len.checked_add(40)?.min(d.len())
    };
    let mut rest = d.get(40..end)?;
    let mut next = byte(d, 6)?;
    let mut headers = 0;
    loop {
        let skip = match next {
            // Hop-by-hop, routing, destination options: length in 8-byte units.
            0 | 43 | 60 => usize::from(byte(rest, 1)?).checked_add(1)?.checked_mul(8)?,
            // Fragment: only the first fragment has a transport header.
            44 => {
                if be16(rest, 2)? >> 3 != 0 {
                    return None;
                }
                8
            }
            // Authentication header: length in 4-byte units, minus two.
            51 => usize::from(byte(rest, 1)?).checked_add(2)?.checked_mul(4)?,
            _ => break,
        };
        headers += 1;
        if headers > MAX_EXT_HEADERS {
            return None;
        }
        let n = byte(rest, 0)?;
        rest = rest.get(skip..)?;
        next = n;
    }
    transport(next, rest, src, dst)
}

fn transport(proto: u8, seg: &[u8], src: IpAddr, dst: IpAddr) -> Option<Parsed<'_>> {
    let sp = be16(seg, 0)?;
    let dp = be16(seg, 2)?;
    let (proto, payload) = match proto {
        6 => {
            let off = usize::from(byte(seg, 12)? >> 4) * 4;
            if off < 20 {
                return None;
            }
            (Proto::Tcp, seg.get(off..)?)
        }
        17 => {
            let body = seg.get(8..)?;
            let len = usize::from(be16(seg, 4)?);
            let payload = match len.checked_sub(8) {
                Some(n) if n <= body.len() => body.get(..n)?,
                _ => body,
            };
            (Proto::Udp, payload)
        }
        _ => return None,
    };
    Some(Parsed {
        proto,
        src: Endpoint {
            addr: src,
            port: sp,
        },
        dst: Endpoint {
            addr: dst,
            port: dp,
        },
        payload,
    })
}
