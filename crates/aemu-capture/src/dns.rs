//! DNS messages (RFC 1035). The payload is hostile: names are bounded, pointer
//! jumps are counted, and names are sanitised for display.

use crate::packet::be16_at;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_QUESTIONS: usize = 16;
const MAX_ANSWERS: usize = 32;
const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 128;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, Clone)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: u16,
    /// Set for A and AAAA records.
    pub addr: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

/// Read a (possibly compressed) name at `pos`. Returns the raw name bytes
/// joined with dots and the position after the name in the original stream.
fn read_name(msg: &[u8], pos: usize) -> Option<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let mut cur = pos;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(cur)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    let after = cur.checked_add(1)?;
                    return Some((out, end.unwrap_or(after)));
                }
                let start = cur.checked_add(1)?;
                let stop = start.checked_add(usize::from(len))?;
                let label = msg.get(start..stop)?;
                if !out.is_empty() {
                    out.push(b'.');
                }
                out.extend_from_slice(label);
                if out.len() > MAX_NAME {
                    return None;
                }
                cur = stop;
            }
            0xc0 => {
                let lo = *msg.get(cur.checked_add(1)?)?;
                if end.is_none() {
                    end = Some(cur.checked_add(2)?);
                }
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                cur = usize::from(len & 0x3f) << 8 | usize::from(lo);
            }
            _ => return None,
        }
    }
}

/// Lossy UTF-8, with control, invisible and direction-changing characters
/// and spaces replaced by `?`, cut at 255 bytes.
fn sanitize(raw: &[u8]) -> String {
    if raw.is_empty() {
        return ".".to_string();
    }
    let mut s = String::with_capacity(raw.len().min(MAX_NAME));
    for c in String::from_utf8_lossy(raw).chars() {
        let bad = c.is_control()
            || c.is_whitespace()
            || matches!(c,
                '\u{fffd}' | '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}' | '\u{feff}');
        let c = if bad { '?' } else { c };
        if s.len() + c.len_utf8() > MAX_NAME {
            break;
        }
        s.push(c);
    }
    s
}

fn skip(msg: &[u8], pos: usize, n: usize) -> Option<usize> {
    let p = pos.checked_add(n)?;
    if p > msg.len() { None } else { Some(p) }
}

/// Parse a DNS message: at most 16 questions and 32 answers are read (the
/// rest is ignored). `None` if the header, a name or a record is malformed.
pub fn parse_dns(payload: &[u8]) -> Option<DnsMessage> {
    let id = be16_at(payload, 0)?;
    let flags = be16_at(payload, 2)?;
    let qd = usize::from(be16_at(payload, 4)?);
    let an = usize::from(be16_at(payload, 6)?);
    let mut pos = 12usize;
    let mut questions = Vec::new();
    for _ in 0..qd.min(MAX_QUESTIONS) {
        let (raw, next) = read_name(payload, pos)?;
        let qtype = be16_at(payload, next)?;
        pos = skip(payload, next, 4)?;
        questions.push(DnsQuestion {
            name: sanitize(&raw),
            qtype,
        });
    }
    let mut answers = Vec::new();
    if qd <= MAX_QUESTIONS {
        for _ in 0..an.min(MAX_ANSWERS) {
            let Some((raw, next)) = read_name(payload, pos) else {
                break;
            };
            let Some(rtype) = be16_at(payload, next) else {
                break;
            };
            let Some(rdlen) = be16_at(payload, next.checked_add(8)?) else {
                break;
            };
            let data_start = skip(payload, next, 10)?;
            let Some(data_end) = skip(payload, data_start, usize::from(rdlen)) else {
                break;
            };
            let data = payload.get(data_start..data_end)?;
            let addr = match (rtype, data.len()) {
                (1, 4) => <[u8; 4]>::try_from(data)
                    .ok()
                    .map(|b| IpAddr::V4(Ipv4Addr::from(b))),
                (28, 16) => <[u8; 16]>::try_from(data)
                    .ok()
                    .map(|b| IpAddr::V6(Ipv6Addr::from(b))),
                _ => None,
            };
            answers.push(DnsAnswer {
                name: sanitize(&raw),
                rtype,
                addr,
            });
            pos = data_end;
        }
    }
    Some(DnsMessage {
        id,
        response: flags & 0x8000 != 0,
        questions,
        answers,
    })
}
