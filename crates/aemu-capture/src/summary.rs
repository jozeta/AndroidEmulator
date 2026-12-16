//! Reading a pcap or pcapng stream into a bounded summary.

use crate::dns::parse_dns;
use crate::packet::{Endpoint, Proto, parse_packet};
use pcap_parser::{Block, PcapBlockOwned, PcapError, create_reader};
use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

/// The reader's buffer. One record or block must fit in it; a bigger one is
/// reported as corrupt (a header may claim up to 4 GiB, the buffer never
/// grows). Real packets are at most 256 KiB.
const BUFFER: usize = 1 << 20;
/// Interfaces remembered per pcapng section; later ones count as skipped.
const MAX_INTERFACES: usize = 4096;
/// The cancel flag is looked at after every refill and every this many blocks.
const CANCEL_EVERY: u64 = 4096;

const LINK_ETHERNET: u32 = 1;

#[derive(Debug, Clone)]
pub struct Conversation {
    pub proto: Proto,
    /// The side that sent the first packet seen.
    pub a: Endpoint,
    pub b: Endpoint,
    /// Packets and captured bytes in both directions.
    pub packets: u64,
    pub bytes: u64,
    /// Seconds since the Unix epoch.
    pub first: f64,
    pub last: f64,
    /// UDP port 443 on either side: shown as "QUIC (not decrypted)".
    pub quic: bool,
}

#[derive(Debug, Clone)]
pub struct DnsQuery {
    /// Sanitised: no control characters, at most 255 bytes.
    pub name: String,
    pub qtype: u16,
    /// Queries seen for this name and type (a response whose query is not in
    /// the capture counts once).
    pub count: u32,
    pub first_answer: Option<IpAddr>,
}

#[derive(Debug, Clone)]
pub struct Summary {
    pub conversations: Vec<Conversation>,
    pub dns: Vec<DnsQuery>,
    /// Packets read.
    pub packets: u64,
    /// Packets that did not reach the summary: other link types, other
    /// protocols, malformed ones, and ones past the conversation or DNS cap.
    pub skipped: u64,
    /// The read stopped early (a limit, a cancel or a file cut short).
    pub truncated: bool,
    pub link_type: u32,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_packets: u64,
    pub max_conversations: usize,
    pub max_dns: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_bytes: 2 * 1024 * 1024 * 1024,
            max_packets: 5_000_000,
            max_conversations: 50_000,
            max_dns: 20_000,
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum CaptureError {
    #[error("Not a pcap or pcapng file")]
    NotPcap,
    #[error("Unsupported link type {0}")]
    UnsupportedLink(u32),
    #[error("Corrupt capture: {0}")]
    Corrupt(String),
    #[error("Couldn't read the capture: {0}")]
    Io(String),
}

struct Iface {
    /// Packets on this interface are summarised (its link type is the summary's).
    ok: bool,
    res: Option<u64>,
    offset: i64,
}

struct State<'a> {
    limits: &'a Limits,
    s: Summary,
    conv: HashMap<(Proto, Endpoint, Endpoint), usize>,
    dns: HashMap<(String, u16), usize>,
    link_set: bool,
    nanos: bool,
    ifaces: Vec<Iface>,
}

enum Flow {
    Go,
    Stop,
}

fn supported(link: u32) -> bool {
    matches!(link, LINK_ETHERNET | 101 | 228 | 229)
}

fn link_of(raw: i32) -> u32 {
    u32::try_from(raw).unwrap_or(u32::MAX)
}

impl State<'_> {
    fn set_link(&mut self, link: u32) -> Result<(), CaptureError> {
        if !supported(link) {
            return Err(CaptureError::UnsupportedLink(link));
        }
        self.s.link_type = link;
        self.link_set = true;
        Ok(())
    }

    fn block(&mut self, b: PcapBlockOwned<'_>) -> Result<Flow, CaptureError> {
        match b {
            PcapBlockOwned::LegacyHeader(h) => {
                self.set_link(link_of(h.network.0))?;
                self.nanos = h.is_nanosecond_precision();
                Ok(Flow::Go)
            }
            PcapBlockOwned::Legacy(p) => {
                let frac = f64::from(p.ts_usec) / if self.nanos { 1e9 } else { 1e6 };
                let ts = f64::from(p.ts_sec) + frac;
                let data = p.data.get(..p.caplen as usize).unwrap_or(p.data);
                Ok(self.packet(true, ts, data))
            }
            PcapBlockOwned::NG(Block::SectionHeader(_)) => {
                self.ifaces.clear();
                Ok(Flow::Go)
            }
            PcapBlockOwned::NG(Block::InterfaceDescription(idb)) => {
                let link = link_of(idb.linktype.0);
                if !self.link_set {
                    self.set_link(link)?;
                }
                if self.ifaces.len() < MAX_INTERFACES {
                    self.ifaces.push(Iface {
                        ok: link == self.s.link_type,
                        res: idb.ts_resolution(),
                        offset: idb.if_tsoffset,
                    });
                }
                Ok(Flow::Go)
            }
            PcapBlockOwned::NG(Block::EnhancedPacket(p)) => {
                let iface = usize::try_from(p.if_id)
                    .ok()
                    .and_then(|i| self.ifaces.get(i));
                let (ok, ts) = match iface {
                    Some(i) => {
                        let raw = (u64::from(p.ts_high) << 32) | u64::from(p.ts_low);
                        let ts = match i.res {
                            Some(res) if res > 0 => {
                                i.offset as f64
                                    + (raw / res) as f64
                                    + (raw % res) as f64 / res as f64
                            }
                            _ => 0.0,
                        };
                        (i.ok, ts)
                    }
                    None => (false, 0.0),
                };
                let data = p.data.get(..p.caplen as usize).unwrap_or(p.data);
                Ok(self.packet(ok, ts, data))
            }
            PcapBlockOwned::NG(Block::SimplePacket(p)) => {
                let ok = self.ifaces.first().is_some_and(|i| i.ok);
                let data = p.data.get(..p.origlen as usize).unwrap_or(p.data);
                Ok(self.packet(ok, 0.0, data))
            }
            PcapBlockOwned::NG(_) => Ok(Flow::Go),
        }
    }

    fn packet(&mut self, link_ok: bool, ts: f64, data: &[u8]) -> Flow {
        if self.s.packets >= self.limits.max_packets {
            self.s.truncated = true;
            return Flow::Stop;
        }
        self.s.packets += 1;
        let parsed = if link_ok {
            parse_packet(self.s.link_type, data)
        } else {
            None
        };
        let Some(p) = parsed else {
            self.s.skipped += 1;
            return Flow::Go;
        };
        let (a, b) = if p.src <= p.dst {
            (p.src, p.dst)
        } else {
            (p.dst, p.src)
        };
        let idx = match self.conv.get(&(p.proto, a, b)) {
            Some(i) => *i,
            None if self.s.conversations.len() >= self.limits.max_conversations => {
                self.s.skipped += 1;
                return Flow::Go;
            }
            None => {
                let i = self.s.conversations.len();
                self.conv.insert((p.proto, a, b), i);
                self.s.conversations.push(Conversation {
                    proto: p.proto,
                    a: p.src,
                    b: p.dst,
                    packets: 0,
                    bytes: 0,
                    first: ts,
                    last: ts,
                    quic: p.proto == Proto::Udp && (p.src.port == 443 || p.dst.port == 443),
                });
                i
            }
        };
        if let Some(c) = self.s.conversations.get_mut(idx) {
            c.packets = c.packets.saturating_add(1);
            c.bytes = c.bytes.saturating_add(data.len() as u64);
            c.first = c.first.min(ts);
            c.last = c.last.max(ts);
        }
        if p.proto == Proto::Udp
            && (p.src.port == 53 || p.dst.port == 53)
            && let Some(m) = parse_dns(p.payload)
            && !self.dns_message(&m)
        {
            self.s.skipped += 1;
        }
        Flow::Go
    }

    /// Returns false when the message needed a new entry past the cap.
    fn dns_message(&mut self, m: &crate::dns::DnsMessage) -> bool {
        let Some(q) = m.questions.first() else {
            return true;
        };
        let key = (q.name.clone(), q.qtype);
        let mut created = false;
        let idx = match self.dns.get(&key) {
            Some(i) => *i,
            None if self.s.dns.len() >= self.limits.max_dns => return false,
            None => {
                let i = self.s.dns.len();
                created = true;
                self.dns.insert(key, i);
                self.s.dns.push(DnsQuery {
                    name: q.name.clone(),
                    qtype: q.qtype,
                    count: 0,
                    first_answer: None,
                });
                i
            }
        };
        if let Some(d) = self.s.dns.get_mut(idx) {
            // Queries count; a response counts only when its query is missing.
            if !m.response || created {
                d.count = d.count.saturating_add(1);
            }
            if m.response && d.first_answer.is_none() {
                d.first_answer = m.answers.iter().find_map(|a| a.addr);
            }
        }
        true
    }
}

/// A fixed description of a parser error. The parser's own text embeds the
/// unread input (up to the whole buffer), so it is never used.
fn describe(e: &PcapError<&[u8]>, at: u64) -> String {
    match e {
        PcapError::NomError(_, kind) | PcapError::OwnedNomError(_, kind) => {
            format!("damaged block ({kind:?}) after {at} bytes")
        }
        PcapError::HeaderNotRecognized => format!("unknown header after {at} bytes"),
        _ => format!("unreadable data after {at} bytes"),
    }
}

fn open_error(e: PcapError<&[u8]>) -> CaptureError {
    match e {
        PcapError::ReadError => CaptureError::Io("read failed".to_string()),
        PcapError::BufferTooSmall => CaptureError::Corrupt("block larger than the buffer".into()),
        _ => CaptureError::NotPcap,
    }
}

/// Summarise a pcap or pcapng stream into conversations and DNS queries.
///
/// Memory stays bounded by `limits` and the fixed read buffer. Reaching a
/// limit, a cancel or a cut-off file returns what was read with `truncated`
/// set; a record or block larger than the buffer, or a structural error, is
/// `Corrupt`.
pub fn summarize(
    r: impl Read + Send,
    limits: &Limits,
    cancel: &AtomicBool,
) -> Result<Summary, CaptureError> {
    let mut reader = create_reader(BUFFER, r).map_err(|e| open_error(e))?;
    let mut st = State {
        limits,
        s: Summary {
            conversations: Vec::new(),
            dns: Vec::new(),
            packets: 0,
            skipped: 0,
            truncated: false,
            link_type: 0,
        },
        conv: HashMap::new(),
        dns: HashMap::new(),
        link_set: false,
        nanos: false,
        ifaces: Vec::new(),
    };
    let mut consumed: u64 = 0;
    let mut blocks: u64 = 0;
    let mut check_cancel = true;
    loop {
        if (check_cancel || blocks.is_multiple_of(CANCEL_EVERY)) && cancel.load(Ordering::Relaxed) {
            st.s.truncated = true;
            break;
        }
        check_cancel = false;
        blocks += 1;
        match reader.next() {
            Ok((offset, block)) => {
                let flow = st.block(block)?;
                reader.consume(offset);
                consumed = consumed.saturating_add(offset as u64);
                if matches!(flow, Flow::Stop) {
                    break;
                }
                if consumed > limits.max_bytes {
                    st.s.truncated = true;
                    break;
                }
            }
            Err(PcapError::Eof) => break,
            Err(PcapError::UnexpectedEof) => {
                st.s.truncated = true;
                break;
            }
            Err(PcapError::Incomplete(_)) => {
                check_cancel = true;
                let before = reader.data().len();
                reader
                    .refill()
                    .map_err(|_| CaptureError::Io("read failed".to_string()))?;
                if reader.data().len() == before && !reader.reader_exhausted() {
                    return Err(CaptureError::Corrupt("no progress while reading".into()));
                }
            }
            Err(PcapError::ReadError) => return Err(CaptureError::Io("read failed".to_string())),
            Err(PcapError::BufferTooSmall) => {
                return Err(CaptureError::Corrupt(
                    "a record is larger than the read buffer".into(),
                ));
            }
            Err(e) => return Err(CaptureError::Corrupt(describe(&e, consumed))),
        }
    }
    Ok(st.s)
}
