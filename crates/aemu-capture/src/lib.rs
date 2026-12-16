//! Packet capture summaries: conversations and DNS queries from a pcap or
//! pcapng file. UI-free. Capture files are hostile input: reads are capped
//! (see `Limits`), packet bytes are only read through bounds-checked `get`,
//! and nothing here logs.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

mod dns;
mod packet;
mod summary;

pub use dns::{DnsAnswer, DnsMessage, DnsQuestion, parse_dns};
pub use packet::{Endpoint, Parsed, Proto, parse_packet};
pub use summary::{CaptureError, Conversation, DnsQuery, Limits, Summary, summarize};
