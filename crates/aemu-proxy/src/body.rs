//! A stored body and the sink the proxy writes it through.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::digest;

use crate::flow::{BodyInfo, FlowId, Header, Side};
use crate::store::{Inner, MAX_TRAILERS};

/// One side's stored body: in memory while small, else in a spill file.
#[derive(Default)]
pub(crate) struct BodyState {
    /// The bytes while the body is in memory (empty once spilled).
    pub mem: Vec<u8>,
    /// The bytes are in the spill file `<id>-req|res`.
    pub spilled: bool,
    /// Its spill file is open for writing (counts against
    /// `max_open_spills` until the sink closes).
    pub open: bool,
    /// Bytes stored (memory or file).
    pub len: u64,
    pub truncated: bool,
    pub encoding: Option<String>,
    pub sha256: Option<String>,
    pub decoded: Option<(u64, bool)>,
    /// A sink was handed out; a second one stores nothing.
    pub sink_taken: bool,
}

impl BodyState {
    pub fn info(&self) -> BodyInfo {
        BodyInfo {
            len: self.len,
            truncated: self.truncated,
            encoding: self.encoding.clone(),
            sha256: self.sha256.clone(),
            decoded: self.decoded,
        }
    }
}

/// Where the proxy writes one side of a flow's body. `write` never errors
/// and never blocks on disk: past the caps it counts the bytes and drops
/// them (the body is marked `truncated`). Dropping the sink is the same as
/// `close`.
pub struct BodySink {
    pub(crate) inner: Option<Arc<Inner>>,
    pub(crate) id: FlowId,
    pub(crate) side: Side,
    pub(crate) hasher: digest::Context,
}

impl BodySink {
    pub(crate) fn new(inner: Option<Arc<Inner>>, id: FlowId, side: Side) -> BodySink {
        BodySink {
            inner,
            id,
            side,
            hasher: digest::Context::new(&digest::SHA256),
        }
    }

    /// Stores what fits of `chunk` and counts all of it.
    pub fn write(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let Some(inner) = &self.inner else {
            return;
        };
        let stored = inner.sink_write(self.id, self.side, chunk);
        if stored > 0 {
            self.hasher.update(&chunk[..stored]);
        }
    }

    /// Records a response body's trailers on the flow (in order, at most 64
    /// and 8 KiB; the rest is left out). A request body's trailers are not
    /// recorded: `FlowDetail::trailers` holds the response's.
    pub fn trailers(&self, trailers: &http::HeaderMap) {
        if self.side != Side::Response {
            return;
        }
        let Some(inner) = &self.inner else {
            return;
        };
        let list = trailers
            .iter()
            .take(MAX_TRAILERS + 1)
            .map(|(name, value)| Header {
                name: name.as_str().to_string(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        inner.set_trailers(self.id, list);
    }

    /// Ends the body: its hash is recorded and its spill file closed.
    pub fn close(self) {}
}

impl Drop for BodySink {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let hasher = std::mem::replace(&mut self.hasher, digest::Context::new(&digest::SHA256));
            let sha = hex::encode(hasher.finish().as_ref());
            inner.sink_close(self.id, self.side, sha);
        }
    }
}

impl fmt::Debug for BodySink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodySink")
            .field("id", &self.id)
            .field("side", &self.side)
            .field("live", &self.inner.is_some())
            .finish()
    }
}
