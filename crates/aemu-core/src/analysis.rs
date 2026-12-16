//! Reading recorded bodies for analysis (body search, later findings).
//!
//! Bodies are untrusted network data: at most [`ANALYSIS_BODY`] bytes of
//! each are read, gzip and deflate are decoded in memory (a compression
//! bomb stops at the cap; nothing is written back), and every other
//! encoding, or a body that can't be decoded or read, is
//! [`AnalysisBody::Unsearchable`]. The one decoder here also serves the
//! Intercept pause condition ([`body_text`]).

use aemu_proxy::{BodyForm, BodyInfo, FlowId, FlowStore, Header, Side};
use std::io::Read;

/// The most of a body that analysis reads (after decoding).
pub const ANALYSIS_BODY: usize = 1024 * 1024;
/// How much of a stored body one read takes.
const PAGE: usize = 1024 * 1024;

/// Why a body can't be read.
pub(crate) const ENCODED_OTHERWISE: &str = "compressed with an encoding other than gzip or deflate";
pub(crate) const DAMAGED: &str = "damaged or cut compressed data";
pub(crate) const NOT_STORED: &str = "no longer stored";

/// A body as analysis sees it: at most [`ANALYSIS_BODY`] bytes, decoded.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum AnalysisBody {
    /// No body.
    Empty,
    /// Valid UTF-8.
    Text(String),
    /// Anything else (also a text cut inside a character).
    Bytes(Vec<u8>),
    /// It can't be read; the reason.
    Unsearchable(&'static str),
}

impl std::fmt::Debug for AnalysisBody {
    /// Lengths only: a body may hold credentials.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnalysisBody::Empty => f.write_str("Empty"),
            AnalysisBody::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            AnalysisBody::Bytes(b) => write!(f, "Bytes(<{} bytes>)", b.len()),
            AnalysisBody::Unsearchable(why) => write!(f, "Unsearchable({why})"),
        }
    }
}

impl AnalysisBody {
    /// The text to search (bytes lossily as UTF-8); `None` when the body
    /// can't be read.
    pub(crate) fn search_text(&self) -> Option<std::borrow::Cow<'_, str>> {
        match self {
            AnalysisBody::Empty => Some("".into()),
            AnalysisBody::Text(t) => Some(t.as_str().into()),
            AnalysisBody::Bytes(b) => Some(String::from_utf8_lossy(b)),
            AnalysisBody::Unsearchable(_) => None,
        }
    }

    fn of_bytes(bytes: Vec<u8>) -> AnalysisBody {
        if bytes.is_empty() {
            return AnalysisBody::Empty;
        }
        match String::from_utf8(bytes) {
            Ok(t) => AnalysisBody::Text(t),
            Err(e) => AnalysisBody::Bytes(e.into_bytes()),
        }
    }
}

/// Flow `id`'s body on `side` for analysis: its stored decoded copy if
/// there is one, else the raw body, decoded by its `Content-Encoding`.
/// Blocking (it may read a spill file); bytes still queued for the spill
/// writer are not there yet (`FlowStore::sync` first).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the findings read bodies by id; the search has the facts already"
    )
)]
pub(crate) fn body_for_analysis(store: &FlowStore, id: FlowId, side: Side) -> AnalysisBody {
    let Some(detail) = store.detail(id) else {
        return AnalysisBody::Unsearchable(NOT_STORED);
    };
    let info = match side {
        Side::Request => &detail.req_body,
        Side::Response => &detail.res_body,
    };
    body_with_info(store, id, side, info)
}

/// [`body_for_analysis`] with the body's facts already read.
pub(crate) fn body_with_info(
    store: &FlowStore,
    id: FlowId,
    side: Side,
    info: &BodyInfo,
) -> AnalysisBody {
    if let Some((len, _)) = info.decoded {
        if len == 0 {
            return AnalysisBody::Empty;
        }
        if let Some(bytes) = store.body(id, side, BodyForm::Decoded, 0, ANALYSIS_BODY) {
            return AnalysisBody::of_bytes(bytes);
        }
        // The copy can't be read: decode the raw body instead.
    }
    if info.len == 0 {
        return AnalysisBody::Empty;
    }
    let Some(head) = store.body(id, side, BodyForm::Raw, 0, 2) else {
        return AnalysisBody::Unsearchable(NOT_STORED);
    };
    let reader = BodyReader {
        store,
        id,
        side,
        offset: 0,
    };
    match decode_capped(info.encoding.as_deref().unwrap_or(""), &head, reader) {
        Ok(bytes) => AnalysisBody::of_bytes(bytes),
        Err(why) => AnalysisBody::Unsearchable(why),
    }
}

/// A body's text for the content keys (the Intercept pause condition):
/// the first [`ANALYSIS_BODY`] bytes, decoded by the `Content-Encoding` of
/// `headers` (gzip and deflate; none or identity is plain), lossily as
/// UTF-8. `None` when it can't be read.
pub(crate) fn body_text(headers: &[Header], bytes: &[u8]) -> Option<String> {
    let encoding = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
        .unwrap_or_default();
    let out = decode_capped(&encoding, bytes, bytes).ok()?;
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Whether a deflate body starts with a zlib header (RFC 9110 says zlib;
/// some servers send the raw stream). `head` is its first two bytes.
pub(crate) fn is_zlib(head: &[u8]) -> bool {
    match head {
        [a, b, ..] => a & 0x0f == 8 && (u16::from(*a) << 8 | u16::from(*b)) % 31 == 0,
        _ => false,
    }
}

/// Reads `r` decoded by `encoding` (gzip, deflate, none or identity),
/// stopping at [`ANALYSIS_BODY`] decoded bytes. `head` is the start of the
/// encoded bytes (to tell zlib from raw deflate).
fn decode_capped(encoding: &str, head: &[u8], r: impl Read) -> Result<Vec<u8>, &'static str> {
    let cap = ANALYSIS_BODY as u64;
    let mut out = Vec::new();
    let encoding = encoding.trim().to_ascii_lowercase();
    let read = match encoding.as_str() {
        "" | "identity" => r.take(cap).read_to_end(&mut out),
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(r)
            .take(cap)
            .read_to_end(&mut out),
        "deflate" if is_zlib(head) => flate2::read::ZlibDecoder::new(r)
            .take(cap)
            .read_to_end(&mut out),
        "deflate" => flate2::read::DeflateDecoder::new(r)
            .take(cap)
            .read_to_end(&mut out),
        _ => return Err(ENCODED_OTHERWISE),
    };
    match read {
        Ok(_) => Ok(out),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(NOT_STORED),
        Err(_) => Err(DAMAGED),
    }
}

/// Reads a stored raw body page by page.
pub(crate) struct BodyReader<'a> {
    pub(crate) store: &'a FlowStore,
    pub(crate) id: FlowId,
    pub(crate) side: Side,
    pub(crate) offset: u64,
}

impl Read for BodyReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = buf.len().min(PAGE);
        let page = self
            .store
            .body(self.id, self.side, BodyForm::Raw, self.offset, want)
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "the body is no longer stored")
            })?;
        let n = page.len().min(want);
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), page.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.offset += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use aemu_proxy::{FlowId, FlowState, FlowStore, Header, NewFlow, Protocol, Side, Transport};

    pub(crate) fn header(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    /// Begins a flow to `host` with request body `req` and, unless
    /// `pending`, a response with headers `res_headers` and body `res`.
    pub(crate) fn add_flow(
        store: &FlowStore,
        host: &str,
        req: &[u8],
        res_headers: Vec<Header>,
        res: &[u8],
        pending: bool,
    ) -> FlowId {
        let id = store.begin(
            NewFlow {
                started: time::OffsetDateTime::now_utc(),
                device: "Phone".into(),
                conn: 1,
                method: "POST".into(),
                scheme: "https".into(),
                host: host.into(),
                path: "/".into(),
                protocol: Some(Protocol::Http1),
                transport: Transport::Tcp,
                origin: aemu_proxy::Origin::Device,
            },
            vec![header("content-type", "text/plain")],
        );
        let mut sink = store.body_sink(id, Side::Request);
        sink.write(req);
        sink.close();
        if !pending {
            finish(store, id, res_headers, res);
        }
        id
    }

    /// Gives flow `id` its response and completes it.
    pub(crate) fn finish(store: &FlowStore, id: FlowId, res_headers: Vec<Header>, res: &[u8]) {
        store.respond(id, 200, res_headers);
        let mut sink = store.body_sink(id, Side::Response);
        for part in res.chunks(16 * 1024) {
            sink.write(part);
        }
        sink.close();
        store.finish(id, FlowState::Complete);
    }

    pub(crate) fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        e.write_all(data).expect("gzip");
        e.finish().expect("gzip")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use aemu_proxy::{BodyForm, StoreLimits};

    fn small_spill_store(dir: &tempfile::TempDir) -> FlowStore {
        FlowStore::new(
            dir.path().join("flows"),
            StoreLimits {
                mem_body: 1024,
                ..StoreLimits::default()
            },
        )
    }

    fn text_of(b: &AnalysisBody) -> String {
        match b {
            AnalysisBody::Text(t) => t.clone(),
            AnalysisBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            other => panic!("not readable: {other:?}"),
        }
    }

    #[test]
    fn search_of_a_gzip_bomb_reads_at_most_1_mib() {
        let dir = tempfile::tempdir().unwrap();
        let store = small_spill_store(&dir);
        // 16 MiB of zeros, then a word that lies past the 1 MiB read.
        let mut plain = vec![b'0'; 16 * 1024 * 1024];
        plain.extend_from_slice(b"needle");
        let bomb = gzip(&plain);
        assert!(bomb.len() < 256 * 1024, "{}", bomb.len());
        let id = add_flow(
            &store,
            "a.test",
            b"",
            vec![header("content-encoding", "gzip")],
            &bomb,
            false,
        );
        store.sync();
        let body = body_for_analysis(&store, id, Side::Response);
        let text = text_of(&body);
        assert_eq!(text.len(), ANALYSIS_BODY);
        assert!(!text.contains("needle"));
        // Nothing was written back.
        let d = store.detail(id).unwrap();
        assert!(d.res_body.decoded.is_none());
    }

    #[test]
    fn plain_spilled_and_decoded_copies_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = small_spill_store(&dir);
        let mut big = vec![b'x'; 300 * 1024];
        big.extend_from_slice("Grüße needle".as_bytes());
        let id = add_flow(&store, "a.test", b"tiny", vec![], &big, false);
        store.sync();
        let d = store.detail(id).unwrap();
        assert!(d.res_body.len > 1024, "spilled");
        assert!(text_of(&body_for_analysis(&store, id, Side::Response)).ends_with("Grüße needle"));
        assert_eq!(
            text_of(&body_for_analysis(&store, id, Side::Request)),
            "tiny"
        );
        // No body at all.
        let empty = add_flow(&store, "b.test", b"", vec![], b"", false);
        assert!(matches!(
            body_for_analysis(&store, empty, Side::Response),
            AnalysisBody::Empty
        ));
        // A stored decoded copy is read instead of the raw bytes.
        let z = gzip(b"decoded copy text");
        let gz = add_flow(
            &store,
            "c.test",
            b"",
            vec![header("content-encoding", "gzip")],
            &z,
            false,
        );
        store
            .store_decoded(gz, Side::Response, &b"the stored copy"[..])
            .unwrap();
        let copy = store
            .body(gz, Side::Response, BodyForm::Decoded, 0, 100)
            .unwrap();
        assert_eq!(copy, b"the stored copy");
        assert_eq!(
            text_of(&body_for_analysis(&store, gz, Side::Response)),
            "the stored copy"
        );
        // Invalid UTF-8 comes back as bytes.
        let bin = add_flow(&store, "d.test", b"", vec![], b"\xff\xfeab", false);
        assert!(matches!(
            body_for_analysis(&store, bin, Side::Response),
            AnalysisBody::Bytes(_)
        ));
    }

    #[test]
    fn unreadable_bodies_are_unsearchable_with_a_reason() {
        let dir = tempfile::tempdir().unwrap();
        let store = small_spill_store(&dir);
        for enc in ["br", "zstd", "gzip, br"] {
            let id = add_flow(
                &store,
                "a.test",
                b"",
                vec![header("content-encoding", enc)],
                b"abc",
                false,
            );
            assert!(
                matches!(
                    body_for_analysis(&store, id, Side::Response),
                    AnalysisBody::Unsearchable(_)
                ),
                "{enc}"
            );
        }
        let mut cut = gzip(b"some text that is long enough to be cut");
        cut.truncate(cut.len() / 2);
        let id = add_flow(
            &store,
            "a.test",
            b"",
            vec![header("content-encoding", "gzip")],
            &cut,
            false,
        );
        assert!(matches!(
            body_for_analysis(&store, id, Side::Response),
            AnalysisBody::Unsearchable(_)
        ));
        // A flow that is gone.
        assert!(matches!(
            body_for_analysis(&store, FlowId(9999), Side::Response),
            AnalysisBody::Unsearchable(_)
        ));
    }
}
