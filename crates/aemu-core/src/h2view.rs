//! What the inspector's HTTP/2 tab shows (Decision 21): the pseudo-headers,
//! the response trailers with a decoded gRPC status, and the other streams on
//! the same connection. Frame-level data (SETTINGS, flow control,
//! priorities, stream ids) isn't visible through hyper, so none of it is
//! here. Everything read is untrusted and made plain.

use crate::sanitize_line;
use aemu_proxy::{FlowDetail, FlowId, FlowSummary, Header, Protocol};

/// The most streams listed for one connection.
pub const MAX_STREAMS: usize = 500;
/// Characters of a gRPC message kept.
const MAX_GRPC_MESSAGE: usize = 1000;

/// One stream (request) on a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRow {
    pub id: FlowId,
    /// Start, in milliseconds since the Unix epoch.
    pub start_ms: i64,
    pub duration_ms: Option<u64>,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
}

fn start_ms(s: &FlowSummary) -> i64 {
    s.started
        .unix_timestamp()
        .saturating_mul(1000)
        .saturating_add(i64::from(s.started.millisecond()))
}

/// The pseudo-headers of an HTTP/2 flow, as the proxy saw them: the
/// request's `:method`, `:scheme`, `:authority` and `:path`, and the
/// response's `:status` once there is one. Empty for any other protocol.
pub fn pseudo_headers(s: &FlowSummary, _d: &FlowDetail) -> Vec<(String, String)> {
    if s.protocol != Some(Protocol::Http2) {
        return Vec::new();
    }
    let plain = |t: &str| sanitize_line(t, false);
    let mut out = vec![
        (":method".to_string(), plain(&s.method)),
        (":scheme".to_string(), plain(&s.scheme)),
        (":authority".to_string(), plain(&s.host)),
        (":path".to_string(), plain(&s.path)),
    ];
    if let Some(status) = s.status {
        out.push((":status".to_string(), status.to_string()));
    }
    out
}

/// The HTTP/2 flows on `s`'s connection (same device and `conn`), oldest
/// first, at most [`MAX_STREAMS`]; `s` is among them when it is HTTP/2
/// (past the cap it takes the last place).
pub fn connection_streams(rows: &[FlowSummary], s: &FlowSummary) -> Vec<StreamRow> {
    let mut list: Vec<&FlowSummary> = rows
        .iter()
        .filter(|r| r.conn == s.conn && r.device == s.device && r.protocol == Some(Protocol::Http2))
        .collect();
    list.sort_by_key(|r| (start_ms(r), r.seq));
    if list.len() > MAX_STREAMS
        && let Some(at) = list.iter().position(|r| r.id == s.id)
        && at >= MAX_STREAMS
    {
        let this = list.remove(at);
        list.truncate(MAX_STREAMS - 1);
        list.push(this);
    }
    list.into_iter()
        .take(MAX_STREAMS)
        .map(|r| StreamRow {
            id: r.id,
            start_ms: start_ms(r),
            duration_ms: r.duration_ms,
            method: sanitize_line(&r.method, false),
            path: sanitize_line(&r.path, false),
            status: r.status,
        })
        .collect()
}

/// The most streams open at once. A stream with no end yet is open to the
/// end; one that ended at the instant another starts doesn't overlap it.
pub fn peak_concurrency(streams: &[StreamRow]) -> usize {
    let mut events: Vec<(i128, i8)> = Vec::with_capacity(streams.len() * 2);
    for s in streams {
        events.push((i128::from(s.start_ms), 1));
        if let Some(d) = s.duration_ms {
            events.push((i128::from(s.start_ms) + i128::from(d.max(1)), -1));
        }
    }
    // Ends sort before starts at the same instant.
    events.sort();
    let (mut open, mut peak) = (0i64, 0i64);
    for (_, delta) in events {
        open += i64::from(delta);
        peak = peak.max(open);
    }
    usize::try_from(peak).unwrap_or(0)
}

/// The gRPC status in `trailers`: `grpc-status` (a number) and the
/// percent-decoded `grpc-message`, made plain and cut. `None` when there is
/// no numeric `grpc-status`.
pub fn grpc_status(trailers: &[Header]) -> Option<(u32, String)> {
    let find = |name: &str| trailers.iter().find(|h| h.name.eq_ignore_ascii_case(name));
    let status = find("grpc-status")?;
    let digits = std::str::from_utf8(&status.value).ok()?.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u32 = digits.parse().ok()?;
    let message = find("grpc-message")
        .map(|h| {
            // At most 3 bytes per kept character (%XX), before decoding.
            let head = h
                .value
                .get(..h.value.len().min(MAX_GRPC_MESSAGE * 3))
                .unwrap_or_default();
            let decoded = percent_decode(head);
            let text = String::from_utf8_lossy(&decoded);
            let cut: String = text.chars().take(MAX_GRPC_MESSAGE).collect();
            sanitize_line(&cut, false)
        })
        .unwrap_or_default();
    Some((code, message))
}

/// `%XX` escapes decoded; anything malformed stays as it was.
fn percent_decode(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Some(hi), Some(lo)) = (hex_val(hi), hex_val(lo))
        {
            out.push(hi * 16 + lo);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{EditMark, FlowState, Origin, Transport};
    use time::OffsetDateTime;

    fn row(id: u64, conn: u64, at_ms: i64, dur: Option<u64>, proto: Protocol) -> FlowSummary {
        FlowSummary {
            id: FlowId(id),
            seq: id,
            conn,
            started: OffsetDateTime::UNIX_EPOCH + time::Duration::milliseconds(at_ms),
            device: "d".into(),
            package: None,
            method: "POST".into(),
            scheme: "https".into(),
            host: "api.test".into(),
            path: "/svc.Echo/Say".into(),
            status: Some(200),
            content_type: None,
            req_size: 1,
            res_size: 1,
            duration_ms: dur,
            state: FlowState::Complete,
            transport: Transport::Tcp,
            protocol: Some(proto),
            origin: Origin::Device,
            req_edit: EditMark::default(),
            res_edit: EditMark::default(),
            app_source: aemu_proxy::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn detail(s: &FlowSummary) -> FlowDetail {
        FlowDetail {
            summary: s.clone(),
            req_headers: vec![],
            res_headers: vec![],
            headers_truncated: false,
            req_body: Default::default(),
            res_body: Default::default(),
            req_original: None,
            res_original: None,
            rules_applied: vec![],
            req_hold: None,
            res_hold: None,
            trailers: vec![],
        }
    }

    fn h(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[test]
    fn pseudo_headers_from_an_h2_flow() {
        let s = row(1, 1, 0, Some(5), Protocol::Http2);
        let got = pseudo_headers(&s, &detail(&s));
        assert_eq!(
            got,
            [
                (":method".to_string(), "POST".to_string()),
                (":scheme".into(), "https".into()),
                (":authority".into(), "api.test".into()),
                (":path".into(), "/svc.Echo/Say".into()),
                (":status".into(), "200".into()),
            ]
        );
        let h1 = row(2, 1, 0, None, Protocol::Http1);
        assert!(pseudo_headers(&h1, &detail(&h1)).is_empty());
    }

    #[test]
    fn connection_streams_and_peak() {
        let a = row(1, 7, 0, Some(100), Protocol::Http2);
        let b = row(2, 7, 50, Some(100), Protocol::Http2);
        let c = row(3, 7, 100, Some(10), Protocol::Http2);
        let other_conn = row(4, 8, 0, Some(10), Protocol::Http2);
        let h1 = row(5, 7, 0, Some(10), Protocol::Http1);
        let mut other_dev = row(6, 7, 0, Some(10), Protocol::Http2);
        other_dev.device = "e".into();
        let rows = [c.clone(), b.clone(), a.clone(), other_conn, h1, other_dev];
        let streams = connection_streams(&rows, &a);
        let ids: Vec<u64> = streams.iter().map(|s| s.id.0).collect();
        assert_eq!(ids, [1, 2, 3], "same connection, h2 only, by start");
        // a and b overlap (50..100); c starts as a ends, while b is open.
        assert_eq!(peak_concurrency(&streams), 2);
        assert_eq!(peak_concurrency(&[]), 0);
        // A stream without an end stays open.
        let open = row(9, 7, 0, None, Protocol::Http2);
        let streams = connection_streams(&[open.clone(), b], &open);
        assert_eq!(peak_concurrency(&streams), 2);
        // Capped.
        let many: Vec<FlowSummary> = (0..600)
            .map(|i| row(i, 7, i as i64, Some(1), Protocol::Http2))
            .collect();
        assert_eq!(connection_streams(&many, &a).len(), MAX_STREAMS);
        // The selected stream is always among them, in its place.
        let late = many[590].clone();
        let streams = connection_streams(&many, &late);
        assert_eq!(streams.len(), MAX_STREAMS);
        assert_eq!(streams.last().map(|s| s.id), Some(late.id));
        assert!(streams.windows(2).all(|w| w[0].start_ms <= w[1].start_ms));
    }

    #[test]
    fn grpc_status_decodes_message() {
        let t = [
            h("grpc-status", "5"),
            h("grpc-message", "not%20found%3A%20x%E2%9C%93\u{202e}"),
        ];
        assert_eq!(grpc_status(&t), Some((5, "not found: x✓".to_string())));
        assert_eq!(
            grpc_status(&[h("Grpc-Status", " 0 ")]),
            Some((0, String::new()))
        );
        let (_, m) =
            grpc_status(&[h("grpc-status", "2"), h("grpc-message", "a%0Ab%zz")]).expect("status");
        assert!(!m.contains('\n'), "{m:?}");
        assert!(m.contains("%zz"));
    }

    #[test]
    fn grpc_status_refuses_garbage() {
        assert_eq!(grpc_status(&[]), None);
        assert_eq!(grpc_status(&[h("grpc-message", "x")]), None);
        assert_eq!(grpc_status(&[h("grpc-status", "ok")]), None);
        assert_eq!(grpc_status(&[h("grpc-status", "-1")]), None);
        assert_eq!(grpc_status(&[h("grpc-status", "+5")]), None);
        assert_eq!(grpc_status(&[h("grpc-status", "99999999999")]), None);
        let bad = Header {
            name: "grpc-status".into(),
            value: vec![0xff, 0xfe],
        };
        assert_eq!(grpc_status(&[bad]), None);
    }
}
