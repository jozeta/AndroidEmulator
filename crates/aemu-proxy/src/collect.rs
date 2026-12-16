//! Collects a body up to a cap, for a hold or a rule, without losing what
//! doesn't fit: whatever wasn't taken stays in a body that
//! [`resume`] puts back together, byte for byte and with its trailers.

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hudsucker::Body;
use hudsucker::hyper::HeaderMap;
use hudsucker::hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use tokio::time::{Instant, timeout_at};

/// What [`collect_capped`] got.
pub(crate) enum Collected {
    /// The whole body: it ended within the cap and the wait, with no
    /// trailers.
    Whole(Bytes),
    /// The whole body (within the cap and the wait), then its trailers.
    Trailed { data: Bytes, trailers: HeaderMap },
    /// More than the cap, or something after the trailers: `prefix` is
    /// what was read (at most the cap), `rest` the remainder, starting with
    /// the frame that didn't fit.
    Over { prefix: Bytes, rest: Body },
    /// The body didn't end within the wait: what came so far, and the rest.
    Slow { prefix: Bytes, rest: Body },
    /// The body failed; what was read of it is gone.
    Failed(String),
}

impl fmt::Debug for Collected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Collected::Whole(b) => write!(f, "Whole(<{} bytes>)", b.len()),
            Collected::Trailed { data, trailers } => write!(
                f,
                "Trailed(<{} bytes>, <{} trailers>)",
                data.len(),
                trailers.len()
            ),
            Collected::Over { prefix, .. } => write!(f, "Over(<{} bytes>, ..)", prefix.len()),
            Collected::Slow { prefix, .. } => write!(f, "Slow(<{} bytes>, ..)", prefix.len()),
            Collected::Failed(_) => f.write_str("Failed(..)"),
        }
    }
}

/// Reads `body` until it ends (trailers end it too), more than `cap` bytes
/// came, or `wait` has passed since the call. Nothing read is
/// lost: see [`Collected`]. Keeps at most `cap` bytes in the prefix; the
/// frame that would have gone past it is kept whole at the front of `rest`.
pub(crate) async fn collect_capped(body: Body, cap: usize, wait: Duration) -> Collected {
    let deadline = Instant::now() + wait;
    let mut body = body;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let frame = match timeout_at(deadline, body.frame()).await {
            Err(_) => {
                return Collected::Slow {
                    prefix: Bytes::from(buf),
                    rest: body,
                };
            }
            Ok(None) => return Collected::Whole(Bytes::from(buf)),
            Ok(Some(Err(e))) => return Collected::Failed(e.to_string()),
            Ok(Some(Ok(frame))) => frame,
        };
        match frame.into_data() {
            Ok(data) if buf.len().saturating_add(data.len()) <= cap => {
                buf.extend_from_slice(&data);
            }
            Ok(data) => {
                return Collected::Over {
                    prefix: Bytes::from(buf),
                    rest: in_front(Frame::data(data), body),
                };
            }
            Err(frame) => {
                let trailers = match frame.into_trailers() {
                    Ok(trailers) => trailers,
                    Err(frame) => {
                        return Collected::Over {
                            prefix: Bytes::from(buf),
                            rest: in_front(frame, body),
                        };
                    }
                };
                // Trailers come last; anything after them goes on as it
                // came.
                let prefix = Bytes::from(buf);
                return match timeout_at(deadline, body.frame()).await {
                    Ok(None) => Collected::Trailed {
                        data: prefix,
                        trailers,
                    },
                    Ok(Some(Ok(next))) => Collected::Over {
                        prefix,
                        rest: in_front(Frame::trailers(trailers), in_front(next, body)),
                    },
                    Ok(Some(Err(e))) => Collected::Failed(e.to_string()),
                    Err(_) => Collected::Slow {
                        prefix,
                        rest: in_front(Frame::trailers(trailers), body),
                    },
                };
            }
        }
    }
}

/// `data` then `trailers`, with no exact length: an h1 peer gets it
/// chunked, the only framing that carries trailers.
pub(crate) fn with_trailers(data: Bytes, trailers: HeaderMap) -> Body {
    Body::from(BoxBody::new(Trailing {
        data: Some(data),
        trailers: Some(trailers),
    }))
}

struct Trailing {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl HttpBody for Trailing {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.data.take().filter(|d| !d.is_empty()) {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(this.trailers.take().map(|t| Ok(Frame::trailers(t))))
    }

    fn is_end_stream(&self) -> bool {
        self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.data.as_ref().map_or(0, |d| d.len() as u64));
        hint
    }
}

/// The body `prefix` then every frame of `rest` (data and trailers), as
/// they come.
pub(crate) fn resume(prefix: Bytes, rest: Body) -> Body {
    if prefix.is_empty() {
        return rest;
    }
    in_front(Frame::data(prefix), rest)
}

fn in_front(first: Frame<Bytes>, rest: Body) -> Body {
    Body::from(BoxBody::new(Resume {
        first: Some(first),
        rest,
    }))
}

struct Resume {
    first: Option<Frame<Bytes>>,
    rest: Body,
}

impl HttpBody for Resume {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.first.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut this.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.first.is_none() && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let first = self
            .first
            .as_ref()
            .and_then(Frame::data_ref)
            .map_or(0, |d| d.len() as u64);
        let rest = self.rest.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower().saturating_add(first));
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper.saturating_add(first));
        }
        hint
    }
}

/// The most bytes [`keeping`] hands on in one frame.
pub(crate) const SLICE: usize = 32 * 1024;

/// `body` unchanged, owning `guard` until it has been handed on: buffered
/// bytes keep their reservation while they wait for the peer. hyper takes a
/// body frame whole into its send queue (h2) or write buffer (h1) and drops
/// the body after the last one, so data comes out in zero-copy slices of at
/// most [`SLICE`] bytes: hyper asks for the next only when it has room (h2
/// flow control, h1 `can_buffer_body`). The guard goes with the last slice
/// (the body ended, failed or was dropped); only hyper's own bounded buffer
/// is left unsent then.
pub(crate) fn keeping<G: Send + Sync + Unpin + 'static>(body: Body, guard: Option<G>) -> Body {
    if guard.is_none() {
        return body;
    }
    Body::from(BoxBody::new(Keeping {
        body,
        pending: Bytes::new(),
        guard,
    }))
}

struct Keeping<G> {
    body: Body,
    /// The rest of a data frame not handed on yet.
    pending: Bytes,
    guard: Option<G>,
}

impl<G> Keeping<G> {
    /// The next slice of `pending`; the guard goes with the last one when
    /// the body has nothing more.
    fn slice(&mut self) -> Frame<Bytes> {
        let n = self.pending.len().min(SLICE);
        let slice = self.pending.split_to(n);
        if self.pending.is_empty() && self.body.is_end_stream() {
            self.guard = None;
        }
        Frame::data(slice)
    }
}

impl<G: Send + Sync + Unpin + 'static> HttpBody for Keeping<G> {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        // `Body` and `Bytes` are `Unpin`, so `Keeping` is too.
        let this = self.get_mut();
        if !this.pending.is_empty() {
            return Poll::Ready(Some(Ok(this.slice())));
        }
        match Pin::new(&mut this.body).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                Ok(data) => {
                    this.pending = data;
                    Poll::Ready(Some(Ok(this.slice())))
                }
                Err(frame) => Poll::Ready(Some(Ok(frame))),
            },
            polled @ Poll::Ready(None | Some(Err(_))) => {
                this.guard = None;
                polled
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let pending = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        let inner = self.body.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(pending));
        if let Some(upper) = inner.upper() {
            hint.set_upper(upper.saturating_add(pending));
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use http_body_util::BodyExt;
    use http_body_util::combinators::BoxBody;
    use hudsucker::Body;
    use hudsucker::hyper::body::{Body as HttpBody, Bytes, Frame};

    use super::*;

    const MIB: usize = 1024 * 1024;

    /// Frames handed out in order, then (if `stall`) pending forever.
    struct Frames {
        frames: VecDeque<Frame<Bytes>>,
        stall: bool,
    }

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = hudsucker::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            let this = self.get_mut();
            match this.frames.pop_front() {
                Some(f) => Poll::Ready(Some(Ok(f))),
                None if this.stall => Poll::Pending,
                None => Poll::Ready(None),
            }
        }
    }

    fn body(frames: Vec<Frame<Bytes>>, stall: bool) -> Body {
        Body::from(BoxBody::new(Frames {
            frames: frames.into(),
            stall,
        }))
    }

    /// `len` bytes (a repeating pattern) in 64 KiB data frames.
    fn chunked(len: usize) -> (Vec<u8>, Vec<Frame<Bytes>>) {
        let all: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let frames = all
            .chunks(64 * 1024)
            .map(|c| Frame::data(Bytes::copy_from_slice(c)))
            .collect();
        (all, frames)
    }

    async fn all_bytes(b: Body) -> Vec<u8> {
        b.collect().await.unwrap().to_bytes().to_vec()
    }

    #[tokio::test]
    async fn collect_capped_whole_over_and_slow() {
        // Exactly the cap: whole.
        let (all, frames) = chunked(MIB);
        match collect_capped(body(frames, false), MIB, Duration::from_secs(30)).await {
            Collected::Whole(b) => assert_eq!(b.as_ref(), all.as_slice()),
            other => panic!("expected Whole, got {other:?}"),
        }

        // One byte over: the prefix plus the rest give every byte back.
        let (all, frames) = chunked(MIB + 1);
        match collect_capped(body(frames, false), MIB, Duration::from_secs(30)).await {
            Collected::Over { prefix, rest } => {
                assert!(prefix.len() <= MIB);
                assert_eq!(all_bytes(resume(prefix, rest)).await, all);
            }
            other => panic!("expected Over, got {other:?}"),
        }

        // A body that stalls past `wait`: slow, with what came so far.
        let frames = vec![Frame::data(Bytes::from_static(b"part"))];
        match collect_capped(body(frames, true), MIB, Duration::from_millis(50)).await {
            Collected::Slow { prefix, rest } => {
                assert_eq!(prefix.as_ref(), b"part");
                assert!(!rest.is_end_stream());
            }
            other => panic!("expected Slow, got {other:?}"),
        }

        // An empty body is whole and empty.
        match collect_capped(Body::empty(), MIB, Duration::from_secs(1)).await {
            Collected::Whole(b) => assert!(b.is_empty()),
            other => panic!("expected Whole, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn body_error_is_failed() {
        struct Broken;
        impl HttpBody for Broken {
            type Data = Bytes;
            type Error = hudsucker::Error;
            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
                Poll::Ready(Some(Err(hudsucker::Error::Unknown)))
            }
        }
        let b = Body::from(BoxBody::new(Broken));
        match collect_capped(b, MIB, Duration::from_secs(1)).await {
            Collected::Failed(why) => assert!(!why.is_empty()),
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn keeping_lets_go_at_the_end_or_on_drop() {
        let guard = std::sync::Arc::new(());
        // Kept while frames are left, let go at the end of the stream.
        let frames = vec![Frame::data(Bytes::from_static(b"ab"))];
        let mut kept = keeping(body(frames, false), Some(std::sync::Arc::clone(&guard)));
        assert_eq!(std::sync::Arc::strong_count(&guard), 2);
        let first = kept.frame().await.unwrap().unwrap();
        assert_eq!(first.into_data().unwrap().as_ref(), b"ab");
        assert_eq!(std::sync::Arc::strong_count(&guard), 2, "not ended yet");
        assert!(kept.frame().await.is_none());
        assert_eq!(std::sync::Arc::strong_count(&guard), 1, "let go at the end");
        drop(kept);
        // A body never read to its end lets go when dropped.
        let stalled = keeping(body(Vec::new(), true), Some(std::sync::Arc::clone(&guard)));
        assert_eq!(std::sync::Arc::strong_count(&guard), 2);
        drop(stalled);
        assert_eq!(std::sync::Arc::strong_count(&guard), 1);
    }

    #[tokio::test]
    async fn keeping_hands_a_whole_body_on_in_slices() {
        let guard = std::sync::Arc::new(());
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let total = data.len() as u64;
        let mut kept = keeping(
            Body::from(Bytes::from(data.clone())),
            Some(std::sync::Arc::clone(&guard)),
        );
        assert_eq!(kept.size_hint().exact(), Some(total));
        let mut out = Vec::new();
        while out.len() < data.len() {
            assert!(!kept.is_end_stream());
            // Kept until the last slice has been handed on.
            assert_eq!(std::sync::Arc::strong_count(&guard), 2);
            let frame = kept.frame().await.unwrap().unwrap();
            let slice = frame.into_data().unwrap();
            assert!(slice.len() <= SLICE && !slice.is_empty());
            out.extend_from_slice(&slice);
            let left = total - out.len() as u64;
            assert_eq!(kept.size_hint().exact(), Some(left), "exact while sliced");
        }
        assert_eq!(out, data);
        assert!(kept.is_end_stream());
        assert_eq!(
            std::sync::Arc::strong_count(&guard),
            1,
            "let go with the last"
        );
        assert!(kept.frame().await.is_none());

        // Trailers pass through, after the data.
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = vec![
            Frame::data(Bytes::from(vec![7u8; SLICE + 1])),
            Frame::trailers(trailers.clone()),
        ];
        let collected = keeping(body(frames, false), Some(std::sync::Arc::clone(&guard)))
            .collect()
            .await
            .unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().len(), SLICE + 1);
        assert_eq!(std::sync::Arc::strong_count(&guard), 1);
    }

    /// hyper's h1 server asks for the next slice only when its write buffer
    /// has room, so a whole body sent to a peer that doesn't read keeps its
    /// guard; reading it all lets go.
    #[tokio::test]
    async fn keeping_holds_while_an_h1_peer_does_not_read() {
        use hudsucker::hyper::{Request, Response};
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const LEN: usize = 900 * 1024;
        let guard = Arc::new(());
        let slot = Arc::new(Mutex::new(Some(Arc::clone(&guard))));
        let svc = hyper::service::service_fn(move |_req: Request<hyper::body::Incoming>| {
            let g = slot.lock().unwrap().take();
            async move {
                let body = keeping(Body::from(Bytes::from(vec![b'x'; LEN])), g);
                Ok::<_, std::convert::Infallible>(Response::new(body))
            }
        });
        let (mut client, server) = tokio::io::duplex(8 * 1024);
        tokio::spawn(
            hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(server), svc),
        );
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(Arc::strong_count(&guard), 2, "kept while unread");

        let mut got = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        while got < LEN {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "the connection closed early");
            got += n;
        }
        for _ in 0..100 {
            if Arc::strong_count(&guard) == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the guard was kept after the body was read");
    }

    #[tokio::test]
    async fn resume_keeps_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = vec![
            Frame::data(Bytes::from_static(b"abc")),
            Frame::trailers(trailers.clone()),
        ];
        // A whole body with trailers comes with them.
        let (data, got) =
            match collect_capped(body(frames, false), MIB, Duration::from_secs(1)).await {
                Collected::Trailed { data, trailers } => (data, trailers),
                other => panic!("expected Trailed, got {other:?}"),
            };
        assert_eq!(data.as_ref(), b"abc");
        assert_eq!(got, trailers);
        // Sent on with them, and with no exact length (so h1 goes chunked
        // and can carry them).
        let again = with_trailers(Bytes::from_static(b"abcd"), got);
        assert_eq!(again.size_hint().exact(), None);
        let collected = again.collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), b"abcd");

        // Anything after the trailers (not expected) keeps it Over, whole.
        let frames = vec![
            Frame::data(Bytes::from_static(b"abc")),
            Frame::trailers(trailers.clone()),
            Frame::data(Bytes::from_static(b"x")),
        ];
        let (prefix, rest) =
            match collect_capped(body(frames, false), MIB, Duration::from_secs(1)).await {
                Collected::Over { prefix, rest } => (prefix, rest),
                other => panic!("expected Over, got {other:?}"),
            };
        let collected = resume(prefix, rest).collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), b"abcx");

        // resume on its own passes the rest's trailers on.
        let rest = body(
            vec![
                Frame::data(Bytes::from_static(b"de")),
                Frame::trailers(trailers.clone()),
            ],
            false,
        );
        let collected = resume(Bytes::from_static(b"abc"), rest)
            .collect()
            .await
            .unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), b"abcde");
    }
}
