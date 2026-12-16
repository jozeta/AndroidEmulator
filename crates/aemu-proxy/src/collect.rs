//! Collects a body up to a cap, for a hold or a rule, without losing what
//! doesn't fit: whatever wasn't taken stays in a body that
//! [`resume`] puts back together, byte for byte and with its trailers.

use std::fmt;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::BodyExt;
use http_body_util::combinators::BoxBody;
use hudsucker::Body;
use hudsucker::hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use tokio::time::{Instant, timeout_at};

/// What [`collect_capped`] got.
pub(crate) enum Collected {
    /// The whole body: it ended within the cap and the wait, with no
    /// trailers.
    Whole(Bytes),
    /// More than the cap, or a body with trailers (a whole body can't carry
    /// them): `prefix` is what was read (at most the cap), `rest` the
    /// remainder, starting with the frame that didn't fit.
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
            Collected::Over { prefix, .. } => write!(f, "Over(<{} bytes>, ..)", prefix.len()),
            Collected::Slow { prefix, .. } => write!(f, "Slow(<{} bytes>, ..)", prefix.len()),
            Collected::Failed(_) => f.write_str("Failed(..)"),
        }
    }
}

/// Reads `body` until it ends, more than `cap` bytes came, a non-data frame
/// (trailers) came, or `wait` has passed since the call. Nothing read is
/// lost: see [`Collected`]. Never holds more than `cap` bytes of its own.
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
                return Collected::Over {
                    prefix: Bytes::from(buf),
                    rest: in_front(frame, body),
                };
            }
        }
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
        // The mutex only makes the frame `Sync` for `BoxBody`.
        first: Mutex::new(Some(first)),
        rest,
    }))
}

struct Resume {
    first: Mutex<Option<Frame<Bytes>>>,
    rest: Body,
}

impl Resume {
    fn first_mut(&mut self) -> &mut Option<Frame<Bytes>> {
        self.first
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl HttpBody for Resume {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.first_mut().take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut this.rest).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        let first_pending = self
            .first
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        !first_pending && self.rest.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let first = self
            .first
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
                assert!(prefix.len() <= MIB + 64 * 1024);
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
    async fn resume_keeps_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = vec![
            Frame::data(Bytes::from_static(b"abc")),
            Frame::trailers(trailers.clone()),
        ];
        // A body with trailers is never Whole (that would lose them).
        let (prefix, rest) =
            match collect_capped(body(frames, false), MIB, Duration::from_secs(1)).await {
                Collected::Over { prefix, rest } => (prefix, rest),
                other => panic!("expected Over, got {other:?}"),
            };
        assert_eq!(prefix.as_ref(), b"abc");
        let collected = resume(prefix, rest).collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), b"abc");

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
