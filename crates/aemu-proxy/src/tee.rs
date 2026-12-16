//! Copies a body into a flow store's sink while forwarding it unchanged.

use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll};

use http_body_util::combinators::BoxBody;
use hudsucker::Body;
use hudsucker::hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};

use crate::body::BodySink;

/// How a teed body ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum End {
    Complete,
    Error(String),
}

type OnEnd = Box<dyn FnOnce(End) + Send + Sync>;

/// `body` with every frame passed on unchanged (data, trailers, sizes) and
/// each data frame copied into `sink` (a response's trailers frame is
/// recorded on the flow), which is closed when the body ends or is dropped.
/// Nothing is decoded: a compressed body stays compressed.
pub fn tee_body(body: Body, sink: BodySink) -> Body {
    tee_body_then(body, sink, |_| {})
}

/// [`tee_body`], then `on_end` once: `Complete` at the end of the stream,
/// `Error` on a stream error or when the body is dropped before its end.
pub(crate) fn tee_body_then(
    body: Body,
    sink: BodySink,
    on_end: impl FnOnce(End) + Send + Sync + 'static,
) -> Body {
    Body::from(BoxBody::new(Tee {
        inner: body,
        sink: Mutex::new(Some(sink)),
        on_end: Mutex::new(Some(Box::new(on_end))),
    }))
}

struct Tee {
    inner: Body,
    // Mutexes only make the sink and callback `Sync` for `BoxBody`; the
    // body is polled from one task at a time.
    sink: Mutex<Option<BodySink>>,
    on_end: Mutex<Option<OnEnd>>,
}

impl Tee {
    fn write(&self, chunk: &[u8]) {
        if let Some(sink) = self
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_mut()
        {
            sink.write(chunk);
        }
    }

    fn trailers(&self, trailers: &http::HeaderMap) {
        if let Some(sink) = self
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            sink.trailers(trailers);
        }
    }

    fn end(&self, end: End) {
        // Close the sink first, so the hash is in before `on_end` runs.
        if let Some(sink) = self
            .sink
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            sink.close();
        }
        let callback = self
            .on_end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(callback) = callback {
            callback(end);
        }
    }
}

impl HttpBody for Tee {
    type Data = Bytes;
    type Error = hudsucker::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.write(data);
                } else if let Some(trailers) = frame.trailers_ref() {
                    this.trailers(trailers);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.end(End::Error(e.to_string()));
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.end(End::Complete);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // A body nobody polled to its end: complete when nothing was left
        // (an empty body hyper never polled), else cut off.
        let end = if self.inner.is_end_stream() {
            End::Complete
        } else {
            End::Error("The connection closed before the body ended".into())
        };
        self.end(end);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use http_body_util::BodyExt;

    use super::*;
    use crate::flow::{NewFlow, Side, StoreLimits, Transport};
    use crate::store::FlowStore;

    fn store() -> (tempfile::TempDir, Arc<FlowStore>) {
        let dir = tempfile::tempdir().unwrap();
        let path: PathBuf = dir.path().join("flows");
        (dir, Arc::new(FlowStore::new(path, StoreLimits::default())))
    }

    fn flow(store: &FlowStore) -> crate::flow::FlowId {
        store.begin(
            NewFlow {
                started: time::OffsetDateTime::now_utc(),
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "http".into(),
                host: "h".into(),
                path: "/".into(),
                protocol: None,
                transport: Transport::Tcp,
                origin: crate::flow::Origin::Device,
            },
            Vec::new(),
        )
    }

    #[tokio::test]
    async fn frames_pass_unchanged_and_are_stored() {
        let (_dir, store) = store();
        let id = flow(&store);
        let sink = store.body_sink(id, Side::Response);
        let (tx, rx) = std::sync::mpsc::channel();
        let body = tee_body_then(Body::from("hello world"), sink, move |e| {
            tx.send(e).unwrap();
        });
        let out = body.collect().await.unwrap().to_bytes();
        assert_eq!(&out[..], b"hello world");
        assert_eq!(rx.recv().unwrap(), End::Complete);
        let detail = store.detail(id).unwrap();
        assert_eq!(detail.res_body.len, 11);
        assert!(detail.res_body.sha256.is_some());
    }

    /// One data frame, then never anything more.
    struct OneThenWait(bool);

    impl HttpBody for OneThenWait {
        type Data = Bytes;
        type Error = hudsucker::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            if std::mem::replace(&mut self.0, true) {
                Poll::Pending
            } else {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"part")))))
            }
        }
    }

    #[tokio::test]
    async fn dropped_before_the_end_is_an_error() {
        let (_dir, store) = store();
        let id = flow(&store);
        let sink = store.body_sink(id, Side::Response);
        let (tx, rx) = std::sync::mpsc::channel();
        let inner = BoxBody::new(OneThenWait(false));
        let mut body = tee_body_then(Body::from(inner), sink, move |e| {
            tx.send(e).unwrap();
        });
        let first = body.frame().await.unwrap().unwrap();
        assert_eq!(first.data_ref().unwrap().as_ref(), b"part");
        drop(body);
        assert!(matches!(rx.recv().unwrap(), End::Error(_)));
        assert_eq!(store.detail(id).unwrap().res_body.len, 4);
    }

    /// The given frames, in order.
    struct Frames(std::collections::VecDeque<Frame<Bytes>>);

    impl HttpBody for Frames {
        type Data = Bytes;
        type Error = hudsucker::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    #[tokio::test]
    async fn trailers_are_recorded() {
        let (_dir, store) = store();
        let id = flow(&store);
        let sink = store.body_sink(id, Side::Response);
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = Frames(
            [
                Frame::data(Bytes::from_static(b"\0\0\0\0\x01x")),
                Frame::trailers(trailers.clone()),
            ]
            .into_iter()
            .collect(),
        );
        let body = tee_body(Body::from(BoxBody::new(frames)), sink);
        let collected = body.collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers), "passed on unchanged");
        assert_eq!(&collected.to_bytes()[..], b"\0\0\0\0\x01x");
        let detail = store.detail(id).unwrap();
        assert_eq!(detail.res_body.len, 6);
        assert_eq!(
            detail.trailers,
            vec![crate::flow::Header {
                name: "grpc-status".into(),
                value: b"0".to_vec(),
            }]
        );
    }

    #[tokio::test]
    async fn request_trailers_are_not_recorded_as_the_responses() {
        let (_dir, store) = store();
        let id = flow(&store);
        let sink = store.body_sink(id, Side::Request);
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", http::HeaderValue::from_static("abc"));
        let frames = Frames(
            [
                Frame::data(Bytes::from_static(b"upload")),
                Frame::trailers(trailers.clone()),
            ]
            .into_iter()
            .collect(),
        );
        let body = tee_body(Body::from(BoxBody::new(frames)), sink);
        let collected = body.collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers), "passed on unchanged");
        let detail = store.detail(id).unwrap();
        assert_eq!(detail.req_body.len, 6);
        assert!(detail.trailers.is_empty(), "{:?}", detail.trailers);
    }
}
