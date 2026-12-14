use aemu_sdk::{Archive, DownloadProgress, SdkError, download_verified};
use sha1::{Digest, Sha1};
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header_exists, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn data() -> Vec<u8> {
    (0..10_000u32).map(|i| (i % 251) as u8).collect()
}

fn archive(server: &MockServer, body: &[u8]) -> Archive {
    Archive {
        host_os: None,
        host_arch: None,
        size: body.len() as u64,
        sha1: hex::encode(Sha1::digest(body)),
        url: format!("{}/file.zip", server.uri()),
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

fn noop(_: DownloadProgress) {}

async fn serve_ok(body: Vec<u8>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/file.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(&server)
        .await;
    server
}

struct RangeResponder(Vec<u8>);

impl Respond for RangeResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let range = req
            .headers
            .get("range")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("bytes="))
            .and_then(|v| v.strip_suffix('-'))
            .and_then(|v| v.parse::<usize>().ok());
        match range {
            Some(start) => ResponseTemplate::new(206)
                .insert_header(
                    "content-range",
                    format!("bytes {start}-{}/{}", self.0.len() - 1, self.0.len()),
                )
                .set_body_bytes(self.0[start..].to_vec()),
            None => ResponseTemplate::new(200).set_body_bytes(self.0.clone()),
        }
    }
}

#[tokio::test]
async fn downloads_and_verifies() {
    let body = data();
    let server = serve_ok(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let last = std::sync::Mutex::new(None);
    download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &|p| *last.lock().unwrap() = Some(p),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), body);
    assert!(!dir.path().join("file.zip.part").exists());
    let p = last.lock().unwrap().unwrap();
    assert_eq!(p.done, body.len() as u64);
    assert_eq!(p.total, body.len() as u64);
}

#[tokio::test]
async fn checksum_mismatch_deletes_part_file() {
    let body = data();
    let server = serve_ok(body.clone()).await;
    let mut a = archive(&server, &body);
    a.sha1 = "0".repeat(40);
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let err = download_verified(&client(), &a, &dest, &noop, &CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::ChecksumMismatch { .. }), "{err:?}");
    assert!(!dest.exists());
    assert!(!dir.path().join("file.zip.part").exists());
}

#[tokio::test]
async fn resumes_partial_download() {
    let body = data();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(header_exists("range"))
        .respond_with(RangeResponder(body.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    std::fs::write(dir.path().join("file.zip.part"), &body[..5_000]).unwrap();
    download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), body);
    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs[0].headers.get("range").unwrap(), "bytes=5000-");
}

#[tokio::test]
async fn restarts_when_server_ignores_range() {
    let body = data();
    let server = serve_ok(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    std::fs::write(dir.path().join("file.zip.part"), &body[..5_000]).unwrap();
    download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), body);
}

#[tokio::test]
async fn cancel_stops_download() {
    let body = data();
    let server = serve_ok(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = download_verified(&client(), &archive(&server, &body), &dest, &noop, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::Cancelled), "{err:?}");
    assert!(!dest.exists());
}

#[tokio::test]
async fn cancel_during_download_stops_and_keeps_part() {
    let body = data();
    let server = serve_ok(body.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let cancel = CancellationToken::new();
    let c2 = cancel.clone();
    let err = download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &move |_| c2.cancel(),
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SdkError::Cancelled), "{err:?}");
    assert!(!dest.exists());
    assert!(dir.path().join("file.zip.part").exists());
}

#[tokio::test]
async fn http_error_is_network_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let body = data();
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let err = download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SdkError::Network(_)), "{err:?}");
}

#[tokio::test]
async fn oversized_body_is_refused_and_not_kept() {
    let body = data();
    let mut big = body.clone();
    big.extend_from_slice(&[7u8; 3_000]);
    let server = serve_ok(big).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let err = download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SdkError::Network(_)), "{err:?}");
    assert!(!dest.exists());
    assert!(!dir.path().join("file.zip.part").exists());
}

#[tokio::test]
async fn short_body_is_size_mismatch() {
    let body = data();
    let server = serve_ok(body[..9_000].to_vec()).await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let err = download_verified(
        &client(),
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SdkError::SizeMismatch { .. }), "{err:?}");
    assert!(!dir.path().join("file.zip.part").exists());
}

#[tokio::test]
async fn a_silent_server_hits_the_read_timeout() {
    let body = data();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(body.clone())
                .set_delay(std::time::Duration::from_secs(5)),
        )
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("file.zip");
    let client =
        aemu_sdk::download::http_client_with_read_timeout(std::time::Duration::from_millis(300))
            .unwrap();
    let started = std::time::Instant::now();
    let err = download_verified(
        &client,
        &archive(&server, &body),
        &dest,
        &noop,
        &CancellationToken::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SdkError::Network(_)), "{err:?}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "no read timeout: {:?}",
        started.elapsed()
    );
}
