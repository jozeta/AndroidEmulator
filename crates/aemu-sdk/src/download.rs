//! Verified, resumable downloads of SDK archives.

use crate::{Archive, Checksum, SdkError};
use futures::StreamExt;
use reqwest::{StatusCode, header, redirect};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// The only host a redirect from Google's repository (or any origin other than Frida's
/// releases) may lead to.
const ALLOWED_REDIRECT_HOST: &str = "dl.google.com";
/// Frida's release downloads: `https://github.com/frida/frida/releases/download/...`.
const GITHUB_HOST: &str = "github.com";
const FRIDA_RELEASES_PATH: &str = "/frida/frida/releases/download/";
/// Where GitHub sends release downloads; the only hosts a Frida download may be redirected to.
const GITHUB_ASSET_HOSTS: [&str; 2] = [
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];
const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// A connection that sends nothing for this long is given up (the download
/// can be resumed later).
const READ_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub done: u64,
    pub total: u64,
}

/// `url` is plain https to exactly `host`: no port, no user info.
fn plain_https(url: &reqwest::Url, host: &str) -> bool {
    url.scheme() == "https"
        && url.host_str() == Some(host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

fn is_frida_release(url: &reqwest::Url) -> bool {
    plain_https(url, GITHUB_HOST) && url.path().starts_with(FRIDA_RELEASES_PATH)
}

/// Whether a redirect to `url` may be followed, for a request that started at `first`.
/// `previous_hops` is the number of URLs already visited (the original request plus earlier
/// redirects), so the 5th redirect has 5 and the 6th has 6.
///
/// From Frida's GitHub releases only plain https to GitHub's release asset hosts is accepted;
/// from anywhere else only plain https://dl.google.com/android/repository/... is.
fn redirect_allowed(first: &reqwest::Url, url: &reqwest::Url, previous_hops: usize) -> bool {
    if previous_hops > MAX_REDIRECTS {
        return false;
    }
    if is_frida_release(first) {
        GITHUB_ASSET_HOSTS.iter().any(|h| plain_https(url, h))
    } else {
        plain_https(url, ALLOWED_REDIRECT_HOST) && url.path().starts_with("/android/repository/")
    }
}

/// HTTP client for SDK downloads: rustls, `AndroidEmulator/<version>` user agent, 30 s connect
/// timeout, 60 s read timeout (no data for that long fails the request), and at most 5
/// redirects, each allowed by [`redirect_allowed`]: to https://dl.google.com/android/repository/,
/// or from Frida's GitHub releases to GitHub's release asset hosts.
/// Fails rather than falling back to a client without the redirect policy.
pub fn http_client() -> Result<reqwest::Client, SdkError> {
    http_client_with_read_timeout(READ_TIMEOUT)
}

/// [`http_client`] with another read timeout (tests use a short one).
pub fn http_client_with_read_timeout(read_timeout: Duration) -> Result<reqwest::Client, SdkError> {
    let policy = redirect::Policy::custom(|attempt| {
        let previous = attempt.previous();
        let allowed = previous
            .first()
            .is_some_and(|first| redirect_allowed(first, attempt.url(), previous.len()));
        if allowed {
            attempt.follow()
        } else {
            attempt.error("redirect not allowed")
        }
    });
    reqwest::Client::builder()
        .user_agent(format!("AndroidEmulator/{}", aemu_platform::app_version()))
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(read_timeout)
        .redirect(policy)
        .build()
        .map_err(net)
}

fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest.as_os_str().to_owned();
    name.push(".part");
    PathBuf::from(name)
}

fn net(e: impl std::fmt::Display) -> SdkError {
    SdkError::Network(e.to_string())
}

/// The running digest of a download, in the archive's algorithm.
enum Hasher {
    Sha1(Sha1),
    Sha256(aws_lc_rs::digest::Context),
}

impl Hasher {
    fn new(checksum: &Checksum) -> Self {
        match checksum {
            Checksum::Sha1(_) => Hasher::Sha1(Sha1::new()),
            Checksum::Sha256(_) => {
                Hasher::Sha256(aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256))
            }
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
        }
    }

    fn finish_hex(self) -> String {
        match self {
            Hasher::Sha1(h) => hex::encode(h.finalize()),
            Hasher::Sha256(h) => hex::encode(h.finish().as_ref()),
        }
    }
}

/// Hash the bytes already in the `.part` file so a resumed download can still be verified.
async fn rehash(
    part: &Path,
    hasher: &mut Hasher,
    cancel: &CancellationToken,
) -> Result<(), SdkError> {
    let mut file = tokio::fs::File::open(part).await?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled);
        }
        let n = file.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        hasher.update(&buf[..n]);
    }
}

/// Downloads `archive.url` to `dest`, verifying size and the archive's checksum (SHA-1 or
/// SHA-256). A checksum that is not valid lowercase hex of the right length is refused
/// before any request.
///
/// Data goes to `<dest>.part` first. An existing `.part` is resumed with a `Range` request when
/// the server answers 206, and restarted when it answers 200. On a size or checksum mismatch the
/// `.part` file is deleted; on cancel or a network error it is kept so a later call can resume.
/// Never writes more than `archive.size` bytes. On success the file is renamed to `dest`.
///
/// This function does not check the URL's host: the repository parser guarantees real archive
/// URLs lie under `REPO_BASE`, and tests point it at a local server. Redirects are restricted
/// by [`http_client`].
pub async fn download_verified(
    client: &reqwest::Client,
    archive: &Archive,
    dest: &Path,
    on_progress: &(dyn Fn(DownloadProgress) + Send + Sync),
    cancel: &CancellationToken,
) -> Result<(), SdkError> {
    if !archive.checksum.is_valid() {
        return Err(SdkError::Xml(format!(
            "invalid {} checksum for {}",
            archive.checksum.algorithm(),
            archive.url
        )));
    }
    let part = part_path(dest);
    let total = archive.size;
    if let Some(dir) = dest.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    if cancel.is_cancelled() {
        return Err(SdkError::Cancelled);
    }

    let mut existing = match tokio::fs::metadata(&part).await {
        Ok(m) => m.len(),
        Err(_) => 0,
    };
    if existing > total {
        tokio::fs::remove_file(&part).await?;
        existing = 0;
    }

    let mut hasher = Hasher::new(&archive.checksum);
    let mut done: u64;

    if existing < total {
        let mut req = client.get(&archive.url);
        if existing > 0 {
            req = req.header(header::RANGE, format!("bytes={existing}-"));
        }
        let resp = tokio::select! {
            _ = cancel.cancelled() => return Err(SdkError::Cancelled),
            r = req.send() => r.map_err(net)?,
        };
        let status = resp.status();
        let resume = match status {
            StatusCode::PARTIAL_CONTENT if existing > 0 => {
                let ok = resp
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with(&format!("bytes {existing}-")));
                if !ok {
                    return Err(net("server sent an unexpected Content-Range"));
                }
                true
            }
            StatusCode::OK => false,
            StatusCode::RANGE_NOT_SATISFIABLE => {
                let _ = tokio::fs::remove_file(&part).await;
                return Err(net("server rejected the resume range; try again"));
            }
            s => return Err(net(format!("HTTP {s} for {}", archive.url))),
        };
        let start = if resume { existing } else { 0 };
        if let Some(len) = resp.content_length()
            && start.saturating_add(len) > total
        {
            return Err(net(format!(
                "server announced {} bytes, expected at most {total}",
                start.saturating_add(len)
            )));
        }

        let mut file = if resume {
            rehash(&part, &mut hasher, cancel).await?;
            tokio::fs::OpenOptions::new()
                .append(true)
                .open(&part)
                .await?
        } else {
            tokio::fs::File::create(&part).await?
        };
        done = start;
        on_progress(DownloadProgress { done, total });

        let mut stream = resp.bytes_stream();
        loop {
            let chunk = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = file.flush().await;
                    return Err(SdkError::Cancelled);
                }
                c = stream.next() => c,
            };
            let Some(chunk) = chunk else { break };
            let chunk = chunk.map_err(net)?;
            if done + chunk.len() as u64 > total {
                drop(file);
                let _ = tokio::fs::remove_file(&part).await;
                return Err(SdkError::SizeMismatch {
                    expected: total,
                    actual: done + chunk.len() as u64,
                });
            }
            file.write_all(&chunk).await?;
            hasher.update(&chunk);
            done += chunk.len() as u64;
            on_progress(DownloadProgress { done, total });
            if cancel.is_cancelled() {
                let _ = file.flush().await;
                return Err(SdkError::Cancelled);
            }
        }
        file.flush().await?;
    } else {
        rehash(&part, &mut hasher, cancel).await?;
        done = existing;
    }

    if done != total {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(SdkError::SizeMismatch {
            expected: total,
            actual: done,
        });
    }
    let actual = hasher.finish_hex();
    if actual != archive.checksum.hex() {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(SdkError::ChecksumMismatch {
            expected: archive.checksum.hex().to_string(),
            actual,
        });
    }
    tokio::fs::rename(&part, dest).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOGLE: &str = "https://dl.google.com/android/repository/emulator.zip";
    const GITHUB: &str = "https://github.com/frida/frida/releases/download/17.0.0/frida-server-17.0.0-android-arm64.xz";

    fn url(u: &str) -> reqwest::Url {
        reqwest::Url::parse(u).unwrap()
    }

    fn allowed(u: &str, hops: usize) -> bool {
        redirect_allowed(&url(GOOGLE), &url(u), hops)
    }

    fn from_github(u: &str, hops: usize) -> bool {
        redirect_allowed(&url(GITHUB), &url(u), hops)
    }

    #[test]
    fn redirect_to_another_host_is_refused() {
        for bad in [
            "https://example.com/x",
            "http://release-assets.githubusercontent.com/x",
            "http://objects.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com:8443/x",
            "https://u@release-assets.githubusercontent.com/x",
            "https://u:p@objects.githubusercontent.com/x",
            "https://release-assets.githubusercontent.com.evil.com/x",
            "https://evil.release-assets.githubusercontent.com/x",
            "https://raw.githubusercontent.com/x",
            "https://github.com/frida/frida/releases/download/17.0.0/other.xz",
            "https://dl.google.com/android/repository/x.zip",
        ] {
            assert!(!from_github(bad, 1), "{bad}");
        }
    }

    #[test]
    fn google_origin_cannot_redirect_to_github_assets() {
        for bad in [
            "https://release-assets.githubusercontent.com/x",
            "https://objects.githubusercontent.com/x",
            "https://github.com/frida/frida/releases/download/1/x.xz",
        ] {
            assert!(!allowed(bad, 1), "{bad}");
        }
        // An origin that only looks like Frida's releases gets Google's rule.
        for origin in [
            "http://github.com/frida/frida/releases/download/1/x.xz",
            "https://github.com:444/frida/frida/releases/download/1/x.xz",
            "https://u@github.com/frida/frida/releases/download/1/x.xz",
            "https://github.com/evil/frida/releases/download/1/x.xz",
            "https://github.com/frida/frida/releases/latest",
            "https://evil.com/frida/frida/releases/download/1/x.xz",
        ] {
            let to = url("https://release-assets.githubusercontent.com/x");
            assert!(!redirect_allowed(&url(origin), &to, 1), "{origin}");
        }
    }

    #[test]
    fn github_origin_may_redirect_to_release_assets() {
        let ok = "https://release-assets.githubusercontent.com/github-production-release-asset/1/2?sp=r&sig=x";
        assert!(from_github(ok, 1));
        assert!(from_github(ok, 5));
        assert!(!from_github(ok, 6));
        assert!(from_github(
            "https://objects.githubusercontent.com/github-production-release-asset-2e65be/1",
            1
        ));
    }

    #[test]
    fn google_redirect_policy() {
        let ok = "https://dl.google.com/android/repository/x.zip";
        assert!(allowed(ok, 1));
        assert!(allowed(ok, 5));
        assert!(!allowed(ok, 6));
        for bad in [
            "http://dl.google.com/android/repository/x.zip",
            "https://evil.com/android/repository/x.zip",
            "https://dl.google.com.evil.com/android/repository/x.zip",
            "https://dl.google.com:8443/android/repository/x.zip",
            "https://user@dl.google.com/android/repository/x.zip",
            "https://user:pw@dl.google.com/android/repository/x.zip",
            "https://dl.google.com/other/x.zip",
        ] {
            assert!(!allowed(bad, 1), "{bad}");
        }
    }

    #[test]
    fn client_builds() {
        assert!(http_client().is_ok());
    }
}
