//! Verified, resumable downloads of SDK archives.

use crate::{Archive, SdkError};
use futures::StreamExt;
use reqwest::{StatusCode, header, redirect};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// The only host a redirect may lead to.
const ALLOWED_REDIRECT_HOST: &str = "dl.google.com";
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

/// Whether a redirect to `url` may be followed. `previous_hops` is the number of URLs already
/// visited (the original request plus earlier redirects), so the 5th redirect has 5 and the
/// 6th has 6. Only plain https://dl.google.com/android/repository/... is accepted.
fn redirect_allowed(url: &reqwest::Url, previous_hops: usize) -> bool {
    previous_hops <= MAX_REDIRECTS
        && url.scheme() == "https"
        && url.host_str() == Some(ALLOWED_REDIRECT_HOST)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path().starts_with("/android/repository/")
}

/// HTTP client for SDK downloads: rustls, `AndroidEmulator/<version>` user agent, 30 s connect
/// timeout, 60 s read timeout (no data for that long fails the request), and redirects only to https://dl.google.com/android/repository/ (at most 5).
/// Fails rather than falling back to a client without the redirect policy.
pub fn http_client() -> Result<reqwest::Client, SdkError> {
    http_client_with_read_timeout(READ_TIMEOUT)
}

/// [`http_client`] with another read timeout (tests use a short one).
pub fn http_client_with_read_timeout(read_timeout: Duration) -> Result<reqwest::Client, SdkError> {
    let policy = redirect::Policy::custom(|attempt| {
        if redirect_allowed(attempt.url(), attempt.previous().len()) {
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

/// Hash the bytes already in the `.part` file so a resumed download can still be verified.
async fn rehash(
    part: &Path,
    hasher: &mut Sha1,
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

/// Downloads `archive.url` to `dest`, verifying size and SHA-1.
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

    let mut hasher = Sha1::new();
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
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(&archive.sha1) {
        let _ = tokio::fs::remove_file(&part).await;
        return Err(SdkError::ChecksumMismatch {
            expected: archive.sha1.clone(),
            actual,
        });
    }
    tokio::fs::rename(&part, dest).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(url: &str, hops: usize) -> bool {
        redirect_allowed(&reqwest::Url::parse(url).unwrap(), hops)
    }

    #[test]
    fn redirect_policy() {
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
