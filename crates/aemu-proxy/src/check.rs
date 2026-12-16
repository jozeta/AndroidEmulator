//! The check host: `https://check.androidemulator.invalid/<nonce>` is
//! answered by the proxy itself (never resolved, never forwarded). Seeing
//! the nonce over TLS proves the device's browser trusts our CA (Verify).

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use hudsucker::Body;
use hudsucker::hyper::{Response, StatusCode};
use tokio::sync::oneshot;

/// The host the proxy answers itself.
pub const CHECK_HOST: &str = "check.androidemulator.invalid";

/// Checks waiting at once; the oldest goes beyond it.
const MAX_WAITING: usize = 64;

/// The page the device's browser shows.
const PAGE: &str = "AndroidEmulator proxy check: this device sends its traffic through \
AndroidEmulator's proxy, and its browser trusts the proxy's certificate.\n\
You can close this page.\n";

/// `true` for the check host in any case, with or without a trailing dot.
pub(crate) fn is_check_host(host: &str) -> bool {
    host.trim_end_matches('.').eq_ignore_ascii_case(CHECK_HOST)
}

/// A nonce is 1 to 64 of `A-Z a-z 0-9 - _`.
fn valid_nonce(nonce: &str) -> bool {
    (1..=64).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Default)]
pub(crate) struct Checks {
    waiting: Mutex<VecDeque<(String, oneshot::Sender<()>)>>,
}

impl Checks {
    /// Waits for `nonce`; an invalid nonce gives a receiver that never
    /// resolves with `Ok` (its sender is dropped at once).
    pub fn register(&self, nonce: &str) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        if !valid_nonce(nonce) {
            return rx;
        }
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain(|(_, tx)| !tx.is_closed());
        while waiting.len() >= MAX_WAITING {
            waiting.pop_front();
        }
        waiting.push_back((nonce.to_string(), tx));
        rx
    }

    /// The check page was fetched over TLS with this path.
    pub fn hit(&self, path: &str) {
        let nonce = path.strip_prefix('/').unwrap_or(path);
        let nonce = nonce.split(['?', '#']).next().unwrap_or("");
        if !valid_nonce(nonce) {
            return;
        }
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = waiting.iter().position(|(n, _)| n == nonce)
            && let Some((_, tx)) = waiting.remove(pos)
        {
            let _ = tx.send(());
        }
    }
}

/// The small plain-text page for the check host.
pub(crate) fn page() -> Response<Body> {
    plain(StatusCode::OK, PAGE)
}

/// A short plain-text response from the proxy itself.
pub(crate) fn plain(status: StatusCode, text: &'static str) -> Response<Body> {
    let mut res = Response::new(Body::from(text));
    *res.status_mut() = status;
    let headers = res.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_rules() {
        assert!(valid_nonce("abc-DEF_123"));
        assert!(!valid_nonce(""));
        assert!(!valid_nonce(&"a".repeat(65)));
        assert!(!valid_nonce("a/b"));
        assert!(!valid_nonce("ä"));
    }

    #[test]
    fn hit_resolves_only_its_nonce() {
        let checks = Checks::default();
        let mut a = checks.register("aaa");
        let mut b = checks.register("bbb");
        checks.hit("/bbb?x=1");
        assert!(b.try_recv().is_ok());
        assert!(a.try_recv().is_err());
        checks.hit("/aaa");
        assert!(a.try_recv().is_ok());
    }

    #[test]
    fn waiting_checks_are_bounded() {
        let checks = Checks::default();
        let receivers: Vec<_> = (0..MAX_WAITING + 10)
            .map(|i| checks.register(&format!("n{i}")))
            .collect();
        assert_eq!(checks.waiting.lock().unwrap().len(), MAX_WAITING);
        drop(receivers);
    }

    #[test]
    fn check_host_matches_case_and_dot() {
        assert!(is_check_host("check.androidemulator.invalid"));
        assert!(is_check_host("CHECK.AndroidEmulator.invalid."));
        assert!(!is_check_host("check.androidemulator.invalid.example"));
    }
}
