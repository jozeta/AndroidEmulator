//! "Copy as cURL (bash/zsh)": a recorded request as a POSIX shell command.
//!
//! Everything from the flow is untrusted, header names included: every
//! value is one single-quoted word (`'` becomes `'\''`), so no byte can
//! end the quote or start an expansion. A CR, LF or NUL in the method, URL
//! or a header refuses the copy (curl would send another header, or the
//! shell would see another line); a header name that isn't an HTTP token
//! (`@file` would make curl read a file) is refused too. URL globbing is
//! off (`--globoff`), so `[` and `{` in a URL stay literal. A text body of
//! at most 64 KiB goes in with `--data-raw` (no `@file` reading); a larger,
//! binary, unread or cut one becomes a comment above the command.

use crate::credentials::{CredentialMode, Redactor};
use crate::flow::FlowDetail;

/// The largest body copied inline.
pub const MAX_CURL_BODY: usize = 64 * 1024;

const LINE_BREAK: &str =
    "A header contains a line break or NUL, which can't be copied as a command";

/// `s` as one single-quoted POSIX shell word.
pub fn shell_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str(r"'\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

fn breaks_line(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
}

/// An HTTP token (RFC 9110 `tchar`): a valid method or header name.
fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The request of `d` as a curl command. `body` is the request body (the
/// caller reads at most a little over [`MAX_CURL_BODY`]). In Redact mode
/// credential headers become `[redacted]`.
pub fn to_curl(
    d: &FlowDetail,
    body: Option<&[u8]>,
    mode: CredentialMode,
) -> Result<String, &'static str> {
    to_curl_checked(d, body, mode, &|_| false)
}

/// [`to_curl`], where Redact mode also masks what `is_secret` flags (for
/// example `aemu_core::has_secret`): header values, path segments and
/// query values, and leaves a flagged body out with a comment.
pub fn to_curl_checked(
    d: &FlowDetail,
    body: Option<&[u8]>,
    mode: CredentialMode,
    is_secret: &dyn Fn(&str) -> bool,
) -> Result<String, &'static str> {
    let r = Redactor { mode, is_secret };
    let s = &d.summary;
    if breaks_line(s.method.as_bytes()) || !is_token(&s.method) {
        return Err("The request method isn't a plain word, so it can't be copied as a command");
    }
    let url = r.url(s);
    if breaks_line(url.as_bytes()) {
        return Err("The URL contains a line break or NUL, which can't be copied as a command");
    }

    // The body: inline only when we have all of it as plain text.
    let total = s
        .req_size
        .max(d.req_body.len)
        .max(body.map_or(0, |b| b.len() as u64));
    let mut comment = None;
    let mut inline = None;
    let whole = body.filter(|b| !d.req_body.truncated && b.len() as u64 >= d.req_body.len);
    match whole.map(|b| (b, std::str::from_utf8(b))) {
        Some((b, Ok(text))) if b.len() <= MAX_CURL_BODY && !b.contains(&0) => {
            if r.hides_body(text) {
                comment = Some(format!(
                    "# body ({total} bytes) not included: contains credentials"
                ));
            } else if !text.is_empty() {
                inline = Some(text);
            }
        }
        _ if total > 0 => comment = Some(format!("# body ({total} bytes) not included")),
        _ => {}
    }

    let mut parts = vec![format!("curl --globoff --url {}", shell_quote(&url))];
    match s.method.as_str() {
        "HEAD" => parts.push("--head".into()),
        "GET" if inline.is_none() => {}
        m => parts.push(format!("-X {}", shell_quote(m))),
    }
    for h in &d.req_headers {
        if breaks_line(h.name.as_bytes()) || breaks_line(&h.value) {
            return Err(LINE_BREAK);
        }
        // HTTP/2 pseudo-headers; lengths curl works out itself.
        let skip = h.name.starts_with(':')
            || h.name.eq_ignore_ascii_case("content-length")
            || h.name.eq_ignore_ascii_case("transfer-encoding");
        if skip {
            continue;
        }
        if !is_token(&h.name) {
            return Err("A header name has characters curl can't take");
        }
        let value = r.header_value(h);
        // `Name;` sends an empty header (`Name:` would remove it).
        let arg = if value.trim().is_empty() {
            format!("{};", h.name)
        } else {
            format!("{}: {value}", h.name)
        };
        parts.push(format!("-H {}", shell_quote(&arg)));
    }
    if let Some(text) = inline {
        parts.push(format!("--data-raw {}", shell_quote(text)));
    }
    let command = parts.join(" \\\n  ");
    Ok(match comment {
        Some(c) => format!("{c}\n{command}"),
        None => command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::tests::detail;

    #[cfg(unix)]
    /// The arguments the shell passes to `curl` for `command`, with `curl`
    /// replaced by a function that prints them (NUL-separated).
    fn shell_args(command: &str) -> Vec<String> {
        let script =
            format!("curl() {{ for a in \"$@\"; do printf '%s\\0' \"$a\"; done; }}\n{command}\n");
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        let mut args: Vec<String> = text.split('\0').map(str::to_owned).collect();
        assert_eq!(args.pop().as_deref(), Some(""));
        args
    }

    #[test]
    fn shell_quote_wraps_and_escapes() {
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("abc"), "'abc'");
        assert_eq!(shell_quote("a'b"), r"'a'\''b'");
    }

    #[cfg(unix)]
    #[test]
    fn curl_quotes_single_quotes_safely() {
        let value = "a'b; rm -rf ~";
        let script = format!("sh -c 'printf %s \"$1\"' sh {}", shell_quote(value));
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), value);

        // Every character a header can hold, and shell syntax, round-trips.
        let mut all: String = (1u8..=0x7f)
            .map(char::from)
            .filter(|c| *c != '\n' && *c != '\r')
            .collect();
        all.push_str("é€😀 $(id) `id` ${HOME} !! \\ '' \"");
        let script = format!("sh -c 'printf %s \"$1\"' sh {}", shell_quote(&all));
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), all);

        let mut d = detail(
            "/p?q='x'",
            &[("X-Odd", value), ("X-Sub", "$(touch /tmp/no) `id`")],
            &[],
        );
        d.summary.method = "PUT".into();
        let cmd = to_curl(&d, Some(b"it's {\"a\": 1}\nline 2"), CredentialMode::Keep).unwrap();
        assert_eq!(
            shell_args(&cmd),
            [
                "--globoff",
                "--url",
                "https://api.example.com/p?q='x'",
                "-X",
                "PUT",
                "-H",
                "X-Odd: a'b; rm -rf ~",
                "-H",
                "X-Sub: $(touch /tmp/no) `id`",
                "--data-raw",
                "it's {\"a\": 1}\nline 2",
            ]
        );
    }

    #[test]
    fn get_without_body_has_no_method_flag_and_head_uses_head() {
        let d = detail("/", &[("Accept", "*/*")], &[]);
        let cmd = to_curl(&d, None, CredentialMode::Keep).unwrap();
        assert_eq!(
            cmd,
            "curl --globoff --url 'https://api.example.com/' \\\n  -H 'Accept: */*'"
        );
        let mut d = detail("/", &[], &[]);
        d.summary.method = "HEAD".into();
        assert_eq!(
            to_curl(&d, None, CredentialMode::Keep).unwrap(),
            "curl --globoff --url 'https://api.example.com/' \\\n  --head"
        );
    }

    #[test]
    fn newline_in_header_refuses() {
        for bad in ["a\nb", "a\rb", "a\0b"] {
            let d = detail("/", &[("X-A", bad)], &[]);
            assert!(to_curl(&d, None, CredentialMode::Keep).is_err(), "{bad:?}");
            let d = detail("/", &[(bad, "v")], &[]);
            assert!(
                to_curl(&d, None, CredentialMode::Keep).is_err(),
                "name {bad:?}"
            );
        }
        // A header name that curl would read as `@file` (not a token).
        let d = detail("/", &[("@/etc/passwd", "v")], &[]);
        assert!(to_curl(&d, None, CredentialMode::Keep).is_err());
        let mut d = detail("/", &[], &[]);
        d.summary.method = "GET\nrm".into();
        assert!(to_curl(&d, None, CredentialMode::Keep).is_err());
        let d = detail("/a\nb", &[], &[]);
        assert!(to_curl(&d, None, CredentialMode::Keep).is_err());
    }

    #[test]
    fn large_or_binary_body_becomes_a_comment() {
        let mut d = detail(
            "/up",
            &[("Content-Length", "70000"), ("Content-Type", "text/plain")],
            &[],
        );
        d.summary.method = "POST".into();
        d.summary.req_size = 70_000;
        let big = vec![b'a'; 70_000];
        let cmd = to_curl(&d, Some(&big), CredentialMode::Keep).unwrap();
        assert!(
            cmd.starts_with("# body (70000 bytes) not included\ncurl "),
            "{cmd}"
        );
        assert!(!cmd.contains("--data-raw"));
        assert!(
            !cmd.contains("Content-Length"),
            "curl sets the length itself"
        );
        assert!(cmd.contains("-X 'POST'"));

        d.summary.req_size = 4;
        let cmd = to_curl(&d, Some(&[0, 159, 146, 150]), CredentialMode::Keep).unwrap();
        assert!(cmd.starts_with("# body (4 bytes) not included\n"), "{cmd}");

        // Not read (or cut when recorded): not included either.
        d.summary.req_size = 12;
        let cmd = to_curl(&d, None, CredentialMode::Keep).unwrap();
        assert!(cmd.starts_with("# body (12 bytes) not included\n"), "{cmd}");
        d.req_body.truncated = true;
        let cmd = to_curl(&d, Some(b"partial"), CredentialMode::Keep).unwrap();
        assert!(cmd.starts_with("# body (12 bytes) not included\n"), "{cmd}");

        // Exactly 64 KiB of text is inline.
        d.req_body.truncated = false;
        d.summary.req_size = MAX_CURL_BODY as u64;
        let edge = vec![b'b'; MAX_CURL_BODY];
        assert!(
            to_curl(&d, Some(&edge), CredentialMode::Keep)
                .unwrap()
                .contains("--data-raw")
        );
    }

    #[test]
    fn redact_mode_masks_credentials_in_curl() {
        let d = detail(
            "/me?pw=hunter2&x=1",
            &[
                ("Authorization", "Bearer SECRETAUTH"),
                ("Cookie", "a=SECRETC"),
                ("X-K", "hunter2"),
            ], // secret-scan:allow
            &[],
        );
        let cmd = to_curl(&d, None, CredentialMode::Redact).unwrap();
        assert!(!cmd.contains("SECRET"), "{cmd}");
        assert!(cmd.contains("-H 'Authorization: [redacted]'"));
        let is_secret = |t: &str| t.contains("hunter2");
        let cmd =
            to_curl_checked(&d, Some(b"pw=hunter2"), CredentialMode::Redact, &is_secret).unwrap();
        assert!(!cmd.contains("hunter2"), "{cmd}");
        assert!(cmd.contains("'https://api.example.com/me?pw=[redacted]&x=1'"));
        assert!(
            cmd.starts_with("# body (10 bytes) not included: contains credentials\n"),
            "{cmd}"
        );
        let kept =
            to_curl_checked(&d, Some(b"pw=hunter2"), CredentialMode::Keep, &is_secret).unwrap();
        assert!(kept.contains("--data-raw 'pw=hunter2'"));
    }
}
