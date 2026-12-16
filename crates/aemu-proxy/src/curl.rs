//! "Copy as cURL (bash/zsh)": a recorded request as a POSIX shell command.
//!
//! Everything from the flow is untrusted, header names included: every
//! value is one single-quoted word (`'` becomes `'\''`), so no byte can
//! end the quote or start an expansion. Quoting doesn't stop the terminal
//! or line editor, which act on control characters while the command is
//! pasted (`^C` aborts the open quote, `ESC [201~` ends a bracketed paste):
//! a control character (C0 but tab, DEL, C1; in input that isn't UTF-8 also
//! the raw bytes 0x80-0x9F) in the method, URL or a header refuses the
//! copy, and so does an invisible format character (a direction override
//! or isolate, a zero-width character: the pasted command would read
//! differently from what runs); in a body either makes it a comment. A header name that isn't an HTTP token (`@file` would make curl
//! read a file) is refused too. URL globbing is off (`--globoff`), so `[`
//! and `{` in a URL stay literal. A text body of at most 64 KiB whose only
//! control characters are line feeds and tabs goes in with `--data-raw`
//! (no `@file` reading); a larger, binary, compressed, unread, cut or
//! control-character one becomes a comment above the command.

use crate::credentials::{CredentialMode, Redactor, is_compressed};
use crate::flow::FlowDetail;

/// The largest body copied inline.
pub const MAX_CURL_BODY: usize = 64 * 1024;

const CONTROLS: &str = "The request contains control characters, so it can't be copied safely; export it as HAR instead";
const INVISIBLE: &str = "The request contains invisible characters that change how text reads, so it can't be copied safely; export it as HAR instead";

/// Characters that show nothing but change how text reads (direction
/// overrides and isolates, zero-width characters and the other format
/// characters): a pasted command holding one reads differently from what
/// runs. A copy of aemu-adb's `is_invisible_format` (this crate doesn't
/// depend on aemu-adb), held equal by a test in aemu-core.
pub fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// Why `bytes` can't be one word of the command: a control character
/// (see [`has_controls`]) or an invisible one.
fn unsafe_text(bytes: &[u8], newline: bool) -> Option<&'static str> {
    if has_controls(bytes, newline) {
        Some(CONTROLS)
    } else if String::from_utf8_lossy(bytes)
        .chars()
        .any(is_invisible_format)
    {
        Some(INVISIBLE)
    } else {
        None
    }
}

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

/// A character a terminal or line editor acts on: C0 but tab (and line
/// feed when `newline`), DEL and C1.
fn is_control(c: char, newline: bool) -> bool {
    (c < ' ' && c != '\t' && !(newline && c == '\n'))
        || c == '\u{7f}'
        || ('\u{80}'..='\u{9f}').contains(&c)
}

/// Whether `bytes` hold a control character; when they aren't UTF-8, any
/// byte 0x80-0x9F counts too (a raw C1 control).
fn has_controls(bytes: &[u8], newline: bool) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.chars().any(|c| is_control(c, newline)),
        Err(_) => bytes
            .iter()
            .any(|&b| is_control(char::from(b), newline) || (0x80..=0x9f).contains(&b)),
    }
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
/// query values (a flagged query name masks the whole pair), and leaves a
/// flagged body out with a comment. `body` is the raw request body; a
/// compressed one is never inlined, in either mode.
pub fn to_curl_checked(
    d: &FlowDetail,
    body: Option<&[u8]>,
    mode: CredentialMode,
    is_secret: &dyn Fn(&str) -> bool,
) -> Result<String, &'static str> {
    let r = Redactor { mode, is_secret };
    let s = &d.summary;
    if let Some(why) = unsafe_text(s.method.as_bytes(), false) {
        return Err(why);
    }
    if !is_token(&s.method) {
        return Err("The request method isn't a plain word, so it can't be copied as a command");
    }
    let url = r.url(s);
    if let Some(why) = unsafe_text(url.as_bytes(), false) {
        return Err(why);
    }

    // The body: inline only when we have all of it as plain text.
    let total = s
        .req_size
        .max(d.req_body.len)
        .max(body.map_or(0, |b| b.len() as u64));
    let mut comment = None;
    let mut inline = None;
    let whole = body.filter(|b| !d.req_body.truncated && b.len() as u64 >= d.req_body.len);
    let note = |why: &str| Some(format!("# body ({total} bytes) not included: {why}"));
    match whole.map(|b| (b, std::str::from_utf8(b))) {
        // Raw compressed bytes aren't a command-line body (and can't be
        // checked for credentials).
        _ if total > 0 && is_compressed(&d.req_body) => comment = note("compressed"),
        Some((b, Ok(text))) if b.len() <= MAX_CURL_BODY && !b.contains(&0) => {
            if text.chars().any(|c| is_control(c, true)) {
                comment = note("contains control characters");
            } else if text.chars().any(is_invisible_format) {
                comment = note("contains invisible characters");
            } else if r.hides_body(text) {
                comment = note("contains credentials");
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
        if let Some(why) =
            unsafe_text(h.name.as_bytes(), false).or_else(|| unsafe_text(&h.value, false))
        {
            return Err(why);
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
        // A flagged query name masks the whole pair.
        let d = detail("/me?hunter2=1&x=1", &[], &[]);
        let cmd = to_curl_checked(&d, None, CredentialMode::Redact, &is_secret).unwrap();
        assert!(
            cmd.contains("'https://api.example.com/me?[redacted]=[redacted]&x=1'"),
            "{cmd}"
        );
    }

    const CONTROLS: [&str; 6] = [
        "a\x03b",
        "\x1b[201~",
        "a\x7fb",
        "a\u{85}b",
        "a\u{9b}b",
        "\x15",
    ];

    #[test]
    fn control_characters_refuse_the_copy() {
        for c in CONTROLS {
            let d = detail("/", &[("X-A", c)], &[]);
            let e = to_curl(&d, None, CredentialMode::Keep).unwrap_err();
            assert!(e.contains("control characters"), "{c:?}: {e}");
            let mut d = detail("/", &[], &[]);
            d.summary.path = format!("/p{c}");
            assert!(
                to_curl(&d, None, CredentialMode::Keep).is_err(),
                "url {c:?}"
            );
            let mut d = detail("/", &[], &[]);
            d.summary.method = format!("GET{c}");
            assert!(
                to_curl(&d, None, CredentialMode::Keep).is_err(),
                "method {c:?}"
            );
        }
        // Raw C1 bytes in a value that isn't UTF-8.
        let mut d = detail("/", &[("X-A", "x")], &[]);
        d.req_headers[0].value = vec![b'a', 0x9b, b'b'];
        assert!(to_curl(&d, None, CredentialMode::Keep).is_err());
        // A tab in a header is fine.
        let d = detail("/", &[("X-A", "a\tb")], &[]);
        assert!(to_curl(&d, None, CredentialMode::Keep).is_ok());
    }

    /// Direction overrides, isolates and zero-width characters: the pasted
    /// command would read differently from what runs.
    const INVISIBLES: [&str; 5] = [
        "a\u{202e}b",
        "\u{2066}x\u{2069}",
        "a\u{200b}b",
        "\u{feff}",
        "\u{e0041}",
    ];

    #[test]
    fn invisible_characters_refuse_the_copy() {
        for c in INVISIBLES {
            let d = detail("/", &[("X-A", c)], &[]);
            let e = to_curl(&d, None, CredentialMode::Keep).unwrap_err();
            assert!(e.contains("invisible characters"), "{c:?}: {e}");
            let mut d = detail("/", &[], &[]);
            d.summary.path = format!("/p{c}");
            assert!(
                to_curl(&d, None, CredentialMode::Keep).is_err(),
                "url {c:?}"
            );
            let mut d = detail("/", &[], &[]);
            d.summary.host = format!("ex{c}ample.com");
            assert!(
                to_curl(&d, None, CredentialMode::Keep).is_err(),
                "host {c:?}"
            );
            let mut d = detail("/up", &[], &[]);
            d.summary.method = "POST".into();
            let text = format!("{{\"a\":\"{c}\"}}");
            d.summary.req_size = text.len() as u64;
            let cmd = to_curl(&d, Some(text.as_bytes()), CredentialMode::Keep).unwrap();
            assert!(
                cmd.starts_with(&format!(
                    "# body ({} bytes) not included: contains invisible characters\n",
                    text.len()
                )),
                "{c:?}: {cmd}"
            );
        }
    }

    #[test]
    fn a_body_with_control_characters_becomes_a_comment() {
        let mut d = detail("/up", &[], &[]);
        d.summary.method = "POST".into();
        for c in CONTROLS {
            let text = format!("{{\"a\":\"{c}\ntouch /tmp/pwned\n\"}}");
            d.summary.req_size = text.len() as u64;
            let cmd = to_curl(&d, Some(text.as_bytes()), CredentialMode::Keep).unwrap();
            assert!(
                cmd.starts_with(&format!(
                    "# body ({} bytes) not included: contains control characters\n",
                    text.len()
                )),
                "{c:?}: {cmd}"
            );
            assert!(!cmd.contains("pwned"));
        }
        // Newlines and tabs alone are inline.
        let text = "a\tb\nc";
        d.summary.req_size = 5;
        assert!(
            to_curl(&d, Some(text.as_bytes()), CredentialMode::Keep)
                .unwrap()
                .contains("--data-raw")
        );
    }

    #[test]
    fn a_compressed_body_is_never_inlined() {
        let mut d = detail("/up", &[("Content-Encoding", "deflate")], &[]);
        d.summary.method = "POST".into();
        d.summary.req_size = 4;
        d.req_body.len = 4;
        d.req_body.encoding = Some("deflate".into());
        for mode in [CredentialMode::Keep, CredentialMode::Redact] {
            let cmd = to_curl(&d, Some(b"abcd"), mode).unwrap();
            assert!(
                cmd.starts_with("# body (4 bytes) not included: compressed\n"),
                "{cmd}"
            );
        }
    }
}
