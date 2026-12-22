//! Bounded parsers for the first bytes a redirected client sends to a
//! transparent listener (M7 F21, spec D21.7): the TLS ClientHello's server
//! name and a plain HTTP request head's `Host`. Both read hostile input:
//! nothing past [`MAX_HELLO`] or [`MAX_HEAD`] is looked at, nothing is
//! indexed without a check, there is no recursion, and the names they
//! return are checked plain text.

/// The most ClientHello bytes read (records included).
pub const MAX_HELLO: usize = 16 * 1024;
/// The most request head bytes read (request line and headers).
pub const MAX_HEAD: usize = 64 * 1024;

/// The longest host name taken.
const MAX_NAME: usize = 253;

/// What the first bytes on the TLS listener say.
#[derive(Clone, PartialEq, Eq)]
pub enum HelloParse {
    /// Not the whole ClientHello yet.
    NeedMore,
    /// The server name the client asked for (lower case, no trailing dot).
    Sni(String),
    /// A ClientHello without a readable server name (none, or only an
    /// Encrypted Client Hello).
    NoSni,
    /// Not a ClientHello, a bad one, or one over [`MAX_HELLO`].
    Malformed,
}

impl std::fmt::Debug for HelloParse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HelloParse::NeedMore => f.write_str("NeedMore"),
            HelloParse::Sni(name) => write!(f, "Sni(<{} bytes>)", name.len()),
            HelloParse::NoSni => f.write_str("NoSni"),
            HelloParse::Malformed => f.write_str("Malformed"),
        }
    }
}

/// What the first bytes on the HTTP listener say.
#[derive(Clone, PartialEq, Eq)]
pub enum HeadParse {
    /// Not the whole head yet.
    NeedMore,
    /// The `Host` header's name (lower case) and port, if it gives one.
    Host { host: String, port: Option<u16> },
    /// A request head without a `Host` header.
    NoHost,
    /// Not an origin-form HTTP/1 request head, a bad one, or one over
    /// [`MAX_HEAD`].
    Malformed,
}

impl std::fmt::Debug for HeadParse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HeadParse::NeedMore => f.write_str("NeedMore"),
            HeadParse::Host { host, port } => {
                write!(f, "Host(<{} bytes>, {port:?})", host.len())
            }
            HeadParse::NoHost => f.write_str("NoHost"),
            HeadParse::Malformed => f.write_str("Malformed"),
        }
    }
}

/// A bounded reader over one byte slice.
struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.buf.len() {
            return None;
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u16(&mut self) -> Option<usize> {
        let b = self.take(2)?;
        Some(usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?])))
    }

    fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some(
            (usize::from(*b.first()?) << 16)
                | (usize::from(*b.get(1)?) << 8)
                | usize::from(*b.get(2)?),
        )
    }

    /// A length-prefixed block (`width` 1 or 2 bytes of length).
    fn block(&mut self, width: usize) -> Option<&'a [u8]> {
        let len = if width == 1 {
            usize::from(self.u8()?)
        } else {
            self.u16()?
        };
        self.take(len)
    }
}

/// TLS record type of a handshake, and the ClientHello's handshake type.
const RECORD_HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
/// The longest TLS plaintext record.
const MAX_RECORD: usize = 16 * 1024;
/// The `server_name` extension and its `host_name` entry type.
const EXT_SERVER_NAME: usize = 0;
const HOST_NAME: u8 = 0;

/// The server name of the ClientHello at the start of `buf` (record type
/// 22, handshake type 1, extension 0, entry type 0). The hello may span
/// several handshake records; only the first [`MAX_HELLO`] bytes count.
/// A hello with an Encrypted Client Hello but no plain server name is
/// [`HelloParse::NoSni`].
pub fn client_hello_sni(buf: &[u8]) -> HelloParse {
    let window = buf.get(..MAX_HELLO).unwrap_or(buf);
    let complete_window = buf.len() > MAX_HELLO;
    // The handshake bytes of the records seen so far.
    let mut handshake: Vec<u8> = Vec::new();
    let mut rec = Cursor { buf: window };
    loop {
        // Enough handshake bytes for the whole message?
        if let Some(need) = message_len(&handshake) {
            if handshake.len() >= need {
                return hello_body(handshake.get(4..need).unwrap_or_default());
            }
        } else if handshake.len() >= 4 {
            return HelloParse::Malformed;
        }
        let Some(header) = rec.take(5) else {
            return more_or_malformed(complete_window);
        };
        let (Some(&kind), Some(&major)) = (header.first(), header.get(1)) else {
            return HelloParse::Malformed;
        };
        if kind != RECORD_HANDSHAKE || major != 3 {
            return HelloParse::Malformed;
        }
        let len = usize::from(u16::from_be_bytes([
            header.get(3).copied().unwrap_or(0),
            header.get(4).copied().unwrap_or(0),
        ]));
        if len == 0 || len > MAX_RECORD {
            return HelloParse::Malformed;
        }
        match rec.take(len) {
            Some(body) => handshake.extend_from_slice(body),
            None => {
                // The rest of this record isn't here yet: what is here may
                // already hold the whole message.
                handshake.extend_from_slice(rec.buf);
                if let Some(need) = message_len(&handshake)
                    && handshake.len() >= need
                {
                    return hello_body(handshake.get(4..need).unwrap_or_default());
                }
                return more_or_malformed(complete_window);
            }
        }
    }
}

fn more_or_malformed(over_cap: bool) -> HelloParse {
    if over_cap {
        HelloParse::Malformed
    } else {
        HelloParse::NeedMore
    }
}

/// The whole handshake message's length (header included) once its header
/// is there and it is a ClientHello that fits; `None` otherwise (the
/// caller tells "too short" from "not a hello" by the length).
fn message_len(handshake: &[u8]) -> Option<usize> {
    let mut c = Cursor { buf: handshake };
    if c.u8()? != CLIENT_HELLO {
        return None;
    }
    let len = c.u24()?;
    let total = len.checked_add(4)?;
    (total <= MAX_HELLO && len >= 38).then_some(total)
}

/// Reads a ClientHello body (after the handshake header).
fn hello_body(body: &[u8]) -> HelloParse {
    let mut c = Cursor { buf: body };
    // Version and random, then session id, cipher suites, compression.
    let fixed = c.take(2 + 32).is_some()
        && c.block(1).is_some()
        && c.block(2).is_some()
        && c.block(1).is_some();
    if !fixed {
        return HelloParse::Malformed;
    }
    if c.buf.is_empty() {
        // No extensions at all.
        return HelloParse::NoSni;
    }
    let Some(exts) = c.block(2) else {
        return HelloParse::Malformed;
    };
    let mut e = Cursor { buf: exts };
    let mut found = None;
    while !e.buf.is_empty() {
        let (Some(kind), Some(data)) = (e.u16(), e.block(2)) else {
            return HelloParse::Malformed;
        };
        if kind == EXT_SERVER_NAME {
            if found.is_some() {
                // A second server_name extension.
                return HelloParse::Malformed;
            }
            found = Some(data);
        }
    }
    match found {
        None => HelloParse::NoSni,
        Some(data) => server_name(data),
    }
}

/// The `server_name` extension's host name entry.
fn server_name(data: &[u8]) -> HelloParse {
    let mut c = Cursor { buf: data };
    let Some(list) = c.block(2) else {
        return HelloParse::Malformed;
    };
    if !c.buf.is_empty() {
        return HelloParse::Malformed;
    }
    let mut l = Cursor { buf: list };
    let mut name = None;
    while !l.buf.is_empty() {
        let (Some(kind), Some(value)) = (l.u8(), l.block(2)) else {
            return HelloParse::Malformed;
        };
        if kind == HOST_NAME {
            if name.is_some() {
                return HelloParse::Malformed;
            }
            name = Some(value);
        }
    }
    match name {
        None => HelloParse::NoSni,
        Some(value) => match dns_name(value) {
            Some(n) => HelloParse::Sni(n),
            None => HelloParse::Malformed,
        },
    }
}

/// `value` as a DNS host name: ASCII letters, digits, `-` and `_` in
/// non-empty labels of at most 63, at most [`MAX_NAME`] in all; lower
/// cased, without a trailing dot. Never an IP address form that a server
/// name can't be (a name of digits and dots only).
fn dns_name(value: &[u8]) -> Option<String> {
    let value = value.strip_suffix(b".").unwrap_or(value);
    if value.is_empty() || value.len() > MAX_NAME {
        return None;
    }
    for label in value.split(|&b| b == b'.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
    }
    if value.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        return None;
    }
    let text = std::str::from_utf8(value).ok()?;
    Some(text.to_ascii_lowercase())
}

/// The `Host` of the HTTP/1 request head at the start of `buf`: an
/// origin-form (or `*`) request line of HTTP/1.0 or 1.1, never CONNECT,
/// then the headers up to the empty line, all within [`MAX_HEAD`].
pub fn request_host(buf: &[u8]) -> HeadParse {
    let window = buf.get(..MAX_HEAD).unwrap_or(buf);
    let Some(end) = head_end(window) else {
        return if buf.len() >= MAX_HEAD {
            HeadParse::Malformed
        } else if plausible_start(window) {
            HeadParse::NeedMore
        } else {
            HeadParse::Malformed
        };
    };
    let head = window.get(..end).unwrap_or_default();
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let Some(first) = lines.next() else {
        return HeadParse::Malformed;
    };
    if !request_line_ok(first) {
        return HeadParse::Malformed;
    }
    let mut host = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            // Folded header lines are refused (RFC 9112 §5.2).
            return HeadParse::Malformed;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return HeadParse::Malformed;
        };
        let (name, value) = line.split_at(colon);
        if name.is_empty() || !name.iter().all(|b| is_tchar(*b)) {
            return HeadParse::Malformed;
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host.is_some() {
                return HeadParse::Malformed;
            }
            host = Some(value.get(1..).unwrap_or_default().trim_ascii());
        }
    }
    match host {
        None => HeadParse::NoHost,
        Some(value) => host_value(value),
    }
}

/// Where the head ends (just past its empty line), if it is all here.
fn head_end(buf: &[u8]) -> Option<usize> {
    let mut prev_newline = false;
    let mut i = 0usize;
    for &b in buf {
        i += 1;
        if b == b'\n' {
            if prev_newline {
                return Some(i);
            }
            prev_newline = true;
        } else if b != b'\r' {
            prev_newline = false;
        }
    }
    None
}

/// Whether an unfinished head could still become a request: the first
/// bytes so far are a method token (and what follows it).
fn plausible_start(buf: &[u8]) -> bool {
    let token_len = buf.iter().take_while(|b| is_tchar(**b)).count();
    match buf.get(token_len) {
        None => true,
        Some(b' ') => token_len > 0,
        Some(_) => false,
    }
}

fn request_line_ok(line: &[u8]) -> bool {
    let mut parts = line.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let method_ok = !method.is_empty()
        && method.iter().all(|b| is_tchar(*b))
        && !method.eq_ignore_ascii_case(b"CONNECT");
    let target_ok = (target.first() == Some(&b'/') || target == b"*")
        && target.iter().all(|b| b.is_ascii_graphic());
    let version_ok = version == b"HTTP/1.1" || version == b"HTTP/1.0";
    method_ok && target_ok && version_ok
}

/// RFC 9110 token characters.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// A `Host` value: `name[:port]` or `[ipv6][:port]`, no user info.
fn host_value(value: &[u8]) -> HeadParse {
    if value.is_empty() || value.len() > MAX_NAME + 8 || !value.is_ascii() {
        return HeadParse::Malformed;
    }
    let Ok(text) = std::str::from_utf8(value) else {
        return HeadParse::Malformed;
    };
    if text.contains('@') {
        return HeadParse::Malformed;
    }
    let Ok(authority) = text.parse::<http::uri::Authority>() else {
        return HeadParse::Malformed;
    };
    let host = authority.host();
    let ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else if host.parse::<std::net::Ipv4Addr>().is_ok() {
        true
    } else {
        dns_name(host.as_bytes()).is_some()
    };
    if !ok {
        return HeadParse::Malformed;
    }
    if text.contains(':') && !host.starts_with('[') && authority.port_u16().is_none() {
        // An empty or bad port.
        return HeadParse::Malformed;
    }
    if authority.port().is_some() && authority.port_u16().is_none_or(|p| p == 0) {
        return HeadParse::Malformed;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    HeadParse::Host {
        host: host.to_ascii_lowercase(),
        port: authority.port_u16(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    fn u16be(n: usize) -> [u8; 2] {
        u16::try_from(n).unwrap().to_be_bytes()
    }

    /// A ClientHello with these extensions (type, data), in one record.
    pub(crate) fn hello_with_exts(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&u16be(2));
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // compression: null
        let mut ext_bytes = Vec::new();
        for (kind, data) in exts {
            ext_bytes.extend_from_slice(&kind.to_be_bytes());
            ext_bytes.extend_from_slice(&u16be(data.len()));
            ext_bytes.extend_from_slice(data);
        }
        body.extend_from_slice(&u16be(ext_bytes.len()));
        body.extend_from_slice(&ext_bytes);
        let mut hs = vec![1];
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        hs.extend_from_slice(&len[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&u16be(hs.len()));
        rec.extend_from_slice(&hs);
        rec
    }

    fn sni_ext(name: &[u8]) -> (u16, Vec<u8>) {
        let mut entry = vec![0];
        entry.extend_from_slice(&u16be(name.len()));
        entry.extend_from_slice(name);
        let mut data = u16be(entry.len()).to_vec();
        data.extend_from_slice(&entry);
        (0, data)
    }

    pub(crate) fn hello_with_sni(name: &str) -> Vec<u8> {
        hello_with_exts(&[(10, vec![0, 2, 0, 29]), sni_ext(name.as_bytes())])
    }

    pub(crate) fn hello_without_sni() -> Vec<u8> {
        hello_with_exts(&[(10, vec![0, 2, 0, 29])])
    }

    #[test]
    fn sni_read_and_missing_is_no_sni() {
        assert_eq!(
            client_hello_sni(&hello_with_sni("api.example.com")),
            HelloParse::Sni("api.example.com".into())
        );
        assert_eq!(client_hello_sni(&hello_without_sni()), HelloParse::NoSni);
        assert_eq!(
            client_hello_sni(&vec![0x16; MAX_HELLO + 1]),
            HelloParse::Malformed
        );
    }

    #[test]
    fn sni_cases() {
        // Lower-cased, trailing dot dropped.
        assert_eq!(
            client_hello_sni(&hello_with_sni("API.Example.COM.")),
            HelloParse::Sni("api.example.com".into())
        );
        // An Encrypted Client Hello without a plain name.
        let ech = hello_with_exts(&[(0xfe0d, vec![0; 40])]);
        assert_eq!(client_hello_sni(&ech), HelloParse::NoSni);
        // With an outer name, the name is taken.
        let both = hello_with_exts(&[(0xfe0d, vec![0; 40]), sni_ext(b"public.example")]);
        assert_eq!(
            client_hello_sni(&both),
            HelloParse::Sni("public.example".into())
        );
        // Bad names, an IP form, and two server_name extensions.
        for bad in [&b"a b"[..], b"", b"a..b", b"1.2.3.4", b"\xffx", b"-\x00"] {
            assert_eq!(
                client_hello_sni(&hello_with_exts(&[sni_ext(bad)])),
                HelloParse::Malformed,
                "{bad:?}"
            );
        }
        let twice = hello_with_exts(&[sni_ext(b"a.test"), sni_ext(b"b.test")]);
        assert_eq!(client_hello_sni(&twice), HelloParse::Malformed);
        // Not TLS at all.
        assert_eq!(
            client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"),
            HelloParse::Malformed
        );
        // A hello without extensions.
        let mut bare = hello_without_sni();
        // Drop the extensions block: its length (2) and the one extension (8).
        bare.truncate(bare.len() - 10);
        let hs_len = bare.len() - 9;
        bare[6..9].copy_from_slice(&u32::try_from(hs_len).unwrap().to_be_bytes()[1..]);
        let rec_len = bare.len() - 5;
        bare[3..5].copy_from_slice(&u16be(rec_len));
        assert_eq!(client_hello_sni(&bare), HelloParse::NoSni);
    }

    #[test]
    fn sni_needs_more_until_the_hello_is_whole() {
        let full = hello_with_sni("api.example.com");
        for cut in 0..full.len() {
            assert_eq!(
                client_hello_sni(&full[..cut]),
                HelloParse::NeedMore,
                "cut at {cut}"
            );
        }
        // Split over two records.
        let hs = &full[5..];
        let (a, b) = hs.split_at(20);
        let mut two = vec![22, 3, 1];
        two.extend_from_slice(&u16be(a.len()));
        two.extend_from_slice(a);
        two.extend_from_slice(&[22, 3, 1]);
        two.extend_from_slice(&u16be(b.len()));
        two.extend_from_slice(b);
        assert_eq!(
            client_hello_sni(&two),
            HelloParse::Sni("api.example.com".into())
        );
        // Bytes after the hello don't matter.
        let mut more = full.clone();
        more.extend_from_slice(&[0xAA; 100]);
        assert_eq!(
            client_hello_sni(&more),
            HelloParse::Sni("api.example.com".into())
        );
    }

    #[test]
    fn hello_over_16_kib_refused() {
        // A hello whose stated length passes the cap.
        let mut big = hello_with_sni("a.test");
        big[6..9].copy_from_slice(&[0, 0x40, 0x10]);
        assert_eq!(client_hello_sni(&big), HelloParse::Malformed);
        // Records that never finish a hello within the cap.
        let mut endless = Vec::new();
        let mut hs = vec![1, 0, 0x3f, 0xf0];
        hs.extend_from_slice(&[0u8; 4000]);
        endless.extend_from_slice(&[22, 3, 1]);
        endless.extend_from_slice(&u16be(hs.len()));
        endless.extend_from_slice(&hs);
        while endless.len() <= MAX_HELLO {
            endless.extend_from_slice(&[22, 3, 1, 0x0f, 0xa0]);
            endless.extend_from_slice(&[0u8; 4000]);
        }
        assert_eq!(client_hello_sni(&endless), HelloParse::Malformed);
    }

    fn host(h: &str, port: Option<u16>) -> HeadParse {
        HeadParse::Host {
            host: h.into(),
            port,
        }
    }

    #[test]
    fn head_host_with_port() {
        assert_eq!(
            request_host(b"GET /a?b=1 HTTP/1.1\r\nHost: Example.com:8080\r\nAccept: */*\r\n\r\n"),
            host("example.com", Some(8080))
        );
        assert_eq!(
            request_host(b"POST / HTTP/1.1\r\nhost:api.test\r\n\r\nbody"),
            host("api.test", None)
        );
        assert_eq!(
            request_host(b"GET / HTTP/1.0\nHost: [::1]:80\n\n"),
            host("[::1]", Some(80))
        );
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nHost: 10.0.2.15\r\n\r\n"),
            host("10.0.2.15", None)
        );
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nAccept: x\r\n\r\n"),
            HeadParse::NoHost
        );
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nHost: a.test\r\n"),
            HeadParse::NeedMore
        );
        assert_eq!(request_host(b"GE"), HeadParse::NeedMore);
        for bad in [
            &b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
            b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET / HTTP/2.0\r\nHost: a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: u@a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test:\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test:0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a.test:99999\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n",
            b"GET / HTTP/1.1\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nno colon\r\n\r\n",
            b"\x16\x03\x01\x00\x05",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ] {
            assert_eq!(
                request_host(bad),
                HeadParse::Malformed,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn head_over_64_kib_refused() {
        let mut head = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Pad: ".to_vec();
        head.resize(MAX_HEAD + 1, b'a');
        assert_eq!(request_host(&head), HeadParse::Malformed);
        // The end of the head just past the cap doesn't count.
        let mut late = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Pad: ".to_vec();
        late.resize(MAX_HEAD - 2, b'a');
        late.extend_from_slice(b"\r\n\r\n");
        assert_eq!(request_host(&late), HeadParse::Malformed);
        // Just within it does.
        let mut fits = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Pad: ".to_vec();
        fits.resize(MAX_HEAD - 4, b'a');
        fits.extend_from_slice(b"\r\n\r\n");
        assert_eq!(request_host(&fits), host("a.test", None));
    }

    /// A seeded xorshift generator.
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn new(seed: u64) -> Self {
            Rng(seed | 1)
        }
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
        }
    }

    /// `seed`'s mutation of `base`: flipped, set, removed, inserted and
    /// duplicated bytes, then perhaps a cut.
    fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        for _ in 0..=rng.below(6) {
            let at = rng.below(v.len() + 1);
            match rng.below(6) {
                0 if at < v.len() => v[at] ^= 1 << rng.below(8),
                1 if at < v.len() => v[at] = u8::try_from(rng.below(256)).unwrap(),
                2 if at < v.len() => {
                    v.remove(at);
                }
                3 => v.insert(at, u8::try_from(rng.below(256)).unwrap()),
                4 if at < v.len() => {
                    let end = (at + rng.below(64)).min(v.len());
                    let piece = v[at..end].to_vec();
                    v.splice(at..at, piece);
                }
                _ => v.truncate(at),
            }
        }
        v
    }

    #[test]
    fn sni_and_head_mutations_never_panic() {
        let mut rng = Rng::new(0x5EED_0028);
        let hellos = [
            hello_with_sni("api.example.com"),
            hello_without_sni(),
            hello_with_exts(&[(0xfe0d, vec![1; 64]), sni_ext(b"x.test")]),
        ];
        for i in 0..20_000 {
            let base = &hellos[i % hellos.len()];
            let m = mutate(&mut rng, base);
            if let HelloParse::Sni(name) = client_hello_sni(&m) {
                assert!(!name.is_empty() && name.len() <= MAX_NAME);
                assert!(name.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
        let heads: [&[u8]; 3] = [
            b"GET /a HTTP/1.1\r\nHost: Example.com:8080\r\nAccept: */*\r\n\r\n",
            b"POST / HTTP/1.0\nHost: [::1]\nContent-Length: 3\n\nabc",
            b"OPTIONS * HTTP/1.1\r\nHost: 10.0.2.2\r\n\r\n",
        ];
        for i in 0..20_000 {
            let m = mutate(&mut rng, heads[i % heads.len()]);
            if let HeadParse::Host { host, .. } = request_host(&m) {
                assert!(!host.is_empty() && host.len() <= MAX_NAME + 8);
                assert!(host.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
        // Every truncation, and random bytes.
        for base in &hellos {
            for cut in 0..=base.len() {
                let _ = client_hello_sni(&base[..cut]);
            }
        }
        for base in heads {
            for cut in 0..=base.len() {
                let _ = request_host(&base[..cut]);
            }
        }
        for _ in 0..2_000 {
            let len = rng.below(600);
            let noise: Vec<u8> = (0..len)
                .map(|_| u8::try_from(rng.below(256)).unwrap())
                .collect();
            let _ = client_hello_sni(&noise);
            let _ = request_host(&noise);
        }
    }

    #[test]
    fn debug_shows_lengths_only() {
        let s = format!("{:?}", HelloParse::Sni("secret.example".into()));
        assert!(!s.contains("secret"), "{s}");
        let h = format!("{:?}", host("secret.example", Some(1)));
        assert!(!h.contains("secret"), "{h}");
    }
}
