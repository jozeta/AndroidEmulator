//! The Flutter TLS part's byte patterns (M7 F15, D15.3): BoringSSL's
//! `ssl_verify_peer_cert` inside `libflutter.so`, per ABI, with `??` for the
//! bytes that differ between engine builds (branch targets, the offsets the
//! linker moves, outlined calls).
//!
//! Our own: derived from the stable Flutter engine release builds of
//! 2024-12 to 2026-12 (3.27.0 to 3.50.4), downloaded for development only.
//! For each build the function was found by its symbol in the engine's
//! unstripped library, and each ABI's patterns together were checked to
//! match that function exactly once in the executable segment of every
//! build listed in `checked_on`, and nowhere else. The app never fetches an
//! engine, and no engine bytes are kept here beyond these patterns.
//!
//! The JS (`js/bypass/flutter.js`) gets the table as JSON literals in a
//! generated module ([`patterns_js`]); [`pattern_matches`] is the host-side
//! twin of its scan, for tests. An engine no pattern matches is reported
//! as not supported, never guessed at.

/// One byte pattern of `ssl_verify_peer_cert`'s first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlutterPattern {
    /// `arm64-v8a` or `x86_64`.
    pub abi: &'static str,
    /// Lower-case hex bytes and `??` wildcards, one space apart, in
    /// Frida's `Memory.scanSync` form (`"de ad ?? ef"`).
    pub hex: &'static str,
    /// The Flutter releases it was checked on, oldest first.
    pub checked_on: &'static [&'static str],
}

/// The ABIs the patterns cover.
pub const FLUTTER_ABIS: [&str; 2] = ["arm64-v8a", "x86_64"];

/// Several matches would patch a function we can't tell apart: the part
/// reports this (`{n}`: the count) and changes nothing.
pub const NOT_RECOGNISED: &str = "Flutter engine not recognised ({n} matches)";
/// No pattern matched: the part reports this, with [`checked_range`].
pub const NOT_SUPPORTED: &str = "Flutter engine not supported (checked on {first}–{last})";
/// Shown with the part while the app has no transparent redirect (D15.4).
pub const NOTE_FLUTTER_PROXY: &str = "Flutter ignores the proxy setting. Turn on 'Send all web traffic through the proxy' for this app to see its traffic.";

/// The compiled-in patterns, per ABI, oldest releases first.
pub static FLUTTER_PATTERNS: &[FlutterPattern] = &[
    FlutterPattern {
        abi: "arm64-v8a",
        hex: "fe 0f 1c f8 f8 5f 01 a9 f6 57 02 a9 f4 4f 03 a9 ?? ?? ?? ?? 68 1a 40 f9 15 e9 40 f9 b5 00 00 b4 b6 46 40 f9 16 02 00 b4 c8 02 40 f9 ?? ?? ?? ?? 88 06 40 f9 c9 05 80 52 e9 23 00 39 08 19 40 f9",
        checked_on: &[
            "3.27.0", "3.27.1", "3.27.2", "3.27.3", "3.27.4", "3.29.0", "3.29.1", "3.29.2",
            "3.29.3", "3.32.0", "3.32.1", "3.32.2", "3.32.3", "3.32.4", "3.32.5", "3.32.6",
            "3.32.7", "3.32.8", "3.35.0", "3.35.1", "3.35.2", "3.35.3", "3.35.4", "3.35.5",
            "3.35.6", "3.35.7",
        ],
    },
    FlutterPattern {
        abi: "arm64-v8a",
        hex: "fe 0f 1c f8 ?? ?? ?? ?? 13 00 40 f9 f4 03 00 aa 68 1a 40 f9 15 e9 40 f9 b5 00 00 b4 b6 46 40 f9 16 02 00 b4 c8 02 40 f9 ?? ?? ?? ?? 88 06 40 f9 c9 05 80 52 e9 23 00 39 08 19 40 f9 ?? ?? 00 b4",
        checked_on: &[
            "3.38.0", "3.38.1", "3.38.2", "3.38.3", "3.38.4", "3.38.5", "3.38.6", "3.38.7",
            "3.38.8", "3.38.9", "3.38.10", "3.41.0", "3.41.1", "3.41.2", "3.41.3", "3.41.4",
            "3.41.5", "3.41.6", "3.41.7", "3.41.8", "3.41.9", "3.44.0", "3.44.1", "3.44.2",
            "3.44.3", "3.44.4", "3.44.5", "3.44.6", "3.44.7", "3.44.8", "3.44.9",
        ],
    },
    FlutterPattern {
        abi: "arm64-v8a",
        hex: "fe 0f 1c f8 ?? ?? ?? ?? 13 00 40 f9 f4 03 00 aa 68 1a 40 f9 15 e9 40 f9 95 02 00 b4 96 ?? 44 f9 b8 c2 46 39 c8 c2 46 39 1f 01 18 6b e1 00 00 54 e0 03 16 aa",
        checked_on: &[
            "3.47.0", "3.47.1", "3.47.2", "3.47.3", "3.47.4", "3.47.5", "3.47.6", "3.47.7",
            "3.47.8", "3.47.9",
        ],
    },
    FlutterPattern {
        abi: "arm64-v8a",
        hex: "3f 23 03 d5 fe 0f 1c f8 ?? ?? ?? ?? 13 00 40 f9 f4 03 00 aa 68 1a 40 f9 15 e9 40 f9 b5 02 00 b4 96 1e 44 f9 b8 c2 46 39 c8 c2 46 39 1f 01 18 6b 01 01 00 54 e0 03 16 aa ?? ?? ?? ?? f7 03 00 2a",
        checked_on: &["3.50.0", "3.50.1", "3.50.2", "3.50.3", "3.50.4"],
    },
    FlutterPattern {
        abi: "x86_64",
        hex: "55 41 57 41 56 41 55 41 54 53 50 49 89 fe 48 8b 1f 48 8b 43 30 4c 8b b8 d0 01 00 00 4d 85 ff 74 ?? 4d 8b ?? ?? ?? 00 00",
        checked_on: &[
            "3.27.0", "3.27.1", "3.27.2", "3.27.3", "3.27.4", "3.29.0", "3.29.1", "3.29.2",
            "3.29.3", "3.32.0", "3.32.1", "3.32.2", "3.32.3", "3.32.4", "3.32.5", "3.32.6",
            "3.32.7", "3.32.8", "3.35.0", "3.35.1", "3.35.2", "3.35.3", "3.35.4", "3.35.5",
            "3.35.6", "3.35.7", "3.38.0", "3.38.1", "3.38.2", "3.38.3", "3.38.4", "3.38.5",
            "3.38.6", "3.38.7", "3.38.8", "3.38.9", "3.38.10", "3.41.0", "3.41.1", "3.41.2",
            "3.41.3", "3.41.4", "3.41.5", "3.41.6", "3.41.7", "3.41.8", "3.41.9", "3.44.0",
            "3.44.1", "3.44.2", "3.44.3", "3.44.4", "3.44.5", "3.44.6", "3.44.7", "3.44.8",
            "3.44.9", "3.47.0", "3.47.1", "3.47.2", "3.47.3", "3.47.4", "3.47.5", "3.47.6",
            "3.47.7", "3.47.8", "3.47.9", "3.50.0", "3.50.1", "3.50.2", "3.50.3", "3.50.4",
        ],
    },
];

/// A release's number as `(major, minor, patch)`, or `None`.
pub(crate) fn version_key(v: &str) -> Option<(u32, u32, u32)> {
    let mut parts = v.split('.').map(|p| {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            None
        } else {
            p.parse::<u32>().ok()
        }
    });
    let key = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(key)
}

/// The first and last release any pattern was checked on.
pub fn checked_range() -> (&'static str, &'static str) {
    let all = || {
        FLUTTER_PATTERNS
            .iter()
            .flat_map(|p| p.checked_on.iter().copied())
    };
    let first = all().min_by_key(|v| version_key(v)).unwrap_or("");
    let last = all().max_by_key(|v| version_key(v)).unwrap_or("");
    (first, last)
}

/// [`NOT_SUPPORTED`] with [`checked_range`] filled in.
pub fn not_supported() -> String {
    let (first, last) = checked_range();
    NOT_SUPPORTED
        .replace("{first}", first)
        .replace("{last}", last)
}

/// The report's entry for the replaced function, naming the releases its
/// pattern was checked on.
pub(crate) fn hooked_entry(first: &str, last: &str) -> String {
    format!("libflutter.so ssl_verify_peer_cert (checked on {first}–{last})")
}

/// `hex` as bytes and wildcards, or `None` when it isn't the pattern form
/// (empty, a token that isn't two hex digits or `??`, doubled spaces).
pub(crate) fn parse_hex(hex: &str) -> Option<Vec<Option<u8>>> {
    if hex.is_empty() {
        return None;
    }
    hex.split(' ')
        .map(|tok| match tok {
            "??" => Some(None),
            _ if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_hexdigit()) => {
                u8::from_str_radix(tok, 16).ok().map(Some)
            }
            _ => None,
        })
        .collect()
}

/// Every offset in `hay` where `p` matches (overlapping ones too), as
/// Frida's scan finds them. A pattern that doesn't parse matches nothing.
pub fn pattern_matches(hay: &[u8], p: &FlutterPattern) -> Vec<usize> {
    let Some(pat) = parse_hex(p.hex) else {
        return Vec::new();
    };
    if pat.is_empty() || pat.len() > hay.len() {
        return Vec::new();
    }
    hay.windows(pat.len())
        .enumerate()
        .filter(|(_, w)| w.iter().zip(&pat).all(|(b, t)| t.is_none_or(|t| t == *b)))
        .map(|(i, _)| i)
        .collect()
}

/// The generated `/bypass/flutter_patterns.js`: the table and the two
/// messages, each a JSON literal (never spliced in as code).
pub(crate) fn patterns_js() -> String {
    let rows: Vec<serde_json::Value> = FLUTTER_PATTERNS
        .iter()
        .map(|p| {
            let first = p.checked_on.first().copied().unwrap_or("");
            let last = p.checked_on.last().copied().unwrap_or("");
            serde_json::json!({
                "abi": p.abi,
                "hex": p.hex,
                "first": first,
                "last": last,
                "hooked": hooked_entry(first, last),
            })
        })
        .collect();
    let json = |v: serde_json::Value| serde_json::to_string(&v).unwrap_or_else(|_| "null".into());
    format!(
        "// Generated by the app from FLUTTER_PATTERNS (flutter_patterns.rs).\n\
         export const PATTERNS = {};\n\
         export const NOT_SUPPORTED = {};\n\
         export const NOT_RECOGNISED = {};\n",
        json(serde_json::Value::Array(rows)),
        json(serde_json::Value::String(not_supported())),
        json(serde_json::Value::String(NOT_RECOGNISED.to_owned())),
    )
}

#[cfg(test)]
#[path = "flutter_patterns_tests.rs"]
mod tests;
