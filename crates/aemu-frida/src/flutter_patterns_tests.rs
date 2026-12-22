// Tests index the fixed, non-empty table and their own buffers.
#![allow(clippy::indexing_slicing)]

use super::*;

/// The fewest fixed (non-wildcard) bytes a pattern holds.
const MIN_FIXED_BYTES: usize = 32;

/// Writes `p` into `hay` at `at`, a wildcard as 0xA5.
fn plant(hay: &mut [u8], at: usize, p: &FlutterPattern) {
    for (i, t) in tokens(p.hex).into_iter().enumerate() {
        if let Some(slot) = hay.get_mut(at + i) {
            *slot = t.unwrap_or(0xA5);
        }
    }
}

fn tokens(hex: &str) -> Vec<Option<u8>> {
    parse_hex(hex).unwrap_or_default()
}

#[test]
fn exactly_one_match_required() {
    let p = &FLUTTER_PATTERNS[0];
    let mut hay = vec![0u8; 4096];
    plant(&mut hay, 100, p);
    assert_eq!(pattern_matches(&hay, p), vec![100]);
    plant(&mut hay, 2000, p);
    assert_eq!(pattern_matches(&hay, p).len(), 2); // the JS then reports NOT_RECOGNISED with n = 2
}

#[test]
fn every_pattern_names_its_versions_and_both_abis_covered() {
    assert!(FLUTTER_PATTERNS.iter().all(|p| !p.checked_on.is_empty()));
    for abi in ["arm64-v8a", "x86_64"] {
        assert!(FLUTTER_PATTERNS.iter().any(|p| p.abi == abi));
    }
}

#[test]
fn patterns_are_well_formed() {
    for p in FLUTTER_PATTERNS {
        assert!(FLUTTER_ABIS.contains(&p.abi), "{}", p.abi);
        let t = tokens(p.hex);
        assert!(!t.is_empty(), "{}", p.hex);
        // A pattern starts and ends on a fixed byte, and most of it is
        // fixed (never a broad guess).
        assert!(t.first().is_some_and(|b| b.is_some()), "{}", p.hex);
        assert!(t.last().is_some_and(|b| b.is_some()), "{}", p.hex);
        let fixed = t.iter().filter(|b| b.is_some()).count();
        assert!(fixed >= MIN_FIXED_BYTES, "{fixed} in {}", p.hex);
        // Lower-case pairs and `??`, one space apart.
        assert!(
            p.hex.split(' ').all(|tok| tok == "??"
                || (tok.len() == 2 && tok.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))),
            "{}",
            p.hex
        );
        // Versions are stable releases, oldest first, each once.
        let keys: Vec<_> = p.checked_on.iter().map(|v| version_key(v)).collect();
        assert!(keys.iter().all(Option::is_some), "{:?}", p.checked_on);
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "{:?}", p.checked_on);
    }
    // Each ABI's patterns cover disjoint versions.
    for abi in FLUTTER_ABIS {
        let mut seen = std::collections::BTreeSet::new();
        for p in FLUTTER_PATTERNS.iter().filter(|p| p.abi == abi) {
            for v in p.checked_on {
                assert!(seen.insert(*v), "{abi} {v} twice");
            }
        }
    }
}

#[test]
fn both_abis_checked_on_the_same_releases() {
    let of = |abi: &str| -> std::collections::BTreeSet<&str> {
        FLUTTER_PATTERNS
            .iter()
            .filter(|p| p.abi == abi)
            .flat_map(|p| p.checked_on.iter().copied())
            .collect()
    };
    assert_eq!(of("arm64-v8a"), of("x86_64"));
    // The probe's range: the stable releases from 2024-12 to the build.
    assert_eq!(of("x86_64").len(), 72);
    assert!(of("x86_64").contains("3.27.0"));
    assert!(of("x86_64").contains("3.50.4"));
}

#[test]
fn checked_range_spans_every_pattern() {
    assert_eq!(checked_range(), ("3.27.0", "3.50.4"));
    let (first, last) = checked_range();
    for p in FLUTTER_PATTERNS {
        for v in p.checked_on {
            assert!(version_key(first) <= version_key(v));
            assert!(version_key(v) <= version_key(last));
        }
    }
}

#[test]
fn pattern_matches_wildcards_overlaps_and_edges() {
    let p = FlutterPattern {
        abi: "x86_64",
        hex: "aa ?? aa",
        checked_on: &["1.0.0"],
    };
    assert_eq!(
        pattern_matches(&[0xaa, 0x00, 0xaa, 0x01, 0xaa], &p),
        vec![0, 2]
    );
    assert!(pattern_matches(&[], &p).is_empty());
    assert!(pattern_matches(&[0xaa, 0x00], &p).is_empty());
    assert_eq!(pattern_matches(&[0xaa, 0xaa, 0xaa], &p), vec![0]);
    // A pattern that doesn't parse matches nothing.
    let bad = FlutterPattern {
        abi: "x86_64",
        hex: "zz",
        checked_on: &["1.0.0"],
    };
    assert!(pattern_matches(&[0u8; 16], &bad).is_empty());
    assert_eq!(parse_hex("aa  bb"), None);
    assert_eq!(parse_hex(""), None);
    assert_eq!(parse_hex("a"), None);
    assert_eq!(parse_hex("?? aa"), Some(vec![None, Some(0xaa)]));
}

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap_or(0)
    }
}

#[test]
fn flutter_scan_mutations_never_panic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..200 {
        let p = &FLUTTER_PATTERNS[round % FLUTTER_PATTERNS.len()];
        let len = 64 + rng.below(4096);
        let mut hay: Vec<u8> = (0..len).map(|_| (rng.next() & 0xff) as u8).collect();
        let at = rng.below(len - 63);
        plant(&mut hay, at, p);
        assert!(pattern_matches(&hay, p).contains(&at), "round {round}");
        // Every truncation and a flipped byte: no panic, and nothing is
        // found past the cut.
        let cut = rng.below(len);
        let found = pattern_matches(hay.get(..cut).unwrap_or_default(), p);
        assert!(found.iter().all(|&i| i + tokens(p.hex).len() <= cut));
        let flip = rng.below(len);
        if let Some(b) = hay.get_mut(flip) {
            *b ^= 0xff;
        }
        let _ = pattern_matches(&hay, p);
    }
}

#[test]
fn messages_say_what_the_spec_says() {
    assert_eq!(
        NOT_RECOGNISED,
        "Flutter engine not recognised ({n} matches)"
    );
    assert_eq!(
        NOT_SUPPORTED,
        "Flutter engine not supported (checked on {first}–{last})"
    );
    assert_eq!(
        NOTE_FLUTTER_PROXY,
        "Flutter ignores the proxy setting. Turn on 'Send all web traffic through the proxy' for this app to see its traffic."
    );
    assert_eq!(
        not_supported(),
        "Flutter engine not supported (checked on 3.27.0–3.50.4)"
    );
}

#[test]
fn patterns_reach_the_js_as_json_literals() {
    let js = patterns_js();
    // One table and the two messages, each a JSON literal after `=`.
    let table = js
        .lines()
        .find_map(|l| l.strip_prefix("export const PATTERNS = "))
        .and_then(|l| l.strip_suffix(';'))
        .unwrap_or_default();
    let parsed: serde_json::Value = serde_json::from_str(table).unwrap_or_default();
    let rows = parsed.as_array().cloned().unwrap_or_default();
    assert_eq!(rows.len(), FLUTTER_PATTERNS.len());
    for (row, p) in rows.iter().zip(FLUTTER_PATTERNS) {
        assert_eq!(row["abi"], p.abi);
        assert_eq!(row["hex"], p.hex);
        assert_eq!(row["first"], p.checked_on[0]);
        assert_eq!(row["last"], p.checked_on[p.checked_on.len() - 1]);
    }
    let literal = |name: &str| -> String {
        js.lines()
            .find_map(|l| l.strip_prefix(&format!("export const {name} = ")))
            .and_then(|l| l.strip_suffix(';'))
            .and_then(|l| serde_json::from_str::<String>(l).ok())
            .unwrap_or_default()
    };
    assert_eq!(literal("NOT_SUPPORTED"), not_supported());
    assert_eq!(literal("NOT_RECOGNISED"), NOT_RECOGNISED);
    // Nothing but comments and these three exports.
    for l in js.lines() {
        assert!(l.starts_with("//") || l.starts_with("export const "), "{l}");
    }
}

#[test]
fn flutter_report_line_fits_adb() {
    // The longest report the part can send (every entry at its longest),
    // as `common.js` posts it through frida-inject: within 3 584 bytes.
    let hooked = FLUTTER_PATTERNS
        .iter()
        .map(|p| hooked_entry(p.checked_on[0], p.checked_on[p.checked_on.len() - 1]))
        .max_by_key(String::len)
        .unwrap_or_default();
    let worst_missing = [
        not_supported(),
        NOT_RECOGNISED.replace("{n}", &u64::MAX.to_string()),
    ]
    .into_iter()
    .max_by_key(String::len)
    .unwrap_or_default();
    let report = serde_json::json!({
        "type": "send",
        "payload": {
            "aemu": 1,
            "nonce": "0".repeat(64),
            "kind": "hooks",
            "part": "flutter",
            "hooked": [hooked],
            "missing": [worst_missing],
        }
    })
    .to_string();
    assert!(report.len() <= 3_584, "{}", report.len());
}
