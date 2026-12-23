//! Local secret detection: a small set of rules that flag text which looks
//! like a credential (log lines, files read from the device, shell history).
//!
//! Matches are reported as byte ranges, never as text, so a secret is not
//! copied into logs or error messages by accident. Every pattern is valid
//! POSIX ERE so the same rules can run on the device with `grep -E`; the host
//! then re-checks the hits with the regex crate (the exact rule).
//!
//! [`redact_secrets`] uses the same compiled rules (plus a host-only rule for
//! whole PEM private-key blocks) to blank secrets out of the app's log file.

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use std::borrow::Cow;
use std::sync::OnceLock;

/// Text beyond this many bytes is ignored by [`scan`] and [`has_secret`].
pub const SCAN_LIMIT: usize = 4096;
/// At most this many hits are returned by one [`scan`].
const MAX_HITS: usize = 16;
/// Compiled-size limit per regex.
const SIZE_LIMIT: usize = 1 << 20;

/// One detection rule. `pattern` is POSIX ERE.
#[derive(Debug, Clone, Copy)]
pub struct SecretRule {
    pub id: &'static str,
    pub label: &'static str,
    pub pattern: &'static str,
    pub case_insensitive: bool,
}

/// Where a rule matched: a byte range of the scanned text, not the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretHit {
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
}

pub const SECRET_RULES: &[SecretRule] = &[
    SecretRule {
        id: "jwt",
        label: "JSON Web Token",
        pattern: "eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*",
        case_insensitive: false,
    },
    SecretRule {
        id: "bearer",
        label: "Bearer token",
        pattern: "Bearer[ ]+[A-Za-z0-9._~+/=-]{12,}",
        case_insensitive: true,
    },
    SecretRule {
        id: "password",
        label: "Password, key or token assignment",
        pattern: "(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)\\\\?[\"']?[[:space:]]*[:=][[:space:]]*\\\\?[\"']?(\\\\[^[:space:]\"']|[^[:space:]\"',;&\\\\]){6,}",
        case_insensitive: true,
    },
    SecretRule {
        id: "aws-key",
        label: "AWS access key id",
        pattern: "(AKIA|ASIA)[0-9A-Z]{16}",
        case_insensitive: false,
    },
    SecretRule {
        id: "google-key",
        label: "Google API key",
        pattern: "AIza[0-9A-Za-z_-]{35}",
        case_insensitive: false,
    },
    SecretRule {
        id: "github-token",
        label: "GitHub token",
        pattern: "gh[pousr]_[A-Za-z0-9]{36}",
        case_insensitive: false,
    },
    SecretRule {
        id: "private-key",
        label: "Private key block",
        pattern: "-----BEGIN ([A-Z]+ )*PRIVATE KEY( BLOCK)?-----",
        case_insensitive: false,
    },
    SecretRule {
        id: "email",
        label: "Email address",
        pattern: "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}",
        case_insensitive: false,
    },
];

/// Host-only rule for [`redact_secrets`]: a whole PEM private-key block over
/// several lines, up to its END line or, when that is missing (a cut event),
/// to the end of the text. Not POSIX ERE, so it stays out of [`SECRET_RULES`].
const PEM_BLOCK: &str = "(?s)-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----.*?(-----END ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----|\\z)";

/// What [`redact_secrets`] puts in place of a secret.
pub(crate) const REDACTED: &str = "[redacted]";

struct Compiled {
    regexes: Vec<Regex>,
    set: RegexSet,
    pem_block: Regex,
}

// The patterns are constants covered by tests, so a failure here is a bug.
#[allow(clippy::expect_used)]
fn compiled() -> &'static Compiled {
    static C: OnceLock<Compiled> = OnceLock::new();
    C.get_or_init(|| {
        let regexes = SECRET_RULES
            .iter()
            .map(|r| {
                RegexBuilder::new(r.pattern)
                    .case_insensitive(r.case_insensitive)
                    .size_limit(SIZE_LIMIT)
                    .build()
                    .expect("secret rule compiles")
            })
            .collect();
        let set = RegexSetBuilder::new(SECRET_RULES.iter().map(|r| {
            if r.case_insensitive {
                format!("(?i){}", r.pattern)
            } else {
                r.pattern.to_string()
            }
        }))
        .size_limit(SIZE_LIMIT * SECRET_RULES.len())
        .build()
        .expect("secret rule set compiles");
        let pem_block = RegexBuilder::new(PEM_BLOCK)
            .size_limit(SIZE_LIMIT)
            .build()
            .expect("PEM block rule compiles");
        Compiled {
            regexes,
            set,
            pem_block,
        }
    })
}

/// The first [`SCAN_LIMIT`] bytes of `text`, cut at a character boundary.
fn bounded(text: &str) -> &str {
    if text.len() <= SCAN_LIMIT {
        return text;
    }
    let mut end = SCAN_LIMIT;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Every secret-looking range in the first 4 KiB of `text`: sorted by start,
/// not overlapping (hits that overlap are merged into their union and keep the
/// first hit's rule), at most 16.
///
/// Only the first 4 KiB is checked. A hit that the device's `grep` reports
/// beyond that and that this host re-check cannot confirm is "likely" a
/// secret, not a false alarm.
pub fn scan(text: &str) -> Vec<SecretHit> {
    let text = bounded(text);
    let c = compiled();
    let mut all: Vec<SecretHit> = Vec::new();
    for idx in c.set.matches(text).iter() {
        let rule = SECRET_RULES[idx].id;
        for m in c.regexes[idx].find_iter(text).take(MAX_HITS) {
            all.push(SecretHit {
                rule,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    all.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end)));
    let mut out: Vec<SecretHit> = Vec::new();
    for h in all {
        if let Some(last) = out.last_mut().filter(|l| h.start < l.end) {
            last.end = last.end.max(h.end);
            continue;
        }
        out.push(h);
        if out.len() == MAX_HITS {
            break;
        }
    }
    out
}

/// Every secret-looking range in the whole of `text` (no [`SCAN_LIMIT`], no
/// windows, so no match is lost at a window's edge), sorted by start and
/// merged like [`scan`]'s, at most `max_hits` of them. The flag says the cap
/// cut: the ranges kept are then the first ones, in text order, and none
/// starts at or after a match the cap dropped (so no unmarked secret lies
/// between marked ranges). Each rule is
/// one linear pass of the regex engine.
pub fn scan_all(text: &str, max_hits: usize) -> (Vec<SecretHit>, bool) {
    let c = compiled();
    let mut all: Vec<SecretHit> = Vec::new();
    let mut cut = false;
    // Where the first match a capped rule dropped may start: the end of its
    // last kept one (a rule's matches don't overlap).
    let mut dropped_from = usize::MAX;
    for idx in c.set.matches(text).iter() {
        let (Some(rule), Some(re)) = (SECRET_RULES.get(idx), c.regexes.get(idx)) else {
            continue;
        };
        let before = all.len();
        all.extend(re.find_iter(text).take(max_hits + 1).map(|m| SecretHit {
            rule: rule.id,
            start: m.start(),
            end: m.end(),
        }));
        if all.len() - before > max_hits {
            cut = true;
            if let Some(last) = all.last() {
                dropped_from = dropped_from.min(last.end);
            }
        }
    }
    all.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end)));
    let mut out: Vec<SecretHit> = Vec::new();
    for h in all {
        // Past a capped rule's dropped matches nothing more is marked: the
        // other rules' ranges there would leave those matches unmarked
        // between marked ones (their own ranges may merge into fewer slots).
        if h.start >= dropped_from {
            break;
        }
        if let Some(last) = out.last_mut().filter(|l| h.start < l.end) {
            last.end = last.end.max(h.end);
            continue;
        }
        if out.len() == max_hits {
            cut = true;
            break;
        }
        out.push(h);
    }
    (out, cut)
}

/// The id of every rule that matches anywhere in `text`, each once, in
/// rule order. Unlike [`scan`] there is no length or hit cap: one pass of
/// the compiled rule set, linear in the length of `text`.
pub fn rule_ids_in(text: &str) -> Vec<&'static str> {
    compiled()
        .set
        .matches(text)
        .iter()
        .filter_map(|i| SECRET_RULES.get(i).map(|r| r.id))
        .collect()
}

/// Cheap check: does any rule match the first 4 KiB of `text`? (See [`scan`]
/// for what lies beyond that.)
pub fn has_secret(text: &str) -> bool {
    compiled().set.is_match(bounded(text))
}

/// Every secret in `text`, replaced by `[redacted]`: all matches of the
/// rules over the whole text (no [`SCAN_LIMIT`], no hit cap), plus whole PEM
/// private-key blocks over several lines (a host-only rule). Text without
/// hits comes back borrowed.
pub fn redact_secrets(text: &str) -> Cow<'_, str> {
    let ranges = redaction_ranges(text);
    if ranges.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (start, end) in ranges {
        out.push_str(&text[done..start]);
        out.push_str(REDACTED);
        done = end;
    }
    out.push_str(&text[done..]);
    Cow::Owned(out)
}

/// What [`redact_secrets`] replaces: byte ranges in order, overlapping
/// matches merged (touching ones stay apart), each replaced by [`REDACTED`].
pub(crate) fn redaction_ranges(text: &str) -> Vec<(usize, usize)> {
    let c = compiled();
    let mut found: Vec<(usize, usize)> = c
        .pem_block
        .find_iter(text)
        .map(|m| (m.start(), m.end()))
        .collect();
    for idx in c.set.matches(text).iter() {
        found.extend(c.regexes[idx].find_iter(text).map(|m| (m.start(), m.end())));
    }
    found.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in found {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Arguments for a device `grep -E`: `-i` once, then `-e <pattern>` per rule.
/// The device only pre-filters; the host re-checks with [`scan`]. Callers
/// must `device_quote` every argument and put `--` before the paths.
pub fn grep_args() -> Vec<String> {
    let mut args = vec!["-i".to_string()];
    for r in SECRET_RULES {
        args.push("-e".to_string());
        args.push(r.pattern.to_string());
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn rules_of(text: &str) -> Vec<&'static str> {
        scan(text).iter().map(|h| h.rule).collect()
    }

    #[test]
    fn redaction_ranges_are_sorted_merged_and_keep_touching_apart() {
        assert!(redaction_ranges("nothing here").is_empty());
        // A key inside a longer PEM block merges into the block.
        let pem = "-----BEGIN PRIVATE KEY-----\nAKIAABCDEFGHIJKLMNOP\n-----END PRIVATE KEY-----"; // secret-scan:allow
        assert_eq!(redaction_ranges(pem), vec![(0, pem.len())]);
        // Two separate keys stay two ranges, in order.
        let two = "AKIAABCDEFGHIJKLMNOP x AKIAQRSTUVWXYZABCDEF"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let ranges = redaction_ranges(two);
        assert_eq!(ranges.len(), 2);
        assert!(ranges[0].1 <= ranges[1].0);
        // Touching ranges are not joined.
        let touching = "AKIAABCDEFGHIJKLMNOPAKIAQRSTUVWXYZABCDEF"; // secret-scan:allow
        for w in redaction_ranges(touching).windows(2) {
            assert!(w[0].1 <= w[1].0);
        }
    }

    #[test]
    fn scan_all_covers_the_whole_text_with_one_total_cap() {
        let tokens: String = (0..40).map(|i| format!("ghp_{i:036} ")).collect(); // secret-scan:allow
        let (hits, cut) = scan_all(&tokens, 1000);
        assert_eq!(hits.len(), 40);
        assert!(!cut);
        let far = format!("{}AKIAABCDEFGHIJKLMNOP", "x ".repeat(100_000)); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let (hits, _) = scan_all(&far, 10);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].start, 200_000);
        let (hits, cut) = scan_all(&tokens, 5);
        assert!(cut);
        assert_eq!(hits.len(), 5);
        assert!(hits.windows(2).all(|w| w[0].end <= w[1].start));
        assert_eq!(hits[0].start, 0);
    }

    /// A rule past the cap whose kept matches were merged into fewer ranges
    /// (another rule's range covers several): no range after one of its
    /// dropped matches is marked, so no secret is left unmarked between
    /// marked ones.
    #[test]
    fn scan_all_marks_nothing_past_a_capped_rule_s_dropped_match() {
        let key = |c: char| format!("AKIA{}", c.to_string().repeat(16)); // secret-scan:allow
        // One `password` range over four AWS keys, then three more keys,
        // then an email address (another rule, after the dropped keys).
        let text = format!(
            "token={}-{}-{}-{} {} {} {} someone@example.com",
            key('A'),
            key('B'),
            key('C'),
            key('D'),
            key('E'),
            key('F'),
            key('G')
        );
        let (hits, cut) = scan_all(&text, 4);
        assert!(cut);
        let f = text.find(&key('F')).unwrap();
        assert!(
            hits.iter().all(|h| h.end <= f),
            "a range after the unmarked key F: {hits:?}"
        );
        let e = text.find(&key('E')).unwrap();
        assert!(hits.iter().any(|h| h.start == e), "{hits:?}");
    }

    #[test]
    fn jwt_is_found() {
        let t = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token
        assert!(rules_of(t).contains(&"jwt"));
    }

    #[test]
    fn bearer_header_is_found() {
        let t = "Authorization: Bearer abcdef0123456789"; // secret-scan:allow
        assert_eq!(rules_of(t), vec!["bearer"]);
        assert!(has_secret("authorization: bearer abcdef0123456789")); // secret-scan:allow
    }

    #[test]
    fn password_assignment_is_found() {
        assert_eq!(rules_of("password=hunter2"), vec!["password"]); // secret-scan:allow
        assert_eq!(rules_of(r#""api_key": "abc123abc123""#), vec!["password"]); // secret-scan:allow
    }

    #[test]
    fn aws_and_google_keys_are_found() {
        assert_eq!(rules_of("id AKIAABCDEFGHIJKLMNOP"), vec!["aws-key"]); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        let g = format!("k AIza{}", "a".repeat(35)); // secret-scan:allow
        assert_eq!(rules_of(&g), vec!["google-key"]);
    }

    #[test]
    fn github_tokens_are_found() {
        for prefix in ["ghp", "gho", "ghu", "ghs", "ghr"] {
            let t = format!("x {prefix}_{}", "aB3".repeat(12)); // secret-scan:allow
            assert_eq!(rules_of(&t), vec!["github-token"], "{prefix}");
        }
        assert!(rules_of(&format!("ghp_{}", "a".repeat(35))).is_empty());
        assert!(rules_of(&format!("GHP_{}", "a".repeat(36))).is_empty());
    }

    #[test]
    fn private_key_header_is_found() {
        assert_eq!(
            rules_of("-----BEGIN RSA PRIVATE KEY-----"), // secret-scan:allow
            vec!["private-key"]
        );
        assert!(has_secret("-----BEGIN PRIVATE KEY-----")); // secret-scan:allow
    }

    #[test]
    fn email_is_found() {
        assert_eq!(rules_of("mail jane.doe@example.com now"), vec!["email"]);
    }

    #[test]
    fn overlapping_hits_merge_into_their_union() {
        // The bearer rule ends before the email rule does; both start inside each other.
        let t = "Bearer abcdef0123456789@example.com tail"; // secret-scan:allow
        let hits = scan(t);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "bearer");
        assert_eq!(
            &t[hits[0].start..hits[0].end],
            "Bearer abcdef0123456789@example.com"
        ); // secret-scan:allow
    }

    #[test]
    fn more_key_kinds_are_found() {
        assert_eq!(rules_of("id ASIAABCDEFGHIJKLMNOP"), vec!["aws-key"]); // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
        assert_eq!(
            rules_of("-----BEGIN PGP PRIVATE KEY BLOCK-----"), // secret-scan:allow nosemgrep: generic.secrets.security.detected-pgp-private-key-block.detected-pgp-private-key-block
            vec!["private-key"]
        );
        assert_eq!(
            rules_of("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0."), // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token -- fake test value
            vec!["jwt"]
        ); // secret-scan:allow
    }

    #[test]
    fn a_path_in_pwd_is_not_a_secret() {
        assert!(!has_secret("PWD=/data/local/tmp"));
        assert!(!has_secret("pwd: /storage/emulated/0"));
    }

    #[test]
    fn plain_log_text_has_no_hits() {
        let t = "Start proc 4021:com.example.notes/u0a190";
        assert!(scan(t).is_empty());
        assert!(!has_secret(t));
    }

    #[test]
    fn matches_report_ranges_not_text() {
        let t = "x password=hunter2 y"; // secret-scan:allow
        let hits = scan(t);
        assert_eq!(hits.len(), 1);
        assert_eq!(&t[hits[0].start..hits[0].end], "password=hunter2"); // secret-scan:allow
    }

    #[test]
    fn hits_are_sorted_non_overlapping_and_capped() {
        let t = "a@example.com ".repeat(100);
        let hits = scan(&t);
        assert_eq!(hits.len(), MAX_HITS);
        assert!(hits.windows(2).all(|w| w[0].end <= w[1].start));
    }

    #[test]
    fn key_after_many_emails_is_still_found() {
        // More than MAX_HITS earlier hits in one window, and a key far
        // beyond the first 4 KiB: every rule present is named once.
        let t = format!(
            "{}{} key AKIAQWERTYUIOPASDFGH token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln", // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value, generic.secrets.security.detected-jwt-token.detected-jwt-token
            "a@example.com ".repeat(40),
            "x".repeat(20_000)
        );
        let mut ids = rule_ids_in(&t);
        ids.sort_unstable();
        assert_eq!(ids, ["aws-key", "email", "jwt", "password"]);
        assert!(rule_ids_in("plain text").is_empty());
        let big = "a@a".repeat(1 << 19);
        has_secret("");
        let t0 = Instant::now();
        assert!(rule_ids_in(&big).is_empty());
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn long_line_is_bounded() {
        let t = "a".repeat(1 << 20);
        has_secret(""); // compile the rules before timing
        let t0 = Instant::now();
        assert!(scan(&t).is_empty());
        assert!(!has_secret(&t));
        assert!(t0.elapsed() < Duration::from_millis(100));
        // A secret past the limit is ignored; multibyte text is cut safely.
        let late = format!("{}password=hunter2", "é".repeat(3000)); // secret-scan:allow
        assert!(!has_secret(&late));
    }

    /// A fake 3-line PKCS#8 key body (not a real key).
    const FAKE_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\nZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFrZWZha2VmYWtlZmFr\nbm90LWEta2V5\n-----END PRIVATE KEY-----"; // secret-scan:allow

    #[test]
    fn pem_block_is_redacted_whole() {
        let t = format!("before\n{FAKE_PEM}\nafter");
        assert_eq!(redact_secrets(&t), "before\n[redacted]\nafter");
    }

    #[test]
    fn pem_block_without_end_is_redacted_to_the_end() {
        let t = "x -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIGZha2VmYWtl\nbm90LWEta2V5"; // secret-scan:allow
        assert_eq!(redact_secrets(t), "x [redacted]");
    }

    #[test]
    fn secret_past_4_kib_is_redacted() {
        let t = format!("{} Bearer abcdef0123456789 tail", "a ".repeat(5 * 1024)); // secret-scan:allow
        assert!(t.find("Bearer").unwrap() >= 10 * 1024);
        let r = redact_secrets(&t);
        assert!(!r.contains("abcdef0123456789"));
        assert!(r.ends_with(" [redacted] tail"));
    }

    #[test]
    fn every_hit_is_redacted_beyond_the_scan_cap() {
        let t = "mail a@example.com ".repeat(100);
        let r = redact_secrets(&t);
        assert!(!r.contains("@example.com"));
        assert_eq!(r.matches("[redacted]").count(), 100);
    }

    #[test]
    fn clean_lines_are_untouched() {
        let t = "2026-12-16T10:00:00Z  INFO aemu_core: device started serial=emulator-5554";
        assert!(matches!(redact_secrets(t), Cow::Borrowed(s) if s == t));
    }

    #[test]
    fn redaction_is_linear() {
        has_secret(""); // compile the rules before timing
        let mut t = String::new();
        while t.len() < 64 * 1024 {
            t.push_str("Bearer a@b.co -----BEGIN PRIVATE KEY----- eyJx.eyJ password= "); // secret-scan:allow
        }
        let plain = "a@".repeat(32 * 1024);
        // Many near misses with one real hit at the end.
        let near = format!("{}x@y.co", "a.b@c-".repeat(10 * 1024));
        let t0 = Instant::now();
        assert!(redact_secrets(&t).contains("[redacted]"));
        assert!(matches!(redact_secrets(&plain), Cow::Borrowed(_)));
        assert!(redact_secrets(&near).ends_with("[redacted]"));
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "{:?}",
            t0.elapsed()
        );
    }

    /// Key-value forms as they appear in `Debug` output and escaped JSON.
    const ESCAPED_ASSIGNMENTS: [&str; 5] = [
        r#"{\"password\":\"hunter22\"}"#,  // secret-scan:allow
        r#"password=\"hunter22\""#,        // secret-scan:allow
        r#"token=\"hunter22\""#,           // secret-scan:allow
        "api_key: 'hunter22'",             // secret-scan:allow
        r#"\"api_key\": \"hunter22\", x"#, // secret-scan:allow
    ];

    #[test]
    fn escaped_quote_assignments_are_found() {
        for t in ESCAPED_ASSIGNMENTS {
            assert_eq!(rules_of(t), vec!["password"], "{t}");
            let r = redact_secrets(t);
            assert!(!r.contains("hunter22"), "{r}");
            assert!(r.contains("[redacted]"), "{r}");
        }
        // The value stops at an escaped closing quote.
        assert_eq!(
            redact_secrets(r#"password=\"hunter22\" x"#),
            r#"[redacted]\" x"#
        ); // secret-scan:allow
    }

    /// Values holding an inner escape, which must stay inside the value.
    const INNER_ESCAPES: [&str; 3] = [
        r#"password=ab\/cdefgh"#,          // secret-scan:allow
        r#"\"token\":\"ab\\\\cdefghij\""#, // secret-scan:allow
        r#"secret=abcdef\nxyz"#,           // secret-scan:allow
    ];

    #[test]
    fn inner_escapes_stay_inside_the_value() {
        for t in INNER_ESCAPES {
            assert_eq!(rules_of(t), vec!["password"], "{t}");
            let r = redact_secrets(t);
            for part in ["cdefgh", "xyz"] {
                assert!(!r.contains(part), "{t} -> {r}");
            }
        }
        assert_eq!(
            redact_secrets(r#"token=\"ab\\cdefgh\" x"#),
            r#"[redacted]\" x"#
        ); // secret-scan:allow
    }

    #[test]
    fn pem_block_kinds_are_redacted() {
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"; // secret-scan:allow
        for (kind, nl) in [
            ("ENCRYPTED PRIVATE KEY", "\n"),
            ("OPENSSH PRIVATE KEY", "\n"),
            ("PGP PRIVATE KEY BLOCK", "\n"),
            ("RSA PRIVATE KEY", "\r\n"),
            ("EC PRIVATE KEY", "\\n"), // a key inside a `Debug` string
        ] {
            let t = format!(
                "a -----BEGIN {kind}-----{nl}{body}{nl}{body}{nl}-----END {kind}-----{nl} z" // secret-scan:allow
            );
            let r = redact_secrets(&t);
            assert!(!r.contains(body), "{kind}: {r}");
            assert!(!r.contains("PRIVATE"), "{kind}: {r}");
            assert_eq!(r, format!("a [redacted]{nl} z"), "{kind}");
        }
    }

    #[test]
    fn pem_rule_is_not_in_secret_rules() {
        assert_eq!(SECRET_RULES.len(), 8);
        assert!(SECRET_RULES.iter().all(|r| !r.pattern.contains("END")));
        assert!(SECRET_RULES.iter().all(|r| r.pattern != PEM_BLOCK));
        let args = grep_args();
        assert_eq!(args.len(), 1 + 2 * SECRET_RULES.len());
        assert!(args.iter().all(|a| !a.contains("END")));
    }

    #[test]
    fn every_pattern_is_ere_compatible() {
        for r in SECRET_RULES {
            for bad in ["\\d", "\\s", "\\w", "\\b", "(?", "*?", "+?"] {
                assert!(!r.pattern.contains(bad), "{} uses {bad}", r.id);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rules_agree_with_grep_e() {
        let lines = [
            "Start proc 4021:com.example.notes/u0a190",
            "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", // secret-scan:allow nosemgrep: generic.secrets.security.detected-jwt-token.detected-jwt-token
            "Authorization: Bearer abcdef0123456789",                      // secret-scan:allow
            "password=hunter2",                                            // secret-scan:allow
            r#"{"api_key": "abc123abc123"}"#,                              // secret-scan:allow
            "token=null",
            "id AKIAABCDEFGHIJKLMNOP", // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
            "-----BEGIN RSA PRIVATE KEY-----", // secret-scan:allow
            "mail jane.doe@example.com now",
            "key ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ", // secret-scan:allow
            "just some text with an @ sign",
            "PASSWORD: Swordfish99", // secret-scan:allow
            ESCAPED_ASSIGNMENTS[0],
            ESCAPED_ASSIGNMENTS[1],
            ESCAPED_ASSIGNMENTS[2],
            ESCAPED_ASSIGNMENTS[3],
            ESCAPED_ASSIGNMENTS[4],
            r#"note=\"hello world\""#,
            INNER_ESCAPES[0],
            INNER_ESCAPES[1],
            INNER_ESCAPES[2],
        ];
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lines.txt");
        std::fs::write(&file, lines.join("\n") + "\n").unwrap();
        let out = std::process::Command::new("grep")
            .arg("-E")
            .arg("-n")
            .args(grep_args())
            .arg(&file)
            .output()
            .unwrap();
        let grep_lines: Vec<usize> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| l.split(':').next()?.parse().ok())
            .collect();
        let ours: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| has_secret(l))
            .map(|(i, _)| i + 1)
            .collect();
        assert_eq!(grep_lines, ours);
        assert!(!ours.is_empty());
    }
}
