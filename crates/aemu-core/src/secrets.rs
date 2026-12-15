//! Local secret detection: a small set of rules that flag text which looks
//! like a credential (log lines, files read from the device, shell history).
//!
//! Matches are reported as byte ranges, never as text, so a secret is not
//! copied into logs or error messages by accident. Every pattern is valid
//! POSIX ERE so the same rules can run on the device with `grep -E`; the host
//! then re-checks the hits with the regex crate (the exact rule).

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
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
        pattern: "(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)[\"']?[[:space:]]*[:=][[:space:]]*[\"']?[^[:space:]\"',;&]{6,}",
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

struct Compiled {
    regexes: Vec<Regex>,
    set: RegexSet,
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
        Compiled { regexes, set }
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

/// Cheap check: does any rule match the first 4 KiB of `text`? (See [`scan`]
/// for what lies beyond that.)
pub fn has_secret(text: &str) -> bool {
    compiled().set.is_match(bounded(text))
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
    fn jwt_is_found() {
        let t = "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end"; // secret-scan:allow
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
        assert_eq!(rules_of("id AKIAABCDEFGHIJKLMNOP"), vec!["aws-key"]); // secret-scan:allow
        let g = format!("k AIza{}", "a".repeat(35)); // secret-scan:allow
        assert_eq!(rules_of(&g), vec!["google-key"]);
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
        assert_eq!(rules_of("id ASIAABCDEFGHIJKLMNOP"), vec!["aws-key"]); // secret-scan:allow
        assert_eq!(
            rules_of("-----BEGIN PGP PRIVATE KEY BLOCK-----"), // secret-scan:allow
            vec!["private-key"]
        );
        assert_eq!(
            rules_of("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0."),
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
            "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl", // secret-scan:allow
            "Authorization: Bearer abcdef0123456789",                      // secret-scan:allow
            "password=hunter2",                                            // secret-scan:allow
            r#"{"api_key": "abc123abc123"}"#,                              // secret-scan:allow
            "token=null",
            "id AKIAABCDEFGHIJKLMNOP",         // secret-scan:allow
            "-----BEGIN RSA PRIVATE KEY-----", // secret-scan:allow
            "mail jane.doe@example.com now",
            "just some text with an @ sign",
            "PASSWORD: Swordfish99", // secret-scan:allow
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
