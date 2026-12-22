//! App Links verification state (F17, spec D17.2): the device commands
//! `pm get-app-links <pkg>` and `pm verify-app-links --re-verify <pkg>`
//! (Android 12 and later), and a bounded parser of the first one's output.
//!
//! The output is hostile device text: only `  <domain>: <state>` lines under
//! "Domain verification state:" are read, at most [`MAX_APP_LINK_LINES`]
//! lines of at most [`MAX_APP_LINK_LINE`] bytes, at most
//! [`MAX_APP_LINK_DOMAINS`] domains, each domain checked against a strict
//! character set and an unknown state kept as plain, capped text.

use crate::{sanitize_line, valid_package_name};

/// Lines of `pm get-app-links` output read; the rest is ignored.
pub const MAX_APP_LINK_LINES: usize = 20_000;
/// A longer line is skipped.
pub const MAX_APP_LINK_LINE: usize = 1024;
/// Domains kept.
pub const MAX_APP_LINK_DOMAINS: usize = 1_000;
/// Bytes of an unknown state kept (after making it plain).
pub const MAX_UNKNOWN_STATE: usize = 64;
/// The first state number a verifier agent defines
/// (`DomainVerificationState.STATE_FIRST_VERIFIER_DEFINED`).
pub const FIRST_VERIFIER_CODE: u32 = 1024;

/// The header the states follow.
const HEADER: &str = "Domain verification state:";

/// One domain's verification state as `pm get-app-links` prints it
/// (`DomainVerificationState.stateToDebugString`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppLinkState {
    /// `none`: nothing recorded yet.
    None,
    /// `verified`.
    Verified,
    /// `approved`: forced on (by a command).
    Approved,
    /// `denied`: forced off (by a command).
    Denied,
    /// `migrated`: carried over from the verifier before Android 12.
    Migrated,
    /// `restored`: from a backup.
    Restored,
    /// `legacy_failure`: the verifier before Android 12 failed it.
    LegacyFailure,
    /// `system_configured`: allowed by the device's configuration.
    SystemConfigured,
    /// A number of at least [`FIRST_VERIFIER_CODE`]: the verifier agent's
    /// own result.
    Code(u32),
    /// Anything else, as plain text of at most [`MAX_UNKNOWN_STATE`] bytes.
    Unknown(String),
}

impl AppLinkState {
    /// Reads one state word.
    fn parse(word: &str) -> AppLinkState {
        match word {
            "none" => AppLinkState::None,
            "verified" => AppLinkState::Verified,
            "approved" => AppLinkState::Approved,
            "denied" => AppLinkState::Denied,
            "migrated" => AppLinkState::Migrated,
            "restored" => AppLinkState::Restored,
            "legacy_failure" => AppLinkState::LegacyFailure,
            "system_configured" => AppLinkState::SystemConfigured,
            w => match w.parse::<u32>() {
                Ok(n) if n >= FIRST_VERIFIER_CODE && w.bytes().all(|b| b.is_ascii_digit()) => {
                    AppLinkState::Code(n)
                }
                _ => {
                    let mut plain = sanitize_line(w, false);
                    let mut end = plain.len().min(MAX_UNKNOWN_STATE);
                    while !plain.is_char_boundary(end) {
                        end -= 1;
                    }
                    plain.truncate(end);
                    AppLinkState::Unknown(plain)
                }
            },
        }
    }

    /// The state's short name, as the device prints it (an unknown one as
    /// read, plain).
    pub fn label(&self) -> String {
        match self {
            AppLinkState::None => "none".to_owned(),
            AppLinkState::Verified => "verified".to_owned(),
            AppLinkState::Approved => "approved".to_owned(),
            AppLinkState::Denied => "denied".to_owned(),
            AppLinkState::Migrated => "migrated".to_owned(),
            AppLinkState::Restored => "restored".to_owned(),
            AppLinkState::LegacyFailure => "legacy_failure".to_owned(),
            AppLinkState::SystemConfigured => "system_configured".to_owned(),
            AppLinkState::Code(n) => n.to_string(),
            AppLinkState::Unknown(s) => s.clone(),
        }
    }

    /// Whether links to the domain open in the app without asking.
    pub fn opens_in_app(&self) -> bool {
        matches!(
            self,
            AppLinkState::Verified
                | AppLinkState::Approved
                | AppLinkState::Migrated
                | AppLinkState::Restored
                | AppLinkState::SystemConfigured
        )
    }

    /// What the state means, in our words.
    pub fn explain(&self) -> String {
        match self {
            AppLinkState::None => {
                "Not checked yet: the device has no result for this domain.".to_owned()
            }
            AppLinkState::Verified => {
                "Verified: the domain's assetlinks.json names this app, so its links open in it."
                    .to_owned()
            }
            AppLinkState::Approved => {
                "Allowed by a command, without checking the domain.".to_owned()
            }
            AppLinkState::Denied => {
                "Refused by a command: links to it don't open the app.".to_owned()
            }
            AppLinkState::Migrated => {
                "Carried over from the check before Android 12; counts as verified.".to_owned()
            }
            AppLinkState::Restored => "Restored from a backup; counts as verified.".to_owned(),
            AppLinkState::LegacyFailure => {
                "Failed under the check before Android 12; not verified.".to_owned()
            }
            AppLinkState::SystemConfigured => {
                "Allowed by the device's own configuration.".to_owned()
            }
            AppLinkState::Code(n) => format!(
                "Result {n} of the device's verifier (an error or its own state); not verified."
            ),
            AppLinkState::Unknown(_) => {
                "A state this version of the app doesn't know; read it as not verified.".to_owned()
            }
        }
    }
}

/// The device command that reads `pkg`'s App Links states; `None` for a
/// name that isn't a package name.
pub fn get_app_links_argv(pkg: &str) -> Option<Vec<String>> {
    valid_package_name(pkg).then(|| words(&["pm", "get-app-links", pkg]))
}

/// The device command that asks the device to verify `pkg`'s domains
/// again; `None` for a name that isn't a package name.
pub fn reverify_argv(pkg: &str) -> Option<Vec<String>> {
    valid_package_name(pkg).then(|| words(&["pm", "verify-app-links", "--re-verify", pkg]))
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| (*s).to_owned()).collect()
}

/// A domain as the device prints it: 1 to 253 bytes of letters, digits,
/// `.`, `-`, `_` and `*` (a wildcard).
fn valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'*'))
}

/// Leading spaces and tabs.
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches([' ', '\t']).len()
}

/// Whether `out` has a "Domain verification state:" header in the lines
/// [`parse_app_links`] reads.
pub fn has_app_links_header(out: &str) -> bool {
    out.lines()
        .take(MAX_APP_LINK_LINES)
        .any(|l| l.len() <= MAX_APP_LINK_LINE && l.trim() == HEADER)
}

/// The `(domain, state)` pairs of `pm get-app-links` output, in order: the
/// `<domain>: <state>` lines indented under each "Domain verification
/// state:" header (a line indented no deeper ends the block). Other lines
/// are ignored. Bounded: see the module docs.
pub fn parse_app_links(out: &str) -> Vec<(String, AppLinkState)> {
    let mut found = Vec::new();
    // The header's indent while inside a block.
    let mut block: Option<usize> = None;
    for line in out.lines().take(MAX_APP_LINK_LINES) {
        if line.len() > MAX_APP_LINK_LINE {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let depth = indent(line);
        if trimmed == HEADER {
            block = Some(depth);
            continue;
        }
        let Some(head) = block else { continue };
        if depth <= head {
            block = None;
            continue;
        }
        let Some((domain, state)) = trimmed.split_once(':') else {
            continue;
        };
        let (domain, state) = (domain.trim(), state.trim());
        if !valid_domain(domain) || state.is_empty() || state.contains(char::is_whitespace) {
            continue;
        }
        found.push((domain.to_owned(), AppLinkState::parse(state)));
        if found.len() >= MAX_APP_LINK_DOMAINS {
            break;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_domain_verification_states() {
        let out = "  com.a:\n    ID: 1\n    Signatures: [..]\n    Domain verification state:\n      a.example: verified\n      b.example: 1024\n      c.example: legacy_failure\n";
        assert_eq!(
            parse_app_links(out),
            vec![
                ("a.example".into(), AppLinkState::Verified),
                ("b.example".into(), AppLinkState::Code(1024)),
                ("c.example".into(), AppLinkState::LegacyFailure)
            ]
        );
    }

    #[test]
    fn every_state_word_is_read() {
        let out = "  com.a:\n    Domain verification state:\n      a: none\n      b: verified\n      c: approved\n      d: denied\n      e: migrated\n      f: restored\n      g: legacy_failure\n      h: system_configured\n      i: 1025\n      j: 7\n      k: weird\u{202e}state\n      *.w.example: verified\n";
        let got: Vec<AppLinkState> = parse_app_links(out).into_iter().map(|(_, s)| s).collect();
        assert_eq!(
            got,
            vec![
                AppLinkState::None,
                AppLinkState::Verified,
                AppLinkState::Approved,
                AppLinkState::Denied,
                AppLinkState::Migrated,
                AppLinkState::Restored,
                AppLinkState::LegacyFailure,
                AppLinkState::SystemConfigured,
                AppLinkState::Code(1025),
                // Below 1024 a number isn't a verifier's code.
                AppLinkState::Unknown("7".into()),
                // Made plain: the bidi override is gone.
                AppLinkState::Unknown("weirdstate".into()),
                AppLinkState::Verified,
            ]
        );
    }

    #[test]
    fn only_lines_under_the_header_count() {
        // The user section after the block, other packages' headers and
        // junk lines are not domains.
        let out = "  com.a:\n    ID: 0123\n    Signatures: [AB:CD]\n    Domain verification state:\n      a.example: verified\n    User 0:\n      Verification link handling allowed: true\n      b.example: verified\n  com.b:\n    Domain verification state:\n      c.example: none\n      bad domain: verified\n      d.example: two words\n      e.example:\n";
        assert_eq!(
            parse_app_links(out),
            vec![
                ("a.example".into(), AppLinkState::Verified),
                ("c.example".into(), AppLinkState::None),
            ]
        );
        assert!(has_app_links_header(out));
        assert!(!has_app_links_header("Error: package not found\n"));
        assert!(parse_app_links("").is_empty());
    }

    #[test]
    fn parser_caps_domains_lines_and_line_length() {
        let mut out = String::from("    Domain verification state:\n");
        for i in 0..(MAX_APP_LINK_DOMAINS + 50) {
            out.push_str(&format!("      d{i}.example: verified\n"));
        }
        assert_eq!(parse_app_links(&out).len(), MAX_APP_LINK_DOMAINS);
        // A long line is skipped, not cut into a domain.
        let long = format!(
            "    Domain verification state:\n      {}.example: verified\n      ok.example: none\n",
            "a".repeat(MAX_APP_LINK_LINE)
        );
        assert_eq!(
            parse_app_links(&long),
            vec![("ok.example".into(), AppLinkState::None)]
        );
        // Lines past MAX_APP_LINK_LINES aren't read.
        let late = format!(
            "{}    Domain verification state:\n      late.example: verified\n",
            "x\n".repeat(MAX_APP_LINK_LINES)
        );
        assert!(parse_app_links(&late).is_empty());
        // An unknown state is capped.
        let big = format!(
            "    Domain verification state:\n      a.example: {}\n",
            "z".repeat(500)
        );
        match &parse_app_links(&big)[0].1 {
            AppLinkState::Unknown(s) => assert_eq!(s.len(), MAX_UNKNOWN_STATE),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reverify_argv_exact() {
        assert_eq!(
            reverify_argv("com.example.app"),
            Some(vec![
                "pm".to_owned(),
                "verify-app-links".to_owned(),
                "--re-verify".to_owned(),
                "com.example.app".to_owned()
            ])
        );
        assert_eq!(
            get_app_links_argv("com.example.app"),
            Some(vec![
                "pm".to_owned(),
                "get-app-links".to_owned(),
                "com.example.app".to_owned()
            ])
        );
        for bad in ["", "com", "com.a;reboot", "-com.a", "com.a b", "com..a"] {
            assert_eq!(reverify_argv(bad), None, "{bad:?}");
            assert_eq!(get_app_links_argv(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn states_explained_in_our_words() {
        let all = [
            AppLinkState::None,
            AppLinkState::Verified,
            AppLinkState::Approved,
            AppLinkState::Denied,
            AppLinkState::Migrated,
            AppLinkState::Restored,
            AppLinkState::LegacyFailure,
            AppLinkState::SystemConfigured,
            AppLinkState::Code(1024),
            AppLinkState::Unknown("odd".into()),
        ];
        let mut seen = std::collections::HashSet::new();
        for s in &all {
            let text = s.explain();
            assert!(text.len() > 20, "{s:?}: {text}");
            assert!(text.ends_with('.'), "{s:?}: {text}");
            // Our sentence, not the device's word.
            assert_ne!(text, s.label());
            assert!(!text.contains('_'), "{s:?}: {text}");
            assert!(seen.insert(text), "{s:?} explained like another state");
        }
        assert!(AppLinkState::Code(1030).explain().contains("1030"));
        // Only the states that let links open in the app say so.
        assert!(AppLinkState::Verified.opens_in_app());
        assert!(!AppLinkState::None.opens_in_app());
        assert!(!AppLinkState::Code(1024).opens_in_app());
        assert!(!AppLinkState::LegacyFailure.opens_in_app());
    }

    #[test]
    fn parse_app_links_mutations_never_panic() {
        // A small xorshift: the same cases every run.
        let mut seed: u64 = 0x5eed_a11c;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = "  com.a:\n    ID: 1\n    Signatures: [..]\n    Domain verification state:\n      a.example: verified\n      b.example: 1024\n      c.example: legacy_failure\n    User 0:\n      d.example: none\n"
            .as_bytes()
            .to_vec();
        for _ in 0..3_000 {
            let mut bytes = base.clone();
            for _ in 0..(next() % 8) {
                let at = (next() as usize) % (bytes.len() + 1);
                match next() % 3 {
                    0 => bytes.insert(at, next() as u8),
                    1 if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ if at < bytes.len() => bytes[at] = next() as u8,
                    _ => {}
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            for (domain, state) in parse_app_links(&text) {
                assert!(valid_domain(&domain));
                if let AppLinkState::Unknown(s) = state {
                    assert!(s.len() <= MAX_UNKNOWN_STATE);
                    assert!(!s.chars().any(char::is_control));
                }
            }
            for cut in 0..text.len() {
                if text.is_char_boundary(cut) {
                    let _ = parse_app_links(&text[..cut]);
                }
            }
        }
        for _ in 0..1_000 {
            let len = (next() % 300) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse_app_links(&String::from_utf8_lossy(&bytes));
        }
        let _ = parse_app_links(&"\n".repeat(1 << 20));
        let _ = parse_app_links(&" ".repeat(1 << 20));
    }
}
