//! Suppressions (M7 F10 D10.2): "Not an issue…" on a finding, an App
//! analysis note or a TLS rejection, with the user's reason, kept per
//! workspace in `<workspace>/assessment.json` (owner-only, written
//! atomically, never through a link; at most [`MAX_SUPPRESSIONS`]).
//!
//! The file is user data and, in an import, hostile input: it is read with
//! a size cap, every entry is checked (a known kind and reason, text
//! lengths) and its text made plain; a file that fails any check is
//! refused whole. `Debug` shows lengths only. Suppressions whose text looks
//! like a secret stay in the workspace but are left out of an export
//! unless the user includes secret-looking items, as rules are.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::findings::FindingKind;
use crate::tlsreject::RejectReason;
use crate::workspace::WorkspaceError;

/// The file's name in the workspace folder (and in a bundle).
pub const ASSESSMENT_FILE: &str = "assessment.json";
/// The file format this version writes and reads.
pub const ASSESSMENT_VERSION: u32 = 1;
/// The most suppressions per workspace.
pub const MAX_SUPPRESSIONS: usize = 5_000;
/// A reason's length, in characters (after it is made plain and trimmed).
pub const MAX_REASON_CHARS: usize = 500;
/// The longest text in a key (host, path, package, note), in bytes. Key
/// texts are made plain by `sanitize_line`, which cuts them at
/// `LINE_LIMIT` (4 000) characters, so this holds any of them.
pub const MAX_KEY_TEXT: usize = 16 << 10;
const _: () = assert!(MAX_KEY_TEXT >= 4 * crate::LINE_LIMIT + 3);
/// The largest `assessment.json` read or written.
pub const MAX_ASSESSMENT_BYTES: u64 = 16 << 20;
/// Why "Not an issue…" is off without an open workspace (shown as text).
pub const NO_WORKSPACE: &str = "Open a workspace to record this";
/// A reason that is empty.
pub const REASON_EMPTY: &str = "Give a reason (1 to 500 characters)";
/// A reason that is too long.
pub const REASON_TOO_LONG: &str = "The reason is longer than 500 characters";
/// The cap is reached.
pub const TOO_MANY_SUPPRESSIONS: &str =
    "This workspace already holds 5,000 suppressions; remove some first";

/// What a suppression hides. Findings by `(kind, host, path template)`,
/// App notes by `(package, note)` (the note's whole text, so one
/// component's note is not another's), TLS rejections by
/// `(package, host, reason id)`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SuppressKey {
    Finding {
        kind: FindingKind,
        host: String,
        path: String,
    },
    Note {
        package: String,
        note: String,
    },
    Reject {
        package: String,
        host: String,
        reason: String,
    },
}

/// The stable id of a rejection reason in a key (`config_pins` doesn't
/// change what the rejection is).
pub fn reject_reason_id(r: &RejectReason) -> &'static str {
    match r {
        RejectReason::CertificateTransparency => "certificate-transparency",
        RejectReason::CaNotInstalled => "ca-not-installed",
        RejectReason::UserCaNotTrusted => "user-ca-not-trusted",
        RejectReason::Pinning { .. } => "pinning",
        RejectReason::Unknown => "unknown",
    }
}

const REJECT_IDS: [&str; 5] = [
    "certificate-transparency",
    "ca-not-installed",
    "user-ca-not-trusted",
    "pinning",
    "unknown",
];

fn plain(text: &str) -> String {
    crate::sanitize_line(text.trim(), false)
}

impl SuppressKey {
    /// A finding's key: the host in lower case and the flow's path as the
    /// endpoint map templates it (ids as `{id}`, secret-looking segments
    /// redacted, no query).
    pub fn finding(kind: FindingKind, host: &str, path: &str) -> SuppressKey {
        SuppressKey::Finding {
            kind,
            host: plain(host).to_ascii_lowercase(),
            path: plain(&crate::endpoints::template_path(path)),
        }
    }

    /// An App analysis note's key.
    pub fn note(package: &str, note: &str) -> SuppressKey {
        SuppressKey::Note {
            package: plain(package),
            note: plain(note),
        }
    }

    /// A TLS rejection's key.
    pub fn reject(package: &str, host: &str, reason: &RejectReason) -> SuppressKey {
        SuppressKey::Reject {
            package: plain(package),
            host: plain(host).to_ascii_lowercase(),
            reason: reject_reason_id(reason).to_owned(),
        }
    }

    fn texts(&self) -> Vec<&str> {
        match self {
            SuppressKey::Finding { host, path, .. } => vec![host, path],
            SuppressKey::Note { package, note } => vec![package, note],
            SuppressKey::Reject {
                package,
                host,
                reason,
            } => vec![package, host, reason],
        }
    }

    /// The key as stored: every text plain, hosts in lower case, within
    /// [`MAX_KEY_TEXT`], a
    /// package named, a known reason id.
    fn checked(self) -> Result<SuppressKey, WorkspaceError> {
        let bad = |what: &str| WorkspaceError::Damaged(format!("a suppression's {what}"));
        let key = match self {
            SuppressKey::Finding { kind, host, path } => SuppressKey::Finding {
                kind,
                host: plain(&host).to_ascii_lowercase(),
                path: plain(&path),
            },
            SuppressKey::Note { package, note } => SuppressKey::Note {
                package: plain(&package),
                note: plain(&note),
            },
            SuppressKey::Reject {
                package,
                host,
                reason,
            } => {
                if !REJECT_IDS.contains(&reason.as_str()) {
                    return Err(bad("reason is unknown"));
                }
                SuppressKey::Reject {
                    package: plain(&package),
                    host: plain(&host).to_ascii_lowercase(),
                    reason,
                }
            }
        };
        if key.texts().iter().any(|t| t.len() > MAX_KEY_TEXT) {
            return Err(bad("text is too long"));
        }
        if let SuppressKey::Note { package, .. } | SuppressKey::Reject { package, .. } = &key
            && package.is_empty()
        {
            return Err(bad("app is missing"));
        }
        Ok(key)
    }
}

/// Kinds and lengths only.
impl fmt::Debug for SuppressKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let len = |s: &str| format!("<{} bytes>", s.len());
        match self {
            SuppressKey::Finding { kind, host, path } => f
                .debug_struct("Finding")
                .field("kind", kind)
                .field("host", &len(host))
                .field("path", &len(path))
                .finish(),
            SuppressKey::Note { package, note } => f
                .debug_struct("Note")
                .field("package", &len(package))
                .field("note", &len(note))
                .finish(),
            SuppressKey::Reject {
                package,
                host,
                reason,
            } => f
                .debug_struct("Reject")
                .field("package", &len(package))
                .field("host", &len(host))
                .field("reason", reason)
                .finish(),
        }
    }
}

/// One suppression: what it hides, the user's reason (1 to 500
/// characters) and when it was recorded.
#[derive(Clone, PartialEq, Eq)]
pub struct Suppression {
    pub key: SuppressKey,
    pub reason: String,
    pub at: OffsetDateTime,
}

impl Suppression {
    /// Whether a secret rule matches its reason or key text.
    pub fn looks_secret(&self) -> bool {
        std::iter::once(self.reason.as_str())
            .chain(self.key.texts())
            .any(|t| !crate::secrets::rule_ids_in(t).is_empty())
    }
}

impl fmt::Debug for Suppression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Suppression")
            .field("key", &self.key)
            .field("reason", &format!("<{} bytes>", self.reason.len()))
            .field("at", &self.at)
            .finish()
    }
}

/// A reason as kept: made plain (line breaks kept), trimmed, 1 to
/// [`MAX_REASON_CHARS`] characters.
pub fn check_reason(reason: &str) -> Result<String, WorkspaceError> {
    let text = crate::sanitize_text(reason.trim());
    let text = text.trim();
    match text.chars().count() {
        0 => Err(WorkspaceError::Refused(REASON_EMPTY.into())),
        n if n > MAX_REASON_CHARS => Err(WorkspaceError::Refused(REASON_TOO_LONG.into())),
        _ => Ok(text.to_owned()),
    }
}

/// Why "Not an issue…" is off (`None`: it is on).
pub fn suppress_disabled_reason(workspace_open: bool) -> Option<&'static str> {
    (!workspace_open).then_some(NO_WORKSPACE)
}

/// A workspace's suppressions, in the order they were first recorded.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Assessment {
    pub suppressions: Vec<Suppression>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "lowercase")]
enum KeyFile {
    Finding {
        kind: String,
        host: String,
        path: String,
    },
    Note {
        package: String,
        note: String,
    },
    Reject {
        package: String,
        host: String,
        reason: String,
    },
}

#[derive(Serialize, Deserialize)]
struct EntryFile {
    key: KeyFile,
    reason: String,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
}

#[derive(Serialize, Deserialize)]
struct AssessmentFile {
    version: u32,
    #[serde(default)]
    suppressions: Vec<EntryFile>,
}

impl Assessment {
    /// Reads `assessment.json` (hostile in an import): a newer version is
    /// refused naming it; a file that isn't one, more than
    /// [`MAX_SUPPRESSIONS`] entries, or any entry that fails its checks
    /// make the whole file refused. Texts are made plain; a key recorded
    /// twice keeps its last entry.
    pub fn from_json(bytes: &[u8]) -> Result<Assessment, WorkspaceError> {
        if bytes.len() as u64 > MAX_ASSESSMENT_BYTES {
            return Err(WorkspaceError::TooLarge("assessment file"));
        }
        let damaged = || WorkspaceError::Damaged("the assessment file can't be read".into());
        let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| damaged())?;
        let version = value
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(damaged)?;
        if version > u64::from(ASSESSMENT_VERSION) {
            return Err(WorkspaceError::NewerVersion(
                u32::try_from(version).unwrap_or(u32::MAX),
            ));
        }
        if value
            .get("suppressions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|a| a.len() > MAX_SUPPRESSIONS)
        {
            return Err(WorkspaceError::TooLarge("list of suppressions"));
        }
        let file: AssessmentFile = serde_json::from_value(value).map_err(|_| damaged())?;
        let mut out = Assessment::default();
        for e in file.suppressions {
            let key = match e.key {
                KeyFile::Finding { kind, host, path } => SuppressKey::Finding {
                    kind: FindingKind::from_id(&kind).ok_or_else(|| {
                        WorkspaceError::Damaged("a suppression's kind is unknown".into())
                    })?,
                    host,
                    path,
                },
                KeyFile::Note { package, note } => SuppressKey::Note { package, note },
                KeyFile::Reject {
                    package,
                    host,
                    reason,
                } => SuppressKey::Reject {
                    package,
                    host,
                    reason,
                },
            }
            .checked()?;
            let reason = check_reason(&e.reason).map_err(|_| {
                WorkspaceError::Damaged("a suppression's reason is empty or too long".into())
            })?;
            out.put(Suppression {
                key,
                reason,
                at: e.at,
            });
        }
        Ok(out)
    }

    /// The file's bytes (refused past [`MAX_ASSESSMENT_BYTES`]).
    pub fn to_json(&self) -> Result<Vec<u8>, WorkspaceError> {
        let file = AssessmentFile {
            version: ASSESSMENT_VERSION,
            suppressions: self
                .suppressions
                .iter()
                .map(|s| EntryFile {
                    key: match &s.key {
                        SuppressKey::Finding { kind, host, path } => KeyFile::Finding {
                            kind: kind.id().to_owned(),
                            host: host.clone(),
                            path: path.clone(),
                        },
                        SuppressKey::Note { package, note } => KeyFile::Note {
                            package: package.clone(),
                            note: note.clone(),
                        },
                        SuppressKey::Reject {
                            package,
                            host,
                            reason,
                        } => KeyFile::Reject {
                            package: package.clone(),
                            host: host.clone(),
                            reason: reason.clone(),
                        },
                    },
                    reason: s.reason.clone(),
                    at: s.at,
                })
                .collect(),
        };
        let bytes =
            serde_json::to_vec_pretty(&file).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_ASSESSMENT_BYTES {
            return Err(WorkspaceError::TooLarge("assessment file"));
        }
        Ok(bytes)
    }

    /// Replaces the entry of the same key, or adds one.
    fn put(&mut self, s: Suppression) {
        match self.suppressions.iter_mut().find(|o| o.key == s.key) {
            Some(o) => *o = s,
            None => self.suppressions.push(s),
        }
    }

    /// Records (or re-records, with the new reason) a suppression. The
    /// reason is checked; a new key past [`MAX_SUPPRESSIONS`] is refused.
    pub fn suppress(
        &mut self,
        key: SuppressKey,
        reason: &str,
        at: OffsetDateTime,
    ) -> Result<(), WorkspaceError> {
        let reason = check_reason(reason)?;
        let key = key
            .checked()
            .map_err(|_| WorkspaceError::Refused("This item can't be recorded".into()))?;
        if self.find(&key).is_none() && self.suppressions.len() >= MAX_SUPPRESSIONS {
            return Err(WorkspaceError::Refused(TOO_MANY_SUPPRESSIONS.into()));
        }
        self.put(Suppression { key, reason, at });
        Ok(())
    }

    /// Removes the suppression of `key`; whether there was one.
    pub fn unsuppress(&mut self, key: &SuppressKey) -> bool {
        let before = self.suppressions.len();
        self.suppressions.retain(|s| &s.key != key);
        self.suppressions.len() != before
    }

    pub fn find(&self, key: &SuppressKey) -> Option<&Suppression> {
        self.suppressions.iter().find(|s| &s.key == key)
    }
}

/// The items a view shows: without "Show suppressed", the items no
/// suppression hides; with it, every item, each suppressed one with its
/// suppression (so it is shown marked, with the reason).
pub fn with_suppressions<'a, T>(
    items: impl IntoIterator<Item = &'a T>,
    key_of: impl Fn(&T) -> SuppressKey,
    list: &'a [Suppression],
    show_suppressed: bool,
) -> Vec<(&'a T, Option<&'a Suppression>)>
where
    T: 'a,
{
    let by_key: HashMap<&SuppressKey, &Suppression> = list.iter().map(|s| (&s.key, s)).collect();
    items
        .into_iter()
        .filter_map(|item| {
            let hit = by_key.get(&key_of(item)).copied();
            (show_suppressed || hit.is_none()).then_some((item, hit))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn key(n: usize) -> SuppressKey {
        SuppressKey::note("com.example.app", &format!("note {n}"))
    }

    #[test]
    fn suppression_needs_reason_1_to_500_and_caps_at_5000() {
        let mut a = Assessment::default();
        let refused = |r: Result<(), WorkspaceError>, want: &str| match r {
            Err(WorkspaceError::Refused(m)) => assert_eq!(m, want),
            other => panic!("{other:?}"),
        };
        refused(a.suppress(key(0), "", at()), REASON_EMPTY);
        refused(a.suppress(key(0), "   \n ", at()), REASON_EMPTY);
        refused(a.suppress(key(0), &"x".repeat(501), at()), REASON_TOO_LONG);
        // Characters, not bytes.
        a.suppress(key(0), &"é".repeat(500), at()).unwrap();
        a.suppress(key(1), "x", at()).unwrap();
        a.suppress(key(2), &"x".repeat(500), at()).unwrap();
        assert_eq!(a.suppressions.len(), 3);
        for n in 3..MAX_SUPPRESSIONS {
            a.suppress(key(n), "fine", at()).unwrap();
        }
        assert_eq!(a.suppressions.len(), MAX_SUPPRESSIONS);
        refused(
            a.suppress(key(MAX_SUPPRESSIONS), "one more", at()),
            TOO_MANY_SUPPRESSIONS,
        );
        // Re-recording an existing key changes its reason, even at the cap.
        a.suppress(key(1), "new reason", at()).unwrap();
        assert_eq!(a.find(&key(1)).unwrap().reason, "new reason");
        assert_eq!(a.suppressions.len(), MAX_SUPPRESSIONS);
        // And the file round-trips at the cap.
        let back = Assessment::from_json(&a.to_json().unwrap()).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn suppression_keys_per_source() {
        let f = SuppressKey::finding(
            FindingKind::Cleartext,
            "API.Example.com",
            "/users/12345/profile?token=abc",
        );
        assert_eq!(
            f,
            SuppressKey::Finding {
                kind: FindingKind::Cleartext,
                host: "api.example.com".into(),
                path: "/users/{id}/profile".into(),
            }
        );
        // Another id on the same endpoint is the same key; another kind or
        // host is not.
        assert_eq!(
            f,
            SuppressKey::finding(
                FindingKind::Cleartext,
                "api.example.com",
                "/users/9/profile"
            )
        );
        assert_ne!(
            f,
            SuppressKey::finding(
                FindingKind::MixedContent,
                "api.example.com",
                "/users/9/profile"
            )
        );
        assert_ne!(
            f,
            SuppressKey::finding(
                FindingKind::Cleartext,
                "cdn.example.com",
                "/users/9/profile"
            )
        );
        let n = SuppressKey::note("com.a", "'com.a.P': Reads not protected");
        assert_ne!(
            n,
            SuppressKey::note("com.b", "'com.a.P': Reads not protected")
        );
        assert_ne!(
            n,
            SuppressKey::note("com.a", "'com.a.Q': Reads not protected")
        );
        let r = SuppressKey::reject(
            "com.a",
            "Pins.Example.com",
            &RejectReason::Pinning { config_pins: true },
        );
        assert_eq!(
            r,
            SuppressKey::Reject {
                package: "com.a".into(),
                host: "pins.example.com".into(),
                reason: "pinning".into(),
            }
        );
        // Pinning is one reason whether the config pins or not.
        assert_eq!(
            r,
            SuppressKey::reject(
                "com.a",
                "pins.example.com",
                &RejectReason::Pinning { config_pins: false }
            )
        );
        assert_ne!(
            r,
            SuppressKey::reject("com.a", "pins.example.com", &RejectReason::CaNotInstalled)
        );
        // Device text is made plain.
        assert_eq!(
            SuppressKey::note("com.a\u{1b}[31m", "x"),
            SuppressKey::Note {
                package: "com.a\u{241b}[31m".into(),
                note: "x".into()
            }
        );
        // Every kind round-trips through the file.
        let mut a = Assessment::default();
        for (i, k) in [f, n, r].into_iter().enumerate() {
            a.suppress(k, &format!("reason {i}"), at()).unwrap();
        }
        let back = Assessment::from_json(&a.to_json().unwrap()).unwrap();
        assert_eq!(back, a);
        // Debug shows no text.
        let d = format!("{a:?}");
        assert!(!d.contains("example") && !d.contains("reason 0"), "{d}");
    }

    #[test]
    fn no_workspace_menu_disabled_reason() {
        assert_eq!(
            suppress_disabled_reason(false),
            Some("Open a workspace to record this")
        );
        assert_eq!(suppress_disabled_reason(true), None);
    }

    #[test]
    fn suppressed_hidden_and_shown_marked() {
        let items = ["a", "b", "c"];
        let key_of = |s: &&str| SuppressKey::note("com.a", s);
        let mut a = Assessment::default();
        a.suppress(key_of(&"b"), "expected in debug builds", at())
            .unwrap();
        let hidden = with_suppressions(items.iter(), key_of, &a.suppressions, false);
        assert_eq!(
            hidden.iter().map(|(i, _)| **i).collect::<Vec<_>>(),
            ["a", "c"]
        );
        assert!(hidden.iter().all(|(_, s)| s.is_none()));
        let shown = with_suppressions(items.iter(), key_of, &a.suppressions, true);
        assert_eq!(shown.len(), 3);
        assert!(shown[0].1.is_none() && shown[2].1.is_none());
        assert_eq!(shown[1].1.unwrap().reason, "expected in debug builds");
        // Unsuppress brings it back.
        assert!(a.unsuppress(&key_of(&"b")));
        assert!(!a.unsuppress(&key_of(&"b")));
        assert_eq!(
            with_suppressions(items.iter(), key_of, &a.suppressions, false).len(),
            3
        );
    }

    #[test]
    fn hostile_files_refused_whole() {
        let ok = br#"{"version":1,"suppressions":[{"key":{"source":"note","package":"p","note":"n"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#;
        assert_eq!(Assessment::from_json(ok).unwrap().suppressions.len(), 1);
        let newer = br#"{"version":2,"suppressions":[]}"#;
        assert!(matches!(
            Assessment::from_json(newer),
            Err(WorkspaceError::NewerVersion(2))
        ));
        for bad in [
            &b"[]"[..],
            b"{}",
            b"{\"version\":\"1\"}",
            br#"{"version":1,"suppressions":[{"key":{"source":"finding","kind":"nope","host":"h","path":"/"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#,
            br#"{"version":1,"suppressions":[{"key":{"source":"reject","package":"p","host":"h","reason":"nope"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#,
            br#"{"version":1,"suppressions":[{"key":{"source":"note","package":"","note":"n"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#,
            br#"{"version":1,"suppressions":[{"key":{"source":"note","package":"p","note":"n"},"reason":"","at":"2026-12-21T09:05:00Z"}]}"#,
            br#"{"version":1,"suppressions":[{"key":{"source":"note","package":"p","note":"n"},"reason":"r","at":"yesterday"}]}"#,
            br#"{"version":1,"suppressions":[{"key":{"source":"other"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#,
        ] {
            assert!(
                Assessment::from_json(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // A long key text is cut as device text is (`LINE_LIMIT`), within
        // the cap.
        let long_note = format!(
            r#"{{"version":1,"suppressions":[{{"key":{{"source":"note","package":"p","note":"{}"}},"reason":"r","at":"2026-12-21T09:05:00Z"}}]}}"#,
            "\u{e9}".repeat(MAX_KEY_TEXT)
        );
        let a = Assessment::from_json(long_note.as_bytes()).unwrap();
        let texts = a.suppressions[0].key.texts();
        assert_eq!(
            texts[1].chars().count(),
            crate::LINE_LIMIT + 1,
            "cut, with …"
        );
        assert!(texts[1].len() <= MAX_KEY_TEXT);
        let many = format!(
            r#"{{"version":1,"suppressions":[{}]}}"#,
            vec!["0"; MAX_SUPPRESSIONS + 1].join(",")
        );
        assert!(matches!(
            Assessment::from_json(many.as_bytes()),
            Err(WorkspaceError::TooLarge(_))
        ));
        // Hosts are stored in lower case, as the constructors make them.
        let upper = br#"{"version":1,"suppressions":[{"key":{"source":"reject","package":"p","host":"H.Example","reason":"pinning"},"reason":"r","at":"2026-12-21T09:05:00Z"},{"key":{"source":"finding","kind":"cleartext","host":"A.Example","path":"/"},"reason":"r","at":"2026-12-21T09:05:00Z"}]}"#;
        let a = Assessment::from_json(upper).unwrap();
        assert_eq!(
            a.suppressions[0].key,
            SuppressKey::reject(
                "p",
                "h.example",
                &RejectReason::Pinning { config_pins: false }
            )
        );
        assert_eq!(
            a.suppressions[1].key,
            SuppressKey::finding(FindingKind::Cleartext, "a.example", "/")
        );
        // Control characters in a hostile file are made plain.
        let esc = br#"{"version":1,"suppressions":[{"key":{"source":"note","package":"p\u001b","note":"n"},"reason":"r\u001b[2J","at":"2026-12-21T09:05:00Z"}]}"#;
        let a = Assessment::from_json(esc).unwrap();
        assert!(!a.suppressions[0].reason.contains('\u{1b}'));
        assert!(
            a.suppressions[0]
                .key
                .texts()
                .iter()
                .all(|t| !t.contains('\u{1b}'))
        );
    }

    #[test]
    fn assessment_json_mutations_never_panic() {
        let mut seed: u64 = 0xa55e_5500;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut a = Assessment::default();
        a.suppress(
            SuppressKey::finding(FindingKind::Secret, "h.example", "/a/1"),
            "known test key",
            at(),
        )
        .unwrap();
        a.suppress(
            SuppressKey::reject("com.a", "h", &RejectReason::Unknown),
            "ok",
            at(),
        )
        .unwrap();
        a.suppress(SuppressKey::note("com.a", "n"), "fine\nreally", at())
            .unwrap();
        let base = a.to_json().unwrap();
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
            if let Ok(got) = Assessment::from_json(&bytes) {
                // Whatever is accepted is within the rules.
                assert!(got.suppressions.len() <= MAX_SUPPRESSIONS);
                for s in &got.suppressions {
                    let n = s.reason.chars().count();
                    assert!((1..=MAX_REASON_CHARS).contains(&n));
                }
            }
        }
        for cut in 0..base.len() {
            let _ = Assessment::from_json(&base[..cut]);
        }
        for _ in 0..1_000 {
            let len = (next() % 300) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = Assessment::from_json(&bytes);
        }
    }
}
