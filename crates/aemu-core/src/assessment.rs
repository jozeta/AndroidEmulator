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

use aemu_apk::ComponentKind;

use crate::findings::FindingKind;
use crate::masvs::{Masvs, MasvsRow, MasvsSource, masvs_for};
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

// ---- The assessment report (M7 F10 D10.3) ----

/// Examples listed per issue in the report.
pub const REPORT_EXAMPLES: usize = 5;
/// Items a report is made from at most (the window gathers no more).
pub const MAX_REPORT_ITEMS: usize = 50_000;
/// Apps and devices named in the report's header at most.
const REPORT_NAMES: usize = 20;
/// Characters of an issue's name, an example or a name in the report.
const REPORT_TEXT: usize = 300;

/// One piece of evidence for the report: its MASVS row, the issue's name
/// (`what`), an example of where it is (a host and path template, a
/// component name, a host and app) and the key a suppression of it has
/// (none for an exported component, which can't be suppressed). Texts are
/// made plain when the item is made. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct ReportItem {
    pub row: MasvsRow,
    pub what: String,
    pub example: String,
    pub key: Option<SuppressKey>,
}

impl ReportItem {
    /// A traffic finding: its example is the host and the endpoint map's
    /// path template (ids as `{id}`, secret-looking segments redacted).
    pub fn finding(kind: FindingKind, host: &str, path: &str) -> ReportItem {
        let key = SuppressKey::finding(kind, host, path);
        let example = match &key {
            SuppressKey::Finding { host, path, .. } => format!("{host}{path}"),
            _ => String::new(),
        };
        ReportItem {
            row: masvs_for(MasvsSource::Finding(kind)),
            what: kind.title().to_owned(),
            example,
            key: Some(key),
        }
    }

    /// An App analysis note of `package` (the note's text is the issue).
    pub fn note(package: &str, note: &str) -> ReportItem {
        ReportItem {
            row: masvs_for(MasvsSource::Note(note)),
            what: plain(note),
            example: plain(package),
            key: Some(SuppressKey::note(package, note)),
        }
    }

    /// A TLS rejection of `host` by `package`, with its likely reason.
    pub fn reject(package: &str, host: &str, reason: &RejectReason) -> ReportItem {
        ReportItem {
            row: masvs_for(MasvsSource::Reject(reason)),
            what: reason.text().to_owned(),
            example: format!("{} ({})", plain(host), plain(package)),
            key: Some(SuppressKey::reject(package, host, reason)),
        }
    }

    /// A TLS rejection of `host` by `package` whose reason wasn't checked
    /// yet (the app's facts didn't come in time): said as such under
    /// "What the analysis couldn't check", never as a confirmed issue. A
    /// suppression the workspace keeps for this app and host (whatever its
    /// reason) is its key, so it stays hidden; with none, no key.
    pub fn reject_unchecked(package: &str, host: &str, suppressions: &[Suppression]) -> ReportItem {
        let (p, h) = (plain(package), plain(host).to_ascii_lowercase());
        let key = suppressions
            .iter()
            .find(|s| {
                matches!(&s.key, SuppressKey::Reject { package, host, .. }
                    if *package == p && *host == h)
            })
            .map(|s| s.key.clone());
        ReportItem {
            row: MasvsRow {
                category: Masvs::Info,
                mastg: &[],
            },
            what: REASON_NOT_KNOWN.to_owned(),
            example: format!("{h} ({p})"),
            key,
        }
    }

    /// An exported component that other apps reach freely (its name is the
    /// example).
    pub fn exported(kind: ComponentKind, name: &str) -> ReportItem {
        let what = match kind {
            ComponentKind::Activity => "Exported activity without protection",
            ComponentKind::ActivityAlias => "Exported activity alias without protection",
            ComponentKind::Service => "Exported service without protection",
            ComponentKind::Receiver => "Exported receiver without protection",
            ComponentKind::Provider => "Exported provider without protection",
        };
        ReportItem {
            row: masvs_for(MasvsSource::Exported(kind)),
            what: what.to_owned(),
            example: plain(name),
            key: None,
        }
    }
}

impl fmt::Debug for ReportItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportItem")
            .field("row", &self.row)
            .field("what", &format!("<{} bytes>", self.what.len()))
            .field("example", &format!("<{} bytes>", self.example.len()))
            .field("key", &self.key)
            .finish()
    }
}

/// `text` in a code fence longer than any run of backticks in it: kept as
/// written and never rendered.
pub(crate) fn fenced(text: &str) -> String {
    let mut run = 0;
    let mut longest = 0;
    for c in text.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat((longest + 1).max(3));
    format!("{fence}\n{text}\n{fence}")
}

/// What the report is written from: the workspace's name, the time range of
/// the evidence and when it is saved (both at the offset to show), the
/// devices and apps, the items, the workspace's suppressions and notes.
/// Nothing else: no command the user ran and no script (M6 keeps scripts
/// out of workspaces). `Debug` shows counts and lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct ReportInput {
    pub workspace: String,
    pub range: Option<(OffsetDateTime, OffsetDateTime)>,
    pub saved: OffsetDateTime,
    pub devices: Vec<String>,
    pub apps: Vec<String>,
    /// The installed apps App analysis ran on in this window this run (the
    /// report says it covers only these).
    pub analysed: Vec<String>,
    pub items: Vec<ReportItem>,
    pub suppressions: Vec<Suppression>,
    pub notes: String,
    pub app_version: String,
    /// The workspace's lab, when one is loaded (M7 F18): its progress
    /// follows the Suppressed section, before the notes (D10.3). The app
    /// sends the lab its preview showed; the core never adds one, so the
    /// ticked pieces' numbers hold.
    pub lab: Option<Box<crate::lab::LabView>>,
}

/// The issue of a TLS rejection whose reason wasn't checked in time.
pub const REASON_NOT_KNOWN: &str =
    "TLS rejection, reason not yet known: the app's facts didn't come in time";
/// The report's App analysis line when none ran.
pub const NOT_ANALYSED: &str = "none run in this window this run";

impl fmt::Debug for ReportInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReportInput")
            .field("workspace", &format!("<{} bytes>", self.workspace.len()))
            .field("range", &self.range)
            .field("saved", &self.saved)
            .field("devices", &self.devices.len())
            .field("apps", &self.apps.len())
            .field("analysed", &self.analysed.len())
            .field("items", &self.items.len())
            .field("suppressions", &self.suppressions.len())
            .field("notes", &format!("<{} bytes>", self.notes.len()))
            .field("lab", &self.lab.is_some())
            .finish()
    }
}

/// What the report would leave out: each secret-looking piece of text by
/// its number and the first secret rule it matches, and what it is in
/// words (`labels`, same order; never the text itself).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportPreview {
    pub secret_looking: Vec<(usize, &'static str)>,
    pub labels: Vec<String>,
    /// Items in the report's main list, and those a suppression hides.
    pub items: usize,
    pub suppressed: usize,
}

/// The pieces of text the report shows, numbered in the order it writes
/// them: one that looks like a secret is left out unless its number is in
/// `include`.
pub(crate) struct Pieces<'a> {
    include: &'a [usize],
    next: usize,
    pub(crate) secret_looking: Vec<(usize, &'static str)>,
    pub(crate) labels: Vec<String>,
}

impl<'a> Pieces<'a> {
    /// Pieces numbered from 0; those in `include` go in even when they look
    /// like secrets.
    pub(crate) fn new(include: &'a [usize]) -> Pieces<'a> {
        Pieces {
            include,
            next: 0,
            secret_looking: Vec::new(),
            labels: Vec::new(),
        }
    }

    /// `shown(text)`, or the left-out marker when `text` looks like a
    /// secret and isn't included.
    pub(crate) fn put(
        &mut self,
        text: &str,
        label: &str,
        shown: impl FnOnce(&str) -> String,
    ) -> String {
        let n = self.next;
        self.next += 1;
        if let Some(rule) = crate::secrets::rule_ids_in(text).first().copied() {
            self.secret_looking.push((n, rule));
            self.labels.push(label.to_owned());
            if !self.include.contains(&n) {
                return format!("[left out: looks like {rule}]");
            }
        }
        shown(text)
    }
}

/// `text` as Markdown text: line breaks as spaces, other control and
/// invisible characters dropped, every character Markdown or HTML acts on
/// escaped, at most `max` characters.
pub(crate) fn md_text(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut chars = text
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .map(|c| if c.is_control() { ' ' } else { c });
    for c in chars.by_ref().take(max) {
        if matches!(
            c,
            '\\' | '`'
                | '*'
                | '_'
                | '{'
                | '}'
                | '['
                | ']'
                | '<'
                | '>'
                | '('
                | ')'
                | '#'
                | '+'
                | '!'
                | '|'
                | '~'
                | '&'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

fn md_code(text: &str) -> String {
    let text: String = text
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    crate::findings::md_code(&text, REPORT_TEXT)
}

/// `t` at this computer's offset from UTC at that time (for the report's
/// times; UTC when the offset can't be told).
pub fn local_time(t: OffsetDateTime) -> OffsetDateTime {
    let secs = aemu_platform::local_offset_secs(t.unix_timestamp());
    t.to_offset(time::UtcOffset::from_whole_seconds(secs).unwrap_or(time::UtcOffset::UTC))
}

/// `t` as `2026-12-21 09:05 +01:00` (24-hour, its own offset).
pub(crate) fn stamp(t: OffsetDateTime) -> String {
    let off = t.offset();
    let secs = off.whole_seconds();
    let sign = if secs < 0 { '-' } else { '+' };
    let abs = secs.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} {sign}{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        abs / 3600,
        (abs % 3600) / 60
    )
}

/// One issue of a category: its MASTG tests, evidence count and examples.
struct Issue<'a> {
    what: &'a str,
    mastg: &'static [&'static str],
    count: usize,
    examples: Vec<&'a str>,
    seen: std::collections::HashSet<&'a str>,
}

/// The issues of each category in report order, and how many items each
/// suppression hides.
type Arranged<'a> = (
    Vec<(Masvs, Vec<Issue<'a>>)>,
    HashMap<&'a SuppressKey, usize>,
);

/// The items no suppression hides, by category in [`Masvs::ALL`] order and
/// by issue in the order first seen; and how many each suppression hides.
fn arrange(input: &ReportInput) -> Arranged<'_> {
    let by_key: std::collections::HashSet<&SuppressKey> =
        input.suppressions.iter().map(|s| &s.key).collect();
    let mut hidden: HashMap<&SuppressKey, usize> = HashMap::new();
    let mut cats: HashMap<Masvs, Vec<Issue<'_>>> = HashMap::new();
    for item in input.items.iter().take(MAX_REPORT_ITEMS) {
        if let Some(k) = item.key.as_ref().filter(|k| by_key.contains(k)) {
            *hidden.entry(k).or_default() += 1;
            continue;
        }
        let issues = cats.entry(item.row.category).or_default();
        let at = match issues.iter().position(|i| i.what == item.what) {
            Some(at) => at,
            None => {
                issues.push(Issue {
                    what: &item.what,
                    mastg: item.row.mastg,
                    count: 0,
                    examples: Vec::new(),
                    seen: std::collections::HashSet::new(),
                });
                issues.len() - 1
            }
        };
        if let Some(issue) = issues.get_mut(at) {
            issue.count += 1;
            if issue.seen.insert(&item.example) {
                issue.examples.push(&item.example);
            }
        }
    }
    let ordered = Masvs::ALL
        .into_iter()
        .filter_map(|c| cats.remove(&c).map(|issues| (c, issues)))
        .collect();
    (ordered, hidden)
}

/// A list of names: the first [`REPORT_NAMES`] as code, then "and N more".
fn names(pieces: &mut Pieces<'_>, list: &[String], label: &str) -> String {
    if list.is_empty() {
        return "none".to_owned();
    }
    let mut out: Vec<String> = list
        .iter()
        .take(REPORT_NAMES)
        .map(|n| pieces.put(n, label, md_code))
        .collect();
    if list.len() > REPORT_NAMES {
        out.push(format!("and {} more", list.len() - REPORT_NAMES));
    }
    out.join(", ")
}

fn mastg_line(mastg: &[&str]) -> String {
    if mastg.is_empty() {
        "none".to_owned()
    } else {
        mastg
            .iter()
            .map(|n| crate::masvs::mastg_id(n))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The words of a rejection reason's id in a key.
fn reject_reason_words(id: &str) -> &'static str {
    let r = match id {
        "certificate-transparency" => RejectReason::CertificateTransparency,
        "ca-not-installed" => RejectReason::CaNotInstalled,
        "user-ca-not-trusted" => RejectReason::UserCaNotTrusted,
        "pinning" => RejectReason::Pinning { config_pins: true },
        _ => RejectReason::Unknown,
    };
    r.text()
}

/// What a suppression hides, in words (its texts as code or escaped).
fn suppressed_item(key: &SuppressKey) -> String {
    match key {
        SuppressKey::Finding { kind, host, path } => {
            format!("{} · {}", kind.title(), md_code(&format!("{host}{path}")))
        }
        SuppressKey::Note { package, note } => {
            format!("{} · {}", md_code(package), md_text(note, REPORT_TEXT))
        }
        SuppressKey::Reject {
            package,
            host,
            reason,
        } => format!(
            "{} · {} · {}",
            md_code(package),
            md_code(host),
            reject_reason_words(reason)
        ),
    }
}

fn render(input: &ReportInput, pieces: &mut Pieces<'_>) -> (String, usize, usize) {
    let (cats, hidden) = arrange(input);
    let mut md = String::from("# Assessment report\n\n");
    let name = pieces.put(&input.workspace, "The workspace name", |t| {
        md_text(t, REPORT_TEXT)
    });
    md.push_str(&format!("- Workspace: {name}\n"));
    let range = match input.range {
        Some((a, b)) => format!("{} to {}", stamp(a), stamp(b)),
        None => "none (no evidence was recorded)".to_owned(),
    };
    md.push_str(&format!("- Time range: {range}\n"));
    md.push_str(&format!("- Saved: {}\n", stamp(input.saved)));
    let devices = names(pieces, &input.devices, "A device name");
    md.push_str(&format!("- Devices: {devices}\n"));
    let apps = names(pieces, &input.apps, "An app name");
    md.push_str(&format!("- Apps: {apps}\n"));
    let analysed = if input.analysed.is_empty() {
        NOT_ANALYSED.to_owned()
    } else {
        format!(
            "{} (only the apps analysed in this window this run)",
            names(pieces, &input.analysed, "An app name")
        )
    };
    md.push_str(&format!("- App analysis: {analysed}\n"));
    md.push_str(&format!(
        "- Made with AndroidEmulator {}; MASTG test ids as listed on mas.owasp.org on {}\n",
        md_code(&input.app_version),
        crate::masvs::MASTG_CHECKED
    ));
    md.push_str(
        "\nItems are grouped by OWASP MASVS v2 category, each with the MASTG tests that check \
         it. Items marked \"Not an issue\" in this workspace are listed under Suppressed \
         instead. No recorded value is quoted; paths are templates.\n\n## Summary\n\n",
    );
    let shown: usize = cats
        .iter()
        .flat_map(|(_, issues)| issues.iter().map(|i| i.count))
        .sum();
    if cats.is_empty() {
        md.push_str("Nothing to report.\n");
    } else {
        md.push_str("| Category | Issues | Evidence |\n| --- | ---: | ---: |\n");
        for (cat, issues) in &cats {
            let evidence: usize = issues.iter().map(|i| i.count).sum();
            md.push_str(&format!(
                "| {} | {} | {evidence} |\n",
                cat.title(),
                issues.len()
            ));
        }
    }
    for (cat, issues) in &cats {
        md.push_str(&format!("\n## {}\n", cat.title()));
        match cat {
            Masvs::Backend => md.push_str(
                "\nMASVS covers the app, not its servers: these are issues of the servers it \
                 talks to.\n",
            ),
            Masvs::Info => {
                md.push_str("\nWhat the analysis couldn't check or read; these aren't issues.\n")
            }
            _ => {}
        }
        let label = format!("An issue's name under {}", cat.tag());
        let example_label = format!("An example under {}", cat.tag());
        for issue in issues {
            let what = pieces.put(issue.what, &label, |t| md_text(t, REPORT_TEXT));
            md.push_str(&format!("\n### {what}\n\n"));
            md.push_str(&format!("- MASTG: {}\n", mastg_line(issue.mastg)));
            md.push_str(&format!("- Evidence: {}\n", issue.count));
            md.push_str("- Examples:\n");
            for e in issue.examples.iter().take(REPORT_EXAMPLES) {
                let e = pieces.put(e, &example_label, md_code);
                md.push_str(&format!("  - {e}\n"));
            }
            if issue.examples.len() > REPORT_EXAMPLES {
                md.push_str(&format!(
                    "  - and {} more\n",
                    issue.examples.len() - REPORT_EXAMPLES
                ));
            }
        }
    }
    md.push_str("\n## Suppressed\n\n");
    if input.suppressions.is_empty() {
        md.push_str("Nothing was marked as not an issue.\n");
    }
    let offset = input.saved.offset();
    for s in &input.suppressions {
        let texts = s.key.texts().join(" ");
        let item = pieces.put(&texts, "A suppressed item", |_| suppressed_item(&s.key));
        let reason = pieces.put(&s.reason, "A suppression's reason", |t| {
            md_text(t, MAX_REASON_CHARS)
        });
        let n = hidden.get(&s.key).copied().unwrap_or(0);
        let hides = match n {
            1 => "hides 1 item here".to_owned(),
            n => format!("hides {n} items here"),
        };
        md.push_str(&format!(
            "- {item}: {reason} (recorded {}; {hides})\n",
            stamp(s.at.to_offset(offset))
        ));
    }
    // The lab's progress with the Suppressed section, before the notes (M7
    // D10.3). The app sends the lab its preview showed, so the numbers of
    // the pieces after it are the report's too.
    if let Some(lab) = &input.lab {
        md.push_str("\n## Lab\n\n");
        md.push_str(&crate::lab::report_section(lab, pieces));
    }
    md.push_str("\n## Notes\n\n");
    let notes = crate::sanitize_text(input.notes.trim_end());
    if notes.trim().is_empty() {
        md.push_str("No notes.\n");
    } else {
        let block = pieces.put(&notes, "Your notes", fenced);
        md.push_str(&block);
        md.push('\n');
    }
    let suppressed = hidden.values().sum();
    (md, shown, suppressed)
}

/// The secret check of the report's preview: every piece of text that looks
/// like a secret (as `export_preview` judges notes and rules), named in
/// words, and the item counts.
pub fn report_preview(input: &ReportInput) -> ReportPreview {
    let mut pieces = Pieces::new(&[]);
    let (_, items, suppressed) = render(input, &mut pieces);
    ReportPreview {
        secret_looking: pieces.secret_looking,
        labels: pieces.labels,
        items,
        suppressed,
    }
}

/// The assessment report as Markdown (D10.3): the workspace, the time
/// range (24-hour, with the UTC offset), devices and apps; the items no
/// suppression hides, by MASVS category (MASVS order, then "Backend
/// (outside MASVS)" and the analysis notes), each issue with its MASTG
/// tests, evidence count and first [`REPORT_EXAMPLES`] examples; the
/// suppressions with their reasons; the workspace notes, as written. Every
/// text from the device, the apps or a file is escaped; a piece that looks
/// like a secret is left out unless its number (from [`report_preview`])
/// is in `include_secret_looking`.
pub fn assessment_report(input: &ReportInput, include_secret_looking: &[usize]) -> String {
    let mut pieces = Pieces::new(include_secret_looking);
    render(input, &mut pieces).0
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

#[cfg(test)]
mod report_tests {
    use super::*;
    use time::UtcOffset;

    const AWS: &str = "AKIAABCDEFGHIJKLMNOP"; // secret-scan:allow nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value

    fn plus_one(h: u8, m: u8) -> OffsetDateTime {
        time::macros::datetime!(2026-12-21 00:00 +01:00)
            .replace_hour(h)
            .unwrap()
            .replace_minute(m)
            .unwrap()
    }

    fn finding(kind: FindingKind, host: &str, path: &str) -> ReportItem {
        ReportItem::finding(kind, host, path)
    }

    fn input(items: Vec<ReportItem>) -> ReportInput {
        ReportInput {
            workspace: "Shop app review".into(),
            range: Some((plus_one(9, 5), plus_one(17, 40))),
            saved: plus_one(18, 2),
            devices: vec!["Pixel Research".into()],
            apps: vec!["com.shop".into()],
            analysed: Vec::new(),
            items,
            suppressions: Vec::new(),
            notes: String::new(),
            app_version: "1.5.0".into(),
            lab: None,
        }
    }

    /// The text of section `heading` (up to the next `## `).
    fn section<'a>(md: &'a str, heading: &str) -> &'a str {
        let start = md
            .find(heading)
            .unwrap_or_else(|| panic!("{heading}:\n{md}"));
        let rest = &md[start + heading.len()..];
        let end = rest.find("\n## ").map_or(rest.len(), |e| e + 1);
        &rest[..end]
    }

    #[test]
    fn groups_by_category_with_mastg_counts_and_first_5_examples() {
        let mut items: Vec<ReportItem> = (0..8)
            .map(|i| finding(FindingKind::Cleartext, &format!("h{i}.example"), "/a/1"))
            .collect();
        // The same endpoint again counts as evidence, not as a new example.
        items.push(finding(FindingKind::Cleartext, "h0.example", "/a/2"));
        items.push(ReportItem::note("com.shop", aemu_apk::NOTE_DEBUGGABLE));
        items.push(ReportItem::exported(
            ComponentKind::Activity,
            "com.shop.Main",
        ));
        let md = assessment_report(&input(items), &[]);
        let net = section(&md, &format!("## {}", Masvs::Network.title()));
        assert!(net.contains("### Cleartext HTTP"), "{net}");
        assert!(net.contains("MASTG-TEST-0235, MASTG-TEST-0236"), "{net}");
        assert!(net.contains("Evidence: 9"), "{net}");
        for i in 0..5 {
            assert!(net.contains(&format!("`h{i}.example/a/{{id}}`")), "{net}");
        }
        assert!(!net.contains("h5.example"), "{net}");
        assert!(net.contains("and 3 more"), "{net}");
        let res = section(&md, &format!("## {}", Masvs::Resilience.title()));
        assert!(res.contains("MASTG-TEST-0039, MASTG-TEST-0226"), "{res}");
        let plat = section(&md, &format!("## {}", Masvs::Platform.title()));
        assert!(plat.contains("`com.shop.Main`"), "{plat}");
        assert!(plat.contains("MASTG-TEST-0364"), "{plat}");
        // Categories in MASVS order, empty ones left out.
        let at = |h: &str| md.find(&format!("## {h}")).unwrap();
        assert!(at(Masvs::Network.title()) < at(Masvs::Platform.title()));
        assert!(at(Masvs::Platform.title()) < at(Masvs::Resilience.title()));
        assert!(!md.contains(&format!("## {}", Masvs::Crypto.title())));
        // The summary table counts issues and evidence per category.
        let summary = section(&md, "## Summary");
        assert!(
            summary.contains(&format!("| {} | 1 | 9 |", Masvs::Network.title())),
            "{summary}"
        );
    }

    #[test]
    fn backend_heading_separate() {
        let md = assessment_report(
            &input(vec![
                finding(FindingKind::CorsNullOrigin, "api.example", "/x"),
                finding(FindingKind::Cleartext, "api.example", "/y"),
            ]),
            &[],
        );
        let backend = section(&md, "## Backend (outside MASVS)");
        assert!(backend.contains("MASVS covers the app"), "{backend}");
        assert!(backend.contains(FindingKind::CorsNullOrigin.title()));
        let net = section(&md, &format!("## {}", Masvs::Network.title()));
        assert!(!net.contains(FindingKind::CorsNullOrigin.title()));
        // After every MASVS category.
        assert!(md.find("## Backend").unwrap() > md.find("## MASVS-NETWORK").unwrap());
    }

    #[test]
    fn suppressed_section_with_reasons() {
        let mut i = input(vec![
            finding(FindingKind::Cleartext, "a.example", "/users/12"),
            finding(FindingKind::Cleartext, "a.example", "/users/13"),
            finding(FindingKind::Cleartext, "b.example", "/x"),
        ]);
        let mut a = Assessment::default();
        a.suppress(
            SuppressKey::finding(FindingKind::Cleartext, "a.example", "/users/1"),
            "Test server *only*, never shipped",
            plus_one(10, 0).to_offset(UtcOffset::UTC),
        )
        .unwrap();
        i.suppressions = a.suppressions;
        let md = assessment_report(&i, &[]);
        let net = section(&md, &format!("## {}", Masvs::Network.title()));
        assert!(net.contains("Evidence: 1"), "{net}");
        assert!(!net.contains("a.example"), "{net}");
        let s = section(&md, "## Suppressed");
        assert!(s.contains("`a.example/users/{id}`"), "{s}");
        // The reason, escaped as Markdown, and when it was recorded, in the
        // report's offset.
        assert!(s.contains("Test server \\*only\\*, never shipped"), "{s}");
        assert!(s.contains("2026-12-21 10:00 +01:00"), "{s}");
        assert!(s.contains("hides 2 items"), "{s}");
        // Every item suppressed: the category goes, the section stays.
        let none = assessment_report(
            &ReportInput {
                items: vec![finding(FindingKind::Cleartext, "a.example", "/users/9")],
                ..i.clone()
            },
            &[],
        );
        assert!(!none.contains("## MASVS-NETWORK"), "{none}");
        assert!(none.contains("## Suppressed"));
    }

    #[test]
    fn notes_appended() {
        let mut i = input(vec![]);
        i.notes = "## Write-up\n\nLogin ```bypassed``` <b>here</b>".into();
        let md = assessment_report(&i, &[]);
        // The rest of the file (the notes hold a heading of their own).
        let notes = &md[md.find("## Notes").unwrap()..];
        // Kept as written, inside a fence longer than any backtick run.
        assert!(
            notes.contains("````\n## Write-up\n\nLogin ```bypassed``` <b>here</b>\n````"),
            "{notes}"
        );
        assert!(md.trim_end().ends_with("````"), "the notes come last");
        // No notes: said so.
        let empty = assessment_report(&input(vec![]), &[]);
        assert!(section(&empty, "## Notes").contains("No notes"));
    }

    #[test]
    fn time_range_24_hour_with_utc_offset() {
        let md = assessment_report(&input(vec![]), &[]);
        assert!(
            md.contains("- Time range: 2026-12-21 09:05 +01:00 to 2026-12-21 17:40 +01:00"),
            "{md}"
        );
        assert!(md.contains("- Saved: 2026-12-21 18:02 +01:00"), "{md}");
        assert!(!md.contains(" PM") && !md.contains(" AM"));
        let west = time::macros::datetime!(2026-12-21 21:30 -05:30);
        let mut i = input(vec![]);
        i.range = Some((west, west));
        i.saved = west;
        assert!(assessment_report(&i, &[]).contains("2026-12-21 21:30 -05:30"));
        i.range = None;
        assert!(assessment_report(&i, &[]).contains("- Time range: none"));
    }

    #[test]
    fn secret_looking_text_listed_and_left_out_unless_ticked() {
        let mut i = input(vec![finding(
            FindingKind::Cleartext,
            "api.example",
            &format!("/k/{AWS}"),
        )]);
        i.notes = format!("key {AWS}");
        let mut a = Assessment::default();
        a.suppress(
            SuppressKey::note("com.shop", "n"),
            &format!("uses {AWS} on purpose"),
            plus_one(9, 0),
        )
        .unwrap();
        i.suppressions = a.suppressions;
        i.workspace = format!("ws {AWS}");
        let p = report_preview(&i);
        // The workspace name, the notes and the suppression's reason; the
        // path was redacted when the item was made.
        assert_eq!(p.secret_looking.len(), 3, "{p:?}");
        assert!(p.secret_looking.iter().all(|(_, rule)| *rule == "aws-key"));
        assert_eq!(p.labels.len(), 3);
        assert!(p.labels.iter().all(|l| !l.contains(AWS)), "{:?}", p.labels);
        let md = assessment_report(&i, &[]);
        assert!(!md.contains(AWS), "{md}");
        assert_eq!(
            md.matches("[left out: looks like aws-key]").count(),
            3,
            "{md}"
        );
        // Ticked: only that one comes back.
        let notes = p
            .secret_looking
            .iter()
            .zip(&p.labels)
            .find(|(_, l)| l.as_str() == "Your notes")
            .map(|((i, _), _)| *i)
            .unwrap();
        let md = assessment_report(&i, &[notes]);
        assert_eq!(md.matches(AWS).count(), 1, "{md}");
        assert!(section(&md, "## Notes").contains(AWS));
        // An index that isn't a secret-looking piece includes nothing.
        let others: Vec<usize> = (0..200)
            .filter(|n| p.secret_looking.iter().all(|(i, _)| i != n))
            .collect();
        let md = assessment_report(&i, &others);
        assert_eq!(md.matches("[left out").count(), 3, "{md}");
    }

    #[test]
    fn no_launcher_history_or_script_names() {
        // The input has no place for them, and the report never names them.
        let mut i = input(vec![finding(FindingKind::Cleartext, "a.example", "/")]);
        i.notes = "plain".into();
        let md = assessment_report(&i, &[]);
        let lower = md.to_lowercase();
        for word in ["launcher", "script", "history", "frida"] {
            assert!(!lower.contains(word), "{word} in {md}");
        }
        let src = include_str!("assessment.rs");
        let start = src.find("// ---- The assessment report").unwrap();
        let end = src.find("#[cfg(test)]\nmod tests").unwrap();
        let report_src = &src[start..end];
        for word in ["launcher", "ScriptStore", "history"] {
            assert!(!report_src.contains(word), "{word}");
        }
    }

    #[test]
    fn app_text_is_escaped_in_the_report() {
        let i = ReportInput {
            items: vec![
                ReportItem::note("com.x", "Path '/[a](javascript:x)': <img src=x> # h"),
                ReportItem::exported(ComponentKind::Service, "a`b|c"),
            ],
            apps: vec!["com.x</td>".into()],
            ..input(vec![])
        };
        let md = assessment_report(&i, &[]);
        assert!(!md.contains("](javascript"), "{md}");
        // Every `<` and `[` escaped.
        assert!(md.contains("\\<img") && !md.contains(" <img"), "{md}");
        assert!(md.contains("\\[a\\]"), "{md}");
        assert!(md.contains("`a'b\\|c`"), "{md}");
        // Names are code spans, where nothing is rendered.
        assert!(md.contains("- Apps: `com.x</td>`"), "{md}");
    }

    #[test]
    fn debug_shows_lengths_only() {
        let mut i = input(vec![finding(FindingKind::Cleartext, "secret.example", "/")]);
        i.notes = "hunter2".into();
        let d = format!("{i:?}");
        assert!(
            !d.contains("hunter2") && !d.contains("secret.example"),
            "{d}"
        );
    }

    /// Fix round 1: a rejection whose reason wasn't checked yet is said as
    /// such (an Info item, never a confirmed "unknown" Network issue), and
    /// a saved suppression of its app and host still hides it.
    #[test]
    fn unchecked_rejection_is_not_a_confirmed_issue_and_keeps_its_suppression() {
        let pinned = SuppressKey::reject(
            "com.shop",
            "a.test",
            &RejectReason::Pinning { config_pins: true },
        );
        let mut i = input(vec![]);
        i.suppressions = vec![Suppression {
            key: pinned.clone(),
            reason: "Pinning is wanted".into(),
            at: plus_one(10, 0),
        }];
        i.items = vec![
            ReportItem::reject_unchecked("com.shop", "A.test", &i.suppressions),
            ReportItem::reject_unchecked("com.shop", "b.test", &i.suppressions),
        ];
        assert_eq!(i.items[0].key, Some(pinned), "the saved reason's key");
        assert_eq!(i.items[1].key, None, "nothing to match: no key");
        let md = assessment_report(&i, &[]);
        assert!(
            !md.contains(&format!("## {}", Masvs::Network.title())),
            "never a confirmed Network issue: {md}"
        );
        assert!(!md.contains(RejectReason::Unknown.text()), "{md}");
        let info = section(&md, &format!("## {}", Masvs::Info.title()));
        assert!(info.contains(REASON_NOT_KNOWN), "{info}");
        assert!(info.contains("b.test"), "{info}");
        assert!(
            !info.contains("a.test"),
            "hidden by its suppression: {info}"
        );
        let s = section(&md, "## Suppressed");
        assert!(s.contains("hides 1 item here"), "{s}");
    }

    #[test]
    fn code_spans_drop_bidi_and_invisible_characters() {
        let i = ReportInput {
            apps: vec!["com.a\u{202e}b\u{200b}c".into()],
            ..input(vec![])
        };
        let md = assessment_report(&i, &[]);
        assert!(md.contains("- Apps: `com.abc`"), "{md}");
        assert!(!md.contains('\u{202e}') && !md.contains('\u{200b}'));
    }

    #[test]
    fn says_which_apps_app_analysis_covered() {
        let md = assessment_report(&input(vec![]), &[]);
        assert!(
            md.contains(&format!("- App analysis: {NOT_ANALYSED}")),
            "{md}"
        );
        let i = ReportInput {
            analysed: vec!["com.shop".into()],
            ..input(vec![])
        };
        let md = assessment_report(&i, &[]);
        assert!(
            md.contains(
                "- App analysis: `com.shop` (only the apps analysed in this window this run)"
            ),
            "{md}"
        );
    }
}
