//! The workspace manifest and scripts model: plain values, checked on read
//! and before write. Untrusted input (a bundle from someone else) comes
//! through `from_json`, which refuses what does not fit and never echoes
//! content in its errors. No recursion over input; no indexing.
#![deny(clippy::indexing_slicing)]

use std::collections::HashSet;
use std::fmt;

use aemu_avd::DeviceKind;
use aemu_certs::IdentityId;
use aemu_proxy::{MAX_ATTACHMENTS, is_attachment_name};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::secrets::{has_secret, rule_ids_in};
use crate::settings::valid_upstream_host;
use crate::{InterceptSettings, MAX_RULES, Preset, Rule, sanitize_line, valid_package_name};

/// `"format"` in `workspace.json`.
pub const WORKSPACE_FORMAT: &str = "aemu-workspace";
/// The manifest version written and the newest one read.
pub const WORKSPACE_VERSION: u32 = 1;
/// The file extension of a workspace bundle.
pub const BUNDLE_EXT: &str = "aemuworkspace";
/// The longest workspace name, in characters.
pub const MAX_WORKSPACE_NAME: usize = 80;
/// The largest manifest read, in bytes.
pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// The largest scripts file read or written, in bytes.
pub const MAX_SCRIPTS_BYTES: u64 = 1 << 20;
/// The largest notes text, in bytes.
pub const MAX_NOTES_BYTES: usize = 256 * 1024;
/// The most saved traffic parts in one workspace.
pub const MAX_TRAFFIC_PARTS: usize = 32;
/// The most capture parts in one workspace.
pub const MAX_CAPTURE_PARTS: usize = 64;
/// The most removed capture names a manifest remembers.
pub const MAX_REMOVED_CAPTURES: usize = 256;
/// The most entries in the Frida plan.
pub const MAX_FRIDA_PLAN: usize = 16;
/// The longest display string kept from a manifest, in characters.
const MAX_DISPLAY: usize = 255;

/// Why a workspace could not be read, written or changed. The texts name
/// parts and never repeat content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WorkspaceError {
    #[error("This is not a workspace")]
    NotAWorkspace,
    #[error("This workspace was made by a newer version of the app (format {0})")]
    NewerVersion(u32),
    #[error("{0}")]
    BadName(&'static str),
    #[error("This looks like it contains a secret, so it was not saved")]
    LooksSecret,
    #[error("The {0} is too large")]
    TooLarge(&'static str),
    #[error("The workspace is damaged: {0}")]
    Damaged(String),
    #[error("{0}")]
    Busy(String),
    #[error("The workspace was not found")]
    NotFound,
    #[error("The workspace could not be read or written: {0}")]
    Io(String),
    /// Refused, with the reason and the next step.
    #[error("{0}")]
    Refused(String),
}

/// A workspace's id: 16 lower-hex digits, also its folder name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// `Some` when `text` is exactly 16 lower-hex digits.
    pub fn parse(text: &str) -> Option<WorkspaceId> {
        (text.len() == 16 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then(|| WorkspaceId(text.to_owned()))
    }

    /// A new random id (`aws_lc_rs::rand`, the OS CSPRNG).
    pub(crate) fn random() -> Result<WorkspaceId, WorkspaceError> {
        let mut bytes = [0u8; 8];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| WorkspaceError::Io("the random number generator failed".into()))?;
        Ok(WorkspaceId(
            bytes.iter().map(|b| format!("{b:02x}")).collect(),
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for WorkspaceId {
    type Error = String;

    fn try_from(text: String) -> Result<WorkspaceId, String> {
        WorkspaceId::parse(&text).ok_or_else(|| "a workspace id is 16 lower-hex digits".to_owned())
    }
}

impl From<WorkspaceId> for String {
    fn from(id: WorkspaceId) -> String {
        id.0
    }
}

/// Where a workspace came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceOrigin {
    /// Made on this machine.
    Local,
    /// Imported from a bundle.
    Imported {
        /// The bundle's file name, for display (at most 255 characters).
        file: String,
        #[serde(with = "time::serde::rfc3339")]
        at: OffsetDateTime,
    },
}

/// The device a workspace was made for, as shown (the device itself is
/// found by `avd_id` on this machine, or not at all).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRef {
    pub avd_id: String,
    pub display_name: String,
    pub kind: DeviceKind,
    pub api_level: String,
    pub abi: String,
    pub profile_id: String,
}

/// The certificate identity in use; the key is never part of a workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRef {
    pub id: String,
    pub name: String,
    /// SHA-256 of the certificate, 64 lower-hex digits.
    pub fingerprint_sha256: String,
}

/// The proxy choices a workspace restores (no upstream CA path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceProxy {
    pub on: bool,
    #[serde(default)]
    pub upstream: Option<(String, u16)>,
    pub accept_invalid_upstream: bool,
    pub block_quic: bool,
}

/// A traffic session saved in the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficPart {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub saved: OffsetDateTime,
    pub flows: u64,
    /// Attachment names of the recorded traces saved with it.
    #[serde(default)]
    pub traces: Vec<String>,
    pub bytes: u64,
}

/// A raw capture file added to the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturePart {
    pub name: String,
    /// The original file name, for display only.
    pub from: String,
    pub size: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub added: OffsetDateTime,
}

/// `workspace.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub format: String,
    pub version: u32,
    pub app: String,
    pub id: WorkspaceId,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated: OffsetDateTime,
    pub origin: WorkspaceOrigin,
    #[serde(default)]
    pub device: Option<DeviceRef>,
    #[serde(default)]
    pub start_snapshot: Option<String>,
    #[serde(default)]
    pub identity: Option<IdentityRef>,
    #[serde(default)]
    pub ca_installed: bool,
    pub proxy: WorkspaceProxy,
    #[serde(default)]
    pub traffic: Vec<TrafficPart>,
    #[serde(default)]
    pub captures: Vec<CapturePart>,
    /// The `from` names of captures removed from the workspace (newest
    /// last, at most `MAX_REMOVED_CAPTURES`): a Save doesn't add them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_captures: Vec<String>,
}

/// Just enough of a file to tell what it is, before the rest is read.
#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    format: String,
    #[serde(default)]
    version: u32,
}

/// Checks a name the user typed: trimmed, 1 to [`MAX_WORKSPACE_NAME`]
/// characters, no control or invisible characters (the set `sanitize_line`
/// changes), and nothing that looks like a secret. Returns the trimmed name.
pub fn check_name(raw: &str) -> Result<String, WorkspaceError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(WorkspaceError::BadName("Enter a name"));
    }
    if name.chars().count() > MAX_WORKSPACE_NAME {
        return Err(WorkspaceError::BadName("Use at most 80 characters"));
    }
    if name
        .chars()
        .any(|c| c.is_control() || aemu_adb::is_invisible_format(c))
    {
        return Err(WorkspaceError::BadName(
            "Use visible characters and plain spaces only",
        ));
    }
    if has_secret(name) {
        return Err(WorkspaceError::LooksSecret);
    }
    Ok(name.to_owned())
}

/// A part's name: `prefix`, `-`, then 1 to 62 of `a-z`, `0-9`, `-` (it is
/// also the part's file name, so nothing else is allowed).
pub fn is_part_name(name: &str, prefix: char) -> bool {
    let mut chars = name.chars();
    chars.next() == Some(prefix) && prefix.is_ascii_lowercase() && chars.next() == Some('-') && {
        let rest = chars.as_str();
        (1..=62).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }
}

/// The app's snapshot-name rule: 1 to 40 bytes of letters, digits, `-`, `_`.
pub fn is_snapshot_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A display string made plain and cut to [`MAX_DISPLAY`] characters.
pub(crate) fn display(text: &str) -> String {
    sanitize_line(text, false)
        .chars()
        .take(MAX_DISPLAY)
        .collect()
}

fn damaged(what: &str) -> WorkspaceError {
    WorkspaceError::Damaged(what.to_owned())
}

fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl WorkspaceManifest {
    /// Reads and checks a manifest. Refuses another format
    /// (`NotAWorkspace`), a newer version (`NewerVersion`), and anything
    /// that breaks a rule or a cap (`Damaged`, `TooLarge`, `BadName`).
    /// Display strings are made plain and cut to 255 characters.
    pub fn from_json(bytes: &[u8]) -> Result<Self, WorkspaceError> {
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(WorkspaceError::TooLarge("manifest"));
        }
        let header: Header =
            serde_json::from_slice(bytes).map_err(|_| WorkspaceError::NotAWorkspace)?;
        if header.format != WORKSPACE_FORMAT {
            return Err(WorkspaceError::NotAWorkspace);
        }
        if header.version > WORKSPACE_VERSION {
            return Err(WorkspaceError::NewerVersion(header.version));
        }
        let mut m: WorkspaceManifest =
            serde_json::from_slice(bytes).map_err(|_| damaged("the manifest does not fit"))?;
        m.check()?;
        Ok(m)
    }

    /// The manifest as pretty JSON. Refuses (`LooksSecret`) text a secret
    /// rule matches, and anything `from_json` would refuse.
    pub fn to_json(&self) -> Result<Vec<u8>, WorkspaceError> {
        let mut copy = self.clone();
        copy.check()?;
        let bytes = serde_json::to_vec_pretty(&copy)
            .map_err(|_| WorkspaceError::Io("the manifest could not be written".into()))?;
        let text = String::from_utf8_lossy(&bytes);
        // The whole text, not only the first 4 KiB `has_secret` reads.
        if !rule_ids_in(&text).is_empty() {
            return Err(WorkspaceError::LooksSecret);
        }
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(WorkspaceError::TooLarge("manifest"));
        }
        Ok(bytes)
    }

    /// Applies every rule, cleaning display strings in place.
    fn check(&mut self) -> Result<(), WorkspaceError> {
        if self.format != WORKSPACE_FORMAT {
            return Err(WorkspaceError::NotAWorkspace);
        }
        if self.version > WORKSPACE_VERSION {
            return Err(WorkspaceError::NewerVersion(self.version));
        }
        self.name = check_name(&self.name)?;
        // A date ahead of now would keep every capture out of a Save.
        self.created = self.created.min(OffsetDateTime::now_utc());
        self.app = display(&self.app);
        if let WorkspaceOrigin::Imported { file, .. } = &mut self.origin {
            *file = display(file);
        }
        if let Some(d) = &mut self.device {
            if !aemu_avd::is_safe_id(&d.avd_id) {
                return Err(damaged("the device id is not usable"));
            }
            d.display_name = display(&d.display_name);
            d.api_level = display(&d.api_level);
            d.abi = display(&d.abi);
            d.profile_id = display(&d.profile_id);
        }
        if let Some(s) = &self.start_snapshot
            && !is_snapshot_name(s)
        {
            return Err(damaged("the start snapshot name is not usable"));
        }
        if let Some(i) = &mut self.identity {
            if IdentityId::parse(&i.id).is_none() {
                return Err(damaged("the certificate identity id is not usable"));
            }
            if !is_hex64(&i.fingerprint_sha256) {
                return Err(damaged("the certificate fingerprint is not usable"));
            }
            i.name = display(&i.name);
        }
        if let Some((host, port)) = &self.proxy.upstream
            && (!valid_upstream_host(host) || *port == 0)
        {
            return Err(damaged("the upstream proxy is not usable"));
        }
        self.check_parts()
    }

    fn check_parts(&mut self) -> Result<(), WorkspaceError> {
        if self.traffic.len() > MAX_TRAFFIC_PARTS {
            return Err(WorkspaceError::TooLarge("list of traffic sessions"));
        }
        if self.captures.len() > MAX_CAPTURE_PARTS {
            return Err(WorkspaceError::TooLarge("list of captures"));
        }
        let mut seen = HashSet::new();
        for part in &self.traffic {
            if !is_part_name(&part.name, 't') {
                return Err(damaged("a traffic part name is not usable"));
            }
            if !seen.insert(part.name.as_str()) {
                return Err(damaged("a traffic part name is used twice"));
            }
            if part.traces.len() > MAX_ATTACHMENTS {
                return Err(WorkspaceError::TooLarge("list of traces"));
            }
            let mut traces = HashSet::new();
            for t in &part.traces {
                if !is_attachment_name(t) || !traces.insert(t.as_str()) {
                    return Err(damaged("a trace name is not usable or is used twice"));
                }
            }
        }
        let mut seen = HashSet::new();
        for part in &mut self.captures {
            if !is_part_name(&part.name, 'c') {
                return Err(damaged("a capture name is not usable"));
            }
            if !seen.insert(part.name.clone()) {
                return Err(damaged("a capture name is used twice"));
            }
            part.from = display(&part.from);
        }
        if self.removed_captures.len() > MAX_REMOVED_CAPTURES {
            return Err(WorkspaceError::TooLarge("list of removed captures"));
        }
        for from in &mut self.removed_captures {
            *from = display(from);
        }
        Ok(())
    }
}

/// One app's Frida plan: what to run on it when the workspace is opened.
///
/// Its shape is M5's and stays so (M6 decision 9): `unpin` is the only
/// bypass part a workspace keeps (root and screenshot bypasses and custom
/// scripts are not saved), so a 1.3.0 `scripts.json` loads unchanged and
/// a 1.4.0 one opens in 1.3.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FridaPlanEntry {
    pub package: String,
    #[serde(default)]
    pub unpin: bool,
    #[serde(default)]
    pub presets: Vec<Preset>,
}

/// `scripts.json`: Match & Replace rules, the Intercept choices and the
/// Frida plan. Nothing here switches anything on by itself.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceScripts {
    pub rules: Vec<Rule>,
    pub intercept: InterceptSettings,
    pub frida: Vec<FridaPlanEntry>,
}

impl fmt::Debug for WorkspaceScripts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceScripts")
            .field("rules", &self.rules.len())
            .field("frida", &self.frida)
            .finish_non_exhaustive()
    }
}

/// `InterceptSettings` as saved (it has no serde of its own).
#[derive(Serialize, Deserialize)]
#[serde(default)]
struct InterceptFile {
    auto_forward_secs: u16,
    responses: bool,
    requests: bool,
    skip_static: bool,
    pause_when: String,
}

impl Default for InterceptFile {
    fn default() -> Self {
        InterceptFile::from(&InterceptSettings::default())
    }
}

impl From<&InterceptSettings> for InterceptFile {
    fn from(s: &InterceptSettings) -> Self {
        InterceptFile {
            auto_forward_secs: s.auto_forward_secs,
            responses: s.responses,
            requests: s.requests,
            skip_static: s.skip_static,
            pause_when: s.pause_when.clone(),
        }
    }
}

impl From<InterceptFile> for InterceptSettings {
    fn from(f: InterceptFile) -> Self {
        InterceptSettings {
            auto_forward_secs: f.auto_forward_secs,
            responses: f.responses,
            requests: f.requests,
            skip_static: f.skip_static,
            pause_when: f.pause_when,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ScriptsFile {
    #[serde(default)]
    rules: Vec<Rule>,
    #[serde(default)]
    intercept: InterceptFile,
    #[serde(default)]
    frida: Vec<FridaPlanEntry>,
}

impl WorkspaceScripts {
    /// Reads and checks a scripts file (at most [`MAX_SCRIPTS_BYTES`]).
    pub fn from_json(bytes: &[u8]) -> Result<Self, WorkspaceError> {
        if bytes.len() as u64 > MAX_SCRIPTS_BYTES {
            return Err(WorkspaceError::TooLarge("scripts file"));
        }
        let file: ScriptsFile =
            serde_json::from_slice(bytes).map_err(|_| damaged("the scripts do not fit"))?;
        let scripts = WorkspaceScripts {
            rules: file.rules,
            intercept: file.intercept.into(),
            frida: file.frida,
        };
        scripts.check()?;
        Ok(scripts)
    }

    /// The scripts as pretty JSON, after the same checks.
    pub fn to_json(&self) -> Result<Vec<u8>, WorkspaceError> {
        self.check()?;
        let file = ScriptsFile {
            rules: self.rules.clone(),
            intercept: InterceptFile::from(&self.intercept),
            frida: self.frida.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file)
            .map_err(|_| WorkspaceError::Io("the scripts could not be written".into()))?;
        if bytes.len() as u64 > MAX_SCRIPTS_BYTES {
            return Err(WorkspaceError::TooLarge("scripts file"));
        }
        Ok(bytes)
    }

    fn check(&self) -> Result<(), WorkspaceError> {
        if self.rules.len() > MAX_RULES {
            return Err(WorkspaceError::TooLarge("list of rules"));
        }
        if self.frida.len() > MAX_FRIDA_PLAN {
            return Err(WorkspaceError::TooLarge("Frida plan"));
        }
        for entry in &self.frida {
            if !valid_package_name(&entry.package) {
                return Err(damaged("a package name in the Frida plan is not usable"));
            }
            if entry.presets.len() > Preset::ALL.len() {
                return Err(WorkspaceError::TooLarge("list of presets"));
            }
        }
        // The checks the settings path runs on the same data.
        if self.intercept.problem().is_some() {
            return Err(damaged("the Intercept settings are not usable"));
        }
        if let Err(errors) = crate::rules::compile(&self.rules) {
            let index = errors.first().map_or(0, |e| e.index);
            return Err(WorkspaceError::Damaged(format!(
                "rule {} is not usable",
                index + 1
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::{MatchMode, RuleSide, RuleTarget};
    use time::macros::datetime;

    fn manifest() -> WorkspaceManifest {
        WorkspaceManifest {
            format: WORKSPACE_FORMAT.into(),
            version: WORKSPACE_VERSION,
            app: "AndroidEmulator 1.1.0".into(),
            id: WorkspaceId::parse("0123456789abcdef").unwrap(),
            name: "Bank app test".into(),
            created: datetime!(2026-12-17 10:00:00 UTC),
            updated: datetime!(2026-12-17 11:30:00 UTC),
            origin: WorkspaceOrigin::Imported {
                file: "bank.aemuworkspace".into(),
                at: datetime!(2026-12-18 09:00:00 UTC),
            },
            device: Some(DeviceRef {
                avd_id: "research-1".into(),
                display_name: "Pixel 8 (Research)".into(),
                kind: DeviceKind::Research,
                api_level: "36".into(),
                abi: "arm64-v8a".into(),
                profile_id: "pixel_8".into(),
            }),
            start_snapshot: Some("clean_start".into()),
            identity: Some(IdentityRef {
                id: "fedcba9876543210".into(),
                name: "Lab CA".into(),
                fingerprint_sha256: "ab".repeat(32),
            }),
            ca_installed: true,
            proxy: WorkspaceProxy {
                on: true,
                upstream: Some(("127.0.0.1".into(), 8080)),
                accept_invalid_upstream: false,
                block_quic: true,
            },
            traffic: vec![TrafficPart {
                name: "t-first".into(),
                saved: datetime!(2026-12-17 10:30:00 UTC),
                flows: 12,
                traces: vec!["trace-1".into()],
                bytes: 4096,
            }],
            captures: vec![CapturePart {
                name: "c-one".into(),
                from: "boot.pcap".into(),
                size: 99,
                added: datetime!(2026-12-17 10:45:00 UTC),
            }],
            removed_captures: Vec::new(),
        }
    }

    fn json_of(m: &WorkspaceManifest) -> serde_json::Value {
        serde_json::to_value(m).unwrap()
    }

    fn from_value(v: &serde_json::Value) -> Result<WorkspaceManifest, WorkspaceError> {
        WorkspaceManifest::from_json(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn manifest_roundtrips() {
        let m = manifest();
        let bytes = m.to_json().unwrap();
        assert_eq!(WorkspaceManifest::from_json(&bytes).unwrap(), m);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("2026-12-17T10:00:00Z"), "RFC 3339 times");
    }

    #[test]
    fn other_format_is_not_a_workspace() {
        let mut v = json_of(&manifest());
        v["format"] = "something-else".into();
        assert_eq!(from_value(&v), Err(WorkspaceError::NotAWorkspace));
        assert_eq!(
            WorkspaceManifest::from_json(b"[1, 2]"),
            Err(WorkspaceError::NotAWorkspace)
        );
        assert_eq!(
            WorkspaceManifest::from_json(b"not json"),
            Err(WorkspaceError::NotAWorkspace)
        );
    }

    #[test]
    fn newer_version_is_refused_naming_it() {
        let mut v = json_of(&manifest());
        v["version"] = 2.into();
        // Even if the rest no longer fits what this version knows.
        v["proxy"] = "changed".into();
        let err = from_value(&v).unwrap_err();
        assert_eq!(err, WorkspaceError::NewerVersion(2));
        assert!(err.to_string().contains("format 2"), "{err}");
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let mut v = json_of(&manifest());
        v["future"] = serde_json::json!({"a": 1});
        v["proxy"]["more"] = true.into();
        assert_eq!(from_value(&v).unwrap(), manifest());
    }

    #[test]
    fn name_rules() {
        assert_eq!(check_name("  Bank  ").unwrap(), "Bank");
        assert!(check_name(&"a".repeat(80)).is_ok());
        for bad in [
            "".to_string(),
            "   ".to_string(),
            "a".repeat(81),
            "left\u{202e}right".to_string(),
            "tab\there".to_string(),
        ] {
            assert!(
                matches!(check_name(&bad), Err(WorkspaceError::BadName(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn manifest_with_secret_looking_name_is_refused() {
        let mut m = manifest();
        m.name = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        assert_eq!(m.to_json(), Err(WorkspaceError::LooksSecret));
        let mut v = json_of(&manifest());
        v["name"] = m.name.clone().into();
        assert_eq!(from_value(&v), Err(WorkspaceError::LooksSecret));
        let text = WorkspaceError::LooksSecret.to_string();
        assert!(!text.contains("AKIA"));
    }

    #[test]
    fn secret_in_another_field_is_refused_on_write() {
        let mut m = manifest();
        m.captures[0].from = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        assert_eq!(m.to_json(), Err(WorkspaceError::LooksSecret));
    }

    #[test]
    fn secret_late_in_manifest_is_refused() {
        let mut m = manifest();
        m.captures = (0..30)
            .map(|i| CapturePart {
                name: format!("c-{i}"),
                from: format!("{}-{i}.pcap", "x".repeat(120)),
                ..manifest().captures[0].clone()
            })
            .collect();
        let late = m.captures.len() - 1;
        m.captures[late].from = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let plain = serde_json::to_string_pretty(&m).unwrap();
        assert!(plain.len() > 4096 + 1024, "the secret must lie past 4 KiB");
        assert_eq!(m.to_json(), Err(WorkspaceError::LooksSecret));
    }

    #[test]
    fn invalid_upstream_host_is_refused() {
        for bad in [
            "\u{430}pple.com",
            "a b",
            "127.0.0.1 (this computer) evil.example",
            "user@host",
            "host/path",
            "",
        ] {
            let mut m = manifest();
            m.proxy.upstream = Some((bad.into(), 8080));
            assert!(
                matches!(m.to_json(), Err(WorkspaceError::Damaged(_))),
                "{bad:?}"
            );
            let mut v = json_of(&manifest());
            v["proxy"]["upstream"] = serde_json::json!([bad, 8080]);
            assert!(
                matches!(from_value(&v), Err(WorkspaceError::Damaged(_))),
                "{bad:?}"
            );
        }
        for good in ["proxy.example.com", "127.0.0.1", "[::1]", "::1"] {
            let mut m = manifest();
            m.proxy.upstream = Some((good.into(), 8080));
            assert!(m.to_json().is_ok(), "{good:?}");
        }
    }

    #[test]
    fn trace_names_follow_the_session_rule() {
        for bad in ["trace-1.jsonl", "T", "a/b", "", "\u{430}bc", "con.x"] {
            let mut m = manifest();
            m.traffic[0].traces = vec![bad.into()];
            assert!(
                matches!(m.to_json(), Err(WorkspaceError::Damaged(_))),
                "{bad:?}"
            );
        }
        let mut m = manifest();
        m.traffic[0].traces = vec!["trace-1".into(), "trace-1".into()];
        assert!(matches!(m.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut m = manifest();
        m.traffic[0].traces = (0..=aemu_proxy::MAX_ATTACHMENTS)
            .map(|i| format!("trace-{i}"))
            .collect();
        assert!(matches!(m.to_json(), Err(WorkspaceError::TooLarge(_))));
        let mut m = manifest();
        m.traffic[0].traces = (0..aemu_proxy::MAX_ATTACHMENTS)
            .map(|i| format!("trace-{i}"))
            .collect();
        assert!(m.to_json().is_ok());
    }

    #[test]
    fn name_limit_text_names_the_constant() {
        let Err(WorkspaceError::BadName(text)) = check_name(&"a".repeat(MAX_WORKSPACE_NAME + 1))
        else {
            panic!("expected BadName");
        };
        assert!(text.contains(&MAX_WORKSPACE_NAME.to_string()), "{text}");
    }

    #[test]
    fn part_names_need_our_prefix() {
        assert!(is_part_name("t-ok", 't'));
        assert!(is_part_name("c-a-1", 'c'));
        assert!(is_part_name(&format!("t-{}", "a".repeat(62)), 't'));
        for bad in ["con", "t-../x", "t-A", "x-ok", "t-", "t-a b"] {
            assert!(!is_part_name(bad, 't'), "{bad}");
        }
        assert!(!is_part_name(&"a".repeat(65), 't'));
        assert!(!is_part_name(&format!("t-{}", "a".repeat(63)), 't'));
        assert!(!is_part_name("t-ok", 'c'));
    }

    #[test]
    fn avd_id_must_be_safe() {
        for bad in ["../x", "a/b", "", "con"] {
            let mut v = json_of(&manifest());
            v["device"]["avd_id"] = bad.into();
            assert!(
                matches!(from_value(&v), Err(WorkspaceError::Damaged(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn snapshot_name_rule_matches_the_app() {
        // aemu-app's `snapshot_name_rule_matches_the_workspace_rule` checks
        // the app's own rule on the same inputs.
        let long40 = "a".repeat(40);
        let long41 = "a".repeat(41);
        let table: [(&str, bool); 9] = [
            ("", false),
            ("a", true),
            ("before-update_2", true),
            ("a b", false),
            ("../x", false),
            ("a.b", false),
            ("x\u{202e}y", false),
            (long40.as_str(), true),
            (long41.as_str(), false),
        ];
        for (name, want) in table {
            assert_eq!(is_snapshot_name(name), want, "{name:?}");
        }
        let mut v = json_of(&manifest());
        v["start_snapshot"] = "a b".into();
        assert!(matches!(from_value(&v), Err(WorkspaceError::Damaged(_))));
    }

    #[test]
    fn identity_and_display_strings_are_checked() {
        let mut v = json_of(&manifest());
        v["identity"]["id"] = "XYZ".into();
        assert!(matches!(from_value(&v), Err(WorkspaceError::Damaged(_))));
        let mut v = json_of(&manifest());
        v["identity"]["fingerprint_sha256"] = "AB".repeat(32).into();
        assert!(matches!(from_value(&v), Err(WorkspaceError::Damaged(_))));
        let mut v = json_of(&manifest());
        v["device"]["display_name"] = format!("x\u{202e}{}", "y".repeat(400)).into();
        let m = from_value(&v).unwrap();
        let shown = m.device.unwrap().display_name;
        assert_eq!(shown.chars().count(), 255);
        assert!(!shown.contains('\u{202e}'));
    }

    #[test]
    fn duplicate_parts_are_damaged() {
        let mut m = manifest();
        let again = m.traffic[0].clone();
        m.traffic.push(again);
        assert!(matches!(m.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut m = manifest();
        let again = m.captures[0].clone();
        m.captures.push(again);
        assert!(matches!(m.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut m = manifest();
        m.traffic[0].name = "t-../x".into();
        assert!(matches!(m.to_json(), Err(WorkspaceError::Damaged(_))));
    }

    #[test]
    fn lists_over_caps_are_refused() {
        let mut m = manifest();
        m.traffic = (0..=MAX_TRAFFIC_PARTS)
            .map(|i| TrafficPart {
                name: format!("t-{i}"),
                ..manifest().traffic[0].clone()
            })
            .collect();
        assert!(matches!(m.to_json(), Err(WorkspaceError::TooLarge(_))));
        let mut m = manifest();
        m.captures = (0..=MAX_CAPTURE_PARTS)
            .map(|i| CapturePart {
                name: format!("c-{i}"),
                ..manifest().captures[0].clone()
            })
            .collect();
        assert!(matches!(m.to_json(), Err(WorkspaceError::TooLarge(_))));
        let big = vec![b' '; MAX_MANIFEST_BYTES as usize + 1];
        assert_eq!(
            WorkspaceManifest::from_json(&big),
            Err(WorkspaceError::TooLarge("manifest"))
        );
    }

    #[test]
    fn workspace_ids_are_16_lower_hex() {
        assert!(WorkspaceId::parse("0123456789abcdef").is_some());
        for bad in [
            "",
            "0123456789ABCDEF",
            "0123456789abcde",
            "0123456789abcdeg",
        ] {
            assert!(WorkspaceId::parse(bad).is_none(), "{bad}");
        }
        let id = WorkspaceId::random().unwrap();
        assert!(WorkspaceId::parse(id.as_str()).is_some());
        assert_ne!(id, WorkspaceId::random().unwrap());
    }

    fn rule(i: usize) -> Rule {
        Rule {
            name: format!("rule {i}"),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }
    }

    fn scripts() -> WorkspaceScripts {
        WorkspaceScripts {
            rules: vec![rule(1), rule(2)],
            intercept: InterceptSettings {
                auto_forward_secs: 90,
                responses: true,
                requests: false,
                skip_static: false,
                pause_when: "host:example.com".into(),
            },
            frida: vec![FridaPlanEntry {
                package: "com.example.app".into(),
                unpin: true,
                presets: vec![Preset::Crypto, Preset::Network],
            }],
        }
    }

    #[test]
    fn scripts_roundtrip_and_caps() {
        let s = scripts();
        let back = WorkspaceScripts::from_json(&s.to_json().unwrap()).unwrap();
        assert_eq!(back, s);
        // Missing parts take their defaults.
        let empty = WorkspaceScripts::from_json(b"{}").unwrap();
        assert!(empty.rules.is_empty() && empty.frida.is_empty());
        assert_eq!(empty.intercept, InterceptSettings::default());

        let mut many = scripts();
        many.rules = (0..=MAX_RULES).map(rule).collect();
        assert!(matches!(many.to_json(), Err(WorkspaceError::TooLarge(_))));
        let mut plan = scripts();
        plan.frida = (0..=MAX_FRIDA_PLAN)
            .map(|i| FridaPlanEntry {
                package: format!("com.example.app{i}"),
                unpin: false,
                presets: vec![],
            })
            .collect();
        assert!(matches!(plan.to_json(), Err(WorkspaceError::TooLarge(_))));
        let big = vec![b' '; MAX_SCRIPTS_BYTES as usize + 1];
        assert_eq!(
            WorkspaceScripts::from_json(&big),
            Err(WorkspaceError::TooLarge("scripts file"))
        );
    }

    #[test]
    fn bad_intercept_or_rule_is_refused() {
        let mut s = scripts();
        s.intercept.auto_forward_secs = 0;
        assert!(matches!(s.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut s = scripts();
        s.intercept.pause_when = "host:a\u{7}b".into();
        assert!(matches!(s.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut s = scripts();
        s.rules[0].mode = MatchMode::Regex;
        s.rules[0].find = "(".into();
        assert!(matches!(s.to_json(), Err(WorkspaceError::Damaged(_))));
        let mut s = scripts();
        s.rules[0].name = "n".repeat(10_000);
        assert!(matches!(s.to_json(), Err(WorkspaceError::Damaged(_))));
        let text = br#"{"intercept":{"auto_forward_secs":0}}"#;
        assert!(matches!(
            WorkspaceScripts::from_json(text),
            Err(WorkspaceError::Damaged(_))
        ));
    }

    #[test]
    fn m5_frida_plan_with_unpin_still_loads() {
        // A 1.3.0 `scripts.json`: Unpin is a flag, the presets their ids.
        let text = br#"{"frida":[{"package":"com.example.app","unpin":true,"presets":["crypto","prefs"]},{"package":"com.example.other","unpin":true}]}"#;
        let s = WorkspaceScripts::from_json(text).unwrap();
        assert_eq!(
            s.frida,
            vec![
                FridaPlanEntry {
                    package: "com.example.app".into(),
                    unpin: true,
                    presets: vec![Preset::Crypto, Preset::Prefs],
                },
                FridaPlanEntry {
                    package: "com.example.other".into(),
                    unpin: true,
                    presets: vec![],
                },
            ]
        );
        // And it is written back in the same shape.
        let back = String::from_utf8(s.to_json().unwrap()).unwrap();
        assert!(back.contains(r#""unpin": true"#), "{back}");
        assert!(
            !back.contains("parts") && !back.contains("bypass"),
            "{back}"
        );
    }

    #[test]
    fn bad_package_in_frida_plan_is_refused() {
        for bad in ["", "../x", "com..app", "1com.app", "a b"] {
            let mut s = scripts();
            s.frida[0].package = bad.into();
            assert!(
                matches!(s.to_json(), Err(WorkspaceError::Damaged(_))),
                "{bad:?}"
            );
        }
        let text = br#"{"frida":[{"package":"../x"}]}"#;
        assert!(matches!(
            WorkspaceScripts::from_json(text),
            Err(WorkspaceError::Damaged(_))
        ));
    }
}
