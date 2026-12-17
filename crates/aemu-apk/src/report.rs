//! The app report: the manifest, classified permissions, exported
//! components and the network security config of an APK (with its
//! splits), and short notes on what they expose.
//!
//! The report never reads safer than Android enforces: where the model
//! can't tell (a config it couldn't read, values that differ by device
//! configuration, a debuggable flag that may be on), it takes the more
//! exposed reading and says so in a note.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::apk::quoted;
use crate::manifest::{Component, ComponentKind, Manifest, NOTE_NSC_INCOMPLETE};
use crate::permissions::{
    ClassifiedPermission, PermissionClass, classify, classify_permissions, guards,
};
use crate::{
    ApkError, DomainRules, MAX_ARSC_BYTES, MAX_MANIFEST_BYTES, MAX_XML_RES_BYTES,
    NetworkSecurityConfig, PackageFacts, XmlElement, manifest_from_xml, open_apk, package_facts,
    parse_arsc, parse_axml, parse_nsc, render_xml,
};

/// Most bytes of manifest text kept for display.
pub const MAX_MANIFEST_TEXT: usize = 2 << 20;

/// Fixed note texts.
pub const NOTE_DEBUGGABLE: &str =
    "Debuggable: any app on this device can be debugged with run-as and JDWP";
pub const NOTE_BACKUP: &str = "allowBackup is on: adb backup can copy the app's data";
pub const NOTE_CLEARTEXT: &str = "Cleartext HTTP is allowed";
pub const NOTE_CLEARTEXT_SOME: &str = "Cleartext HTTP is allowed for some domains";
pub const NOTE_USER_TRUST: &str = "Trusts user-installed certificates";
pub const NOTE_UNKNOWN_PERMISSION: &str = "Protected by a permission another app defines";
pub const NOTE_NSC_UNREADABLE: &str = "Couldn't read the network security config";
pub const NOTE_NSC_DIFFERS: &str =
    "The network security config differs by device configuration (shown: the more exposed reading)";
pub const NOTE_INCOMPLETE: &str =
    "Report incomplete: part of the app wasn't checked (see the notes below)";

/// Most components named in "protected by a permission another app
/// defines" notes; the rest are counted.
const MAX_UNKNOWN_NOTES: usize = 20;
/// Most pin expiration dates noted.
const MAX_EXPIRY_NOTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteLevel {
    Info,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub level: NoteLevel,
    pub text: String,
}

/// An exported component and whether other apps can reach it freely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedComponent {
    pub component: Component,
    /// Exported with no permission, or only with one any app can get (a
    /// normal level) or define (another app's). Providers: both the read
    /// and the write side are like that.
    pub unprotected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppReport {
    pub manifest: Manifest,
    pub permissions: Vec<ClassifiedPermission>,
    pub exported: Vec<ExportedComponent>,
    /// The network security config of the default configuration, when it
    /// could be read. When there are several candidate files, or one
    /// couldn't be read, the notes give the merged, more exposed verdict;
    /// verdicts come from the notes, not from this alone.
    pub nsc: Option<NetworkSecurityConfig>,
    /// Warnings first, then information, then the manifest's own notes.
    pub notes: Vec<Note>,
    pub package: PackageFacts,
    pub splits: Vec<PackageFacts>,
    pub manifest_text: String,
    pub manifest_cut: bool,
    /// Everything that can matter was checked. False when the manifest
    /// model is incomplete or a split couldn't be checked; a note says why.
    pub complete: bool,
}

/// A date as (year, month, day).
pub(crate) type Date = (i64, u32, u32);

/// One candidate network security config file, as read.
#[derive(Debug, Clone)]
pub(crate) enum NscFile {
    /// No file: the platform defaults.
    Defaults,
    Parsed(NetworkSecurityConfig),
    /// Missing, damaged or not a resource path.
    Unreadable,
}

/// What `assess` finds in a manifest and its configs.
#[derive(Debug)]
pub(crate) struct Assessment {
    pub permissions: Vec<ClassifiedPermission>,
    pub exported: Vec<ExportedComponent>,
    pub notes: Vec<Note>,
    pub complete: bool,
}

/// Today's date (UTC) from the system clock.
pub(crate) fn today() -> Date {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    civil_from_days(i64::try_from(secs / 86_400).unwrap_or(0))
}

/// The date of day `z` counted from 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil_from_days(z: i64) -> Date {
    let z = z.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// A `pin-set` `expiration` (`yyyy-MM-dd`, digits only). `None` for
/// anything else, which counts as expired (Android refuses the config or
/// reads another date; either way the pins aren't sure to hold).
fn parse_date(s: &str) -> Option<Date> {
    let num = |p: Option<&str>| -> Option<i64> {
        let p = p?;
        if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let mut parts = s.split('-');
    let (y, m, d) = (num(parts.next())?, num(parts.next())?, num(parts.next())?);
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some((y, u32::try_from(m).ok()?, u32::try_from(d).ok()?))
}

/// What one network security config (or the platform defaults) lets
/// through.
#[derive(Debug, Clone, Default)]
struct Trust {
    cleartext_base: bool,
    cleartext_any: bool,
    user: bool,
    /// Domains (name, includeSubdomains) whose pins Android enforces.
    pinned: BTreeSet<(String, bool)>,
}

impl Trust {
    /// The most permissive reading: what's shown when a config can't be
    /// checked.
    fn open() -> Trust {
        Trust {
            cleartext_base: true,
            cleartext_any: true,
            user: true,
            pinned: BTreeSet::new(),
        }
    }
}

/// The platform defaults (no `networkSecurityConfig`): cleartext as the
/// manifest flag says, the user store up to targetSdk 23.
fn default_trust(m: &Manifest) -> Trust {
    Trust {
        cleartext_base: m.app.cleartext_allowed,
        cleartext_any: m.app.cleartext_allowed,
        user: m.exposure_target_sdk <= 23,
        pinned: BTreeSet::new(),
    }
}

/// One config file, with what it leaves unset filled the way
/// `NetworkSecurityConfig.getDefaultBuilder` fills it (cleartext below
/// targetSdk 28, the user store up to 23; the manifest's
/// usesCleartextTraffic doesn't apply then). `debug-overrides` counts when
/// the app may be debuggable. Pin expiration dates go into `expiries`
/// (date -> expired).
fn file_trust(
    m: &Manifest,
    n: &NetworkSecurityConfig,
    today: Date,
    expiries: &mut BTreeMap<String, bool>,
) -> Trust {
    let target = m.exposure_target_sdk;
    let debug_user = m.app.debuggable && n.debug_overrides_user;
    let debug_pins = m.app.debuggable && n.debug_overrides_pins;
    let cleartext = |r: &DomainRules| r.cleartext.unwrap_or(target < 28);
    let user =
        |r: &DomainRules| debug_user || r.trusts_user || (!r.anchors_explicit && target <= 23);
    let mut t = Trust {
        cleartext_base: cleartext(&n.base),
        cleartext_any: cleartext(&n.base),
        user: user(&n.base),
        pinned: BTreeSet::new(),
    };
    for d in &n.domains {
        t.cleartext_any |= cleartext(&d.rules);
        t.user |= user(&d.rules);
        let Some(pins) = d.pins.as_ref().filter(|p| p.pins > 0) else {
            continue;
        };
        let expired = match &pins.expiration {
            None => false,
            Some(e) => {
                let expired = parse_date(e).is_none_or(|date| date <= today);
                if expiries.len() < MAX_EXPIRY_NOTES || expiries.contains_key(e) {
                    expiries.insert(e.clone(), expired);
                }
                expired
            }
        };
        // Pins past their date, or overridden by a trusted anchor, don't
        // hold.
        if expired || d.rules.overrides_pins || debug_pins {
            continue;
        }
        for (name, sub) in &d.domains {
            t.pinned.insert((name.clone(), *sub));
        }
    }
    t
}

fn warn(text: String) -> Note {
    Note {
        level: NoteLevel::Warn,
        text,
    }
}

fn info(text: String) -> Note {
    Note {
        level: NoteLevel::Info,
        text,
    }
}

/// "1 thing" or "N things".
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Whether `perm` (none, or a name) lets any app in, and the name when it
/// is another app's.
fn weak<'a>(m: &Manifest, perm: Option<&'a String>) -> (bool, Option<&'a str>) {
    match perm {
        None => (true, None),
        Some(name) => {
            let (class, protection) = classify(name, &m.defined_permissions);
            (
                !guards(class, protection),
                (class == PermissionClass::Unknown).then_some(name.as_str()),
            )
        }
    }
}

/// The exported components, and notes for the unprotected ones guarded
/// only by another app's permission.
fn exported_components(m: &Manifest) -> (Vec<ExportedComponent>, Vec<Note>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut unknown = 0usize;
    for c in m.components.iter().filter(|c| c.exported.is_exported()) {
        let (unprotected, other) = if c.kind == ComponentKind::Provider {
            let (r, ro) = weak(m, c.read_permission.as_ref().or(c.permission.as_ref()));
            let (w, wo) = weak(m, c.write_permission.as_ref().or(c.permission.as_ref()));
            (r && w, ro.or(wo))
        } else {
            weak(m, c.permission.as_ref())
        };
        if let (true, Some(perm)) = (unprotected, other) {
            if unknown < MAX_UNKNOWN_NOTES {
                notes.push(warn(format!(
                    "{}: {NOTE_UNKNOWN_PERMISSION} ({})",
                    quoted(&c.name),
                    quoted(perm)
                )));
            }
            unknown += 1;
        }
        out.push(ExportedComponent {
            component: c.clone(),
            unprotected,
        });
    }
    if unknown > MAX_UNKNOWN_NOTES {
        notes.push(warn(format!(
            "… {} more: {NOTE_UNKNOWN_PERMISSION}",
            count(unknown - MAX_UNKNOWN_NOTES, "component", "components")
        )));
    }
    (out, notes)
}

/// Classifies the manifest's permissions and components and writes the
/// notes, over the candidate config files `nscs` (one per file a device
/// can use; `Defaults` where it uses none).
#[cfg(test)]
pub(crate) fn assess(m: &Manifest, nscs: &[NscFile], today: Date) -> Assessment {
    assess_with(m, nscs, today, m.complete, Vec::new())
}

/// `assess` with `complete` (the manifest's and the splits') and the notes
/// from reading the files (`extra`, shown after the app's warnings).
fn assess_with(
    m: &Manifest,
    nscs: &[NscFile],
    today: Date,
    complete: bool,
    extra: Vec<Note>,
) -> Assessment {
    let mut warns = Vec::new();
    let mut infos = Vec::new();
    if !complete {
        warns.push(warn(NOTE_INCOMPLETE.to_string()));
    }
    let app = &m.app;
    if app.debuggable {
        warns.push(warn(NOTE_DEBUGGABLE.to_string()));
    }
    // adb backup copies the data of apps targeting less than Android 12,
    // and of debuggable ones.
    if app.allow_backup && (m.exposure_target_sdk < 31 || app.debuggable) {
        warns.push(warn(NOTE_BACKUP.to_string()));
    }

    let mut expiries = BTreeMap::new();
    let mut unchecked = !app.nsc_complete || nscs.is_empty();
    let mut trusts = Vec::new();
    for f in nscs {
        match f {
            NscFile::Defaults => trusts.push(default_trust(m)),
            NscFile::Parsed(n) => {
                unchecked |= n.truncated;
                trusts.push(file_trust(m, n, today, &mut expiries));
            }
            NscFile::Unreadable => unchecked = true,
        }
    }
    // Several files: trusted or permitted if any file trusts or permits it,
    // pinned only where every file pins.
    let trust = if unchecked {
        Trust::open()
    } else {
        trusts
            .into_iter()
            .reduce(|a, b| Trust {
                cleartext_base: a.cleartext_base || b.cleartext_base,
                cleartext_any: a.cleartext_any || b.cleartext_any,
                user: a.user || b.user,
                pinned: a.pinned.intersection(&b.pinned).cloned().collect(),
            })
            .unwrap_or_else(Trust::open)
    };
    if trust.cleartext_base {
        warns.push(warn(NOTE_CLEARTEXT.to_string()));
    } else if trust.cleartext_any {
        warns.push(warn(NOTE_CLEARTEXT_SOME.to_string()));
    }
    if trust.user {
        warns.push(warn(NOTE_USER_TRUST.to_string()));
    }

    let (exported, unknown_notes) = exported_components(m);
    let open = exported.iter().filter(|e| e.unprotected).count();
    if open > 0 {
        warns.push(warn(format!(
            "{} without a permission",
            count(open, "exported component", "exported components")
        )));
    }
    warns.extend(unknown_notes);
    warns.extend(extra);
    // The manifest model already says so when it couldn't list every file.
    if unchecked && !m.notes.iter().any(|n| n.contains(NOTE_NSC_INCOMPLETE)) {
        warns.push(warn(NOTE_NSC_INCOMPLETE.to_string()));
    }

    if nscs.len() > 1 {
        infos.push(info(NOTE_NSC_DIFFERS.to_string()));
    }
    if !trust.pinned.is_empty() {
        infos.push(info(format!(
            "Certificate pins for {}",
            count(trust.pinned.len(), "domain", "domains")
        )));
    }
    for (date, expired) in expiries {
        let note = format!("Pins expire on {}", quoted(&date));
        if expired {
            warns.push(warn(note));
        } else {
            infos.push(info(note));
        }
    }

    let mut notes = warns;
    notes.extend(infos);
    notes.extend(m.notes.iter().map(|n| info(n.clone())));
    Assessment {
        permissions: classify_permissions(m),
        exported,
        notes,
        complete,
    }
}

/// Component tags; a split declaring any adds components to the app.
const COMPONENT_TAGS: &[&str] = &[
    "activity",
    "activity-alias",
    "service",
    "receiver",
    "provider",
];

/// Whether a manifest tree has a component element anywhere.
fn declares_components(root: &XmlElement) -> bool {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        if COMPONENT_TAGS.contains(&el.name.as_str()) {
            return true;
        }
        stack.extend(el.children.iter());
    }
    false
}

/// A split's facts, and its manifest's tree (or why it can't be read).
type SplitRead = (PackageFacts, Result<XmlElement, ApkError>);

fn read_split(path: &Path) -> Result<SplitRead, ApkError> {
    let mut apk = open_apk(path)?;
    let facts = package_facts(&apk, path)?;
    let root = apk
        .read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)
        .and_then(|b| parse_axml(&b));
    Ok((facts, root))
}

/// Builds the report for the base APK at `base` and its `splits`: the
/// manifest and `resources.arsc` from the base, each network security
/// config file it can name (at most `MAX_XML_RES_BYTES` each; one that
/// can't be read is a note, not an error), and the splits' package facts
/// (a split that can't be read, or one declaring components, which this
/// report doesn't include, is a note and makes the report incomplete).
/// Errors come only from the base APK and its manifest.
pub fn analyze_apks(base: &Path, splits: &[PathBuf]) -> Result<AppReport, ApkError> {
    analyze_at(base, splits, today())
}

fn analyze_at(base: &Path, splits: &[PathBuf], today: Date) -> Result<AppReport, ApkError> {
    let mut apk = open_apk(base)?;
    let package = package_facts(&apk, base)?;
    let root = parse_axml(&apk.read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)?)?;
    let mut extra = Vec::new();
    let res = match apk
        .read_entry("resources.arsc", MAX_ARSC_BYTES)
        .and_then(|b| parse_arsc(&b))
    {
        Ok(t) => Some(t),
        Err(ApkError::MissingEntry(_)) => None,
        Err(e) => {
            extra.push(warn(format!("Couldn't read resources.arsc ({e})")));
            None
        }
    };
    let manifest = manifest_from_xml(&root, res.as_ref())?;
    let (manifest_text, manifest_cut) = render_xml(&root, MAX_MANIFEST_TEXT);

    let mut files = Vec::new();
    for candidate in &manifest.app.nsc_candidates {
        files.push(match candidate {
            None => NscFile::Defaults,
            // An id that names no path: the manifest model notes it.
            Some(path) if path.starts_with('@') => NscFile::Unreadable,
            Some(path) => match apk
                .read_entry(path, MAX_XML_RES_BYTES)
                .and_then(|b| parse_axml(&b))
            {
                Ok(root) => NscFile::Parsed(parse_nsc(&root)),
                Err(e) => {
                    extra.push(warn(format!(
                        "{NOTE_NSC_UNREADABLE} ({}: {e})",
                        quoted(path)
                    )));
                    NscFile::Unreadable
                }
            },
        });
    }
    let nsc = match files.first() {
        Some(NscFile::Parsed(n)) => Some(n.clone()),
        _ => None,
    };

    let mut complete = manifest.complete;
    let mut split_facts = Vec::new();
    for path in splits {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = quoted(&name);
        match read_split(path) {
            Ok((facts, root)) => {
                split_facts.push(facts);
                match root {
                    Ok(root) if declares_components(&root) => {
                        complete = false;
                        extra.push(warn(format!(
                            "{name}: declares components this report doesn't include"
                        )));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        complete = false;
                        extra.push(warn(format!(
                            "{name}: couldn't read the split's manifest ({e})"
                        )));
                    }
                }
            }
            Err(e) => {
                complete = false;
                extra.push(warn(format!("{name}: couldn't read the split ({e})")));
            }
        }
    }

    let a = assess_with(&manifest, &files, today, complete, extra);
    Ok(AppReport {
        manifest,
        permissions: a.permissions,
        exported: a.exported,
        nsc,
        notes: a.notes,
        package,
        splits: split_facts,
        manifest_text,
        manifest_cut,
        complete: a.complete,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::arsc::tests::string_table;
    use crate::attrs;
    use crate::testxml::{TestEl, TestVal, axml, s};

    const TODAY: Date = (2026, 12, 17);

    fn root(target: i32) -> TestEl {
        TestEl::new("manifest")
            .attr("package", s("com.example.app"))
            .child(TestEl::new("uses-sdk").android(
                "targetSdkVersion",
                attrs::TARGET_SDK,
                TestVal::Int(target),
            ))
    }

    fn manifest(root: TestEl) -> Manifest {
        manifest_from_xml(&parse_axml(&axml(&root)).unwrap(), None).unwrap()
    }

    fn named(tag: &str, name: &str) -> TestEl {
        TestEl::new(tag).android("name", attrs::NAME, s(name))
    }

    fn exported(tag: &str, name: &str) -> TestEl {
        named(tag, name).android("exported", attrs::EXPORTED, TestVal::Bool(true))
    }

    fn nsc(root: TestEl) -> NetworkSecurityConfig {
        parse_nsc(&parse_axml(&axml(&root)).unwrap())
    }

    fn texts(a: &[Note]) -> Vec<&str> {
        a.iter().map(|n| n.text.as_str()).collect()
    }

    fn has(notes: &[Note], text: &str) -> bool {
        notes.iter().any(|n| n.text == text)
    }

    fn user_anchors() -> TestEl {
        TestEl::new("trust-anchors")
            .child(TestEl::new("certificates").attr("src", s("system")))
            .child(TestEl::new("certificates").attr("src", s("user")))
    }

    fn pinned_domain(name: &str, expiration: Option<&str>) -> TestEl {
        let mut set = TestEl::new("pin-set");
        if let Some(e) = expiration {
            set = set.attr("expiration", s(e));
        }
        set = set.child(TestEl::new("pin").attr("digest", s("SHA-256")).text("AAAA"));
        TestEl::new("domain-config")
            .child(
                TestEl::new("domain")
                    .attr("includeSubdomains", TestVal::Bool(true))
                    .text(name),
            )
            .child(set)
    }

    #[test]
    fn exported_without_permission_is_unprotected() {
        let m = manifest(
            root(34).child(
                TestEl::new("application")
                    .child(exported("activity", "com.example.app.Open"))
                    .child(named("activity", "com.example.app.Private")),
            ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert_eq!(a.exported.len(), 1);
        assert_eq!(a.exported[0].component.name, "com.example.app.Open");
        assert!(a.exported[0].unprotected);
        assert!(has(&a.notes, "1 exported component without a permission"));
    }

    #[test]
    fn exported_with_normal_permission_is_unprotected() {
        let m = manifest(
            root(34)
                .child(named("permission", "com.example.app.OPEN").android(
                    "protectionLevel",
                    attrs::PROTECTION_LEVEL,
                    TestVal::Int(0),
                ))
                .child(named("permission", "com.example.app.SIG").android(
                    "protectionLevel",
                    attrs::PROTECTION_LEVEL,
                    TestVal::Int(2),
                ))
                .child(
                    TestEl::new("application")
                        .child(exported("service", "com.example.app.A").android(
                            "permission",
                            attrs::PERMISSION,
                            s("android.permission.INTERNET"),
                        ))
                        .child(exported("service", "com.example.app.B").android(
                            "permission",
                            attrs::PERMISSION,
                            s("com.example.app.OPEN"),
                        ))
                        .child(exported("service", "com.example.app.C").android(
                            "permission",
                            attrs::PERMISSION,
                            s("com.example.app.SIG"),
                        ))
                        .child(exported("service", "com.example.app.D").android(
                            "permission",
                            attrs::PERMISSION,
                            s("android.permission.BIND_JOB_SERVICE"),
                        ))
                        .child(exported("receiver", "com.example.app.E").android(
                            "permission",
                            attrs::PERMISSION,
                            s("com.other.SEND"),
                        )),
                ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        let open: Vec<(&str, bool)> = a
            .exported
            .iter()
            .map(|e| (e.component.name.as_str(), e.unprotected))
            .collect();
        assert_eq!(
            open,
            vec![
                ("com.example.app.A", true),
                ("com.example.app.B", true),
                ("com.example.app.C", false),
                ("com.example.app.D", false),
                ("com.example.app.E", true),
            ]
        );
        assert!(has(&a.notes, "3 exported components without a permission"));
        assert!(
            has(
                &a.notes,
                "com.example.app.E: Protected by a permission another app defines (com.other.SEND)"
            ),
            "{:?}",
            texts(&a.notes)
        );
    }

    #[test]
    fn provider_with_read_permission_only_is_protected() {
        let provider = |name: &str| {
            exported("provider", name).android("authorities", attrs::AUTHORITIES, s(name))
        };
        let m = manifest(
            root(34).child(
                TestEl::new("application")
                    .child(provider("com.example.app.R").android(
                        "readPermission",
                        attrs::READ_PERMISSION,
                        s("android.permission.READ_CONTACTS"),
                    ))
                    .child(provider("com.example.app.N").android(
                        "readPermission",
                        attrs::READ_PERMISSION,
                        s("android.permission.INTERNET"),
                    ))
                    .child(provider("com.example.app.Z")),
            ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        let open: Vec<(&str, bool)> = a
            .exported
            .iter()
            .map(|e| (e.component.name.as_str(), e.unprotected))
            .collect();
        assert_eq!(
            open,
            vec![
                ("com.example.app.R", false),
                ("com.example.app.N", true),
                ("com.example.app.Z", true),
            ]
        );
    }

    #[test]
    fn notes_for_debuggable_backup_cleartext_user_trust() {
        let app = TestEl::new("application")
            .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
            .android(
                "usesCleartextTraffic",
                attrs::USES_CLEARTEXT,
                TestVal::Bool(true),
            );
        // Defaults (no config file): cleartext from the manifest, the user
        // store not trusted at targetSdk 34.
        let m = manifest(root(34).child(app.clone()));
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        let t = texts(&a.notes);
        assert!(t.contains(&NOTE_DEBUGGABLE), "{t:?}");
        assert!(t.contains(&NOTE_BACKUP), "{t:?}");
        assert!(t.contains(&NOTE_CLEARTEXT), "{t:?}");
        assert!(!t.contains(&NOTE_USER_TRUST), "{t:?}");
        assert!(a.notes.iter().all(|n| n.level == NoteLevel::Warn
            || !matches!(
                n.text.as_str(),
                NOTE_DEBUGGABLE | NOTE_BACKUP | NOTE_CLEARTEXT
            )));
        // allowBackup off, targetSdk 23 (user store trusted by default).
        let m = manifest(
            root(23).child(
                TestEl::new("application")
                    .android("allowBackup", attrs::ALLOW_BACKUP, TestVal::Bool(false))
                    .android(
                        "usesCleartextTraffic",
                        attrs::USES_CLEARTEXT,
                        TestVal::Bool(false),
                    ),
            ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        let t = texts(&a.notes);
        assert!(
            !t.contains(&NOTE_DEBUGGABLE) && !t.contains(&NOTE_BACKUP),
            "{t:?}"
        );
        assert!(!t.contains(&NOTE_CLEARTEXT), "{t:?}");
        assert!(t.contains(&NOTE_USER_TRUST), "{t:?}");
        // targetSdk 31+ without debuggable: adb backup doesn't copy data.
        let m = manifest(root(34).child(TestEl::new("application")));
        assert!(!has(
            &assess(&m, &[NscFile::Defaults], TODAY).notes,
            NOTE_BACKUP
        ));

        // A config file: user anchors in debug-overrides count only when
        // debuggable; cleartext from the file.
        let file = nsc(TestEl::new("network-security-config")
            .child(
                TestEl::new("base-config").attr("cleartextTrafficPermitted", TestVal::Bool(false)),
            )
            .child(TestEl::new("debug-overrides").child(user_anchors())));
        let m = manifest(root(34).child(app));
        let a = assess(&m, &[NscFile::Parsed(file.clone())], TODAY);
        let t = texts(&a.notes);
        assert!(t.contains(&NOTE_USER_TRUST), "{t:?}");
        // The file wins over usesCleartextTraffic.
        assert!(!t.contains(&NOTE_CLEARTEXT), "{t:?}");
        let m = manifest(root(34).child(TestEl::new("application")));
        let a = assess(&m, &[NscFile::Parsed(file.clone())], TODAY);
        assert!(!has(&a.notes, NOTE_USER_TRUST));
        // A domain allowing cleartext.
        let file = nsc(TestEl::new("network-security-config").child(
            TestEl::new("domain-config")
                .attr("cleartextTrafficPermitted", TestVal::Bool(true))
                .child(TestEl::new("domain").text("example.com")),
        ));
        let a = assess(&m, &[NscFile::Parsed(file)], TODAY);
        assert!(has(&a.notes, NOTE_CLEARTEXT_SOME), "{:?}", texts(&a.notes));
    }

    #[test]
    fn several_or_unreadable_configs_take_the_most_exposed_reading() {
        let m = manifest(root(34).child(TestEl::new("application")));
        let strict = nsc(TestEl::new("network-security-config")
            .child(pinned_domain("api.example.com", None))
            .child(pinned_domain("cdn.example.com", None)));
        let loose = nsc(TestEl::new("network-security-config")
            .child(TestEl::new("base-config").child(user_anchors()))
            .child(pinned_domain("api.example.com", None)));
        let a = assess(&m, &[NscFile::Parsed(strict.clone())], TODAY);
        assert!(has(&a.notes, "Certificate pins for 2 domains"));
        assert!(!has(&a.notes, NOTE_USER_TRUST));
        // Two candidates: user trust from either, pins only where both pin.
        let a = assess(
            &m,
            &[NscFile::Parsed(strict.clone()), NscFile::Parsed(loose)],
            TODAY,
        );
        let t = texts(&a.notes);
        assert!(t.contains(&NOTE_USER_TRUST), "{t:?}");
        assert!(t.contains(&"Certificate pins for 1 domain"), "{t:?}");
        assert!(t.contains(&NOTE_NSC_DIFFERS), "{t:?}");
        // One candidate can't be read: the most permissive reading.
        let a = assess(
            &m,
            &[NscFile::Parsed(strict.clone()), NscFile::Unreadable],
            TODAY,
        );
        let t = texts(&a.notes);
        assert!(t.contains(&NOTE_NSC_INCOMPLETE), "{t:?}");
        assert!(
            t.contains(&NOTE_USER_TRUST) && t.contains(&NOTE_CLEARTEXT),
            "{t:?}"
        );
        assert!(
            !t.iter().any(|n| n.starts_with("Certificate pins")),
            "{t:?}"
        );
        // A truncated config counts the same.
        let mut cut = strict;
        cut.truncated = true;
        let a = assess(&m, &[NscFile::Parsed(cut)], TODAY);
        assert!(has(&a.notes, NOTE_NSC_INCOMPLETE));
        assert!(has(&a.notes, NOTE_USER_TRUST));
    }

    #[test]
    fn expired_pins_noted() {
        let m = manifest(root(34).child(TestEl::new("application")));
        let file = nsc(TestEl::new("network-security-config")
            .child(pinned_domain("old.example.com", Some("2020-01-01")))
            .child(pinned_domain("new.example.com", Some("2030-06-30")))
            .child(pinned_domain("bad.example.com", Some("soon"))));
        let a = assess(&m, &[NscFile::Parsed(file)], TODAY);
        let find = |text: &str| a.notes.iter().find(|n| n.text == text).cloned();
        assert_eq!(
            find("Pins expire on 2020-01-01").unwrap().level,
            NoteLevel::Warn
        );
        assert_eq!(
            find("Pins expire on 2030-06-30").unwrap().level,
            NoteLevel::Info
        );
        // A date Android can't read: not counted as pinned.
        assert_eq!(find("Pins expire on soon").unwrap().level, NoteLevel::Warn);
        // Only the unexpired pins count.
        assert!(
            find("Certificate pins for 1 domain").is_some(),
            "{:?}",
            texts(&a.notes)
        );
        // Today's date counts as expired.
        let file = nsc(TestEl::new("network-security-config")
            .child(pinned_domain("x.example.com", Some("2026-12-17"))));
        let a = assess(&m, &[NscFile::Parsed(file)], TODAY);
        assert!(
            !a.notes
                .iter()
                .any(|n| n.text.starts_with("Certificate pins"))
        );
    }

    #[test]
    fn manifest_notes_and_incomplete_flag_are_kept() {
        let mut m = manifest(root(34).child(TestEl::new("application")));
        m.notes = (0..150).map(|i| format!("manifest note {i}")).collect();
        m.complete = false;
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert_eq!(a.notes[0].text, NOTE_INCOMPLETE);
        for i in 0..150 {
            assert!(has(&a.notes, &format!("manifest note {i}")), "{i}");
        }
        // The T3 incomplete-config note isn't repeated.
        m.notes = vec![format!("<application>: {NOTE_NSC_INCOMPLETE}")];
        m.app.nsc_complete = false;
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert!(!has(&a.notes, NOTE_NSC_INCOMPLETE));
        assert!(has(&a.notes, NOTE_USER_TRUST));
    }

    #[test]
    fn dates_from_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_804), (2026, 12, 17));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(parse_date("2030-06-30"), Some((2030, 6, 30)));
        assert_eq!(parse_date("2030-13-01"), None);
        assert_eq!(parse_date("x"), None);
    }

    // ---- end to end ----

    const NSC_ID: u32 = 0x7f05_0000;

    fn zip_bytes(files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in files {
            let opts = SimpleFileOptions::default()
                .compression_method(CompressionMethod::Deflated)
                .large_file(false);
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn app_manifest() -> TestEl {
        root(34)
            .child(named("uses-permission", "android.permission.CAMERA"))
            .child(named("uses-permission", "android.permission.INTERNET"))
            .child(
                TestEl::new("application")
                    .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                    .android(
                        "networkSecurityConfig",
                        attrs::NETWORK_SECURITY_CONFIG,
                        TestVal::Ref(NSC_ID),
                    )
                    .child(exported("activity", "com.example.app.Main")),
            )
    }

    fn nsc_file() -> Vec<u8> {
        axml(
            &TestEl::new("network-security-config")
                .child(TestEl::new("base-config").child(user_anchors()))
                .child(pinned_domain("api.example.com", Some("2099-01-01"))),
        )
    }

    fn write(dir: &Path, name: &str, files: &[(&str, Vec<u8>)]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, zip_bytes(files)).unwrap();
        path
    }

    #[test]
    fn analyze_minimal_apk_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let arsc = string_table(0x05, &[(0, vec![Some("res/xml/nsc.xml")])]);
        let base = write(
            dir.path(),
            "base.apk",
            &[
                ("AndroidManifest.xml", axml(&app_manifest())),
                ("resources.arsc", arsc.clone()),
                ("res/xml/nsc.xml", nsc_file()),
                ("classes.dex", b"dex\n035\0".to_vec()),
            ],
        );
        let r = analyze_apks(&base, &[]).unwrap();
        assert!(r.complete);
        assert_eq!(r.manifest.package, "com.example.app");
        assert_eq!(r.package.dex_files, 1);
        assert!(r.splits.is_empty());
        let classes: Vec<(&str, PermissionClass)> = r
            .permissions
            .iter()
            .map(|p| (p.name.as_str(), p.class))
            .collect();
        assert_eq!(
            classes,
            vec![
                ("android.permission.CAMERA", PermissionClass::Dangerous),
                ("android.permission.INTERNET", PermissionClass::Normal),
            ]
        );
        assert_eq!(r.exported.len(), 1);
        assert!(r.exported[0].unprotected);
        let nsc = r.nsc.as_ref().unwrap();
        assert!(nsc.base.trusts_user);
        let t = texts(&r.notes);
        for want in [
            NOTE_DEBUGGABLE,
            NOTE_BACKUP,
            NOTE_USER_TRUST,
            "Certificate pins for 1 domain",
            "Pins expire on 2099-01-01",
            "1 exported component without a permission",
        ] {
            assert!(t.contains(&want), "{want}: {t:?}");
        }
        assert!(r.manifest_text.contains("com.example.app.Main"));
        assert!(!r.manifest_cut);

        // A damaged config file is a note, not an error.
        let damaged = write(
            dir.path(),
            "damaged.apk",
            &[
                ("AndroidManifest.xml", axml(&app_manifest())),
                ("resources.arsc", arsc.clone()),
                ("res/xml/nsc.xml", b"\x03\x00\x08\x00junk".to_vec()),
            ],
        );
        let r = analyze_apks(&damaged, &[]).unwrap();
        assert!(r.nsc.is_none());
        let t = texts(&r.notes);
        assert!(
            t.iter().any(|n| n.starts_with(NOTE_NSC_UNREADABLE)),
            "{t:?}"
        );
        assert!(t.contains(&NOTE_NSC_INCOMPLETE), "{t:?}");
        assert!(
            t.contains(&NOTE_USER_TRUST) && t.contains(&NOTE_CLEARTEXT),
            "{t:?}"
        );
        // So is a missing one.
        let missing = write(
            dir.path(),
            "missing.apk",
            &[
                ("AndroidManifest.xml", axml(&app_manifest())),
                ("resources.arsc", arsc),
            ],
        );
        let r = analyze_apks(&missing, &[]).unwrap();
        assert!(
            r.notes
                .iter()
                .any(|n| n.text.starts_with(NOTE_NSC_UNREADABLE))
        );
        // A damaged manifest is an error naming the part.
        let bad = write(
            dir.path(),
            "bad.apk",
            &[("AndroidManifest.xml", b"\x03\x00\x08\x00junk".to_vec())],
        );
        assert!(matches!(
            analyze_apks(&bad, &[]),
            Err(ApkError::Malformed { .. })
        ));
    }

    #[test]
    fn split_apks_add_package_facts() {
        let dir = tempfile::tempdir().unwrap();
        let base = write(
            dir.path(),
            "base.apk",
            &[("AndroidManifest.xml", axml(&app_manifest()))],
        );
        let config = write(
            dir.path(),
            "split_config.arm64_v8a.apk",
            &[
                (
                    "AndroidManifest.xml",
                    axml(
                        &TestEl::new("manifest")
                            .attr("package", s("com.example.app"))
                            .attr("split", s("config.arm64_v8a"))
                            .child(TestEl::new("application")),
                    ),
                ),
                ("lib/arm64-v8a/libx.so", b"\x7fELF".to_vec()),
            ],
        );
        let r = analyze_apks(&base, std::slice::from_ref(&config)).unwrap();
        assert_eq!(r.splits.len(), 1);
        assert_eq!(r.splits[0].native_abis, vec!["arm64-v8a".to_string()]);
        assert!(r.complete);
        // A feature split declaring components: the report says it doesn't
        // include them.
        let feature = write(
            dir.path(),
            "split_feature.apk",
            &[(
                "AndroidManifest.xml",
                axml(
                    &TestEl::new("manifest")
                        .attr("package", s("com.example.app"))
                        .attr("split", s("feature"))
                        .child(
                            TestEl::new("application")
                                .child(exported("activity", "com.example.app.Hidden")),
                        ),
                ),
            )],
        );
        // And a split that isn't an APK.
        let junk = dir.path().join("junk.apk");
        std::fs::write(&junk, b"not a zip").unwrap();
        let r = analyze_apks(&base, &[config, feature, junk]).unwrap();
        assert_eq!(r.splits.len(), 2);
        assert!(!r.complete);
        let t = texts(&r.notes);
        assert!(
            t.contains(&"split_feature.apk: declares components this report doesn't include"),
            "{t:?}"
        );
        assert!(
            t.iter()
                .any(|n| n.starts_with("junk.apk: couldn't read the split")),
            "{t:?}"
        );
        assert_eq!(r.notes[0].text, NOTE_INCOMPLETE);
    }
}
