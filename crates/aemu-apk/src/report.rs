//! The app report: the manifest, classified permissions, exported
//! components and the network security config of an APK (with its
//! splits), and short notes on what they expose.
//!
//! The report never reads safer than Android enforces: where the model
//! can't tell (a config it couldn't read, values that differ by device
//! configuration, a debuggable flag that may be on), it takes the more
//! exposed reading and says so in a note.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::apk::quoted;
use crate::frameworks::{Evidence, Framework, framework_note};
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
/// Most distinct network security config files read (one per device
/// configuration that names another); past it the config counts as
/// unchecked.
pub const MAX_NSC_CANDIDATES: usize = 16;
/// Most domains in `EffectiveNsc::domains`; past it the config counts as
/// unchecked.
pub const MAX_EFFECTIVE_DOMAINS: usize = 10_000;
/// Most split APKs read; past it the report is incomplete.
pub const MAX_SPLITS: usize = 64;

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
/// A provider's open side (put after its name, or after "Path <p>: " in
/// lower case).
pub const NOTE_READS_OPEN: &str = "Reads not protected";
pub const NOTE_WRITES_OPEN: &str = "Writes not protected";
pub const NOTE_BOTH_OPEN: &str = "Reads and writes not protected";

/// Every fixed note text of the report and the manifest model (M7 T21: the
/// MASVS table needs a row for each; a test scans both files for
/// `pub const NOTE_`).
pub const ALL_NOTES: [&str; 20] = [
    NOTE_DEBUGGABLE,
    NOTE_BACKUP,
    NOTE_CLEARTEXT,
    NOTE_CLEARTEXT_SOME,
    NOTE_USER_TRUST,
    NOTE_UNKNOWN_PERMISSION,
    NOTE_NSC_UNREADABLE,
    NOTE_NSC_DIFFERS,
    NOTE_INCOMPLETE,
    NOTE_READS_OPEN,
    NOTE_WRITES_OPEN,
    NOTE_BOTH_OPEN,
    NOTE_SPLIT_RESOURCES,
    crate::manifest::NOTE_FLAG,
    crate::manifest::NOTE_CONFIG,
    crate::manifest::NOTE_ORDER,
    crate::manifest::NOTE_NO_ID,
    crate::manifest::NOTE_CONFIG_LOWER,
    crate::manifest::NOTE_CAPPED,
    NOTE_NSC_INCOMPLETE,
];

/// Most notes on single exported components; the rest are counted.
const MAX_COMPONENT_NOTES: usize = 40;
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
    /// normal level) or define (another app's). Providers: the read or the
    /// write side is like that, at the provider or on a
    /// `<path-permission>`.
    pub unprotected: bool,
}

/// What a set of hosts gets, merged over every candidate config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveRules {
    pub cleartext: bool,
    pub trusts_user: bool,
}

impl EffectiveRules {
    const OPEN: EffectiveRules = EffectiveRules {
        cleartext: true,
        trusts_user: true,
    };

    fn or(self, o: EffectiveRules) -> EffectiveRules {
        EffectiveRules {
            cleartext: self.cleartext || o.cleartext,
            trusts_user: self.trusts_user || o.trusts_user,
        }
    }
}

/// One domain named by some candidate file, with what every candidate
/// gives it merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveDomain {
    pub domain: String,
    pub include_subdomains: bool,
    pub rules: EffectiveRules,
    /// Every candidate enforces pins here (for subdomains too when
    /// `include_subdomains`): not expired, not overridden by a trusted
    /// anchor or by debug-overrides.
    pub pinned: bool,
}

/// The network security verdict Android can enforce on some device: the
/// most exposed reading over every candidate file. Trust and cleartext hold
/// when any candidate allows them, pins only where every candidate pins.
/// When `complete` is false (a file couldn't be read or was cut, too many
/// files or domains, or the manifest couldn't list every file), the
/// verdict is the most permissive one: everything open, no pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveNsc {
    pub base: EffectiveRules,
    /// Sorted by name; look a host up with the most specific match.
    pub domains: Vec<EffectiveDomain>,
    /// Distinct candidate files (the platform defaults count as one).
    pub candidates: usize,
    pub complete: bool,
}

impl EffectiveNsc {
    pub fn cleartext_anywhere(&self) -> bool {
        self.base.cleartext || self.domains.iter().any(|d| d.rules.cleartext)
    }

    pub fn trusts_user_anywhere(&self) -> bool {
        self.base.trusts_user || self.domains.iter().any(|d| d.rules.trusts_user)
    }

    pub fn pinned_domains(&self) -> usize {
        self.domains.iter().filter(|d| d.pinned).count()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppReport {
    pub manifest: Manifest,
    pub permissions: Vec<ClassifiedPermission>,
    pub exported: Vec<ExportedComponent>,
    /// One file, for display: the default configuration's network security
    /// config, when it could be read. Never a verdict: other
    /// configurations may use other files.
    pub nsc: Option<NetworkSecurityConfig>,
    /// The verdict over every candidate file. Everything that judges trust,
    /// cleartext or pins (the Apps tab, TLS rejection reasons) uses this.
    pub nsc_effective: EffectiveNsc,
    /// Warnings first, then information (each framework's note first),
    /// then the manifest's own notes.
    pub notes: Vec<Note>,
    /// The frameworks the app was built with, from the base and its
    /// splits together (F3).
    pub frameworks: Vec<Framework>,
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
    /// Missing, damaged or not a resource path; the note to show, if any.
    Unreadable(Option<String>),
}

/// What `assess` finds in a manifest and its configs.
#[derive(Debug)]
pub(crate) struct Assessment {
    pub permissions: Vec<ClassifiedPermission>,
    pub exported: Vec<ExportedComponent>,
    pub nsc_effective: EffectiveNsc,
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

/// Pins past their date (today counts) or with a date Android can't read.
/// Deliberately stricter than Android, which still enforces pins on the
/// expiry day: an expired reading means "no pins", the more exposed one,
/// so the analysis never claims pins Android might not enforce. Don't
/// change `<=` to `<`.
fn expired(expiration: Option<&String>, today: Date) -> bool {
    expiration.is_some_and(|e| parse_date(e).is_none_or(|date| date <= today))
}

/// Reads one candidate the way the device does: unset values filled as
/// `NetworkSecurityConfig.getDefaultBuilder` fills them (cleartext below
/// targetSdk 28, the user store up to 23; with a file, the manifest's
/// usesCleartextTraffic doesn't apply), `debug-overrides` counted when the
/// app may be debuggable.
struct Candidate<'a> {
    m: &'a Manifest,
    file: Option<&'a NetworkSecurityConfig>,
    today: Date,
}

impl Candidate<'_> {
    fn rules(&self, r: &DomainRules) -> EffectiveRules {
        let target = self.m.exposure_target_sdk;
        let debug_user = self
            .file
            .is_some_and(|n| self.m.app.debuggable && n.debug_overrides_user);
        EffectiveRules {
            cleartext: r.cleartext.unwrap_or(target < 28),
            trusts_user: debug_user || r.trusts_user || (!r.anchors_explicit && target <= 23),
        }
    }

    fn base(&self) -> EffectiveRules {
        match self.file {
            None => EffectiveRules {
                cleartext: self.m.app.cleartext_allowed,
                trusts_user: self.m.exposure_target_sdk <= 23,
            },
            Some(n) => self.rules(&n.base),
        }
    }

    /// The rules and whether pins hold for `name` (and its subdomains when
    /// `subdomains`).
    fn domain(&self, name: &str, subdomains: bool) -> (EffectiveRules, bool) {
        let Some(n) = self.file else {
            return (self.base(), false);
        };
        // What the device enforces on `name` itself and, for a key that
        // covers subdomains, on an unlisted subdomain of it (that may be
        // another entry or the base): the more exposed of both.
        let (rules, pinned) = self.enforced(n, n.config_for(name));
        if !subdomains {
            return (rules, pinned);
        }
        let (sub_rules, sub_pinned) = self.enforced(n, n.subdomain_config_for(name));
        (rules.or(sub_rules), pinned && sub_pinned)
    }

    /// The rules of entry `c` (`None`: the base) and whether its pins hold.
    fn enforced(
        &self,
        n: &NetworkSecurityConfig,
        c: Option<&crate::DomainConfig>,
    ) -> (EffectiveRules, bool) {
        let Some(c) = c else {
            return (self.rules(&n.base), false);
        };
        let debug_pins = self.m.app.debuggable && n.debug_overrides_pins;
        let pinned = c
            .pins
            .as_ref()
            .is_some_and(|p| p.pins > 0 && !expired(p.expiration.as_ref(), self.today))
            && !c.rules.overrides_pins
            && !debug_pins;
        (self.rules(&c.rules), pinned)
    }
}

/// Merges `count` candidate files into the effective verdict. `load(i)`
/// reads candidate `i`; it is called twice per candidate (once for the
/// domain names, once to fold the rules), and each parsed file is dropped
/// before the next is read, so memory holds one file at a time. Pin
/// expiration dates go into `expiries` (date -> expired), the notes of
/// files that couldn't be read into `notes`.
fn effective_nsc(
    m: &Manifest,
    count: usize,
    load: &mut dyn FnMut(usize) -> NscFile,
    today: Date,
    expiries: &mut BTreeMap<String, bool>,
    notes: &mut Vec<Note>,
) -> EffectiveNsc {
    let take = count.min(MAX_NSC_CANDIDATES);
    let mut complete = m.app.nsc_complete && count > 0 && count <= MAX_NSC_CANDIDATES;
    // Pass 1: every domain any candidate names.
    let mut names: BTreeSet<(String, bool)> = BTreeSet::new();
    for i in 0..take {
        match load(i) {
            NscFile::Defaults => {}
            NscFile::Unreadable(note) => {
                complete = false;
                notes.extend(note.map(warn));
            }
            NscFile::Parsed(n) => {
                complete &= !n.truncated;
                for (name, sub) in n.domains.iter().flat_map(|d| d.domains.iter()) {
                    let key = (name.clone(), *sub);
                    if names.len() >= MAX_EFFECTIVE_DOMAINS && !names.contains(&key) {
                        complete = false;
                        break;
                    }
                    names.insert(key);
                }
            }
        }
    }
    // Pass 2: fold each candidate in.
    let mut base: Option<EffectiveRules> = None;
    let mut domains: BTreeMap<(String, bool), (EffectiveRules, bool)> = BTreeMap::new();
    for i in 0..take {
        let file = match load(i) {
            NscFile::Defaults => None,
            NscFile::Parsed(n) => Some(n),
            NscFile::Unreadable(_) => {
                complete = false;
                continue;
            }
        };
        if let Some(n) = &file {
            let dates = n
                .domains
                .iter()
                .filter_map(|d| d.pins.as_ref()?.expiration.as_ref());
            for e in dates {
                if expiries.len() < MAX_EXPIRY_NOTES || expiries.contains_key(e) {
                    expiries.insert(e.clone(), expired(Some(e), today));
                }
            }
        }
        let c = Candidate {
            m,
            file: file.as_ref(),
            today,
        };
        let b = c.base();
        base = Some(base.map_or(b, |a| a.or(b)));
        for key in &names {
            let (rules, pinned) = c.domain(&key.0, key.1);
            domains
                .entry(key.clone())
                .and_modify(|(r, p)| {
                    *r = r.or(rules);
                    *p &= pinned;
                })
                .or_insert((rules, pinned));
        }
    }
    let base = match base {
        Some(b) if complete => b,
        _ => EffectiveRules::OPEN,
    };
    let domains = domains
        .into_iter()
        .map(
            |((domain, include_subdomains), (rules, pinned))| EffectiveDomain {
                domain,
                include_subdomains,
                rules: if complete {
                    rules
                } else {
                    EffectiveRules::OPEN
                },
                pinned: complete && pinned,
            },
        )
        .collect();
    EffectiveNsc {
        base,
        domains,
        candidates: count,
        complete,
    }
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

/// The open side text for (reads open, writes open).
fn sides(read: bool, write: bool) -> Option<&'static str> {
    match (read, write) {
        (true, true) => Some(NOTE_BOTH_OPEN),
        (true, false) => Some(NOTE_READS_OPEN),
        (false, true) => Some(NOTE_WRITES_OPEN),
        (false, false) => None,
    }
}

/// Whether component `c` is unprotected, and its notes: the open sides of
/// a provider (at the provider and per `<path-permission>`) and the
/// permissions another app defines that leave it open.
fn component_verdict(m: &Manifest, c: &Component) -> (bool, Vec<String>) {
    let name = quoted(&c.name);
    let mut notes = Vec::new();
    let mut others: Vec<&str> = Vec::new();
    fn check<'a>(m: &Manifest, perm: Option<&'a String>, others: &mut Vec<&'a str>) -> bool {
        let (open, other) = weak(m, perm);
        if let (true, Some(o)) = (open, other) {
            others.push(o);
        }
        open
    }
    let unprotected = if c.kind == ComponentKind::Provider {
        // ContentProviderHelper.checkContentProviderPermission and
        // ContentProvider.enforce{Read,Write}PermissionInner: a side is open
        // when its permission is weak, or when a matching path permission
        // for that side is.
        let read = check(
            m,
            c.read_permission.as_ref().or(c.permission.as_ref()),
            &mut others,
        );
        let write = check(
            m,
            c.write_permission.as_ref().or(c.permission.as_ref()),
            &mut others,
        );
        if let Some(s) = sides(read, write) {
            notes.push(format!("{name}: {s}"));
        }
        let mut any_read = read;
        let mut any_write = write;
        for p in &c.path_permissions {
            let r = p.read_uncertain
                || (p.read_permission.is_some()
                    && check(m, p.read_permission.as_ref(), &mut others));
            let w = p.write_uncertain
                || (p.write_permission.is_some()
                    && check(m, p.write_permission.as_ref(), &mut others));
            if let Some(s) = sides(r && !read, w && !write) {
                notes.push(format!(
                    "{name}: Path {}: {}",
                    quoted(&p.path),
                    s.to_lowercase()
                ));
            }
            any_read |= r;
            any_write |= w;
        }
        if !c.path_permissions_complete {
            notes.push(format!(
                "{name}: Not every path-permission was checked: {}",
                NOTE_BOTH_OPEN.to_lowercase()
            ));
            any_read = true;
            any_write = true;
        }
        any_read || any_write
    } else {
        check(m, c.permission.as_ref(), &mut others)
    };
    let mut seen = HashSet::new();
    for o in others {
        if seen.insert(o) {
            notes.push(format!("{name}: {NOTE_UNKNOWN_PERMISSION} ({})", quoted(o)));
        }
    }
    (unprotected, notes)
}

/// The exported components, and their notes (at most
/// `MAX_COMPONENT_NOTES`, then a count).
fn exported_components(m: &Manifest) -> (Vec<ExportedComponent>, Vec<Note>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let mut cut = 0usize;
    for c in m.components.iter().filter(|c| c.exported.is_exported()) {
        let (unprotected, texts) = component_verdict(m, c);
        if unprotected {
            for t in texts {
                if notes.len() < MAX_COMPONENT_NOTES {
                    notes.push(warn(t));
                } else {
                    cut += 1;
                }
            }
        }
        out.push(ExportedComponent {
            component: c.clone(),
            unprotected,
        });
    }
    if cut > 0 {
        notes.push(warn(format!(
            "… {} on exported components",
            count(cut, "more note", "more notes")
        )));
    }
    (out, notes)
}

/// Classifies the manifest's permissions and components and writes the
/// notes, over the candidate config files `nscs` (one per file a device
/// can use; `Defaults` where it uses none).
#[cfg(test)]
pub(crate) fn assess(m: &Manifest, nscs: &[NscFile], today: Date) -> Assessment {
    let mut load = |i: usize| nscs.get(i).cloned().unwrap_or(NscFile::Unreadable(None));
    assess_with(m, nscs.len(), &mut load, today, m.complete, Vec::new())
}

/// `assess` over `count` candidates read by `load` (see `effective_nsc`),
/// with `complete` (the manifest's and the splits') and the notes from
/// reading the files (`extra`, shown after the app's warnings).
fn assess_with(
    m: &Manifest,
    count_nsc: usize,
    load: &mut dyn FnMut(usize) -> NscFile,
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
    let mut nsc_notes = Vec::new();
    let nsc = effective_nsc(m, count_nsc, load, today, &mut expiries, &mut nsc_notes);
    if nsc.base.cleartext {
        warns.push(warn(NOTE_CLEARTEXT.to_string()));
    } else if nsc.cleartext_anywhere() {
        warns.push(warn(NOTE_CLEARTEXT_SOME.to_string()));
    }
    if nsc.trusts_user_anywhere() {
        warns.push(warn(NOTE_USER_TRUST.to_string()));
    }

    let (exported, component_notes) = exported_components(m);
    let open = exported.iter().filter(|e| e.unprotected).count();
    if open > 0 {
        warns.push(warn(format!(
            "{} without a permission",
            count(open, "exported component", "exported components")
        )));
    }
    warns.extend(component_notes);
    warns.extend(extra);
    warns.extend(nsc_notes);
    if !nsc.complete {
        warns.push(warn(NOTE_NSC_INCOMPLETE.to_string()));
    }

    if nsc.candidates > 1 {
        infos.push(info(NOTE_NSC_DIFFERS.to_string()));
    }
    let pinned = nsc.pinned_domains();
    if pinned > 0 {
        infos.push(info(format!(
            "Certificate pins for {}",
            count(pinned, "domain", "domains")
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
    // The manifest's own copy of the unchecked-config note is a warning
    // above.
    notes.extend(
        m.notes
            .iter()
            .filter(|n| !(n.contains(NOTE_NSC_INCOMPLETE) && !nsc.complete))
            .map(|n| info(n.clone())),
    );
    Assessment {
        permissions: classify_permissions(m),
        exported,
        nsc_effective: nsc,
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

/// Whether a manifest tree has a component element anywhere inside an
/// `<application>` (a `<provider>` under `<queries>` is no component).
fn declares_components(root: &XmlElement) -> bool {
    let mut stack = vec![(root, false)];
    while let Some((el, in_app)) = stack.pop() {
        if in_app && COMPONENT_TAGS.contains(&el.name.as_str()) {
            return true;
        }
        let in_app = in_app || el.name == "application";
        stack.extend(el.children.iter().map(|c| (c, in_app)));
    }
    false
}

/// A split's facts, its manifest's tree (or why it can't be read), and
/// whether it carries its own `resources.arsc`.
type SplitRead = (PackageFacts, Result<XmlElement, ApkError>, bool);

/// Shown when a split carries its own `resources.arsc`. Android resolves
/// the manifest and the network security config with the splits'
/// resources loaded too; this report reads the base's only, so it marks
/// the manifest model and the config incomplete (trust is then read as the
/// most permissive).
pub const NOTE_SPLIT_RESOURCES: &str = "This app has configuration splits with their own resources; values that depend on them were not checked.";

fn read_split(path: &Path, evidence: &mut Evidence) -> Result<SplitRead, ApkError> {
    let mut apk = open_apk(path)?;
    let facts = package_facts(&apk, path)?;
    evidence.add(&apk);
    let has_resources = apk.entries().iter().any(|e| e.name == "resources.arsc");
    let root = apk
        .read_entry("AndroidManifest.xml", MAX_MANIFEST_BYTES)
        .and_then(|b| parse_axml(&b));
    Ok((facts, root, has_resources))
}

/// Builds the report for the base APK at `base` and its `splits`: the
/// manifest and `resources.arsc` from the base, each network security
/// config file it can name (distinct paths, at most `MAX_NSC_CANDIDATES`,
/// each at most `MAX_XML_RES_BYTES`; one that can't be read is a note, not
/// an error), and the splits' package facts (at most `MAX_SPLITS`; a split
/// that can't be read, or one declaring components, which this report
/// doesn't include, is a note and makes the report incomplete; a split
/// with its own `resources.arsc` makes the manifest model and the network
/// security config incomplete, `NOTE_SPLIT_RESOURCES`). Errors come only
/// from the base APK and its manifest.
pub fn analyze_apks(base: &Path, splits: &[PathBuf]) -> Result<AppReport, ApkError> {
    analyze_at(base, splits, today())
}

fn analyze_at(base: &Path, splits: &[PathBuf], today: Date) -> Result<AppReport, ApkError> {
    let mut apk = open_apk(base)?;
    let package = package_facts(&apk, base)?;
    let mut evidence = Evidence::default();
    evidence.add(&apk);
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
    let mut manifest = manifest_from_xml(&root, res.as_ref())?;
    drop(res);
    let (manifest_text, manifest_cut) = render_xml(&root, MAX_MANIFEST_TEXT);

    let mut complete = true;
    let mut split_resources = false;
    let mut split_facts = Vec::new();
    let mut split_notes = Vec::new();
    if splits.len() > MAX_SPLITS {
        complete = false;
        split_notes.push(warn(format!(
            "Not every split was checked (more than {MAX_SPLITS})"
        )));
    }
    for path in splits.iter().take(MAX_SPLITS) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name = quoted(&name);
        match read_split(path, &mut evidence) {
            Ok((facts, root, has_resources)) => {
                split_facts.push(facts);
                split_resources |= has_resources;
                match root {
                    Ok(root) if declares_components(&root) => {
                        complete = false;
                        split_notes.push(warn(format!(
                            "{name}: declares components this report doesn't include"
                        )));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        complete = false;
                        split_notes.push(warn(format!(
                            "{name}: couldn't read the split's manifest ({e})"
                        )));
                    }
                }
            }
            Err(e) => {
                complete = false;
                split_notes.push(warn(format!("{name}: couldn't read the split ({e})")));
            }
        }
    }
    if split_resources {
        // Android resolves manifest values and the network security config
        // with every split's resources loaded; only the base's were read.
        manifest.complete = false;
        manifest.app.nsc_complete = false;
        split_notes.push(warn(NOTE_SPLIT_RESOURCES.to_string()));
    }
    let complete = complete && manifest.complete;

    let mut candidates: Vec<&Option<String>> = Vec::new();
    for c in &manifest.app.nsc_candidates {
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    let mut nsc = None;
    let mut load = |i: usize| -> NscFile {
        let file = match candidates.get(i) {
            None => NscFile::Unreadable(None),
            Some(None) => NscFile::Defaults,
            // An id that names no path: the manifest model notes it.
            Some(Some(path)) if path.starts_with('@') => NscFile::Unreadable(None),
            Some(Some(path)) => match apk
                .read_entry(path, MAX_XML_RES_BYTES)
                .and_then(|b| parse_axml(&b))
            {
                Ok(root) => NscFile::Parsed(parse_nsc(&root)),
                Err(e) => NscFile::Unreadable(Some(format!(
                    "{NOTE_NSC_UNREADABLE} ({}: {e})",
                    quoted(path)
                ))),
            },
        };
        if let (0, NscFile::Parsed(n), None) = (i, &file, &nsc) {
            nsc = Some(n.clone());
        }
        file
    };

    extra.extend(split_notes);
    let a = assess_with(
        &manifest,
        candidates.len(),
        &mut load,
        today,
        complete,
        extra,
    );
    drop(load);
    let frameworks = evidence.frameworks();
    let mut notes = a.notes;
    // Information, so right after the last warning.
    let at = notes
        .iter()
        .rposition(|n| n.level == NoteLevel::Warn)
        .map_or(0, |i| i + 1);
    notes.splice(at..at, frameworks.iter().map(|f| info(framework_note(f))));
    Ok(AppReport {
        permissions: a.permissions,
        exported: a.exported,
        nsc,
        nsc_effective: a.nsc_effective,
        notes,
        frameworks,
        package,
        splits: split_facts,
        manifest_text,
        manifest_cut,
        complete: a.complete,
        manifest,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::MAX_PATH_PERMISSIONS;
    use crate::arsc::tests::string_table;
    use crate::attrs;
    use crate::testxml::{TestEl, TestVal, axml, s};

    const TODAY: Date = (2026, 12, 17);

    /// M7 T21: every `pub const NOTE_` of this file and `manifest.rs` is in
    /// `ALL_NOTES` (a source scan, so a new note can't miss the MASVS table).
    #[test]
    #[allow(clippy::indexing_slicing)]
    fn all_notes_lists_every_note_constant() {
        let me = include_str!("report.rs");
        let start = me.find("pub const ALL_NOTES").expect("ALL_NOTES defined");
        let end = start + me[start..].find("];").expect("end of ALL_NOTES");
        let block = &me[start..end];
        let mut names = Vec::new();
        for src in [me, include_str!("manifest.rs")] {
            for line in src.lines() {
                if let Some(rest) = line.trim_start().strip_prefix("pub const NOTE_") {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                        .collect();
                    names.push(format!("NOTE_{name}"));
                }
            }
        }
        assert_eq!(names.len(), ALL_NOTES.len(), "{names:?}");
        for n in &names {
            assert!(
                block.contains(&format!("{n},")),
                "{n} missing from ALL_NOTES"
            );
        }
        let unique: HashSet<&str> = ALL_NOTES.iter().copied().collect();
        assert_eq!(unique.len(), ALL_NOTES.len());
    }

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
    fn provider_with_read_permission_only_is_unprotected_for_writes() {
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
                ("com.example.app.R", true),
                ("com.example.app.N", true),
                ("com.example.app.Z", true),
            ]
        );
        let t = texts(&a.notes);
        assert!(
            t.contains(&"com.example.app.R: Writes not protected"),
            "{t:?}"
        );
        assert!(
            t.contains(&"com.example.app.N: Reads and writes not protected"),
            "{t:?}"
        );
        // Both sides guarded: protected.
        let m = manifest(
            root(34).child(
                TestEl::new("application").child(
                    provider("com.example.app.B")
                        .android(
                            "readPermission",
                            attrs::READ_PERMISSION,
                            s("android.permission.READ_CONTACTS"),
                        )
                        .android(
                            "writePermission",
                            attrs::WRITE_PERMISSION,
                            s("android.permission.WRITE_CONTACTS"),
                        ),
                ),
            ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert!(!verdict(&a, "com.example.app.B"));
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
            &[NscFile::Parsed(strict.clone()), NscFile::Unreadable(None)],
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
        // The unchecked-config note is a warning, once: the manifest's own
        // copy isn't repeated as information.
        m.notes = vec![format!("<application>: {NOTE_NSC_INCOMPLETE}")];
        m.app.nsc_complete = false;
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        let unchecked: Vec<&Note> = a
            .notes
            .iter()
            .filter(|n| n.text.contains(NOTE_NSC_INCOMPLETE))
            .collect();
        assert_eq!(unchecked.len(), 1, "{:?}", texts(&a.notes));
        assert_eq!(unchecked[0].level, NoteLevel::Warn);
        assert!(has(&a.notes, NOTE_USER_TRUST));
        assert!(!a.nsc_effective.complete);
    }

    fn provider(name: &str) -> TestEl {
        exported("provider", name).android("authorities", attrs::AUTHORITIES, s(name))
    }

    fn path_permission(prefix: &str, attr: &str, id: u32, perm: &str) -> TestEl {
        TestEl::new("path-permission")
            .android("pathPrefix", attrs::PATH_PREFIX, s(prefix))
            .android(attr, id, s(perm))
    }

    fn verdict(a: &Assessment, name: &str) -> bool {
        a.exported
            .iter()
            .find(|e| e.component.name == name)
            .unwrap()
            .unprotected
    }

    #[test]
    fn path_permission_with_normal_level_makes_provider_unprotected() {
        let strong = |p: TestEl| {
            p.android(
                "permission",
                attrs::PERMISSION,
                s("android.permission.INSTALL_PACKAGES"),
            )
        };
        let m = manifest(
            root(34).child(
                TestEl::new("application")
                    .child(strong(provider("com.example.app.P")).child(path_permission(
                        "/x",
                        "writePermission",
                        attrs::WRITE_PERMISSION,
                        "android.permission.INTERNET",
                    )))
                    .child(strong(provider("com.example.app.S")).child(path_permission(
                        "/y",
                        "readPermission",
                        attrs::READ_PERMISSION,
                        "android.permission.READ_CONTACTS",
                    )))
                    .child(strong(provider("com.example.app.Q")).child(
                        // `permission` covers both sides.
                        path_permission(
                            "/z",
                            "permission",
                            attrs::PERMISSION,
                            "android.permission.INTERNET",
                        ),
                    )),
            ),
        );
        let p = &m.components[0].path_permissions;
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].path, "/x");
        assert_eq!(
            p[0].write_permission.as_deref(),
            Some("android.permission.INTERNET")
        );
        assert_eq!(p[0].read_permission, None);
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert!(verdict(&a, "com.example.app.P"));
        assert!(!verdict(&a, "com.example.app.S"));
        assert!(verdict(&a, "com.example.app.Q"));
        let t = texts(&a.notes);
        assert!(
            t.contains(&"com.example.app.P: Path /x: writes not protected"),
            "{t:?}"
        );
        assert!(
            t.contains(&"com.example.app.Q: Path /z: reads and writes not protected"),
            "{t:?}"
        );
        // Without a path Android drops the element.
        let m = manifest(root(34).child(TestEl::new("application").child(
            strong(provider("com.example.app.P")).child(TestEl::new("path-permission").android(
                "readPermission",
                attrs::READ_PERMISSION,
                s("android.permission.INTERNET"),
            )),
        )));
        assert!(m.components[0].path_permissions.is_empty());
        // Past the cap: incomplete, and both sides open.
        let mut p = strong(provider("com.example.app.P"));
        for i in 0..=MAX_PATH_PERMISSIONS {
            p = p.child(path_permission(
                &format!("/p{i}"),
                "permission",
                attrs::PERMISSION,
                "android.permission.INSTALL_PACKAGES",
            ));
        }
        let m = manifest(root(34).child(TestEl::new("application").child(p)));
        assert!(!m.complete);
        assert_eq!(m.components[0].path_permissions.len(), MAX_PATH_PERMISSIONS);
        assert!(!m.components[0].path_permissions_complete);
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert!(verdict(&a, "com.example.app.P"));
    }

    #[test]
    fn path_permission_with_unknown_permission_is_noted() {
        let m = manifest(
            root(34).child(
                TestEl::new("application").child(
                    provider("com.example.app.P")
                        .android(
                            "permission",
                            attrs::PERMISSION,
                            s("android.permission.INSTALL_PACKAGES"),
                        )
                        .child(path_permission(
                            "/files",
                            "readPermission",
                            attrs::READ_PERMISSION,
                            "com.other.READ",
                        )),
                ),
            ),
        );
        let a = assess(&m, &[NscFile::Defaults], TODAY);
        assert!(verdict(&a, "com.example.app.P"));
        let t = texts(&a.notes);
        assert!(
            t.contains(&"com.example.app.P: Path /files: reads not protected"),
            "{t:?}"
        );
        assert!(
            t.contains(
                &"com.example.app.P: Protected by a permission another app defines (com.other.READ)"
            ),
            "{t:?}"
        );
    }

    #[test]
    fn many_nsc_candidates_stay_bounded() {
        let m = manifest(root(34).child(TestEl::new("application")));
        let file =
            nsc(TestEl::new("network-security-config")
                .child(pinned_domain("api.example.com", None)));
        let mut loads = 0usize;
        let mut load = |_: usize| {
            loads += 1;
            NscFile::Parsed(file.clone())
        };
        let a = assess_with(&m, 40, &mut load, TODAY, true, Vec::new());
        drop(load);
        // Each of the first 16 read twice, one at a time; none past it.
        assert_eq!(loads, 2 * MAX_NSC_CANDIDATES);
        let e = &a.nsc_effective;
        assert!(!e.complete);
        assert_eq!(e.candidates, 40);
        assert_eq!(e.base, EffectiveRules::OPEN);
        assert_eq!(e.pinned_domains(), 0);
        let t = texts(&a.notes);
        assert!(
            t.contains(&NOTE_NSC_INCOMPLETE) && t.contains(&NOTE_USER_TRUST),
            "{t:?}"
        );
        // Within the cap the same file pins.
        let mut load = |_: usize| NscFile::Parsed(file.clone());
        let a = assess_with(&m, MAX_NSC_CANDIDATES, &mut load, TODAY, true, Vec::new());
        assert!(a.nsc_effective.complete);
        assert_eq!(a.nsc_effective.pinned_domains(), 1);
    }

    #[test]
    fn effective_nsc_merges_per_domain() {
        let m = manifest(root(34).child(TestEl::new("application")));
        // A pins api and trusts the user store for cdn; B pins api only for
        // the exact host and allows cleartext for cdn.
        let a_file = nsc(TestEl::new("network-security-config")
            .child(pinned_domain("api.example.com", None))
            .child(
                TestEl::new("domain-config")
                    .child(TestEl::new("domain").text("cdn.example.com"))
                    .child(user_anchors()),
            ));
        let b_file = nsc(TestEl::new("network-security-config")
            .child(
                TestEl::new("domain-config")
                    .child(
                        TestEl::new("domain")
                            .attr("includeSubdomains", TestVal::Bool(false))
                            .text("api.example.com"),
                    )
                    .child(
                        TestEl::new("pin-set")
                            .child(TestEl::new("pin").attr("digest", s("SHA-256")).text("A")),
                    ),
            )
            .child(
                TestEl::new("domain-config")
                    .attr("cleartextTrafficPermitted", TestVal::Bool(true))
                    .child(TestEl::new("domain").text("cdn.example.com")),
            ));
        let a = assess(
            &m,
            &[NscFile::Parsed(a_file), NscFile::Parsed(b_file)],
            TODAY,
        );
        let e = &a.nsc_effective;
        assert!(e.complete);
        assert_eq!(e.candidates, 2);
        assert!(!e.base.cleartext && !e.base.trusts_user);
        let d = |name: &str, sub: bool| {
            e.domains
                .iter()
                .find(|d| d.domain == name && d.include_subdomains == sub)
                .unwrap()
                .clone()
        };
        // Subdomains are pinned only in A: not pinned.
        assert!(!d("api.example.com", true).pinned);
        assert!(d("api.example.com", false).pinned);
        let cdn = d("cdn.example.com", false);
        assert!(cdn.rules.cleartext && cdn.rules.trusts_user && !cdn.pinned);
    }

    fn domain_el(name: &str, subdomains: bool) -> TestEl {
        TestEl::new("domain")
            .attr("includeSubdomains", TestVal::Bool(subdomains))
            .text(name)
    }

    fn effective_domain(e: &EffectiveNsc, name: &str, sub: bool) -> EffectiveDomain {
        e.domains
            .iter()
            .find(|d| d.domain == name && d.include_subdomains == sub)
            .unwrap()
            .clone()
    }

    #[test]
    fn rr_subdomain_rules_from_exact_only_candidate() {
        let m = manifest(root(34).child(TestEl::new("application")));
        // A: cleartext in the base, x.com (exact only) without it.
        let a = nsc(TestEl::new("network-security-config")
            .child(
                TestEl::new("base-config").attr("cleartextTrafficPermitted", TestVal::Bool(true)),
            )
            .child(
                TestEl::new("domain-config")
                    .attr("cleartextTrafficPermitted", TestVal::Bool(false))
                    .child(domain_el("x.com", false)),
            ));
        // B: x.com and its subdomains without cleartext.
        let b = nsc(TestEl::new("network-security-config").child(
            TestEl::new("domain-config")
                .attr("cleartextTrafficPermitted", TestVal::Bool(false))
                .child(domain_el("x.com", true)),
        ));
        assert!(a.rules_for("sub.x.com").0.cleartext == Some(true));
        let r = assess(&m, &[NscFile::Parsed(a), NscFile::Parsed(b)], TODAY);
        let e = &r.nsc_effective;
        assert!(effective_domain(e, "x.com", true).rules.cleartext);
        assert!(!effective_domain(e, "x.com", false).rules.cleartext);
    }

    #[test]
    fn subdomain_key_uses_each_candidates_enforced_rules() {
        let m = manifest(root(34).child(TestEl::new("application")));
        // A: api.x.com exact only and pinned; its subdomains fall to the
        // parent x.com entry, which trusts user certificates.
        let a = nsc(TestEl::new("network-security-config")
            .child(
                TestEl::new("domain-config")
                    .child(domain_el("x.com", true))
                    .child(user_anchors()),
            )
            .child(
                TestEl::new("domain-config")
                    .child(domain_el("api.x.com", false))
                    .child(
                        TestEl::new("pin-set")
                            .child(TestEl::new("pin").attr("digest", s("SHA-256")).text("A")),
                    ),
            ));
        // B: api.x.com and its subdomains pinned, system store only.
        let b = nsc(TestEl::new("network-security-config").child(pinned_domain("api.x.com", None)));
        let r = assess(&m, &[NscFile::Parsed(a.clone()), NscFile::Parsed(b)], TODAY);
        let e = &r.nsc_effective;
        let sub = effective_domain(e, "api.x.com", true);
        // On A's device a subdomain of api.x.com gets x.com's rules: user
        // trust, no pins.
        assert!(sub.rules.trusts_user && !sub.pinned, "{sub:?}");
        // The host itself: pinned on both, user store trusted on neither.
        let exact = effective_domain(e, "api.x.com", false);
        assert!(exact.pinned && !exact.rules.trusts_user, "{exact:?}");
        // A alone: the subdomain lookup is the parent entry; a domain
        // without any covering entry falls to the base.
        assert_eq!(
            a.subdomain_config_for("api.x.com")
                .map(|c| c.domains.clone()),
            Some(vec![("x.com".to_string(), true)])
        );
        assert!(a.subdomain_config_for("other.org").is_none());
        assert!(a.config_for("api.x.com").is_some_and(|c| c.pins.is_some()));
    }

    #[test]
    fn many_splits_are_capped() {
        let dir = tempfile::tempdir().unwrap();
        let base = write(
            dir.path(),
            "base.apk",
            &[("AndroidManifest.xml", axml(&app_manifest()))],
        );
        let split = write(dir.path(), "split.apk", &[("x", b"x".to_vec())]);
        let splits = vec![split; MAX_SPLITS + 1];
        let r = analyze_apks(&base, &splits).unwrap();
        assert!(!r.complete);
        assert!(r.splits.len() <= MAX_SPLITS);
        assert!(has(
            &r.notes,
            &format!("Not every split was checked (more than {MAX_SPLITS})")
        ));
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
        assert!(r.nsc_effective.complete);
        assert_eq!(r.nsc_effective.candidates, 1);
        assert_eq!(r.nsc_effective.pinned_domains(), 1);
        assert!(r.nsc_effective.base.trusts_user);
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
                            // A <provider> under <queries> is no component.
                            .child(TestEl::new("queries").child(TestEl::new("provider")))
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

    #[test]
    fn report_carries_framework_notes() {
        let dir = tempfile::tempdir().unwrap();
        let base = write(
            dir.path(),
            "base.apk",
            &[
                ("AndroidManifest.xml", axml(&app_manifest())),
                ("assets/www/cordova.js", b"".to_vec()),
            ],
        );
        // Flutter's libraries sit in the ABI split.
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
                ("lib/arm64-v8a/libflutter.so", b"".to_vec()),
                ("lib/arm64-v8a/libapp.so", b"".to_vec()),
            ],
        );
        let r = analyze_apks(&base, std::slice::from_ref(&config)).unwrap();
        assert_eq!(r.frameworks, vec![Framework::Flutter, Framework::Cordova]);
        let notes: Vec<&Note> = r
            .notes
            .iter()
            .filter(|n| r.frameworks.iter().any(|f| n.text == framework_note(f)))
            .collect();
        assert_eq!(notes.len(), 2, "{:?}", texts(&r.notes));
        assert!(notes.iter().all(|n| n.level == NoteLevel::Info));
        // Information after every warning.
        let first_info = r.notes.iter().position(|n| n.level == NoteLevel::Info);
        let last_warn = r.notes.iter().rposition(|n| n.level == NoteLevel::Warn);
        if let (Some(i), Some(w)) = (first_info, last_warn) {
            assert!(w < i, "{:?}", texts(&r.notes));
        }
        // Without the split, Flutter isn't there.
        let r = analyze_apks(&base, &[]).unwrap();
        assert_eq!(r.frameworks, vec![Framework::Cordova]);
    }

    #[test]
    fn split_with_resources_marks_report_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let arsc = string_table(0x05, &[(0, vec![Some("res/xml/nsc.xml")])]);
        let base = write(
            dir.path(),
            "base.apk",
            &[
                ("AndroidManifest.xml", axml(&app_manifest())),
                ("resources.arsc", arsc.clone()),
                ("res/xml/nsc.xml", nsc_file()),
            ],
        );
        // A language split: its own resources.arsc can add a configuration
        // for the base's config id that this report doesn't read.
        let fr = write(
            dir.path(),
            "split_config.fr.apk",
            &[
                (
                    "AndroidManifest.xml",
                    axml(
                        &TestEl::new("manifest")
                            .attr("package", s("com.example.app"))
                            .attr("split", s("config.fr"))
                            .child(TestEl::new("application")),
                    ),
                ),
                ("resources.arsc", arsc),
            ],
        );
        let alone = analyze_apks(&base, &[]).unwrap();
        assert!(alone.complete && alone.nsc_effective.complete);
        assert_eq!(alone.nsc_effective.pinned_domains(), 1);

        let r = analyze_apks(&base, &[fr]).unwrap();
        assert!(!r.complete);
        assert!(!r.manifest.complete);
        assert!(!r.manifest.app.nsc_complete);
        // Trust is read as the most permissive: no pin holds.
        assert!(!r.nsc_effective.complete);
        assert_eq!(r.nsc_effective.pinned_domains(), 0);
        assert!(r.nsc_effective.base.trusts_user && r.nsc_effective.base.cleartext);
        let t = texts(&r.notes);
        assert!(
            t.contains(
                &"This app has configuration splits with their own resources; values that depend on them were not checked."
            ),
            "{t:?}"
        );
        assert!(t.contains(&NOTE_NSC_INCOMPLETE), "{t:?}");
    }
}
