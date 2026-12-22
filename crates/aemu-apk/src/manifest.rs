//! The manifest model: what `AndroidManifest.xml` declares, read the way the
//! device's package parser reads it (AOSP android-16.0.0_r1
//! `ParsingPackageUtils`, `ParsedActivityUtils`, `ParsedServiceUtils`,
//! `ParsedProviderUtils`, `ParsedIntentInfoUtils`, `ParsedPermissionUtils`,
//! `ParsedMainComponentUtils`, `ParseTypeImpl`, `AconfigFlags`, `TypedArray`,
//! `XmlBlock` and `AttributeResolution.cpp`), so that a crafted APK can't hide
//! what Android enforces. Where the device's choice can't be known here (a
//! feature flag, a device configuration, a missing `resources.arsc`), the
//! more exposed reading is shown and flagged.
//!
//! **The walk.** Each AOSP parse loop (`while (parser.next() …)` over the
//! manifest, the application, a component, an intent-filter) visits every
//! descendant start tag, not only the children: a handler that reads its
//! own children (a component, `intent-filter`, `uses-sdk`, an unknown tag,
//! which `ParsingUtils.unknownTag` skips) consumes its subtree, but one that
//! doesn't (`meta-data`, `protected-broadcast`, `action`, `category`, …)
//! leaves its children to the same loop, as if they were siblings. `walk`
//! emulates that with an explicit stack; the handler tables below say which
//! tags consume.
//!
//! **Feature flags.** Every loop first asks `AconfigFlags.skipCurrentElement`
//! whether `android:featureFlag` turns the element off (an undefined flag
//! counts as off), and then `continue`s without consuming it, so its
//! children are visited by the same loop. The flag values aren't knowable
//! here, so both outcomes are read: the element is handled and marked
//! conditional, and its children are also visited as if it were skipped.
//!
//! **Attributes.** Framework attributes by resource id with
//! `RetrieveAttributes`'s ordered walk (`attrs::attr`); references followed
//! as `AssetManager2` does (`resolve`); booleans as `TypedArray.getBoolean`
//! (integer types by value; strings "1", "true", "TRUE" true, other strings
//! false, an empty one the default; other types false, their text isn't
//! "true"); `package`, `featureFlag` and action names as
//! `XmlBlock.getAttributeValue(namespace, name)` reads them (raw string
//! first, exact namespace).
//!
//! **Rules** (plan Decision 16, as AOSP has them): an explicit
//! `android:exported` wins; otherwise activities, aliases, services and
//! receivers are exported when they have an intent-filter (activities,
//! aliases and receivers drop a filter without an `<action>`,
//! `failOnNoActions`); providers use `getBoolean(exported, targetSdk < 17)`
//! with the targetSdk known when `<application>` is parsed. The Android 12
//! "missing android:exported" install error follows `ParseTypeImpl`'s
//! deferred-error checks. Activities, services and receivers inherit the
//! application's `android:permission`; aliases don't; a provider's read and
//! write permissions fall back to its `permission`, then the application's.
//! Component and permission names get `ParsingUtils.buildClassName`.
//!
//! Every list is capped, the walk visits each element a bounded number of
//! times, and resource lookups are memoized and budgeted (`resolve`).

use std::collections::HashSet;
use std::hash::Hash;

use crate::attrs::{self, attr, coerce, hidden_by_order, ignored_names, xml_attr, xml_value};
use crate::axml::ANDROID_NS;
use crate::resolve::{Final, Resolver};
use crate::{ApkError, AttrValue, ResourceTable, XmlElement};

/// Most `uses-permission` entries kept.
pub const MAX_USES_PERMISSIONS: usize = 2_000;
/// Most `<permission>` definitions kept.
pub const MAX_DEFINED_PERMISSIONS: usize = 500;
/// Most components kept (all kinds together).
pub const MAX_COMPONENTS: usize = 10_000;
/// Most intent-filters counted per component.
pub const MAX_INTENT_FILTERS: u32 = 64;
/// Most intent-filter actions kept per component.
pub const MAX_ACTIONS: usize = 16;
/// Most notes kept.
pub const MAX_NOTES: usize = 100;
/// Most `<path-permission>`s kept per provider.
pub const MAX_PATH_PERMISSIONS: usize = 64;
/// Most intent-filters kept per component with their actions, categories
/// and data (`Component::filters`); more are counted, not kept.
pub const MAX_FILTERS_KEPT: usize = 16;
/// Most categories kept per intent-filter.
pub const MAX_FILTER_CATEGORIES: usize = 16;
/// Most `DataSpec`s kept per intent-filter.
pub const MAX_FILTER_DATA: usize = 32;
/// Most links `link_examples` gives for one filter.
pub const MAX_LINK_EXAMPLES: usize = 16;
/// Most bytes of `<data>` text kept over the whole manifest. A value can be
/// a reference to one long resource string, which costs the XML a few
/// bytes however often it is used, so the copies are bounded here.
const MAX_FILTER_TEXT: usize = 8 << 20;
/// Most element visits over all parse loops; past it the walk stops with a
/// note. Every element is visited a few times at most (once per kind of
/// loop it can be reached from), so real manifests stay far below.
const MAX_VISITS: usize = 1_000_000;

/// `Build.VERSION_CODES.JELLY_BEAN_MR1`: providers of apps targeting less
/// are exported by default.
const PROVIDER_EXPORT_BELOW: i64 = 17;
/// `Build.VERSION_CODES.P`: apps targeting less allow cleartext by default.
const CLEARTEXT_DEFAULT_BELOW: i64 = 28;
/// `Build.VERSION_CODES.S`: from here a missing `android:exported` on a
/// component with intent-filters fails the install.
const EXPORTED_REQUIRED_FROM: i64 = 31;
/// What a preview codename counts as (`Build.VERSION_CODES.CUR_DEVELOPMENT`).
const CODENAME_SDK: i64 = 10_000;

/// Most feature-flag conditions kept per element, and the longest flag name
/// shown (in bytes).
const MAX_CONDS: usize = 4;
const MAX_FLAG_LEN: usize = 128;

/// Note texts (the context is put in front).
pub const NOTE_FLAG: &str = "Depends on feature flag";
pub const NOTE_CONFIG: &str = "Differs by device configuration (shown: the more exposed value)";
pub const NOTE_ORDER: &str = "Attributes out of order: Android ignores";
pub const NOTE_NO_ID: &str = "has no resource id; Android ignores it";
/// The same, for a note that names the attribute first.
pub const NOTE_CONFIG_LOWER: &str =
    "differs by device configuration (shown: the more exposed value)";
pub const NOTE_CAPPED: &str =
    "Too many resource configurations to check every value (shown: the more exposed value)";
/// Shown (here and by T4) when `AppFlags::nsc_complete` is false or a
/// candidate file can't be read.
pub const NOTE_NSC_INCOMPLETE: &str = "Couldn't check every network security config";
/// After "<component>: <data> android:<name>": the value is left out of the
/// filter, which is marked incomplete.
const NOTE_DATA_LEFT_OUT: &str =
    "differs by device configuration or can't be read (left out; the filter is incomplete)";
/// After "<component>: <data> android:<name>" for `ssp*` and `mimeGroup`.
const NOTE_DATA_UNMODELLED: &str =
    "isn't read here (the filter is incomplete and may match more than shown)";
/// Most conditional `<application>` elements merged.
const MAX_APPLICATIONS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionBase {
    Normal,
    Dangerous,
    Signature,
    SignatureOrSystem,
    Internal,
    Unknown,
}

/// A permission's protection level: the base (`PermissionInfo`'s low four
/// bits) and the flag bits above it (`privileged` 0x10, `development` 0x20,
/// `appop` 0x40, others kept as they are).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protection {
    pub base: ProtectionBase,
    pub flags: u32,
}

impl ProtectionBase {
    /// How much a level protects, for picking the weakest: normal (and an
    /// unknown base, which grants like normal here) below dangerous below
    /// internal below the signature levels.
    pub(crate) fn rank(self) -> u8 {
        match self {
            ProtectionBase::Normal | ProtectionBase::Unknown => 0,
            ProtectionBase::Dangerous => 1,
            ProtectionBase::Internal => 2,
            ProtectionBase::Signature | ProtectionBase::SignatureOrSystem => 3,
        }
    }
}

impl Protection {
    /// From a `protectionLevel` integer (`PermissionInfo.PROTECTION_MASK_BASE`
    /// is 0xf).
    pub fn from_level(level: u32) -> Protection {
        let base = match level & 0xf {
            0 => ProtectionBase::Normal,
            1 => ProtectionBase::Dangerous,
            2 => ProtectionBase::Signature,
            3 => ProtectionBase::SignatureOrSystem,
            4 => ProtectionBase::Internal,
            _ => ProtectionBase::Unknown,
        };
        Protection {
            base,
            flags: level & !0xf,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppFlags {
    pub debuggable: bool,
    /// Default true.
    pub allow_backup: bool,
    /// `android:usesCleartextTraffic` as written, over every device
    /// configuration: `Some(true)` when some device reads true (or the
    /// value can't be read completely), else `None` when some device reads
    /// no value, else `Some(false)`. For the effective value use
    /// `cleartext_allowed`.
    pub uses_cleartext: Option<bool>,
    /// `ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC` as some device sets
    /// it: `bool(targetSdk < P, usesCleartextTraffic)` with the targetSdk
    /// known when `<application>` is parsed (ParsingPackageUtils:2430), so
    /// an unset value takes that default. True when any device can get
    /// true. `ManifestConfigSource` uses it for the platform default config
    /// (no `networkSecurityConfig`); T4 uses this, not `uses_cleartext`.
    pub cleartext_allowed: bool,
    /// The config's resource path from `resources.arsc`, or "@0x…" when it
    /// can't be resolved.
    pub network_security_config: Option<String>,
    /// Every file the network security config can be on some device
    /// (`None`: none, the platform defaults); `network_security_config` is
    /// the first. T4 reads each and takes the most permissive.
    pub nsc_candidates: Vec<Option<String>>,
    /// The candidates disagree, or not all could be read.
    pub nsc_differs_by_config: bool,
    /// `nsc_candidates` holds every file a device can use, and each is a
    /// resource path. False when a cap, a budget or an unknown value may
    /// have left one out, or a candidate isn't a path ("@0x…"). **T4
    /// contract:** when this is false, or when any candidate's file can't
    /// be read or parsed, T4 shows `NOTE_NSC_INCOMPLETE` and treats trust
    /// as the most permissive config (user certificates trusted, cleartext
    /// permitted, no pins).
    pub nsc_complete: bool,
    pub test_only: bool,
    /// `debuggable`, `allowBackup` or `usesCleartextTraffic` differs by
    /// device configuration (or can't be read); the more exposed value is
    /// shown.
    pub differs_by_config: bool,
}

impl Default for AppFlags {
    fn default() -> AppFlags {
        AppFlags {
            debuggable: false,
            allow_backup: true,
            uses_cleartext: None,
            // No <application> read: the exposed reading.
            cleartext_allowed: true,
            network_security_config: None,
            nsc_candidates: vec![None],
            nsc_differs_by_config: false,
            nsc_complete: true,
            test_only: false,
            differs_by_config: false,
        }
    }
}

/// A `uses-permission` (or `uses-permission-sdk-23` / `-sdk-m`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsesPermission {
    pub name: String,
    pub max_sdk: Option<u32>,
    /// The feature flags it depends on ("flag", "!flag", joined with
    /// " and "); `None` when it's always there.
    pub conditional_on_flag: Option<String>,
}

/// A `<permission>` this app defines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinedPermission {
    pub name: String,
    pub protection: Protection,
    pub group: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentKind {
    Activity,
    ActivityAlias,
    Service,
    Receiver,
    Provider,
}

impl ComponentKind {
    fn tag(self) -> &'static str {
        match self {
            ComponentKind::Activity => "activity",
            ComponentKind::ActivityAlias => "activity-alias",
            ComponentKind::Service => "service",
            ComponentKind::Receiver => "receiver",
            ComponentKind::Provider => "provider",
        }
    }
}

/// Whether a component is exported, and whether the manifest said so or
/// the default rule decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Exported {
    Explicit(bool),
    Implicit(bool),
}

impl Exported {
    pub fn is_exported(self) -> bool {
        match self {
            Exported::Explicit(b) | Exported::Implicit(b) => b,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub kind: ComponentKind,
    /// Absolute class name.
    pub name: String,
    pub exported: Exported,
    pub enabled: bool,
    /// The effective permission (inherited from the application where
    /// Android does).
    pub permission: Option<String>,
    /// Providers only: the effective read and write permissions.
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    pub authorities: Option<String>,
    pub grant_uri: bool,
    /// Intent-filters that count (at most `MAX_INTENT_FILTERS`).
    pub intent_filters: u32,
    /// Their distinct actions, at most `MAX_ACTIONS`.
    pub actions: Vec<String>,
    /// No explicit `android:exported`, intent-filters, and a targetSdk of 31
    /// or more when Android checks: Android 12 and later refuse to install
    /// the app.
    pub missing_exported_on_31: bool,
    /// The feature flags it depends on ("flag", "!flag", joined with
    /// " and "); `None` when it's always there.
    pub conditional_on_flag: Option<String>,
    /// `exported` or `enabled` differs by device configuration (or can't be
    /// read); the more exposed value is shown.
    pub differs_by_config: bool,
    /// Providers only: the `<path-permission>`s Android keeps, at most
    /// `MAX_PATH_PERMISSIONS`.
    pub path_permissions: Vec<PathPermission>,
    /// False when `MAX_PATH_PERMISSIONS` left some out (then both sides
    /// count as open; the manifest is incomplete too).
    pub path_permissions_complete: bool,
    /// The intent-filters Android keeps for it, in manifest order, at most
    /// `MAX_FILTERS_KEPT`; browsable VIEW filters are kept before others,
    /// so junk filters can't push a deep link out.
    pub filters: Vec<IntentFilterInfo>,
    /// Every filter Android keeps is in `filters`. False when
    /// `MAX_FILTERS_KEPT` or `MAX_INTENT_FILTERS` left one out (the
    /// manifest is incomplete too): consumers must then assume a dropped
    /// filter may be a deep link.
    pub filters_complete: bool,
}

/// One intent-filter as `ParsedIntentInfoUtils.parseIntentInfo` builds it.
/// Android adds every `<data>`'s values to the filter's lists (schemes,
/// authorities, paths, types), so the `data` entries together, not each one
/// alone, say what the filter matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentFilterInfo {
    /// Its distinct actions, at most `MAX_ACTIONS`. VIEW is never the one
    /// a cap pushes out.
    pub actions: Vec<String>,
    /// Its distinct categories (read like actions), at most
    /// `MAX_FILTER_CATEGORIES`. BROWSABLE and DEFAULT are never the ones a
    /// cap pushes out.
    pub categories: Vec<String>,
    /// Its `<data>` values, at most `MAX_FILTER_DATA`: one entry per path
    /// attribute of a `<data>` (one without a path when it has none).
    pub data: Vec<DataSpec>,
    /// Every value was read. False when a cap cut its actions, categories
    /// or data, when a `<data>` value differs by device configuration or
    /// can't be read (left out, never guessed, and named in a note), or
    /// when a `<data>` has `ssp*` or `mimeGroup`, which aren't kept.
    /// **Consumers:** an incomplete filter may accept any scheme, host, path
    /// or type; a left-out scheme or type narrows what it seems to match,
    /// so never treat its lists as the whole truth.
    pub complete: bool,
    /// `android:autoVerify` (`getBoolean(autoVerify, false)`): the filter
    /// asks Android to verify its hosts as App Links. True only when every
    /// device reads true; any doubt reads false, the exposed reading (an
    /// unverified link any app may also claim).
    pub auto_verify: bool,
}

impl IntentFilterInfo {
    /// A link a browser can open: action VIEW with category BROWSABLE.
    pub fn is_browsable_view(&self) -> bool {
        self.actions
            .iter()
            .any(|a| a == "android.intent.action.VIEW")
            && self
                .categories
                .iter()
                .any(|c| c == "android.intent.category.BROWSABLE")
    }
}

/// One `<data>`'s values as `ParsedIntentInfoUtils.parseData` reads them
/// (`getNonConfigurationString`). `port` is kept only with a `host`
/// (`addDataAuthority(host, port)`); the scheme-specific-part and mimeGroup
/// attributes are not modelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSpec {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<PathSpec>,
    pub mime_type: Option<String>,
}

impl DataSpec {
    /// Bytes of text it holds (for `MAX_FILTER_TEXT`).
    fn text_len(&self) -> usize {
        let len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        len(&self.scheme)
            + len(&self.host)
            + len(&self.port)
            + len(&self.mime_type)
            + self.path.as_ref().map_or(0, |p| p.value.len())
    }
}

/// A data path and how Android matches it (`PatternMatcher`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathSpec {
    pub kind: PathKind,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// `android:path` (`PATTERN_LITERAL`).
    Exact,
    /// `android:pathPrefix` (`PATTERN_PREFIX`).
    Prefix,
    /// `android:pathPattern` (`PATTERN_SIMPLE_GLOB`).
    Pattern,
    /// `android:pathAdvancedPattern` (`PATTERN_ADVANCED_GLOB`).
    AdvancedPattern,
    /// `android:pathSuffix` (`PATTERN_SUFFIX`).
    Suffix,
}

/// Example links the filter accepts, at most `MAX_LINK_EXAMPLES`, without
/// duplicates: every scheme × every authority × every exact or prefix path,
/// as `IntentFilter.matchData` combines the filter's lists. A filter with
/// schemes and no authority gives `scheme:` (any authority and path
/// match); paths count only with an authority. Wildcard hosts (`*…`) and
/// pattern, advanced-pattern and suffix paths are patterns, never turned
/// into examples; when an authority has paths but none is exact or
/// prefix, it gives none. No scheme, no example.
///
/// The links are the APK's text as written: untrusted, unchecked (a port
/// may not be a number, a host may hold spaces or control characters).
/// Show them through the sanitizers and validate them before use.
pub fn link_examples(f: &IntentFilterInfo) -> Vec<String> {
    fn add<T: PartialEq>(list: &mut Vec<T>, v: T) {
        if list.len() < MAX_FILTER_DATA && !list.contains(&v) {
            list.push(v);
        }
    }
    let mut schemes: Vec<&str> = Vec::new();
    let mut authorities: Vec<(&str, Option<&str>)> = Vec::new();
    let mut paths: Vec<&PathSpec> = Vec::new();
    for d in &f.data {
        if let Some(s) = d.scheme.as_deref().filter(|s| !s.is_empty()) {
            add(&mut schemes, s);
        }
        if let Some(h) = d.host.as_deref() {
            add(&mut authorities, (h, d.port.as_deref()));
        }
        if let Some(p) = &d.path {
            add(&mut paths, p);
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut push = |link: String| {
        if out.len() < MAX_LINK_EXAMPLES && !out.contains(&link) {
            out.push(link);
        }
    };
    for scheme in &schemes {
        if authorities.is_empty() {
            push(format!("{scheme}:"));
            continue;
        }
        for (host, port) in &authorities {
            if host.is_empty() || host.starts_with('*') {
                continue;
            }
            let base = match port {
                Some(p) => format!("{scheme}://{host}:{p}"),
                None => format!("{scheme}://{host}"),
            };
            if paths.is_empty() {
                push(base);
                continue;
            }
            for p in &paths {
                match p.kind {
                    PathKind::Exact | PathKind::Prefix if p.value.starts_with('/') => {
                        push(format!("{base}{}", p.value));
                    }
                    // An empty prefix matches every path.
                    PathKind::Prefix if p.value.is_empty() => push(base.clone()),
                    _ => {}
                }
            }
        }
    }
    out
}

/// One `<path-permission>` (ParsedProviderUtils.parsePathPermission): a
/// caller holding its read or write permission may use the matching paths
/// on that side, whatever the provider's own permissions say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPermission {
    /// The pattern Android uses (pathAdvancedPattern, then pathPattern,
    /// pathPrefix, pathSuffix, path), for display.
    pub path: String,
    /// The side's permission (its own, else `permission`); `None`: this
    /// element grants nothing on that side.
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    /// The side's permission differs by device configuration or can't be
    /// read: the side counts as open (the exposed reading).
    pub read_uncertain: bool,
    pub write_uncertain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub package: String,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    /// The unconditional `<uses-sdk>`'s targetSdk in the default
    /// configuration, when it is a number.
    pub target_sdk: Option<u32>,
    /// The lowest targetSdk any reading gives: flag-gated `<uses-sdk>`
    /// elements, values that differ by device configuration, and values that
    /// can't be read (counted as 1). A lower targetSdk is the more exposed
    /// one (implicit provider exports, no "missing android:exported" install
    /// error, the user CA store trusted up to 23, cleartext allowed below
    /// 28), so defaults are applied with this value. 0 without `<uses-sdk>`
    /// (`DEFAULT_TARGET_SDK_VERSION`), 10 000 for a preview codename.
    pub exposure_target_sdk: u32,
    pub compile_sdk: Option<u32>,
    pub shared_user_id: Option<String>,
    pub app: AppFlags,
    pub uses_permissions: Vec<UsesPermission>,
    pub defined_permissions: Vec<DefinedPermission>,
    pub components: Vec<Component>,
    /// Plain-text notes on what Android reads differently from what the
    /// file seems to say. Notes on the whole app, caps, budgets and
    /// incomplete reads come first and are always kept; then at most
    /// `MAX_NOTES` notes on single elements, the last one "… N more notes"
    /// when some were cut.
    pub notes: Vec<String>,
    /// Every element that can matter was read. False when a list cap
    /// (`MAX_COMPONENTS`, `MAX_USES_PERMISSIONS`, `MAX_DEFINED_PERMISSIONS`,
    /// `MAX_INTENT_FILTERS`, `MAX_ACTIONS`, `MAX_FILTERS_KEPT`,
    /// `MAX_FILTER_CATEGORIES`, `MAX_FILTER_DATA`, the `<data>` text budget,
    /// the flag-gated `<application>`
    /// cap), the walk limit, or a `resources.arsc` with several package
    /// chunks of one id left something unchecked; a kept note says which.
    /// T4 shows the report as incomplete.
    pub complete: bool,
}

/// Builds the manifest model from `AndroidManifest.xml`'s element tree;
/// `res` (the APK's `resources.arsc`) resolves references. The root must be
/// `<manifest>` with a non-empty `package`.
pub fn manifest_from_xml(
    root: &XmlElement,
    res: Option<&ResourceTable>,
) -> Result<Manifest, ApkError> {
    if root.name != "manifest" {
        return Err(ApkError::MissingEntry("<manifest> root element"));
    }
    // ApkLiteParseUtils.parsePackageSplitNames: getAttributeValue(null,
    // "package"), no namespace, raw string first.
    let package = xml_attr(root, None, "package")
        .and_then(xml_value)
        .filter(|s| valid_package(s))
        .ok_or(ApkError::MissingEntry("manifest package name"))?;
    let mut b = Builder {
        r: Reader {
            res: Resolver::new(res),
        },
        m: Manifest {
            version_code: None,
            version_name: None,
            min_sdk: None,
            target_sdk: None,
            exposure_target_sdk: 0,
            compile_sdk: None,
            shared_user_id: None,
            app: AppFlags::default(),
            uses_permissions: Vec::new(),
            defined_permissions: Vec::new(),
            components: Vec::new(),
            notes: Vec::new(),
            complete: true,
            package,
        },
        target_now: 0,
        sdk_seen: false,
        kept_notes: Vec::new(),
        notes_cut: HashSet::new(),
        deferred: Deferred::default(),
        apps: Vec::new(),
        seen_uses: HashSet::new(),
        visits: 0,
        missing_exported: Vec::new(),
        filter_text: 0,
    };
    for id in res.map(ResourceTable::shared_packages).unwrap_or_default() {
        b.incomplete(format!(
            "resources.arsc has more than one package with id 0x{id:02x}; values are read from \
             all of them (shown: the more exposed value)"
        ));
    }
    b.root(root);
    Ok(b.finish())
}

/// The feature-flag conditions on the path to an element.
type Cond = Vec<String>;

fn cond_text(c: &Cond) -> Option<String> {
    (!c.is_empty()).then(|| c.join(" and "))
}

/// `android:featureFlag` as `AconfigFlags.skipCurrentElement` reads it
/// (android namespace, raw string first, stripped, a leading '!' negates),
/// written "flag" or "!flag".
fn feature_flag(el: &XmlElement) -> Option<String> {
    let v = xml_attr(el, Some(ANDROID_NS), "featureFlag").and_then(xml_value)?;
    let v = v.trim();
    let flag = match v.strip_prefix('!') {
        Some(rest) => format!("!{}", rest.trim()),
        None => v.to_string(),
    };
    Some(cut(flag, MAX_FLAG_LEN))
}

/// `text` cut to at most `max` bytes on a character boundary, marked "…".
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

fn negate(flag: &str) -> String {
    match flag.strip_prefix('!') {
        Some(rest) => rest.to_string(),
        None => format!("!{flag}"),
    }
}

/// `c` and `flag`. At most `MAX_CONDS` conditions are kept, then "…", so
/// cloning a path's conditions stays cheap on deep crafted nesting.
fn with(c: &Cond, flag: String) -> Cond {
    let mut c = c.clone();
    if c.len() < MAX_CONDS {
        c.push(flag);
    } else if c.len() == MAX_CONDS {
        c.push("…".to_string());
    }
    c
}

/// `ParseTypeImpl`'s state for the MISSING_EXPORTED_FLAG deferred error.
#[derive(Default)]
struct Deferred {
    /// The error was deferred or checked once (the key is in the map).
    key: bool,
    /// The targetSdk once a `uses-sdk` called `enableDeferredError`.
    target: Option<i64>,
    /// The install fails with it.
    fails: bool,
}

impl Deferred {
    /// `deferError(MISSING_EXPORTED_FLAG)`.
    fn defer(&mut self) {
        if let Some(t) = self.target
            && !self.key
            && t >= EXPORTED_REQUIRED_FROM
        {
            self.fails = true;
        }
        self.key = true;
    }

    /// `enableDeferredError(targetSdk)`, from each `uses-sdk`.
    fn enable(&mut self, target: i64) {
        self.target = Some(target);
        if self.key && target >= EXPORTED_REQUIRED_FROM {
            self.fails = true;
        }
    }
}

/// What a loop does with an element: `None` consumes it (and its subtree),
/// `Some(cond)` lets the loop visit its children with `cond`.
type Next = Option<Cond>;

struct Builder<'a> {
    r: Reader<'a>,
    m: Manifest,
    /// The lowest targetSdk the device can have at this point of the walk
    /// (DEFAULT_TARGET_SDK_VERSION 0 until a uses-sdk).
    target_now: i64,
    /// A `<uses-sdk>` was read.
    sdk_seen: bool,
    /// Notes that are always kept: the whole app, caps, budgets and
    /// incomplete reads. Each has a fixed text, so there are few.
    kept_notes: Vec<String>,
    /// Hashes of the element notes cut past `MAX_NOTES`.
    notes_cut: HashSet<u64>,
    deferred: Deferred,
    /// Conditions of the `<application>`s handled so far.
    apps: Vec<Cond>,
    seen_uses: HashSet<String>,
    visits: usize,
    /// Indexes of components that defer the missing-exported error.
    missing_exported: Vec<usize>,
    /// Bytes of `<data>` text kept so far (`MAX_FILTER_TEXT`).
    filter_text: usize,
}

impl Builder<'_> {
    /// A note on one element (at most `MAX_NOTES`; the ones past that are
    /// counted for the closing "… N more notes").
    fn note(&mut self, text: String) {
        if self.m.notes.contains(&text) {
            return;
        }
        if self.m.notes.len() < MAX_NOTES {
            self.m.notes.push(text);
        } else {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            text.hash(&mut h);
            self.notes_cut.insert(h.finish());
        }
    }

    /// A note that is always kept (the whole app, caps, budgets,
    /// incomplete reads), shown first. Only fixed texts go here, so the
    /// list stays short however crafted the manifest is.
    fn note_kept(&mut self, text: String) {
        if !self.kept_notes.contains(&text) {
            self.kept_notes.push(text);
        }
    }

    /// A cap or limit left something unchecked: a kept note, and the
    /// manifest is marked incomplete.
    fn incomplete(&mut self, text: String) {
        self.m.complete = false;
        self.note_kept(text);
    }

    /// Notes for the ids read on `el`: attributes the ordered walk doesn't
    /// reach, and android names without a resource id.
    fn check_attrs(&mut self, el: &XmlElement, ids: &[u32], context: &str) {
        for &id in ids {
            if hidden_by_order(el, id) {
                let name = attrs::name_of(id);
                self.note(format!("{context}: {NOTE_ORDER} android:{name} here"));
            }
        }
        let ignored: Vec<String> = ignored_names(el).map(str::to_string).collect();
        for name in ignored {
            self.note(format!("{context}: android:{name} {NOTE_NO_ID}"));
        }
    }

    /// One AOSP parse loop over the descendants of `top`. `handle` gets each
    /// element, the conditions on its parent's path and its own (with its
    /// feature flag), and says whether the loop goes into its children.
    fn walk<'x>(
        &mut self,
        top: &'x XmlElement,
        cond: &Cond,
        mut handle: impl FnMut(&mut Self, &'x XmlElement, &Cond, &Cond) -> Next,
    ) {
        let mut stack: Vec<(std::slice::Iter<'x, XmlElement>, Cond)> =
            vec![(top.children.iter(), cond.clone())];
        while let Some((iter, c)) = stack.last_mut() {
            let Some(el) = iter.next() else {
                stack.pop();
                continue;
            };
            let parent = c.clone();
            self.visits += 1;
            if self.visits > MAX_VISITS {
                self.incomplete("The manifest is too large to read completely".to_string());
                return;
            }
            let flag = feature_flag(el);
            let own = match &flag {
                Some(f) => with(&parent, f.clone()),
                None => parent.clone(),
            };
            let next = match handle(self, el, &parent, &own) {
                Some(c) => Some(c),
                // Skipped by its flag: the loop goes on into its children.
                None => flag.map(|f| with(&parent, negate(&f))),
            };
            if let Some(c) = next
                && !el.children.is_empty()
            {
                stack.push((el.children.iter(), c));
            }
        }
    }

    fn root(&mut self, root: &XmlElement) {
        self.check_attrs(
            root,
            &[
                attrs::VERSION_CODE,
                attrs::VERSION_NAME,
                attrs::COMPILE_SDK,
                attrs::SHARED_USER_ID,
            ],
            "<manifest>",
        );
        self.m.version_code = self
            .r
            .int(root, attrs::VERSION_CODE)
            .map(|v| u64::from(v as u32));
        self.m.version_name = self.r.string(root, attrs::VERSION_NAME);
        self.m.compile_sdk = self
            .r
            .int(root, attrs::COMPILE_SDK)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0);
        self.m.shared_user_id = self
            .r
            .string(root, attrs::SHARED_USER_ID)
            .filter(|s| !s.is_empty());
        self.walk(root, &Vec::new(), |b, el, parent, own| {
            b.manifest_child(el, parent, own)
        });
    }

    /// `parseBaseApkTags` / `parseBaseApkTag`.
    fn manifest_child(&mut self, el: &XmlElement, parent: &Cond, own: &Cond) -> Next {
        if let Some(flag) = cond_text(own).filter(|_| own.len() > parent.len()) {
            self.note(format!("<{}>: {NOTE_FLAG} {flag}", el.name));
        }
        match el.name.as_str() {
            "application" => {
                // The first <application> is parsed; later ones only log a
                // warning and aren't consumed (ParsingPackageUtils
                // parseBaseApkTags: "<manifest> has more than one
                // <application>", no skip). While every one so far is
                // conditional, this one may be the device's first.
                let taken = self.apps.iter().any(Vec::is_empty);
                if taken {
                    return Some(parent.clone());
                }
                // Past the cap only flag-gated ones are skipped: an
                // unconditional one is the device's first when every
                // earlier one is off, so it is always read.
                if self.apps.len() >= MAX_APPLICATIONS && !own.is_empty() {
                    self.incomplete(format!(
                        "More than {MAX_APPLICATIONS} <application> elements depend on feature \
                         flags; later flag-gated ones are not read"
                    ));
                    return Some(parent.clone());
                }
                let mut cond = own.clone();
                for earlier in &self.apps {
                    if let Some(c) = cond_text(earlier) {
                        cond = with(&cond, cut(format!("!({c})"), MAX_FLAG_LEN));
                    }
                }
                if !self.apps.is_empty() {
                    self.note_kept(
                        "Several <application> elements depend on feature flags; all are shown"
                            .to_string(),
                    );
                }
                self.application(el, &cond);
                self.apps.push(own.clone());
                // In the world where an earlier one was taken, this one's
                // children are the manifest loop's.
                if self.apps.len() > 1 {
                    Some(parent.clone())
                } else {
                    None
                }
            }
            // parseUsesSdk reads its children (extension-sdk, others
            // unknownTag-skipped).
            "uses-sdk" => {
                self.uses_sdk(el, own);
                None
            }
            // parseUsesPermission loops over its children.
            "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                self.uses_permission(el, own);
                None
            }
            // ParsedPermissionUtils.parsePermission ends with
            // ComponentParseUtils.parseAllMetaData, which consumes the
            // subtree, except when maxSdkVersion is set and below the
            // device's SDK (ParsedPermissionUtils:75-78): then it returns
            // before, and the manifest loop visits the children. The device
            // SDK isn't known here, so with a maxSdkVersion both happen.
            "permission" => {
                let skips = self.r.skips_children(el);
                self.permission(el);
                skips.map(|c| with(parent, c))
            }
            // Handlers that don't read or skip their children
            // (ParsingPackageUtils android-16.0.0_r1): parseOverlay,
            // parseUsesConfiguration, parseUsesFeature, parseSupportScreens,
            // parseProtectedBroadcast, parseOriginalPackage,
            // parseAdoptPermissions, parseRestrictUpdateHash.
            "overlay"
            | "uses-configuration"
            | "uses-feature"
            | "support-screens"
            | "protected-broadcast"
            | "original-package"
            | "adopt-permissions"
            | "restrict-update" => Some(parent.clone()),
            // Consume their subtree: permission-group, permission-tree
            // (ParsedPermissionUtils parseAllMetaData), instrumentation
            // (ParsedInstrumentationUtils parseAllMetaData), key-sets,
            // feature-group, queries, attribution/feature
            // (ParsedAttributionUtils), install-constraints
            // (InstallConstraintsTagParser: reads its children or fails the
            // install), uses-gl-texture, compatible-screens, supports-input
            // and eat-comment (skipCurrentTag), and unknown tags
            // (ParsingUtils.unknownTag).
            _ => None,
        }
    }

    /// One `<uses-sdk>`. The unconditional one sets `target_sdk`; a
    /// flag-gated one may be skipped or applied, so it only lowers the
    /// exposure target (a lower targetSdk is the more exposed reading).
    fn uses_sdk(&mut self, el: &XmlElement, own: &Cond) {
        self.check_attrs(el, &[attrs::MIN_SDK, attrs::TARGET_SDK], "<uses-sdk>");
        let sdk = self.r.uses_sdk(el);
        if self.r.res.take_capped() {
            self.note_kept(format!("<uses-sdk>: {NOTE_CAPPED}"));
        }
        match cond_text(own) {
            None => {
                self.m.min_sdk = sdk.min;
                self.m.target_sdk = sdk.target;
                self.target_now = sdk.lowest;
            }
            Some(_) => {
                self.target_now = self.target_now.min(sdk.lowest);
                // One kept note for all of them; manifest_child already
                // noted the flag itself on the element.
                self.note_kept(
                    "targetSdk depends on feature flags (exposure shown for the lower value)"
                        .to_string(),
                );
            }
        }
        if sdk.uncertain {
            self.note_kept(
                "targetSdk differs by device configuration or can't be read (exposure shown \
                 for the lowest value)"
                    .to_string(),
            );
        }
        self.sdk_seen = true;
        self.deferred.enable(self.target_now);
    }

    fn uses_permission(&mut self, el: &XmlElement, own: &Cond) {
        self.check_attrs(el, &[attrs::NAME, attrs::MAX_SDK], "<uses-permission>");
        // getNonResourceString: a literal string only.
        let Some(name) = self.r.literal(el, attrs::NAME) else {
            return;
        };
        let conditional_on_flag = cond_text(own);
        let (max_sdk, uncertain) = self.r.max_sdk(el);
        if uncertain {
            self.note(format!(
                "<uses-permission {name}>: maxSdkVersion {NOTE_CONFIG_LOWER}"
            ));
        }
        if !self.seen_uses.insert(name.clone()) {
            // Listed once. parseUsesPermission skips a copy whose
            // maxSdkVersion is below the device's SDK
            // (ParsingPackageUtils:1458-1461) and requests the next one,
            // so the copies merge to the more exposed reading: no limit
            // wins, else the highest. An unconditional copy makes it
            // unconditional.
            if let Some(u) = self.m.uses_permissions.iter_mut().find(|u| u.name == name) {
                u.max_sdk = match (u.max_sdk, max_sdk) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                };
                if conditional_on_flag.is_none() {
                    u.conditional_on_flag = None;
                }
            }
            return;
        }
        if self.m.uses_permissions.len() >= MAX_USES_PERMISSIONS {
            self.incomplete(format!(
                "Not every requested permission was checked (more than {})",
                grouped(MAX_USES_PERMISSIONS)
            ));
            return;
        }
        self.m.uses_permissions.push(UsesPermission {
            name,
            max_sdk,
            conditional_on_flag,
        });
    }

    fn permission(&mut self, el: &XmlElement) {
        self.check_attrs(
            el,
            &[
                attrs::NAME,
                attrs::PROTECTION_LEVEL,
                attrs::PERMISSION_GROUP,
                attrs::MAX_SDK,
            ],
            "<permission>",
        );
        if self.m.defined_permissions.len() >= MAX_DEFINED_PERMISSIONS {
            self.incomplete(format!(
                "Not every defined permission was checked (more than {})",
                grouped(MAX_DEFINED_PERMISSIONS)
            ));
            return;
        }
        let Some(name) = self.r.string(el, attrs::NAME).filter(|n| !n.is_empty()) else {
            return;
        };
        let name = class_name(&self.m.package, &name);
        let (protection, uncertain) = self.r.protection(el);
        if uncertain {
            self.note(format!(
                "<permission {name}>: protectionLevel {NOTE_CONFIG_LOWER}"
            ));
        }
        let permission = DefinedPermission {
            name,
            protection,
            group: self.r.literal(el, attrs::PERMISSION_GROUP),
        };
        self.m.defined_permissions.push(permission);
    }

    /// `parseBaseApplication`: the flags, then its loop.
    fn application(&mut self, app: &XmlElement, cond: &Cond) {
        self.check_attrs(
            app,
            &[
                attrs::PERMISSION,
                attrs::DEBUGGABLE,
                attrs::TEST_ONLY,
                attrs::ALLOW_BACKUP,
                attrs::USES_CLEARTEXT,
                attrs::NETWORK_SECURITY_CONFIG,
            ],
            "<application>",
        );
        self.r.res.take_capped();
        let flags = self.r.app_flags(app, self.target_now);
        if flags.differs_by_config {
            self.note_kept(format!("<application>: {NOTE_CONFIG}"));
        }
        if !flags.nsc_complete {
            self.note_kept(format!("<application>: {NOTE_NSC_INCOMPLETE}"));
        }
        if self.r.res.take_capped() {
            self.note_kept(format!("<application>: {NOTE_CAPPED}"));
        }
        if self.apps.is_empty() {
            self.m.app = flags;
        } else {
            // Another possible first <application>: the more exposed of both.
            let a = &mut self.m.app;
            a.debuggable |= flags.debuggable;
            a.allow_backup |= flags.allow_backup;
            a.test_only |= flags.test_only;
            a.cleartext_allowed |= flags.cleartext_allowed;
            a.uses_cleartext = match (a.uses_cleartext, flags.uses_cleartext) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (None, _) | (_, None) => None,
                _ => Some(false),
            };
            // Every file either application can name.
            for c in flags.nsc_candidates {
                if !a.nsc_candidates.contains(&c) {
                    a.nsc_candidates.push(c);
                }
            }
            if a.network_security_config.is_none() {
                a.network_security_config = flags.network_security_config;
            }
            a.nsc_differs_by_config |= flags.nsc_differs_by_config || a.nsc_candidates.len() > 1;
            a.nsc_complete &= flags.nsc_complete;
            a.differs_by_config |= flags.differs_by_config;
        }
        // pkg.getPermission(): unset is no permission; an uncertain one is
        // shown as none (the exposed reading).
        let app_permission = match self.r.permission(app, attrs::PERMISSION) {
            Perm::Sure(p) => p,
            Perm::Uncertain => {
                self.note_kept(format!(
                    "<application>: android:permission {NOTE_CONFIG_LOWER}"
                ));
                None
            }
        };
        let target = self.target_now;
        self.walk(app, cond, |b, el, parent, own| {
            b.application_child(el, parent, own, app_permission.as_deref(), target)
        });
    }

    /// `parseBaseApplication`'s loop and `parseBaseAppChildTag`.
    fn application_child(
        &mut self,
        el: &XmlElement,
        parent: &Cond,
        own: &Cond,
        app_permission: Option<&str>,
        target: i64,
    ) -> Next {
        let kind = match el.name.as_str() {
            "activity" => ComponentKind::Activity,
            "activity-alias" => ComponentKind::ActivityAlias,
            "service" => ComponentKind::Service,
            "receiver" => ComponentKind::Receiver,
            "provider" => ComponentKind::Provider,
            "meta-data"
            | "property"
            | "sdk-library"
            | "static-library"
            | "library"
            | "uses-sdk-library"
            | "uses-static-library"
            | "uses-library"
            | "uses-native-library"
            | "uses-package"
            | "profileable"
            | "apex-system-service" => return Some(parent.clone()),
            // processes and unknown tags consume.
            _ => return None,
        };
        if self.m.components.len() < MAX_COMPONENTS {
            self.component(el, kind, own, app_permission, target);
        } else {
            self.incomplete(format!(
                "Not every component was checked (more than {})",
                grouped(MAX_COMPONENTS)
            ));
        }
        None
    }

    fn component(
        &mut self,
        el: &XmlElement,
        kind: ComponentKind,
        cond: &Cond,
        app_permission: Option<&str>,
        target: i64,
    ) {
        self.r.res.take_capped();
        let Some(name) = self.r.string(el, attrs::NAME).filter(|n| !n.is_empty()) else {
            return;
        };
        let name = class_name(&self.m.package, &name);
        let context = format!("<{} {name}>", kind.tag());
        // A name whose resource changes with the configuration is null on
        // the device; the component is still shown, with the note.
        if self.r.string_uncertain(el, attrs::NAME) {
            self.note(format!("{context}: {NOTE_CONFIG}"));
        }
        let mut ids = vec![
            attrs::NAME,
            attrs::EXPORTED,
            attrs::ENABLED,
            attrs::PERMISSION,
        ];
        if kind == ComponentKind::Provider {
            ids.extend([
                attrs::READ_PERMISSION,
                attrs::WRITE_PERMISSION,
                attrs::AUTHORITIES,
                attrs::GRANT_URI_PERMISSIONS,
            ]);
        }
        self.check_attrs(el, &ids, &context);
        if let Some(flag) = cond_text(cond) {
            self.note(format!("{context}: {NOTE_FLAG} {flag}"));
        }

        let mut filters = Filters {
            count: 0,
            actions: Vec::new(),
            all: Vec::new(),
            unread: false,
            paths: Vec::new(),
            paths_cut: false,
        };
        self.walk(el, cond, |b, child, parent, own| {
            b.component_child(child, parent, own, kind, &context, &mut filters)
        });
        let (kept_filters, filters_complete) =
            self.keep_filters(std::mem::take(&mut filters.all), filters.unread);

        let (exported, exported_differs) = self.r.exported(el, kind, filters.count, target);
        let (enabled, enabled_differs) = self.r.flag(el, attrs::ENABLED, true);
        // Permissions (Reader::permission): a permission that is surely
        // unset falls back as on the device; an uncertain one is shown as
        // none, the exposed reading, never as the fallback (which a device
        // that reads the own value doesn't use).
        let provider = kind == ComponentKind::Provider;
        let own_perm = self.r.permission(el, attrs::PERMISSION);
        let read = if provider {
            self.r.permission(el, attrs::READ_PERMISSION)
        } else {
            Perm::Sure(None)
        };
        let write = if provider {
            self.r.permission(el, attrs::WRITE_PERMISSION)
        } else {
            Perm::Sure(None)
        };
        let uncertain = [&own_perm, &read, &write]
            .iter()
            .any(|p| matches!(p, Perm::Uncertain));
        let differs_by_config = exported_differs || enabled_differs || uncertain;
        if differs_by_config {
            self.note(format!("{context}: {NOTE_CONFIG}"));
        }
        // The deferred "missing android:exported" error only where no
        // device can have a value (an error is the less exposed reading).
        if kind != ComponentKind::Provider
            && self.r.surely_absent(el, attrs::EXPORTED)
            && filters.count > 0
        {
            self.deferred.defer();
            self.missing_exported.push(self.m.components.len());
        }
        // ParsedActivityUtils:361-368 and ParsedServiceUtils:91-93: the own
        // permission, else the application's. ParsedProviderUtils:98-118:
        // read and write permission, else the provider's permission, else
        // the application's.
        let app = || app_permission.map(str::to_string);
        let inherited = own_perm.or_else(app);
        let (permission, read_permission, write_permission) = match kind {
            // makeAlias doesn't copy the target's permission.
            ComponentKind::ActivityAlias => (own_perm.or_else(|| None), None, None),
            ComponentKind::Provider => (
                inherited.clone(),
                read.or_else(|| inherited.clone()),
                write.or_else(|| inherited.clone()),
            ),
            _ => (inherited, None, None),
        };
        // An empty permission is no permission: ParsedActivityImpl
        // .setPermission ("Empty string must be converted to null",
        // ParsedActivityImpl.java:253-256). "" is non-null, so it already
        // stopped the fallback above (ParsedActivityUtils:368,
        // ParsedServiceUtils:93, ParsedProviderUtils:102-118). The service
        // and provider setters aren't in the sources checked here; they are
        // read the same way, the exposed reading.
        let set = |p: Option<String>| p.filter(|p| !p.is_empty());
        let (permission, read_permission, write_permission) =
            (set(permission), set(read_permission), set(write_permission));
        let component = Component {
            kind,
            name,
            exported,
            enabled,
            permission,
            read_permission,
            write_permission,
            authorities: provider
                .then(|| self.r.string(el, attrs::AUTHORITIES))
                .flatten(),
            grant_uri: provider && self.r.flag(el, attrs::GRANT_URI_PERMISSIONS, false).0,
            intent_filters: filters.count,
            actions: filters.actions,
            missing_exported_on_31: false,
            conditional_on_flag: cond_text(cond),
            differs_by_config,
            path_permissions: filters.paths,
            path_permissions_complete: !filters.paths_cut,
            filters: kept_filters,
            filters_complete,
        };
        if self.r.res.take_capped() {
            self.note(format!("{context}: {NOTE_CAPPED}"));
            self.note_kept(NOTE_CAPPED.to_string());
        }
        self.m.components.push(component);
    }

    /// A component's loop (`parseActivityOrAlias`, `parseService`,
    /// `parseProviderTags`).
    fn component_child(
        &mut self,
        el: &XmlElement,
        parent: &Cond,
        own: &Cond,
        kind: ComponentKind,
        context: &str,
        filters: &mut Filters,
    ) -> Next {
        let activity = kind == ComponentKind::Activity;
        match el.name.as_str() {
            "intent-filter" => {
                self.intent_filter(el, own, kind, context, filters);
                None
            }
            "meta-data" | "property" => Some(parent.clone()),
            // Activities only (not receivers or aliases).
            "layout" if activity => Some(parent.clone()),
            "grant-uri-permission" if kind == ComponentKind::Provider => Some(parent.clone()),
            // Reads no children of its own, like grant-uri-permission.
            "path-permission" if kind == ComponentKind::Provider => {
                self.path_permission(el, filters);
                Some(parent.clone())
            }
            // "preferred" (activities: parsed as a filter but not added to
            // the component's) and unknown tags consume.
            _ => None,
        }
    }

    /// `ParsedProviderUtils.parsePathPermission`: each side's permission is
    /// its own, else `permission`; without either side, or without any path
    /// attribute, Android drops the element. Every value goes through
    /// `Reader::permission`; an uncertain side counts as open. A path
    /// attribute that may be set on some device keeps the element (the
    /// exposed reading).
    fn path_permission(&mut self, el: &XmlElement, out: &mut Filters) {
        let own = self.r.permission(el, attrs::PERMISSION);
        let side = |p: Perm| -> (Option<String>, bool) {
            match p {
                Perm::Sure(Some(v)) => (Some(v), false),
                Perm::Sure(None) => match &own {
                    Perm::Sure(v) => (v.clone(), false),
                    Perm::Uncertain => (None, true),
                },
                Perm::Uncertain => (None, true),
            }
        };
        let (read_permission, read_uncertain) = side(self.r.permission(el, attrs::READ_PERMISSION));
        let (write_permission, write_uncertain) =
            side(self.r.permission(el, attrs::WRITE_PERMISSION));
        if read_permission.is_none()
            && write_permission.is_none()
            && !read_uncertain
            && !write_uncertain
        {
            return;
        }
        const PATHS: [u32; 5] = [
            attrs::PATH_ADVANCED_PATTERN,
            attrs::PATH_PATTERN,
            attrs::PATH_PREFIX,
            attrs::PATH_SUFFIX,
            attrs::PATH,
        ];
        if PATHS.iter().all(|id| self.r.surely_absent(el, *id)) {
            return;
        }
        let path = PATHS
            .iter()
            .find_map(|id| self.r.string(el, *id))
            .unwrap_or_else(|| "(differs by device configuration)".to_string());
        let p = PathPermission {
            path,
            read_permission,
            write_permission,
            read_uncertain,
            write_uncertain,
        };
        if out.paths.contains(&p) {
            return;
        }
        if out.paths.len() >= MAX_PATH_PERMISSIONS {
            out.paths_cut = true;
            self.incomplete(format!(
                "Not every path-permission was checked (a provider has more than \
                 {MAX_PATH_PERMISSIONS})"
            ));
            return;
        }
        out.paths.push(p);
    }

    /// `parseIntentInfo`'s loop; `action`, `category` and `data` don't
    /// consume their children. Actions and categories are read by name
    /// (`getAttributeValue(ANDROID_RES_NAMESPACE, "name")`), `<data>` by
    /// resource id (`data`). The filter goes into `out.all`; the component
    /// picks the ones it keeps (`keep_filters`).
    fn intent_filter(
        &mut self,
        f: &XmlElement,
        cond: &Cond,
        kind: ComponentKind,
        context: &str,
        out: &mut Filters,
    ) {
        if out.count >= MAX_INTENT_FILTERS {
            out.unread = true;
            self.incomplete(format!(
                "Not every intent-filter was counted (a component has more than \
                 {MAX_INTENT_FILTERS})"
            ));
            return;
        }
        let mut info = IntentFilterInfo {
            actions: Vec::new(),
            categories: Vec::new(),
            data: Vec::new(),
            complete: true,
            auto_verify: false,
        };
        let auto = self
            .r
            .read(f, attrs::AUTO_VERIFY, |c| Some(get_boolean(c, false)));
        info.auto_verify = auto.sure() == Some(&true);
        let mut has_action = false;
        let mut actions_cut = false;
        let mut categories_cut = false;
        let mut data = DataRead::default();
        self.walk(f, cond, |b, el, parent, _| match el.name.as_str() {
            "action" => {
                // Without a name Android refuses the app.
                if let Some(name) = xml_attr(el, Some(ANDROID_NS), "name").and_then(xml_value) {
                    has_action = true;
                    actions_cut |= !add_keeping(&mut info.actions, name, MAX_ACTIONS, KEY_ACTIONS);
                }
                Some(parent.clone())
            }
            "category" => {
                if let Some(name) = xml_attr(el, Some(ANDROID_NS), "name").and_then(xml_value) {
                    categories_cut |= !add_keeping(
                        &mut info.categories,
                        name,
                        MAX_FILTER_CATEGORIES,
                        KEY_CATEGORIES,
                    );
                }
                Some(parent.clone())
            }
            "data" => {
                b.data(el, context, &mut info.data, &mut data);
                Some(parent.clone())
            }
            _ => None,
        });
        // ParsedMainComponentUtils.parseIntentFilter: activities, aliases
        // and receivers drop a filter without actions (failOnNoActions).
        let needs_actions = matches!(
            kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias | ComponentKind::Receiver
        );
        if needs_actions && !has_action {
            return;
        }
        out.count += 1;
        info.complete = !(actions_cut
            || categories_cut
            || data.cut
            || !data.left_out.is_empty()
            || !data.unmodelled.is_empty());
        // The component's distinct actions, at most MAX_ACTIONS (VIEW kept).
        let mut union_cut = false;
        for a in &info.actions {
            union_cut |= !add_keeping(&mut out.actions, a.clone(), MAX_ACTIONS, KEY_ACTIONS);
        }
        if actions_cut || union_cut {
            self.incomplete(format!(
                "Not every intent-filter action is listed (a component has more than \
                 {MAX_ACTIONS})"
            ));
        }
        if categories_cut {
            self.incomplete(format!(
                "Not every intent-filter category is listed (a filter has more than \
                 {MAX_FILTER_CATEGORIES})"
            ));
        }
        if data.cut {
            self.incomplete(format!(
                "Not every intent-filter data element is listed (a filter has more than \
                 {MAX_FILTER_DATA})"
            ));
        }
        for id in data.left_out {
            let name = attrs::name_of(id);
            self.note(format!(
                "{context}: <data> android:{name} {NOTE_DATA_LEFT_OUT}"
            ));
        }
        for id in data.unmodelled {
            let name = attrs::name_of(id);
            self.note(format!(
                "{context}: <data> android:{name} {NOTE_DATA_UNMODELLED}"
            ));
        }
        out.all.push(info);
    }

    /// The filters a component keeps, in manifest order: browsable VIEW
    /// filters first, then the others, at most `MAX_FILTERS_KEPT`, so a deep
    /// link can't be pushed out by junk filters. Their `<data>` text is
    /// charged to `MAX_FILTER_TEXT` here, so only kept text counts; past it
    /// a filter's remaining data is left out and the filter marked
    /// incomplete. Also whether every filter Android keeps is in the list.
    fn keep_filters(
        &mut self,
        all: Vec<IntentFilterInfo>,
        unread: bool,
    ) -> (Vec<IntentFilterInfo>, bool) {
        let total = all.len();
        let mut chosen: HashSet<usize> = all
            .iter()
            .enumerate()
            .filter(|(_, f)| f.is_browsable_view())
            .map(|(i, _)| i)
            .take(MAX_FILTERS_KEPT)
            .collect();
        for i in 0..total {
            if chosen.len() >= MAX_FILTERS_KEPT {
                break;
            }
            chosen.insert(i);
        }
        let dropped = total - chosen.len();
        let mut kept: Vec<IntentFilterInfo> = all
            .into_iter()
            .enumerate()
            .filter(|(i, _)| chosen.contains(i))
            .map(|(_, f)| f)
            .collect();
        let mut over = false;
        for f in &mut kept {
            let mut text = self.filter_text;
            let before = f.data.len();
            f.data.retain(|d| {
                let cost = d.text_len();
                if over || text.saturating_add(cost) > MAX_FILTER_TEXT {
                    over = true;
                    false
                } else {
                    text += cost;
                    true
                }
            });
            self.filter_text = text;
            if f.data.len() < before {
                f.complete = false;
            }
        }
        if over {
            self.incomplete(
                "Not every intent-filter data element is listed (too much intent-filter data \
                 text)"
                    .to_string(),
            );
        }
        if dropped > 0 {
            self.incomplete(format!(
                "Not every intent-filter is listed (a component has more than \
                 {MAX_FILTERS_KEPT})"
            ));
        }
        (kept, dropped == 0 && !unread)
    }

    /// `ParsedIntentInfoUtils.parseData`: each value through
    /// `getNonConfigurationString` (`Reader::non_config`), in Android's
    /// order. A value that isn't the same on every device, or can't be
    /// read (the resolver's budget included), is left out and recorded in
    /// `read.left_out`; attributes the model doesn't keep (`ssp*`,
    /// `mimeGroup`) in `read.unmodelled`. One `DataSpec` per path attribute
    /// (Android adds each to the filter's path list), or one without a
    /// path; empty ones are dropped, duplicates merged, at most
    /// `MAX_FILTER_DATA` (`read.cut` past that).
    fn data(
        &mut self,
        el: &XmlElement,
        context: &str,
        out: &mut Vec<DataSpec>,
        read: &mut DataRead,
    ) {
        const PATHS: [(u32, PathKind); 5] = [
            (attrs::PATH, PathKind::Exact),
            (attrs::PATH_PREFIX, PathKind::Prefix),
            (attrs::PATH_PATTERN, PathKind::Pattern),
            (attrs::PATH_ADVANCED_PATTERN, PathKind::AdvancedPattern),
            (attrs::PATH_SUFFIX, PathKind::Suffix),
        ];
        const UNMODELLED: [u32; 6] = [
            attrs::MIME_GROUP,
            attrs::SSP,
            attrs::SSP_PREFIX,
            attrs::SSP_PATTERN,
            attrs::SSP_ADVANCED_PATTERN,
            attrs::SSP_SUFFIX,
        ];
        let mut ids = vec![attrs::MIME_TYPE, attrs::SCHEME, attrs::HOST, attrs::PORT];
        ids.extend(PATHS.iter().map(|(id, _)| *id));
        self.check_attrs(el, &ids, &format!("{context} <data>"));
        // Any attribute with one of these ids, wherever it sits: the filter
        // may match more than the model says.
        for id in UNMODELLED {
            if el.attrs.iter().any(|a| a.res_id == Some(id)) && !read.unmodelled.contains(&id) {
                read.unmodelled.push(id);
            }
        }
        let mut value = |id: u32| match self.r.non_config(el, id) {
            Some(v) => v,
            None => {
                if !read.left_out.contains(&id) {
                    read.left_out.push(id);
                }
                None
            }
        };
        let mime_type = value(attrs::MIME_TYPE);
        let scheme = value(attrs::SCHEME);
        let host = value(attrs::HOST);
        // addDataAuthority(host, port) only when there is a host.
        let port = if host.is_some() {
            value(attrs::PORT)
        } else {
            None
        };
        let paths: Vec<PathSpec> = PATHS
            .iter()
            .filter_map(|(id, kind)| {
                value(*id).map(|v| PathSpec {
                    kind: *kind,
                    value: v,
                })
            })
            .collect();
        let base = DataSpec {
            scheme,
            host,
            port,
            path: None,
            mime_type,
        };
        let specs: Vec<DataSpec> = if paths.is_empty() {
            vec![base]
        } else {
            paths
                .into_iter()
                .map(|p| DataSpec {
                    path: Some(p),
                    ..base.clone()
                })
                .collect()
        };
        for spec in specs {
            let empty = spec.scheme.is_none()
                && spec.host.is_none()
                && spec.path.is_none()
                && spec.mime_type.is_none();
            if !empty {
                read.cut |= !add_capped(out, spec, MAX_FILTER_DATA);
            }
        }
    }

    fn finish(mut self) -> Manifest {
        self.m.exposure_target_sdk = if self.sdk_seen {
            u32::try_from(self.target_now.max(0)).unwrap_or(u32::MAX)
        } else {
            0
        };
        if self.deferred.fails {
            for &i in &self.missing_exported {
                if let Some(c) = self.m.components.get_mut(i) {
                    c.missing_exported_on_31 = true;
                }
            }
        }
        if self.r.res.spent.get() {
            self.incomplete(
                "Too much resource text or work to read every value; the rest were left \
                 unread (shown as unknown)"
                    .to_string(),
            );
        }
        if self.r.res.over_budget.get() {
            self.note_kept(
                "Too many resource references; some values couldn't be read".to_string(),
            );
        }
        if !self.notes_cut.is_empty() {
            self.m
                .notes
                .push(format!("… {} more notes", self.notes_cut.len()));
        }
        let mut notes = std::mem::take(&mut self.kept_notes);
        notes.append(&mut self.m.notes);
        self.m.notes = notes;
        self.m
    }
}

/// Adds `v` to `list` unless it is there; false when the cap `max` kept a
/// new value out.
fn add_capped<T: PartialEq>(list: &mut Vec<T>, v: T, max: usize) -> bool {
    if list.contains(&v) {
        true
    } else if list.len() < max {
        list.push(v);
        true
    } else {
        false
    }
}

/// The actions and categories a cap never pushes out: what makes a filter
/// a browsable VIEW (a deep link) or reachable by implicit intents.
const KEY_ACTIONS: &[&str] = &["android.intent.action.VIEW"];
const KEY_CATEGORIES: &[&str] = &[
    "android.intent.category.BROWSABLE",
    "android.intent.category.DEFAULT",
];

/// `add_capped` for names, where a key name past the cap takes the place of
/// the last other name, so the cap can't hide it. False when anything was
/// cut.
fn add_keeping(list: &mut Vec<String>, v: String, max: usize, keys: &[&str]) -> bool {
    if add_capped(list, v.clone(), max) {
        return true;
    }
    if keys.contains(&v.as_str())
        && let Some(i) = list.iter().rposition(|x| !keys.contains(&x.as_str()))
    {
        list.remove(i);
        list.push(v);
    }
    false
}

/// What reading one filter's `<data>` elements left out.
#[derive(Default)]
struct DataRead {
    /// `MAX_FILTER_DATA` cut some.
    cut: bool,
    /// Ids of attributes the model doesn't keep (`ssp*`, `mimeGroup`).
    unmodelled: Vec<u32>,
    /// Ids of values that differ by device configuration or can't be read.
    left_out: Vec<u32>,
}

struct Filters {
    count: u32,
    actions: Vec<String>,
    /// Every filter Android keeps, at most `MAX_INTENT_FILTERS`
    /// (`keep_filters` picks the kept ones).
    all: Vec<IntentFilterInfo>,
    /// Filters past `MAX_INTENT_FILTERS` weren't read.
    unread: bool,
    /// Providers' `<path-permission>`s, and whether the cap cut some.
    paths: Vec<PathPermission>,
    paths_cut: bool,
}

/// `FrameworkParsingPackageUtils.validateName(name, true, true)`: dot
/// separated parts of ASCII letters, then letters, digits and '_', with at
/// least one dot. Android refuses any other package name.
fn valid_package(name: &str) -> bool {
    let mut front = true;
    let mut separator = false;
    for c in name.chars() {
        if c.is_ascii_alphabetic() {
            front = false;
        } else if !front && (c.is_ascii_digit() || c == '_') {
        } else if c == '.' {
            separator = true;
            front = true;
        } else {
            return false;
        }
    }
    separator && name.len() <= 255
}

#[derive(PartialEq, Eq, Hash, Clone)]
enum Sdk {
    Num(i32),
    Code,
    Unknown,
}

/// What `Reader::uses_sdk` found.
struct SdkRead {
    /// minSdk and targetSdk in the default configuration, as numbers.
    min: Option<u32>,
    target: Option<u32>,
    /// The lowest targetSdk any configuration (or an unreadable value) gives.
    lowest: i64,
    /// More than one targetSdk is possible, or one can't be read.
    uncertain: bool,
}

/// A count with a space between thousands ("10 000").
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// `ParsingUtils.buildClassName`.
fn class_name(package: &str, name: &str) -> String {
    if name.starts_with('.') {
        format!("{package}{name}")
    } else if !name.contains('.') {
        format!("{package}.{name}")
    } else {
        name.to_string()
    }
}

/// One value a framework attribute can have on some device, as `TypedArray`
/// holds it after `RetrieveAttributes` and `ResolveReference`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cand {
    /// No value (`hasValue` false): the attribute is missing, or it is
    /// `@null` / `TYPE_NULL` on that configuration.
    Absent,
    /// A value that is not a reference.
    Value(AttrValue),
    /// A reference the device can't follow; the value stays this reference.
    Ref(u32),
}

/// Every value an attribute can take across device configurations, the
/// default configuration's first, each parsed as the consumer's `TypedArray`
/// getter parses it. "Unset" (`Cand::Absent`) is a candidate like any
/// other; the consumer applies the device's default to it.
struct Candidates<V> {
    values: Vec<V>,
    /// Every value a device can have is in `values`: no cap or budget left
    /// one out, every reference could be read, and every value parsed as
    /// Java parses it. When false, consumers take the exposed reading and
    /// note it.
    complete: bool,
    /// The type-spec flags on some chain have configuration bits:
    /// `getNonConfigurationString` may give null.
    changing: bool,
}

impl<V: PartialEq> Candidates<V> {
    /// One value on every device, read completely.
    fn sure(&self) -> Option<&V> {
        match self.values.as_slice() {
            [v] if self.complete => Some(v),
            _ => None,
        }
    }
}

/// A permission as `getNonConfigurationString` reads it on every device.
enum Perm {
    /// The same on every device: a permission, or surely none (then the
    /// device falls back, e.g. to the application's permission).
    Sure(Option<String>),
    /// Differs by device or can't be read: shown as none (the exposed
    /// reading), never as the fallback, which a device that reads its own
    /// value doesn't use.
    Uncertain,
}

impl Perm {
    /// The permission shown: its own, the fallback where the device surely
    /// reads none, nothing where that isn't certain.
    fn or_else(&self, fallback: impl FnOnce() -> Option<String>) -> Option<String> {
        match self {
            Perm::Sure(Some(p)) => Some(p.clone()),
            Perm::Sure(None) => fallback(),
            Perm::Uncertain => None,
        }
    }
}

/// Reads framework attribute values as `TypedArray` sees them.
///
/// **`read` is the only reader** of framework attribute values: no other
/// code calls the `Resolver` (a test checks this), and `read` gets every
/// outcome over every configuration at every reference hop
/// (`Resolver::outcomes`), with "unset" as a candidate and one `complete`
/// flag for caps, budgets, unknown values and parse failures. Each consumer
/// below applies the device's default to "unset", then turns the
/// candidates into one shown value with a rule that picks the exposed
/// candidate, and reports whether the choice was not certain (the caller
/// notes it):
/// - `flag` (debuggable, allowBackup, testOnly, enabled,
///   grantUriPermissions), `exported`: true when any candidate is true
///   (unset: the default), or when the read is incomplete.
/// - `cleartext`: the written value (`uses_cleartext`) and the effective
///   flag (`cleartext_allowed`, unset: targetSdk < 28).
/// - `permission`: `Perm::Sure` only for one complete value that can't
///   become null by changing configurations; else `Uncertain` (shown as
///   none, never as the fallback).
/// - `non_config` (intent-filter `<data>` values): the value only when
///   every device reads the same one; else the caller leaves it out and
///   marks the filter incomplete, never guessing.
/// - `protection`: the weakest level among the candidates (unset: normal);
///   normal when incomplete.
/// - `skips_children` (`<permission maxSdkVersion>`): the device may skip
///   the element's metadata loop unless every candidate is surely -1.
/// - `max_sdk` (`<uses-permission maxSdkVersion>`): the highest candidate;
///   no limit when any candidate is unset, not an integer, or incomplete.
/// - `uses_sdk`: the lowest targetSdk; 1 for a value that can't be read.
/// - `nsc`: every candidate path, and whether the list is complete.
/// - `string`, `int`: display values (names, versions), the default
///   configuration's, with `string_uncertain` for the note.
struct Reader<'a> {
    res: Resolver<'a>,
}

impl Reader<'_> {
    /// Every value of the framework attribute `id` on `el`, parsed by
    /// `parse` (`None`: Java would not parse it, which makes the read
    /// incomplete). Duplicates are dropped through a hash set, so a read
    /// never compares every candidate with every other.
    fn read<V: Eq + Hash + Clone>(
        &self,
        el: &XmlElement,
        id: u32,
        parse: impl Fn(&Cand) -> Option<V>,
    ) -> Candidates<V> {
        let outcomes = attr(el, id).map(|a| self.res.outcomes(&a.value));
        let (finals, complete, changing) = match outcomes {
            None => (vec![Final::Null], true, false),
            Some(o) => (o.finals, o.complete, o.changing),
        };
        let mut out = Candidates {
            values: Vec::new(),
            complete,
            changing,
        };
        let mut seen: HashSet<V> = HashSet::new();
        for f in finals {
            let c = match f {
                Final::Null => Cand::Absent,
                Final::Value(v) => Cand::Value(v),
                // The one copy out of the shared text, charged by `outcomes`.
                Final::Text(s) => Cand::Value(AttrValue::Str(s.to_string())),
                Final::Unresolved(r) => Cand::Ref(r),
            };
            match parse(&c) {
                Some(v) => {
                    if seen.insert(v.clone()) {
                        out.values.push(v);
                    }
                }
                None => out.complete = false,
            }
        }
        out
    }

    /// `getBoolean(id, default)` where true is exposed: (the value, whether
    /// it isn't certain).
    fn flag(&self, el: &XmlElement, id: u32, default: bool) -> (bool, bool) {
        let c = self.read(el, id, |c| Some(get_boolean(c, default)));
        let any = !c.complete || c.values.contains(&true);
        (any, c.sure().is_none())
    }

    /// `usesCleartextTraffic` read with `bool(targetSdk < P, …)`
    /// (ParsingPackageUtils:2430), `target` being the targetSdk when
    /// `<application>` is parsed: (the written value, the effective flag,
    /// whether either isn't certain).
    fn cleartext(&self, el: &XmlElement, target: i64) -> (Option<bool>, bool, bool) {
        let default = target < CLEARTEXT_DEFAULT_BELOW;
        let c = self.read(el, attrs::USES_CLEARTEXT, |c| match c {
            Cand::Absent => Some(None),
            c => Some(Some(get_boolean(c, default))),
        });
        let written = if !c.complete || c.values.contains(&Some(true)) {
            Some(true)
        } else if c.values.contains(&None) {
            None
        } else {
            Some(false)
        };
        let allowed = !c.complete || c.values.iter().any(|v| v.unwrap_or(default));
        (written, allowed, c.sure().is_none())
    }

    /// `android:exported` with the component's default.
    fn exported(
        &self,
        el: &XmlElement,
        kind: ComponentKind,
        filters: u32,
        target: i64,
    ) -> (Exported, bool) {
        let (implicit, default) = if kind == ComponentKind::Provider {
            // getBoolean(exported, targetSdk < 17), without hasValue.
            let d = target < PROVIDER_EXPORT_BELOW;
            (d, d)
        } else {
            // hasValue ? getBoolean(exported, false) : has intent-filters.
            (filters > 0, false)
        };
        let c = self.read(el, attrs::EXPORTED, |c| {
            Some(match c {
                Cand::Absent => Exported::Implicit(implicit),
                c => Exported::Explicit(get_boolean(c, default)),
            })
        });
        let uncertain = c.sure().is_none();
        if !c.complete {
            return (Exported::Explicit(true), true);
        }
        let shown = c
            .values
            .iter()
            .copied()
            .find(|e| e.is_exported())
            .or_else(|| c.values.first().copied())
            .unwrap_or(Exported::Implicit(implicit));
        (shown, uncertain)
    }

    /// The attribute has no value on any device (`hasValue` false), surely.
    fn surely_absent(&self, el: &XmlElement, id: u32) -> bool {
        let c = self.read(el, id, |c| Some(*c == Cand::Absent));
        c.sure() == Some(&true)
    }

    /// `getNonConfigurationString(id, 0)`, which gives null when the
    /// changing configurations are non-zero (TypedArray.java): `Some` with
    /// the value every device reads (`Some(None)`: surely none), `None` when
    /// devices may read different values or it can't be read.
    fn non_config(&self, el: &XmlElement, id: u32) -> Option<Option<String>> {
        let mut c = self.read(el, id, |c| Some(non_config_string(c)));
        if c.changing && !c.values.contains(&None) {
            // Some device may read null; others may read the value.
            c.values.push(None);
        }
        c.sure().cloned()
    }

    /// A permission (`non_config`).
    fn permission(&self, el: &XmlElement, id: u32) -> Perm {
        match self.non_config(el, id) {
            Some(v) => Perm::Sure(v),
            None => Perm::Uncertain,
        }
    }

    /// `protectionLevel` (`getInt(protectionLevel, PROTECTION_NORMAL)`): the
    /// weakest candidate, and whether that isn't certain.
    fn protection(&self, el: &XmlElement) -> (Protection, bool) {
        let c = self.read(el, attrs::PROTECTION_LEVEL, |c| get_int(c, 0));
        let uncertain = c.sure().is_none();
        if !c.complete {
            return (Protection::from_level(0), true);
        }
        let levels: Vec<Protection> = c
            .values
            .iter()
            .map(|v| Protection::from_level(*v as u32))
            .collect();
        let Some(rank) = levels.iter().map(|p| p.base.rank()).min() else {
            return (Protection::from_level(0), uncertain);
        };
        // Among the weakest, every flag bit any of them has: the flags are
        // extra grant routes (privileged, development, appop, …).
        let mut weakest = levels.iter().filter(|p| p.base.rank() == rank);
        let mut shown = weakest.next().copied().unwrap_or(Protection::from_level(0));
        for p in weakest {
            shown.flags |= p.flags;
        }
        (shown, uncertain)
    }

    /// `<permission>`: `parsePermission` returns before `parseAllMetaData`
    /// when `getInt(maxSdkVersion, -1)` isn't -1 and is below the device's
    /// SDK (ParsedPermissionUtils:75-78), leaving the children to the
    /// manifest loop. The condition text when that may happen: unless
    /// every candidate is surely -1.
    fn skips_children(&self, el: &XmlElement) -> Option<String> {
        let c = self.read(el, attrs::MAX_SDK, |c| get_int(c, -1));
        match c.sure() {
            Some(-1) => None,
            Some(n) => Some(format!("device SDK above {n}")),
            None if c.complete && c.values.iter().all(|v| *v == -1) => None,
            None => Some("device SDK above android:maxSdkVersion".to_string()),
        }
    }

    /// `<uses-permission maxSdkVersion>` as `parseMinOrMaxSdkVersion` reads
    /// it (ParsingPackageUtils:1366-1376: `peekValue`, integer types give
    /// their data, anything else, unset included, `Integer.MAX_VALUE`).
    /// The permission is requested on devices up to it, so the highest
    /// candidate is the exposed one, and no limit (`None`) when any
    /// candidate has none or the read is incomplete. A negative limit
    /// requests it nowhere (0). Also whether that isn't certain.
    fn max_sdk(&self, el: &XmlElement) -> (Option<u32>, bool) {
        let c = self.read(el, attrs::MAX_SDK, |c| {
            Some(match c {
                Cand::Value(v) => int_data(v),
                Cand::Absent | Cand::Ref(_) => None,
            })
        });
        let uncertain = c.sure().is_none();
        if !c.complete || c.values.contains(&None) {
            return (None, uncertain);
        }
        let highest = c.values.iter().flatten().copied().max();
        (highest.map(|v| u32::try_from(v).unwrap_or(0)), uncertain)
    }

    /// `TypedArray.getNonResourceString`: a string written in the XML only
    /// (no resource is read).
    fn literal(&self, el: &XmlElement, id: u32) -> Option<String> {
        match &attr(el, id)?.value {
            AttrValue::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// A display string (`getNonConfigurationString` in the default
    /// configuration, shown even when the device would read null; see
    /// `string_uncertain`).
    fn string(&self, el: &XmlElement, id: u32) -> Option<String> {
        let c = self.read(el, id, |c| Some(non_config_string(c)));
        match c.values.first() {
            Some(v) => v.clone(),
            // Nothing could be read: the reference itself.
            None => match attr(el, id).map(|a| &a.value) {
                Some(AttrValue::Ref(r)) => Some(format!("@0x{r:08x}")),
                _ => None,
            },
        }
    }

    /// The display string may not be what the device reads (it changes with
    /// the configuration, configurations disagree, or it can't be read).
    fn string_uncertain(&self, el: &XmlElement, id: u32) -> bool {
        let c = self.read(el, id, |c| Some(non_config_string(c)));
        c.changing || c.sure().is_none()
    }

    /// An integer-typed display value in the default configuration
    /// (`getInt`/`getInteger` on integer types).
    fn int(&self, el: &XmlElement, id: u32) -> Option<i32> {
        let c = self.read(el, id, |c| match c {
            Cand::Value(v) => Some(int_data(v)),
            _ => Some(None),
        });
        c.values.first().copied().flatten()
    }

    /// One `<uses-sdk>` as AOSP `parseUsesSdk` reads it (`peekValue`: a
    /// string is a codename, anything else its data; an absent targetSdk is
    /// the minSdk, an absent minSdk `DEFAULT_MIN_SDK_VERSION` 1), over every
    /// value a device configuration can give. A value that can't be read
    /// (no table, a cap) counts as 1, the lowest plausible targetSdk.
    fn uses_sdk(&self, el: &XmlElement) -> SdkRead {
        let read = |id| -> Vec<Option<Sdk>> {
            let c = self.read(el, id, |c| {
                Some(match c {
                    // peekValue gives null for TYPE_NULL.
                    Cand::Absent => None,
                    Cand::Value(AttrValue::Str(_)) => Some(Sdk::Code),
                    // "If it's not a string, it's an integer": val.data.
                    Cand::Value(v) => Some(Sdk::Num(data_of(v))),
                    Cand::Ref(r) => Some(Sdk::Num(*r as i32)),
                })
            });
            let mut values = c.values;
            if !c.complete {
                values.push(Some(Sdk::Unknown));
            }
            values
        };
        let mins = read(attrs::MIN_SDK);
        let targets = read(attrs::TARGET_SDK);
        let number = |s: Option<&Option<Sdk>>| match s {
            Some(Some(Sdk::Num(d))) => u32::try_from(*d).ok(),
            _ => None,
        };
        let level = |s: &Option<Sdk>| match s {
            Some(Sdk::Num(d)) => Some(i64::from(*d)),
            Some(Sdk::Code) => Some(CODENAME_SDK),
            Some(Sdk::Unknown) => Some(1),
            None => None,
        };
        let min = number(mins.first());
        let target = match targets.first() {
            Some(None) => min,
            t => number(t),
        };
        let lowest_min = mins
            .iter()
            .map(|m| level(m).unwrap_or(1))
            .min()
            .unwrap_or(1);
        let lowest = targets
            .iter()
            .map(|t| level(t).unwrap_or(lowest_min))
            .min()
            .unwrap_or(lowest_min);
        let unknown = |l: &[Option<Sdk>]| l.iter().any(|s| matches!(s, Some(Sdk::Unknown)));
        let uncertain = targets.len() > 1
            || unknown(&targets)
            || (matches!(targets.first(), Some(None)) && (mins.len() > 1 || unknown(&mins)));
        SdkRead {
            min,
            target,
            lowest,
            uncertain,
        }
    }

    /// `networkSecurityConfig` (`TypedArray.getResourceId`: the id of the
    /// entry the value resolved to, for a reference; `@null` and other
    /// values give none). `XmlConfigSource` then loads that id as XML on the
    /// device. Returns every candidate path (`None`: no file, the platform
    /// defaults; "@0x…": not a path, the device can't load it as written),
    /// whether the candidates disagree or can't all be read, and whether
    /// the list is complete (`AppFlags::nsc_complete`).
    fn nsc(&self, app: &XmlElement) -> (Vec<Option<String>>, bool, bool) {
        let id = match attr(app, attrs::NETWORK_SECURITY_CONFIG).map(|a| &a.value) {
            Some(AttrValue::Ref(id)) => *id,
            // The XML parser turns a dynamic reference into a reference
            // with the runtime package id (ResourceTypes.cpp:1569, 7303),
            // which isn't known here.
            Some(AttrValue::Other {
                kind: 0x07 | 0x08, ..
            }) => return (vec![None], true, false),
            _ => return (vec![None], false, true),
        };
        let c = self.read(app, attrs::NETWORK_SECURITY_CONFIG, |c| {
            Some(match c {
                Cand::Absent => None,
                Cand::Value(AttrValue::Str(s)) => Some(s.clone()),
                Cand::Value(_) | Cand::Ref(_) => Some(format!("@0x{id:08x}")),
            })
        });
        let uncertain = c.sure().is_none();
        let not_path = Some(format!("@0x{id:08x}"));
        let mut complete = c.complete && !c.values.contains(&not_path);
        let mut values = c.values;
        if values.is_empty() {
            values.push(not_path);
            complete = false;
        }
        (values, uncertain, complete)
    }

    /// The `<application>` flags; `target` is the targetSdk when it is
    /// parsed (the lowest a device can have then).
    fn app_flags(&self, app: &XmlElement, target: i64) -> AppFlags {
        let (nsc_candidates, nsc_differs_by_config, nsc_complete) = self.nsc(app);
        let (debuggable, d1) = self.flag(app, attrs::DEBUGGABLE, false);
        let (allow_backup, d2) = self.flag(app, attrs::ALLOW_BACKUP, true);
        let (uses_cleartext, cleartext_allowed, d3) = self.cleartext(app, target);
        let (test_only, d4) = self.flag(app, attrs::TEST_ONLY, false);
        AppFlags {
            debuggable,
            allow_backup,
            uses_cleartext,
            cleartext_allowed,
            network_security_config: nsc_candidates.first().cloned().flatten(),
            nsc_candidates,
            nsc_differs_by_config,
            nsc_complete,
            test_only,
            differs_by_config: d1 || d2 || d3 || d4,
        }
    }
}

/// `TypedArray.getBoolean(id, default)` on one candidate: integer types by
/// data, strings through `XmlUtils.convertValueToBoolean`, other types
/// through `coerceToString` (never "true"), an unfollowed reference
/// "@…" (false).
fn get_boolean(c: &Cand, default: bool) -> bool {
    match c {
        Cand::Absent => default,
        Cand::Value(v) => bool_of(v, default),
        Cand::Ref(_) => false,
    }
}

/// `TypedArray.getInt(id, default)` on one candidate: integer types by
/// data, anything else through `coerceToString` and
/// `XmlUtils.convertValueToInt` (`None` where Java throws or where this
/// can't parse it as Java does).
fn get_int(c: &Cand, default: i32) -> Option<i32> {
    match c {
        Cand::Absent => Some(default),
        Cand::Value(AttrValue::Str(s)) if s.is_empty() => Some(default),
        Cand::Value(AttrValue::Str(s)) => convert_int(s),
        Cand::Value(v) => int_data(v).or_else(|| convert_int(&coerce(v)?)),
        Cand::Ref(r) => convert_int(&format!("@{}", *r as i32)),
    }
}

/// `TypedArray.getNonConfigurationString` on one candidate (before the
/// changing-configurations check): a string, else `coerceToString`.
fn non_config_string(c: &Cand) -> Option<String> {
    match c {
        Cand::Absent => None,
        Cand::Value(AttrValue::Str(s)) => Some(s.clone()),
        Cand::Value(v) => coerce(v),
        Cand::Ref(r) => Some(format!("@{}", *r as i32)),
    }
}

/// `getBoolean` on a resolved value (`XmlUtils.convertValueToBoolean` for
/// strings).
fn bool_of(v: &AttrValue, default: bool) -> bool {
    match v {
        AttrValue::Str(s) if s.is_empty() => default,
        AttrValue::Str(s) => matches!(s.as_str(), "1" | "true" | "TRUE"),
        AttrValue::Int(n) => (*n as i32) != 0,
        AttrValue::Bool(b) => *b,
        // TYPE_STRING without a string: coerceToString is null, the default.
        AttrValue::Other { kind: 0x03, .. } | AttrValue::Other { kind: 0x00, .. } => default,
        AttrValue::Other { kind, data } if (0x10..=0x1f).contains(kind) => *data != 0,
        AttrValue::Other { .. } | AttrValue::Ref(_) => false,
    }
}

/// The data of an integer-typed value.
fn int_data(v: &AttrValue) -> Option<i32> {
    match v {
        AttrValue::Int(n) => Some(*n as i32),
        // aapt writes true as 0xffffffff.
        AttrValue::Bool(b) => Some(if *b { -1 } else { 0 }),
        AttrValue::Other { kind, data } if (0x10..=0x1f).contains(kind) => Some(*data as i32),
        _ => None,
    }
}

/// Any value's data (`TypedValue.data`).
fn data_of(v: &AttrValue) -> i32 {
    match v {
        AttrValue::Str(_) => 0,
        AttrValue::Int(n) => *n as i32,
        AttrValue::Bool(b) => {
            if *b {
                -1
            } else {
                0
            }
        }
        AttrValue::Ref(r) => *r as i32,
        AttrValue::Other { data, .. } => *data as i32,
    }
}

/// `XmlUtils.convertValueToInt` (android-16.0.0_r1 XmlUtils.java:306-350),
/// `None` where Java returns the default or throws: an optional '-' (sign
/// -1), then "0" alone is 0, "0x"/"0X" is hex, another leading "0" octal,
/// "#" hex, else decimal; the rest goes to `Integer.parseInt(rest, base)`,
/// which takes one more optional sign, needs at least one digit, and
/// refuses values outside `i32` (`i32::from_str_radix` does the same, for
/// ASCII digits; Java also takes other Unicode digits, read as `None`
/// here). The product with the sign wraps as Java's `int` does, so
/// "--2147483648" is `i32::MIN`.
fn convert_int(s: &str) -> Option<i32> {
    let bytes = s.as_bytes();
    let (sign, mut index) = match bytes.first()? {
        b'-' => (-1i32, 1usize),
        _ => (1, 0),
    };
    // Java's charAt past the end throws: no value.
    let base = match *bytes.get(index)? {
        b'0' => {
            if index + 1 == bytes.len() {
                return Some(0);
            }
            match *bytes.get(index + 1)? {
                b'x' | b'X' => {
                    index += 2;
                    16
                }
                _ => {
                    index += 1;
                    8
                }
            }
        }
        b'#' => {
            index += 1;
            16
        }
        _ => 10,
    };
    let value = i32::from_str_radix(s.get(index..)?, base).ok()?;
    Some(value.wrapping_mul(sign))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::arsc::tests::{config_table, config_table_flags, string_table, typed_table};
    use crate::attrs;
    use crate::testxml::{Opts, TestAttr, TestEl, TestVal, axml, axml_with, s};
    use crate::{AttrValue, XmlAttr, parse_arsc, parse_axml, parse_nsc};

    const PKG: &str = "com.example.app";

    fn manifest(root: TestEl) -> Manifest {
        manifest_from_xml(&parse_axml(&axml(&root)).unwrap(), None).unwrap()
    }

    fn root() -> TestEl {
        TestEl::new("manifest").attr("package", s(PKG))
    }

    fn sdk(min: Option<i32>, target: Option<i32>) -> TestEl {
        let mut e = TestEl::new("uses-sdk");
        if let Some(m) = min {
            e = e.android("minSdkVersion", attrs::MIN_SDK, TestVal::Int(m));
        }
        if let Some(t) = target {
            e = e.android("targetSdkVersion", attrs::TARGET_SDK, TestVal::Int(t));
        }
        e
    }

    fn named(tag: &str, name: &str) -> TestEl {
        TestEl::new(tag).android("name", attrs::NAME, s(name))
    }

    fn filter(actions: &[&str]) -> TestEl {
        actions.iter().fold(TestEl::new("intent-filter"), |f, a| {
            f.child(named("action", a))
        })
    }

    fn exported(b: bool) -> (&'static str, u32, TestVal) {
        ("exported", attrs::EXPORTED, TestVal::Bool(b))
    }

    fn with(el: TestEl, a: (&str, u32, TestVal)) -> TestEl {
        el.android(a.0, a.1, a.2)
    }

    fn app(children: Vec<TestEl>) -> TestEl {
        children
            .into_iter()
            .fold(TestEl::new("application"), |a, c| a.child(c))
    }

    fn component<'a>(m: &'a Manifest, name: &str) -> &'a Component {
        m.components
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("{name} in {:?}", m.components))
    }

    #[test]
    fn reads_sdks_versions_and_flags() {
        let m = manifest(
            root()
                .android("versionCode", attrs::VERSION_CODE, TestVal::Int(42))
                .android("versionName", attrs::VERSION_NAME, s("1.2"))
                .android("compileSdkVersion", attrs::COMPILE_SDK, TestVal::Int(35))
                .android(
                    "sharedUserId",
                    attrs::SHARED_USER_ID,
                    s("com.example.shared"),
                )
                .child(sdk(Some(24), Some(35)))
                .child(named("uses-permission", "android.permission.CAMERA"))
                .child(
                    named(
                        "uses-permission",
                        "android.permission.READ_EXTERNAL_STORAGE",
                    )
                    .android("maxSdkVersion", attrs::MAX_SDK, TestVal::Int(28)),
                )
                .child(named(
                    "uses-permission-sdk-23",
                    "android.permission.READ_CONTACTS",
                ))
                // A duplicate is listed once.
                .child(named("uses-permission", "android.permission.CAMERA"))
                .child(
                    named("permission", "com.example.app.PRIVATE")
                        .android(
                            "protectionLevel",
                            attrs::PROTECTION_LEVEL,
                            TestVal::Hex(0x12),
                        )
                        .android(
                            "permissionGroup",
                            attrs::PERMISSION_GROUP,
                            s("com.example.group"),
                        ),
                )
                .child(named("permission", ".Short"))
                .child(
                    TestEl::new("application")
                        .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                        .android("allowBackup", attrs::ALLOW_BACKUP, TestVal::Bool(false))
                        .android("testOnly", attrs::TEST_ONLY, TestVal::Bool(true))
                        .android(
                            "usesCleartextTraffic",
                            attrs::USES_CLEARTEXT,
                            TestVal::Bool(false),
                        ),
                ),
        );
        assert_eq!(m.package, PKG);
        assert_eq!(m.version_code, Some(42));
        assert_eq!(m.version_name.as_deref(), Some("1.2"));
        assert_eq!(
            (m.min_sdk, m.target_sdk, m.compile_sdk),
            (Some(24), Some(35), Some(35))
        );
        assert_eq!(m.shared_user_id.as_deref(), Some("com.example.shared"));
        assert!(m.app.debuggable && !m.app.allow_backup && m.app.test_only);
        assert_eq!(m.app.uses_cleartext, Some(false));
        assert_eq!(m.app.network_security_config, None);
        assert_eq!(
            m.uses_permissions,
            vec![
                UsesPermission {
                    name: "android.permission.CAMERA".into(),
                    max_sdk: None,
                    conditional_on_flag: None,
                },
                UsesPermission {
                    name: "android.permission.READ_EXTERNAL_STORAGE".into(),
                    max_sdk: Some(28),
                    conditional_on_flag: None,
                },
                UsesPermission {
                    name: "android.permission.READ_CONTACTS".into(),
                    max_sdk: None,
                    conditional_on_flag: None,
                },
            ]
        );
        assert_eq!(
            m.defined_permissions,
            vec![
                DefinedPermission {
                    name: "com.example.app.PRIVATE".into(),
                    protection: Protection {
                        base: ProtectionBase::Signature,
                        flags: 0x10
                    },
                    group: Some("com.example.group".into()),
                },
                // Permission names are class-style names (AOSP parseComponent).
                DefinedPermission {
                    name: "com.example.app.Short".into(),
                    protection: Protection {
                        base: ProtectionBase::Normal,
                        flags: 0
                    },
                    group: None,
                },
            ]
        );

        // targetSdk defaults to minSdk; the last uses-sdk is the one read.
        let m = manifest(
            root()
                .child(sdk(Some(19), Some(30)))
                .child(sdk(Some(21), None)),
        );
        assert_eq!((m.min_sdk, m.target_sdk), (Some(21), Some(21)));
        // A codename (string) is no number; uses-sdk nested deeper is ignored.
        let m = manifest(
            root()
                .child(
                    TestEl::new("uses-sdk")
                        .android("minSdkVersion", attrs::MIN_SDK, s("Baklava"))
                        .android("targetSdkVersion", attrs::TARGET_SDK, TestVal::Int(36)),
                )
                .child(app(vec![sdk(Some(1), Some(1))])),
        );
        assert_eq!((m.min_sdk, m.target_sdk), (None, Some(36)));

        // Booleans as TypedArray.getBoolean reads them: integer types by
        // value, strings "1"/"true"/"TRUE" only, other strings false, an
        // empty string the default.
        for (v, want) in [
            (s("true"), true),
            (s("TRUE"), true),
            (s("1"), true),
            (s("yes"), false),
            (s("True"), false),
            (s(""), false),
            (TestVal::Int(2), true),
            (TestVal::Int(0), false),
            (
                TestVal::Raw {
                    kind: 0x1c,
                    data: 1,
                },
                true,
            ),
            // TYPE_NULL: no value, the default.
            (TestVal::Raw { kind: 0, data: 0 }, false),
            // A float isn't an integer type: its text isn't "true".
            (
                TestVal::Raw {
                    kind: 0x04,
                    data: 0x3f80_0000,
                },
                false,
            ),
        ] {
            let m = manifest(root().child(TestEl::new("application").android(
                "debuggable",
                attrs::DEBUGGABLE,
                v.clone(),
            )));
            assert_eq!(m.app.debuggable, want, "{v:?}");
        }
        // allowBackup's default is true, so an empty string keeps it.
        let m = manifest(root().child(TestEl::new("application").android(
            "allowBackup",
            attrs::ALLOW_BACKUP,
            s(""),
        )));
        assert!(m.app.allow_backup);

        // A reference is resolved through resources.arsc (@bool/debug).
        let table = parse_arsc(&typed_table(0x02, &[], &[(0x12, 1)])).unwrap();
        let x = parse_axml(&axml(&root().child(TestEl::new("application").android(
            "debuggable",
            attrs::DEBUGGABLE,
            TestVal::Ref(0x7f02_0000),
        ))))
        .unwrap();
        assert!(manifest_from_xml(&x, Some(&table)).unwrap().app.debuggable);
        // Without the table the device's value can't be known: the more
        // exposed reading is shown and flagged.
        let m = manifest_from_xml(&x, None).unwrap();
        assert!(m.app.debuggable && m.app.differs_by_config);
        // A reference that resources.arsc can't resolve stays a reference on
        // the device too: its text "@…" is not "true".
        let other = parse_arsc(&typed_table(0x03, &[], &[(0x12, 1)])).unwrap();
        let m = manifest_from_xml(&x, Some(&other)).unwrap();
        assert!(!m.app.debuggable && !m.app.differs_by_config);

        // Only the first <application> counts.
        let m = manifest(
            root()
                .child(TestEl::new("application").android(
                    "debuggable",
                    attrs::DEBUGGABLE,
                    TestVal::Bool(false),
                ))
                .child(
                    TestEl::new("application")
                        .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                        .child(named("activity", ".Hidden")),
                ),
        );
        assert!(!m.app.debuggable);
        assert!(m.components.is_empty());
    }

    #[test]
    fn allow_backup_defaults_to_true() {
        let m = manifest(root().child(TestEl::new("application")));
        assert!(m.app.allow_backup);
        assert!(!m.app.debuggable && !m.app.test_only);
        assert_eq!(m.app.uses_cleartext, None);
        // Also with no <application> at all.
        let m = manifest(root());
        assert!(m.app.allow_backup);
        assert_eq!(m.version_code, None);
        assert_eq!((m.min_sdk, m.target_sdk), (None, None));
    }

    #[test]
    fn relative_component_names_are_made_absolute() {
        let m = manifest(root().child(app(vec![
            named("activity", ".Main"),
            named("service", "Sync"),
            named("receiver", "com.other.Boot"),
            named("provider", ".data.Files"),
            named("activity-alias", ".Alias"),
            // No name: Android refuses it; it isn't listed.
            TestEl::new("activity"),
            named("activity", ""),
            // Not a component tag.
            named("meta-data", "x"),
        ])));
        let names: Vec<_> = m
            .components
            .iter()
            .map(|c| (c.kind, c.name.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                (ComponentKind::Activity, "com.example.app.Main"),
                (ComponentKind::Service, "com.example.app.Sync"),
                (ComponentKind::Receiver, "com.other.Boot"),
                (ComponentKind::Provider, "com.example.app.data.Files"),
                (ComponentKind::ActivityAlias, "com.example.app.Alias"),
            ]
        );
    }

    #[test]
    fn intent_filter_makes_implicit_export() {
        let m = manifest(root().child(sdk(Some(21), Some(30))).child(app(vec![
            named("activity", ".WithFilter").child(filter(&["a.VIEW", "a.SEND"])),
            named("activity", ".NoFilter"),
            // An activity's filter without actions is dropped (AOSP
            // failOnNoActions), so it doesn't export.
            named("activity", ".EmptyFilter").child(filter(&[])),
            named("receiver", ".EmptyReceiver").child(filter(&[])),
            // A service keeps a filter without actions.
            named("service", ".EmptyService").child(filter(&[])),
            named("activity-alias", ".Alias").child(filter(&["a.MAIN"])),
        ])));
        let c = component(&m, "com.example.app.WithFilter");
        assert_eq!(c.exported, Exported::Implicit(true));
        assert_eq!(c.intent_filters, 1);
        assert_eq!(c.actions, vec!["a.VIEW".to_string(), "a.SEND".to_string()]);
        assert!(c.enabled);
        assert_eq!(
            component(&m, "com.example.app.NoFilter").exported,
            Exported::Implicit(false)
        );
        let c = component(&m, "com.example.app.EmptyFilter");
        assert_eq!(
            (c.exported, c.intent_filters),
            (Exported::Implicit(false), 0)
        );
        assert_eq!(
            component(&m, "com.example.app.EmptyReceiver").exported,
            Exported::Implicit(false)
        );
        let c = component(&m, "com.example.app.EmptyService");
        assert_eq!(
            (c.exported, c.intent_filters),
            (Exported::Implicit(true), 1)
        );
        assert_eq!(
            component(&m, "com.example.app.Alias").exported,
            Exported::Implicit(true)
        );

        // Caps: 64 filters counted, 16 actions kept.
        let mut busy = named("activity", ".Busy");
        for i in 0..70 {
            busy = busy.child(filter(&[&format!("a{i}")]));
        }
        let m = manifest(root().child(app(vec![busy])));
        let c = component(&m, "com.example.app.Busy");
        assert_eq!(c.intent_filters, MAX_INTENT_FILTERS);
        assert_eq!(c.actions.len(), MAX_ACTIONS);
    }

    #[test]
    fn explicit_exported_false_wins_over_filter() {
        let m = manifest(root().child(sdk(Some(21), Some(34))).child(app(vec![
            with(named("activity", ".Main"), exported(false)).child(filter(&["a.MAIN"])),
            with(named("service", ".Open"), exported(true)),
            with(named("provider", ".Files"), exported(true)),
        ])));
        let c = component(&m, "com.example.app.Main");
        assert_eq!(c.exported, Exported::Explicit(false));
        assert!(!c.missing_exported_on_31);
        assert_eq!(
            component(&m, "com.example.app.Open").exported,
            Exported::Explicit(true)
        );
        assert_eq!(
            component(&m, "com.example.app.Files").exported,
            Exported::Explicit(true)
        );
    }

    #[test]
    fn missing_exported_on_target_31_is_flagged() {
        let build = |target: i32| {
            manifest(root().child(sdk(Some(21), Some(target))).child(app(vec![
                named("activity", ".Filtered").child(filter(&["a.VIEW"])),
                named("receiver", ".Plain"),
                with(named("service", ".Explicit"), exported(true)).child(filter(&["a.S"])),
                named("provider", ".P").child(filter(&["a.P"])),
            ])))
        };
        let m = build(31);
        assert!(component(&m, "com.example.app.Filtered").missing_exported_on_31);
        assert!(!component(&m, "com.example.app.Plain").missing_exported_on_31);
        assert!(!component(&m, "com.example.app.Explicit").missing_exported_on_31);
        assert!(!component(&m, "com.example.app.P").missing_exported_on_31);
        let m = build(30);
        assert!(!component(&m, "com.example.app.Filtered").missing_exported_on_31);
        // The flag uses the final targetSdk, even from a uses-sdk written
        // after <application> (AOSP defers the error until it's known).
        let m = manifest(
            root()
                .child(app(vec![
                    named("activity", ".Late").child(filter(&["a.VIEW"])),
                ]))
                .child(sdk(Some(21), Some(33))),
        );
        assert!(component(&m, "com.example.app.Late").missing_exported_on_31);
    }

    #[test]
    fn provider_default_export_depends_on_sdk_16() {
        let provider = |uses_sdk: Option<TestEl>| {
            let mut r = root();
            if let Some(u) = uses_sdk {
                r = r.child(u);
            }
            let m = manifest(r.child(app(vec![named("provider", ".P")])));
            component(&m, "com.example.app.P").exported
        };
        assert_eq!(
            provider(Some(sdk(Some(9), Some(16)))),
            Exported::Implicit(true)
        );
        assert_eq!(
            provider(Some(sdk(Some(9), Some(17)))),
            Exported::Implicit(false)
        );
        // targetSdk falls back to minSdk.
        assert_eq!(
            provider(Some(sdk(Some(16), None))),
            Exported::Implicit(true)
        );
        assert_eq!(
            provider(Some(sdk(Some(21), None))),
            Exported::Implicit(false)
        );
        // No uses-sdk: targetSdk 0.
        assert_eq!(provider(None), Exported::Implicit(true));
        // AOSP uses the targetSdk known when <application> is parsed: a
        // uses-sdk written after it doesn't count for the default.
        let m = manifest(
            root()
                .child(app(vec![named("provider", ".P")]))
                .child(sdk(Some(21), Some(30))),
        );
        assert_eq!(m.target_sdk, Some(30));
        assert_eq!(
            component(&m, "com.example.app.P").exported,
            Exported::Implicit(true)
        );
    }

    #[test]
    fn component_permissions_follow_aosp_inheritance() {
        let m = manifest(
            root().child(sdk(Some(21), Some(30))).child(
                TestEl::new("application")
                    .android("permission", attrs::PERMISSION, s("com.example.APP"))
                    .child(named("activity", ".A"))
                    .child(named("activity-alias", ".Alias"))
                    .child(named("service", ".S").android(
                        "permission",
                        attrs::PERMISSION,
                        s("own"),
                    ))
                    .child(
                        named("provider", ".P")
                            .android("readPermission", attrs::READ_PERMISSION, s("r"))
                            .android("authorities", attrs::AUTHORITIES, s("com.example.files"))
                            .android(
                                "grantUriPermissions",
                                attrs::GRANT_URI_PERMISSIONS,
                                TestVal::Bool(true),
                            ),
                    )
                    .child(named("receiver", ".R").android(
                        "enabled",
                        attrs::ENABLED,
                        TestVal::Bool(false),
                    )),
            ),
        );
        let a = component(&m, "com.example.app.A");
        assert_eq!(a.permission.as_deref(), Some("com.example.APP"));
        // An alias doesn't inherit (ParsedActivityUtils).
        assert_eq!(component(&m, "com.example.app.Alias").permission, None);
        assert_eq!(
            component(&m, "com.example.app.S").permission.as_deref(),
            Some("own")
        );
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.read_permission.as_deref(), Some("r"));
        // writePermission falls back to permission, then the app's.
        assert_eq!(p.write_permission.as_deref(), Some("com.example.APP"));
        assert_eq!(p.authorities.as_deref(), Some("com.example.files"));
        assert!(p.grant_uri);
        assert!(!component(&m, "com.example.app.R").enabled);
    }

    #[test]
    fn obfuscated_attribute_names_still_read_by_id() {
        let el = root()
            .android("versionCode", attrs::VERSION_CODE, TestVal::Int(7))
            .child(sdk(Some(21), Some(31)))
            .child(named("uses-permission", "android.permission.INTERNET"))
            .child(
                TestEl::new("application")
                    .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                    .child(
                        with(named("activity", ".Main"), exported(true)).child(filter(&["a.MAIN"])),
                    ),
            );
        let bytes = axml_with(
            &el,
            Opts {
                empty_names: true,
                ..Opts::default()
            },
        );
        let x = parse_axml(&bytes).unwrap();
        let m = manifest_from_xml(&x, None).unwrap();
        assert_eq!(m.version_code, Some(7));
        assert_eq!(m.target_sdk, Some(31));
        assert!(m.app.debuggable);
        assert_eq!(m.uses_permissions[0].name, "android.permission.INTERNET");
        let c = component(&m, "com.example.app.Main");
        assert_eq!(c.exported, Exported::Explicit(true));
        // Action names are read by name (getAttributeValue(ANDROID_NS,
        // "name")): without one Android refuses the app, and here the filter
        // has no actions.
        assert!(c.actions.is_empty());

        // A decoy name on another attribute's id is that other attribute.
        let mut app_el = TestEl::new("application");
        app_el.attrs.push(TestAttr::new(
            "debuggable",
            true,
            Some(attrs::ALLOW_BACKUP),
            TestVal::Bool(false),
        ));
        let m = manifest(root().child(app_el));
        assert!(!m.app.debuggable);
        assert!(!m.app.allow_backup);
    }

    #[test]
    fn network_security_config_reference_resolved_through_arsc() {
        let el = root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            TestVal::Ref(0x7f05_0000),
        ));
        let x = parse_axml(&axml(&el)).unwrap();
        let table = parse_arsc(&string_table(
            0x05,
            &[(0, vec![Some("res/xml/network_security_config.xml")])],
        ))
        .unwrap();
        let m = manifest_from_xml(&x, Some(&table)).unwrap();
        assert_eq!(
            m.app.network_security_config.as_deref(),
            Some("res/xml/network_security_config.xml")
        );
        assert!(!m.app.nsc_differs_by_config);
        // Without a table (or a missing entry), the id is kept.
        let m = manifest_from_xml(&x, None).unwrap();
        assert_eq!(
            m.app.network_security_config.as_deref(),
            Some("@0x7f050000")
        );
        let empty = parse_arsc(&string_table(0x06, &[(0, vec![Some("x")])])).unwrap();
        let m = manifest_from_xml(&x, Some(&empty)).unwrap();
        assert_eq!(
            m.app.network_security_config.as_deref(),
            Some("@0x7f050000")
        );
        // Another configuration names another file: the default one is
        // read, and the difference is flagged.
        let table = parse_arsc(&string_table(
            0x05,
            &[
                (310, vec![Some("res/xml/decoy.xml")]),
                (0, vec![Some("res/xml/real.xml")]),
            ],
        ))
        .unwrap();
        let m = manifest_from_xml(&x, Some(&table)).unwrap();
        assert_eq!(
            m.app.network_security_config.as_deref(),
            Some("res/xml/real.xml")
        );
        assert!(m.app.nsc_differs_by_config);
        // A string instead of a reference names no resource.
        let m = manifest(root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            s("res/xml/x.xml"),
        )));
        assert_eq!(m.app.network_security_config, None);
    }

    #[test]
    fn not_a_manifest_root_is_refused() {
        let refused =
            |el: TestEl| manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), None).is_err();
        assert!(refused(TestEl::new("application").attr("package", s(PKG))));
        assert!(refused(TestEl::new("manifest")));
        assert!(refused(TestEl::new("manifest").attr("package", s(""))));
        assert!(refused(
            TestEl::new("manifest").attr("package", TestVal::Int(5))
        ));
        // `package` is read with no namespace (ApkLiteParseUtils
        // getAttributeValue(null, "package")), never as android:package.
        assert!(refused(TestEl::new("manifest").android(
            "package",
            0x0101_9999,
            s(PKG)
        )));
        let err = manifest_from_xml(
            &parse_axml(&axml(&TestEl::new("application"))).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("manifest"), "{err}");
    }

    /// xorshift64, so the inputs are the same on every run.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const TAGS: &[&str] = &[
        "manifest",
        "application",
        "activity",
        "activity-alias",
        "service",
        "receiver",
        "provider",
        "intent-filter",
        "action",
        "category",
        "data",
        "uses-sdk",
        "uses-permission",
        "uses-permission-sdk-23",
        "permission",
        "network-security-config",
        "base-config",
        "domain-config",
        "debug-overrides",
        "domain",
        "trust-anchors",
        "certificates",
        "pin-set",
        "pin",
        "x",
    ];
    const IDS: &[u32] = &[
        attrs::NAME,
        attrs::PERMISSION,
        attrs::READ_PERMISSION,
        attrs::WRITE_PERMISSION,
        attrs::PROTECTION_LEVEL,
        attrs::PERMISSION_GROUP,
        attrs::SHARED_USER_ID,
        attrs::ENABLED,
        attrs::DEBUGGABLE,
        attrs::EXPORTED,
        attrs::AUTHORITIES,
        attrs::GRANT_URI_PERMISSIONS,
        attrs::MIN_SDK,
        attrs::VERSION_CODE,
        attrs::VERSION_NAME,
        attrs::TARGET_SDK,
        attrs::MAX_SDK,
        attrs::TEST_ONLY,
        attrs::ALLOW_BACKUP,
        attrs::USES_CLEARTEXT,
        attrs::NETWORK_SECURITY_CONFIG,
        attrs::COMPILE_SDK,
        attrs::MIME_TYPE,
        attrs::SCHEME,
        attrs::HOST,
        attrs::PORT,
        attrs::PATH,
        attrs::PATH_PREFIX,
        attrs::PATH_PATTERN,
        attrs::PATH_SUFFIX,
        attrs::PATH_ADVANCED_PATTERN,
        0x7f01_0000,
    ];
    const PLAIN: &[&str] = &[
        "package",
        "src",
        "includeSubdomains",
        "cleartextTrafficPermitted",
        "expiration",
        "digest",
        "android:name",
        "x:cleartextTrafficPermitted",
    ];
    const TEXTS: &[&str] = &[
        "",
        ".",
        ".A",
        "A",
        "com.example.app",
        "user",
        "system",
        "true",
        "1",
        "example.com",
        " Ex.COM ",
        "\u{0}\u{202e}",
        "@0x7f010000",
        "*.example.com",
        "/p",
        "android.intent.action.VIEW",
        "android.intent.category.BROWSABLE",
    ];

    fn random_value(rng: &mut Rng) -> AttrValue {
        match rng.below(6) {
            0 => AttrValue::Str(TEXTS[rng.below(TEXTS.len())].to_string()),
            1 => AttrValue::Int(rng.next() as i32 as i64),
            2 => AttrValue::Bool(rng.below(2) == 1),
            3 => AttrValue::Ref(0x7f00_0000 | (rng.next() as u32 & 0x00ff_00ff)),
            4 => AttrValue::Int(i64::from(rng.below(40) as u32)),
            _ => AttrValue::Other {
                kind: rng.next() as u8,
                data: rng.next() as u32,
            },
        }
    }

    /// A random tree built iteratively (no recursion over its depth).
    fn random_tree(rng: &mut Rng, nodes: usize) -> XmlElement {
        let mut all: Vec<(XmlElement, Option<usize>)> = Vec::new();
        for i in 0..nodes {
            let mut attrs_v = Vec::new();
            for _ in 0..rng.below(6) {
                let (name, res_id) = if rng.below(2) == 0 {
                    (PLAIN[rng.below(PLAIN.len())].to_string(), None)
                } else {
                    let id = IDS[rng.below(IDS.len())];
                    let name = if rng.below(3) == 0 {
                        String::new()
                    } else {
                        format!("android:{}", TAGS[rng.below(TAGS.len())])
                    };
                    (name, Some(id))
                };
                let namespace = name.starts_with("android:").then(|| ANDROID_NS.into());
                let raw = (rng.below(3) == 0).then(|| TEXTS[rng.below(TEXTS.len())].to_string());
                attrs_v.push(XmlAttr {
                    name,
                    namespace,
                    res_id,
                    raw,
                    value: random_value(rng),
                });
            }
            let el = XmlElement {
                name: if i == 0 {
                    ["manifest", "network-security-config"][rng.below(2)].to_string()
                } else {
                    TAGS[rng.below(TAGS.len())].to_string()
                },
                namespace: None,
                attrs: attrs_v,
                children: Vec::new(),
                text: TEXTS[rng.below(TEXTS.len())].to_string(),
            };
            let parent = if i == 0 { None } else { Some(rng.below(i)) };
            all.push((el, parent));
        }
        // Attach children to parents from the last node back (a parent
        // always has a smaller index).
        while all.len() > 1 {
            let (el, parent) = all.pop().unwrap();
            let p = parent.unwrap();
            all[p].0.children.insert(0, el);
        }
        all.pop().unwrap().0
    }

    #[test]
    fn random_trees_never_panic() {
        let mut rng = Rng(0x2545_F491_4F6C_DD1D);
        let table = parse_arsc(&string_table(
            0x01,
            &[
                (0, vec![Some("res/xml/n.xml"), Some("x")]),
                (5, vec![Some("y"), None]),
            ],
        ))
        .unwrap();
        // Filters with data and categories were read, so those paths ran.
        let (mut data_seen, mut categories_seen) = (0, 0);
        let mut check = |m: &Manifest| {
            assert!(!m.package.is_empty());
            assert!(m.components.len() <= MAX_COMPONENTS);
            for c in &m.components {
                assert!(!c.name.is_empty());
                assert!(c.actions.len() <= MAX_ACTIONS);
                assert!(c.intent_filters <= MAX_INTENT_FILTERS);
                assert!(c.filters.len() <= MAX_FILTERS_KEPT);
                assert!(c.filters.len() <= c.intent_filters as usize);
                for f in &c.filters {
                    assert!(f.actions.len() <= MAX_ACTIONS);
                    assert!(f.categories.len() <= MAX_FILTER_CATEGORIES);
                    assert!(f.data.len() <= MAX_FILTER_DATA);
                    assert!(link_examples(f).len() <= MAX_LINK_EXAMPLES);
                    data_seen += f.data.len();
                    categories_seen += f.categories.len();
                }
            }
        };
        for round in 0..3_000 {
            let nodes = 1 + rng.below(60);
            let mut tree = random_tree(&mut rng, nodes);
            let res = if round % 2 == 0 { Some(&table) } else { None };
            if let Ok(m) = manifest_from_xml(&tree, res) {
                check(&m);
            }
            let n = parse_nsc(&tree);
            for host in ["example.com", "a.example.com", ".", "", "A.", "x"] {
                let _ = n.rules_for(host);
            }
            // The same tree as the children of a service's intent-filter.
            tree.name = TAGS[rng.below(TAGS.len())].to_string();
            let filter = xel("intent-filter", vec![], vec![tree]);
            let svc = xel("service", name_attr(".S".into()), vec![filter]);
            let app = xel("application", vec![], vec![svc]);
            let root = xel("manifest", package_attr(), vec![app]);
            if let Ok(m) = manifest_from_xml(&root, res) {
                check(&m);
            }
        }
        assert!(
            data_seen > 0 && categories_seen > 0,
            "{data_seen} {categories_seen}"
        );
    }

    #[test]
    fn mutated_deep_link_manifests_never_panic() {
        // Seeded byte flips and truncations of a binary manifest with
        // filters, categories and data.
        let el = root().child(app(vec![
            with(named("activity", ".D"), exported(true)).child(
                filter(&[VIEW]).child(category(BROWSABLE)).child(data(&[
                    scheme("allsafe"),
                    host("infosecadventures"),
                    ("port", attrs::PORT, s("8")),
                    ("path", attrs::PATH, s("/a")),
                    ("pathPrefix", attrs::PATH_PREFIX, s("/congrats")),
                    ("mimeType", attrs::MIME_TYPE, s("text/plain")),
                ])),
            ),
        ]));
        let bytes = axml(&el);
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let run = |b: &[u8]| {
            if let Ok(x) = parse_axml(b)
                && let Ok(m) = manifest_from_xml(&x, None)
            {
                for c in &m.components {
                    for f in &c.filters {
                        assert!(f.data.len() <= MAX_FILTER_DATA);
                        assert!(link_examples(f).len() <= MAX_LINK_EXAMPLES);
                    }
                }
            }
        };
        for _ in 0..2_000 {
            let mut b = bytes.clone();
            for _ in 0..1 + rng.below(4) {
                let i = rng.below(b.len());
                b[i] = rng.next() as u8;
            }
            run(&b);
        }
        for len in 0..bytes.len() {
            run(&bytes[..len]);
        }
    }

    fn xel(name: &str, attrs_v: Vec<XmlAttr>, children: Vec<XmlElement>) -> XmlElement {
        XmlElement {
            name: name.into(),
            namespace: None,
            attrs: attrs_v,
            children,
            text: String::new(),
        }
    }

    fn name_attr(name: String) -> Vec<XmlAttr> {
        vec![XmlAttr {
            name: "android:name".into(),
            namespace: Some(ANDROID_NS.into()),
            res_id: Some(attrs::NAME),
            raw: Some(name.clone()),
            value: AttrValue::Str(name),
        }]
    }

    #[test]
    fn caps_bound_every_list() {
        // Built directly: the lists are long, the writer is slow.
        let mut children = Vec::new();
        for i in 0..MAX_USES_PERMISSIONS + 10 {
            children.push(xel("uses-permission", name_attr(format!("p.P{i}")), vec![]));
        }
        for i in 0..MAX_DEFINED_PERMISSIONS + 10 {
            children.push(xel("permission", name_attr(format!("p.D{i}")), vec![]));
        }
        let services = (0..MAX_COMPONENTS + 10)
            .map(|i| xel("service", name_attr(format!(".S{i}")), vec![]))
            .collect();
        children.push(xel("application", vec![], services));
        let package = vec![XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some(PKG.into()),
            value: AttrValue::Str(PKG.into()),
        }];
        let m = manifest_from_xml(&xel("manifest", package, children), None).unwrap();
        assert_eq!(m.uses_permissions.len(), MAX_USES_PERMISSIONS);
        assert_eq!(m.defined_permissions.len(), MAX_DEFINED_PERMISSIONS);
        assert_eq!(m.components.len(), MAX_COMPONENTS);
    }

    fn plus(mut el: TestEl, a: TestAttr) -> TestEl {
        el.attrs.push(a);
        el
    }

    fn flagged(el: TestEl, flag: &str) -> TestEl {
        plus(el, TestAttr::new("featureFlag", true, None, s(flag)))
    }

    fn has_note(m: &Manifest, part: &str) -> bool {
        m.notes.iter().any(|n| n.contains(part))
    }

    #[test]
    fn component_nested_under_meta_data_is_found_like_android() {
        // The parse loops visit every descendant; meta-data, property,
        // protected-broadcast, action and the like don't consume theirs.
        let main = named("activity", ".Main")
            .child(TestEl::new("meta-data").child(filter(&["a.VIEW"])))
            .child(filter(&["a.MAIN"]).child(
                // An unknown tag inside a filter consumes its subtree.
                TestEl::new("odd").child(named("action", "a.NOT")),
            ));
        let application = app(vec![
            TestEl::new("meta-data").child(with(named("activity", ".Hidden"), exported(true))),
            TestEl::new("property").child(named("receiver", ".Rec").child(filter(&["a.B"]))),
            main,
            // An unknown tag consumes: nothing under it is parsed.
            TestEl::new("unknown").child(named("activity", ".NotSeen")),
            named("service", ".Svc").child(TestEl::new("odd").child(named("activity", ".Deep"))),
        ]);
        let m = manifest(
            root()
                .child(
                    TestEl::new("protected-broadcast")
                        .child(named("uses-permission", "android.permission.CAMERA"))
                        .child(application),
                )
                .child(TestEl::new("queries").child(named("uses-permission", "p.QUERIES"))),
        );
        assert_eq!(m.uses_permissions.len(), 1);
        assert_eq!(m.uses_permissions[0].name, "android.permission.CAMERA");
        let hidden = component(&m, "com.example.app.Hidden");
        assert_eq!(hidden.exported, Exported::Explicit(true));
        let rec = component(&m, "com.example.app.Rec");
        assert_eq!(rec.exported, Exported::Implicit(true));
        let main = component(&m, "com.example.app.Main");
        assert_eq!(main.intent_filters, 2);
        assert_eq!(
            main.actions,
            vec!["a.VIEW".to_string(), "a.MAIN".to_string()]
        );
        assert_eq!(main.exported, Exported::Implicit(true));
        assert!(m.components.iter().all(|c| !c.name.ends_with("NotSeen")));
        assert!(m.components.iter().all(|c| !c.name.ends_with("Deep")));
        // A second <application> isn't parsed, and its children aren't
        // consumed: the manifest loop sees them.
        let m =
            manifest(root().child(app(vec![named("activity", ".A")])).child(
                app(vec![named("activity", ".B")]).child(named("uses-permission", "p.LATE")),
            ));
        assert_eq!(m.components.len(), 1);
        assert_eq!(m.uses_permissions[0].name, "p.LATE");
    }

    #[test]
    fn feature_flagged_component_is_marked() {
        let m = manifest(
            root()
                .child(flagged(named("uses-permission", "p.FLAGGED"), "com.x.flag"))
                .child(app(vec![
                    flagged(
                        with(named("activity", ".Beta"), exported(true)),
                        "com.x.beta",
                    ),
                    named("activity", ".Plain"),
                    // Its children are read when the flag is off.
                    flagged(TestEl::new("activity"), "!com.x.gone")
                        .child(with(named("service", ".Inner"), exported(true))),
                ])),
        );
        assert_eq!(
            m.uses_permissions[0].conditional_on_flag.as_deref(),
            Some("com.x.flag")
        );
        let beta = component(&m, "com.example.app.Beta");
        assert_eq!(beta.conditional_on_flag.as_deref(), Some("com.x.beta"));
        assert!(beta.exported.is_exported());
        assert_eq!(
            component(&m, "com.example.app.Plain").conditional_on_flag,
            None
        );
        let inner = component(&m, "com.example.app.Inner");
        assert_eq!(inner.conditional_on_flag.as_deref(), Some("com.x.gone"));
        assert!(has_note(&m, "Depends on feature flag com.x.beta"));
        // An unconditional copy of a permission makes it unconditional.
        let m = manifest(
            root()
                .child(flagged(named("uses-permission", "p.P"), "f"))
                .child(named("uses-permission", "p.P")),
        );
        assert_eq!(m.uses_permissions[0].conditional_on_flag, None);
    }

    #[test]
    fn unsorted_attributes_resolve_like_android() {
        let unsorted = |el: &TestEl| {
            let bytes = axml_with(
                el,
                Opts {
                    keep_order: true,
                    ..Opts::default()
                },
            );
            manifest_from_xml(&parse_axml(&bytes).unwrap(), None).unwrap()
        };
        // exported(false) after an attribute with a higher id: Android's
        // walk never reaches it, and the filter exports the activity.
        let activity = named("activity", ".Main")
            .android("label", attrs::LABEL, s("x"))
            .android("targetActivity", attrs::TARGET_ACTIVITY, s(".T"))
            .android("exported", attrs::EXPORTED, TestVal::Bool(false))
            .child(filter(&["a.MAIN"]));
        let m = unsorted(&root().child(app(vec![activity])));
        let c = component(&m, "com.example.app.Main");
        assert_eq!(c.exported, Exported::Implicit(true));
        assert!(has_note(
            &m,
            "Attributes out of order: Android ignores android:exported here"
        ));
        // Sorted, the same attributes give exported false.
        let activity = named("activity", ".Main")
            .android("exported", attrs::EXPORTED, TestVal::Bool(false))
            .android("targetActivity", attrs::TARGET_ACTIVITY, s(".T"))
            .child(filter(&["a.MAIN"]));
        let m = unsorted(&root().child(app(vec![activity])));
        assert_eq!(
            component(&m, "com.example.app.Main").exported,
            Exported::Explicit(false)
        );
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn android_name_without_resource_id_is_ignored_and_noted() {
        let el = plus(
            TestEl::new("application"),
            TestAttr::new("debuggable", true, None, TestVal::Bool(true)),
        );
        let m = manifest(root().child(el));
        assert!(!m.app.debuggable);
        assert!(has_note(
            &m,
            "android:debuggable has no resource id; Android ignores it"
        ));
    }

    #[test]
    fn bool_in_values_v23_only_is_seen() {
        // @bool/exp: false by default, true in values-v23.
        let table = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x12, 0))]), (23, vec![Some((0x12, 1))])],
        ))
        .unwrap();
        let el = root().child(
            TestEl::new("application")
                .android("debuggable", attrs::DEBUGGABLE, TestVal::Ref(0x7f02_0000))
                .child(with(
                    named("provider", ".P"),
                    ("exported", attrs::EXPORTED, TestVal::Ref(0x7f02_0000)),
                )),
        );
        let x = parse_axml(&axml(&el)).unwrap();
        let m = manifest_from_xml(&x, Some(&table)).unwrap();
        assert!(m.app.debuggable && m.app.differs_by_config);
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.exported, Exported::Explicit(true));
        assert!(p.differs_by_config);
        assert!(has_note(&m, NOTE_CONFIG));
        // @null is no value: the provider default applies.
        let el = root().child(sdk(Some(21), Some(30))).child(app(vec![with(
            named("provider", ".P"),
            ("exported", attrs::EXPORTED, TestVal::Ref(0)),
        )]));
        let m = manifest(el);
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.exported, Exported::Implicit(false));
    }

    #[test]
    fn crafted_resource_graph_resolves_quickly() {
        // 200 entries in 16 configurations, each referencing the next two:
        // every attribute names entry 0, whose graph reaches all of them.
        let n = 200u32;
        let configs: Vec<crate::arsc::tests::SdkConfig> = (0..16u16)
            .map(|c| {
                let entries = (0..n)
                    .map(|i| {
                        let to = (i + 1 + u32::from(c % 2)) % n;
                        Some((0x01, 0x7f02_0000 | to))
                    })
                    .collect();
                (c, entries)
            })
            .collect();
        let table = parse_arsc(&config_table(0x02, &configs)).unwrap();
        let components: Vec<XmlElement> = (0..3_000)
            .map(|i| XmlElement {
                name: "activity".into(),
                namespace: None,
                attrs: vec![
                    name_attr(format!(".A{i}")).remove(0),
                    XmlAttr {
                        name: "android:enabled".into(),
                        namespace: Some(ANDROID_NS.into()),
                        res_id: Some(attrs::ENABLED),
                        raw: None,
                        value: AttrValue::Ref(0x7f02_0000),
                    },
                    XmlAttr {
                        name: "android:exported".into(),
                        namespace: Some(ANDROID_NS.into()),
                        res_id: Some(attrs::EXPORTED),
                        raw: None,
                        value: AttrValue::Ref(0x7f02_0000),
                    },
                ],
                children: Vec::new(),
                text: String::new(),
            })
            .collect();
        let package = vec![XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some(PKG.into()),
            value: AttrValue::Str(PKG.into()),
        }];
        let root = xel(
            "manifest",
            package,
            vec![xel("application", vec![], components)],
        );
        let start = std::time::Instant::now();
        let m = manifest_from_xml(&root, Some(&table)).unwrap();
        let took = start.elapsed();
        assert_eq!(m.components.len(), 3_000);
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn package_is_read_raw_without_namespace_and_validated() {
        // The raw string wins over the typed one.
        let mut pkg = TestAttr::new("package", false, None, s("com.typed"));
        pkg.raw = Some("com.raw".into());
        let m = manifest(plus(TestEl::new("manifest"), pkg));
        assert_eq!(m.package, "com.raw");
        // A package in another namespace is not the package.
        let mut other = TestAttr::new("package", false, None, s("com.decoy"));
        other.ns = Some("urn:decoy".into());
        let el = plus(TestEl::new("manifest"), other).attr("package", s("com.real"));
        assert_eq!(manifest(el).package, "com.real");
        let el = plus(
            TestEl::new("manifest"),
            TestAttr {
                ns: Some("urn:decoy".into()),
                ..TestAttr::new("package", false, None, s("com.decoy"))
            },
        );
        assert!(manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), None).is_err());
        for bad in ["nodot", "1a.b", "a.b-c", "a._b"] {
            let el = TestEl::new("manifest").attr("package", s(bad));
            assert!(
                manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), None).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn uses_sdk_reads_data_of_other_types() {
        // A float or dimension isn't a string: Android takes its data.
        let el = TestEl::new("uses-sdk")
            .android(
                "minSdkVersion",
                attrs::MIN_SDK,
                TestVal::Raw {
                    kind: 0x05,
                    data: 21,
                },
            )
            .android(
                "targetSdkVersion",
                attrs::TARGET_SDK,
                TestVal::Raw {
                    kind: 0x05,
                    data: 33,
                },
            );
        let m = manifest(
            root()
                .child(el)
                .child(app(vec![named("activity", ".A").child(filter(&["a.X"]))])),
        );
        assert_eq!(m.min_sdk, Some(21));
        assert_eq!(m.target_sdk, Some(33));
        assert!(component(&m, "com.example.app.A").missing_exported_on_31);
        // A codename is a preview SDK: the checks apply.
        let el =
            TestEl::new("uses-sdk").android("targetSdkVersion", attrs::TARGET_SDK, s("Baklava"));
        let m = manifest(
            root()
                .child(app(vec![named("activity", ".A").child(filter(&["a.X"]))]))
                .child(el),
        );
        assert_eq!(m.target_sdk, None);
        assert!(component(&m, "com.example.app.A").missing_exported_on_31);
    }

    #[test]
    fn deep_flagged_nesting_keeps_conditions_short() {
        // 500 nested unknown tags in <application>, each with a 32 KiB flag
        // (an unknown tag consumes its children, but a flag that skips it
        // leaves them to the loop), and an activity at the bottom.
        // A flag on meta-data doesn't matter: its children are visited
        // either way.
        let flag = |i: usize| XmlAttr {
            name: "android:featureFlag".into(),
            namespace: Some(ANDROID_NS.into()),
            res_id: None,
            raw: Some(format!("{i}{}", "f".repeat(32 * 1024))),
            value: AttrValue::Str(String::new()),
        };
        let mut el = xel("activity", name_attr(".Deep".into()), vec![]);
        for i in 0..500 {
            el = xel("odd", vec![flag(i)], vec![el]);
        }
        let package = vec![XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some(PKG.into()),
            value: AttrValue::Str(PKG.into()),
        }];
        let root = xel(
            "manifest",
            package,
            vec![xel("application", vec![], vec![el])],
        );
        let start = std::time::Instant::now();
        let m = manifest_from_xml(&root, None).unwrap();
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        let deep = component(&m, "com.example.app.Deep");
        let cond = deep.conditional_on_flag.as_deref().unwrap();
        assert!(cond.len() < 4 * 140 + 10, "{}", cond.len());
        assert!(cond.ends_with('…') && cond.starts_with("!499"));
        let root = xel(
            "manifest",
            vec![root.attrs[0].clone()],
            vec![xel(
                "application",
                vec![],
                vec![xel(
                    "meta-data",
                    vec![flag(0)],
                    vec![xel("activity", name_attr(".M".into()), vec![])],
                )],
            )],
        );
        let m = manifest_from_xml(&root, None).unwrap();
        assert_eq!(component(&m, "com.example.app.M").conditional_on_flag, None);
    }

    #[test]
    fn flag_gated_uses_sdk_uses_the_more_exposed_target() {
        let provider = || app(vec![named("provider", ".P")]);
        // The device skips the flagged element when the flag is off (an
        // undefined flag is off): targetSdk 16, the provider exported.
        let m = manifest(
            root()
                .child(sdk(Some(14), Some(16)))
                .child(flagged(sdk(None, Some(33)), "no.such.flag"))
                .child(provider()),
        );
        assert_eq!(m.target_sdk, Some(16));
        assert_eq!(m.exposure_target_sdk, 16);
        assert_eq!(
            component(&m, "com.example.app.P").exported,
            Exported::Implicit(true)
        );
        assert!(has_note(
            &m,
            "targetSdk depends on feature flags (exposure shown for the lower value)"
        ));
        assert!(has_note(
            &m,
            "<uses-sdk>: Depends on feature flag no.such.flag"
        ));
        // A flag-gated lower target lowers the exposure, not target_sdk.
        let m = manifest(
            root()
                .child(sdk(Some(21), Some(33)))
                .child(flagged(sdk(None, Some(16)), "f"))
                .child(app(vec![
                    named("provider", ".P"),
                    named("activity", ".A").child(filter(&["a.X"])),
                ])),
        );
        assert_eq!(m.target_sdk, Some(33));
        assert_eq!(m.exposure_target_sdk, 16);
        assert_eq!(
            component(&m, "com.example.app.P").exported,
            Exported::Implicit(true)
        );
        // At 16 the missing android:exported doesn't fail the install.
        assert!(!component(&m, "com.example.app.A").missing_exported_on_31);
        // Without uses-sdk the device's targetSdk is 0.
        assert_eq!(manifest(root()).exposure_target_sdk, 0);
    }

    #[test]
    fn application_nested_in_permission_is_ignored_like_android() {
        let decoy =
            || app(vec![named("activity", ".Decoy")]).child(named("uses-permission", "p.DECOY"));
        let real = || {
            TestEl::new("application")
                .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                .child(with(named("activity", ".Real"), exported(true)))
        };
        // parseAllMetaData consumes the subtree of these four.
        for tag in [
            "permission",
            "permission-group",
            "permission-tree",
            "instrumentation",
        ] {
            let m = manifest(
                root()
                    .child(named(tag, "com.example.app.P").child(decoy()))
                    .child(real()),
            );
            assert!(m.app.debuggable, "{tag}");
            assert_eq!(m.components.len(), 1, "{tag}");
            assert_eq!(
                component(&m, "com.example.app.Real").exported,
                Exported::Explicit(true)
            );
            assert!(m.uses_permissions.is_empty(), "{tag}");
        }
        // A <permission> with maxSdkVersion below the device SDK returns
        // before parseAllMetaData: its children may be the manifest loop's.
        let m = manifest(
            root()
                .child(
                    named("permission", "com.example.app.P")
                        .android("maxSdkVersion", attrs::MAX_SDK, TestVal::Int(28))
                        .child(decoy()),
                )
                .child(real()),
        );
        assert!(m.app.debuggable);
        let d = component(&m, "com.example.app.Decoy");
        assert_eq!(
            d.conditional_on_flag.as_deref(),
            Some("device SDK above 28")
        );
        // The real one is shown too, for devices where the decoy isn't read.
        let r = component(&m, "com.example.app.Real");
        assert_eq!(
            r.conditional_on_flag.as_deref(),
            Some("!(device SDK above 28)")
        );
    }

    #[test]
    fn junk_configurations_cannot_hide_exported() {
        // @x: 70 different floats (default and v1..v69, past
        // MAX_ENTRY_VALUES), true in v100 only.
        let mut configs: Vec<crate::arsc::tests::SdkConfig> = (0..70u16)
            .map(|v| (v, vec![Some((0x04, 0x3f80_0000 + u32::from(v)))]))
            .collect();
        configs.push((100, vec![Some((0x12, 1))]));
        let table = parse_arsc(&config_table(0x02, &configs)).unwrap();
        let el = root().child(app(vec![with(
            named("provider", ".P"),
            ("exported", attrs::EXPORTED, TestVal::Ref(0x7f02_0000)),
        )]));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&table)).unwrap();
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.exported, Exported::Explicit(true));
        assert!(p.differs_by_config);
        assert!(has_note(&m, NOTE_CAPPED));
    }

    #[test]
    fn id_budget_exhaustion_is_noted_not_hidden() {
        // 500 permissions reading three distinct references each spend the
        // 1 024-id budget before <uses-sdk>.
        let mut el = root();
        for i in 0..500u32 {
            el = el.child(
                TestEl::new("permission")
                    .android("name", attrs::NAME, TestVal::Ref(0x7f01_0000 | i))
                    .android(
                        "protectionLevel",
                        attrs::PROTECTION_LEVEL,
                        TestVal::Ref(0x7f03_0000 | i),
                    )
                    .android(
                        "maxSdkVersion",
                        attrs::MAX_SDK,
                        TestVal::Ref(0x7f04_0000 | i),
                    ),
            );
        }
        let el = el
            .child(
                TestEl::new("uses-sdk")
                    .android("minSdkVersion", attrs::MIN_SDK, TestVal::Int(21))
                    .android(
                        "targetSdkVersion",
                        attrs::TARGET_SDK,
                        TestVal::Ref(0x7f05_0000),
                    ),
            )
            .child(app(vec![
                named("provider", ".Implicit"),
                with(
                    named("provider", ".Referenced"),
                    ("exported", attrs::EXPORTED, TestVal::Ref(0x7f05_0001)),
                ),
            ]));
        let table = parse_arsc(&typed_table(0x05, &[], &[(0x10, 33), (0x12, 0)])).unwrap();
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&table)).unwrap();
        // The targetSdk can't be read: not the minSdk, but the lowest.
        assert_eq!(m.min_sdk, Some(21));
        assert_eq!(m.target_sdk, None);
        assert_eq!(m.exposure_target_sdk, 1);
        assert!(has_note(
            &m,
            "targetSdk differs by device configuration or can't be read"
        ));
        assert_eq!(
            component(&m, "com.example.app.Implicit").exported,
            Exported::Implicit(true)
        );
        let r = component(&m, "com.example.app.Referenced");
        assert_eq!(r.exported, Exported::Explicit(true));
        assert!(r.differs_by_config);
        assert!(has_note(&m, NOTE_CAPPED));
    }

    #[test]
    fn same_value_in_two_configurations_does_not_drop_the_component() {
        let configs = [(0, vec![Some((0x03, 0))]), (23, vec![Some((0x03, 0))])];
        let el = root().child(app(vec![with(
            TestEl::new("activity").android("name", attrs::NAME, TestVal::Ref(0x7f02_0000)),
            exported(true),
        )]));
        let x = parse_axml(&axml(&el)).unwrap();
        // Type-spec flags 0: no changing configurations, no note.
        let t = parse_arsc(&config_table_flags(0x02, &[".Named"], &configs, 0)).unwrap();
        let m = manifest_from_xml(&x, Some(&t)).unwrap();
        assert!(
            component(&m, "com.example.app.Named")
                .exported
                .is_exported()
        );
        assert!(m.notes.is_empty(), "{:?}", m.notes);
        // With configuration bits the device reads no name; the component
        // is still shown, with the note.
        let t = parse_arsc(&config_table_flags(0x02, &[".Named"], &configs, 0x0400)).unwrap();
        let m = manifest_from_xml(&x, Some(&t)).unwrap();
        assert!(
            component(&m, "com.example.app.Named")
                .exported
                .is_exported()
        );
        assert!(has_note(&m, NOTE_CONFIG));
    }

    #[test]
    fn int_parse_follows_java_signs_and_handles_min_value() {
        // XmlUtils.convertValueToInt, then Integer.parseInt.
        assert_eq!(convert_int("12"), Some(12));
        assert_eq!(convert_int("-12"), Some(-12));
        assert_eq!(convert_int("0x1F"), Some(31));
        assert_eq!(convert_int("#10"), Some(16));
        assert_eq!(convert_int("017"), Some(15));
        assert_eq!(convert_int("0"), Some(0));
        assert_eq!(convert_int("-0"), Some(0));
        // Integer.parseInt takes one sign of its own after convertValueToInt's.
        assert_eq!(convert_int("--5"), Some(5));
        assert_eq!(convert_int("-+5"), Some(-5));
        // A third sign, no digits, or no number: Java throws.
        for bad in ["---5", "-", "", "0x", "#", "--", "09", "12a", "0x-", "+"] {
            assert_eq!(convert_int(bad), None, "{bad}");
        }
        // The edge of int: parseInt refuses 2147483648; the sign product
        // wraps as Java's int does.
        assert_eq!(convert_int("2147483647"), Some(i32::MAX));
        assert_eq!(convert_int("-2147483648"), None);
        assert_eq!(convert_int("--2147483648"), Some(i32::MIN));
        assert_eq!(convert_int("0xffffffff"), None);
        assert_eq!(convert_int("-0x80000000"), None);
    }

    // Re-review 2 repros (reviewer's tests, unchanged).

    /// The nested <application> the device reads when <permission> returns
    /// early (maxSdkVersion < SDK_INT): debuggable, with an exported decoy.
    fn rr2_case(
        max: TestVal,
        table: Option<&crate::ResourceTable>,
        before: Vec<TestEl>,
    ) -> Manifest {
        let nested = TestEl::new("application")
            .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
            .child(with(named("activity", ".Hidden"), exported(true)));
        let mut el = root();
        for b in before {
            el = el.child(b);
        }
        let el = el
            .child(
                named("permission", "com.example.app.P")
                    .android("maxSdkVersion", attrs::MAX_SDK, max)
                    .child(nested),
            )
            .child(app(vec![named("activity", ".Real")]));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), table).unwrap();
        eprintln!(
            "debuggable={} components={:?} notes={:?}",
            m.app.debuggable,
            m.components
                .iter()
                .map(|c| (&c.name, &c.conditional_on_flag))
                .collect::<Vec<_>>(),
            m.notes
        );
        m
    }

    fn rr2_device_sees_hidden(m: &Manifest) {
        assert!(
            m.app.debuggable,
            "device: nested application is the first one"
        );
        assert!(
            m.components
                .iter()
                .any(|c| c.name == "com.example.app.Hidden"),
            "device registers .Hidden"
        );
    }

    #[test]
    fn rr2_max_sdk_bool_with_data_one() {
        // TYPE_INT_BOOLEAN data 1: getInt returns 1 (int range 0x10..0x1f).
        let m = rr2_case(
            TestVal::Raw {
                kind: 0x12,
                data: 1,
            },
            None,
            vec![],
        );
        rr2_device_sees_hidden(&m);
    }

    #[test]
    fn rr2_max_sdk_unicode_digit() {
        // Integer.parseInt("\u{0661}") == 1 (Character.digit).
        let m = rr2_case(s("\u{0661}"), None, vec![]);
        rr2_device_sees_hidden(&m);
    }

    #[test]
    fn rr2_max_sdk_differs_by_config() {
        // @x: -1 in the default configuration, 1 in v23.
        let t = parse_arsc(&config_table(
            0x02,
            &[
                (0, vec![Some((0x10, 0xffff_ffff))]),
                (23, vec![Some((0x10, 1))]),
            ],
        ))
        .unwrap();
        let m = rr2_case(TestVal::Ref(0x7f02_0000), Some(&t), vec![]);
        rr2_device_sees_hidden(&m);
    }

    #[test]
    fn rr2_max_sdk_over_id_budget() {
        // 1 100 permissions with maxSdkVersion=@i (-1) spend the id budget;
        // the decoy's maxSdkVersion=@1100 is 1.
        let mut entries: Vec<(u8, u32)> = (0..1_100).map(|_| (0x10, 0xffff_ffff)).collect();
        entries.push((0x10, 1));
        let t = parse_arsc(&typed_table(0x02, &[], &entries)).unwrap();
        let before = (0..1_100u32)
            .map(|i| {
                named("permission", &format!("com.example.app.Q{i}")).android(
                    "maxSdkVersion",
                    attrs::MAX_SDK,
                    TestVal::Ref(0x7f02_0000 | i),
                )
            })
            .collect();
        let m = rr2_case(TestVal::Ref(0x7f02_0000 | 1_100), Some(&t), before);
        rr2_device_sees_hidden(&m);
    }

    #[test]
    fn rr2_permission_null_in_other_config_spec_flags_zero() {
        // permission=@a: "com.example.PERM" by default, @null in v23, spec
        // flags 0. On a v23+ device getNonConfigurationString gives null:
        // the exported activity has no permission.
        let configs = [(0, vec![Some((0x03, 0))]), (23, vec![Some((0x01, 0))])];
        let t = parse_arsc(&config_table_flags(
            0x02,
            &["com.example.PERM"],
            &configs,
            0,
        ))
        .unwrap();
        let el = root().child(app(vec![with(
            with(named("activity", ".A"), exported(true)),
            ("permission", attrs::PERMISSION, TestVal::Ref(0x7f02_0000)),
        )]));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        let a = component(&m, "com.example.app.A");
        eprintln!(
            "permission={:?} differs={} notes={:?}",
            a.permission, a.differs_by_config, m.notes
        );
        assert_eq!(a.permission, None, "device on v23+: no permission");
    }

    #[test]
    fn rr2_ninth_application_unconditional_is_hidden() {
        // Eight flag-gated <application>s (undefined flags: skipped on the
        // device), then a plain one: the device's first <application>.
        let mut el = root();
        for i in 0..8 {
            el = el.child(flagged(app(vec![]), &format!("no.such.flag{i}")));
        }
        let el = el.child(
            TestEl::new("application")
                .android("debuggable", attrs::DEBUGGABLE, TestVal::Bool(true))
                .child(with(named("activity", ".Hidden"), exported(true))),
        );
        let m = manifest(el);
        eprintln!(
            "debuggable={} components={:?} notes={:?}",
            m.app.debuggable,
            m.components.iter().map(|c| &c.name).collect::<Vec<_>>(),
            m.notes
        );
        rr2_device_sees_hidden(&m);
    }

    #[test]
    fn rr2_protection_level_differs_by_config() {
        // protectionLevel=@p: signature (2) by default, normal (0) in v23.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x11, 2))]), (23, vec![Some((0x11, 0))])],
        ))
        .unwrap();
        let el = root().child(named("permission", "com.example.app.P").android(
            "protectionLevel",
            attrs::PROTECTION_LEVEL,
            TestVal::Ref(0x7f02_0000),
        ));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        eprintln!("{:?} notes={:?}", m.defined_permissions, m.notes);
        assert_ne!(
            m.defined_permissions[0].protection.base,
            ProtectionBase::Signature,
            "device on v23+: normal"
        );
    }

    #[test]
    fn permission_null_in_any_configuration_is_absent() {
        // @a: "com.example.PERM" by default, @null in v23 (spec flags 0).
        let configs = [(0, vec![Some((0x03, 0))]), (23, vec![Some((0x01, 0))])];
        let t = parse_arsc(&config_table_flags(
            0x02,
            &["com.example.PERM"],
            &configs,
            0,
        ))
        .unwrap();
        let perm = |id, name| (name, id, TestVal::Ref(0x7f02_0000));
        let provider = with(
            with(
                with(named("provider", ".P"), exported(true)),
                perm(attrs::READ_PERMISSION, "readPermission"),
            ),
            perm(attrs::WRITE_PERMISSION, "writePermission"),
        );
        let application = with(
            app(vec![with(named("service", ".S"), exported(true)), provider]),
            perm(attrs::PERMISSION, "permission"),
        );
        let el = root().child(application);
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        // The application's permission may be null: the service inherits
        // nothing.
        let svc = component(&m, "com.example.app.S");
        assert_eq!(svc.permission, None);
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.read_permission, None);
        assert_eq!(p.write_permission, None);
        assert!(p.differs_by_config);
        assert!(has_note(
            &m,
            "<application>: android:permission differs by device configuration"
        ));
        // The same value everywhere is kept.
        let same = [(0, vec![Some((0x03, 0))]), (23, vec![Some((0x03, 0))])];
        let t = parse_arsc(&config_table_flags(0x02, &["com.example.PERM"], &same, 0)).unwrap();
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.read_permission.as_deref(), Some("com.example.PERM"));
        assert_eq!(
            component(&m, "com.example.app.S").permission.as_deref(),
            Some("com.example.PERM")
        );
    }

    #[test]
    fn unparsable_numbers_take_the_exposed_reading() {
        // Integer.parseInt reads U+0662 as 2 (Character.digit); here it
        // can't be parsed, so the read is incomplete: the weakest level.
        let el = root().child(named("permission", "com.example.app.P").android(
            "protectionLevel",
            attrs::PROTECTION_LEVEL,
            s("\u{0662}"),
        ));
        let m = manifest(el);
        assert_eq!(
            m.defined_permissions[0].protection.base,
            ProtectionBase::Normal
        );
        assert!(has_note(
            &m,
            "protectionLevel differs by device configuration"
        ));
        // A plain "2" is signature, with no note.
        let el = root().child(named("permission", "com.example.app.P").android(
            "protectionLevel",
            attrs::PROTECTION_LEVEL,
            s("2"),
        ));
        let m = manifest(el);
        assert_eq!(
            m.defined_permissions[0].protection.base,
            ProtectionBase::Signature
        );
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn nsc_candidates_list_every_configuration() {
        let t = parse_arsc(&string_table(
            0x05,
            &[
                (0, vec![Some("res/xml/strict.xml")]),
                (240, vec![Some("res/xml/open.xml")]),
            ],
        ))
        .unwrap();
        let el = root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            TestVal::Ref(0x7f05_0000),
        ));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        assert_eq!(
            m.app.nsc_candidates,
            vec![
                Some("res/xml/strict.xml".to_string()),
                Some("res/xml/open.xml".to_string())
            ]
        );
        assert!(m.app.nsc_differs_by_config);
    }

    #[test]
    fn only_the_reader_resolves_attribute_values() {
        // Every framework attribute value goes through Reader::read: no
        // other code in this file calls the Resolver.
        let source = include_str!("manifest.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        for gone in ["resolve", "candidates", "varies"] {
            assert_eq!(code.matches(&format!("self.res.{gone}(")).count(), 0);
        }
        let read = code.find("    fn read<V: Eq + Hash + Clone>(").unwrap();
        let end = read + code[read..].find("\n    }\n").unwrap();
        // Only `outcomes` exists, and only `read` calls it.
        let needle = "self.res.outcomes(";
        assert_eq!(code.matches(needle).count(), 1, "{needle}");
        let at = code.find(needle).unwrap();
        assert!(at > read && at < end, "{needle} outside Reader::read");
        let resolver = include_str!("resolve.rs");
        let api = resolver.split("#[cfg(test)]").next().unwrap();
        assert_eq!(
            api.matches("pub(crate) fn ").count(),
            3,
            "new, take_capped, outcomes"
        );
    }

    // ---- re-review 3 repros ----
    #[test]
    fn rr3_permission_changing_only_on_device_chain() {
        // @a (spec flags 0): -> @b by default, -> @c in v23. b and c are both
        // "com.example.PERM"; only c has configuration spec flags. A v23+
        // device follows a -> c, STYLE_CHANGING_CONFIGURATIONS != 0, so
        // getNonConfigurationString is null: no permission.
        let configs = [
            (
                0,
                vec![Some((0x01, 0x7f02_0001)), Some((0x03, 0)), Some((0x03, 0))],
            ),
            (23, vec![Some((0x01, 0x7f02_0002)), None, None]),
        ];
        let t = parse_arsc(&crate::arsc::tests::config_table_entry_flags(
            0x02,
            &["com.example.PERM"],
            &configs,
            &[0, 0, 0x0400],
        ))
        .unwrap();
        let el = root().child(app(vec![with(
            with(named("activity", ".A"), exported(true)),
            ("permission", attrs::PERMISSION, TestVal::Ref(0x7f02_0000)),
        )]));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        let a = component(&m, "com.example.app.A");
        eprintln!(
            "permission={:?} differs={} notes={:?}",
            a.permission, a.differs_by_config, m.notes
        );
        assert_eq!(a.permission, None, "device on v23+: no permission");
    }

    #[test]
    fn rr3_cleartext_absent_in_other_config() {
        // usesCleartextTraffic=@c: false by default, @null in v23. No
        // uses-sdk (targetSdk 0 < 28): on v23+ the default true applies.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x12, 0))]), (23, vec![Some((0x01, 0))])],
        ))
        .unwrap();
        let el = root().child(TestEl::new("application").android(
            "usesCleartextTraffic",
            attrs::USES_CLEARTEXT,
            TestVal::Ref(0x7f02_0000),
        ));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        eprintln!(
            "uses_cleartext={:?} differs={} target={} notes={:?}",
            m.app.uses_cleartext, m.app.differs_by_config, m.exposure_target_sdk, m.notes
        );
        assert_ne!(
            m.app.uses_cleartext,
            Some(false),
            "device on v23+: cleartext allowed by default"
        );
    }

    #[test]
    fn rr3_nsc_candidates_incomplete_hide_a_file() {
        // 17 configurations, 17 distinct paths: the 17th is left out by the
        // MAX_ENTRY_VALUES cap, and nothing in AppFlags says the list is
        // incomplete (nsc_differs_by_config is also set by a mere
        // disagreement).
        let names: Vec<String> = (0..16).map(|i| format!("res/xml/strict{i}.xml")).collect();
        let mut configs: Vec<(u16, Vec<Option<&str>>)> = names
            .iter()
            .enumerate()
            .map(|(i, n)| (i as u16, vec![Some(n.as_str())]))
            .collect();
        configs.push((16, vec![Some("res/xml/open.xml")]));
        let t = parse_arsc(&string_table(0x05, &configs)).unwrap();
        let el = root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            TestVal::Ref(0x7f05_0000),
        ));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        eprintln!(
            "n={} cands={:?} differs={} notes={:?}",
            m.app.nsc_candidates.len(),
            m.app.nsc_candidates,
            m.app.nsc_differs_by_config,
            m.notes
        );
        assert!(
            m.app
                .nsc_candidates
                .contains(&Some("res/xml/open.xml".to_string())),
            "a device can use open.xml; T4 sees only strict files"
        );
    }

    #[test]
    fn rr3_uses_permission_max_sdk_by_config() {
        // maxSdkVersion=@m: 10 by default, @null in v23. On v23+
        // parseMinOrMaxSdkVersion gives MAX_VALUE: CAMERA is requested.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x10, 10))]), (23, vec![Some((0x01, 0))])],
        ))
        .unwrap();
        let el = root().child(
            TestEl::new("uses-permission")
                .android("name", attrs::NAME, s("android.permission.CAMERA"))
                .android("maxSdkVersion", attrs::MAX_SDK, TestVal::Ref(0x7f02_0000)),
        );
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        eprintln!("{:?} notes={:?}", m.uses_permissions, m.notes);
        let u = &m.uses_permissions[0];
        assert!(
            u.max_sdk.is_none() || !m.notes.is_empty(),
            "shown as not requested after API 10, silently"
        );
    }

    // ---- fix round 4: complete resolution ----

    /// A table of type 0x02 over the strings "com.example.WEAK" (0) and
    /// "com.example.STRONG" (1).
    fn perm_table(configs: &[crate::arsc::tests::SdkConfig]) -> ResourceTable {
        parse_arsc(&config_table_flags(
            0x02,
            &["com.example.WEAK", "com.example.STRONG"],
            configs,
            0,
        ))
        .unwrap()
    }

    fn with_table(el: &TestEl, t: &ResourceTable) -> Manifest {
        manifest_from_xml(&parse_axml(&axml(el)).unwrap(), Some(t)).unwrap()
    }

    #[test]
    fn uncertain_own_permission_is_not_replaced_by_the_applications() {
        // The own permission is "com.example.WEAK" by default and @null in
        // v23: the default device reads WEAK, a v23 device falls back to
        // the application's STRONG. Shown as none, never as STRONG.
        let t = perm_table(&[(0, vec![Some((0x03, 0))]), (23, vec![Some((0x01, 0))])]);
        let own = |tag: &str, name: &str, attr: (&'static str, u32), v: TestVal| {
            with(with(named(tag, name), exported(true)), (attr.0, attr.1, v))
        };
        let perm = ("permission", attrs::PERMISSION);
        let el = root().child(with(
            app(vec![
                own("activity", ".A", perm, TestVal::Ref(0x7f02_0000)),
                own("service", ".S", perm, TestVal::Ref(0x7f02_0000)),
                // @null on every device: the application's, as on the device.
                own("activity", ".B", perm, TestVal::Ref(0)),
                own(
                    "provider",
                    ".P",
                    ("readPermission", attrs::READ_PERMISSION),
                    TestVal::Ref(0x7f02_0000),
                ),
            ]),
            ("permission", attrs::PERMISSION, s("com.example.STRONG")),
        ));
        let m = with_table(&el, &t);
        for name in ["com.example.app.A", "com.example.app.S"] {
            let c = component(&m, name);
            assert_eq!(c.permission, None, "{name}");
            assert!(c.differs_by_config, "{name}");
        }
        assert_eq!(
            component(&m, "com.example.app.B").permission.as_deref(),
            Some("com.example.STRONG")
        );
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.read_permission, None);
        assert_eq!(p.write_permission.as_deref(), Some("com.example.STRONG"));
    }

    #[test]
    fn permission_cycle_in_another_configuration_is_uncertain() {
        // @a: WEAK by default, @b in v23; @b: @a. A v23 device goes a, b,
        // a, b, … until the lookups run out and keeps a reference.
        let t = perm_table(&[
            (0, vec![Some((0x03, 0)), Some((0x01, 0x7f02_0000))]),
            (23, vec![Some((0x01, 0x7f02_0001)), None]),
        ]);
        let el = root().child(app(vec![with(
            with(named("activity", ".A"), exported(true)),
            ("permission", attrs::PERMISSION, TestVal::Ref(0x7f02_0000)),
        )]));
        let a = component(&with_table(&el, &t), "com.example.app.A").clone();
        assert_eq!(a.permission, None);
        assert!(a.differs_by_config);
    }

    #[test]
    fn framework_and_dynamic_references_take_the_exposed_reading() {
        // @android:bool/… is the device's value; a dynamic reference is
        // converted with a runtime table. Neither is known here.
        let t = perm_table(&[(0, vec![Some((0x12, 0))])]);
        for v in [
            TestVal::Ref(0x0101_0000),
            TestVal::Raw {
                kind: 0x07,
                data: 0x7f02_0000,
            },
        ] {
            let el = root().child(app(vec![with(
                named("service", ".S"),
                ("exported", attrs::EXPORTED, v.clone()),
            )]));
            let m = with_table(&el, &t);
            let c = component(&m, "com.example.app.S");
            assert_eq!(c.exported, Exported::Explicit(true), "{v:?}");
            assert!(c.differs_by_config, "{v:?}");
        }
        // The same for the network security config: the list can't be
        // complete.
        let el = root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            TestVal::Raw {
                kind: 0x07,
                data: 0x7f02_0000,
            },
        ));
        let m = with_table(&el, &t);
        assert!(!m.app.nsc_complete);
        assert!(has_note(&m, NOTE_NSC_INCOMPLETE));
    }

    #[test]
    fn uses_permission_max_sdk_takes_the_highest_or_none() {
        let el = |v: TestVal| {
            root().child(
                TestEl::new("uses-permission")
                    .android("name", attrs::NAME, s("android.permission.CAMERA"))
                    .android("maxSdkVersion", attrs::MAX_SDK, v),
            )
        };
        let r = TestVal::Ref(0x7f02_0000);
        // Only in values-v23: below 23 the device keeps the reference, not
        // an integer, so Integer.MAX_VALUE: requested everywhere.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![None]), (23, vec![Some((0x10, 10))])],
        ))
        .unwrap();
        let m = with_table(&el(r.clone()), &t);
        assert_eq!(m.uses_permissions[0].max_sdk, None);
        assert!(has_note(
            &m,
            "maxSdkVersion differs by device configuration"
        ));
        // 10 by default, 30 in v23: the highest.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x10, 10))]), (23, vec![Some((0x10, 30))])],
        ))
        .unwrap();
        let m = with_table(&el(r.clone()), &t);
        assert_eq!(m.uses_permissions[0].max_sdk, Some(30));
        // A string isn't an integer type: no limit. A literal: kept, quiet.
        assert_eq!(manifest(el(s("10"))).uses_permissions[0].max_sdk, None);
        let m = manifest(el(TestVal::Int(28)));
        assert_eq!(m.uses_permissions[0].max_sdk, Some(28));
        assert!(m.notes.is_empty(), "{:?}", m.notes);
        // No table: unknown, no limit.
        assert_eq!(manifest(el(r)).uses_permissions[0].max_sdk, None);
    }

    #[test]
    fn duplicate_uses_permission_merges_to_the_exposed_max_sdk() {
        // The device skips a copy whose maxSdkVersion is below its SDK and
        // requests the next one.
        let up = |max: Option<i32>| {
            let e = TestEl::new("uses-permission").android(
                "name",
                attrs::NAME,
                s("android.permission.CAMERA"),
            );
            match max {
                Some(n) => e.android("maxSdkVersion", attrs::MAX_SDK, TestVal::Int(n)),
                None => e,
            }
        };
        let m = manifest(root().child(up(Some(1))).child(up(None)));
        assert_eq!(m.uses_permissions.len(), 1);
        assert_eq!(m.uses_permissions[0].max_sdk, None);
        let m = manifest(root().child(up(Some(1))).child(up(Some(20))));
        assert_eq!(m.uses_permissions[0].max_sdk, Some(20));
    }

    #[test]
    fn cleartext_default_uses_the_target_known_at_application() {
        // Unset with targetSdk 30 before <application>: not allowed.
        let m = manifest(
            root()
                .child(sdk(Some(21), Some(30)))
                .child(TestEl::new("application")),
        );
        assert_eq!(m.app.uses_cleartext, None);
        assert!(!m.app.cleartext_allowed);
        // <uses-sdk> after <application>: targetSdk 0 when it is parsed.
        let m = manifest(
            root()
                .child(TestEl::new("application"))
                .child(sdk(Some(21), Some(30))),
        );
        assert!(m.app.cleartext_allowed);
        // False by default, @null in v23: the targetSdk default on v23.
        let t = parse_arsc(&config_table(
            0x02,
            &[(0, vec![Some((0x12, 0))]), (23, vec![Some((0x01, 0))])],
        ))
        .unwrap();
        for (target, allowed) in [(30, false), (27, true)] {
            let el = root().child(sdk(Some(21), Some(target))).child(
                TestEl::new("application").android(
                    "usesCleartextTraffic",
                    attrs::USES_CLEARTEXT,
                    TestVal::Ref(0x7f02_0000),
                ),
            );
            let m = with_table(&el, &t);
            assert_eq!(m.app.uses_cleartext, None, "{target}");
            assert_eq!(m.app.cleartext_allowed, allowed, "{target}");
        }
        // Written true: allowed whatever the target.
        let el = root()
            .child(sdk(Some(21), Some(30)))
            .child(TestEl::new("application").android(
                "usesCleartextTraffic",
                attrs::USES_CLEARTEXT,
                TestVal::Bool(true),
            ));
        let m = manifest(el);
        assert_eq!(m.app.uses_cleartext, Some(true));
        assert!(m.app.cleartext_allowed);
    }

    #[test]
    fn nsc_list_is_complete_or_says_it_is_not() {
        let nsc_el = root().child(TestEl::new("application").android(
            "networkSecurityConfig",
            attrs::NETWORK_SECURITY_CONFIG,
            TestVal::Ref(0x7f05_0000),
        ));
        let files =
            |n: usize| -> Vec<String> { (0..n).map(|i| format!("res/xml/c{i}.xml")).collect() };
        let table = |names: &[String]| {
            let configs: Vec<(u16, Vec<Option<&str>>)> = names
                .iter()
                .enumerate()
                .map(|(i, n)| (i as u16, vec![Some(n.as_str())]))
                .collect();
            parse_arsc(&string_table(0x05, &configs)).unwrap()
        };
        // 17 files: every one listed, complete.
        let names = files(17);
        let m = with_table(&nsc_el, &table(&names));
        assert_eq!(m.app.nsc_candidates.len(), 17);
        assert!(m.app.nsc_complete);
        assert!(!has_note(&m, NOTE_NSC_INCOMPLETE));
        // Past MAX_ENTRY_VALUES: incomplete, and noted.
        let m = with_table(&nsc_el, &table(&files(70)));
        assert!(!m.app.nsc_complete);
        assert!(m.app.nsc_differs_by_config);
        assert!(has_note(&m, NOTE_NSC_INCOMPLETE));
        // No default configuration: a device may not find the entry.
        let t = parse_arsc(&string_table(
            0x05,
            &[(0, vec![None]), (240, vec![Some("res/xml/open.xml")])],
        ))
        .unwrap();
        let m = with_table(&nsc_el, &t);
        assert!(!m.app.nsc_complete);
        assert!(
            m.app
                .nsc_candidates
                .contains(&Some("res/xml/open.xml".to_string()))
        );
        // No table: incomplete. No attribute: complete, the platform
        // defaults.
        assert!(!manifest(nsc_el).app.nsc_complete);
        let m = manifest(root().child(TestEl::new("application")));
        assert!(m.app.nsc_complete);
        assert_eq!(m.app.nsc_candidates, vec![None]);
    }

    #[test]
    fn worst_case_reference_graph_is_bounded() {
        // 256 entries in 64 configurations. In configuration k > 0 entry j
        // refers to entry (7j + k + 1) mod 256; the default holds the
        // integer j. Every chain branches 63 ways at each of its 21
        // lookups, and 2 000 services read three attributes from it.
        const N: u32 = 256;
        let configs: Vec<crate::arsc::tests::SdkConfig> = (0..64u16)
            .map(|k| {
                let entries = (0..N)
                    .map(|j| {
                        Some(if k == 0 {
                            (0x10, j)
                        } else {
                            (0x01, 0x7f02_0000 | ((7 * j + u32::from(k) + 1) % N))
                        })
                    })
                    .collect();
                (k, entries)
            })
            .collect();
        let t = parse_arsc(&config_table(0x02, &configs)).unwrap();
        let mut application = TestEl::new("application");
        for i in 0..2_000u32 {
            let r = TestVal::Ref(0x7f02_0000 | (i % N));
            application = application.child(
                named("service", &format!(".S{i}"))
                    .android("permission", attrs::PERMISSION, r.clone())
                    .android("enabled", attrs::ENABLED, r.clone())
                    .android("exported", attrs::EXPORTED, r),
            );
        }
        let el = root().child(application);
        let start = std::time::Instant::now();
        let m = with_table(&el, &t);
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(5), "{took:?}");
        assert_eq!(m.components.len(), 2_000);
        for c in &m.components {
            assert!(c.exported.is_exported(), "{}", c.name);
            assert_eq!(c.permission, None, "{}", c.name);
        }
        assert!(has_note(&m, "Too many resource references"));
    }

    // ---- re-review 4 repros ----
    #[test]
    fn rr4_empty_permission_is_no_permission() {
        // ParsedActivityImpl.setPermission: "Empty string must be converted
        // to null". The own "" is non-null, so the app's permission isn't
        // inherited either: the device enforces nothing. Providers: a ""
        // readPermission is non-null, so no fallback; setReadPermission
        // then stores null.
        let el = root().child(
            TestEl::new("application")
                .android("permission", attrs::PERMISSION, s("com.example.APP"))
                .child(with(
                    with(named("activity", ".A"), exported(true)),
                    ("permission", attrs::PERMISSION, s("")),
                ))
                .child(with(
                    with(named("provider", ".P"), exported(true)),
                    ("readPermission", attrs::READ_PERMISSION, s("")),
                )),
        );
        let m = manifest(el);
        let a = component(&m, "com.example.app.A");
        let p = component(&m, "com.example.app.P");
        eprintln!(
            "A.permission={:?} P.read={:?} notes={:?}",
            a.permission, p.read_permission, m.notes
        );
        assert_eq!(a.permission, None, "device: no permission");
        assert_eq!(p.read_permission, None, "device: no read permission");
    }

    #[test]
    fn rr4_components_past_the_cap_vanish_without_a_note() {
        let mut services: Vec<XmlElement> = (0..MAX_COMPONENTS)
            .map(|i| xel("service", name_attr(format!(".S{i}")), vec![]))
            .collect();
        services.push(xel("activity", name_attr(".Hidden".into()), vec![]));
        let package = vec![XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some(PKG.into()),
            value: AttrValue::Str(PKG.into()),
        }];
        let m = manifest_from_xml(
            &xel(
                "manifest",
                package,
                vec![xel("application", vec![], services)],
            ),
            None,
        )
        .unwrap();
        let hidden = m.components.iter().any(|c| c.name.ends_with(".Hidden"));
        eprintln!("hidden shown={hidden} notes={:?}", m.notes);
        assert!(hidden || !m.notes.is_empty(), "dropped with no note");
    }

    #[test]
    fn rr4_global_notes_crowd_out_the_application_cap_note() {
        // 100 flag-gated <uses-sdk> (distinct flags) fill global_notes; then
        // the "More than 8 <application>" note can't be added and the ninth
        // flag-gated <application> is skipped silently.
        let mut el = root();
        for i in 0..MAX_NOTES {
            el = el.child(flagged(sdk(Some(21), Some(34)), &format!("f.u{i}")));
        }
        for i in 0..9 {
            let mut a = flagged(app(vec![]), &format!("f.a{i}"));
            if i == 8 {
                a = a.child(with(named("activity", ".Hidden"), exported(true)));
            }
            el = el.child(a);
        }
        let m = manifest(el);
        let hidden = m.components.iter().any(|c| c.name.ends_with(".Hidden"));
        let noted = m.notes.iter().any(|n| n.contains("More than"));
        eprintln!(
            "hidden shown={hidden} cap noted={noted} notes={}",
            m.notes.len()
        );
        assert!(hidden || noted, "ninth application dropped with no note");
    }

    #[test]
    fn rr4_spec_flags_of_a_second_same_id_package_are_ignored() {
        // Two 0x7f package chunks. Package 1: spec flags 0, default
        // "com.example.PERM". Package 2: spec flags 0x400 (orientation),
        // v23 "com.example.PERM". AssetManager2 groups both;
        // FindEntryInternal ORs type_flags over every package of the group
        // (AssetManager2.cpp:944-948), so STYLE_CHANGING_CONFIGURATIONS is
        // 0x400 on every device: getNonConfigurationString gives null.
        let t = parse_arsc(&crate::arsc::tests::two_package_table(
            0x02,
            &["com.example.PERM"],
            &[
                (0, vec![(0, vec![Some((0x03, 0))])]),
                (0x0400, vec![(23, vec![Some((0x03, 0))])]),
            ],
        ))
        .unwrap();
        let el = root().child(app(vec![with(
            with(named("activity", ".A"), exported(true)),
            ("permission", attrs::PERMISSION, TestVal::Ref(0x7f02_0000)),
        )]));
        let m = manifest_from_xml(&parse_axml(&axml(&el)).unwrap(), Some(&t)).unwrap();
        let a = component(&m, "com.example.app.A");
        eprintln!(
            "permission={:?} differs={} notes={:?}",
            a.permission, a.differs_by_config, m.notes
        );
        assert_eq!(a.permission, None, "device: no permission");
    }

    // ---- fix round 5 ----

    fn package_attr() -> Vec<XmlAttr> {
        vec![XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some(PKG.into()),
            value: AttrValue::Str(PKG.into()),
        }]
    }

    /// A manifest of `children` under `<manifest>`, built without the
    /// binary writer (fast for big lists).
    fn big(children: Vec<XmlElement>) -> Manifest {
        manifest_from_xml(&xel("manifest", package_attr(), children), None).unwrap()
    }

    #[test]
    fn every_list_cap_is_noted_and_marks_the_manifest_incomplete() {
        let services = |n: usize| -> Vec<XmlElement> {
            (0..n)
                .map(|i| xel("service", name_attr(format!(".S{i}")), vec![]))
                .collect()
        };
        let named_list = |tag: &str, n: usize| -> Vec<XmlElement> {
            (0..n)
                .map(|i| xel(tag, name_attr(format!("com.example.P{i}")), vec![]))
                .collect()
        };
        type Build = Box<dyn Fn(usize) -> Vec<XmlElement>>;
        let cases: Vec<(&str, Build, usize)> = vec![
            (
                "Not every component was checked (more than 10 000)",
                Box::new(move |n| vec![xel("application", vec![], services(n))]),
                MAX_COMPONENTS,
            ),
            (
                "Not every requested permission was checked (more than 2 000)",
                Box::new(move |n| named_list("uses-permission", n)),
                MAX_USES_PERMISSIONS,
            ),
            (
                "Not every defined permission was checked (more than 500)",
                Box::new(move |n| named_list("permission", n)),
                MAX_DEFINED_PERMISSIONS,
            ),
            (
                "Not every intent-filter was counted (a component has more than 64)",
                Box::new(|n| {
                    let filters = (0..n)
                        .map(|_| {
                            xel(
                                "intent-filter",
                                vec![],
                                vec![xel("action", name_attr("a.B".into()), vec![])],
                            )
                        })
                        .collect();
                    let svc = xel("service", name_attr(".S".into()), filters);
                    vec![xel("application", vec![], vec![svc])]
                }),
                MAX_INTENT_FILTERS as usize,
            ),
            (
                "Not every intent-filter action is listed (a component has more than 16)",
                Box::new(|n| {
                    let actions = (0..n)
                        .map(|i| xel("action", name_attr(format!("a.B{i}")), vec![]))
                        .collect();
                    let filter = xel("intent-filter", vec![], actions);
                    let svc = xel("service", name_attr(".S".into()), vec![filter]);
                    vec![xel("application", vec![], vec![svc])]
                }),
                MAX_ACTIONS,
            ),
            (
                "Not every intent-filter is listed (a component has more than 16)",
                Box::new(|n| {
                    let filters = (0..n)
                        .map(|i| {
                            let action = xel("action", name_attr(format!("a.B{i}")), vec![]);
                            xel("intent-filter", vec![], vec![action])
                        })
                        .collect();
                    let svc = xel("service", name_attr(".S".into()), filters);
                    vec![xel("application", vec![], vec![svc])]
                }),
                MAX_FILTERS_KEPT,
            ),
            (
                "Not every intent-filter category is listed (a filter has more than 16)",
                Box::new(|n| {
                    let categories = (0..n)
                        .map(|i| xel("category", name_attr(format!("c.C{i}")), vec![]))
                        .collect();
                    let filter = xel("intent-filter", vec![], categories);
                    let svc = xel("service", name_attr(".S".into()), vec![filter]);
                    vec![xel("application", vec![], vec![svc])]
                }),
                MAX_FILTER_CATEGORIES,
            ),
            (
                "Not every intent-filter data element is listed (a filter has more than 32)",
                Box::new(|n| {
                    let data = (0..n)
                        .map(|i| {
                            let scheme = format!("s{i}");
                            let a = XmlAttr {
                                name: "android:scheme".into(),
                                namespace: Some(ANDROID_NS.into()),
                                res_id: Some(attrs::SCHEME),
                                raw: Some(scheme.clone()),
                                value: AttrValue::Str(scheme),
                            };
                            xel("data", vec![a], vec![])
                        })
                        .collect();
                    let filter = xel("intent-filter", vec![], data);
                    let svc = xel("service", name_attr(".S".into()), vec![filter]);
                    vec![xel("application", vec![], vec![svc])]
                }),
                MAX_FILTER_DATA,
            ),
        ];
        for (note, build, cap) in &cases {
            let at = big(build(*cap));
            if *cap == MAX_INTENT_FILTERS as usize {
                // 64 filters are counted, but only 16 are kept: that cap
                // (not the counting one) makes the manifest incomplete.
                assert!(!at.complete);
                assert!(has_note(&at, "Not every intent-filter is listed"));
            } else {
                assert!(at.complete, "{note}: {:?}", at.notes);
            }
            assert!(!has_note(&at, note), "{note}");
            let past = big(build(cap + 1));
            assert!(!past.complete, "{note}");
            assert!(has_note(&past, note), "{note}: {:?}", past.notes);
        }
        // The flag-gated <application> cap.
        let mut el = root();
        for i in 0..=MAX_APPLICATIONS {
            el = el.child(flagged(app(vec![]), &format!("f.a{i}")));
        }
        let m = manifest(el);
        assert!(!m.complete);
        assert!(has_note(
            &m,
            "<application> elements depend on feature flags"
        ));
        assert!(manifest(root().child(app(vec![]))).complete);
    }

    #[test]
    fn element_notes_are_cut_with_a_count_and_kept_notes_stay_first() {
        // 150 flag-gated services: one element note each. A flag-gated
        // <uses-sdk> adds a kept note.
        let mut application = TestEl::new("application");
        for i in 0..150 {
            application = application.child(flagged(named("service", &format!(".S{i}")), "f.s"));
        }
        let m = manifest(
            root()
                .child(flagged(sdk(Some(21), Some(30)), "f.u"))
                .child(application),
        );
        assert!(m.notes[0].starts_with("targetSdk depends on feature flags"));
        assert_eq!(m.notes.last().map(String::as_str), Some("… 51 more notes"));
        // The kept note, MAX_NOTES element notes, the count.
        assert_eq!(m.notes.len(), 1 + MAX_NOTES + 1, "{:?}", m.notes);
        // A cut is not an incomplete check.
        assert!(m.complete);
    }

    #[test]
    fn empty_permission_is_no_permission_and_stops_the_fallback() {
        // Service "" under an application permission: none, not inherited.
        // An application permission "": an activity inherits none.
        // Provider permission "": read and write stop there, then none.
        let el = root().child(with(
            app(vec![
                with(
                    with(named("service", ".S"), exported(true)),
                    ("permission", attrs::PERMISSION, s("")),
                ),
                with(
                    with(named("provider", ".P"), exported(true)),
                    ("permission", attrs::PERMISSION, s("")),
                ),
            ]),
            ("permission", attrs::PERMISSION, s("com.example.APP")),
        ));
        let m = manifest(el);
        assert_eq!(component(&m, "com.example.app.S").permission, None);
        let p = component(&m, "com.example.app.P");
        assert_eq!(p.read_permission, None);
        assert_eq!(p.write_permission, None);
        let el = root().child(with(
            app(vec![with(named("activity", ".A"), exported(true))]),
            ("permission", attrs::PERMISSION, s("")),
        ));
        assert_eq!(
            component(&manifest(el), "com.example.app.A").permission,
            None
        );
        // "" from a resource, on every configuration.
        let t = parse_arsc(&string_table(0x02, &[(0, vec![Some("")])])).unwrap();
        let el = root().child(with(
            app(vec![with(
                with(named("activity", ".A"), exported(true)),
                ("permission", attrs::PERMISSION, TestVal::Ref(0x7f02_0000)),
            )]),
            ("permission", attrs::PERMISSION, s("com.example.APP")),
        ));
        let m = with_table(&el, &t);
        assert_eq!(component(&m, "com.example.app.A").permission, None);
    }

    #[test]
    fn a_second_package_with_the_same_id_is_read_and_noted() {
        // Both packages say false; the second package's v23 true is read
        // too, and the table is noted as incomplete.
        let t = parse_arsc(&crate::arsc::tests::two_package_table(
            0x02,
            &[],
            &[
                (0, vec![(0, vec![Some((0x12, 0))])]),
                (0, vec![(23, vec![Some((0x12, u32::MAX))])]),
            ],
        ))
        .unwrap();
        let el = root().child(app(vec![with(
            named("service", ".S"),
            ("exported", attrs::EXPORTED, TestVal::Ref(0x7f02_0000)),
        )]));
        let m = with_table(&el, &t);
        let c = component(&m, "com.example.app.S");
        assert_eq!(c.exported, Exported::Explicit(true));
        assert!(c.differs_by_config);
        assert!(!m.complete);
        assert!(has_note(&m, "more than one package with id 0x7f"));
        // One package: complete, no note.
        let t = parse_arsc(&config_table(0x02, &[(0, vec![Some((0x12, 0))])])).unwrap();
        let m = with_table(&el, &t);
        assert!(m.complete);
        assert!(!has_note(&m, "more than one package"));
    }

    #[test]
    fn tied_weakest_protection_keeps_every_flag() {
        // signature|privileged by default, signature|development in v23:
        // both grant routes stay.
        let t = parse_arsc(&config_table(
            0x02,
            &[
                (0, vec![Some((0x11, 0x12))]),
                (23, vec![Some((0x11, 0x22))]),
            ],
        ))
        .unwrap();
        let el = root().child(named("permission", "com.example.app.P").android(
            "protectionLevel",
            attrs::PROTECTION_LEVEL,
            TestVal::Ref(0x7f02_0000),
        ));
        let m = with_table(&el, &t);
        let p = m.defined_permissions[0].protection;
        assert_eq!(p.base, ProtectionBase::Signature);
        assert_eq!(p.flags, 0x30);
    }

    // ---- intent-filter data and categories (M6 T1) ----

    const VIEW: &str = "android.intent.action.VIEW";
    const DEFAULT: &str = "android.intent.category.DEFAULT";
    const BROWSABLE: &str = "android.intent.category.BROWSABLE";

    /// A `<data>` element with framework attributes (name, id, value).
    fn data(attrs_v: &[(&str, u32, TestVal)]) -> TestEl {
        attrs_v.iter().fold(TestEl::new("data"), |d, (n, id, v)| {
            d.android(n, *id, v.clone())
        })
    }

    fn scheme(v: &str) -> (&'static str, u32, TestVal) {
        ("scheme", attrs::SCHEME, s(v))
    }

    fn host(v: &str) -> (&'static str, u32, TestVal) {
        ("host", attrs::HOST, s(v))
    }

    fn category(name: &str) -> TestEl {
        named("category", name)
    }

    fn spec(
        scheme: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
        path: Option<(PathKind, &str)>,
    ) -> DataSpec {
        DataSpec {
            scheme: scheme.map(str::to_string),
            host: host.map(str::to_string),
            port: port.map(str::to_string),
            path: path.map(|(kind, v)| PathSpec {
                kind,
                value: v.to_string(),
            }),
            mime_type: None,
        }
    }

    fn info(actions: &[&str], categories: &[&str], data: Vec<DataSpec>) -> IntentFilterInfo {
        IntentFilterInfo {
            actions: actions.iter().map(|a| a.to_string()).collect(),
            categories: categories.iter().map(|c| c.to_string()).collect(),
            data,
            complete: true,
            auto_verify: false,
        }
    }

    #[test]
    fn auto_verify_is_read_per_filter() {
        let verified = with(
            filter(&[VIEW]).child(category(BROWSABLE)),
            ("autoVerify", attrs::AUTO_VERIFY, TestVal::Bool(true)),
        )
        .child(data(&[scheme("https"), host("a.example")]));
        let off = with(
            filter(&[VIEW]).child(category(BROWSABLE)),
            ("autoVerify", attrs::AUTO_VERIFY, TestVal::Bool(false)),
        )
        .child(data(&[scheme("https"), host("b.example")]));
        let absent = filter(&[VIEW])
            .child(category(BROWSABLE))
            .child(data(&[scheme("https"), host("c.example")]));
        let m = manifest(root().child(app(vec![with(
            named("activity", ".L"),
            exported(true),
        )
        .child(verified)
        .child(off)
        .child(absent)])));
        let c = component(&m, "com.example.app.L");
        let got: Vec<bool> = c.filters.iter().map(|f| f.auto_verify).collect();
        assert_eq!(got, vec![true, false, false]);
    }

    #[test]
    fn deep_link_filter_reads_scheme_host_prefix() {
        // Allsafe's DeepLinkTask (A-5).
        let deep = filter(&[VIEW])
            .child(category(DEFAULT))
            .child(category(BROWSABLE))
            .child(data(&[
                scheme("allsafe"),
                host("infosecadventures"),
                ("pathPrefix", attrs::PATH_PREFIX, s("/congrats")),
            ]));
        let bare = filter(&[VIEW])
            .child(category(DEFAULT))
            .child(category(BROWSABLE))
            .child(data(&[scheme("https")]));
        let el = root().child(sdk(Some(23), Some(30))).child(app(vec![
            with(
                named("activity", ".challenges.DeepLinkTask"),
                exported(true),
            )
            .child(deep)
            .child(bare),
        ]));
        let m = manifest(el);
        let c = component(&m, "com.example.app.challenges.DeepLinkTask");
        assert_eq!(c.filters.len(), 2);
        let f = &c.filters[0];
        assert_eq!(f.actions, vec![VIEW.to_string()]);
        assert_eq!(
            f.categories,
            vec![DEFAULT.to_string(), BROWSABLE.to_string()]
        );
        assert_eq!(
            f.data,
            vec![spec(
                Some("allsafe"),
                Some("infosecadventures"),
                None,
                Some((PathKind::Prefix, "/congrats"))
            )]
        );
        assert!(f.complete);
        assert_eq!(
            link_examples(f),
            vec!["allsafe://infosecadventures/congrats".to_string()]
        );
        let f = &c.filters[1];
        assert_eq!(f.data, vec![spec(Some("https"), None, None, None)]);
        assert_eq!(link_examples(f), vec!["https:".to_string()]);
        assert!(m.complete);
    }

    #[test]
    fn categories_are_kept_per_filter() {
        let el = root().child(app(vec![
            named("receiver", ".R")
                .child(
                    filter(&["a.ONE"])
                        .child(category("c.A"))
                        .child(category("c.A")),
                )
                .child(filter(&["a.TWO", "a.ONE"]).child(category("c.B"))),
        ]));
        let m = manifest(el);
        let c = component(&m, "com.example.app.R");
        assert_eq!(
            c.filters,
            vec![
                info(&["a.ONE"], &["c.A"], vec![]),
                info(&["a.TWO", "a.ONE"], &["c.B"], vec![]),
            ]
        );
        // The component's action union is unchanged.
        assert_eq!(c.actions, vec!["a.ONE".to_string(), "a.TWO".to_string()]);
        // A filter without actions is still dropped from an activity.
        let el = root().child(app(vec![
            named("activity", ".A").child(TestEl::new("intent-filter").child(category("c.A"))),
        ]));
        let m = manifest(el);
        let c = component(&m, "com.example.app.A");
        assert!(c.filters.is_empty());
        assert_eq!(c.intent_filters, 0);
        // Categories are capped per filter, noted, and the filter and the
        // manifest are incomplete.
        let mut busy = filter(&["a.X"]);
        for i in 0..MAX_FILTER_CATEGORIES + 4 {
            busy = busy.child(category(&format!("c.C{i}")));
        }
        let m = manifest(root().child(app(vec![named("service", ".S").child(busy)])));
        let f = &component(&m, "com.example.app.S").filters[0];
        assert_eq!(f.categories.len(), MAX_FILTER_CATEGORIES);
        assert!(!f.complete);
        assert!(!m.complete);
        assert!(has_note(&m, "Not every intent-filter category is listed"));
    }

    #[test]
    fn browsable_view_detected() {
        assert!(info(&[VIEW], &[DEFAULT, BROWSABLE], vec![]).is_browsable_view());
        assert!(!info(&[VIEW], &[DEFAULT], vec![]).is_browsable_view());
        assert!(!info(&["a.SEND"], &[BROWSABLE], vec![]).is_browsable_view());
        let el = root().child(app(vec![
            with(named("activity", ".L"), exported(true)).child(
                filter(&["a.OTHER", VIEW])
                    .child(category(BROWSABLE))
                    .child(data(&[scheme("x")])),
            ),
        ]));
        let m = manifest(el);
        assert!(component(&m, "com.example.app.L").filters[0].is_browsable_view());
    }

    #[test]
    fn cross_product_of_schemes_and_hosts() {
        // Android adds every <data>'s values to the filter's lists:
        // schemes × authorities × paths.
        let f = filter(&[VIEW])
            .child(data(&[scheme("http")]))
            .child(data(&[scheme("https")]))
            .child(data(&[host("a.com")]))
            .child(data(&[host("b.com"), ("port", attrs::PORT, s("8080"))]))
            // A wildcard host is a pattern, not an example.
            .child(data(&[host("*.c.com")]))
            // A port without a host is ignored, as Android does.
            .child(data(&[("port", attrs::PORT, s("1"))]))
            .child(data(&[("path", attrs::PATH, s("/x"))]));
        let m = manifest(root().child(app(vec![named("activity", ".D").child(f)])));
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(
            f.data[3],
            spec(None, Some("b.com"), Some("8080"), None),
            "{:?}",
            f.data
        );
        assert!(!f.data.iter().any(|d| d.port.as_deref() == Some("1")));
        assert_eq!(
            link_examples(f),
            vec![
                "http://a.com/x".to_string(),
                "http://b.com:8080/x".to_string(),
                "https://a.com/x".to_string(),
                "https://b.com:8080/x".to_string(),
            ]
        );
        // Capped at MAX_LINK_EXAMPLES, without duplicates.
        let mut d = Vec::new();
        for i in 0..6 {
            d.push(spec(Some(&format!("s{i}")), None, None, None));
            d.push(spec(None, Some(&format!("h{i}.com")), None, None));
            d.push(spec(Some("s0"), None, None, None));
        }
        let ex = link_examples(&info(&[VIEW], &[], d));
        assert_eq!(ex.len(), MAX_LINK_EXAMPLES);
        let unique: HashSet<&String> = ex.iter().collect();
        assert_eq!(unique.len(), ex.len());
        // No scheme: nothing to open.
        let no_scheme = info(&[VIEW], &[], vec![spec(None, Some("h"), None, None)]);
        assert!(link_examples(&no_scheme).is_empty());
    }

    #[test]
    fn pattern_paths_are_not_examples() {
        let patterns = data(&[
            scheme("s"),
            host("h"),
            ("pathPattern", attrs::PATH_PATTERN, s("/a.*")),
            ("pathSuffix", attrs::PATH_SUFFIX, s(".pdf")),
            (
                "pathAdvancedPattern",
                attrs::PATH_ADVANCED_PATTERN,
                s("/[a-z]+"),
            ),
        ]);
        let m = manifest(root().child(app(vec![
            named("activity", ".P").child(filter(&[VIEW]).child(patterns.clone())),
            named("activity", ".Q").child(filter(&[VIEW]).child(patterns).child(data(&[(
                "path",
                attrs::PATH,
                s("/exact"),
            )]))),
        ])));
        let f = &component(&m, "com.example.app.P").filters[0];
        // One spec per path attribute, in Android's order.
        let kinds: Vec<(PathKind, &str)> = f
            .data
            .iter()
            .filter_map(|d| d.path.as_ref().map(|p| (p.kind, p.value.as_str())))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (PathKind::Pattern, "/a.*"),
                (PathKind::AdvancedPattern, "/[a-z]+"),
                (PathKind::Suffix, ".pdf"),
            ]
        );
        assert!(f.data.iter().all(|d| d.scheme.as_deref() == Some("s")));
        assert!(link_examples(f).is_empty());
        let f = &component(&m, "com.example.app.Q").filters[0];
        assert_eq!(link_examples(f), vec!["s://h/exact".to_string()]);
    }

    #[test]
    fn data_value_that_changes_by_config_is_absent() {
        let el = root().child(app(vec![named("activity", ".D").child(
            filter(&[VIEW]).child(data(&[
                scheme("app"),
                ("host", attrs::HOST, TestVal::Ref(0x7f02_0000)),
            ])),
        )]));
        let x = parse_axml(&axml(&el)).unwrap();
        // Configuration bits on the entry: getNonConfigurationString gives
        // null. Left out, the filter incomplete, noted.
        let one = [(0, vec![Some((0x03, 0))])];
        let t = parse_arsc(&config_table_flags(0x02, &["h.example"], &one, 0x0004)).unwrap();
        let m = manifest_from_xml(&x, Some(&t)).unwrap();
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(f.data, vec![spec(Some("app"), None, None, None)]);
        assert!(!f.complete);
        assert!(has_note(
            &m,
            "<activity com.example.app.D>: <data> android:host"
        ));
        // Configurations that disagree: the same.
        let two = [(0, vec![Some((0x03, 0))]), (23, vec![Some((0x03, 1))])];
        let t = parse_arsc(&config_table_flags(
            0x02,
            &["h.example", "g.example"],
            &two,
            0,
        ))
        .unwrap();
        let m = manifest_from_xml(&x, Some(&t)).unwrap();
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(f.data, vec![spec(Some("app"), None, None, None)]);
        assert!(!f.complete);
        // One value everywhere, no configuration bits: read.
        let t = parse_arsc(&config_table_flags(0x02, &["h.example"], &one, 0)).unwrap();
        let m = manifest_from_xml(&x, Some(&t)).unwrap();
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(
            f.data,
            vec![spec(Some("app"), Some("h.example"), None, None)]
        );
        assert!(f.complete);
        assert_eq!(link_examples(f), vec!["app://h.example".to_string()]);
        // No resources.arsc: the reference can't be read.
        let m = manifest_from_xml(&x, None).unwrap();
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(f.data, vec![spec(Some("app"), None, None, None)]);
        assert!(!f.complete);
    }

    #[test]
    fn obfuscated_data_names_read_by_id() {
        // A service keeps a filter without actions (action names are read
        // by name, and every name is empty here).
        let mut decoy = TestEl::new("data").android("scheme", attrs::SCHEME, s("obf"));
        decoy
            .attrs
            .push(TestAttr::new("scheme", true, Some(attrs::HOST), s("h.obf")));
        let el = root().child(app(vec![
            named("service", ".S").child(
                TestEl::new("intent-filter")
                    .child(category(BROWSABLE))
                    .child(decoy)
                    .child(data(&[("mimeType", attrs::MIME_TYPE, s("text/plain"))])),
            ),
        ]));
        let bytes = axml_with(
            &el,
            Opts {
                empty_names: true,
                ..Opts::default()
            },
        );
        let m = manifest_from_xml(&parse_axml(&bytes).unwrap(), None).unwrap();
        let c = component(&m, "com.example.app.S");
        let f = &c.filters[0];
        // Categories are read by name, like actions: none here.
        assert!(f.categories.is_empty());
        assert_eq!(f.data[0], spec(Some("obf"), Some("h.obf"), None, None));
        assert_eq!(f.data[1].mime_type.as_deref(), Some("text/plain"));
        // A name without a resource id isn't the attribute.
        let mut fake = TestEl::new("data");
        fake.attrs
            .push(TestAttr::new("scheme", true, None, s("fake")));
        let m = manifest(root().child(app(vec![
            named("service", ".T").child(TestEl::new("intent-filter").child(fake)),
        ])));
        assert!(
            component(&m, "com.example.app.T").filters[0]
                .data
                .is_empty()
        );
        assert!(has_note(&m, "android:scheme has no resource id"));
    }

    #[test]
    fn data_text_is_bounded_across_the_manifest() {
        // One long resource string referenced by many <data> hosts costs
        // the XML four bytes each; the kept copies are bounded.
        let long = "h".repeat(30_000);
        let one = [(0, vec![Some((0x03, 0))])];
        let t = parse_arsc(&config_table_flags(0x02, &[long.as_str()], &one, 0)).unwrap();
        let data_el = |i: usize| {
            let scheme = format!("s{i}");
            let a = |id: u32, name: &str, raw: Option<String>, value: AttrValue| XmlAttr {
                name: format!("android:{name}"),
                namespace: Some(ANDROID_NS.into()),
                res_id: Some(id),
                raw,
                value,
            };
            xel(
                "data",
                vec![
                    a(
                        attrs::SCHEME,
                        "scheme",
                        Some(scheme.clone()),
                        AttrValue::Str(scheme),
                    ),
                    a(attrs::HOST, "host", None, AttrValue::Ref(0x7f02_0000)),
                ],
                vec![],
            )
        };
        let services = (0..40)
            .map(|i| {
                let filter = xel("intent-filter", vec![], (0..16).map(data_el).collect());
                xel("service", name_attr(format!(".S{i}")), vec![filter])
            })
            .collect();
        let root = xel(
            "manifest",
            package_attr(),
            vec![xel("application", vec![], services)],
        );
        let m = manifest_from_xml(&root, Some(&t)).unwrap();
        let kept: usize = m
            .components
            .iter()
            .flat_map(|c| &c.filters)
            .flat_map(|f| &f.data)
            .map(|d| d.host.as_ref().map_or(0, String::len))
            .sum();
        assert!(kept > 0 && kept <= MAX_FILTER_TEXT, "{kept}");
        assert!(!m.complete);
        assert!(has_note(&m, "too much intent-filter data text"));
        let last = m.components.last().unwrap();
        assert!(!last.filters[0].complete);
    }

    #[test]
    fn filters_over_16_noted_incomplete() {
        let mut busy = named("activity", ".Busy");
        for i in 0..MAX_FILTERS_KEPT + 4 {
            busy = busy.child(filter(&[&format!("a{i}")]));
        }
        let m = manifest(root().child(app(vec![busy])));
        let c = component(&m, "com.example.app.Busy");
        assert_eq!(c.filters.len(), MAX_FILTERS_KEPT);
        assert_eq!(c.intent_filters as usize, MAX_FILTERS_KEPT + 4);
        assert_eq!(c.actions.len(), MAX_ACTIONS);
        assert!(!m.complete);
        assert!(has_note(&m, "Not every intent-filter is listed"));
    }

    #[test]
    fn data_over_32_noted_incomplete() {
        let mut f = filter(&[VIEW]);
        for i in 0..MAX_FILTER_DATA + 8 {
            f = f.child(data(&[scheme(&format!("s{i}"))]));
        }
        let m = manifest(root().child(app(vec![named("activity", ".D").child(f)])));
        let f = &component(&m, "com.example.app.D").filters[0];
        assert_eq!(f.data.len(), MAX_FILTER_DATA);
        assert!(!f.complete);
        assert!(!m.complete);
        assert!(has_note(
            &m,
            "Not every intent-filter data element is listed"
        ));
        assert!(link_examples(f).len() <= MAX_LINK_EXAMPLES);
    }

    // ---- fix round 1 ----

    /// An `android:<name>` attribute with resource id `id` and value `v`.
    fn ref_attr(id: u32, name: &str, v: AttrValue) -> XmlAttr {
        XmlAttr {
            name: format!("android:{name}"),
            namespace: Some(ANDROID_NS.into()),
            res_id: Some(id),
            raw: None,
            value: v,
        }
    }

    #[test]
    fn data_reads_stop_when_the_resolver_budget_is_spent() {
        // I-1: one entry with 64 configurations of long strings that share
        // a prefix, referenced by every value of many <data> elements. Memo
        // hits cost the XML nothing; the work is still bounded.
        let prefix = "p".repeat(20_000);
        let strings: Vec<String> = (0..64).map(|i| format!("{prefix}{i:02}")).collect();
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        let configs: Vec<crate::arsc::tests::SdkConfig> = (0..64u16)
            .map(|i| (i + 1, vec![Some((0x03, u32::from(i)))]))
            .collect();
        let t = parse_arsc(&config_table_flags(0x02, &refs, &configs, 0)).unwrap();
        let r = AttrValue::Ref(0x7f02_0000);
        let ids = [
            (attrs::MIME_TYPE, "mimeType"),
            (attrs::SCHEME, "scheme"),
            (attrs::HOST, "host"),
            (attrs::PORT, "port"),
            (attrs::PATH, "path"),
            (attrs::PATH_PREFIX, "pathPrefix"),
            (attrs::PATH_PATTERN, "pathPattern"),
            (attrs::PATH_SUFFIX, "pathSuffix"),
            (attrs::PATH_ADVANCED_PATTERN, "pathAdvancedPattern"),
        ];
        let data_el = || {
            let a = ids
                .iter()
                .map(|(id, n)| ref_attr(*id, n, r.clone()))
                .collect();
            xel("data", a, vec![])
        };
        let services = (0..400)
            .map(|i| {
                let filter = xel("intent-filter", vec![], vec![data_el()]);
                xel("service", name_attr(format!(".S{i}")), vec![filter])
            })
            .collect();
        let root = xel(
            "manifest",
            package_attr(),
            vec![xel("application", vec![], services)],
        );
        // The bound itself is checked on the resolver's work and text
        // counters (resolve.rs `memo_hits_are_charged_until_the_budget_is_spent`
        // and `merged_finals_in_memoized_states_are_charged_and_bounded`);
        // this generous clock limit is only a backstop.
        let start = std::time::Instant::now();
        let m = manifest_from_xml(&root, Some(&t)).unwrap();
        let took = start.elapsed();
        assert!(took < std::time::Duration::from_secs(30), "{took:?}");
        assert!(!m.complete);
        assert!(has_note(&m, "Too much resource text"), "{:?}", m.notes);
        assert!(m.components.iter().all(|c| !c.filters[0].complete));
    }

    #[test]
    fn resolved_text_is_bounded_across_the_manifest() {
        // M-1: names and permissions resolved through resources.arsc share
        // one manifest-wide budget.
        let long = "n".repeat(30_000);
        let one = [(0, vec![Some((0x03, 0))])];
        let t = parse_arsc(&config_table_flags(0x02, &[long.as_str()], &one, 0)).unwrap();
        let r = AttrValue::Ref(0x7f02_0000);
        let services = (0..3_000)
            .map(|_| {
                let a = vec![
                    ref_attr(attrs::NAME, "name", r.clone()),
                    ref_attr(attrs::PERMISSION, "permission", r.clone()),
                ];
                xel("service", a, vec![])
            })
            .collect();
        let root = xel(
            "manifest",
            package_attr(),
            vec![xel("application", vec![], services)],
        );
        let m = manifest_from_xml(&root, Some(&t)).unwrap();
        let kept: usize = m
            .components
            .iter()
            .map(|c| c.name.len() + c.permission.as_ref().map_or(0, String::len))
            .sum();
        assert!(kept <= 2 * crate::resolve::MAX_RESOLVED_TEXT, "{kept}");
        assert!(!m.complete);
        assert!(has_note(&m, "Too much resource text"));
    }

    /// `n` junk entries of `tag` (`<tag android:name="j.N">`).
    fn junk(tag: &str, n: usize) -> Vec<TestEl> {
        (0..n).map(|i| named(tag, &format!("j.J{i}"))).collect()
    }

    #[test]
    fn browsable_as_17th_category_still_reads_as_a_link() {
        let f = junk("category", MAX_FILTER_CATEGORIES)
            .into_iter()
            .fold(filter(&[VIEW]), TestEl::child)
            .child(category(BROWSABLE));
        let m = manifest(root().child(app(vec![named("activity", ".D").child(f)])));
        let f = &component(&m, "com.example.app.D").filters[0];
        assert!(f.is_browsable_view());
        assert!(!f.complete);
        assert!(f.categories.len() <= MAX_FILTER_CATEGORIES);
    }

    #[test]
    fn view_as_17th_action_still_reads_as_a_link() {
        let f = junk("action", MAX_ACTIONS)
            .into_iter()
            .fold(TestEl::new("intent-filter"), TestEl::child)
            .child(named("action", VIEW))
            .child(category(BROWSABLE));
        let m = manifest(root().child(app(vec![named("activity", ".D").child(f)])));
        let c = component(&m, "com.example.app.D");
        let f = &c.filters[0];
        assert!(f.is_browsable_view());
        assert!(!f.complete);
        assert!(f.actions.len() <= MAX_ACTIONS);
        assert!(c.actions.iter().any(|a| a == VIEW));
    }

    #[test]
    fn deep_link_as_17th_filter_is_kept_and_flagged() {
        let mut a = named("activity", ".D");
        for i in 0..MAX_FILTERS_KEPT {
            a = a.child(filter(&[&format!("a.J{i}")]));
        }
        let deep = filter(&[VIEW])
            .child(category(BROWSABLE))
            .child(data(&[scheme("app"), host("h")]));
        let m = manifest(root().child(app(vec![a.child(deep)])));
        let c = component(&m, "com.example.app.D");
        assert_eq!(c.filters.len(), MAX_FILTERS_KEPT);
        assert!(!c.filters_complete);
        let links: Vec<&IntentFilterInfo> =
            c.filters.iter().filter(|f| f.is_browsable_view()).collect();
        assert_eq!(links.len(), 1);
        assert_eq!(link_examples(links[0]), vec!["app://h".to_string()]);
        // Kept in manifest order: the link is last.
        assert!(c.filters.last().unwrap().is_browsable_view());
        // A component with every filter kept says so.
        let m = manifest(root().child(app(vec![named("activity", ".E").child(filter(&[VIEW]))])));
        assert!(component(&m, "com.example.app.E").filters_complete);
        // Filters past MAX_INTENT_FILTERS aren't read at all: flagged too.
        let mut b = named("service", ".S");
        for i in 0..MAX_INTENT_FILTERS + 1 {
            b = b.child(filter(&[&format!("a.K{i}")]));
        }
        let m = manifest(root().child(app(vec![b])));
        assert!(!component(&m, "com.example.app.S").filters_complete);
    }

    #[test]
    fn ssp_and_mime_group_mark_the_filter_incomplete() {
        // M-3: attributes the model doesn't keep can widen what the filter
        // matches.
        for (id, name) in [
            (attrs::SSP, "ssp"),
            (attrs::SSP_PREFIX, "sspPrefix"),
            (attrs::SSP_PATTERN, "sspPattern"),
            (attrs::SSP_SUFFIX, "sspSuffix"),
            (attrs::SSP_ADVANCED_PATTERN, "sspAdvancedPattern"),
            (attrs::MIME_GROUP, "mimeGroup"),
        ] {
            let f = filter(&[VIEW]).child(data(&[scheme("s"), (name, id, s("x"))]));
            let m = manifest(root().child(app(vec![named("activity", ".D").child(f)])));
            let f = &component(&m, "com.example.app.D").filters[0];
            assert!(!f.complete, "{name}");
            assert!(
                has_note(&m, &format!("<data> android:{name} isn't read here")),
                "{name}: {:?}",
                m.notes
            );
        }
    }

    #[test]
    fn data_text_of_dropped_filters_is_not_charged() {
        // M-4: an activity's filter without actions is dropped; its data
        // text doesn't use up the budget of the filters that are kept.
        // 10 activities × 30 data × 30 000 bytes: more than MAX_FILTER_TEXT.
        let mut components: Vec<XmlElement> = (0..10)
            .map(|a| {
                let big = (0..30).map(|i| {
                    let v = format!("{a}.{i:02}{}", "x".repeat(30_000));
                    xel(
                        "data",
                        vec![ref_attr(attrs::SCHEME, "scheme", AttrValue::Str(v))],
                        vec![],
                    )
                });
                let dropped = xel("intent-filter", vec![], big.collect());
                xel("activity", name_attr(format!(".A{a}")), vec![dropped])
            })
            .collect();
        let action = xel("action", name_attr(VIEW.into()), vec![]);
        let small = xel(
            "data",
            // Longer than any gap the dropped filters could leave.
            vec![ref_attr(
                attrs::SCHEME,
                "scheme",
                AttrValue::Str("y".repeat(40_000)),
            )],
            vec![],
        );
        let b = xel(
            "activity",
            name_attr(".B".into()),
            vec![xel("intent-filter", vec![], vec![action, small])],
        );
        components.push(b);
        let m = big_manifest(components);
        let f = &component(&m, "com.example.app.B").filters[0];
        assert!(f.complete, "{:?}", m.notes);
        assert_eq!(f.data.len(), 1);
    }

    fn big_manifest(components: Vec<XmlElement>) -> Manifest {
        big(vec![xel("application", vec![], components)])
    }
}
