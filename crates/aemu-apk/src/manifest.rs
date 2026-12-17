//! The manifest model: what `AndroidManifest.xml` declares, read the way the
//! device's package parser reads it (AOSP android-16.0.0_r1
//! `ParsingPackageUtils`, `ParsedActivityUtils`, `ParsedServiceUtils`,
//! `ParsedProviderUtils`, `ParsedPermissionUtils`, `ParsedMainComponentUtils`
//! and `TypedArray`), so the report shows what the device does:
//! - Framework attributes by resource id (`attrs::attr`), references
//!   followed through `resources.arsc` as `TypedArray` does.
//! - Booleans as `TypedArray.getBoolean`: integer types by value; strings
//!   "1", "true" and "TRUE" are true, other strings false, an empty or
//!   missing string the default; other types (a float, a reference that
//!   can't be followed) false, because their text isn't "true".
//! - `package` by name with no namespace on the root
//!   (`ApkLiteParseUtils.parsePackageSplitNames`).
//! - Only direct children of `<manifest>` count, in document order; only
//!   the first `<application>` (later ones are skipped with a warning); every
//!   `<uses-sdk>` overwrites the one before. `targetSdkVersion` defaults to
//!   `minSdkVersion` (and both to the defaults 1 and 0); a string is a
//!   preview codename, not a number.
//! - Component names: ".X", and "X" with no dot, get the package prefixed
//!   (`ParsingUtils.buildClassName`); a component without a name (which
//!   Android refuses) isn't listed. Defined permission names likewise.
//! - Export rules (plan Decision 16, as AOSP has them): an explicit
//!   `android:exported` wins; otherwise activities, aliases, services and
//!   receivers are exported when they have an intent-filter (for
//!   activities, aliases and receivers a filter without an `<action>` is
//!   dropped, `failOnNoActions`), and the "missing android:exported" install
//!   error applies from targetSdk 31. Providers are exported by default when
//!   targetSdk < 17, using the targetSdk known when `<application>` is
//!   parsed (a `<uses-sdk>` written after it doesn't count there; the
//!   Android 12 check uses the final one).
//! - Permissions: activities, services and receivers inherit the
//!   application's `android:permission`; aliases don't; a provider's read
//!   and write permissions fall back to its `permission`, then the
//!   application's.
//!
//! The walk is fixed-depth (manifest, application, component, filter,
//! action) with no recursion, and every list is capped.

use std::collections::HashSet;

use crate::attrs::{self, attr};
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

/// `Build.VERSION_CODES.JELLY_BEAN_MR1`: providers of apps targeting less
/// are exported by default.
const PROVIDER_EXPORT_BELOW: i64 = 17;
/// `Build.VERSION_CODES.S`: from here a missing `android:exported` on a
/// component with intent-filters fails the install.
const EXPORTED_REQUIRED_FROM: i64 = 31;
/// What a preview codename counts as (`Build.VERSION_CODES.CUR_DEVELOPMENT`).
const CODENAME_SDK: i64 = 10_000;

// `Res_value` data types (AOSP `ResourceTypes.h`).
const TYPE_NULL: u8 = 0x00;
const TYPE_STRING: u8 = 0x03;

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
    /// `android:usesCleartextTraffic` when the manifest sets it (the
    /// default depends on targetSdk).
    pub uses_cleartext: Option<bool>,
    /// The config's resource path from `resources.arsc`, or "@0x…" when it
    /// can't be resolved.
    pub network_security_config: Option<String>,
    /// Other configurations of `resources.arsc` name another file for the
    /// network security config (only the default one is read).
    pub nsc_differs_by_config: bool,
    pub test_only: bool,
}

impl Default for AppFlags {
    fn default() -> AppFlags {
        AppFlags {
            debuggable: false,
            allow_backup: true,
            uses_cleartext: None,
            network_security_config: None,
            nsc_differs_by_config: false,
            test_only: false,
        }
    }
}

/// A `uses-permission` (or `uses-permission-sdk-23` / `-sdk-m`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsesPermission {
    pub name: String,
    pub max_sdk: Option<u32>,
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

/// Whether a component is exported, and whether the manifest said so or
/// the default rule decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// Their actions, at most `MAX_ACTIONS`.
    pub actions: Vec<String>,
    /// No explicit `android:exported`, intent-filters, and targetSdk ≥ 31:
    /// Android 12 and later refuse to install the app.
    pub missing_exported_on_31: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub package: String,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub compile_sdk: Option<u32>,
    pub shared_user_id: Option<String>,
    pub app: AppFlags,
    pub uses_permissions: Vec<UsesPermission>,
    pub defined_permissions: Vec<DefinedPermission>,
    pub components: Vec<Component>,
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
    let package = root
        .attrs
        .iter()
        .find(|a| a.name == "package")
        .and_then(|a| match &a.value {
            AttrValue::Str(s) if !s.is_empty() => Some(s.clone()),
            _ => None,
        })
        .ok_or(ApkError::MissingEntry("manifest package name"))?;
    let r = Typed { res };
    let mut m = Manifest {
        version_code: r
            .int(root, attrs::VERSION_CODE, "versionCode")
            .map(|v| u64::from(v as u32)),
        version_name: r.string(root, attrs::VERSION_NAME, "versionName"),
        min_sdk: None,
        target_sdk: None,
        compile_sdk: r
            .int(root, attrs::COMPILE_SDK, "compileSdkVersion")
            .and_then(|v| u32::try_from(v).ok())
            .filter(|v| *v > 0),
        shared_user_id: r
            .string(root, attrs::SHARED_USER_ID, "sharedUserId")
            .filter(|s| !s.is_empty()),
        app: AppFlags::default(),
        uses_permissions: Vec::new(),
        defined_permissions: Vec::new(),
        components: Vec::new(),
        package,
    };
    // ParsingUtils.DEFAULT_TARGET_SDK_VERSION until a uses-sdk says more.
    let mut target_now: i64 = 0;
    let mut seen_uses = HashSet::new();
    let mut found_app = false;
    for el in &root.children {
        match el.name.as_str() {
            "uses-sdk" => {
                let (min, target, effective) = r.uses_sdk(el);
                m.min_sdk = min;
                m.target_sdk = target;
                target_now = effective;
            }
            "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                if m.uses_permissions.len() >= MAX_USES_PERMISSIONS {
                    continue;
                }
                // getNonResourceString: a literal string only.
                let Some(name) = r.literal(el, attrs::NAME, "name") else {
                    continue;
                };
                let max_sdk = r
                    .int(el, attrs::MAX_SDK, "maxSdkVersion")
                    .and_then(|v| u32::try_from(v).ok());
                if seen_uses.insert(name.clone()) {
                    m.uses_permissions.push(UsesPermission { name, max_sdk });
                }
            }
            "permission" => {
                if m.defined_permissions.len() >= MAX_DEFINED_PERMISSIONS {
                    continue;
                }
                let Some(name) = r.string(el, attrs::NAME, "name").filter(|n| !n.is_empty()) else {
                    continue;
                };
                let level = r
                    .int(el, attrs::PROTECTION_LEVEL, "protectionLevel")
                    .unwrap_or(0);
                m.defined_permissions.push(DefinedPermission {
                    name: class_name(&m.package, &name),
                    protection: Protection::from_level(level as u32),
                    group: r.literal(el, attrs::PERMISSION_GROUP, "permissionGroup"),
                });
            }
            "application" if !found_app => {
                found_app = true;
                m.app = r.app_flags(el);
                let app_permission = r.string(el, attrs::PERMISSION, "permission");
                for c in &el.children {
                    if m.components.len() >= MAX_COMPONENTS {
                        break;
                    }
                    if let Some(c) =
                        r.component(c, &m.package, app_permission.as_deref(), target_now)
                    {
                        m.components.push(c);
                    }
                }
            }
            _ => {}
        }
    }
    // The Android 12 check is a deferred error, decided with the final
    // targetSdk.
    if target_now >= EXPORTED_REQUIRED_FROM {
        for c in &mut m.components {
            c.missing_exported_on_31 = matches!(c.exported, Exported::Implicit(_))
                && c.kind != ComponentKind::Provider
                && c.intent_filters > 0;
        }
    }
    Ok(m)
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

/// An attribute's value as `TypedArray` sees it.
enum Value {
    Str(String),
    /// An integer type (`TYPE_FIRST_INT..=TYPE_LAST_INT`): its data.
    Int(i32),
    /// A reference that couldn't be followed (no table, a missing entry, or
    /// too many hops).
    Ref,
    /// `TYPE_STRING` with no string behind its index.
    NoString,
    /// Any other type (float, dimension, fraction, theme attribute).
    Other,
}

/// Reads typed attribute values, following references through `res`.
struct Typed<'a> {
    res: Option<&'a ResourceTable>,
}

impl Typed<'_> {
    /// `None` when the attribute is absent or `TYPE_NULL` (`hasValue` false).
    fn value(&self, el: &XmlElement, id: u32, name: &str) -> Option<Value> {
        let resolved;
        let v = match attr(el, id, name)? {
            AttrValue::Ref(rid) => match self.res.and_then(|t| t.resolve(*rid)) {
                Some(v) => {
                    resolved = v;
                    &resolved
                }
                None => return Some(Value::Ref),
            },
            v => v,
        };
        Some(match v {
            AttrValue::Str(s) => Value::Str(s.clone()),
            // Int holds the 32-bit data (sign-extended for decimal).
            AttrValue::Int(n) => Value::Int(*n as i32),
            // aapt writes true as 0xffffffff.
            AttrValue::Bool(b) => Value::Int(if *b { -1 } else { 0 }),
            AttrValue::Ref(_) => Value::Ref,
            AttrValue::Other {
                kind: TYPE_NULL, ..
            } => return None,
            AttrValue::Other {
                kind: TYPE_STRING, ..
            } => Value::NoString,
            AttrValue::Other { kind, data } if (0x10..=0x1f).contains(kind) => {
                Value::Int(*data as i32)
            }
            AttrValue::Other { .. } => Value::Other,
        })
    }

    fn present(&self, el: &XmlElement, id: u32, name: &str) -> bool {
        self.value(el, id, name).is_some()
    }

    /// `TypedArray.getBoolean` and `XmlUtils.convertValueToBoolean`.
    fn bool(&self, el: &XmlElement, id: u32, name: &str, default: bool) -> bool {
        match self.value(el, id, name) {
            None | Some(Value::NoString) => default,
            Some(Value::Int(d)) => d != 0,
            Some(Value::Str(s)) if s.is_empty() => default,
            Some(Value::Str(s)) => matches!(s.as_str(), "1" | "true" | "TRUE"),
            Some(Value::Ref | Value::Other) => false,
        }
    }

    /// `TypedArray.getInt`/`getInteger` for integer types.
    fn int(&self, el: &XmlElement, id: u32, name: &str) -> Option<i32> {
        match self.value(el, id, name)? {
            Value::Int(d) => Some(d),
            _ => None,
        }
    }

    /// `TypedArray.getNonConfigurationString(attr, 0)`: a literal string,
    /// or a reference to a string that is the same in every configuration.
    fn string(&self, el: &XmlElement, id: u32, name: &str) -> Option<String> {
        match attr(el, id, name)? {
            AttrValue::Str(s) => Some(s.clone()),
            AttrValue::Ref(rid) => {
                let t = self.res?;
                if t.string_values_disagree(*rid) {
                    return None;
                }
                t.string_value(*rid).map(str::to_string)
            }
            _ => None,
        }
    }

    /// `TypedArray.getNonResourceString`: a literal string only.
    fn literal(&self, el: &XmlElement, id: u32, name: &str) -> Option<String> {
        match attr(el, id, name)? {
            AttrValue::Str(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// One `<uses-sdk>` (AOSP `parseUsesSdk`, which reads `peekValue`: a
    /// string is a codename, anything else its data): (minSdk, targetSdk)
    /// as numbers when they are, and the targetSdk the device uses.
    fn uses_sdk(&self, el: &XmlElement) -> (Option<u32>, Option<u32>, i64) {
        enum Sdk {
            Num(i32),
            Code,
        }
        let read = |id, name| match self.value(el, id, name) {
            Some(Value::Str(_)) => Some(Sdk::Code),
            Some(Value::Int(d)) => Some(Sdk::Num(d)),
            _ => None,
        };
        let min = read(attrs::MIN_SDK, "minSdkVersion");
        let target = read(attrs::TARGET_SDK, "targetSdkVersion");
        let number = |s: &Option<Sdk>| match s {
            Some(Sdk::Num(d)) => u32::try_from(*d).ok(),
            _ => None,
        };
        let min_number = number(&min);
        // An absent targetSdk is the minSdk (DEFAULT_MIN_SDK_VERSION 1).
        let (target_number, effective) = match (&target, &min) {
            (Some(Sdk::Num(d)), _) => (number(&target), i64::from(*d)),
            (Some(Sdk::Code), _) | (None, Some(Sdk::Code)) => (None, CODENAME_SDK),
            (None, Some(Sdk::Num(d))) => (min_number, i64::from(*d)),
            (None, None) => (None, 1),
        };
        (min_number, target_number, effective)
    }

    fn app_flags(&self, app: &XmlElement) -> AppFlags {
        let (network_security_config, nsc_differs_by_config) =
            match attr(app, attrs::NETWORK_SECURITY_CONFIG, "networkSecurityConfig") {
                // TypedArray.getResourceId: only a reference names a resource.
                Some(AttrValue::Ref(id)) if *id != 0 => {
                    let path = self.res.and_then(|t| t.string_value(*id));
                    let differs = self.res.is_some_and(|t| t.string_values_disagree(*id));
                    (
                        Some(path.map_or_else(|| format!("@0x{id:08x}"), str::to_string)),
                        differs,
                    )
                }
                _ => (None, false),
            };
        AppFlags {
            debuggable: self.bool(app, attrs::DEBUGGABLE, "debuggable", false),
            allow_backup: self.bool(app, attrs::ALLOW_BACKUP, "allowBackup", true),
            uses_cleartext: self
                .present(app, attrs::USES_CLEARTEXT, "usesCleartextTraffic")
                .then(|| self.bool(app, attrs::USES_CLEARTEXT, "usesCleartextTraffic", false)),
            network_security_config,
            nsc_differs_by_config,
            test_only: self.bool(app, attrs::TEST_ONLY, "testOnly", false),
        }
    }

    /// One child of `<application>`, or `None` when it isn't a component
    /// or has no name. `target` is the targetSdk known at `<application>`.
    fn component(
        &self,
        el: &XmlElement,
        package: &str,
        app_permission: Option<&str>,
        target: i64,
    ) -> Option<Component> {
        let kind = match el.name.as_str() {
            "activity" => ComponentKind::Activity,
            "activity-alias" => ComponentKind::ActivityAlias,
            "service" => ComponentKind::Service,
            "receiver" => ComponentKind::Receiver,
            "provider" => ComponentKind::Provider,
            _ => return None,
        };
        let name = self
            .string(el, attrs::NAME, "name")
            .filter(|n| !n.is_empty())?;
        // ParsedMainComponentUtils.parseIntentFilter: activities, aliases
        // and receivers drop a filter without actions.
        let needs_actions = matches!(
            kind,
            ComponentKind::Activity | ComponentKind::ActivityAlias | ComponentKind::Receiver
        );
        let mut intent_filters = 0u32;
        let mut actions = Vec::new();
        for f in el.children.iter().filter(|c| c.name == "intent-filter") {
            if intent_filters >= MAX_INTENT_FILTERS {
                break;
            }
            // Only the kept names are copied.
            let mut has_action = false;
            let named = f
                .children
                .iter()
                .filter(|a| a.name == "action")
                .filter_map(|a| attr(a, attrs::NAME, "name"));
            for v in named {
                has_action = true;
                if actions.len() >= MAX_ACTIONS {
                    break;
                }
                actions.push(action_text(v));
            }
            if needs_actions && !has_action {
                continue;
            }
            intent_filters += 1;
        }
        let exported = if self.present(el, attrs::EXPORTED, "exported") {
            Exported::Explicit(self.bool(el, attrs::EXPORTED, "exported", false))
        } else if kind == ComponentKind::Provider {
            Exported::Implicit(target < PROVIDER_EXPORT_BELOW)
        } else {
            Exported::Implicit(intent_filters > 0)
        };
        let own = self.string(el, attrs::PERMISSION, "permission");
        let inherited = || own.clone().or_else(|| app_permission.map(str::to_string));
        let (permission, read_permission, write_permission) = match kind {
            ComponentKind::ActivityAlias => (own.clone(), None, None),
            ComponentKind::Provider => {
                let read = self.string(el, attrs::READ_PERMISSION, "readPermission");
                let write = self.string(el, attrs::WRITE_PERMISSION, "writePermission");
                (
                    inherited(),
                    read.or_else(inherited),
                    write.or_else(inherited),
                )
            }
            _ => (inherited(), None, None),
        };
        let provider = kind == ComponentKind::Provider;
        Some(Component {
            kind,
            name: class_name(package, &name),
            exported,
            enabled: self.bool(el, attrs::ENABLED, "enabled", true),
            permission,
            read_permission,
            write_permission,
            authorities: provider
                .then(|| self.string(el, attrs::AUTHORITIES, "authorities"))
                .flatten(),
            grant_uri: provider
                && self.bool(
                    el,
                    attrs::GRANT_URI_PERMISSIONS,
                    "grantUriPermissions",
                    false,
                ),
            intent_filters,
            actions,
            missing_exported_on_31: false,
        })
    }
}

/// An action's name as `XmlBlock.getAttributeValue` gives it: the string,
/// or the value's text for other types (Android counts any value).
fn action_text(v: &AttrValue) -> String {
    match v {
        AttrValue::Str(s) => s.clone(),
        AttrValue::Int(n) => (*n as i32).to_string(),
        AttrValue::Bool(b) => b.to_string(),
        AttrValue::Ref(id) => format!("@0x{id:08x}"),
        AttrValue::Other { .. } => String::new(),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::arsc::tests::{string_table, typed_table};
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
                    max_sdk: None
                },
                UsesPermission {
                    name: "android.permission.READ_EXTERNAL_STORAGE".into(),
                    max_sdk: Some(28)
                },
                UsesPermission {
                    name: "android.permission.READ_CONTACTS".into(),
                    max_sdk: None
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
        // Without the table the reference can't be read: its text "@…" is
        // not "true".
        assert!(!manifest_from_xml(&x, None).unwrap().app.debuggable);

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
        assert_eq!(c.actions, vec!["a.MAIN".to_string()]);

        // A decoy name on another attribute's id is that other attribute.
        let mut app_el = TestEl::new("application");
        app_el.attrs.push(TestAttr {
            name: "debuggable".into(),
            android: true,
            res_id: Some(attrs::ALLOW_BACKUP),
            value: TestVal::Bool(false),
        });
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
                attrs_v.push(XmlAttr {
                    name,
                    res_id,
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
        for round in 0..3_000 {
            let nodes = 1 + rng.below(60);
            let tree = random_tree(&mut rng, nodes);
            let res = if round % 2 == 0 { Some(&table) } else { None };
            if let Ok(m) = manifest_from_xml(&tree, res) {
                assert!(!m.package.is_empty());
                assert!(m.components.len() <= MAX_COMPONENTS);
                for c in &m.components {
                    assert!(!c.name.is_empty());
                    assert!(c.actions.len() <= MAX_ACTIONS);
                    assert!(c.intent_filters <= MAX_INTENT_FILTERS);
                }
            }
            let n = parse_nsc(&tree);
            for host in ["example.com", "a.example.com", ".", "", "A.", "x"] {
                let _ = n.rules_for(host);
            }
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
            res_id: Some(attrs::NAME),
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
            res_id: None,
            value: AttrValue::Str(PKG.into()),
        }];
        let m = manifest_from_xml(&xel("manifest", package, children), None).unwrap();
        assert_eq!(m.uses_permissions.len(), MAX_USES_PERMISSIONS);
        assert_eq!(m.defined_permissions.len(), MAX_DEFINED_PERMISSIONS);
        assert_eq!(m.components.len(), MAX_COMPONENTS);
    }
}
