//! Android framework attribute resource ids, verified against AOSP
//! `frameworks/base/core/res/res/values/public-final.xml` (android16-release),
//! and the two ways Android finds an attribute on an element:
//! - Framework attributes, through `Resources.obtainAttributes`, by resource
//!   id only, with `RetrieveAttributes` (`AttributeResolution.cpp`): a walk
//!   that expects the attributes sorted by id, as aapt2 writes them (`attr`).
//!   An attribute with no resource id is never one of them, whatever its
//!   name.
//! - Plain lookups, through `XmlBlock.getAttributeValue(namespace, name)`, by
//!   exact namespace and name, reading the raw string first (`xml_attr`,
//!   `xml_value`).

use crate::axml::ANDROID_NS;
use crate::{AttrValue, XmlAttr, XmlElement};

pub(crate) const LABEL: u32 = 0x0101_0001;
pub(crate) const NAME: u32 = 0x0101_0003;
pub(crate) const PERMISSION: u32 = 0x0101_0006;
pub(crate) const READ_PERMISSION: u32 = 0x0101_0007;
pub(crate) const WRITE_PERMISSION: u32 = 0x0101_0008;
pub(crate) const PROTECTION_LEVEL: u32 = 0x0101_0009;
pub(crate) const PERMISSION_GROUP: u32 = 0x0101_000a;
pub(crate) const SHARED_USER_ID: u32 = 0x0101_000b;
pub(crate) const ENABLED: u32 = 0x0101_000e;
pub(crate) const DEBUGGABLE: u32 = 0x0101_000f;
pub(crate) const EXPORTED: u32 = 0x0101_0010;
pub(crate) const AUTHORITIES: u32 = 0x0101_0018;
pub(crate) const GRANT_URI_PERMISSIONS: u32 = 0x0101_001b;
pub(crate) const MIME_TYPE: u32 = 0x0101_0026;
pub(crate) const SCHEME: u32 = 0x0101_0027;
pub(crate) const HOST: u32 = 0x0101_0028;
pub(crate) const PORT: u32 = 0x0101_0029;
pub(crate) const PATH: u32 = 0x0101_002a;
pub(crate) const PATH_PREFIX: u32 = 0x0101_002b;
pub(crate) const PATH_PATTERN: u32 = 0x0101_002c;
pub(crate) const PATH_SUFFIX: u32 = 0x0101_061e;
pub(crate) const PATH_ADVANCED_PATTERN: u32 = 0x0101_0620;
pub(crate) const SSP: u32 = 0x0101_03e3;
pub(crate) const SSP_PREFIX: u32 = 0x0101_03e4;
pub(crate) const SSP_PATTERN: u32 = 0x0101_03e5;
pub(crate) const MIME_GROUP: u32 = 0x0101_0615;
pub(crate) const SSP_SUFFIX: u32 = 0x0101_061f;
pub(crate) const SSP_ADVANCED_PATTERN: u32 = 0x0101_0621;
pub(crate) const TARGET_ACTIVITY: u32 = 0x0101_0202;
pub(crate) const MIN_SDK: u32 = 0x0101_020c;
pub(crate) const VERSION_CODE: u32 = 0x0101_021b;
pub(crate) const VERSION_NAME: u32 = 0x0101_021c;
pub(crate) const TARGET_SDK: u32 = 0x0101_0270;
pub(crate) const MAX_SDK: u32 = 0x0101_0271;
pub(crate) const TEST_ONLY: u32 = 0x0101_0272;
pub(crate) const ALLOW_BACKUP: u32 = 0x0101_0280;
pub(crate) const USES_CLEARTEXT: u32 = 0x0101_04ec;
pub(crate) const AUTO_VERIFY: u32 = 0x0101_04ee;
pub(crate) const NETWORK_SECURITY_CONFIG: u32 = 0x0101_0527;
pub(crate) const COMPILE_SDK: u32 = 0x0101_0572;

/// Every id above with its name, for notes.
pub(crate) const KNOWN: &[(u32, &str)] = &[
    (LABEL, "label"),
    (NAME, "name"),
    (PERMISSION, "permission"),
    (READ_PERMISSION, "readPermission"),
    (WRITE_PERMISSION, "writePermission"),
    (PROTECTION_LEVEL, "protectionLevel"),
    (PERMISSION_GROUP, "permissionGroup"),
    (SHARED_USER_ID, "sharedUserId"),
    (ENABLED, "enabled"),
    (DEBUGGABLE, "debuggable"),
    (EXPORTED, "exported"),
    (AUTHORITIES, "authorities"),
    (GRANT_URI_PERMISSIONS, "grantUriPermissions"),
    (MIME_TYPE, "mimeType"),
    (SCHEME, "scheme"),
    (HOST, "host"),
    (PORT, "port"),
    (PATH, "path"),
    (PATH_PREFIX, "pathPrefix"),
    (PATH_PATTERN, "pathPattern"),
    (PATH_SUFFIX, "pathSuffix"),
    (PATH_ADVANCED_PATTERN, "pathAdvancedPattern"),
    (SSP, "ssp"),
    (SSP_PREFIX, "sspPrefix"),
    (SSP_PATTERN, "sspPattern"),
    (MIME_GROUP, "mimeGroup"),
    (SSP_SUFFIX, "sspSuffix"),
    (SSP_ADVANCED_PATTERN, "sspAdvancedPattern"),
    (TARGET_ACTIVITY, "targetActivity"),
    (MIN_SDK, "minSdkVersion"),
    (VERSION_CODE, "versionCode"),
    (VERSION_NAME, "versionName"),
    (TARGET_SDK, "targetSdkVersion"),
    (MAX_SDK, "maxSdkVersion"),
    (TEST_ONLY, "testOnly"),
    (ALLOW_BACKUP, "allowBackup"),
    (USES_CLEARTEXT, "usesCleartextTraffic"),
    (AUTO_VERIFY, "autoVerify"),
    (NETWORK_SECURITY_CONFIG, "networkSecurityConfig"),
    (COMPILE_SDK, "compileSdkVersion"),
];

/// The name of a known id.
pub(crate) fn name_of(id: u32) -> &'static str {
    KNOWN.iter().find(|(k, _)| *k == id).map_or("?", |(_, n)| n)
}

/// The framework attribute `id` on `el`, as `RetrieveAttributes` finds it:
/// the first attribute whose resource id is at least `id` (an attribute
/// without one counts as 0), used only when its id is exactly `id`. On the
/// sorted attributes aapt2 writes this is the attribute with that id; on a
/// crafted order an attribute with a higher id placed first hides it, on
/// the device and here. The walk's position carrying over between the ids
/// of one styleable gives the same answer, since everything it skipped had
/// a smaller id.
pub(crate) fn attr(el: &XmlElement, id: u32) -> Option<&XmlAttr> {
    el.attrs
        .iter()
        .find(|a| a.res_id.unwrap_or(0) >= id)
        .filter(|a| a.res_id == Some(id))
}

/// An attribute with `id` is on `el`, but the device's walk doesn't reach
/// it (`attr` gives nothing).
pub(crate) fn hidden_by_order(el: &XmlElement, id: u32) -> bool {
    attr(el, id).is_none() && el.attrs.iter().any(|a| a.res_id == Some(id))
}

/// Names of attributes on `el` written as `android:<known name>` without a
/// resource id: Android ignores them.
pub(crate) fn ignored_names(el: &XmlElement) -> impl Iterator<Item = &str> {
    el.attrs.iter().filter_map(|a| {
        let local = a.local();
        (a.res_id.is_none()
            && a.namespace.as_deref() == Some(ANDROID_NS)
            && KNOWN.iter().any(|(_, n)| *n == local))
        .then_some(local)
    })
}

/// `XmlBlock.getAttributeValue(ns, name)` (`ResXMLParser::indexOfAttribute`):
/// the first attribute whose namespace is exactly `ns` (`None`: no
/// namespace) and whose name string is `name`.
pub(crate) fn xml_attr<'a>(
    el: &'a XmlElement,
    ns: Option<&str>,
    name: &str,
) -> Option<&'a XmlAttr> {
    el.attrs
        .iter()
        .find(|a| a.namespace.as_deref() == ns && a.local() == name)
}

/// The string `XmlBlock.getAttributeValue` returns for `a`: the raw string
/// when there is one, else the typed value as `TypedValue.coerceToString`
/// writes it (`None` for a typed string without a raw one, or `TYPE_NULL`).
pub(crate) fn xml_value(a: &XmlAttr) -> Option<String> {
    if let Some(raw) = &a.raw {
        return Some(raw.clone());
    }
    coerce(&a.value)
}

/// `TypedValue.coerceToString` for a typed value (integers in decimal: the
/// parsed value doesn't keep whether the file wrote hex).
pub(crate) fn coerce(v: &AttrValue) -> Option<String> {
    match v {
        AttrValue::Str(_) => None,
        AttrValue::Int(n) => Some((*n as i32).to_string()),
        AttrValue::Bool(b) => Some(b.to_string()),
        AttrValue::Ref(id) => Some(format!("@{}", *id as i32)),
        AttrValue::Other { kind, data } => match kind {
            0x00 | 0x03 => None,
            0x02 => Some(format!("?{}", *data as i32)),
            0x04 => Some(f32::from_bits(*data).to_string()),
            0x1c..=0x1f => Some(format!("#{data:x}")),
            0x10..=0x1b => Some((*data as i32).to_string()),
            // Dimensions, fractions and other types: some text that is
            // neither empty nor a boolean.
            _ => Some(format!("0x{data:08x}")),
        },
    }
}

/// `XmlBlock.getAttributeBooleanValue(ns, name, default)`: integer types
/// only (the raw string is not read), non-zero is true.
pub(crate) fn xml_bool(el: &XmlElement, ns: Option<&str>, name: &str) -> Option<bool> {
    match &xml_attr(el, ns, name)?.value {
        AttrValue::Bool(b) => Some(*b),
        AttrValue::Int(n) => Some(*n != 0),
        AttrValue::Other { kind, data } if (0x10..=0x1f).contains(kind) => Some(*data != 0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn el(attrs: Vec<(&str, Option<u32>, AttrValue)>) -> XmlElement {
        XmlElement {
            name: "application".into(),
            namespace: None,
            attrs: attrs
                .into_iter()
                .map(|(name, res_id, value)| XmlAttr {
                    name: name.into(),
                    namespace: name.starts_with("android:").then(|| ANDROID_NS.into()),
                    res_id,
                    raw: None,
                    value,
                })
                .collect(),
            children: Vec::new(),
            text: String::new(),
        }
    }

    #[test]
    fn name_cannot_override_resource_id() {
        // allowBackup's id under debuggable's name is allowBackup.
        let e = el(vec![(
            "android:debuggable",
            Some(ALLOW_BACKUP),
            AttrValue::Bool(true),
        )]);
        assert!(attr(&e, DEBUGGABLE).is_none());
        assert_eq!(
            attr(&e, ALLOW_BACKUP).map(|a| &a.value),
            Some(&AttrValue::Bool(true))
        );
        // An app's own id under a framework name is not the framework one.
        let e = el(vec![(
            "android:debuggable",
            Some(0x7f01_0000),
            AttrValue::Bool(true),
        )]);
        assert!(attr(&e, DEBUGGABLE).is_none());
        // The id is found even when the name is empty or another one.
        let e = el(vec![
            ("android:debuggable", None, AttrValue::Bool(false)),
            ("", Some(DEBUGGABLE), AttrValue::Bool(true)),
        ]);
        assert_eq!(
            attr(&e, DEBUGGABLE).map(|a| &a.value),
            Some(&AttrValue::Bool(true))
        );
        // A name without a resource id is never read, only reported.
        let e = el(vec![("android:debuggable", None, AttrValue::Bool(true))]);
        assert!(attr(&e, DEBUGGABLE).is_none());
        assert_eq!(ignored_names(&e).collect::<Vec<_>>(), vec!["debuggable"]);
    }

    #[test]
    fn unsorted_attributes_resolve_like_android() {
        // Sorted: each id is found.
        let e = el(vec![
            ("android:name", Some(NAME), AttrValue::Str(".X".into())),
            ("android:exported", Some(EXPORTED), AttrValue::Bool(false)),
            ("app:foo", Some(0x7f01_0000), AttrValue::Int(1)),
        ]);
        assert!(attr(&e, NAME).is_some() && attr(&e, EXPORTED).is_some());
        // An app attribute (higher id) before exported hides it: the walk
        // stops at the first id >= exported's.
        let e = el(vec![
            ("android:name", Some(NAME), AttrValue::Str(".X".into())),
            ("app:foo", Some(0x7f01_0000), AttrValue::Int(1)),
            ("android:exported", Some(EXPORTED), AttrValue::Bool(false)),
        ]);
        assert!(attr(&e, NAME).is_some());
        assert!(attr(&e, EXPORTED).is_none());
        assert!(hidden_by_order(&e, EXPORTED));
        assert!(!hidden_by_order(&e, NAME));
        // A lower framework id after a higher one is hidden too.
        let e = el(vec![
            ("android:exported", Some(EXPORTED), AttrValue::Bool(true)),
            ("android:name", Some(NAME), AttrValue::Str(".X".into())),
        ]);
        assert!(attr(&e, NAME).is_none());
        assert!(attr(&e, EXPORTED).is_some());
        // Attributes without an id count as 0 and are walked past.
        let e = el(vec![
            ("package", None, AttrValue::Str("p".into())),
            ("android:exported", Some(EXPORTED), AttrValue::Bool(true)),
        ]);
        assert!(attr(&e, EXPORTED).is_some());
    }

    #[test]
    fn xml_lookups_need_the_exact_namespace_and_prefer_raw() {
        let mut e = el(vec![]);
        e.attrs.push(XmlAttr {
            name: "?:package".into(),
            namespace: Some("urn:other".into()),
            res_id: None,
            raw: Some("com.decoy".into()),
            value: AttrValue::Str("com.decoy".into()),
        });
        e.attrs.push(XmlAttr {
            name: "package".into(),
            namespace: None,
            res_id: None,
            raw: Some("com.real".into()),
            value: AttrValue::Str("com.typed".into()),
        });
        let a = xml_attr(&e, None, "package").unwrap();
        assert_eq!(xml_value(a).as_deref(), Some("com.real"));
        assert!(xml_attr(&e, Some(ANDROID_NS), "package").is_none());
        let typed_only = XmlAttr {
            name: "n".into(),
            namespace: None,
            res_id: None,
            raw: None,
            value: AttrValue::Str("x".into()),
        };
        assert_eq!(xml_value(&typed_only), None);
        assert_eq!(coerce(&AttrValue::Bool(true)).as_deref(), Some("true"));
        assert_eq!(
            coerce(&AttrValue::Ref(0x7f01_0000)).as_deref(),
            Some("@2130771968")
        );
    }
}
