//! Android framework attribute resource ids, verified against AOSP
//! `frameworks/base/core/res/res/values/public-final.xml` (android16-release),
//! and the lookup that finds them on an element.
//!
//! Android reads framework attributes by resource id only
//! (`Resources.obtainAttributes` matches the binary XML's resource map,
//! never the name), so an attribute's name can't override its id.

use crate::{AttrValue, XmlElement};

/// Kept with the others for the report and later tasks.
#[allow(dead_code)]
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
/// Kept with the others for the report and later tasks.
#[allow(dead_code)]
pub(crate) const TARGET_ACTIVITY: u32 = 0x0101_0202;
pub(crate) const MIN_SDK: u32 = 0x0101_020c;
pub(crate) const VERSION_CODE: u32 = 0x0101_021b;
pub(crate) const VERSION_NAME: u32 = 0x0101_021c;
pub(crate) const TARGET_SDK: u32 = 0x0101_0270;
pub(crate) const MAX_SDK: u32 = 0x0101_0271;
pub(crate) const TEST_ONLY: u32 = 0x0101_0272;
pub(crate) const ALLOW_BACKUP: u32 = 0x0101_0280;
pub(crate) const USES_CLEARTEXT: u32 = 0x0101_04ec;
pub(crate) const NETWORK_SECURITY_CONFIG: u32 = 0x0101_0527;
pub(crate) const COMPILE_SDK: u32 = 0x0101_0572;

/// The framework attribute `id` (`name` is its name without the `android:`
/// prefix) on `el`: the first attribute with that resource id, else the
/// first `android:<name>` attribute that has no resource id at all.
///
/// An attribute that carries a resource id is only ever that id's
/// attribute: a decoy named `android:debuggable` with `allowBackup`'s id (or
/// an app's own id) is `allowBackup` (or nothing), as on the device. The
/// name fallback is for files without a resource map, which Android itself
/// would not match; it reports what the file says rather than nothing.
pub(crate) fn attr<'a>(el: &'a XmlElement, id: u32, name: &str) -> Option<&'a AttrValue> {
    if let Some(a) = el.attrs.iter().find(|a| a.res_id == Some(id)) {
        return Some(&a.value);
    }
    el.attrs
        .iter()
        .find(|a| a.res_id.is_none() && a.name.strip_prefix("android:") == Some(name))
        .map(|a| &a.value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::XmlAttr;

    fn el(attrs: Vec<(&str, Option<u32>, AttrValue)>) -> XmlElement {
        XmlElement {
            name: "application".into(),
            namespace: None,
            attrs: attrs
                .into_iter()
                .map(|(name, res_id, value)| XmlAttr {
                    name: name.into(),
                    res_id,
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
        assert_eq!(attr(&e, DEBUGGABLE, "debuggable"), None);
        assert_eq!(
            attr(&e, ALLOW_BACKUP, "allowBackup"),
            Some(&AttrValue::Bool(true))
        );
        // An app's own id under a framework name is not the framework one.
        let e = el(vec![(
            "android:debuggable",
            Some(0x7f01_0000),
            AttrValue::Bool(true),
        )]);
        assert_eq!(attr(&e, DEBUGGABLE, "debuggable"), None);
        // The id wins over an earlier attribute that only has the name.
        let e = el(vec![
            ("android:debuggable", None, AttrValue::Bool(false)),
            ("", Some(DEBUGGABLE), AttrValue::Bool(true)),
        ]);
        assert_eq!(
            attr(&e, DEBUGGABLE, "debuggable"),
            Some(&AttrValue::Bool(true))
        );
        // Without any id, the android-namespaced name is read; a plain or
        // other-namespace name is not.
        let e = el(vec![
            ("debuggable", None, AttrValue::Bool(false)),
            ("x:debuggable", None, AttrValue::Bool(false)),
            ("android:debuggable", None, AttrValue::Bool(true)),
        ]);
        assert_eq!(
            attr(&e, DEBUGGABLE, "debuggable"),
            Some(&AttrValue::Bool(true))
        );
    }
}
