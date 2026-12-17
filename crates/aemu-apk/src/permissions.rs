//! Permission protection levels and classes (plan Decision 15): the
//! platform's own permissions from the vendored AOSP table (`permtable.rs`),
//! the app's own `<permission>` definitions, and everything else (another
//! app's permission, which this report can't see).

use crate::manifest::{DefinedPermission, Manifest};
use crate::permtable::PLATFORM_PERMISSIONS;
use crate::{AttrValue, Protection, ProtectionBase};

/// `protectionLevel` flag names and values, as AOSP `attrs_manifest.xml`
/// (android-16.0.0_r1) defines them; aapt2 ORs the named values together.
const LEVELS: &[(&str, u32)] = &[
    ("normal", 0),
    ("dangerous", 1),
    ("signature", 2),
    ("signatureOrSystem", 3),
    ("internal", 4),
    ("privileged", 0x10),
    ("system", 0x10),
    ("development", 0x20),
    ("appop", 0x40),
    ("pre23", 0x80),
    ("installer", 0x100),
    ("verifier", 0x200),
    ("preinstalled", 0x400),
    ("setup", 0x800),
    ("instant", 0x1000),
    ("runtime", 0x2000),
    ("oem", 0x4000),
    ("vendorPrivileged", 0x8000),
    ("textClassifier", 0x10000),
    ("configurator", 0x80000),
    ("incidentReportApprover", 0x100000),
    ("appPredictor", 0x200000),
    ("module", 0x400000),
    ("companion", 0x800000),
    ("retailDemo", 0x1000000),
    ("recents", 0x2000000),
    ("role", 0x4000000),
    ("knownSigner", 0x8000000),
];

/// `PermissionInfo.PROTECTION_FLAG_PRIVILEGED`.
pub const FLAG_PRIVILEGED: u32 = 0x10;

impl Protection {
    /// From a compiled `protectionLevel` value: integers by value (base in
    /// the low four bits, the flags above it, all kept), a string through
    /// `parse_levels`, anything else (an unresolved reference) unknown.
    pub fn from_attr(v: &AttrValue) -> Protection {
        match v {
            // The 32-bit value aapt2 wrote.
            AttrValue::Int(n) => Protection::from_level(*n as u32),
            AttrValue::Other { data, .. } => Protection::from_level(*data),
            AttrValue::Bool(b) => Protection::from_level(if *b { u32::MAX } else { 0 }),
            AttrValue::Str(s) => Protection::parse_levels(s),
            AttrValue::Ref(_) => Protection {
                base: ProtectionBase::Unknown,
                flags: 0,
            },
        }
    }

    /// From level names as the source XML writes them
    /// (`"signature|privileged"`): the named values ORed, as aapt2 does. An
    /// unknown name makes the base unknown (aapt2 refuses it).
    pub fn parse_levels(text: &str) -> Protection {
        let mut level = 0u32;
        for name in text.split('|').map(str::trim) {
            match LEVELS.iter().find(|(n, _)| *n == name) {
                Some((_, v)) => level |= v,
                None => {
                    return Protection {
                        base: ProtectionBase::Unknown,
                        flags: level & !0xf,
                    };
                }
            }
        }
        Protection::from_level(level)
    }
}

/// The protection level of a platform permission (`android.permission.…`
/// and the other names the framework defines), from the vendored table.
pub fn platform_protection(name: &str) -> Option<Protection> {
    PLATFORM_PERMISSIONS
        .binary_search_by(|(n, _)| (*n).cmp(name))
        .ok()
        .and_then(|i| PLATFORM_PERMISSIONS.get(i))
        .map(|(_, levels)| Protection::parse_levels(levels))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionClass {
    /// A platform permission the user grants at runtime.
    Dangerous,
    /// A platform permission only the platform's signer, privileged or
    /// specially chosen apps get (signature, signatureOrSystem, internal,
    /// or the privileged flag).
    Signature,
    /// A platform permission granted at install to any app.
    Normal,
    /// Defined by this app's `<permission>`, with its declared level.
    Custom,
    /// Neither the platform's nor this app's: another app's permission.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedPermission {
    pub name: String,
    pub class: PermissionClass,
    /// The level: the platform's or the app's own; `None` for `Unknown`.
    pub protection: Option<Protection>,
    pub max_sdk: Option<u32>,
}

/// The class and level of permission `name` for an app defining
/// `defined`. The platform's definition wins over the app's (Android
/// ignores an app's redefinition of a platform permission).
///
/// The table is Android 16's. A platform permission added after the
/// device's release doesn't exist on that device, so any app could define
/// it: on images older than Android 16 such a permission reads safer here
/// than it is (accepted; the table names no release per permission).
pub fn classify(
    name: &str,
    defined: &[DefinedPermission],
) -> (PermissionClass, Option<Protection>) {
    if let Some(p) = platform_protection(name) {
        let class = if p.flags & FLAG_PRIVILEGED != 0 {
            PermissionClass::Signature
        } else {
            match p.base {
                ProtectionBase::Signature
                | ProtectionBase::SignatureOrSystem
                | ProtectionBase::Internal => PermissionClass::Signature,
                ProtectionBase::Dangerous => PermissionClass::Dangerous,
                ProtectionBase::Normal => PermissionClass::Normal,
                ProtectionBase::Unknown => PermissionClass::Unknown,
            }
        };
        return (class, Some(p));
    }
    match defined.iter().find(|d| d.name == name) {
        Some(d) => (PermissionClass::Custom, Some(d.protection)),
        None => (PermissionClass::Unknown, None),
    }
}

/// Whether a permission guarding a component keeps other apps out:
/// `false` for one any app gets at install (a normal level, or a base this
/// can't read) and for an unknown one (another app's, which anyone can
/// define when that app is absent).
pub(crate) fn guards(class: PermissionClass, protection: Option<Protection>) -> bool {
    match class {
        PermissionClass::Unknown | PermissionClass::Normal => false,
        PermissionClass::Dangerous | PermissionClass::Signature => true,
        PermissionClass::Custom => protection.is_some_and(|p| p.base.rank() > 0),
    }
}

/// The app's `uses-permission` entries, classified, one per name (the
/// highest `maxSdkVersion` kept, no limit winning).
pub fn classify_permissions(m: &Manifest) -> Vec<ClassifiedPermission> {
    let mut out: Vec<ClassifiedPermission> = Vec::new();
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for u in &m.uses_permissions {
        if let Some(&i) = seen.get(u.name.as_str()) {
            if let Some(p) = out.get_mut(i) {
                p.max_sdk = match (p.max_sdk, u.max_sdk) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    _ => None,
                };
            }
            continue;
        }
        let (class, protection) = classify(&u.name, &m.defined_permissions);
        seen.insert(u.name.as_str(), out.len());
        out.push(ClassifiedPermission {
            name: u.name.clone(),
            class,
            protection,
            max_sdk: u.max_sdk,
        });
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn defined(name: &str, level: &str) -> DefinedPermission {
        DefinedPermission {
            name: name.to_string(),
            protection: Protection::parse_levels(level),
            group: None,
        }
    }

    #[test]
    fn camera_is_dangerous() {
        let (class, p) = classify("android.permission.CAMERA", &[]);
        assert_eq!(class, PermissionClass::Dangerous);
        assert_eq!(p.unwrap().base, ProtectionBase::Dangerous);
    }

    #[test]
    fn internet_is_normal() {
        let (class, p) = classify("android.permission.INTERNET", &[]);
        assert_eq!(class, PermissionClass::Normal);
        assert_eq!(p.unwrap().base, ProtectionBase::Normal);
        assert!(!guards(class, p));
    }

    #[test]
    fn install_packages_is_signature() {
        let (class, p) = classify("android.permission.INSTALL_PACKAGES", &[]);
        assert_eq!(class, PermissionClass::Signature);
        assert_eq!(p.unwrap().base, ProtectionBase::Signature);
    }

    #[test]
    fn privileged_flag_counts_as_signature() {
        let p = Protection::parse_levels("signature|privileged");
        assert_eq!(p.base, ProtectionBase::Signature);
        assert_eq!(p.flags, FLAG_PRIVILEGED);
        // A platform permission whose base is lower but privileged.
        let p = Protection::parse_levels("normal|privileged|appop");
        assert_eq!(p.base, ProtectionBase::Normal);
        assert_eq!(p.flags, 0x50);
        // From compiled integers too, every other flag kept.
        let p = Protection::from_attr(&AttrValue::Int(0x0400_0012));
        assert_eq!(p.base, ProtectionBase::Signature);
        assert_eq!(p.flags, 0x0400_0010);
        assert_eq!(
            Protection::from_attr(&AttrValue::Ref(0x7f01_0000)).base,
            ProtectionBase::Unknown
        );
        assert_eq!(
            Protection::parse_levels("signature|bogus").base,
            ProtectionBase::Unknown
        );
        // Every platform entry with the privileged flag is a signature class.
        let mut privileged = 0;
        for (name, levels) in PLATFORM_PERMISSIONS {
            if Protection::parse_levels(levels).flags & FLAG_PRIVILEGED != 0 {
                privileged += 1;
                assert_eq!(classify(name, &[]).0, PermissionClass::Signature, "{name}");
            }
        }
        assert!(privileged > 300, "{privileged}");
    }

    #[test]
    fn app_defined_permission_is_custom_with_its_level() {
        let defs = [
            defined("com.example.READ", "signature"),
            defined("com.example.OPEN", "normal"),
            // A redefinition of a platform permission doesn't count.
            defined("android.permission.CAMERA", "normal"),
        ];
        let (class, p) = classify("com.example.READ", &defs);
        assert_eq!(class, PermissionClass::Custom);
        assert_eq!(p.unwrap().base, ProtectionBase::Signature);
        assert!(guards(class, p));
        let (class, p) = classify("com.example.OPEN", &defs);
        assert_eq!(class, PermissionClass::Custom);
        assert!(!guards(class, p));
        assert_eq!(
            classify("android.permission.CAMERA", &defs).0,
            PermissionClass::Dangerous
        );
    }

    #[test]
    fn other_apps_permission_is_unknown() {
        let (class, p) = classify("com.other.app.permission.C2D", &[]);
        assert_eq!(class, PermissionClass::Unknown);
        assert_eq!(p, None);
        assert!(!guards(class, p));
    }

    #[test]
    fn uses_permissions_merge_by_name() {
        use crate::manifest::UsesPermission;
        let mut m = crate::manifest_from_xml(
            &crate::parse_axml(&crate::testxml::axml(
                &crate::testxml::TestEl::new("manifest")
                    .attr("package", crate::testxml::s("com.example.app")),
            ))
            .unwrap(),
            None,
        )
        .unwrap();
        let uses = |name: &str, max_sdk| UsesPermission {
            name: name.to_string(),
            max_sdk,
            conditional_on_flag: None,
        };
        m.uses_permissions = vec![
            uses("android.permission.CAMERA", Some(28)),
            uses("android.permission.INTERNET", Some(28)),
            uses("android.permission.CAMERA", Some(30)),
            uses("android.permission.INTERNET", None),
        ];
        let p = classify_permissions(&m);
        assert_eq!(p.len(), 2);
        assert_eq!(
            (p[0].name.as_str(), p[0].max_sdk),
            ("android.permission.CAMERA", Some(30))
        );
        assert_eq!(p[1].max_sdk, None);
    }

    #[test]
    fn table_is_sorted_and_unique() {
        for pair in PLATFORM_PERMISSIONS.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} !< {}", pair[0].0, pair[1].0);
        }
        // Every level name in the table is known.
        for (name, levels) in PLATFORM_PERMISSIONS {
            assert_ne!(
                Protection::parse_levels(levels).base,
                ProtectionBase::Unknown,
                "{name}: {levels}"
            );
        }
    }

    #[test]
    fn table_has_at_least_900_entries() {
        assert!(
            PLATFORM_PERMISSIONS.len() >= 900,
            "{}",
            PLATFORM_PERMISSIONS.len()
        );
    }

    /// Writes `permtable.rs` from AOSP `core/res/AndroidManifest.xml`
    /// (android-16.0.0_r1) at `AEMU_AOSP_MANIFEST`. A name defined twice
    /// (feature-flagged variants) keeps the weaker level: the lower base,
    /// or on a tie every flag of both.
    #[test]
    #[ignore = "regenerates permtable.rs from a local AOSP file"]
    fn regenerate_permission_table() {
        use quick_xml::events::Event;
        use quick_xml::{Reader, XmlVersion};

        let path = std::env::var("AEMU_AOSP_MANIFEST").expect("AEMU_AOSP_MANIFEST");
        let bytes = std::fs::read(&path).unwrap();
        let sha = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
        let sha: String = sha.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        let text = String::from_utf8(bytes).unwrap();
        let mut reader = Reader::from_str(&text);
        let mut table: std::collections::BTreeMap<String, String> = Default::default();
        let mut count = 0usize;
        loop {
            match reader.read_event().unwrap() {
                Event::Start(e) | Event::Empty(e) if e.name().as_ref() == "permission" => {
                    let mut name = None;
                    let mut level = None;
                    for a in e.attributes() {
                        let a = a.unwrap();
                        let v = a
                            .normalized_value(XmlVersion::Implicit1_0)
                            .unwrap()
                            .into_owned();
                        match a.key.as_ref() {
                            "android:name" => name = Some(v),
                            "android:protectionLevel" => level = Some(v),
                            _ => {}
                        }
                    }
                    let name = name.expect("permission without a name");
                    let level = level.unwrap_or_else(|| "normal".to_string());
                    assert_ne!(
                        Protection::parse_levels(&level).base,
                        ProtectionBase::Unknown,
                        "{name}: {level}"
                    );
                    assert!(!name.contains(['"', '\\']), "{name}");
                    count += 1;
                    let merged = match table.remove(&name) {
                        None => level,
                        Some(old) => {
                            let (a, b) = (
                                Protection::parse_levels(&old),
                                Protection::parse_levels(&level),
                            );
                            if a.base.rank() != b.base.rank() {
                                if a.base.rank() < b.base.rank() {
                                    old
                                } else {
                                    level
                                }
                            } else {
                                let mut parts: Vec<&str> = old.split('|').collect();
                                for p in level.split('|') {
                                    if !parts.contains(&p) {
                                        parts.push(p);
                                    }
                                }
                                parts.join("|")
                            }
                        }
                    };
                    table.insert(name, merged);
                }
                Event::Eof => break,
                _ => {}
            }
        }
        let date = crate::report::today();
        let mut out = String::new();
        out.push_str(&format!(
            "// Generated by `regenerate_permission_table` (permissions.rs); do not edit.\n\
             //\n\
             // Source: https://android.googlesource.com/platform/frameworks/base/+/refs/tags/android-16.0.0_r1/core/res/AndroidManifest.xml\n\
             // Tag: android-16.0.0_r1\n\
             // Source SHA-256: {sha}\n\
             // Copyright (C) The Android Open Source Project, Apache License 2.0\n\
             // Generated: {:04}-{:02}-{:02}, from {count} <permission> elements ({} names;\n\
             // a name defined twice keeps the weaker level).\n\
             // Command: AEMU_AOSP_MANIFEST=<path to that file> cargo test -p aemu-apk \\\n\
             //   regenerate_permission_table -- --ignored\n\
             \n\
             /// Platform permissions and their `protectionLevel` text, sorted by name.\n\
             #[rustfmt::skip]\n\
             pub(crate) static PLATFORM_PERMISSIONS: &[(&str, &str)] = &[\n",
            date.0,
            date.1,
            date.2,
            table.len()
        ));
        for (name, level) in &table {
            out.push_str(&format!("    (\"{name}\", \"{level}\"),\n"));
        }
        out.push_str("];\n");
        let dest = concat!(env!("CARGO_MANIFEST_DIR"), "/src/permtable.rs");
        std::fs::write(dest, out).unwrap();
    }
}
