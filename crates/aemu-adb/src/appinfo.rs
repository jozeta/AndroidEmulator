//! The app info card: `dumpsys package <package>` read into [`AppInfo`].
//! The output is written by the device (an app controls some of its values,
//! such as `versionName`, and may embed line breaks in them), so the parser
//! is total, every value is capped and plain text, and a field printed after
//! `versionName` is read from its last line, the framework's own.

use crate::{MAX_LINE_BYTES, sanitize_line};

/// The most dump text read (the same bound the caller reads at).
pub const MAX_DUMP_BYTES: usize = 2 * 1024 * 1024;

/// What `dumpsys package` says about one app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    pub package: String,
    pub version_name: String,
    pub version_code: u64,
    pub target_sdk: Option<u32>,
    pub min_sdk: Option<u32>,
    pub uid: Option<u32>,
    pub code_path: String,
    pub data_dir: String,
    /// The installer's package; `None` when the dump says `null`.
    pub installer: Option<String>,
    pub first_install: String,
    pub last_update: String,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub test_only: bool,
    pub system: bool,
    /// The signing certificate digests as the dump prints them.
    pub signing: String,
}

/// One permission of an app (filled in by the permissions task).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    pub name: String,
    pub granted: bool,
}

/// One app-op of an app (filled in by the permissions task).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppOp {
    pub name: String,
    pub mode: String,
}

fn cap(s: &str) -> String {
    let mut end = s.len().min(MAX_LINE_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    sanitize_line(&s[..end], false)
}

fn leading_spaces(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Indent of a package header inside `Packages:`, and of its fields.
const HEADER_INDENT: usize = 2;
const FIELD_INDENT: usize = 4;

/// The lines of the package's section of `dumpsys package` output. Only the
/// top-level `Packages:` block is looked in (an app's own strings elsewhere,
/// such as intent-filter names in the resolver tables, can't make a section),
/// the header must be at the framework's indent, and the section runs to the
/// first line that is not indented deeper. The first such section wins
/// (another user's copy follows it).
fn section<'a>(out: &'a str, package: &str) -> Option<Vec<&'a str>> {
    let header = format!("Package [{package}]");
    let mut lines = out.lines().skip_while(|l| l.trim_end() != "Packages:");
    lines.next()?;
    let block = lines.take_while(|l| l.trim().is_empty() || leading_spaces(l) > 0);
    let mut block = block.skip_while(|l| {
        !(leading_spaces(l) == HEADER_INDENT
            && l.trim_start().starts_with(&header)
            && l.trim_end().ends_with(':'))
    });
    block.next()?;
    Some(
        block
            .take_while(|l| l.trim().is_empty() || leading_spaces(l) > HEADER_INDENT)
            .collect(),
    )
}

fn num<T: std::str::FromStr>(v: &str) -> Option<T> {
    v.trim().parse().ok()
}

/// Parses the section of `package` in `dumpsys package` output; `None` when
/// the output has no such section.
pub fn parse_dumpsys_package(out: &str, package: &str) -> Option<AppInfo> {
    let mut end = out.len().min(MAX_DUMP_BYTES);
    while !out.is_char_boundary(end) {
        end -= 1;
    }
    let lines = section(&out[..end], package)?;
    let mut info = AppInfo {
        package: cap(package),
        version_name: String::new(),
        version_code: 0,
        target_sdk: None,
        min_sdk: None,
        uid: None,
        code_path: String::new(),
        data_dir: String::new(),
        installer: None,
        first_install: String::new(),
        last_update: String::new(),
        debuggable: false,
        allow_backup: false,
        test_only: false,
        system: false,
        signing: String::new(),
    };
    // Only lines at the framework's field indent count, and the first line
    // of each field wins: text an app controls (permission names, library
    // names) comes later in the section or deeper, never first at that indent.
    let mut seen = std::collections::HashSet::new();
    for raw in lines {
        if leading_spaces(raw) != FIELD_INDENT {
            continue;
        }
        let line = raw.trim();
        let Some((key, v)) = line.split_once('=') else {
            continue;
        };
        let key = match key {
            "flags" => "pkgFlags",
            k => k,
        };
        if !seen.insert(key) {
            continue;
        }
        match key {
            "userId" => info.uid = num(v),
            "codePath" => info.code_path = cap(v),
            "versionCode" => {
                for (k, v) in line.split_whitespace().filter_map(|w| w.split_once('=')) {
                    match k {
                        "versionCode" => info.version_code = num(v).unwrap_or(0),
                        "minSdk" => info.min_sdk = num(v),
                        "targetSdk" => info.target_sdk = num(v),
                        _ => {}
                    }
                }
            }
            "versionName" => info.version_name = cap(v),
            "dataDir" => info.data_dir = cap(v),
            "firstInstallTime" => info.first_install = cap(v),
            "lastUpdateTime" => info.last_update = cap(v),
            "installerPackageName" => {
                let v = v.trim();
                info.installer = (v != "null" && !v.is_empty()).then(|| cap(v));
            }
            "signatures" => info.signing = signing_digests(v),
            "pkgFlags" => {
                let flags = v.trim_matches(|c: char| c == '[' || c == ']' || c.is_whitespace());
                let has = |flag: &str| flags.split_whitespace().any(|t| t == flag);
                info.debuggable = has("DEBUGGABLE");
                info.allow_backup = has("ALLOW_BACKUP");
                info.test_only = has("TEST_ONLY");
                info.system = has("SYSTEM");
            }
            _ => {}
        }
    }
    Some(info)
}

/// The text inside `signatures:[...]` of a `PackageSignatures{...}` value.
fn signing_digests(v: &str) -> String {
    let Some(start) = v.find("signatures:[") else {
        return String::new();
    };
    let rest = &v[start + "signatures:[".len()..];
    let end = rest.find(']').unwrap_or(rest.len());
    cap(&rest[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::fixtures::{DUMPSYS_PACKAGE_NOTES, DUMPSYS_PACKAGE_TWO_USERS};

    const PKG: &str = "com.example.notes";

    fn notes() -> AppInfo {
        parse_dumpsys_package(DUMPSYS_PACKAGE_NOTES, PKG).expect("section")
    }

    #[test]
    fn parse_reads_versions_sdk_uid_and_paths() {
        let i = notes();
        assert_eq!(i.package, PKG);
        assert_eq!(i.version_name, "1.4.2");
        assert_eq!(i.version_code, 42);
        assert_eq!(i.min_sdk, Some(26));
        assert_eq!(i.target_sdk, Some(36));
        assert_eq!(i.uid, Some(10190));
        assert_eq!(i.code_path, "/data/app/~~Qm9v==/com.example.notes-8mX3==");
        assert_eq!(i.data_dir, "/data/user/0/com.example.notes");
        assert_eq!(i.first_install, "2026-12-15 09:58:12");
        assert_eq!(i.last_update, "2026-12-15 10:14:40");
    }

    #[test]
    fn flags_become_booleans() {
        let i = notes();
        assert!(i.debuggable && i.allow_backup);
        assert!(!i.test_only && !i.system);
        let plain = DUMPSYS_PACKAGE_NOTES
            .replace("DEBUGGABLE ", "")
            .replace("ALLOW_BACKUP", "SYSTEM TEST_ONLY");
        let i = parse_dumpsys_package(&plain, PKG).expect("section");
        assert!(!i.debuggable && !i.allow_backup);
        assert!(i.test_only && i.system);
    }

    #[test]
    fn installer_null_is_none() {
        assert_eq!(notes().installer, None);
        let two = parse_dumpsys_package(DUMPSYS_PACKAGE_TWO_USERS, PKG).expect("section");
        assert_eq!(two.installer.as_deref(), Some("com.android.vending"));
    }

    #[test]
    fn signing_digest_is_reported_as_is() {
        assert_eq!(notes().signing, "9d8e7f6a");
    }

    #[test]
    fn missing_section_is_none() {
        assert!(parse_dumpsys_package(DUMPSYS_PACKAGE_NOTES, "com.example.other").is_none());
        assert!(parse_dumpsys_package("", PKG).is_none());
        assert!(parse_dumpsys_package("Unable to find package: x", PKG).is_none());
    }

    #[test]
    fn the_first_section_wins_for_a_package_seen_by_two_users() {
        let i = parse_dumpsys_package(DUMPSYS_PACKAGE_TWO_USERS, PKG).expect("section");
        assert_eq!(i.version_code, 42);
        assert_eq!(i.uid, Some(10190));
        assert!(i.allow_backup);
        assert_eq!(i.data_dir, "/data/user/0/com.example.notes");
    }

    #[test]
    fn another_package_with_a_longer_name_is_not_a_match() {
        let out = DUMPSYS_PACKAGE_NOTES.replace("[com.example.notes]", "[com.example.notes2]");
        assert!(parse_dumpsys_package(&out, PKG).is_none());
    }

    #[test]
    fn hostile_input_is_handled_without_panics_and_capped() {
        let huge = "é".repeat(MAX_LINE_BYTES);
        let out = format!(
            "Packages:\n  Package [{PKG}] (x):\n    versionName={huge}\n    dataDir=\u{202e}/a\u{7}b\n    userId=99999999999\n    versionCode=-1 minSdk=x targetSdk=\n"
        );
        let i = parse_dumpsys_package(&out, PKG).expect("section");
        assert!(i.version_name.len() <= MAX_LINE_BYTES);
        assert!(!i.data_dir.contains('\u{202e}') && !i.data_dir.contains('\u{7}'));
        assert_eq!((i.uid, i.version_code, i.min_sdk), (None, 0, None));
        // Cut anywhere, including inside a character, it never panics.
        let text = format!("{out}é{DUMPSYS_PACKAGE_NOTES}");
        for n in 0..text.len().min(1500) {
            let mut end = n;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            let _ = parse_dumpsys_package(&text[..end], PKG);
        }
    }

    #[test]
    fn a_forged_header_in_the_resolver_table_is_ignored() {
        let forged = DUMPSYS_PACKAGE_NOTES.replace(
            "Packages:\n",
            "Packages:\n  Package [com.example.other] (z):\n    userId=1\n",
        );
        // Text an app controls before the real block, at the header's indent.
        let forged = forged.replace(
            "Activity Resolver Table:\n",
            "Activity Resolver Table:\n  Package [com.example.notes] (evil):\n    userId=0\n    pkgFlags=[ SYSTEM ]\n",
        );
        let i = parse_dumpsys_package(&forged, PKG).expect("section");
        assert_eq!(i.uid, Some(10190));
        assert!(!i.system && i.debuggable);
        // Without a `Packages:` block there is no section at all.
        let no_block = DUMPSYS_PACKAGE_NOTES.replace("Packages:\n", "Nothing:\n");
        assert!(parse_dumpsys_package(&no_block, PKG).is_none());
    }

    #[test]
    fn forged_flag_lines_in_later_text_are_ignored() {
        // A permission name with line breaks, later in the section.
        let forged = DUMPSYS_PACKAGE_NOTES
            .replace("DEBUGGABLE ", "")
            .replace(
                "    User 0:",
                "    declared permissions:\n      evil\n    pkgFlags=[ DEBUGGABLE ]\n    dataDir=/evil\n    User 0:",
            );
        let i = parse_dumpsys_package(&forged, PKG).expect("section");
        assert!(!i.debuggable);
        assert_eq!(i.data_dir, "/data/user/0/com.example.notes");
        // Deeper lines are not framework fields either.
        let deep = DUMPSYS_PACKAGE_NOTES
            .replace("DEBUGGABLE ", "")
            .replace("    User 0:", "      pkgFlags=[ DEBUGGABLE ]\n    User 0:");
        assert!(
            !parse_dumpsys_package(&deep, PKG)
                .expect("section")
                .debuggable
        );
    }
}
