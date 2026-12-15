//! The app info card: `dumpsys package <package>` read into [`AppInfo`].
//! The output is written by the device (an app controls some of its values,
//! such as `versionName`, and may embed line breaks in them), so the parser
//! is total, every value is capped and plain text, and it does not guess which
//! of two competing lines is the framework's: output with a repeated field,
//! an unexpected line after `versionName`, a missing core field or a second
//! `Packages:` block or package header is marked [`AppInfo::tampered`].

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
    /// The report has extra or repeated lines, so an app may have forged the
    /// values above (the flags in particular); show them with a warning.
    pub tampered: bool,
}

/// Whether a permission is granted at install time or asked at run time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermKind {
    Install,
    Runtime,
}

/// One permission an app asks for. A requested permission with no state in
/// the dump is listed as a runtime permission that is not granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    pub name: String,
    pub kind: PermKind,
    pub granted: bool,
}

/// One app-op of an app and its mode as the device prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppOp {
    pub name: String,
    pub mode: String,
}

/// The modes `cmd appops set` is given: a fixed list, never device text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppOpMode {
    Allow,
    Ignore,
    Deny,
    Default,
    Foreground,
}

impl AppOpMode {
    pub const ALL: [Self; 5] = [
        Self::Allow,
        Self::Ignore,
        Self::Deny,
        Self::Default,
        Self::Foreground,
    ];

    /// The argument `cmd appops set` takes.
    pub fn as_arg(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ignore => "ignore",
            Self::Deny => "deny",
            Self::Default => "default",
            Self::Foreground => "foreground",
        }
    }

    /// The mode a device printed, when it is one of the five.
    pub fn from_arg(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_arg() == s)
    }
}

/// Most permissions and app-ops read of one app.
pub const MAX_PERMISSIONS: usize = 500;
pub const MAX_APP_OPS: usize = 200;
const MAX_NAME_BYTES: usize = 255;

/// A permission name: letters, digits, `_` and `.`, starting with a letter
/// (so it can't be read as an option and can't carry shell or line syntax).
pub fn valid_permission(s: &str) -> bool {
    s.len() <= MAX_NAME_BYTES
        && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// An app-op name as `cmd appops` prints it: `COARSE_LOCATION`.
pub fn valid_app_op(s: &str) -> bool {
    s.len() <= 64
        && s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
        && s.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// The app-ops of `cmd appops get <package>` (`CAMERA: allow; time=...`), at
/// most [`MAX_APP_OPS`]; lines that aren't one op are skipped.
pub fn parse_app_ops(out: &str) -> Vec<AppOp> {
    let mut ops = vec![];
    for line in out.lines() {
        let Some((name, rest)) = line.split_once(": ") else {
            continue;
        };
        if !valid_app_op(name) {
            continue;
        }
        if ops.iter().any(|o: &AppOp| o.name == name) {
            continue;
        }
        let mode = rest.split(';').next().unwrap_or("").trim();
        let mode = mode.split_whitespace().next().unwrap_or("");
        ops.push(AppOp {
            name: name.to_owned(),
            mode: cap(mode).chars().take(32).collect(),
        });
        if ops.len() >= MAX_APP_OPS {
            break;
        }
    }
    ops
}

enum Block {
    None,
    Requested,
    Install,
    Runtime,
}

/// The permissions of a package section and whether its permission lines
/// look forged. Blocks are read only at the framework's indents; a header
/// that appears twice, a state line in the list of requested names, a name
/// that can't be a permission or a name given twice is tampering. Only the
/// first user's runtime block counts.
fn scan_permissions(lines: &[&str]) -> (Vec<Permission>, bool) {
    let mut tampered = false;
    let mut block = Block::None;
    let mut in_user0 = false;
    let (mut n_req, mut n_install, mut n_user0, mut n_runtime) = (0, 0, 0, 0);
    let mut requested: Vec<String> = vec![];
    let mut states: Vec<Permission> = vec![];
    // A state line that isn't one (odd name, no `granted=`) is skipped. A name
    // given twice is merged below.
    let mut state = |t: &str, kind: PermKind| {
        let Some((name, rest)) = t.split_once(':') else {
            return;
        };
        let rest = rest.trim_start();
        let granted = rest.starts_with("granted=true");
        if !valid_permission(name) || !(granted || rest.starts_with("granted=false")) {
            return;
        }
        if states.len() < 2 * MAX_PERMISSIONS {
            states.push(Permission {
                name: name.to_owned(),
                kind,
                granted,
            });
        }
    };
    for raw in lines {
        let t = raw.trim();
        match leading_spaces(raw) {
            FIELD_INDENT => {
                in_user0 = false;
                block = Block::None;
                if t == "requested permissions:" {
                    n_req += 1;
                    block = Block::Requested;
                } else if t == "install permissions:" {
                    n_install += 1;
                    block = Block::Install;
                } else if t.starts_with("User 0:") {
                    n_user0 += 1;
                    in_user0 = true;
                }
            }
            6 if in_user0 => {
                if t == "runtime permissions:" {
                    n_runtime += 1;
                    block = Block::Runtime;
                } else {
                    block = Block::None;
                }
            }
            6 => match block {
                Block::Requested => {
                    // `name` or `name: restricted=true`; anything else is skipped.
                    let name = t.split(':').next().unwrap_or("").trim();
                    if valid_permission(name) && requested.len() < MAX_PERMISSIONS {
                        requested.push(name.to_owned());
                    }
                }
                Block::Install => state(t, PermKind::Install),
                _ => {}
            },
            8 if matches!(block, Block::Runtime) => state(t, PermKind::Runtime),
            _ => {}
        }
    }
    tampered |= n_req > 1 || n_install > 1 || n_user0 > 1 || n_runtime > 1;
    // One name, one state: the same name with another kind or value is a
    // forged line (one of them is, and which is not known), and the runtime
    // state is the one shown.
    let mut merged: Vec<Permission> = vec![];
    for p in states {
        match merged.iter_mut().find(|m| m.name == p.name) {
            None => merged.push(p),
            Some(m) => {
                if m.kind != p.kind || m.granted != p.granted {
                    tampered = true;
                    if p.kind == PermKind::Runtime && m.kind != PermKind::Runtime {
                        *m = p;
                    }
                }
            }
        }
    }
    merged.truncate(MAX_PERMISSIONS);
    let states = merged;
    let mut out: Vec<Permission> = vec![];
    for name in requested {
        if out.iter().any(|p| p.name == name) {
            continue;
        }
        out.push(match states.iter().find(|p| p.name == name) {
            Some(p) => p.clone(),
            None => Permission {
                name,
                kind: PermKind::Runtime,
                granted: false,
            },
        });
    }
    for p in states {
        if out.len() < MAX_PERMISSIONS && !out.iter().any(|o| o.name == p.name) {
            out.push(p);
        }
    }
    (out, tampered)
}

/// The permissions of the package's section in `dumpsys package` output
/// (empty when there is none).
pub fn parse_permissions(dump: &str, package: &str) -> Vec<Permission> {
    let mut end = dump.len().min(MAX_DUMP_BYTES);
    while !dump.is_char_boundary(end) {
        end -= 1;
    }
    section(&dump[..end], package).map_or_else(Vec::new, |(lines, _)| scan_permissions(&lines).0)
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

/// The lines of the package's section of `dumpsys package` output, and
/// whether the output has more than one `Packages:` block or package header.
/// Only the top-level `Packages:` block is looked in (an app's own strings
/// elsewhere, such as intent-filter names in the resolver tables, can't make
/// a section), the header must be at the framework's indent, and the section
/// runs to the first line that is not indented deeper.
fn section<'a>(out: &'a str, package: &str) -> Option<(Vec<&'a str>, bool)> {
    let header = format!("Package [{package}]");
    let is_packages = |l: &&str| l.trim_end() == "Packages:" && !l.starts_with(' ');
    let blocks = out.lines().filter(is_packages).count();
    let mut lines = out.lines().skip_while(|l| !is_packages(l));
    lines.next()?;
    let block: Vec<&str> = lines
        .take_while(|l| l.trim().is_empty() || leading_spaces(l) > 0)
        .collect();
    let is_header = |l: &str| {
        leading_spaces(l) == HEADER_INDENT
            && l.trim_start().starts_with(&header)
            && l.trim_end().ends_with(':')
    };
    let first = block.iter().position(|l| is_header(l))?;
    let headers = block.iter().filter(|l| is_header(l)).count();
    let lines = block[first + 1..]
        .iter()
        .copied()
        .take_while(|l| l.trim().is_empty() || leading_spaces(l) > HEADER_INDENT)
        .collect();
    Some((lines, blocks > 1 || headers > 1))
}

/// The field keys of a package section (indent 4) as the framework prints
/// them; the line after `versionName` must be one of them.
const KNOWN_KEYS: &[&str] = &[
    "userId",
    "pkg",
    "codePath",
    "resourcePath",
    "legacyNativeLibraryDir",
    "extractNativeLibs",
    "primaryCpuAbi",
    "secondaryCpuAbi",
    "versionCode",
    "minExtensionVersions",
    "versionName",
    "usesNonSdkApi",
    "splits",
    "apkSigningVersion",
    "flags",
    "privateFlags",
    "pkgFlags",
    "forceQueryable",
    "queriesPackages",
    "queriesIntents",
    "dataDir",
    "supportsScreens",
    "timeStamp",
    "lastUpdateTime",
    "firstInstallTime",
    "installerPackageName",
    "signatures",
    "installPermissionsFixed",
];

/// The fields every real section has (`flags` or `pkgFlags` is also needed).
const REQUIRED_KEYS: &[&str] = &["userId", "versionName"];

/// Keys the card reads that the framework never prints right after
/// `versionName`: one there is an app's line break in it.
const NEVER_NEXT: &[&str] = &[
    "userId",
    "codePath",
    "versionCode",
    "dataDir",
    "firstInstallTime",
    "lastUpdateTime",
    "installerPackageName",
    "signatures",
    "flags",
    "pkgFlags",
];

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
    let (lines, mut tampered) = section(&out[..end], package)?;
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
        tampered: false,
    };
    // Only lines at the framework's field indent count, and the first line
    // of each field wins: text an app controls (permission names, library
    // names) comes later in the section or deeper, never first at that indent.
    let mut seen = std::collections::HashSet::new();
    let mut after_version = false;
    tampered |= scan_permissions(&lines).1;
    for raw in lines.iter().copied() {
        let field = leading_spaces(raw) == FIELD_INDENT;
        let raw_key = raw.trim().split_once('=').map(|(k, _)| k);
        // After `versionName` comes another `key=value` field of the
        // framework's, never one the card reads: an app's own line breaks in
        // the name show up as anything else. New fields are fine.
        if after_version && !(field && raw_key.is_some_and(|k| !NEVER_NEXT.contains(&k))) {
            tampered = true;
        }
        after_version = field && raw_key == Some("versionName");
        if !field {
            continue;
        }
        let line = raw.trim();
        let Some((key, v)) = line.split_once('=') else {
            continue;
        };
        // A repeated field: one of the two is forged, and which is not known.
        if KNOWN_KEYS.contains(&key) && !seen.insert(key) {
            tampered = true;
            continue;
        }
        let key = match key {
            "flags" => "pkgFlags",
            k => k,
        };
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
    tampered |= !REQUIRED_KEYS.iter().all(|k| seen.contains(k))
        || !(seen.contains("flags") || seen.contains("pkgFlags"));
    info.tampered = tampered;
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

    fn tampered(out: &str) -> bool {
        parse_dumpsys_package(out, PKG).expect("section").tampered
    }

    #[test]
    fn the_real_fixture_is_not_tampered() {
        assert!(!notes().tampered);
    }

    #[test]
    fn line_breaks_in_version_name_mark_the_card_tampered() {
        let forged = DUMPSYS_PACKAGE_NOTES.replace(
            "versionName=1.4.2",
            "versionName=1.4.2\n    pkgFlags=[ SYSTEM ]\n    dataDir=/evil",
        );
        assert!(tampered(&forged));
        let junk = DUMPSYS_PACKAGE_NOTES.replace("versionName=1.4.2", "versionName=1\n    evil");
        assert!(tampered(&junk));
        let code =
            DUMPSYS_PACKAGE_NOTES.replace("versionName=1.4.2", "versionName=1\n    codePath=/evil");
        assert!(tampered(&code));
        let truncating = DUMPSYS_PACKAGE_NOTES.replace("versionName=1.4.2", "versionName=1\nx");
        assert!(tampered(&truncating));
    }

    #[test]
    fn a_repeated_field_or_a_later_forged_line_marks_it_tampered() {
        let later =
            DUMPSYS_PACKAGE_NOTES.replace("    User 0:", "    pkgFlags=[ SYSTEM ]\n    User 0:");
        assert!(tampered(&later));
    }

    #[test]
    fn a_second_packages_block_or_header_marks_it_tampered() {
        let block = format!("{DUMPSYS_PACKAGE_NOTES}Packages:\n  Package [x] (y):\n    userId=1\n");
        assert!(tampered(&block));
        let two = parse_dumpsys_package(DUMPSYS_PACKAGE_TWO_USERS, PKG).expect("section");
        assert!(two.tampered);
    }

    fn perms() -> Vec<Permission> {
        parse_permissions(DUMPSYS_PACKAGE_NOTES, PKG)
    }

    fn find<'a>(p: &'a [Permission], name: &str) -> &'a Permission {
        p.iter()
            .find(|x| x.name == format!("android.permission.{name}"))
            .expect(name)
    }

    #[test]
    fn permissions_are_split_by_kind_and_state() {
        let p = perms();
        assert_eq!(p.len(), 4);
        let net = find(&p, "INTERNET");
        assert_eq!((net.kind, net.granted), (PermKind::Install, true));
        let cam = find(&p, "CAMERA");
        assert_eq!((cam.kind, cam.granted), (PermKind::Runtime, true));
        let loc = find(&p, "ACCESS_FINE_LOCATION");
        assert_eq!((loc.kind, loc.granted), (PermKind::Runtime, false));
        // Requested, no state printed: not granted.
        let contacts = find(&p, "READ_CONTACTS");
        assert_eq!(
            (contacts.kind, contacts.granted),
            (PermKind::Runtime, false)
        );
        assert!(!notes().tampered);
    }

    #[test]
    fn permission_names_and_app_op_names_are_checked() {
        assert!(valid_permission("android.permission.CAMERA"));
        assert!(valid_permission("com.example.notes.permission.C2D_MESSAGE"));
        for bad in ["", "-x", "CAMERA;reboot", "a b", "a\nb", ".x", "x$y", "é"] {
            assert!(!valid_permission(bad), "{bad:?}");
        }
        assert!(!valid_permission(&format!("a{}", "b".repeat(300))));
        assert!(valid_app_op("COARSE_LOCATION") && valid_app_op("READ_CLIPBOARD"));
        for bad in ["", "camera", "-X", "A B", "A;B", "1A", "A\n"] {
            assert!(!valid_app_op(bad), "{bad:?}");
        }
    }

    #[test]
    fn app_op_modes_map_to_arguments() {
        let all = [
            (AppOpMode::Allow, "allow"),
            (AppOpMode::Ignore, "ignore"),
            (AppOpMode::Deny, "deny"),
            (AppOpMode::Default, "default"),
            (AppOpMode::Foreground, "foreground"),
        ];
        for (m, arg) in all {
            assert_eq!(m.as_arg(), arg);
            assert_eq!(AppOpMode::from_arg(arg), Some(m));
        }
        assert_eq!(AppOpMode::from_arg("reboot"), None);
        assert_eq!(AppOpMode::from_arg("Allow"), None);
    }

    #[test]
    fn app_ops_parse() {
        let ops = parse_app_ops(aemu_testkit::fixtures::APPOPS_GET_NOTES);
        let got: Vec<(&str, &str)> = ops.iter().map(|o| (&*o.name, &*o.mode)).collect();
        assert_eq!(
            got,
            [
                ("CAMERA", "allow"),
                ("COARSE_LOCATION", "ignore"),
                ("READ_CLIPBOARD", "allow")
            ]
        );
        assert!(parse_app_ops("No operations.\n").is_empty());
        let many: String = (0..500).map(|n| format!("OP_{n}: allow\n")).collect();
        assert_eq!(parse_app_ops(&many).len(), 200);
    }

    #[test]
    fn a_forged_permission_line_marks_the_card_tampered() {
        let last = "      android.permission.READ_CONTACTS\n";
        // A permission name with line breaks that forges a framework header.
        let forged = DUMPSYS_PACKAGE_NOTES.replace(
            last,
            &format!(
                "{last}    install permissions:\n      android.permission.CAMERA: granted=true\n"
            ),
        );
        assert!(tampered(&forged));
        // A state line inside the requested block is skipped, not trusted.
        let state = DUMPSYS_PACKAGE_NOTES.replace(
            last,
            &format!("{last}      android.permission.CAMERA: granted=true\n"),
        );
        assert!(!tampered(&state));
        let p = parse_permissions(&state, PKG);
        assert!(find(&p, "CAMERA").granted && p.len() == 4);
        // A forged field line from a later permission name.
        let field =
            DUMPSYS_PACKAGE_NOTES.replace(last, &format!("{last}    pkgFlags=[ SYSTEM ]\n"));
        assert!(tampered(&field));
        // A name that cannot be a permission, and a second state for one,
        // are only skipped (the first state wins).
        let odd =
            DUMPSYS_PACKAGE_NOTES.replace("android.permission.INTERNET: granted", "a;b: granted");
        assert!(!tampered(&odd));
        assert!(parse_permissions(&odd, PKG).iter().all(|p| p.name != "a;b"));
        let net = "      android.permission.INTERNET: granted=true\n";
        let dup = DUMPSYS_PACKAGE_NOTES.replace(
            net,
            &format!("{net}      android.permission.INTERNET: granted=false\n"),
        );
        assert!(tampered(&dup));
        assert!(find(&parse_permissions(&dup, PKG), "INTERNET").granted);
        // A second runtime block.
        let rt = DUMPSYS_PACKAGE_NOTES.replace(
            "      gids=[3003]\n",
            "      runtime permissions:\n      gids=[3003]\n",
        );
        assert!(tampered(&rt));
    }

    #[test]
    fn one_permission_with_two_states_marks_the_card_tampered() {
        // A forged install block (the real one removed) says the runtime
        // permission is granted; the runtime block says it is not.
        let no_install = DUMPSYS_PACKAGE_NOTES.replace(
            "    install permissions:\n      android.permission.INTERNET: granted=true\n",
            "",
        );
        let last = "      android.permission.READ_CONTACTS\n";
        let forged = no_install.replace(
            last,
            &format!("{last}    install permissions:\n      android.permission.ACCESS_FINE_LOCATION: granted=true\n"),
        );
        assert!(tampered(&forged));
        let p = parse_permissions(&forged, PKG);
        let loc = find(&p, "ACCESS_FINE_LOCATION");
        assert_eq!((loc.kind, loc.granted), (PermKind::Runtime, false));
        // The same state twice is only a repeat.
        let net = "      android.permission.INTERNET: granted=true\n";
        let same = DUMPSYS_PACKAGE_NOTES.replace(net, &format!("{net}{net}"));
        assert!(!tampered(&same));
    }

    #[test]
    fn requested_permissions_may_carry_a_suffix() {
        let restricted = DUMPSYS_PACKAGE_NOTES.replace(
            "      android.permission.READ_CONTACTS\n",
            "      android.permission.READ_CONTACTS: restricted=true\n      weird line here\n",
        );
        assert!(!tampered(&restricted));
        let p = parse_permissions(&restricted, PKG);
        assert_eq!(p.len(), 4);
        assert!(!find(&p, "READ_CONTACTS").granted);
    }

    #[test]
    fn new_fields_and_either_flags_line_are_not_tampering() {
        let new_key = DUMPSYS_PACKAGE_NOTES.replace(
            "usesNonSdkApi=false",
            "someNewField=1\n    usesNonSdkApi=false",
        );
        assert!(!tampered(&new_key));
        let only_pkg_flags = DUMPSYS_PACKAGE_NOTES.replace(
            "    flags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]\n",
            "",
        );
        assert!(!tampered(&only_pkg_flags));
        let no_flags = only_pkg_flags.replace("    pkgFlags=", "    other=");
        assert!(tampered(&no_flags));
    }

    #[test]
    fn only_a_packages_line_at_column_zero_counts() {
        let indented = DUMPSYS_PACKAGE_NOTES.replace(
            "Activity Resolver Table:\n",
            "Activity Resolver Table:\n  Packages:\n",
        );
        let i = parse_dumpsys_package(&indented, PKG).expect("section");
        assert!(!i.tampered);
        assert_eq!(i.uid, Some(10190));
    }

    #[test]
    fn only_a_packages_line_at_column_zero_counts_in_the_count() {
        let more = format!("{DUMPSYS_PACKAGE_NOTES}  Packages:\n");
        assert!(!tampered(&more));
    }

    #[test]
    fn app_ops_with_a_repeated_name_keep_the_first() {
        let ops = parse_app_ops("CAMERA: allow\nCAMERA: deny\nMIC: ignore\n");
        let got: Vec<(&str, &str)> = ops.iter().map(|o| (&*o.name, &*o.mode)).collect();
        assert_eq!(got, [("CAMERA", "allow"), ("MIC", "ignore")]);
    }

    #[test]
    fn only_the_first_users_runtime_state_is_read() {
        let two = DUMPSYS_PACKAGE_NOTES.replace(
            "      gids=[3003]\n",
            "      gids=[3003]\n    User 10: x=1\n      runtime permissions:\n        android.permission.READ_CONTACTS: granted=true\n",
        );
        let p = parse_permissions(&two, PKG);
        assert!(!find(&p, "READ_CONTACTS").granted);
    }

    #[test]
    fn hostile_permission_text_is_handled_without_panics() {
        let text = format!(
            "Packages:\n  Package [com.example.notes] (x):\n    requested permissions:\n      \u{202e}é\n{DUMPSYS_PACKAGE_NOTES}"
        );
        for n in 0..text.len().min(3000) {
            let mut end = n;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            let _ = parse_permissions(&text[..end], PKG);
        }
        let many: String = (0..2000)
            .map(|n| format!("      android.permission.P{n}\n"))
            .collect();
        let big = DUMPSYS_PACKAGE_NOTES.replace("      android.permission.INTERNET\n", &many);
        assert!(parse_permissions(&big, PKG).len() <= MAX_PERMISSIONS);
    }
}
