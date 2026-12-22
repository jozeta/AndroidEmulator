//! Installing a patched build (M7 D19.8): the installed version and
//! signers from `dumpsys package <pkg>`, the confirm, then `pm uninstall
//! <pkg>` and `adb install` (or `install-multiple` with the re-signed
//! splits), with no `-r` and no `-d`. Refused below API 24. The device
//! output is hostile: read through the bounded, first-wins section reader
//! of `aemu_adb::parse_dumpsys_package`.

use crate::state::uerr;
use aemu_adb::{Adb, AdbError, sanitize_line, valid_package_name};
use aemu_sdk::UserError;
use std::path::PathBuf;

/// The oldest API level a patched build installs on (APK Signature Scheme
/// v2 needs Android 7.0).
pub const MIN_INSTALL_API: u32 = 24;
/// The refusal below [`MIN_INSTALL_API`].
pub const NEEDS_ANDROID_7: &str = "Needs Android 7.0 or newer";
/// The tick an older patched build needs.
pub const OLDER_TICK: &str = "Install the older patched build";
/// The refusal of an older build without the tick.
pub const INSTALLED_NEWER: &str = "The installed version is newer";
/// Install's refusal when the device no longer shows what the confirm
/// showed (installed or not, and the version): the confirm named no
/// uninstall, or named another one.
pub const APP_CHANGED: &str = "The app changed on the device. Check again.";
/// Install's refusal when the patched set read now isn't the one the
/// confirm named (another package or patched version).
pub const SET_CHANGED: &str = "The patched APK changed. Check again.";
/// The first words of a failed install's next step once the uninstall ran.
pub const UNINSTALLED_NOTE: &str =
    "The original app was uninstalled and its data on the device is gone.";
/// The most signers kept from the dump.
const MAX_SIGNERS: usize = 16;
/// The longest signer text kept.
const MAX_SIGNER_TEXT: usize = 128;

/// The installed app as `dumpsys package` states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub version_code: u64,
    /// The signatures' short hashes as the dump prints them (plain text).
    pub signers: Vec<String>,
}

/// What the install confirm needs: the patched set and the app on the
/// device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallFacts {
    pub device: String,
    /// The base APK the install was asked for.
    pub apk: PathBuf,
    pub package: String,
    /// The patched build's versionCode.
    pub patched: u64,
    /// Its re-signed splits found beside it.
    pub splits: usize,
    /// The app on the device, `None` when it isn't installed.
    pub installed: Option<Installed>,
    /// The confirm's text ([`install_confirm`]).
    pub confirm: String,
    /// Whether the confirm needs the [`OLDER_TICK`] tick.
    pub needs_tick: bool,
}

/// The confirm before an install, and whether it needs the tick
/// [`OLDER_TICK`] (the installed version is newer). `installed` is the
/// installed versionCode, `None` when the app isn't installed.
pub fn install_confirm(
    package: &str,
    device: &str,
    installed: Option<u64>,
    patched: u64,
) -> (String, bool) {
    let package = sanitize_line(package, false);
    let device = sanitize_line(device, false);
    match installed {
        Some(a) => {
            let mut text = format!(
                "Uninstall `{package}` from `{device}` and install the patched build? The app's data on the device is removed. The patched build is signed with your local key."
            );
            let newer = a > patched;
            if newer {
                text.push_str(&format!(
                    " {INSTALLED_NEWER} ({a} > {patched}): tick “{OLDER_TICK}” to go on."
                ));
            }
            (text, newer)
        }
        None => (
            format!(
                "Install the patched build of `{package}` on `{device}`? The patched build is signed with your local key."
            ),
            false,
        ),
    }
}

/// Whether an image of API level `api_level` (the device's `target`, such
/// as `36` or `36.1`) takes a patched build. A level that isn't a number
/// (a preview's code name) is newer.
pub fn api_supported(api_level: &str) -> bool {
    let major = api_level.trim().split('.').next().unwrap_or("");
    match major.parse::<u32>() {
        Ok(n) if major.bytes().all(|b| b.is_ascii_digit()) => n >= MIN_INSTALL_API,
        _ => true,
    }
}

/// The installed app in `dumpsys package <pkg>` output: the first
/// `Package [<name>]` of its `Packages:` section (the one package the
/// command was asked about), or `None` when there is none.
pub fn parse_installed(dumpsys: &str) -> Option<Installed> {
    let mut lines = dumpsys
        .lines()
        .skip_while(|l| !(l.trim_end() == "Packages:" && !l.starts_with(' ')));
    lines.next()?;
    let header = lines.next()?;
    let name = header
        .strip_prefix("  Package [")?
        .split_once(']')
        .map(|(n, _)| n)?;
    installed_for(dumpsys, name)
}

/// The installed app `package` in `dumpsys package` output, `None` when
/// the output has no section for it.
pub(crate) fn installed_for(dumpsys: &str, package: &str) -> Option<Installed> {
    if !valid_package_name(package) {
        return None;
    }
    let info = aemu_adb::parse_dumpsys_package(dumpsys, package)?;
    let signers = info
        .signing
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(MAX_SIGNERS)
        .map(|s| {
            let mut s = sanitize_line(s, false);
            let mut end = s.len().min(MAX_SIGNER_TEXT);
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
            s
        })
        .collect();
    Some(Installed {
        version_code: info.version_code,
        signers,
    })
}

/// The installed app `package` on the device.
pub(crate) async fn installed_on(
    adb: &Adb,
    serial: &str,
    package: &str,
) -> Result<Option<Installed>, UserError> {
    let dump = adb.app_dump(serial, package).await.map_err(|e| {
        uerr(
            format!("Couldn't read {package} on the device"),
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    Ok(installed_for(&dump.text, package))
}

/// Whether the patched set read now (`package`, `patched`) is the one the
/// confirm named; [`SET_CHANGED`] otherwise.
pub(crate) fn set_matches_confirm(
    package: &str,
    patched: u64,
    confirmed_package: &str,
    confirmed_patched: u64,
) -> Result<(), UserError> {
    if package == confirmed_package && patched == confirmed_patched {
        Ok(())
    } else {
        Err(uerr(
            SET_CHANGED,
            "Nothing was uninstalled or installed.",
            "",
        ))
    }
}

/// The install after the confirm: `confirmed` is the installed app the
/// confirm showed, its version and signers (`None`: not installed, so it
/// named no uninstall). The device is read again, and anything else there
/// now (another version, other signers, installed or gone) is refused with
/// [`APP_CHANGED`] before anything runs. Then `pm uninstall` when the
/// confirm named it, and the install of `files` (base first) with no `-r`
/// and no `-d`. An installed newer version is refused unless
/// `accept_older`.
pub(crate) async fn install_on(
    adb: &Adb,
    serial: &str,
    package: &str,
    patched: u64,
    files: &[PathBuf],
    confirmed: Option<&Installed>,
    accept_older: bool,
) -> Result<(), UserError> {
    let installed = installed_on(adb, serial, package).await?;
    if installed.as_ref() != confirmed {
        return Err(uerr(
            APP_CHANGED,
            "Nothing was uninstalled or installed.",
            "",
        ));
    }
    if let Some(i) = &installed {
        if i.version_code > patched && !accept_older {
            return Err(uerr(
                format!("{INSTALLED_NEWER} ({} > {patched})", i.version_code),
                format!("Tick “{OLDER_TICK}” to go on."),
                "",
            ));
        }
        adb.uninstall(serial, package).await.map_err(|e| {
            let reason = match e {
                AdbError::DeviceRefused { reason } => reason,
                e => e.to_string(),
            };
            uerr(
                format!("Couldn't uninstall {package}"),
                "Nothing was installed. Uninstall it on the device (Settings > Apps) and try again.",
                reason,
            )
        })?;
    }
    let file_name = files.first().and_then(|p| p.file_name()).map_or_else(
        || "the patched APK".into(),
        |n| n.to_string_lossy().into_owned(),
    );
    let reason = match adb.install_multiple(serial, files).await {
        Ok(()) => return Ok(()),
        Err(AdbError::DeviceRefused { reason }) => reason,
        Err(e) => e.to_string(),
    };
    Err(install_failure(&file_name, &reason, installed.is_some()))
}

/// Whether [`install_on`]'s `pm uninstall` ran, from its result: it runs
/// only when the confirm named it (`named`), and an error after it says
/// so with [`UNINSTALLED_NOTE`].
pub(crate) fn uninstall_ran(done: &Result<(), UserError>, named: bool) -> bool {
    named
        && match done {
            Ok(()) => true,
            Err(e) => e.next_step.starts_with(UNINSTALLED_NOTE),
        }
}

/// A failed install of `file_name` with the device's answer `reason`
/// (mapped as Apps → Install APK maps it; the answer itself is the
/// error's details), its next step starting with [`UNINSTALLED_NOTE`]
/// when the original app was `uninstalled` first.
pub fn install_failure(file_name: &str, reason: &str, uninstalled: bool) -> UserError {
    let mut e = crate::tools::install_error(file_name, reason);
    if uninstalled {
        e.next_step = format!("{UNINSTALLED_NOTE} {}", e.next_step);
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_testkit::scripts::{
        DUMPSYS_PACKAGE_API30, DUMPSYS_PACKAGE_API34, DUMPSYS_PACKAGE_API36,
    };

    #[test]
    fn names_and_texts_exact() {
        assert_eq!(
            super::super::patched_name(
                "com.a",
                42,
                time::macros::datetime!(2026-12-21 09:05:07 UTC)
            ),
            "com.a-42-20261221T090507.apk"
        );
        let (text, tick) = install_confirm("com.a", "Pixel", Some(50), 42);
        assert!(text.starts_with("Uninstall `com.a` from `Pixel` and install the patched build? The app's data on the device is removed. The patched build is signed with your local key."));
        assert!(text.contains("The installed version is newer (50 > 42)") && tick);
        let (text, tick) = install_confirm("com.a", "Pixel", Some(42), 42);
        assert!(!text.contains("newer") && !tick);
        let (text, tick) = install_confirm("com.a", "Pixel", None, 42);
        assert_eq!(
            text,
            "Install the patched build of `com.a` on `Pixel`? The patched build is signed with your local key."
        );
        assert!(!tick);
        // A device name can't add lines to the confirm.
        let (text, _) = install_confirm("com.a", "Pix\nel", None, 1);
        assert!(!text.contains('\n'));
    }

    #[test]
    fn uninstall_ran_only_when_named_and_reached() {
        assert!(uninstall_ran(&Ok(()), true));
        assert!(!uninstall_ran(&Ok(()), false));
        let after = install_failure("x.apk", "INSTALL_FAILED_OLDER_SDK", true);
        assert!(uninstall_ran(&Err(after), true));
        let before = uerr(APP_CHANGED, "Nothing was uninstalled or installed.", "");
        assert!(!uninstall_ran(&Err(before), true));
    }

    #[test]
    fn api_levels() {
        assert!(!api_supported("23"));
        assert!(!api_supported("21"));
        assert!(api_supported("24"));
        assert!(api_supported("36.1"));
        assert!(api_supported("Baklava"));
    }

    #[test]
    fn parse_installed_fixtures_api_30_34_36() {
        assert_eq!(
            parse_installed(DUMPSYS_PACKAGE_API30),
            Some(Installed {
                version_code: 50,
                signers: vec!["3e8f1a2b".into()],
            })
        );
        // The hidden system package's version is not the installed one.
        assert_eq!(
            parse_installed(DUMPSYS_PACKAGE_API34),
            Some(Installed {
                version_code: 7,
                signers: vec!["a1b2c3d4".into()],
            })
        );
        assert_eq!(
            parse_installed(DUMPSYS_PACKAGE_API36),
            Some(Installed {
                version_code: 120_000,
                signers: vec!["0f1e2d3c".into(), "4b5a6978".into()],
            })
        );
        assert_eq!(installed_for(DUMPSYS_PACKAGE_API36, "com.b"), None);
        assert_eq!(parse_installed(""), None);
        assert_eq!(parse_installed("Packages:\n"), None);
        // Not installed: `dumpsys package` prints no Packages section.
        assert_eq!(
            parse_installed("Dexopt state:\n  Unable to find package: com.a\n"),
            None
        );
        // A name that isn't a package name is never asked for.
        assert_eq!(
            parse_installed("Packages:\n  Package [a b] (1):\n    versionCode=3\n"),
            None
        );
    }

    #[test]
    fn parse_installed_mutations_never_panic() {
        let mut x = 0x5EED_0036_u64;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n.max(1) as u64) as usize
        };
        let alphabet: &[u8] = b"Packages:[] \n=,{}versionCode0123456789signatures\xff\xc3";
        for base in [
            DUMPSYS_PACKAGE_API30,
            DUMPSYS_PACKAGE_API34,
            DUMPSYS_PACKAGE_API36,
        ] {
            let bytes = base.as_bytes();
            for _ in 0..1_500 {
                let mut b = bytes.to_vec();
                match next(3) {
                    // Truncation anywhere.
                    0 => b.truncate(next(bytes.len() + 1)),
                    // Byte flips from a hostile alphabet.
                    1 => {
                        for _ in 0..1 + next(16) {
                            let at = next(b.len());
                            b[at] = alphabet[next(alphabet.len())];
                        }
                    }
                    // A line repeated or dropped.
                    _ => {
                        let lines: Vec<&[u8]> = bytes.split(|&c| c == b'\n').collect();
                        let k = next(lines.len());
                        let mut out = Vec::new();
                        for (i, l) in lines.iter().enumerate() {
                            if i != k || next(2) == 0 {
                                out.extend_from_slice(l);
                                out.push(b'\n');
                            }
                            if i == k {
                                out.extend_from_slice(l);
                                out.push(b'\n');
                            }
                        }
                        b = out;
                    }
                }
                let text = String::from_utf8_lossy(&b);
                if let Some(i) = parse_installed(&text) {
                    assert!(i.signers.len() <= MAX_SIGNERS);
                    assert!(i.signers.iter().all(|s| s.len() <= MAX_SIGNER_TEXT));
                }
            }
        }
        // Random text.
        for _ in 0..2_000 {
            let n = next(300);
            let b: Vec<u8> = (0..n).map(|_| alphabet[next(alphabet.len())]).collect();
            let _ = parse_installed(&String::from_utf8_lossy(&b));
        }
        // A huge signer list stays capped.
        let many: Vec<String> = (0..1000).map(|i| format!("{i:08x}")).collect();
        let big = DUMPSYS_PACKAGE_API30.replace("[3e8f1a2b]", &format!("[{}]", many.join(", ")));
        let i = parse_installed(&big).unwrap();
        assert!(i.signers.len() <= MAX_SIGNERS);
    }
}
