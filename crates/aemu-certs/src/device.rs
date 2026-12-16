//! Device side of system CA installation on Research (rooted) devices: the
//! fixed `inject.sh` and `status.sh` scripts, their arguments, the parsers of
//! their output and the evaluation of a device's trust state.
//!
//! House rule for device scripts: the script text is a constant; every value
//! (mode, marker, file names) goes in as its own positional argument after
//! the `$0` placeholder `sh`, and is quoted by `aemu_adb::device_quote` when
//! the core sends it. The scripts end with the per-call marker, which the
//! core strips (`read_marked`) before calling the parsers here. Script output
//! is untrusted: the parsers accept only the exact line forms the scripts
//! print, bounded in size, and refuse everything else.
//!
//! ## `inject.sh` (`$1` mode `classic`/`bind`/`rbind`, `$2` marker, then file names)
//!
//! The certificates to install were pushed to `/data/local/tmp/aemu-ca/<name>`
//! (see [`device_cert`] and [`cert_file_name`]). The script:
//! - mounts a `tmpfs` over `/system/etc/security/cacerts` once, seeded with a
//!   copy of the real store (the Conscrypt APEX store from API 34), and
//!   unmounts it again when a step fails before the copy is complete and
//!   labelled; the real store is never written;
//! - removes the names in its `ours` list that are no longer wanted, refuses
//!   to replace a system certificate under one of our names, copies the
//!   wanted ones in (`root:root`, `0644`, `u:object_r:system_file:s0`) and
//!   writes the new `ours` list;
//! - from API 34, binds the tmpfs over `/apex/com.android.conscrypt/cacerts`
//!   in its own mount namespace, in `zygote`/`zygote64` and in each running
//!   child of them (`nsenter --mount=/proc/<pid>/ns/mnt`; `--rbind` from API
//!   35). A namespace whose Conscrypt folder already shows our tmpfs (same
//!   device number in its `mountinfo`) is skipped and an older tmpfs there is
//!   unmounted first, so re-applying never stacks mounts. A child that exited
//!   meanwhile is skipped; any other failure fails the step.
//!
//! Each step prints `ok <step>` or `fail <step>` and the script stops at the
//! first failure with that step's exit code (64 arguments, 65 root, 66
//! certificate files, 67 `nsenter` missing, 68 no Conscrypt folder, 69..73
//! tmpfs set-up, 74 a system certificate holds one of our names, 75..79 file
//! updates, 80 shell namespace, 81 zygote, 82 zygote64, 83 no zygote found,
//! 84 app namespaces). A full run ends with `done`.
//!
//! ## `status.sh` (`$1` marker, then the file names to check)
//!
//! Prints `tmpfs yes|no`, `ours <name>` per entry of the `ours` list,
//! `system <name>` per file in the active store (Conscrypt from API 34),
//! `same <name>` when that store's copy equals the pushed copy, `zygote
//! <name>` when zygote's view of the store (`/proc/<pid>/root`) holds the
//! same content, `user <name>` per file of the user store, then `end`. It
//! prints `error root` or `error arguments` instead when it can't run.

use crate::{CertError, IdentityStatus, subject_hash_old};

/// The install script (see the module documentation).
pub const INJECT_SH: &str = concat!(
    include_str!("scripts/common.sh"),
    include_str!("scripts/inject.sh")
);

/// The status script (see the module documentation).
pub const STATUS_SH: &str = concat!(
    include_str!("scripts/common.sh"),
    include_str!("scripts/status.sh")
);

/// The largest certificate file [`device_cert`] accepts, in bytes.
pub const MAX_CERT_BYTES: usize = 16 * 1024;

/// Most output bytes the parsers read: far above what the scripts print.
const MAX_INJECT_OUTPUT: usize = 8 * 1024;
const MAX_STATUS_OUTPUT: usize = 512 * 1024;
/// Most lines of status output (a store has about 150 certificates).
const MAX_STATUS_LINES: usize = 20_000;
/// Most steps an install run prints.
const MAX_STEPS: usize = 64;
/// Longest step name.
const MAX_STEP_CHARS: usize = 40;

const UNKNOWN_LEVEL_NOTE: &str =
    "Unknown Android version; using the method for Android 15 and later";

/// How the certificate folder is mounted, by API level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    /// API 33 and lower: a tmpfs over `/system/etc/security/cacerts`.
    ClassicTmpfs,
    /// API 34: the tmpfs bound over the Conscrypt APEX folder (`--bind`).
    ApexBind,
    /// API 35 and later: the same with `--rbind`.
    ApexRbind,
}

impl MountMode {
    /// The mode for an AVD's API level string: its major number decides
    /// (`36.1` is 36). A codename or anything unparseable gets the newest
    /// mode and a note saying so.
    pub fn for_api_level(level: &str) -> (MountMode, Option<&'static str>) {
        let major = level.trim().split('.').next().unwrap_or("");
        match major.parse::<u32>() {
            Ok(n) if major.bytes().all(|b| b.is_ascii_digit()) => {
                let mode = match n {
                    0..=33 => MountMode::ClassicTmpfs,
                    34 => MountMode::ApexBind,
                    _ => MountMode::ApexRbind,
                };
                (mode, None)
            }
            _ => (MountMode::ApexRbind, Some(UNKNOWN_LEVEL_NOTE)),
        }
    }

    /// The script's `$1` for this mode.
    pub fn arg(self) -> &'static str {
        match self {
            MountMode::ClassicTmpfs => "classic",
            MountMode::ApexBind => "bind",
            MountMode::ApexRbind => "rbind",
        }
    }
}

/// What one install run should leave on a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub mount: MountMode,
    /// The certificate file names that should be installed (each pushed to
    /// `/data/local/tmp/aemu-ca/` first); names of ours not in the list are
    /// removed. Each must pass [`valid_cert_file_name`] (the script refuses
    /// the run otherwise).
    pub wanted: Vec<String>,
}

/// The `adb shell` arguments of an install run:
/// `["sh", "-c", INJECT_SH, "sh", <mode>, <marker>, <names...>]`.
pub fn inject_args(plan: &InstallPlan, marker: &str) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", INJECT_SH, "sh", plan.mount.arg(), marker]
        .into_iter()
        .map(str::to_owned)
        .collect();
    args.extend(plan.wanted.iter().cloned());
    args
}

/// The steps an install run printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectReport {
    /// Each step's name and whether it succeeded, in order.
    pub steps: Vec<(String, bool)>,
    /// The step that failed (the run stopped there).
    pub failed: Option<String>,
}

/// Parses [`INJECT_SH`]'s output (marker already stripped): `ok <step>`
/// lines, then either `fail <step>` or `done`. Anything else is an error.
pub fn parse_inject_output(out: &[u8]) -> Result<InjectReport, CertError> {
    let text = bounded_text(out, MAX_INJECT_OUTPUT, "install")?;
    let mut steps = Vec::new();
    let mut failed = None;
    let mut finished = false;
    for line in text.lines() {
        // Nothing may follow `done` or a failure.
        if finished || steps.len() >= MAX_STEPS {
            return Err(odd("install"));
        }
        if line == "done" {
            finished = true;
            continue;
        }
        let (ok, name) = match line.split_once(' ') {
            Some(("ok", name)) => (true, name),
            Some(("fail", name)) => (false, name),
            _ => return Err(odd("install")),
        };
        if !valid_step_name(name) {
            return Err(odd("install"));
        }
        steps.push((name.to_owned(), ok));
        if !ok {
            failed = Some(name.to_owned());
            finished = true;
        }
    }
    if !finished {
        return Err(CertError::Parse(
            "The install script stopped before it finished".into(),
        ));
    }
    Ok(InjectReport { steps, failed })
}

/// The `adb shell` arguments of a status check:
/// `["sh", "-c", STATUS_SH, "sh", <marker>, <names...>]`. `names` are the
/// file names to compare with their pushed copies (the script also compares
/// every name in its `ours` list).
pub fn status_args(names: &[String], marker: &str) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", STATUS_SH, "sh", marker]
        .into_iter()
        .map(str::to_owned)
        .collect();
    args.extend(names.iter().cloned());
    args
}

/// A device's certificate state as [`STATUS_SH`] reports it. Every name is a
/// valid certificate file name (`<8 hex>.<digit>`), each listed once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceCertState {
    /// Our tmpfs is mounted over `/system/etc/security/cacerts`.
    pub tmpfs: bool,
    /// The names our last install run left (the device's `ours` list).
    pub ours: Vec<String>,
    /// Every name in the active system store.
    pub system_names: Vec<String>,
    /// Checked names that zygote's view of the store holds with the same
    /// content as the pushed copy (what new apps will see).
    pub zygote_names: Vec<String>,
    /// Every name in the user store (`/data/misc/user/0/cacerts-added`).
    pub user_names: Vec<String>,
    /// Checked names whose copy in the system store equals the pushed copy.
    pub same_content: Vec<String>,
}

/// Parses [`STATUS_SH`]'s output (marker already stripped).
pub fn parse_status(out: &[u8]) -> Result<DeviceCertState, CertError> {
    let text = bounded_text(out, MAX_STATUS_OUTPUT, "status")?;
    let mut lines = text.lines();
    match lines.next() {
        Some("error root") => {
            return Err(CertError::Parse(
                "The certificate check needs root on the device".into(),
            ));
        }
        Some("error arguments") => {
            return Err(CertError::Parse(
                "The certificate check refused its arguments".into(),
            ));
        }
        _ => {}
    }
    let mut lines = text.lines();
    let mut state = DeviceCertState {
        tmpfs: match lines.next() {
            Some("tmpfs yes") => true,
            Some("tmpfs no") => false,
            _ => return Err(odd("status")),
        },
        ..DeviceCertState::default()
    };
    let mut finished = false;
    for (n, line) in lines.enumerate() {
        if finished || n >= MAX_STATUS_LINES {
            return Err(odd("status"));
        }
        if line == "end" {
            finished = true;
            continue;
        }
        let Some((key, name)) = line.split_once(' ') else {
            return Err(odd("status"));
        };
        if !valid_cert_file_name(name) {
            return Err(odd("status"));
        }
        let list = match key {
            "ours" => &mut state.ours,
            "system" => &mut state.system_names,
            "zygote" => &mut state.zygote_names,
            "user" => &mut state.user_names,
            "same" => &mut state.same_content,
            _ => return Err(odd("status")),
        };
        if !list.iter().any(|x| x == name) {
            list.push(name.to_owned());
        }
    }
    if !finished {
        return Err(CertError::Parse(
            "The certificate check stopped before it finished".into(),
        ));
    }
    Ok(state)
}

/// Which store trusts a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustStore {
    System,
    User,
}

/// Whether a device trusts one of our certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertStatus {
    Trusted(TrustStore),
    NotTrusted,
    /// Not known (Play Store devices until Verify); the text says why.
    Unknown(String),
}

/// Which of our certificates the device trusts. Meaningful only with
/// [`CertStatus::Trusted`]; `Current` otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertCurrency {
    /// The active identity's certificate.
    Current,
    /// An identity that has been rotated.
    Rotated,
    /// A revoked identity.
    Revoked,
    /// One of ours by the device's list, but not known to this app's data.
    Foreign,
}

/// The device's trust in our certificates. `active_file` is the file name of
/// the identity in use for this device; `known` maps the file names of every
/// identity in the store to its status. A system name counts only when its
/// content matches the pushed copy (`same_content`) and zygote's view holds
/// it too; a user-store name counts by name (Android writes that copy
/// itself, and the id in every subject makes names unique per identity).
/// The active certificate wins; otherwise a revoked one is reported before a
/// rotated one, then a foreign one.
pub fn evaluate(
    state: &DeviceCertState,
    active_file: &str,
    known: &[(String, IdentityStatus)],
) -> (CertStatus, CertCurrency) {
    let has = |list: &[String], name: &str| list.iter().any(|x| x == name);
    let trust = |name: &str| {
        if has(&state.same_content, name)
            && has(&state.system_names, name)
            && has(&state.zygote_names, name)
        {
            Some(TrustStore::System)
        } else if has(&state.user_names, name) {
            Some(TrustStore::User)
        } else {
            None
        }
    };
    if let Some(store) = trust(active_file) {
        return (CertStatus::Trusted(store), CertCurrency::Current);
    }
    for (wanted, currency) in [
        (IdentityStatus::Revoked, CertCurrency::Revoked),
        (IdentityStatus::Rotated, CertCurrency::Rotated),
    ] {
        for (name, status) in known {
            if *status == wanted
                && let Some(store) = trust(name)
            {
                return (CertStatus::Trusted(store), currency);
            }
        }
    }
    for name in &state.ours {
        if name != active_file
            && !known.iter().any(|(k, _)| k == name)
            && let Some(store) = trust(name)
        {
            return (CertStatus::Trusted(store), CertCurrency::Foreign);
        }
    }
    (CertStatus::NotTrusted, CertCurrency::Current)
}

/// The device file name for a certificate with subject hash `hash`:
/// `<hash>.0`, or the next free suffix when a system certificate that is not
/// ours (not in `state.ours`) holds it. Our own earlier copy is never a
/// collision, so re-applying keeps the name. When `.0` to `.9` are all
/// taken, `<hash>.9` is returned and the install script refuses it.
pub fn cert_file_name(hash: &str, state: &DeviceCertState) -> String {
    let taken = |name: &str| {
        state.system_names.iter().any(|x| x == name) && !state.ours.iter().any(|x| x == name)
    };
    (0..=9)
        .map(|n| format!("{hash}.{n}"))
        .find(|name| !taken(name))
        .unwrap_or_else(|| format!("{hash}.9"))
}

/// Whether `name` is a certificate file name the scripts accept:
/// 8 lower-hex digits, a dot and one digit.
pub fn valid_cert_file_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 10
        && b[..8]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && b[8] == b'.'
        && b[9].is_ascii_digit()
}

/// Checks a certificate before it is pushed to a device: exactly one PEM
/// `CERTIFICATE` block (surrounding whitespace allowed), at most
/// [`MAX_CERT_BYTES`], a valid X.509 CA certificate. Returns its
/// `subject_hash_old` and the bytes to push (the block, ending in a newline).
pub fn device_cert(pem: &[u8]) -> Result<(String, Vec<u8>), CertError> {
    let bad = || CertError::Parse("Not a single PEM CA certificate".into());
    if pem.len() > MAX_CERT_BYTES {
        return Err(bad());
    }
    let text = std::str::from_utf8(pem).map_err(|_| bad())?.trim();
    if !text.starts_with("-----BEGIN CERTIFICATE-----\n")
        || !text.ends_with("\n-----END CERTIFICATE-----")
        || text.matches("-----BEGIN ").count() != 1
    {
        return Err(bad());
    }
    let (rest, block) = x509_parser::pem::parse_x509_pem(text.as_bytes()).map_err(|_| bad())?;
    if !rest.iter().all(u8::is_ascii_whitespace) || block.label != "CERTIFICATE" {
        return Err(bad());
    }
    let cert = block.parse_x509().map_err(|_| bad())?;
    if !cert.is_ca() {
        return Err(bad());
    }
    let hash = subject_hash_old(&block.contents)?;
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(b'\n');
    Ok((hash, bytes))
}

/// A step name as the install script prints it: 1 to 40 of `a-z`, `0-9`
/// and space.
fn valid_step_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_STEP_CHARS
        && !name.starts_with(' ')
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b' '))
}

/// `out` as text when it is UTF-8 and at most `cap` bytes.
fn bounded_text<'a>(out: &'a [u8], cap: usize, what: &str) -> Result<&'a str, CertError> {
    if out.len() > cap {
        return Err(CertError::Parse(format!(
            "The {what} script printed too much"
        )));
    }
    std::str::from_utf8(out).map_err(|_| odd(what))
}

fn odd(what: &str) -> CertError {
    CertError::Parse(format!("The {what} script printed something unexpected"))
}

#[cfg(test)]
mod tests;
