//! Device side of CA installation on Research (rooted) devices: the fixed
//! `inject.sh`, `user.sh` and `status.sh` scripts, their arguments, the parsers of
//! their output and the evaluation of a device's trust state.
//!
//! House rule for device scripts: the script text is a constant; every value
//! (mode, marker, file names, hashes) goes in as its own positional argument
//! after the `$0` placeholder `sh`, and is quoted by `aemu_adb::device_quote`
//! when the core sends it. The scripts end with the per-call marker, which
//! the core strips (`read_marked`) before calling the parsers here. Script
//! output is untrusted: the parsers accept only the exact line forms the
//! scripts print, bounded in size, and refuse everything else.
//!
//! ## `inject.sh` (`$1` mode `classic`/`bind`/`rbind`, `$2` marker, then `<name> <sha256>` pairs, no name twice)
//!
//! Each certificate ([`device_cert`]) was pushed to
//! `/data/local/tmp/aemu-ca/<name>`, a folder the `shell` user can change.
//! The script trusts nothing there: it refuses that folder when it is a link
//! or not a folder, enters it once (`cd -P`, checked with `pwd -P`) and
//! works on `./<name>` only, copies each file into the root-only
//! staging folder `/dev/aemu-ca` (created `root:root 0700`; refused when it
//! is a link, not a folder, or not root's 0700), checks its SHA-256 against
//! the host's value there, deletes the pushed copy and works only from the
//! staged one afterwards (a re-apply without a push reuses it). The `ours`
//! list lives there too, so it is gone after a reboot with the tmpfs. Then:
//! - mounts a `tmpfs` (`nosuid,nodev,noexec,mode=0755,uid=0,gid=0`, plus
//!   `context=<label>` when the source folder's label could be read with
//!   `stat -c %C`; when that mount is refused, once more without it and the
//!   files are labelled with `chcon`) over
//!   `/system/etc/security/cacerts` once, seeded with a copy of the real
//!   store (the Conscrypt APEX store from API 34), and unmounts it again when
//!   a step fails before the copy is complete, hash-checked and labelled
//!   (printing `fail roll back` when that unmount fails); the real store is
//!   never written;
//! - removes the names in `ours` that are no longer wanted, refuses to
//!   replace a system certificate under one of our names, copies the wanted
//!   ones in, checks their SHA-256 again, sets `0:0`, `0644` and the label
//!   (the source's, else `system_security_cacerts_file` from API 34 or
//!   `system_file` before; `chcon` only when a file doesn't have it yet) and
//!   writes the new `ours` list;
//! - from API 34, binds the tmpfs over `/apex/com.android.conscrypt/cacerts`
//!   in its own mount namespace, in `zygote`/`zygote64`, in each running
//!   child of them and in the children of a child zygote (`*_zygote`:
//!   `webview_zygote`, app zygotes) (`nsenter --mount=/proc/<pid>/ns/mnt`;
//!   `--rbind` from API 35). A namespace whose Conscrypt folder already shows
//!   our tmpfs (same device number in its `mountinfo`) is skipped and an
//!   older tmpfs there is unmounted first, so re-applying never stacks
//!   mounts. A process that exited meanwhile is skipped; any other failure
//!   fails the step.
//!
//! Each step prints `ok <step>` or `fail <step>` and the script stops at the
//! first failure with that step's exit code: 64 arguments, 65 root, 66
//! staging folder, 67 staging a file, 68 staged hash, 69 removing the pushed
//! copy, 70 `nsenter` missing, 71 no Conscrypt folder, 72 label, 73..77
//! tmpfs set-up, 78 a system certificate holds one of our names, 79..81 file
//! updates, 82 copied hash, 83 labels, 84 list, 85 shell namespace, 86
//! zygote, 87 zygote64, 88 no zygote found, 89 app namespaces. A full run
//! ends with `done`.
//!
//! ## `user.sh` (`$1` marker, `$2` staged name, `$3` user-store name, `$4` its SHA-256 (all three `-` when nothing is added), then `<name> <sha256>` pairs to remove)
//!
//! Chrome uses its own root store and ignores the system store, but it
//! honours CAs the user added: `/data/misc/user/0/cacerts-added/<name>`
//! (`<subject_hash_old>.<n>`, PEM, `system:system` `0644`, folder `0755`,
//! label from `restorecon`). That folder lives in `/data`, so a copy there
//! outlasts the device run, unlike the tmpfs. The script enters
//! `/data/misc/user/0` and then `cacerts-added` (created when missing and a
//! certificate is added) with `cd -P`, each checked with `pwd -P` (no link
//! anywhere on the way), and works on `./<name>` only:
//! - removes each `<name>` of the pairs that is a regular file whose SHA-256
//!   is the given one (a link, a folder or other bytes are left alone: a CA
//!   the user added is never touched);
//! - adds the staged certificate (`/dev/aemu-ca/<staged>`, which an install
//!   run left there: refused unless that folder is root's 0700 and the file
//!   has the SHA-256) under `<name>`: nothing changes when a regular file
//!   with those bytes is there already, it is refused when anything else
//!   holds the name; otherwise copied to `.<name>.new` in the same folder,
//!   owned, moded and hash-checked there, then moved into place and labelled.
//!
//! Prints `ok <step>`/`fail <step>` as `inject.sh` does (exit codes 64
//! arguments, 65 root, 66 `/data/misc/user/0` reached through a link, 67 the
//! same for `cacerts-added`, 68 removing, 69 staged copy, 70 the name is
//! held by a file that isn't ours, 71 writing, 72 the written copy, 73
//! labels), then `ok changed` when it added or removed a file, then `done`.
//!
//! ## `status.sh` (`$1` marker, then the file names to check)
//!
//! Prints `tmpfs yes|no`, `ours <name>` per entry of the `ours` list,
//! `system <name>` per file in the active store (Conscrypt from API 34),
//! `sha <name> <sha256>` for each checked name (and each of `ours`) in that
//! store, `zsha <name> <sha256>` for the same in zygote's view of it
//! (`/proc/<pid>/root`), `user <name>` per file of the user store and
//! `usha <name> <sha256>` for each of those that is a regular file, then
//! `end`. The host compares the hashes with its identities' certificates. It
//! prints `error root` or `error arguments` instead when it can't run.

use crate::{CertError, IdentityStatus, subject_hash_old};

/// The install script (see the module documentation).
pub const INJECT_SH: &str = concat!(
    include_str!("scripts/common.sh"),
    include_str!("scripts/inject.sh")
);

/// The user-store script (see the module documentation).
pub const USER_SH: &str = concat!(
    include_str!("scripts/common.sh"),
    include_str!("scripts/user.sh")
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

/// A certificate as the device should hold it: its file name in the store
/// and the SHA-256 (64 lower-hex digits) of its bytes ([`DeviceCert`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRef {
    pub file_name: String,
    pub sha256: String,
}

/// What one install run should leave on a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallPlan {
    pub mount: MountMode,
    /// The certificates that should be installed (each pushed to
    /// `/data/local/tmp/aemu-ca/` first, or still staged from an earlier
    /// run); ours not in the list are removed. Each name must pass
    /// [`valid_cert_file_name`] and each hash be 64 lower-hex digits (the
    /// script refuses the run otherwise).
    pub wanted: Vec<CertRef>,
}

/// The `adb shell` arguments of an install run:
/// `["sh", "-c", INJECT_SH, "sh", <mode>, <marker>, <name>, <sha256>, ...]`.
pub fn inject_args(plan: &InstallPlan, marker: &str) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", INJECT_SH, "sh", plan.mount.arg(), marker]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for cert in &plan.wanted {
        args.push(cert.file_name.clone());
        args.push(cert.sha256.clone());
    }
    args
}

/// The step the script prints after a failure when it could not unmount the
/// tmpfs it had just mounted.
const ROLL_BACK_STEP: &str = "roll back";

/// The steps an install run printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectReport {
    /// Each step's name and whether it succeeded, in order (a failed roll
    /// back is the last entry, `("roll back", false)`).
    pub steps: Vec<(String, bool)>,
    /// The step that failed (the run stopped there).
    pub failed: Option<String>,
    /// After the failure, the fresh tmpfs could not be unmounted: the
    /// device may be left with an incomplete certificate store until reboot.
    pub rollback_failed: bool,
}

/// A certificate to add to the user store: the staged file `staged` (in
/// `/dev/aemu-ca`, left by an install run) under `cert.file_name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAdd {
    pub staged: String,
    pub cert: CertRef,
}

/// What one [`USER_SH`] run should do in the user store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPlan {
    pub add: Option<UserAdd>,
    /// Copies of ours to remove (each only when its bytes still have the
    /// SHA-256).
    pub remove: Vec<CertRef>,
}

/// The `adb shell` arguments of a user-store run:
/// `["sh", "-c", USER_SH, "sh", <marker>, <staged>|-, <name>|-, <sha256>|-, <name>, <sha256>, ...]`.
pub fn user_args(plan: &UserPlan, marker: &str) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", USER_SH, "sh", marker]
        .into_iter()
        .map(str::to_owned)
        .collect();
    match &plan.add {
        Some(add) => args.extend([
            add.staged.clone(),
            add.cert.file_name.clone(),
            add.cert.sha256.clone(),
        ]),
        None => args.extend(["-", "-", "-"].map(str::to_owned)),
    }
    for cert in &plan.remove {
        args.push(cert.file_name.clone());
        args.push(cert.sha256.clone());
    }
    args
}

/// What a [`USER_SH`] run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserReport {
    /// It added or removed a file (Chrome needs a restart to see it), also
    /// when a later step failed.
    pub changed: bool,
    /// The step that failed.
    pub failed: Option<String>,
}

/// The step [`USER_SH`] prints when it changed the store.
const CHANGED_STEP: &str = "changed";

/// Parses [`USER_SH`]'s output (marker already stripped), in
/// [`INJECT_SH`]'s form.
pub fn parse_user_output(out: &[u8]) -> Result<UserReport, CertError> {
    let report = parse_inject_output(out).map_err(|_| odd("user store"))?;
    if report.rollback_failed {
        return Err(odd("user store"));
    }
    Ok(UserReport {
        changed: report.steps.iter().any(|(n, ok)| *ok && n == CHANGED_STEP),
        failed: report.failed,
    })
}

/// Parses [`INJECT_SH`]'s output (marker already stripped): `ok <step>`
/// lines, then either `done` or `fail <step>` (optionally followed by
/// `fail roll back`). Anything else is an error.
pub fn parse_inject_output(out: &[u8]) -> Result<InjectReport, CertError> {
    let text = bounded_text(out, MAX_INJECT_OUTPUT, "install")?;
    let mut steps = Vec::new();
    let mut failed: Option<String> = None;
    let mut rollback_failed = false;
    let mut done = false;
    for line in text.lines() {
        if done || rollback_failed || steps.len() >= MAX_STEPS {
            return Err(odd("install"));
        }
        if line == "done" && failed.is_none() {
            done = true;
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
        if failed.is_some() {
            // Only a failed roll back may follow a failure.
            if ok || name != ROLL_BACK_STEP {
                return Err(odd("install"));
            }
            rollback_failed = true;
        } else if !ok {
            if name == ROLL_BACK_STEP {
                return Err(odd("install"));
            }
            failed = Some(name.to_owned());
        }
        steps.push((name.to_owned(), ok));
    }
    if !done && failed.is_none() {
        return Err(CertError::Parse(
            "The install script stopped before it finished".into(),
        ));
    }
    Ok(InjectReport {
        steps,
        failed,
        rollback_failed,
    })
}

/// The `adb shell` arguments of a status check:
/// `["sh", "-c", STATUS_SH, "sh", <marker>, <names...>]`. `names` are the
/// file names whose hashes to report (the script adds every name in its
/// `ours` list).
pub fn status_args(names: &[String], marker: &str) -> Vec<String> {
    let mut args: Vec<String> = ["sh", "-c", STATUS_SH, "sh", marker]
        .into_iter()
        .map(str::to_owned)
        .collect();
    args.extend(names.iter().cloned());
    args
}

/// A device's certificate state as [`STATUS_SH`] reports it. Every name is a
/// valid certificate file name (`<8 hex>.<digit>`), each listed once; every
/// hash is 64 lower-hex digits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceCertState {
    /// Our tmpfs is mounted over `/system/etc/security/cacerts`.
    pub tmpfs: bool,
    /// The names our last install run left (the device's `ours` list).
    pub ours: Vec<String>,
    /// Every name in the active system store.
    pub system_names: Vec<String>,
    /// Every name in the user store (`/data/misc/user/0/cacerts-added`).
    pub user_names: Vec<String>,
    /// `(name, sha256)` of the regular files in the user store.
    pub user_sha256: Vec<(String, String)>,
    /// `(name, sha256)` of the checked names in the system store.
    pub store_sha256: Vec<(String, String)>,
    /// `(name, sha256)` of the checked names in zygote's view of the store
    /// (what new apps will see).
    pub zygote_sha256: Vec<(String, String)>,
}

/// Parses [`STATUS_SH`]'s output (marker already stripped).
pub fn parse_status(out: &[u8]) -> Result<DeviceCertState, CertError> {
    let text = bounded_text(out, MAX_STATUS_OUTPUT, "status")?;
    let mut lines = text.lines();
    let mut state = DeviceCertState {
        tmpfs: match lines.next() {
            Some("tmpfs yes") => true,
            Some("tmpfs no") => false,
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
        let mut words = line.split(' ');
        let (Some(key), Some(name)) = (words.next(), words.next()) else {
            return Err(odd("status"));
        };
        if !valid_cert_file_name(name) {
            return Err(odd("status"));
        }
        let hashes = match key {
            "sha" => Some(&mut state.store_sha256),
            "zsha" => Some(&mut state.zygote_sha256),
            "usha" => Some(&mut state.user_sha256),
            _ => None,
        };
        if let Some(hashes) = hashes {
            let (Some(hash), None) = (words.next(), words.next()) else {
                return Err(odd("status"));
            };
            if !valid_sha256(hash) {
                return Err(odd("status"));
            }
            match hashes.iter().find(|(n, _)| n == name) {
                Some((_, h)) if h != hash => return Err(odd("status")),
                Some(_) => {}
                None => hashes.push((name.to_owned(), hash.to_owned())),
            }
            continue;
        }
        if words.next().is_some() {
            return Err(odd("status"));
        }
        let list = match key {
            "ours" => &mut state.ours,
            "system" => &mut state.system_names,
            "user" => &mut state.user_names,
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
    /// The system store only (apps; Chrome ignores it).
    System,
    /// The user store only (Chrome, and apps that allow user CAs).
    User,
    /// Both: apps and Chrome (a Research device with the full install).
    SystemAndUser,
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

/// The device's trust in our certificates. `active` is the certificate of
/// the identity in use for this device; `known` lists the certificates of
/// every identity in the store with its status. A system certificate counts
/// only when the store's copy and zygote's view both have its SHA-256; a
/// user-store certificate when a file there has its subject hash and its
/// SHA-256 ([`user_copies`]). The active
/// certificate wins; otherwise a revoked one is reported before a rotated
/// one, then a foreign one (a name in `ours` that no identity has, present
/// in both views).
pub fn evaluate(
    state: &DeviceCertState,
    active: &CertRef,
    known: &[(CertRef, IdentityStatus)],
) -> (CertStatus, CertCurrency) {
    let hash_of = |list: &[(String, String)], name: &str| {
        list.iter().find(|(n, _)| n == name).map(|(_, h)| h.clone())
    };
    let in_system = |name: &str| state.system_names.iter().any(|x| x == name);
    let trust = |cert: &CertRef| {
        let name = cert.file_name.as_str();
        let wanted = Some(cert.sha256.clone());
        let system = in_system(name)
            && hash_of(&state.store_sha256, name) == wanted
            && hash_of(&state.zygote_sha256, name) == wanted;
        let user = !user_copies(state, std::slice::from_ref(cert)).is_empty();
        match (system, user) {
            (true, true) => Some(TrustStore::SystemAndUser),
            (true, false) => Some(TrustStore::System),
            (false, true) => Some(TrustStore::User),
            (false, false) => None,
        }
    };
    if let Some(store) = trust(active) {
        return (CertStatus::Trusted(store), CertCurrency::Current);
    }
    for (wanted, currency) in [
        (IdentityStatus::Revoked, CertCurrency::Revoked),
        (IdentityStatus::Rotated, CertCurrency::Rotated),
    ] {
        for (cert, status) in known {
            if *status == wanted
                && let Some(store) = trust(cert)
            {
                return (CertStatus::Trusted(store), currency);
            }
        }
    }
    for name in &state.ours {
        let is_known = name == &active.file_name || known.iter().any(|(c, _)| &c.file_name == name);
        let store = hash_of(&state.store_sha256, name);
        if !is_known
            && in_system(name)
            && store.is_some()
            && store == hash_of(&state.zygote_sha256, name)
        {
            return (
                CertStatus::Trusted(TrustStore::System),
                CertCurrency::Foreign,
            );
        }
    }
    (CertStatus::NotTrusted, CertCurrency::Current)
}

/// The device file name for a certificate with subject hash `hash` (8
/// lower-hex digits, `subject_hash_old`): `<hash>.0`, or the next free
/// suffix when a system certificate that is not ours (not in `state.ours`)
/// holds it. Our own earlier copy is never a collision, so re-applying keeps
/// the name. When `.0` to `.9` are all taken, `<hash>.9` is returned and the
/// install script refuses it.
pub fn cert_file_name(hash: &str, state: &DeviceCertState) -> String {
    debug_assert!(
        valid_cert_file_name(&format!("{hash}.0")),
        "cert_file_name wants a subject hash (8 lower-hex digits)"
    );
    let taken = |name: &str| {
        state.system_names.iter().any(|x| x == name) && !state.ours.iter().any(|x| x == name)
    };
    (0..=9)
        .map(|n| format!("{hash}.{n}"))
        .find(|name| !taken(name))
        .unwrap_or_else(|| format!("{hash}.9"))
}

/// The user-store files that are copies of `certs`: the same subject hash
/// (the name's first 8 characters, any suffix) and the same SHA-256. Each
/// at most once, in the device's order.
pub fn user_copies(state: &DeviceCertState, certs: &[CertRef]) -> Vec<CertRef> {
    state
        .user_sha256
        .iter()
        .filter(|(name, sha)| {
            certs.iter().any(|c| {
                c.sha256 == *sha
                    && c.file_name
                        .get(..8)
                        .is_some_and(|h| name.get(..8) == Some(h))
            })
        })
        .map(|(name, sha)| CertRef {
            file_name: name.clone(),
            sha256: sha.clone(),
        })
        .collect()
}

/// The user-store name for a certificate with subject hash `hash` (8
/// lower-hex digits) and SHA-256 `sha256`: `<hash>.0`, or the first suffix
/// that is free or already holds these bytes; a CA the user added keeps
/// its name. When `.0` to `.9` are all taken, `<hash>.9` (the script then
/// refuses it). Removing a copy of ours can leave a gap in a hash's
/// suffixes, and Android's lookup by index stops at the first missing one;
/// that needs a user CA whose 32-bit subject hash equals one of ours.
pub fn user_file_name(hash: &str, sha256: &str, state: &DeviceCertState) -> String {
    let fits = |name: &str| {
        let held = state.user_names.iter().any(|x| x == name);
        let ours = state
            .user_sha256
            .iter()
            .any(|(n, h)| n == name && h == sha256);
        !held || ours
    };
    (0..=9)
        .map(|n| format!("{hash}.{n}"))
        .find(|name| fits(name))
        .unwrap_or_else(|| format!("{hash}.9"))
}

/// Whether `name` is a certificate file name the scripts accept:
/// 8 lower-hex digits, a dot and one digit.
pub fn valid_cert_file_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 10 && is_lower_hex(&b[..8]) && b[8] == b'.' && b[9].is_ascii_digit()
}

/// A certificate checked for a device ([`device_cert`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCert {
    /// `subject_hash_old`, for [`cert_file_name`].
    pub subject_hash: String,
    /// SHA-256 of `bytes`, 64 lower-hex digits.
    pub sha256: String,
    /// The bytes to push: the PEM block, ending in a newline.
    pub bytes: Vec<u8>,
}

impl DeviceCert {
    /// The [`CertRef`] of this certificate under `file_name`.
    pub fn as_ref_named(&self, file_name: String) -> CertRef {
        CertRef {
            file_name,
            sha256: self.sha256.clone(),
        }
    }
}

/// Checks a certificate before it is pushed to a device: exactly one PEM
/// `CERTIFICATE` block (surrounding whitespace allowed), at most
/// [`MAX_CERT_BYTES`], a valid X.509 CA certificate.
pub fn device_cert(pem: &[u8]) -> Result<DeviceCert, CertError> {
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
    let subject_hash = subject_hash_old(&block.contents)?;
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(b'\n');
    Ok(DeviceCert {
        subject_hash,
        sha256: sha256_hex(&bytes),
        bytes,
    })
}

/// SHA-256 of `bytes` as 64 lower-hex digits.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

fn valid_sha256(text: &str) -> bool {
    text.len() == 64 && is_lower_hex(text.as_bytes())
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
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
