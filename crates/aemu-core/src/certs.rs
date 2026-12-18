//! Certificate identities and device trust: the identity store (keys in the
//! configured keystore), the default and per-device identity choice in the
//! settings, and the CA on Research devices, checked whenever a device
//! comes up (start, attach, snapshot load) and installed again there when
//! the user installed it on that device before. A Research device gets it
//! twice: as a system CA (a tmpfs over the store, for apps; gone when the
//! device stops) and as a user CA in `/data/misc/user/0/cacerts-added`
//! (for Chrome, which uses its own root store and honours only CAs the user
//! added; it stays in `/data` until we remove it). Every copy of ours goes
//! under the same rules: Stop trusting, revoke, rotate (the old one), an
//! identity change, and every boot without the user's record. A user-store
//! file is ours only when its subject hash and its bytes are one of our
//! identities' certificates; Chrome is force-stopped after the user store
//! changed.
//!
//! Commands are handled one after the other by [`worker`], in the order
//! they arrive; every store call runs on a blocking thread (a keystore
//! prompt must not hold up the runtime). Work on a device (check, install)
//! runs in its own task, one at a time per device. No identity is ever
//! created implicitly when a device comes up.
//!
//! Nothing here formats key material: identity views and device events
//! carry ids, names, dates, fingerprints and statuses only.

use crate::state::{SharedCore, uerr};
use crate::{Event, Settings, devices};
use aemu_adb::Adb;
use aemu_avd::DeviceKind;
use aemu_certs::{
    CertCurrency, CertError, CertRef, CertStatus, CertStore, DeviceCert, DeviceCertState,
    ExportPassword, Identity, IdentityId, IdentityStatus, InstallPlan, MountMode, PublicFormat,
    TrustStore, UserAdd, UserPlan,
};
use aemu_emulator::RunState;
use aemu_platform::KeyStoreError;
use aemu_sdk::UserError;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// A certificate identity or device trust command (`Command::Certs`).
/// Identities are named by their id; devices by their AVD id.
#[derive(Debug, Clone)]
pub enum CertCommand {
    /// Answered with `Event::Identities`.
    List,
    /// A new identity with this name. The first one (or one made while the
    /// default is no longer active) becomes the default.
    Create(String),
    Rename {
        id: String,
        name: String,
    },
    /// The identity devices use unless they have their own (active only).
    /// Running Research devices that follow the default are updated.
    SetDefault(String),
    /// Gives a device its own identity (`None`: back to the default). A
    /// running Research device is updated at once.
    AssignDevice {
        device: String,
        identity: Option<String>,
    },
    /// Replaces an active identity with a new one of the same name, which
    /// takes its place as default and on devices; running Research devices
    /// are updated.
    Rotate(String),
    /// Withdraws an identity (its key is deleted) and removes its
    /// certificate from running Research devices: every running Research
    /// device is checked, also those that don't use it. Devices that used
    /// it no longer get a certificate installed after a boot by themselves
    /// (as after `StopTrusting`).
    Revoke(String),
    /// Deletes a rotated or revoked identity; like Revoke, every running
    /// Research device is checked.
    Remove(String),
    /// Writes the public certificate to `dest` (a new file).
    ExportPublic {
        id: String,
        format: PublicFormat,
        dest: PathBuf,
    },
    /// Writes key and certificate as password-protected PKCS#12 to `dest`
    /// (a new file), after the UI showed `PKCS12_WARNING`.
    ExportPkcs12 {
        id: String,
        password: ExportPassword,
        dest: PathBuf,
    },
    /// Installs the device's certificate again (Research devices), making
    /// a default identity first if there is none. Recorded: from then on it
    /// is installed again after every boot, until `StopTrusting`.
    Install(String),
    /// Withdraws the user's choice for a Research device: it is no longer
    /// installed after a boot, and a running device has our certificates
    /// removed now (a stopped one holds none: the install lasts until the
    /// device stops). Refused for Play Store devices (their user CA is
    /// removed in Android's Settings).
    StopTrusting(String),
    /// Checks a device's trust (answered with `Event::DeviceCert`).
    Check(String),
    /// Checks trust through the browser: with the device's proxy on, opens
    /// `https://check.androidemulator.invalid/<nonce>` on the device and
    /// waits up to 20 s for the proxy to see it (answered with
    /// `Event::DeviceCert`; "Turn the proxy on to verify" while it is off).
    Verify(String),
    /// Play Store devices: copies the certificate into the device's
    /// Download folder and opens the security settings, for the guided
    /// user-CA install.
    PlayGuide(String),
}

/// An identity as the UI lists it. Holds no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityView {
    pub id: String,
    pub name: String,
    /// Creation date, `yyyy-mm-dd` (UTC).
    pub created: String,
    /// The certificate's expiry date, `yyyy-mm-dd` (UTC).
    pub expires: String,
    /// SHA-256 of the certificate, 64 lower-hex digits.
    pub fingerprint: String,
    pub status: IdentityStatus,
    /// It is the default identity.
    pub is_default: bool,
    /// The devices that chose it themselves (`AssignDevice`), not those
    /// that follow the default.
    pub devices: Vec<String>,
}

/// The identity device `device` uses: its own choice, else the default.
pub fn identity_for<'a>(settings: &'a Settings, device: &str) -> Option<&'a str> {
    settings
        .device_identities
        .get(device)
        .or(settings.default_identity.as_ref())
        .map(String::as_str)
}

/// Where certificates are pushed before the install script stages them.
const PUSH_DIR: &str = "/data/local/tmp/aemu-ca";
/// Where the guided Play Store install leaves the certificate.
const DOWNLOAD_DIR: &str = "/sdcard/Download";
/// Status of a Play Store device until Verify.
const USE_VERIFY: &str = "Use Verify to check";
/// The answer to Verify while the device's proxy is off.
const NEEDS_PROXY: &str = "Turn the proxy on to verify";
/// The detail of a device whose browser reached the check page.
const VERIFIED: &str = "Verified in the browser";
/// The answer to Verify when the browser didn't reach the check page.
const NOT_VERIFIED: &str = "Not verified: the browser didn't reach the check page in time (is the proxy on and the certificate installed?)";
/// Output caps of the device scripts, above what their parsers accept so
/// the parser reports an overlong answer.
const STATUS_CAP: usize = 512 * 1024 + 1024;
const INJECT_CAP: usize = 8 * 1024 + 1024;
const STATUS_TIMEOUT: Duration = Duration::from_secs(60);
/// An install binds the store into every app process.
const INJECT_TIMEOUT: Duration = Duration::from_secs(180);

/// Handles certificate commands in arrival order.
pub(crate) async fn worker(
    core: SharedCore,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<CertCommand>,
) {
    while let Some(cmd) = rx.recv().await {
        handle(&core, cmd).await;
    }
}

async fn handle(core: &SharedCore, cmd: CertCommand) {
    match cmd {
        CertCommand::List => emit_identities(core).await,
        CertCommand::Create(name) => {
            report(core, None, create(core, name).await);
            emit_identities(core).await;
        }
        CertCommand::Rename { id, name } => {
            let r = with_id(&id).map(|id| store(core, move |s| s.rename(&id, &name)));
            let r = match r {
                Ok(fut) => fut
                    .await
                    .map_err(|e| cert_error("Couldn't rename the identity", &e)),
                Err(e) => Err(e),
            };
            report(core, None, r);
            emit_identities(core).await;
        }
        CertCommand::SetDefault(id) => {
            let r = set_default(core, id).await;
            let changed = r.is_ok();
            report(core, None, r);
            emit_identities(core).await;
            if changed {
                update_running(core, false);
                crate::proxy::identities_changed(core);
            }
        }
        CertCommand::AssignDevice { device, identity } => {
            let r = assign_device(core, &device, identity).await;
            let changed = r.is_ok();
            report(core, Some(&device), r);
            after_assign(core, &device, changed).await;
        }
        CertCommand::Rotate(id) => {
            let r = rotate(core, id).await;
            report(core, None, r);
            emit_identities(core).await;
            update_running(core, false);
            crate::proxy::identities_changed(core);
        }
        CertCommand::Revoke(id) => {
            let users = devices_using(core, &id);
            let r = match with_id(&id) {
                Ok(id) => store(core, move |s| s.revoke(&id))
                    .await
                    .map_err(|e| cert_error("Couldn't revoke the identity", &e)),
                Err(e) => Err(e),
            };
            if r.is_ok() {
                forget_installs(core, users).await;
            }
            report(core, None, r);
            emit_identities(core).await;
            // Also after a failure: whatever the store says now is applied.
            update_running(core, true);
            // Listeners signing with it stop.
            crate::proxy::identities_changed(core);
        }
        CertCommand::Remove(id) => {
            let r = remove(core, id).await;
            report(core, None, r);
            emit_identities(core).await;
            // Like Revoke: its certificate leaves every running device.
            update_running(core, true);
            crate::proxy::identities_changed(core);
        }
        CertCommand::ExportPublic { id, format, dest } => {
            let r = export(core, &id, dest, "Certificate", move |s, id, dest| {
                aemu_certs::export_public(s, id, format, dest)
            })
            .await;
            report(core, None, r);
        }
        CertCommand::ExportPkcs12 { id, password, dest } => {
            let r = export(
                core,
                &id,
                dest,
                "Certificate and private key",
                move |s, id, dest| aemu_certs::export_pkcs12(s, id, &password, dest),
            )
            .await;
            report(core, None, r);
        }
        CertCommand::Install(device) => match install_identity(core, &device).await {
            Ok(()) => {
                // The user's choice: from now on it is installed again
                // after every boot.
                if let Err(e) = record_install(core, &device).await {
                    failed(core, Some(&device), e);
                }
                spawn_device(core, &device, Apply::Always);
            }
            Err(e) => failed(core, Some(&device), e),
        },
        CertCommand::StopTrusting(device) => match stop_trusting(core, &device).await {
            Ok(()) if core.state_of(&device) == RunState::Running => {
                spawn_device(core, &device, Apply::Withdraw);
            }
            Ok(()) => {}
            Err(e) => failed(core, Some(&device), e),
        },
        CertCommand::Check(device) => spawn_device(core, &device, Apply::CheckOnly),
        CertCommand::Verify(device) => {
            // Waits for the browser: in its own task, so later commands
            // don't wait for it.
            let c = core.clone();
            tokio::spawn(async move {
                if let Err(e) = verify(&c, &device).await {
                    failed(&c, Some(&device), e);
                }
            });
        }
        CertCommand::PlayGuide(device) => {
            let c = core.clone();
            tokio::spawn(async move {
                if let Err(e) = play_guide(&c, &device).await {
                    failed(&c, Some(&device), e);
                }
            });
        }
    }
}

/// Sends `r`'s error, if any, as `Event::CertFailed`.
fn report(core: &SharedCore, device: Option<&str>, r: Result<(), UserError>) {
    if let Err(e) = r {
        failed(core, device, e);
    }
}

fn failed(core: &SharedCore, device: Option<&str>, error: UserError) {
    tracing::warn!(device, title = %error.title, details = %error.details, "certificate error");
    core.emit(Event::CertFailed {
        device: device.map(str::to_owned),
        error,
    });
}

/// Verify: the proxy's check page opened in the device's browser. Seen in
/// time: a Play Store device trusts the certificate as a user CA; a
/// Research device is checked again (its system status), noted as
/// verified. Not seen: unknown, with the reason.
async fn verify(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let identity = identity_for(&core.settings(), device).map(str::to_owned);
    let wait = core.knobs.verify_timeout;
    match crate::proxy::verify(core, device, wait).await {
        None => emit_status(
            core,
            device,
            (
                CertStatus::Unknown(NEEDS_PROXY.into()),
                CertCurrency::Current,
            ),
            identity,
            None,
        ),
        Some(Err(e)) => return Err(e),
        Some(Ok(false)) => emit_status(
            core,
            device,
            (
                CertStatus::Unknown(NOT_VERIFIED.into()),
                CertCurrency::Current,
            ),
            identity,
            None,
        ),
        Some(Ok(true)) => {
            if devices::find_avd(core, device)?.meta.kind == DeviceKind::Research {
                device_task_noted(core, device, Apply::CheckOnly, Some(VERIFIED), None).await?;
            } else {
                emit_status(
                    core,
                    device,
                    (CertStatus::Trusted(TrustStore::User), CertCurrency::Current),
                    identity,
                    Some(VERIFIED.to_owned()),
                );
            }
        }
    }
    Ok(())
}

/// The issuer of an active identity and its certificate's expiry, for a
/// proxy listener. A revoked, rotated or expired identity is refused.
pub(crate) async fn issuer_for(
    core: &SharedCore,
    identity: &str,
) -> Result<(rcgen::Issuer<'static, rcgen::KeyPair>, time::OffsetDateTime), UserError> {
    let title = "The proxy can't use the device's certificate identity";
    let id = with_id(identity)?;
    store(core, move |s| {
        let issuer = s.issuer(&id)?;
        let expires = s
            .list()
            .iter()
            .find(|i| i.id == id)
            .map(|i| i.expires)
            .ok_or(CertError::NotFound)?;
        Ok((issuer, expires))
    })
    .await
    .map_err(|e| match e {
        CertError::NotActive => uerr(
            title,
            "It was revoked or rotated: choose another identity for the device.",
            e.to_string(),
        ),
        e => cert_error(title, &e),
    })
}

/// Whether `identity` names an active identity (no key is read).
pub(crate) async fn is_active_identity(core: &SharedCore, identity: &str) -> bool {
    list(core).await.is_ok_and(|l| is_active(&l, identity))
}

/// Before the proxy goes on for a Research device: its certificate is
/// checked and installed when the device doesn't trust it as a system CA.
/// Turning the proxy on installs it, so this counts as the user's choice
/// too (see [`record_install`]).
pub(crate) async fn ensure_trusted(core: &SharedCore, device: &str) -> Result<(), UserError> {
    if let Err(e) = record_install(core, device).await {
        failed(core, Some(device), e);
    }
    device_task(core, device, Apply::IfNeeded).await
}

/// After an identity change on a Research device with the proxy on: as at
/// boot, its certificate is installed if needed only where the user
/// installed it before (see [`unattended`]); no consent is recorded here.
pub(crate) async fn refresh_trust(core: &SharedCore, device: &str) -> Result<(), UserError> {
    device_task(core, device, Apply::IfRecorded).await
}

/// Records in the device's `aemu.toml` that the user installed the
/// certificate on it (Install, or the proxy turned on): only such a device
/// gets it installed again by itself after a boot. Play Store devices are
/// never recorded.
async fn record_install(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let avd = devices::find_avd(core, device)?;
    if avd.meta.kind != DeviceKind::Research || avd.meta.ca_installed {
        return Ok(());
    }
    set_installed(avd, true).await.map_err(|details| {
        uerr(
            "Couldn't save that the certificate was installed",
            "It is not installed again by itself after the device restarts. Check that the app's data folder is writable.",
            details,
        )
    })
}

/// `StopTrusting`: the record of the user's install is cleared (Research
/// devices only).
async fn stop_trusting(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let avd = devices::find_avd(core, device)?;
    let title = format!(
        "Couldn't stop trusting the certificate on {}",
        avd.display_name
    );
    if avd.meta.kind != DeviceKind::Research {
        return Err(uerr(
            title,
            "Remove the certificate in Android's Settings (Encryption & credentials, User credentials).",
            crate::NO_ROOT,
        ));
    }
    set_installed(avd, false).await.map_err(|details| {
        uerr(
            title,
            "Check that the app's data folder is writable.",
            details,
        )
    })
}

/// After a revoke: devices that used the identity no longer get a
/// certificate installed by themselves (a new default would otherwise be
/// installed where the user meant to take the old one off). `users` were
/// read before the revoke. A failure is logged; those devices still have
/// the revoked certificate removed.
async fn forget_installs(core: &SharedCore, users: Vec<String>) {
    for id in users {
        let Ok(avd) = devices::find_avd(core, &id) else {
            continue;
        };
        if !avd.meta.ca_installed {
            continue;
        }
        if let Err(e) = set_installed(avd, false).await {
            tracing::warn!(device = %id, "couldn't forget the certificate install: {e}");
        }
    }
}

/// The Research devices whose identity is `identity` (their own, or the
/// default they follow).
fn devices_using(core: &SharedCore, identity: &str) -> Vec<String> {
    let settings = core.settings();
    aemu_avd::list_avds(&core.paths.avd_home)
        .into_iter()
        .filter(|a| a.meta.kind == DeviceKind::Research)
        .filter(|a| identity_for(&settings, &a.id) == Some(identity))
        .map(|a| a.id)
        .collect()
}

/// Saves `ca_installed` in the device's `aemu.toml` (on a blocking thread).
async fn set_installed(mut avd: aemu_avd::Avd, on: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || aemu_avd::update_meta(&mut avd, |m| m.ca_installed = on))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
}

/// Runs `f` on the identity store on a blocking thread, opening the store
/// first if needed. After a failure the store is read again from disk, so
/// what is listed next is what was saved.
pub(crate) async fn store<T: Send + 'static>(
    core: &SharedCore,
    f: impl FnOnce(&mut CertStore) -> Result<T, CertError> + Send + 'static,
) -> Result<T, CertError> {
    let c = core.clone();
    tokio::task::spawn_blocking(move || {
        let mut guard = c.certs.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(CertStore::open(&c.paths.certs, c.keys.clone())?);
        }
        let Some(s) = guard.as_mut() else {
            return Err(CertError::Io("The certificate store isn't open".into()));
        };
        let result = f(s);
        if result.is_err() {
            *guard = CertStore::open(&c.paths.certs, c.keys.clone()).ok();
        }
        result
    })
    .await
    .map_err(|e| CertError::Io(e.to_string()))?
}

/// A user-facing error for a failed certificate action.
fn cert_error(title: &str, e: &CertError) -> UserError {
    let next = match e {
        CertError::Keystore(KeyStoreError::MoveDenied) => {
            "Try again and click Allow or Always Allow when macOS asks; the key is then moved to a \
             private file and you won't be asked again."
        }
        CertError::Keystore(KeyStoreError::Denied) => {
            "Allow access to the key store when asked, then try again."
        }
        CertError::Keystore(_) => "Check that the key store is available, then try again.",
        CertError::KeyMissing => "Rotate or revoke this identity.",
        CertError::NotActive => "Choose an active identity.",
        CertError::Expired => "Rotate it to make a new one.",
        CertError::NotFound => "The list has been refreshed; choose an identity from it.",
        CertError::StillActive => "Rotate or revoke it first.",
        CertError::InvalidName(_) => "Choose another name.",
        CertError::Io(_) => "Check that the app's data folder is writable.",
        CertError::Parse(_) => "See Details for the cause.",
    };
    uerr(title, next, e.to_string())
}

fn with_id(id: &str) -> Result<IdentityId, UserError> {
    IdentityId::parse(id).ok_or_else(|| cert_error("Unknown identity", &CertError::NotFound))
}

/// The identities as the UI lists them.
fn views(list: &[Identity], settings: &Settings) -> Vec<IdentityView> {
    list.iter()
        .map(|i| {
            let id = i.id.as_str();
            IdentityView {
                id: id.to_owned(),
                name: i.name.clone(),
                created: i.created.date().to_string(),
                expires: i.expires.date().to_string(),
                fingerprint: i.fingerprint_sha256.clone(),
                status: i.status,
                is_default: settings.default_identity.as_deref() == Some(id),
                devices: settings
                    .device_identities
                    .iter()
                    .filter(|(_, v)| v.as_str() == id)
                    .map(|(d, _)| d.clone())
                    .collect(),
            }
        })
        .collect()
}

async fn list(core: &SharedCore) -> Result<Vec<Identity>, CertError> {
    store(core, |s| Ok(s.list().to_vec())).await
}

async fn emit_identities(core: &SharedCore) {
    match list(core).await {
        Ok(list) => core.emit(Event::Identities(views(&list, &core.settings()))),
        Err(e) => failed(
            core,
            None,
            cert_error("Couldn't read the certificate identities", &e),
        ),
    }
}

/// Whether `id` names an active identity in `list`.
fn is_active(list: &[Identity], id: &str) -> bool {
    list.iter()
        .any(|i| i.id.as_str() == id && i.status == IdentityStatus::Active)
}

/// Changes the identity choices in the settings in use and on disk. Saved
/// first, applied after, under the settings write lock (so a settings save
/// that starts later sees them).
async fn change_settings(
    core: &SharedCore,
    change: impl FnOnce(&mut Settings),
) -> Result<(), UserError> {
    let _writing = core.settings_write.lock().await;
    let before = core.settings();
    let mut next = before.clone();
    change(&mut next);
    if next == before {
        return Ok(());
    }
    let (path, to_save) = (core.paths.settings_file.clone(), next.clone());
    tokio::task::spawn_blocking(move || to_save.save(&path))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
        .map_err(|details| {
            uerr(
                "Couldn't save the certificate choice",
                "Check that the app's data folder is writable.",
                details,
            )
        })?;
    *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = next;
    Ok(())
}

/// A deleted device's own identity choice is dropped (then the list is
/// sent again).
pub(crate) async fn forget_device(core: &SharedCore, device: &str) {
    if !core.settings().device_identities.contains_key(device) {
        return;
    }
    let key = device.to_owned();
    match change_settings(core, move |s| {
        s.device_identities.remove(&key);
    })
    .await
    {
        Ok(()) => emit_identities(core).await,
        Err(e) => failed(core, None, e),
    }
}

/// Makes `id` the default when there is no active default.
async fn default_if_none(core: &SharedCore, id: &str, list: &[Identity]) -> Result<(), UserError> {
    let current = core.settings().default_identity;
    if current.as_deref().is_some_and(|d| is_active(list, d)) {
        return Ok(());
    }
    let id = id.to_owned();
    change_settings(core, move |s| s.default_identity = Some(id)).await
}

async fn create(core: &SharedCore, name: String) -> Result<(), UserError> {
    let (id, list) = store(core, move |s| {
        let id = s.create(&name)?;
        Ok((id, s.list().to_vec()))
    })
    .await
    .map_err(|e| cert_error("Couldn't create the identity", &e))?;
    default_if_none(core, id.as_str(), &list).await
}

async fn set_default(core: &SharedCore, id: String) -> Result<(), UserError> {
    let list = list(core)
        .await
        .map_err(|e| cert_error("Couldn't change the default identity", &e))?;
    if !is_active(&list, &id) {
        return Err(cert_error(
            "Couldn't change the default identity",
            &CertError::NotActive,
        ));
    }
    change_settings(core, move |s| s.default_identity = Some(id)).await
}

async fn assign_device(
    core: &SharedCore,
    device: &str,
    identity: Option<String>,
) -> Result<(), UserError> {
    let title = "Couldn't change the device's identity";
    if !crate::settings::valid_device_id(device) {
        return Err(uerr(title, "Choose a device from the list.", ""));
    }
    devices::find_avd(core, device)?;
    if let Some(id) = &identity {
        let list = list(core).await.map_err(|e| cert_error(title, &e))?;
        if !is_active(&list, id) {
            return Err(cert_error(title, &CertError::NotActive));
        }
    }
    let key = device.to_owned();
    change_settings(core, move |s| match identity {
        Some(id) => {
            s.device_identities.insert(key, id);
        }
        None => {
            s.device_identities.remove(&key);
        }
    })
    .await
}

/// After an `AssignDevice`: the list is sent again and, when it `changed`,
/// a running device and the proxy follow the new choice.
async fn after_assign(core: &SharedCore, device: &str, changed: bool) {
    emit_identities(core).await;
    if changed && core.state_of(device) == RunState::Running {
        spawn_unattended(core, device);
    }
    if changed {
        crate::proxy::identities_changed(core);
    }
}

/// A workspace reopen's Identity step: `AssignDevice` with `identity`
/// (refused unless it is active), its failure returned.
pub(crate) async fn assign_for_reopen(
    core: &SharedCore,
    device: &str,
    identity: &str,
) -> Result<(), UserError> {
    let r = assign_device(core, device, Some(identity.to_owned())).await;
    after_assign(core, device, r.is_ok()).await;
    r
}

/// A workspace reopen's CA install: installs exactly identity `identity`'s
/// certificate on `device` and records the install, as `Install` does,
/// waiting for the device task. Refused, with nothing installed, when the
/// device no longer uses that identity (checked again under the device's
/// certificate lock) or it is gone, revoked or rotated: another identity
/// is never installed in its place.
pub(crate) async fn install_for_reopen(
    core: &SharedCore,
    device: &str,
    identity: &str,
) -> Result<(), UserError> {
    let title = "Couldn't install the certificate";
    let again = "Open the workspace again to see which certificate it would install.";
    if identity_for(&core.settings(), device) != Some(identity) {
        return Err(uerr(title, again, OTHER_IDENTITY));
    }
    let list = list(core).await.map_err(|e| cert_error(title, &e))?;
    match list.iter().find(|i| i.id.as_str() == identity) {
        None => {
            return Err(uerr(
                title,
                again,
                "The certificate identity no longer exists",
            ));
        }
        Some(i) if i.status == IdentityStatus::Revoked => {
            return Err(uerr(title, again, "The certificate identity was revoked"));
        }
        Some(i) if i.status == IdentityStatus::Rotated => {
            return Err(uerr(
                title,
                again,
                "The certificate identity was replaced by a newer one",
            ));
        }
        Some(_) => {}
    }
    // No `install_identity`: it could make a default identity. The device
    // task refuses Play Store devices itself (`Apply::Always`).
    // Recorded only once that identity is installed: a refusal leaves no
    // record that would install another one after the next boot.
    device_task_noted(core, device, Apply::Always, None, Some(identity)).await?;
    record_install(core, device).await
}

/// Why a reopen's CA install was refused after its identity changed.
const OTHER_IDENTITY: &str = "The device now uses another certificate identity";

async fn rotate(core: &SharedCore, id: String) -> Result<(), UserError> {
    let title = "Couldn't rotate the identity";
    let old = with_id(&id)?;
    let (new, cleanup) = store(core, move |s| {
        let name = s
            .list()
            .iter()
            .find(|i| i.id == old)
            .map(|i| i.name.clone())
            .ok_or(CertError::NotFound)?;
        match s.rotate(&old) {
            Ok(new) => Ok((new, None)),
            Err(e) => {
                // The rotation may be saved with only the old key's delete
                // failed: then the new identity exists and takes over.
                let rotated = s
                    .list()
                    .iter()
                    .any(|i| i.id == old && i.status == IdentityStatus::Rotated);
                let new = s
                    .list()
                    .iter()
                    .find(|i| i.status == IdentityStatus::Active && i.name == name && i.id != old)
                    .map(|i| i.id.clone());
                match new {
                    Some(new) if rotated => Ok((new, Some(e))),
                    _ => Err(e),
                }
            }
        }
    })
    .await
    .map_err(|e| cert_error(title, &e))?;
    let (old, new) = (id, new.as_str().to_owned());
    change_settings(core, move |s| {
        if s.default_identity.as_deref() == Some(old.as_str()) {
            s.default_identity = Some(new.clone());
        }
        for v in s.device_identities.values_mut() {
            if *v == old {
                v.clone_from(&new);
            }
        }
    })
    .await?;
    match cleanup {
        None => Ok(()),
        Some(e) => Err(uerr(
            "The old identity's key couldn't be deleted",
            "It can't sign any more. Remove the rotated identity to delete its key.",
            e.to_string(),
        )),
    }
}

async fn remove(core: &SharedCore, id: String) -> Result<(), UserError> {
    let parsed = with_id(&id)?;
    store(core, move |s| s.remove(&parsed))
        .await
        .map_err(|e| cert_error("Couldn't remove the identity", &e))?;
    change_settings(core, move |s| {
        if s.default_identity.as_deref() == Some(id.as_str()) {
            s.default_identity = None;
        }
        s.device_identities.retain(|_, v| *v != id);
    })
    .await
}

async fn export(
    core: &SharedCore,
    id: &str,
    dest: PathBuf,
    what: &str,
    write: impl FnOnce(&CertStore, &IdentityId, &std::path::Path) -> Result<(), CertError>
    + Send
    + 'static,
) -> Result<(), UserError> {
    let parsed = with_id(id)?;
    let to = dest.clone();
    store(core, move |s| write(s, &parsed, &to))
        .await
        .map_err(|e| cert_error("Couldn't export the certificate", &e))?;
    core.emit(Event::Saved {
        what: what.to_owned(),
        path: dest,
    });
    Ok(())
}

/// Before an Install: refused for Play Store devices (no identity is made
/// for them); otherwise the device gets an identity if it has none.
async fn install_identity(core: &SharedCore, device: &str) -> Result<(), UserError> {
    if devices::find_avd(core, device)?.meta.kind == DeviceKind::PlayStore {
        return Err(play_store_install());
    }
    ensure_identity(core, device).await.map(|_| ())
}

fn play_store_install() -> UserError {
    uerr(
        "Play Store devices can't get a system certificate",
        "Use the guided install, or a Research device.",
        crate::NO_ROOT,
    )
}

/// The device's identity; when it has none, the store's first active one
/// (created as "Default" when there is none) becomes the default. For
/// explicit user actions only (Install, the Play guide, proxy Enable).
pub(crate) async fn ensure_identity(core: &SharedCore, device: &str) -> Result<String, UserError> {
    if let Some(id) = identity_for(&core.settings(), device) {
        return Ok(id.to_owned());
    }
    let (id, list) = store(core, |s| {
        let id = s.ensure_default()?;
        Ok((id, s.list().to_vec()))
    })
    .await
    .map_err(|e| cert_error("Couldn't create the default identity", &e))?;
    default_if_none(core, id.as_str(), &list).await?;
    Ok(id.as_str().to_owned())
}

/// What a device task does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Apply {
    /// Only check and report.
    CheckOnly,
    /// Install when the device doesn't trust its identity's certificate as
    /// a system CA, or still holds certificates of ours it shouldn't.
    IfNeeded,
    /// Install in any case (a manual re-apply).
    Always,
    /// After a boot, on a device the user installed the certificate on:
    /// as `IfNeeded`, and an install says that apps already open need a
    /// restart.
    AfterBoot,
    /// On a device without the user's record of an install: nothing is
    /// trusted. Every certificate of ours it holds is removed, its own too
    /// (a quick boot or a snapshot load brings back an earlier run's).
    NoNew,
    /// The user stopped trusting the certificate on the device: every
    /// certificate of ours goes, its own too.
    Withdraw,
    /// Unattended (device-up, identity changes): `IfNeeded` where the user
    /// installed the certificate before, otherwise `NoNew`. Decided under
    /// the device lock, from the record as it is when the task runs (see
    /// [`unattended`]).
    IfRecorded,
    /// As `IfRecorded`, with `AfterBoot` for a recorded device.
    AfterBootIfRecorded,
}

/// The detail of a device whose certificate was installed again after it
/// booted: apps started before that still use the store they read.
const INSTALLED_AFTER_BOOT: &str = "Installed again after the device started. Restart apps that were already open, such as Chrome, so they use it";
/// How long the boot install waits before its one retry of a device that
/// was offline.
const OFFLINE_RETRY_PAUSE: Duration = Duration::from_secs(1);

/// What an unattended task (`IfRecorded`, `AfterBootIfRecorded`) does on a
/// Research device: install only where the user installed the certificate
/// before. Resolved in the device task from the AVD read under its lock, so
/// an install recorded while a boot task waited is seen. Other kinds are
/// returned as they are.
fn unattended(avd: &aemu_avd::Avd, apply: Apply) -> Apply {
    let installing = match apply {
        Apply::IfRecorded => Apply::IfNeeded,
        Apply::AfterBootIfRecorded => Apply::AfterBoot,
        other => return other,
    };
    if avd.meta.ca_installed {
        installing
    } else {
        Apply::NoNew
    }
}

/// A device came up (started, attached, or a snapshot was loaded), once
/// per run of it (its adbd generation, which a snapshot load renews): every
/// Research device is checked after boot. Its certificate is installed if
/// needed only when the user installed it on that device before (Install,
/// or the proxy turned on: `ca_installed` in its `aemu.toml`); otherwise
/// it keeps none of ours (a quick boot or a snapshot load can bring one
/// back), and they are removed when found. One without an identity (or with a rotated, revoked or
/// removed one) likewise only gets certificates of ours removed, and only
/// when the check finds one. A device that is offline right after boot is
/// tried once more; what still fails is one "Couldn't check" banner. No
/// identity is created here. A Play Store device with an identity is
/// reported as unknown until Verify; one without gets no call at all. Runs
/// in the background.
pub(crate) fn on_device_up(core: &SharedCore, id: &str) {
    let has_identity = identity_for(&core.settings(), id).is_some();
    let generation = core.live().get(id).map(|l| l.generation);
    let (core, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        if let Err(e) = device_up(&core, &id, has_identity, generation).await
            // A device that stopped meanwhile needs no message.
            && core.state_of(&id) == RunState::Running
        {
            failed(&core, Some(&id), boot_error(&core, &id, e));
        }
    });
}

async fn device_up(
    core: &SharedCore,
    id: &str,
    has_identity: bool,
    generation: Option<u64>,
) -> Result<(), UserError> {
    let avd = devices::find_avd(core, id)?;
    if avd.meta.kind == DeviceKind::PlayStore {
        if !has_identity {
            return Ok(());
        }
        return device_task(core, id, Apply::CheckOnly).await;
    }
    // Whether it installs is decided when the task runs, after the wait:
    // the user may install (or turn the proxy on) while it boots.
    let apply = Apply::AfterBootIfRecorded;
    wait_booted(core, id).await?;
    // The wait can be long: the device may have stopped and started again
    // meanwhile, and that run has its own device-up.
    let current = || core.live().get(id).map(|l| l.generation);
    if current() != generation {
        tracing::info!(
            device = id,
            "device changed while booting; certificate check skipped"
        );
        return Ok(());
    }
    match device_task(core, id, apply).await {
        Err(e) if recorded(core, id) && offline(&e) && current() == generation => {
            tracing::info!(device = id, details = %e.details, "device offline after boot; installing the certificate once more");
            tokio::time::sleep(OFFLINE_RETRY_PAUSE).await;
            wait_booted(core, id).await?;
            device_task(core, id, apply).await
        }
        other => other,
    }
}

/// Whether the user's install is recorded for the device now (only such a
/// device's boot install is tried once more when it was offline).
fn recorded(core: &SharedCore, id: &str) -> bool {
    devices::find_avd(core, id).is_ok_and(|a| a.meta.ca_installed)
}

/// Waits until Android has finished starting (`sys.boot_completed`).
async fn wait_booted(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let (adb, serial, _) = crate::tools::plain_target(core, id).await?;
    adb.wait_boot_completed(&serial, core.knobs.boot_timeout)
        .await
        .map_err(|e| {
            uerr(
                format!("{CERT_CHECK_FAILED} {}", core.name_of(id)),
                "Android didn't finish starting. Use Install when it has.",
                e.to_string(),
            )
        })
}

/// Whether a device task failed because the device was offline or gone for
/// a moment (as while adbd restarts right after boot), not for good, and
/// before anything was installed: a status check that already lost the
/// device twice ([`LOST_AGAIN`]) and an install that ran are not tried
/// again.
fn offline(e: &UserError) -> bool {
    let text = e.details.to_ascii_lowercase();
    e.next_step != LOST_AGAIN
        && !e.title.starts_with(INSTALL_FAILED)
        && (text.contains("device offline")
            || text.contains("no devices/emulators found")
            || (text.contains("device '") && text.contains("not found"))
            || text.contains("error: closed"))
}

/// A device-up failure as a "Couldn't check the certificate" banner (the UI
/// keeps one per device and clears it when a later check succeeds); the
/// original title goes into the details.
fn boot_error(core: &SharedCore, id: &str, e: UserError) -> UserError {
    if e.title.starts_with(CERT_CHECK_FAILED) {
        return e;
    }
    let details = if e.details.is_empty() {
        e.title
    } else {
        format!("{}: {}", e.title, e.details)
    };
    uerr(
        format!("{CERT_CHECK_FAILED} {}", core.name_of(id)),
        e.next_step,
        details,
    )
}

/// Runs a device task in the background, reporting its error.
fn spawn_device(core: &SharedCore, id: &str, apply: Apply) {
    let (core, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        if let Err(e) = device_task(&core, &id, apply).await {
            failed(&core, Some(&id), e);
        }
    });
}

/// After an identity change on a running device: installed if needed where
/// the user installed the certificate before, otherwise every certificate
/// of ours is removed (see [`unattended`]).
fn spawn_unattended(core: &SharedCore, id: &str) {
    let (core, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        if let Err(e) = device_task(&core, &id, Apply::IfRecorded).await {
            failed(&core, Some(&id), e);
        }
    });
}

/// Updates the running devices after an identity change: Research devices
/// with an identity (`all`: every Research device, so a revoked
/// certificate goes from devices that no longer use it too), as
/// [`spawn_unattended`] says.
fn update_running(core: &SharedCore, all: bool) {
    let settings = core.settings();
    let running: Vec<String> = core
        .live()
        .iter()
        .filter(|(_, l)| l.state == RunState::Running)
        .map(|(id, _)| id.clone())
        .collect();
    for id in running {
        let research =
            devices::find_avd(core, &id).is_ok_and(|a| a.meta.kind == DeviceKind::Research);
        if research && (all || identity_for(&settings, &id).is_some()) {
            spawn_unattended(core, &id);
        }
    }
}

/// One certificate check or install at a time per device.
fn device_lock(core: &SharedCore, id: &str) -> Arc<tokio::sync::Mutex<()>> {
    core.cert_ops
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(id.to_owned())
        .or_default()
        .clone()
}

/// An identity's certificate, checked for a device.
struct Known {
    id: IdentityId,
    status: IdentityStatus,
    cert: DeviceCert,
}

/// Every identity's certificate (one whose file can't be read is left out
/// and logged).
fn known_certs(s: &CertStore) -> Vec<Known> {
    s.list()
        .iter()
        .filter_map(|i| {
            let cert = s
                .cert_pem(&i.id)
                .and_then(|pem| aemu_certs::device_cert(pem.as_bytes()));
            match cert {
                Ok(cert) => Some(Known {
                    id: i.id.clone(),
                    status: i.status,
                    cert,
                }),
                Err(e) => {
                    tracing::warn!(identity = %i.id, "certificate unusable: {e}");
                    None
                }
            }
        })
        .collect()
}

/// Checks a device's trust and, as `apply` says, installs its identity's
/// certificate (removing ours that it shouldn't hold), then reports it.
async fn device_task(core: &SharedCore, id: &str, apply: Apply) -> Result<(), UserError> {
    device_task_noted(core, id, apply, None, None).await
}

/// [`device_task`] whose report carries `note` (when nothing else is said).
/// With `expect`, refused before anything is done unless the device's
/// identity (read under the lock) is exactly that one and active.
async fn device_task_noted(
    core: &SharedCore,
    id: &str,
    apply: Apply,
    note: Option<&str>,
    expect: Option<&str>,
) -> Result<(), UserError> {
    let lock = device_lock(core, id);
    let _one = lock.lock().await;
    let avd = devices::find_avd(core, id)?;
    // Unattended: decided now, from the record read under the lock.
    let apply = unattended(&avd, apply);
    let identity = identity_for(&core.settings(), id).map(str::to_owned);
    if let Some(want) = expect
        && identity.as_deref() != Some(want)
    {
        return Err(uerr(
            "Couldn't install the certificate",
            "Open the workspace again to see which certificate it would install.",
            OTHER_IDENTITY,
        ));
    }
    if avd.meta.kind == DeviceKind::PlayStore {
        if apply == Apply::Always {
            return Err(play_store_install());
        }
        emit_status(
            core,
            id,
            (
                CertStatus::Unknown(USE_VERIFY.into()),
                CertCurrency::Current,
            ),
            identity,
            None,
        );
        return Ok(());
    }
    let title = format!("{CERT_CHECK_FAILED} {}", core.name_of(id));
    let mut t = crate::tools::target(core, id).await?;
    t.require_root()?;
    let known = store(core, |s| Ok(known_certs(s)))
        .await
        .map_err(|e| cert_error(&title, &e))?;
    let mine = identity.as_deref().and_then(|i| {
        known
            .iter()
            .find(|k| k.id.as_str() == i && k.status == IdentityStatus::Active)
    });
    if expect.is_some() && mine.is_none() {
        return Err(uerr(
            "Couldn't install the certificate",
            "Open the workspace again to see which certificate it would install.",
            "The certificate identity is no longer active",
        ));
    }
    let mut detail = match (&identity, mine) {
        (Some(_), Some(_)) if note.is_some() => note.map(str::to_owned),
        (None, _) => Some("No certificate identity is chosen for this device".to_owned()),
        (Some(i), None) => Some(match known.iter().find(|k| k.id.as_str() == i) {
            Some(k) if k.status == IdentityStatus::Revoked => {
                "This device's identity is revoked; choose another".to_owned()
            }
            Some(_) => "This device's identity was rotated; choose another".to_owned(),
            None => "This device's identity no longer exists; choose another".to_owned(),
        }),
        _ => None,
    };
    let names: Vec<String> = known
        .iter()
        .map(|k| format!("{}.0", k.cert.subject_hash))
        .collect();
    let state = run_status(core, id, &mut t, &names, &title).await?;
    let (mut result, wanted) = evaluate(&state, &known, mine);
    let trusted = result
        == (
            CertStatus::Trusted(TrustStore::SystemAndUser),
            CertCurrency::Current,
        );
    let system_trusted = trusted
        || result
            == (
                CertStatus::Trusted(TrustStore::System),
                CertCurrency::Current,
            );
    // Without the user's choice (no record, or Stop trusting) the device
    // keeps none of ours: a quick boot or a snapshot load can bring back
    // the mounts of a run in which it trusted its own certificate.
    // (The unattended kinds are resolved above; were one left, it would
    // trust nothing new.)
    let (push_mine, wanted) = if matches!(
        apply,
        Apply::NoNew | Apply::Withdraw | Apply::IfRecorded | Apply::AfterBootIfRecorded
    ) {
        (None, Vec::new())
    } else {
        (mine, wanted)
    };
    let extra = state
        .ours
        .iter()
        .any(|n| !wanted.iter().any(|w| &w.file_name == n));
    let user = if apply == Apply::CheckOnly {
        UserPlan {
            add: None,
            remove: Vec::new(),
        }
    } else {
        user_plan(&state, &known, push_mine, wanted.first())
    };
    let install = match apply {
        Apply::CheckOnly => false,
        // The user copy is made from the certificate an install run
        // stages, so a missing one installs too.
        Apply::IfNeeded | Apply::AfterBoot => {
            extra || (mine.is_some() && !system_trusted) || user.add.is_some()
        }
        Apply::Always => mine.is_some() || extra,
        Apply::NoNew | Apply::Withdraw | Apply::IfRecorded | Apply::AfterBootIfRecorded => extra,
    };
    let user_work = user.add.is_some() || !user.remove.is_empty();
    if apply == Apply::NoNew && mine.is_some() && !trusted {
        tracing::info!(
            device = id,
            "certificate not installed: the user hasn't installed it on this device"
        );
    }
    let (mount, note) = MountMode::for_api_level(&avd.api_level());
    if let Some(note) = note {
        detail = Some(match detail {
            Some(d) => format!("{d}. {note}"),
            None => note.to_owned(),
        });
    }
    if install || user_work {
        let push = push_mine.map(|k| k.cert.bytes.as_slice());
        // The system copy goes back (not only the user copy for Chrome).
        let adding = push.is_some() && !system_trusted;
        let injected = if install {
            inject(core, id, &t.adb, &t.serial, mount, push, wanted).await
        } else {
            Ok(())
        };
        // Adding needs the certificate the install run staged. A plan that
        // only removes runs whatever the system removal did: the user copy
        // persists in `/data`, so a failed unmount must not keep it.
        if injected.is_err() && user.add.is_some() {
            return injected;
        }
        let stored = if user_work {
            update_user_store(core, id, &t.adb, &t.serial, &user).await
        } else {
            Ok(())
        };
        match (injected, stored) {
            (Err(a), Err(b)) => return Err(both_failed(a, b)),
            (Err(e), Ok(())) | (Ok(()), Err(e)) => return Err(e),
            (Ok(()), Ok(())) => {}
        }
        let state = run_status(core, id, &mut t, &names, &title).await?;
        result = evaluate(&state, &known, mine).0;
        if adding {
            tracing::info!(device = id, ?apply, "certificate installed");
        }
        if adding && apply == Apply::AfterBoot {
            detail = Some(match detail {
                Some(d) => format!("{d}. {INSTALLED_AFTER_BOOT}"),
                None => INSTALLED_AFTER_BOOT.to_owned(),
            });
        }
    }
    emit_status(core, id, result, identity, detail);
    Ok(())
}

/// The device's trust and the certificates it should hold.
fn evaluate(
    state: &DeviceCertState,
    known: &[Known],
    mine: Option<&Known>,
) -> ((CertStatus, CertCurrency), Vec<CertRef>) {
    let as_ref = |k: &Known| {
        k.cert
            .as_ref_named(aemu_certs::cert_file_name(&k.cert.subject_hash, state))
    };
    let refs: Vec<(CertRef, IdentityStatus)> =
        known.iter().map(|k| (as_ref(k), k.status)).collect();
    let wanted: Vec<CertRef> = mine.map(as_ref).into_iter().collect();
    // Without an identity of its own, nothing is "current".
    let none = CertRef {
        file_name: String::new(),
        sha256: String::new(),
    };
    let active = wanted.first().unwrap_or(&none);
    (aemu_certs::evaluate(state, active, &refs), wanted)
}

/// What the user store should get: `push_mine`'s certificate (`staged` as
/// the install run names it) when it isn't there yet, and every other copy
/// of ours removed: a file is ours when its subject hash and bytes are one
/// of our identities' certificates ([`aemu_certs::user_copies`]); a CA the
/// user added is never in the plan.
fn user_plan(
    state: &DeviceCertState,
    known: &[Known],
    push_mine: Option<&Known>,
    staged: Option<&CertRef>,
) -> UserPlan {
    let refs: Vec<CertRef> = known
        .iter()
        .map(|k| k.cert.as_ref_named(format!("{}.0", k.cert.subject_hash)))
        .collect();
    let keep = push_mine.map(|k| k.cert.sha256.as_str());
    let remove = aemu_certs::user_copies(state, &refs)
        .into_iter()
        .filter(|c| Some(c.sha256.as_str()) != keep)
        .collect();
    let add = match (push_mine, staged) {
        (Some(k), Some(staged)) => {
            let name = aemu_certs::user_file_name(&k.cert.subject_hash, &k.cert.sha256, state);
            // Ours under any suffix counts (it may sit at `.1` while `.0`
            // is free again): never a second copy.
            let mine = k.cert.as_ref_named(format!("{}.0", k.cert.subject_hash));
            let present = !aemu_certs::user_copies(state, &[mine]).is_empty();
            (!present).then(|| UserAdd {
                staged: staged.file_name.clone(),
                cert: k.cert.as_ref_named(name),
            })
        }
        _ => None,
    };
    UserPlan { add, remove }
}

/// Two failures of one device task as one error: the first's title and
/// next step, both causes in the details.
fn both_failed(first: UserError, second: UserError) -> UserError {
    uerr(
        first.title,
        first.next_step,
        format!(
            "{}. Also: {}: {}",
            first.details, second.title, second.details
        ),
    )
}

/// Runs the user-store script as `plan` says; when it changed the store,
/// Chrome is force-stopped so it reads the store again (a failure there is
/// only logged).
async fn update_user_store(
    core: &SharedCore,
    id: &str,
    adb: &Adb,
    serial: &str,
    plan: &UserPlan,
) -> Result<(), UserError> {
    let start = if plan.add.is_some() {
        INSTALL_FAILED
    } else {
        REMOVE_FAILED
    };
    let title = format!("{start} {}", core.name_of(id));
    let again = "Restart the device and try again.";
    let marker = crate::tools::fresh_marker();
    let args = aemu_certs::user_args(plan, &marker);
    let out = run_script(adb, serial, &args, &marker, INJECT_CAP, STATUS_TIMEOUT)
        .await
        .map_err(|e| uerr(&title, again, e.details))?;
    let report = aemu_certs::parse_user_output(&out).map_err(|e| cert_error(&title, &e))?;
    // Also after a failure that came after a change (the old copy removed,
    // the new one not added): Chrome must drop what it read.
    if report.changed {
        tracing::info!(
            device = id,
            added = plan.add.is_some(),
            removed = plan.remove.len(),
            "user CA store changed; stopping Chrome"
        );
        if let Err(e) = adb.force_stop(serial, CHROME).await {
            tracing::warn!(device = id, "Chrome not stopped: {e}");
        }
    }
    match report.failed {
        Some(step) => Err(uerr(&title, again, step_text(&step))),
        None => Ok(()),
    }
}

/// Runs `status.sh` (root) and parses its answer. When the device went away
/// while it ran (output cut off before the marker, or adb saying the device
/// is offline or gone, as in the first seconds after a quick boot while adbd
/// restarts) it is run once more on a fresh target, with root made sure of
/// again (see [`crate::tools::target_after_cut`]). Only this read-only check
/// is retried, never an install.
async fn run_status(
    core: &SharedCore,
    id: &str,
    t: &mut crate::tools::Target,
    names: &[String],
    title: &str,
) -> Result<DeviceCertState, UserError> {
    let once = |t: &crate::tools::Target| {
        let marker = crate::tools::fresh_marker();
        let (adb, serial) = (t.adb.clone(), t.serial.clone());
        async move {
            let args = aemu_certs::status_args(names, &marker);
            run_script(&adb, &serial, &args, &marker, STATUS_CAP, STATUS_TIMEOUT).await
        }
    };
    let out = match once(t).await {
        Err(e) if e.lost => {
            tracing::info!(
                device = id,
                "certificate check lost the device; checking again"
            );
            *t = crate::tools::target_after_cut(core, id).await?;
            t.require_root()?;
            once(t).await
        }
        other => other,
    };
    let out = out.map_err(|e| {
        let next = if e.lost {
            LOST_AGAIN
        } else {
            "Restart the device and try again."
        };
        uerr(title, next, e.details)
    })?;
    aemu_certs::parse_status(&out).map_err(|e| cert_error(title, &e))
}

/// How the title of a failed certificate check starts (the device name
/// follows): the UI clears such a banner once a check succeeds.
pub const CERT_CHECK_FAILED: &str = "Couldn't check the certificate on";

/// How the title of a failed install starts (the device name follows).
const INSTALL_FAILED: &str = "Couldn't install the certificate on";

const CHROME: &str = "com.android.chrome";
/// How the title of a failed user-store removal starts (the device name
/// follows).
const REMOVE_FAILED: &str = "Couldn't remove the certificate from";

/// What [`run_script`] says when the output has no marker: cut off (adb
/// restarted, the device went away) or not run at all (the device's shell
/// refused the command), so it names no cause.
const CUT_OFF: &str = "the device's answer was incomplete";
/// The next step when the status check lost the device twice.
const LOST_AGAIN: &str = "Wait a moment, then restart the device to check again.";

/// Why a device script failed.
struct ScriptError {
    details: String,
    /// The device went away while it ran (cut-off output, device offline
    /// or gone): it may well work a moment later.
    lost: bool,
}

/// adb's own messages for a device that is offline or gone for now (as
/// while adbd restarts), not for a command that failed.
fn device_lost(e: &aemu_adb::AdbError) -> bool {
    let aemu_adb::AdbError::Failed { stderr, .. } = e else {
        return false;
    };
    let text = stderr.to_ascii_lowercase();
    text.contains("device offline")
        || text.contains("no devices/emulators found")
        || (text.contains("device '") && text.contains("not found"))
        || text.lines().any(|l| l.trim() == "error: closed")
}

/// Runs a device script given as `sh -c` arguments whose output ends in
/// `marker`. Returns its output without the marker.
async fn run_script(
    adb: &Adb,
    serial: &str,
    args: &[String],
    marker: &str,
    cap: usize,
    timeout: Duration,
) -> Result<Vec<u8>, ScriptError> {
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    // `exec-out` has no exit status: a failed install still prints its
    // steps and the marker, which say what happened.
    let out = adb
        .exec_out_bytes(serial, &argv, cap, timeout)
        .await
        .map_err(|e| ScriptError {
            lost: device_lost(&e),
            details: e.to_string(),
        })?;
    if out.truncated {
        return Err(ScriptError {
            details: "the device printed too much".into(),
            lost: false,
        });
    }
    crate::tools::read_marked(out.bytes, marker).ok_or_else(|| ScriptError {
        details: CUT_OFF.to_owned(),
        lost: true,
    })
}

/// Checks, as root, in one call right before the push, that the push folder
/// can be used: prints `root` (not root), `mkdir` (can't create it) or
/// `notdir` (a link or not a folder), then the marker `$2`.
const PREPARE_PUSH_SH: &str = r#"if [ "$(id -u)" != 0 ]; then echo root
elif ! mkdir -p -- "$1" 2>/dev/null; then echo mkdir
elif [ ! -d "$1" ] || [ -L "$1" ]; then echo notdir
fi
printf %s "$2""#;

/// Runs [`PREPARE_PUSH_SH`]; the error says what failed.
async fn prepare_push(adb: &Adb, serial: &str) -> Result<(), String> {
    let marker = crate::tools::fresh_marker();
    let args = ["sh", "-c", PREPARE_PUSH_SH, "sh", PUSH_DIR, &marker];
    let out = adb
        .exec_out_bytes(serial, &args, 1024, STATUS_TIMEOUT)
        .await
        .map_err(|e| format!("adb failed while checking {PUSH_DIR}: {e}"))?;
    let Some(answer) = crate::tools::read_marked(out.bytes, &marker) else {
        return Err(format!(
            "the device's answer to the check of {PUSH_DIR} was incomplete"
        ));
    };
    match String::from_utf8_lossy(&answer).trim() {
        "" => Ok(()),
        "root" => Err(format!("{PUSH_DIR} can't be checked: no root")),
        "mkdir" => Err(format!("{PUSH_DIR} couldn't be created")),
        "notdir" => Err(format!("{PUSH_DIR} on the device isn't a plain folder")),
        other => Err(format!("the check of {PUSH_DIR} answered: {other}")),
    }
}

/// Pushes `push` (the bytes of the first `wanted` certificate, when the
/// device should hold one) and runs the install script. A failed step is the error, in words.
async fn inject(
    core: &SharedCore,
    id: &str,
    adb: &Adb,
    serial: &str,
    mount: MountMode,
    push: Option<&[u8]>,
    wanted: Vec<CertRef>,
) -> Result<(), UserError> {
    let title = format!("{INSTALL_FAILED} {}", core.name_of(id));
    let again = "Restart the device and try again.";
    if let Some(bytes) = push
        && let Some(cert) = wanted.first()
    {
        prepare_push(adb, serial)
            .await
            .map_err(|details| uerr(&title, again, details))?;
        adb.push_bytes(serial, &cert.file_name, bytes, PUSH_DIR)
            .await
            .map_err(|e| uerr(&title, again, e.to_string()))?;
    }
    let plan = InstallPlan { mount, wanted };
    let marker = crate::tools::fresh_marker();
    let args = aemu_certs::inject_args(&plan, &marker);
    let out = run_script(adb, serial, &args, &marker, INJECT_CAP, INJECT_TIMEOUT).await;
    // The script removed the pushed copy; the empty folder goes too (best
    // effort: `rmdir` leaves a folder that isn't empty alone).
    if let Err(e) = adb.shell(serial, &["rmdir", PUSH_DIR]).await {
        tracing::debug!("push folder not removed: {e}");
    }
    let out = out.map_err(|e| uerr(&title, again, e.details))?;
    let report = aemu_certs::parse_inject_output(&out).map_err(|e| cert_error(&title, &e))?;
    match report.failed {
        None => Ok(()),
        Some(step) => {
            let mut details = step_text(&step);
            if report.rollback_failed {
                details.push_str(
                    ". The device's certificate store may be incomplete until it restarts.",
                );
            }
            Err(uerr(&title, again, details))
        }
    }
}

/// What failed, in words, for an install step the script names.
fn step_text(step: &str) -> String {
    let text = match step {
        "check arguments" => "The install script refused its arguments",
        "check root" => "The install script didn't run as root",
        "prepare staging" => "Couldn't prepare the private staging folder",
        "stage certificates" => "Couldn't stage the pushed certificate",
        "check staged hashes" => "The pushed certificate changed before it was staged",
        "remove pushed copies" => "Couldn't remove the pushed copy",
        "check nsenter" => "The device has no nsenter",
        "check conscrypt" => "The device has no Conscrypt certificate folder",
        "read label" => "Couldn't read the certificate folder's label",
        "unmount stale copy" => "Couldn't unmount an old certificate folder",
        "copy system certificates" => "Couldn't copy the system certificates",
        "mount tmpfs" => "Couldn't mount the certificate folder",
        "restore system certificates" => "Couldn't restore the system certificates",
        "check tmpfs" => "The certificate folder wasn't mounted",
        "check free names" => "A system certificate already uses the certificate's file name",
        "update list" | "write list" => "Couldn't write the list of installed certificates",
        "remove old certificates" => "Couldn't remove an old certificate",
        "copy certificates" => "Couldn't copy the certificate",
        "check copied hashes" => "The copied certificate didn't match",
        "set labels" => "Couldn't set the certificates' security labels",
        "bind shell" => "Couldn't bind the certificate folder for the shell",
        "find zygote" => "Couldn't find zygote",
        "bind apps" => "Couldn't bind the certificate folder into running apps",
        "check user arguments" => "The user-store script refused its arguments",
        "enter user folder" | "enter user store" => {
            "The user certificate folder is reached through a link or isn't a folder"
        }
        "remove user copies" => "Couldn't remove the certificate from the user store",
        "check staged copy" => "The staged certificate is missing or changed",
        "check user name" => {
            "Another certificate already uses the certificate's file name in the user store"
        }
        "write user copy" => "Couldn't write the certificate to the user store",
        "check user copy" => "The certificate in the user store didn't match",
        "set user labels" => "Couldn't set the user store's security labels",
        other => {
            return match other.strip_prefix("bind ") {
                Some(process) => format!("Couldn't bind the certificate folder into {process}"),
                None => format!("The install step \"{other}\" failed"),
            };
        }
    };
    text.to_owned()
}

fn emit_status(
    core: &SharedCore,
    device: &str,
    (status, currency): (CertStatus, CertCurrency),
    identity: Option<String>,
    detail: Option<String>,
) {
    core.emit(Event::DeviceCert {
        device: device.to_owned(),
        status,
        currency,
        identity,
        detail,
    });
}

/// The guided user-CA install: the certificate into the device's Download
/// folder, then the security settings opened.
async fn play_guide(core: &SharedCore, device: &str) -> Result<(), UserError> {
    let title = "Couldn't prepare the certificate install";
    let identity = ensure_identity(core, device).await?;
    let parsed = with_id(&identity)?;
    let (name, pem) = store(core, move |s| {
        let name = s
            .list()
            .iter()
            .find(|i| i.id == parsed)
            .map(|i| i.name.clone())
            .ok_or(CertError::NotFound)?;
        Ok((name, s.cert_pem(&parsed)?))
    })
    .await
    .map_err(|e| cert_error(title, &e))?;
    let file = guide_file_name(&name);
    let (adb, serial, _) = crate::tools::plain_target(core, device).await?;
    let again = "Wait until the device has fully started, then try again.";
    adb.push_bytes(&serial, &file, pem.as_bytes(), DOWNLOAD_DIR)
        .await
        .map_err(|e| uerr(title, again, e.to_string()))?;
    adb.shell(
        &serial,
        &["am", "start", "-a", "android.settings.SECURITY_SETTINGS"],
    )
    .await
    .map_err(|e| uerr(title, again, e.to_string()))?;
    emit_status(
        core,
        device,
        (
            CertStatus::Unknown(USE_VERIFY.into()),
            CertCurrency::Current,
        ),
        Some(identity),
        Some(format!("The certificate is in Download as {file}")),
    );
    Ok(())
}

/// `AndroidEmulator-CA-<name>.crt` with every character of the name other
/// than ASCII letters, digits, `-` and `_` made a `-`.
fn guide_file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .take(aemu_certs::NAME_MAX_CHARS)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("AndroidEmulator-CA-{safe}.crt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_choice_overrides_the_default() {
        let mut s = Settings::default();
        assert_eq!(identity_for(&s, "dev"), None);
        s.default_identity = Some("aaaaaaaaaaaaaaaa".into());
        assert_eq!(identity_for(&s, "dev"), Some("aaaaaaaaaaaaaaaa"));
        s.device_identities
            .insert("dev".into(), "bbbbbbbbbbbbbbbb".into());
        assert_eq!(identity_for(&s, "dev"), Some("bbbbbbbbbbbbbbbb"));
        assert_eq!(identity_for(&s, "other"), Some("aaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn a_refused_key_move_says_what_to_do() {
        let e = cert_error(
            "Couldn't start the proxy",
            &CertError::Keystore(KeyStoreError::MoveDenied),
        );
        assert!(
            e.next_step.contains("Allow or Always Allow"),
            "{}",
            e.next_step
        );
        assert!(
            e.next_step.contains("won't be asked again"),
            "{}",
            e.next_step
        );
        assert!(e.details.contains("Keychain"), "{}", e.details);
    }

    #[test]
    fn every_failed_step_has_words() {
        assert_eq!(
            step_text("bind zygote64"),
            "Couldn't bind the certificate folder into zygote64"
        );
        for line in aemu_testkit::fixtures::INJECT_OUT_API36_OK.lines() {
            if let Some(step) = line.strip_prefix("ok ") {
                assert!(!step_text(step).contains("install step"), "{step}");
            }
        }
    }

    #[test]
    fn guide_file_names_are_plain() {
        assert_eq!(
            guide_file_name("Client A/B ü"),
            "AndroidEmulator-CA-Client-A-B--.crt"
        );
        assert!(aemu_adb::valid_entry_name(&guide_file_name("Lab")));
    }
}
