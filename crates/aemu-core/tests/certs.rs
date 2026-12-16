//! Certificate identities and device trust through the core, against a fake
//! adb that simulates a Research device's certificate store, and a
//! `MemoryKeyStore` (never the OS keystore).
#![cfg(unix)]

mod common;

use aemu_certs::CertStore;
use aemu_core::*;
use aemu_platform::KeyStore;
use aemu_testkit::fixtures::INJECT_OUT_NSENTER_FAILED;
use aemu_testkit::scripts::AdbRule;
use common::certdev::*;
use common::*;

fn certs(c: CertCommand) -> Command {
    Command::Certs(c)
}

/// The `n`th `DeviceCert` for `id` (1-based), counting those already
/// received: one may come before the device list that says it runs.
fn device_cert(
    h: &mut Harness,
    id: &str,
    n: usize,
) -> (CertStatus, CertCurrency, Option<String>, Option<String>) {
    let want = id.to_owned();
    let is_mine = |e: &Event| matches!(e, Event::DeviceCert { device, .. } if *device == want);
    while h.seen.iter().filter(|e| is_mine(e)).count() < n {
        h.wait_for("a device certificate status", is_mine);
    }
    match h.seen.iter().filter(|e| is_mine(e)).nth(n - 1) {
        Some(Event::DeviceCert {
            status,
            currency,
            identity,
            detail,
            ..
        }) => (status.clone(), *currency, identity.clone(), detail.clone()),
        _ => unreachable!(),
    }
}

fn identities(h: &mut Harness, pred: impl Fn(&[IdentityView]) -> bool) -> Vec<IdentityView> {
    match h.wait_for(
        "identities",
        |e| matches!(e, Event::Identities(list) if pred(list)),
    ) {
        Event::Identities(list) => list,
        _ => unreachable!(),
    }
}

fn cert_failed(h: &mut Harness) -> (Option<String>, UserError) {
    match h.wait_for("a certificate error", |e| {
        matches!(e, Event::CertFailed { .. })
    }) {
        Event::CertFailed { device, error } => (device, error),
        _ => unreachable!(),
    }
}

/// Full trust on a Research device: system store and user store.
const TRUSTED: CertStatus = CertStatus::Trusted(TrustStore::SystemAndUser);

/// A Research device with `default` as its identity, on which the user
/// installed the certificate before (so it is installed again at boot),
/// running, its fake device holding `holds`.
fn running_research(h: &mut Harness, dev: &FakeDevice, default: &Cert, holds: &[&Cert]) -> String {
    dev.holds(holds);
    if holds.is_empty() {
        dev.reset();
    }
    h.with_adb(&dev.rules());
    set_default(h, &default.id);
    h.running_prepared(DeviceKind::Research, record_install)
}

/// [`running_research`] for a device the user never installed the
/// certificate on.
fn running_unrecorded(h: &mut Harness, dev: &FakeDevice, default: &Cert) -> String {
    dev.reset();
    h.with_adb(&dev.rules());
    set_default(h, &default.id);
    h.running(DeviceKind::Research)
}

/// How many `inject` calls the fake device saw.
fn injects(dev: &FakeDevice) -> usize {
    dev.calls()
        .iter()
        .filter(|c| c.starts_with("inject"))
        .count()
}

#[test]
fn a_device_the_user_never_installed_on_gets_nothing_at_boot() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_unrecorded(&mut h, &dev, &a);
    let (status, currency, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!(
        (status, currency),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
    assert_eq!(identity.as_deref(), Some(a.id.as_str()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(dev.calls(), ["status"], "checked, never installed");
    assert!(!install_recorded(&h, &id));
}

/// A quick boot or a snapshot load brings back the mounts of a run in
/// which the device trusted our certificate. Without the user's record it
/// keeps none of ours: the certificate is removed again.
#[test]
fn a_quick_boot_without_the_record_removes_the_certificate_it_brought_back() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.holds(&[&a]);
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running(DeviceKind::Research);
    let (status, _, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, CertStatus::NotTrusted);
    assert_eq!(
        dev.calls().iter().filter(|c| *c == "inject").count(),
        1,
        "removed, nothing pushed: {:?}",
        dev.calls()
    );
    assert!(!install_recorded(&h, &id));
}

/// The user installs while the device is still booting: the boot check
/// that runs after boot completes goes by the record as it is then, so it
/// keeps the certificate just installed.
#[test]
fn an_install_during_boot_survives_the_boot_check() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.reset();
    // Boot doesn't complete until `booted` exists.
    let gate = h.tmp.path().join("booted");
    let mut rules = vec![
        AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "")
            .then(&format!("[ -f '{}' ] && echo 1", gate.display())),
    ];
    rules.extend(dev.rules());
    h.with_adb(&rules);
    set_default(&h, &a.id);
    let id = h.running(DeviceKind::Research);
    h.send(certs(CertCommand::Install(id.clone())));
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    assert!(install_recorded(&h, &id));
    std::fs::write(&gate, "").unwrap();
    let (status, _, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!(status, TRUSTED, "kept: {:?}", dev.calls());
    assert_eq!(injects(&dev), 1, "{:?}", dev.calls());
}

#[test]
fn install_is_recorded_and_a_cold_boot_installs_again() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_unrecorded(&mut h, &dev, &a);
    assert_eq!(device_cert(&mut h, &id, 1).0, CertStatus::NotTrusted);
    h.send(certs(CertCommand::Install(id.clone())));
    assert_eq!(device_cert(&mut h, &id, 2).0, TRUSTED);
    assert!(install_recorded(&h, &id), "the user's choice is kept");
    // A cold boot: the in-memory store is gone.
    dev.reset();
    h.send(Command::RestartDevice(id.clone()));
    h.wait_state(&id, |s| *s == RunState::Stopped);
    h.wait_state(&id, |s| *s == RunState::Running);
    let (status, currency, _, detail) = device_cert(&mut h, &id, 3);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert!(
        detail
            .as_deref()
            .is_some_and(|d| d.contains("Restart apps")),
        "{detail:?}"
    );
    assert_eq!(injects(&dev), 2, "{:?}", dev.calls());
    h.drain(std::time::Duration::from_millis(300));
    assert!(
        !h.seen.iter().any(|e| matches!(e, Event::CertFailed { .. })),
        "no error"
    );
}

#[test]
fn the_boot_install_never_touches_a_play_store_device() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    // Even with a record (written by hand, say).
    let id = h.running_prepared(DeviceKind::PlayStore, record_install);
    let (status, _, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, CertStatus::Unknown("Use Verify to check".into()));
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
    assert!(
        !aemu_testkit::scripts::argv_words(&h.adb_log)
            .iter()
            .any(|a| a == "root"),
        "no root call"
    );
}

#[test]
fn the_boot_install_tries_once_more_when_the_device_is_offline() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.reset();
    // Right after boot adbd isn't there yet: `adb root` finds it offline.
    h.with_adb_first(&[dev.failing_root(1)], &dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::Research, record_install);
    let (status, _, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, TRUSTED);
    assert_eq!(injects(&dev), 1, "{:?}", dev.calls());
    h.drain(std::time::Duration::from_millis(300));
    assert!(
        !h.seen.iter().any(|e| matches!(e, Event::CertFailed { .. })),
        "no error for an install that worked the second time"
    );
}

#[test]
fn a_boot_install_that_fails_again_is_one_check_banner() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.reset();
    h.with_adb_first(&[dev.failing_root(10)], &dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::Research, record_install);
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    // The title the UI clears once a later check succeeds.
    assert!(error.title.starts_with(CERT_CHECK_FAILED), "{error:?}");
    assert!(error.details.contains("device offline"), "{error:?}");
    // One retry, then one banner.
    h.drain(std::time::Duration::from_millis(1500));
    let banners = h
        .seen
        .iter()
        .filter(|e| matches!(e, Event::CertFailed { .. }))
        .count();
    assert_eq!(banners, 1);
    assert_eq!(injects(&dev), 0);
}

#[test]
fn default_options_never_create_an_os_keystore() {
    assert!(CoreOptions::default().keystore.is_none());
    let mut h = Harness::new();
    let mut opts = h.options(RUN_FOREVER);
    opts.keystore = None;
    h.start(opts);
    h.send(certs(CertCommand::Create("Lab".into())));
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device, None);
    assert!(
        format!("{} {}", error.title, error.details).contains("No key store configured"),
        "{error:?}"
    );
}

#[test]
fn device_up_checks_before_injecting() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    let (status, currency, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(identity.as_deref(), Some(a.id.as_str()));
    assert_eq!(dev.calls(), ["status"]);
}

#[test]
fn device_up_injects_when_missing_then_rechecks() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[]);
    let (status, currency, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(
        dev.calls(),
        [
            "status".to_owned(),
            "prep".to_owned(),
            format!("push {}", a.file_name),
            format!("inject {}", a.file_name),
            format!("user +{}", a.file_name),
            "force-stop chrome".to_owned(),
            "status".to_owned(),
        ]
    );
}

/// How often the fake adb was asked whether adbd runs as root.
fn root_checks(h: &Harness) -> usize {
    let argv = aemu_testkit::scripts::argv_words(&h.adb_log);
    argv.windows(2)
        .filter(|w| w[0] == "'id'" && w[1] == "'-u'")
        .count()
}

#[test]
fn device_up_status_cut_off_by_an_adbd_restart_is_checked_again() {
    // Right after a (quick) boot adbd restarts (into root, or as the
    // emulator reconnects it): the status script's exec-out ends early,
    // without the marker and without an error.
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.cut_status(1);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    let (status, currency, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(dev.calls(), ["status", "status"]);
    assert!(
        !h.seen.iter().any(|e| matches!(e, Event::CertFailed { .. })),
        "no error for a check that worked the second time"
    );
    // Root is made sure of again before the second run.
    assert_eq!(root_checks(&h), 2);
}

#[test]
fn a_status_check_cut_off_again_is_reported_once() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.cut_status(10);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    // The script never ran without root here: its answer was cut off.
    assert!(error.details.contains("was incomplete"), "{error:?}");
    assert!(!error.details.contains("no root"), "{error:?}");
    assert!(!error.next_step.contains("root"), "{error:?}");
    assert!(error.next_step.contains("Wait"), "{error:?}");
    // One retry, never more.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(dev.calls(), ["status", "status"]);
}

#[test]
fn a_status_check_that_finds_the_device_offline_is_checked_again() {
    for stderr in ["error: device offline", "error: no devices/emulators found"] {
        let mut h = Harness::new();
        let dev = FakeDevice::new(&h);
        dev.fail_status(1, stderr);
        let a = new_identity(&h, "Lab");
        let id = running_research(&mut h, &dev, &a, &[&a]);
        let (status, _, _, _) = device_cert(&mut h, &id, 1);
        assert_eq!(status, TRUSTED, "{stderr}");
        assert_eq!(dev.calls(), ["status", "status"], "{stderr}");
    }
}

#[test]
fn a_status_check_failing_in_adb_for_another_reason_is_not_retried() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.fail_status(10, "error: something else entirely");
    let a = new_identity(&h, "Lab");
    running_research(&mut h, &dev, &a, &[&a]);
    let (_, error) = cert_failed(&mut h);
    assert!(error.details.contains("something else"), "{error:?}");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(dev.calls(), ["status"]);
}

#[test]
fn attach_without_grpc_still_runs_device_up() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.create("Phone");
    record_install(&h, &id);
    let mut child = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .unwrap();
    // No gRPC port or token: the device is attached without a client.
    h.plant_discovery(child.id(), &id, "port.serial=5554\n");
    h.start(h.options(RUN_FOREVER));
    let (status, _, _, _) = device_cert(&mut h, &id, 1);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status, TRUSTED);
    assert!(dev.calls().contains(&format!("inject {}", a.file_name)));
}

#[test]
fn snapshot_load_rechecks_status() {
    let dev_dir = std::cell::RefCell::new(None);
    let cert = std::cell::RefCell::new(None);
    let mut a = Attached::prepared(&[], 0.0, |h, id| {
        let dev = FakeDevice::new(h);
        let c = new_identity(h, "Lab");
        dev.holds(&[&c]);
        // Replaces the fake adb `Attached` wrote (ours answer boot too).
        h.with_adb(&dev.rules());
        set_default(h, &c.id);
        record_install(h, id);
        *dev_dir.borrow_mut() = Some(dev);
        *cert.borrow_mut() = Some(c);
    });
    let dev = dev_dir.into_inner().unwrap();
    let c = cert.into_inner().unwrap();
    let id = a.id.clone();
    let (status, _, _, _) = device_cert(&mut a.h, &id, 1);
    assert_eq!(status, TRUSTED);
    assert_eq!(dev.calls(), ["status"]);
    // The snapshot was taken before the certificate was installed.
    dev.reset();
    a.fake.snapshots.lock().unwrap().push("before".into());
    a.h.send(Command::LoadSnapshot {
        id: id.clone(),
        name: "before".into(),
    });
    let (status, currency, _, _) = device_cert(&mut a.h, &id, 2);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(
        dev.calls(),
        [
            "status".to_owned(),
            "status".to_owned(),
            "prep".to_owned(),
            format!("push {}", c.file_name),
            format!("inject {}", c.file_name),
            "status".to_owned(),
        ]
    );
    a.end();
}

#[test]
fn play_store_device_is_never_injected() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running(DeviceKind::PlayStore);
    let (status, _, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, CertStatus::Unknown("Use Verify to check".into()));
    assert_eq!(identity.as_deref(), Some(a.id.as_str()));
    // An explicit install is refused too.
    h.send(certs(CertCommand::Install(id.clone())));
    let (device, _) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    h.send(certs(CertCommand::Check(id.clone())));
    let (status, _, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!(status, CertStatus::Unknown("Use Verify to check".into()));
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
    assert!(
        !aemu_testkit::scripts::argv_words(&h.adb_log)
            .iter()
            .any(|a| a == "root"),
        "no root call"
    );
}

#[test]
fn rotate_reinjects_on_running_research_devices() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    h.send(certs(CertCommand::Rotate(a.id.clone())));
    let list = identities(&mut h, |l| l.len() == 2);
    let new = list
        .iter()
        .find(|i| i.status == IdentityStatus::Active)
        .unwrap();
    assert_eq!(new.name, "Lab");
    assert!(new.is_default, "the new identity takes the old one's place");
    let old = list.iter().find(|i| i.id == a.id).unwrap();
    assert_eq!(old.status, IdentityStatus::Rotated);
    let b = cert_of(&h, &new.id);
    let (status, currency, identity, _) = device_cert(&mut h, &id, 2);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(identity.as_deref(), Some(b.id.as_str()));
    assert_eq!(
        dev.calls().last(),
        Some(&"status".to_owned()),
        "{:?}",
        dev.calls()
    );
    assert!(dev.calls().contains(&format!("inject {}", b.file_name)));
    assert_eq!(
        Settings::load(&h.paths.settings_file).0.default_identity,
        Some(b.id.clone())
    );
}

#[test]
fn revoke_removes_from_running_devices_and_refuses_signing() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    h.send(certs(CertCommand::Revoke(a.id.clone())));
    let list = identities(&mut h, |l| {
        l.iter().any(|i| i.status == IdentityStatus::Revoked)
    });
    assert_eq!(list.len(), 1);
    let (status, _, _, detail) = device_cert(&mut h, &id, 2);
    assert_eq!(status, CertStatus::NotTrusted);
    assert!(detail.is_some_and(|d| d.contains("revoked")));
    assert!(
        dev.calls().contains(&"inject".to_owned()),
        "{:?}",
        dev.calls()
    );
    // The key is gone and the identity can't sign any more.
    assert!(h.keys.get(&format!("ca-{}", a.id)).unwrap().is_none());
    let store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    let a_id = aemu_certs::IdentityId::parse(&a.id).unwrap();
    assert!(matches!(
        store.issuer(&a_id),
        Err(aemu_certs::CertError::NotActive)
    ));
}

#[test]
fn stop_trusting_removes_the_certificate_and_it_stays_off_after_a_boot() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    let (status, _, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!(status, CertStatus::NotTrusted);
    assert!(!install_recorded(&h, &id), "the choice is withdrawn");
    assert_eq!(injects(&dev), 1, "removed: {:?}", dev.calls());
    // A cold boot brings nothing back.
    h.send(Command::RestartDevice(id.clone()));
    h.wait_state(&id, |s| *s == RunState::Stopped);
    h.wait_state(&id, |s| *s == RunState::Running);
    assert_eq!(device_cert(&mut h, &id, 3).0, CertStatus::NotTrusted);
    h.drain(std::time::Duration::from_millis(300));
    assert_eq!(injects(&dev), 1, "{:?}", dev.calls());
    assert!(
        !h.seen.iter().any(|e| matches!(e, Event::CertFailed { .. })),
        "no error"
    );
}

#[test]
fn stop_trusting_a_stopped_device_only_forgets_the_install() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.reset();
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.create_kind("Phone", DeviceKind::Research);
    record_install(&h, &id);
    h.start(h.options(RUN_FOREVER));
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    let end = std::time::Instant::now() + WAIT;
    while install_recorded(&h, &id) {
        assert!(std::time::Instant::now() < end, "record not cleared");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    h.drain(std::time::Duration::from_millis(300));
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
    assert!(
        !h.seen.iter().any(|e| matches!(e, Event::CertFailed { .. })),
        "no error"
    );
}

#[test]
fn stop_trusting_is_refused_on_a_play_store_device() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    h.with_adb(&dev.rules());
    let id = h.running(DeviceKind::PlayStore);
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    assert!(error.next_step.contains("Settings"), "{error:?}");
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
}

#[test]
fn revoking_an_identity_forgets_the_install_on_the_devices_that_used_it() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let b = new_identity(&h, "Other");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    // A second device that uses its own identity, also recorded.
    let other = h.create_kind("Second", DeviceKind::Research);
    record_install(&h, &other);
    h.send(certs(CertCommand::AssignDevice {
        device: other.clone(),
        identity: Some(b.id.clone()),
    }));
    let want = other.clone();
    identities(&mut h, |l| l.iter().any(|i| i.devices.contains(&want)));
    h.send(certs(CertCommand::Revoke(a.id.clone())));
    identities(&mut h, |l| {
        l.iter().any(|i| i.status == IdentityStatus::Revoked)
    });
    assert!(
        !install_recorded(&h, &id),
        "the default's user is forgotten"
    );
    assert!(install_recorded(&h, &other), "its own identity stays");
    // A new default made now is not installed on the device by itself.
    assert_eq!(device_cert(&mut h, &id, 2).0, CertStatus::NotTrusted);
    h.send(certs(CertCommand::SetDefault(b.id.clone())));
    let (status, _, identity, _) = device_cert(&mut h, &id, 3);
    assert_eq!(identity.as_deref(), Some(b.id.as_str()));
    assert_eq!(status, CertStatus::NotTrusted);
}

#[test]
fn assign_device_overrides_default() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let b = new_identity(&h, "Client");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    let (status, _, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, TRUSTED);
    assert_eq!(identity.as_deref(), Some(a.id.as_str()));
    h.send(certs(CertCommand::AssignDevice {
        device: id.clone(),
        identity: Some(b.id.clone()),
    }));
    let list = identities(&mut h, |l| l.iter().any(|i| i.devices.contains(&id)));
    let assigned = list.iter().find(|i| i.id == b.id).unwrap();
    assert_eq!(assigned.devices, std::slice::from_ref(&id));
    assert!(!assigned.is_default);
    assert!(list.iter().find(|i| i.id == a.id).unwrap().is_default);
    let (status, currency, identity, _) = device_cert(&mut h, &id, 2);
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(identity.as_deref(), Some(b.id.as_str()));
    assert!(dev.calls().contains(&format!("inject {}", b.file_name)));
    let saved = Settings::load(&h.paths.settings_file).0;
    assert_eq!(saved.default_identity.as_deref(), Some(a.id.as_str()));
    assert_eq!(identity_for(&saved, &id), Some(b.id.as_str()));
}

#[test]
fn update_settings_keeps_identity_assignments() {
    let mut h = Harness::new();
    let a = new_identity(&h, "Lab");
    h.start(h.options(RUN_FOREVER));
    h.wait_for("settings", |e| matches!(e, Event::Settings { .. }));
    // The dialog opened before the default was chosen.
    let stale = Settings {
        adb_port: h.adb_port,
        stop_devices_on_quit: false,
        ..Settings::default()
    };
    h.send(certs(CertCommand::SetDefault(a.id.clone())));
    identities(&mut h, |l| l.iter().any(|i| i.is_default));
    h.send(Command::UpdateSettings(stale));
    let saved = match h.wait_for("saved settings", |e| matches!(e, Event::Settings { .. })) {
        Event::Settings { settings, .. } => settings,
        _ => unreachable!(),
    };
    assert!(
        !saved.stop_devices_on_quit,
        "the dialog's own change applies"
    );
    assert_eq!(saved.default_identity.as_deref(), Some(a.id.as_str()));
    assert_eq!(
        Settings::load(&h.paths.settings_file).0.default_identity,
        Some(a.id.clone())
    );
}

/// Standard base64 (with padding), for the canaries.
fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[test]
fn identities_event_has_no_key_material() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[]);
    device_cert(&mut h, &id, 1);
    h.send(certs(CertCommand::List));
    identities(&mut h, |l| l.len() == 1);
    // A failed export reads the key, then fails on the file: its error
    // must not carry the key (or the password) either.
    let taken = h.tmp.path().join("taken.p12");
    std::fs::write(&taken, "x").unwrap();
    let password = "canary-password-1234";
    h.send(certs(CertCommand::ExportPkcs12 {
        id: a.id.clone(),
        password: ExportPassword::new(password, password).unwrap(),
        dest: taken,
    }));
    cert_failed(&mut h);
    let der = h.keys.get(&format!("ca-{}", a.id)).unwrap().unwrap();
    let der = der.expose();
    assert!(der.len() > 64);
    let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
    let canaries = [
        hex.clone(),
        hex.to_uppercase(),
        hex[hex.len() - 64..].to_owned(),
        base64(der),
        base64(&der[der.len() - 48..]),
        format!("{:?}", &der[der.len() - 32..]),
        password.to_owned(),
    ];
    let events: Vec<String> = h
        .seen
        .iter()
        .filter(|e| {
            matches!(
                e,
                Event::Identities(_) | Event::DeviceCert { .. } | Event::CertFailed { .. }
            )
        })
        .map(|e| format!("{e:?}"))
        .collect();
    assert!(events.len() >= 3);
    // The core's harness has no log file; scan it when there is one.
    // The log file is the app's (`aemu-app` `logging.rs`); the core writes
    // none. Should it ever, this test must scan it.
    assert!(
        !h.paths.root.join("logs").join("app.log").exists(),
        "the core now writes app.log: add it to the scan"
    );
    for event in &events {
        for canary in &canaries {
            assert!(!event.contains(canary.as_str()), "key material in {event}");
        }
    }
}

#[test]
fn create_happens_only_on_explicit_command() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    h.with_adb(&dev.rules());
    let id = h.running(DeviceKind::Research);
    // A check of a device without an identity creates none.
    h.send(certs(CertCommand::Check(id.clone())));
    let (status, _, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, CertStatus::NotTrusted);
    assert_eq!(identity, None);
    h.send(certs(CertCommand::List));
    assert!(identities(&mut h, |_| true).is_empty());
    assert!(
        CertStore::open(&h.paths.certs, h.keys.clone())
            .unwrap()
            .list()
            .is_empty()
    );
    assert!(!dev.calls().iter().any(|c| c.starts_with("inject")));
    h.send(certs(CertCommand::Create("Lab".into())));
    let list = identities(&mut h, |l| !l.is_empty());
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Lab");
    assert!(list[0].is_default, "the first identity becomes the default");
}

#[test]
fn install_failure_names_the_step() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.fail_inject(INJECT_OUT_NSENTER_FAILED);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[]);
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    assert!(
        error
            .details
            .contains("Couldn't bind the certificate folder into zygote64"),
        "{error:?}"
    );
}

#[test]
fn verify_waits_for_the_proxy() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    device_cert(&mut h, &id, 1);
    h.send(certs(CertCommand::Verify(id.clone())));
    let (status, _, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!(
        status,
        CertStatus::Unknown("Turn the proxy on to verify".into())
    );
}

#[test]
fn snapshot_load_removes_a_removed_identitys_cert() {
    let dev_dir = std::cell::RefCell::new(None);
    let cert = std::cell::RefCell::new(None);
    let mut a = Attached::prepared(&[], 0.0, |h, _| {
        let dev = FakeDevice::new(h);
        let old = new_identity(h, "Old");
        let mut store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
        let old_id = aemu_certs::IdentityId::parse(&old.id).unwrap();
        store.revoke(&old_id).unwrap();
        store.remove(&old_id).unwrap();
        // The device still holds the removed identity's certificate.
        dev.holds(&[&old]);
        h.with_adb(&dev.rules());
        *dev_dir.borrow_mut() = Some(dev);
        *cert.borrow_mut() = Some(old);
    });
    let dev = dev_dir.into_inner().unwrap();
    let old = cert.into_inner().unwrap();
    let id = a.id.clone();
    let (status, _, identity, _) = device_cert(&mut a.h, &id, 1);
    assert_eq!(identity, None);
    assert_eq!(status, CertStatus::NotTrusted);
    assert!(
        dev.calls().contains(&"inject".to_owned()),
        "{:?}",
        dev.calls()
    );
    // A snapshot from before brings it back: it is removed again.
    dev.holds(&[&old]);
    a.fake.snapshots.lock().unwrap().push("before".into());
    a.h.send(Command::LoadSnapshot {
        id: id.clone(),
        name: "before".into(),
    });
    assert_eq!(device_cert(&mut a.h, &id, 2).0, CertStatus::NotTrusted);
    let injects = dev.calls().iter().filter(|c| *c == "inject").count();
    assert_eq!(injects, 2, "{:?}", dev.calls());
    a.end();
}

#[test]
fn attach_removes_a_revoked_cert_when_no_identity_is_assigned() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let mut store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    store
        .revoke(&aemu_certs::IdentityId::parse(&a.id).unwrap())
        .unwrap();
    dev.holds(&[&a]);
    h.with_adb(&dev.rules());
    let id = h.create("Phone");
    let mut child = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .unwrap();
    h.plant_discovery(child.id(), &id, "port.serial=5554\n");
    h.start(h.options(RUN_FOREVER));
    let (status, currency, identity, _) = device_cert(&mut h, &id, 1);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(identity, None);
    assert_eq!(
        (status, currency),
        (CertStatus::NotTrusted, CertCurrency::Current)
    );
    // The system copy and the user copy (for Chrome) both go.
    assert_eq!(
        dev.calls(),
        [
            "status".to_owned(),
            "inject".to_owned(),
            format!("user -{}", a.file_name),
            "force-stop chrome".to_owned(),
            "status".to_owned(),
        ]
    );
    assert!(dev.user_store().is_empty());
}

#[test]
fn removing_an_identity_updates_running_devices() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let b = new_identity(&h, "Client");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    h.send(certs(CertCommand::Revoke(b.id.clone())));
    identities(&mut h, |l| {
        l.iter().any(|i| i.status == IdentityStatus::Revoked)
    });
    device_cert(&mut h, &id, 2);
    // A snapshot brought `b`'s certificate back before it is removed.
    dev.holds(&[&a, &b]);
    let before = dev.calls().len();
    h.send(certs(CertCommand::Remove(b.id.clone())));
    identities(&mut h, |l| l.len() == 1);
    let (status, currency, _, _) = device_cert(&mut h, &id, 3);
    assert!(
        dev.calls()[before..].contains(&format!("inject {}", a.file_name)),
        "{:?}",
        dev.calls()
    );
    assert_eq!((status, currency), (TRUSTED, CertCurrency::Current));
    assert_eq!(
        dev.calls().last().map(String::as_str),
        Some("status"),
        "{:?}",
        dev.calls()
    );
    assert!(dev.calls().contains(&format!("inject {}", a.file_name)));
}

#[test]
fn install_on_play_store_fails_once_and_creates_nothing() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    h.with_adb(&dev.rules());
    let id = h.running(DeviceKind::PlayStore);
    h.send(certs(CertCommand::Install(id.clone())));
    let (device, _) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    h.send(certs(CertCommand::List));
    assert!(identities(&mut h, |_| true).is_empty());
    let failures = h
        .seen
        .iter()
        .filter(|e| matches!(e, Event::CertFailed { .. }))
        .count();
    assert_eq!(failures, 1);
}

#[test]
fn broken_install_output_is_an_error_not_trust() {
    for mode in ["nomarker", "nodone", "adberr"] {
        let mut h = Harness::new();
        let dev = FakeDevice::new(&h);
        dev.break_inject(mode);
        let a = new_identity(&h, "Lab");
        let id = running_research(&mut h, &dev, &a, &[]);
        let (device, error) = cert_failed(&mut h);
        assert_eq!(device.as_deref(), Some(id.as_str()), "{mode}");
        // At boot: the "Couldn't check" banner, saying the install failed.
        assert!(
            error.title.starts_with(CERT_CHECK_FAILED)
                && error.details.starts_with("Couldn't install"),
            "{mode}: {error:?}"
        );
        // An install is never run twice.
        let installs = dev
            .calls()
            .iter()
            .filter(|c| c.starts_with("inject"))
            .count();
        assert_eq!(installs, 1, "{mode}: {:?}", dev.calls());
        assert!(
            !h.seen.iter().any(|e| matches!(
                e,
                Event::DeviceCert {
                    status: CertStatus::Trusted(_),
                    ..
                }
            )),
            "{mode}"
        );
    }
}

#[test]
fn a_planted_push_folder_is_refused_before_the_push() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.fail_prep("notdir");
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[]);
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    assert!(error.details.contains("isn't a plain folder"), "{error:?}");
    assert_eq!(dev.calls(), ["status", "prep"]);
}

#[test]
fn an_unknown_android_version_is_noted_on_a_check() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    h.with_adb(&dev.rules());
    let mut spec = spec_kind("Phone", DeviceKind::Research);
    spec.api_level = "Baklava".into();
    let id = aemu_avd::create_avd(&h.paths.avd_home, &spec).unwrap().id;
    h.start(h.options(RUN_FOREVER));
    h.send(Command::StartDevice {
        id: id.clone(),
        cold_boot: false,
        snapshot: None,
        capture: false,
    });
    h.wait_state(&id, |s| *s == RunState::Running);
    h.send(certs(CertCommand::Check(id.clone())));
    let (_, _, _, detail) = device_cert(&mut h, &id, 1);
    let detail = detail.unwrap_or_default();
    assert!(detail.contains("No certificate identity"), "{detail}");
    assert!(detail.contains("Unknown Android version"), "{detail}");
}

#[test]
fn deleting_a_device_forgets_its_identity() {
    let mut h = Harness::new();
    let a = new_identity(&h, "Lab");
    let id = h.create("Phone");
    h.start(h.options(RUN_FOREVER));
    h.send(certs(CertCommand::AssignDevice {
        device: id.clone(),
        identity: Some(a.id.clone()),
    }));
    identities(&mut h, |l| l.iter().any(|i| !i.devices.is_empty()));
    h.send(Command::DeleteDevice(id.clone()));
    let list = identities(&mut h, |l| l.iter().all(|i| i.devices.is_empty()));
    assert_eq!(list.len(), 1);
    assert!(
        Settings::load(&h.paths.settings_file)
            .0
            .device_identities
            .is_empty()
    );
}

#[test]
fn a_failed_push_folder_check_says_what_failed() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    dev.fail_prep("adberr");
    let a = new_identity(&h, "Lab");
    running_research(&mut h, &dev, &a, &[]);
    let (_, error) = cert_failed(&mut h);
    assert!(!error.details.contains("plain folder"), "{error:?}");
    assert!(error.details.contains("device offline"), "{error:?}");
}

#[test]
fn a_research_device_without_identity_is_only_checked() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    h.with_adb(&dev.rules());
    let id = h.running(DeviceKind::Research);
    let (status, _, identity, _) = device_cert(&mut h, &id, 1);
    assert_eq!((status, identity), (CertStatus::NotTrusted, None));
    assert_eq!(dev.calls(), ["status"]);
    assert!(
        CertStore::open(&h.paths.certs, h.keys.clone())
            .unwrap()
            .list()
            .is_empty()
    );
}

#[test]
fn a_cert_of_ours_goes_even_when_the_store_file_was_deleted() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    std::fs::remove_file(h.paths.certs.join(aemu_certs::IDENTITIES_FILE)).unwrap();
    dev.holds(&[&a]);
    h.with_adb(&dev.rules());
    let id = h.create("Phone");
    let mut child = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .unwrap();
    h.plant_discovery(child.id(), &id, "port.serial=5554\n");
    h.start(h.options(RUN_FOREVER));
    let (status, _, identity, _) = device_cert(&mut h, &id, 1);
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!((status, identity), (CertStatus::NotTrusted, None));
    assert_eq!(dev.calls(), ["status", "inject", "status"]);
}

#[test]
fn a_play_store_device_without_identity_gets_no_calls() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.holds(&[&a]);
    h.with_adb(&dev.rules());
    let id = h.running(DeviceKind::PlayStore);
    // A Check answers without the device; by then device-up has run.
    h.send(certs(CertCommand::Check(id.clone())));
    device_cert(&mut h, &id, 1);
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
    assert!(
        !aemu_testkit::scripts::argv_words(&h.adb_log)
            .iter()
            .any(|a| a == "root"),
        "no root call"
    );
}

// --- The user-store copy for Chrome (Research devices) ---

/// Full trust on a Research device: the system store for apps and the
/// user store for Chrome.
const BOTH: CertStatus = CertStatus::Trusted(TrustStore::SystemAndUser);

fn user_line(c: &Cert) -> String {
    format!("{} {}", c.file_name, c.sha256)
}

fn chrome_stops(dev: &FakeDevice) -> usize {
    dev.calls()
        .iter()
        .filter(|c| *c == "force-stop chrome")
        .count()
}

#[test]
fn research_install_adds_the_user_store_copy_and_restarts_chrome() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_unrecorded(&mut h, &dev, &a);
    assert_eq!(device_cert(&mut h, &id, 1).0, CertStatus::NotTrusted);
    h.send(certs(CertCommand::Install(id.clone())));
    let (status, currency, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!((status, currency), (BOTH, CertCurrency::Current));
    assert_eq!(dev.user_store(), [user_line(&a)]);
    let calls = dev.calls();
    let inject = calls
        .iter()
        .position(|c| c.starts_with("inject"))
        .unwrap_or_else(|| panic!("{calls:?}"));
    let user = calls
        .iter()
        .position(|c| *c == format!("user +{}", a.file_name))
        .unwrap_or_else(|| panic!("{calls:?}"));
    let stop = calls
        .iter()
        .position(|c| c == "force-stop chrome")
        .unwrap_or_else(|| panic!("{calls:?}"));
    assert!(inject < user && user < stop, "{calls:?}");
    assert_eq!(
        calls.last().map(String::as_str),
        Some("status"),
        "{calls:?}"
    );
}

#[test]
fn a_system_only_device_gets_the_user_copy_at_boot() {
    // Installed by an earlier version: system store only.
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    dev.holds_system(&[&a]);
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::Research, record_install);
    assert_eq!(device_cert(&mut h, &id, 1).0, BOTH);
    assert_eq!(dev.user_store(), [user_line(&a)]);
    assert_eq!(chrome_stops(&dev), 1, "{:?}", dev.calls());
}

#[test]
fn install_is_idempotent_when_the_user_copy_matches() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    // The system copy is gone (a cold boot); the user copy, made by hand
    // with the same name and bytes, is adopted.
    dev.user_holds(&[(&a.file_name, &a.sha256)]);
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::Research, record_install);
    assert_eq!(device_cert(&mut h, &id, 1).0, BOTH);
    assert_eq!(dev.user_store(), [user_line(&a)]);
    let calls = dev.calls();
    assert_eq!(injects(&dev), 1, "{calls:?}");
    assert!(
        !calls.contains(&"force-stop chrome".to_owned()),
        "{calls:?}"
    );
    // A re-apply changes nothing in the user store: Chrome isn't stopped.
    h.send(certs(CertCommand::Install(id.clone())));
    assert_eq!(device_cert(&mut h, &id, 2).0, BOTH);
    assert_eq!(chrome_stops(&dev), 0, "{:?}", dev.calls());
    assert_eq!(dev.user_store(), [user_line(&a)]);
}

#[test]
fn stop_trusting_removes_the_user_copy() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, BOTH);
    dev.calls();
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    assert_eq!(device_cert(&mut h, &id, 2).0, CertStatus::NotTrusted);
    assert!(dev.user_store().is_empty(), "{:?}", dev.user_store());
    let calls = dev.calls();
    assert!(
        calls.contains(&format!("user -{}", a.file_name)),
        "{calls:?}"
    );
    assert!(calls.contains(&"force-stop chrome".to_owned()), "{calls:?}");
}

#[test]
fn revoke_removes_the_user_copy_from_every_device_using_it() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, BOTH);
    h.send(certs(CertCommand::Revoke(a.id.clone())));
    let (status, _, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!(status, CertStatus::NotTrusted);
    assert!(dev.user_store().is_empty(), "{:?}", dev.user_store());
    assert!(
        dev.calls().contains(&format!("user -{}", a.file_name)),
        "{:?}",
        dev.calls()
    );
}

#[test]
fn rotate_removes_the_old_user_copy_and_adds_the_new() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, BOTH);
    h.send(certs(CertCommand::Rotate(a.id.clone())));
    let list = identities(&mut h, |l| l.len() == 2);
    let new = list
        .iter()
        .find(|i| i.status == IdentityStatus::Active)
        .unwrap();
    let b = cert_of(&h, &new.id);
    let (status, currency, _, _) = device_cert(&mut h, &id, 2);
    assert_eq!((status, currency), (BOTH, CertCurrency::Current));
    assert_eq!(dev.user_store(), [user_line(&b)]);
    let calls = dev.calls();
    assert!(
        calls.contains(&format!("user +{} -{}", b.file_name, a.file_name)),
        "{calls:?}"
    );
    assert!(calls.contains(&"force-stop chrome".to_owned()), "{calls:?}");
}

#[test]
fn boot_nonew_removes_our_user_copy_but_never_foreign_ones() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let hash = &a.file_name[..8];
    let foreign_same_name = format!("{hash}.1");
    let other_sha = "1".repeat(64);
    // Ours (left from an earlier run), a CA the user added under our
    // subject hash with other bytes, and an unrelated CA.
    dev.user_holds(&[
        (&a.file_name, &a.sha256),
        (&foreign_same_name, &other_sha),
        ("0badc0de.0", &a.sha256),
    ]);
    let id = running_unrecorded_keeping_user(&mut h, &dev, &a);
    assert_eq!(device_cert(&mut h, &id, 1).0, CertStatus::NotTrusted);
    assert_eq!(
        dev.user_store(),
        [
            format!("{foreign_same_name} {other_sha}"),
            format!("0badc0de.0 {}", a.sha256)
        ]
    );
    let calls = dev.calls();
    assert!(
        calls.contains(&format!("user -{}", a.file_name)),
        "{calls:?}"
    );
    assert_eq!(injects(&dev), 0, "{calls:?}");
}

/// [`running_unrecorded`] whose fake device keeps its user store.
fn running_unrecorded_keeping_user(h: &mut Harness, dev: &FakeDevice, default: &Cert) -> String {
    dev.reset();
    h.with_adb(&dev.rules());
    set_default(h, &default.id);
    h.running(DeviceKind::Research)
}

#[test]
fn play_store_install_unchanged() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::PlayStore, record_install);
    let (status, _, _, _) = device_cert(&mut h, &id, 1);
    assert_eq!(status, CertStatus::Unknown("Use Verify to check".into()));
    h.send(certs(CertCommand::Install(id.clone())));
    let (_, error) = cert_failed(&mut h);
    assert!(error.title.contains("Play Store"), "{error:?}");
    h.drain(std::time::Duration::from_millis(300));
    assert!(dev.calls().is_empty(), "{:?}", dev.calls());
    assert!(dev.user_store().is_empty());
}

#[test]
fn stop_trusting_removes_the_user_copy_even_when_the_system_removal_fails() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    dev.fail_inject(INJECT_OUT_NSENTER_FAILED);
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    assert!(error.details.contains("zygote64"), "{error:?}");
    assert!(dev.user_store().is_empty(), "{:?}", dev.user_store());
    let calls = dev.calls();
    assert!(
        calls.contains(&format!("user -{}", a.file_name)),
        "{calls:?}"
    );
    assert!(calls.contains(&"force-stop chrome".to_owned()), "{calls:?}");
}

#[test]
fn revoke_removes_the_user_copy_even_when_the_system_removal_fails() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    dev.fail_inject(INJECT_OUT_NSENTER_FAILED);
    h.send(certs(CertCommand::Revoke(a.id.clone())));
    let (device, error) = cert_failed(&mut h);
    assert_eq!(device.as_deref(), Some(id.as_str()));
    assert!(error.details.contains("zygote64"), "{error:?}");
    assert!(dev.user_store().is_empty(), "{:?}", dev.user_store());
    assert!(
        dev.calls().contains(&format!("user -{}", a.file_name)),
        "{:?}",
        dev.calls()
    );
}

#[test]
fn both_failures_are_reported_when_neither_removal_works() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let id = running_research(&mut h, &dev, &a, &[&a]);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    dev.fail_inject(INJECT_OUT_NSENTER_FAILED);
    dev.fail_user();
    h.send(certs(CertCommand::StopTrusting(id.clone())));
    let (_, error) = cert_failed(&mut h);
    assert!(error.details.contains("zygote64"), "{error:?}");
    assert!(error.details.contains("user store"), "{error:?}");
}

#[test]
fn a_copy_of_ours_under_another_suffix_is_not_added_twice() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    let moved = format!("{}.1", &a.file_name[..8]);
    dev.holds_system(&[&a]);
    dev.user_holds(&[(&moved, &a.sha256)]);
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.running_prepared(DeviceKind::Research, record_install);
    assert_eq!(device_cert(&mut h, &id, 1).0, TRUSTED);
    assert_eq!(dev.user_store(), [format!("{moved} {}", a.sha256)]);
    assert_eq!(dev.calls(), ["status"]);
}
