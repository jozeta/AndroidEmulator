//! Certificate identities and device trust through the core, against a fake
//! adb that simulates a Research device's certificate store, and a
//! `MemoryKeyStore` (never the OS keystore).
#![cfg(unix)]

mod common;

use aemu_certs::CertStore;
use aemu_core::*;
use aemu_platform::KeyStore;
use aemu_testkit::fixtures::{INJECT_OUT_API36_OK, INJECT_OUT_NSENTER_FAILED};
use aemu_testkit::scripts::AdbRule;
use common::*;
use std::path::PathBuf;

/// A simulated device for the fake adb. `state` holds the `<name> <sha256>`
/// lines our last install left (no file: no tmpfs yet); `status` prints it
/// in `status.sh`'s format, `inject` replaces it with the pairs it was given
/// (unless `inject-out` holds a failure), `push` notes the pushed file.
/// Every call is logged to `calls`, one short line each.
const DEV_SH: &str = r#"D="$(dirname "$0")"
op=$1; shift
marker=""; name=""; pairs=""; names=""; pushed=""; next=""
for a in "$@"; do
  [ "$next" = 1 ] && { pushed=$(basename "$a"); next=""; }
  [ "$a" = push ] && next=1
  v=${a#\'}; v=${v%\'}
  case "$v" in ""|*[!0-9a-f.]*) continue;; esac
  if [ ${#v} -eq 16 ] && [ -z "$marker" ]; then marker=$v; continue; fi
  if [ ${#v} -eq 10 ]; then name=$v; continue; fi
  if [ ${#v} -eq 64 ] && [ -n "$name" ]; then
    pairs="$pairs$name $v
"
    names="$names $name"; name=""
  fi
done
case "$op" in
  push) echo "push $pushed" >> "$D/calls" ;;
  prep)
    echo "prep" >> "$D/calls"
    case "$(cat "$D/prep-mode" 2>/dev/null)" in
      notdir) echo notdir ;;
      adberr) echo "error: device offline" >&2; exit 1 ;;
    esac
    printf %s "$marker" ;;
  root) echo "root" >> "$D/calls" ;;
  status)
    echo "status" >> "$D/calls"
    if [ -f "$D/state" ]; then echo "tmpfs yes"; else echo "tmpfs no"; fi
    echo "system 00673b5b.0"
    if [ -f "$D/state" ]; then
      while read -r n h; do
        [ -n "$n" ] || continue
        echo "ours $n"; echo "system $n"; echo "sha $n $h"; echo "zsha $n $h"
      done < "$D/state"
    fi
    echo end
    printf %s "$marker" ;;
  inject)
    echo "inject$names" >> "$D/calls"
    mode=$(cat "$D/inject-mode" 2>/dev/null)
    case "$mode" in
      nomarker) cat "$D/inject-out"; exit 0 ;;
      nodone) grep -v '^done$' "$D/inject-out"; printf %s "$marker"; exit 0 ;;
      adberr) echo "error: closed" >&2; exit 1 ;;
    esac
    cat "$D/inject-out"
    if [ ! -f "$D/inject-fails" ]; then printf %s "$pairs" > "$D/state"; fi
    printf %s "$marker" ;;
esac
"#;

struct FakeDevice {
    dir: PathBuf,
}

impl FakeDevice {
    fn new(h: &Harness) -> FakeDevice {
        let dir = h.tmp.path().join("device");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("dev.sh"), DEV_SH).unwrap();
        std::fs::write(dir.join("inject-out"), INJECT_OUT_API36_OK).unwrap();
        FakeDevice { dir }
    }

    fn run(&self, op: &str) -> String {
        format!(
            "sh '{}' {op} \"$@\" || exit $?",
            self.dir.join("dev.sh").display()
        )
    }

    /// The adb rules of this device (booted, root, scripts, push).
    fn rules(&self) -> Vec<AdbRule> {
        vec![
            AdbRule::ok("*\"'getprop' 'sys.boot_completed'\"*", "1\n"),
            AdbRule::ok("*\"check arguments\"*", "").then(&self.run("inject")),
            AdbRule::ok("*\"error arguments\"*", "").then(&self.run("status")),
            AdbRule::ok("*\" push \"*", "").then(&self.run("push")),
            AdbRule::ok("*\"mkdir -p --\"*", "").then(&self.run("prep")),
        ]
    }

    /// The device already holds these certificates (as after an install).
    fn holds(&self, certs: &[&Cert]) {
        let text: String = certs
            .iter()
            .map(|c| format!("{} {}\n", c.file_name, c.sha256))
            .collect();
        std::fs::write(self.dir.join("state"), text).unwrap();
    }

    /// Forget what was installed (a snapshot from before the install).
    fn reset(&self) {
        let _ = std::fs::remove_file(self.dir.join("state"));
    }

    fn fail_inject(&self, out: &str) {
        std::fs::write(self.dir.join("inject-out"), out).unwrap();
        std::fs::write(self.dir.join("inject-fails"), "").unwrap();
    }

    /// The next install prints `mode`'s broken output (see `DEV_SH`).
    fn break_inject(&self, mode: &str) {
        std::fs::write(self.dir.join("inject-mode"), mode).unwrap();
    }

    /// The push folder check fails (a planted link, say).
    /// The push folder check fails: `notdir` (a planted link, say) or
    /// `adberr` (adb itself fails).
    fn fail_prep(&self, mode: &str) {
        std::fs::write(self.dir.join("prep-mode"), mode).unwrap();
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// An identity's certificate as a device holds it.
#[derive(Debug, Clone)]
struct Cert {
    id: String,
    file_name: String,
    sha256: String,
}

fn cert_of(h: &Harness, id: &str) -> Cert {
    let store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    let id_ = aemu_certs::IdentityId::parse(id).unwrap();
    let dc = aemu_certs::device_cert(store.cert_pem(&id_).unwrap().as_bytes()).unwrap();
    Cert {
        id: id.to_owned(),
        file_name: format!("{}.0", dc.subject_hash),
        sha256: dc.sha256,
    }
}

/// Creates an identity in the harness's data folder (before the core runs).
fn new_identity(h: &Harness, name: &str) -> Cert {
    let mut store = CertStore::open(&h.paths.certs, h.keys.clone()).unwrap();
    let id = store.create(name).unwrap();
    cert_of(h, id.as_str())
}

/// Makes `id` the default identity in the settings file.
fn set_default(h: &Harness, id: &str) {
    let mut text = std::fs::read_to_string(&h.paths.settings_file).unwrap();
    text.push_str(&format!("default_identity = \"{id}\"\n"));
    std::fs::write(&h.paths.settings_file, text).unwrap();
}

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

const TRUSTED: CertStatus = CertStatus::Trusted(TrustStore::System);

/// A Research device with `default` as its identity, running, its fake
/// device holding `holds`.
fn running_research(h: &mut Harness, dev: &FakeDevice, default: &Cert, holds: &[&Cert]) -> String {
    dev.holds(holds);
    if holds.is_empty() {
        dev.reset();
    }
    h.with_adb(&dev.rules());
    set_default(h, &default.id);
    h.running(DeviceKind::Research)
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
            "status".to_owned(),
        ]
    );
}

#[test]
fn attach_without_grpc_still_runs_device_up() {
    let mut h = Harness::new();
    let dev = FakeDevice::new(&h);
    let a = new_identity(&h, "Lab");
    h.with_adb(&dev.rules());
    set_default(&h, &a.id);
    let id = h.create("Phone");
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
    let mut a = Attached::prepared(&[], 0.0, |h, _| {
        let dev = FakeDevice::new(h);
        let c = new_identity(h, "Lab");
        dev.holds(&[&c]);
        // Replaces the fake adb `Attached` wrote (ours answer boot too).
        h.with_adb(&dev.rules());
        set_default(h, &c.id);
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
        !aemu_testkit::scripts::argv(&h.adb_log)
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
    assert_eq!(dev.calls(), ["status", "inject", "status"]);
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
        assert!(
            error.title.contains("Couldn't install"),
            "{mode}: {error:?}"
        );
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
        !aemu_testkit::scripts::argv(&h.adb_log)
            .iter()
            .any(|a| a == "root"),
        "no root call"
    );
}
