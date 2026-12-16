//! The Chrome graphics fix (Chrome's command line without Vulkan) through
//! the core, against a fake adb that runs the app's own device script on
//! this computer, with the two device paths moved into a temporary folder.
#![cfg(unix)]

mod common;

use aemu_core::*;
use aemu_testkit::scripts::AdbRule;
use common::certdev::FakeDevice;
use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const LINE: &str = "_ --disable-features=Vulkan\n";

/// The device's two command-line files under `root`, and a log of the
/// script's runs (`apply` or `remove`, one per line).
struct Chrome {
    root: PathBuf,
}

impl Chrome {
    fn new(h: &Harness) -> Chrome {
        let root = h.tmp.path().join("chrome-device");
        std::fs::create_dir_all(root.join("data/local/tmp")).unwrap();
        // `id -u` answers 0 here: the script runs "as root".
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("id"), "#!/bin/sh\necho 0\n").unwrap();
        std::fs::set_permissions(bin.join("id"), std::fs::Permissions::from_mode(0o755)).unwrap();
        Chrome { root }
    }

    /// `$@` ends in `sh -c <script> sh <marker> <op> <file>...` (after
    /// adb's own options): the script runs with every file moved under
    /// `root`.
    fn rule(&self) -> AdbRule {
        let r = self.root.display();
        AdbRule::ok("*\"disable-features=Vulkan\"*", "").then(&format!(
            "while [ $# -gt 0 ] && [ \"$1\" != -c ]; do shift; done; \
             s=$2; m=$4; op=$5; shift 5; echo \"$op\" >> '{r}/runs'; \
             set -- \"$m\" \"$op\" $(for f; do printf '%s ' \"{r}$f\"; done); \
             PATH='{r}/bin':$PATH sh -c \"$s\" sh \"$@\" || exit $?"
        ))
    }

    fn file(&self, n: usize) -> PathBuf {
        self.root.join(
            [
                "data/local/chrome-command-line",
                "data/local/tmp/chrome-command-line",
            ][n],
        )
    }

    fn read(&self, n: usize) -> Option<String> {
        std::fs::read_to_string(self.file(n)).ok()
    }

    fn runs(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("runs"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn wait_runs(&self, n: usize) {
        let end = Instant::now() + WAIT;
        while self.runs().len() < n {
            assert!(Instant::now() < end, "timed out; runs {:?}", self.runs());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The fake adb: the certificate device (so device-up's check stays quiet)
/// and the Chrome script.
fn adb(h: &Harness, chrome: &Chrome) {
    let dev = FakeDevice::new(h);
    let mut rules = vec![chrome.rule()];
    rules.extend(dev.rules());
    h.with_adb(&rules);
}

fn note(h: &mut Harness, id: &str) -> String {
    let want = id.to_owned();
    match h.wait_for(
        "a device note",
        |e| matches!(e, Event::Tool { id, update: ToolUpdate::Note(_), .. } if *id == want),
    ) {
        Event::Tool {
            update: ToolUpdate::Note(text),
            ..
        } => text,
        _ => unreachable!(),
    }
}

fn notes(h: &Harness) -> Vec<String> {
    h.seen
        .iter()
        .filter_map(|e| match e {
            Event::Tool {
                update: ToolUpdate::Note(t),
                ..
            } => Some(t.clone()),
            _ => None,
        })
        .collect()
}

/// The device in the latest device list received.
fn summary(h: &mut Harness, id: &str) -> DeviceSummary {
    h.drain(Duration::from_millis(100));
    h.seen
        .iter()
        .rev()
        .find_map(|e| match e {
            Event::Devices(l) => l.iter().find(|d| d.id == id).cloned(),
            _ => None,
        })
        .expect("a device list with the device")
}

#[test]
fn research_devices_get_both_files_at_boot_by_default() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_RESTART);
    for n in 0..2 {
        assert_eq!(chrome.read(n).as_deref(), Some(LINE), "file {n}");
        let mode = std::fs::metadata(chrome.file(n))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644, "file {n}");
    }
    assert_eq!(chrome.runs(), ["apply"]);
    assert!(summary(&mut h, &id).chrome_fix, "on by default");
}

#[test]
fn files_already_there_are_kept_without_a_note() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    for n in 0..2 {
        std::fs::write(chrome.file(n), LINE).unwrap();
    }
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    chrome.wait_runs(1);
    h.drain(Duration::from_millis(300));
    assert!(notes(&h).is_empty(), "{:?}", notes(&h));
    assert_eq!(chrome.read(0).as_deref(), Some(LINE));
    let _ = id;
}

#[test]
fn play_store_devices_never_get_it() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    adb(&h, &chrome);
    let id = h.running(DeviceKind::PlayStore);
    assert!(!summary(&mut h, &id).chrome_fix);
    h.send(Command::SetChromeFix {
        id: id.clone(),
        on: true,
    });
    let error = h.wait_error("graphics fix");
    assert!(error.next_step.contains("Research"), "{error:?}");
    h.drain(Duration::from_millis(500));
    assert!(chrome.runs().is_empty(), "{:?}", chrome.runs());
    assert_eq!(chrome.read(0), None);
    assert_eq!(chrome.read(1), None);
    assert!(
        !aemu_testkit::scripts::argv_words(&h.adb_log)
            .iter()
            .any(|a| a == "root"),
        "no root call"
    );
}

#[test]
fn a_different_command_line_is_never_overwritten() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    std::fs::write(chrome.file(1), "_ --enable-features=Mine\n").unwrap();
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_FOREIGN);
    assert_eq!(
        chrome.read(1).as_deref(),
        Some("_ --enable-features=Mine\n")
    );
    // Nothing written next to it either.
    assert_eq!(chrome.read(0), None);
}

#[test]
fn a_link_in_place_of_a_file_is_left_alone() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    let target = h.tmp.path().join("elsewhere");
    std::os::unix::fs::symlink(&target, chrome.file(0)).unwrap();
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_FOREIGN);
    assert!(!target.exists(), "nothing written through the link");
    assert_eq!(chrome.read(1), None);
}

#[test]
fn turning_it_off_removes_only_our_own_files() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_RESTART);
    // The user changed one of them since.
    std::fs::write(chrome.file(1), "_ --disable-features=Vulkan --mine\n").unwrap();
    h.send(Command::SetChromeFix {
        id: id.clone(),
        on: false,
    });
    chrome.wait_runs(2);
    assert_eq!(chrome.runs(), ["apply", "remove"]);
    let end = Instant::now() + WAIT;
    while chrome.read(0).is_some() {
        assert!(Instant::now() < end, "ours not removed");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The script has finished once the list says so and the note-less run
    // has ended; theirs stays.
    h.drain(Duration::from_millis(300));
    assert_eq!(
        chrome.read(1).as_deref(),
        Some("_ --disable-features=Vulkan --mine\n"),
        "theirs kept"
    );
    assert!(!summary(&mut h, &id).chrome_fix);
}

#[test]
fn a_device_with_it_off_gets_our_files_removed_at_boot() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    for n in 0..2 {
        std::fs::write(chrome.file(n), LINE).unwrap();
    }
    adb(&h, &chrome);
    let id = h.running_prepared(DeviceKind::Research, |h, id| {
        let mut avd = aemu_avd::list_avds(&h.paths.avd_home)
            .into_iter()
            .find(|a| a.id == id)
            .unwrap();
        aemu_avd::update_meta(&mut avd, |m| m.chrome_fix = Some(false)).unwrap();
    });
    chrome.wait_runs(1);
    assert_eq!(chrome.runs(), ["remove"]);
    let end = Instant::now() + WAIT;
    while chrome.read(0).is_some() || chrome.read(1).is_some() {
        assert!(Instant::now() < end, "not removed");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!summary(&mut h, &id).chrome_fix);
}
