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
/// script's runs (`<op> <user> <device path>`, one per line).
struct Chrome {
    root: PathBuf,
}

const ROOT_FILE: &str = "/data/local/chrome-command-line";
const SHELL_FILE: &str = "/data/local/tmp/chrome-command-line";

impl Chrome {
    fn new(h: &Harness) -> Chrome {
        let root = h.tmp.path().join("chrome-device");
        std::fs::create_dir_all(root.join("data/local/tmp")).unwrap();
        // `id -u` answers 0 for root and 2000 for the shell user.
        for (who, uid) in [("root", 0), ("shell", 2000)] {
            let bin = root.join(format!("bin-{who}"));
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("id"), format!("#!/bin/sh\necho {uid}\n")).unwrap();
            std::fs::set_permissions(bin.join("id"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
        }
        Chrome { root }
    }

    /// `$@` ends in `[su 2000] sh -c <script> sh <marker> <op> <uid>
    /// <file>` (after adb's own options): the script runs as root, or as
    /// the shell user when `su 2000` comes first, with the file moved under
    /// `root`.
    fn rule(&self) -> AdbRule {
        let r = self.root.display();
        AdbRule::ok("*\"disable-features=Vulkan\"*", "").then(&format!(
            "who=root; while [ $# -gt 0 ] && [ \"$1\" != -c ]; do \
             if [ \"$1\" = su ]; then if [ \"$2\" = 2000 ]; then who=shell; else who=other; fi; fi; \
             shift; done; \
             s=$2; m=$4; op=$5; u=$6; f=$7; echo \"$op $who $f\" >> '{r}/runs'; \
             PATH=\"{r}/bin-$who\":$PATH sh -c \"$s\" sh \"$m\" \"$op\" \"$u\" \"{r}$f\" || exit $?"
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

    /// Only the operations of the runs.
    fn ops(&self) -> Vec<String> {
        self.runs()
            .iter()
            .map(|r| r.split(' ').next().unwrap_or_default().to_owned())
            .collect()
    }

    fn wait_runs(&self, n: usize) {
        let end = Instant::now() + WAIT;
        while self.runs().len() < n {
            assert!(Instant::now() < end, "timed out; runs {:?}", self.runs());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// A file outside the two places (`content`, mode 600), and a link to
    /// it planted at file `n`.
    fn plant_link(&self, h: &Harness, n: usize, content: &str) -> PathBuf {
        let target = h.tmp.path().join(format!("outside-{n}"));
        std::fs::write(&target, content).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&target, self.file(n)).unwrap();
        target
    }
}

/// The content and mode of `path`.
fn content_and_mode(path: &std::path::Path) -> (String, u32) {
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    (std::fs::read_to_string(path).unwrap(), mode)
}

/// The runs of a whole apply: the shell file's state, then each file by
/// its own user (root only in `/data/local`, never in `/data/local/tmp`).
fn apply_runs() -> Vec<String> {
    vec![
        format!("state shell {SHELL_FILE}"),
        format!("apply root {ROOT_FILE}"),
        format!("apply shell {SHELL_FILE}"),
    ]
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
    assert_eq!(chrome.runs(), apply_runs());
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
    chrome.wait_runs(3);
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
    // Nothing written next to it either: only its state was read.
    assert_eq!(chrome.read(0), None);
    assert_eq!(chrome.runs(), [format!("state shell {SHELL_FILE}")]);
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
fn links_at_both_names_are_never_written_or_changed_through() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    let targets: Vec<PathBuf> = (0..2)
        .map(|n| chrome.plant_link(&h, n, "secret\n"))
        .collect();
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_FOREIGN);
    h.drain(Duration::from_millis(300));
    for (n, t) in targets.iter().enumerate() {
        assert_eq!(
            content_and_mode(t),
            ("secret\n".into(), 0o600),
            "target {n}"
        );
        assert!(chrome.file(n).is_symlink(), "link {n} kept");
    }
    // Turning it off leaves them too.
    h.send(Command::SetChromeFix {
        id: id.clone(),
        on: false,
    });
    let before = chrome.runs().len();
    chrome.wait_runs(before + 2);
    h.drain(Duration::from_millis(300));
    for (n, t) in targets.iter().enumerate() {
        assert_eq!(
            content_and_mode(t),
            ("secret\n".into(), 0o600),
            "target {n}"
        );
        assert!(chrome.file(n).is_symlink(), "link {n} kept");
    }
}

#[test]
fn a_link_that_holds_our_line_is_still_not_ours() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    // A link to a file that holds exactly our line: never chmodded,
    // replaced or removed through.
    let targets: Vec<PathBuf> = (0..2).map(|n| chrome.plant_link(&h, n, LINE)).collect();
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_FOREIGN);
    h.send(Command::SetChromeFix {
        id: id.clone(),
        on: false,
    });
    let before = chrome.runs().len();
    chrome.wait_runs(before + 2);
    h.drain(Duration::from_millis(300));
    for (n, t) in targets.iter().enumerate() {
        assert_eq!(content_and_mode(t), (LINE.into(), 0o600), "target {n}");
        assert!(chrome.file(n).is_symlink(), "link {n} kept");
    }
}

#[test]
fn temporary_files_left_by_a_cut_off_run_are_cleaned_up() {
    let mut h = Harness::new();
    let chrome = Chrome::new(&h);
    let stale: Vec<PathBuf> = (0..2)
        .map(|n| {
            let p = PathBuf::from(format!("{}.Ab12Cd", chrome.file(n).display()));
            std::fs::write(&p, LINE).unwrap();
            p
        })
        .collect();
    // A link with such a name is not followed and its target stays.
    let outside = h.tmp.path().join("outside-stale");
    std::fs::write(&outside, "secret\n").unwrap();
    let link = PathBuf::from(format!("{}.Zz99Yy", chrome.file(1).display()));
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    adb(&h, &chrome);
    let id = h.running(DeviceKind::Research);
    assert_eq!(note(&mut h, &id), CHROME_FIX_RESTART);
    for p in &stale {
        assert!(!p.exists(), "{} removed", p.display());
    }
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "secret\n");
    for n in 0..2 {
        assert_eq!(chrome.read(n).as_deref(), Some(LINE), "file {n}");
    }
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
    chrome.wait_runs(5);
    assert_eq!(
        chrome.ops(),
        ["state", "apply", "apply", "remove", "remove"]
    );
    assert_eq!(
        chrome.runs()[3..],
        [
            format!("remove root {ROOT_FILE}"),
            format!("remove shell {SHELL_FILE}")
        ]
    );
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
    chrome.wait_runs(2);
    assert_eq!(chrome.ops(), ["remove", "remove"]);
    let end = Instant::now() + WAIT;
    while chrome.read(0).is_some() || chrome.read(1).is_some() {
        assert!(Instant::now() < end, "not removed");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!summary(&mut h, &id).chrome_fix);
}
