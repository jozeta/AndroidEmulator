use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aemu_sdk::repo::{Channel, RemotePackage, Revision};
use aemu_sdk::{SdkError, install_atomically, install_dir, scan_installed, unpack_zip};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

enum Entry<'a> {
    File(&'a str, &'a [u8], u32),
    Dir(&'a str),
    #[allow(dead_code)] // only used by the unix-only symlink tests
    Symlink(&'a str, &'a str),
}

fn make_zip(path: &Path, entries: &[Entry]) {
    let mut w = ZipWriter::new(fs::File::create(path).unwrap());
    for e in entries {
        match e {
            Entry::File(name, data, mode) => {
                w.start_file(*name, SimpleFileOptions::default().unix_permissions(*mode))
                    .unwrap();
                w.write_all(data).unwrap();
            }
            Entry::Dir(name) => w
                .add_directory(*name, SimpleFileOptions::default())
                .unwrap(),
            Entry::Symlink(name, target) => w
                .add_symlink(*name, *target, SimpleFileOptions::default())
                .unwrap(),
        }
    }
    w.finish().unwrap();
}

fn pkg(path: &str, major: u32) -> RemotePackage {
    RemotePackage {
        path: path.to_string(),
        display_name: path.to_string(),
        revision: Revision {
            major,
            minor: 0,
            micro: 0,
            preview: None,
        },
        channel: Channel::Stable,
        license_ref: None,
        dependencies: vec![],
        archives: vec![],
        sys_img: None,
        obsolete: false,
    }
}

fn unsafe_path(r: Result<(), SdkError>) {
    assert!(matches!(r, Err(SdkError::UnsafeArchivePath(_))), "{r:?}");
}

#[test]
fn install_dir_maps_semicolons() {
    let root = Path::new("sdk");
    assert_eq!(
        install_dir(root, "system-images;android-36;google_apis;arm64-v8a").unwrap(),
        PathBuf::from("sdk/system-images/android-36/google_apis/arm64-v8a")
    );
    assert_eq!(
        install_dir(root, "emulator").unwrap(),
        PathBuf::from("sdk/emulator")
    );
}

#[test]
fn install_dir_rejects_traversal() {
    let root = Path::new("sdk");
    for bad in [
        "..", "a;..;b", "a;;b", "", "a;.", "a/b", "a\\b", "C:", "a;b:c", "/etc",
    ] {
        assert!(
            matches!(install_dir(root, bad), Err(SdkError::UnsafeArchivePath(_))),
            "{bad:?}"
        );
    }
}

#[test]
fn unpack_strips_top_folder() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(
        &zip,
        &[
            Entry::Dir("emulator/"),
            Entry::File("emulator/emulator", b"bin", 0o644),
            Entry::File("emulator/lib/x.so", b"lib", 0o644),
        ],
    );
    let out = d.path().join("out");
    unpack_zip(&zip, &out).unwrap();
    assert_eq!(fs::read(out.join("emulator")).unwrap(), b"bin");
    assert_eq!(fs::read(out.join("lib/x.so")).unwrap(), b"lib");
}

#[test]
fn unpack_keeps_multiple_top_level_entries() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(
        &zip,
        &[
            Entry::File("a/one", b"1", 0o644),
            Entry::File("b/two", b"2", 0o644),
        ],
    );
    let out = d.path().join("out");
    unpack_zip(&zip, &out).unwrap();
    assert!(out.join("a/one").exists() && out.join("b/two").exists());
}

#[test]
fn unpack_rejects_parent_traversal() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(&zip, &[Entry::File("../evil", b"x", 0o644)]);
    unsafe_path(unpack_zip(&zip, &d.path().join("out")));
    assert!(!d.path().join("evil").exists());
    make_zip(&zip, &[Entry::File("top/../../evil", b"x", 0o644)]);
    unsafe_path(unpack_zip(&zip, &d.path().join("out2")));
}

#[test]
fn unpack_rejects_absolute_path() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(&zip, &[Entry::File("/tmp/evil", b"x", 0o644)]);
    unsafe_path(unpack_zip(&zip, &d.path().join("out")));
    make_zip(&zip, &[Entry::File("C:/evil", b"x", 0o644)]);
    unsafe_path(unpack_zip(&zip, &d.path().join("out2")));
    make_zip(&zip, &[Entry::File("a\\..\\evil", b"x", 0o644)]);
    unsafe_path(unpack_zip(&zip, &d.path().join("out3")));
}

#[cfg(unix)]
#[test]
fn unpack_preserves_unix_exec_bit() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(
        &zip,
        &[
            Entry::File("top/run", b"#!/bin/sh", 0o755),
            Entry::File("top/suid", b"x", 0o4755),
        ],
    );
    let out = d.path().join("out");
    unpack_zip(&zip, &out).unwrap();
    let mode = fs::metadata(out.join("run")).unwrap().permissions().mode();
    assert_ne!(mode & 0o111, 0);
    let mode = fs::metadata(out.join("suid")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7000, 0, "setuid must be dropped");
}

#[cfg(unix)]
#[test]
fn unpack_allows_internal_symlink() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    make_zip(
        &zip,
        &[
            Entry::File("top/lib/real.dylib", b"lib", 0o644),
            Entry::Symlink("top/lib/link.dylib", "real.dylib"),
            Entry::Symlink("top/Frameworks", "lib"),
            Entry::Symlink("top/lib/up", "../lib/real.dylib"),
        ],
    );
    let out = d.path().join("out");
    unpack_zip(&zip, &out).unwrap();
    assert_eq!(fs::read(out.join("lib/link.dylib")).unwrap(), b"lib");
    assert_eq!(fs::read(out.join("Frameworks/real.dylib")).unwrap(), b"lib");
    assert_eq!(fs::read(out.join("lib/up")).unwrap(), b"lib");
}

#[cfg(unix)]
#[test]
fn unpack_rejects_escaping_symlink() {
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    for (i, target) in [
        "../../outside",
        "/etc/passwd",
        "../..",
        "x/../../..",
        "a/up/..",
        "",
    ]
    .iter()
    .enumerate()
    {
        make_zip(
            &zip,
            &[
                Entry::File("top/keep", b"k", 0o644),
                Entry::Symlink("top/l", target),
            ],
        );
        unsafe_path(unpack_zip(&zip, &d.path().join(format!("out{i}"))));
    }
}

#[test]
fn install_writes_marker_and_scan_finds_it() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("e.zip");
    make_zip(&zip, &[Entry::File("emulator/emulator", b"bin", 0o755)]);
    let c = install_atomically(&zip, &sdk, &pkg("emulator", 36), "abc123").unwrap();
    assert_eq!(c.dir, sdk.join("emulator"));
    assert!(sdk.join("emulator/emulator").exists());
    let marker = fs::read_to_string(sdk.join("emulator/aemu-package.toml")).unwrap();
    assert!(marker.contains("sha1 = \"abc123\""), "{marker}");
    assert!(marker.contains("installed_at = \""), "{marker}");
    assert_eq!(scan_installed(&sdk), vec![c]);
}

#[test]
fn scan_finds_installed_components() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("z.zip");
    make_zip(&zip, &[Entry::File("x/f", b"1", 0o644)]);
    let si = "system-images;android-36;google_apis;arm64-v8a";
    install_atomically(&zip, &sdk, &pkg("emulator", 36), "a").unwrap();
    install_atomically(&zip, &sdk, &pkg("platform-tools", 37), "b").unwrap();
    install_atomically(&zip, &sdk, &pkg(si, 3), "c").unwrap();
    let found = scan_installed(&sdk);
    let paths: Vec<_> = found.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, vec!["emulator", "platform-tools", si]);
    assert_eq!(found[2].revision.major, 3);
    assert!(scan_installed(&d.path().join("missing")).is_empty());
}

#[test]
fn reinstall_replaces_and_removes_previous() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("z.zip");
    make_zip(&zip, &[Entry::File("t/old", b"1", 0o644)]);
    install_atomically(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    make_zip(&zip, &[Entry::File("t/new", b"2", 0o644)]);
    install_atomically(&zip, &sdk, &pkg("emulator", 2), "b").unwrap();
    assert!(sdk.join("emulator/new").exists() && !sdk.join("emulator/old").exists());
    assert!(!sdk.join("emulator.previous").exists());
    assert_eq!(scan_installed(&sdk)[0].revision.major, 2);
}

#[test]
fn failed_install_keeps_previous_version() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("z.zip");
    make_zip(&zip, &[Entry::File("t/old", b"1", 0o644)]);
    install_atomically(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    fs::write(&zip, b"this is not a zip").unwrap();
    assert!(install_atomically(&zip, &sdk, &pkg("emulator", 2), "b").is_err());
    assert!(sdk.join("emulator/old").exists());
    let found = scan_installed(&sdk);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].revision.major, 1);
    assert!(!sdk.join("emulator.previous").exists());
    let staging = sdk.join(".staging");
    assert!(!staging.exists() || fs::read_dir(staging).unwrap().next().is_none());
}

#[test]
fn unsafe_zip_install_leaves_nothing_behind() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("z.zip");
    make_zip(&zip, &[Entry::File("../evil", b"x", 0o644)]);
    let r = install_atomically(&zip, &sdk, &pkg("emulator", 1), "a");
    assert!(matches!(r, Err(SdkError::UnsafeArchivePath(_))));
    assert!(!sdk.join("emulator").exists());
    assert!(scan_installed(&sdk).is_empty());
}

#[test]
fn interrupted_install_is_recovered_before_the_next_one() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let zip = d.path().join("z.zip");
    make_zip(&zip, &[Entry::File("t/old", b"1", 0o644)]);
    install_atomically(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    // Simulate a crash between "move target aside" and "move staging in".
    fs::rename(sdk.join("emulator"), sdk.join("emulator.previous")).unwrap();
    fs::write(&zip, b"not a zip").unwrap();
    assert!(install_atomically(&zip, &sdk, &pkg("emulator", 2), "b").is_err());
    assert!(sdk.join("emulator/old").exists());
    assert!(!sdk.join("emulator.previous").exists());
    assert_eq!(scan_installed(&sdk)[0].revision.major, 1);
}

#[test]
fn windows_style_names_are_rejected() {
    let root = Path::new("sdk");
    for bad in ["a;.. ;b", "a;...", "a;aux.txt", "a;CON", "a;x."] {
        assert!(install_dir(root, bad).is_err(), "{bad:?}");
    }
    let d = tempfile::tempdir().unwrap();
    let zip = d.path().join("a.zip");
    for name in ["top/.. /evil", "top/nul.txt", "top/dots...", "top/ok/ "] {
        make_zip(&zip, &[Entry::File(name, b"x", 0o644)]);
        unsafe_path(unpack_zip(&zip, &d.path().join("out")));
    }
}
