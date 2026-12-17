use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aemu_sdk::repo::{Channel, RemotePackage, Revision};
use aemu_sdk::{
    ArchiveFormat, Checksum, InstalledComponent, SdkError, install_atomically, install_dir,
    scan_installed, unpack_xz, unpack_zip,
};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn install_zip(
    zip: &Path,
    sdk: &Path,
    pkg: &RemotePackage,
    sha1: &str,
) -> Result<InstalledComponent, SdkError> {
    install_atomically(
        zip,
        sdk,
        pkg,
        &Checksum::Sha1(sha1.to_string()),
        &ArchiveFormat::Zip,
    )
}

const MIB: u64 = 1024 * 1024;

fn make_xz(path: &Path, data: &[u8]) {
    let mut w = lzma_rust2::XzWriter::new(
        fs::File::create(path).unwrap(),
        lzma_rust2::XzOptions::with_preset(6),
    )
    .unwrap();
    w.write_all(data).unwrap();
    w.finish().unwrap();
}

#[test]
fn xz_unpacks_to_the_named_file() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("a.xz");
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 253) as u8).collect();
    make_xz(&src, &data);
    let out = d.path().join("out");
    let n = unpack_xz(&src, &out, "frida-server", MIB).unwrap();
    assert_eq!(n, data.len() as u64);
    assert_eq!(fs::read(out.join("frida-server")).unwrap(), data);
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(out.join("frida-server"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
    }
    // The output is created new: an existing file is never overwritten.
    assert!(unpack_xz(&src, &out, "frida-server", MIB).is_err());
    assert_eq!(fs::read(out.join("frida-server")).unwrap(), data);
}

#[test]
fn xz_output_over_cap_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("zeros.xz");
    {
        // 300 MiB of zeros, streamed into the encoder.
        let mut w = lzma_rust2::XzWriter::new(
            fs::File::create(&src).unwrap(),
            lzma_rust2::XzOptions::with_preset(1),
        )
        .unwrap();
        let chunk = vec![0u8; MIB as usize];
        for _ in 0..300 {
            w.write_all(&chunk).unwrap();
        }
        w.finish().unwrap();
    }
    assert!(fs::metadata(&src).unwrap().len() < 4 * MIB);
    let out = d.path().join("out");
    let err = unpack_xz(&src, &out, "frida-server", 256 * MIB).unwrap_err();
    assert!(matches!(err, SdkError::TooLarge(_)), "{err:?}");
    assert!(!out.join("frida-server").exists());
}

#[test]
fn xz_garbage_is_an_error_not_a_panic() {
    let d = tempfile::tempdir().unwrap();
    let good = d.path().join("good.xz");
    make_xz(&good, b"hello frida");
    let good_bytes = fs::read(&good).unwrap();
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"not xz at all".to_vec(),
        vec![0xfd, b'7', b'z', b'X', b'Z', 0, 0xff, 0xff, 0xff],
        good_bytes[..good_bytes.len() / 2].to_vec(),
    ];
    let mut flipped = good_bytes.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x55;
    cases.push(flipped);
    for (i, bytes) in cases.iter().enumerate() {
        let src = d.path().join(format!("bad{i}.xz"));
        fs::write(&src, bytes).unwrap();
        let out = d.path().join(format!("out{i}"));
        let r = unpack_xz(&src, &out, "frida-server", MIB);
        assert!(r.is_err(), "case {i}: {r:?}");
        assert!(!out.join("frida-server").exists(), "case {i}");
    }
    // Every truncation and every single-byte change: an error or the right bytes (a change
    // in padding may be harmless), never a panic and never other output.
    let src = d.path().join("sweep.xz");
    let out = d.path().join("sweep");
    let mut variants: Vec<Vec<u8>> = (0..good_bytes.len())
        .map(|n| good_bytes[..n].to_vec())
        .collect();
    for pos in 0..good_bytes.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut v = good_bytes.clone();
            v[pos] ^= mask;
            variants.push(v);
        }
    }
    for v in &variants {
        fs::write(&src, v).unwrap();
        match unpack_xz(&src, &out, "f", MIB) {
            Ok(_) => {
                assert_eq!(fs::read(out.join("f")).unwrap(), b"hello frida");
                fs::remove_file(out.join("f")).unwrap();
            }
            Err(_) => assert!(!out.join("f").exists()),
        }
    }
}

#[test]
fn xz_file_name_with_separator_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let src = d.path().join("a.xz");
    make_xz(&src, b"x");
    let out = d.path().join("out");
    for bad in [
        "a/b", "a\\b", "../x", "..", ".", "", "/abs", "C:x", "nul", "x\0y", "x.",
    ] {
        let err = unpack_xz(&src, &out, bad, MIB).unwrap_err();
        assert!(
            matches!(err, SdkError::UnsafeArchivePath(_)),
            "{bad:?}: {err:?}"
        );
    }
    assert!(!d.path().join("x").exists());
    assert!(!d.path().join("b").exists());
}

#[test]
fn xz_install_writes_the_file_and_a_sha256_marker() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let src = d.path().join("f.xz");
    make_xz(&src, b"server binary");
    let sha = "ab".repeat(32);
    let c = install_atomically(
        &src,
        &sdk,
        &pkg("xz;sample", 17),
        &Checksum::Sha256(sha.clone()),
        &ArchiveFormat::Xz {
            file_name: "frida-server".into(),
        },
    )
    .unwrap();
    assert_eq!(c.dir, sdk.join("xz/sample"));
    assert_eq!(
        fs::read(c.dir.join("frida-server")).unwrap(),
        b"server binary"
    );
    let marker = fs::read_to_string(c.dir.join("aemu-package.toml")).unwrap();
    assert!(marker.contains(&format!("sha256 = \"{sha}\"")), "{marker}");
    assert!(!marker.contains("sha1"), "{marker}");
    assert!(!sdk.join(".staging").exists());
}

#[test]
fn frida_packages_are_checked_before_the_swap() {
    let d = tempfile::tempdir().unwrap();
    let sdk = d.path().join("sdk");
    let src = d.path().join("f.xz");
    make_xz(&src, b"not an elf");
    let sha = Checksum::Sha256("ab".repeat(32));
    let xz = |name: &str| ArchiveFormat::Xz {
        file_name: name.into(),
    };
    // A real zip that unpacks fine, so only the Frida check can refuse it.
    let zip = d.path().join("f.zip");
    make_zip(&zip, &[Entry::File("aemu-fs", b"bin", 0o755)]);
    // Not an ELF; an unknown Frida path; the wrong file name; a zip.
    let cases = [
        ("frida;server;android-arm64", xz("aemu-fs"), &src),
        ("frida;17.0.0;arm64", xz("aemu-fs"), &src),
        ("frida;server;android-arm64", xz("aemu-fi"), &src),
        ("frida;server;android-arm64", ArchiveFormat::Zip, &zip),
    ];
    for (path, format, archive) in cases {
        let err = install_atomically(archive, &sdk, &pkg(path, 17), &sha, &format).unwrap_err();
        assert!(
            matches!(err, SdkError::UnexpectedBinary(_)),
            "{path} {format:?}: {err:?}"
        );
        assert!(!sdk.join("frida").exists(), "{path} {format:?}");
        assert!(!sdk.join(".staging").exists(), "{path} {format:?}");
    }
}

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
    let c = install_zip(&zip, &sdk, &pkg("emulator", 36), "abc123").unwrap();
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
    install_zip(&zip, &sdk, &pkg("emulator", 36), "a").unwrap();
    install_zip(&zip, &sdk, &pkg("platform-tools", 37), "b").unwrap();
    install_zip(&zip, &sdk, &pkg(si, 3), "c").unwrap();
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
    install_zip(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    make_zip(&zip, &[Entry::File("t/new", b"2", 0o644)]);
    install_zip(&zip, &sdk, &pkg("emulator", 2), "b").unwrap();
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
    install_zip(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    fs::write(&zip, b"this is not a zip").unwrap();
    assert!(install_zip(&zip, &sdk, &pkg("emulator", 2), "b").is_err());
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
    let r = install_zip(&zip, &sdk, &pkg("emulator", 1), "a");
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
    install_zip(&zip, &sdk, &pkg("emulator", 1), "a").unwrap();
    // Simulate a crash between "move target aside" and "move staging in".
    fs::rename(sdk.join("emulator"), sdk.join("emulator.previous")).unwrap();
    fs::write(&zip, b"not a zip").unwrap();
    assert!(install_zip(&zip, &sdk, &pkg("emulator", 2), "b").is_err());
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
