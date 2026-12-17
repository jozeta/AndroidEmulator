use std::fs;
use std::path::Path;

use aemu_avd::{
    AvdError, AvdSpec, DeviceKind, FormFactor, avd_id_for, builtin_profiles, clone_avd, create_avd,
    delete_avd, dir_size, is_locked, list_avds, list_snapshots, touch_last_used, update_hardware,
    update_meta,
};

fn spec(name: &str, kind: DeviceKind, api: &str) -> AvdSpec {
    AvdSpec {
        display_name: name.to_string(),
        kind,
        profile: builtin_profiles()
            .into_iter()
            .find(|p| p.id == "pixel_9")
            .expect("pixel_9"),
        api_level: api.to_string(),
        abi: "arm64-v8a".to_string(),
        ram_mb: 2048,
        storage_gb: 8,
        cores: 4,
    }
}

fn home() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

#[test]
fn avd_id_is_sanitized_and_unique() {
    assert_eq!(avd_id_for("Pixel 9 😀", &[]), "Pixel_9");
    assert_eq!(
        avd_id_for("Pixel 9 😀", &["pixel_9".to_string()]),
        "Pixel_9_2"
    );
    assert_eq!(
        avd_id_for("Pixel 9", &["pixel_9".to_string(), "PIXEL_9_2".to_string()]),
        "Pixel_9_3"
    );
    assert_eq!(avd_id_for("CON", &[]), "D_CON");
    assert_eq!(avd_id_for("com1", &[]), "D_com1");
    assert_eq!(avd_id_for("lpt9.txt", &[]), "D_lpt9.txt");
    assert_eq!(avd_id_for("COM0", &[]), "D_COM0");
    assert_eq!(avd_id_for("lpt0.ini", &[]), "D_lpt0.ini");
    assert!(!aemu_avd::is_safe_id("COM0") && !aemu_avd::is_safe_id("LPT0"));
    assert_eq!(avd_id_for("", &[]), "Device");
    assert_eq!(avd_id_for("  __ ", &[]), "Device");
    assert_eq!(avd_id_for("..", &[]), "Device");
    assert_eq!(avd_id_for("a.b-c_d", &[]), "a.b-c_d");
}

#[test]
fn create_writes_expected_config() {
    let h = home();
    let avd = create_avd(h.path(), &spec("Test One", DeviceKind::Research, "36")).unwrap();
    assert_eq!(avd.id, "Test_One");
    assert_eq!(avd.display_name, "Test One");
    assert_eq!(avd.dir, h.path().join("Test_One.avd"));
    let c = &avd.config;
    assert_eq!(
        c.get("image.sysdir.1"),
        Some("system-images/android-36/google_apis/arm64-v8a/")
    );
    assert_eq!(c.get("PlayStore.enabled"), Some("false"));
    assert_eq!(c.get("tag.id"), Some("google_apis"));
    assert_eq!(c.get("tag.display"), Some("Google APIs"));
    assert_eq!(c.get("AvdId"), Some("Test_One"));
    assert_eq!(c.get("avd.ini.displayname"), Some("Test One"));
    assert_eq!(c.get("hw.cpu.arch"), Some("arm64"));
    assert_eq!(c.get("abi.type"), Some("arm64-v8a"));
    assert_eq!(c.get("hw.ramSize"), Some("2048"));
    assert_eq!(c.get("disk.dataPartition.size"), Some("8G"));
    assert_eq!(c.get("hw.lcd.width"), Some("1080"));
    assert_eq!(c.get("hw.lcd.height"), Some("2424"));
    assert_eq!(c.get("hw.lcd.density"), Some("420"));
    assert_eq!(c.get("hw.device.name"), Some("pixel_9"));
    assert_eq!(c.get("target"), Some("android-36"));
    assert_eq!(c.get("sdcard.size"), Some("512M"));
    assert_eq!(c.get("fastboot.forceColdBoot"), Some("no"));
    assert_eq!(avd.api_level(), "36");
    assert_eq!(avd.abi(), "arm64-v8a");
    assert_eq!(avd.resolution(), (1080, 2424));
    assert_eq!(avd.form_factor(), FormFactor::Phone);

    let pointer = fs::read_to_string(h.path().join("Test_One.ini")).unwrap();
    assert!(pointer.contains("target=android-36\n"), "{pointer}");
    assert!(pointer.contains("avd.ini.encoding=UTF-8\n"));
    assert!(pointer.contains("path.rel=avd/Test_One.avd\n"));
    assert!(pointer.contains(&format!("path={}\n", avd.dir.display())));
    assert!(avd.dir.join("config.ini").is_file());
    assert!(avd.dir.join("aemu.toml").is_file());
}

#[test]
fn create_play_store_sets_flag() {
    let h = home();
    let avd = create_avd(h.path(), &spec("Play", DeviceKind::PlayStore, "35")).unwrap();
    assert_eq!(avd.config.get("PlayStore.enabled"), Some("true"));
    assert_eq!(avd.config.get("tag.id"), Some("google_apis_playstore"));
    assert_eq!(avd.config.get("tag.display"), Some("Google Play"));
    assert_eq!(
        avd.config.get("image.sysdir.1"),
        Some("system-images/android-35/google_apis_playstore/arm64-v8a/")
    );
}

#[test]
fn create_same_name_gets_new_id_and_never_overwrites() {
    let h = home();
    let a = create_avd(h.path(), &spec("Dup", DeviceKind::Research, "36")).unwrap();
    let b = create_avd(h.path(), &spec("dup", DeviceKind::Research, "36")).unwrap();
    assert_eq!(a.id, "Dup");
    assert_eq!(b.id, "dup_2");

    // A leftover folder without a pointer blocks that id; the next id is used.
    fs::create_dir(h.path().join("Orphan.avd")).unwrap();
    fs::write(h.path().join("Orphan.avd").join("keep"), "x").unwrap();
    let c = create_avd(h.path(), &spec("Orphan", DeviceKind::Research, "36")).unwrap();
    assert_eq!(c.id, "Orphan_2");
    assert!(h.path().join("Orphan.avd").join("keep").is_file());
}

#[test]
fn rejects_invalid_display_names() {
    let h = home();
    for bad in ["", "   ", "a\nb", "tab\there", &"x".repeat(65)] {
        let err = create_avd(h.path(), &spec(bad, DeviceKind::Research, "36")).unwrap_err();
        assert!(matches!(err, AvdError::InvalidName(_)), "{bad:?}: {err:?}");
    }
    assert_eq!(fs::read_dir(h.path()).unwrap().count(), 0);

    // Names are trimmed; 64 characters is fine.
    let ok = create_avd(h.path(), &spec("  Padded  ", DeviceKind::Research, "36")).unwrap();
    assert_eq!(ok.display_name, "Padded");
    let long = create_avd(h.path(), &spec(&"y".repeat(64), DeviceKind::Research, "36")).unwrap();
    assert_eq!(long.display_name.chars().count(), 64);

    let mut avd = ok;
    let err = update_hardware(&mut avd, 4096, 2, 16, "bad\nname").unwrap_err();
    assert!(matches!(err, AvdError::InvalidName(_)));
    let err = clone_avd(h.path(), &avd, " ").unwrap_err();
    assert!(matches!(err, AvdError::InvalidName(_)));
}

#[test]
fn list_reads_created_avds_and_meta() {
    let h = home();
    create_avd(h.path(), &spec("Beta", DeviceKind::PlayStore, "35")).unwrap();
    create_avd(h.path(), &spec("Alpha", DeviceKind::Research, "36")).unwrap();
    let list = list_avds(h.path());
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].display_name, "Alpha");
    assert_eq!(list[1].meta.kind, DeviceKind::PlayStore);
    assert_eq!(list[1].meta.profile_id, "pixel_9");
    assert_eq!(list[1].meta.form_factor, FormFactor::Phone);
    assert_eq!(list[1].meta.last_used, None);

    let mut a = list.into_iter().next().unwrap();
    touch_last_used(&mut a).unwrap();
    let stamp = a.meta.last_used.clone().unwrap();
    assert!(stamp.ends_with('Z') && stamp.len() == 20, "{stamp}");
    let again = list_avds(h.path());
    assert_eq!(again[0].meta.last_used.as_deref(), Some(stamp.as_str()));
}

#[test]
fn list_infers_kind_without_meta() {
    let h = home();
    let a = create_avd(h.path(), &spec("Play", DeviceKind::PlayStore, "35")).unwrap();
    let b = create_avd(h.path(), &spec("Res", DeviceKind::Research, "35")).unwrap();
    fs::remove_file(a.dir.join("aemu.toml")).unwrap();
    fs::remove_file(b.dir.join("aemu.toml")).unwrap();
    let list = list_avds(h.path());
    assert_eq!(list.len(), 2);
    let play = list.iter().find(|x| x.id == "Play").unwrap();
    let res = list.iter().find(|x| x.id == "Res").unwrap();
    assert_eq!(play.meta.kind, DeviceKind::PlayStore);
    assert_eq!(res.meta.kind, DeviceKind::Research);
    assert_eq!(res.meta.profile_id, "pixel_9");
    assert_eq!(res.meta.form_factor, FormFactor::Phone);
}

#[test]
fn list_skips_broken_and_foreign_entries() {
    let h = home();
    let outside = home();
    create_avd(h.path(), &spec("Good", DeviceKind::Research, "36")).unwrap();
    // Pointer without a folder.
    fs::write(
        h.path().join("Broken.ini"),
        "path=/nonexistent/Broken.avd\n",
    )
    .unwrap();
    // Pointer to a folder outside avd_home.
    fs::create_dir(outside.path().join("Evil.avd")).unwrap();
    fs::write(outside.path().join("Evil.avd/config.ini"), "AvdId=Evil\n").unwrap();
    fs::write(
        h.path().join("Evil.ini"),
        format!("path={}\n", outside.path().join("Evil.avd").display()),
    )
    .unwrap();
    let list = list_avds(h.path());
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "Good");
    assert!(list_avds(&h.path().join("missing")).is_empty());
}

#[test]
fn clone_skips_snapshots_and_locks() {
    let h = home();
    let src = create_avd(h.path(), &spec("Source", DeviceKind::PlayStore, "36")).unwrap();
    fs::write(src.dir.join("userdata-qemu.img"), vec![7u8; 1000]).unwrap();
    fs::create_dir_all(src.dir.join("snapshots/snap1")).unwrap();
    fs::write(src.dir.join("snapshots/snap1/ram.bin"), "x").unwrap();
    fs::create_dir(src.dir.join("sub")).unwrap();
    fs::write(src.dir.join("sub/data"), "y").unwrap();
    // Recordings the emulator writes by bare name: raw traffic, never copied.
    fs::create_dir(src.dir.join("console_out")).unwrap();
    fs::write(src.dir.join("console_out/aemu-0123456789abcdef.pcap"), "p").unwrap();
    fs::write(src.dir.join("hardware-qemu.ini"), "path=/old\n").unwrap();
    fs::write(src.dir.join("emulator-user.ini"), "x=1\n").unwrap();
    fs::write(src.dir.join("hardware-qemu.ini.lock"), "").unwrap();
    assert!(is_locked(&src));
    assert!(matches!(
        clone_avd(h.path(), &src, "Copy").unwrap_err(),
        AvdError::Locked(_)
    ));
    // Nothing was left behind by the refused clone.
    assert!(!h.path().join("Copy.ini").exists());
    assert!(!h.path().join("Copy.avd").exists());

    fs::remove_file(src.dir.join("hardware-qemu.ini.lock")).unwrap();
    assert!(!is_locked(&src));
    let copy = clone_avd(h.path(), &src, "Copy").unwrap();
    assert_eq!(copy.id, "Copy");
    assert_eq!(copy.display_name, "Copy");
    assert_eq!(copy.config.get("AvdId"), Some("Copy"));
    assert_eq!(copy.config.get("avd.ini.displayname"), Some("Copy"));
    assert_eq!(copy.meta.kind, DeviceKind::PlayStore);
    assert!(copy.dir.join("userdata-qemu.img").is_file());
    assert!(copy.dir.join("sub/data").is_file());
    assert!(!copy.dir.join("snapshots").exists());
    assert!(!copy.dir.join("console_out").exists());
    assert!(!copy.dir.join("hardware-qemu.ini").exists());
    assert!(!copy.dir.join("emulator-user.ini").exists());
    assert!(src.dir.join("snapshots/snap1/ram.bin").is_file());

    let pointer = fs::read_to_string(h.path().join("Copy.ini")).unwrap();
    assert!(pointer.contains(&format!("path={}\n", copy.dir.display())));
    assert!(pointer.contains("path.rel=avd/Copy.avd\n"));
    assert_eq!(list_avds(h.path()).len(), 2);
}

#[cfg(unix)]
#[test]
fn clone_does_not_follow_symlinks() {
    let h = home();
    let secret = home();
    fs::write(secret.path().join("secret.txt"), "top secret").unwrap();
    let src = create_avd(h.path(), &spec("Src", DeviceKind::Research, "36")).unwrap();
    std::os::unix::fs::symlink(secret.path(), src.dir.join("link")).unwrap();
    let copy = clone_avd(h.path(), &src, "Dst").unwrap();
    assert!(!copy.dir.join("link/secret.txt").exists());
}

#[test]
fn delete_removes_folder_and_pointer() {
    let h = home();
    let a = create_avd(h.path(), &spec("Gone", DeviceKind::Research, "36")).unwrap();
    let b = create_avd(h.path(), &spec("Stay", DeviceKind::Research, "36")).unwrap();
    fs::write(a.dir.join("multiinstance.lock"), "").unwrap();
    assert!(matches!(
        delete_avd(h.path(), &a).unwrap_err(),
        AvdError::Locked(_)
    ));
    assert!(a.dir.exists());
    fs::remove_file(a.dir.join("multiinstance.lock")).unwrap();
    delete_avd(h.path(), &a).unwrap();
    assert!(!a.dir.exists());
    assert!(!h.path().join("Gone.ini").exists());
    assert!(b.dir.exists());
    assert_eq!(list_avds(h.path()).len(), 1);
}

#[test]
fn delete_refuses_dir_outside_avd_home() {
    let h = home();
    let other = home();
    let mut a = create_avd(h.path(), &spec("A", DeviceKind::Research, "36")).unwrap();
    fs::create_dir(other.path().join("x.avd")).unwrap();
    a.dir = other.path().join("x.avd");
    assert!(delete_avd(h.path(), &a).is_err());
    assert!(other.path().join("x.avd").exists());
    assert!(h.path().join("A.ini").exists());
}

#[test]
fn update_hardware_changes_values() {
    let h = home();
    let mut avd = create_avd(h.path(), &spec("Edit Me", DeviceKind::Research, "36")).unwrap();
    update_hardware(&mut avd, 4096, 6, 16, "Edited").unwrap();
    assert_eq!(avd.display_name, "Edited");
    let reread = list_avds(h.path()).into_iter().next().unwrap();
    assert_eq!(reread.id, "Edit_Me");
    assert_eq!(reread.display_name, "Edited");
    assert_eq!(reread.config.get("hw.ramSize"), Some("4096"));
    assert_eq!(reread.config.get("hw.cpu.ncore"), Some("6"));
    assert_eq!(reread.config.get("disk.dataPartition.size"), Some("16G"));

    fs::write(avd.dir.join("hardware-qemu.ini.lock"), "").unwrap();
    assert!(matches!(
        update_hardware(&mut avd, 1024, 2, 8, "Edited").unwrap_err(),
        AvdError::Locked(_)
    ));
}

#[test]
fn snapshots_and_sizes() {
    let h = home();
    let avd = create_avd(h.path(), &spec("Snap", DeviceKind::Research, "36")).unwrap();
    assert!(list_snapshots(&avd).is_empty());
    fs::create_dir_all(avd.dir.join("snapshots/default_boot")).unwrap();
    fs::create_dir_all(avd.dir.join("snapshots/b_snap")).unwrap();
    fs::create_dir_all(avd.dir.join("snapshots/a_snap")).unwrap();
    fs::write(avd.dir.join("snapshots/a_snap/ram.bin"), vec![0u8; 500]).unwrap();
    fs::write(avd.dir.join("snapshots/stray-file"), "x").unwrap();
    let snaps = list_snapshots(&avd);
    let names: Vec<_> = snaps.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["a_snap", "b_snap"]);
    assert_eq!(snaps[0].size, 500);
    assert!(snaps[0].created.is_some());
    assert!(dir_size(&avd.dir) >= 500);
    assert_eq!(dir_size(Path::new("/definitely/not/here")), 0);
}

#[test]
fn pointer_path_is_ignored_and_sibling_is_safe() {
    let h = home();
    let good = create_avd(h.path(), &spec("Good", DeviceKind::Research, "36")).unwrap();
    for (i, path) in [
        format!("{}", good.dir.display()),
        format!("{}/Good.avd/..", h.path().display()),
        format!("{}/../..", h.path().display()),
    ]
    .iter()
    .enumerate()
    {
        fs::write(
            h.path().join(format!("Evil{i}.ini")),
            format!("path={path}\n"),
        )
        .unwrap();
    }
    // None of the pointers has its own folder: only Good is listed.
    let list = list_avds(h.path());
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, "Good");

    // A fake Avd pointing at Good's folder cannot delete or clone it.
    let mut evil = good.clone();
    evil.id = "Evil0".into();
    assert!(delete_avd(h.path(), &evil).is_err());
    assert!(clone_avd(h.path(), &evil, "X").is_err());
    assert!(good.dir.join("config.ini").is_file());
    assert!(h.path().join("Good.ini").exists());
}

#[test]
fn pointer_with_own_folder_ignores_path_value() {
    let h = home();
    let good = create_avd(h.path(), &spec("Good", DeviceKind::Research, "36")).unwrap();
    let other = create_avd(h.path(), &spec("Other", DeviceKind::PlayStore, "35")).unwrap();
    fs::write(
        h.path().join("Other.ini"),
        format!("path={}\n", good.dir.display()),
    )
    .unwrap();
    let list = list_avds(h.path());
    let o = list.iter().find(|a| a.id == "Other").unwrap();
    assert_eq!(o.dir, other.dir);
    assert_eq!(o.display_name, "Other");
    delete_avd(h.path(), o).unwrap();
    assert!(good.dir.join("config.ini").is_file());
}

#[test]
fn invalid_pointer_stem_is_skipped() {
    let h = home();
    fs::create_dir(h.path().join("a b.avd")).unwrap();
    fs::write(h.path().join("a b.avd/config.ini"), "AvdId=a b\n").unwrap();
    fs::write(h.path().join("a b.ini"), "target=android-36\n").unwrap();
    assert!(list_avds(h.path()).is_empty());
}

#[cfg(unix)]
#[test]
fn symlinked_avd_folder_is_skipped_and_refused() {
    let h = home();
    let outside = home();
    fs::write(outside.path().join("config.ini"), "AvdId=Sym\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), h.path().join("Sym.avd")).unwrap();
    fs::write(h.path().join("Sym.ini"), "target=android-36\n").unwrap();
    assert!(list_avds(h.path()).is_empty());

    let mut real = create_avd(h.path(), &spec("Real", DeviceKind::Research, "36")).unwrap();
    real.id = "Sym".into();
    real.dir = h.path().join("Sym.avd");
    assert!(delete_avd(h.path(), &real).is_err());
    assert!(clone_avd(h.path(), &real, "C").is_err());
    assert!(outside.path().join("config.ini").exists());
}

#[cfg(unix)]
#[test]
fn delete_renames_first_so_partial_failure_leaves_no_orphan() {
    use std::os::unix::fs::PermissionsExt;
    let h = home();
    let avd = create_avd(h.path(), &spec("Stuck", DeviceKind::Research, "36")).unwrap();
    // A read-only subfolder with a file: remove_dir_all fails partway.
    let sub = avd.dir.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join("f"), "x").unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();

    delete_avd(h.path(), &avd).unwrap();
    // Gone from the listing, id is free again, the folder name is not blocked.
    assert!(!h.path().join("Stuck.avd").exists());
    assert!(!h.path().join("Stuck.ini").exists());
    let leftovers: Vec<_> = fs::read_dir(h.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".avd.deleting-"))
        .collect();
    assert_eq!(leftovers.len(), 1);
    let again = create_avd(h.path(), &spec("Stuck", DeviceKind::Research, "36")).unwrap();
    assert_eq!(again.id, "Stuck");

    // Once permissions allow it, the next listing sweeps the leftover.
    let leftover = leftovers[0].path();
    fs::set_permissions(leftover.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(list_avds(h.path()).len(), 1);
    assert!(!leftover.exists());
}

#[cfg(unix)]
#[test]
fn clone_failure_leaves_no_destination() {
    use std::os::unix::fs::PermissionsExt;
    let h = home();
    let src = create_avd(h.path(), &spec("Src", DeviceKind::Research, "36")).unwrap();
    let secret = src.dir.join("unreadable.img");
    fs::write(&secret, "x").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
    let err = clone_avd(h.path(), &src, "Dst").unwrap_err();
    assert!(matches!(err, AvdError::Io(_)), "{err:?}");
    assert!(!h.path().join("Dst.avd").exists());
    assert!(!h.path().join("Dst.ini").exists());
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn update_meta_keeps_changes_saved_meanwhile_and_clones_start_unrecorded() {
    let h = home();
    let mut stale = create_avd(h.path(), &spec("Lab", DeviceKind::Research, "37")).unwrap();
    let mut fresh = list_avds(h.path()).into_iter().next().unwrap();
    update_meta(&mut fresh, |m| m.ca_installed = true).unwrap();
    // `stale` was listed before the record: a later change keeps it.
    touch_last_used(&mut stale).unwrap();
    let again = list_avds(h.path()).into_iter().next().unwrap();
    assert!(again.meta.ca_installed);
    assert!(again.meta.last_used.is_some());
    assert!(!h.path().join("Lab.avd").join("aemu.toml.new").exists());
    let copy = clone_avd(h.path(), &again, "Copy").unwrap();
    assert!(!copy.meta.ca_installed, "a copy is not trusted by itself");
    assert_eq!(copy.meta.kind, DeviceKind::Research);
}

#[test]
fn update_meta_loses_no_change_when_several_run_at_once() {
    let h = home();
    create_avd(h.path(), &spec("Lab", DeviceKind::Research, "37")).unwrap();
    let start = list_avds(h.path()).into_iter().next().unwrap();
    // Each change adds one to a count kept in `last_used`: a change lost
    // between two writers shows as a smaller count, a torn file as a
    // failed read.
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let mut avd = start.clone();
            std::thread::spawn(move || {
                for _ in 0..25 {
                    update_meta(&mut avd, |m| {
                        let n: u32 = m.last_used.as_deref().map_or(0, |t| t.parse().unwrap_or(0));
                        m.last_used = Some((n + 1).to_string());
                    })
                    .unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let end = list_avds(h.path()).into_iter().next().unwrap();
    assert_eq!(end.meta.last_used.as_deref(), Some("100"));
    let left: Vec<String> = fs::read_dir(h.path().join("Lab.avd"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("aemu.toml.") || n.ends_with(".new"))
        .collect();
    assert!(left.is_empty(), "temporary files left: {left:?}");
}
