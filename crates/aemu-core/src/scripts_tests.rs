use super::*;

fn store() -> (tempfile::TempDir, ScriptStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = ScriptStore::new(dir.path().join("data").join("scripts"));
    (dir, store)
}

/// The store's file names, sorted.
fn files(store: &ScriptStore) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(store.dir()) {
        Ok(rd) => rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

#[cfg(unix)]
fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn save_list_load_roundtrip_owner_only() {
    let (_dir, store) = store();
    assert!(store.list().unwrap().is_empty(), "no folder yet: no script");
    let text = "console.log('hi');\n// é ✓\n";
    let info = store.save("probe", text).unwrap();
    assert_eq!(info.name, "probe");
    assert_eq!(info.bytes, text.len() as u64);
    assert_eq!(info.sha256, crate::sha256_hex(text.as_bytes()));
    assert_eq!(files(&store), ["s-probe.js"]);
    let list = store.list().unwrap();
    assert_eq!(list, std::slice::from_ref(&info));
    let (loaded, again) = store.load("probe").unwrap();
    assert_eq!(loaded, text);
    assert_eq!(again, info);
    // A second save replaces the text and its hash.
    let info2 = store.save("probe", "send(1);").unwrap();
    assert_ne!(info2.sha256, info.sha256);
    assert_eq!(store.load("probe").unwrap().0, "send(1);");
    // Sorted by name; files that aren't ours are not listed.
    store.save("alpha", "1;").unwrap();
    std::fs::write(store.dir().join("notes.txt"), "x").unwrap();
    std::fs::write(store.dir().join("s-Bad.js"), "x").unwrap();
    std::fs::write(store.dir().join("s-a.b.js"), "x").unwrap();
    let names: Vec<String> = store.list().unwrap().into_iter().map(|i| i.name).collect();
    assert_eq!(names, ["alpha", "probe"]);
    #[cfg(unix)]
    {
        assert_eq!(mode(store.dir()), 0o700);
        assert_eq!(mode(&store.dir().join("s-probe.js")), 0o600);
        assert_eq!(mode(&store.dir().join("s-alpha.js")), 0o600);
        // A folder made wider is made owner-only again at the next write.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(store.dir(), std::fs::Permissions::from_mode(0o755)).unwrap();
        store.save("probe", "2;").unwrap();
        assert_eq!(mode(store.dir()), 0o700);
    }
    // Missing: NotFound.
    assert!(matches!(
        store.load("nope"),
        Err(ScriptStoreError::NotFound)
    ));
    // A script's text never shows in Debug.
    let cmd = ScriptCommand::Save {
        name: "probe".into(),
        text: "SECRET-MARKER".into(),
    };
    assert!(!format!("{cmd:?}").contains("SECRET-MARKER"));
    let src = ScriptSource("SECRET-MARKER".into());
    assert!(!format!("{src:?}").contains("SECRET-MARKER"));
}

#[test]
fn save_is_atomic() {
    let (dir, store) = store();
    store.save("probe", "first();").unwrap();
    // A refused save leaves the old text, and no temporary file behind.
    let big = "x".repeat(MAX_SCRIPT_BYTES + 1);
    assert!(matches!(
        store.save("probe", &big),
        Err(ScriptStoreError::TooLarge)
    ));
    assert!(matches!(
        store.save("probe", "a\0b"),
        Err(ScriptStoreError::Nul)
    ));
    assert_eq!(store.load("probe").unwrap().0, "first();");
    assert_eq!(files(&store), ["s-probe.js"]);
    // The largest script is fine.
    let max = "y".repeat(MAX_SCRIPT_BYTES);
    store.save("big", &max).unwrap();
    assert_eq!(store.load("big").unwrap().0.len(), MAX_SCRIPT_BYTES);
    // A save goes through a new file and a rename: a reader that opened the
    // old file still reads the old text whole.
    let mut old = std::fs::File::open(store.dir().join("s-probe.js")).unwrap();
    store.save("probe", "second();").unwrap();
    let mut seen = String::new();
    std::io::Read::read_to_string(&mut old, &mut seen).unwrap();
    assert_eq!(seen, "first();");
    assert_eq!(store.load("probe").unwrap().0, "second();");
    // Never through a link: a link under a script's name is replaced, its
    // target left as it was.
    #[cfg(unix)]
    {
        let outside = dir.path().join("outside.js");
        std::fs::write(&outside, "theirs").unwrap();
        std::os::unix::fs::symlink(&outside, store.dir().join("s-linked.js")).unwrap();
        // A link isn't read as a script either.
        assert!(store.load("linked").is_err());
        store.save("linked", "ours();").unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "theirs");
        let meta = std::fs::symlink_metadata(store.dir().join("s-linked.js")).unwrap();
        assert!(meta.is_file() && !meta.file_type().is_symlink());
        assert_eq!(mode(&store.dir().join("s-linked.js")), 0o600);
    }
    let _ = dir;
    // Nothing temporary is left.
    assert!(
        files(&store).iter().all(|f| f.starts_with("s-")),
        "{:?}",
        files(&store)
    );
}

#[test]
fn name_rules_refuse_traversal_and_reserved() {
    let (dir, store) = store();
    let long = "x".repeat(49);
    for bad in [
        "",
        "../x",
        "..",
        "a/b",
        "a\\b",
        "/etc/passwd",
        "a.js",
        "A",
        "a b",
        "a\0",
        "a\u{202e}",
        long.as_str(),
        // Reserved: only hyphens.
        "-",
        "--",
    ] {
        assert!(
            matches!(store.save(bad, "1;"), Err(ScriptStoreError::BadName)),
            "{bad:?}"
        );
        assert!(
            matches!(store.load(bad), Err(ScriptStoreError::BadName)),
            "{bad:?}"
        );
        assert!(matches!(store.delete(bad), Err(ScriptStoreError::BadName)));
        assert!(matches!(
            store.rename(bad, "ok"),
            Err(ScriptStoreError::BadName)
        ));
        assert!(matches!(store.path_of(bad), Err(ScriptStoreError::BadName)));
    }
    store.save("ok", "1;").unwrap();
    assert!(matches!(
        store.rename("ok", "../evil"),
        Err(ScriptStoreError::BadName)
    ));
    // Nothing was written outside the folder.
    let mut outside: Vec<String> = std::fs::read_dir(dir.path().join("data"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    outside.sort();
    assert_eq!(outside, ["scripts"]);
    assert_eq!(files(&store), ["s-ok.js"]);
    for good in ["a", "0", "my-script-2", "a-", &"x".repeat(48)] {
        assert!(valid_store_name(good), "{good:?}");
    }
}

#[test]
fn create_picks_a_free_name() {
    let (_dir, store) = store();
    assert_eq!(store.create("Probe", "1;").unwrap().name, "probe");
    assert_eq!(store.create("Probe", "2;").unwrap().name, "probe-2");
    assert_eq!(store.create("probe", "3;").unwrap().name, "probe-3");
    // The first one is untouched.
    assert_eq!(store.load("probe").unwrap().0, "1;");
    assert_eq!(store.load("probe-2").unwrap().0, "2;");
    // Hints are made into names: lower case, other characters as one
    // hyphen, no hyphen at either end, cut to leave room for a number.
    assert_eq!(
        store.create("My Hook: ok.Http!", "1;").unwrap().name,
        "my-hook-ok-http"
    );
    assert_eq!(store.create("../../etc", "1;").unwrap().name, "etc");
    assert_eq!(store.create("", "1;").unwrap().name, "script");
    assert_eq!(store.create("ÅÄÖ", "1;").unwrap().name, "script-2");
    let long = store.create(&"a".repeat(100), "1;").unwrap().name;
    assert!(long.len() <= 44 && long.chars().all(|c| c == 'a'), "{long}");
    let again = store.create(&"a".repeat(100), "1;").unwrap().name;
    assert_eq!(again, format!("{long}-2"));
    assert!(valid_store_name(&again));
    // The text rules hold for a new script too.
    assert!(matches!(
        store.create("x", "a\0"),
        Err(ScriptStoreError::Nul)
    ));
    assert!(matches!(
        store.create("x", &"x".repeat(MAX_SCRIPT_BYTES + 1)),
        Err(ScriptStoreError::TooLarge)
    ));
    assert!(matches!(store.load("x"), Err(ScriptStoreError::NotFound)));
}

#[test]
fn two_hundred_and_first_script_refused() {
    let (_dir, store) = store();
    assert_eq!(MAX_SCRIPTS, 200);
    for n in 0..MAX_SCRIPTS {
        store.save(&format!("s{n}"), "1;").unwrap();
    }
    assert!(matches!(
        store.save("one-more", "1;"),
        Err(ScriptStoreError::Full)
    ));
    assert!(matches!(
        store.create("one-more", "1;"),
        Err(ScriptStoreError::Full)
    ));
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("x.js");
    std::fs::write(&src, "1;").unwrap();
    assert!(matches!(store.import(&src), Err(ScriptStoreError::Full)));
    assert_eq!(store.list().unwrap().len(), MAX_SCRIPTS);
    // An existing script can still be saved, and renamed.
    store.save("s0", "2;").unwrap();
    store.rename("s1", "renamed").unwrap();
    // One deleted: room for one more.
    store.delete("s2").unwrap();
    store.save("one-more", "1;").unwrap();
    assert_eq!(store.list().unwrap().len(), MAX_SCRIPTS);
}

#[test]
fn import_copies_and_never_runs_from_source_path() {
    let (_dir, store) = store();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("My Unpin.js");
    std::fs::write(&src, "console.log('imported');\n").unwrap();
    let info = store.import(&src).unwrap();
    assert_eq!(info.name, "my-unpin");
    // A copy: changing or removing the source changes nothing.
    std::fs::write(&src, "changed();").unwrap();
    assert_eq!(
        store.load("my-unpin").unwrap().0,
        "console.log('imported');\n"
    );
    std::fs::remove_file(&src).unwrap();
    let (text, again) = store.load("my-unpin").unwrap();
    assert_eq!(text, "console.log('imported');\n");
    assert_eq!(again.sha256, info.sha256);
    // The copy is ours, owner-only, in the store.
    assert_eq!(files(&store), ["s-my-unpin.js"]);
    #[cfg(unix)]
    assert_eq!(mode(&store.dir().join("s-my-unpin.js")), 0o600);
    // A second import of the same name gets a free one.
    let src2 = tmp.path().join("my-unpin.js");
    std::fs::write(&src2, "2;").unwrap();
    assert_eq!(store.import(&src2).unwrap().name, "my-unpin-2");
}

#[test]
fn import_refuses_link_fifo_oversize_and_non_utf8() {
    let (_dir, store) = store();
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real.js");
    std::fs::write(&real, "1;").unwrap();
    #[cfg(unix)]
    {
        let link = tmp.path().join("link.js");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            store.import(&link),
            Err(ScriptStoreError::NotPlain)
        ));
        // A FIFO is refused without blocking.
        let fifo = tmp.path().join("fifo.js");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            store.import(&fifo),
            Err(ScriptStoreError::NotPlain)
        ));
    }
    // A folder.
    assert!(matches!(
        store.import(tmp.path()),
        Err(ScriptStoreError::NotPlain)
    ));
    let big = tmp.path().join("big.js");
    std::fs::write(&big, vec![b'x'; MAX_SCRIPT_BYTES + 1]).unwrap();
    assert!(matches!(
        store.import(&big),
        Err(ScriptStoreError::TooLarge)
    ));
    let latin1 = tmp.path().join("latin1.js");
    std::fs::write(&latin1, b"// caf\xe9\n").unwrap();
    assert!(matches!(
        store.import(&latin1),
        Err(ScriptStoreError::NotUtf8)
    ));
    let nul = tmp.path().join("nul.js");
    std::fs::write(&nul, b"1;\0").unwrap();
    assert!(matches!(store.import(&nul), Err(ScriptStoreError::Nul)));
    assert!(matches!(
        store.import(&tmp.path().join("missing.js")),
        Err(ScriptStoreError::NotFound)
    ));
    // Nothing was added.
    assert!(store.list().unwrap().is_empty());
    // The largest file is fine.
    let max = tmp.path().join("max.js");
    std::fs::write(&max, vec![b'y'; MAX_SCRIPT_BYTES]).unwrap();
    assert_eq!(store.import(&max).unwrap().bytes, MAX_SCRIPT_BYTES as u64);
}

#[test]
fn delete_and_rename() {
    let (dir, store) = store();
    store.save("one", "1;").unwrap();
    store.save("two", "2;").unwrap();
    store.rename("one", "first").unwrap();
    assert_eq!(store.load("first").unwrap().0, "1;");
    assert!(matches!(store.load("one"), Err(ScriptStoreError::NotFound)));
    // Never over another script.
    assert!(matches!(
        store.rename("first", "two"),
        Err(ScriptStoreError::Exists)
    ));
    assert_eq!(store.load("two").unwrap().0, "2;");
    assert_eq!(store.load("first").unwrap().0, "1;");
    // Renaming to itself changes nothing; a missing one is NotFound.
    store.rename("first", "first").unwrap();
    assert!(matches!(
        store.rename("gone", "other"),
        Err(ScriptStoreError::NotFound)
    ));
    store.delete("first").unwrap();
    assert!(matches!(
        store.delete("first"),
        Err(ScriptStoreError::NotFound)
    ));
    assert_eq!(files(&store), ["s-two.js"]);
    // A link under a script's name is removed, never its target.
    #[cfg(unix)]
    {
        let outside = dir.path().join("outside.js");
        std::fs::write(&outside, "theirs").unwrap();
        std::os::unix::fs::symlink(&outside, store.dir().join("s-linked.js")).unwrap();
        assert!(matches!(
            store.rename("linked", "mine"),
            Err(ScriptStoreError::NotPlain)
        ));
        store.delete("linked").unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "theirs");
    }
    assert_eq!(files(&store), ["s-two.js"]);
    // The path Reveal shows is the script's file in the store.
    assert_eq!(store.path_of("two").unwrap(), store.dir().join("s-two.js"));
    assert!(matches!(
        store.path_of("gone"),
        Err(ScriptStoreError::NotFound)
    ));
}

/// A requested Rename answers its request with the script's facts under
/// the new name (the pane follows the rename only on that answer), and a
/// refusal answers it with the store's reason; the list follows a rename.
#[test]
fn a_requested_rename_answers_with_the_new_name_or_why_not() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = aemu_platform::AppPaths::from_root(tmp.path().join("data"));
    let (core, events) = crate::test_core(paths);
    let store = ScriptStore::new(core.paths.scripts.clone());
    store.save("probe", "x();").unwrap();
    store.save("taken", "y();").unwrap();
    let ok = run(
        &core,
        &store,
        ScriptCommand::Rename {
            from: "probe".into(),
            to: "probe-2".into(),
        },
    )
    .unwrap()
    .expect("the renamed script's facts");
    assert_eq!(ok.name, "probe-2");
    assert_eq!(ok.sha256, crate::sha256_hex(b"x();"));
    let listed = events.try_iter().any(|e| {
        matches!(&e, Event::Scripts(l) if l.iter().any(|s| s.name == "probe-2")
            && !l.iter().any(|s| s.name == "probe"))
    });
    assert!(listed, "the list follows the rename");
    let e = run(
        &core,
        &store,
        ScriptCommand::Rename {
            from: "probe-2".into(),
            to: "taken".into(),
        },
    )
    .unwrap_err();
    assert_eq!(e.title, "Couldn't rename the script");
    assert_eq!(e.next_step, "A script with that name exists already.");
}

/// Fix round 1, m-1: a rename is said to every window
/// (`Event::ScriptRenamed`), so each follows it, not only the one that
/// asked.
#[test]
fn a_rename_is_broadcast_to_every_window() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = aemu_platform::AppPaths::from_root(tmp.path().join("data"));
    let (core, events) = crate::test_core(paths);
    let store = ScriptStore::new(core.paths.scripts.clone());
    store.save("probe", "x();").unwrap();
    run(
        &core,
        &store,
        ScriptCommand::Rename {
            from: "probe".into(),
            to: "probe-2".into(),
        },
    )
    .unwrap();
    let seen: Vec<Event> = events.try_iter().collect();
    assert!(
        seen.iter()
            .any(|e| matches!(e, Event::ScriptRenamed { from, to }
            if from == "probe" && to == "probe-2")),
        "{seen:?}"
    );
}

/// Fix round 1, m-2: a rename that worked but whose script can't be read
/// back still answers its request (an `Err` with the reason), after the
/// broadcast, so the asking window never waits forever.
#[test]
fn a_rename_whose_read_back_fails_still_answers() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = aemu_platform::AppPaths::from_root(tmp.path().join("data"));
    let (core, events) = crate::test_core(paths);
    let store = ScriptStore::new(core.paths.scripts.clone());
    store.save("probe", "x();").unwrap();
    // Too large to load (written past the store, as a stand-in for a file
    // changed meanwhile): the rename works, the read back doesn't.
    let big = "x".repeat(MAX_SCRIPT_BYTES + 1);
    std::fs::write(store.dir().join("s-probe.js"), big).unwrap();
    let e = run(
        &core,
        &store,
        ScriptCommand::Rename {
            from: "probe".into(),
            to: "probe-2".into(),
        },
    )
    .expect_err("answered with why");
    assert_eq!(e.title, "Renamed the script, but couldn't read it back");
    assert!(store.dir().join("s-probe-2.js").exists());
    assert!(
        events
            .try_iter()
            .any(|e| matches!(e, Event::ScriptRenamed { .. })),
        "the windows still follow"
    );
}
