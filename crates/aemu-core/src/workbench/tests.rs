//! Workbench sessions: open, tree, hex pages, entries and search.
#![allow(clippy::indexing_slicing)]

use super::hex::{SEARCH_CHUNK, inflate_entry, search_reader};
use super::*;
use crate::Event;
use crate::hexdata::MAX_HEX_HITS;
use crate::state::SharedCore;
use crate::tools::HEX_PAGE;
use aemu_platform::AppPaths;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

const STORED: CompressionMethod = CompressionMethod::Stored;
const DEFLATED: CompressionMethod = CompressionMethod::Deflated;

struct Env {
    dir: tempfile::TempDir,
    core: SharedCore,
    rx: Receiver<Event>,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    paths.ensure_dirs().unwrap();
    let (core, rx) = crate::test_core(paths);
    Env { dir, core, rx }
}

fn zip_bytes(files: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data, method) in files {
        let opts = SimpleFileOptions::default()
            .compression_method(*method)
            .large_file(false);
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Sets every central directory record's stated uncompressed size.
fn state_size(zip: &mut [u8], size: u32) {
    let e = zip.len() - 22;
    let cd_size = u32::from_le_bytes(zip[e + 12..e + 16].try_into().unwrap()) as usize;
    let off = u32::from_le_bytes(zip[e + 16..e + 20].try_into().unwrap()) as usize;
    let mut p = off;
    while p < off + cd_size {
        let name = u16::from_le_bytes([zip[p + 28], zip[p + 29]]) as usize;
        let extra = u16::from_le_bytes([zip[p + 30], zip[p + 31]]) as usize;
        let comment = u16::from_le_bytes([zip[p + 32], zip[p + 33]]) as usize;
        zip[p + 24..p + 28].copy_from_slice(&size.to_le_bytes());
        p += 46 + name + extra + comment;
    }
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// The next workbench update for `request`, within 20 s.
fn next_for(rx: &Receiver<Event>, request: u64) -> (WorkbenchId, WorkbenchUpdate) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Workbench {
                id,
                request: r,
                update,
            }) if r == request => return (id, update),
            Ok(_) => {}
            Err(e) => panic!("no workbench update for request {request}: {e}"),
        }
    }
}

/// The first update for `request` that isn't `Progress`.
fn answer(rx: &Receiver<Event>, request: u64) -> (WorkbenchId, WorkbenchUpdate) {
    loop {
        match next_for(rx, request) {
            (_, WorkbenchUpdate::Progress(_)) => {}
            other => return other,
        }
    }
}

async fn open_file(env: &Env, path: &Path, request: u64) -> (WorkbenchId, WorkbenchUpdate) {
    run(
        &env.core,
        WorkbenchCommand::Open {
            source: WorkbenchSource::File(path.to_path_buf()),
            request,
        },
    )
    .await;
    answer(&env.rx, request)
}

async fn opened(env: &Env, bytes: &[u8], request: u64) -> (WorkbenchId, String) {
    let path = write_file(env.dir.path(), &format!("in-{request}.apk"), bytes);
    let (id, update) = open_file(env, &path, request).await;
    match update {
        WorkbenchUpdate::Opened { apks, .. } => (id, apks[0].clone()),
        other => panic!("not opened: {other:?}"),
    }
}

fn session_dirs(env: &Env) -> Vec<PathBuf> {
    let tmp = env.core.paths.root.join("tmp");
    let Ok(rd) = std::fs::read_dir(tmp) else {
        return Vec::new();
    };
    rd.flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("apk-"))
        })
        .collect()
}

async fn page(
    env: &Env,
    id: WorkbenchId,
    file: HexFile,
    page: u64,
    request: u64,
) -> WorkbenchUpdate {
    run(
        &env.core,
        WorkbenchCommand::HexPage {
            id,
            file,
            page,
            request,
        },
    )
    .await;
    answer(&env.rx, request).1
}

async fn hex_open(env: &Env, id: WorkbenchId, entry: &str, request: u64) -> WorkbenchUpdate {
    run(
        &env.core,
        WorkbenchCommand::HexOpen {
            id,
            entry: entry.to_string(),
            request,
        },
    )
    .await;
    answer(&env.rx, request).1
}

/// Every hit of a search, and its final `more`.
async fn search(
    env: &Env,
    id: WorkbenchId,
    file: HexFile,
    needle: HexNeedle,
    request: u64,
) -> (Vec<u64>, bool) {
    run(
        &env.core,
        WorkbenchCommand::HexSearch {
            id,
            file,
            needle,
            from: 0,
            request,
        },
    )
    .await;
    let mut all = Vec::new();
    loop {
        match next_for(&env.rx, request).1 {
            WorkbenchUpdate::SearchHits { hits, done, more } => {
                all.extend(hits);
                if done {
                    return (all, more);
                }
            }
            WorkbenchUpdate::Progress(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn failed_title(u: WorkbenchUpdate) -> String {
    match u {
        WorkbenchUpdate::Failed(e) => e.title,
        other => panic!("not failed: {other:?}"),
    }
}

// ---- session lifecycle ----

#[tokio::test]
async fn open_pulls_once_and_lists_entries() {
    let env = env();
    let base = zip_bytes(&[
        ("AndroidManifest.xml", b"m", STORED),
        ("classes.dex", b"dex\n035\0rest", STORED),
    ]);
    let split = zip_bytes(&[("lib/arm64-v8a/libx.so", b"elf", DEFLATED)]);
    let fake = env.dir.path().join("fake");
    std::fs::create_dir(&fake).unwrap();
    let base_p = write_file(&fake, "base.bin", &base);
    let split_p = write_file(&fake, "split.bin", &split);
    let (bin, log) = aemu_testkit::scripts::scripted_adb(
        &fake,
        &[
            aemu_testkit::scripts::AdbRule::ok(
                "*\"'pm' 'path' 'com.example'\"*",
                "package:/data/app/x/base.apk\npackage:/data/app/x/split_a.apk\n",
            ),
            aemu_testkit::scripts::AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(
                &format!(
                    "f=; for a; do case \"$a\" in */base.apk) f='{}';; */split_a.apk) f='{}';; esac; done; cat \"$f\"; printf %s \"$a\"",
                    base_p.display(),
                    split_p.display()
                ),
            ),
        ],
    );
    let t = crate::tools::Target {
        adb: aemu_adb::Adb::new(bin, 5137, vec![]),
        serial: "emulator-5554".into(),
        kind: aemu_avd::DeviceKind::Research,
        root: true,
        generation: 0,
        progress: Default::default(),
    };
    open_app_with(&env.core, &t, "com.example", 7).await;
    let (id, update) = answer(&env.rx, 7);
    let WorkbenchUpdate::Opened {
        title,
        apks,
        entries,
        dex_magic,
        left_out,
    } = update
    else {
        panic!("not opened: {update:?}");
    };
    assert_eq!(left_out, 0);
    assert!(title.contains("com.example"), "{title}");
    assert_eq!(
        apks,
        vec!["base.apk".to_string(), "split_a.apk".to_string()]
    );
    assert_eq!(entries, 3);
    assert!(dex_magic.is_empty(), "classes.dex isn't a hidden DEX");
    // One pull per APK.
    let argv = std::fs::read_to_string(&log).unwrap();
    assert_eq!(argv.matches("cat --").count(), 2, "{argv}");
    // The session folder holds the copies under our names only.
    let dirs = session_dirs(&env);
    assert_eq!(dirs.len(), 1);
    assert!(dirs[0].join("apk").join("0.apk").is_file());
    assert!(dirs[0].join("apk").join("1.apk").is_file());
    run(
        &env.core,
        WorkbenchCommand::Tree {
            id,
            from: 0,
            n: 10,
            request: 8,
        },
    )
    .await;
    let WorkbenchUpdate::Tree(rows) = answer(&env.rx, 8).1 else {
        panic!("no tree");
    };
    let got: Vec<(&str, &str, bool)> = rows
        .iter()
        .map(|r| (r.apk.as_str(), r.name.as_str(), r.dex))
        .collect();
    assert_eq!(
        got,
        [
            ("base.apk", "AndroidManifest.xml", false),
            ("base.apk", "classes.dex", true),
            ("split_a.apk", "lib/arm64-v8a/libx.so", false)
        ]
    );
    assert_eq!(rows[1].size, 12);
}

#[tokio::test]
async fn file_source_is_copied_not_read_in_place() {
    let env = env();
    let bytes = zip_bytes(&[("a.txt", b"original", STORED)]);
    let path = write_file(env.dir.path(), "mine.apk", &bytes);
    let (id, update) = open_file(&env, &path, 1).await;
    let WorkbenchUpdate::Opened { title, apks, .. } = update else {
        panic!("not opened");
    };
    assert_eq!(title, "mine.apk");
    assert_eq!(apks, vec!["mine.apk".to_string()]);
    // The original changes; the session still shows its copy.
    std::fs::write(&path, b"changed").unwrap();
    let WorkbenchUpdate::Page {
        bytes: got, total, ..
    } = page(&env, id, HexFile::Apk("mine.apk".into()), 0, 2).await
    else {
        panic!("no page");
    };
    assert_eq!(got, bytes);
    assert_eq!(total, bytes.len() as u64);
    let dirs = session_dirs(&env);
    assert_eq!(dirs.len(), 1);
    let copy = dirs[0].join("apk").join("0.apk");
    assert_eq!(std::fs::read(&copy).unwrap(), bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dirs[0]), 0o700);
        assert_eq!(mode(&copy), 0o600);
    }
    // Not a file, or not an APK: refused, nothing left behind.
    let (_, u) = open_file(&env, env.dir.path(), 3).await;
    assert!(matches!(u, WorkbenchUpdate::Failed(_)));
    let junk = write_file(env.dir.path(), "junk.apk", b"not a zip");
    let (_, u) = open_file(&env, &junk, 4).await;
    assert!(matches!(u, WorkbenchUpdate::Failed(_)));
    assert_eq!(session_dirs(&env).len(), 1);
}

#[tokio::test]
async fn fifth_workbench_refused() {
    let env = env();
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    let mut ids = Vec::new();
    for r in 0..MAX_WORKBENCHES as u64 {
        ids.push(opened(&env, &bytes, r).await.0);
    }
    let path = write_file(env.dir.path(), "fifth.apk", &bytes);
    let (_, u) = open_file(&env, &path, 50).await;
    assert_eq!(failed_title(u), "Close a workbench window first");
    assert_eq!(session_dirs(&env).len(), MAX_WORKBENCHES);
    run(&env.core, WorkbenchCommand::Close(ids[0])).await;
    let (_, u) = open_file(&env, &path, 51).await;
    assert!(matches!(u, WorkbenchUpdate::Opened { .. }), "{u:?}");
}

#[tokio::test]
async fn close_removes_folder() {
    let env = env();
    let bytes = zip_bytes(&[("a", &[5u8; 9000], DEFLATED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let key = entry_key(&label, "a");
    assert!(matches!(
        hex_open(&env, id, &key, 2).await,
        WorkbenchUpdate::EntryReady { .. }
    ));
    let dirs = session_dirs(&env);
    assert_eq!(dirs.len(), 1);
    run(&env.core, WorkbenchCommand::Close(id)).await;
    assert!(!dirs[0].exists());
    // The id answers no more.
    let u = page(&env, id, HexFile::Apk(label), 0, 3).await;
    assert!(matches!(u, WorkbenchUpdate::Failed(_)));
}

#[tokio::test]
async fn quit_removes_all_folders() {
    let env = env();
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    opened(&env, &bytes, 1).await;
    opened(&env, &bytes, 2).await;
    assert_eq!(session_dirs(&env).len(), 2);
    quit(&env.core).await;
    assert!(session_dirs(&env).is_empty());
    // After quit nothing opens.
    let path = write_file(env.dir.path(), "late.apk", &bytes);
    let (_, u) = open_file(&env, &path, 3).await;
    assert!(matches!(u, WorkbenchUpdate::Failed(_)));
    assert!(session_dirs(&env).is_empty());
}

#[tokio::test]
async fn sweep_removes_stale_session_folders() {
    let env = env();
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    opened(&env, &bytes, 1).await;
    let dirs = session_dirs(&env);
    assert_eq!(dirs.len(), 1);
    let tmp = env.core.paths.root.join("tmp");
    // A fresh one stays (this run's), a day-old one goes.
    crate::sweep::sweep_stale_at(
        &tmp,
        &crate::sweep::swept_prefixes(),
        crate::tools::STALE_DB_AGE,
        SystemTime::now(),
    );
    assert!(dirs[0].exists());
    crate::sweep::sweep_stale_at(
        &tmp,
        &crate::sweep::swept_prefixes(),
        crate::tools::STALE_DB_AGE,
        SystemTime::now() + Duration::from_secs(25 * 3600),
    );
    assert!(!dirs[0].exists());
}

// ---- paging ----

#[tokio::test]
async fn tree_pages_of_50000_entries() {
    let env = env();
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..50_000 {
        w.start_file(
            format!("res/f{i}"),
            SimpleFileOptions::default().compression_method(STORED),
        )
        .unwrap();
    }
    let bytes = w.finish().unwrap().into_inner();
    let path = write_file(env.dir.path(), "many.apk", &bytes);
    let (id, u) = open_file(&env, &path, 1).await;
    let WorkbenchUpdate::Opened { entries, .. } = u else {
        panic!("{u:?}");
    };
    assert_eq!(entries, 50_000);
    let mut from = 0usize;
    let mut seen = 0usize;
    let mut request = 10;
    loop {
        run(
            &env.core,
            WorkbenchCommand::Tree {
                id,
                from,
                n: 50_000,
                request,
            },
        )
        .await;
        let WorkbenchUpdate::Tree(rows) = answer(&env.rx, request).1 else {
            panic!("no tree");
        };
        assert!(rows.len() <= MAX_TREE_ROWS);
        if rows.is_empty() {
            break;
        }
        assert_eq!(rows[0].name, format!("res/f{from}"));
        seen += rows.len();
        from += rows.len();
        request += 1;
    }
    assert_eq!(seen, 50_000);
    // The last few.
    run(
        &env.core,
        WorkbenchCommand::Tree {
            id,
            from: 49_990,
            n: 100,
            request: 999,
        },
    )
    .await;
    let WorkbenchUpdate::Tree(rows) = answer(&env.rx, 999).1 else {
        panic!("no tree");
    };
    assert_eq!(rows.len(), 10);
}

#[tokio::test]
async fn apk_raw_page_reads_64_kib() {
    let env = env();
    let data = noise(200_000);
    let bytes = zip_bytes(&[("blob", &data, STORED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let u = page(&env, id, HexFile::Apk(label.clone()), 1, 2).await;
    let WorkbenchUpdate::Page {
        file,
        page: p,
        bytes: got,
        total,
    } = u
    else {
        panic!("{u:?}");
    };
    assert_eq!(file, HexFile::Apk(label));
    assert_eq!(p, 1);
    assert_eq!(total, bytes.len() as u64);
    assert_eq!(got.len() as u64, HEX_PAGE);
    assert_eq!(got, &bytes[HEX_PAGE as usize..2 * HEX_PAGE as usize]);
}

#[tokio::test]
async fn last_page_short() {
    let env = env();
    let data = noise(100_000);
    let bytes = zip_bytes(&[("blob", &data, STORED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let last = (bytes.len() as u64 - 1) / HEX_PAGE;
    let u = page(&env, id, HexFile::Apk(label.clone()), last, 2).await;
    let WorkbenchUpdate::Page { bytes: got, .. } = u else {
        panic!("{u:?}");
    };
    assert_eq!(got, &bytes[(last * HEX_PAGE) as usize..]);
    assert!((got.len() as u64) < HEX_PAGE);
    // Past the end, an unknown APK, or a huge page: failed, never empty.
    for (n, file, p) in [
        (3, HexFile::Apk(label.clone()), last + 1),
        (4, HexFile::Apk("other.apk".into()), 0),
        (5, HexFile::Apk(label.clone()), u64::MAX),
        (6, HexFile::Device { path: "/x".into() }, 0),
    ] {
        assert!(
            matches!(page(&env, id, file, p, n).await, WorkbenchUpdate::Failed(_)),
            "{n}"
        );
    }
    // The page reader itself: a file that ends early is a failed page.
    let f = write_file(env.dir.path(), "short.bin", &[1u8; 10]);
    assert_eq!(hex::read_page(&f, 0).unwrap(), (vec![1u8; 10], 10));
    assert!(hex::read_page(&f, 1).is_err());
    let empty = write_file(env.dir.path(), "empty.bin", b"");
    assert_eq!(hex::read_page(&empty, 0).unwrap(), (Vec::new(), 0));
}

// ---- entries ----

#[tokio::test]
async fn entry_inflated_once_then_paged() {
    let env = env();
    let data = noise(150_000);
    let bytes = zip_bytes(&[("x", b"x", STORED), ("assets/big.bin", &data, DEFLATED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let key = entry_key(&label, "assets/big.bin");
    let u = hex_open(&env, id, &key, 2).await;
    let WorkbenchUpdate::EntryReady { file, size } = u else {
        panic!("{u:?}");
    };
    assert_eq!(file, HexFile::Entry(key.clone()));
    assert_eq!(size, data.len() as u64);
    let dir = &session_dirs(&env)[0];
    let inflated = dir.join("entries").join("e-1.bin");
    assert_eq!(std::fs::read(&inflated).unwrap(), data);
    // Mark the inflated copy: a second open must not write it again.
    let mut marked = data.clone();
    marked[0] ^= 0xff;
    std::fs::write(&inflated, &marked).unwrap();
    let u = hex_open(&env, id, &key, 3).await;
    assert!(matches!(u, WorkbenchUpdate::EntryReady { size, .. } if size == data.len() as u64));
    let u = page(&env, id, HexFile::Entry(key.clone()), 0, 4).await;
    let WorkbenchUpdate::Page {
        bytes: got, total, ..
    } = u
    else {
        panic!("{u:?}");
    };
    assert_eq!(total, data.len() as u64);
    assert_eq!(got, &marked[..HEX_PAGE as usize]);
    let u = page(&env, id, HexFile::Entry(key.clone()), 2, 5).await;
    let WorkbenchUpdate::Page { bytes: got, .. } = u else {
        panic!("{u:?}");
    };
    assert_eq!(got, &marked[2 * HEX_PAGE as usize..]);
    // An entry not opened yet, or not there, isn't paged.
    let other = entry_key(&label, "x");
    assert!(matches!(
        page(&env, id, HexFile::Entry(other), 0, 6).await,
        WorkbenchUpdate::Failed(_)
    ));
    assert!(matches!(
        hex_open(&env, id, &entry_key(&label, "nope"), 7).await,
        WorkbenchUpdate::Failed(_)
    ));
}

#[test]
fn low_disk_refuses_inflate() {
    let dir = tempfile::tempdir().unwrap();
    let data = noise(300_000);
    let bytes = zip_bytes(&[("big", &data, DEFLATED)]);
    let apk = write_file(dir.path(), "a.apk", &bytes);
    let entries = dir.path().join("entries");
    std::fs::create_dir(&entries).unwrap();
    let dest = entries.join("e-0.bin");
    let never = AtomicBool::new(false);
    // Too little room before: nothing is written.
    let none = |_: &Path| Ok(aemu_platform::MIN_FREE_DISK);
    let e = inflate_entry(&apk, 0, &dest, &none, 64 << 20, &never).unwrap_err();
    assert!(e.title.contains("disk"), "{}", e.title);
    assert!(!dest.exists());
    // The room runs out while it is written: stopped, the file removed.
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let shrinking = |_: &Path| {
        let n = calls.fetch_add(1, Ordering::SeqCst);
        Ok(if n == 0 { u64::MAX } else { 0 })
    };
    let e = inflate_entry(&apk, 0, &dest, &shrinking, 64 << 10, &never).unwrap_err();
    assert!(e.title.contains("disk"), "{}", e.title);
    assert!(calls.load(Ordering::SeqCst) >= 2);
    assert!(!dest.exists());
    // Unreadable free space: refused too.
    let unknown = |_: &Path| Err(std::io::Error::other("no"));
    assert!(inflate_entry(&apk, 0, &dest, &unknown, 64 << 20, &never).is_err());
    assert!(!dest.exists());
    // Room enough: written.
    let plenty = |_: &Path| Ok(u64::MAX);
    assert_eq!(
        inflate_entry(&apk, 0, &dest, &plenty, 64 << 10, &never).unwrap(),
        data.len() as u64
    );
    assert_eq!(std::fs::read(&dest).unwrap(), data);
}

#[tokio::test]
async fn entry_over_1_gib_refused() {
    let env = env();
    let mut bytes = zip_bytes(&[("huge", &[0u8; 1000], DEFLATED)]);
    state_size(&mut bytes, (MAX_HEX_ENTRY + 1) as u32);
    let (id, label) = opened(&env, &bytes, 1).await;
    let u = hex_open(&env, id, &entry_key(&label, "huge"), 2).await;
    assert_eq!(failed_title(u), "The entry is larger than 1 GiB");
    let dir = &session_dirs(&env)[0];
    assert!(!dir.join("entries").join("e-0.bin").exists());
}

#[tokio::test]
async fn bomb_entry_stops_at_cap() {
    let env = env();
    // 8 MiB of zeros that says it is 1000 bytes.
    let mut bytes = zip_bytes(&[("bomb", &vec![0u8; 8 << 20], DEFLATED)]);
    state_size(&mut bytes, 1000);
    let (id, label) = opened(&env, &bytes, 1).await;
    let u = hex_open(&env, id, &entry_key(&label, "bomb"), 2).await;
    assert!(matches!(u, WorkbenchUpdate::Failed(_)), "{u:?}");
    let dir = &session_dirs(&env)[0];
    assert!(!dir.join("entries").join("e-0.bin").exists());
    // And through the inflater: no more than the stated size is written.
    let apk = dir.join("apk").join("0.apk");
    let dest = env.dir.path().join("bomb.bin");
    let plenty = |_: &Path| Ok(u64::MAX);
    let never = AtomicBool::new(false);
    assert!(inflate_entry(&apk, 0, &dest, &plenty, 64 << 20, &never).is_err());
    assert!(!dest.exists());
}

// ---- search ----

/// Runs `search_reader` over `bytes` and collects the updates.
fn scan(
    bytes: &[u8],
    from: u64,
    needle: HexNeedle,
    cancel: &AtomicBool,
) -> (Vec<u64>, bool, Vec<WorkbenchUpdate>) {
    let mut ups = Vec::new();
    let mut reader = Cursor::new(bytes.to_vec());
    reader.set_position(from);
    search_reader(reader, from, &needle, cancel, HEX_SEARCH_LIMIT, &mut |u| {
        ups.push(u)
    });
    let mut hits = Vec::new();
    let mut more = false;
    let mut done = 0;
    for u in &ups {
        if let WorkbenchUpdate::SearchHits {
            hits: h,
            done: d,
            more: m,
        } = u
        {
            hits.extend_from_slice(h);
            if *d {
                done += 1;
                more = *m;
            }
        }
    }
    assert_eq!(done, 1, "exactly one final update");
    (hits, more, ups)
}

#[tokio::test]
async fn byte_search_with_wildcards() {
    let env = env();
    let mut data = noise(300_000);
    for at in [1000usize, 150_000, 299_000] {
        data[at..at + 4].copy_from_slice(&[0xde, at as u8, 0xbe, 0xef]);
    }
    let bytes = zip_bytes(&[("blob", &data, STORED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let needle = HexNeedle::Bytes(vec![Some(0xde), None, Some(0xbe), Some(0xef)]);
    let (hits, more) = search(&env, id, HexFile::Apk(label), needle.clone(), 2).await;
    let (expected, _) = crate::hexdata::find_in(&bytes, &needle, MAX_HEX_HITS);
    assert_eq!(hits, expected);
    assert!(hits.len() >= 3);
    assert!(!more);
    // From an offset: only hits at or after it.
    let never = AtomicBool::new(false);
    let (later, _, _) = scan(&bytes, 200_000, needle, &never);
    assert_eq!(
        later,
        expected
            .into_iter()
            .filter(|h| *h >= 200_000)
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn utf8_and_utf16le_search() {
    let env = env();
    let mut data = b"xx secret yy ".to_vec();
    data.extend("s\0e\0c\0r\0e\0t\0".as_bytes());
    let bytes = zip_bytes(&[("x", b"x", STORED), ("t", &data, DEFLATED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let key = entry_key(&label, "t");
    assert!(matches!(
        hex_open(&env, id, &key, 2).await,
        WorkbenchUpdate::EntryReady { .. }
    ));
    let (h8, _) = search(
        &env,
        id,
        HexFile::Entry(key.clone()),
        HexNeedle::Utf8("secret".into()),
        3,
    )
    .await;
    assert_eq!(h8, vec![3]);
    let (h16, _) = search(
        &env,
        id,
        HexFile::Entry(key.clone()),
        HexNeedle::Utf16le("secret".into()),
        4,
    )
    .await;
    assert_eq!(h16, vec![13]);
    // A needle that can't be searched for is refused with a final answer.
    run(
        &env.core,
        WorkbenchCommand::HexSearch {
            id,
            file: HexFile::Entry(key),
            needle: HexNeedle::Utf8(String::new()),
            from: 0,
            request: 5,
        },
    )
    .await;
    assert!(matches!(answer(&env.rx, 5).1, WorkbenchUpdate::Failed(_)));
}

#[test]
fn search_across_chunk_boundary() {
    let chunk = SEARCH_CHUNK as usize;
    let mut data = vec![0u8; chunk * 2 + 10];
    data[chunk - 2..chunk + 2].copy_from_slice(b"ABCD");
    data[2 * chunk - 1..2 * chunk + 3].copy_from_slice(b"ABCD");
    let never = AtomicBool::new(false);
    let (hits, more, _) = scan(&data, 0, HexNeedle::Utf8("ABCD".into()), &never);
    assert_eq!(hits, vec![(chunk - 2) as u64, (2 * chunk - 1) as u64]);
    assert!(!more);
}

/// A reader over generated bytes that remembers the largest read asked of
/// it and how many reads there were.
struct CountingReader {
    left: u64,
    pos: u64,
    largest: usize,
    reads: usize,
}

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        self.largest = self.largest.max(buf.len());
        let n = (buf.len() as u64).min(self.left) as usize;
        for b in &mut buf[..n] {
            *b = (self.pos % 7) as u8;
            self.pos += 1;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

#[test]
fn search_streams_in_chunks_without_loading_file() {
    let total = 40 * SEARCH_CHUNK + 5;
    let mut r = CountingReader {
        left: total,
        pos: 0,
        largest: 0,
        reads: 0,
    };
    let never = AtomicBool::new(false);
    let mut ups = Vec::new();
    search_reader(
        &mut r,
        0,
        &HexNeedle::Bytes(vec![Some(9)]),
        &never,
        HEX_SEARCH_LIMIT,
        &mut |u| ups.push(u),
    );
    assert_eq!(r.left, 0, "read to the end");
    assert!(r.largest as u64 <= SEARCH_CHUNK, "{}", r.largest);
    assert!(r.reads as u64 > total / SEARCH_CHUNK);
    assert!(matches!(
        ups.last(),
        Some(WorkbenchUpdate::SearchHits {
            done: true,
            more: false,
            ..
        })
    ));
}

#[tokio::test]
async fn search_hits_capped_and_cancellable() {
    let never = AtomicBool::new(false);
    let zeros = vec![0u8; MAX_HEX_HITS * 2];
    let (hits, more, _) = scan(&zeros, 0, HexNeedle::Bytes(vec![Some(0)]), &never);
    assert_eq!(hits.len(), MAX_HEX_HITS);
    assert_eq!(hits.last(), Some(&((MAX_HEX_HITS - 1) as u64)));
    assert!(more);
    // Cancelled: one final answer, no hits, and it says there may be more.
    let stop = AtomicBool::new(true);
    let (hits, more, _) = scan(&zeros, 0, HexNeedle::Bytes(vec![Some(0)]), &stop);
    assert!(hits.is_empty());
    assert!(more);
    // Through the core: CancelSearch stops this workbench's search, and a
    // new search stops the one before.
    let env = env();
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    let (id, _) = opened(&env, &bytes, 1).await;
    let (other, _) = opened(&env, &bytes, 2).await;
    let first = begin_search(&session(&env.core, id).unwrap());
    let elsewhere = begin_search(&session(&env.core, other).unwrap());
    let second = begin_search(&session(&env.core, id).unwrap());
    assert!(
        first.load(Ordering::SeqCst),
        "a new search stops the old one"
    );
    assert!(!second.load(Ordering::SeqCst));
    run(&env.core, WorkbenchCommand::CancelSearch(id)).await;
    assert!(second.load(Ordering::SeqCst));
    assert!(
        !elsewhere.load(Ordering::SeqCst),
        "another workbench's search goes on"
    );
}

#[tokio::test]
async fn dex_magic_entry_in_assets_is_badged_and_opens() {
    let env = env();
    let mut hidden = b"dex\n039\0".to_vec();
    hidden.extend_from_slice(&noise(500));
    let bytes = zip_bytes(&[
        (
            "classes.dex",
            b"dex\n035\0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            STORED,
        ),
        ("assets/payload.bin", &hidden, DEFLATED),
        ("assets/other.bin", &noise(500), DEFLATED),
    ]);
    let (id, label) = opened(&env, &bytes, 1).await;
    // The Opened answer names the hidden DEX.
    let path = write_file(env.dir.path(), "again.apk", &bytes);
    let (_, u) = open_file(&env, &path, 2).await;
    let WorkbenchUpdate::Opened { dex_magic, .. } = u else {
        panic!("{u:?}");
    };
    assert_eq!(
        dex_magic,
        vec![entry_key("again.apk", "assets/payload.bin")]
    );
    run(
        &env.core,
        WorkbenchCommand::Tree {
            id,
            from: 0,
            n: 10,
            request: 3,
        },
    )
    .await;
    let WorkbenchUpdate::Tree(rows) = answer(&env.rx, 3).1 else {
        panic!("no tree");
    };
    let badges: Vec<bool> = rows.iter().map(|r| r.dex).collect();
    assert_eq!(badges, vec![true, true, false]);
    let key = entry_key(&label, "assets/payload.bin");
    let u = hex_open(&env, id, &key, 4).await;
    assert!(matches!(u, WorkbenchUpdate::EntryReady { .. }), "{u:?}");
    let WorkbenchUpdate::Page { bytes: got, .. } = page(&env, id, HexFile::Entry(key), 0, 5).await
    else {
        panic!("no page");
    };
    assert!(aemu_apk::has_dex_magic(&got));
}

#[test]
fn debug_shows_lengths_only() {
    let secret = "assets/sk_live_0123456789abcdef"; // secret-scan:allow
    let shown = [
        format!("{:?}", HexFile::Apk(secret.into())),
        format!("{:?}", HexFile::Entry(secret.into())),
        format!(
            "{:?}",
            WorkbenchCommand::HexOpen {
                id: WorkbenchId(1),
                entry: secret.into(),
                request: 2
            }
        ),
        format!(
            "{:?}",
            WorkbenchUpdate::Opened {
                title: secret.into(),
                apks: vec![secret.into()],
                entries: 1,
                dex_magic: vec![secret.into()],
                left_out: 0,
            }
        ),
        format!(
            "{:?}",
            WorkbenchUpdate::Tree(vec![TreeRow {
                apk: secret.into(),
                name: secret.into(),
                key: secret.into(),
                size: 1,
                compressed: 1,
                dex: false,
                odd: false,
            }])
        ),
        format!(
            "{:?}",
            WorkbenchUpdate::Page {
                file: HexFile::Entry(secret.into()),
                page: 0,
                bytes: secret.as_bytes().to_vec(),
                total: 9,
            }
        ),
        format!("{:?}", WorkbenchSource::File(PathBuf::from(secret))),
        format!(
            "{:?}",
            WorkbenchSource::App {
                device: "d".into(),
                package: secret.into()
            }
        ),
    ];
    for s in shown {
        assert!(!s.contains("sk_live"), "{s}");
    }
}

#[test]
fn entry_keys_split_at_the_first_slash() {
    assert_eq!(entry_key("base.apk", "a/b/c"), "base.apk/a/b/c");
    assert_eq!(
        split_entry_key("base.apk/a/b/c"),
        Some(("base.apk", "a/b/c"))
    );
    assert_eq!(split_entry_key("noslash"), None);
}

// ---- fix round 1 ----

/// Replaces every `from` in `zip` with `to` (same length): names are in
/// the local headers and the directory, never in the CRC.
fn patch_all(zip: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let mut i = 0;
    let mut n = 0;
    while i + from.len() <= zip.len() {
        if &zip[i..i + from.len()] == from {
            zip[i..i + from.len()].copy_from_slice(to);
            n += 1;
        }
        i += 1;
    }
    assert!(n >= 2, "patched {n}");
}

async fn tree_rows(env: &Env, id: WorkbenchId, request: u64) -> Vec<TreeRow> {
    run(
        &env.core,
        WorkbenchCommand::Tree {
            id,
            from: 0,
            n: 100,
            request,
        },
    )
    .await;
    match answer(&env.rx, request).1 {
        WorkbenchUpdate::Tree(rows) => rows,
        other => panic!("no tree: {other:?}"),
    }
}

#[tokio::test]
async fn twin_names_that_show_alike_open_their_own_bytes() {
    let env = env();
    let mut bytes = zip_bytes(&[
        ("tA", b"first", STORED),
        ("tB", b"second", STORED),
        ("ok", b"plain", STORED),
    ]);
    // Two raw names that aren't UTF-8 and show as the same text.
    patch_all(&mut bytes, b"tA", &[b't', 0xff]);
    patch_all(&mut bytes, b"tB", &[b't', 0xfe]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let rows = tree_rows(&env, id, 2).await;
    assert_eq!(rows[0].name, rows[1].name, "both show alike");
    assert_ne!(rows[0].key, rows[1].key, "but have their own keys");
    assert_eq!(rows[2].key, entry_key(&label, "ok"));
    let mut request = 10;
    for (row, want) in [(0, &b"first"[..]), (1, b"second"), (2, b"plain")] {
        let key = rows[row].key.clone();
        let u = hex_open(&env, id, &key, request).await;
        assert!(matches!(u, WorkbenchUpdate::EntryReady { .. }), "{u:?}");
        let u = page(&env, id, HexFile::Entry(key), 0, request + 1).await;
        let WorkbenchUpdate::Page { bytes: got, .. } = u else {
            panic!("{u:?}");
        };
        assert_eq!(got, want, "row {row}");
        request += 2;
    }
    // The shown text alone names no entry: it isn't a raw name.
    let shown = entry_key(&label, &rows[0].name);
    assert!(matches!(
        hex_open(&env, id, &shown, 50).await,
        WorkbenchUpdate::Failed(_)
    ));
}

#[test]
fn tree_memory_is_capped_by_rows_and_name_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = zip_bytes(&[
        ("aaaa", b"1", STORED),
        ("bbbb", b"2", STORED),
        ("cccc", b"3", STORED),
        ("dddd", b"4", STORED),
        ("eeee", b"5", STORED),
    ]);
    let build = |caps: session::TreeCaps| {
        let root = dir
            .path()
            .join(format!("s-{}-{}", caps.rows, caps.name_bytes));
        std::fs::create_dir(&root).unwrap();
        let apk = write_file(&root, "0.apk", &bytes);
        session::Session::build(
            RemoveOnDrop::new(&root),
            root.clone(),
            "t".into(),
            vec![session::SessionApk {
                label: "x.apk".into(),
                path: apk,
            }],
            caps,
            &tokio_util::sync::CancellationToken::new(),
        )
        .unwrap()
    };
    let by_rows = build(session::TreeCaps {
        rows: 3,
        name_bytes: 1 << 20,
    });
    let WorkbenchUpdate::Opened {
        entries, left_out, ..
    } = by_rows.opened()
    else {
        panic!("not opened");
    };
    assert_eq!((entries, left_out), (3, 2));
    assert_eq!(by_rows.tree(0, 100).len(), 3);
    let by_bytes = build(session::TreeCaps {
        rows: 100,
        name_bytes: 10,
    });
    let WorkbenchUpdate::Opened {
        entries, left_out, ..
    } = by_bytes.opened()
    else {
        panic!("not opened");
    };
    assert_eq!((entries, left_out), (2, 3));
    const { assert!(session::TreeCaps::DEFAULT.rows >= 100_000) };
    const { assert!(session::TreeCaps::DEFAULT.name_bytes <= 256 << 20) };
}

#[tokio::test]
async fn close_stops_an_inflate_that_is_starting_and_never_recreates_entries() {
    let env = env();
    let bytes = zip_bytes(&[("big", &noise(200_000), DEFLATED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    let s = session(&env.core, id).unwrap();
    let root = s.root.clone();
    run(&env.core, WorkbenchCommand::Close(id)).await;
    assert!(!root.exists());
    // An inflate that got its session before the Close doesn't start.
    let r = hex_open_on(&env.core, s, id, &entry_key(&label, "big"), 2).await;
    assert_eq!(
        r.err().map(|e| e.title).as_deref(),
        Some("The workbench was closed")
    );
    assert!(!root.exists(), "the folder isn't made again");
}

#[tokio::test]
async fn search_start_answers_on_every_path() {
    let env = env();
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    let (id, label) = opened(&env, &bytes, 1).await;
    run(&env.core, WorkbenchCommand::Close(id)).await;
    run(
        &env.core,
        WorkbenchCommand::HexSearch {
            id,
            file: HexFile::Apk(label),
            needle: HexNeedle::Utf8("1".into()),
            from: 0,
            request: 2,
        },
    )
    .await;
    assert!(matches!(answer(&env.rx, 2).1, WorkbenchUpdate::Failed(_)));
}

/// Holds every open in its blocking job until `release`, or until the
/// open is cancelled when `honour_cancel`. `entered` says one got there.
fn hold_opens(core: &SharedCore, honour_cancel: bool) -> (Arc<AtomicBool>, Arc<AtomicBool>) {
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
    set_open_hook(
        core,
        Some(Arc::new(
            move |stop: &tokio_util::sync::CancellationToken| {
                e.store(true, Ordering::SeqCst);
                let until = Instant::now() + Duration::from_secs(10);
                while !r.load(Ordering::SeqCst)
                    && !(honour_cancel && stop.is_cancelled())
                    && Instant::now() < until
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )),
    );
    (entered, release)
}

async fn wait_true(flag: &AtomicBool) {
    let until = Instant::now() + Duration::from_secs(10);
    while !flag.load(Ordering::SeqCst) {
        assert!(Instant::now() < until, "never set");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn spawn_open(env: &Env, name: &str, request: u64) -> tokio::task::JoinHandle<()> {
    let bytes = zip_bytes(&[("a", b"1", STORED)]);
    let path = write_file(env.dir.path(), name, &bytes);
    let core = env.core.clone();
    tokio::spawn(async move {
        run(
            &core,
            WorkbenchCommand::Open {
                source: WorkbenchSource::File(path),
                request,
            },
        )
        .await;
    })
}

fn opening_count(core: &SharedCore) -> usize {
    inner(core).opening.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_open_keeps_its_slot_until_its_folder_is_gone() {
    let env = env();
    set_open_limit(&env.core, Duration::from_millis(100));
    let (entered, _release) = hold_opens(&env.core, true);
    let job = spawn_open(&env, "slow.apk", 1);
    wait_true(&entered).await;
    let (_, u) = answer(&env.rx, 1);
    assert_eq!(failed_title(u), "The workbench request took too long");
    // By the answer, the job has ended: its folder is gone, its slot free.
    assert!(session_dirs(&env).is_empty());
    assert_eq!(opening_count(&env.core), 0);
    job.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_during_open_stops_it_and_removes_its_folder() {
    let env = env();
    let (entered, _release) = hold_opens(&env.core, true);
    let job = spawn_open(&env, "closing.apk", 1);
    let (id, first) = next_for(&env.rx, 1);
    assert!(matches!(first, WorkbenchUpdate::Progress(_)));
    wait_true(&entered).await;
    assert_eq!(session_dirs(&env).len(), 1);
    run(&env.core, WorkbenchCommand::Close(id)).await;
    tokio::time::timeout(Duration::from_secs(10), job)
        .await
        .unwrap()
        .unwrap();
    assert!(session_dirs(&env).is_empty());
    assert_eq!(opening_count(&env.core), 0);
    assert!(inner(&env.core).sessions.is_empty());
    // Nothing more was answered for it.
    assert!(
        env.rx
            .try_iter()
            .all(|e| !matches!(e, Event::Workbench { request: 1, .. }))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quit_cancels_opens_and_removes_their_folders() {
    let env = env();
    let (entered, _release) = hold_opens(&env.core, true);
    let job = spawn_open(&env, "quitting.apk", 1);
    wait_true(&entered).await;
    quit_with(&env.core, Duration::from_secs(5)).await;
    assert!(session_dirs(&env).is_empty());
    assert_eq!(opening_count(&env.core), 0);
    job.await.unwrap();
    assert!(matches!(answer(&env.rx, 1).1, WorkbenchUpdate::Failed(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quit_waits_a_bounded_time_then_removes_a_stuck_open() {
    let env = env();
    // This open ignores its cancel.
    let (entered, release) = hold_opens(&env.core, false);
    let job = spawn_open(&env, "stuck.apk", 1);
    wait_true(&entered).await;
    let started = Instant::now();
    quit_with(&env.core, Duration::from_millis(200)).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(session_dirs(&env).is_empty(), "removed after the wait");
    release.store(true, Ordering::SeqCst);
    job.await.unwrap();
    assert!(session_dirs(&env).is_empty());
    assert!(matches!(answer(&env.rx, 1).1, WorkbenchUpdate::Failed(_)));
}

/// Opens package `com.example` from a fake device whose `pm path` lists
/// `remote` (name, APK bytes) in that order; the APK labels as opened.
async fn open_listed(env: &Env, remote: &[(&str, Vec<u8>)], request: u64) -> Vec<String> {
    let fake = env.dir.path().join("fake");
    std::fs::create_dir_all(&fake).unwrap();
    let mut listing = String::new();
    let mut cases = String::new();
    for (i, (name, bytes)) in remote.iter().enumerate() {
        listing.push_str(&format!("package:/data/app/x/{name}\n"));
        let p = write_file(&fake, &format!("{i}.bin"), bytes);
        cases.push_str(&format!("*/{name}) f='{}';; ", p.display()));
    }
    let (bin, _log) = aemu_testkit::scripts::scripted_adb(
        &fake,
        &[
            aemu_testkit::scripts::AdbRule::ok("*\"'pm' 'path' 'com.example'\"*", &listing),
            aemu_testkit::scripts::AdbRule::ok("*exec-out*\"'sh' '-c' 'cat --\"*", "").then(
                &format!(
                    "f=; for a; do case \"$a\" in {cases}esac; done; cat \"$f\"; printf %s \"$a\""
                ),
            ),
        ],
    );
    let t = crate::tools::Target {
        adb: aemu_adb::Adb::new(bin, 5137, vec![]),
        serial: "emulator-5554".into(),
        kind: aemu_avd::DeviceKind::Research,
        root: true,
        generation: 0,
        progress: Default::default(),
    };
    open_app_with(&env.core, &t, "com.example", request).await;
    match answer(&env.rx, request).1 {
        WorkbenchUpdate::Opened { apks, .. } => apks,
        other => panic!("not opened: {other:?}"),
    }
}

fn manifest_apk(split: Option<&str>) -> Vec<u8> {
    let mut root = aemu_apk::testxml::TestEl::new("manifest")
        .attr("package", aemu_apk::testxml::s("com.example"));
    if let Some(name) = split {
        root = root.attr("split", aemu_apk::testxml::s(name));
    }
    let manifest = aemu_apk::testxml::axml(&root);
    zip_bytes(&[("AndroidManifest.xml", &manifest, STORED)])
}

#[tokio::test]
async fn base_apk_first_even_if_listed_last() {
    let env = env();
    let apks = open_listed(
        &env,
        &[
            ("split_a.apk", manifest_apk(Some("a"))),
            ("base.apk", manifest_apk(None)),
        ],
        7,
    )
    .await;
    assert_eq!(
        apks,
        vec!["base.apk".to_string(), "split_a.apk".to_string()]
    );
}

#[tokio::test]
async fn base_apk_found_by_manifest_without_split() {
    let env = env();
    let apks = open_listed(
        &env,
        &[
            ("one.apk", manifest_apk(Some("config.fr"))),
            ("two.apk", manifest_apk(None)),
        ],
        7,
    )
    .await;
    assert_eq!(apks, vec!["two.apk".to_string(), "one.apk".to_string()]);
}

// ---- decision 16: a refreshed report of another install ----

#[tokio::test]
async fn report_of_another_install_closes_that_apps_workbenches() {
    let env = env();
    let apk = zip_bytes(&[("AndroidManifest.xml", b"m", STORED)]);
    let (old, _) = opened(&env, &apk, 1).await;
    let (same, _) = opened(&env, &apk, 2).await;
    let (other_app, _) = opened(&env, &apk, 3).await;
    let (unknown, _) = opened(&env, &apk, 4).await;
    let v1: Install = (1, "2026-12-01 10:00:00".into(), "/data/app/x".into());
    let v2: Install = (2, "2026-12-20 10:00:00".into(), "/data/app/y".into());
    set_app_origin(&env.core, old, "dev", "com.example", Some(v1.clone()));
    set_app_origin(&env.core, same, "dev", "com.example", Some(v2.clone()));
    set_app_origin(&env.core, other_app, "dev", "com.other", Some(v1.clone()));
    set_app_origin(&env.core, unknown, "dev", "com.example", None);
    assert_eq!(session_dirs(&env).len(), 4);
    // An unknown install closes nothing, nor another device's report.
    assert!(app_refreshed(&env.core, "dev", "com.example", None).is_empty());
    assert!(app_refreshed(&env.core, "dev2", "com.example", Some(&v2)).is_empty());
    let closed = app_refreshed(&env.core, "dev", "com.example", Some(&v2));
    assert_eq!(closed, vec![old]);
    let (id, update) = next_for(&env.rx, 0);
    assert_eq!(id, old);
    assert_eq!(failed_title(update), WORKBENCH_APP_CHANGED);
    // Its folder goes; the others stay and still answer.
    let deadline = Instant::now() + Duration::from_secs(10);
    while session_dirs(&env).len() != 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(session_dirs(&env).len(), 3);
    for (id, request, alive) in [
        (old, 10, false),
        (same, 11, true),
        (other_app, 12, true),
        (unknown, 13, true),
    ] {
        run(
            &env.core,
            WorkbenchCommand::Tree {
                id,
                from: 0,
                n: 5,
                request,
            },
        )
        .await;
        let update = next_for(&env.rx, request).1;
        assert_eq!(
            matches!(update, WorkbenchUpdate::Tree(_)),
            alive,
            "{update:?}"
        );
    }
    // Closed once: a second refresh says nothing more.
    assert!(app_refreshed(&env.core, "dev", "com.example", Some(&v2)).is_empty());
}
