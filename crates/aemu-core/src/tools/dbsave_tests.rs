//! Tests of the database save (`dbsave.rs`): a fake device for the whole
//! save, and host runs of the device scripts.
#![allow(clippy::indexing_slicing)]

use super::*;
use crate::filebackup::BackupStore;
use crate::sha256_hex;
use crate::tools::dbcopy::{CopyRef, EditOrigin};
use aemu_adb::Adb;
use aemu_avd::DeviceKind;
use aemu_testkit::scripts::{AdbRule, scripted_adb};
use std::path::{Path, PathBuf};

const REMOTE: &str = "/data/data/com.x/databases/a.db";
const OLD: &[u8] = b"SQLite format 3\0old";
const NEW: &[u8] = b"SQLite format 3\0new contents";
const WAL: &[u8] = b"wal frames";
const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Prints argument `k` places from the end (0: the last) into `$v`.
fn arg(v: &str, k: usize) -> String {
    format!(r#"eval "{v}=\${{$(($# - {k}))}}""#)
}

/// Pops the first line of `file` into `$v` (`dflt` when empty or absent).
fn pop(v: &str, file: &str, dflt: &str) -> String {
    format!(
        r#"{v}={dflt}; if [ -s '{file}' ]; then {v}=$(head -n 1 '{file}'); tail -n +2 '{file}' > '{file}.t'; mv '{file}.t' '{file}'; fi"#
    )
}

/// The fake device, its state in `d`:
/// - `dev/a.db`, `dev/a.db-wal`, `dev/a.db-journal` the device's files
///   (`<name>.link` makes one a link);
/// - `running`: the running check's answers in order (then `stopped`);
/// - `codes`: the write's codes in order (then `0`); `0` writes the staged
///   file and removes the companions, `0bad` writes something else, `72`
///   cuts the file, `81` removes the `-wal` and writes nothing, `hang`
///   prints no answer while a writer goes on in the background for a
///   while (`forever`: for longer than the tests wait);
/// - `fake-main-sha`: what the hashes say for the main file;
/// - `bad-stage`: the numbers of the staging hash checks that answer a
///   wrong hash;
/// - `staged/<hex>`: what each push sent.
fn rules(d: &Path) -> Vec<AdbRule> {
    let d = d.display();
    let dev = format!("{d}/dev");
    vec![
        AdbRule::ok("*\"no 79\"*", "").then(&format!(
            r#"{m}; {s}; k=${{s#*aemu-edit-}}; k=${{k%/f}}; {c}
case $c in
0) cp '{d}/staged/'"$k" '{dev}/a.db'; rm -f '{dev}/a.db-wal' '{dev}/a.db-shm' '{dev}/a.db-journal';;
0bad) printf garbage > '{dev}/a.db'; rm -f '{dev}/a.db-wal' '{dev}/a.db-journal'; c=0;;
72) printf cut > '{dev}/a.db'; rm -f '{dev}/a.db-wal' '{dev}/a.db-journal';;
81) rm -f '{dev}/a.db-wal';;
hang|forever) [ $c = hang ] && n=12 || n=60
( i=0; while [ $i -lt $n ]; do i=$((i + 1)); printf "part$i" > '{dev}/a.db'; sleep 0.05; done
  cp '{d}/staged/'"$k" '{dev}/a.db'; rm -f '{dev}/a.db-wal' '{dev}/a.db-journal' ) </dev/null >/dev/null 2>&1 &
exit 0;;
esac
printf '%s %s' "$c" "$m""#,
            m = arg("m", 2),
            s = arg("s", 4),
            c = pop("c", &format!("{d}/codes"), "0"),
        )),
        AdbRule::ok("*\"no 80\"*", "").then(&format!(
            r#"{m}; {s}; {p}; {c}; k=${{s#*aemu-edit-}}; k=${{k%/f}}
if [ "$c" = 0 ]; then cp '{d}/staged/'"$k" '{dev}/'"${{p##*/}}"; fi; printf '%s %s' "$c" "$m""#,
            c = pop("c", &format!("{d}/create-codes"), "0"),
            m = arg("m", 2),
            s = arg("s", 4),
            p = arg("p", 5),
        )),
        AdbRule::ok("*\"for s in main wal journal\"*", "").then(&format!(
            r#"{m}
for f in a.db a.db-wal a.db-journal; do
case $f in a.db) s=main;; a.db-wal) s=wal;; *) s=journal;; esac
if [ -e '{dev}/'"$f.link" ]; then r=link
elif [ $f = a.db ] && [ -f '{d}/fake-main-sha' ]; then r=$(cat '{d}/fake-main-sha')
elif [ -f '{dev}/'"$f" ]; then r=$(shasum -a 256 '{dev}/'"$f" | cut -d' ' -f1)
else r=absent; fi
printf '%s %s\n' "$s" "$r"
done
printf %s "$m""#,
            m = arg("m", 0)
        )),
        AdbRule::ok("*\"'sh' '-c' 'if cd -P\"*", "").then(&format!(
            r#"{f}; {ok}; {miss}
if [ -f '{dev}/'"$f" ]; then cat '{dev}/'"$f"; printf %s "$ok"; else printf %s "$miss"; fi"#,
            f = arg("f", 5),
            ok = arg("ok", 3),
            miss = arg("miss", 1),
        )),
        AdbRule::ok("*\"'sh' '-c' 'cd -P\"*", "").then(&format!(
            r#"{m}; printf 'D\n10123\n/data/data/com.x/databases%s' "$m""#,
            m = arg("m", 0)
        )),
        AdbRule::ok("*\"'set -f;\"*", "").then(&format!(
            r#"{m}; {r}; printf '%s\n%s' "$r" "$m""#,
            m = arg("m", 0),
            r = pop("r", &format!("{d}/running"), "stopped"),
        )),
        AdbRule::ok(
            "*exec-out*\"'dumpsys' 'package' 'com.x'\"*",
            "Packages:\n  Package [com.x] (abc):\n    userId=10123\n    pkgFlags=[ HAS_CODE ]\n",
        ),
        AdbRule::ok("*\"'am' 'force-stop'\"*", ""),
        AdbRule::ok("*\" push \"*", "").then(&format!(
            r#"{l}; {r}; k=${{r#*aemu-edit-}}; k=${{k%/f}}; mkdir -p '{d}/staged'; cp "$l" '{d}/staged/'"$k""#,
            l = arg("l", 1),
            r = arg("r", 0),
        )),
        AdbRule::ok("*sha256sum*", "").then(&format!(
            r#"{m}; {p}; k=${{p#*aemu-edit-}}; k=${{k%/f}}
n=$(( $(cat '{d}/stage-n' 2>/dev/null || echo 0) + 1 )); echo $n > '{d}/stage-n'
if grep -qx "$n" '{d}/bad-stage' 2>/dev/null; then h={ZEROS}; else h=$(shasum -a 256 '{d}/staged/'"$k" | cut -d' ' -f1); fi
printf '%s  %s\n%s' "$h" "$p" "$m""#,
            m = arg("m", 0),
            p = arg("p", 1),
        )),
        AdbRule::ok("*\"rm -rf\"*", "").then(&format!(r#"{}; printf %s "$m""#, arg("m", 0))),
        AdbRule::ok("*mkdir*", "").then(&format!(r#"{}; printf %s "$m""#, arg("m", 0))),
    ]
}

/// The device calls in order, by what each runs.
fn kinds(log: &Path) -> Vec<&'static str> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    text.split("-P\n5137\n")
        .filter(|c| !c.is_empty())
        .map(|c| {
            if c.contains("no 79") {
                "write"
            } else if c.contains("no 80") {
                "create"
            } else if c.contains("for s in main wal journal") {
                "hashes"
            } else if c.contains("if cd -P") {
                "backup"
            } else if c.contains("cd -P") {
                "resolve"
            } else if c.contains("set -f;") {
                "running"
            } else if c.contains("dumpsys") {
                "owner"
            } else if c.contains("force-stop") {
                "stop"
            } else if c.contains("\npush\n") {
                "push"
            } else if c.contains("touch -c") {
                "touch"
            } else if c.contains("sha256sum") {
                "sha"
            } else if c.contains("rm -rf") {
                "rm"
            } else if c.contains("mkdir") {
                "mkdir"
            } else {
                "other"
            }
        })
        .collect()
}

/// One fake device with an edit copy of `REMOTE` on this computer.
struct Setup {
    _tmp: tempfile::TempDir,
    d: PathBuf,
    t: Target,
    log: PathBuf,
    store: BackupStore,
    copy: CopyRef,
    /// The device's name, its own per test (saves take global slots).
    dev_id: String,
}

impl Setup {
    /// The device holds `main` and, when given, a `-wal`; the edit copy's
    /// working file holds `NEW`, its baseline `OLD`.
    fn new(main: &[u8], wal: Option<&[u8]>) -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let d = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir_all(d.join("dev")).unwrap();
        std::fs::write(d.join("dev/a.db"), main).unwrap();
        if let Some(w) = wal {
            std::fs::write(d.join("dev/a.db-wal"), w).unwrap();
        }
        let (bin, log) = scripted_adb(&d, &rules(&d));
        let t = Target {
            adb: Adb::new(bin, 5137, vec![]),
            serial: "emulator-5554".into(),
            kind: DeviceKind::Research,
            root: true,
            generation: 0,
            progress: Default::default(),
        };
        let dir = d.join("tmp/db-0123456789abcdef");
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::fs::create_dir_all(dir.join("base")).unwrap();
        std::fs::write(dir.join("work/a.db"), NEW).unwrap();
        std::fs::write(dir.join("base/a.db"), OLD).unwrap();
        if let Some(w) = wal {
            std::fs::write(dir.join("base/a.db-wal"), w).unwrap();
        }
        let copy = CopyRef {
            dir: dir.clone(),
            file: dir.join("work/a.db"),
            edit: Some(EditOrigin {
                remote: REMOTE.to_owned(),
                owner: DbOwner {
                    package: "com.x".into(),
                    user: 0,
                },
            }),
            save: Default::default(),
        };
        let store = BackupStore::new(d.join("backups"));
        let dev_id = format!("Phone-{}", d.file_name().unwrap().to_string_lossy());
        Setup {
            dev_id,
            _tmp: tmp,
            d,
            t,
            log,
            store,
            copy,
        }
    }

    fn set(&self, file: &str, text: &str) {
        std::fs::write(self.d.join(file), text).unwrap();
    }

    fn device(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.d.join("dev").join(name)).ok()
    }

    fn kinds(&self) -> Vec<&'static str> {
        kinds(&self.log)
    }

    fn request(&self, baseline: DbHashes) -> DbSaveRequest {
        DbSaveRequest {
            path: REMOTE.to_owned(),
            local: self.copy.file.clone(),
            baseline,
            checked_sha: sha256_hex(NEW),
            overwrite_changed: false,
            pinned: vec![],
            request: 7,
        }
    }

    async fn save(&self, req: DbSaveRequest) -> ToolUpdate {
        self.save_timed(req, &FAST).await
    }

    async fn save_timed(&self, req: DbSaveRequest, times: &SaveTimes) -> ToolUpdate {
        let copies = [self.copy.clone()];
        save_database_on(
            &self.t,
            &self.store,
            &self.dev_id,
            req,
            &copies,
            plenty,
            times,
        )
        .await
    }
}

/// Short waits for a stable file after a write that didn't answer.
const FAST: SaveTimes = SaveTimes {
    stable_gap: std::time::Duration::from_millis(200),
    stable_limit: std::time::Duration::from_secs(3),
    stage_cap: SAVE_TIMES.stage_cap,
};

fn plenty(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

fn base(main: &[u8], wal: Option<&[u8]>) -> DbHashes {
    DbHashes {
        main: sha256_hex(main),
        wal: wal.map(sha256_hex),
        journal: None,
    }
}

fn failed(u: &ToolUpdate) -> (&UserError, &DbSaveOutcome) {
    match u {
        ToolUpdate::DatabaseSaveFailed {
            path,
            request,
            error,
            outcome,
        } => {
            assert_eq!(path, REMOTE);
            assert_eq!(*request, 7);
            (error, outcome)
        }
        other => panic!("expected DatabaseSaveFailed, got {other:?}"),
    }
}

fn saved(u: &ToolUpdate) -> (&DbHashes, &crate::filebackup::BackupInfo) {
    match u {
        ToolUpdate::DatabaseSaved {
            path,
            request,
            baseline,
            backup,
            baseline_kept,
            ..
        } => {
            assert_eq!(path, REMOTE);
            assert_eq!(*request, 7);
            assert!(*baseline_kept, "the copy's base/ is the new baseline");
            (baseline, backup)
        }
        other => panic!("expected DatabaseSaved, got {other:?}"),
    }
}

#[tokio::test]
async fn save_order_is_stop_compare_backup_stage_check_write_verify() {
    let s = Setup::new(OLD, None);
    let u = s.save(s.request(base(OLD, None))).await;
    let (baseline, backup) = saved(&u);
    assert_eq!(baseline, &base(NEW, None));
    assert_eq!(
        s.kinds(),
        [
            "owner", "stop", "running", "resolve", "hashes", "backup", "mkdir", "push", "sha",
            "running", "write", "rm", "hashes"
        ]
    );
    assert_eq!(s.device("a.db").unwrap(), NEW);
    // The backup is what the device held, and it is bound to the compare.
    let parts = s.store.read_database(&s.dev_id, &backup.id).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(std::fs::read(&parts[0].1).unwrap(), OLD);
    // The write names the resolved path, the package and the app's uid.
    let log = std::fs::read_to_string(&s.log).unwrap();
    let write = log
        .split("-P\n5137\n")
        .find(|c| c.contains("no 79"))
        .unwrap();
    assert!(
        write.contains("'/data/data/com.x/databases/a.db'"),
        "{write}"
    );
    assert!(write.contains("'com.x' '10123'"), "{write}");
}

#[tokio::test]
async fn app_started_again_is_stopped_once_more() {
    let s = Setup::new(OLD, None);
    s.set("running", "stopped\nrunning\nstopped\n");
    let u = s.save(s.request(base(OLD, None))).await;
    saved(&u);
    let k = s.kinds();
    assert_eq!(k.iter().filter(|k| **k == "stop").count(), 2, "{k:?}");
    let second = k.iter().rposition(|k| *k == "stop").unwrap();
    assert!(second < k.iter().position(|k| *k == "write").unwrap());
    assert_eq!(s.device("a.db").unwrap(), NEW);
}

#[tokio::test]
async fn app_that_keeps_running_refuses_and_writes_nothing() {
    let s = Setup::new(OLD, None);
    s.set("running", "stopped\nrunning\nrunning\n");
    let u = s.save(s.request(base(OLD, None))).await;
    let (e, outcome) = failed(&u);
    assert!(
        e.title.contains("started again; nothing was written"),
        "{e:?}"
    );
    assert_eq!(e.title, "com.x started again; nothing was written");
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    let k = s.kinds();
    assert!(!k.contains(&"write"), "{k:?}");
    assert_eq!(k.last(), Some(&"rm"), "the staging folder goes: {k:?}");
    assert_eq!(s.device("a.db").unwrap(), OLD);
}

#[tokio::test]
async fn a_changed_wal_is_a_conflict_naming_it() {
    let s = Setup::new(OLD, Some(b"other frames"));
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    match &u {
        ToolUpdate::DatabaseConflict {
            path,
            request,
            changed,
        } => {
            assert_eq!(path, REMOTE);
            assert_eq!(*request, 7);
            assert_eq!(changed, &[DbPart::Wal]);
        }
        other => panic!("expected DatabaseConflict, got {other:?}"),
    }
    let k = s.kinds();
    assert!(!k.contains(&"backup") && !k.contains(&"write"), "{k:?}");
    assert!(s.store.list(&s.dev_id, REMOTE).is_empty());
    // A `-journal` that appeared is a change too.
    let s = Setup::new(OLD, None);
    std::fs::write(s.d.join("dev/a.db-journal"), b"j").unwrap();
    match s.save(s.request(base(OLD, None))).await {
        ToolUpdate::DatabaseConflict { changed, .. } => assert_eq!(changed, [DbPart::Journal]),
        other => panic!("expected DatabaseConflict, got {other:?}"),
    }
}

#[tokio::test]
async fn overwrite_anyway_skips_the_compare_and_backs_up() {
    let s = Setup::new(b"changed by the app", Some(b"other frames"));
    let mut req = s.request(base(OLD, None));
    req.overwrite_changed = true;
    let u = s.save(req).await;
    let (_, backup) = saved(&u);
    let parts = s.store.read_database(&s.dev_id, &backup.id).unwrap();
    let parts: Vec<(DbPart, Vec<u8>)> = parts
        .iter()
        .map(|(p, f, _)| (*p, std::fs::read(f).unwrap()))
        .collect();
    assert_eq!(
        parts,
        [
            (DbPart::Main, b"changed by the app".to_vec()),
            (DbPart::Wal, b"other frames".to_vec())
        ]
    );
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert!(s.device("a.db-wal").is_none());
}

#[tokio::test]
async fn a_wal_that_became_a_link_refuses_even_with_overwrite() {
    let s = Setup::new(OLD, Some(WAL));
    std::fs::write(s.d.join("dev/a.db-wal.link"), b"").unwrap();
    let mut req = s.request(base(OLD, Some(WAL)));
    req.overwrite_changed = true;
    let u = s.save(req).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert!(e.next_step.contains("-wal"), "{e:?}");
    let k = s.kinds();
    assert!(!k.contains(&"backup") && !k.contains(&"write"), "{k:?}");
    assert!(s.store.list(&s.dev_id, REMOTE).is_empty());
}

#[tokio::test]
async fn failure_after_wal_removed_restores_main_and_wal_verified() {
    let s = Setup::new(OLD, Some(WAL));
    s.set("codes", "72\n");
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(e.next_step, RESTORED_CHECKED);
    assert_eq!(
        RESTORED_CHECKED,
        "The save failed, so the backup was written back and checked."
    );
    // The restore staged the backup's main file and `-wal`, wrote the main
    // file, made the `-wal` again and checked every part.
    let k = s.kinds();
    let w = k.iter().position(|k| *k == "write").unwrap();
    assert_eq!(
        &k[w + 1..],
        [
            "rm", "stop", "running", "mkdir", "push", "sha", "mkdir", "push", "sha", "touch",
            "write", "create", "rm", "rm", "hashes"
        ]
    );
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert_eq!(s.device("a.db-wal").unwrap(), WAL);
    assert!(s.device("a.db-journal").is_none());
}

#[tokio::test]
async fn a_failed_auto_restore_says_so() {
    let s = Setup::new(OLD, Some(WAL));
    s.set("codes", "72\n");
    // The save's own staging is check 1; the restore's main file is 2.
    s.set("bad-stage", "2\n");
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::RestoreFailed);
    assert_eq!(e.next_step, RESTORE_FAILED);
    assert_eq!(
        RESTORE_FAILED,
        "The save failed and the backup couldn't be written back. It is kept on this computer: use Restore… to try again."
    );
    // The backup is still there to restore by hand.
    assert_eq!(s.store.list(&s.dev_id, REMOTE).len(), 1);
    assert_eq!(
        RESTORED_UNCHECKED,
        "The save failed. The backup was written back but couldn't be checked; open the database again to see what it holds."
    );
}

#[tokio::test]
async fn a_wrong_result_hash_restores_the_backup() {
    let s = Setup::new(OLD, None);
    s.set("codes", "0bad\n");
    let u = s.save(s.request(base(OLD, None))).await;
    let (_, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(s.device("a.db").unwrap(), OLD);
}

#[tokio::test]
async fn write_codes_that_wrote_nothing_are_untouched() {
    for code in ["70", "71", "73", "74", "75", "76", "77", "78", "79"] {
        let s = Setup::new(OLD, None);
        s.set("codes", &format!("{code}\n"));
        let u = s.save(s.request(base(OLD, None))).await;
        let (_, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched, "{code}");
        let k = s.kinds();
        assert_eq!(k.iter().filter(|k| **k == "write").count(), 1, "{code}");
        assert_eq!(k.last(), Some(&"rm"), "{code}: {k:?}");
    }
}

#[tokio::test]
async fn saving_makes_the_copy_the_new_baseline() {
    let s = Setup::new(OLD, Some(WAL));
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (baseline, _) = saved(&u);
    assert_eq!(baseline.wal, None);
    assert_eq!(baseline.journal, None);
    assert_eq!(baseline.main, sha256_hex(NEW));
    let dir = &s.copy.dir;
    assert_eq!(std::fs::read(dir.join("base/a.db")).unwrap(), NEW);
    assert_eq!(
        std::fs::read(dir.join("base/a.db")).unwrap(),
        std::fs::read(dir.join("work/a.db")).unwrap()
    );
    assert!(!dir.join("base/a.db-wal").exists());
    // Nothing temporary is left in the copy's folder.
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["base", "work"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("base/a.db"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn a_local_path_outside_the_edit_copies_is_refused() {
    let s = Setup::new(OLD, None);
    let browse_dir = s.d.join("tmp/db-fedcba9876543210");
    std::fs::create_dir_all(&browse_dir).unwrap();
    std::fs::write(browse_dir.join("a.db"), NEW).unwrap();
    let browse = CopyRef {
        dir: browse_dir.clone(),
        file: browse_dir.join("a.db"),
        edit: None,
        save: Default::default(),
    };
    let copies = [s.copy.clone(), browse];
    for local in [
        PathBuf::from("/tmp/x.db"),
        s.copy.dir.join("base/a.db"),
        browse_dir.join("a.db"),
    ] {
        let mut req = s.request(base(OLD, None));
        req.local = local.clone();
        let u = save_database_on(&s.t, &s.store, &s.dev_id, req, &copies, plenty, &FAST).await;
        let (_, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched, "{local:?}");
    }
    // The edit copy of another device file isn't this one's.
    let mut req = s.request(base(OLD, None));
    req.path = "/data/data/com.x/databases/b.db".into();
    let u = save_database_on(&s.t, &s.store, &s.dev_id, req, &copies, plenty, &FAST).await;
    assert!(matches!(
        u,
        ToolUpdate::DatabaseSaveFailed {
            outcome: DbSaveOutcome::Untouched,
            ..
        }
    ));
    assert!(s.kinds().is_empty(), "nothing reached the device");
}

#[tokio::test]
async fn a_wal_beside_the_copy_asks_for_a_check_first() {
    for suffix in ["-wal", "-journal"] {
        let s = Setup::new(OLD, None);
        std::fs::write(s.copy.dir.join(format!("work/a.db{suffix}")), b"x").unwrap();
        let u = s.save(s.request(base(OLD, None))).await;
        let (e, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched);
        assert_eq!(e.next_step, CHECK_AGAIN);
        assert_eq!(CHECK_AGAIN, "Check the database again, then save.");
        assert!(s.kinds().is_empty());
    }
}

#[tokio::test]
async fn a_backup_that_does_not_fit_refuses_the_save() {
    let mut s = Setup::new(&[b'm'; 200], None);
    s.store = BackupStore::with_limits(s.d.join("backups"), 200, 100);
    let u = s.save(s.request(base(&[b'm'; 200], None))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, crate::filebackup::BACKUP_TOO_BIG);
    let k = s.kinds();
    assert!(!k.contains(&"push") && !k.contains(&"write"), "{k:?}");
}

#[test]
fn texts_name_the_app() {
    assert_eq!(saved_text("com.x"), "Saved. com.x was not restarted.");
    assert_eq!(DbSaveOutcome::Untouched.text(), None);
    assert_eq!(
        DbSaveOutcome::Restored { verified: true }.text(),
        Some(RESTORED_CHECKED)
    );
    assert_eq!(
        DbSaveOutcome::Restored { verified: false }.text(),
        Some(RESTORED_UNCHECKED)
    );
    assert_eq!(DbSaveOutcome::RestoreFailed.text(), Some(RESTORE_FAILED));
}

#[test]
fn debug_of_save_request_shows_lengths() {
    let req = DbSaveRequest {
        path: "/data/data/com.secret/databases/a.db".into(),
        local: PathBuf::from("/Users/someone/secret/work/a.db"),
        baseline: base(OLD, None),
        checked_sha: sha256_hex(NEW),
        overwrite_changed: false,
        pinned: vec!["/data/data/com.secret/x".into()],
        request: 3,
    };
    let text = format!("{req:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("path_len"), "{text}");
}

// ---- The device scripts on the host ----

/// Stand-ins for the device tools: `stat -c %u` and `id -u` print
/// `$FAKE_UID`, `ps -A -o NAME=` prints `$FAKE_PS` (one name a line),
/// `pidof` prints `$FAKE_PIDOF`; `su` drops its uid and runs the rest.
fn tools() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let stub = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    stub(
        "stat",
        r#"case "$2" in %u) echo "$FAKE_UID";; '%u %g %a') echo "$FAKE_UID $FAKE_UID 771";; *) exit 1;; esac"#,
    );
    stub("id", r#"echo "$FAKE_UID""#);
    stub("ps", r#"for n in $FAKE_PS; do echo "$n"; done"#);
    stub("pidof", r#"[ -n "$FAKE_PIDOF" ] && echo "$FAKE_PIDOF""#);
    stub("su", r#"shift; exec "$@""#);
    dir
}

/// Runs `outer` (`WRITE_SCRIPT` or `ROOT_WRITE_SCRIPT`) with `inner` on
/// `file` and `staged`, package `com.x` and uid 10123, with `env` set.
fn run_db(outer: &str, inner: &str, file: &Path, staged: &Path, env: &[(&str, &str)]) -> String {
    let tools = tools();
    let mut cmd = std::process::Command::new("sh");
    cmd.args([
        "-c",
        outer,
        "sh",
        file.to_str().unwrap(),
        staged.to_str().unwrap(),
        inner,
        "MK",
        "com.x",
        "10123",
    ]);
    cmd.env(
        "PATH",
        format!(
            "{}:{}",
            tools.path().display(),
            std::env::var("PATH").unwrap()
        ),
    );
    cmd.env("FAKE_UID", "10123");
    cmd.env("FAKE_PS", "init system_server com.y sh");
    cmd.env("FAKE_PIDOF", "");
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// A canonical folder with `a.db` (`OLD`), its three companions and a
/// staged copy holding `NEW`.
fn db_tree() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let dir = root.join("databases");
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("a.db");
    std::fs::write(&file, OLD).unwrap();
    for s in ["-wal", "-shm", "-journal"] {
        std::fs::write(dir.join(format!("a.db{s}")), b"x").unwrap();
    }
    let staged = root.join("staged");
    std::fs::write(&staged, NEW).unwrap();
    (tmp, dir, file, staged)
}

#[test]
fn the_db_scripts_parse() {
    for script in [DB_INPLACE_SCRIPT, DB_CREATE_SCRIPT, DB_HASHES_SCRIPT] {
        let out = std::process::Command::new("sh")
            .args(["-n", "-c", script])
            .output()
            .unwrap();
        assert!(out.status.success(), "{script}: {out:?}");
        assert!(!script.contains("$0"), "{script}");
    }
}

#[test]
fn save_removes_wal_shm_and_journal_before_writing() {
    let (_tmp, dir, file, staged) = db_tree();
    let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    assert_eq!(out, "0 MK");
    assert_eq!(std::fs::read(&file).unwrap(), NEW);
    for s in ["-wal", "-shm", "-journal"] {
        assert!(!dir.join(format!("a.db{s}")).exists(), "{s}");
    }
    // As root, through the pinned parent and its owner, the same.
    let (_tmp, dir, file, staged) = db_tree();
    let out = run_db(ROOT_WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    assert_eq!(out, "0 MK");
    assert_eq!(std::fs::read(&file).unwrap(), NEW);
    assert!(!dir.join("a.db-wal").exists());
}

#[test]
fn a_removal_that_fails_writes_nothing_79() {
    let (_tmp, dir, file, staged) = db_tree();
    let wal = dir.join("a.db-wal");
    std::fs::remove_file(&wal).unwrap();
    std::fs::create_dir(&wal).unwrap();
    std::fs::write(wal.join("inside"), b"x").unwrap();
    let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    assert_eq!(out, "79 MK");
    assert_eq!(std::fs::read(&file).unwrap(), OLD, "nothing written");
}

#[test]
fn db_inplace_script_refuses_while_app_runs_78() {
    for env in [
        [("FAKE_PIDOF", "1234"), ("FAKE_PS", "init system_server")],
        [("FAKE_PIDOF", ""), ("FAKE_PS", "init com.x:remote")],
        [("FAKE_PIDOF", ""), ("FAKE_PS", "init com.x")],
        // No process list: never taken as stopped.
        [("FAKE_PIDOF", ""), ("FAKE_PS", "")],
    ] {
        let (_tmp, dir, file, staged) = db_tree();
        let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &env);
        assert_eq!(out, "78 MK", "{env:?}");
        assert_eq!(std::fs::read(&file).unwrap(), OLD);
        for s in ["-wal", "-shm", "-journal"] {
            assert!(
                dir.join(format!("a.db{s}")).exists(),
                "{s}: nothing removed"
            );
        }
    }
    // Names that only look alike don't count; `.` is no wildcard.
    for ps in ["init com.xy", "init com.x.y", "init comax"] {
        let (_tmp, _dir, file, staged) = db_tree();
        let env = [("FAKE_PS", ps)];
        assert_eq!(
            run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &env),
            "0 MK",
            "{ps}"
        );
    }
}

#[test]
fn db_inplace_script_checks_link_owner_and_writer() {
    // A link at the file: 70, nothing removed or written.
    let (_tmp, dir, file, staged) = db_tree();
    let real = dir.join("real.db");
    std::fs::rename(&file, &real).unwrap();
    std::os::unix::fs::symlink(&real, &file).unwrap();
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]),
        "70 MK"
    );
    assert_eq!(std::fs::read(&real).unwrap(), OLD);
    assert!(dir.join("a.db-wal").exists());
    // Another owner than the app: 77.
    let (_tmp, _dir, file, staged) = db_tree();
    let tools = tools();
    let out = std::process::Command::new("sh")
        .args([
            "-c",
            WRITE_SCRIPT,
            "sh",
            file.to_str().unwrap(),
            staged.to_str().unwrap(),
            DB_INPLACE_SCRIPT,
            "MK",
            "com.x",
            "10999",
        ])
        .env(
            "PATH",
            format!(
                "{}:{}",
                tools.path().display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("FAKE_UID", "10123")
        .env("FAKE_PS", "init system_server")
        .env("FAKE_PIDOF", "")
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "77 MK");
    assert_eq!(std::fs::read(&file).unwrap(), OLD);
    // A folder: 71.
    let (_tmp, dir, _file, staged) = db_tree();
    std::fs::create_dir(dir.join("b.db")).unwrap();
    assert_eq!(
        run_db(
            WRITE_SCRIPT,
            DB_INPLACE_SCRIPT,
            &dir.join("b.db"),
            &staged,
            &[]
        ),
        "71 MK"
    );
}

#[test]
fn db_create_script_makes_a_new_file_only() {
    let (_tmp, dir, file, staged) = db_tree();
    let wal = dir.join("a.db-wal");
    // There already: 80, untouched.
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_CREATE_SCRIPT, &wal, &staged, &[]),
        "80 MK"
    );
    assert_eq!(std::fs::read(&wal).unwrap(), b"x");
    std::fs::remove_file(&wal).unwrap();
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_CREATE_SCRIPT, &wal, &staged, &[]),
        "0 MK"
    );
    assert_eq!(std::fs::read(&wal).unwrap(), NEW);
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&wal).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "owner-only: {mode:o}");
    }
    // A link in its place: 70, nothing written through it.
    let journal = dir.join("a.db-journal");
    std::fs::remove_file(&journal).unwrap();
    let target = dir.join("elsewhere");
    std::os::unix::fs::symlink(&target, &journal).unwrap();
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_CREATE_SCRIPT, &journal, &staged, &[]),
        "70 MK"
    );
    assert!(!target.exists());
    // Only a `-wal` or a `-journal` beside the main file is made.
    assert_eq!(
        run_db(
            WRITE_SCRIPT,
            DB_CREATE_SCRIPT,
            &dir.join("b.db"),
            &staged,
            &[]
        ),
        "71 MK"
    );
    // Not while the app runs.
    std::fs::remove_file(&journal).unwrap();
    let env = [("FAKE_PIDOF", "77")];
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_CREATE_SCRIPT, &journal, &staged, &env),
        "78 MK"
    );
    assert!(!journal.exists());
    drop(file);
}

#[test]
fn db_hashes_script_reports_each_part() {
    let (_tmp, dir, file, _staged) = db_tree();
    std::fs::remove_file(dir.join("a.db-journal")).unwrap();
    std::fs::remove_file(dir.join("a.db-wal")).unwrap();
    std::os::unix::fs::symlink(&file, dir.join("a.db-wal")).unwrap();
    let out = std::process::Command::new("sh")
        .args(["-c", DB_HASHES_SCRIPT, "sh", file.to_str().unwrap(), "MK"])
        .output()
        .unwrap();
    let out = String::from_utf8(out.stdout).unwrap();
    let body = out.strip_suffix("MK").expect("the marker ends it");
    let state = parse_db_hashes(body.as_bytes()).unwrap();
    assert_eq!(state.main, PartState::Sha(sha256_hex(OLD)));
    assert_eq!(state.wal, PartState::NotRegular);
    assert_eq!(state.journal, PartState::Absent);
    // A folder that isn't where it was resolved prints no marker.
    let alias = dir.parent().unwrap().join("alias");
    std::os::unix::fs::symlink(&dir, &alias).unwrap();
    let out = std::process::Command::new("sh")
        .args([
            "-c",
            DB_HASHES_SCRIPT,
            "sh",
            alias.join("a.db").to_str().unwrap(),
            "MK",
        ])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains("MK"));
}

#[test]
fn parse_db_hashes_is_bounded() {
    let sha = sha256_hex(b"x");
    let good = format!("main {sha}\nwal absent\njournal other\n");
    let s = parse_db_hashes(good.as_bytes()).unwrap();
    assert_eq!(s.main, PartState::Sha(sha.clone()));
    assert_eq!(s.wal, PartState::Absent);
    assert_eq!(s.journal, PartState::NotRegular);
    for bad in [
        format!("main {}\nwal absent\njournal absent\n", sha.to_uppercase()),
        format!("main {}\nwal absent\njournal absent\n", &sha[1..]),
        format!("wal {sha}\nmain absent\njournal absent\n"),
        format!("main {sha}\nwal absent\n"),
        format!("main {sha}\nwal absent\njournal absent\nextra x\n"),
        format!("main  {sha}\nwal absent\njournal absent\n"),
        "main error\nwal absent\njournal absent\n".to_owned(),
        String::new(),
    ] {
        assert!(parse_db_hashes(bad.as_bytes()).is_err(), "{bad:?}");
    }
    let pieces: [&[u8]; 10] = [
        b"main ",
        b"wal ",
        b"journal ",
        b"absent",
        b"link",
        b"other",
        sha.as_bytes(),
        b"\n",
        b" ",
        b"\xff\x00",
    ];
    let mut rng = Rng(0x5eed_7777_0000_0001);
    for _ in 0..2_000 {
        let mut input = Vec::new();
        for _ in 0..rng.below(12) {
            if rng.below(4) == 0 {
                input.push(rng.next() as u8);
            } else {
                input.extend_from_slice(pieces[rng.below(pieces.len())]);
            }
        }
        let _ = parse_db_hashes(&input);
    }
}

/// A small seeded generator, so the random inputs are the same each run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

// ---- Fix round 1 ----

/// C-1: a companion that can't be removed is found before anything is
/// removed (79, everything left as it was).
#[test]
fn removable_wal_beside_unremovable_shm_restores_or_keeps_wal() {
    let (_tmp, dir, file, staged) = db_tree();
    std::fs::write(dir.join("a.db-wal"), WAL).unwrap();
    let shm = dir.join("a.db-shm");
    std::fs::remove_file(&shm).unwrap();
    std::fs::create_dir(&shm).unwrap();
    std::fs::write(shm.join("inside"), b"x").unwrap();
    let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    assert_eq!(out, "79 MK");
    assert_eq!(
        std::fs::read(dir.join("a.db-wal")).unwrap(),
        WAL,
        "the -wal is kept"
    );
    assert_eq!(std::fs::read(dir.join("a.db-journal")).unwrap(), b"x");
    assert_eq!(std::fs::read(&file).unwrap(), OLD);
}

#[test]
fn code_79_removes_nothing() {
    for odd in ["-wal", "-shm", "-journal"] {
        let (_tmp, dir, file, staged) = db_tree();
        let p = dir.join(format!("a.db{odd}"));
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
        assert_eq!(out, "79 MK", "{odd}");
        for s in ["-wal", "-shm", "-journal"] {
            assert!(dir.join(format!("a.db{s}")).exists(), "{odd}: {s} removed");
        }
        assert_eq!(std::fs::read(&file).unwrap(), OLD);
    }
    // A link in a companion's place is removable (the link itself goes).
    let (_tmp, dir, file, staged) = db_tree();
    let wal = dir.join("a.db-wal");
    std::fs::remove_file(&wal).unwrap();
    std::os::unix::fs::symlink(dir.join("nowhere"), &wal).unwrap();
    assert_eq!(
        run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]),
        "0 MK"
    );
    assert!(std::fs::symlink_metadata(&wal).is_err());
}

/// A removal that fails after the pre-check (here: the folder can't be
/// written) is 81, and nothing is written.
#[test]
fn a_leftover_after_removal_is_81() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, dir, file, staged) = db_tree();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out, "81 MK");
    assert_eq!(std::fs::read(&file).unwrap(), OLD);
}

#[tokio::test]
async fn code_81_takes_the_restore_path() {
    let s = Setup::new(OLD, Some(WAL));
    s.set("codes", "81\n");
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(e.next_step, RESTORED_CHECKED);
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert_eq!(s.device("a.db-wal").unwrap(), WAL, "the -wal is back");
}

/// I-1: a write whose answer never came may still be running: the restore
/// waits until two hashes `stable_gap` apart agree.
#[tokio::test]
async fn timed_out_write_waits_for_a_stable_file_before_restoring() {
    let s = Setup::new(OLD, Some(WAL));
    s.set("codes", "hang\n");
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(
        *outcome,
        DbSaveOutcome::WriteUncertain {
            restored: Some(true)
        }
    );
    assert_eq!(
        e.next_step,
        "The save may have been written; the backup was restored and verified."
    );
    // The background writer was over before the restore wrote: the device
    // holds the backup, not the writer's last bytes.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert_eq!(s.device("a.db-wal").unwrap(), WAL);
    let k = s.kinds();
    let w = k.iter().position(|k| *k == "write").unwrap();
    let waited = k[w..]
        .iter()
        .take_while(|k| **k != "stop")
        .filter(|k| **k == "hashes")
        .count();
    assert!(waited >= 3, "waited for two equal hashes: {k:?}");
    assert_eq!(
        DbSaveOutcome::WriteUncertain {
            restored: Some(false)
        }
        .text(),
        Some("The save may have been written; the backup was restored but couldn't be verified.")
    );
}

#[tokio::test]
async fn a_write_that_never_settles_restores_nothing() {
    let s = Setup::new(OLD, None);
    s.set("codes", "forever\n");
    let times = SaveTimes {
        stable_gap: std::time::Duration::from_millis(200),
        stable_limit: std::time::Duration::from_secs(1),
        ..FAST
    };
    let u = s.save_timed(s.request(base(OLD, None)), &times).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::WriteUncertain { restored: None });
    assert_eq!(e.next_step, UNSETTLED);
    let k = s.kinds();
    assert_eq!(k.iter().filter(|k| **k == "stop").count(), 1, "{k:?}");
    assert_eq!(
        k.iter().filter(|k| **k == "write").count(),
        1,
        "no restore: {k:?}"
    );
    assert_eq!(
        s.store.list(&s.dev_id, REMOTE).len(),
        1,
        "the backup is kept"
    );
}

/// I-2: only the bytes the save preparation checked are written.
#[tokio::test]
async fn snapshot_differs_from_checked_bytes_is_refused() {
    let s = Setup::new(OLD, None);
    let mut req = s.request(base(OLD, None));
    req.checked_sha = sha256_hex(b"what was checked");
    let u = s.save(req).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, CHECK_AGAIN);
    let k = s.kinds();
    assert!(!k.contains(&"backup") && !k.contains(&"push"), "{k:?}");
    assert!(!s.copy.dir.join("next").exists(), "the snapshot goes");
}

/// A save whose copy was closed or whose device stopped (its lock
/// cancelled) writes nothing; a second save of the same copy waits.
#[tokio::test]
async fn a_cancelled_or_held_save_writes_nothing() {
    let s = Setup::new(OLD, None);
    s.copy.save.cancel();
    let u = s.save(s.request(base(OLD, None))).await;
    let (_, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert!(!s.kinds().contains(&"write"));
    let s = Setup::new(OLD, None);
    let _hold = s.copy.save.try_hold().unwrap();
    let u = s.save(s.request(base(OLD, None))).await;
    let (e, _) = failed(&u);
    assert!(e.title.contains("still running"), "{e:?}");
    assert!(s.kinds().is_empty());
}

/// M-3: two spellings of one file share a slot on the resolved path.
#[tokio::test]
async fn a_save_of_the_same_resolved_file_waits() {
    let s = Setup::new(OLD, None);
    let _other = resolved_slot(&s.dev_id, REMOTE).unwrap();
    let u = s.save(s.request(base(OLD, None))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert!(e.title.contains("still running"), "{e:?}");
    assert!(!s.kinds().contains(&"backup"));
}

// ---- Restore (T8) ----

const JOURNAL: &[u8] = b"hot journal pages";

impl Setup {
    /// A database backup record of `path` on this device with `parts`.
    fn record_of(&self, path: &str, parts: &[(DbPart, &[u8])]) -> crate::filebackup::BackupInfo {
        use std::io::Write;
        let draft = self.store.begin_database(&self.dev_id, path).unwrap();
        for (part, bytes) in parts {
            aemu_platform::create_owner_only_file(draft.part_file(*part))
                .unwrap()
                .write_all(bytes)
                .unwrap();
        }
        let present: Vec<DbPart> = parts.iter().map(|(p, _)| *p).collect();
        draft.commit(&present, &[]).unwrap().0
    }

    /// A database backup record of `REMOTE` with `parts`.
    fn record(&self, parts: &[(DbPart, &[u8])]) -> crate::filebackup::BackupInfo {
        self.record_of(REMOTE, parts)
    }

    async fn restore(&self, id: &BackupId) -> ToolUpdate {
        self.restore_timed(id, &FAST).await
    }

    async fn restore_timed(&self, id: &BackupId, times: &SaveTimes) -> ToolUpdate {
        let copies = [self.copy.clone()];
        let req = DbRestoreRequest {
            path: REMOTE.to_owned(),
            id: id.clone(),
            pinned: vec![],
            request: 7,
        };
        restore_database_on(&self.t, &self.store, &self.dev_id, req, &copies, times).await
    }

    /// This device's backups folder.
    fn backup_dir(&self) -> PathBuf {
        self.d.join("backups/files").join(&self.dev_id)
    }
}

/// What a restore that wrote answered: the new baseline and the record of
/// what was there before.
fn restored(u: &ToolUpdate) -> (&DbHashes, &crate::filebackup::BackupInfo) {
    match u {
        ToolUpdate::DatabaseSaved {
            path,
            request,
            baseline,
            backup,
            baseline_kept,
            ..
        } => {
            assert_eq!(path, REMOTE);
            assert_eq!(*request, 7);
            assert!(
                !*baseline_kept,
                "no edit copy's base/ holds the restored state"
            );
            (baseline, backup)
        }
        other => panic!("expected DatabaseSaved, got {other:?}"),
    }
}

/// The bytes of each part of record `id`.
fn record_bytes(s: &Setup, id: &BackupId) -> Vec<(DbPart, Vec<u8>)> {
    s.store
        .read_database(&s.dev_id, id)
        .unwrap()
        .iter()
        .map(|(p, f, _)| (*p, std::fs::read(f).unwrap()))
        .collect()
}

#[tokio::test]
async fn restore_backs_up_current_then_writes_every_part() {
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
    let u = s.restore(&rec.id).await;
    let (baseline, backup) = restored(&u);
    assert_eq!(baseline, &base(OLD, Some(WAL)));
    // What the device held is kept first, as one more record.
    assert_ne!(backup.id, rec.id);
    assert_eq!(record_bytes(&s, &backup.id), [(DbPart::Main, NEW.to_vec())]);
    assert_eq!(s.store.list(&s.dev_id, REMOTE).len(), 2);
    assert_eq!(
        s.kinds(),
        [
            "owner", "stop", "running", "resolve", "hashes", "backup", "running", "stop",
            "running", "mkdir", "push", "sha", "mkdir", "push", "sha", "touch", "write", "create",
            "rm", "rm", "hashes"
        ]
    );
    // Staging the second part, the first part's folder was touched again
    // (as its owner): a long restore never leaves a live folder an hour
    // old for a sweep.
    let log = std::fs::read_to_string(&s.log).unwrap();
    let calls: Vec<&str> = log.split("-P\n5137\n").collect();
    let first = calls
        .iter()
        .find(|c| c.contains("mkdir") && c.contains("aemu-edit-"))
        .and_then(|c| {
            c.find("/data/local/tmp/aemu-edit-")
                .map(|at| &c[at..at + 42])
        })
        .unwrap()
        .to_owned();
    let touch = calls.iter().find(|c| c.contains("touch -c")).unwrap();
    assert!(touch.contains(&first), "{touch}");
    // The main file through the in-place script, the -wal made again.
    let log = std::fs::read_to_string(&s.log).unwrap();
    let calls: Vec<&str> = log.split("-P\n5137\n").collect();
    let write = calls.iter().find(|c| c.contains("no 79")).unwrap();
    assert!(
        write.contains("'/data/data/com.x/databases/a.db'"),
        "{write}"
    );
    assert!(write.contains("'com.x' '10123'"), "{write}");
    let create = calls.iter().find(|c| c.contains("no 80")).unwrap();
    assert!(
        create.contains("'/data/data/com.x/databases/a.db-wal'"),
        "{create}"
    );
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert_eq!(s.device("a.db-wal").unwrap(), WAL);
    assert!(s.device("a.db-journal").is_none());
}

#[tokio::test]
async fn restore_writes_the_recorded_journal() {
    // A record with a -journal makes it again.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Journal, JOURNAL)]);
    let u = s.restore(&rec.id).await;
    let (baseline, _) = restored(&u);
    assert_eq!(
        baseline.journal.as_deref(),
        Some(sha256_hex(JOURNAL).as_str())
    );
    assert_eq!(baseline.wal, None);
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert_eq!(s.device("a.db-journal").unwrap(), JOURNAL);
    // One without removes the device's.
    let s = Setup::new(NEW, None);
    std::fs::write(s.d.join("dev/a.db-journal"), b"stale").unwrap();
    let rec = s.record(&[(DbPart::Main, OLD)]);
    let u = s.restore(&rec.id).await;
    let (baseline, backup) = restored(&u);
    assert_eq!(baseline, &base(OLD, None));
    assert!(s.device("a.db-journal").is_none());
    // The stale -journal is in the record of what was there.
    assert_eq!(
        record_bytes(&s, &backup.id),
        [
            (DbPart::Main, NEW.to_vec()),
            (DbPart::Journal, b"stale".to_vec())
        ]
    );
    assert!(!s.kinds().contains(&"create"));
}

#[tokio::test]
async fn restore_removes_the_shm() {
    let s = Setup::new(NEW, None);
    std::fs::write(s.d.join("dev/a.db-shm"), b"shared memory").unwrap();
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
    let u = s.restore(&rec.id).await;
    restored(&u);
    assert!(s.device("a.db-shm").is_none());
    assert_eq!(s.device("a.db-wal").unwrap(), WAL);
    // The removal is the in-place script's; no step makes a -shm.
    let log = std::fs::read_to_string(&s.log).unwrap();
    assert!(!log.contains("a.db-shm'"), "no step names the -shm");
    // That script removes it on the device (a host run).
    let (_tmp, dir, file, staged) = db_tree();
    let out = run_db(WRITE_SCRIPT, DB_INPLACE_SCRIPT, &file, &staged, &[]);
    assert_eq!(out, "0 MK");
    assert!(!dir.join("a.db-shm").exists());
}

/// Another record id of the same form that names no backup.
fn gone_id(id: &BackupId) -> BackupId {
    let mut text = id.as_str().to_owned();
    text.replace_range(0..1, if text.starts_with('1') { "2" } else { "1" });
    BackupId::new(&text).unwrap()
}

#[tokio::test]
async fn restore_of_a_tampered_backup_writes_nothing() {
    use std::io::Write;
    // A part whose bytes changed on this computer.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
    let wal = s.backup_dir().join(format!("{}.wal", rec.id.as_str()));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&wal)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let u = s.restore(&rec.id).await;
    let (_, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert!(s.kinds().is_empty(), "no device step: {:?}", s.kinds());
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert_eq!(s.store.list(&s.dev_id, REMOTE).len(), 1, "no backup taken");

    // A hand-edited sidecar naming the main file twice (each part's bytes
    // still match it) doesn't make one database.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    let car = s.backup_dir().join(format!("{}.json", rec.id.as_str()));
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&car).unwrap()).unwrap();
    let main = v["parts"][0].clone();
    v["parts"] = serde_json::json!([main.clone(), main]);
    std::fs::write(&car, serde_json::to_vec(&v).unwrap()).unwrap();
    let u = s.restore(&rec.id).await;
    let (_, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert!(s.kinds().is_empty(), "{:?}", s.kinds());

    // A record of another path, and one that isn't there.
    let s = Setup::new(NEW, None);
    let other = s.record_of("/data/data/com.x/databases/b.db", &[(DbPart::Main, OLD)]);
    for id in [other.id.clone(), gone_id(&other.id)] {
        let u = s.restore(&id).await;
        let (_, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched);
    }
    assert!(s.kinds().is_empty(), "{:?}", s.kinds());
}

#[tokio::test]
async fn database_restore_of_a_text_record_is_refused() {
    let s = Setup::new(NEW, None);
    let (text, _) = s.store.put(&s.dev_id, REMOTE, OLD, &[]).unwrap();
    let u = s.restore(&text.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, TEXT_BACKUP_ELSEWHERE);
    assert_eq!(
        TEXT_BACKUP_ELSEWHERE,
        "This is a text backup, not a database backup, so it can't be restored here."
    );
    assert!(s.kinds().is_empty(), "{:?}", s.kinds());
    assert_eq!(s.device("a.db").unwrap(), NEW);
}

#[tokio::test]
async fn restore_refuses_while_the_app_keeps_running() {
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    s.set("running", "stopped\nrunning\nrunning\n");
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(e.title, "com.x started again; nothing was written");
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    let k = s.kinds();
    assert!(!k.contains(&"push") && !k.contains(&"write"), "{k:?}");
    assert_eq!(s.device("a.db").unwrap(), NEW);
}

/// A restore while a save of that database holds its lock waits.
#[tokio::test]
async fn a_restore_waits_for_a_save() {
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    let hold = s.copy.save.try_hold().unwrap();
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, SAVE_RUNNING);
    assert_eq!(SAVE_RUNNING, "Wait for the save to finish.");
    assert!(s.kinds().is_empty());
    // So does one while a save of the resolved file runs.
    drop(hold);
    let _other = resolved_slot(&s.dev_id, REMOTE).unwrap();
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, SAVE_RUNNING);
    assert!(!s.kinds().contains(&"backup"));
}

/// A restore whose write fails writes back what it replaced (the record
/// it just took) and says whether that was checked.
#[tokio::test]
async fn a_failed_restore_writes_the_state_before_back() {
    let s = Setup::new(NEW, Some(b"new frames"));
    let rec = s.record(&[(DbPart::Main, OLD)]);
    s.set("codes", "72\n");
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(e.next_step, RESTORE_UNDONE_CHECKED);
    assert_eq!(
        RESTORE_UNDONE_CHECKED,
        "The restore failed, so the database as it was before was written back and checked."
    );
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert_eq!(s.device("a.db-wal").unwrap(), b"new frames");
    // Its texts, by outcome.
    assert_eq!(
        DbSaveOutcome::Restored { verified: false }.restore_text(),
        Some(RESTORE_UNDONE_UNCHECKED)
    );
    assert_eq!(
        DbSaveOutcome::RestoreFailed.restore_text(),
        Some(RESTORE_NOT_UNDONE)
    );
    assert_eq!(
        RESTORE_NOT_UNDONE,
        "The restore failed and the database as it was before couldn't be written back. It is kept on this computer as the newest backup: use Restore… to try again."
    );
    assert_eq!(DbSaveOutcome::Untouched.restore_text(), None);
}

/// A write code that wrote nothing leaves the device as it was, with no
/// write-back.
#[tokio::test]
async fn a_restore_write_that_wrote_nothing_is_untouched() {
    for code in ["70", "75", "77", "78", "79"] {
        let s = Setup::new(NEW, None);
        let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
        s.set("codes", &format!("{code}\n"));
        let u = s.restore(&rec.id).await;
        let (_, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched, "{code}");
        let k = s.kinds();
        assert_eq!(
            k.iter().filter(|k| **k == "write").count(),
            1,
            "{code}: {k:?}"
        );
        assert!(!k.contains(&"create"), "{code}: {k:?}");
        assert_eq!(s.device("a.db").unwrap(), NEW, "{code}");
    }
}

/// A restore write whose answer never came is waited out before what was
/// there goes back.
#[tokio::test]
async fn a_restore_write_that_never_answered_is_waited_out() {
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
    s.set("codes", "hang\n");
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(
        *outcome,
        DbSaveOutcome::WriteUncertain {
            restored: Some(true)
        }
    );
    assert_eq!(e.next_step, RESTORE_MAYBE_CHECKED);
    assert_eq!(e.title, "Couldn't restore a.db");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert!(s.device("a.db-wal").is_none());
    let k = s.kinds();
    let w = k.iter().position(|k| *k == "write").unwrap();
    let waited = k[w..]
        .iter()
        .take_while(|k| **k != "stop")
        .filter(|k| **k == "hashes")
        .count();
    assert!(waited >= 3, "waited for two equal hashes: {k:?}");
}

/// The record being restored is never pruned by the backup taken first.
#[tokio::test]
async fn the_restored_record_is_never_pruned() {
    let mut s = Setup::new(NEW, None);
    s.store = BackupStore::with_limits(s.d.join("backups"), 1, 1 << 30);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    let u = s.restore(&rec.id).await;
    restored(&u);
    assert_eq!(s.device("a.db").unwrap(), OLD);
    assert!(
        s.store
            .list(&s.dev_id, REMOTE)
            .iter()
            .any(|b| b.id == rec.id),
        "the restored record is kept"
    );
}

#[test]
fn debug_of_restore_request_shows_lengths() {
    let s = Setup::new(NEW, None);
    let rec = s.record_of(
        "/data/data/com.secret/databases/a.db",
        &[(DbPart::Main, OLD)],
    );
    let req = DbRestoreRequest {
        path: "/data/data/com.secret/databases/a.db".into(),
        id: rec.id,
        pinned: vec!["/data/data/com.secret/x".into()],
        request: 3,
    };
    let text = format!("{req:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("path_len"), "{text}");
}

// ---- Fix round 1 (T8 review) ----

/// [`FAST`] with a staging cap of `cap` bytes.
fn capped(cap: u64) -> SaveTimes {
    SaveTimes {
        stage_cap: cap,
        ..FAST
    }
}

/// I1: a device part too large to stage could never be written back, so
/// the restore stops with nothing written once the backup shows it.
#[tokio::test]
async fn restore_refuses_when_current_parts_exceed_the_staging_cap() {
    assert_eq!(SAVE_TIMES.stage_cap, crate::tools::DB_COPY_CAP);
    // The main file (28 bytes) over a 20-byte cap.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    let u = s.restore_timed(&rec.id, &capped(20)).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, TOO_LARGE_TO_RESTORE);
    assert_eq!(
        TOO_LARGE_TO_RESTORE,
        "This database is too large to restore safely."
    );
    let k = s.kinds();
    assert!(!k.contains(&"push") && !k.contains(&"write"), "{k:?}");
    assert_eq!(s.device("a.db").unwrap(), NEW);
    // A -wal over the cap, the same.
    let s = Setup::new(OLD, Some(&[b'w'; 64]));
    let rec = s.record(&[(DbPart::Main, NEW)]);
    let u = s.restore_timed(&rec.id, &capped(40)).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, TOO_LARGE_TO_RESTORE);
    assert!(!e.next_step.contains("Restore…"));
    assert!(!s.kinds().contains(&"write"));
    assert_eq!(s.device("a.db-wal").unwrap(), [b'w'; 64]);
}

/// I1 in the save: the device's state it would write back must fit too.
#[tokio::test]
async fn save_refuses_when_current_parts_exceed_the_staging_cap() {
    let s = Setup::new(OLD, Some(&[b'w'; 64]));
    let mut req = s.request(base(OLD, None));
    req.overwrite_changed = true;
    let u = s.save_timed(req, &capped(40)).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, TOO_LARGE_TO_SAVE);
    assert_eq!(
        TOO_LARGE_TO_SAVE,
        "This database is too large to save safely."
    );
    let k = s.kinds();
    assert!(!k.contains(&"push") && !k.contains(&"write"), "{k:?}");
    assert_eq!(s.device("a.db").unwrap(), OLD);
}

/// I1: a chosen record too large to stage is refused before the device.
#[tokio::test]
async fn a_record_over_the_staging_cap_is_refused_before_the_device() {
    let s = Setup::new(OLD, None);
    let rec = s.record(&[(DbPart::Main, NEW)]);
    let u = s.restore_timed(&rec.id, &capped(20)).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Untouched);
    assert_eq!(e.next_step, TOO_LARGE_TO_RESTORE);
    assert!(s.kinds().is_empty(), "{:?}", s.kinds());
}

/// M3: a refused restore names the restore, never the save.
#[tokio::test]
async fn restore_refusals_name_the_restore() {
    for (code, says) in [("78", "restore again"), ("75", "then restore")] {
        let s = Setup::new(NEW, None);
        let rec = s.record(&[(DbPart::Main, OLD)]);
        s.set("codes", &format!("{code}\n"));
        let u = s.restore(&rec.id).await;
        let (e, outcome) = failed(&u);
        assert_eq!(*outcome, DbSaveOutcome::Untouched);
        assert!(e.next_step.contains(says), "{code}: {e:?}");
        assert!(!e.next_step.contains("save"), "{code}: {e:?}");
    }
    // The save keeps its own word.
    let s = Setup::new(OLD, None);
    s.set("codes", "78\n");
    let u = s.save(s.request(base(OLD, None))).await;
    let (e, _) = failed(&u);
    assert!(e.next_step.contains("save again"), "{e:?}");
}

/// M2: a write-back whose record is gone says so, never "use Restore…".
#[tokio::test]
async fn a_gone_backup_is_not_offered_for_restore() {
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    for ext in ["bak", "json"] {
        std::fs::remove_file(s.backup_dir().join(format!("{}.{ext}", rec.id.as_str()))).unwrap();
    }
    let owner = DbOwner {
        package: "com.x".into(),
        user: 0,
    };
    let back = restore_backup(
        &s.t,
        &DataAccess::Root,
        &owner,
        10123,
        REMOTE,
        &s.store,
        &s.dev_id,
        &rec,
    )
    .await;
    assert_eq!(back.outcome, DbSaveOutcome::RestoreFailed);
    assert!(back.gone);
    assert_eq!(back.text(DbSaveOutcome::text), Some(BACKUP_GONE));
    assert_eq!(
        BACKUP_GONE,
        "The backup of the database as it was before is gone from this computer, so it couldn't be written back."
    );
    assert!(s.kinds().is_empty());
}

/// M7: code 81 on the main file, and a failed -wal, both put back what was
/// there.
#[tokio::test]
async fn a_restore_left_with_mismatched_parts_writes_the_state_before_back() {
    let s = Setup::new(NEW, Some(b"new frames"));
    let rec = s.record(&[(DbPart::Main, OLD)]);
    s.set("codes", "81\n");
    let u = s.restore(&rec.id).await;
    let (_, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert_eq!(s.device("a.db-wal").unwrap(), b"new frames");
    // The main file written, its -wal refused.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD), (DbPart::Wal, WAL)]);
    s.set("create-codes", "72\n");
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::Restored { verified: true });
    assert_eq!(e.next_step, RESTORE_UNDONE_CHECKED);
    assert_eq!(s.device("a.db").unwrap(), NEW);
    assert!(s.device("a.db-wal").is_none());
}

// ---- A write-back that never answered (T12 carry) ----

/// A write-back whose own answer never came is neither a failure nor a
/// restore: it may not have finished, the backup is kept, and the text
/// never says the device is unchanged.
#[tokio::test]
async fn a_write_back_that_never_answered_is_its_own_outcome() {
    let s = Setup::new(OLD, Some(WAL));
    // The save's write cuts the file; the write-back hangs.
    s.set("codes", "72\nhang\n");
    let u = s.save(s.request(base(OLD, Some(WAL)))).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::RestoreUncertain);
    assert_eq!(e.next_step, RESTORE_UNCERTAIN);
    assert_eq!(
        RESTORE_UNCERTAIN,
        "The restore may not have finished. The backup is kept; open the file again before you try anything else."
    );
    for word in ["unchanged", "untouched", "nothing was written", "verified"] {
        assert!(!e.next_step.contains(word), "{word}");
    }
    assert!(
        !s.store.list(&s.dev_id, REMOTE).is_empty(),
        "the backup is kept"
    );
    assert_eq!(
        DbSaveOutcome::RestoreUncertain.text(),
        Some(RESTORE_UNCERTAIN)
    );
    assert_eq!(
        DbSaveOutcome::RestoreUncertain.restore_text(),
        Some(RESTORE_UNCERTAIN)
    );
    // The background writer ends before its folder goes.
    std::thread::sleep(std::time::Duration::from_millis(800));
    // A restore whose own write-back of what was there never answered.
    let s = Setup::new(NEW, None);
    let rec = s.record(&[(DbPart::Main, OLD)]);
    s.set("codes", "72\nhang\n");
    let u = s.restore(&rec.id).await;
    let (e, outcome) = failed(&u);
    assert_eq!(*outcome, DbSaveOutcome::RestoreUncertain);
    assert_eq!(e.next_step, RESTORE_UNCERTAIN);
    std::thread::sleep(std::time::Duration::from_millis(800));
}
