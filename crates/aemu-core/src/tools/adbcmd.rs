//! The adb tab: one typed adb command at a time, run as
//! `adb -P <port> -s <this device> <args>` (see `adbline` for what is
//! allowed). Output and errors stream back as plain lines; Stop and a
//! 10-minute limit end the adb child.

use super::adbline::{plan, split_line};
use super::files::{ensure_exports, make_private};
use super::flow::Flow;
use super::{
    AdbExit, Batch, SHELL_BATCH_MAX, SHELL_BATCH_WAIT, ToolUpdate, adbd_restarted, plain_target,
};
use crate::media::safe_file_name;
use crate::state::{SharedCore, uerr};
use aemu_adb::LineStream;
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// A command that runs longer than this is stopped.
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(600);
/// How long to wait for the exit code after the output has ended.
const EXIT_WAIT: Duration = Duration::from_secs(5);

/// Runs one line of the adb tab for the command that got `epoch`; answers
/// with its output and how it ended. A refusal or a start failure is the
/// error (nothing ran).
pub(crate) async fn run(
    core: &SharedCore,
    id: &str,
    line: &str,
    epoch: u64,
    stop: Arc<Notify>,
) -> Result<Vec<ToolUpdate>, UserError> {
    let result = run_command(core, id, line, stop).await;
    // Free the slot before the answer goes out, so the next command that the
    // answer invites is not turned away as busy.
    if let Some(l) = core
        .live()
        .get_mut(id)
        .filter(|l| l.adb_cmd.as_ref().is_some_and(|c| c.epoch == epoch))
    {
        l.adb_cmd = None;
    }
    result
}

async fn run_command(
    core: &SharedCore,
    id: &str,
    line: &str,
    stop: Arc<Notify>,
) -> Result<Vec<ToolUpdate>, UserError> {
    let refused = |why: &str| uerr(why, "", "");
    let args = split_line(line).map_err(refused)?;
    let exports = ensure_exports(core)?;
    let plan = plan(&args, &exports).map_err(|e| refused(&e))?;
    let (adb, serial, _) = plain_target(core, id).await?;
    let (argv, outputs) = plan.materialize(&exports).map_err(|e| {
        uerr(
            "Couldn't prepare the exports folder",
            "Check that your Downloads folder exists and is writable.",
            e.to_string(),
        )
    })?;
    // Whatever ends this function (also a cancelled command), the folders end
    // up private and the empty ones are gone.
    let mut folders = OutputFolders::new(outputs);
    let started = adb.run_user(&serial, argv).await;
    let mut stream = match started {
        Ok(s) => s,
        Err(e) => {
            return Err(uerr(
                "Couldn't run the command",
                "Try again in a moment.",
                e.to_string(),
            ));
        }
    };
    let mut flow = Flow::new();
    let outcome = drive(&mut stream, &stop, COMMAND_TIMEOUT, |lines, last| {
        flow.adb(core, id, lines, last);
    })
    .await;
    let exit = match outcome {
        Outcome::Ended => match tokio::time::timeout(EXIT_WAIT, stream.exit_code()).await {
            Ok(Some(code)) => AdbExit::Code(code),
            _ => AdbExit::NoCode,
        },
        Outcome::Stopped => AdbExit::Stopped,
        Outcome::TimedOut => AdbExit::TimedOut,
    };
    // Files that came from the device are for the owner only.
    let (notes, saved) = folders.finish();
    if plan.restarts_adbd && exit == AdbExit::Code(0) {
        adbd_restarted(core, id);
    }
    let mut updates = vec![];
    if !notes.is_empty() {
        updates.push(ToolUpdate::AdbOutput(notes));
    }
    updates.push(ToolUpdate::AdbDone { exit, saved });
    Ok(updates)
}

/// The folders a command writes into. Once it is over, or dropped before
/// (the command was cancelled), they are cleaned of anything but regular
/// files with safe names, made private, and removed if nothing is left.
struct OutputFolders {
    dirs: Vec<PathBuf>,
}

impl OutputFolders {
    fn new(dirs: Vec<PathBuf>) -> Self {
        Self { dirs }
    }

    /// Does the work now and disarms the guard. Returns notes for the user
    /// and the folders that hold something.
    fn finish(&mut self) -> (Vec<String>, Vec<PathBuf>) {
        let mut notes = vec![];
        let mut kept = vec![];
        for dir in std::mem::take(&mut self.dirs) {
            let dropped = drop_unsafe_entries(&dir);
            if dropped > 0 {
                notes.push(format!(
                    "[left out {dropped} item(s) the device named unsafely in {}]",
                    dir.display()
                ));
            }
            if let Err(e) = make_private(&dir) {
                notes.push(format!("[couldn't make {} private: {e}]", dir.display()));
            }
            // Only an empty folder can be removed this way.
            if std::fs::remove_dir(&dir).is_err() {
                kept.push(dir);
            }
        }
        (notes, kept)
    }
}

impl Drop for OutputFolders {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Removes from `dir` everything but regular files whose name is already a
/// safe file name (adb names a bug report file after what the device says).
/// Returns how many items were removed.
fn drop_unsafe_entries(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut dropped = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let safe = std::fs::symlink_metadata(entry.path()).is_ok_and(|m| m.is_file())
            && name.to_str().is_some_and(|n| safe_file_name(n) == n);
        if safe {
            continue;
        }
        let path = entry.path();
        let is_dir = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        let removed = if is_dir {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match removed {
            Ok(()) => dropped += 1,
            Err(e) => tracing::warn!(error = %e, "could not remove an unsafe output item"),
        }
    }
    dropped
}

/// Why [`drive`] stopped.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// The output ended (the child exited).
    Ended,
    Stopped,
    TimedOut,
}

/// Passes the child's output lines to `send` in batches until it ends, `stop`
/// is notified or `timeout` passes (the child is then killed). `send` gets
/// the lines and whether it is the last call (always made once at the end).
async fn drive(
    stream: &mut LineStream,
    stop: &Notify,
    timeout: Duration,
    mut send: impl FnMut(Vec<String>, bool),
) -> Outcome {
    let mut batch = Batch::new(SHELL_BATCH_MAX, SHELL_BATCH_WAIT);
    let deadline = Instant::now() + timeout;
    let outcome = loop {
        let due = batch.due().unwrap_or(deadline);
        tokio::select! {
            line = stream.next_line() => match line {
                Some(line) => {
                    if let Some(full) = batch.push(line) {
                        send(full, false);
                    }
                }
                None => break Outcome::Ended,
            },
            () = tokio::time::sleep_until(due), if batch.due().is_some() => {
                send(batch.take(), false);
            }
            () = stop.notified() => break Outcome::Stopped,
            () = tokio::time::sleep_until(deadline) => break Outcome::TimedOut,
        }
    };
    if outcome != Outcome::Ended {
        stream.kill().await;
    }
    send(batch.take(), true);
    outcome
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use aemu_adb::Adb;
    use std::path::Path;

    async fn stream_of(dir: &Path, body: &str) -> LineStream {
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir, body);
        Adb::new(bin, 5137, vec![])
            .spawn_lines(vec![], false)
            .await
            .unwrap()
    }

    /// Runs `drive` and returns what it sent (lines, and whether the last call
    /// was flagged) and how it ended.
    async fn driven(
        stream: &mut LineStream,
        stop: &Notify,
        timeout: Duration,
    ) -> (Outcome, Vec<String>, usize) {
        let mut lines = vec![];
        let mut lasts = 0;
        let outcome = drive(stream, stop, timeout, |l, last| {
            lines.extend(l);
            lasts += usize::from(last);
        })
        .await;
        (outcome, lines, lasts)
    }

    #[tokio::test]
    async fn output_is_sent_until_the_command_ends() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stream_of(dir.path(), "echo a\necho b >&2\nexit 1").await;
        let (outcome, mut lines, lasts) = driven(&mut s, &Notify::new(), COMMAND_TIMEOUT).await;
        lines.sort();
        assert_eq!(
            (outcome, lines, lasts),
            (Outcome::Ended, vec!["a".into(), "b".into()], 1)
        );
        assert_eq!(s.exit_code().await, Some(1));
    }

    #[tokio::test]
    async fn stop_kills_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let body = format!("echo $$ > '{}'\necho up\nexec sleep 600", pidfile.display());
        let mut s = stream_of(dir.path(), &body).await;
        let stop = Arc::new(Notify::new());
        let stopper = Arc::clone(&stop);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            stopper.notify_one();
        });
        let started = Instant::now();
        let (outcome, lines, _) = driven(&mut s, &stop, COMMAND_TIMEOUT).await;
        assert_eq!((outcome, lines), (Outcome::Stopped, vec!["up".to_string()]));
        assert!(started.elapsed() < Duration::from_secs(3));
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "the adb child survived Stop");
    }

    #[tokio::test]
    async fn a_command_that_runs_too_long_is_killed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stream_of(dir.path(), "exec sleep 600").await;
        let started = Instant::now();
        let (outcome, _, lasts) = driven(&mut s, &Notify::new(), Duration::from_millis(300)).await;
        assert_eq!((outcome, lasts), (Outcome::TimedOut, 1));
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(s.next_line().await, None, "the child is gone");
    }

    #[tokio::test]
    async fn a_stop_pressed_before_the_loop_is_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stream_of(dir.path(), "exec sleep 600").await;
        let stop = Notify::new();
        stop.notify_one();
        let (outcome, _, _) = driven(&mut s, &stop, COMMAND_TIMEOUT).await;
        assert_eq!(outcome, Outcome::Stopped);
    }

    #[tokio::test]
    async fn output_arrives_in_batches() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = stream_of(dir.path(), "yes line | head -n 1000").await;
        let mut sizes = vec![];
        let outcome = drive(&mut s, &Notify::new(), COMMAND_TIMEOUT, |l, _| {
            sizes.push(l.len())
        })
        .await;
        assert_eq!(outcome, Outcome::Ended);
        assert_eq!(sizes.iter().sum::<usize>(), 1000);
        assert!(sizes.iter().all(|n| *n <= SHELL_BATCH_MAX), "{sizes:?}");
    }

    #[test]
    fn empty_output_folders_are_removed_and_the_others_kept() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        let full = dir.path().join("full");
        std::fs::create_dir(&empty).unwrap();
        std::fs::create_dir(&full).unwrap();
        std::fs::write(full.join("f"), "x").unwrap();
        let (notes, kept) = OutputFolders::new(vec![empty.clone(), full.clone()]).finish();
        assert_eq!((notes, kept), (vec![], vec![full]));
        assert!(!empty.exists());
    }

    #[test]
    fn a_cancelled_command_still_leaves_private_files_and_no_empty_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let full = dir.path().join("full");
        let empty = dir.path().join("empty");
        std::fs::create_dir(&full).unwrap();
        std::fs::create_dir(&empty).unwrap();
        let file = full.join("report.zip");
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        // The guard is dropped without `finish`, as when the task is aborted.
        drop(OutputFolders::new(vec![full.clone(), empty.clone()]));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&full), 0o700);
        assert!(!empty.exists());
    }

    #[test]
    fn only_regular_files_with_safe_names_stay_in_an_output_folder() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("bugreport-2026-12-15.zip"), "ok").unwrap();
        std::fs::write(out.join("bad name?.zip"), "x").unwrap();
        std::fs::write(out.join("con.txt"), "x").unwrap();
        std::fs::write(out.join(".hidden"), "x").unwrap();
        std::fs::create_dir(out.join("sub")).unwrap();
        std::fs::write(out.join("sub/inner"), "x").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", out.join("link")).unwrap();
        let (notes, kept) = OutputFolders::new(vec![out.clone()]).finish();
        assert_eq!(kept, std::slice::from_ref(&out));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("5 item(s)"), "{notes:?}");
        let left: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, ["bugreport-2026-12-15.zip"]);
    }
}
