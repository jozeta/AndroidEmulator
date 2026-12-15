//! The adb tab: one typed adb command at a time, run as
//! `adb -P <port> -s <this device> <args>` (see `adbline` for what is
//! allowed). Output and errors stream back as plain lines; Stop and a
//! 10-minute limit end the adb child.

use super::adbline::{plan, split_line};
use super::files::{candidate, ensure_exports};
use super::flow::Flow;
use super::{
    AdbExit, Batch, SHELL_BATCH_MAX, SHELL_BATCH_WAIT, ToolUpdate, adbd_restarted, plain_target,
};
use crate::media::timestamp;
use crate::state::{SharedCore, uerr};
use aemu_adb::{AdbError, LineStream, TransferLimits};
use aemu_sdk::UserError;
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
    if plan.bugreport {
        return bugreport(&adb, &serial, &exports, &stop, COMMAND_TIMEOUT).await;
    }
    let started = adb.run_user(&serial, plan.argv()).await;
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
    if plan.restarts_adbd && exit == AdbExit::Code(0) {
        adbd_restarted(core, id);
    }
    Ok(vec![ToolUpdate::AdbDone {
        exit,
        saved: vec![],
    }])
}

/// The bug report, taken by the app: `bugreportz -s` streamed through the
/// capped exec-out path into `bugreport-<time>.zip` in the exports folder
/// (0600), and checked to be a zip. adb's own `bugreport` is never used: it
/// writes the files the device names. Like any command it is stopped (and its
/// partial file removed) after `timeout`. A device whose `bugreportz` has no `-s`
/// (an old image) gets a message, not the other way.
async fn bugreport(
    adb: &aemu_adb::Adb,
    serial: &str,
    exports: &std::path::Path,
    stop: &Notify,
    timeout: Duration,
) -> Result<Vec<ToolUpdate>, UserError> {
    let failed = |next: &str, details: String| uerr("Couldn't take the bug report", next, details);
    let name = format!("bugreport-{}.zip", timestamp());
    // The file is created exclusively; a clash moves on to the next name. A
    // stop (or the future being dropped) ends adb and removes the file.
    let deadline = Instant::now() + timeout;
    let mut n = 1;
    let dest = loop {
        let dest = exports.join(candidate(&name, n));
        let copy = adb.exec_out_to_file(
            serial,
            &["bugreportz", "-s"],
            &dest,
            TransferLimits::DEFAULT,
        );
        let result = tokio::select! {
            r = copy => r,
            () = stop.notified() => {
                return Ok(vec![ToolUpdate::AdbDone { exit: AdbExit::Stopped, saved: vec![] }]);
            }
            () = tokio::time::sleep_until(deadline) => {
                return Ok(vec![ToolUpdate::AdbDone { exit: AdbExit::TimedOut, saved: vec![] }]);
            }
        };
        match result {
            Ok(_) => break dest,
            Err(AdbError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {
                n += 1;
            }
            Err(AdbError::TooLarge { .. }) => {
                return Err(failed("The report is larger than 2 GiB.", String::new()));
            }
            Err(e @ AdbError::DiskLow { .. }) => {
                return Err(failed("Free some disk space and try again.", e.to_string()));
            }
            Err(e) => {
                return Err(failed("Try again in a moment.", e.to_string()));
            }
        }
    };
    if !is_zip(&dest) {
        let line = aemu_adb::first_line(&dest);
        if let Err(e) = std::fs::remove_file(&dest) {
            tracing::warn!(error = %e, "could not remove a failed bug report");
        }
        return Err(failed(
            "This device's bugreportz doesn't support streaming (-s), so the report can't be taken here. Use a newer system image.",
            line,
        ));
    }
    Ok(vec![ToolUpdate::AdbDone {
        exit: AdbExit::Code(0),
        saved: vec![dest],
    }])
}

/// Whether the file starts like a zip (`PK\x03\x04`).
fn is_zip(path: &std::path::Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && head == *b"PK\x03\x04"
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
        // Stop once the script is running (its pid is written before "up"),
        // plus a moment for "up" to arrive; a fixed early stop could come
        // before a slow machine had even started the script.
        let stopper = Arc::clone(&stop);
        let waited = pidfile.clone();
        tokio::spawn(async move {
            let end = Instant::now() + Duration::from_secs(30);
            while !std::fs::read_to_string(&waited).is_ok_and(|t| t.ends_with('\n'))
                && Instant::now() < end
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            stopper.notify_one();
        });
        let started = Instant::now();
        let (outcome, lines, _) = driven(&mut s, &stop, COMMAND_TIMEOUT).await;
        assert_eq!((outcome, lines), (Outcome::Stopped, vec!["up".to_string()]));
        // Far below the 600 s the child would sleep.
        assert!(started.elapsed() < Duration::from_secs(40));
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

    #[tokio::test]
    async fn a_bug_report_that_runs_too_long_is_stopped_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "exec sleep 600");
        let adb = Adb::new(bin, 5137, vec![]);
        let exports = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let stop = Notify::new();
        let run = bugreport(
            &adb,
            "emulator-5554",
            exports.path(),
            &stop,
            Duration::from_millis(300),
        );
        let result = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("the time limit applies to the bug report");
        assert!(started.elapsed() < Duration::from_secs(4));
        let updates = result.expect("a timeout is an answer, not an error");
        assert!(
            matches!(
                updates.as_slice(),
                [ToolUpdate::AdbDone { exit: AdbExit::TimedOut, saved }] if saved.is_empty()
            ),
            "{updates:?}"
        );
        assert_eq!(std::fs::read_dir(exports.path()).unwrap().count(), 0);
    }

    #[test]
    fn only_a_real_zip_counts_as_a_bug_report() {
        let dir = tempfile::tempdir().unwrap();
        let (ok, bad, short) = (
            dir.path().join("ok"),
            dir.path().join("bad"),
            dir.path().join("short"),
        );
        std::fs::write(&ok, b"PK\x03\x04rest").unwrap();
        std::fs::write(&bad, b"usage: bugreportz").unwrap();
        std::fs::write(&short, b"PK").unwrap();
        assert!(is_zip(&ok) && !is_zip(&bad) && !is_zip(&short));
        assert!(!is_zip(&dir.path().join("missing")));
    }
}
