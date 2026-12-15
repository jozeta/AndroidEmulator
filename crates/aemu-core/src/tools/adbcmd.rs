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
use crate::state::{SharedCore, uerr};
use aemu_adb::LineStream;
use aemu_sdk::UserError;
use std::path::PathBuf;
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
    let started = adb.run_user(&serial, argv).await;
    let mut stream = match started {
        Ok(s) => s,
        Err(e) => {
            discard_empty(&outputs);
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
    let mut notes = vec![];
    for dir in &outputs {
        if let Err(e) = make_private(dir) {
            notes.push(format!("[couldn't make {} private: {e}]", dir.display()));
        }
    }
    let saved = keep_nonempty(&outputs);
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

/// Removes the output folders that nothing was written to (a command that
/// failed); returns the others.
fn keep_nonempty(outputs: &[PathBuf]) -> Vec<PathBuf> {
    outputs
        .iter()
        .filter(|d| std::fs::remove_dir(d).is_err())
        .cloned()
        .collect()
}

fn discard_empty(outputs: &[PathBuf]) {
    for d in outputs {
        let _ = std::fs::remove_dir(d);
    }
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
        assert_eq!(keep_nonempty(&[empty.clone(), full.clone()]), [full]);
        assert!(!empty.exists());
    }
}
