//! The Chrome graphics fix on Research devices. On emulator 37 with API 37
//! on Apple Silicon, Chrome's Vulkan path draws corrupted blocks; Chrome's
//! command line `_ --disable-features=Vulkan` stops it. Chrome reads that
//! line from `/data/local/chrome-command-line` (root) or
//! `/data/local/tmp/chrome-command-line` on debuggable builds, which the
//! Research images are.
//!
//! After every boot of a Research device, and when the setting changes on a
//! running one, both files are made to match the setting (`aemu.toml`,
//! `chrome_fix`, on unless turned off): on, each gets exactly that line and
//! a newline (mode 644) unless either already holds anything else, which is
//! then left alone with [`CHROME_FIX_FOREIGN`]; off, a file is removed only
//! when it holds exactly that. Each file is changed by the user that owns
//! its folder: root in `/data/local`, the shell user (through `su`) in
//! `/data/local/tmp`. The script and the line are fixed text: nothing
//! the user or the device says goes into a file or a command. Chrome is
//! never stopped; a write says [`CHROME_FIX_RESTART`]. Play Store devices
//! have no root and are never touched.

use crate::state::{SharedCore, uerr};
use crate::{ToolUpdate, devices};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Where Chrome looks for its command line: in `/data/local`, which only
/// root can write (written as root), and in `/data/local/tmp`, which the
/// shell user owns (written as the shell user, never as root: a shell
/// process could swap a name there for a link between root's check and its
/// write).
const ROOT_FILE: &str = "/data/local/chrome-command-line";
const SHELL_FILE: &str = "/data/local/tmp/chrome-command-line";
/// The shell user's uid; `su` runs the script as it.
const SHELL_UID: &str = "2000";
/// The note after the files were written.
pub const CHROME_FIX_RESTART: &str = "Restart Chrome for the graphics fix to take effect.";
/// The note when a file already holds something else.
pub const CHROME_FIX_FOREIGN: &str =
    "Chrome already has its own command line; the graphics fix was not applied";
/// Why the setting is off on a Play Store device.
pub const CHROME_FIX_NEEDS_ROOT: &str = "Needs root (Research devices)";

/// Makes one file match the setting, run by the user that owns its folder
/// (root for `/data/local`, the shell user for `/data/local/tmp`, so no
/// less-privileged user can change the folder under it). `$1` the marker,
/// `$2` `state`, `apply` or `remove`, `$3` the uid it must run as, `$4` the
/// file. Prints one `<state> <file>` line (`wrote`, `kept`, `foreign`,
/// `removed`, `absent`, `failed`), then `end` and the marker; `error user`
/// or `error usage` instead when it can't run. Tool messages go nowhere
/// (`adb exec-out` would mix them into the answer).
///
/// A file is ours only when it is a plain file (no link) whose whole content
/// is the line and a newline; anything else is never read further, changed
/// or removed, and nothing is changed through a link (no `chmod` of the
/// final name at all). A new file is made with `mktemp` next to it, checked
/// to be a plain file, written and made 644 there, and moved into place
/// only while the name is still free. Temporary files of an earlier run
/// that was cut off (plain files only) are removed first.
const SCRIPT: &str = r#"exec 2>/dev/null
m=$1; op=$2; u=$3; f=$4
L='_ --disable-features=Vulkan'
want="$L
x"
[ "$(id -u)" = "$u" ] || { printf 'error user\n%s' "$m"; exit 65; }
plain() { [ -f "$1" ] && [ ! -L "$1" ]; }
ours() { plain "$f" && [ "$(head -c 64 "$f"; echo x)" = "$want" ]; }
there() { [ -e "$f" ] || [ -L "$f" ]; }
for s in "$f".??????; do if plain "$s"; then rm -f "$s"; fi; done
case "$op" in
state)
  if ours; then echo "kept $f"; elif there; then echo "foreign $f"; else echo "absent $f"; fi ;;
apply)
  if ours; then echo "kept $f"
  elif there; then echo "foreign $f"
  else
    t=$(mktemp "$f.XXXXXX")
    if [ -n "$t" ] && plain "$t" && printf '%s\n' "$L" > "$t" && chmod 644 "$t" && ! there && mv "$t" "$f"; then
      echo "wrote $f"
    else
      echo "failed $f"
      if [ -n "$t" ] && plain "$t"; then rm -f "$t"; fi
    fi
  fi ;;
remove)
  if ours; then
    if rm -f "$f"; then echo "removed $f"; else echo "failed $f"; fi
  elif there; then echo "foreign $f"
  else echo "absent $f"; fi ;;
*) printf 'error usage\n%s' "$m"; exit 64 ;;
esac
printf 'end\n%s' "$m""#;

/// Most output bytes read (the script prints a few short lines).
const OUT_CAP: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Per-device state of the fix in the core.
#[derive(Default)]
pub(crate) struct ChromeFixState {
    /// One change at a time per device.
    ops: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Devices already told about a command line of their own (once per
    /// app session).
    told_foreign: Mutex<HashSet<String>>,
}

impl ChromeFixState {
    fn lock_for(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.ops
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_owned())
            .or_default()
            .clone()
    }

    /// True the first time for `id`.
    fn first_foreign(&self, id: &str) -> bool {
        self.told_foreign
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_owned())
    }
}

/// `Command::SetChromeFix`: saved in the device's `aemu.toml`; a running
/// device is updated at once. Refused for Play Store devices.
pub(crate) fn set(core: &SharedCore, id: &str, on: bool) -> Result<(), UserError> {
    let mut avd = devices::find_avd(core, id)?;
    let verb = if on { "turn on" } else { "turn off" };
    let title = format!(
        "Couldn't {verb} the Chrome graphics fix on {}",
        avd.display_name
    );
    if avd.meta.kind != DeviceKind::Research {
        return Err(uerr(title, CHROME_FIX_NEEDS_ROOT, crate::NO_ROOT));
    }
    aemu_avd::update_meta(&mut avd, |m| m.chrome_fix = Some(on)).map_err(|e| {
        uerr(
            &title,
            "Check that the app's data folder is writable.",
            e.to_string(),
        )
    })?;
    core.emit_devices();
    if core.state_of(id) == RunState::Running {
        let (core, id) = (core.clone(), id.to_owned());
        tokio::spawn(async move {
            if let Err(e) = reconcile(&core, &id).await {
                core.device_error(&id, uerr(title, e.next_step, e.details));
            }
        });
    }
    Ok(())
}

/// A device came up (start, attach, snapshot load): once Android has
/// started, the files are made to match the setting (Research devices).
/// A failure is logged; the toggle reports its own.
pub(crate) fn on_device_up(core: &SharedCore, id: &str) {
    let generation = core.live().get(id).map(|l| l.generation);
    let (core, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        let research =
            devices::find_avd(&core, &id).is_ok_and(|a| a.meta.kind == DeviceKind::Research);
        if !research {
            return;
        }
        if let Err(e) = after_boot(&core, &id, generation).await {
            tracing::warn!(device = %id, title = %e.title, details = %e.details, "Chrome graphics fix not applied");
        }
    });
}

async fn after_boot(core: &SharedCore, id: &str, generation: Option<u64>) -> Result<(), UserError> {
    let (adb, serial, _) = crate::tools::plain_target(core, id).await?;
    adb.wait_boot_completed(&serial, core.knobs.boot_timeout)
        .await
        .map_err(|e| uerr("Android didn't finish starting", "", e.to_string()))?;
    // The wait can be long: another run of the device has its own.
    if core.live().get(id).map(|l| l.generation) != generation {
        tracing::info!(
            device = id,
            "device changed while booting; Chrome graphics fix skipped"
        );
        return Ok(());
    }
    reconcile(core, id).await
}

/// What the script did, counted.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    wrote: usize,
    foreign: usize,
    failed: usize,
}

/// Makes the device's files match its current setting (read again here, so
/// quick toggles end in the last one).
async fn reconcile(core: &SharedCore, id: &str) -> Result<(), UserError> {
    let lock = core.chrome_fix.lock_for(id);
    let _one = lock.lock().await;
    let on = devices::find_avd(core, id)?.meta.chrome_fix_on();
    let t = crate::tools::target(core, id).await?;
    t.require_root()?;
    let op = if on { "apply" } else { "remove" };
    let report = if on {
        // Neither file is written while either holds something else.
        let shell = run(&t, "state", Some(SHELL_UID), SHELL_FILE).await?;
        if shell.foreign > 0 {
            shell
        } else {
            let root = run(&t, "apply", None, ROOT_FILE).await?;
            if root.foreign > 0 {
                root
            } else {
                root.add(run(&t, "apply", Some(SHELL_UID), SHELL_FILE).await?)
            }
        }
    } else {
        let root = run(&t, "remove", None, ROOT_FILE).await?;
        root.add(run(&t, "remove", Some(SHELL_UID), SHELL_FILE).await?)
    };
    tracing::info!(device = id, op, ?report, "Chrome graphics fix");
    if on && report.foreign > 0 && core.chrome_fix.first_foreign(id) {
        crate::tools::emit(core, id, ToolUpdate::Note(CHROME_FIX_FOREIGN.to_owned()));
    } else if on && report.wrote > 0 {
        crate::tools::emit(core, id, ToolUpdate::Note(CHROME_FIX_RESTART.to_owned()));
    }
    if report.failed > 0 {
        return Err(uerr(
            "Chrome's command line couldn't be changed",
            AGAIN,
            format!(
                "{} of its files couldn't be written or removed",
                report.failed
            ),
        ));
    }
    Ok(())
}

const AGAIN: &str = "Restart the device and try again.";

/// Runs [`SCRIPT`] on one file: as root (`as_uid` `None`; adbd is root), or
/// through `su` as `as_uid`. Only fixed text, the marker and the operation
/// reach the device.
async fn run(
    t: &crate::tools::Target,
    op: &str,
    as_uid: Option<&str>,
    file: &str,
) -> Result<Report, UserError> {
    let title = "Chrome's command line couldn't be changed";
    let marker = crate::tools::fresh_marker();
    let mut argv = match as_uid {
        Some(uid) => vec!["su", uid],
        None => vec![],
    };
    argv.extend(["sh", "-c", SCRIPT, "sh", marker.as_str(), op]);
    argv.extend([as_uid.unwrap_or("0"), file]);
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &argv, OUT_CAP, TIMEOUT)
        .await
        .map_err(|e| uerr(title, AGAIN, e.to_string()))?;
    let out = crate::tools::read_marked(out.bytes, &marker)
        .ok_or_else(|| uerr(title, AGAIN, "the device's answer was incomplete"))?;
    parse(&out).map_err(|e| uerr(title, AGAIN, e))
}

impl Report {
    fn add(self, other: Report) -> Report {
        Report {
            wrote: self.wrote + other.wrote,
            foreign: self.foreign + other.foreign,
            failed: self.failed + other.failed,
        }
    }
}

/// Reads the script's answer for one file (marker already taken off). The
/// file name is not kept: only what happened, counted.
fn parse(out: &[u8]) -> Result<Report, String> {
    let text = std::str::from_utf8(out).map_err(|_| "the device's answer wasn't text")?;
    let mut report = Report::default();
    let mut ended = false;
    for line in text.lines() {
        if ended {
            return Err("the device's answer went on after its end".into());
        }
        match line.split_once(' ').map_or(line, |(word, _)| word) {
            "end" if line == "end" => ended = true,
            "error" => return Err(format!("the device's script refused to run ({line})")),
            "wrote" => report.wrote += 1,
            "foreign" => report.foreign += 1,
            "failed" => report.failed += 1,
            "kept" | "removed" | "absent" => {}
            _ => return Err("the device's answer wasn't understood".into()),
        }
        if report.wrote + report.foreign + report.failed > 1 {
            return Err("the device's answer named too many files".into());
        }
    }
    if ended {
        Ok(report)
    } else {
        Err("the device's answer was incomplete".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line both files get (fixed in [`SCRIPT`]).
    const LINE: &str = "_ --disable-features=Vulkan";

    #[test]
    fn the_script_holds_exactly_the_line() {
        assert!(SCRIPT.contains(&format!("L='{LINE}'")));
        // Nothing but the marker, the operation and the two fixed paths
        // reaches it.
        assert!(!LINE.contains('\''));
    }

    #[test]
    fn answers_are_counted() {
        let r = parse(b"wrote /a\nkept /b\nend\n").unwrap();
        assert_eq!(
            r,
            Report {
                wrote: 1,
                ..Report::default()
            }
        );
        let r = parse(b"foreign /a\nend\n").unwrap();
        assert_eq!(r.foreign, 1);
        assert_eq!(
            parse(b"removed /a\nabsent /b\nend\n").unwrap(),
            Report::default()
        );
    }

    #[test]
    fn odd_answers_are_errors() {
        assert!(parse(b"wrote /a\n").is_err(), "no end");
        assert!(parse(b"error root\n").is_err());
        assert!(parse(b"end\nwrote /a\n").is_err());
        assert!(parse(b"rm -rf /\nend\n").is_err());
        assert!(parse(b"wrote a\nwrote b\nwrote c\nend\n").is_err());
        assert!(parse(&[0xff, b'\n']).is_err());
    }
}
