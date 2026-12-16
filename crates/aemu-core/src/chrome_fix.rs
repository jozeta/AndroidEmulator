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
//! when it holds exactly that. The script and the line are fixed text: nothing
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

/// Where Chrome looks for its command line.
const FILES: [&str; 2] = [
    "/data/local/chrome-command-line",
    "/data/local/tmp/chrome-command-line",
];
/// The note after the files were written.
pub const CHROME_FIX_RESTART: &str = "Restart Chrome for the graphics fix to take effect.";
/// The note when a file already holds something else.
pub const CHROME_FIX_FOREIGN: &str =
    "Chrome already has its own command line; the graphics fix was not applied";
/// Why the setting is off on a Play Store device.
pub const CHROME_FIX_NEEDS_ROOT: &str = "Needs root (Research devices)";

/// Makes the files match the setting, as root. `$1` the marker, `$2`
/// `apply` or `remove`, then the files. Prints one `<state> <file>` line per
/// file (`wrote`, `kept`, `foreign`, `removed`, `absent`, `failed`), then
/// `end` and the marker; `error root` or `error usage` instead when it
/// can't run. A file is ours only when it is a plain file (no link) whose
/// whole content is the line and a newline. A new file is made with
/// `mktemp` next to it and linked into place with `ln`, which never
/// replaces anything that appeared meanwhile and never follows a link.
const SCRIPT: &str = r#"m=$1; op=$2; shift 2
L='_ --disable-features=Vulkan'
want="$L
x"
[ "$(id -u)" = 0 ] || { printf 'error root\n%s' "$m"; exit 65; }
ours() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(head -c 64 "$1"; echo x)" = "$want" ]; }
there() { [ -e "$1" ] || [ -L "$1" ]; }
case "$op" in
apply)
  free=1
  for f; do
    if there "$f" && ! ours "$f"; then echo "foreign $f"; free=0; fi
  done
  if [ "$free" = 1 ]; then
    for f; do
      if ours "$f"; then chmod 644 "$f"; echo "kept $f"; continue; fi
      t=""
      if t=$(mktemp "$f.XXXXXX") && printf '%s\n' "$L" > "$t" && chmod 644 "$t" && ln "$t" "$f"; then
        echo "wrote $f"
      else
        echo "failed $f"
      fi
      if [ -n "$t" ]; then rm -f "$t"; fi
    done
  fi ;;
remove)
  for f; do
    if ours "$f"; then
      if rm -f "$f"; then echo "removed $f"; else echo "failed $f"; fi
    elif there "$f"; then echo "foreign $f"
    else echo "absent $f"; fi
  done ;;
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
    let again = "Restart the device and try again.";
    let marker = crate::tools::fresh_marker();
    let op = if on { "apply" } else { "remove" };
    let mut argv = vec!["sh", "-c", SCRIPT, "sh", marker.as_str(), op];
    argv.extend(FILES);
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &argv, OUT_CAP, TIMEOUT)
        .await
        .map_err(|e| {
            uerr(
                "Chrome's command line couldn't be changed",
                again,
                e.to_string(),
            )
        })?;
    let out = crate::tools::read_marked(out.bytes, &marker).ok_or_else(|| {
        uerr(
            "Chrome's command line couldn't be changed",
            again,
            "the device's answer was incomplete",
        )
    })?;
    let report =
        parse(&out).map_err(|e| uerr("Chrome's command line couldn't be changed", again, e))?;
    tracing::info!(device = id, op, ?report, "Chrome graphics fix");
    if on && report.foreign > 0 && core.chrome_fix.first_foreign(id) {
        crate::tools::emit(core, id, ToolUpdate::Note(CHROME_FIX_FOREIGN.to_owned()));
    } else if on && report.wrote > 0 {
        crate::tools::emit(core, id, ToolUpdate::Note(CHROME_FIX_RESTART.to_owned()));
    }
    if report.failed > 0 {
        return Err(uerr(
            "Chrome's command line couldn't be changed",
            again,
            format!(
                "{} of its files couldn't be written or removed",
                report.failed
            ),
        ));
    }
    Ok(())
}

/// Reads the script's answer (marker already taken off). The file names
/// are not kept: only what happened, counted.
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
        if report.wrote + report.foreign + report.failed > FILES.len() {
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
