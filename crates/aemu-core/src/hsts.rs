//! HSTS tools for the proxy. HSTS only takes away the option to click past
//! a certificate warning: with the app's CA trusted, HSTS sites work through
//! the proxy. These two are for the remaining cases.
//!
//! - **Remove HSTS** (per device, while its proxy is on): the proxy deletes
//!   every `Strict-Transport-Security` header from the device's responses,
//!   recorded on each flow it changed as a rule edit. It is never saved: it
//!   starts off every app run and goes off with the device's proxy, its
//!   stop and its window's close. A listener restart (another identity, a
//!   new upstream) keeps it.
//! - **Forget HSTS in Chrome** (Research devices, root): Chrome is stopped,
//!   then its learned HSTS list (`TransportSecurity` and its journal, in a
//!   fixed folder) is removed. Only fixed text, the fixed folder and a
//!   marker reach the device. Sites on Chrome's built-in preload list stay
//!   HTTPS-only.

use crate::state::{SharedCore, uerr};
use crate::{Event, devices};
use aemu_avd::DeviceKind;
use aemu_emulator::RunState;
use aemu_sdk::UserError;
use std::time::Duration;

/// The outcome when Chrome's list was removed.
pub const CHROME_HSTS_FORGOTTEN: &str = "Chrome forgot the sites it had learned are HTTPS-only.";
/// The outcome when there was nothing to remove.
pub const CHROME_HSTS_NONE: &str = "Chrome had no HSTS list to forget.";
/// Why Forget HSTS in Chrome is unavailable on a Play Store device.
pub const CHROME_HSTS_NEEDS_ROOT: &str = "Needs a Research device (root)";

const CHROME: &str = "com.android.chrome";
/// Chrome's profile folder; the script removes `TransportSecurity` and
/// `TransportSecurity-journal` in it.
const CHROME_DIR: &str = "/data/data/com.android.chrome/app_chrome/Default";
const FORGET_TITLE: &str = "Couldn't forget HSTS in Chrome";
const AGAIN: &str = "Check that the device is running and try again.";

/// Removes Chrome's HSTS files, run by adbd (root). `$1` the marker, `$2`
/// the folder. The script changes into the folder and goes on only when
/// its real path is exactly that folder (no link anywhere on the way, which
/// Chrome's own user could have made), then removes the two files by
/// relative name, so nothing is removed through a link. Prints `removed
/// <n>` (0 without the folder), `link` (the folder is reached through a
/// link: nothing is touched) or `failed`, then the marker. Tool messages go
/// nowhere (`adb exec-out` would mix them into the answer).
const SCRIPT: &str = r#"exec 2>/dev/null
m=$1; d=$2
cd -P "$d" || { printf 'removed 0\n%s' "$m"; exit 0; }
[ "$(pwd -P)" = "$d" ] || { printf 'link\n%s' "$m"; exit 0; }
n=0
for f in ./TransportSecurity ./TransportSecurity-journal; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    if [ -d "$f" ] && [ ! -L "$f" ]; then printf 'failed\n%s' "$m"; exit 0; fi
    rm -f "$f"
    if [ -e "$f" ] || [ -L "$f" ]; then printf 'failed\n%s' "$m"; exit 0; fi
    n=$((n + 1))
  fi
done
printf 'removed %s\n%s' "$n" "$m""#;

/// Most output bytes read (the script prints one short line).
const OUT_CAP: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Sends the device's Remove HSTS state.
pub(crate) fn emit(core: &SharedCore, device: &str, error: Option<UserError>) {
    if let Some(e) = &error {
        tracing::warn!(device, title = %e.title, "Remove HSTS refused");
    }
    core.emit(Event::RemoveHsts {
        device: device.to_owned(),
        on: core.proxy.strips_hsts(device),
        error,
    });
}

/// `ProxyCommand::SetStripHsts`: on only while the device's proxy is on
/// (checked under the device's proxy lock, which turning the proxy off
/// takes too).
pub(crate) async fn set(core: &SharedCore, device: &str, on: bool) -> Result<(), UserError> {
    let lock = core.proxy.op_lock(device);
    let _one = lock.lock().await;
    if on && (core.proxy.closing() || !crate::proxy::is_on(core, device)) {
        return Err(uerr(
            "Remove HSTS works only while the proxy is on",
            "Turn the proxy on first.",
            "",
        ));
    }
    if core.proxy.set_strip_hsts(device, on) {
        tracing::info!(device, on, "Remove HSTS");
    }
    Ok(())
}

/// Turns Remove HSTS off for the device (its proxy goes off, it stops, its
/// window closes); says so when it was on.
pub(crate) fn off(core: &SharedCore, device: &str) {
    if core.proxy.set_strip_hsts(device, false) {
        tracing::info!(device, "Remove HSTS off");
        emit(core, device, None);
    }
}

/// `ProxyCommand::ForgetChromeHsts`: Chrome is stopped, then its learned
/// HSTS list is removed as root. Refused on Play Store devices and when
/// the device isn't running.
pub(crate) async fn forget_chrome(core: &SharedCore, device: &str) -> Result<String, UserError> {
    if devices::find_avd(core, device)?.meta.kind != DeviceKind::Research {
        return Err(uerr(FORGET_TITLE, CHROME_HSTS_NEEDS_ROOT, crate::NO_ROOT));
    }
    if core.state_of(device) != RunState::Running {
        return Err(uerr(FORGET_TITLE, "Start the device first.", ""));
    }
    let t = crate::tools::target(core, device).await?;
    t.require_root()?;
    t.adb
        .force_stop(&t.serial, CHROME)
        .await
        .map_err(|e| uerr(FORGET_TITLE, AGAIN, e.to_string()))?;
    let marker = crate::tools::fresh_marker();
    let argv = ["sh", "-c", SCRIPT, "sh", marker.as_str(), CHROME_DIR];
    let out = t
        .adb
        .exec_out_bytes(&t.serial, &argv, OUT_CAP, TIMEOUT)
        .await
        .map_err(|e| uerr(FORGET_TITLE, AGAIN, e.to_string()))?;
    let out = crate::tools::read_marked(out.bytes, &marker)
        .ok_or_else(|| uerr(FORGET_TITLE, AGAIN, "the device's answer was incomplete"))?;
    let removed = parse(&out)?;
    tracing::info!(device, removed, "Chrome's HSTS list");
    Ok(if removed > 0 {
        CHROME_HSTS_FORGOTTEN
    } else {
        CHROME_HSTS_NONE
    }
    .to_owned())
}

/// Reads the script's answer (marker already taken off): how many files
/// were removed.
fn parse(out: &[u8]) -> Result<u32, UserError> {
    let text = std::str::from_utf8(out).unwrap_or("");
    match text.strip_suffix('\n').unwrap_or(text) {
        "link" => Err(uerr(
            FORGET_TITLE,
            "Chrome's folder is a link; nothing was removed.",
            "",
        )),
        "failed" => Err(uerr(
            FORGET_TITLE,
            AGAIN,
            "Chrome's HSTS list couldn't be removed",
        )),
        line => line
            .strip_prefix("removed ")
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|n| *n <= 2)
            .ok_or_else(|| uerr(FORGET_TITLE, AGAIN, "the device's answer wasn't understood")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_read() {
        assert_eq!(parse(b"removed 2\n").unwrap(), 2);
        assert_eq!(parse(b"removed 0\n").unwrap(), 0);
        assert!(parse(b"link\n").unwrap_err().next_step.contains("link"));
        assert!(parse(b"failed\n").is_err());
        for odd in [
            &b"removed 3\n"[..],
            b"removed x\n",
            b"",
            b"rm -rf /\n",
            &[0xff],
        ] {
            assert!(parse(odd).is_err(), "{odd:?}");
        }
    }

    #[test]
    fn the_script_names_only_the_two_files() {
        assert!(SCRIPT.contains("for f in ./TransportSecurity ./TransportSecurity-journal; do"));
        assert!(SCRIPT.contains("cd -P \"$d\"") && SCRIPT.contains("[ \"$(pwd -P)\" = \"$d\" ]"));
        assert!(!CHROME_DIR.contains('\''));
        assert_eq!(SCRIPT.matches("rm ").count(), 1);
    }
}
