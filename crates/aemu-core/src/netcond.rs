//! Network conditions, Doze and App Standby (F7), and the Timeline markers
//! of our own actions (D7.5).
//!
//! Network speed, delay and the cellular state go to the emulator console as
//! typed values (`aemu-emulator` `netcmd`), so no free text reaches it.
//! Doze and App Standby are device commands (D7.3, D7.4), each one quoted
//! line through `device_argv`, with the package checked by
//! `valid_package_name`. Replies are plain text, capped.
//!
//! A marker records one of our own actions that went through (Doze on or
//! off, Standby on or off, network speed or delay changed, a route started
//! or stopped) with its time; a state read back is never marked, because it
//! has no reliable time. Markers are memory only, at most [`MAX_MARKERS`]
//! per device (the oldest go first), and sent as `Event::TimelineMarkers`.

use crate::Event;
use crate::launcher::LaunchError;
use crate::state::{SharedCore, not_running, uerr};
use crate::tools::ToolUpdate;
use aemu_adb::{sanitize_text, valid_package_name};
use aemu_emulator::{ConsoleCommand, EmuError, GsmState, NetDelay, NetSpeed, RunState};
use aemu_sdk::UserError;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Shown with the network controls (D7.2).
pub const NOTE_WIFI: &str =
    "May not slow Wi-Fi. To test mobile conditions, turn Wi-Fi off on the device.";

/// The most markers kept per device (plan call 4).
pub const MAX_MARKERS: usize = 1_000;

/// The longest reply shown, in bytes.
pub const MAX_NET_REPLY: usize = 64 * 1024;

/// How many lines of `am get-inactive` [`parse_inactive`] looks at.
const INACTIVE_LINES: usize = 16;

/// A network, Doze or App Standby request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetCommand {
    /// `network speed`.
    Speed(NetSpeed),
    /// `network delay`.
    Delay(NetDelay),
    /// `network status`.
    Status,
    /// `gsm data`.
    GsmData(GsmState),
    /// `gsm voice`.
    GsmVoice(GsmState),
    /// `gsm signal <rssi> <ber>`.
    GsmSignal { rssi: u8, ber: u8 },
    /// `gsm signal-profile`.
    GsmProfile(u8),
    /// Forces the device into Doze.
    EnterDoze,
    /// Ends the forced Doze and resets the battery.
    LeaveDoze,
    /// Makes an app inactive (App Standby) or active again.
    SetInactive { package: String, inactive: bool },
    /// Reads whether an app is inactive.
    GetInactive(String),
}

/// The answer to a [`NetCommand`] that went through: the command, and the
/// console's or the device's reply, plain and capped (often empty).
#[derive(Clone, PartialEq, Eq)]
pub struct NetReply {
    pub cmd: NetCommand,
    pub text: String,
}

// Device text: its length only.
impl std::fmt::Debug for NetReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NetReply({:?}, {} bytes)", self.cmd, self.text.len())
    }
}

/// What a marker records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerKind {
    DozeOn,
    DozeOff,
    /// The package made inactive.
    StandbyOn(String),
    /// The package made active.
    StandbyOff(String),
    NetSpeed,
    NetDelay,
    RouteStarted,
    RouteStopped,
}

/// One of our own actions on the Timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    /// Unique in this run of the app, rising.
    pub id: u64,
    /// When the action went through, in Unix milliseconds.
    pub at_ms: i64,
    pub what: MarkerKind,
}

/// The device commands of "Enter Doze" (`enter`) or "Leave Doze" (D7.3).
pub fn doze_argv(enter: bool) -> Vec<Vec<String>> {
    if enter {
        vec![words(&["dumpsys", "deviceidle", "force-idle"])]
    } else {
        vec![
            words(&["dumpsys", "deviceidle", "unforce"]),
            words(&["dumpsys", "battery", "reset"]),
        ]
    }
}

/// The device commands of "Make inactive" (`inactive`) or "Make active"
/// for `pkg` (D7.4).
pub fn standby_argv(pkg: &str, inactive: bool) -> Result<Vec<Vec<String>>, LaunchError> {
    check_package(pkg)?;
    Ok(if inactive {
        vec![
            words(&["dumpsys", "battery", "unplug"]),
            words(&["am", "set-inactive", pkg, "true"]),
        ]
    } else {
        vec![words(&["am", "set-inactive", pkg, "false"])]
    })
}

/// The device command that reads whether `pkg` is inactive.
pub fn get_inactive_argv(pkg: &str) -> Result<Vec<String>, LaunchError> {
    check_package(pkg)?;
    Ok(words(&["am", "get-inactive", pkg]))
}

/// Reads `am get-inactive`'s answer (`Idle=true` or `Idle=false`). `None`
/// for anything else.
pub fn parse_inactive(out: &str) -> Option<bool> {
    out.lines()
        .take(INACTIVE_LINES)
        .find_map(|line| match line.trim() {
            "Idle=true" => Some(true),
            "Idle=false" => Some(false),
            _ => None,
        })
}

/// The marker of `cmd` once it went through; `None` for reads and the
/// cellular state (D7.5).
pub fn marker_for(cmd: &NetCommand) -> Option<MarkerKind> {
    match cmd {
        NetCommand::Speed(_) => Some(MarkerKind::NetSpeed),
        NetCommand::Delay(_) => Some(MarkerKind::NetDelay),
        NetCommand::EnterDoze => Some(MarkerKind::DozeOn),
        NetCommand::LeaveDoze => Some(MarkerKind::DozeOff),
        NetCommand::SetInactive { package, inactive } => Some(if *inactive {
            MarkerKind::StandbyOn(package.clone())
        } else {
            MarkerKind::StandbyOff(package.clone())
        }),
        NetCommand::Status
        | NetCommand::GsmData(_)
        | NetCommand::GsmVoice(_)
        | NetCommand::GsmSignal { .. }
        | NetCommand::GsmProfile(_)
        | NetCommand::GetInactive(_) => None,
    }
}

fn words(w: &[&str]) -> Vec<String> {
    w.iter().map(|s| (*s).to_owned()).collect()
}

fn check_package(pkg: &str) -> Result<(), LaunchError> {
    if valid_package_name(pkg) {
        Ok(())
    } else {
        Err(LaunchError::Field {
            field: "Package",
            why: "isn't a valid package name",
        })
    }
}

/// The markers of every device, in memory only.
#[derive(Default)]
pub(crate) struct Markers {
    map: Mutex<HashMap<String, VecDeque<Marker>>>,
    next: AtomicU64,
}

impl Markers {
    /// Adds a marker for `device` at `at_ms`, dropping the oldest past
    /// [`MAX_MARKERS`]; the device's markers now, oldest first.
    pub(crate) fn push(&self, device: &str, what: MarkerKind, at_ms: i64) -> Vec<Marker> {
        let id = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.entry(device.to_owned()).or_default();
        list.push_back(Marker { id, at_ms, what });
        while list.len() > MAX_MARKERS {
            list.pop_front();
        }
        list.iter().cloned().collect()
    }

    /// The device was deleted: its markers go.
    pub(crate) fn forget(&self, device: &str) {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(device);
    }
}

fn now_ms() -> i64 {
    let ns = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    i64::try_from(ns).unwrap_or(i64::MAX)
}

/// Records one of our own actions on `device`'s Timeline, now, and sends
/// the device's markers as `Event::TimelineMarkers`. Call it only after the
/// action went through.
pub(crate) fn mark(core: &SharedCore, device: &str, what: MarkerKind) {
    let markers = core.markers.push(device, what, now_ms());
    core.emit(Event::TimelineMarkers {
        device: device.to_owned(),
        markers,
    });
}

/// How long one device command may take.
const DEVICE_TIMEOUT: Duration = Duration::from_secs(20);

/// Runs `cmd` on device `id`; its answer is one `ToolUpdate::Net`, or one
/// `ToolUpdate::NetFailed` naming it. A marker is recorded only after the
/// command went through.
pub(crate) async fn run(core: &SharedCore, id: &str, cmd: NetCommand) -> Vec<ToolUpdate> {
    match run_inner(core, id, cmd.clone()).await {
        Ok(text) => vec![ToolUpdate::Net(NetReply { cmd, text })],
        Err(error) => vec![ToolUpdate::NetFailed { cmd, error }],
    }
}

async fn run_inner(core: &SharedCore, id: &str, cmd: NetCommand) -> Result<String, UserError> {
    let marker = marker_for(&cmd);
    let text = match cmd {
        NetCommand::Speed(s) => console_run(core, id, ConsoleCommand::NetworkSpeed(s)).await?,
        NetCommand::Delay(d) => console_run(core, id, ConsoleCommand::NetworkDelay(d)).await?,
        NetCommand::Status => console_run(core, id, ConsoleCommand::NetworkStatus).await?,
        NetCommand::GsmData(s) => console_run(core, id, ConsoleCommand::GsmData(s)).await?,
        NetCommand::GsmVoice(s) => console_run(core, id, ConsoleCommand::GsmVoice(s)).await?,
        NetCommand::GsmSignal { rssi, ber } => {
            console_run(core, id, ConsoleCommand::GsmSignal { rssi, ber }).await?
        }
        NetCommand::GsmProfile(p) => {
            console_run(core, id, ConsoleCommand::GsmSignalProfile(p)).await?
        }
        NetCommand::EnterDoze => device_run(core, id, &doze_argv(true)).await?,
        NetCommand::LeaveDoze => device_run(core, id, &doze_argv(false)).await?,
        NetCommand::SetInactive { package, inactive } => {
            let argv = standby_argv(&package, inactive).map_err(refused)?;
            device_run(core, id, &argv).await?
        }
        NetCommand::GetInactive(package) => {
            let argv = get_inactive_argv(&package).map_err(refused)?;
            device_run(core, id, &[argv]).await?
        }
    };
    if let Some(what) = marker {
        mark(core, id, what);
    }
    Ok(text)
}

fn refused(e: LaunchError) -> UserError {
    uerr(e.text(), "Change the value and try again.", "")
}

/// Device text made plain and cut to [`MAX_NET_REPLY`] bytes.
fn plain_reply(text: &str) -> String {
    let mut plain = sanitize_text(text.trim_end());
    if plain.len() > MAX_NET_REPLY {
        let mut end = MAX_NET_REPLY;
        while !plain.is_char_boundary(end) {
            end -= 1;
        }
        plain.truncate(end);
    }
    plain
}

/// One console command on running device `id`; its reply.
async fn console_run(
    core: &SharedCore,
    id: &str,
    cmd: ConsoleCommand,
) -> Result<String, UserError> {
    // Out-of-range values are refused before the console is reached.
    cmd.render().map_err(|e| match e {
        EmuError::InvalidArgument(why) => uerr(
            "That value can't be used",
            "Change the value and try again.",
            why,
        ),
        other => console_failed(&other),
    })?;
    let port = core
        .live()
        .get(id)
        .filter(|l| l.state == RunState::Running)
        .and_then(|l| l.console_port)
        .ok_or_else(|| not_running(id))?;
    let mut console = crate::media::console(core, id, port).await?;
    let reply = console
        .command(&cmd)
        .await
        .map_err(|e| console_failed(&e))?;
    Ok(plain_reply(&reply))
}

fn console_failed(e: &EmuError) -> UserError {
    uerr(
        "Couldn't change the network",
        "Try again in a moment.",
        sanitize_text(&e.to_string()),
    )
}

/// Runs each of `argv` on running device `id`, in order, stopping at the
/// first that fails; the replies, joined.
async fn device_run(
    core: &SharedCore,
    id: &str,
    argv: &[Vec<String>],
) -> Result<String, UserError> {
    let target = crate::tools::target(core, id).await?;
    let mut out = String::new();
    for cmd in argv {
        let words: Vec<&str> = cmd.iter().map(String::as_str).collect();
        let reply = tokio::time::timeout(DEVICE_TIMEOUT, target.adb.shell(&target.serial, &words))
            .await
            .map_err(|_| {
                uerr(
                    "The device didn't answer",
                    "Try again in a moment.",
                    format!("no answer in {} s", DEVICE_TIMEOUT.as_secs()),
                )
            })?
            .map_err(|e| {
                uerr(
                    "The device refused the command",
                    "Check that the device has started, then try again.",
                    sanitize_text(&e.to_string()),
                )
            })?;
        // Every command runs; only the text kept is capped (a little over
        // the cap, which `plain_reply` then cuts).
        if out.len() > MAX_NET_REPLY {
            continue;
        }
        if !out.is_empty() && !reply.trim().is_empty() {
            out.push('\n');
        }
        let reply = reply.trim_end();
        let mut end = reply.len().min(MAX_NET_REPLY + 1 - out.len());
        while !reply.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&reply[..end]);
    }
    Ok(plain_reply(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(w: &[&str]) -> Vec<String> {
        words(w)
    }

    #[test]
    fn doze_and_standby_argv_exact() {
        assert_eq!(
            doze_argv(true),
            vec![sv(&["dumpsys", "deviceidle", "force-idle"])]
        );
        assert_eq!(
            doze_argv(false),
            vec![
                sv(&["dumpsys", "deviceidle", "unforce"]),
                sv(&["dumpsys", "battery", "reset"])
            ]
        );
        assert_eq!(
            standby_argv("com.a", true).unwrap(),
            vec![
                sv(&["dumpsys", "battery", "unplug"]),
                sv(&["am", "set-inactive", "com.a", "true"])
            ]
        );
        assert!(standby_argv("com.a;reboot", true).is_err());
        assert_eq!(
            standby_argv("com.a", false).unwrap(),
            vec![sv(&["am", "set-inactive", "com.a", "false"])]
        );
        assert!(standby_argv("com.a b", false).is_err());
        assert!(standby_argv("", false).is_err());
        assert_eq!(
            get_inactive_argv("com.a").unwrap(),
            sv(&["am", "get-inactive", "com.a"])
        );
        assert!(get_inactive_argv("com.a'x").is_err());
    }

    #[test]
    fn markers_only_for_our_actions_and_capped_at_1000() {
        // Only actions mark; reads and the cellular state don't.
        assert_eq!(marker_for(&NetCommand::GetInactive("com.a".into())), None);
        assert_eq!(marker_for(&NetCommand::Status), None);
        assert_eq!(marker_for(&NetCommand::GsmProfile(2)), None);
        assert_eq!(marker_for(&NetCommand::GsmData(GsmState::Roaming)), None);
        assert_eq!(marker_for(&NetCommand::EnterDoze), Some(MarkerKind::DozeOn));
        assert_eq!(
            marker_for(&NetCommand::LeaveDoze),
            Some(MarkerKind::DozeOff)
        );
        assert_eq!(
            marker_for(&NetCommand::SetInactive {
                package: "com.a".into(),
                inactive: true
            }),
            Some(MarkerKind::StandbyOn("com.a".into()))
        );
        assert_eq!(
            marker_for(&NetCommand::SetInactive {
                package: "com.a".into(),
                inactive: false
            }),
            Some(MarkerKind::StandbyOff("com.a".into()))
        );
        assert_eq!(
            marker_for(&NetCommand::Delay(NetDelay::Ms(40))),
            Some(MarkerKind::NetDelay)
        );
        assert_eq!(
            marker_for(&NetCommand::Speed(NetSpeed::Kbps(100))),
            Some(MarkerKind::NetSpeed)
        );
        // 1 001 marks keep the newest 1 000, oldest first, ids rising.
        let store = Markers::default();
        let mut last = vec![];
        for i in 0..=MAX_MARKERS {
            last = store.push("d", MarkerKind::DozeOn, i as i64);
        }
        assert_eq!(last.len(), MAX_MARKERS);
        assert_eq!(last.first().unwrap().at_ms, 1);
        assert_eq!(last.last().unwrap().at_ms, MAX_MARKERS as i64);
        assert!(last.windows(2).all(|w| w[0].id < w[1].id));
        // Another device has its own list; a forgotten one starts again.
        assert_eq!(store.push("e", MarkerKind::RouteStarted, 5).len(), 1);
        store.forget("d");
        assert_eq!(store.push("d", MarkerKind::DozeOff, 7).len(), 1);
    }

    #[test]
    fn parse_inactive_reads_idle_true_false() {
        assert_eq!(parse_inactive("Idle=true\n"), Some(true));
        assert_eq!(parse_inactive("Idle=false"), Some(false));
        assert_eq!(parse_inactive("  Idle=true\r\n"), Some(true));
        assert_eq!(parse_inactive("\nIdle=false\n"), Some(false));
        for bad in [
            "",
            "Idle=",
            "Idle=yes",
            "idle=true",
            "Idle=truex",
            "Error: unknown package",
            "Idle = true",
        ] {
            assert_eq!(parse_inactive(bad), None, "{bad:?}");
        }
        // Only the first lines are read.
        let late = format!("{}Idle=true\n", "x\n".repeat(INACTIVE_LINES));
        assert_eq!(parse_inactive(&late), None);
    }

    #[test]
    fn parse_inactive_mutations_never_panic() {
        // A small xorshift: the same cases every run.
        let mut seed: u64 = 0x5eed_7007;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let base = b"Idle=true\nIdle=false\n".to_vec();
        for _ in 0..5_000 {
            let mut bytes = base.clone();
            for _ in 0..(next() % 6) {
                let at = (next() as usize) % (bytes.len() + 1);
                match next() % 3 {
                    0 => bytes.insert(at, next() as u8),
                    1 if at < bytes.len() => {
                        bytes.remove(at);
                    }
                    _ if at < bytes.len() => bytes[at] = next() as u8,
                    _ => {}
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse_inactive(&text);
            // Every truncation too.
            for cut in 0..text.len() {
                if text.is_char_boundary(cut) {
                    let _ = parse_inactive(&text[..cut]);
                }
            }
        }
        // Random text, and a huge one.
        for _ in 0..1_000 {
            let len = (next() % 200) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse_inactive(&String::from_utf8_lossy(&bytes));
        }
        let _ = parse_inactive(&"\n".repeat(1 << 20));
    }

    #[test]
    fn wifi_note_text_exact() {
        assert_eq!(
            NOTE_WIFI,
            "May not slow Wi-Fi. To test mobile conditions, turn Wi-Fi off on the device."
        );
    }

    #[test]
    fn reply_is_plain_and_capped() {
        assert_eq!(plain_reply("a\u{1b}[31mb\n"), "a\u{241b}[31mb");
        // Many lines: cut at the cap, on a character boundary.
        let long = "éé\n".repeat(MAX_NET_REPLY);
        let cut = plain_reply(&long);
        assert!(cut.len() <= MAX_NET_REPLY && cut.len() > MAX_NET_REPLY - 8);
        assert!(cut.chars().all(|c| c == 'é' || c == '\n'));
        assert_eq!(
            format!(
                "{:?}",
                NetReply {
                    cmd: NetCommand::Status,
                    text: "secret".into()
                }
            ),
            "NetReply(Status, 6 bytes)"
        );
    }
}
