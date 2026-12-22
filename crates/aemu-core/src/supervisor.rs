//! One supervisor task per device with an emulator process.
//!
//! Spawned devices: `Starting` (ports picked and reserved, process spawned;
//! if it exits at once because another program took one of the ports, up to
//! two more tries with other ports) -> `Booting`
//! (discovery file found, gRPC connected) -> `Running` (`is_booted` or adb
//! `sys.boot_completed`), within the boot timeout (180 s) or `Failed`.
//! Stop: `Stopping`, a recording in progress is stopped and saved, gRPC
//! `shutdown`, wait up to 20 s, then kill the process group. An exit while
//! running is `Failed("The emulator stopped unexpectedly")`.
//!
//! The screen stream of a running device is reopened with a backoff when the
//! emulator ends it (`Event::StreamEnded`), until it is closed or replaced or
//! the device stops.
//!
//! Devices found running at startup (attached) have no process handle. Their
//! discovery pid is only ever probed, never signalled: stop is gRPC `shutdown`,
//! then the authenticated console `kill`; if the device is still alive after
//! that, the user is told and the state stays `Running`.

use crate::Event;
use crate::devices::find_avd;
use crate::media::{report_lost_recording, save_recording_before_stop};
use crate::state::{Live, SharedCore, busy, is_active, uerr};
use aemu_adb::{Adb, serial_for_console_port};
use aemu_avd::touch_last_used;
use aemu_emulator::{
    ConsoleClient, ConsoleCommand, DiscoveryInfo, EmuError, EmulatorClient, EmulatorProcess,
    KeyPress, LaunchOptions, Orientation, RunState, emulator_env, pid_alive, ports_free,
    scan_running,
};
use aemu_sdk::UserError;
use futures::StreamExt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::oneshot;
use tokio::time::Instant;

const BOOT_POLL: Duration = Duration::from_secs(1);
const EXIT_POLL: Duration = Duration::from_millis(500);
const ATTACHED_POLL: Duration = Duration::from_secs(1);
/// How long a console `kill` may take to end an attached emulator.
const CONSOLE_KILL_WAIT: Duration = Duration::from_secs(5);
const ADB_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest accepted text input in one command.
const MAX_TEXT_CHARS: usize = 4096;
/// Launches tried when the emulator exits at once because its ports were taken.
const PORT_ATTEMPTS: u32 = 3;
/// First and longest wait before a screen stream is reopened.
const STREAM_RETRY_FIRST: Duration = Duration::from_millis(500);
const STREAM_RETRY_MAX: Duration = Duration::from_secs(5);

/// Requests to a device's supervisor task.
pub(crate) enum Ctl {
    /// Stop the device; the sender (if any) is told when that is done.
    Stop(Option<oneshot::Sender<()>>),
    /// Leave the emulator running and end supervision (quit without stop).
    Detach(oneshot::Sender<()>),
}

/// Largest wheel value per axis in one merged wheel event.
const MAX_WHEEL: i32 = 1200;

/// Input for a device, sent in order by its input task.
pub(crate) enum Input {
    Key(KeyPress),
    Touch {
        x: i32,
        y: i32,
        pressed: bool,
    },
    /// A scroll in wheel units (120 per notch).
    Wheel {
        dx: i32,
        dy: i32,
    },
    Text(String),
    /// Toggle portrait / landscape (the sensor and Android's rotation).
    Rotate,
    /// The device is up (started, attached, or a snapshot loaded): give
    /// Android the orientation of the emulator's rotation sensor.
    SyncRotation,
}

enum Step<T> {
    Done(T),
    Ctl(Option<Ctl>),
}

/// Runs `fut` unless a control request arrives first.
async fn or_ctl<T>(ctl: &mut UnboundedReceiver<Ctl>, fut: impl Future<Output = T>) -> Step<T> {
    tokio::select! {
        v = fut => Step::Done(v),
        c = ctl.recv() => Step::Ctl(c),
    }
}

/// Removes the device's runtime entry (it is stopped) and tells the UI.
fn finish_stopped(core: &SharedCore, id: &str) {
    // The entry leaves the map first, so its copies are deleted (with the
    // rest of it) without the live lock.
    let mut removed = core.live().remove(id);
    let relist = removed.as_ref().is_some_and(capture_may_change);
    if let Some(rec) = removed.as_mut().and_then(|l| l.pcap.take()) {
        crate::capture_record::keep_after_exit(core, id, rec);
    }
    let lost = removed.and_then(|mut l| {
        let lost = l.recording.is_some().then(|| l.display_name.clone());
        // Edit copies are kept for the next run (their view keeps its
        // unsaved changes); browse copies go.
        drop(crate::tools::park_copies(core, id, l.disconnect()));
        lost
    });
    if let Some(name) = lost {
        report_lost_recording(core, &name, "the emulator stopped".into());
    }
    tracing::info!("{id} stopped");
    core.frames.remove(id);
    crate::proxy::device_gone(core, id);
    crate::frida::device_gone(core, id);
    crate::geo::play::device_gone(core, id);
    crate::sweep_activities::device_gone(core, id);
    crate::timeline::on_device_change(core, id);
    core.emit_devices();
    if relist {
        crate::capture::emit_list(core, id.to_string());
    }
}

/// Before a device stops or is left running: saves its screen recording
/// and its pcap recording.
async fn save_before_stop(core: &SharedCore, id: &str) {
    save_recording_before_stop(core, id).await;
    crate::capture_record::save_before_stop(core, id).await;
}

/// Whether the end of this run changes what the device's capture list
/// says (a capture it wrote, or one it may have written).
fn capture_may_change(l: &Live) -> bool {
    l.capture.is_some() || !l.capture_known
}

/// Marks the device failed, reports `err` and tells the UI.
fn fail(core: &SharedCore, id: &str, state_text: &str, err: UserError) {
    let (lost, copies, relist) = {
        let mut live = core.live();
        match live.get_mut(id) {
            Some(l) => {
                if let Some(rec) = l.pcap.take() {
                    crate::capture_record::keep_after_exit(core, id, rec);
                }
                let lost = l.recording.is_some().then(|| l.display_name.clone());
                let copies = l.disconnect();
                l.state = RunState::Failed(state_text.to_string());
                (lost, copies, capture_may_change(l))
            }
            None => (None, Vec::new(), false),
        }
    };
    // Deleted after the lock is let go (edit copies are kept for the next
    // run).
    drop(crate::tools::park_copies(core, id, copies));
    core.frames.remove(id);
    crate::proxy::device_gone(core, id);
    crate::frida::device_gone(core, id);
    crate::geo::play::device_gone(core, id);
    crate::sweep_activities::device_gone(core, id);
    crate::timeline::on_device_change(core, id);
    core.error(err);
    if let Some(name) = lost {
        report_lost_recording(core, &name, "the emulator stopped".into());
    }
    core.emit_devices();
    if relist {
        crate::capture::emit_list(core, id.to_string());
    }
}

/// Starts a device: checks and registers it now, then boots it in the
/// background.
pub(crate) fn start_device(
    core: &SharedCore,
    id: &str,
    cold_boot: bool,
    snapshot: Option<String>,
    capture: bool,
) -> Result<(), UserError> {
    let avd = find_avd(core, id)?;
    let (tx, rx) = unbounded_channel();
    {
        if core.is_busy(id) {
            return Err(busy(&avd.display_name));
        }
        let mut live = core.live();
        if live.get(id).is_some_and(|l| is_active(&l.state)) {
            return Err(uerr(
                format!("{} is already running", avd.display_name),
                "Open its window, or stop it first.",
                "",
            ));
        }
        let mut entry = crate::tools::with_kept_copies(
            core,
            id,
            Live::new(RunState::Starting, avd.display_name.clone(), tx),
        );
        entry.capture_known = true;
        live.insert(id.to_string(), entry);
    }
    core.emit_devices();
    tokio::spawn(run_spawned(
        core.clone(),
        avd,
        cold_boot,
        snapshot,
        capture,
        rx,
    ));
    Ok(())
}

/// Picks a console and gRPC port pair for `id` and records it in one step
/// (under one lock), so devices starting together never get the same ports.
/// `excluded` holds ports an earlier launch found taken.
fn reserve_ports(core: &SharedCore, id: &str, excluded: &[u16]) -> Option<(u16, u16)> {
    let mut live = core.live();
    let mut in_use: Vec<u16> = live
        .values()
        .filter_map(|l| l.console_port.map(|c| (c, l.grpc_port)))
        .flat_map(|(c, g)| {
            [
                c,
                c.saturating_add(1),
                g.unwrap_or_else(|| c.saturating_add(3000)),
            ]
        })
        .collect();
    in_use.extend_from_slice(excluded);
    let (console, grpc) = core.pick_ports(&in_use)?;
    if let Some(l) = live.get_mut(id) {
        l.console_port = Some(console);
        l.grpc_port = Some(grpc);
    }
    Some((console, grpc))
}

async fn run_spawned(
    core: SharedCore,
    mut avd: aemu_avd::Avd,
    cold_boot: bool,
    snapshot: Option<String>,
    capture: bool,
    mut ctl: UnboundedReceiver<Ctl>,
) {
    let id = avd.id.clone();
    let name = avd.display_name.clone();
    let cant_start = |details: String| {
        uerr(
            format!("Couldn't start {name}"),
            "See Details. If the emulator is missing, install it from Components.",
            details,
        )
    };
    // Without our own adb server the emulator would look for one on the
    // default port 5037 (the user's own): never launch it then.
    let adb = match core.try_start_adb().await {
        Ok(adb) => adb,
        Err(details) => {
            fail(
                &core,
                &id,
                "The private adb server didn't start",
                uerr(
                    format!("Couldn't start {name}"),
                    "The private adb server didn't start. Install Android SDK Platform-Tools \
                     from Components and try again.",
                    details,
                ),
            );
            return;
        }
    };
    if let Err(e) = touch_last_used(&mut avd) {
        tracing::warn!("could not record the last launch of {id}: {e}");
    }
    {
        let dir = avd.dir.clone();
        let _ = tokio::task::spawn_blocking(move || crate::media::sweep_console_out(&dir)).await;
    }
    // From the server that answered, not from a value another start may change.
    let env = emulator_env(&core.paths, adb.port());
    let adb = Some(adb);
    // `-tcpdump` only works at launch: the file is made (owner-only) now.
    let tcpdump = if capture {
        let (paths, avd_id) = (core.paths.clone(), id.clone());
        let moves = core.capture_moving.clone();
        let made = tokio::task::spawn_blocking(move || {
            crate::capture::create_capture_file(
                &moves,
                &paths,
                &avd_id,
                crate::capture::local_now(),
            )
        })
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()));
        match made {
            // The mark holds the empty file until the device tracks it.
            Ok((file, _reserved)) => {
                if let Some(l) = core.live().get_mut(&id) {
                    l.capture = Some(file.clone());
                }
                crate::capture::emit_list(&core, id.clone());
                Some(file)
            }
            Err(details) => {
                fail(
                    &core,
                    &id,
                    "Couldn't create the capture file",
                    uerr(
                        format!("Couldn't start {name} with capture"),
                        "Check that the app's data folder is writable, or start without capture.",
                        details,
                    ),
                );
                return;
            }
        }
    } else {
        None
    };
    let dirs = core.discovery_dirs();
    let mut excluded: Vec<u16> = vec![];
    let mut attempt = 1;
    // Starting: launch, then wait for the discovery file.
    let (mut proc, info, console_port, grpc_port, deadline) = loop {
        let Some((console_port, grpc_port)) = reserve_ports(&core, &id, &excluded) else {
            fail(
                &core,
                &id,
                "No free ports",
                cant_start("no free console/gRPC port pair in 5554..5682".into()),
            );
            return;
        };
        tracing::info!("starting {id}: console port {console_port}, gRPC port {grpc_port}");
        // Wi-Fi on the network captures see (not the network simulator):
        // always on Research devices, and for every start with capture.
        let research = avd.meta.kind == aemu_avd::DeviceKind::Research;
        let legacy_wifi = research || capture;
        // A Play Store device's network differs between a normal start and
        // one with capture: that start is a real boot (so the capture is
        // from boot) that leaves the snapshots alone.
        let own_network = capture && !research;
        let opts = LaunchOptions {
            avd_id: id.clone(),
            console_port,
            grpc_port,
            cold_boot: cold_boot || own_network,
            no_snapshot_save: own_network,
            snapshot: if own_network { None } else { snapshot.clone() },
            http_proxy: None,
            tcpdump: tcpdump.clone(),
            writable_system: false,
            wipe_data: false,
            legacy_wifi,
        };
        let mut proc = match EmulatorProcess::spawn(
            &core.emulator_bin(),
            &opts,
            &env,
            &core.paths.avd_home,
            &core.paths.logs,
        ) {
            Ok(p) => p,
            Err(e) => {
                fail(&core, &id, "Couldn't start", cant_start(e.to_string()));
                return;
            }
        };
        let deadline = Instant::now() + core.knobs.boot_timeout;
        let e = match or_ctl(&mut ctl, proc.wait_ready(&dirs, core.knobs.boot_timeout)).await {
            Step::Done(Ok(info)) => break (proc, info, console_port, grpc_port, deadline),
            Step::Done(Err(e)) => e,
            Step::Ctl(c) => return on_ctl_spawned(&core, &id, proc, None, c).await,
        };
        proc.kill().await;
        // Another program may have taken a port between the pick and the
        // launch: try again with other ports.
        let ports = [console_port, console_port.saturating_add(1), grpc_port];
        if matches!(e, EmuError::ExitedEarly { .. })
            && attempt < PORT_ATTEMPTS
            && !ports_free(&ports)
        {
            tracing::warn!("{id} exited at once and a port of {ports:?} is taken; retrying");
            excluded.extend(ports);
            attempt += 1;
            continue;
        }
        let (state, details) = match e {
            EmuError::ExitedEarly { code, stderr_tail } => (
                "The emulator stopped while starting",
                format!("exit code {code:?}\n{stderr_tail}"),
            ),
            EmuError::Timeout => ("The emulator didn't start in time", e.to_string()),
            other => ("Couldn't start", other.to_string()),
        };
        fail(&core, &id, state, cant_start(details));
        return;
    };

    if let Some(l) = core.live().get_mut(&id) {
        l.emulator_pid = Some(info.pid);
    }
    // Booting: connect gRPC and wait for Android.
    core.set_state(&id, RunState::Booting);
    let client = if core.knobs.skip_grpc {
        None
    } else {
        match connect(&info, grpc_port).await {
            Ok(c) => Some(c),
            Err(e) => {
                proc.kill().await;
                fail(&core, &id, "Couldn't connect", cant_start(e.to_string()));
                return;
            }
        }
    };
    if let Some(c) = &client {
        let serial = serial_for_console_port(console_port);
        attach_client(&core, &id, c.clone(), Some(serial.clone()));
        loop {
            if Instant::now() >= deadline {
                proc.kill().await;
                fail(
                    &core,
                    &id,
                    "Android didn't finish starting in time",
                    cant_start(format!(
                        "not booted after {} s",
                        core.knobs.boot_timeout.as_secs()
                    )),
                );
                return;
            }
            if proc.has_exited().is_some() {
                return exited(&core, &id, &name, &proc);
            }
            let probe = async {
                let booted = booted(c, adb.as_ref(), &serial).await;
                if !booted {
                    tokio::time::sleep(BOOT_POLL).await;
                }
                booted
            };
            match or_ctl(&mut ctl, probe).await {
                Step::Done(true) => break,
                Step::Done(false) => {}
                Step::Ctl(cmd) => return on_ctl_spawned(&core, &id, proc, client, cmd).await,
            }
        }
    }

    // Running: watch for an unexpected exit.
    tracing::info!("{id} is running");
    core.set_state(&id, RunState::Running);
    send_input_quiet(&core, &id, Input::SyncRotation);
    crate::certs::on_device_up(&core, &id);
    crate::proxy::on_device_up(&core, &id);
    crate::frida::on_device_up(&core, &id);
    crate::tools::save_on_device_up(&core, &id);
    crate::chrome_fix::on_device_up(&core, &id);
    crate::timeline::on_device_change(&core, &id);
    start_screen_poll(&core, &id, console_port, adb);
    loop {
        match or_ctl(&mut ctl, tokio::time::sleep(EXIT_POLL)).await {
            Step::Done(()) => {
                if proc.has_exited().is_some() {
                    return exited(&core, &id, &name, &proc);
                }
            }
            Step::Ctl(cmd) => return on_ctl_spawned(&core, &id, proc, client, cmd).await,
        }
    }
}

/// Starts the screen poll of a running device (see [`Live::screen_poll`]).
/// `adb` is the private server if it is already known; otherwise each round
/// uses the server once something has started it.
fn start_screen_poll(core: &SharedCore, id: &str, console_port: u16, adb: Option<Adb>) {
    let task = tokio::spawn(screen_poll_task(
        core.clone(),
        id.to_string(),
        serial_for_console_port(console_port),
        adb,
    ));
    let mut live = core.live();
    match live.get_mut(id) {
        Some(l) => {
            if let Some(old) = l.screen_poll.replace(task.abort_handle()) {
                old.abort();
            }
        }
        None => task.abort(),
    }
}

/// How long after a Power key the screen state is read again.
const SCREEN_NUDGE_DELAY: Duration = Duration::from_millis(300);
/// Wait between quiet attempts to start the adb server.
const ADB_RETRY: Duration = Duration::from_secs(30);

/// Asks the device every `screen_poll_interval` whether its screen is on and
/// reports the first answer and every change. A failed round (adb missing,
/// the device busy) is only logged and tried again; it is never shown. With
/// no adb server yet (a device that kept running while the app was closed)
/// the poll starts it quietly, at most every [`ADB_RETRY`] after a failure.
async fn screen_poll_task(core: SharedCore, id: String, serial: String, mut adb: Option<Adb>) {
    let mut last: Option<bool> = None;
    let mut no_adb_before = Instant::now();
    let nudge = core
        .live()
        .get(&id)
        .map(|l| l.screen_nudge.clone())
        .unwrap_or_default();
    loop {
        if adb.is_none() && Instant::now() >= no_adb_before {
            adb = core.ensure_adb_quiet().await;
            if adb.is_none() {
                no_adb_before = Instant::now() + ADB_RETRY;
            }
        }
        if let Some(adb) = &adb {
            match tokio::time::timeout(ADB_PROBE_TIMEOUT, adb.screen_on(&serial)).await {
                Ok(Ok(on)) if last != Some(on) => {
                    last = Some(on);
                    let known = core.live().get_mut(&id).is_some_and(|l| {
                        l.screen_on = Some(on);
                        true
                    });
                    if !known {
                        return;
                    }
                    core.emit(Event::ScreenOn { id: id.clone(), on });
                    core.emit_devices();
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => tracing::debug!("screen state of {id} unavailable: {e}"),
                Err(_) => tracing::debug!("screen state of {id} timed out"),
            }
        }
        let interval = core.knobs.screen_poll_interval;
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            () = nudge.notified() => {
                tokio::time::sleep(SCREEN_NUDGE_DELAY.min(interval)).await;
            }
        }
    }
}

fn exited(core: &SharedCore, id: &str, name: &str, proc: &EmulatorProcess) {
    fail(
        core,
        id,
        "The emulator stopped unexpectedly",
        uerr(
            format!("{name} stopped unexpectedly"),
            "Start it again. Details shows the emulator's last output.",
            proc.output_tail(),
        ),
    );
}

async fn connect(info: &DiscoveryInfo, grpc_port: u16) -> Result<EmulatorClient, EmuError> {
    let token = info.grpc_token.as_deref().unwrap_or_default();
    EmulatorClient::connect(info.grpc_port.unwrap_or(grpc_port), token).await
}

/// `is_booted` over gRPC, or adb `sys.boot_completed`.
async fn booted(client: &EmulatorClient, adb: Option<&Adb>, serial: &str) -> bool {
    if client.is_booted().await.unwrap_or(false) {
        return true;
    }
    let Some(adb) = adb else { return false };
    let probe = adb.shell(serial, &["getprop", "sys.boot_completed"]);
    matches!(
        tokio::time::timeout(ADB_PROBE_TIMEOUT, probe).await,
        Ok(Ok(v)) if v.trim() == "1"
    )
}

/// Stores the client and starts the device's input task. `serial` is the
/// device's adb serial, if known.
fn attach_client(core: &SharedCore, id: &str, client: EmulatorClient, serial: Option<String>) {
    let (tx, rx) = unbounded_channel();
    if let Some(l) = core.live().get_mut(id) {
        l.client = Some(client.clone());
        l.input = Some(tx);
    }
    tokio::spawn(input_task(core.clone(), id.to_string(), client, serial, rx));
}

/// Queues `input` for the device's input task, if it has one.
pub(crate) fn send_input_quiet(core: &SharedCore, id: &str, input: Input) {
    if let Some(tx) = core.live().get(id).and_then(|l| l.input.clone()) {
        let _ = tx.send(input);
    }
}

async fn on_ctl_spawned(
    core: &SharedCore,
    id: &str,
    proc: EmulatorProcess,
    client: Option<EmulatorClient>,
    cmd: Option<Ctl>,
) {
    match cmd {
        Some(Ctl::Detach(ack)) => {
            save_before_stop(core, id).await;
            proc.detach();
            let _ = ack.send(());
        }
        Some(Ctl::Stop(done)) => {
            stop_spawned(core, id, proc, client).await;
            if let Some(d) = done {
                let _ = d.send(());
            }
        }
        // The core is gone; stop the device rather than leave it unsupervised.
        None => stop_spawned(core, id, proc, client).await,
    }
}

async fn stop_spawned(
    core: &SharedCore,
    id: &str,
    mut proc: EmulatorProcess,
    client: Option<EmulatorClient>,
) {
    core.set_state(id, RunState::Stopping);
    save_before_stop(core, id).await;
    if let Some(c) = client {
        if let Err(e) = c.shutdown().await {
            tracing::warn!("gRPC shutdown of {id} failed: {e}");
        }
        let deadline = Instant::now() + core.knobs.stop_grace;
        while proc.has_exited().is_none() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    // Also reaps whatever the launcher left behind in its process group.
    proc.kill().await;
    finish_stopped(core, id);
}

/// Attaches to devices of our AVD home that are already running (for
/// example after the app was quit without stopping them).
pub(crate) async fn rediscover(core: &SharedCore) {
    let avds = aemu_avd::list_avds(&core.paths.avd_home);
    for info in scan_running(&core.discovery_dirs(), &core.paths.avd_home) {
        let Some(avd) = info
            .avd_id
            .as_deref()
            .and_then(|i| avds.iter().find(|a| a.id == i))
        else {
            continue;
        };
        if core.live().contains_key(&avd.id) {
            continue;
        }
        let client = if core.knobs.skip_grpc {
            None
        } else {
            match (info.grpc_port, &info.grpc_token) {
                (Some(port), Some(token)) => match EmulatorClient::connect(port, token).await {
                    Ok(c) => Some(c),
                    Err(e) => {
                        tracing::warn!("could not connect to running {}: {e}", avd.id);
                        None
                    }
                },
                _ => None,
            }
        };
        let (tx, rx) = unbounded_channel();
        let mut live = crate::tools::with_kept_copies(
            core,
            &avd.id,
            Live::new(RunState::Running, avd.display_name.clone(), tx),
        );
        live.console_port = info.console_port;
        live.grpc_port = info.grpc_port;
        live.emulator_pid = Some(info.pid);
        core.live().insert(avd.id.clone(), live);
        if let Some(c) = &client {
            let serial = info.console_port.map(serial_for_console_port);
            attach_client(core, &avd.id, c.clone(), serial);
            send_input_quiet(core, &avd.id, Input::SyncRotation);
        }
        // Also without gRPC: certificates and the proxy only need adb.
        crate::certs::on_device_up(core, &avd.id);
        crate::proxy::on_device_up(core, &avd.id);
        crate::frida::on_device_up(core, &avd.id);
        crate::tools::save_on_device_up(core, &avd.id);
        crate::chrome_fix::on_device_up(core, &avd.id);
        crate::timeline::on_device_change(core, &avd.id);
        if let Some(port) = info.console_port {
            start_screen_poll(core, &avd.id, port, None);
        }
        tokio::spawn(run_attached(
            core.clone(),
            avd.id.clone(),
            info.pid,
            client,
            rx,
        ));
    }
}

async fn run_attached(
    core: SharedCore,
    id: String,
    pid: u32,
    client: Option<EmulatorClient>,
    mut ctl: UnboundedReceiver<Ctl>,
) {
    loop {
        match or_ctl(&mut ctl, tokio::time::sleep(ATTACHED_POLL)).await {
            Step::Done(()) => {
                if !pid_alive(pid) {
                    return finish_stopped(&core, &id);
                }
            }
            Step::Ctl(Some(Ctl::Stop(done))) => {
                let stopped = stop_attached(&core, &id, pid, client.as_ref()).await;
                // Update the state before acknowledging, so a waiting restart
                // sees the device stopped.
                if stopped {
                    finish_stopped(&core, &id);
                }
                if let Some(d) = done {
                    let _ = d.send(());
                }
                if stopped {
                    return;
                }
            }
            Step::Ctl(Some(Ctl::Detach(ack))) => {
                save_before_stop(&core, &id).await;
                let _ = ack.send(());
                return;
            }
            Step::Ctl(None) => return,
        }
    }
}

async fn wait_dead(pid: u32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while pid_alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    true
}

/// gRPC shutdown, then console `kill`. Never signals `pid` (it comes from a
/// discovery file). Returns whether the emulator is gone.
async fn stop_attached(
    core: &SharedCore,
    id: &str,
    pid: u32,
    client: Option<&EmulatorClient>,
) -> bool {
    core.set_state(id, RunState::Stopping);
    save_before_stop(core, id).await;
    if let Some(c) = client {
        match c.shutdown().await {
            Ok(()) => {
                if wait_dead(pid, core.knobs.stop_grace).await {
                    return true;
                }
            }
            Err(e) => tracing::warn!("gRPC shutdown of {id} failed: {e}"),
        }
    }
    let port = core.live().get(id).and_then(|l| l.console_port);
    let mut why = String::from("no console port");
    if let (Some(port), Some(home)) = (port, core.console_token_home()) {
        let connected = match crate::media::verify_console(core, id, port) {
            Ok(()) => ConsoleClient::connect_with_home(port, &home)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.details),
        };
        match connected {
            Ok(mut console) => {
                // The emulator may drop the connection while answering.
                let _ = console.command(&ConsoleCommand::Kill).await;
                if wait_dead(pid, CONSOLE_KILL_WAIT).await {
                    return true;
                }
                why = "still running after the console kill command".into();
            }
            Err(e) => why = e,
        }
    }
    let name = core.name_of(id);
    core.error(uerr(
        format!("Couldn't stop {name}"),
        "Close it from the emulator or restart your computer.",
        why,
    ));
    core.set_state(id, RunState::Running);
    false
}

/// Sends a stop request to a device's supervisor. A failed device is
/// cleared; a device that is already stopping is left alone.
pub(crate) fn request_stop(core: &SharedCore, id: &str) -> Option<oneshot::Receiver<()>> {
    let ctl = {
        let mut live = core.live();
        match live.get(id) {
            Some(l) if matches!(l.state, RunState::Failed(_)) => {
                live.remove(id);
                None
            }
            Some(l) if l.state == RunState::Stopping => return None,
            Some(l) => l.ctl.clone(),
            None => return None,
        }
    };
    let Some(ctl) = ctl else {
        core.emit_devices();
        return None;
    };
    let (tx, rx) = oneshot::channel();
    ctl.send(Ctl::Stop(Some(tx))).ok()?;
    Some(rx)
}

/// Stop, then start again with a normal boot.
pub(crate) async fn restart(core: SharedCore, id: String) -> Result<(), UserError> {
    crate::geo::play::device_gone(&core, &id);
    crate::sweep_activities::device_gone(&core, &id);
    tokio::join!(
        crate::proxy::off_bounded(&core, &id),
        crate::frida::off_bounded(&core, &id)
    );
    if let Some(done) = request_stop(&core, &id) {
        let _ = done.await;
    }
    if is_active(&core.state_of(&id)) {
        return Err(uerr(
            format!("Couldn't restart {}", core.name_of(&id)),
            "It is still running. Try again when it has stopped.",
            "the device did not stop",
        ));
    }
    // A fresh capture needs Start with capture again.
    start_device(&core, &id, false, None, false)
}

/// Quit: stop every device of this app (in parallel; also those found
/// running at startup) or detach from them, cancel installs and stop adb.
pub(crate) async fn quit(core: &SharedCore, stop_devices: bool) {
    // The AI connection stops listening first (its sessions end, calls in
    // flight get an error) and never turns on again (M7 D20.2).
    crate::mcp::quit(core).await;
    // Devices left running must not keep adb streams or transfers of ours
    // open.
    let shells: Vec<tokio::task::AbortHandle> = core
        .live()
        .values()
        .flat_map(|l| {
            l.shells.iter().flat_map(|s| {
                let open = s.handle.as_ref().map(|h| h.task.clone());
                // One still opening registers (and ends) its session.
                open.into_iter().chain(s.opening.clone())
            })
        })
        .collect();
    for l in core.live().values_mut() {
        l.stop_tools();
        l.stop_transfers();
    }
    // An aborted session ends when its task is dropped, and dropping it is
    // what hands its adb client to a reaper: wait for that (and for opens
    // still on their way), so that quitting can wait for the reapers.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while shells.iter().any(|t| !t.is_finished()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let entries: Vec<(bool, UnboundedSender<Ctl>)> = core
        .live()
        .values()
        .filter_map(|l| {
            l.ctl
                .clone()
                .map(|c| (stop_devices && is_active(&l.state), c))
        })
        .collect();
    let mut waits = vec![];
    for (stop, ctl) in entries {
        let (tx, rx) = oneshot::channel();
        let msg = if stop {
            Ctl::Stop(Some(tx))
        } else {
            Ctl::Detach(tx)
        };
        if ctl.send(msg).is_ok() {
            waits.push(rx);
        }
    }
    let limit = core.knobs.stop_grace + Duration::from_secs(30);
    if tokio::time::timeout(limit, futures::future::join_all(waits))
        .await
        .is_err()
    {
        tracing::warn!("some devices did not stop in time");
    }
    for token in core.installs().values() {
        token.cancel();
    }
    // The server is always one this app started.
    if let Some(adb) = core.adb.lock().await.take()
        && let Err(e) = adb.kill_server().await
    {
        tracing::warn!("could not stop the adb server: {e}");
    }
}

pub(crate) fn send_input(core: &SharedCore, id: &str, input: Input) -> Result<(), UserError> {
    if let Input::Text(t) = &input
        && t.chars().count() > MAX_TEXT_CHARS
    {
        return Err(uerr(
            "That text is too long",
            format!("Paste at most {MAX_TEXT_CHARS} characters at a time."),
            "",
        ));
    }
    let tx = {
        let live = core.live();
        live.get(id)
            .filter(|l| l.state == RunState::Running)
            .and_then(|l| l.input.clone())
    };
    match tx {
        Some(tx) if tx.send(input).is_ok() => Ok(()),
        _ => core.client(id).map(|_| ()),
    }
}

/// Sends a device's input in order, so a press is never overtaken by its release.
/// Queued touch moves are coalesced to the newest one.
async fn input_task(
    core: SharedCore,
    id: String,
    client: EmulatorClient,
    serial: Option<String>,
    mut rx: UnboundedReceiver<Input>,
) {
    let mut orientation = Orientation::Portrait;
    // Held while Android's rotation settings are written, so a sync and a
    // Rotate never interleave theirs.
    let android = Arc::new(tokio::sync::Mutex::new(()));
    // Android's part of each Rotate, done in order beside this queue.
    let (turns, turns_rx) = unbounded_channel();
    tokio::spawn(android_turns(
        core.clone(),
        id.clone(),
        serial.clone(),
        android.clone(),
        turns_rx,
    ));
    // A finger is down (the last touch sent was a press or a move).
    let mut finger_down = false;
    // An input read ahead while coalescing moves; sent next.
    let mut held: Option<Input> = None;
    loop {
        let mut input = match held.take() {
            Some(i) => i,
            None => match rx.recv().await {
                Some(i) => i,
                None => break,
            },
        };
        if finger_down && matches!(input, Input::Touch { pressed: true, .. }) {
            // Moves queue up faster than the emulator takes them: keep only the
            // newest of a run. Releases and other input are never dropped.
            while let Ok(next) = rx.try_recv() {
                if matches!(next, Input::Touch { pressed: true, .. }) {
                    input = next;
                } else {
                    held = Some(next);
                    break;
                }
            }
        }
        if let Input::Wheel { dx, dy } = &mut input {
            // Merge queued wheel events into one while the sum stays within the
            // cap; the next one (kept in order) starts another event.
            while let Ok(next) = rx.try_recv() {
                match next {
                    Input::Wheel { dx: ndx, dy: ndy }
                        if dx.saturating_add(ndx).abs() <= MAX_WHEEL
                            && dy.saturating_add(ndy).abs() <= MAX_WHEEL =>
                    {
                        *dx += ndx;
                        *dy += ndy;
                    }
                    other => {
                        held = Some(other);
                        break;
                    }
                }
            }
        }
        if let Input::Touch { pressed, .. } = &input {
            finger_down = *pressed;
        }
        let power = matches!(input, Input::Key(KeyPress::Power));
        let result = match input {
            Input::Key(k) => client.send_key(k).await,
            Input::Touch { x, y, pressed } => client.send_touch(x, y, pressed).await,
            Input::Wheel { dx, dy } => client.send_wheel(dx, dy).await,
            Input::Text(t) => client.send_text(&t).await,
            Input::Rotate => {
                // The sensor turns here, in order with the other input;
                // Android follows beside the queue (adb can take seconds).
                let next = orientation.toggled();
                let r = client.rotate(next).await;
                if r.is_ok() {
                    orientation = next;
                    let _ = turns.send(next);
                }
                r
            }
            Input::SyncRotation => {
                // Only the sensor here; adb (which may wait for the device)
                // runs beside the queue so input isn't held up.
                let o = match client.orientation().await {
                    Ok(o) => Some(o),
                    Err(e) => {
                        let shown = frame_orientation(&core, &id);
                        tracing::warn!(
                            "rotation sensor of {id} unreadable ({e}); the last frame says {shown:?}"
                        );
                        shown
                    }
                };
                if let Some(o) = o {
                    if let Err(e) = client.rotate(o).await {
                        tracing::warn!("rotation sensor of {id} not set: {e}");
                    }
                    orientation = o;
                    tokio::spawn(sync_android(
                        core.clone(),
                        id.clone(),
                        client.clone(),
                        serial.clone(),
                        android.clone(),
                        o,
                    ));
                }
                continue;
            }
        };
        match result {
            // Power changes the screen state: read it again soon.
            Ok(()) if power => {
                if let Some(l) = core.live().get(&id) {
                    l.screen_nudge.notify_one();
                }
            }
            Ok(()) => {}
            Err(e) => core.device_error(
                &id,
                uerr(
                    format!("Couldn't send input to {}", core.name_of(&id)),
                    "Try again in a moment.",
                    e.to_string(),
                ),
            ),
        }
    }
}

/// Gives Android the orientation of each Rotate, one after the other in the
/// order they came, under `android` (so a sync never interleaves its
/// settings). Ends with the device's input task.
async fn android_turns(
    core: SharedCore,
    id: String,
    serial: Option<String>,
    android: Arc<tokio::sync::Mutex<()>>,
    mut turns: UnboundedReceiver<Orientation>,
) {
    while let Some(to) = turns.recv().await {
        let _held = android.lock().await;
        if let Err(e) = turn_android(&core, serial.as_deref(), to).await {
            tracing::warn!("Android rotation of {id} not set: {e}");
            core.device_error(&id, uerr(
                format!("Android on {} didn't turn", core.name_of(&id)),
                "The emulator turned, but apps may still show the old orientation. Press Rotate twice to try again.",
                e,
            ));
        }
    }
}

/// Longest wait for adb to see a (re)started device before its rotation is
/// synced; it is offline for a moment after the emulator says it runs.
const SYNC_ONLINE_WAIT: Duration = Duration::from_secs(30);

/// Gives Android the orientation of the emulator's rotation sensor, the
/// source of truth (on start, attach and snapshot load): in landscape it is
/// pinned, in portrait it gets its defaults (which also frees a device left
/// pinned). Waits, bounded, for adb to see the booted device first; then
/// reads the sensor again under `android` (a Rotate meanwhile wins), falling
/// back to `seen`. Failures are logged, never shown.
async fn sync_android(
    core: SharedCore,
    id: String,
    client: EmulatorClient,
    serial: Option<String>,
    android: Arc<tokio::sync::Mutex<()>>,
    seen: Orientation,
) {
    let Some(serial) = serial else {
        return tracing::info!("rotation of {id} not synced: the adb serial is unknown");
    };
    let Some(adb) = core.ensure_adb_quiet().await else {
        return tracing::info!("rotation of {id} not synced: the adb server isn't running");
    };
    if let Err(e) = adb.wait_boot_completed(&serial, SYNC_ONLINE_WAIT).await {
        return tracing::info!("rotation of {id} not synced: the device stayed offline: {e}");
    }
    let _held = android.lock().await;
    let o = client.orientation().await.unwrap_or(seen);
    if let Err(e) = turn_android(&core, Some(&serial), o).await {
        tracing::info!("rotation of {id} not synced: {e}");
    }
}

/// The orientation the last screen frame shows, from its shape against the
/// device's own (a tablet is wide in portrait). `None` without a frame.
fn frame_orientation(core: &SharedCore, id: &str) -> Option<Orientation> {
    let (w, h) = core.frames.shape(id)?;
    let (dw, dh) = crate::devices::find_avd(core, id).ok()?.resolution();
    if w == h || dw == dh {
        return None;
    }
    Some(if (w > h) == (dw > dh) {
        Orientation::Portrait
    } else {
        Orientation::Landscape
    })
}

/// Gives Android the settings of orientation `to` over adb.
async fn turn_android(
    core: &SharedCore,
    serial: Option<&str>,
    to: Orientation,
) -> Result<(), String> {
    let serial = serial.ok_or("the device's adb serial is unknown")?;
    let adb = core
        .ensure_adb_quiet()
        .await
        .ok_or("the adb server isn't running")?;
    let set = adb.set_rotation(serial, to == Orientation::Landscape);
    match tokio::time::timeout(ADB_PROBE_TIMEOUT * 2, set).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err("adb timed out".into()),
    }
}

/// Streams frames at `width` x `height` into the frame store until closed.
pub(crate) fn open_stream(
    core: &SharedCore,
    id: &str,
    width: u32,
    height: u32,
) -> Result<(), UserError> {
    let client = core.client(id)?;
    // A new stream starts from a clean slot; frames of the old one are dropped.
    let generation = core.frames.begin(id);
    let task = tokio::spawn(stream_task(
        core.clone(),
        id.to_string(),
        client,
        (width, height),
        generation,
    ));
    let old = core
        .live()
        .get_mut(id)
        .and_then(|l| l.stream.replace(task.abort_handle()));
    if let Some(old) = old {
        old.abort();
    }
    Ok(())
}

/// Copies frames into the store. The emulator only sends a frame when the
/// screen changes, so a quiet stream is normal; one that ends is reported
/// (`Event::StreamEnded`) and reopened after 0.5 s, 1 s, 2 s, ... (at most
/// 5 s), while the device runs and the stream is still the current one.
async fn stream_task(
    core: SharedCore,
    id: String,
    mut client: EmulatorClient,
    (width, height): (u32, u32),
    generation: u64,
) {
    let mut wait = STREAM_RETRY_FIRST;
    let mut first = true;
    // An end was reported and no frame came since.
    let mut announced = false;
    loop {
        match client.stream_screen(width, height).await {
            Ok(stream) => {
                futures::pin_mut!(stream);
                while let Some(item) = stream.next().await {
                    match item {
                        Ok(frame) => {
                            wait = STREAM_RETRY_FIRST;
                            announced = false;
                            if core.frames.put(&id, generation, frame) {
                                core.emit(Event::FrameReady(id.clone()));
                            }
                        }
                        Err(e) => {
                            tracing::warn!("screen stream of {id} failed: {e}");
                            break;
                        }
                    }
                }
                tracing::info!("screen stream of {id} ended");
            }
            Err(e) if first => {
                return core.device_error(
                    &id,
                    uerr(
                        "Couldn't show the screen",
                        "Close and reopen the device window.",
                        e.to_string(),
                    ),
                );
            }
            Err(e) => tracing::warn!("could not reopen the screen stream of {id}: {e}"),
        }
        first = false;
        if !announced {
            announced = true;
            core.emit(Event::StreamEnded(id.clone()));
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(STREAM_RETRY_MAX);
        if !core.frames.is_current(&id, generation) {
            return;
        }
        match core.client(&id) {
            Ok(c) => client = c,
            // The device no longer runs.
            Err(_) => return,
        }
    }
}

pub(crate) fn close_stream(core: &SharedCore, id: &str) {
    if let Some(s) = core.live().get_mut(id).and_then(|l| l.stream.take()) {
        s.abort();
    }
    core.frames.remove(id);
}
