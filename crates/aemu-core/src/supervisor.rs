//! One supervisor task per device with an emulator process.
//!
//! Spawned devices: `Starting` (ports picked, process spawned) -> `Booting`
//! (discovery file found, gRPC connected) -> `Running` (`is_booted` or adb
//! `sys.boot_completed`), within the boot timeout (180 s) or `Failed`.
//! Stop: `Stopping`, gRPC `shutdown`, wait up to 20 s, then kill the process
//! group. An exit while running is `Failed("The emulator stopped unexpectedly")`.
//!
//! Devices found running at startup (attached) have no process handle. Their
//! discovery pid is only ever probed, never signalled: stop is gRPC `shutdown`,
//! then the authenticated console `kill`; if the device is still alive after
//! that, the user is told and the state stays `Running`.

use crate::Event;
use crate::devices::find_avd;
use crate::state::{Live, SharedCore, busy, is_active, uerr};
use aemu_adb::{Adb, serial_for_console_port};
use aemu_avd::touch_last_used;
use aemu_emulator::{
    ConsoleClient, ConsoleCommand, DiscoveryInfo, EmuError, EmulatorClient, EmulatorProcess,
    KeyPress, LaunchOptions, Orientation, RunState, emulator_env, pick_ports, pid_alive,
    scan_running,
};
use aemu_sdk::UserError;
use futures::StreamExt;
use std::future::Future;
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

/// Requests to a device's supervisor task.
pub(crate) enum Ctl {
    /// Stop the device; the sender (if any) is told when that is done.
    Stop(Option<oneshot::Sender<()>>),
    /// Leave the emulator running and end supervision (quit without stop).
    Detach(oneshot::Sender<()>),
}

/// Input for a device, sent in order by its input task.
pub(crate) enum Input {
    Key(KeyPress),
    Touch { x: i32, y: i32, pressed: bool },
    Text(String),
    Rotate,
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
    if let Some(mut l) = core.live().remove(id) {
        l.disconnect();
    }
    core.frames.remove(id);
    core.emit_devices();
}

/// Marks the device failed, reports `err` and tells the UI.
fn fail(core: &SharedCore, id: &str, state_text: &str, err: UserError) {
    if let Some(l) = core.live().get_mut(id) {
        l.disconnect();
        l.state = RunState::Failed(state_text.to_string());
    }
    core.frames.remove(id);
    core.error(err);
    core.emit_devices();
}

/// Starts a device: checks and registers it now, then boots it in the
/// background.
pub(crate) fn start_device(
    core: &SharedCore,
    id: &str,
    cold_boot: bool,
    snapshot: Option<String>,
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
        live.insert(
            id.to_string(),
            Live::new(RunState::Starting, avd.display_name.clone(), true, tx),
        );
    }
    core.emit_devices();
    tokio::spawn(run_spawned(core.clone(), avd, cold_boot, snapshot, rx));
    Ok(())
}

/// Console, adb and gRPC ports of every device we know about.
fn ports_in_use(core: &SharedCore) -> Vec<u16> {
    core.live()
        .values()
        .filter_map(|l| l.console_port)
        .flat_map(|c| [c, c.saturating_add(1), c.saturating_add(3000)])
        .collect()
}

async fn run_spawned(
    core: SharedCore,
    mut avd: aemu_avd::Avd,
    cold_boot: bool,
    snapshot: Option<String>,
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
    let adb = core.ensure_adb().await;
    let Some((console_port, grpc_port)) = pick_ports(&ports_in_use(&core)) else {
        fail(
            &core,
            &id,
            "No free ports",
            cant_start("no free console/gRPC port pair in 5554..5682".into()),
        );
        return;
    };
    if let Some(l) = core.live().get_mut(&id) {
        l.console_port = Some(console_port);
    }
    if let Err(e) = touch_last_used(&mut avd) {
        tracing::warn!("could not record the last launch of {id}: {e}");
    }
    let opts = LaunchOptions {
        avd_id: id.clone(),
        console_port,
        grpc_port,
        cold_boot,
        snapshot,
        http_proxy: None,
        tcpdump: None,
        writable_system: false,
        wipe_data: false,
    };
    let env = emulator_env(&core.paths, core.settings.adb_port);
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

    // Starting: wait for the discovery file.
    let dirs = core.discovery_dirs();
    let info = match or_ctl(&mut ctl, proc.wait_ready(&dirs, core.knobs.boot_timeout)).await {
        Step::Done(Ok(info)) => info,
        Step::Done(Err(e)) => {
            proc.kill().await;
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
        }
        Step::Ctl(c) => return on_ctl_spawned(&core, &id, proc, None, c).await,
    };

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
        attach_client(&core, &id, c.clone());
        let serial = serial_for_console_port(console_port);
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
    core.set_state(&id, RunState::Running);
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

/// Stores the client and starts the device's input task.
fn attach_client(core: &SharedCore, id: &str, client: EmulatorClient) {
    let (tx, rx) = unbounded_channel();
    if let Some(l) = core.live().get_mut(id) {
        l.client = Some(client.clone());
        l.input = Some(tx);
    }
    tokio::spawn(input_task(core.clone(), id.to_string(), client, rx));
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
        let mut live = Live::new(RunState::Running, avd.display_name.clone(), false, tx);
        live.console_port = info.console_port;
        core.live().insert(avd.id.clone(), live);
        if let Some(c) = &client {
            attach_client(core, &avd.id, c.clone());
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
        match ConsoleClient::connect_with_home(port, &home).await {
            Ok(mut console) => {
                // The emulator may drop the connection while answering.
                let _ = console.command(&ConsoleCommand::Kill).await;
                if wait_dead(pid, CONSOLE_KILL_WAIT).await {
                    return true;
                }
                why = "still running after the console kill command".into();
            }
            Err(e) => why = e.to_string(),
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
    start_device(&core, &id, false, None)
}

/// Quit: stop the devices we started (in parallel) or detach from them, end
/// supervision of attached devices, cancel installs and stop adb.
pub(crate) async fn quit(core: &SharedCore, stop_devices: bool) {
    let entries: Vec<(bool, UnboundedSender<Ctl>)> = core
        .live()
        .values()
        .filter_map(|l| {
            l.ctl
                .clone()
                .map(|c| (stop_devices && l.spawned && is_active(&l.state), c))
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
    // Only a server this app started is stopped; another program's server on
    // the same port is left alone.
    if let Some((adb, true)) = core.adb.lock().await.take()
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
async fn input_task(
    core: SharedCore,
    id: String,
    client: EmulatorClient,
    mut rx: UnboundedReceiver<Input>,
) {
    let mut orientation = Orientation::Portrait;
    while let Some(input) = rx.recv().await {
        let result = match input {
            Input::Key(k) => client.send_key(k).await,
            Input::Touch { x, y, pressed } => client.send_touch(x, y, pressed).await,
            Input::Text(t) => client.send_text(&t).await,
            Input::Rotate => {
                let next = orientation.next_clockwise();
                let r = client.rotate(next).await;
                if r.is_ok() {
                    orientation = next;
                }
                r
            }
        };
        if let Err(e) = result {
            core.error(uerr(
                format!("Couldn't send input to {}", core.name_of(&id)),
                "Try again in a moment.",
                e.to_string(),
            ));
        }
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
    let task = {
        let core = core.clone();
        let id = id.to_string();
        tokio::spawn(async move {
            let stream = match client.stream_screen(width, height).await {
                Ok(s) => s,
                Err(e) => {
                    return core.error(uerr(
                        "Couldn't show the screen",
                        "Close and reopen the device window.",
                        e.to_string(),
                    ));
                }
            };
            futures::pin_mut!(stream);
            while let Some(item) = stream.next().await {
                match item {
                    Ok(frame) => {
                        if core.frames.put(&id, generation, frame) {
                            core.emit(Event::FrameReady(id.clone()));
                        }
                    }
                    Err(e) => {
                        tracing::warn!("screen stream of {id} ended: {e}");
                        break;
                    }
                }
            }
        })
    };
    let old = core
        .live()
        .get_mut(id)
        .and_then(|l| l.stream.replace(task.abort_handle()));
    if let Some(old) = old {
        old.abort();
    }
    Ok(())
}

pub(crate) fn close_stream(core: &SharedCore, id: &str) {
    if let Some(s) = core.live().get_mut(id).and_then(|l| l.stream.take()) {
        s.abort();
    }
    core.frames.remove(id);
}
