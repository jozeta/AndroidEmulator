//! Commands from the UI and their dispatch. Every handler returns a
//! `Result`; failures become `Event::Error`. Anything slow runs in a spawned
//! task so the command loop stays responsive.

use crate::state::SharedCore;
use crate::supervisor::{self, Input};
use crate::{Event, components, devices, media};
use aemu_avd::AvdSpec;
use aemu_emulator::KeyPress;
use aemu_sdk::UserError;
use std::future::Future;

#[derive(Debug, Clone)]
pub enum Command {
    /// Fetch the component list from Google's repository.
    RefreshComponents,
    /// Accept the license with this id (an explicit user click).
    AcceptLicense(String),
    /// Install a component (and its missing dependencies) by package path.
    InstallComponent(String),
    CancelInstall(String),
    CreateDevice(AvdSpec),
    StartDevice {
        id: String,
        cold_boot: bool,
        snapshot: Option<String>,
        /// Launch with `-tcpdump` into a new file in `AppPaths::captures`
        /// (only at launch: Restart starts without capture).
        capture: bool,
    },
    StopDevice(String),
    RestartDevice(String),
    EditDevice {
        id: String,
        display_name: String,
        ram_mb: u32,
        cores: u32,
        storage_gb: u32,
    },
    CloneDevice {
        id: String,
        new_name: String,
    },
    /// Turns the Chrome graphics fix on or off for a Research device (any
    /// state; a running one is updated at once, others at their next boot).
    SetChromeFix {
        id: String,
        on: bool,
    },
    DeleteDevice(String),
    /// Reads the device's clock (UTC offset and skew to this computer) with
    /// `date +%s:%z`, once per device run; answered with `Event::DeviceClock`.
    DeviceClock(String),
    SaveSnapshot {
        id: String,
        name: String,
    },
    LoadSnapshot {
        id: String,
        name: String,
    },
    DeleteSnapshot {
        id: String,
        name: String,
    },
    OpenAndroidSettings(String),
    Screenshot(String),
    StartRecording(String),
    StopRecording(String),
    /// Toggle between portrait and landscape (Android follows).
    Rotate(String),
    Key {
        id: String,
        key: KeyPress,
    },
    /// Touch at device pixels (`x`, `y`), pressed or released.
    Touch {
        id: String,
        x: i32,
        y: i32,
        pressed: bool,
    },
    /// Scroll in wheel units (120 per notch); positive `dy` scrolls up.
    Scroll {
        id: String,
        dx: i32,
        dy: i32,
    },
    Text {
        id: String,
        text: String,
    },
    /// Stream the screen at this size into `CoreHandle::frames`.
    OpenStream {
        id: String,
        width: u32,
        height: u32,
    },
    CloseStream(String),
    /// Start our adb server if needed, then put the line that points the
    /// user's own adb at it on the clipboard (`Event::Clipboard`).
    CopyToolsEnv,
    /// Validate, save and apply new settings. Answered with `Event::Settings`
    /// (or an `Event::Error` if the values are refused). The channel and
    /// `stop_devices_on_quit` apply at once; the adb port after a restart.
    UpdateSettings(crate::Settings),
    /// Remember the developer panel's width (points; kept within its limits)
    /// for every device. Saved quietly: no answer, a failure is only logged.
    SetPanelWidth(u16),
    /// Remember the Traffic tab's columns, CONNECT choice and Filters
    /// panel for every device. Saved quietly and answered with
    /// `Event::TrafficPrefs`; refused values (`TrafficPrefs::problem`) and
    /// a failed save are only logged.
    SetTrafficPrefs(crate::TrafficPrefs),
    /// Save a named log query (see `Settings::add_saved_filter` for what is
    /// refused). Answered with `Event::SavedFilters`, or an `Event::Error`.
    SaveFilter(crate::SavedFilter),
    /// Delete the saved log query with this name (ignoring case); answered
    /// with `Event::SavedFilters` when there was one.
    DeleteFilter(String),
    /// Replace the highlight words (at most 32, else refused with an
    /// `Event::Error`). Words that look like secrets are kept for this run
    /// only; an invalid one is saved but not applied. Answered with
    /// `Event::Highlights`.
    SetHighlights(Vec<crate::HighlightWord>),
    /// A developer tool command for a running device; answered with
    /// `Event::Tool` (see [`crate::ToolCommand`]).
    Tool {
        id: String,
        cmd: crate::ToolCommand,
    },
    /// Run the hardware acceleration check again (answered with `Event::Accel`).
    CheckAccel,
    /// A certificate identity or device trust command (see
    /// [`crate::CertCommand`]); handled in arrival order.
    Certs(crate::CertCommand),
    /// A device proxy or flow store command (see [`crate::ProxyCommand`]).
    Proxy(crate::ProxyCommand),
    /// A per-app redirect command (see [`crate::RedirectCommand`]).
    Redirect(crate::RedirectCommand),
    /// An Intercept command (see [`crate::InterceptCommand`]).
    Intercept(crate::InterceptCommand),
    /// A Match & Replace command (see [`crate::RulesCommand`]).
    Rules(crate::RulesCommand),
    /// A raw capture command (see [`crate::CaptureCommand`]).
    Capture(crate::CaptureCommand),
    /// A Repeater command (see [`crate::RepeaterCommand`]).
    Repeater(crate::RepeaterCommand),
    /// An Intruder command (see [`crate::IntruderCommand`]).
    Intruder(crate::IntruderCommand),
    /// A Frida command (see [`crate::FridaCommand`]).
    Frida(crate::FridaCommand),
    /// A workspace command (see [`crate::WorkspaceCommand`]).
    Workspace(crate::WorkspaceCommand),
    /// A command of the user's Frida script store (see
    /// [`crate::ScriptCommand`]).
    Scripts(crate::ScriptCommand),
    /// A script store command whose outcome comes back as
    /// `Event::ScriptDone` with `request` (the asking pane's own number), in
    /// place of an `Event::Error`.
    ScriptsRequest {
        request: u64,
        cmd: crate::ScriptCommand,
    },
    /// An APK workbench command (see [`crate::WorkbenchCommand`]).
    Workbench(crate::WorkbenchCommand),
    /// A patch and re-sign command (see [`crate::PatchCommand`]), answered
    /// by `Event::Patch`.
    Patch(crate::PatchCommand),
    /// A Settings command for the host backups of edited device files;
    /// answered with `Event::FileBackups`.
    FileBackups(crate::BackupsCommand),
    /// A Settings › AI connection command (see [`crate::McpCommand`]),
    /// answered by `Event::McpState` (Replace token first by
    /// `Event::McpTokenReplaced`).
    Mcp(crate::McpCommand),
    /// Stop (or detach from) devices as the setting says, stop adb, then
    /// send `Event::QuitReady`.
    Quit,
}

/// Runs `fut` in the background and reports its error, if any.
fn background(
    core: &SharedCore,
    fut: impl Future<Output = Result<(), UserError>> + Send + 'static,
) {
    let core = core.clone();
    tokio::spawn(async move {
        if let Err(e) = fut.await {
            core.error(e);
        }
    });
}

/// Handles every command but `Quit`.
pub(crate) fn handle(core: &SharedCore, cmd: Command) {
    if let Err(e) = dispatch(core, cmd) {
        core.error(e);
    }
}

fn dispatch(core: &SharedCore, cmd: Command) -> Result<(), UserError> {
    match cmd {
        Command::RefreshComponents => {
            tokio::spawn(components::refresh(core.clone()));
        }
        Command::AcceptLicense(id) => {
            background(core, components::accept_license(core.clone(), id))
        }
        Command::InstallComponent(path) => components::install(core, path)?,
        Command::CancelInstall(path) => components::cancel(core, &path),
        Command::CreateDevice(spec) => devices::create(core, &spec)?,
        Command::StartDevice {
            id,
            cold_boot,
            snapshot,
            capture,
        } => supervisor::start_device(core, &id, cold_boot, snapshot, capture)?,
        Command::StopDevice(id) => {
            // A reopen running on it does nothing more (its link stays).
            core.open_workspaces
                .reopens
                .cancel(&id, crate::workspace::CancelReason::DeviceGone);
            // Held items are released before the device stops.
            crate::intercept::off(core, &id);
            crate::hsts::off(core, &id);
            // A route playing stops sending before the device goes.
            crate::geo::play::device_gone(core, &id);
            // So does a sweep.
            crate::sweep_activities::device_gone(core, &id);
            let proxy_on = crate::proxy::is_on(core, &id);
            if proxy_on || crate::frida::is_active(core, &id) {
                // Off goes to the device before it stops (bounded), and
                // our Frida server stops before a snapshot could keep it.
                let c = core.clone();
                tokio::spawn(async move {
                    let frida = crate::frida::off_bounded(&c, &id);
                    if proxy_on {
                        tokio::join!(crate::proxy::off_bounded(&c, &id), frida);
                    } else {
                        frida.await;
                    }
                    supervisor::request_stop(&c, &id);
                });
            } else {
                supervisor::request_stop(core, &id);
            }
        }
        Command::RestartDevice(id) => background(core, supervisor::restart(core.clone(), id)),
        Command::EditDevice {
            id,
            display_name,
            ram_mb,
            cores,
            storage_gb,
        } => devices::edit(core, &id, &display_name, ram_mb, cores, storage_gb)?,
        Command::CloneDevice { id, new_name } => devices::clone(core, &id, &new_name)?,
        Command::SetChromeFix { id, on } => crate::chrome_fix::set(core, &id, on)?,
        Command::DeleteDevice(id) => devices::delete(core, &id)?,
        Command::DeviceClock(id) => crate::timeline::handle(core, id),
        Command::SaveSnapshot { id, name } => {
            let client = core.client(&id)?;
            let c = core.clone();
            background(core, async move {
                client
                    .save_snapshot(&name)
                    .await
                    .map_err(|e| snapshot_error("save", e))?;
                c.emit_devices();
                Ok(())
            });
        }
        Command::LoadSnapshot { id, name } => {
            let client = core.client(&id)?;
            let c = core.clone();
            background(
                core,
                async move { load_snapshot(&c, client, &id, &name).await },
            );
        }
        Command::DeleteSnapshot { id, name } => {
            if crate::state::is_active(&core.state_of(&id)) {
                let client = core.client(&id)?;
                let c = core.clone();
                background(core, async move {
                    client
                        .delete_snapshot(&name)
                        .await
                        .map_err(|e| snapshot_error("delete", e))?;
                    c.emit_devices();
                    Ok(())
                });
            } else {
                devices::delete_snapshot_files(core, &id, &name)?;
            }
        }
        Command::OpenAndroidSettings(id) => {
            let port = core
                .live()
                .get(&id)
                .filter(|l| l.state == aemu_emulator::RunState::Running)
                .and_then(|l| l.console_port)
                .ok_or_else(|| crate::state::not_running(&id))?;
            let c = core.clone();
            background(core, async move {
                let adb = c.ensure_adb().await.ok_or_else(|| {
                    crate::state::uerr("adb isn't available", "See the earlier message.", "")
                })?;
                adb.open_android_settings(&aemu_adb::serial_for_console_port(port))
                    .await
                    .map_err(|e| {
                        crate::state::uerr(
                            "Couldn't open Android settings",
                            "Wait until the device has fully started, then try again.",
                            e.to_string(),
                        )
                    })
            });
        }
        Command::Screenshot(id) => background(core, media::screenshot(core.clone(), id)),
        Command::StartRecording(id) => background(core, media::start_recording(core.clone(), id)),
        Command::StopRecording(id) => background(core, media::stop_recording(core.clone(), id)),
        Command::Rotate(id) => supervisor::send_input(core, &id, Input::Rotate)?,
        Command::Key { id, key } => supervisor::send_input(core, &id, Input::Key(key))?,
        Command::Touch { id, x, y, pressed } => {
            supervisor::send_input(core, &id, Input::Touch { x, y, pressed })?;
        }
        Command::Scroll { id, dx, dy } => {
            supervisor::send_input(core, &id, Input::Wheel { dx, dy })?;
        }
        Command::Text { id, text } => supervisor::send_input(core, &id, Input::Text(text))?,
        Command::OpenStream { id, width, height } => {
            supervisor::open_stream(core, &id, width, height)?;
        }
        Command::CloseStream(id) => {
            // The app sends it when the device's window closes. Its
            // workspace link ends first, and a reopen running on it does
            // nothing more (as for StopDevice): a ProxyOn step that ends
            // after the proxy looked below then sees the device gone and
            // turns the proxy off again.
            crate::workspace::device_closed(core, &id);
            supervisor::close_stream(core, &id);
            crate::proxy::window_closed(core, &id);
            crate::frida::window_closed(core, &id);
            crate::geo::play::window_closed(core, &id);
            crate::sweep_activities::window_closed(core, &id);
        }
        Command::UpdateSettings(settings) => {
            background(core, components::update_settings(core.clone(), settings));
        }
        Command::SaveFilter(filter) => {
            background(core, components::save_filter(core.clone(), filter));
        }
        Command::DeleteFilter(name) => {
            background(core, components::delete_filter(core.clone(), name));
        }
        Command::SetHighlights(words) => {
            background(core, crate::highlights::set_highlights(core.clone(), words));
        }
        Command::SetPanelWidth(width) => {
            tokio::spawn(components::set_panel_width(core.clone(), width));
        }
        Command::SetTrafficPrefs(prefs) => {
            tokio::spawn(components::set_traffic_prefs(core.clone(), prefs));
        }
        Command::CheckAccel => {
            tokio::spawn(components::check_accel(core.clone(), true));
        }
        Command::CopyToolsEnv => {
            // Our server must run first: otherwise the user's adb would start
            // one on our port, with their keys.
            let c = core.clone();
            tokio::spawn(async move {
                if c.ensure_adb().await.is_some() {
                    c.emit(Event::Clipboard(aemu_adb::tools_env_line(c.adb_port())));
                }
            });
        }
        Command::Tool { id, cmd } => crate::tools::handle(core, id, cmd),
        Command::Certs(cmd) => {
            // The worker lives as long as the runtime.
            let _ = core.certs_tx.send(cmd);
        }
        Command::Proxy(cmd) => crate::proxy::handle(core, cmd),
        Command::Redirect(cmd) => crate::redirect::handle(core, cmd),
        Command::Intercept(cmd) => crate::intercept::handle(core, cmd),
        Command::Rules(cmd) => crate::rules::handle(core, cmd),
        Command::Capture(cmd) => crate::capture::handle(core, cmd),
        Command::Repeater(cmd) => crate::repeater::handle(core, cmd),
        Command::Intruder(cmd) => crate::intruder::handle(core, cmd),
        Command::Frida(cmd) => crate::frida::handle(core, cmd),
        Command::Workspace(cmd) => crate::workspace::handle(core, cmd),
        Command::Scripts(cmd) => crate::scripts::handle(core, None, cmd),
        Command::ScriptsRequest { request, cmd } => {
            crate::scripts::handle(core, Some(request), cmd)
        }
        Command::Workbench(cmd) => crate::workbench::handle(core, cmd),
        Command::Patch(cmd) => crate::patch::handle(core, cmd),
        Command::FileBackups(cmd) => crate::filebackup::handle(core, cmd),
        Command::Mcp(cmd) => crate::mcp::handle(core, cmd),
        // Handled by the command loop.
        Command::Quit => {}
    }
    Ok(())
}

/// Loads snapshot `name` on running device `id` (through its gRPC
/// `client`), then refreshes what the snapshot brings back with it.
pub(crate) async fn load_snapshot(
    core: &SharedCore,
    client: aemu_emulator::EmulatorClient,
    id: &str,
    name: &str,
) -> Result<(), UserError> {
    client
        .load_snapshot(name)
        .await
        .map_err(|e| snapshot_error("load", e))?;
    // The snapshot brings its own adbd (often not root yet).
    crate::tools::adbd_restarted(core, id);
    // The snapshot brings its own sensor and Android settings.
    supervisor::send_input_quiet(core, id, Input::SyncRotation);
    // ... and its own certificate store state and proxy setting.
    crate::certs::on_device_up(core, id);
    crate::proxy::on_device_up(core, id);
    // ... and Frida processes of its own time.
    crate::frida::on_device_up(core, id);
    crate::tools::save_on_device_up(core, id);
    crate::chrome_fix::on_device_up(core, id);
    crate::timeline::on_device_change(core, id);
    Ok(())
}

fn snapshot_error(verb: &str, e: aemu_emulator::EmuError) -> UserError {
    crate::state::uerr(
        format!("Couldn't {verb} the snapshot"),
        "Try again; see Details for the technical cause.",
        e.to_string(),
    )
}
