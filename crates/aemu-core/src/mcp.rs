//! The AI connection's switch, token and port (M7 F20, D20.2, D20.3 and
//! D20.8): Settings › AI connection sends [`McpCommand`]s, answered with
//! `Event::McpState` and `Event::McpActivity` (a Replace token also with
//! `Event::McpTokenReplaced`, its own answer).
//!
//! - **Off at every start.** The switch lives in memory only ([`McpConn`]);
//!   `settings.toml` keeps the port alone (`[mcp] port`), picked at random
//!   from [`MCP_PORT_RANGE`] on first use. A port in use is an error that
//!   names it, never a fallback to another port.
//! - **The token** is 32 random bytes as hex (`aemu-mcp`'s [`McpToken`]),
//!   kept in the app's key store (owner-only `<data>/keys/mcp-token.key`)
//!   as [`MCP_TOKEN_ACCOUNT`], read into `SecretBytes`. It is never shown,
//!   logged, saved in the settings or put in an event other than the
//!   explicit "Copy connection details" (`Event::CopySecret`, after the
//!   app's confirm with [`COPY_CONFIRM`]). Replace token makes a new one
//!   and ends every open session.
//! - **Off and quit** stop the listener (the port is free once answered).
//! - **Activity** keeps the last [`MAX_ACTIVITY`] calls in memory only.
//!
//! The transport logs "AI connection on/off" and refusals by class itself;
//! nothing here logs. The tools are `mcp_tools.rs`'s read-only `CoreMcp`
//! (its scan test keeps commands out of that file, so the control is here).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use aemu_mcp::{Activity, McpServer, McpToken};
use aemu_platform::KeyStore;
use tokio::sync::mpsc;

use crate::settings::{MCP_PORT_RANGE, mcp_port_problem};
use crate::state::{Core, SharedCore};
use crate::{Event, SecretText};

/// The key store account of the AI connection's token.
pub const MCP_TOKEN_ACCOUNT: &str = "mcp-token";
/// What "Copy connection details" asks the user to understand first.
pub const COPY_CONFIRM: &str = "Anyone with this token can read your devices, apps, traffic and code through the AI connection while it is on";
/// The note shown once the details are on the clipboard (never the token).
pub const DETAILS_COPIED: &str = "The AI connection's address and token are on the clipboard. Paste them into your assistant's settings.";
/// What the app says after Replace token (the old token no longer works).
pub const TOKEN_REPLACED: &str =
    "A new token is in use and open sessions ended. Copy the connection details again.";
/// Why the port can't change now.
pub const PORT_WHILE_ON: &str = "Turn the AI connection off to change its port.";
/// The most activity entries kept (D20.8).
pub const MAX_ACTIVITY: usize = 200;
/// Activity entries waiting between the transport and the list.
const ACTIVITY_QUEUE: usize = 256;

/// A Settings › AI connection command (`Command::Mcp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCommand {
    /// Listen on `127.0.0.1:<port>` (the port picked first when there is
    /// none yet).
    On,
    /// Stop listening: sessions end, calls in flight get an error.
    Off,
    /// Keep another port (only while off; at least `MIN_MCP_PORT`).
    SetPort(u16),
    /// Put the URL and the `Authorization` line on the clipboard
    /// (`Event::CopySecret`). The app sends it only after its confirm.
    CopyDetails,
    /// A new token, kept at once; every open session ends.
    ReplaceToken,
}

/// The connection's state for this run (never saved).
pub(crate) struct McpConn {
    /// The running listener; the lock is also the turn (one change at a
    /// time).
    server: tokio::sync::Mutex<Option<McpServer>>,
    /// The last [`MAX_ACTIVITY`] calls, oldest first (memory only).
    activity: Arc<Mutex<VecDeque<Activity>>>,
    /// Quit has begun: the connection never turns on again.
    quitting: AtomicBool,
    /// Commands, handled one after the other in arrival order.
    tx: mpsc::UnboundedSender<McpCommand>,
    rx: Mutex<Option<mpsc::UnboundedReceiver<McpCommand>>>,
}

impl Default for McpConn {
    fn default() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        McpConn {
            server: tokio::sync::Mutex::new(None),
            activity: Arc::default(),
            quitting: AtomicBool::new(false),
            tx,
            rx: Mutex::new(Some(rx)),
        }
    }
}

/// Queues `cmd` (the worker starts with the first one).
pub(crate) fn handle(core: &SharedCore, cmd: McpCommand) {
    let rx = core.mcp.rx.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut rx) = rx {
        let weak = Arc::downgrade(core);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let Some(core) = weak.upgrade() else { return };
                apply(&core, cmd).await;
            }
        });
    }
    // The worker lives as long as the runtime.
    let _ = core.mcp.tx.send(cmd);
}

/// The state the app starts with: off, and the kept port (0: none yet).
pub(crate) fn emit_initial(core: &SharedCore) {
    core.emit(Event::McpState {
        on: false,
        port: core.settings().mcp.port.unwrap_or(0),
        error: None,
    });
}

/// Does one command and answers it.
pub(crate) async fn apply(core: &SharedCore, cmd: McpCommand) {
    let mut server = core.mcp.server.lock().await;
    let error = match cmd {
        McpCommand::On => turn_on(core, &mut server).await.err(),
        McpCommand::Off => {
            if let Some(s) = server.take() {
                s.stop().await;
            }
            None
        }
        McpCommand::SetPort(port) => set_port(core, server.is_some(), port).await.err(),
        McpCommand::CopyDetails => copy_details(core).await.err(),
        McpCommand::ReplaceToken => {
            // Its own answer, so the app ties what it says to the replace.
            let error = replace_token(core, server.as_ref()).await.err();
            core.emit(Event::McpTokenReplaced { error });
            None
        }
    };
    let port = server
        .as_ref()
        .map(McpServer::port)
        .or(core.settings().mcp.port)
        .unwrap_or(0);
    core.emit(Event::McpState {
        on: server.is_some(),
        port,
        error,
    });
}

/// Quit: the listener stops (waited for) and never starts again.
pub(crate) async fn quit(core: &SharedCore) {
    core.mcp.quitting.store(true, Ordering::SeqCst);
    let mut server = core.mcp.server.lock().await;
    if let Some(s) = server.take() {
        s.stop().await;
    }
}

async fn turn_on(core: &SharedCore, server: &mut Option<McpServer>) -> Result<(), String> {
    if server.is_some() {
        return Ok(());
    }
    if core.mcp.quitting.load(Ordering::SeqCst) {
        return Err("The app is quitting.".into());
    }
    let port = ensure_port(core).await?;
    let token = stored_token(core).await?;
    let (tx, rx) = mpsc::channel(ACTIVITY_QUEUE);
    let handler = Arc::new(crate::mcp_tools::CoreMcp::new(Arc::new(
        crate::mcp_tools::CoreReader::new(Arc::downgrade(core)),
    )));
    let started = McpServer::start(port, token, handler, aemu_platform::app_version(), tx)
        .map_err(|e| e.to_string())?;
    tokio::spawn(pump(Arc::downgrade(core), core.mcp.activity.clone(), rx));
    *server = Some(started);
    Ok(())
}

/// Moves the transport's activity into the kept list and tells the app.
async fn pump(
    core: Weak<Core>,
    activity: Arc<Mutex<VecDeque<Activity>>>,
    mut rx: mpsc::Receiver<Activity>,
) {
    while let Some(entry) = rx.recv().await {
        let list = record(&activity, entry);
        let Some(core) = core.upgrade() else { return };
        core.emit(Event::McpActivity(list));
    }
}

/// Adds `entry`, drops the oldest past [`MAX_ACTIVITY`], and returns the
/// list, oldest first.
fn record(activity: &Mutex<VecDeque<Activity>>, entry: Activity) -> Vec<Activity> {
    let mut list = activity.lock().unwrap_or_else(|e| e.into_inner());
    list.push_back(entry);
    while list.len() > MAX_ACTIVITY {
        list.pop_front();
    }
    list.iter().cloned().collect()
}

/// The kept port, or one picked now from [`MCP_PORT_RANGE`] and saved.
async fn ensure_port(core: &SharedCore) -> Result<u16, String> {
    if let Some(port) = core.settings().mcp.port {
        return Ok(port);
    }
    let _writing = core.settings_write.lock().await;
    if let Some(port) = core.settings().mcp.port {
        return Ok(port);
    }
    let port = random_port()?;
    save_port(core, port).await?;
    Ok(port)
}

fn random_port() -> Result<u16, String> {
    let mut bytes = [0u8; 2];
    aws_lc_rs::rand::fill(&mut bytes).map_err(|_| "Couldn't pick a port.".to_owned())?;
    let span = u32::from(MCP_PORT_RANGE.end() - MCP_PORT_RANGE.start()) + 1;
    let offset = u32::from(u16::from_le_bytes(bytes)) % span;
    u16::try_from(u32::from(*MCP_PORT_RANGE.start()) + offset)
        .map_err(|_| "Couldn't pick a port.".to_owned())
}

/// Saves `port` as the connection's port (the caller holds the settings
/// write lock).
async fn save_port(core: &SharedCore, port: u16) -> Result<(), String> {
    let mut next = core.settings();
    next.mcp.port = Some(port);
    let (path, to_save) = (core.paths.settings_file.clone(), next.clone());
    tokio::task::spawn_blocking(move || to_save.save(&path))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
        .map_err(|e| format!("Couldn't save the AI connection's port: {e}"))?;
    *core.settings.lock().unwrap_or_else(|e| e.into_inner()) = next;
    Ok(())
}

async fn set_port(core: &SharedCore, on: bool, port: u16) -> Result<(), String> {
    if on {
        return Err(PORT_WHILE_ON.into());
    }
    if let Some(problem) = mcp_port_problem(port) {
        return Err(problem);
    }
    let _writing = core.settings_write.lock().await;
    if core.settings().mcp.port == Some(port) {
        return Ok(());
    }
    save_port(core, port).await
}

/// The kept token, or a new one kept now. A damaged entry is replaced.
async fn stored_token(core: &SharedCore) -> Result<McpToken, String> {
    let keys = core.keys.clone();
    tokio::task::spawn_blocking(move || load_or_create(keys.as_ref()))
        .await
        .map_err(|e| e.to_string())?
}

fn load_or_create(keys: &dyn KeyStore) -> Result<McpToken, String> {
    let stored = keys
        .get(MCP_TOKEN_ACCOUNT)
        .map_err(|e| format!("Couldn't read the AI connection's token: {e}"))?;
    if let Some(token) = stored
        .as_ref()
        .and_then(|s| std::str::from_utf8(s.expose()).ok())
        .and_then(McpToken::from_stored)
    {
        return Ok(token);
    }
    new_token(keys)
}

/// A new token, kept in the key store (over any earlier one).
fn new_token(keys: &dyn KeyStore) -> Result<McpToken, String> {
    let token = McpToken::new_random().map_err(|e| e.to_string())?;
    keys.put(MCP_TOKEN_ACCOUNT, token.expose().as_bytes())
        .map_err(|e| format!("Couldn't keep the AI connection's token: {e}"))?;
    Ok(token)
}

async fn copy_details(core: &SharedCore) -> Result<(), String> {
    // The details work before the first On too: the port is picked now.
    let port = ensure_port(core).await?;
    let token = stored_token(core).await?;
    core.emit(Event::CopySecret {
        text: SecretText::new(details_text(port, &token)),
        note: DETAILS_COPIED.to_owned(),
    });
    Ok(())
}

/// What the clipboard gets: the URL, then the header line.
fn details_text(port: u16, token: &McpToken) -> String {
    format!(
        "http://127.0.0.1:{port}/mcp\nAuthorization: Bearer {}",
        token.expose()
    )
}

async fn replace_token(core: &SharedCore, server: Option<&McpServer>) -> Result<(), String> {
    let keys = core.keys.clone();
    let token = tokio::task::spawn_blocking(move || new_token(keys.as_ref()))
        .await
        .map_err(|e| e.to_string())??;
    if let Some(server) = server {
        server.replace_token(token);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
