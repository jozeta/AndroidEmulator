//! The AI connection's transport (F20, D20.2 to D20.5): MCP's streamable
//! HTTP on `127.0.0.1` only, one path (`/mcp`), JSON answers only (never
//! SSE), always behind a bearer token.
//!
//! UI-free and without app state: it depends on none of our crates, so it
//! can't send a command; the tools come from an [`McpHandler`] (the core's
//! read-only tools). Every request is hostile: the token, `Origin` and
//! `Host` are checked before anything else, then the method, the protocol
//! version, the session, the rate and in-flight caps, and only then is the
//! body read, capped at [`MAX_BODY`] (D20.4's order). Nothing here panics
//! on input or indexes unchecked.
//!
//! Secrets: the token is an [`McpToken`] (zeroized on drop, `Debug`
//! redacted, reachable only through `expose`); session ids and header
//! values are never logged. The log gets the connection's on and off and
//! refusals by class only (401, 403, 429; at most one line a second per
//! class). Activity ([`Activity`]) goes to the caller's channel, in memory
//! only.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod http;
mod jsonrpc;
mod limits;
mod session;

use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

pub use limits::{
    CALL_LIMIT, MAX_BODY, MAX_HEADERS, MAX_IN_FLIGHT, MAX_RESPONSE, MAX_SESSIONS,
    PROTOCOL_VERSIONS, RATE_PER_SECOND, SESSION_IDLE,
};

/// A boxed, sendable future (a tool call's answer).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The token's length in hex characters (32 random bytes).
const TOKEN_HEX_LEN: usize = 64;

/// The AI connection's bearer token: 32 random bytes as hex, wiped on
/// drop. `Debug` prints `McpToken(redacted)`; there is no `Display`.
pub struct McpToken(Zeroizing<String>);

impl McpToken {
    /// A new token from `aws_lc_rs::rand` (the OS CSPRNG).
    pub fn new_random() -> Result<McpToken, McpError> {
        let mut bytes = Zeroizing::new([0u8; TOKEN_HEX_LEN / 2]);
        aws_lc_rs::rand::fill(bytes.as_mut()).map_err(|_| McpError::Random)?;
        Ok(McpToken(Zeroizing::new(hex::encode(bytes.as_ref()))))
    }

    /// A token read back from its owner-only file: exactly 64 hex
    /// characters, else `None`.
    pub fn from_stored(text: &str) -> Option<McpToken> {
        (text.len() == TOKEN_HEX_LEN && text.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| McpToken(Zeroizing::new(text.to_owned())))
    }

    /// The token itself: for storing it and for the explicit "Copy
    /// connection details" after its confirm. Never log or show it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for McpToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("McpToken(redacted)")
    }
}

/// One tool as `tools/list` shows it.
pub struct ToolDef {
    pub name: &'static str,
    pub description: String,
    pub input_schema: serde_json::Value,
}

impl fmt::Debug for ToolDef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolDef")
            .field("name", &self.name)
            .field("description_len", &self.description.len())
            .finish_non_exhaustive()
    }
}

/// A tool's answer: the text (`content`), the list form
/// (`structuredContent`, an object), whether it was cut to fit
/// [`MAX_RESPONSE`], and whether it is an error the assistant should see.
pub struct ToolResult {
    pub text: String,
    pub structured: Option<serde_json::Value>,
    pub truncated: bool,
    pub is_error: bool,
}

impl fmt::Debug for ToolResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolResult")
            .field("text_len", &self.text.len())
            .field("structured", &self.structured.is_some())
            .field("truncated", &self.truncated)
            .field("is_error", &self.is_error)
            .finish()
    }
}

/// The read-only tools behind the transport (the core's `mcp_tools`).
pub trait McpHandler: Send + Sync + 'static {
    /// The tools, as `tools/list` shows them; `tools/call` accepts only
    /// these names.
    fn tools(&self) -> Vec<ToolDef>;
    /// Answers one call. The transport ends it at [`CALL_LIMIT`], when the
    /// session ends and when the connection is turned off.
    fn call(&self, name: &str, args: serde_json::Value) -> BoxFuture<'static, ToolResult>;
}

/// One answered request, for the AI connection section (D20.8): when, the
/// tool (`None` for other methods and unknown tools), the answer's size and
/// whether it went well. Memory only: `Debug` shows lengths.
#[derive(Clone)]
pub struct Activity {
    pub at_ms: i64,
    pub tool: Option<String>,
    pub bytes: usize,
    pub ok: bool,
}

impl fmt::Debug for Activity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Activity")
            .field("at_ms", &self.at_ms)
            .field("tool_len", &self.tool.as_ref().map(String::len))
            .field("bytes", &self.bytes)
            .field("ok", &self.ok)
            .finish()
    }
}

/// Why the connection couldn't be turned on.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    /// Never a fallback to another port (D20.2).
    #[error("Port {0} is in use. Choose another port for the AI connection.")]
    PortInUse(u16),
    #[error("Couldn't listen on 127.0.0.1:{port}: {reason}.")]
    Bind { port: u16, reason: String },
    #[error("The AI connection needs the app's async runtime.")]
    NoRuntime,
    #[error("Couldn't make a random token.")]
    Random,
}

/// The running connection. Dropping it turns it off too (without waiting).
pub struct McpServer {
    addr: SocketAddr,
    shared: Arc<http::Shared>,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl fmt::Debug for McpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("port", &self.addr.port())
            .finish_non_exhaustive()
    }
}

impl McpServer {
    /// Listens on `127.0.0.1:<port>` (port 0 picks a free one, for tests)
    /// on its own task, apart from the command loop. Must be called inside
    /// a tokio runtime. A port in use is [`McpError::PortInUse`].
    pub fn start(
        port: u16,
        token: McpToken,
        handler: Arc<dyn McpHandler>,
        app_version: &str,
        activity: mpsc::Sender<Activity>,
    ) -> Result<McpServer, McpError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| McpError::NoRuntime)?;
        let bind_err = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::AddrInUse => McpError::PortInUse(port),
            kind => McpError::Bind {
                port,
                reason: kind.to_string(),
            },
        };
        let std_listener =
            std::net::TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
                .map_err(bind_err)?;
        std_listener.set_nonblocking(true).map_err(bind_err)?;
        let addr = std_listener.local_addr().map_err(bind_err)?;
        let listener = {
            let _entered = runtime.enter();
            tokio::net::TcpListener::from_std(std_listener).map_err(bind_err)?
        };
        let (stop, stop_rx) = watch::channel(false);
        let shared = Arc::new(http::Shared::new(
            addr.port(),
            token,
            handler,
            app_version,
            activity,
            stop_rx.clone(),
        ));
        let task = runtime.spawn(http::serve(listener, shared.clone(), stop_rx));
        tracing::info!(port = addr.port(), "AI connection on");
        Ok(McpServer {
            addr,
            shared,
            stop,
            task: Some(task),
        })
    }

    /// The port listened on.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The address listened on (always `127.0.0.1`).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Uses `token` from now on and ends every session; their calls in
    /// flight are answered with an error.
    pub fn replace_token(&self, token: McpToken) {
        self.shared.replace_token(token);
    }

    /// Turns the connection off: calls in flight are answered with an
    /// error, sessions end, and the port is free when this returns.
    pub async fn stop(mut self) {
        self.stop.send_replace(true);
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(limits::STOP_GRACE * 2, task).await;
        }
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        self.stop.send_replace(true);
    }
}
