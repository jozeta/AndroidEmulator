//! The transport against a running server on an ephemeral loopback port,
//! through a hand-written HTTP/1.1 client (so malformed and oversized
//! requests can be sent as they are).

use std::sync::Arc;
use std::time::Duration;

use aemu_mcp::{
    Activity, BoxFuture, MAX_BODY, MAX_HEADERS, MAX_IN_FLIGHT, MAX_RESPONSE, MAX_SESSIONS,
    McpError, McpHandler, McpServer, McpToken, PROTOCOL_VERSIONS, ToolDef, ToolResult,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
const TOOLS_LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
const VERSION: &str = "9.8.7";

/// A handler with an echo, a tool that waits on a gate, a slow one and
/// one whose answer is too big.
struct TestTools {
    gate: Arc<Semaphore>,
}

impl McpHandler for TestTools {
    fn tools(&self) -> Vec<ToolDef> {
        ["echo", "wait", "big"]
            .into_iter()
            .map(|name| ToolDef {
                name,
                description: format!("{name} tool"),
                input_schema: json!({"type": "object"}),
            })
            .collect()
    }

    fn call(&self, name: &str, args: Value) -> BoxFuture<'static, ToolResult> {
        let name = name.to_owned();
        let gate = self.gate.clone();
        Box::pin(async move {
            match name.as_str() {
                "wait" => {
                    let _permit = gate.acquire().await;
                    text("released")
                }
                "big" => text(&"x".repeat(MAX_RESPONSE + 1)),
                _ => ToolResult {
                    text: args.to_string(),
                    structured: Some(json!({ "args": args })),
                    truncated: false,
                    is_error: false,
                },
            }
        })
    }
}

fn text(t: &str) -> ToolResult {
    ToolResult {
        text: t.to_owned(),
        structured: None,
        truncated: false,
        is_error: false,
    }
}

enum Opt {
    Default,
    Off,
    Set(String),
}

struct Req {
    method: &'static str,
    path: String,
    auth: Opt,
    host: Opt,
    session: Opt,
    version: Opt,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn no_auth(mut self) -> Req {
        self.auth = Opt::Off;
        self
    }
    fn bearer(mut self, t: &str) -> Req {
        self.auth = Opt::Set(t.to_owned());
        self
    }
    fn header(mut self, k: &str, v: &str) -> Req {
        self.headers.push((k.to_owned(), v.to_owned()));
        self
    }
    fn host(mut self, h: &str) -> Req {
        self.host = Opt::Set(h.to_owned());
        self
    }
    fn no_session(mut self) -> Req {
        self.session = Opt::Off;
        self
    }
    fn session(mut self, s: &str) -> Req {
        self.session = Opt::Set(s.to_owned());
        self
    }
    fn version(mut self, v: &str) -> Req {
        self.version = Opt::Set(v.to_owned());
        self
    }
}

fn req(method: &'static str, body: &[u8]) -> Req {
    Req {
        method,
        path: "/mcp".into(),
        auth: Opt::Default,
        host: Opt::Default,
        session: Opt::Default,
        version: Opt::Default,
        headers: vec![],
        body: body.to_vec(),
    }
}

fn post(body: &str) -> Req {
    req("POST", body.as_bytes())
}

fn post_body(body: &str) -> Req {
    post(body)
}

fn get() -> Req {
    req("GET", b"")
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn status(&self) -> u16 {
        self.status
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    fn assert_no_cors(&self) {
        for (k, _) in &self.headers {
            assert!(
                !k.to_ascii_lowercase().starts_with("access-control-"),
                "CORS header {k}"
            );
        }
    }
}

struct TestServer {
    server: Option<McpServer>,
    port: u16,
    token: String,
    session: String,
    gate: Arc<Semaphore>,
    activity: mpsc::Receiver<Activity>,
}

async fn server() -> TestServer {
    let token = McpToken::new_random().unwrap();
    let token_text = token.expose().to_owned();
    let gate = Arc::new(Semaphore::new(0));
    let (tx, rx) = mpsc::channel(1024);
    let server = McpServer::start(
        0,
        token,
        Arc::new(TestTools { gate: gate.clone() }),
        VERSION,
        tx,
    )
    .unwrap();
    let port = server.port();
    let mut s = TestServer {
        server: Some(server),
        port,
        token: token_text,
        session: String::new(),
        gate,
        activity: rx,
    };
    s.session = s.initialize().await;
    s
}

impl TestServer {
    async fn initialize(&self) -> String {
        let r = self.send(post(INIT).no_session()).await;
        assert_eq!(r.status(), 200, "{}", String::from_utf8_lossy(&r.body));
        r.header("mcp-session-id").unwrap().to_owned()
    }

    async fn send(&self, r: Req) -> Resp {
        send_to(self.port, &self.token, &self.session, r).await
    }

    async fn rpc(&self, method: &str) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 7, "method": method}).to_string();
        let r = self.send(post(&body)).await;
        assert_eq!(r.status(), 200);
        r.json()
    }

    async fn call(&self, session: &str, tool: &str) -> Resp {
        let body = json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": tool, "arguments": {"a": 1}}})
        .to_string();
        self.send(post(&body).session(session)).await
    }
}

async fn send_to(port: u16, token: &str, session: &str, r: Req) -> Resp {
    let mut head = format!("{} {} HTTP/1.1\r\n", r.method, r.path);
    match r.host {
        Opt::Default => head.push_str(&format!("Host: 127.0.0.1:{port}\r\n")),
        Opt::Off => {}
        Opt::Set(h) => head.push_str(&format!("Host: {h}\r\n")),
    }
    match r.auth {
        Opt::Default => head.push_str(&format!("Authorization: Bearer {token}\r\n")),
        Opt::Off => {}
        Opt::Set(t) => head.push_str(&format!("Authorization: Bearer {t}\r\n")),
    }
    match r.session {
        Opt::Default if !session.is_empty() => {
            head.push_str(&format!("MCP-Session-Id: {session}\r\n"))
        }
        Opt::Default | Opt::Off => {}
        Opt::Set(s) => head.push_str(&format!("MCP-Session-Id: {s}\r\n")),
    }
    match r.version {
        Opt::Default => head.push_str("MCP-Protocol-Version: 2025-11-25\r\n"),
        Opt::Off => {}
        Opt::Set(v) => head.push_str(&format!("MCP-Protocol-Version: {v}\r\n")),
    }
    for (k, v) in &r.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Content-Type: application/json\r\n");
    head.push_str("Accept: application/json, text/event-stream\r\n");
    head.push_str(&format!("Content-Length: {}\r\n", r.body.len()));
    head.push_str("Connection: close\r\n\r\n");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&r.body);
    // The server may answer (and close) before the whole body is sent.
    let _ = stream.write_all(&bytes).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut out)).await;
    parse_response(&out)
}

fn parse_response(raw: &[u8]) -> Resp {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw.get(split + 4..).unwrap_or(&[]).to_vec();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    Resp {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn request_table() {
    let s = server().await;
    for (req, status) in [
        (post(INIT).no_auth(), 401),
        (post(INIT).bearer("wrong"), 401),
        (post(INIT).header("Origin", "http://evil.test"), 403),
        (post(INIT).host("evil.test:1"), 403),
        (get(), 405),
        (post_body(&"x".repeat(MAX_BODY + 1)), 413),
        (post(TOOLS_LIST).no_session(), 400),
        (post(TOOLS_LIST).session("deadbeef"), 404),
        (post(TOOLS_LIST).version("2024-01-01"), 400),
    ] {
        let r = s.send(req).await;
        assert_eq!(r.status(), status);
        r.assert_no_cors();
        if status == 401 {
            assert!(r.body.is_empty(), "401 carries no detail");
        }
    }
    assert_eq!(s.rpc("nope/method").await["error"]["code"], -32601);
}

#[tokio::test]
async fn checks_run_in_order() {
    let s = server().await;
    // A wrong token wins over a bad Origin, Host and session.
    let r = s
        .send(
            post(TOOLS_LIST)
                .bearer("wrong")
                .header("Origin", "http://evil.test")
                .host("evil.test")
                .session("nope"),
        )
        .await;
    assert_eq!(r.status(), 401);
    // Origin before Host.
    let r = s
        .send(post(TOOLS_LIST).header("Origin", "null").host("evil.test"))
        .await;
    assert_eq!(r.status(), 403);
    // localhost is allowed, another port is not.
    let r = s
        .send(post(TOOLS_LIST).host(&format!("localhost:{}", s.port)))
        .await;
    assert_eq!(r.status(), 200);
    let r = s.send(post(TOOLS_LIST).host("127.0.0.1:1")).await;
    assert_eq!(r.status(), 403);
    let r = s.send(post(TOOLS_LIST).no_auth().host("127.0.0.1")).await;
    assert_eq!(r.status(), 401);
    // Another path.
    let mut other = post(TOOLS_LIST);
    other.path = "/other".into();
    assert_eq!(s.send(other).await.status(), 404);
    // A version check comes before the session lookup.
    let r = s
        .send(post(TOOLS_LIST).version("2024-01-01").session("nope"))
        .await;
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn initialize_issues_128_bit_session_id() {
    let s = server().await;
    let r = s.send(post(INIT).no_session()).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.header("content-type"), Some("application/json"));
    let id = r.header("mcp-session-id").unwrap().to_owned();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(id, s.session);
    let v = r.json();
    assert_eq!(v["id"], 1);
    assert_eq!(v["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(v["result"]["serverInfo"]["name"], "AndroidEmulator");
    assert_eq!(v["result"]["serverInfo"]["version"], VERSION);
    assert_eq!(v["result"]["capabilities"], json!({"tools": {}}));
    // The older version is echoed; an unknown one gets our latest.
    for (asked, given) in [
        ("2025-06-18", "2025-06-18"),
        ("2024-11-05", PROTOCOL_VERSIONS[0]),
    ] {
        let body = INIT.replace("2025-11-25", asked);
        let r = s.send(post(&body).no_session()).await;
        assert_eq!(r.json()["result"]["protocolVersion"], given);
        let sid = r.header("mcp-session-id").unwrap().to_owned();
        // Later requests carry the negotiated version.
        let r = s.send(post(TOOLS_LIST).session(&sid).version(given)).await;
        assert_eq!(r.status(), 200);
        // Without the header, the negotiated one is assumed.
        let mut plain = post(TOOLS_LIST).session(&sid);
        plain.version = Opt::Off;
        assert_eq!(s.send(plain).await.status(), 200);
        let _ = s.send(req("DELETE", b"").session(&sid)).await;
    }
    // Initialize inside a session is refused.
    assert_eq!(s.send(post(INIT)).await.status(), 400);
}

#[tokio::test]
async fn ninth_session_refused() {
    let s = server().await;
    let mut ids = vec![s.session.clone()];
    while ids.len() < MAX_SESSIONS {
        ids.push(s.initialize().await);
    }
    let r = s.send(post(INIT).no_session()).await;
    assert_eq!(r.status(), 429);
    // Every session still works; ending one makes room.
    for id in &ids {
        assert_eq!(s.send(post(TOOLS_LIST).session(id)).await.status(), 200);
    }
    let r = s.send(req("DELETE", b"").session(&ids[3])).await;
    assert_eq!(r.status(), 204);
    s.initialize().await;
}

#[tokio::test]
async fn rate_and_concurrency_limits_429() {
    let s = server().await;
    // Concurrency: MAX_IN_FLIGHT calls held, the next request is refused.
    let mut held = Vec::new();
    for _ in 0..MAX_IN_FLIGHT {
        let port = s.port;
        let token = s.token.clone();
        let session = s.session.clone();
        held.push(tokio::spawn(async move {
            let body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "wait"}})
            .to_string();
            send_to(port, &token, &session, post(&body)).await
        }));
    }
    // Wait until all are in the handler.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = s.send(post(TOOLS_LIST)).await;
    assert_eq!(r.status(), 429);
    assert!(r.body.is_empty() || r.json()["error"].is_object());
    s.gate.add_permits(MAX_IN_FLIGHT);
    for h in held {
        let r = h.await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json()["result"]["content"][0]["text"], "released");
    }
    // Rate: a fresh session, a burst of 20 at once.
    let fresh = s.initialize().await;
    let mut burst = Vec::new();
    for _ in 0..20 {
        let port = s.port;
        let token = s.token.clone();
        let session = fresh.clone();
        burst.push(tokio::spawn(async move {
            let body = r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#;
            send_to(port, &token, &session, post(body)).await.status()
        }));
    }
    let mut statuses = Vec::new();
    for b in burst {
        statuses.push(b.await.unwrap());
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    assert!(statuses.contains(&200), "{statuses:?}");
    assert!(statuses.iter().all(|s| *s == 200 || *s == 429));
    assert!(statuses.iter().filter(|s| **s == 200).count() <= 10);
}

#[tokio::test]
async fn replace_token_ends_sessions() {
    let mut s = server().await;
    // A call in flight on the old session.
    let port = s.port;
    let token = s.token.clone();
    let session = s.session.clone();
    let pending = tokio::spawn(async move {
        let body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "wait"}})
        .to_string();
        send_to(port, &token, &session, post(&body)).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let new = McpToken::new_random().unwrap();
    let new_text = new.expose().to_owned();
    s.server.as_ref().unwrap().replace_token(new);
    let r = pending.await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.json()["error"]["code"].is_i64(), "{:?}", r.json());
    // The old token is refused; the new one doesn't revive the session.
    assert_eq!(s.send(post(TOOLS_LIST)).await.status(), 401);
    s.token = new_text;
    assert_eq!(s.send(post(TOOLS_LIST)).await.status(), 404);
    s.session = s.initialize().await;
    assert_eq!(s.send(post(TOOLS_LIST)).await.status(), 200);
}

#[tokio::test]
async fn port_in_use_is_error_naming_port() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let (tx, _rx) = mpsc::channel(4);
    let err = McpServer::start(
        port,
        McpToken::new_random().unwrap(),
        Arc::new(TestTools {
            gate: Arc::new(Semaphore::new(0)),
        }),
        VERSION,
        tx,
    )
    .unwrap_err();
    assert!(
        matches!(err, McpError::PortInUse(p) if p == port),
        "{err:?}"
    );
    assert!(err.to_string().contains(&port.to_string()), "{err}");
}

#[tokio::test]
async fn binds_loopback_only() {
    let s = server().await;
    let addr = s.server.as_ref().unwrap().local_addr();
    assert_eq!(addr.ip(), std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(addr.port(), s.port);
    // No source file names a wildcard address.
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen = 0;
    for entry in std::fs::read_dir(src).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        seen += 1;
        for banned in ["0.0.0.0", "UNSPECIFIED", "::0", "\"::\""] {
            assert!(!text.contains(banned), "{} names {banned}", path.display());
        }
    }
    assert!(seen >= 5);
}

#[tokio::test]
async fn crate_depends_on_none_of_ours() {
    // Plan call 13: the transport can't reach the core, so it can't send a
    // command (no `ToolCommand::Launch`, nothing that changes state).
    let manifest = include_str!("../Cargo.toml");
    let deps = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|d| d.split("[dev-dependencies]").next())
        .unwrap();
    assert!(deps.contains("hyper"));
    assert!(!deps.contains("aemu-"), "{deps}");
    assert!(!deps.contains("path ="), "{deps}");
}

#[tokio::test]
async fn no_cors_headers_ever() {
    let s = server().await;
    let preflight = req("OPTIONS", b"")
        .header("Origin", "http://evil.test")
        .header("Access-Control-Request-Method", "POST");
    let r = s.send(preflight).await;
    assert_eq!(r.status(), 403);
    r.assert_no_cors();
    let r = s.send(req("OPTIONS", b"")).await;
    assert_eq!(r.status(), 405);
    r.assert_no_cors();
    for body in [
        INIT,
        TOOLS_LIST,
        r#"{"jsonrpc":"2.0","method":"ping","id":1}"#,
    ] {
        let r = s.send(post(body)).await;
        r.assert_no_cors();
    }
    let r = s.send(post(INIT).no_session()).await;
    assert_eq!(r.status(), 200);
    r.assert_no_cors();
}

#[tokio::test]
async fn notifications_get_202() {
    let s = server().await;
    for body in [
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        r#"{"jsonrpc":"2.0","id":5,"result":{}}"#,
        r#"{"jsonrpc":"2.0","id":5,"error":{"code":1,"message":"m"}}"#,
    ] {
        let r = s.send(post(body)).await;
        assert_eq!(r.status(), 202, "{body}");
        assert!(r.body.is_empty());
    }
    // Without a session, a notification is refused.
    let r = s
        .send(post(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).no_session())
        .await;
    assert_eq!(r.status(), 400);
}

#[tokio::test]
async fn delete_ends_session_204() {
    let s = server().await;
    let r = s.send(req("DELETE", b"")).await;
    assert_eq!(r.status(), 204);
    assert_eq!(s.send(post(TOOLS_LIST)).await.status(), 404);
    assert_eq!(s.send(req("DELETE", b"")).await.status(), 404);
    assert_eq!(s.send(req("DELETE", b"").no_session()).await.status(), 400);
}

#[tokio::test]
async fn token_debug_redacted() {
    let t = McpToken::new_random().unwrap();
    let shown = format!("{t:?}");
    assert_eq!(shown, "McpToken(redacted)");
    assert_eq!(t.expose().len(), 64);
    assert!(t.expose().bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(t.expose(), McpToken::new_random().unwrap().expose());
    // A stored token reads back; anything else is refused.
    let again = McpToken::from_stored(t.expose()).unwrap();
    assert_eq!(again.expose(), t.expose());
    assert!(McpToken::from_stored("abc").is_none());
    assert!(McpToken::from_stored(&"g".repeat(64)).is_none());
    // Memory-only data shows lengths only.
    let r = ToolResult {
        text: "secret-text".into(),
        structured: Some(json!({"k": "secret-value"})),
        truncated: false,
        is_error: false,
    };
    let d = format!("{r:?}");
    assert!(!d.contains("secret"), "{d}");
    let a = Activity {
        at_ms: 1,
        tool: Some("secret_tool".into()),
        bytes: 10,
        ok: true,
    };
    let d = format!("{a:?}");
    assert!(!d.contains("secret"), "{d}");
    let def = ToolDef {
        name: "n",
        description: "secret description".into(),
        input_schema: json!({"secret": 1}),
    };
    assert!(!format!("{def:?}").contains("secret"));
}

#[tokio::test]
async fn jsonrpc_mutations_never_panic() {
    let s = server().await;
    let seeds = [
        INIT,
        TOOLS_LIST,
        r#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"echo","arguments":{"x":[1,2,{"y":null}]}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    ];
    let mut rng = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for i in 0..120 {
        let seed = seeds[i % seeds.len()].as_bytes();
        let mut body = seed.to_vec();
        for _ in 0..(1 + next() % 4) {
            let at = (next() as usize) % body.len().max(1);
            match next() % 3 {
                0 => {
                    let i = at.min(body.len() - 1);
                    body[i] = next() as u8;
                }
                1 => body.truncate(at),
                _ => body.insert(at, b"{[\"\\\x00\xff}]:,"[(next() % 10) as usize]),
            }
            if body.is_empty() {
                body.push(b'{');
            }
        }
        let r = s.send(req("POST", &body)).await;
        assert!(
            [200, 202, 400, 404, 413, 429].contains(&r.status()),
            "{} for {:?}",
            r.status(),
            String::from_utf8_lossy(&body)
        );
        if i % 10 == 9 {
            // Stay under the rate limit.
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
    }
    // Deep nesting is refused without a crash.
    let deep = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{}{}}}"#,
        "[".repeat(5000),
        "]".repeat(5000)
    );
    let r = s.send(post(&deep)).await;
    assert_eq!(r.status(), 400);
    assert_eq!(r.json()["error"]["code"], -32700);
    // A batch is refused.
    let r = s.send(post(&format!("[{TOOLS_LIST}]"))).await;
    assert_eq!(r.status(), 400);
    // The server still answers.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(s.rpc("ping").await["result"], json!({}));
}

#[tokio::test]
async fn headers_over_16_kib_refused() {
    let s = server().await;
    let r = s
        .send(post(TOOLS_LIST).header("X-Pad", &"a".repeat(MAX_HEADERS + 1)))
        .await;
    assert_eq!(r.status(), 431);
    let r = s
        .send(post(TOOLS_LIST).header("X-Pad", &"a".repeat(MAX_HEADERS - 1024)))
        .await;
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn tools_list_and_call_answer_and_record_activity() {
    let mut s = server().await;
    let v = s.rpc("tools/list").await;
    let names: Vec<_> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["echo", "wait", "big"]);
    assert_eq!(
        v["result"]["tools"][0]["inputSchema"],
        json!({"type": "object"})
    );
    let r = s.call(&s.session, "echo").await;
    let v = r.json();
    assert_eq!(v["result"]["content"][0]["type"], "text");
    assert_eq!(v["result"]["content"][0]["text"], r#"{"a":1}"#);
    assert_eq!(v["result"]["structuredContent"], json!({"args": {"a": 1}}));
    assert_eq!(v["result"]["isError"], false);
    // Unknown tool: an error, recorded with no tool name.
    let r = s.call(&s.session, "nope").await;
    assert_eq!(r.json()["error"]["code"], -32602);
    // An answer over the cap becomes an error.
    let r = s.call(&s.session, "big").await;
    assert!(r.body.len() < MAX_RESPONSE);
    assert!(r.json()["error"]["code"].is_i64());
    let mut seen = Vec::new();
    while let Ok(a) = s.activity.try_recv() {
        seen.push(a);
    }
    let calls: Vec<_> = seen.iter().filter(|a| a.tool.is_some() || !a.ok).collect();
    assert!(
        calls
            .iter()
            .any(|a| a.tool.as_deref() == Some("echo") && a.ok && a.bytes > 0)
    );
    assert!(calls.iter().any(|a| a.tool.is_none() && !a.ok));
    assert!(
        calls
            .iter()
            .any(|a| a.tool.as_deref() == Some("big") && !a.ok)
    );
    assert!(seen.iter().all(|a| a.at_ms > 1_700_000_000_000));
}

#[tokio::test]
async fn stop_answers_in_flight_calls_with_an_error() {
    let mut s = server().await;
    let port = s.port;
    let token = s.token.clone();
    let session = s.session.clone();
    let pending = tokio::spawn(async move {
        let body = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "wait"}})
        .to_string();
        send_to(port, &token, &session, post(&body)).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.server.take().unwrap().stop().await;
    let r = pending.await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("turned off")
    );
    // The port is free again.
    std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
}

/// Sends `head` (and keeps the connection open, as a client that wants
/// keep-alive does); the answer and whether the server closed it.
async fn raw_keep_alive(port: u16, head: &str) -> (Resp, bool) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut out))
        .await
        .is_ok();
    (parse_response(&out), closed)
}

#[tokio::test]
async fn unauthorized_closes_connection() {
    let s = server().await;
    let port = s.port;
    // No token: 401, and the connection is closed (a tokenless process
    // can't hold a connection slot).
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{{}}"
    );
    let (r, closed) = raw_keep_alive(port, &head).await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.header("connection"), Some("close"));
    assert!(closed, "the server closed the connection");
    // A refused Origin (403) closes too.
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nOrigin: http://evil.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\n{{}}",
        s.token
    );
    let (r, closed) = raw_keep_alive(port, &head).await;
    assert_eq!(r.status(), 403);
    assert!(closed);
}

#[tokio::test]
async fn wrong_content_type_is_415() {
    let s = server().await;
    let r = s
        .send(post(TOOLS_LIST).header("Content-Type", "text/plain"))
        .await;
    assert_eq!(r.status(), 415);
}

#[tokio::test]
async fn a_body_that_never_comes_is_408() {
    let s = server().await;
    let port = s.port;
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {}\r\nMCP-Session-Id: {}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{",
        s.token, s.session
    );
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut out = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut out))
        .await
        .expect("answered within the body limit")
        .unwrap();
    assert_eq!(parse_response(&out[..n]).status(), 408);
}

#[tokio::test]
async fn idle_unauthenticated_connections_never_lock_out_the_client() {
    let s = server().await;
    // Every connection slot held by connections that never sent a token.
    let mut idle = Vec::new();
    for _ in 0..40 {
        idle.push(TcpStream::connect(("127.0.0.1", s.port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The client with the token still gets through.
    let start = std::time::Instant::now();
    assert_eq!(s.rpc("ping").await["result"], json!({}));
    assert!(start.elapsed() < Duration::from_secs(3));
    drop(idle);
}
