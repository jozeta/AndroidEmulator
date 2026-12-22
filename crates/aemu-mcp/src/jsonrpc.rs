//! JSON-RPC 2.0 messages as MCP uses them (D20.5): one message per POST,
//! read as hostile input (the nesting is checked before parsing, nothing
//! is indexed), and the methods `initialize`, `ping`, `tools/list` and
//! `tools/call`. IO-free: the HTTP side hands the body in and sends the
//! answer out.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::limits::{MAX_JSON_DEPTH, PROTOCOL_VERSIONS};
use crate::{McpHandler, ToolResult};

pub(crate) const PARSE_ERROR: i64 = -32700;
pub(crate) const INVALID_REQUEST: i64 = -32600;
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const INVALID_PARAMS: i64 = -32602;
pub(crate) const INTERNAL_ERROR: i64 = -32603;
/// A tool call past `CALL_LIMIT`.
pub(crate) const CALL_TIMED_OUT: i64 = -32001;
/// The connection was turned off or the session ended mid-call.
pub(crate) const CALL_CANCELLED: i64 = -32002;
/// An answer over `MAX_RESPONSE`.
pub(crate) const ANSWER_TOO_LARGE: i64 = -32003;
/// `MAX_SESSIONS` are open.
pub(crate) const TOO_MANY_SESSIONS: i64 = -32004;

/// The server's name in `initialize` (D20.5).
pub(crate) const SERVER_NAME: &str = "AndroidEmulator";

/// A JSON-RPC error: its code and a fixed message of ours (never the
/// request's text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpcError {
    pub(crate) code: i64,
    pub(crate) message: String,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: &str) -> RpcError {
        RpcError {
            code,
            message: message.to_owned(),
        }
    }
}

/// One incoming message.
#[derive(Debug, PartialEq)]
pub(crate) enum Message {
    /// A request: answered with a result or an error.
    Request {
        id: Value,
        method: String,
        params: Option<Value>,
    },
    /// A notification: 202, nothing to answer.
    Notification,
    /// A response to something we never ask: 202.
    Response,
}

/// Whether `bytes` nest arrays and objects at most `max` deep. A linear
/// scan that skips strings, so it never recurses on the input.
pub(crate) fn depth_ok(bytes: &[u8], max: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

/// A valid id: a string or an integer (MCP never allows null).
fn valid_id(v: &Value) -> bool {
    v.is_string() || v.is_i64() || v.is_u64()
}

/// Reads one message. On an error, the id to answer with (null when the
/// message's own id can't be used).
pub(crate) fn parse(bytes: &[u8]) -> Result<Message, (Value, RpcError)> {
    if !depth_ok(bytes, MAX_JSON_DEPTH) {
        return Err((
            Value::Null,
            RpcError::new(PARSE_ERROR, "The message is nested too deeply."),
        ));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        (
            Value::Null,
            RpcError::new(PARSE_ERROR, "The message isn't valid JSON."),
        )
    })?;
    let invalid = |id: Value, msg: &str| (id, RpcError::new(INVALID_REQUEST, msg));
    let Value::Object(mut obj) = value else {
        return Err(invalid(
            Value::Null,
            "Send one JSON-RPC object per request.",
        ));
    };
    let id = obj.remove("id");
    let answer_id = id.clone().filter(valid_id).unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid(answer_id, "The message isn't JSON-RPC 2.0."));
    }
    match obj.remove("method") {
        Some(Value::String(method)) => {
            let params = obj.remove("params");
            if params.as_ref().is_some_and(|p| !p.is_object()) {
                return Err(invalid(answer_id, "Params must be an object."));
            }
            match id {
                None => Ok(Message::Notification),
                Some(id) if valid_id(&id) => Ok(Message::Request { id, method, params }),
                Some(_) => Err(invalid(
                    Value::Null,
                    "The id must be a string or an integer.",
                )),
            }
        }
        Some(_) => Err(invalid(answer_id, "The method must be a string.")),
        None => {
            let has_outcome = obj.contains_key("result") || obj.contains_key("error");
            if has_outcome && id.as_ref().is_some_and(valid_id) {
                Ok(Message::Response)
            } else {
                Err(invalid(
                    answer_id,
                    "The message is neither a request nor a response.",
                ))
            }
        }
    }
}

/// A success answer.
pub(crate) fn success(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// An error answer.
pub(crate) fn failure(id: &Value, err: &RpcError) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": err.code, "message": err.message}})
}

/// The version to speak: the client's when we support it, else our
/// newest (the client then decides whether to go on).
pub(crate) fn negotiate(params: Option<&Value>) -> &'static str {
    let asked = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|v| Some(*v) == asked)
        .unwrap_or(PROTOCOL_VERSIONS[0])
}

/// The `initialize` result: our name and version, and `tools` only.
pub(crate) fn initialize_result(protocol: &str, app_version: &str) -> Value {
    json!({
        "protocolVersion": protocol,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": SERVER_NAME, "version": app_version},
    })
}

/// The `tools/list` result.
pub(crate) fn tools_list(handler: &dyn McpHandler) -> Value {
    let tools: Vec<Value> = handler
        .tools()
        .into_iter()
        .map(|t| json!({"name": t.name, "description": t.description, "inputSchema": t.input_schema}))
        .collect();
    json!({ "tools": tools })
}

/// A tool's result as MCP's `CallToolResult`.
fn call_result(r: ToolResult) -> Value {
    let mut out = Map::new();
    out.insert("content".into(), json!([{"type": "text", "text": r.text}]));
    // MCP's structuredContent is an object: anything else is wrapped.
    match r.structured {
        Some(s @ Value::Object(_)) => {
            out.insert("structuredContent".into(), s);
        }
        Some(other) => {
            out.insert("structuredContent".into(), json!({ "value": other }));
        }
        None => {}
    }
    if r.truncated {
        out.insert("truncated".into(), Value::Bool(true));
    }
    out.insert("isError".into(), Value::Bool(r.is_error));
    Value::Object(out)
}

/// Why a call in flight was cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cancel {
    /// The connection was turned off.
    Stopped,
    /// The session ended (DELETE, idle, a new token).
    SessionEnded,
}

/// How a `tools/call` went: the tool's name when it is one of ours, and
/// the result or the error.
#[derive(Debug)]
pub(crate) struct CallOutcome {
    pub(crate) tool: Option<String>,
    pub(crate) answer: Result<Value, RpcError>,
}

/// Aborts the spawned call when the answer is no longer wanted.
struct AbortOnDrop(tokio::task::JoinHandle<ToolResult>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs `tools/call`: the tool named in `params` (one of the handler's),
/// on its own task, ended at `limit` or when `cancel` resolves.
pub(crate) async fn call_tool(
    handler: &Arc<dyn McpHandler>,
    params: Option<&Value>,
    limit: Duration,
    cancel: impl Future<Output = Cancel>,
) -> CallOutcome {
    let bad = |msg: &str| CallOutcome {
        tool: None,
        answer: Err(RpcError::new(INVALID_PARAMS, msg)),
    };
    let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
        return bad("tools/call needs a tool name.");
    };
    let args = match params.and_then(|p| p.get("arguments")) {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(a @ Value::Object(_)) => a.clone(),
        Some(_) => return bad("The arguments must be an object."),
    };
    let Some(def) = handler.tools().into_iter().find(|t| t.name == name) else {
        return bad("Unknown tool.");
    };
    let tool = Some(def.name.to_owned());
    let mut task = AbortOnDrop(tokio::spawn(handler.call(def.name, args)));
    let answer = tokio::select! {
        biased;
        why = cancel => Err(match why {
            Cancel::Stopped => RpcError::new(CALL_CANCELLED, "The AI connection was turned off."),
            Cancel::SessionEnded => RpcError::new(CALL_CANCELLED, "The session ended."),
        }),
        done = tokio::time::timeout(limit, &mut task.0) => match done {
            Ok(Ok(result)) => Ok(call_result(result)),
            Ok(Err(_)) => Err(RpcError::new(INTERNAL_ERROR, "The tool failed.")),
            Err(_) => Err(RpcError::new(
                CALL_TIMED_OUT,
                &format!("The tool call took longer than {} s.", limit.as_secs()),
            )),
        },
    };
    CallOutcome { tool, answer }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::CALL_LIMIT;
    use crate::{BoxFuture, ToolDef};
    use tokio::time::Instant;

    #[test]
    fn structured_content_is_always_an_object() {
        let r = |s: Value| ToolResult {
            structured: Some(s),
            text: String::new(),
            truncated: false,
            is_error: false,
        };
        let out = call_result(r(json!([1, 2])));
        assert_eq!(out["structuredContent"], json!({"value": [1, 2]}));
        let out = call_result(r(json!("text")));
        assert_eq!(out["structuredContent"], json!({"value": "text"}));
        let out = call_result(r(json!({"a": 1})));
        assert_eq!(out["structuredContent"], json!({"a": 1}));
    }

    struct Tools;

    impl McpHandler for Tools {
        fn tools(&self) -> Vec<ToolDef> {
            ["slow", "fast", "boom"]
                .into_iter()
                .map(|name| ToolDef {
                    name,
                    description: String::new(),
                    input_schema: json!({"type": "object"}),
                })
                .collect()
        }

        fn call(&self, name: &str, args: Value) -> BoxFuture<'static, ToolResult> {
            let name = name.to_owned();
            Box::pin(async move {
                match name.as_str() {
                    "slow" => tokio::time::sleep(Duration::from_secs(60)).await,
                    "boom" => panic!("tool failed"),
                    _ => {}
                }
                ToolResult {
                    text: args.to_string(),
                    structured: None,
                    truncated: true,
                    is_error: false,
                }
            })
        }
    }

    fn handler() -> Arc<dyn McpHandler> {
        Arc::new(Tools)
    }

    fn never() -> impl Future<Output = Cancel> {
        std::future::pending()
    }

    #[tokio::test(start_paused = true)]
    async fn tool_call_times_out_at_10_s() {
        let start = Instant::now();
        let p = json!({"name": "slow"});
        let out = call_tool(&handler(), Some(&p), CALL_LIMIT, never()).await;
        assert_eq!(start.elapsed(), CALL_LIMIT);
        assert_eq!(out.tool.as_deref(), Some("slow"));
        let err = out.answer.unwrap_err();
        assert_eq!(err.code, CALL_TIMED_OUT);
        assert!(err.message.contains("10 s"), "{}", err.message);
        // A quick tool answers.
        let p = json!({"name": "fast", "arguments": {"a": 1}});
        let out = call_tool(&handler(), Some(&p), CALL_LIMIT, never()).await;
        let v = out.answer.unwrap();
        assert_eq!(v["content"][0]["text"], r#"{"a":1}"#);
        assert_eq!(v["truncated"], true);
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_wins_and_names_why() {
        let p = json!({"name": "slow"});
        for (why, text) in [
            (Cancel::Stopped, "turned off"),
            (Cancel::SessionEnded, "session ended"),
        ] {
            let cancel = async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                why
            };
            let err = call_tool(&handler(), Some(&p), CALL_LIMIT, cancel)
                .await
                .answer
                .unwrap_err();
            assert_eq!(err.code, CALL_CANCELLED);
            assert!(err.message.contains(text));
        }
    }

    #[tokio::test]
    async fn bad_params_and_a_panicking_tool_are_errors() {
        for p in [
            json!({}),
            json!({"name": 1}),
            json!({"name": "fast", "arguments": [1]}),
            json!({"name": "unknown"}),
        ] {
            let out = call_tool(&handler(), Some(&p), CALL_LIMIT, never()).await;
            assert_eq!(out.tool, None);
            assert_eq!(out.answer.unwrap_err().code, INVALID_PARAMS);
        }
        assert!(
            call_tool(&handler(), None, CALL_LIMIT, never())
                .await
                .answer
                .is_err()
        );
        let p = json!({"name": "boom"});
        let out = call_tool(&handler(), Some(&p), CALL_LIMIT, never()).await;
        assert_eq!(out.answer.unwrap_err().code, INTERNAL_ERROR);
    }

    #[test]
    fn parse_kinds() {
        let req = parse(br#"{"jsonrpc":"2.0","id":"x","method":"ping"}"#).unwrap();
        assert_eq!(
            req,
            Message::Request {
                id: json!("x"),
                method: "ping".into(),
                params: None
            }
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap(),
            Message::Notification
        );
        assert_eq!(
            parse(br#"{"jsonrpc":"2.0","id":3,"result":{}}"#).unwrap(),
            Message::Response
        );
        for (bad, code) in [
            (&b"nope"[..], PARSE_ERROR),
            (b"[1]", INVALID_REQUEST),
            (br#"{"id":1,"method":"ping"}"#, INVALID_REQUEST),
            (
                br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
                INVALID_REQUEST,
            ),
            (
                br#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
                INVALID_REQUEST,
            ),
            (br#"{"jsonrpc":"2.0","id":1,"method":7}"#, INVALID_REQUEST),
            (
                br#"{"jsonrpc":"2.0","id":1,"method":"m","params":3}"#,
                INVALID_REQUEST,
            ),
            (br#"{"jsonrpc":"2.0","id":1}"#, INVALID_REQUEST),
        ] {
            assert_eq!(
                parse(bad).unwrap_err().1.code,
                code,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // The answer keeps a usable id.
        let (id, _) = parse(br#"{"jsonrpc":"2.0","id":4,"method":"m","params":3}"#).unwrap_err();
        assert_eq!(id, json!(4));
    }

    #[test]
    fn depth_is_checked_outside_strings() {
        assert!(depth_ok(
            br#"{"a":"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["}"#,
            2
        ));
        assert!(depth_ok(br#"{"a":[1]}"#, 2));
        assert!(!depth_ok(br#"{"a":[[1]]}"#, 2));
        assert!(depth_ok(br#"{"a":"\"[[[["}"#, 1));
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn negotiation_echoes_ours_or_gives_the_newest() {
        assert_eq!(
            negotiate(Some(&json!({"protocolVersion": "2025-06-18"}))),
            "2025-06-18"
        );
        assert_eq!(
            negotiate(Some(&json!({"protocolVersion": "1999"}))),
            "2025-11-25"
        );
        assert_eq!(
            negotiate(Some(&json!({"protocolVersion": 5}))),
            "2025-11-25"
        );
        assert_eq!(negotiate(None), "2025-11-25");
        let v = initialize_result("2025-06-18", "1.5.0");
        assert_eq!(v["serverInfo"]["name"], "AndroidEmulator");
        assert_eq!(v["capabilities"], json!({"tools": {}}));
    }

    /// A seeded generator.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % (n.max(1) as u64)).unwrap_or(0)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn jsonrpc_mutations_never_panic() {
        let seeds: [&[u8]; 5] = [
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
            br#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"fast","arguments":{"x":[1,2,{"y":null}],"s":"\u00e9\\\""}}}"#,
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            br#"{"jsonrpc":"2.0","id":9,"result":{"content":[]}}"#,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        ];
        let alphabet = b"{}[]\":,\\0123456789.-eEtrufalsn \x00\xff\xc3\xa9";
        let mut rng = Rng(0x5EED_0038);
        let h = handler();
        for round in 0..20_000 {
            let seed = seeds[round % seeds.len()];
            let mut m = seed.to_vec();
            for _ in 0..=rng.below(6) {
                let at = rng.below(m.len() + 1);
                match rng.below(4) {
                    0 => m.truncate(at),
                    1 => {
                        if let Some(b) = m.get_mut(at) {
                            *b = alphabet[rng.below(alphabet.len())];
                        }
                    }
                    2 => m.insert(at.min(m.len()), alphabet[rng.below(alphabet.len())]),
                    _ => {
                        let n = rng.below(m.len().saturating_sub(at) + 1);
                        m.drain(at.min(m.len())..(at + n).min(m.len()));
                    }
                }
            }
            match parse(&m) {
                Ok(Message::Request { id, method, params }) => {
                    let _ = success(&id, json!({}));
                    let _ = negotiate(params.as_ref());
                    if method == "tools/call" {
                        let _ = call_tool(&h, params.as_ref(), CALL_LIMIT, never()).await;
                    }
                }
                Ok(_) => {}
                Err((id, e)) => {
                    let v = failure(&id, &e);
                    assert!(v["error"]["code"].as_i64().is_some_and(|c| c < 0));
                }
            }
        }
        // Truncations of every seed at every length.
        for seed in seeds {
            for n in 0..seed.len() {
                let _ = parse(seed.get(..n).unwrap_or_default());
            }
        }
    }
}
