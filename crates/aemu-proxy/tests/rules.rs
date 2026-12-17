//! Match & Replace rules in the live proxy path, all on 127.0.0.1: a reqwest
//! client sends through a listener to local test servers while the engine
//! carries a rule set (Decision 1: rules, then the breakpoint, then on).

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use aemu_proxy::{
    BODY_RULES_SKIPPED_LARGE, BODY_RULES_SKIPPED_SLOW_UNSIZED, BODY_RULES_SKIPPED_STREAMING,
    BodyForm, DEFAULT_AUTO_FORWARD, FlowDetail, FlowState, HeldBody, InterceptConfig, MatchMode,
    RULES_TIMED_OUT, Rule, RuleSet, RuleSide, RuleTarget, Side, Verdict,
};
use support::{DEVICE, Rig, eventually, rig};

fn rule(
    name: &str,
    side: RuleSide,
    target: RuleTarget,
    mode: MatchMode,
    find: &str,
    replace: &str,
) -> Rule {
    Rule {
        name: name.into(),
        enabled: true,
        side,
        target,
        mode,
        find: find.into(),
        replace: replace.into(),
        scope: String::new(),
    }
}

fn set_rules(rig: &Rig, rules: &[Rule]) {
    let set = RuleSet::compile(rules, Arc::new(|_, _| true)).expect("rules compile");
    rig.engine.set_rules(Some(Arc::new(set)));
}

fn header<'a>(d: &'a [aemu_proxy::Header], name: &str) -> Option<&'a [u8]> {
    d.iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_slice())
}

fn stored_body(rig: &Rig, flow: &FlowDetail, side: Side) -> Vec<u8> {
    rig.store.sync();
    rig.store
        .body(flow.summary.id, side, BodyForm::Raw, 0, 4 << 20)
        .unwrap()
}

fn http(server: &support::Server, path: &str) -> String {
    format!("http://127.0.0.1:{}{path}", server.port)
}

#[tokio::test]
async fn request_header_rule_reaches_the_server() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Set the User-Agent",
            RuleSide::Request,
            RuleTarget::HeaderLine,
            MatchMode::Regex,
            "(?i)^user-agent:.*$",
            "User-Agent: rules-test",
        )],
    );
    let server = support::http_server().await;
    let text = rig
        .client()
        .get(http(&server, "/echo-all/ua"))
        .header("user-agent", "device-app/1.0")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("user-agent: rules-test\n"), "{text}");
    assert!(!text.contains("device-app"), "{text}");
    // The destination's Host, once.
    let host = format!("host: 127.0.0.1:{}\n", server.port);
    assert_eq!(text.matches(&host).count(), 1, "{text}");
    assert_eq!(text.matches("host:").count(), 1, "{text}");

    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(flow.summary.req_edit.rules);
    assert!(!flow.summary.req_edit.hand);
    assert!(!flow.summary.res_edit.is_edited());
    assert_eq!(
        header(&flow.req_headers, "user-agent"),
        Some(&b"rules-test"[..])
    );
}

#[tokio::test]
async fn h2_request_rule_reaches_the_server() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Add a header",
            RuleSide::Request,
            RuleTarget::AddHeader,
            MatchMode::Literal,
            "",
            "X-Rule: h2",
        )],
    );
    let server = support::https_server(&rig.server_ca).await;
    let res = rig
        .client()
        .get(format!("https://localhost:{}/echo-all/h2", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    let text = res.text().await.unwrap();
    assert!(text.contains("x-rule: h2\n"), "{text}");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.protocol, Some(aemu_proxy::Protocol::Http2));
    assert!(flow.summary.req_edit.rules);
}

#[tokio::test]
async fn response_body_rule_reaches_the_client_with_new_length() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Greet",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "hello",
            "hello, world",
        )],
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(http(&server, "/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-length"], "12");
    assert_eq!(res.text().await.unwrap(), "hello, world");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(flow.summary.res_edit.rules);
    assert_eq!(flow.summary.res_size, 12);
    assert_eq!(stored_body(&rig, &flow, Side::Response), b"hello, world");
}

#[tokio::test]
async fn gzip_response_changed_is_sent_identity() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Turn a JSON flag on",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Regex,
            r#""(enabled|isPremium|debug)"\s*:\s*false"#,
            r#""$1": true"#,
        )],
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(http(&server, "/gzip-json"))
        .send()
        .await
        .unwrap();
    assert!(res.headers().get("content-encoding").is_none());
    let want = r#"{"debug": true, "name": "app"}"#;
    assert_eq!(
        res.headers()["content-length"],
        want.len().to_string().as_str()
    );
    assert_eq!(res.text().await.unwrap(), want);
    let flow = rig.finished_flow().await;
    assert!(flow.summary.res_edit.rules);
    assert_eq!(header(&flow.res_headers, "content-encoding"), None);
    let original = flow.res_original.as_ref().expect("the server's version");
    assert!(
        original
            .head
            .to_ascii_lowercase()
            .contains("content-encoding: gzip\r\n"),
        "{:?}",
        original.head
    );
    assert_eq!(
        original.body.as_deref(),
        Some(&support::gzip(support::GZIP_JSON.as_bytes())[..])
    );
}

#[tokio::test]
async fn body_rule_leaves_a_body_over_1_mib_unchanged() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Change a byte",
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Literal,
            "a",
            "b",
        )],
    );
    let server = support::http_server().await;
    let body = vec![b'a'; 3 * 1024 * 1024];
    let res = rig
        .client()
        .post(http(&server, "/echo-hash"))
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.text().await.unwrap(), support::sha256_hex(&body));
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(!flow.summary.req_edit.is_edited());
    assert_eq!(flow.summary.req_size, body.len() as u64);
    assert_eq!(
        flow.rules_applied,
        vec![BODY_RULES_SKIPPED_LARGE.to_string()]
    );
}

#[tokio::test]
async fn gzip_bomb_body_rule_stops_at_the_cap() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Zeros",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Regex,
            r"\x00+",
            "x",
        )],
    );
    let server = support::http_server().await;
    let bomb = support::gzip_bomb();
    let res = rig
        .client()
        .get(http(&server, "/bomb"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-encoding"], "gzip");
    let got = res.bytes().await.unwrap();
    assert!(got.as_ref() == bomb, "forwarded unchanged");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(!flow.summary.res_edit.is_edited());
    assert!(flow.res_original.is_none());
    assert_eq!(
        flow.rules_applied,
        vec![BODY_RULES_SKIPPED_LARGE.to_string()]
    );
}

#[tokio::test]
async fn edited_flow_keeps_the_original_and_rule_names() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[
            rule(
                "Rename a header",
                RuleSide::Request,
                RuleTarget::HeaderLine,
                MatchMode::Regex,
                "(?i)^x-a: 1$",
                "X-A: 2",
            ),
            rule(
                "Never matches",
                RuleSide::Request,
                RuleTarget::HeaderLine,
                MatchMode::Literal,
                "nothing-like-this",
                "x",
            ),
            rule(
                "Swap the body",
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Literal,
                "hello",
                "goodbye",
            ),
        ],
    );
    let server = support::http_server().await;
    let text = rig
        .client()
        .post(http(&server, "/echo-all/orig"))
        .header("x-a", "1")
        .body("hello")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("x-a: 2\n"), "{text}");
    assert!(text.contains("content-length: 7\n"), "{text}");
    assert!(text.ends_with("\ngoodbye"), "{text}");

    let flow = rig.finished_flow().await;
    assert_eq!(
        flow.rules_applied,
        vec!["Rename a header".to_string(), "Swap the body".to_string()]
    );
    assert!(flow.summary.req_edit.rules && !flow.summary.req_edit.hand);
    let original = flow.req_original.as_ref().expect("the device's version");
    assert!(
        original
            .head
            .starts_with("POST /echo-all/orig HTTP/1.1\r\n"),
        "{:?}",
        original.head
    );
    assert!(original.head.to_ascii_lowercase().contains("x-a: 1\r\n"));
    assert_eq!(original.body.as_deref(), Some(&b"hello"[..]));
    assert!(original.body_changed, "the rule changed the body");
    assert_eq!(header(&flow.req_headers, "x-a"), Some(&b"2"[..]));
    assert_eq!(stored_body(&rig, &flow, Side::Request), b"goodbye");
}

#[tokio::test]
async fn no_rules_means_no_buffering() {
    let rig = rig().await;
    // Head rules only: no body is read ahead, on either side.
    set_rules(
        &rig,
        &[
            rule(
                "Tag requests",
                RuleSide::Request,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "X-Rule: req",
            ),
            rule(
                "Tag responses",
                RuleSide::Response,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "X-Rule: res",
            ),
        ],
    );
    let server = support::http_server().await;
    let started = Instant::now();
    let mut res = rig
        .client()
        .get(http(&server, "/trickle"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["x-rule"], "res");
    let first = res.chunk().await.unwrap().unwrap();
    let waited = started.elapsed();
    assert!(first.starts_with(b"data: 1"), "{first:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    while res.chunk().await.unwrap().is_some() {}

    // A 200 MiB stream still streams.
    let mut res = rig
        .client()
        .get(http(&server, "/endless"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["x-rule"], "res");
    let mut seen = 0u64;
    while let Some(chunk) = res.chunk().await.unwrap() {
        seen += chunk.len() as u64;
    }
    assert_eq!(seen, support::ENDLESS_TOTAL);
    let flows = rig.finished_flows(2).await;
    let endless = flows
        .iter()
        .find(|f| f.summary.path == "/endless")
        .expect("the endless flow");
    assert_eq!(endless.summary.res_size, support::ENDLESS_TOTAL);
    assert!(endless.summary.res_edit.rules);
    assert_eq!(
        endless.res_original.as_ref().and_then(|o| o.body.as_ref()),
        None
    );
}

#[tokio::test]
async fn rules_then_breakpoint_shows_the_rewritten_request() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[
            rule(
                "Tag",
                RuleSide::Request,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "X-Rule: 1",
            ),
            rule(
                "Swap the body",
                RuleSide::Request,
                RuleTarget::Body,
                MatchMode::Literal,
                "hello",
                "goodbye",
            ),
        ],
    );
    let hub = rig.engine.intercept();
    hub.set_config(
        DEVICE,
        Some(InterceptConfig {
            requests: true,
            responses: false,
            skip_static: Arc::new(|_| false),
            auto_forward: DEFAULT_AUTO_FORWARD,
            when: None,
            head_when: None,
            uses_body: (false, false),
            waits_for_package: false,
        }),
    );
    let server = support::http_server().await;
    let client = rig.client();
    let url = http(&server, "/echo-all/held");
    let task = tokio::spawn(async move {
        client
            .post(url)
            .body("hello")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    });
    let item = eventually(20, || {
        let held = hub.held(DEVICE);
        (held.len() == 1)
            .then(|| hub.held_body(DEVICE, held[0].id))
            .flatten()
    })
    .await;
    let head = item.head.to_ascii_lowercase();
    assert!(head.contains("x-rule: 1\r\n"), "{:?}", item.head);
    assert!(head.contains("content-length: 7\r\n"), "{:?}", item.head);
    assert_eq!(item.body, HeldBody::Text("goodbye".into()));
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    let text = task.await.unwrap();
    assert!(text.contains("x-rule: 1\n"), "{text}");
    assert!(text.ends_with("\ngoodbye"), "{text}");
    let flow = rig.finished_flow().await;
    assert!(flow.summary.req_edit.rules && !flow.summary.req_edit.hand);
    assert_eq!(
        flow.req_original.as_ref().and_then(|o| o.body.as_deref()),
        Some(&b"hello"[..])
    );
}

#[tokio::test]
async fn head_response_keeps_its_length() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[
            rule(
                "Tag",
                RuleSide::Response,
                RuleTarget::AddHeader,
                MatchMode::Literal,
                "",
                "X-Rule: head",
            ),
            rule(
                "Body",
                RuleSide::Response,
                RuleTarget::Body,
                MatchMode::Literal,
                "hello",
                "a much longer body",
            ),
        ],
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .head(http(&server, "/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["x-rule"], "head");
    assert_eq!(res.headers()["content-length"], "5");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(flow.summary.res_edit.rules);
    assert_eq!(header(&flow.res_headers, "content-length"), Some(&b"5"[..]));
}

/// A body rule that matches at every position but scans to the end each
/// time: quadratic, so it runs into the time budget on 1 MiB.
fn slow_rules() -> Vec<Rule> {
    vec![
        rule(
            "Tag",
            RuleSide::Request,
            RuleTarget::AddHeader,
            MatchMode::Literal,
            "",
            "X-Rule: 1",
        ),
        rule(
            "Slow",
            RuleSide::Request,
            RuleTarget::Body,
            MatchMode::Regex,
            "[a-z]*0|[a-z]",
            "x",
        ),
    ]
}

#[tokio::test]
async fn slow_rules_forward_unchanged_and_say_so() {
    let rig = rig().await;
    set_rules(&rig, &slow_rules());
    let server = support::http_server().await;
    let body = vec![b'a'; 1024 * 1024];
    let text = rig
        .client()
        .post(http(&server, "/echo-all/slow"))
        .body(body.clone())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !text.contains("x-rule"),
        "the earlier rule's change is dropped too"
    );
    assert!(text.ends_with(std::str::from_utf8(&body).unwrap()));
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(!flow.summary.req_edit.is_edited());
    assert_eq!(flow.rules_applied, vec![RULES_TIMED_OUT.to_string()]);
    assert_eq!(stored_body(&rig, &flow, Side::Request), body);
}

#[tokio::test(flavor = "current_thread")]
async fn slow_rules_never_block_the_proxy() {
    let rig = rig().await;
    set_rules(&rig, &slow_rules());
    let server = support::http_server().await;
    let body = vec![b'a'; 1024 * 1024];
    let url = http(&server, "/echo-hash");
    let client = rig.client();
    let post = tokio::spawn(async move { client.post(url).body(body).send().await });
    // On a one-thread runtime, a rule run on it would stop this ticker for
    // its whole budget (100 ms).
    let mut gap = Duration::ZERO;
    let mut last = Instant::now();
    while !post.is_finished() {
        tokio::time::sleep(Duration::from_millis(2)).await;
        gap = gap.max(last.elapsed());
        last = Instant::now();
    }
    assert_eq!(post.await.unwrap().unwrap().status(), 200);
    let flow = rig.finished_flow().await;
    assert_eq!(flow.rules_applied, vec![RULES_TIMED_OUT.to_string()]);
    assert!(gap < Duration::from_millis(90), "{gap:?}");
}

#[tokio::test]
async fn rules_off_again_change_nothing() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Tag",
            RuleSide::Request,
            RuleTarget::AddHeader,
            MatchMode::Literal,
            "",
            "X-Rule: 1",
        )],
    );
    rig.engine.set_rules(None);
    let server = support::http_server().await;
    let text = rig
        .client()
        .get(http(&server, "/echo-all/off"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!text.contains("x-rule"), "{text}");
    let flow = rig.finished_flow().await;
    assert!(!flow.summary.req_edit.is_edited());
}

#[tokio::test]
async fn out_of_scope_body_rule_never_buffers() {
    let rig = rig().await;
    let mut scoped = rule(
        "Elsewhere only",
        RuleSide::Response,
        RuleTarget::Body,
        MatchMode::Literal,
        "data",
        "x",
    );
    scoped.scope = "host:never.example".into();
    let set = RuleSet::compile(
        &[scoped],
        Arc::new(|_, s: &aemu_proxy::FlowSummary| s.host == "never.example"),
    )
    .unwrap();
    rig.engine.set_rules(Some(Arc::new(set)));
    let server = support::http_server().await;
    let started = Instant::now();
    let mut res = rig
        .client()
        .get(http(&server, "/trickle"))
        .send()
        .await
        .unwrap();
    let first = res.chunk().await.unwrap().unwrap();
    let waited = started.elapsed();
    assert!(first.starts_with(b"data: 1"), "{first:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
}

#[tokio::test]
async fn hsts_and_a_body_rule_keep_the_servers_body_as_original() {
    let rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    set_rules(
        &rig,
        &[rule(
            "Swap the word",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "secure",
            "changed",
        )],
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(http(&server, "/hsts"))
        .send()
        .await
        .unwrap();
    assert!(res.headers().get("strict-transport-security").is_none());
    assert_eq!(res.text().await.unwrap(), "changed");
    let flow = rig.finished_flow().await;
    assert!(
        flow.rules_applied.contains(&"Swap the word".to_string()),
        "{:?}",
        flow.rules_applied
    );
    let original = flow.res_original.as_ref().expect("the server's version");
    assert!(
        original
            .head
            .to_ascii_lowercase()
            .contains("strict-transport-security"),
        "{:?}",
        original.head
    );
    assert_eq!(original.body.as_deref(), Some(&b"secure"[..]));
    assert_eq!(stored_body(&rig, &flow, Side::Response), b"changed");
}

#[tokio::test]
async fn grpc_like_request_keeps_te_trailers_after_a_header_rule() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Set the User-Agent",
            RuleSide::Request,
            RuleTarget::HeaderLine,
            MatchMode::Regex,
            "(?i)^user-agent:.*$",
            "User-Agent: rules-test",
        )],
    );
    let server = support::https_server(&rig.server_ca).await;
    let text = rig
        .client()
        .post(format!("https://localhost:{}/echo-all/grpc", server.port))
        .header("te", "trailers")
        .header("content-type", "application/grpc")
        .header("user-agent", "grpc-app/1.0")
        .body("frame")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(text.contains("user-agent: rules-test\n"), "{text}");
    assert!(text.contains("te: trailers\n"), "{text}");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.protocol, Some(aemu_proxy::Protocol::Http2));
    assert!(flow.summary.req_edit.rules);
}

/// Sends `head` to the proxy on a new connection and reads until it closes
/// (at most 5 s).
async fn raw_exchange(rig: &Rig, head: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", rig.port))
        .await
        .unwrap();
    tcp.write_all(head.as_bytes()).await.unwrap();
    let mut all = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut all)).await;
    String::from_utf8_lossy(&all).to_ascii_lowercase()
}

#[tokio::test]
async fn trailers_survive_a_body_rule() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Say bye",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "hello",
            "bye",
        )],
    );
    let server = support::http_server().await;
    let p = server.port;
    let text = raw_exchange(
        &rig,
        &format!(
            "GET http://127.0.0.1:{p}/trailers HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\
             TE: trailers\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(text.contains("bye trailers"), "{text}");
    assert!(text.contains("trailer: x-check\r\n"), "{text}");
    assert!(text.contains("\r\nx-check: done\r\n"), "{text}");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.rules_applied, vec!["Say bye".to_string()]);
}

#[tokio::test]
async fn sse_stream_is_not_held_by_a_body_rule() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Change events",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "data",
            "x",
        )],
    );
    let server = support::http_server().await;
    let started = Instant::now();
    let mut res = rig
        .client()
        .get(http(&server, "/trickle"))
        .send()
        .await
        .unwrap();
    let first = res.chunk().await.unwrap().unwrap();
    let waited = started.elapsed();
    assert!(first.starts_with(b"data: 1"), "{first:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    while res.chunk().await.unwrap().is_some() {}
    let flow = rig.finished_flow().await;
    assert_eq!(
        flow.rules_applied,
        vec![BODY_RULES_SKIPPED_STREAMING.to_string()]
    );
    assert!(!flow.summary.res_edit.is_edited());
}

#[tokio::test]
async fn unknown_length_body_waits_at_most_5_s_for_rules() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Change lines",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Literal,
            "data",
            "x",
        )],
    );
    let server = support::http_server().await;
    let started = Instant::now();
    let res = rig
        .client()
        .get(http(&server, "/slow-plain"))
        .send()
        .await
        .unwrap();
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(4500), "{waited:?}");
    assert!(waited < Duration::from_millis(6500), "{waited:?}");
    let text = res.text().await.unwrap();
    assert!(text.starts_with("data: 1"), "{text}");
    let flow = rig.finished_flow().await;
    assert_eq!(
        flow.rules_applied,
        vec![BODY_RULES_SKIPPED_SLOW_UNSIZED.to_string()]
    );
}

#[tokio::test]
async fn body_rule_never_gives_a_304_a_body() {
    let rig = rig().await;
    set_rules(
        &rig,
        &[rule(
            "Fill empty bodies",
            RuleSide::Response,
            RuleTarget::Body,
            MatchMode::Regex,
            "^",
            "x",
        )],
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(http(&server, "/not-modified"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 304);
    let len = res.headers().get("content-length").cloned();
    assert!(
        len.is_none() || len.as_ref().is_some_and(|v| v == "0"),
        "{len:?}"
    );
    let flow = rig.finished_flow().await;
    assert!(!flow.summary.res_edit.is_edited());
    assert!(flow.rules_applied.is_empty(), "{:?}", flow.rules_applied);
}
