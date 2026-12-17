//! The outbound sender (`ProxyEngine::send`): Repeater and Intruder requests
//! go through the proxy's own connector, destination policy and budgets.

mod support;

use std::time::{Duration, Instant};

use aemu_proxy::{
    BodyForm, EditError, FlowState, Header, MAX_SENDS_IN_FLIGHT, Origin, Protocol, RequestHead,
    SendError, SendRequest, SendTarget, Side, UpstreamConfig,
};
use support::{DEVICE, Rig, rig, trusted_upstream};

fn h(name: &str, value: &str) -> Header {
    Header {
        name: name.into(),
        value: value.as_bytes().to_vec(),
    }
}

fn target(scheme: &str, host: &str, port: u16) -> SendTarget {
    SendTarget {
        scheme: scheme.into(),
        host: host.into(),
        port,
    }
}

fn request(target: SendTarget, method: &str, path: &str) -> SendRequest {
    SendRequest {
        device: DEVICE.into(),
        origin: Origin::Repeater,
        target,
        head: RequestHead {
            method: method.into(),
            target: path.into(),
            headers: Vec::new(),
        },
        body: Vec::new(),
        update_length: true,
        timeout: aemu_proxy::DEFAULT_SEND_TIMEOUT,
        record: true,
        keep_body: 1024 * 1024,
    }
}

fn get(port: u16, path: &str) -> SendRequest {
    request(target("http", "127.0.0.1", port), "GET", path)
}

fn only_flow(rig: &Rig) -> aemu_proxy::FlowDetail {
    let rows = rig.store.summaries_since(0, 100).rows;
    assert_eq!(rows.len(), 1, "one flow recorded");
    rig.store.detail(rows[0].id).unwrap()
}

fn error_of(flow: &aemu_proxy::FlowDetail) -> String {
    match &flow.summary.state {
        FlowState::Error(text) => text.clone(),
        other => panic!("expected an error flow, got {other:?}"),
    }
}

#[tokio::test]
async fn send_reaches_the_server_and_records_a_repeater_flow() {
    let rig = rig().await;
    let server = support::http_server().await;
    let res = rig.engine.send(get(server.port, "/hello")).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.head.status, 200);
    assert_eq!(res.body, b"hello");
    assert_eq!(res.body_len, 5);
    assert!(!res.truncated);
    assert_eq!(res.protocol, Protocol::Http1);
    assert_eq!(server.hits(), 1);
    let id = res.flow.expect("a recorded flow");
    let flow = rig.store.detail(id).unwrap();
    assert_eq!(flow.summary.origin, Origin::Repeater);
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(flow.summary.method, "GET");
    assert_eq!(flow.summary.scheme, "http");
    assert_eq!(flow.summary.host, "127.0.0.1");
    assert_eq!(flow.summary.path, "/hello");
    assert_eq!(flow.summary.device, DEVICE);
    assert_eq!(flow.summary.status, Some(200));
    let body = rig
        .store
        .body(id, Side::Response, BodyForm::Raw, 0, 100)
        .unwrap();
    assert_eq!(body, b"hello");
    assert!(
        flow.req_headers
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case("host")),
        "the Host sent is recorded"
    );
}

#[tokio::test]
async fn send_over_https_verifies_the_server() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    // No extra roots and no OS trust: the test CA is untrusted.
    rig.engine.set_upstream(UpstreamConfig::default());
    let req = || request(target("https", "127.0.0.1", server.port), "GET", "/hello");
    let err = rig.engine.send(req()).await.unwrap_err();
    assert!(matches!(err, SendError::Failed(_)), "{err:?}");
    rig.engine.set_upstream(trusted_upstream(&rig.server_ca));
    let res = rig.engine.send(req()).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"hello");
    assert_eq!(res.protocol, Protocol::Http2, "the server offers h2");
}

#[tokio::test]
async fn send_to_a_name_resolving_to_loopback_is_refused() {
    let rig = rig().await;
    let server = support::http_server().await;
    rig.engine.set_allow_loopback(false);
    rig.engine.set_test_hosts(vec![(
        "evil.test".into(),
        vec!["127.0.0.1".parse().unwrap()],
    )]);
    let req = request(target("http", "evil.test", server.port), "GET", "/hello");
    let err = rig.engine.send(req).await.unwrap_err();
    let SendError::Refused(text) = err else {
        panic!("expected a refusal, got {err:?}");
    };
    assert!(text.contains("this computer"), "{text}");
    assert_eq!(server.hits(), 0, "nothing reached the server");
    let flow = only_flow(&rig);
    assert!(error_of(&flow).contains("this computer"));
}

#[tokio::test]
async fn send_to_an_own_port_is_refused() {
    let rig = rig().await;
    let err = rig.engine.send(get(rig.port, "/")).await.unwrap_err();
    let SendError::Refused(text) = err else {
        panic!("expected a refusal, got {err:?}");
    };
    assert!(text.contains("the proxy itself"), "{text}");
}

#[tokio::test]
async fn send_through_the_upstream_proxy_uses_connect() {
    let rig = rig().await;
    let server = support::http_server().await;
    let upstream = support::connect_proxy().await;
    rig.engine.set_upstream(UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), upstream.port)),
        ..trusted_upstream(&rig.server_ca)
    });
    let res = rig.engine.send(get(server.port, "/hello")).await.unwrap();
    assert_eq!(res.body, b"hello");
    assert_eq!(upstream.hits(), 1, "it went through a CONNECT tunnel");
    assert_eq!(server.hits(), 1);
}

#[tokio::test]
async fn send_times_out_with_the_timeout_given() {
    let rig = rig().await;
    let server = support::silent_server().await;
    let mut req = get(server.port, "/");
    req.timeout = Duration::from_millis(300);
    let start = Instant::now();
    let err = rig.engine.send(req).await.unwrap_err();
    assert!(matches!(err, SendError::Timeout), "{err:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
    let flow = only_flow(&rig);
    assert!(!error_of(&flow).is_empty());
}

#[tokio::test]
async fn ninth_concurrent_send_is_busy() {
    assert_eq!(MAX_SENDS_IN_FLIGHT, 8);
    let rig = rig().await;
    let silent = support::silent_server().await;
    let mut tasks = Vec::new();
    for _ in 0..MAX_SENDS_IN_FLIGHT {
        let mut req = get(silent.port, "/");
        req.timeout = Duration::from_secs(60);
        tasks.push(tokio::spawn(rig.engine.send(req)));
    }
    let err = rig.engine.send(get(silent.port, "/")).await.unwrap_err();
    assert!(matches!(err, SendError::Busy), "{err:?}");
    for t in &tasks {
        t.abort();
    }
    for t in tasks {
        let _ = t.await;
    }
    let server = support::http_server().await;
    let res = rig.engine.send(get(server.port, "/hello")).await.unwrap();
    assert_eq!(res.status, 200, "the permits came back");
}

#[tokio::test]
async fn unrecorded_send_leaves_the_store_alone() {
    let rig = rig().await;
    let server = support::http_server().await;
    let mut req = get(server.port, "/hello");
    req.record = false;
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.body, b"hello");
    assert_eq!(res.flow, None);
    assert!(rig.store.summaries_since(0, 100).rows.is_empty());
}

#[tokio::test]
async fn response_body_is_kept_up_to_keep_body() {
    let rig = rig().await;
    let server = support::http_server().await;
    let mut req = get(server.port, "/big");
    req.keep_body = 1000;
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.body.len(), 1000);
    assert_eq!(res.body_len, support::BIG_BODY as u64);
    assert!(res.truncated);
    let flow = rig.store.detail(res.flow.unwrap()).unwrap();
    assert_eq!(
        flow.res_body.len,
        support::BIG_BODY as u64,
        "the store has it all"
    );
    let whole = rig.engine.send(get(server.port, "/big")).await.unwrap();
    assert_eq!(whole.body.len(), support::BIG_BODY);
    assert!(!whole.truncated);
}

#[tokio::test]
async fn bound_ports_unchanged_by_a_send() {
    let rig = rig().await;
    let server = support::http_server().await;
    let before = rig.engine.own_port_count();
    let ports = rig.engine.bound_ports();
    let res = rig.engine.send(get(server.port, "/hello")).await.unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(rig.engine.own_port_count(), before);
    assert!(ports.contains(rig.port));
    assert!(!ports.contains(server.port));
}

#[tokio::test]
async fn update_length_fixes_framing() {
    let rig = rig().await;
    let server = support::http_server().await;
    let mut req = request(
        target("http", "127.0.0.1", server.port),
        "POST",
        "/echo-all",
    );
    req.head.headers = vec![
        h("Content-Length", "999"),
        h("Transfer-Encoding", "chunked"),
        h("Connection", "x-gone"),
        h("X-Gone", "1"),
        h("X-Kept", "yes"),
    ];
    req.body = b"abc".to_vec();
    req.update_length = true;
    let res = rig.engine.send(req).await.unwrap();
    let text = String::from_utf8(res.body).unwrap();
    assert!(text.starts_with("POST /echo-all\n"), "{text}");
    assert!(text.contains("content-length: 3\n"), "{text}");
    assert!(!text.contains("999"), "{text}");
    assert!(!text.contains("transfer-encoding"), "{text}");
    assert!(
        !text.contains("x-gone"),
        "hop-by-hop headers are dropped: {text}"
    );
    assert!(text.contains("x-kept: yes\n"), "{text}");
    assert!(text.ends_with("\nabc"), "{text}");
}

#[tokio::test]
async fn the_host_header_never_picks_the_server() {
    let rig = rig().await;
    let server = support::http_server().await;
    rig.engine.set_test_hosts(Vec::new());
    let mut req = get(server.port, "/echo-all");
    req.head.headers = vec![h("Host", "elsewhere.test")];
    let res = rig.engine.send(req).await.unwrap();
    let text = String::from_utf8(res.body).unwrap();
    assert_eq!(server.hits(), 1, "sent to the target");
    assert!(text.contains("host: elsewhere.test\n"), "{text}");
    // Absent, it defaults to the target's authority.
    let res = rig
        .engine
        .send(get(server.port, "/echo-all"))
        .await
        .unwrap();
    let text = String::from_utf8(res.body).unwrap();
    assert!(
        text.contains(&format!("host: 127.0.0.1:{}\n", server.port)),
        "{text}"
    );
}

#[tokio::test]
async fn an_absolute_form_target_is_invalid() {
    let rig = rig().await;
    let server = support::http_server().await;
    let req = get(server.port, "http://evil.test/");
    let err = rig.engine.send(req).await.unwrap_err();
    assert!(
        matches!(err, SendError::Invalid(EditError::AbsoluteTarget)),
        "{err:?}"
    );
    assert_eq!(server.hits(), 0);
    assert!(rig.store.summaries_since(0, 100).rows.is_empty());
}

#[tokio::test]
async fn a_host_with_more_than_a_name_is_refused_before_sending() {
    let rig = rig().await;
    let server = support::http_server().await;
    for host in ["evil.test@127.0.0.1", "127.0.0.1/x", "", "a b"] {
        let req = request(target("http", host, server.port), "GET", "/hello");
        let err = rig.engine.send(req).await.unwrap_err();
        assert!(matches!(err, SendError::Failed(_)), "{host}: {err:?}");
    }
    let req = request(target("ftp", "127.0.0.1", server.port), "GET", "/hello");
    assert!(matches!(
        rig.engine.send(req).await.unwrap_err(),
        SendError::Failed(_)
    ));
    assert_eq!(server.hits(), 0);
}

/// More hosts than the senders' 16 server connections, one after another:
/// connections left over from earlier sends never hold the slots.
#[tokio::test]
async fn idle_connections_to_other_hosts_never_block_a_send() {
    let rig = rig().await;
    rig.engine
        .set_server_limits(1024, 512, Duration::from_millis(300));
    let mut servers = Vec::new();
    for _ in 0..20 {
        servers.push(support::http_server().await);
    }
    for server in &servers {
        let res = rig.engine.send(get(server.port, "/hello")).await;
        assert!(res.is_ok(), "port {}: {res:?}", server.port);
    }
}

#[tokio::test]
async fn busy_messages_name_the_limit() {
    assert_eq!(
        SendError::Busy.to_string(),
        "Too many requests are being sent at once"
    );
    let rig = rig().await;
    // One server connection over the whole engine, held by a silent server.
    rig.engine
        .set_server_limits(1, 1, Duration::from_millis(200));
    let silent = support::silent_server().await;
    let mut held = get(silent.port, "/");
    held.timeout = Duration::from_secs(30);
    let task = tokio::spawn(rig.engine.send(held));
    support::eventually(5, || (silent.hits() == 1).then_some(())).await;
    let server = support::http_server().await;
    let err = rig
        .engine
        .send(get(server.port, "/hello"))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "No free connection to the server; try again in a moment",
        "{err:?}"
    );
    task.abort();
}

#[tokio::test]
async fn upstream_change_applies_to_the_next_send() {
    let rig = rig().await;
    let server = support::http_server().await;
    assert!(rig.engine.send(get(server.port, "/hello")).await.is_ok());
    let upstream = support::connect_proxy().await;
    rig.engine.set_upstream(UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), upstream.port)),
        ..trusted_upstream(&rig.server_ca)
    });
    assert!(rig.engine.send(get(server.port, "/hello")).await.is_ok());
    assert_eq!(upstream.hits(), 1, "the next send used the upstream proxy");

    let tls = support::https_server(&rig.server_ca).await;
    let req = || request(target("https", "127.0.0.1", tls.port), "GET", "/hello");
    rig.engine.set_upstream(UpstreamConfig {
        accept_invalid: true,
        ..UpstreamConfig::default()
    });
    assert!(rig.engine.send(req()).await.is_ok());
    rig.engine.set_upstream(UpstreamConfig::default());
    let err = rig.engine.send(req()).await.unwrap_err();
    assert!(matches!(err, SendError::Failed(_)), "{err:?}");

    // Loopback turned off: the next send to the same server is refused.
    rig.engine.set_upstream(trusted_upstream(&rig.server_ca));
    assert!(rig.engine.send(get(server.port, "/hello")).await.is_ok());
    rig.engine.set_allow_loopback(false);
    let err = rig
        .engine
        .send(get(server.port, "/hello"))
        .await
        .unwrap_err();
    assert!(matches!(err, SendError::Refused(_)), "{err:?}");
}

#[tokio::test]
async fn refused_literals_never_reach_the_upstream_proxy() {
    let rig = rig().await;
    let upstream = support::connect_proxy().await;
    rig.engine.set_allow_loopback(false);
    rig.engine.set_upstream(UpstreamConfig {
        proxy: Some(("127.0.0.1".into(), upstream.port)),
        ..trusted_upstream(&rig.server_ca)
    });
    let hosts = [
        "[::ffff:127.0.0.1]",
        "::ffff:127.0.0.1",
        "169.254.169.254",
        "fe80::1",
        "127.0.0.1",
    ];
    for host in hosts {
        let req = request(target("http", host, 80), "GET", "/");
        let err = rig.engine.send(req).await.unwrap_err();
        assert!(matches!(err, SendError::Refused(_)), "{host}: {err:?}");
    }
    assert_eq!(upstream.hits(), 0);
}

/// An explicit `Host` goes out over h2 as a regular field beside
/// `:authority` (from the target).
#[tokio::test]
async fn an_explicit_host_is_sent_over_h2() {
    let rig = rig().await;
    let server = support::https_server(&rig.server_ca).await;
    let mut req = request(
        target("https", "127.0.0.1", server.port),
        "GET",
        "/echo-all",
    );
    req.head.headers = vec![h("Host", "elsewhere.test")];
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.protocol, Protocol::Http2);
    let text = String::from_utf8(res.body).unwrap();
    assert_eq!(server.hits(), 1);
    assert!(text.contains("host: elsewhere.test\n"), "{text}");
}

#[tokio::test]
async fn sender_hashes_the_whole_body_beyond_keep_body() {
    let rig = rig().await;
    let server = support::http_server().await;
    let mut req = get(server.port, "/big");
    req.keep_body = 1000;
    req.record = false;
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.body.len(), 1000);
    assert!(res.truncated);
    assert_eq!(
        res.sha256.as_deref(),
        Some(support::sha256_hex(&vec![b'x'; support::BIG_BODY]).as_str()),
        "the hash is of the whole body, not the part kept"
    );
    // An empty body has the empty hash.
    let res = rig
        .engine
        .send(get(server.port, "/not-modified"))
        .await
        .unwrap();
    assert_eq!(
        res.sha256.as_deref(),
        Some(support::sha256_hex(b"").as_str())
    );
    // A body past the read cap is cut there and has no hash.
    let mut req = get(server.port, "/endless");
    req.keep_body = 10;
    req.record = false;
    req.timeout = Duration::from_secs(60);
    let res = rig.engine.send(req).await.unwrap();
    assert!(res.truncated);
    assert_eq!(res.sha256, None);
    assert!(res.body_len >= aemu_proxy::MAX_SEND_BODY);
    assert!(
        res.body_len < support::ENDLESS_TOTAL,
        "reading stopped at the cap"
    );
}

#[tokio::test]
async fn keep_body_is_capped() {
    let rig = rig().await;
    let server = support::http_server().await;
    let mut req = get(server.port, "/big");
    req.keep_body = 1000;
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.body.len(), 1000);
    let mut req = get(server.port, "/endless");
    req.keep_body = usize::MAX;
    req.timeout = Duration::from_secs(60);
    let res = rig.engine.send(req).await.unwrap();
    assert_eq!(res.body.len(), aemu_proxy::MAX_EDIT_BODY);
    assert!(res.truncated);
}
