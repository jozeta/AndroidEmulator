//! Intercept breakpoints in the live proxy path, all on 127.0.0.1: a reqwest
//! client sends through a listener to local test servers while the test
//! plays the owner (forward, edit, drop) through the engine's hub.

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use aemu_proxy::{
    BodyForm, DEFAULT_AUTO_FORWARD, DecideError, EditError, FlowDetail, FlowId, FlowState,
    HeldBody, HeldKind, HeldView, HoldOutcome, InterceptConfig, InterceptHub, Protocol, Side,
    Verdict,
};
use support::{DEVICE, Rig, eventually, rig};
use tokio::io::AsyncWriteExt;

fn config() -> InterceptConfig {
    InterceptConfig {
        requests: true,
        responses: false,
        skip_static: Arc::new(|_| false),
        auto_forward: DEFAULT_AUTO_FORWARD,
        when: None,
        uses_body: (false, false),
        head_when: None,
        waits_for_package: false,
    }
}

fn responses_only() -> InterceptConfig {
    InterceptConfig {
        requests: false,
        responses: true,
        ..config()
    }
}

fn hub_with(rig: &Rig, cfg: InterceptConfig) -> Arc<InterceptHub> {
    let hub = rig.engine.intercept();
    hub.set_config(DEVICE, Some(cfg));
    hub
}

/// The one held item with its body, once it is there.
async fn held_one(hub: &InterceptHub) -> HeldView {
    eventually(20, || {
        let held = hub.held(DEVICE);
        (held.len() == 1)
            .then(|| hub.held_body(DEVICE, held[0].id))
            .flatten()
    })
    .await
}

fn edited(head: String, body: Option<&str>) -> Verdict {
    Verdict::Edited {
        head,
        body: body.map(str::to_string),
    }
}

async fn finished(rig: &Rig, id: FlowId) -> FlowDetail {
    let store = Arc::clone(&rig.store);
    eventually(20, move || {
        store
            .detail(id)
            .filter(|d| d.summary.state != FlowState::Pending)
    })
    .await
}

fn header<'a>(d: &'a [aemu_proxy::Header], name: &str) -> Option<&'a [u8]> {
    d.iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_slice())
}

fn stored_body(rig: &Rig, id: FlowId, side: Side) -> Vec<u8> {
    rig.store.sync();
    rig.store.body(id, side, BodyForm::Raw, 0, 1 << 20).unwrap()
}

#[tokio::test]
async fn request_is_held_until_forwarded() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap() });

    let item = held_one(&hub).await;
    assert_eq!(item.kind, HeldKind::Request);
    assert!(
        item.head.starts_with("GET /hello HTTP/1.1\r\n"),
        "{:?}",
        item.head
    );
    assert_eq!(item.body, HeldBody::Empty);
    // Begun before the hold: the table shows it as pending.
    let row = rig.store.detail(item.flow).unwrap();
    assert_eq!(row.summary.state, FlowState::Pending);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(server.hits(), 0);
    assert!(!task.is_finished());

    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    let res = task.await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(flow.req_hold, Some(HoldOutcome::Forwarded));
    assert_eq!(flow.res_hold, None);
    assert!(!flow.summary.req_edit.is_edited());
    assert!(hub.held(DEVICE).is_empty());
}

#[tokio::test]
async fn edited_request_reaches_the_server() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/echo-all/a", server.port);
    let task = tokio::spawn(async move {
        let res = client
            .post(url)
            .header("x-a", "1")
            .body("hello")
            .send()
            .await
            .unwrap();
        res.text().await.unwrap()
    });

    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::Text("hello".into()));
    assert!(item.head.starts_with("POST /echo-all/a HTTP/1.1\r\n"));
    assert!(item.head.contains("x-a: 1\r\n"), "{:?}", item.head);
    let head = item
        .head
        .replace("POST /echo-all/a ", "PUT /echo-all/b?x=1 ")
        .replace("x-a: 1\r\n", "x-a: 2\r\n");
    hub.decide(DEVICE, item.id, edited(head, Some("changed body")))
        .unwrap();

    let echo = task.await.unwrap();
    assert!(echo.starts_with("PUT /echo-all/b?x=1\n"), "{echo}");
    assert!(echo.contains("x-a: 2\n"), "{echo}");
    assert!(!echo.contains("x-a: 1\n"), "{echo}");
    assert!(echo.ends_with("\n\nchanged body"), "{echo}");

    let flow = finished(&rig, item.flow).await;
    let s = &flow.summary;
    assert_eq!(s.state, FlowState::Complete);
    assert_eq!(
        (s.method.as_str(), s.path.as_str()),
        ("PUT", "/echo-all/b?x=1")
    );
    assert!(s.req_edit.hand);
    assert!(!s.req_edit.rules);
    assert_eq!(flow.req_hold, Some(HoldOutcome::Edited));
    assert_eq!(header(&flow.req_headers, "x-a"), Some(&b"2"[..]));
    let original = flow.req_original.as_ref().expect("the device's version");
    assert!(original.head.starts_with("POST /echo-all/a HTTP/1.1\r\n"));
    assert!(original.head.contains("x-a: 1\r\n"));
    assert_eq!(original.body.as_deref(), Some(&b"hello"[..]));
    assert!(original.body_changed, "the edit changed the body");
    // The flow stores what went on the wire.
    assert_eq!(stored_body(&rig, s.id, Side::Request), b"changed body");
    assert_eq!(s.req_size, 12);
}

#[tokio::test]
async fn edited_request_gets_a_correct_content_length() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;

    // A new body: the stale Content-Length and a typed Transfer-Encoding go.
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/echo-all/len", server.port);
    let task = tokio::spawn(async move {
        client
            .post(url)
            .body("12345")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    });
    let item = held_one(&hub).await;
    assert!(
        item.head.contains("content-length: 5\r\n"),
        "{:?}",
        item.head
    );
    let head = item.head.replace(
        "\r\n\r\n",
        "\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
    );
    hub.decide(DEVICE, item.id, edited(head, Some("twenty characters!!!")))
        .unwrap();
    let echo = task.await.unwrap();
    assert!(echo.contains("content-length: 20\n"), "{echo}");
    assert_eq!(echo.matches("content-length").count(), 1, "{echo}");
    assert!(!echo.contains("transfer-encoding"), "{echo}");
    assert!(echo.ends_with("\n\ntwenty characters!!!"), "{echo}");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(
        header(&flow.req_headers, "content-length"),
        Some(&b"20"[..])
    );

    // A GET with no body gets no Content-Length, whatever was typed.
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/echo-all/get", server.port);
    let task =
        tokio::spawn(async move { client.get(url).send().await.unwrap().text().await.unwrap() });
    let item = held_one(&hub).await;
    let head = item
        .head
        .replace("\r\n\r\n", "\r\nContent-Length: 10\r\n\r\n");
    hub.decide(DEVICE, item.id, edited(head, None)).unwrap();
    let echo = task.await.unwrap();
    assert!(echo.starts_with("GET /echo-all/get\n"), "{echo}");
    assert!(!echo.contains("content-length"), "{echo}");
}

#[tokio::test]
async fn edited_host_header_keeps_the_destination() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let other = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/echo-all/host", server.port);
    let task =
        tokio::spawn(async move { client.get(url).send().await.unwrap().text().await.unwrap() });
    let item = held_one(&hub).await;
    let want = format!("host: 127.0.0.1:{}\r\n", server.port);
    assert!(item.head.contains(&want), "{:?}", item.head);
    let head = item
        .head
        .replace(&want, &format!("host: 127.0.0.1:{}\r\n", other.port));
    hub.decide(DEVICE, item.id, edited(head, None)).unwrap();

    let echo = task.await.unwrap();
    assert_eq!(
        server.hits(),
        1,
        "the request went where the device sent it"
    );
    assert_eq!(other.hits(), 0);
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.host, "127.0.0.1");
    // The flow shows the Host the server got.
    let sent = String::from_utf8(header(&flow.req_headers, "host").unwrap().to_vec()).unwrap();
    assert!(echo.contains(&format!("host: {sent}\n")), "{echo} / {sent}");
}

#[tokio::test]
async fn absolute_target_in_an_edit_is_refused() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap().status() });
    let item = held_one(&hub).await;

    let head = item.head.replacen(
        "GET /hello ",
        &format!("GET http://127.0.0.1:{}/hello ", server.port),
        1,
    );
    let err = hub.decide(DEVICE, item.id, edited(head, None)).unwrap_err();
    assert_eq!(err, DecideError::Invalid(EditError::AbsoluteTarget));
    assert!(
        err.to_string()
            .contains("The server can't be changed here; use the Repeater"),
        "{err}"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.hits(), 0, "nothing was sent");
    assert_eq!(hub.held(DEVICE).len(), 1, "still held");

    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), 200);
}

#[tokio::test]
async fn dropped_request_gets_502_and_an_error_flow() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move {
        let res = client.get(url).send().await.unwrap();
        (res.status(), res.text().await.unwrap())
    });
    let item = held_one(&hub).await;
    hub.decide(DEVICE, item.id, Verdict::Drop).unwrap();
    let (status, text) = task.await.unwrap();
    assert_eq!(status, 502);
    assert_eq!(
        text.trim_end(),
        "AndroidEmulator's proxy dropped this request in Intercept."
    );
    assert_eq!(server.hits(), 0);
    let flow = finished(&rig, item.flow).await;
    assert_eq!(
        flow.summary.state,
        FlowState::Error("Dropped in Intercept".into())
    );
    assert_eq!(flow.req_hold, Some(HoldOutcome::Dropped));
}

#[tokio::test]
async fn response_is_held_only_when_opted_in() {
    let rig = rig().await;
    let server = support::http_server().await;
    let url = format!("http://127.0.0.1:{}/hello", server.port);

    // Requests and responses off: nothing pauses.
    let hub = hub_with(
        &rig,
        InterceptConfig {
            requests: false,
            ..config()
        },
    );
    let res = rig.client().get(&url).send().await.unwrap();
    assert_eq!(res.text().await.unwrap(), "hello");
    let first = rig.finished_flow().await;
    assert_eq!((first.req_hold, first.res_hold), (None, None));

    // Responses on: the response pauses after the server answered.
    hub.set_config(
        DEVICE,
        Some(InterceptConfig {
            requests: false,
            responses: true,
            ..config()
        }),
    );
    let client = rig.client();
    let u = url.clone();
    let task = tokio::spawn(async move { client.get(u).send().await.unwrap() });
    let item = held_one(&hub).await;
    assert_eq!(item.kind, HeldKind::Response);
    assert_eq!(server.hits(), 2);
    assert!(
        item.head.starts_with("HTTP/1.1 200 OK\r\n"),
        "{:?}",
        item.head
    );
    assert_eq!(item.body, HeldBody::Text("hello".into()));
    assert_eq!(item.summary.status, Some(200));
    assert!(!task.is_finished());
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    let res = task.await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(
        (flow.req_hold, flow.res_hold),
        (None, Some(HoldOutcome::Forwarded))
    );
}

#[tokio::test]
async fn edited_response_reaches_the_client() {
    let rig = rig().await;
    let hub = hub_with(
        &rig,
        InterceptConfig {
            requests: false,
            responses: true,
            ..config()
        },
    );
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap() });
    let item = held_one(&hub).await;
    let head = item.head.replace(
        "HTTP/1.1 200 OK\r\n",
        "HTTP/1.1 201 Created\r\nx-edited: yes\r\n",
    );
    hub.decide(DEVICE, item.id, edited(head, Some("changed!")))
        .unwrap();

    let res = task.await.unwrap();
    assert_eq!(res.status(), 201);
    assert_eq!(res.headers()["x-edited"], "yes");
    assert_eq!(res.headers()["content-length"], "8");
    assert_eq!(res.text().await.unwrap(), "changed!");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(flow.summary.status, Some(201));
    assert!(flow.summary.res_edit.hand);
    assert!(!flow.summary.req_edit.is_edited());
    assert_eq!(flow.res_hold, Some(HoldOutcome::Edited));
    let original = flow.res_original.as_ref().unwrap();
    assert!(original.head.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(original.body.as_deref(), Some(&b"hello"[..]));
    assert!(original.body_changed, "the edit changed the body");
    assert_eq!(
        stored_body(&rig, flow.summary.id, Side::Response),
        b"changed!"
    );
}

#[tokio::test]
async fn dropped_response_gets_502() {
    let rig = rig().await;
    let hub = hub_with(
        &rig,
        InterceptConfig {
            requests: false,
            responses: true,
            ..config()
        },
    );
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move {
        let res = client.get(url).send().await.unwrap();
        (res.status(), res.text().await.unwrap())
    });
    let item = held_one(&hub).await;
    hub.decide(DEVICE, item.id, Verdict::Drop).unwrap();
    let (status, text) = task.await.unwrap();
    assert_eq!(status, 502);
    assert_eq!(
        text.trim_end(),
        "AndroidEmulator's proxy dropped this response in Intercept."
    );
    let flow = finished(&rig, item.flow).await;
    assert_eq!(
        flow.summary.state,
        FlowState::Error("Dropped in Intercept".into())
    );
    assert_eq!(flow.res_hold, Some(HoldOutcome::Dropped));
}

#[tokio::test]
async fn held_large_upload_is_head_only_and_forwarded_whole() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::https_server(&rig.server_ca).await;
    let body: Vec<u8> = (0..5 * 1024 * 1024u32)
        .map(|i| (i * 7 % 251) as u8)
        .collect();
    let want = support::sha256_hex(&body);
    let client = rig.client();
    let url = format!("https://localhost:{}/echo-hash", server.port);
    let task = tokio::spawn(async move {
        client
            .post(url)
            .body(body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    });
    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::TooLarge);
    // A new body is refused; the head can still be edited.
    let err = hub
        .decide(DEVICE, item.id, edited(item.head.to_string(), Some("x")))
        .unwrap_err();
    assert_eq!(err, DecideError::BodyNotEditable);
    let head = item.head.replace("\r\n\r\n", "\r\nx-big: 1\r\n\r\n");
    hub.decide(DEVICE, item.id, edited(head, None)).unwrap();

    assert_eq!(task.await.unwrap(), want, "the server got it whole");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(flow.summary.req_size, 5 * 1024 * 1024);
    assert!(flow.summary.req_edit.hand);
    let original = flow.req_original.as_ref().unwrap();
    assert_eq!(original.body, None, "a body over 1 MiB isn't kept");
    assert_eq!(header(&flow.req_headers, "x-big"), Some(&b"1"[..]));
}

#[tokio::test]
async fn pause_when_false_passes_through() {
    let rig = rig().await;
    let hub = hub_with(
        &rig,
        InterceptConfig {
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                facts.side == Side::Request
                    && facts
                        .body
                        .is_some_and(|b| b.windows(6).any(|w| w == b"secret"))
            })),
            uses_body: (true, true),
            head_when: None,
            ..config()
        },
    );
    let server = support::http_server().await;
    let url = format!("http://127.0.0.1:{}/echo-hash", server.port);
    let res = rig
        .client()
        .post(&url)
        .body("nothing")
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.text().await.unwrap(),
        support::sha256_hex(b"nothing"),
        "passed unchanged"
    );
    let flow = rig.finished_flow().await;
    assert_eq!(flow.req_hold, None);
    assert!(hub.held(DEVICE).is_empty());

    // The condition sees the body.
    let client = rig.client();
    let task = tokio::spawn(async move { client.post(url).body("a secret").send().await.unwrap() });
    let item = held_one(&hub).await;
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap().status(), 200);
}

#[tokio::test]
async fn static_paths_are_skipped() {
    let rig = rig().await;
    let hub = hub_with(
        &rig,
        InterceptConfig {
            skip_static: Arc::new(|path: &str| path.ends_with(".png")),
            ..config()
        },
    );
    let server = support::http_server().await;
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/a.png?v=1", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404, "the server answered: not held");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.req_hold, None);

    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap() });
    let item = held_one(&hub).await;
    assert!(item.head.starts_with("GET /hello "));
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn package_condition_waits_for_the_connection_app() {
    let mut rig = rig().await;
    let hub = hub_with(
        &rig,
        InterceptConfig {
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                matches!(facts.summary.package_label(), "com.example" | "unknown")
            })),
            waits_for_package: true,
            ..config()
        },
    );
    let server = support::http_server().await;
    let url = format!("http://127.0.0.1:{}/hello", server.port);

    // Set a second after the request: the condition waits and sees it.
    let client = rig.client();
    let u = url.clone();
    let task = tokio::spawn(async move { client.get(u).send().await.unwrap() });
    let accept = rig.accepts.recv().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(hub.held(DEVICE).is_empty(), "waiting for the app");
    rig.store
        .set_package_for_conn(DEVICE, accept.conn, "com.example".into());
    let item = held_one(&hub).await;
    assert_eq!(item.summary.package.as_deref(), Some("com.example"));
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    task.await.unwrap();

    // Never set: decided as `unknown` after 2.5 s.
    let client = rig.client();
    let started = Instant::now();
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap() });
    let item = held_one(&hub).await;
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(2400), "{waited:?}");
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    assert_eq!(item.summary.package, None);
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn client_disconnect_while_held_records_cancelled() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", rig.port))
        .await
        .unwrap();
    let head = format!(
        "GET http://127.0.0.1:{p}/hello HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\n\r\n",
        p = server.port
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    let item = held_one(&hub).await;
    let before = hub.version();

    drop(tcp);
    eventually(10, || hub.held(DEVICE).is_empty().then_some(())).await;
    assert!(hub.version() > before);
    assert!(matches!(
        hub.decide(DEVICE, item.id, Verdict::Forward),
        Err(DecideError::Gone)
    ));
    let flow = finished(&rig, item.flow).await;
    assert!(
        matches!(&flow.summary.state, FlowState::Error(_)),
        "{:?}",
        flow.summary.state
    );
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn auto_forwarded_flow_says_so() {
    let rig = rig().await;
    rig.engine
        .set_auto_forward_floor(Duration::from_millis(200));
    let hub = hub_with(
        &rig,
        InterceptConfig {
            auto_forward: Duration::from_millis(200),
            ..config()
        },
    );
    let server = support::http_server().await;
    let started = Instant::now();
    let res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/hello", server.port))
        .send()
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = rig.finished_flow().await;
    assert_eq!(flow.req_hold, Some(HoldOutcome::AutoForwarded));
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(hub.held(DEVICE).is_empty());
}

#[tokio::test]
async fn h2_request_is_held_and_edited() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::https_server(&rig.server_ca).await;
    let client = rig
        .client_builder()
        .http2_prior_knowledge()
        .build()
        .unwrap();
    let url = format!("https://localhost:{}/echo-all/a", server.port);
    let task = tokio::spawn(async move {
        let res = client.post(url).body("abc").send().await.unwrap();
        assert_eq!(res.version(), reqwest::Version::HTTP_2);
        res.text().await.unwrap()
    });
    let item = held_one(&hub).await;
    assert_eq!(item.summary.protocol, Some(Protocol::Http2));
    assert!(
        item.head.starts_with("POST /echo-all/a HTTP/1.1\r\n"),
        "{:?}",
        item.head
    );
    // The authority is shown as a Host line.
    assert!(
        item.head
            .contains(&format!("\r\nhost: localhost:{}\r\n", server.port))
            || item
                .head
                .contains(&format!("\r\nHost: localhost:{}\r\n", server.port)),
        "{:?}",
        item.head
    );
    assert_eq!(item.body, HeldBody::Text("abc".into()));
    let head = item.head.replace("POST /echo-all/a ", "POST /echo-all/h2 ");
    hub.decide(DEVICE, item.id, edited(head, Some("xyz")))
        .unwrap();

    let echo = task.await.unwrap();
    assert!(echo.starts_with("POST /echo-all/h2\n"), "{echo}");
    assert!(echo.ends_with("\n\nxyz"), "{echo}");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert_eq!(flow.summary.path, "/echo-all/h2");
    assert_eq!(flow.summary.protocol, Some(Protocol::Http2));
    assert!(flow.summary.req_edit.hand);
}

#[tokio::test]
async fn pass_through_streams_without_delay() {
    let rig = rig().await;
    // A condition on the head only, which doesn't match: nothing is read
    // ahead, on either side.
    let hub = hub_with(
        &rig,
        InterceptConfig {
            requests: true,
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                facts.summary.host == "never.example"
            })),
            ..responses_only()
        },
    );
    let server = support::http_server().await;
    let started = Instant::now();
    let mut res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/trickle", server.port))
        .send()
        .await
        .unwrap();
    let first = res.chunk().await.unwrap().unwrap();
    let waited = started.elapsed();
    assert!(first.starts_with(b"data: 1"), "{first:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    let mut n = 1;
    while res.chunk().await.unwrap().is_some() {
        n += 1;
    }
    assert_eq!(n, support::TRICKLE_CHUNKS);
    let flow = rig.finished_flow().await;
    assert_eq!((flow.req_hold, flow.res_hold), (None, None));
    assert!(hub.held(DEVICE).is_empty());
}

#[tokio::test]
async fn full_queue_does_not_buffer() {
    let rig = rig().await;
    let hub = hub_with(&rig, responses_only());
    let server = support::http_server().await;
    let client = rig.client();
    let mut tasks = Vec::new();
    for _ in 0..aemu_proxy::MAX_HELD {
        let client = client.clone();
        let url = format!("http://127.0.0.1:{}/hello", server.port);
        tasks.push(tokio::spawn(async move {
            client.get(url).send().await.unwrap().status()
        }));
    }
    eventually(20, || {
        (hub.held(DEVICE).len() == aemu_proxy::MAX_HELD).then_some(())
    })
    .await;

    // The queue is full: the stream passes at once, unread.
    let started = Instant::now();
    let mut res = rig
        .client()
        .get(format!("http://127.0.0.1:{}/trickle", server.port))
        .send()
        .await
        .unwrap();
    let first = res.chunk().await.unwrap().unwrap();
    let waited = started.elapsed();
    assert!(first.starts_with(b"data: 1"), "{first:?}");
    assert!(waited < Duration::from_secs(1), "{waited:?}");
    assert_eq!(hub.passed_unpaused(DEVICE), 1);

    hub.forward_all(DEVICE);
    for t in tasks {
        assert_eq!(t.await.unwrap(), 200);
    }
}

#[tokio::test]
async fn buffer_budget_exhausted_holds_head_only() {
    let rig = rig().await;
    // Room for one body read at a time.
    rig.engine
        .set_intercept_buffer_budget(aemu_proxy::MAX_EDIT_BODY);
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let url = format!("http://127.0.0.1:{}/echo-hash", server.port);
    let post = |body: &'static str| {
        let client = rig.client();
        let url = url.clone();
        tokio::spawn(async move {
            let res = client.post(url).body(body).send().await.unwrap();
            res.text().await.unwrap()
        })
    };

    let first = post("first");
    let a = held_one(&hub).await;
    assert_eq!(a.body, HeldBody::Text("first".into()));
    // The first holds the budget: the second is held head-only.
    let second = post("second");
    let b = eventually(20, || {
        let held = hub.held(DEVICE);
        (held.len() == 2).then(|| held[1].clone())
    })
    .await;
    assert_eq!(b.body, HeldBody::TooLarge);

    // A condition on the body can't see one now: it doesn't match.
    hub.set_config(
        DEVICE,
        Some(InterceptConfig {
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                facts
                    .body
                    .is_none_or(|b| b.windows(6).any(|w| w == b"secret"))
            })),
            uses_body: (true, true),
            head_when: None,
            ..config()
        }),
    );
    let third = post("a secret");
    assert_eq!(
        third.await.unwrap(),
        support::sha256_hex(b"a secret"),
        "passed"
    );
    assert_eq!(hub.held(DEVICE).len(), 2);

    hub.forward_all(DEVICE);
    assert_eq!(first.await.unwrap(), support::sha256_hex(b"first"));
    assert_eq!(second.await.unwrap(), support::sha256_hex(b"second"));
    // Every reservation went back: a new body is read again.
    hub.set_config(DEVICE, Some(config()));
    let fourth = post("fourth");
    let d = held_one(&hub).await;
    assert_eq!(d.body, HeldBody::Text("fourth".into()));
    hub.forward_all(DEVICE);
    assert_eq!(fourth.await.unwrap(), support::sha256_hex(b"fourth"));
}

#[tokio::test]
async fn held_item_is_released_when_the_listener_stops() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.map(|r| r.status()) });
    let item = held_one(&hub).await;

    rig.engine.stop_listener(DEVICE).await;
    eventually(10, || hub.held(DEVICE).is_empty().then_some(())).await;
    let flow = finished(&rig, item.flow).await;
    assert!(
        matches!(&flow.summary.state, FlowState::Error(_)),
        "{:?}",
        flow.summary.state
    );
    assert!(
        task.await.unwrap().is_err(),
        "the device's connection was cut"
    );
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn headers_named_in_connection_are_dropped_from_an_edit() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/echo-all/c", server.port);
    let task =
        tokio::spawn(async move { client.get(url).send().await.unwrap().text().await.unwrap() });
    let item = held_one(&hub).await;
    let head = item.head.replace(
        "\r\n\r\n",
        "\r\nConnection: x-hop, keep-alive\r\nx-hop: 1\r\nx-end: 2\r\n\r\n",
    );
    hub.decide(DEVICE, item.id, edited(head, None)).unwrap();
    let echo = task.await.unwrap();
    assert!(echo.contains("x-end: 2\n"), "{echo}");
    assert!(!echo.contains("x-hop"), "{echo}");
    let flow = finished(&rig, item.flow).await;
    assert_eq!(header(&flow.req_headers, "x-hop"), None);
}

#[tokio::test]
async fn budget_stays_with_a_body_the_client_has_not_read() {
    let rig = rig().await;
    // Room for one body read at a time.
    rig.engine
        .set_intercept_buffer_budget(aemu_proxy::MAX_EDIT_BODY);
    // Every response is read for a body condition that never matches, so
    // each passes on, resumed from what was read.
    let hub = hub_with(
        &rig,
        InterceptConfig {
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                facts.body.is_some_and(|b| b.starts_with(b"never"))
            })),
            uses_body: (true, true),
            head_when: None,
            ..responses_only()
        },
    );
    let server = support::http_server().await;
    // A long body the client never reads: its buffered prefix can't leave.
    let unread = rig
        .client()
        .get(format!("http://127.0.0.1:{}/endless", server.port))
        .send()
        .await
        .unwrap();
    assert_eq!(unread.status(), 200);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The budget is still taken: an item to hold is held head-only.
    hub.set_config(DEVICE, Some(responses_only()));
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    let get = |url: String| {
        let client = rig.client();
        tokio::spawn(async move { client.get(url).send().await.unwrap().text().await.unwrap() })
    };
    let task = get(url.clone());
    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::TooLarge);
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), "hello");

    // Once the client lets go of the unread body, the budget is back.
    drop(unread);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let task = get(url);
    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::Text("hello".into()));
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), "hello");
}

/// A whole body (under the edit cap) read for a body condition that
/// doesn't match, passed on to a client that never reads it: the budget
/// stays taken until the client lets go.
///
/// Over h2 with a 64 KiB window (the h2 default), flow control holds the
/// rest back. Over h1 the relay's loopback sockets auto-tune up to 4 MiB
/// of kernel buffers and take the whole body, so `collect.rs` checks h1
/// against hyper directly (`keeping_holds_while_an_h1_peer_does_not_read`).
#[tokio::test]
async fn whole_unread_body_keeps_the_budget_over_h2() {
    let rig = rig().await;
    rig.engine
        .set_intercept_buffer_budget(aemu_proxy::MAX_EDIT_BODY);
    let hub = hub_with(
        &rig,
        InterceptConfig {
            when: Some(Arc::new(|facts: &aemu_proxy::PauseFacts<'_>| {
                facts.body.is_some_and(|b| b.starts_with(b"never"))
            })),
            uses_body: (true, true),
            head_when: None,
            ..responses_only()
        },
    );
    let plain = support::http_server().await;
    let tls = support::https_server(&rig.server_ca).await;
    let client = rig
        .client_builder()
        .http2_prior_knowledge()
        .http2_initial_stream_window_size(65_535)
        .http2_initial_connection_window_size(65_535)
        .build()
        .unwrap();
    let unread = client
        .get(format!("https://localhost:{}/big", tls.port))
        .send()
        .await
        .unwrap();
    assert_eq!(unread.version(), reqwest::Version::HTTP_2);
    assert_eq!(unread.status(), 200);
    assert_eq!(
        unread.content_length(),
        Some(support::BIG_BODY as u64),
        "the exact length still goes out"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Still unsent, so still in the budget: the next item is head-only.
    hub.set_config(DEVICE, Some(responses_only()));
    let url = format!("http://127.0.0.1:{}/hello", plain.port);
    let get = |url: String| {
        let client = rig.client();
        tokio::spawn(async move { client.get(url).send().await.unwrap().text().await.unwrap() })
    };
    let task = get(url.clone());
    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::TooLarge);
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), "hello");

    // The client lets go: the budget is back.
    drop((unread, client));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let task = get(url);
    let item = held_one(&hub).await;
    assert_eq!(item.body, HeldBody::Text("hello".into()));
    hub.decide(DEVICE, item.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), "hello");
}

#[tokio::test]
async fn a_draining_listener_passes_requests_on_an_old_connection() {
    let rig = rig().await;
    let hub = hub_with(&rig, config());
    let server = support::http_server().await;
    let client = rig.client();
    let url = format!("http://127.0.0.1:{}/hello", server.port);
    // The first request opens the keep-alive connection (held, forwarded).
    let (c, u) = (client.clone(), url.clone());
    let task = tokio::spawn(async move { c.get(u).send().await.unwrap().status() });
    let first = held_one(&hub).await;
    hub.decide(DEVICE, first.id, Verdict::Forward).unwrap();
    assert_eq!(task.await.unwrap(), 200);
    // The listener is about to stop: nothing it serves is held again,
    // though Intercept stays on for the device.
    rig.engine.start_draining(DEVICE);
    let res = tokio::time::timeout(Duration::from_secs(5), client.get(url).send())
        .await
        .expect("not held")
        .unwrap();
    assert_eq!(res.status(), 200);
    assert!(hub.held(DEVICE).is_empty());
    let flows = rig.finished_flows(2).await;
    let old = flows.iter().find(|f| f.summary.id == first.flow).unwrap();
    let new = flows.iter().find(|f| f.summary.id != first.flow).unwrap();
    assert_eq!(new.summary.conn, old.summary.conn, "the same connection");
    assert_eq!(new.req_hold, None);
    assert_eq!(
        hub.passed_unpaused(DEVICE),
        0,
        "not counted as a full queue"
    );
}

/// A condition that holds nothing and records what it was shown: the side
/// and whether the body had been read.
type Seen = Arc<std::sync::Mutex<Vec<(Side, bool)>>>;

fn recording_when(seen: &Seen) -> aemu_proxy::PauseWhen {
    let seen = Arc::clone(seen);
    Arc::new(move |facts: &aemu_proxy::PauseFacts<'_>| {
        seen.lock()
            .unwrap()
            .push((facts.side, facts.body.is_some()));
        false
    })
}

async fn one_post_through(rig: &Rig) {
    let server = support::http_server().await;
    let url = format!("http://127.0.0.1:{}/echo-hash", server.port);
    let res = rig.client().post(url).body("payload").send().await.unwrap();
    assert_eq!(res.status(), 200);
    let flow = rig.finished_flow().await;
    assert_eq!((flow.req_hold, flow.res_hold), (None, None));
}

#[tokio::test]
async fn req_only_body_query_never_buffers_responses() {
    let rig = rig().await;
    let seen = Seen::default();
    hub_with(
        &rig,
        InterceptConfig {
            responses: true,
            when: Some(recording_when(&seen)),
            uses_body: (true, false),
            ..config()
        },
    );
    one_post_through(&rig).await;
    let seen = seen.lock().unwrap().clone();
    assert!(seen.contains(&(Side::Request, true)), "{seen:?}");
    assert!(seen.contains(&(Side::Response, false)), "{seen:?}");
    assert!(!seen.contains(&(Side::Response, true)), "{seen:?}");
}

#[tokio::test]
async fn header_only_query_never_buffers() {
    let rig = rig().await;
    let seen = Seen::default();
    hub_with(
        &rig,
        InterceptConfig {
            responses: true,
            when: Some(recording_when(&seen)),
            uses_body: (false, false),
            ..config()
        },
    );
    one_post_through(&rig).await;
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|(_, read)| !read), "{seen:?}");
}

#[tokio::test]
async fn failing_meta_part_never_buffers() {
    let rig = rig().await;
    let seen = Seen::default();
    let head_seen = Seen::default();
    hub_with(
        &rig,
        InterceptConfig {
            responses: true,
            when: Some(recording_when(&seen)),
            head_when: Some(recording_when(&head_seen)),
            uses_body: (true, true),
            ..config()
        },
    );
    one_post_through(&rig).await;
    assert!(seen.lock().unwrap().is_empty(), "the full condition ran");
    let head_seen = head_seen.lock().unwrap().clone();
    assert!(!head_seen.is_empty());
    assert!(head_seen.iter().all(|(_, read)| !read), "{head_seen:?}");
}
