//! Remove HSTS in the live proxy path, all on 127.0.0.1: a reqwest client
//! sends through a listener to a local HTTPS server whose `/hsts` route
//! sets `Strict-Transport-Security` twice.

mod support;

use std::sync::Arc;

use aemu_proxy::{DEFAULT_AUTO_FORWARD, FlowState, HeldKind, InterceptConfig, Verdict};
use support::{DEVICE, Rig, eventually, rig};

const HSTS_RULE: &str = "Remove HSTS";

async fn fetch(rig: &Rig, port: u16, path: &str) -> reqwest::Response {
    rig.client()
        .get(format!("https://localhost:{port}{path}"))
        .send()
        .await
        .unwrap()
}

fn has_hsts(res: &reqwest::Response) -> bool {
    res.headers().contains_key("strict-transport-security")
}

#[tokio::test]
async fn hsts_header_is_removed_when_on() {
    let rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    let server = support::https_server(&rig.server_ca).await;
    let res = fetch(&rig, server.port, "/hsts").await;
    assert_eq!(res.status(), 200);
    assert!(!has_hsts(&res), "{:?}", res.headers());
    assert_eq!(res.text().await.unwrap(), "secure");

    let flow = rig.finished_flow().await;
    assert_eq!(flow.summary.state, FlowState::Complete);
    assert!(flow.summary.res_edit.rules);
    assert!(!flow.summary.res_edit.hand);
    assert_eq!(flow.rules_applied, vec![HSTS_RULE.to_string()]);
    assert!(
        !flow
            .res_headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("strict-transport-security"))
    );
    let original = flow.res_original.as_ref().expect("the server's head");
    let head = original.head.to_ascii_lowercase();
    assert!(
        head.contains("strict-transport-security: max-age=31536000\r\n"),
        "{:?}",
        original.head
    );
    assert!(head.contains("max-age=1; includesubdomains"));
    assert_eq!(original.body, None);
    assert!(!original.body_changed, "Remove HSTS changes the head only");
}

#[tokio::test]
async fn hsts_is_kept_when_off() {
    let rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    rig.engine.set_strip_hsts(DEVICE, false);
    // Another device's option doesn't apply to this one.
    rig.engine.set_strip_hsts("other", true);
    let server = support::https_server(&rig.server_ca).await;
    let res = fetch(&rig, server.port, "/hsts").await;
    assert_eq!(
        res.headers()
            .get_all("strict-transport-security")
            .iter()
            .count(),
        2
    );
    let flow = rig.finished_flow().await;
    assert!(!flow.summary.res_edit.is_edited());
    assert!(flow.rules_applied.is_empty());
    assert!(flow.res_original.is_none());
}

#[tokio::test]
async fn response_without_hsts_is_not_marked_edited() {
    let rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    let server = support::https_server(&rig.server_ca).await;
    let res = fetch(&rig, server.port, "/hello").await;
    assert_eq!(res.text().await.unwrap(), "hello");
    let flow = rig.finished_flow().await;
    assert!(!flow.summary.res_edit.is_edited());
    assert!(flow.rules_applied.is_empty());
    assert!(flow.res_original.is_none());
}

#[tokio::test]
async fn strip_hsts_survives_a_listener_restart() {
    let mut rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    // A rotate or upstream change: make-before-break onto a new listener.
    let standby = rig
        .engine
        .start_standby(DEVICE, rig.proxy_ca.issuer(), rig.proxy_ca.expires)
        .await
        .unwrap();
    rig.port = rig.engine.promote(DEVICE, standby).await;
    let server = support::https_server(&rig.server_ca).await;
    let res = fetch(&rig, server.port, "/hsts").await;
    assert!(!has_hsts(&res), "{:?}", res.headers());
    // And a plain restart on a new port.
    rig.port = rig
        .engine
        .start_listener(DEVICE, rig.proxy_ca.issuer(), rig.proxy_ca.expires)
        .await
        .unwrap();
    let res = fetch(&rig, server.port, "/hsts").await;
    assert!(!has_hsts(&res), "{:?}", res.headers());
    let flows = rig.finished_flows(2).await;
    assert!(flows.iter().all(|f| f.summary.res_edit.rules));
}

#[tokio::test]
async fn held_response_shows_the_stripped_head() {
    let rig = rig().await;
    rig.engine.set_strip_hsts(DEVICE, true);
    let hub = rig.engine.intercept();
    hub.set_config(
        DEVICE,
        Some(InterceptConfig {
            requests: false,
            responses: true,
            skip_static: Arc::new(|_| false),
            auto_forward: DEFAULT_AUTO_FORWARD,
            when: None,
            uses_body: (false, false),
            head_when: None,
            waits_for_package: false,
        }),
    );
    let server = support::https_server(&rig.server_ca).await;
    let client = rig.client();
    let url = format!("https://localhost:{}/hsts", server.port);
    let task = tokio::spawn(async move { client.get(url).send().await.unwrap() });
    let item = eventually(20, || {
        let held = hub.held(DEVICE);
        (held.len() == 1).then(|| held[0].clone())
    })
    .await;
    assert_eq!(item.kind, HeldKind::Response);
    assert!(
        !item
            .head
            .to_ascii_lowercase()
            .contains("strict-transport-security"),
        "{:?}",
        item.head
    );
    // Forwarded with a hand edit on top: both marks, the server's head kept.
    let head = item.head.replace("\r\n\r\n", "\r\nx-hand: 1\r\n\r\n");
    hub.decide(DEVICE, item.id, Verdict::Edited { head, body: None })
        .unwrap();
    let res = task.await.unwrap();
    assert!(!has_hsts(&res));
    assert_eq!(res.headers().get("x-hand").unwrap(), "1");
    let flow = rig.finished_flow().await;
    assert!(flow.summary.res_edit.rules && flow.summary.res_edit.hand);
    assert_eq!(flow.rules_applied, vec![HSTS_RULE.to_string()]);
    let original = flow.res_original.as_ref().unwrap();
    assert!(
        original
            .head
            .to_ascii_lowercase()
            .contains("strict-transport-security: max-age=31536000")
    );
}
