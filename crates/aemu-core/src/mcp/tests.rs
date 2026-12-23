//! The AI connection's switch, port, token, activity and logs (M7 T40).

use std::sync::Mutex;
use std::sync::mpsc::Receiver;

use aemu_platform::{AppPaths, FileKeyStore, KeyStore};

use super::*;

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
const TOOLS_LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

fn setup() -> (tempfile::TempDir, AppPaths) {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(dir.path().join("data"));
    (dir, paths)
}

/// The last `McpState` among the events so far: `(on, port, error)`.
fn last_state(rx: &Receiver<Event>) -> (bool, u16, Option<String>) {
    rx.try_iter()
        .filter_map(|e| match e {
            Event::McpState { on, port, error } => Some((on, port, error)),
            _ => None,
        })
        .last()
        .expect("an McpState")
}

/// The token the core keeps.
fn kept_token(core: &SharedCore) -> String {
    let stored = core.keys.get(MCP_TOKEN_ACCOUNT).unwrap().expect("a token");
    String::from_utf8(stored.expose().to_vec()).unwrap()
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

async fn post(
    port: u16,
    token: &str,
    session: Option<&str>,
    body: &'static str,
) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/mcp"))
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(body);
    if let Some(s) = session {
        req = req
            .header("MCP-Session-Id", s)
            .header("MCP-Protocol-Version", "2025-11-25");
    }
    req.send().await.unwrap()
}

#[tokio::test]
async fn off_at_every_start_even_if_on_before_quit() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths.clone());
    emit_initial(&core);
    assert_eq!(last_state(&rx), (false, 0, None), "off, no port yet");
    apply(&core, McpCommand::On).await;
    let (on, port, error) = last_state(&rx);
    assert!(on, "{error:?}");
    // Quit with it on; the next start is off all the same.
    quit(&core).await;
    drop(core);
    let (core, rx) = crate::test_core(paths.clone());
    emit_initial(&core);
    assert_eq!(last_state(&rx), (false, port, None), "off, the kept port");
    assert!(core.mcp.server.lock().await.is_none());
    assert!(port_is_free(port), "nothing listens");
    let text = std::fs::read_to_string(&paths.settings_file).unwrap();
    assert!(!text.contains("on ="), "{text}");
}

#[tokio::test]
async fn port_chosen_once_in_range_and_kept() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths.clone());
    assert_eq!(core.settings().mcp.port, None);
    apply(&core, McpCommand::On).await;
    let (on, port, _) = last_state(&rx);
    assert!(on);
    assert!(MCP_PORT_RANGE.contains(&port), "{port}");
    assert_eq!(core.settings().mcp.port, Some(port));
    apply(&core, McpCommand::Off).await;
    apply(&core, McpCommand::On).await;
    assert_eq!(last_state(&rx).1, port, "the same port again");
    quit(&core).await;
    drop(core);
    // Kept across runs.
    let (core, _rx) = crate::test_core(paths);
    assert_eq!(core.settings().mcp.port, Some(port));
    // Set port: kept while off, refused while on and below 1024.
    let (core, rx) = (core, _rx);
    apply(&core, McpCommand::SetPort(50001)).await;
    assert_eq!(last_state(&rx), (false, 50001, None));
    apply(&core, McpCommand::SetPort(80)).await;
    let (_, port, error) = last_state(&rx);
    assert_eq!(port, 50001);
    assert!(error.unwrap().contains("1024"));
}

#[tokio::test]
async fn port_in_use_error_names_port_no_fallback() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    apply(&core, McpCommand::SetPort(port)).await;
    apply(&core, McpCommand::On).await;
    let (on, shown, error) = last_state(&rx);
    assert!(!on, "never on another port");
    assert_eq!(shown, port);
    let error = error.expect("an error");
    assert!(error.contains(&port.to_string()), "{error}");
    assert_eq!(core.settings().mcp.port, Some(port), "the port is kept");
    assert!(core.mcp.server.lock().await.is_none());
}

#[tokio::test]
async fn token_kept_in_file_keystore_never_in_settings() {
    let (_dir, paths) = setup();
    // The app's store: an owner-only file under <data>/keys/.
    let store = FileKeyStore::new(paths.keys.clone());
    let first = load_or_create(&store).unwrap();
    let file = paths.keys.join(format!("{MCP_TOKEN_ACCOUNT}.key"));
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        first.expose(),
        "kept as the account's file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(first.expose().len(), 64);
    assert!(first.expose().bytes().all(|b| b.is_ascii_hexdigit()));
    // Kept, not per run.
    assert_eq!(load_or_create(&store).unwrap().expose(), first.expose());
    // A damaged entry is replaced by a new token.
    store.put(MCP_TOKEN_ACCOUNT, b"not a token").unwrap();
    let again = load_or_create(&store).unwrap();
    assert_ne!(again.expose(), first.expose());
    assert_eq!(again.expose().len(), 64);
    assert_eq!(format!("{again:?}"), "McpToken(redacted)");

    // Turned on through the core: the token is in the key store, never
    // in the settings file or an event.
    let (core, rx) = crate::test_core(paths.clone());
    apply(&core, McpCommand::On).await;
    let token = kept_token(&core);
    let events: Vec<Event> = rx.try_iter().collect();
    assert!(!format!("{events:?}").contains(&token));
    let text = std::fs::read_to_string(&paths.settings_file).unwrap();
    assert!(!text.contains(&token), "{text}");
    assert!(!text.contains("token"), "{text}");
    quit(&core).await;
}

#[tokio::test]
async fn copy_details_after_confirm_as_copy_secret() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    apply(&core, McpCommand::CopyDetails).await;
    let events: Vec<Event> = rx.try_iter().collect();
    let token = kept_token(&core);
    let port = core.settings().mcp.port.expect("a port picked");
    let copied = events
        .iter()
        .find_map(|e| match e {
            Event::CopySecret { text, note } => Some((text.expose().to_owned(), note.clone())),
            _ => None,
        })
        .expect("a CopySecret");
    assert_eq!(
        copied.0,
        format!("http://127.0.0.1:{port}/mcp\nAuthorization: Bearer {token}")
    );
    assert_eq!(copied.1, DETAILS_COPIED);
    assert!(!copied.1.contains(&token));
    // Nothing else carries it, and the event's Debug hides it.
    assert!(!format!("{events:?}").contains(&token));
    assert!(
        events
            .iter()
            .all(|e| !matches!(e, Event::Clipboard(_) | Event::Error(_)))
    );
    // The confirm's words.
    assert_eq!(
        COPY_CONFIRM,
        "Anyone with this token can read your devices, apps, traffic and code through the AI connection while it is on"
    );
}

#[tokio::test]
async fn replace_token_ends_sessions() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    apply(&core, McpCommand::On).await;
    let (on, port, _) = last_state(&rx);
    assert!(on);
    let old = kept_token(&core);
    let r = post(port, &old, None, INIT).await;
    assert_eq!(r.status(), 200);
    let session = r
        .headers()
        .get("mcp-session-id")
        .expect("a session")
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        post(port, &old, Some(&session), TOOLS_LIST).await.status(),
        200
    );
    apply(&core, McpCommand::ReplaceToken).await;
    assert_eq!(last_state(&rx), (true, port, None));
    let new = kept_token(&core);
    assert_ne!(new, old, "a new token, kept");
    assert_eq!(
        post(port, &old, Some(&session), TOOLS_LIST).await.status(),
        401,
        "the old token no longer works"
    );
    assert_eq!(
        post(port, &new, Some(&session), TOOLS_LIST).await.status(),
        404,
        "the session ended"
    );
    assert_eq!(post(port, &new, None, INIT).await.status(), 200);
    quit(&core).await;
}

#[tokio::test]
async fn quit_and_off_stop_listener() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    apply(&core, McpCommand::On).await;
    let (_, port, _) = last_state(&rx);
    assert!(!port_is_free(port), "listening");
    apply(&core, McpCommand::Off).await;
    assert_eq!(last_state(&rx), (false, port, None));
    assert!(port_is_free(port), "Off frees the port");
    apply(&core, McpCommand::On).await;
    assert!(last_state(&rx).0);
    assert!(!port_is_free(port));
    quit(&core).await;
    assert!(port_is_free(port), "Quit frees the port");
    // It never comes back after quit.
    apply(&core, McpCommand::On).await;
    let (on, _, error) = last_state(&rx);
    assert!(!on);
    assert!(error.is_some());
    assert!(port_is_free(port));
}

#[tokio::test]
async fn activity_last_200_24_hour_memory_only() {
    let list = Mutex::new(VecDeque::new());
    let mut last = vec![];
    for i in 0..250 {
        last = record(
            &list,
            Activity {
                at_ms: i,
                tool: Some("list_devices".into()),
                bytes: 10,
                ok: true,
            },
        );
    }
    assert_eq!(last.len(), MAX_ACTIVITY);
    assert_eq!(last.first().map(|a| a.at_ms), Some(50), "the oldest go");
    assert_eq!(last.last().map(|a| a.at_ms), Some(249));

    // Through the core: a call shows up as McpActivity, and nothing of it
    // is written to the data folder.
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths.clone());
    apply(&core, McpCommand::On).await;
    let (_, port, _) = last_state(&rx);
    let token = kept_token(&core);
    assert_eq!(post(port, &token, None, INIT).await.status(), 200);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let entries = loop {
        if let Some(list) = rx.try_iter().find_map(|e| match e {
            Event::McpActivity(list) => Some(list),
            _ => None,
        }) {
            break list;
        }
        assert!(std::time::Instant::now() < deadline, "no activity");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(entries.len(), 1);
    assert!(entries[0].ok);
    quit(&core).await;
    let settings = std::fs::read_to_string(&paths.settings_file).unwrap();
    assert!(!settings.contains("activity"), "{settings}");
}

#[test]
fn logs_only_on_off_and_refusal_classes() {
    // The crate's shared capture; this thread's lines are this test's.
    let _ = crate::test_log::all();
    let thread = std::thread::current().id();
    // One thread: the server's tasks log on it too.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (old, new) = rt.block_on(async {
        let (_dir, paths) = setup();
        let (core, rx) = crate::test_core(paths);
        apply(&core, McpCommand::On).await;
        let (_, port, _) = last_state(&rx);
        let old = kept_token(&core);
        assert_eq!(post(port, &old, None, INIT).await.status(), 200);
        assert_eq!(post(port, "wrong", None, INIT).await.status(), 401);
        let r = reqwest::Client::new()
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .header("Authorization", format!("Bearer {old}"))
            .header("Origin", "http://evil.example")
            .header("Content-Type", "application/json")
            .body(INIT)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        apply(&core, McpCommand::CopyDetails).await;
        apply(&core, McpCommand::ReplaceToken).await;
        let new = kept_token(&core);
        apply(&core, McpCommand::Off).await;
        (old, new)
    });
    // Our crates only: the HTTP client's own lines are not the app's.
    let text = crate::test_log::of_thread(thread, "aemu");
    assert!(text.contains("AI connection on"), "{text}");
    assert!(text.contains("AI connection off"), "{text}");
    assert!(text.contains("status=401"), "{text}");
    assert!(text.contains("status=403"), "{text}");
    for secret in [
        old.as_str(),
        new.as_str(),
        "Bearer",
        "Authorization",
        "evil",
    ] {
        assert!(!text.contains(secret), "{secret:?} in {text}");
    }
    // No thread logged either token (the key store's blocking work too).
    let everything = crate::test_log::all().lock().unwrap().clone();
    assert!(!everything.contains(&old) && !everything.contains(&new));
    // Nothing but on, off and refusals by class.
    for line in text.lines() {
        assert!(
            line.contains("AI connection on")
                || line.contains("AI connection off")
                || line.contains("AI connection refused requests"),
            "unexpected log line {line:?}"
        );
    }
}

/// The replace's answers among the events so far, in order.
fn replace_answers(events: &[Event]) -> Vec<Option<String>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::McpTokenReplaced { error } => Some(error.clone()),
            _ => None,
        })
        .collect()
}

/// Code review: Replace token has its own answer, so the app ties "A new
/// token is in use" to the replace itself, never to whichever state comes
/// next. Other commands send none; a failed replace says why in it.
#[tokio::test]
async fn replace_token_has_its_own_answer() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    apply(&core, McpCommand::SetPort(50_000)).await;
    apply(&core, McpCommand::CopyDetails).await;
    apply(&core, McpCommand::ReplaceToken).await;
    let events: Vec<Event> = rx.try_iter().collect();
    assert_eq!(replace_answers(&events), [None], "one answer, no error");

    // A key store that refuses every write: the replace fails and says so.
    let (_dir, paths) = setup();
    let (tx, rx) = std::sync::mpsc::channel();
    let opts = crate::CoreOptions {
        sources: Some(Vec::new()),
        check_accel: false,
        keystore: Some(Arc::new(aemu_platform::RefusingKeyStore)),
        ..crate::CoreOptions::default()
    };
    let (core, _, _, _) = crate::build_core(paths, crate::Emitter::new(tx, Box::new(|_| {})), opts);
    apply(&core, McpCommand::ReplaceToken).await;
    let events: Vec<Event> = rx.try_iter().collect();
    let answers = replace_answers(&events);
    assert!(
        matches!(answers.as_slice(), [Some(e)] if e.contains("token")),
        "{answers:?}"
    );
}

/// `Command::Mcp` goes through one worker, in arrival order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_run_in_arrival_order() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths);
    for cmd in [
        McpCommand::On,
        McpCommand::Off,
        McpCommand::On,
        McpCommand::Off,
    ] {
        crate::commands::handle(&core, crate::Command::Mcp(cmd));
    }
    let mut seen = vec![];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while seen.len() < 4 {
        assert!(std::time::Instant::now() < deadline, "{seen:?}");
        if let Ok(Event::McpState { on, error, .. }) = rx.try_recv() {
            assert_eq!(error, None);
            seen.push(on);
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    assert_eq!(seen, [true, false, true, false]);
}

/// Final review item 10: quit stops the listener before any other step
/// (here the workbench step, held).
#[tokio::test(flavor = "multi_thread")]
async fn quit_stops_the_listener_before_the_other_steps() {
    let (_dir, paths) = setup();
    let (core, rx) = crate::test_core(paths.clone());
    apply(&core, McpCommand::On).await;
    let (on, port, error) = last_state(&rx);
    assert!(on, "{error:?}");
    assert!(!port_is_free(port));
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    crate::workbench::QUIT_GATES
        .lock()
        .unwrap()
        .push((paths.root.clone(), gate.clone()));
    let c = core.clone();
    let quitting = tokio::spawn(async move { crate::shutdown(&c).await });
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !port_is_free(port) {
        assert!(
            std::time::Instant::now() < end,
            "still listening while quit waits on the workbench"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!quitting.is_finished(), "the workbench step is held");
    gate.add_permits(1);
    quitting.await.unwrap();
}
