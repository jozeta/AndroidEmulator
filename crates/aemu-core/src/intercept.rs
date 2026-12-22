//! Intercept per device: switched on and off from the Traffic tab, built
//! from the settings (`InterceptSettings`) into the proxy's
//! `InterceptConfig`, and the owner's verdicts on held items.
//!
//! Intercept is never stored on: it starts off every run, and it goes off
//! with the proxy (Disable, an identity that stops the proxy), the window
//! closing, a stop request, the device exiting and quit. Each of those
//! turns it off before anything else, which releases the device's held
//! items (sent on unchanged, `Released`) while their connections are still
//! open. It can be on without the proxy; then nothing reaches it.
//!
//! Forward all and switching Intercept off from the view send the user's
//! edits first, as `ForwardEdited` commands handled in order before
//! `ForwardAll` / `Off`: each edit is checked as Forward's is, and a
//! refused one stays held and so goes on unchanged with the rest. The
//! other ways out (proxy off, window close, device stop, quit) never see
//! the editor and release everything unchanged.
//!
//! Edited heads and bodies are untrusted text that may hold credentials:
//! they never appear in `Debug`, logs or events (a refused edit is answered
//! with the reason only, which names a line, never its text).

use crate::Event;
use crate::analysis::body_text;
use crate::flowquery::{BodyText, ContentQuery, FlowContent, FlowKind, FlowQuery, request_kind};
use crate::settings::InterceptSettings;
use crate::state::{SharedCore, not_running, uerr};
use aemu_emulator::RunState;
use aemu_proxy::{HeldId, InterceptConfig, PauseFacts, PauseWhen, Side, Verdict};
use aemu_sdk::UserError;
use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// `InterceptChanged` comes at most this often per device.
const CHANGED_EVERY: Duration = Duration::from_millis(100);
/// How long a listener restart waits for the answers of the items it
/// released, at most.
const RELEASE_DRAIN: Duration = Duration::from_secs(5);
/// How often that wait looks.
const DRAIN_POLL: Duration = Duration::from_millis(25);

/// The file kinds "Skip images, fonts, CSS, scripts and media" passes.
const STATIC_KINDS: [FlowKind; 5] = [
    FlowKind::Image,
    FlowKind::Font,
    FlowKind::Css,
    FlowKind::Script,
    FlowKind::Media,
];

/// An Intercept command (`Command::Intercept`). Answered with
/// `Event::InterceptState` (On, Off), `Event::InterceptRefused` (a verdict
/// that wasn't taken), `Event::InterceptSettings` or `Event::Error`
/// (SetSettings); held items change with `Event::InterceptChanged`.
#[derive(Clone)]
pub enum InterceptCommand {
    /// Pause the device's (AVD id) traffic as the settings say. Refused
    /// when the device isn't running.
    On(String),
    /// Stop pausing; held items are sent on unchanged.
    Off(String),
    /// Send a held item on unchanged.
    Forward { device: String, id: HeldId },
    /// Send a held item on with this head (start line and headers) and
    /// body (`None` keeps the original body). Checked first; a refused
    /// edit leaves the item held.
    ForwardEdited {
        device: String,
        id: HeldId,
        head: String,
        body: Option<String>,
    },
    /// Don't send a held item on (a request gets a 502).
    Drop { device: String, id: HeldId },
    /// Send every held item of the device on unchanged.
    ForwardAll(String),
    /// Save new Intercept settings (validated) and apply them to every
    /// device with Intercept on.
    SetSettings(InterceptSettings),
}

/// Lengths only for edited text and the pause condition.
impl fmt::Debug for InterceptCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InterceptCommand::On(d) => f.debug_tuple("On").field(d).finish(),
            InterceptCommand::Off(d) => f.debug_tuple("Off").field(d).finish(),
            InterceptCommand::Forward { device, id } => f
                .debug_struct("Forward")
                .field("device", device)
                .field("id", id)
                .finish(),
            InterceptCommand::ForwardEdited {
                device,
                id,
                head,
                body,
            } => f
                .debug_struct("ForwardEdited")
                .field("device", device)
                .field("id", id)
                .field("head", &Len(Some(head)))
                .field("body", &Len(body.as_deref()))
                .finish(),
            InterceptCommand::Drop { device, id } => f
                .debug_struct("Drop")
                .field("device", device)
                .field("id", id)
                .finish(),
            InterceptCommand::ForwardAll(d) => f.debug_tuple("ForwardAll").field(d).finish(),
            InterceptCommand::SetSettings(s) => f.debug_tuple("SetSettings").field(s).finish(),
        }
    }
}

/// Shows a text as its length.
struct Len<'a>(Option<&'a str>);

impl fmt::Debug for Len<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(t) => write!(f, "<{} bytes>", t.len()),
            None => f.write_str("none"),
        }
    }
}

/// The devices with Intercept on, and the end of the change watcher.
#[derive(Default)]
pub(crate) struct Switches {
    on: Mutex<HashSet<String>>,
    stop: CancellationToken,
}

impl Switches {
    fn on(&self) -> MutexGuard<'_, HashSet<String>> {
        self.on.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn snapshot(&self) -> HashSet<String> {
        self.on().clone()
    }

    /// Whether Intercept is on for `device`.
    #[cfg(test)]
    pub(crate) fn is_on(&self, device: &str) -> bool {
        self.on().contains(device)
    }
}

/// The condition of a pause query: [`FlowQuery::matches_meta`] on the
/// item's summary, and the content part on the paused side only (the
/// other message is taken as empty). A body that was not collected whole
/// or can't be decoded never matches.
pub(crate) fn pause_when(query: &FlowQuery) -> PauseWhen {
    pause_condition(query.clone(), query.content())
}

/// The part of [`pause_when`] the head decides: the summary and the
/// `header:` conditions. `None` when the query has no content part (it
/// is all head then).
fn head_when(query: &FlowQuery) -> Option<PauseWhen> {
    let content = query.content()?;
    Some(pause_condition(query.clone(), content.headers_only()))
}

fn pause_condition(meta: FlowQuery, content: Option<ContentQuery>) -> PauseWhen {
    Arc::new(move |facts: &PauseFacts<'_>| {
        if !meta.matches_meta(facts.summary) {
            return false;
        }
        let Some(content) = &content else {
            return true;
        };
        let text = match facts.body {
            None => None,
            Some([]) => Some(String::new()),
            Some(bytes) => body_text(facts.headers, bytes),
        };
        let body = match &text {
            None => BodyText::Unsearchable,
            Some(t) if t.is_empty() => BodyText::Empty,
            Some(t) => BodyText::Text(t),
        };
        let c = match facts.side {
            Side::Request => FlowContent {
                req_headers: facts.headers,
                res_headers: &[],
                req_body: body,
                res_body: BodyText::Empty,
            },
            Side::Response => FlowContent {
                req_headers: &[],
                res_headers: facts.headers,
                req_body: BodyText::Empty,
                res_body: body,
            },
        };
        content.matches(&c)
    })
}

/// Whether a path names a static file (image, font, CSS, script, media)
/// by its extension.
fn is_static_path(path: &str) -> bool {
    request_kind(path).is_some_and(|k| STATIC_KINDS.contains(&k))
}

/// The proxy's settings for a device from `s`; the reason when they can't
/// be used.
pub(crate) fn config(s: &InterceptSettings) -> Result<InterceptConfig, String> {
    if let Some(problem) = s.problem() {
        return Err(problem);
    }
    let (query, _) = FlowQuery::parse(&s.pause_when);
    let skip_static: Arc<dyn Fn(&str) -> bool + Send + Sync> = if s.skip_static {
        Arc::new(is_static_path)
    } else {
        Arc::new(|_: &str| false)
    };
    Ok(InterceptConfig {
        requests: s.requests,
        responses: s.responses,
        skip_static,
        auto_forward: Duration::from_secs(u64::from(s.auto_forward_secs)),
        waits_for_package: query.names_package(),
        when: (!query.is_empty()).then(|| pause_when(&query)),
        head_when: head_when(&query),
        uses_body: query.content().map(|c| c.body_sides()).unwrap_or_default(),
    })
}

fn emit_state(core: &SharedCore, device: &str, on: bool, error: Option<aemu_sdk::UserError>) {
    core.emit(Event::InterceptState {
        device: device.to_owned(),
        on,
        error,
    });
}

/// Turns Intercept off for `device`, releasing its held items first;
/// whether it was on.
fn release(core: &SharedCore, device: &str) -> bool {
    let mut on = core.proxy.intercept.on();
    let was = on.remove(device);
    // Under the switch lock, so an `On` can't slip in between.
    core.proxy.hub().set_config(device, None);
    was
}

/// A way out (proxy off, window close, stop request, device gone): held
/// items are released, and the UI is told when Intercept was on.
pub(crate) fn off(core: &SharedCore, device: &str) {
    if release(core, device) {
        tracing::info!(device, "intercept off");
        emit_state(core, device, false, None);
    }
}

/// Quit: every device's held items are released (before any listener
/// stops) and the change watcher ends.
pub(crate) fn quit(core: &SharedCore) {
    let on = core.proxy.intercept.snapshot();
    for device in on {
        off(core, &device);
    }
    core.proxy.hub().release_everything();
    core.proxy.intercept.stop.cancel();
}

/// Before a device's listener restarts (another identity, a new upstream),
/// once the device uses the new port: the old listener stops holding (its
/// open keep-alive and tunnel connections pass through from now on, also
/// the responses of what is released), the device's held items are
/// released while Intercept stays on, and the restart waits (at most
/// [`RELEASE_DRAIN`]) until their flows have ended, so the old listener
/// doesn't cut the answers.
pub(crate) async fn release_for_restart(core: &SharedCore, device: &str) {
    core.proxy.start_draining(device);
    let hub = core.proxy.hub();
    let flows: Vec<aemu_proxy::FlowId> = hub.held(device).iter().map(|h| h.flow).collect();
    hub.release(device);
    let store = core.proxy.live_store();
    let deadline = tokio::time::Instant::now() + RELEASE_DRAIN;
    let pending = || {
        flows.iter().any(|f| {
            store
                .detail(*f)
                .is_some_and(|d| d.summary.state == aemu_proxy::FlowState::Pending)
        })
    };
    while pending() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(DRAIN_POLL).await;
    }
}

fn turn_on(core: &SharedCore, device: &str) -> Result<(), aemu_sdk::UserError> {
    let title = "Couldn't turn Intercept on";
    if core.proxy.closing() {
        return Err(uerr(title, "", "The app is quitting."));
    }
    let mut on = core.proxy.intercept.on();
    // Read under the switch lock: a `SetSettings` that re-applies its
    // settings to the devices that are on can't miss this one.
    let cfg = config(&core.settings().intercept)
        .map_err(|problem| uerr(title, "Change the Intercept settings.", problem))?;
    // Checked under the switch lock: a device that stops runs `off` after
    // its state changed, so it can't be left on.
    if core.state_of(device) != RunState::Running {
        return Err(not_running(device));
    }
    on.insert(device.to_owned());
    core.proxy.hub().set_config(device, Some(cfg));
    Ok(())
}

/// Handles an Intercept command.
pub(crate) fn handle(core: &SharedCore, cmd: InterceptCommand) {
    let hub = core.proxy.hub();
    let decide = |device: String, id: HeldId, v: Verdict| {
        if let Err(e) = hub.decide(&device, id, v) {
            core.emit(Event::InterceptRefused {
                device,
                id,
                reason: e.to_string(),
            });
        }
    };
    match cmd {
        InterceptCommand::On(device) => match turn_on(core, &device) {
            Ok(()) => {
                tracing::info!(device, "intercept on");
                emit_state(core, &device, true, None);
            }
            Err(e) => {
                tracing::warn!(device, title = %e.title, details = %e.details, "intercept error");
                emit_state(core, &device, false, Some(e));
            }
        },
        InterceptCommand::Off(device) => {
            if release(core, &device) {
                tracing::info!(device, "intercept off");
            }
            emit_state(core, &device, false, None);
        }
        InterceptCommand::Forward { device, id } => decide(device, id, Verdict::Forward),
        InterceptCommand::ForwardEdited {
            device,
            id,
            head,
            body,
        } => decide(device, id, Verdict::Edited { head, body }),
        InterceptCommand::Drop { device, id } => decide(device, id, Verdict::Drop),
        InterceptCommand::ForwardAll(device) => hub.forward_all(&device),
        InterceptCommand::SetSettings(s) => {
            let c = core.clone();
            tokio::spawn(async move {
                if let Err(e) = set_settings(c.clone(), s).await {
                    c.error(e);
                }
            });
        }
    }
}

/// Validates, saves and applies new settings (to every device with
/// Intercept on; held items stay held). Never turns Intercept on.
pub(crate) async fn set_settings(core: SharedCore, s: InterceptSettings) -> Result<(), UserError> {
    let cfg = config(&s).map_err(|problem| {
        uerr(
            "Couldn't use these Intercept settings",
            "Change the value and try again.",
            problem,
        )
    })?;
    // One settings write at a time; only `intercept` is changed, so
    // whatever else changed meanwhile stays.
    let _writing = core.settings_write.lock().await;
    let mut next = core.settings();
    if next.intercept != s {
        next.intercept = s.clone();
        let path = core.paths.settings_file.clone();
        let saved = tokio::task::spawn_blocking(move || next.save(&path))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.to_string()));
        if let Err(details) = saved {
            return Err(uerr(
                "Couldn't save the Intercept settings",
                "Check that the app's data folder is writable.",
                details,
            ));
        }
        core.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .intercept = s.clone();
    }
    {
        let on = core.proxy.intercept.on();
        let hub = core.proxy.hub();
        for device in on.iter() {
            hub.set_config(device, Some(cfg.clone()));
        }
    }
    core.emit(Event::InterceptSettings(s));
    Ok(())
}

/// Sends `Event::InterceptChanged` for each device with Intercept on (and
/// each that was on at the last one) when the held items change, at most
/// every [`CHANGED_EVERY`]. Holds the core only weakly; ends at quit.
pub(crate) async fn changes_worker(core: SharedCore) {
    let rx = core.proxy.hub().changes();
    let stop = core.proxy.intercept.stop.clone();
    let weak = Arc::downgrade(&core);
    drop(core);
    let mut last: HashSet<String> = HashSet::new();
    watch_hub(rx, CHANGED_EVERY, &stop, move || {
        let Some(core) = weak.upgrade() else {
            return false;
        };
        let now = core.proxy.intercept.snapshot();
        for device in now.union(&last) {
            core.emit(Event::InterceptChanged {
                device: device.clone(),
            });
        }
        last = now;
        true
    })
    .await;
}

/// Calls `emit` after the hub changed, at most every `every` (changes
/// meanwhile are folded into one call), until `stop`, the hub going, or
/// `emit` saying `false`.
async fn watch_hub(
    mut rx: watch::Receiver<u64>,
    every: Duration,
    stop: &CancellationToken,
    mut emit: impl FnMut() -> bool,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            changed = rx.changed() => if changed.is_err() { return },
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(every) => {}
        }
        rx.borrow_and_update();
        if !emit() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aemu_proxy::{FlowId, FlowState, FlowSummary, Origin, Side, Transport};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn request_kind_reads_extensions() {
        assert_eq!(request_kind("/a/b.PNG?x"), Some(FlowKind::Image));
        assert_eq!(request_kind("/api/v1"), None);
        assert_eq!(request_kind("/s/app.js#top"), Some(FlowKind::Script));
        assert_eq!(request_kind("/f.woff2"), Some(FlowKind::Font));
        assert_eq!(request_kind("/x.json"), Some(FlowKind::Json));
        assert_eq!(request_kind("/dir.v2/"), None);
        assert_eq!(request_kind(""), None);
    }

    #[test]
    fn intercept_static_paths_are_the_five_kinds() {
        for p in ["/a.png", "/b.CSS", "/c.mjs", "/d.ttf", "/e.mp4?t=1"] {
            assert!(is_static_path(p), "{p}");
        }
        for p in ["/api", "/x.json", "/y.html", "/z.xml", "/w.apk"] {
            assert!(!is_static_path(p), "{p}");
        }
    }

    #[test]
    fn intercept_command_debug_hides_the_edit() {
        let cmd = InterceptCommand::ForwardEdited {
            device: "dev".into(),
            id: HeldId(7),
            head: "GET / HTTP/1.1\r\nAuthorization: Bearer sekrit-token\r\n".into(),
            body: Some("password=hunter2".into()),
        };
        let text = format!("{cmd:?}");
        assert!(!text.contains("sekrit"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("<16 bytes>"), "{text}");
        assert!(text.contains("dev") && text.contains("HeldId(7)"), "{text}");
        let none = InterceptCommand::ForwardEdited {
            device: "dev".into(),
            id: HeldId(7),
            head: "GET / HTTP/1.1".into(),
            body: None,
        };
        assert!(format!("{none:?}").contains("body: none"));
        let s = InterceptCommand::SetSettings(InterceptSettings {
            pause_when: "path:/reset?token=abc123".into(),
            ..InterceptSettings::default()
        });
        assert!(!format!("{s:?}").contains("abc123"));
        // The same in the echo event.
        let InterceptCommand::SetSettings(settings) = s else {
            unreachable!()
        };
        let echo = format!("{:?}", Event::InterceptSettings(settings));
        assert!(
            !echo.contains("abc123") && echo.contains("<24 bytes>"),
            "{echo}"
        );
        // And through the command the UI sends.
        let outer = format!("{:?}", crate::Command::Intercept(cmd));
        assert!(!outer.contains("sekrit") && !outer.contains("hunter2"));
    }

    fn summary(host: &str, path: &str, package: Option<&str>) -> FlowSummary {
        FlowSummary {
            id: FlowId(1),
            seq: 0,
            conn: 1,
            started: time::OffsetDateTime::UNIX_EPOCH,
            device: "dev".into(),
            package: package.map(str::to_owned),
            method: "GET".into(),
            scheme: "https".into(),
            host: host.into(),
            path: path.into(),
            status: None,
            content_type: None,
            req_size: 0,
            res_size: 0,
            duration_ms: None,
            state: FlowState::Pending,
            transport: Transport::Tcp,
            protocol: None,
            origin: Origin::default(),
            req_edit: Default::default(),
            res_edit: Default::default(),
            app_source: aemu_proxy::AppSource::Inferred,
            ws_messages: 0,
        }
    }

    fn when(cfg: &InterceptConfig, s: &FlowSummary) -> bool {
        let facts = PauseFacts {
            side: Side::Request,
            summary: s,
            headers: &[],
            body: None,
        };
        cfg.when.as_ref().is_none_or(|w| w(&facts))
    }

    #[test]
    fn pause_when_body_condition_checks_the_paused_side() {
        fn gz(text: &str) -> Vec<u8> {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(text.as_bytes()).unwrap();
            e.finish().unwrap()
        }
        let s = summary("a.test", "/x", None);
        let facts = |side, headers, body| PauseFacts {
            side,
            summary: &s,
            headers,
            body,
        };
        let w = pause_when(&FlowQuery::parse("body:Token").0);
        assert!(w(&facts(Side::Request, &[], Some(&b"a TOKEN here"[..]))));
        assert!(!w(&facts(Side::Response, &[], Some(&b"nothing"[..]))));
        // Not collected whole: never matches, even negated.
        let neg = pause_when(&FlowQuery::parse("-body:token").0);
        assert!(!w(&facts(Side::Request, &[], None)));
        assert!(!neg(&facts(Side::Request, &[], None)));
        assert!(neg(&facts(Side::Request, &[], Some(&b"clean"[..]))));
        // gzip is decoded by its header.
        let zipped = gz("hidden token");
        let gzh = [aemu_proxy::Header {
            name: "Content-Encoding".into(),
            value: b"gzip".to_vec(),
        }];
        assert!(w(&facts(Side::Response, &gzh, Some(&zipped[..]))));
        assert!(!w(&facts(Side::Response, &[], Some(&zipped[..]))));
        // The other side is not looked at.
        let req_only = pause_when(&FlowQuery::parse("req:token").0);
        assert!(!req_only(&facts(Side::Response, &[], Some(&b"token"[..]))));
        assert!(req_only(&facts(Side::Request, &[], Some(&b"token"[..]))));
        // Metadata still applies.
        let both = pause_when(&FlowQuery::parse("host:other body:token").0);
        assert!(!both(&facts(Side::Request, &[], Some(&b"token"[..]))));
        // config asks for the body only when the query has a content part.
        let cfg = config(&InterceptSettings {
            pause_when: "body:x".into(),
            ..InterceptSettings::default()
        })
        .unwrap();
        assert_eq!(cfg.uses_body, (true, true));
        assert!(cfg.head_when.is_some());
        let cfg = config(&InterceptSettings {
            pause_when: "host:x".into(),
            ..InterceptSettings::default()
        })
        .unwrap();
        assert_eq!(cfg.uses_body, (false, false));
    }

    #[test]
    fn intercept_config_follows_the_settings() {
        let d = config(&InterceptSettings::default()).unwrap();
        assert!(d.requests && !d.responses);
        assert_eq!(d.auto_forward, aemu_proxy::DEFAULT_AUTO_FORWARD);
        assert!(d.when.is_none() && !d.waits_for_package && d.uses_body == (false, false));
        assert!((d.skip_static)("/a.png") && !(d.skip_static)("/api"));

        let s = InterceptSettings {
            auto_forward_secs: 240,
            responses: true,
            requests: false,
            skip_static: false,
            pause_when: "host:api.example.com -path:/health".into(),
        };
        let c = config(&s).unwrap();
        assert!(!c.requests && c.responses);
        assert_eq!(c.auto_forward, aemu_proxy::MAX_AUTO_FORWARD);
        assert!(!(c.skip_static)("/a.png"));
        assert!(!c.waits_for_package);
        assert!(when(&c, &summary("api.example.com", "/v1/users", None)));
        assert!(!when(&c, &summary("api.example.com", "/health", None)));
        assert!(!when(&c, &summary("cdn.example.com", "/v1", None)));

        let p = config(&InterceptSettings {
            pause_when: "package:com.example".into(),
            ..InterceptSettings::default()
        })
        .unwrap();
        assert!(p.waits_for_package);
        assert!(when(&p, &summary("h", "/", Some("com.example.app"))));
        assert!(!when(&p, &summary("h", "/", None)));
        let negated = config(&InterceptSettings {
            pause_when: "-package:com.other".into(),
            ..InterceptSettings::default()
        })
        .unwrap();
        assert!(negated.waits_for_package);
    }

    #[test]
    fn intercept_settings_problems_name_the_query_errors() {
        assert_eq!(InterceptSettings::default().problem(), None);
        for secs in [0, 59, 241, u16::MAX] {
            let s = InterceptSettings {
                auto_forward_secs: secs,
                ..InterceptSettings::default()
            };
            assert!(s.problem().unwrap().contains("1 to 4 minutes"), "{secs}");
        }
        for secs in [60, 120, 240] {
            let s = InterceptSettings {
                auto_forward_secs: secs,
                ..InterceptSettings::default()
            };
            assert_eq!(s.problem(), None, "{secs}");
        }
        let bad = InterceptSettings {
            pause_when: "host:x status:abc size:>huge".into(),
            ..InterceptSettings::default()
        };
        let p = bad.problem().unwrap();
        assert!(p.contains("status:abc") && p.contains("size:>huge"), "{p}");
        assert!(config(&bad).is_err());
        let long = InterceptSettings {
            pause_when: "a".repeat(501),
            ..InterceptSettings::default()
        };
        assert!(long.problem().unwrap().contains("500"));
        let ok_long = InterceptSettings {
            pause_when: "a".repeat(500),
            ..InterceptSettings::default()
        };
        assert_eq!(ok_long.problem(), None);
        let control = InterceptSettings {
            pause_when: "host:a\nhost:b".into(),
            ..InterceptSettings::default()
        };
        assert!(control.problem().is_some());
        // A hostile token is made plain and cut in the reason.
        let hostile = InterceptSettings {
            pause_when: format!("status:\u{202e}{}", "9".repeat(100)),
            ..InterceptSettings::default()
        };
        let p = hostile.problem().unwrap();
        assert!(!p.contains('\u{202e}'), "{p}");
        assert!(p.chars().count() < 200, "{p}");
    }

    #[tokio::test(start_paused = true)]
    async fn intercept_changes_are_throttled_and_end_with_the_core() {
        let (tx, rx) = watch::channel(0u64);
        let emits = Arc::new(AtomicU64::new(0));
        let stop = CancellationToken::new();
        let (e, s) = (emits.clone(), stop.clone());
        let watcher = tokio::spawn(async move {
            watch_hub(rx, Duration::from_millis(100), &s, move || {
                e.fetch_add(1, Ordering::SeqCst);
                true
            })
            .await;
        });
        // 1000 changes over one second.
        for _ in 0..1000 {
            tx.send_modify(|v| *v += 1);
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        let n = emits.load(Ordering::SeqCst);
        assert!((5..=11).contains(&n), "{n} events for 1000 changes");
        // Quiet: nothing more.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(emits.load(Ordering::SeqCst), n);
        // One change, one event.
        tx.send_modify(|v| *v += 1);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(emits.load(Ordering::SeqCst), n + 1);
        // The core stops: the watcher ends, also while the hub lives on.
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(1), watcher)
            .await
            .expect("the watcher ends at quit")
            .unwrap();
        tx.send_modify(|v| *v += 1);
    }

    #[tokio::test(start_paused = true)]
    async fn intercept_watcher_ends_when_the_core_is_gone() {
        let (tx, rx) = watch::channel(0u64);
        let stop = CancellationToken::new();
        let watcher = tokio::spawn(async move {
            watch_hub(rx, Duration::from_millis(100), &stop, || false).await;
        });
        tx.send_modify(|v| *v += 1);
        tokio::time::timeout(Duration::from_secs(1), watcher)
            .await
            .expect("the watcher ends without a core")
            .unwrap();
    }
}
