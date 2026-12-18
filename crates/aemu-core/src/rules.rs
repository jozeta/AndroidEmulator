//! Match & Replace in the core: the saved rules (`Settings.match_replace`),
//! the master switch, and the tester.
//!
//! The rules persist; the switch never does: it starts off every run (a
//! rule set that silently rewrites traffic after a restart is a trap). While
//! on, the proxy engine applies the compiled set to every device's traffic.
//! A rule set is checked by compiling it (patterns, caps, and each rule's
//! scope: a traffic filter query on metadata, `FlowQuery::matches_meta`);
//! a refusal names the rule (counted from 1) and the reason.
//!
//! Rule text and the messages the tester shows are the owner's and the
//! network's: they never go into `Debug` output or logs.

use crate::Event;
use crate::analysis::{AnalysisBody, body_for_analysis};
use crate::flowquery::FlowQuery;
use crate::settings::query_problem;
use crate::state::{SharedCore, uerr};
use aemu_proxy::{
    BodyForm, EditableMessage, FlowId, FlowStore, FlowSummary, Header, MAX_EDIT_BODY, MAX_RULES,
    Rule, RuleError, RuleSet, RuleSide, RuleTarget, ScopeFn, Side, canonical_reason,
    parse_request_head, parse_response_head, rule_body,
};
use aemu_sdk::UserError;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The longest text the tester gives back for one side (head and body).
pub const MAX_RULE_TEST_TEXT: usize = 1024 * 1024;

/// Match & Replace's settings (`[match_replace]`): the rules, in order.
/// Changed from the Traffic tab through `RulesCommand::SetRules`, and kept
/// from the live settings by `UpdateSettings`. Whether they are on is never
/// stored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchReplaceSettings {
    pub rules: Vec<Rule>,
}

impl MatchReplaceSettings {
    /// Why these rules can't be used, if they can't (the first refused
    /// rules named, counted from 1).
    pub fn problem(&self) -> Option<String> {
        compile(&self.rules)
            .err()
            .map(|e| format!("These rules can't be used: {}", describe(&e)))
    }
}

/// A Match & Replace command (`Command::Rules`).
#[derive(Debug, Clone)]
pub enum RulesCommand {
    /// Check and save the rules (they apply at once while the switch is
    /// on). Answered with `Event::MatchReplaceSettings` (the saved rules)
    /// and `Event::RulesState` (its `error` says why rules were refused;
    /// nothing is saved or announced then).
    SetRules(Vec<Rule>),
    /// Turn the master switch on or off. Answered with `Event::RulesState`.
    SetOn(bool),
    /// Try `rules` (unsaved) on side `side` of stored flow `id` of the
    /// store shown. Answered with `Event::RuleTest` carrying `token`.
    Test {
        token: u64,
        rules: Vec<Rule>,
        id: FlowId,
        side: RuleSide,
    },
}

/// What the tester saw: one side of a flow before and after the rules (the
/// head, a blank line and the body as text; each at most
/// [`MAX_RULE_TEST_TEXT`]), and the rules (by index) that changed it.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleTestResult {
    pub before: String,
    pub after: String,
    pub changed: Vec<usize>,
}

/// Lengths only: the texts are network data.
impl fmt::Debug for RuleTestResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleTestResult")
            .field("before", &format_args!("<{} bytes>", self.before.len()))
            .field("after", &format_args!("<{} bytes>", self.after.len()))
            .field("changed", &self.changed)
            .finish()
    }
}

/// The master switch: on or off, and the order of `SetOn` commands.
#[derive(Default)]
pub(crate) struct Switch {
    on: AtomicBool,
    /// Bumped as each `SetOn` arrives: an older one still compiling gives
    /// way to it.
    wanted: AtomicU64,
    /// One rules change at a time (a save, a switch, a recompile).
    op: tokio::sync::Mutex<()>,
}

impl Switch {
    /// Whether the rules apply now.
    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }
}

/// How many refused rules a message names.
const MAX_NAMED_RULES: usize = 3;

/// A rule's scope as a query: `None` for a blank scope (every flow).
fn scope_query(scope: &str) -> Result<Option<FlowQuery>, String> {
    if scope.trim().is_empty() {
        return Ok(None);
    }
    if let Some(problem) = query_problem("The scope", scope) {
        return Err(problem);
    }
    let (query, _) = FlowQuery::parse(scope);
    if query.content().is_some() {
        return Err(
            "The scope can only name what a flow is (host, path, method, app, …), not \
             its body or headers"
                .into(),
        );
    }
    // Findings are known only after a flow completes, never while a rule
    // runs on it.
    if query.names_findings() {
        return Err(
            "The scope can only name what a flow is (host, path, method, app, …), not \
             its findings"
                .into(),
        );
    }
    Ok(Some(query))
}

/// Compiles `rules` with their scopes (each a traffic filter query on a
/// flow's metadata). Every refused rule is returned, in order.
pub(crate) fn compile(rules: &[Rule]) -> Result<RuleSet, Vec<RuleError>> {
    if rules.len() > MAX_RULES {
        return Err(vec![RuleError {
            index: MAX_RULES,
            reason: format!("more than {MAX_RULES} rules"),
        }]);
    }
    let mut errors = Vec::new();
    let mut scopes = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        match scope_query(&rule.scope) {
            Ok(q) => scopes.push(q),
            Err(reason) => {
                errors.push(RuleError { index, reason });
                scopes.push(None);
            }
        }
    }
    let scope: ScopeFn = Arc::new(move |index: usize, s: &FlowSummary| {
        scopes
            .get(index)
            .and_then(Option::as_ref)
            .is_none_or(|q| q.matches_meta(s))
    });
    match RuleSet::compile(rules, scope) {
        Ok(set) if errors.is_empty() => Ok(set),
        Ok(_) => Err(errors),
        Err(mut more) => {
            more.extend(errors);
            more.sort_by_key(|e| e.index);
            Err(more)
        }
    }
}

/// The refused rules, named from 1 (at most three, then how many more).
fn describe(errors: &[RuleError]) -> String {
    let named: Vec<String> = errors
        .iter()
        .take(MAX_NAMED_RULES)
        .map(|e| format!("Rule {}: {}", e.index.saturating_add(1), e.reason))
        .collect();
    let more = errors.len().saturating_sub(MAX_NAMED_RULES);
    if more > 0 {
        format!("{} (and {more} more)", named.join("; "))
    } else {
        named.join("; ")
    }
}

fn enabled(rules: &[Rule]) -> usize {
    rules.iter().filter(|r| r.enabled).count()
}

/// The saved rules read from the settings file: each on its own, so one
/// that can't be read or used (or past the 100th) is dropped with a
/// warning, not the others.
pub(crate) fn loaded(values: Vec<toml::Value>, warnings: &mut Vec<String>) -> Vec<Rule> {
    let mut rules = Vec::new();
    let mut dropped = 0usize;
    for value in values {
        match value.try_into::<Rule>() {
            Ok(rule) if rules.len() < MAX_RULES && compile(std::slice::from_ref(&rule)).is_ok() => {
                rules.push(rule);
            }
            _ => dropped += 1,
        }
    }
    if dropped > 0 {
        warnings.push(format!("ignored {dropped} invalid Match & Replace rules"));
    }
    rules
}

fn emit_state(core: &SharedCore, error: Option<aemu_sdk::UserError>) {
    core.emit(Event::RulesState {
        on: core.proxy.rules.is_on(),
        count: enabled(&core.settings().match_replace.rules),
        error,
    });
}

/// Handles a Match & Replace command.
pub(crate) fn handle(core: &SharedCore, cmd: RulesCommand) {
    match cmd {
        RulesCommand::SetRules(rules) => {
            // A refusal is sent as `Event::RulesState`.
            let c = core.clone();
            tokio::spawn(async move { set_rules(c, rules).await.ok() });
        }
        RulesCommand::SetOn(on) => {
            let ticket = core.proxy.rules.wanted.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(set_on(core.clone(), on, ticket));
        }
        RulesCommand::Test {
            token,
            rules,
            id,
            side,
        } => {
            let store = core.proxy.shown_now();
            let c = core.clone();
            tokio::spawn(async move {
                let result =
                    tokio::task::spawn_blocking(move || test_rules(&store, &rules, id, side))
                        .await
                        .unwrap_or_else(|_| Err("The rules could not be tried".into()));
                c.emit(Event::RuleTest { token, result });
            });
        }
    }
}

/// Compiles `rules` off the runtime (100 patterns may take a moment).
async fn compile_blocking(rules: Vec<Rule>) -> Result<RuleSet, String> {
    tokio::task::spawn_blocking(move || compile(&rules).map_err(|e| describe(&e)))
        .await
        .unwrap_or_else(|e| Err(e.to_string()))
}

/// Turns the switch on (the saved rules, compiled) or off; a `SetOn` that
/// arrived later wins.
async fn set_on(core: SharedCore, on: bool, ticket: u64) {
    let switch = &core.proxy.rules;
    let _op = switch.op.lock().await;
    if switch.wanted.load(Ordering::SeqCst) != ticket {
        return;
    }
    if !on {
        core.proxy.set_rules(None);
        if switch.on.swap(false, Ordering::SeqCst) {
            tracing::info!("Match & Replace off");
        }
        emit_state(&core, None);
        return;
    }
    let rules = core.settings().match_replace.rules;
    match compile_blocking(rules).await {
        Ok(set) => {
            if switch.wanted.load(Ordering::SeqCst) != ticket {
                return;
            }
            core.proxy.set_rules(Some(Arc::new(set)));
            switch.on.store(true, Ordering::SeqCst);
            tracing::info!("Match & Replace on");
            emit_state(&core, None);
        }
        Err(problem) => emit_state(
            &core,
            Some(uerr(
                "Couldn't turn Match & Replace on",
                "Change the rules and try again.",
                problem,
            )),
        ),
    }
}

/// Checks and saves new rules, and applies them at once while the switch
/// is on. Refused rules are not saved: the refusal is sent as
/// `Event::RulesState`'s error and returned. The switch is never changed.
pub(crate) async fn set_rules(core: SharedCore, rules: Vec<Rule>) -> Result<(), UserError> {
    let refused = |e: UserError| {
        emit_state(&core, Some(e.clone()));
        Err(e)
    };
    let _op = core.proxy.rules.op.lock().await;
    let set = match compile_blocking(rules.clone()).await {
        Ok(set) => set,
        Err(problem) => {
            return refused(uerr(
                "Couldn't use these rules",
                "Change the rule and try again.",
                problem,
            ));
        }
    };
    {
        // One settings write at a time; only `match_replace` is changed.
        let _writing = core.settings_write.lock().await;
        let mut next = core.settings();
        if next.match_replace.rules != rules {
            next.match_replace.rules = rules.clone();
            let path = core.paths.settings_file.clone();
            let saved = tokio::task::spawn_blocking(move || next.save(&path))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            if let Err(details) = saved {
                return refused(uerr(
                    "Couldn't save the rules",
                    "Check that the app's data folder is writable.",
                    details,
                ));
            }
            core.settings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .match_replace
                .rules = rules;
        }
    }
    if core.proxy.rules.is_on() {
        core.proxy.set_rules(Some(Arc::new(set)));
    }
    // Every window lists the saved rules (also one opened later).
    core.emit(Event::MatchReplaceSettings(MatchReplaceSettings {
        rules: core.settings().match_replace.rules,
    }));
    emit_state(&core, None);
    Ok(())
}

/// One side of a message as the tester shows it: the start line, the
/// headers, a blank line and the body (decoded when its encoding allows,
/// plain text, lossily), at most [`MAX_RULE_TEST_TEXT`].
fn message_text(start_line: &str, headers: &[Header], body: Option<&[u8]>) -> String {
    let mut out = String::new();
    out.push_str(start_line);
    out.push_str("\r\n");
    for h in headers {
        out.push_str(&h.name);
        out.push_str(": ");
        out.push_str(&String::from_utf8_lossy(&h.value));
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    if let Some(body) = body {
        let decoded = rule_body(encoding(headers).as_deref(), body);
        out.push_str(&String::from_utf8_lossy(decoded.as_deref().unwrap_or(body)));
    }
    cut(out, MAX_RULE_TEST_TEXT)
}

fn encoding(headers: &[Header]) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-encoding"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Tries `rules` on side `side` of flow `id` of `store`, as the proxy would
/// apply them to that message as the device or server sent it (an edited
/// flow's kept original where there is one). Blocking: it reads the body.
pub(crate) fn test_rules(
    store: &FlowStore,
    rules: &[Rule],
    id: FlowId,
    side: RuleSide,
) -> Result<RuleTestResult, String> {
    let set = compile(rules).map_err(|e| describe(&e))?;
    let d = store
        .detail(id)
        .ok_or_else(|| "That flow is no longer stored".to_string())?;
    let (pside, info, original) = match side {
        RuleSide::Request => (Side::Request, &d.req_body, d.req_original.as_ref()),
        RuleSide::Response => (Side::Response, &d.res_body, d.res_original.as_ref()),
    };
    let mut summary = d.summary.clone();
    let (start_line, headers) = match side {
        RuleSide::Request => {
            // A request's scope sees no response yet, as in the proxy.
            summary.status = None;
            summary.content_type = None;
            summary.res_size = 0;
            match original.and_then(|o| parse_request_head(&o.head).ok()) {
                Some(h) => (format!("{} {} HTTP/1.1", h.method, h.target), h.headers),
                None => (
                    format!("{} {} HTTP/1.1", d.summary.method, d.summary.path),
                    d.req_headers.clone(),
                ),
            }
        }
        RuleSide::Response => {
            let status = d
                .summary
                .status
                .ok_or_else(|| "That flow has no response yet".to_string())?;
            let head = original.and_then(|o| parse_response_head(&o.head).ok());
            let (status, reason, headers) = match head {
                Some(h) => (h.status, h.reason, h.headers),
                None => {
                    let reason = http_reason(status);
                    (status, reason, d.res_headers.clone())
                }
            };
            let line = if reason.is_empty() {
                format!("HTTP/1.1 {status}")
            } else {
                format!("HTTP/1.1 {status} {reason}")
            };
            (line, headers)
        }
    };
    // The body: the kept original, else the stored one when it is whole
    // and within the edit cap (a response to HEAD has none).
    let to_head = side == RuleSide::Response && d.summary.method.eq_ignore_ascii_case("HEAD");
    let (body, unread): (Option<Vec<u8>>, Option<&str>) = if to_head {
        (None, Some("a response to HEAD has no body"))
    } else if let Some(b) = original.and_then(|o| o.body.clone()) {
        (Some(b), None)
    } else if info.truncated {
        (None, Some("the body isn't stored whole"))
    } else if info.len > MAX_EDIT_BODY as u64 {
        (None, Some("the body is larger than 1 MiB"))
    } else {
        store.sync();
        match store.body(id, pside, BodyForm::Raw, 0, MAX_EDIT_BODY) {
            Some(b) => (Some(b), None),
            None => (None, Some("the body is no longer stored")),
        }
    };
    if set.needs_body_for(side, &summary) {
        let why = match (&body, unread) {
            (_, Some(why)) => Some(why.to_string()),
            (Some(b), None) if rule_body(encoding(&headers).as_deref(), b).is_none() => {
                Some(match body_for_analysis(store, id, pside) {
                    AnalysisBody::Unsearchable(why) => format!("it is {why}"),
                    _ => "it is larger than 1 MiB once decoded".to_string(),
                })
            }
            _ => None,
        };
        if let Some(why) = why {
            if !set_has_head_rules(rules, side) {
                return Err(format!("Body rules can't change this body: {why}."));
            }
            // Head rules still run; say why the body rules can't.
            return run_test(&set, side, &summary, start_line, headers, body, Some(why));
        }
    }
    run_test(&set, side, &summary, start_line, headers, body, None)
}

/// Whether `rules` has an enabled rule on `side` that isn't a body rule.
fn set_has_head_rules(rules: &[Rule], side: RuleSide) -> bool {
    rules
        .iter()
        .any(|r| r.enabled && r.side == side && r.target != RuleTarget::Body)
}

fn run_test(
    set: &RuleSet,
    side: RuleSide,
    summary: &FlowSummary,
    start_line: String,
    headers: Vec<Header>,
    body: Option<Vec<u8>>,
    body_note: Option<String>,
) -> Result<RuleTestResult, String> {
    let before = message_text(&start_line, &headers, body.as_deref());
    let mut msg = EditableMessage {
        start_line,
        headers,
        body,
    };
    let out = set.apply(side, summary, &mut msg);
    if out.timed_out {
        return Err(
            "The rules took too long on this message; the proxy would send it on unchanged.".into(),
        );
    }
    let mut after = message_text(&msg.start_line, &msg.headers, msg.body.as_deref());
    if let Some(why) = body_note {
        after = cut(
            format!("{after}\r\n\r\n(Body rules can't change this body: {why}.)"),
            MAX_RULE_TEST_TEXT,
        );
    }
    Ok(RuleTestResult {
        before,
        after,
        changed: out.changed,
    })
}

/// The canonical reason phrase of `status` ("" when there is none).
fn http_reason(status: u16) -> String {
    canonical_reason(status).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::testing::*;
    use aemu_proxy::{FlowStore, MatchMode, RuleTarget, StoreLimits};

    fn rule(side: RuleSide, target: RuleTarget, find: &str, replace: &str) -> Rule {
        Rule {
            name: "r".into(),
            enabled: true,
            side,
            target,
            mode: MatchMode::Regex,
            find: find.into(),
            replace: replace.into(),
            scope: String::new(),
        }
    }

    fn store() -> (tempfile::TempDir, FlowStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FlowStore::new(dir.path().join("flows"), StoreLimits::default());
        (dir, store)
    }

    #[test]
    fn tester_shows_before_and_after_for_a_stored_flow() {
        let (_dir, store) = store();
        let id = add_flow(
            &store,
            "api.test",
            b"",
            vec![header("Content-Type", "application/json")],
            br#"{"debug": false}"#,
            false,
        );
        let rules = vec![
            rule(
                RuleSide::Request,
                RuleTarget::HeaderLine,
                "(?i)^content-type:.*$",
                "Content-Type: text/x",
            ),
            rule(
                RuleSide::Response,
                RuleTarget::Body,
                r#""(debug)"\s*:\s*false"#,
                r#""$1": true"#,
            ),
        ];
        let r = test_rules(&store, &rules, id, RuleSide::Response).expect("a result");
        assert!(
            r.before.starts_with("HTTP/1.1 200 OK\r\n"),
            "{:?}",
            r.before
        );
        assert!(
            r.before.ends_with("\r\n\r\n{\"debug\": false}"),
            "{:?}",
            r.before
        );
        assert!(
            r.after.ends_with("\r\n\r\n{\"debug\": true}"),
            "{:?}",
            r.after
        );
        assert!(r.after.contains("Content-Length: 15\r\n"), "{:?}", r.after);
        assert_eq!(r.changed, vec![1]);
        // The request side has its own rules.
        let r = test_rules(&store, &rules, id, RuleSide::Request).expect("a result");
        assert!(
            r.before.starts_with("POST / HTTP/1.1\r\n"),
            "{:?}",
            r.before
        );
        assert!(
            r.before.contains("content-type: text/plain\r\n"),
            "{:?}",
            r.before
        );
        assert!(
            r.after.contains("Content-Type: text/x\r\n"),
            "{:?}",
            r.after
        );
        assert_eq!(r.changed, vec![0]);
        // Nothing to change: before and after alike.
        let none = vec![rule(RuleSide::Response, RuleTarget::Body, "absent", "x")];
        let r = test_rules(&store, &none, id, RuleSide::Response).expect("a result");
        assert_eq!(r.before, r.after);
        assert!(r.changed.is_empty());
        // A gone flow says so.
        let gone = test_rules(&store, &rules, FlowId(9999), RuleSide::Response);
        assert!(gone.unwrap_err().contains("no longer stored"));
    }

    #[test]
    fn tester_on_a_brotli_body_says_why() {
        let (_dir, store) = store();
        let id = add_flow(
            &store,
            "api.test",
            b"",
            vec![header("content-encoding", "br")],
            b"zebra",
            false,
        );
        let rules = vec![rule(RuleSide::Response, RuleTarget::Body, "zebra", "horse")];
        let e = test_rules(&store, &rules, id, RuleSide::Response).unwrap_err();
        assert!(
            e.contains("compressed with an encoding other than gzip or deflate"),
            "{e}"
        );
        // Head rules still run on it.
        let rules = vec![rule(
            RuleSide::Response,
            RuleTarget::AddHeader,
            "",
            "X-Rule: 1",
        )];
        let r = test_rules(&store, &rules, id, RuleSide::Response).expect("a result");
        assert!(r.after.contains("X-Rule: 1\r\n"), "{:?}", r.after);
    }

    #[test]
    fn tester_says_why_an_unread_body_is_left_when_head_rules_run() {
        let (_dir, store) = store();
        let big = vec![b'a'; 2 * 1024 * 1024];
        let id = add_flow(&store, "api.test", b"", vec![], &big, false);
        let rules = vec![
            rule(RuleSide::Response, RuleTarget::AddHeader, "", "X-Rule: 1"),
            rule(RuleSide::Response, RuleTarget::Body, "a", "b"),
        ];
        let r = test_rules(&store, &rules, id, RuleSide::Response).expect("a result");
        assert!(r.after.contains("X-Rule: 1\r\n"), "{:?}", r.after);
        assert!(
            r.after.contains("(Body rules can't change this body: "),
            "{:?}",
            r.after
        );
    }

    #[test]
    fn rules_scope_is_a_metadata_query() {
        let mut scoped = rule(RuleSide::Request, RuleTarget::AddHeader, "", "X-A: 1");
        scoped.scope = "host:api.test".into();
        let set = compile(&[scoped.clone()]).expect("compiles");
        assert!(set.applies_to(RuleSide::Request));
        let (_dir, store) = store();
        let hit = add_flow(&store, "api.test", b"", vec![], b"", false);
        let miss = add_flow(&store, "other.test", b"", vec![], b"", false);
        let r = test_rules(&store, &[scoped.clone()], hit, RuleSide::Request).unwrap();
        assert_eq!(r.changed, vec![0]);
        let r = test_rules(&store, &[scoped.clone()], miss, RuleSide::Request).unwrap();
        assert!(r.changed.is_empty());
        // Bad or content scopes are refused, by rule.
        let mut bad = scoped.clone();
        bad.scope = "status:abc".into();
        let mut body = scoped;
        body.scope = "body:x".into();
        let errors = compile(&[bad.clone(), body]).unwrap_err();
        assert_eq!(
            errors.iter().map(|e| e.index).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(errors[0].reason.contains("status:abc"), "{errors:?}");
        let problem = MatchReplaceSettings {
            rules: vec![
                rule(RuleSide::Request, RuleTarget::AddHeader, "", "X-A: 1"),
                bad,
            ],
        }
        .problem()
        .expect("refused");
        assert!(problem.contains("Rule 2"), "{problem}");
    }

    #[test]
    fn rule_test_result_debug_shows_lengths() {
        let r = RuleTestResult {
            before: "Authorization: secret".into(),
            after: "x".into(),
            changed: vec![2],
        };
        let text = format!("{r:?}");
        assert!(!text.contains("secret"), "{text}");
    }
}
