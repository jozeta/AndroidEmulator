//! The Traffic tab's Match & Replace section (a footer row of the Flows
//! view, next to Certificate and Raw capture): the master switch, the
//! ordered rule list (enable box, name, side and target, move up and down,
//! delete after a confirmation), "Add rule" and "Add from preset", the rule
//! editor, and the tester that tries the rule being edited on the selected
//! flow.
//!
//! The rules are saved by the core (`RulesCommand::SetRules`) and come
//! back through the live settings; a change of ours shows until they have
//! it. The switch is the core's (`Event::RulesState`) and starts off every
//! run. The editor checks the rule it holds (300 ms after the last change)
//! by compiling it here, so a problem shows under its field; the core
//! checks again when the rules are saved.
//!
//! Rule text is the owner's; the tester's text came from the network, and
//! a compile error can quote the pattern over several lines: all of it is
//! drawn as plain text only (`sanitize_line` / `sanitize_text`), cut, and
//! never logged (`Debug` shows counts only).

use crate::theme;
use crate::widgets::{muted, truncate};
use aemu_core::{
    Command, Event, FlowId, MAX_PATTERN_CHARS, MAX_QUERY_CHARS, MAX_REPLACEMENT_CHARS,
    MAX_RULE_NAME, MAX_RULES, MatchMode, MatchReplaceSettings, Rule, RuleSet, RuleSide, RuleTarget,
    RuleTestResult, RulesCommand, ScopeFn, UserError, presets, sanitize_line, sanitize_text,
};
use egui::{Button, Label, RichText, TextEdit, Ui};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const SECTION_TITLE: &str = "Match & Replace";
pub const SWITCH_LABEL: &str = "Apply rules";
pub const SWITCH_HOVER: &str = "Rewrite every device's proxied traffic with the enabled rules, in order. Off every time the app starts.";
pub const ADD_RULE: &str = "Add rule";
pub const ADD_FROM_PRESET: &str = "Add from preset ▾";
pub const EDIT: &str = "Edit";
pub const DELETE: &str = "Delete";
pub const DELETE_RULE: &str = "Delete rule";
pub const CANCEL: &str = "Cancel";
pub const MOVE_UP: &str = "↑";
pub const MOVE_DOWN: &str = "↓";
pub const SAVE_RULE: &str = "Save rule";
pub const TEST_TITLE: &str = "Test on the selected flow";
pub const TESTING: &str = "Testing…";
pub const REMOVED_ELSEWHERE: &str = "This rule was removed in another window";
pub const ADD_AS_NEW: &str = "Add as a new rule";
pub const DOLLAR_HINT: &str = "Use ${1} when a letter or digit follows";
pub const NAME_LABEL: &str = "Name";
pub const SIDE_LABEL: &str = "Side";
pub const TARGET_LABEL: &str = "Target";
pub const MATCH_LABEL: &str = "Match";
pub const FIND_LABEL: &str = "Find";
pub const REPLACE_LABEL: &str = "Replace";
/// The Replace field's label for "Add header".
pub const HEADER_LABEL: &str = "Header";
pub const SCOPE_LABEL: &str = "Only for";
pub const SCOPE_HINT: &str = "host:api.example.com (empty: every flow)";
pub const NO_RULES: &str = "No rules yet. Add one, or start from a preset.";
pub const PICK_A_FLOW: &str = "Select a flow in the table to try the rule on it";
pub const CHANGES_NOTHING: &str = "This rule changes nothing in this flow";
pub const ABOUT: &str = "Rules run in order on decrypted or plain HTTP, before Intercept pauses a request. Changed flows are marked ✎ in the Path column (↻: sent by you) and keep their original.";
/// How long the editor waits after a change before checking and testing.
pub const DEBOUNCE: Duration = Duration::from_millis(300);

/// How long a rules change of ours is shown before the live settings win
/// again (the core refused it, with its own error).
const PENDING_FOR: Duration = Duration::from_secs(5);
/// Characters of an error shown at most.
const ERROR_CHARS: usize = 2000;
/// Lines of each tester side shown, and characters of each.
const TEST_LINES: usize = 400;
const TEST_LINE_CHARS: usize = 300;
/// The height of each tester side.
const TEST_HEIGHT: f32 = 140.0;
/// The editor's fields' width at most.
const FIELD_WIDTH: f32 = 380.0;

/// Tokens of tester runs: unique across windows (every window gets every
/// answer).
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

fn rules_count(n: usize) -> String {
    if n == 1 {
        "1 rule".to_string()
    } else {
        format!("{n} rules")
    }
}

/// The line shown in the Flows view while Match & Replace is on (`count`:
/// the enabled rules).
pub fn on_line(count: usize) -> String {
    format!("Match & Replace is on · {}", rules_count(count))
}

pub fn side_label(side: RuleSide) -> &'static str {
    match side {
        RuleSide::Request => "Request",
        RuleSide::Response => "Response",
    }
}

pub fn target_label(target: RuleTarget) -> &'static str {
    match target {
        RuleTarget::StartLine => "Start line",
        RuleTarget::HeaderLine => "Header line",
        RuleTarget::AddHeader => "Add header",
        RuleTarget::Body => "Body",
    }
}

/// What a target does, under the editor's Target field.
pub fn target_note(target: RuleTarget) -> &'static str {
    match target {
        RuleTarget::StartLine => {
            "Edits the first line: GET /path HTTP/1.1, or HTTP/1.1 200 OK. The server can't be changed."
        }
        RuleTarget::HeaderLine => {
            "Runs on each header as Name: value; an empty result removes the header."
        }
        RuleTarget::AddHeader => {
            "Adds this header. Host, Content-Length and connection headers can't be set."
        }
        RuleTarget::Body => {
            "Edits the body as text, up to 1 MiB; gzip and deflate are decoded first, br and zstd are left alone."
        }
    }
}

/// A list row's second part: side and target.
pub fn rule_summary(r: &Rule) -> String {
    let mut s = format!("{} · {}", side_label(r.side), target_label(r.target));
    if !r.scope.trim().is_empty() {
        s.push_str(" · only for some flows");
    }
    s
}

/// A rule's name as the list shows it (`Rule N` when blank, counted from 1).
pub fn rule_name(r: &Rule, index: usize) -> String {
    let name = r.name.trim();
    if name.is_empty() {
        format!("Rule {}", index.saturating_add(1))
    } else {
        sanitize_line(&truncate(name, MAX_RULE_NAME), false)
    }
}

/// Whether a regex replacement has `$` and a group number followed by a
/// letter, digit or `_` (`$1a` is read as the group named `1a`).
pub fn dollar_hint(mode: MatchMode, replace: &str) -> bool {
    if mode != MatchMode::Regex {
        return false;
    }
    let b = replace.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            match b.get(i + 1) {
                // `$$` is a literal dollar.
                Some(b'$') => {
                    i += 2;
                    continue;
                }
                Some(d)
                    if d.is_ascii_digit()
                        && b.get(i + 2)
                            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') =>
                {
                    return true;
                }
                _ => {}
            }
        }
        i += 1;
    }
    false
}

/// One tester line: plain text, and whether the rule changed it.
pub type TestLine = (String, bool);

/// The tester's two sides as lines, each marked when it is not on the
/// other side (counted, so a repeated line is matched once each).
pub fn mark_changes(before: &str, after: &str) -> (Vec<TestLine>, Vec<TestLine>) {
    fn lines(text: &str) -> Vec<&str> {
        let mut v: Vec<&str> = text
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect();
        while v.last().is_some_and(|l| l.is_empty()) {
            v.pop();
        }
        v
    }
    fn marked<'a>(these: &[&'a str], other: &[&'a str]) -> Vec<TestLine> {
        let mut left: HashMap<&str, usize> = HashMap::new();
        for l in other {
            *left.entry(l).or_default() += 1;
        }
        these
            .iter()
            .take(TEST_LINES)
            .map(|l| {
                let same = match left.get_mut(l) {
                    Some(n) if *n > 0 => {
                        *n -= 1;
                        true
                    }
                    _ => false,
                };
                (sanitize_line(&truncate(l, TEST_LINE_CHARS), false), !same)
            })
            .collect()
    }
    let (b, a) = (lines(before), lines(after));
    (marked(&b, &a), marked(&a, &b))
}

/// Which field a problem is shown under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Name,
    Find,
    Replace,
    Scope,
}

/// A problem with the rule in the editor: where, and the plain text.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: Field,
    pub text: String,
}

fn capitalized(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// Why `rule` can't be used, and under which field (the core's own checks:
/// patterns, caps, the header to add, the scope query).
pub fn check_rule(rule: &Rule) -> Option<FieldError> {
    let any: ScopeFn = Arc::new(|_, _| true);
    if let Err(errors) = RuleSet::compile(std::slice::from_ref(rule), any) {
        let reason = errors.first().map(|e| e.reason.as_str()).unwrap_or("");
        let field = if reason.starts_with("the name") {
            Field::Name
        } else if reason.starts_with("the replacement") || reason.starts_with("the header") {
            Field::Replace
        } else {
            Field::Find
        };
        return Some(FieldError {
            field,
            text: sanitize_text(&truncate(&capitalized(reason), ERROR_CHARS)),
        });
    }
    let problem = MatchReplaceSettings {
        rules: vec![rule.clone()],
    }
    .problem()?;
    let text = problem
        .strip_prefix("These rules can't be used: Rule 1: ")
        .unwrap_or(&problem);
    Some(FieldError {
        field: Field::Scope,
        text: sanitize_text(&truncate(text, ERROR_CHARS)),
    })
}

/// A core error as plain text (title, details over their lines, next step).
fn error_text(e: &UserError) -> String {
    let mut text = e.title.clone();
    if !e.details.is_empty() {
        text.push_str(":\n");
        text.push_str(&e.details);
    }
    if !e.next_step.is_empty() {
        text.push('\n');
        text.push_str(&e.next_step);
    }
    sanitize_text(&truncate(&text, ERROR_CHARS))
}

/// What the tester shows: both sides as marked lines.
struct Shown {
    before: Vec<TestLine>,
    after: Vec<TestLine>,
    changed: bool,
}

impl Shown {
    fn of(r: &RuleTestResult) -> Shown {
        let (before, after) = mark_changes(&r.before, &r.after);
        Shown {
            before,
            after,
            changed: !r.changed.is_empty(),
        }
    }
}

#[derive(Default)]
struct Tester {
    open: bool,
    /// The rule and flow last seen, and when they changed.
    key: Option<(Rule, Option<FlowId>)>,
    changed_at: Option<Instant>,
    /// The rule and flow last tried.
    asked: Option<(Rule, FlowId)>,
    /// The token of the run whose answer is wanted.
    token: u64,
    waiting: bool,
    result: Option<Result<Shown, String>>,
}

/// The rule being edited.
struct Editor {
    /// The list's id of the rule (`None`: a new rule, added at the end).
    /// Kept through moves and through the live settings, so Save never
    /// lands on another rule.
    rule_id: Option<u64>,
    draft: Rule,
    /// The draft last checked, and its problem.
    checked: Option<Rule>,
    problem: Option<FieldError>,
    /// Saved and waiting for the core's answer.
    saving: bool,
    /// Why the core refused it, plain text.
    refused: Option<String>,
}

impl Editor {
    fn new(rule_id: Option<u64>, draft: Rule) -> Editor {
        Editor {
            rule_id,
            draft,
            checked: None,
            problem: None,
            saving: false,
            refused: None,
        }
    }

    fn check_now(&mut self) {
        if self.checked.as_ref() != Some(&self.draft) {
            self.problem = check_rule(&self.draft);
            self.checked = Some(self.draft.clone());
        }
    }
}

/// A list action asked for this pass.
enum Action {
    Toggle(usize),
    Up(usize),
    Down(usize),
    Edit(usize),
    AskDelete(usize),
    Delete(usize),
    KeepIt,
    Preset(usize),
    New,
}

#[derive(Default)]
pub struct RulesSection {
    /// The section is open (the footer row).
    pub open: bool,
    /// The switch is on, and how many enabled rules (as the core said).
    pub on: bool,
    pub count: usize,
    /// A switch was asked for and not answered.
    switching: bool,
    /// The saved rules (from the live settings), and each one's id in
    /// this window (ids stay with their rule when it moves).
    saved: Vec<Rule>,
    saved_ids: Vec<u64>,
    /// A change sent to the core and not yet in the live settings, its
    /// ids, and when.
    pending: Option<(Vec<Rule>, Vec<u64>, Instant)>,
    /// The last id given out.
    last_id: u64,
    /// Why the core refused the last change or the switch, plain text.
    error: Option<String>,
    /// The rule whose Delete was clicked (waiting for the confirmation).
    confirm: Option<usize>,
    editor: Option<Editor>,
    tester: Tester,
}

/// Counts only: rules and test texts are the owner's and the network's.
impl fmt::Debug for RulesSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RulesSection")
            .field("open", &self.open)
            .field("on", &self.on)
            .field("count", &self.count)
            .field("rules", &self.rules().len())
            .field("editing", &self.editor.is_some())
            .finish_non_exhaustive()
    }
}

impl RulesSection {
    /// The rules the list shows: a change of ours, else the saved ones.
    pub fn rules(&self) -> &[Rule] {
        match &self.pending {
            Some((mine, _, _)) => mine,
            None => &self.saved,
        }
    }

    /// The ids of [`rules`](Self::rules), in the same order.
    fn ids(&self) -> &[u64] {
        match &self.pending {
            Some((_, ids, _)) => ids,
            None => &self.saved_ids,
        }
    }

    fn new_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// The saved rules from the live settings (every pass). A change of
    /// ours not in them yet stays shown until it is (or it times out).
    /// Rules that came from elsewhere keep the id of an equal rule shown
    /// before; others get new ids.
    pub fn set_saved(&mut self, rules: &[Rule]) {
        if let Some((mine, mine_ids, at)) = &self.pending {
            if mine.as_slice() == rules {
                // Ours arrived: our ids stay, and a save is done.
                self.saved_ids = mine_ids.clone();
                self.saved = rules.to_vec();
                self.pending = None;
                self.confirm = None;
                if self.editor.as_ref().is_some_and(|e| e.saving) {
                    self.editor = None;
                }
                return;
            }
            if at.elapsed() < PENDING_FOR {
                return;
            }
            self.pending = None;
            if let Some(ed) = self.editor.as_mut() {
                ed.saving = false;
            }
        }
        if self.saved != rules {
            let mut free: Vec<Option<(&Rule, u64)>> = self
                .saved
                .iter()
                .zip(self.saved_ids.iter().copied())
                .map(Some)
                .collect();
            let mut ids = Vec::with_capacity(rules.len());
            let mut last = self.last_id;
            for r in rules {
                let same = free
                    .iter_mut()
                    .find(|slot| slot.is_some_and(|(old, _)| old == r))
                    .and_then(Option::take);
                ids.push(match same {
                    Some((_, id)) => id,
                    None => {
                        last += 1;
                        last
                    }
                });
            }
            self.last_id = last;
            self.saved_ids = ids;
            self.saved = rules.to_vec();
            self.confirm = None;
        }
    }

    /// The line the footer row shows while the section is shut, and its
    /// colour.
    pub fn status(&self, p: &theme::Palette) -> (String, egui::Color32) {
        let n = self.rules().len();
        if self.on {
            (format!("On · {}", rules_count(self.count)), p.warn_text)
        } else if n > 0 {
            (format!("Off · {}", rules_count(n)), p.muted)
        } else {
            (
                "Rewrite requests and responses with your own rules".to_string(),
                p.muted,
            )
        }
    }

    fn send(&mut self, rules: Vec<Rule>, ids: Vec<u64>, out: &mut Vec<Command>) {
        self.pending = Some((rules.clone(), ids, Instant::now()));
        self.confirm = None;
        self.error = None;
        out.push(Command::Rules(RulesCommand::SetRules(rules)));
    }

    /// A core event (each window gets every one).
    pub fn on_event(&mut self, e: &Event) {
        match e {
            Event::RulesState { on, count, error } => {
                self.on = *on;
                self.count = *count;
                self.switching = false;
                let text = error.as_ref().map(error_text);
                if text.is_some() {
                    // Refused: the saved rules show again.
                    self.pending = None;
                }
                // A save is done when the live settings have it
                // (`set_saved`); a refusal shows in the editor.
                match (self.editor.as_mut().filter(|e| e.saving), text) {
                    (Some(ed), Some(t)) => {
                        ed.saving = false;
                        ed.refused = Some(t);
                    }
                    (_, text) => self.error = text,
                }
            }
            Event::RuleTest { token, result } if *token == self.tester.token => {
                self.tester.waiting = false;
                self.tester.result = Some(match result {
                    Ok(r) => Ok(Shown::of(r)),
                    Err(why) => Err(sanitize_text(&truncate(why, ERROR_CHARS))),
                });
            }
            _ => {}
        }
    }

    /// Opens the editor on a new rule.
    pub fn new_rule(&mut self) {
        self.editor = Some(Editor::new(
            None,
            Rule {
                name: String::new(),
                enabled: true,
                side: RuleSide::Request,
                target: RuleTarget::HeaderLine,
                mode: MatchMode::Literal,
                find: String::new(),
                replace: String::new(),
                scope: String::new(),
            },
        ));
    }

    /// The rule in the editor (tests; the editor's fields change it in the
    /// UI).
    #[cfg(test)]
    pub fn draft_mut(&mut self) -> Option<&mut Rule> {
        self.editor.as_mut().map(|e| &mut e.draft)
    }

    /// Opens the tester (tests; the section's header does it in the UI).
    #[cfg(test)]
    pub fn open_tester(&mut self) {
        self.tester.open = true;
    }

    /// Checks the rule in the editor and tries it on the selected flow
    /// `focus`, once neither changed for [`DEBOUNCE`]. True while that is
    /// still to come (draw again then).
    pub fn tick(&mut self, now: Instant, focus: Option<FlowId>, out: &mut Vec<Command>) -> bool {
        let Some(ed) = self.editor.as_mut() else {
            self.tester.key = None;
            return false;
        };
        let t = &mut self.tester;
        let shown_focus = focus.filter(|_| t.open);
        let same = t
            .key
            .as_ref()
            .is_some_and(|(r, f)| *r == ed.draft && *f == shown_focus);
        if !same {
            // Another rule or flow: nothing older shows, and a late answer
            // for it is ignored.
            t.key = Some((ed.draft.clone(), shown_focus));
            t.changed_at = Some(now);
            t.result = None;
            t.waiting = false;
            t.asked = None;
            t.token = 0;
        }
        let quiet = t
            .changed_at
            .and_then(|at| now.checked_duration_since(at))
            .is_some_and(|d| d >= DEBOUNCE);
        if !quiet {
            return true;
        }
        ed.check_now();
        if let (true, None, Some(id)) = (t.open, &ed.problem, focus) {
            let ask = (ed.draft.clone(), id);
            if t.asked.as_ref() != Some(&ask) {
                t.asked = Some(ask);
                t.token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
                t.waiting = true;
                t.result = None;
                out.push(Command::Rules(RulesCommand::Test {
                    token: t.token,
                    rules: vec![Rule {
                        enabled: true,
                        ..ed.draft.clone()
                    }],
                    id,
                    side: ed.draft.side,
                }));
            }
        }
        false
    }

    fn act(&mut self, action: Action, out: &mut Vec<Command>) {
        let mut rules = self.rules().to_vec();
        let mut ids = self.ids().to_vec();
        match action {
            Action::Toggle(i) => {
                if let Some(r) = rules.get_mut(i) {
                    r.enabled = !r.enabled;
                    self.send(rules, ids, out);
                }
            }
            Action::Up(i) if i > 0 && i < rules.len() => {
                rules.swap(i - 1, i);
                ids.swap(i - 1, i);
                self.send(rules, ids, out);
            }
            Action::Down(i) if i + 1 < rules.len() => {
                rules.swap(i, i + 1);
                ids.swap(i, i + 1);
                self.send(rules, ids, out);
            }
            Action::Up(_) | Action::Down(_) => {}
            Action::Edit(i) => {
                if let (Some(r), Some(id)) = (rules.get(i), ids.get(i)) {
                    self.editor = Some(Editor::new(Some(*id), r.clone()));
                }
            }
            Action::AskDelete(i) => self.confirm = Some(i),
            Action::KeepIt => self.confirm = None,
            Action::Delete(i) => {
                if i < rules.len() {
                    rules.remove(i);
                    let gone = ids.remove(i);
                    if self
                        .editor
                        .as_ref()
                        .is_some_and(|e| e.rule_id == Some(gone))
                    {
                        self.editor = None;
                    }
                    self.send(rules, ids, out);
                }
            }
            Action::Preset(j) => {
                if let Some(p) = presets().into_iter().nth(j)
                    && rules.len() < MAX_RULES
                {
                    // A preset starts off: it is the owner's to turn on.
                    rules.push(Rule {
                        enabled: false,
                        ..p
                    });
                    ids.push(self.new_id());
                    self.send(rules, ids, out);
                }
            }
            Action::New => self.new_rule(),
        }
    }

    /// Where the editor's rule is in the list now: `Ok(None)` for a new
    /// rule, `Err(())` when it was removed (in another window).
    fn editor_place(&self) -> Result<Option<usize>, ()> {
        match self.editor.as_ref().and_then(|e| e.rule_id) {
            None => Ok(None),
            Some(id) => self.ids().iter().position(|x| *x == id).map(Some).ok_or(()),
        }
    }

    /// Saves the rule in the editor (after checking it) onto the rule it
    /// was opened on, wherever that is now; never onto another rule.
    fn save(&mut self, out: &mut Vec<Command>) {
        let mut rules = self.rules().to_vec();
        let mut ids = self.ids().to_vec();
        let place = self.editor_place();
        let fresh = self.last_id + 1;
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        ed.check_now();
        if ed.problem.is_some() {
            return;
        }
        match place {
            // Gone: the editor offers to add it as a new rule.
            Err(()) => return,
            Ok(Some(i)) => {
                // Its enable box is the list's, not the editor's.
                let enabled = rules[i].enabled;
                rules[i] = Rule {
                    enabled,
                    ..ed.draft.clone()
                };
            }
            Ok(None) if rules.len() < MAX_RULES => {
                rules.push(ed.draft.clone());
                ids.push(fresh);
            }
            Ok(None) => return,
        }
        ed.saving = true;
        ed.refused = None;
        if ids.len() > self.ids().len() {
            self.last_id = fresh;
        }
        self.send(rules, ids, out);
    }

    /// Saves the editor's rule (removed elsewhere) as a new rule.
    fn save_as_new(&mut self, out: &mut Vec<Command>) {
        if let Some(ed) = self.editor.as_mut() {
            ed.rule_id = None;
        }
        self.save(out);
    }

    /// The section's body: switch, list, buttons and the editor. `focus`
    /// is the flow selected in the table (the tester's).
    pub fn body(&mut self, ui: &mut Ui, id: &str, focus: Option<FlowId>, out: &mut Vec<Command>) {
        let p = theme::palette_of(ui);
        ui.horizontal_wrapped(|ui| {
            let mut on = self.on;
            let response =
                ui.add_enabled(!self.switching, egui::Checkbox::new(&mut on, SWITCH_LABEL));
            if response.on_hover_text(SWITCH_HOVER).changed() {
                self.switching = true;
                self.error = None;
                out.push(Command::Rules(RulesCommand::SetOn(on)));
            }
            if self.switching {
                ui.spinner();
            }
        });
        if self.on {
            ui.label(RichText::new(on_line(self.count)).color(p.warn_text));
        }
        if let Some(e) = &self.error {
            ui.add(Label::new(RichText::new(e.as_str()).color(p.bad_text)).wrap());
        }
        muted(ui, ABOUT);
        ui.add_space(4.0);
        let mut action = None;
        let rules = self.rules().to_vec();
        if rules.is_empty() {
            muted(ui, NO_RULES);
        }
        let last = rules.len().saturating_sub(1);
        let editing = self.editor.as_ref().map(|e| e.rule_id);
        for (i, r) in rules.iter().enumerate() {
            let name = rule_name(r, i);
            ui.horizontal_wrapped(|ui| {
                let mut enabled = r.enabled;
                if ui
                    .checkbox(&mut enabled, name.as_str())
                    .on_hover_text("Use this rule while Match & Replace is on")
                    .changed()
                {
                    action = Some(Action::Toggle(i));
                }
                muted(ui, rule_summary(r));
                if ui
                    .add_enabled(i > 0, Button::new(MOVE_UP))
                    .on_hover_text("Move up: rules run from the top")
                    .clicked()
                {
                    action = Some(Action::Up(i));
                }
                if ui
                    .add_enabled(i < last, Button::new(MOVE_DOWN))
                    .on_hover_text("Move down: rules run from the top")
                    .clicked()
                {
                    action = Some(Action::Down(i));
                }
                if ui
                    .add_enabled(editing.is_none(), Button::new(EDIT))
                    .on_disabled_hover_text("Save or cancel the rule being edited first")
                    .clicked()
                {
                    action = Some(Action::Edit(i));
                }
                if ui.button(DELETE).clicked() {
                    action = Some(Action::AskDelete(i));
                }
            });
            if self.confirm == Some(i) {
                ui.horizontal_wrapped(|ui| {
                    ui.label(format!("Delete “{name}”?"));
                    if ui
                        .button(RichText::new(DELETE_RULE).color(p.bad_text))
                        .clicked()
                    {
                        action = Some(Action::Delete(i));
                    }
                    if ui.button(CANCEL).clicked() {
                        action = Some(Action::KeepIt);
                    }
                });
            }
        }
        let room = rules.len() < MAX_RULES;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(room && self.editor.is_none(), Button::new(ADD_RULE))
                .clicked()
            {
                action = Some(Action::New);
            }
            ui.add_enabled_ui(room, |ui| {
                ui.menu_button(ADD_FROM_PRESET, |ui| {
                    for (j, preset) in presets().iter().enumerate() {
                        let hover = format!(
                            "{} · {} (added turned off)",
                            side_label(preset.side),
                            target_label(preset.target)
                        );
                        if ui.button(&preset.name).on_hover_text(hover).clicked() {
                            action = Some(Action::Preset(j));
                            ui.close();
                        }
                    }
                });
            });
            if !room {
                muted(ui, format!("At most {MAX_RULES} rules"));
            }
        });
        if let Some(a) = action {
            self.act(a, out);
        }
        if self.editor.is_some() {
            ui.add_space(6.0);
            self.editor_ui(ui, id, focus, out);
        }
    }

    fn editor_ui(&mut self, ui: &mut Ui, id: &str, focus: Option<FlowId>, out: &mut Vec<Command>) {
        let p = theme::palette_of(ui);
        let place = self.editor_place();
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        let title = match place {
            Ok(Some(i)) => format!("Edit rule {}", i + 1),
            Ok(None) => "New rule".to_string(),
            Err(()) => "Edit rule".to_string(),
        };
        ui.label(RichText::new(title).strong());
        let width = ui.available_width().min(FIELD_WIDTH);
        let problem_row = |ui: &mut Ui, text: Option<&str>| {
            if let Some(text) = text {
                ui.label("");
                ui.add(Label::new(RichText::new(text).monospace().color(p.bad_text)).wrap());
                ui.end_row();
            }
        };
        let d = &mut ed.draft;
        let mut problems = [Field::Name, Field::Find, Field::Replace, Field::Scope].map(|f| {
            ed.problem
                .as_ref()
                .filter(|p| p.field == f)
                .map(|p| p.text.clone())
        });
        // A problem of an older draft doesn't show on the new one's fields.
        if ed.checked.as_ref() != Some(&*d) {
            problems = [None, None, None, None];
        }
        egui::Grid::new(("rules-editor", id))
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label(NAME_LABEL);
                ui.add(
                    TextEdit::singleline(&mut d.name)
                        .char_limit(MAX_RULE_NAME)
                        .hint_text("Optional")
                        .desired_width(width),
                );
                ui.end_row();
                problem_row(ui, problems[0].as_deref());
                ui.label(SIDE_LABEL);
                ui.horizontal(|ui| {
                    for side in [RuleSide::Request, RuleSide::Response] {
                        if ui
                            .add(Button::selectable(d.side == side, side_label(side)))
                            .clicked()
                        {
                            d.side = side;
                        }
                    }
                });
                ui.end_row();
                ui.label(TARGET_LABEL);
                egui::ComboBox::from_id_salt(("rules-target", id))
                    .selected_text(target_label(d.target))
                    .show_ui(ui, |ui| {
                        for t in [
                            RuleTarget::StartLine,
                            RuleTarget::HeaderLine,
                            RuleTarget::AddHeader,
                            RuleTarget::Body,
                        ] {
                            ui.selectable_value(&mut d.target, t, target_label(t));
                        }
                    });
                ui.end_row();
                ui.label("");
                ui.add(Label::new(RichText::new(target_note(d.target)).color(p.muted)).wrap());
                ui.end_row();
                let adds = d.target == RuleTarget::AddHeader;
                if !adds {
                    ui.label(MATCH_LABEL);
                    ui.horizontal(|ui| {
                        for (mode, label) in
                            [(MatchMode::Literal, "Literal"), (MatchMode::Regex, "Regex")]
                        {
                            if ui.add(Button::selectable(d.mode == mode, label)).clicked() {
                                d.mode = mode;
                            }
                        }
                    });
                    ui.end_row();
                    ui.label(FIND_LABEL);
                    let hint = match d.mode {
                        MatchMode::Literal => "Text to find",
                        MatchMode::Regex => "(?i)^user-agent:.*$",
                    };
                    ui.add(
                        TextEdit::singleline(&mut d.find)
                            .char_limit(MAX_PATTERN_CHARS)
                            .font(egui::TextStyle::Monospace)
                            .hint_text(hint)
                            .desired_width(width),
                    );
                    ui.end_row();
                    problem_row(ui, problems[1].as_deref());
                }
                ui.label(if adds { HEADER_LABEL } else { REPLACE_LABEL });
                let hint = match (d.target, d.mode) {
                    (RuleTarget::AddHeader, _) => "Name: value",
                    (RuleTarget::HeaderLine, _) => "Empty: remove the header",
                    (_, MatchMode::Regex) => "$1 or ${name} for a group",
                    _ => "",
                };
                ui.add(
                    TextEdit::singleline(&mut d.replace)
                        .char_limit(MAX_REPLACEMENT_CHARS)
                        .font(egui::TextStyle::Monospace)
                        .hint_text(hint)
                        .desired_width(width),
                );
                ui.end_row();
                problem_row(ui, problems[2].as_deref());
                if !adds && dollar_hint(d.mode, &d.replace) {
                    ui.label("");
                    ui.label(RichText::new(DOLLAR_HINT).color(p.warn_text));
                    ui.end_row();
                }
                ui.label(SCOPE_LABEL);
                ui.add(
                    TextEdit::singleline(&mut d.scope)
                        .char_limit(MAX_QUERY_CHARS)
                        .hint_text(SCOPE_HINT)
                        .desired_width(width),
                );
                ui.end_row();
                problem_row(ui, problems[3].as_deref());
            });
        let mut save = false;
        let mut save_new = false;
        let mut cancel = false;
        let removed = place.is_err();
        if removed {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(REMOVED_ELSEWHERE).color(p.warn_text));
                save_new = ui.button(ADD_AS_NEW).clicked();
            });
        }
        ui.horizontal(|ui| {
            save = ui
                .add_enabled(!ed.saving && !removed, Button::new(SAVE_RULE))
                .on_hover_text("Save this rule (it applies at once while Match & Replace is on)")
                .clicked();
            cancel = ui.button(CANCEL).clicked();
            if ed.saving {
                ui.spinner();
            }
        });
        if let Some(r) = &ed.refused {
            ui.add(Label::new(RichText::new(r.as_str()).color(p.bad_text)).wrap());
        }
        // The tester shows only the problem while the draft has one.
        let problem = ed
            .problem
            .as_ref()
            .filter(|_| ed.checked.as_ref() == Some(&ed.draft))
            .map(|p| p.text.clone());
        self.tester_ui(ui, id, focus, problem.as_deref());
        if cancel {
            self.editor = None;
        } else if save_new {
            self.save_as_new(out);
        } else if save {
            self.save(out);
        }
    }

    fn tester_ui(&mut self, ui: &mut Ui, id: &str, focus: Option<FlowId>, problem: Option<&str>) {
        let p = theme::palette_of(ui);
        let side = self
            .editor
            .as_ref()
            .map_or(RuleSide::Request, |e| e.draft.side);
        let t = &mut self.tester;
        let response = egui::CollapsingHeader::new(TEST_TITLE)
            .id_salt(("rules-tester", id))
            .open(Some(t.open))
            .show(ui, |ui| {
                if focus.is_none() {
                    muted(ui, PICK_A_FLOW);
                    return;
                }
                muted(
                    ui,
                    format!(
                        "The rule (as if on) on the selected flow's {}, as the {} sent it",
                        side_label(side).to_lowercase(),
                        match side {
                            RuleSide::Request => "device",
                            RuleSide::Response => "server",
                        }
                    ),
                );
                if let Some(problem) = problem {
                    ui.add(Label::new(RichText::new(problem).color(p.bad_text)).wrap());
                    return;
                }
                match &t.result {
                    // Waiting for the debounce or the answer.
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            muted(ui, TESTING);
                        });
                    }
                    Some(Err(why)) => {
                        ui.add(Label::new(RichText::new(why.as_str()).color(p.bad_text)).wrap());
                    }
                    Some(Ok(shown)) => {
                        if !shown.changed {
                            muted(ui, CHANGES_NOTHING);
                        }
                        for (title, lines, mark, color) in [
                            ("Before", &shown.before, "- ", p.bad_text),
                            ("After", &shown.after, "+ ", p.ok_text),
                        ] {
                            ui.label(RichText::new(title).strong());
                            egui::ScrollArea::both()
                                .id_salt(("rules-tester", id, title))
                                .max_height(TEST_HEIGHT)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    for (line, changed) in lines {
                                        let text = if *changed {
                                            RichText::new(format!("{mark}{line}")).color(color)
                                        } else {
                                            RichText::new(format!("  {line}"))
                                        };
                                        ui.add(Label::new(text.monospace()).extend());
                                    }
                                });
                        }
                    }
                }
            });
        if response.header_response.clicked() {
            t.open = !t.open;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::table;
    use crate::panels::traffic::TrafficView;
    use aemu_core::{DeviceKind, RuleTestResult, RulesCommand, presets};

    fn rule(name: &str) -> Rule {
        Rule {
            name: name.into(),
            enabled: true,
            side: RuleSide::Request,
            target: RuleTarget::HeaderLine,
            mode: MatchMode::Literal,
            find: "a".into(),
            replace: "b".into(),
            scope: String::new(),
        }
    }

    fn section(rules: &[Rule]) -> RulesSection {
        let mut s = RulesSection {
            open: true,
            ..RulesSection::default()
        };
        s.set_saved(rules);
        s
    }

    /// One pass of the section's body: its commands and the texts drawn.
    fn pass(
        ctx: &egui::Context,
        s: &mut RulesSection,
        focus: Option<FlowId>,
        events: Vec<egui::Event>,
    ) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
        let mut out = vec![];
        let input = table::testing::input((900.0, 1400.0), events);
        let mut output = ctx.run_ui(input, |ui| s.body(ui, "d", focus, &mut out));
        output.textures_delta.clear();
        let mut texts = vec![];
        fn walk(shape: &egui::Shape, texts: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    texts.push((t.galley.text().to_string(), t.visual_bounding_rect()))
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| walk(s, texts)),
                _ => {}
            }
        }
        for c in &output.shapes {
            walk(&c.shape, &mut texts);
        }
        (out, texts)
    }

    fn drawn(s: &mut RulesSection) -> Vec<(String, egui::Rect)> {
        let ctx = egui::Context::default();
        pass(&ctx, s, None, vec![]);
        pass(&ctx, s, None, vec![]).1
    }

    fn texts(s: &mut RulesSection) -> Vec<String> {
        drawn(s).into_iter().map(|(t, _)| t).collect()
    }

    /// Clicks the `nth` text `label` (from 0) in `ctx`; the commands sent.
    fn click_in(
        ctx: &egui::Context,
        s: &mut RulesSection,
        label: &str,
        nth: usize,
    ) -> Vec<Command> {
        pass(ctx, s, None, vec![]);
        let (_, texts) = pass(ctx, s, None, vec![]);
        let at = texts
            .iter()
            .filter(|(t, _)| t == label)
            .nth(nth)
            .unwrap_or_else(|| panic!("{label} #{nth} in {texts:?}"))
            .1
            .center();
        let [down, up] = table::testing::click_at(at);
        let mut out = pass(ctx, s, None, down).0;
        out.extend(pass(ctx, s, None, up).0);
        out
    }

    fn click(s: &mut RulesSection, label: &str, nth: usize) -> Vec<Command> {
        click_in(&egui::Context::default(), s, label, nth)
    }

    fn saved(out: &[Command]) -> Vec<Vec<Rule>> {
        out.iter()
            .filter_map(|c| match c {
                Command::Rules(RulesCommand::SetRules(r)) => Some(r.clone()),
                _ => None,
            })
            .collect()
    }

    fn names(rules: &[Rule]) -> Vec<&str> {
        rules.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn rule_list_order_buttons_reorder() {
        let mut s = section(&[rule("a"), rule("b"), rule("c")]);
        // The first rule can't go up, the last can't go down.
        assert!(saved(&click(&mut s, MOVE_UP, 0)).is_empty());
        assert!(saved(&click(&mut s, MOVE_DOWN, 2)).is_empty());
        let sent = saved(&click(&mut s, MOVE_DOWN, 0));
        assert_eq!(sent.len(), 1);
        assert_eq!(names(&sent[0]), ["b", "a", "c"]);
        // The list shows the new order at once.
        let sent = saved(&click(&mut s, MOVE_UP, 2));
        assert_eq!(names(&sent[0]), ["b", "c", "a"]);
        // The enable box saves too.
        let sent = saved(&click(&mut s, "b", 0));
        assert_eq!(sent.len(), 1);
        assert!(!sent[0][0].enabled);
    }

    #[test]
    fn delete_rule_asks_first() {
        let mut s = section(&[rule("a"), rule("b")]);
        assert!(click(&mut s, DELETE, 0).is_empty(), "nothing yet");
        let shown = texts(&mut s);
        assert!(shown.iter().any(|t| t == "Delete “a”?"), "{shown:?}");
        // Cancel keeps it.
        assert!(click(&mut s, CANCEL, 0).is_empty());
        assert!(!texts(&mut s).iter().any(|t| t == "Delete “a”?"));
        click(&mut s, DELETE, 0);
        let sent = saved(&click(&mut s, DELETE_RULE, 0));
        assert_eq!(sent.len(), 1);
        assert_eq!(names(&sent[0]), ["b"]);
    }

    #[test]
    fn preset_adds_a_disabled_copy() {
        let mut s = section(&[rule("a")]);
        let ctx = egui::Context::default();
        assert!(click_in(&ctx, &mut s, ADD_FROM_PRESET, 0).is_empty());
        let preset = presets().remove(1);
        let sent = saved(&click_in(&ctx, &mut s, &preset.name, 0));
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].len(), 2);
        assert_eq!(sent[0][0], rule("a"));
        let copy = &sent[0][1];
        assert!(!copy.enabled, "a preset starts off");
        assert_eq!(
            *copy,
            Rule {
                enabled: false,
                ..preset
            }
        );
    }

    #[test]
    fn compile_error_shows_under_the_field() {
        let mut s = section(&[]);
        s.new_rule();
        {
            let d = s.draft_mut().expect("editor");
            d.mode = MatchMode::Regex;
            d.target = RuleTarget::Body;
            d.find = "(a".into();
        }
        let t0 = Instant::now();
        let mut out = vec![];
        s.tick(t0, None, &mut out);
        s.tick(t0 + DEBOUNCE + Duration::from_millis(10), None, &mut out);
        assert!(out.is_empty());
        let all = drawn(&mut s);
        let at = |want: &str| {
            all.iter()
                .find(|(t, _)| t == want)
                .unwrap_or_else(|| panic!("{want} in {all:?}"))
                .1
        };
        let error = all
            .iter()
            .find(|(t, _)| t.starts_with("The pattern isn't valid"))
            .unwrap_or_else(|| panic!("the error in {all:?}"))
            .1;
        assert!(error.min.y > at(FIND_LABEL).max.y, "under Find");
        assert!(error.max.y < at(REPLACE_LABEL).min.y, "over Replace");
        // Saving is refused while the rule can't be used.
        assert!(saved(&click(&mut s, SAVE_RULE, 0)).is_empty());
        // A scope that names a body shows under its own field.
        {
            let d = s.draft_mut().expect("editor");
            d.find = "a".into();
            d.scope = "body:secret".into();
        }
        let t1 = Instant::now();
        s.tick(t1, None, &mut out);
        s.tick(t1 + DEBOUNCE + Duration::from_millis(10), None, &mut out);
        let all = drawn(&mut s);
        let scope = all
            .iter()
            .find(|(t, _)| t.starts_with("The scope"))
            .unwrap_or_else(|| panic!("the scope error in {all:?}"))
            .1;
        let label = all.iter().find(|(t, _)| t == SCOPE_LABEL).expect("label").1;
        assert!(scope.min.y > label.max.y);
    }

    #[test]
    fn tester_debounces_and_shows_changed_lines() {
        let mut s = section(&[]);
        s.new_rule();
        {
            let d = s.draft_mut().expect("editor");
            d.find = "device".into();
            d.replace = "test".into();
        }
        s.open_tester();
        let flow = Some(FlowId(7));
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let mut out = vec![];
        s.tick(t0, flow, &mut out);
        s.tick(ms(100), flow, &mut out);
        s.draft_mut().expect("editor").replace = "tested".into();
        s.tick(ms(200), flow, &mut out);
        s.tick(ms(450), flow, &mut out);
        assert!(out.is_empty(), "debounced: {out:?}");
        s.tick(ms(520), flow, &mut out);
        let tests: Vec<_> = out
            .iter()
            .filter_map(|c| match c {
                Command::Rules(RulesCommand::Test {
                    token,
                    rules,
                    id,
                    side,
                }) => Some((*token, rules.clone(), *id, *side)),
                _ => None,
            })
            .collect();
        assert_eq!(tests.len(), 1, "{out:?}");
        let (token, rules, id, side) = tests[0].clone();
        assert_eq!((id, side), (FlowId(7), RuleSide::Request));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].replace, "tested");
        assert!(rules[0].enabled);
        // Nothing changed: not asked again.
        out.clear();
        s.tick(ms(1000), flow, &mut out);
        assert!(out.is_empty());
        // An older answer is ignored; this one is shown with its marks.
        let result = |after: &str| RuleTestResult {
            before: "GET / HTTP/1.1\r\nUser-Agent: device\r\n\r\n".into(),
            after: format!("GET / HTTP/1.1\r\nUser-Agent: {after}\r\n\r\n"),
            changed: vec![0],
        };
        s.on_event(&Event::RuleTest {
            token: token.wrapping_sub(1),
            result: Ok(result("old")),
        });
        s.on_event(&Event::RuleTest {
            token,
            result: Ok(result("tested")),
        });
        let ctx = egui::Context::default();
        pass(&ctx, &mut s, flow, vec![]);
        let shown: Vec<String> = pass(&ctx, &mut s, flow, vec![])
            .1
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        assert!(
            shown.iter().any(|t| t == "- User-Agent: device"),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t == "+ User-Agent: tested"),
            "{shown:?}"
        );
        assert!(shown.iter().any(|t| t == "  GET / HTTP/1.1"), "{shown:?}");
        assert!(!shown.iter().any(|t| t.contains("old")), "{shown:?}");
    }

    #[test]
    fn on_line_shows_rule_count() {
        assert_eq!(on_line(1), "Match & Replace is on · 1 rule");
        assert_eq!(on_line(3), "Match & Replace is on · 3 rules");
        let mut v = TrafficView::default();
        let draw = |v: &mut TrafficView| {
            let ctx = egui::Context::default();
            let mut texts = vec![];
            for _ in 0..2 {
                let mut out = vec![];
                let input = table::testing::input((1200.0, 900.0), vec![]);
                let mut o = ctx.run_ui(input, |ui| {
                    v.ui(ui, "d", DeviceKind::Research, &mut None, &mut out)
                });
                o.textures_delta.clear();
                texts = o
                    .shapes
                    .iter()
                    .filter_map(|c| match &c.shape {
                        egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
            }
            texts
        };
        assert!(
            !draw(&mut v)
                .iter()
                .any(|t| t.starts_with("Match & Replace is on"))
        );
        v.on_event(
            "d",
            &Event::RulesState {
                on: true,
                count: 2,
                error: None,
            },
        );
        let shown = draw(&mut v);
        assert!(
            shown.iter().any(|t| t == "Match & Replace is on · 2 rules"),
            "{shown:?}"
        );
    }

    #[test]
    fn dollar_hint_problem_fields_and_marks() {
        assert!(dollar_hint(MatchMode::Regex, "$1a"));
        assert!(dollar_hint(MatchMode::Regex, "x$12"));
        assert!(!dollar_hint(MatchMode::Regex, "${1}a"));
        assert!(!dollar_hint(MatchMode::Regex, "$1 a"));
        assert!(!dollar_hint(MatchMode::Regex, "$$1a"));
        assert!(!dollar_hint(MatchMode::Literal, "$1a"));
        // Problems land under the field they are about.
        let add = Rule {
            target: RuleTarget::AddHeader,
            replace: "Content-Length: 5".into(),
            ..rule("x")
        };
        assert_eq!(check_rule(&add).expect("refused").field, Field::Replace);
        let long = Rule {
            name: "n".repeat(MAX_RULE_NAME + 1),
            ..rule("x")
        };
        assert_eq!(check_rule(&long).expect("refused").field, Field::Name);
        assert!(check_rule(&rule("x")).is_none());
        // A repeated line is matched once on each side.
        let (before, after) = mark_changes("a\r\nb\r\nb\r\n", "a\r\nb\r\nc\r\n");
        let line = |t: &str, c: bool| (t.to_string(), c);
        assert_eq!(
            before,
            [line("a", false), line("b", false), line("b", true)]
        );
        assert_eq!(after, [line("a", false), line("b", false), line("c", true)]);
    }

    #[test]
    fn a_change_shows_until_the_live_settings_have_it_and_a_refusal_reverts() {
        let mut s = section(&[rule("a"), rule("b")]);
        click(&mut s, MOVE_DOWN, 0);
        // The live settings haven't got it yet: the change stays shown.
        s.set_saved(&[rule("a"), rule("b")]);
        assert_eq!(names(s.rules()), ["b", "a"]);
        // Refused: the saved order again, and why.
        s.on_event(&Event::RulesState {
            on: false,
            count: 2,
            error: Some(UserError {
                title: "Couldn't use these rules".into(),
                details: "Rule 1: the pattern isn't valid:\n    (a\n    ^".into(),
                next_step: String::new(),
            }),
        });
        s.set_saved(&[rule("a"), rule("b")]);
        assert_eq!(names(s.rules()), ["a", "b"]);
        let shown = texts(&mut s);
        assert!(
            shown
                .iter()
                .any(|t| t.starts_with("Couldn't use these rules:\nRule 1")),
            "{shown:?}"
        );
        // The section's switch sends SetOn.
        let out = click(&mut s, SWITCH_LABEL, 0);
        assert!(
            matches!(out.as_slice(), [Command::Rules(RulesCommand::SetOn(true))]),
            "{out:?}"
        );
    }

    #[test]
    fn move_down_then_save_edits_the_same_rule() {
        let mut s = section(&[rule("a"), rule("b"), rule("c")]);
        click(&mut s, EDIT, 0);
        s.draft_mut().expect("editor").name = "a2".into();
        let sent = saved(&click(&mut s, MOVE_DOWN, 0));
        assert_eq!(names(&sent[0]), ["b", "a", "c"]);
        // The live settings have the new order; the editor stays on "a".
        s.set_saved(&sent[0]);
        let shown = texts(&mut s);
        assert!(shown.iter().any(|t| t == "Edit rule 2"), "{shown:?}");
        let sent = saved(&click(&mut s, SAVE_RULE, 0));
        assert_eq!(sent.len(), 1);
        assert_eq!(names(&sent[0]), ["b", "a2", "c"]);
        // Another window reorders: the save still lands on the same rule.
        let mut s = section(&[rule("a"), rule("b")]);
        click(&mut s, EDIT, 0);
        s.draft_mut().expect("editor").name = "a3".into();
        s.set_saved(&[rule("b"), rule("a")]);
        let sent = saved(&click(&mut s, SAVE_RULE, 0));
        assert_eq!(names(&sent[0]), ["b", "a3"]);
    }

    #[test]
    fn rule_deleted_elsewhere_is_not_overwritten() {
        let mut s = section(&[rule("a"), rule("b")]);
        click(&mut s, EDIT, 1);
        s.draft_mut().expect("editor").name = "b2".into();
        // Another window deletes "b" and adds "c" where it was.
        s.set_saved(&[rule("a"), rule("c")]);
        assert!(saved(&click(&mut s, SAVE_RULE, 0)).is_empty());
        let shown = texts(&mut s);
        assert!(shown.iter().any(|t| t == REMOVED_ELSEWHERE), "{shown:?}");
        let sent = saved(&click(&mut s, ADD_AS_NEW, 0));
        assert_eq!(sent.len(), 1);
        assert_eq!(names(&sent[0]), ["a", "c", "b2"]);
    }

    #[test]
    fn tester_result_clears_when_the_draft_or_flow_changes() {
        let mut s = section(&[]);
        s.new_rule();
        {
            let d = s.draft_mut().expect("editor");
            d.find = "device".into();
            d.replace = "test".into();
        }
        s.open_tester();
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        let tokens = |out: &[Command]| -> Vec<u64> {
            out.iter()
                .filter_map(|c| match c {
                    Command::Rules(RulesCommand::Test { token, .. }) => Some(*token),
                    _ => None,
                })
                .collect()
        };
        let answer = |s: &mut RulesSection, token: u64| {
            s.on_event(&Event::RuleTest {
                token,
                result: Ok(RuleTestResult {
                    before: "User-Agent: device\r\n".into(),
                    after: "User-Agent: test\r\n".into(),
                    changed: vec![0],
                }),
            })
        };
        let shown = |s: &mut RulesSection, focus: Option<FlowId>| -> Vec<String> {
            let ctx = egui::Context::default();
            pass(&ctx, s, focus, vec![]);
            pass(&ctx, s, focus, vec![])
                .1
                .into_iter()
                .map(|(t, _)| t)
                .collect()
        };
        let old = "- User-Agent: device";
        let mut out = vec![];
        let f7 = Some(FlowId(7));
        s.tick(t0, f7, &mut out);
        s.tick(ms(400), f7, &mut out);
        answer(&mut s, tokens(&out)[0]);
        assert!(shown(&mut s, f7).iter().any(|t| t == old));
        // Another flow: the old result goes at once; "Testing…" until asked.
        let f8 = Some(FlowId(8));
        out.clear();
        s.tick(ms(500), f8, &mut out);
        let now = shown(&mut s, f8);
        assert!(!now.iter().any(|t| t == old), "{now:?}");
        assert!(now.iter().any(|t| t == TESTING), "{now:?}");
        s.tick(ms(900), f8, &mut out);
        answer(&mut s, tokens(&out)[0]);
        assert!(shown(&mut s, f8).iter().any(|t| t == old));
        // A draft with a problem: only the problem, no result, no test.
        {
            let d = s.draft_mut().expect("editor");
            d.mode = MatchMode::Regex;
            d.find = "(device".into();
        }
        out.clear();
        s.tick(ms(1000), f8, &mut out);
        s.tick(ms(1400), f8, &mut out);
        assert!(tokens(&out).is_empty());
        let now = shown(&mut s, f8);
        assert!(!now.iter().any(|t| t == old), "{now:?}");
        assert!(!now.iter().any(|t| t == TESTING), "{now:?}");
        // Back to the rule tried before: it is tried again.
        {
            let d = s.draft_mut().expect("editor");
            d.mode = MatchMode::Literal;
            d.find = "device".into();
        }
        s.tick(ms(1500), f8, &mut out);
        s.tick(ms(1900), f8, &mut out);
        assert_eq!(tokens(&out).len(), 1, "{out:?}");
    }
}
