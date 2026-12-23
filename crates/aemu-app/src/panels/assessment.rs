//! MASVS in the device window and the assessment report (M7 F10, D10.2 and
//! D10.3). The Findings view, App analysis and TLS rejections show each
//! item's MASVS category and MASTG tests (from `aemu_core::masvs_for`), and
//! offer "Not an issue…" on it: a reason (1 to 500 characters) is asked for
//! and the suppression is recorded in the workspace open on the device
//! (`WorkspaceCommand::Suppress`). Without a workspace the button is off and
//! the reason ("Open a workspace to record this") is said as small text.
//! "Show suppressed" brings the hidden items back, marked with their reason.
//!
//! The Workspace tab's "Assessment report…" opens [`ReportDialog`]: the
//! report's secret check (`aemu_core::report_preview`), with a tick per
//! secret-looking piece (left out unless ticked), then a file to save it
//! to. Every text from the device or an APK is drawn through `clean`.

use super::app_report::clean;
use super::menu::small_note;
use crate::pickers::Pick;
use crate::widgets::{muted, primary_button};
use aemu_core::{
    Command, MAX_REASON_CHARS, Masvs, MasvsRow, ReportInput, ReportPreview, SuppressKey,
    Suppression, WorkspaceCommand, WorkspaceError, check_reason, mastg_id, report_preview,
    suppress_disabled_reason,
};
use egui::{Label, Modal, RichText, ScrollArea, TextEdit, Ui};
use std::collections::BTreeSet;
use std::sync::Arc;

/// The button that records a suppression.
pub const NOT_AN_ISSUE: &str = "Not an issue…";
/// The switch that shows suppressed items again, marked.
pub const SHOW_SUPPRESSED: &str = "Show suppressed";
/// The button that removes a suppression.
pub const COUNT_AGAIN: &str = "Count it again";
/// The Workspace tab's button.
pub const REPORT_BUTTON: &str = "Assessment report…";
/// Under the Workspace tab's button.
pub const REPORT_HINT: &str = "A Markdown report of this window's findings, App analysis notes \
     and TLS rejections, grouped by MASVS category, with your notes and what you marked Not an \
     issue.";
/// The suppression dialog's button.
pub const RECORD: &str = "Record";
pub const CANCEL: &str = "Cancel";
/// The report dialog's button.
pub const SAVE_REPORT: &str = "Save…";
/// Said when nothing in the report looks like a secret.
pub const NO_SECRETS: &str = "Nothing in the report looks like a secret.";
/// Said over the secret-looking pieces.
pub const SECRETS_LEFT_OUT: &str =
    "These look like they hold secrets and are left out unless ticked:";

/// Characters of a reason shown beside a suppressed item.
const REASON_CHARS: usize = 160;
/// Characters of an item's name shown in the dialog.
const WHAT_CHARS: usize = 300;

/// What a view needs to offer "Not an issue…": the workspace open on the
/// device (its id), its suppressions, and whether suppressed items show.
#[derive(Debug, Clone, Default)]
pub struct SuppressCtx {
    pub workspace: Option<String>,
    pub list: Arc<Vec<Suppression>>,
    pub show: bool,
}

impl SuppressCtx {
    /// Why "Not an issue…" is off (`None`: it is on).
    pub fn disabled_reason(&self) -> Option<&'static str> {
        suppress_disabled_reason(self.workspace.is_some())
    }

    /// The suppression of `key` in the open workspace.
    pub fn find(&self, key: &SuppressKey) -> Option<&Suppression> {
        self.workspace.as_ref()?;
        self.list.iter().find(|s| &s.key == key)
    }

    /// Whether the item of `key` is hidden (suppressed, and suppressed
    /// items don't show).
    pub fn hides(&self, key: &SuppressKey) -> bool {
        !self.show && self.find(key).is_some()
    }

    /// What tells two states apart for a view's cache: the list's identity
    /// and the switch.
    pub fn version(&self) -> (usize, bool, bool) {
        (
            Arc::as_ptr(&self.list) as usize,
            self.show,
            self.workspace.is_some(),
        )
    }
}

/// What a view asks of the window. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub enum SuppressAction {
    /// Ask for a reason, then record `key` (`what` names it, plain).
    Ask {
        key: SuppressKey,
        what: String,
    },
    Unsuppress(SuppressKey),
    /// "Show suppressed" switched.
    Show(bool),
}

impl std::fmt::Debug for SuppressAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SuppressAction::Ask { key, what } => f
                .debug_struct("Ask")
                .field("key", key)
                .field("what", &format!("<{} bytes>", what.len()))
                .finish(),
            SuppressAction::Unsuppress(key) => f.debug_tuple("Unsuppress").field(key).finish(),
            SuppressAction::Show(on) => f.debug_tuple("Show").field(on).finish(),
        }
    }
}

/// A row's MASVS tag: the category and its MASTG tests
/// ("NETWORK · MASTG-TEST-0235, MASTG-TEST-0236").
pub fn tag_text(row: MasvsRow) -> String {
    let tag = match row.category {
        Masvs::Backend => "Backend (outside MASVS)".to_owned(),
        Masvs::Info => "Analysis note".to_owned(),
        c => format!("MASVS-{}", c.tag()),
    };
    if row.mastg.is_empty() {
        tag
    } else {
        let ids: Vec<String> = row.mastg.iter().map(|n| mastg_id(n)).collect();
        format!("{tag} · {}", ids.join(", "))
    }
}

/// A row's tag as small muted text.
pub fn tag_label(ui: &mut Ui, row: MasvsRow) {
    small_note(ui, &tag_text(row));
}

/// The line over a view's items: "Show suppressed", and, without a
/// workspace, why "Not an issue…" is off (small text, never hover-only).
pub fn suppress_header(ui: &mut Ui, cx: &SuppressCtx, actions: &mut Vec<SuppressAction>) {
    match cx.disabled_reason() {
        Some(why) => small_note(ui, why),
        None => {
            ui.horizontal_wrapped(|ui| {
                let mut show = cx.show;
                if ui.checkbox(&mut show, SHOW_SUPPRESSED).changed() {
                    actions.push(SuppressAction::Show(show));
                }
                if !cx.list.is_empty() {
                    let n = cx.list.len();
                    small_note(
                        ui,
                        &format!(
                            "{n} {} marked Not an issue in this workspace",
                            if n == 1 { "item" } else { "items" }
                        ),
                    );
                }
            });
        }
    }
}

/// One item's control: "Not an issue…" (off without a workspace), or, for
/// a suppressed item shown, its mark with the reason and "Count it again".
pub fn suppress_control(
    ui: &mut Ui,
    cx: &SuppressCtx,
    key: &SuppressKey,
    what: &str,
    actions: &mut Vec<SuppressAction>,
) {
    if let Some(s) = cx.find(key) {
        let color = crate::theme::palette_of(ui).warn_text;
        let text = format!("Not an issue: {}", clean(&s.reason, REASON_CHARS));
        ui.add(Label::new(RichText::new(text).small().color(color)).wrap());
        if ui.small_button(COUNT_AGAIN).clicked() {
            actions.push(SuppressAction::Unsuppress(key.clone()));
        }
        return;
    }
    let reason = cx.disabled_reason();
    let button = ui.add_enabled(reason.is_none(), egui::Button::new(NOT_AN_ISSUE).small());
    match reason {
        Some(why) => {
            button.on_disabled_hover_text(why);
        }
        None => {
            if button.clicked() {
                actions.push(SuppressAction::Ask {
                    key: key.clone(),
                    what: what.to_owned(),
                });
            }
        }
    }
}

/// "Not an issue…": asks for the reason, then records the suppression in
/// workspace `workspace`. `Debug` shows lengths only.
#[derive(Clone)]
pub struct SuppressDialog {
    pub workspace: String,
    pub key: SuppressKey,
    /// What the item is, plain.
    pub what: String,
    pub reason: String,
}

impl std::fmt::Debug for SuppressDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SuppressDialog")
            .field("workspace", &self.workspace)
            .field("key", &self.key)
            .field("what", &format!("<{} bytes>", self.what.len()))
            .field("reason", &format!("<{} bytes>", self.reason.len()))
            .finish()
    }
}

impl SuppressDialog {
    pub fn new(workspace: &str, key: SuppressKey, what: &str) -> SuppressDialog {
        SuppressDialog {
            workspace: workspace.to_owned(),
            key,
            what: clean(what, WHAT_CHARS),
            reason: String::new(),
        }
    }

    /// The reason as it would be kept, or why it can't be.
    pub fn checked(&self) -> Result<String, String> {
        check_reason(&self.reason).map_err(|e| match e {
            WorkspaceError::Refused(m) => m,
            e => e.to_string(),
        })
    }

    /// The dialog's contents; `Some(true)` when Record was clicked (with a
    /// reason that is fine), `Some(false)` when cancelled.
    pub fn body(&mut self, ui: &mut Ui) -> Option<bool> {
        let mut end = None;
        ui.set_max_width(460.0);
        ui.heading("Not an issue");
        ui.add_space(4.0);
        ui.add(Label::new(self.what.as_str()).wrap());
        ui.add_space(6.0);
        ui.label("Why isn't this an issue?");
        ui.add(
            TextEdit::multiline(&mut self.reason)
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .char_limit(MAX_REASON_CHARS + 50)
                .hint_text("For example: a test server that is never shipped"),
        );
        let checked = self.checked();
        match &checked {
            Ok(_) => small_note(
                ui,
                "Recorded in this workspace; it hides the item here and in the report.",
            ),
            Err(why) => small_note(ui, why),
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if primary_button(ui, checked.is_ok(), RECORD).clicked() && checked.is_ok() {
                end = Some(true);
            }
            if ui.button(CANCEL).clicked() {
                end = Some(false);
            }
        });
        end
    }

    /// The command that records it (`None` while the reason isn't fine).
    pub fn command(&self) -> Option<Command> {
        let reason = self.checked().ok()?;
        Some(Command::Workspace(WorkspaceCommand::Suppress {
            id: self.workspace.clone(),
            key: self.key.clone(),
            reason,
        }))
    }
}

/// The suppression dialog as a modal; whether it closed (`out` holds the
/// command when Record was clicked).
pub fn suppress_dialog_ui(
    ctx: &egui::Context,
    d: &mut SuppressDialog,
    out: &mut Vec<Command>,
) -> bool {
    let modal =
        Modal::new(egui::Id::unique(("not-an-issue", &d.workspace))).show(ctx, |ui| d.body(ui));
    match modal.inner {
        Some(true) => {
            out.extend(d.command());
            true
        }
        Some(false) => true,
        None => modal.should_close(),
    }
}

/// "Assessment report…": the report's secret check, with a tick per
/// secret-looking piece, then where to save it.
#[derive(Debug, Clone)]
pub struct ReportDialog {
    pub workspace: String,
    pub input: ReportInput,
    pub preview: ReportPreview,
    /// The ticked pieces (their numbers in the preview).
    pub ticked: BTreeSet<usize>,
}

impl ReportDialog {
    pub fn new(workspace: &str, input: ReportInput) -> ReportDialog {
        let preview = report_preview(&input);
        ReportDialog {
            workspace: workspace.to_owned(),
            input,
            preview,
            ticked: BTreeSet::new(),
        }
    }

    /// Where to save it, with the ticked pieces.
    pub fn pick(&self) -> Pick {
        Pick::SaveAssessmentReport {
            id: self.workspace.clone(),
            include: self.ticked.iter().copied().collect(),
            input: Box::new(self.input.clone()),
        }
    }

    /// The dialog's contents; `Some(true)` for Save…, `Some(false)` when
    /// cancelled.
    pub fn body(&mut self, ui: &mut Ui) -> Option<bool> {
        let mut end = None;
        ui.set_max_width(520.0);
        ui.heading("Assessment report");
        ui.add_space(4.0);
        ui.add(Label::new(REPORT_HINT).wrap());
        let p = &self.preview;
        let mut line = format!(
            "{} {} in the report",
            p.items,
            if p.items == 1 { "item" } else { "items" }
        );
        if p.suppressed > 0 {
            line.push_str(&format!(" · {} hidden as Not an issue", p.suppressed));
        }
        muted(ui, line);
        small_note(ui, "Commands you ran and scripts are never in the report.");
        ui.add_space(6.0);
        if p.secret_looking.is_empty() {
            muted(ui, NO_SECRETS);
        } else {
            let warn = crate::theme::palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(SECRETS_LEFT_OUT).color(warn)).wrap());
            ScrollArea::vertical()
                .max_height(220.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for ((n, rule), label) in p.secret_looking.iter().zip(&p.labels) {
                        let mut on = self.ticked.contains(n);
                        let text = format!("{label} · looks like {rule}");
                        if ui.checkbox(&mut on, text).changed() {
                            if on {
                                self.ticked.insert(*n);
                            } else {
                                self.ticked.remove(n);
                            }
                        }
                    }
                });
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if primary_button(ui, true, SAVE_REPORT).clicked() {
                end = Some(true);
            }
            if ui.button(CANCEL).clicked() {
                end = Some(false);
            }
        });
        end
    }
}

/// The report dialog as a modal: `Some(pick)` when Save… was clicked,
/// and whether it closed.
pub fn report_dialog_ui(ctx: &egui::Context, d: &mut ReportDialog) -> (Option<Pick>, bool) {
    let modal = Modal::new(egui::Id::unique(("assessment-report", &d.workspace)))
        .show(ctx, |ui| d.body(ui));
    match modal.inner {
        Some(true) => (Some(d.pick()), true),
        Some(false) => (None, true),
        None => (None, modal.should_close()),
    }
}

/// A device window's part of it: the suppressions of the workspace open
/// on the device, and the dialog open, if any.
#[derive(Debug, Default)]
pub struct AssessmentState {
    pub cx: SuppressCtx,
    pub dialog: Option<SuppressDialog>,
    pub report: Option<ReportDialog>,
    /// The Workspace tab asked for the report dialog.
    pub want_report: bool,
    /// Since when the report waits for the TLS rejections' app facts.
    pub gathering: Option<std::time::Instant>,
}

/// How long the report waits for the TLS rejections' app facts; past it,
/// a group without them is "reason not yet known".
pub const REPORT_FACTS_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
/// Said while the report waits for them.
pub const GATHERING: &str = "Gathering facts…";

/// "Gathering facts…" as a modal, with how many apps are awaited and
/// Cancel; true when cancelled.
pub fn gathering_ui(ctx: &egui::Context, waiting: usize) -> bool {
    let modal = Modal::new(egui::Id::unique("assessment-gathering")).show(ctx, |ui| {
        ui.set_max_width(420.0);
        ui.horizontal(|ui| {
            ui.spinner();
            ui.heading(GATHERING);
        });
        muted(
            ui,
            format!(
                "Checking why {waiting} {} rejected TLS, for the report. At most {} s; \
                 what isn't known by then is said as not yet known.",
                if waiting == 1 { "app" } else { "apps" },
                REPORT_FACTS_WAIT.as_secs()
            ),
        );
        ui.button(CANCEL).clicked()
    });
    modal.inner || modal.should_close()
}

impl AssessmentState {
    /// What the views asked for: a reason dialog, a removal (sent), or the
    /// "Show suppressed" switch.
    pub fn apply(&mut self, actions: Vec<SuppressAction>, out: &mut Vec<Command>) {
        for a in actions {
            match a {
                SuppressAction::Ask { key, what } => {
                    if let Some(id) = &self.cx.workspace {
                        self.dialog = Some(SuppressDialog::new(id, key, &what));
                    }
                }
                SuppressAction::Unsuppress(key) => {
                    if let Some(id) = &self.cx.workspace {
                        out.push(Command::Workspace(WorkspaceCommand::Unsuppress {
                            id: id.clone(),
                            key,
                        }));
                    }
                }
                SuppressAction::Show(on) => self.cx.show = on,
            }
        }
    }

    /// The workspace open on the device and its suppressions as last sent;
    /// whether anything changed (a dialog of another workspace closes).
    pub fn set(&mut self, workspace: Option<&str>, list: Option<Arc<Vec<Suppression>>>) -> bool {
        let list = list.unwrap_or_default();
        let same_ws = self.cx.workspace.as_deref() == workspace;
        let same_list =
            Arc::ptr_eq(&self.cx.list, &list) || (self.cx.list.is_empty() && list.is_empty());
        if same_ws && same_list {
            return false;
        }
        if !same_ws {
            self.dialog = None;
            self.report = None;
            self.gathering = None;
            self.cx.workspace = workspace.map(str::to_owned);
        }
        self.cx.list = list;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspaces::testing::{click, texts};
    use aemu_core::{NO_WORKSPACE, REASON_EMPTY, ReportItem};

    const WS: &str = "0123456789abcdef";

    fn key() -> SuppressKey {
        SuppressKey::note("com.a", "Debuggable")
    }

    fn with_ws() -> SuppressCtx {
        SuppressCtx {
            workspace: Some(WS.into()),
            ..SuppressCtx::default()
        }
    }

    /// The texts of a header and one item's control for `cx`, and the
    /// actions of a click on `click_on`.
    fn control(cx: &SuppressCtx, click_on: Option<&str>) -> (Vec<String>, Vec<SuppressAction>) {
        let ctx = egui::Context::default();
        let mut actions = vec![];
        let draw = |ui: &mut Ui, actions: &mut Vec<SuppressAction>| {
            suppress_header(ui, cx, actions);
            suppress_control(ui, cx, &key(), "com.a · Debuggable", actions);
        };
        let t = texts(&ctx, |ui| draw(ui, &mut actions));
        if let Some(label) = click_on {
            actions.clear();
            click(&ctx, label, |ui| draw(ui, &mut actions));
        }
        (t, actions)
    }

    #[test]
    fn no_workspace_turns_suppress_off_with_the_reason_as_text() {
        let (t, actions) = control(&SuppressCtx::default(), Some(NOT_AN_ISSUE));
        assert!(t.iter().any(|s| s == NO_WORKSPACE), "{t:?}");
        assert!(actions.is_empty(), "the button is off: {actions:?}");
        // With a workspace: on, no reason.
        let (t, actions) = control(&with_ws(), Some(NOT_AN_ISSUE));
        assert!(!t.iter().any(|s| s == NO_WORKSPACE), "{t:?}");
        assert_eq!(
            actions,
            [SuppressAction::Ask {
                key: key(),
                what: "com.a · Debuggable".into()
            }]
        );
    }

    #[test]
    fn not_an_issue_asks_reason() {
        // The view's click opens the dialog of the open workspace.
        let mut st = AssessmentState::default();
        st.set(Some(WS), None);
        let mut out = vec![];
        st.apply(
            vec![SuppressAction::Ask {
                key: key(),
                what: "com.a · Debuggable\u{202e}".into(),
            }],
            &mut out,
        );
        assert!(out.is_empty(), "nothing recorded before a reason");
        let mut d = st.dialog.take().expect("the dialog");
        assert!(!d.what.contains('\u{202e}'), "plain: {:?}", d.what);
        // No reason: Record is off and says why.
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            d.body(ui);
        });
        assert!(t.iter().any(|s| s == REASON_EMPTY), "{t:?}");
        assert!(d.command().is_none());
        let mut end = None;
        click(&ctx, RECORD, |ui| {
            if let Some(e) = d.body(ui) {
                end = Some(e);
            }
        });
        assert_eq!(end, None, "Record is off");
        d.reason = "   ".into();
        assert!(d.command().is_none(), "blank is empty");
        // A reason: Record sends the suppression with it.
        d.reason = "  Test server, never shipped ".into();
        click(&ctx, RECORD, |ui| {
            if let Some(e) = d.body(ui) {
                end = Some(e);
            }
        });
        assert_eq!(end, Some(true));
        let Some(Command::Workspace(WorkspaceCommand::Suppress { id, key: k, reason })) =
            d.command()
        else {
            panic!("a suppression");
        };
        assert_eq!(
            (id.as_str(), k, reason.as_str()),
            (WS, key(), "Test server, never shipped")
        );
        // Without a workspace, no dialog opens.
        let mut st = AssessmentState::default();
        st.apply(
            vec![SuppressAction::Ask {
                key: key(),
                what: "x".into(),
            }],
            &mut out,
        );
        assert!(st.dialog.is_none());
    }

    #[test]
    fn debug_shows_lengths_only() {
        let mut d = SuppressDialog::new(WS, key(), "com.a · hunter2-item");
        d.reason = "hunter2-reason".into();
        let a = SuppressAction::Ask {
            key: key(),
            what: "hunter2-item".into(),
        };
        let st = AssessmentState {
            dialog: Some(d.clone()),
            ..AssessmentState::default()
        };
        for text in [format!("{d:?}"), format!("{a:?}"), format!("{st:?}")] {
            assert!(!text.contains("hunter2"), "{text}");
        }
    }

    #[test]
    fn suppressed_item_shows_reason_and_counts_again() {
        let mut a = aemu_core::Assessment::default();
        a.suppress(key(), "fine", aemu_core::OffsetDateTime::UNIX_EPOCH)
            .expect("kept");
        let mut cx = with_ws();
        cx.list = Arc::new(a.suppressions);
        assert!(cx.hides(&key()));
        cx.show = true;
        assert!(!cx.hides(&key()));
        let (t, actions) = control(&cx, Some(COUNT_AGAIN));
        assert!(t.iter().any(|s| s == "Not an issue: fine"), "{t:?}");
        assert_eq!(actions, [SuppressAction::Unsuppress(key())]);
        let mut st = AssessmentState::default();
        st.set(Some(WS), Some(Arc::clone(&cx.list)));
        let mut out = vec![];
        st.apply(actions, &mut out);
        assert!(matches!(
            out.as_slice(),
            [Command::Workspace(WorkspaceCommand::Unsuppress { id, .. })] if id == WS
        ));
        // Another workspace: the list and any dialog go.
        st.dialog = Some(SuppressDialog::new(WS, key(), "x"));
        assert!(st.set(Some("fedcba9876543210"), None));
        assert!(st.dialog.is_none() && st.cx.list.is_empty());
        assert!(!st.set(Some("fedcba9876543210"), None), "no change");
    }

    fn input() -> ReportInput {
        ReportInput {
            workspace: "Bank".into(),
            range: None,
            saved: aemu_core::OffsetDateTime::UNIX_EPOCH,
            devices: vec!["Pixel".into()],
            apps: vec![],
            analysed: vec![],
            items: vec![ReportItem::finding(
                aemu_core::FindingKind::TokenInUrl,
                "api.test",
                "/x",
            )],
            suppressions: vec![],
            notes: "key AKIAABCDEFGHIJKLMNOP".into(), // secret-scan:allow (a fake key) nosemgrep: generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value
            app_version: "1.4.0".into(),
            lab: None,
        }
    }

    #[test]
    fn report_dialog_ticks_secret_pieces_and_picks_a_file() {
        let mut d = ReportDialog::new(WS, input());
        assert!(!d.preview.secret_looking.is_empty(), "the key is found");
        let ctx = egui::Context::default();
        let t = texts(&ctx, |ui| {
            d.body(ui);
        });
        assert!(t.iter().any(|s| s == SECRETS_LEFT_OUT), "{t:?}");
        let label = t
            .iter()
            .find(|s| s.contains(" · looks like "))
            .expect("the piece's tick")
            .clone();
        click(&ctx, &label, |ui| {
            d.body(ui);
        });
        assert_eq!(d.ticked.len(), 1);
        let pick = d.pick();
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/r.md".into()]);
        let [
            Command::Workspace(WorkspaceCommand::Report {
                id, dest, include, ..
            }),
        ] = cmds.as_slice()
        else {
            panic!("a report: {cmds:?}");
        };
        assert_eq!((id.as_str(), dest.to_str()), (WS, Some("/tmp/r.md")));
        assert_eq!(include, &d.ticked.iter().copied().collect::<Vec<_>>());
        // Cancelled: nothing.
        assert!(crate::pickers::commands_for("d", &pick, vec![]).is_empty());
    }
}
