//! Settings › AI connection (M7 F20, D20.2, D20.3 and D20.8): the switch
//! (off at every start, never saved), the port, "Copy connection details…"
//! behind its confirm, "Replace token…" and the activity list.
//!
//! The token never reaches this window: Copy sends `McpCommand::CopyDetails`
//! and the core answers with `Event::CopySecret`, which goes to the
//! clipboard only. Every text that came from outside (an error, a tool
//! name) goes through `sanitize_line`. Nothing is hover-only: a disabled
//! control has its reason as small text under it.

use crate::app::Action;
use crate::model::format_bytes;
use crate::panels::menu::small_note;
use crate::theme;
use crate::widgets::{muted, primary_button};
use aemu_core::{COPY_CONFIRM, Command, McpActivity, McpCommand, TOKEN_REPLACED, sanitize_line};
use egui::{RichText, ScrollArea, TextEdit, Ui};

/// The section's title.
pub const SECTION_TITLE: &str = "AI connection";
/// The switch's label.
pub const SWITCH_LABEL: &str = "Turn on the AI connection";
/// The copy button (opens the confirm).
pub const COPY_LABEL: &str = "Copy connection details…";
/// The confirm's copy button.
pub const COPY_CONFIRM_BUTTON: &str = "Copy";
/// The replace button (opens its confirm).
pub const REPLACE_LABEL: &str = "Replace token…";
/// The replace confirm's question.
pub const REPLACE_QUESTION: &str =
    "Make a new token? Assistants set up with the old one stop working, and open sessions end.";
/// The replace confirm's button.
pub const REPLACE_CONFIRM_BUTTON: &str = "Replace";
/// Why Set is off while the port field holds no new port.
pub const SET_NEEDS_PORT: &str = "Type another port number to set it.";
/// Why the port can't be edited now.
pub const PORT_LOCKED: &str = "Turn the connection off to change its port.";
/// Shown while no port was picked yet.
pub const PORT_NOT_CHOSEN: &str = "A free port is picked the first time you turn it on.";
/// The activity list's empty state.
pub const NO_ACTIVITY: &str = "No calls yet in this run.";

/// What the core last said of the connection (`Event::McpState` and
/// `Event::McpActivity`); memory only.
#[derive(Debug, Clone, Default)]
pub struct McpView {
    pub on: bool,
    /// The kept port; 0 while none was picked.
    pub port: u16,
    pub error: Option<String>,
    /// The last calls, oldest first (at most 200, the core's cap).
    pub activity: Vec<McpActivity>,
    /// How many `Event::McpTokenReplaced`s came (a replace waits for its
    /// own).
    pub replaces: u64,
    /// Why the last replace failed, from its own answer.
    pub replace_error: Option<String>,
}

/// The section's own state while Settings is open (not a setting).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpDraft {
    /// The port being typed; `None` shows the kept one.
    port_text: Option<String>,
    confirm_copy: bool,
    confirm_replace: bool,
    /// The replace answer count that answers the last Replace sent (each
    /// Replace gets exactly one `Event::McpTokenReplaced`, in order).
    replace_sent: Option<u64>,
    /// The last Replace's own answer: `Ok` said as the note, `Err` as its
    /// error (plain text).
    replaced: Option<Result<(), String>>,
}

/// Why `text` can't be the port, if it can't.
pub fn port_problem(text: &str) -> Option<String> {
    match text.trim().parse::<u16>() {
        Ok(port) => aemu_core::mcp_port_problem(port),
        Err(_) => Some("Type a port number from 1024 to 65535.".into()),
    }
}

/// One activity row: the 24-hour time, the tool, the answer's size and
/// whether it went well.
pub fn activity_line(a: &McpActivity) -> String {
    let tool = a
        .tool
        .as_deref()
        .map_or_else(|| "other request".to_owned(), |t| sanitize_line(t, false));
    format!(
        "{}  {tool}  {}  {}",
        crate::panels::highlights::clock_at(a.at_ms.div_euclid(1000)),
        format_bytes(a.bytes as u64),
        if a.ok { "ok" } else { "error" }
    )
}

/// The section, inside the Settings dialog. Its commands go out at once
/// (they are not part of Save).
pub fn section(ui: &mut Ui, draft: &mut McpDraft, view: &McpView, actions: &mut Vec<Action>) {
    ui.label(RichText::new(SECTION_TITLE).strong());
    muted(
        ui,
        "Lets an AI assistant on this computer read your devices, apps, traffic and code \
         (MCP on 127.0.0.1 only, read-only, behind a token). It is off every time the app \
         starts.",
    );
    let mut on = view.on;
    if ui.checkbox(&mut on, SWITCH_LABEL).changed() {
        actions.push(Action::Send(Command::Mcp(if on {
            McpCommand::On
        } else {
            McpCommand::Off
        })));
    }
    if view.on {
        ui.label(format!("Listening on http://127.0.0.1:{}/mcp", view.port));
    }
    if let Some(error) = &view.error {
        let p = theme::palette_of(ui);
        ui.add(
            egui::Label::new(RichText::new(sanitize_line(error, false)).color(p.bad_text)).wrap(),
        );
    }
    port_row(ui, draft, view, actions);
    copy_row(ui, draft, actions);
    replace_row(ui, draft, view, actions);
    activity(ui, view);
}

fn port_row(ui: &mut Ui, draft: &mut McpDraft, view: &McpView, actions: &mut Vec<Action>) {
    let shown = match (&draft.port_text, view.port) {
        (Some(t), _) => t.clone(),
        (None, 0) => String::new(),
        (None, p) => p.to_string(),
    };
    let mut text = shown.clone();
    let problem = port_problem(&text);
    let changed = draft.port_text.is_some() && text.trim() != view.port.to_string();
    ui.horizontal(|ui| {
        ui.label("Port");
        ui.add_enabled(
            !view.on,
            TextEdit::singleline(&mut text)
                .desired_width(80.0)
                .char_limit(5),
        );
        let can_set = !view.on && changed && problem.is_none();
        if ui.add_enabled(can_set, egui::Button::new("Set")).clicked()
            && let Ok(port) = text.trim().parse::<u16>()
        {
            actions.push(Action::Send(Command::Mcp(McpCommand::SetPort(port))));
            draft.port_text = None;
            return;
        }
        if text != shown {
            draft.port_text = Some(text.clone());
        }
    });
    if view.on {
        small_note(ui, PORT_LOCKED);
        return;
    }
    match &problem {
        Some(problem) if draft.port_text.is_some() => small_note(ui, problem),
        _ if !changed => {
            if view.port == 0 {
                small_note(ui, PORT_NOT_CHOSEN);
            }
            small_note(ui, SET_NEEDS_PORT);
        }
        _ => {}
    }
}

fn copy_row(ui: &mut Ui, draft: &mut McpDraft, actions: &mut Vec<Action>) {
    if draft.confirm_copy {
        let p = theme::palette_of(ui);
        ui.add(egui::Label::new(RichText::new(COPY_CONFIRM).color(p.warn_text).strong()).wrap());
        muted(
            ui,
            "Copies the address and the Authorization line for your assistant's settings. The \
             token is never shown.",
        );
        ui.horizontal(|ui| {
            // The risky choice is not the accent button.
            if ui.button(COPY_CONFIRM_BUTTON).clicked() {
                actions.push(Action::Send(Command::Mcp(McpCommand::CopyDetails)));
                draft.confirm_copy = false;
            }
            if primary_button(ui, true, "Cancel").clicked() {
                draft.confirm_copy = false;
            }
        });
    } else if ui.button(COPY_LABEL).clicked() {
        draft.confirm_copy = true;
        draft.confirm_replace = false;
    }
}

fn replace_row(ui: &mut Ui, draft: &mut McpDraft, view: &McpView, actions: &mut Vec<Action>) {
    // Each Replace gets its own answer (`Event::McpTokenReplaced`), in
    // order: what is said comes only from the last Replace's.
    if draft
        .replace_sent
        .is_some_and(|target| view.replaces >= target)
    {
        draft.replace_sent = None;
        draft.replaced = Some(match &view.replace_error {
            None => Ok(()),
            Some(e) => Err(sanitize_line(e, false)),
        });
    }
    if draft.confirm_replace {
        ui.label(REPLACE_QUESTION);
        ui.horizontal(|ui| {
            if ui.button(REPLACE_CONFIRM_BUTTON).clicked() {
                actions.push(Action::Send(Command::Mcp(McpCommand::ReplaceToken)));
                draft.confirm_replace = false;
                draft.replaced = None;
                // One more answer than the last Replace still waiting
                // (or than those already in).
                let base = draft.replace_sent.unwrap_or(view.replaces);
                draft.replace_sent = Some(base + 1);
            }
            if primary_button(ui, true, "Cancel").clicked() {
                draft.confirm_replace = false;
            }
        });
    } else if ui.button(REPLACE_LABEL).clicked() {
        draft.confirm_replace = true;
        draft.confirm_copy = false;
    }
    match &draft.replaced {
        Some(Ok(())) => small_note(ui, TOKEN_REPLACED),
        Some(Err(e)) => {
            let p = theme::palette_of(ui);
            ui.add(egui::Label::new(RichText::new(e).color(p.bad_text)).wrap());
        }
        None => {}
    }
}

fn activity(ui: &mut Ui, view: &McpView) {
    egui::CollapsingHeader::new(format!("Activity ({})", view.activity.len()))
        .id_salt("mcp-activity")
        .show(ui, |ui| {
            if view.activity.is_empty() {
                muted(ui, NO_ACTIVITY);
                return;
            }
            muted(
                ui,
                "The last 200 calls of this run, newest first. Kept in memory only.",
            );
            ScrollArea::vertical()
                .max_height(160.0)
                .id_salt("mcp-activity-list")
                .show(ui, |ui| {
                    for a in view.activity.iter().rev() {
                        ui.label(RichText::new(activity_line(a)).monospace());
                    }
                });
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspaces::testing::{click, texts};

    fn sent(actions: &[Action]) -> Vec<McpCommand> {
        actions
            .iter()
            .filter_map(|a| match a {
                Action::Send(Command::Mcp(c)) => Some(c.clone()),
                _ => None,
            })
            .collect()
    }

    /// Copy asks first, with the confirm's words; only its Copy sends
    /// CopyDetails (answered by the core as `Event::CopySecret`).
    #[test]
    fn copy_details_after_confirm_as_copy_secret() {
        let ctx = egui::Context::default();
        let view = McpView {
            port: 50123,
            ..McpView::default()
        };
        let mut draft = McpDraft::default();
        let mut actions = vec![];
        let t = texts(&ctx, |ui| section(ui, &mut draft, &view, &mut vec![]));
        assert!(t.iter().any(|s| s == SECTION_TITLE), "{t:?}");
        assert!(!t.iter().any(|s| s == COPY_CONFIRM));
        click(&ctx, COPY_LABEL, |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        assert!(
            sent(&actions).is_empty(),
            "nothing copied before the confirm"
        );
        let t = texts(&ctx, |ui| section(ui, &mut draft, &view, &mut vec![]));
        assert!(t.iter().any(|s| s == COPY_CONFIRM), "{t:?}");
        // Cancel copies nothing.
        click(&ctx, "Cancel", |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        assert!(sent(&actions).is_empty());
        click(&ctx, COPY_LABEL, |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        click(&ctx, COPY_CONFIRM_BUTTON, |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        assert_eq!(sent(&actions), [McpCommand::CopyDetails]);
        // The copy itself is the core's CopySecret: clipboard only.
        let mut state = crate::view_state::ViewState::new();
        let effects = state.apply(aemu_core::Event::CopySecret {
            text: aemu_core::SecretText::new(
                "http://127.0.0.1:50123/mcp\nAuthorization: Bearer x".into(),
            ),
            note: aemu_core::MCP_DETAILS_COPIED.into(),
        });
        assert!(matches!(
            effects.as_slice(),
            [crate::view_state::Effect::CopySecret(_)]
        ));
    }

    /// The switch sends On and Off; the port is locked while on, with its
    /// reason as small text.
    #[test]
    fn switch_and_port_lock() {
        let ctx = egui::Context::default();
        let mut draft = McpDraft::default();
        let off = McpView::default();
        let mut actions = vec![];
        let t = texts(&ctx, |ui| section(ui, &mut draft, &off, &mut vec![]));
        assert!(t.iter().any(|s| s == PORT_NOT_CHOSEN), "{t:?}");
        click(&ctx, SWITCH_LABEL, |ui| {
            section(ui, &mut draft, &off, &mut actions)
        });
        assert_eq!(sent(&actions), [McpCommand::On]);
        let on = McpView {
            on: true,
            port: 50123,
            ..McpView::default()
        };
        let t = texts(&ctx, |ui| section(ui, &mut draft, &on, &mut vec![]));
        assert!(t.iter().any(|s| s == PORT_LOCKED), "{t:?}");
        assert!(
            t.iter()
                .any(|s| s == "Listening on http://127.0.0.1:50123/mcp"),
            "{t:?}"
        );
        let mut actions = vec![];
        click(&ctx, SWITCH_LABEL, |ui| {
            section(ui, &mut draft, &on, &mut actions)
        });
        assert_eq!(sent(&actions), [McpCommand::Off]);
        // A port in use: the core's error, shown as plain text.
        let failed = McpView {
            error: Some("Port 50123 is in use.\u{1b}[31m".into()),
            port: 50123,
            ..McpView::default()
        };
        let t = texts(&ctx, |ui| section(ui, &mut draft, &failed, &mut vec![]));
        assert!(
            t.iter()
                .any(|s| s.starts_with("Port 50123 is in use.") && !s.contains('\u{1b}')),
            "{t:?}"
        );
        assert_eq!(port_problem("80").map(|p| p.contains("1024")), Some(true));
        assert_eq!(port_problem("50123"), None);
        assert!(port_problem("x").is_some());
        assert!(port_problem("70000").is_some());
    }

    /// Replace asks first; then it sends ReplaceToken and says what it did.
    #[test]
    fn replace_token_asks_first() {
        let ctx = egui::Context::default();
        let mut draft = McpDraft::default();
        let view = McpView::default();
        let mut actions = vec![];
        click(&ctx, REPLACE_LABEL, |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        assert!(sent(&actions).is_empty());
        click(&ctx, REPLACE_CONFIRM_BUTTON, |ui| {
            section(ui, &mut draft, &view, &mut actions)
        });
        assert_eq!(sent(&actions), [McpCommand::ReplaceToken]);
    }

    /// Final review item 11 (a) and code review: "A new token is in use"
    /// is said only from the replace's own answer
    /// (`Event::McpTokenReplaced`), never from a state answering another
    /// command; a failed replace says why under its row.
    #[test]
    fn token_replaced_only_after_a_good_answer() {
        let ctx = egui::Context::default();
        let mut state = crate::view_state::ViewState::new();
        let mut draft = McpDraft::default();
        let mut actions = vec![];
        click(&ctx, REPLACE_LABEL, |ui| {
            section(ui, &mut draft, &state.mcp, &mut actions)
        });
        click(&ctx, REPLACE_CONFIRM_BUTTON, |ui| {
            section(ui, &mut draft, &state.mcp, &mut actions)
        });
        assert_eq!(sent(&actions), [McpCommand::ReplaceToken]);
        let t = texts(&ctx, |ui| section(ui, &mut draft, &state.mcp, &mut vec![]));
        assert!(
            !t.iter().any(|s| s == TOKEN_REPLACED),
            "not before the answer: {t:?}"
        );
        // A clean state answering an earlier command (On, say) says
        // nothing of the replace.
        state.apply(aemu_core::Event::McpState {
            on: true,
            port: 50123,
            error: None,
        });
        let t = texts(&ctx, |ui| section(ui, &mut draft, &state.mcp, &mut vec![]));
        assert!(
            !t.iter().any(|s| s == TOKEN_REPLACED),
            "another command's answer: {t:?}"
        );
        // The replace's own answer: it failed, and says why.
        state.apply(aemu_core::Event::McpTokenReplaced {
            error: Some("Couldn't keep the AI connection's token: refused".into()),
        });
        let t = texts(&ctx, |ui| section(ui, &mut draft, &state.mcp, &mut vec![]));
        assert!(
            !t.iter().any(|s| s == TOKEN_REPLACED),
            "a failed replace: {t:?}"
        );
        assert!(
            t.iter()
                .any(|s| s == "Couldn't keep the AI connection's token: refused"),
            "{t:?}"
        );
        // A replace that works says so (and the old failure goes).
        let mut actions = vec![];
        click(&ctx, REPLACE_LABEL, |ui| {
            section(ui, &mut draft, &state.mcp, &mut actions)
        });
        click(&ctx, REPLACE_CONFIRM_BUTTON, |ui| {
            section(ui, &mut draft, &state.mcp, &mut actions)
        });
        state.apply(aemu_core::Event::McpState {
            on: true,
            port: 50123,
            error: None,
        });
        let t = texts(&ctx, |ui| section(ui, &mut draft, &state.mcp, &mut vec![]));
        assert!(!t.iter().any(|s| s == TOKEN_REPLACED), "{t:?}");
        state.apply(aemu_core::Event::McpTokenReplaced { error: None });
        let t = texts(&ctx, |ui| section(ui, &mut draft, &state.mcp, &mut vec![]));
        assert!(t.iter().any(|s| s == TOKEN_REPLACED), "{t:?}");
        assert!(!t.iter().any(|s| s.starts_with("Couldn't keep")), "{t:?}");
    }

    /// Final review item 11 (b): a disabled Set says why, as small text.
    #[test]
    fn set_off_says_why() {
        let ctx = egui::Context::default();
        let mut draft = McpDraft::default();
        let kept = McpView {
            port: 50123,
            ..McpView::default()
        };
        let t = texts(&ctx, |ui| section(ui, &mut draft, &kept, &mut vec![]));
        assert!(t.iter().any(|s| s == SET_NEEDS_PORT), "unchanged: {t:?}");
        let t = texts(&ctx, |ui| {
            section(ui, &mut draft, &McpView::default(), &mut vec![])
        });
        assert!(t.iter().any(|s| s == SET_NEEDS_PORT), "empty: {t:?}");
    }

    /// Activity rows: a 24-hour time, the tool, the size and the outcome.
    #[test]
    fn activity_last_200_24_hour_memory_only() {
        // 14:05:09 local time on some day.
        let t0: i64 = 1_766_000_000;
        let off = i64::from(aemu_platform::local_offset_secs(t0));
        let day = t0 - (t0 + off).rem_euclid(86_400);
        let at = day + 14 * 3600 + 5 * 60 + 9;
        let line = activity_line(&McpActivity {
            at_ms: at * 1000 + 250,
            tool: Some("list_devices".into()),
            bytes: 2048,
            ok: true,
        });
        assert!(line.starts_with("14:05:09  list_devices  "), "{line}");
        assert!(line.ends_with("ok"), "{line}");
        assert!(!line.contains("PM") && !line.contains("AM"));
        let line = activity_line(&McpActivity {
            at_ms: at * 1000,
            tool: None,
            bytes: 0,
            ok: false,
        });
        assert!(
            line.contains("other request") && line.ends_with("error"),
            "{line}"
        );
        // The view keeps what the core sent (its last 200), newest drawn
        // first.
        let mut state = crate::view_state::ViewState::new();
        let list: Vec<McpActivity> = (0..200)
            .map(|i| McpActivity {
                at_ms: at * 1000 + i,
                tool: Some(format!("t{i}")),
                bytes: 1,
                ok: true,
            })
            .collect();
        state.apply(aemu_core::Event::McpActivity(list));
        assert_eq!(state.mcp.activity.len(), 200);
        state.apply(aemu_core::Event::McpState {
            on: true,
            port: 50123,
            error: None,
        });
        assert!(state.mcp.on);
        assert_eq!(state.mcp.port, 50123);
        assert_eq!(state.mcp.activity.len(), 200, "kept across states");
    }
}
