//! The exported component launcher of the App report (M6 decisions 10–12):
//! one inline form per report, opened from a component's button (Launch,
//! Open link…, Send broadcast, Start service, Query provider). The form
//! builds a `LaunchSpec` from the report's own component and the typed
//! fields; the core's `launch_argv` checks it, and its `preview_line` is
//! the preview shown, byte for byte. Run sends one `ToolCommand::Launch`.
//!
//! A provider's form also probes it (M7 F12): insert, update and delete
//! with typed bindings and a where clause, and "Read file" with the path
//! traversal list, each row its own Run (no loop). Insert, update and delete
//! ask first with `provider_consent`, naming the exact line they send; the
//! answer is the user's for that line only (an edit drops it).
//!
//! The component's names and the device's output are hostile: shown as
//! plain, capped text through `clean`/`sanitize_text`, never as HTML. The
//! typed fields may hold secrets: `Debug` shows lengths only, and nothing
//! here logs.

use super::app_report::clean;
use super::highlights::SHOW_SECRET;
use super::highlights::clock_now;
use super::menu::small_note;
use super::viewer::next_request;
use crate::theme::palette_of;
use crate::widgets::muted;
use aemu_core::{
    AppReport, BindType, Binding, Command, ComponentKind, DEFAULT_TRAVERSAL_TARGET,
    ExportedComponent, Extra, ExtraType, LaunchAction, LaunchError, LaunchSpec, MAX_BINDINGS,
    MAX_CATEGORIES, MAX_COLUMN_NAME, MAX_EXTRA_KEY, MAX_EXTRAS, MAX_FIELD_TEXT, MAX_INTENT_NAME,
    MAX_LAUNCH_LINE, MAX_PROVIDER_PATH, NOTE_BINARY, NOTE_READ_NO_EXIT, NOTE_SENT_AS_TYPED,
    NOTE_SHELL_USER, ProviderQuery, ToolCommand, ToolUpdate, UserError, launch_argv, link_examples,
    preview_line, provider_consent, redact_secrets, sanitize_line, sanitize_text, traversal_paths,
};
use egui::{Button, CollapsingHeader, ComboBox, Label, RichText, ScrollArea, TextEdit, Ui};
use std::fmt;

/// Why a report of an APK file can't launch anything.
pub const NO_DEVICE: &str = "Install the app on a device to launch its components";
/// Why Run is off while a launch runs.
pub const RUNNING: &str = "Running… (at most 20 s)";
/// Why Add extra is off.
const EXTRAS_FULL: &str = "At most 16 extras";
/// Why Add column is off.
pub const BINDINGS_FULL: &str = "At most 32 columns";
/// Over the traversal list.
pub const TRAVERSAL_NOTE: &str =
    "Each row reads one URI when you click its Run; nothing runs by itself.";
/// Under hidden output.
pub const OUTPUT_HIDDEN: &str = "Parts that look like secrets are hidden.";
/// Under a delete's consent when its Where is empty.
pub const NOTE_DELETE_ALL: &str = "No where clause: this may delete every row.";
/// The consent's button.
pub const CONSENT_YES: &str = "Change data";
/// Characters of a name, example or action shown.
const NAME_LIMIT: usize = 200;
/// Characters of an error text shown.
const NOTE_LIMIT: usize = 600;
/// Link examples listed under the link field.
const MAX_LINKS_SHOWN: usize = 8;
/// Filter actions named under the Action field.
const MAX_ACTIONS_SHOWN: usize = 8;
/// Height of the output area.
const OUTPUT_HEIGHT: f32 = 220.0;

/// How a launch ended, as shown under the form.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    Ran {
        /// The exact command line the core ran, plain.
        line: String,
        /// The output, plain.
        output: String,
        exit: Option<i32>,
        cut: bool,
        /// The output is a hex dump of bytes that weren't text.
        binary: bool,
        /// The output with what looks like a secret replaced, when it has
        /// any: shown until "Show secret text".
        redacted: Option<String>,
        /// When the answer came, `HH:MM:SS` on this computer's clock.
        at: String,
    },
    Failed {
        error: UserError,
        at: String,
    },
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Ran {
                line,
                output,
                exit,
                cut,
                binary,
                ..
            } => write!(
                f,
                "Ran(line: {} bytes, output: {} bytes, exit: {exit:?}, cut: {cut}, binary: {binary})",
                line.len(),
                output.len()
            ),
            Outcome::Failed { error, .. } => write!(
                f,
                "Failed(title: {} bytes, details: {} bytes)",
                error.title.len(),
                error.details.len()
            ),
        }
    }
}

/// The launcher form of one component.
#[derive(Clone)]
pub struct LauncherForm {
    /// The component's class name as the report names it.
    pub component: String,
    pub kind: ComponentKind,
    pub action: LaunchAction,
    pub intent_action: String,
    /// Categories as typed, separated by commas or spaces.
    pub categories: String,
    /// The data URI, or the link for Open link.
    pub data: String,
    pub extras: Vec<Extra>,
    /// The provider's authorities (from the report) and the one chosen.
    pub authorities: Vec<String>,
    pub authority: String,
    pub path: String,
    pub projection: String,
    pub selection: String,
    pub sort: String,
    /// Insert and update: the `--bind` columns.
    pub bindings: Vec<Binding>,
    /// Read file: the traversal list's target (empty: `shared_prefs/`).
    pub traversal_target: String,
    /// Insert, update or delete: Run was clicked and the consent shows; the
    /// exact line it asks about.
    confirm: Option<String>,
    /// "Show secret text" for this form's output (never saved).
    pub reveal: bool,
    /// The launch goes through `su 2000` (a Research device): the note
    /// says so and the preview shows it.
    pub shell_user: bool,
    /// Close was clicked: the report drops the form.
    pub closed: bool,
    /// The component's filters' actions (raw, shown cleaned).
    filter_actions: Vec<String>,
    /// The browsable filters' link examples (raw, as the APK has them).
    links: Vec<String>,
    /// The Launch request on its way, if any.
    request: Option<u64>,
    outcome: Option<Outcome>,
    /// A deep link's "Try" put a pattern in the link field: the note shown
    /// under it while the field still holds that text.
    link_note: Option<(&'static str, String)>,
}

impl fmt::Debug for LauncherForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LauncherForm")
            .field("component_len", &self.component.len())
            .field("kind", &self.kind)
            .field("action", &self.action)
            .field("intent_action_len", &self.intent_action.len())
            .field("categories_len", &self.categories.len())
            .field("data_len", &self.data.len())
            .field("extras", &self.extras)
            .field("authorities", &self.authorities.len())
            .field("path_len", &self.path.len())
            .field("projection_len", &self.projection.len())
            .field("selection_len", &self.selection.len())
            .field("sort_len", &self.sort.len())
            .field("bindings", &self.bindings)
            .field("traversal_target_len", &self.traversal_target.len())
            .field("confirm", &self.confirm.as_ref().map(String::len))
            .field("reveal", &self.reveal)
            .field("shell_user", &self.shell_user)
            .field("request", &self.request)
            .field("outcome", &self.outcome)
            .field("link_note", &self.link_note.is_some())
            .finish()
    }
}

impl LauncherForm {
    /// A form for `action` on `c`, prefilled from the report: Open link
    /// with the first link example of its browsable VIEW filters, a
    /// provider query with its first authority.
    pub fn new(c: &ExportedComponent, action: LaunchAction) -> LauncherForm {
        let k = &c.component;
        let mut links: Vec<String> = Vec::new();
        for l in k
            .filters
            .iter()
            .filter(|f| f.is_browsable_view())
            .flat_map(link_examples)
        {
            if !links.contains(&l) {
                links.push(l);
            }
        }
        let data = if action == LaunchAction::OpenLink {
            links
                .first()
                .map(|l| sanitize_line(l, false))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let authorities: Vec<String> = k
            .authorities
            .as_deref()
            .unwrap_or_default()
            .split(';')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .collect();
        let mut filter_actions: Vec<String> = Vec::new();
        for a in k.filters.iter().flat_map(|f| &f.actions).chain(&k.actions) {
            if !filter_actions.contains(a) {
                filter_actions.push(a.clone());
            }
        }
        LauncherForm {
            component: k.name.clone(),
            kind: k.kind,
            action,
            intent_action: String::new(),
            categories: String::new(),
            data,
            extras: Vec::new(),
            authority: authorities.first().cloned().unwrap_or_default(),
            authorities,
            path: String::new(),
            projection: String::new(),
            selection: String::new(),
            sort: String::new(),
            bindings: Vec::new(),
            traversal_target: DEFAULT_TRAVERSAL_TARGET.to_owned(),
            confirm: None,
            reveal: false,
            shell_user: false,
            closed: false,
            filter_actions,
            links,
            request: None,
            outcome: None,
            link_note: None,
        }
    }

    /// An Open link form on `c` with `link` in the link field (the deep-link
    /// catalogue's "Try"), made plain; `note` (such as `PATTERN_NOTE`) is
    /// shown under the field until the link is changed.
    pub fn with_link(
        c: &ExportedComponent,
        link: &str,
        note: Option<&'static str>,
    ) -> LauncherForm {
        let mut form = LauncherForm::new(c, LaunchAction::OpenLink);
        form.data = sanitize_line(link, false);
        form.link_note = note.map(|n| (n, form.data.clone()));
        form
    }

    /// The note on the prefilled link, while the field still holds it.
    pub fn link_note(&self) -> Option<&'static str> {
        self.link_note
            .as_ref()
            .filter(|(_, text)| *text == self.data)
            .map(|(note, _)| *note)
    }

    /// The spec the fields describe, for `package`: a provider action takes
    /// only the provider fields it uses (a query its projection, selection
    /// and sort; an insert its bindings; an update its bindings and where; a
    /// delete its where; a read only the path), the other actions never take
    /// them.
    pub fn spec(&self, package: &str) -> LaunchSpec {
        let action = self.action;
        let query = action.is_provider();
        let only = |on: bool, s: &String| if on { s.clone() } else { String::new() };
        let is_query = action == LaunchAction::QueryProvider;
        let binds = matches!(
            action,
            LaunchAction::InsertProvider | LaunchAction::UpdateProvider
        );
        let takes_where = matches!(
            action,
            LaunchAction::QueryProvider
                | LaunchAction::UpdateProvider
                | LaunchAction::DeleteProvider
        );
        let categories = if query {
            Vec::new()
        } else {
            self.categories
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|c| !c.is_empty())
                .map(str::to_owned)
                .collect()
        };
        let text = |s: &String| if query { String::new() } else { s.clone() };
        LaunchSpec {
            package: package.to_owned(),
            component: self.component.clone(),
            action: self.action,
            intent_action: text(&self.intent_action),
            categories,
            data: text(&self.data),
            extras: if query {
                Vec::new()
            } else {
                self.extras.clone()
            },
            provider: query.then(|| ProviderQuery {
                authority: self.authority.clone(),
                path: self.path.clone(),
                projection: only(is_query, &self.projection),
                selection: only(takes_where, &self.selection),
                sort: only(is_query, &self.sort),
                bindings: if binds {
                    self.bindings.clone()
                } else {
                    Vec::new()
                },
            }),
        }
    }

    /// The exact line Run would send (the core's `preview_line` of its
    /// `launch_argv`), or the first field error.
    pub fn preview(&self, report: &AppReport) -> Result<String, LaunchError> {
        let spec = self.spec(&report.manifest.package);
        launch_argv(&spec, report, self.shell_user).map(|argv| preview_line(&argv))
    }

    /// The exact line a read of `path` (a traversal row) would send.
    pub fn preview_path(&self, path: &str, report: &AppReport) -> Result<String, LaunchError> {
        let mut spec = self.spec(&report.manifest.package);
        if let Some(q) = spec.provider.as_mut() {
            q.path = path.to_owned();
        }
        launch_argv(&spec, report, self.shell_user).map(|argv| preview_line(&argv))
    }

    /// Whether Run is on, or why not (a field error names its field).
    pub fn can_run(&self, report: &AppReport, device: Option<&str>) -> Result<(), String> {
        if device.is_none() {
            return Err(NO_DEVICE.to_owned());
        }
        if self.running() {
            return Err(RUNNING.to_owned());
        }
        self.preview(report).map(|_| ()).map_err(|e| e.text())
    }

    /// Run: sends the launch, one `ToolCommand::Launch` to `device`; for an
    /// insert, update or delete it only opens the consent for the exact
    /// line (sent by [`confirm`](Self::confirm)). False (and nothing sent)
    /// when Run is off or the consent opened.
    pub fn run(
        &mut self,
        report: &AppReport,
        device: Option<&str>,
        out: &mut Vec<Command>,
    ) -> bool {
        if device.is_none() || self.can_run(report, device).is_err() {
            return false;
        }
        if self.action.needs_consent() {
            self.confirm = self.preview(report).ok();
            return false;
        }
        self.send(report, device, out)
    }

    /// The consent's text and the exact line it is about, while it shows
    /// and the fields still give that line (an edit drops it).
    pub fn consent(&self, report: &AppReport) -> Option<(String, String)> {
        let line = self.confirm.as_ref()?;
        if self.preview(report).ok().as_ref() != Some(line) {
            return None;
        }
        Some((
            provider_consent(&report.manifest.package, &self.authority),
            line.clone(),
        ))
    }

    /// "Change data" in the consent: sends the launch it asked about. False
    /// (and nothing sent) when no consent shows for the current fields.
    pub fn confirm(
        &mut self,
        report: &AppReport,
        device: Option<&str>,
        out: &mut Vec<Command>,
    ) -> bool {
        if self.consent(report).is_none() || self.can_run(report, device).is_err() {
            self.confirm = None;
            return false;
        }
        self.confirm = None;
        self.send(report, device, out)
    }

    /// Cancel in the consent.
    pub fn cancel_confirm(&mut self) {
        self.confirm = None;
    }

    /// A traversal row's Run: reads `path` (the field takes it, so the
    /// command shown above is the one sent).
    pub fn run_path(
        &mut self,
        path: &str,
        report: &AppReport,
        device: Option<&str>,
        out: &mut Vec<Command>,
    ) -> bool {
        if self.action != LaunchAction::ReadProviderFile || self.running() {
            return false;
        }
        self.path = path.to_owned();
        self.run(report, device, out)
    }

    fn send(&mut self, report: &AppReport, device: Option<&str>, out: &mut Vec<Command>) -> bool {
        let Some(device) = device else {
            return false;
        };
        let request = next_request();
        out.push(Command::Tool {
            id: device.to_owned(),
            cmd: ToolCommand::Launch {
                spec: self.spec(&report.manifest.package),
                request,
            },
        });
        self.request = Some(request);
        self.outcome = None;
        true
    }

    /// A launch is on its way.
    pub fn running(&self) -> bool {
        self.request.is_some()
    }

    /// Takes a `LaunchResult` or `LaunchFailed` of this form's request;
    /// false for any other update.
    pub fn take_update(&mut self, update: &ToolUpdate) -> bool {
        let request = match update {
            ToolUpdate::LaunchResult { request, .. } | ToolUpdate::LaunchFailed { request, .. } => {
                *request
            }
            _ => return false,
        };
        if self.request != Some(request) {
            return false;
        }
        let at = clock_now();
        self.outcome = Some(match update {
            ToolUpdate::LaunchResult {
                line,
                output,
                exit,
                cut,
                binary,
                hidden,
                ..
            } => {
                let output = sanitize_text(&output.0);
                // The core's hidden form (a hex dump's secret bytes masked in
                // both columns, which no text rule could find), else the
                // text rules over the plain text here.
                let redacted = match hidden {
                    Some(h) => Some(sanitize_text(&h.0)),
                    None => match redact_secrets(&output) {
                        std::borrow::Cow::Owned(r) => Some(r),
                        std::borrow::Cow::Borrowed(_) => None,
                    },
                };
                Outcome::Ran {
                    line: clean(&line.0, MAX_LAUNCH_LINE),
                    output,
                    exit: *exit,
                    cut: *cut,
                    binary: *binary,
                    redacted,
                    at,
                }
            }
            ToolUpdate::LaunchFailed { error, .. } => Outcome::Failed {
                error: error.clone(),
                at,
            },
            _ => return false,
        });
        self.request = None;
        true
    }

    /// How the last launch ended.
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }

    /// The browsable filters' link examples (raw).
    pub fn links(&self) -> &[String] {
        &self.links
    }
}

/// The launch buttons of component `c`: none unless it is exported; an
/// activity gets Launch, and "Open link…" when one of its filters is a
/// browsable VIEW filter.
pub fn action_buttons(c: &ExportedComponent) -> Vec<(LaunchAction, &'static str)> {
    let k = &c.component;
    if !k.exported.is_exported() {
        return Vec::new();
    }
    match k.kind {
        ComponentKind::Activity | ComponentKind::ActivityAlias => {
            let mut all = vec![(LaunchAction::StartActivity, "Launch")];
            if k.filters.iter().any(|f| f.is_browsable_view()) {
                all.push((LaunchAction::OpenLink, "Open link…"));
            }
            all
        }
        ComponentKind::Receiver => vec![(LaunchAction::SendBroadcast, "Send broadcast")],
        ComponentKind::Service => vec![(LaunchAction::StartService, "Start service")],
        ComponentKind::Provider => vec![
            (LaunchAction::QueryProvider, "Query provider"),
            (LaunchAction::InsertProvider, "Probe…"),
        ],
    }
}

/// The provider actions the form switches between.
const PROVIDER_ACTIONS: [LaunchAction; 5] = [
    LaunchAction::QueryProvider,
    LaunchAction::InsertProvider,
    LaunchAction::UpdateProvider,
    LaunchAction::DeleteProvider,
    LaunchAction::ReadProviderFile,
];

fn action_title(action: LaunchAction) -> &'static str {
    match action {
        LaunchAction::StartActivity => "Launch",
        LaunchAction::OpenLink => "Open link",
        LaunchAction::SendBroadcast => "Send broadcast",
        LaunchAction::StartService => "Start service",
        LaunchAction::QueryProvider => "Query provider",
        LaunchAction::InsertProvider => "Insert",
        LaunchAction::UpdateProvider => "Update",
        LaunchAction::DeleteProvider => "Delete",
        LaunchAction::ReadProviderFile => "Read file",
    }
}

fn bind_label(kind: BindType) -> &'static str {
    match kind {
        BindType::Boolean => "Boolean",
        BindType::String => "String",
        BindType::Integer => "Integer",
        BindType::Long => "Long",
        BindType::Float => "Float",
        BindType::Double => "Double",
        BindType::Null => "Null",
    }
}

fn extra_label(kind: ExtraType) -> &'static str {
    match kind {
        ExtraType::String => "String",
        ExtraType::Int => "Int",
        ExtraType::Bool => "Bool",
        ExtraType::Uri => "Uri",
    }
}

/// One labelled single-line field.
fn field(ui: &mut Ui, label: &str, text: &mut String, hint: &str, limit: usize) {
    ui.label(label);
    ui.add(
        TextEdit::singleline(text)
            .hint_text(hint)
            .char_limit(limit)
            .desired_width(f32::INFINITY),
    );
}

/// Draws `form` for `report`; Run sends to `device` (`None`: a file's
/// report, which can't launch: the reason shows and Run is off).
pub fn show_launcher(
    ui: &mut Ui,
    form: &mut LauncherForm,
    report: &AppReport,
    device: Option<&str>,
    out: &mut Vec<Command>,
) {
    ui.horizontal(|ui| {
        ui.strong(action_title(form.action));
        ui.add(Label::new(clean(&form.component, NAME_LIMIT)).truncate());
    });
    if device.is_none() {
        small_note(ui, NO_DEVICE);
    }
    if form.action.is_provider() {
        provider_fields(ui, form);
    } else if form.action == LaunchAction::OpenLink {
        link_fields(ui, form);
    } else {
        intent_fields(ui, form);
    }
    if !form.action.is_provider() {
        extras_fields(ui, form);
    }
    ui.add_space(4.0);
    ui.label("Command");
    match form.preview(report) {
        // Exactly as `preview_line` gives it (every field already refused
        // a control or invisible character).
        Ok(line) => {
            ui.add(Label::new(RichText::new(line).monospace()).wrap());
        }
        Err(e) => {
            let bad = palette_of(ui).bad_text;
            ui.add(Label::new(RichText::new(e.text()).color(bad)).wrap());
        }
    }
    if form.shell_user {
        small_note(ui, NOTE_SHELL_USER);
    }
    let allowed = form.can_run(report, device);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(allowed.is_ok(), Button::new("Run"))
            .clicked()
        {
            form.run(report, device, out);
        }
        if form.running() {
            ui.spinner();
        }
        if ui.button("Close").clicked() {
            form.closed = true;
        }
    });
    // Why Run is off, in words (a field error is said above, in place of
    // the command; no device is said at the top).
    if form.running() {
        small_note(ui, RUNNING);
    }
    consent_ui(ui, form, report, device, out);
    if form.action == LaunchAction::ReadProviderFile {
        traversal_ui(ui, form, report, device, out);
    }
    outcome_ui(ui, form);
}

/// The consent of an insert, update or delete: the question, the exact line
/// it sends, Change data and Cancel.
fn consent_ui(
    ui: &mut Ui,
    form: &mut LauncherForm,
    report: &AppReport,
    device: Option<&str>,
    out: &mut Vec<Command>,
) {
    let Some((question, line)) = form.consent(report) else {
        form.cancel_confirm();
        return;
    };
    ui.add_space(4.0);
    ui.group(|ui| {
        ui.add(Label::new(RichText::new(clean(&question, NOTE_LIMIT)).strong()).wrap());
        ui.label("It sends:");
        ui.add(Label::new(RichText::new(line).monospace().small()).wrap());
        if form.action == LaunchAction::DeleteProvider && form.selection.is_empty() {
            let warn = palette_of(ui).warn_text;
            ui.add(Label::new(RichText::new(NOTE_DELETE_ALL).small().color(warn)).wrap());
        }
        ui.horizontal(|ui| {
            if ui.button(CONSENT_YES).clicked() {
                form.confirm(report, device, out);
            }
            if ui.button("Cancel").clicked() {
                form.cancel_confirm();
            }
        });
    });
}

/// Read file's traversal list: the target, then one row per URI, each with
/// its own Run and the exact line it sends.
fn traversal_ui(
    ui: &mut Ui,
    form: &mut LauncherForm,
    report: &AppReport,
    device: Option<&str>,
    out: &mut Vec<Command>,
) {
    CollapsingHeader::new("Try path traversal")
        .id_salt(("launcher-traversal", &form.component))
        .default_open(false)
        .show(ui, |ui| {
            field(
                ui,
                "Target",
                &mut form.traversal_target,
                DEFAULT_TRAVERSAL_TARGET,
                MAX_PROVIDER_PATH,
            );
            small_note(ui, TRAVERSAL_NOTE);
            let mut chosen = None;
            for path in traversal_paths(&form.traversal_target) {
                let line = form.preview_path(&path, report);
                let why = match (&line, device) {
                    (_, None) => Some(NO_DEVICE.to_owned()),
                    (_, Some(_)) if form.running() => Some(RUNNING.to_owned()),
                    (Err(e), _) => Some(e.text()),
                    (Ok(_), _) => None,
                };
                ui.horizontal(|ui| {
                    if ui.add_enabled(why.is_none(), Button::new("Run")).clicked() {
                        chosen = Some(path.clone());
                    }
                    let text = match &line {
                        Ok(l) => l.clone(),
                        Err(_) => clean(&path, NAME_LIMIT),
                    };
                    ui.add(Label::new(RichText::new(text).monospace().small()).wrap());
                });
                // Why a row's Run is off, in words under it (a running read
                // is said once, above).
                if let Some(why) = why.filter(|_| !form.running() && device.is_some()) {
                    small_note(ui, &why);
                }
            }
            if let Some(path) = chosen {
                form.run_path(&path, report, device, out);
            }
        });
}

fn intent_fields(ui: &mut Ui, form: &mut LauncherForm) {
    field(
        ui,
        "Action",
        &mut form.intent_action,
        "android.intent.action.MAIN",
        MAX_INTENT_NAME,
    );
    if !form.filter_actions.is_empty() {
        let shown: Vec<String> = form
            .filter_actions
            .iter()
            .take(MAX_ACTIONS_SHOWN)
            .map(|a| clean(a, NAME_LIMIT))
            .collect();
        let more = form.filter_actions.len().saturating_sub(MAX_ACTIONS_SHOWN);
        let tail = if more > 0 {
            format!(" … {more} more")
        } else {
            String::new()
        };
        small_note(
            ui,
            &format!("Actions in its filters: {}{tail}", shown.join(", ")),
        );
    }
    field(
        ui,
        "Categories",
        &mut form.categories,
        "Separated by commas, at most 8",
        (MAX_INTENT_NAME + 1) * MAX_CATEGORIES,
    );
    field(
        ui,
        "Data",
        &mut form.data,
        "content://… or https://…",
        MAX_FIELD_TEXT,
    );
}

fn link_fields(ui: &mut Ui, form: &mut LauncherForm) {
    field(
        ui,
        "Link",
        &mut form.data,
        "scheme://host/path",
        MAX_FIELD_TEXT,
    );
    if let Some(note) = form.link_note() {
        let warn = palette_of(ui).warn_text;
        ui.add(Label::new(RichText::new(note).small().color(warn)).wrap());
    }
    if form.links.is_empty() {
        small_note(ui, "Its filters give no example link: type one.");
        return;
    }
    small_note(
        ui,
        "Examples from its filters (path patterns are shown as text):",
    );
    let mut chosen = None;
    for (i, link) in form.links().iter().take(MAX_LINKS_SHOWN).enumerate() {
        ui.horizontal(|ui| {
            if ui.small_button("Use").clicked() {
                chosen = Some(i);
            }
            ui.add(Label::new(RichText::new(clean(link, NAME_LIMIT)).monospace()).truncate());
        });
    }
    if form.links.len() > MAX_LINKS_SHOWN {
        small_note(
            ui,
            &format!("… {} more", form.links.len() - MAX_LINKS_SHOWN),
        );
    }
    if let Some(link) = chosen.and_then(|i| form.links().get(i).cloned()) {
        // The plain form: a control or direction mark never reaches the
        // field (the core would refuse one anyway).
        form.data = sanitize_line(&link, false);
    }
}

fn provider_fields(ui: &mut Ui, form: &mut LauncherForm) {
    ui.horizontal_wrapped(|ui| {
        for action in PROVIDER_ACTIONS {
            if ui
                .selectable_label(form.action == action, action_title(action))
                .clicked()
                && form.action != action
            {
                form.action = action;
                form.confirm = None;
            }
        }
    });
    ui.label("Authority");
    if form.authorities.len() > 1 {
        ComboBox::from_id_salt(("launcher-authority", &form.component))
            .selected_text(clean(&form.authority, NAME_LIMIT))
            .show_ui(ui, |ui| {
                for a in &form.authorities {
                    let label = clean(a, NAME_LIMIT);
                    if ui.selectable_label(*a == form.authority, label).clicked() {
                        form.authority = a.clone();
                    }
                }
            });
    } else if form.authorities.is_empty() {
        muted(ui, "This provider names no authority.");
    } else {
        ui.add(
            Label::new(RichText::new(clean(&form.authority, NAME_LIMIT)).monospace()).truncate(),
        );
    }
    field(ui, "Path", &mut form.path, "/items", MAX_PROVIDER_PATH);
    match form.action {
        LaunchAction::QueryProvider => query_fields(ui, form),
        LaunchAction::InsertProvider => bindings_fields(ui, form),
        LaunchAction::UpdateProvider => {
            bindings_fields(ui, form);
            where_field(ui, form);
        }
        LaunchAction::DeleteProvider => where_field(ui, form),
        LaunchAction::ReadProviderFile => {
            small_note(ui, "Reads the file the provider opens for this URI.");
        }
        LaunchAction::StartActivity
        | LaunchAction::OpenLink
        | LaunchAction::SendBroadcast
        | LaunchAction::StartService => {}
    }
}

fn where_field(ui: &mut Ui, form: &mut LauncherForm) {
    field(
        ui,
        "Where",
        &mut form.selection,
        "_id=1 OR 1=1",
        MAX_FIELD_TEXT,
    );
    small_note(ui, &format!("{NOTE_SENT_AS_TYPED}."));
}

fn bindings_fields(ui: &mut Ui, form: &mut LauncherForm) {
    let salt = form.component.clone();
    ui.label(format!("Columns ({})", form.bindings.len()));
    let mut remove = None;
    for (i, b) in form.bindings.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut b.column)
                    .hint_text("column")
                    .char_limit(MAX_COLUMN_NAME)
                    .desired_width(120.0),
            );
            ComboBox::from_id_salt(("launcher-bind-type", &salt, i))
                .selected_text(bind_label(b.kind))
                .width(80.0)
                .show_ui(ui, |ui| {
                    for kind in BindType::ALL {
                        ui.selectable_value(&mut b.kind, kind, bind_label(kind));
                    }
                });
            ui.add_enabled(
                b.kind != BindType::Null,
                TextEdit::singleline(&mut b.value)
                    .hint_text("value")
                    .char_limit(MAX_FIELD_TEXT)
                    .desired_width(160.0),
            );
            if ui.button("Remove").clicked() {
                remove = Some(i);
            }
        });
        if b.kind == BindType::Null {
            if !b.value.is_empty() {
                b.value.clear();
            }
            small_note(ui, "A null column takes no value.");
        }
    }
    if let Some(i) = remove {
        form.bindings.remove(i);
    }
    let full = form.bindings.len() >= MAX_BINDINGS;
    if ui.add_enabled(!full, Button::new("Add column")).clicked() {
        form.bindings.push(Binding {
            column: String::new(),
            kind: BindType::String,
            value: String::new(),
        });
    }
    if full {
        small_note(ui, BINDINGS_FULL);
    }
}

fn query_fields(ui: &mut Ui, form: &mut LauncherForm) {
    CollapsingHeader::new("Projection, selection, sort")
        .id_salt(("launcher-query", &form.component))
        .default_open(false)
        .show(ui, |ui| {
            field(
                ui,
                "Projection",
                &mut form.projection,
                "col1:col2",
                MAX_FIELD_TEXT,
            );
            field(
                ui,
                "Selection",
                &mut form.selection,
                "name='x'",
                MAX_FIELD_TEXT,
            );
            field(ui, "Sort", &mut form.sort, "name ASC", MAX_FIELD_TEXT);
        });
    // Said under the header, folded or not: nothing here is hover-only.
    small_note(ui, &format!("{NOTE_SENT_AS_TYPED}."));
}

fn extras_fields(ui: &mut Ui, form: &mut LauncherForm) {
    let salt = form.component.clone();
    CollapsingHeader::new(format!("Extras ({})", form.extras.len()))
        .id_salt(("launcher-extras", &salt))
        .default_open(false)
        .show(ui, |ui| {
            let mut remove = None;
            for (i, e) in form.extras.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut e.key)
                            .hint_text("key")
                            .char_limit(MAX_EXTRA_KEY)
                            .desired_width(120.0),
                    );
                    ComboBox::from_id_salt(("launcher-extra-type", &salt, i))
                        .selected_text(extra_label(e.kind))
                        .width(70.0)
                        .show_ui(ui, |ui| {
                            for kind in [
                                ExtraType::String,
                                ExtraType::Int,
                                ExtraType::Bool,
                                ExtraType::Uri,
                            ] {
                                ui.selectable_value(&mut e.kind, kind, extra_label(kind));
                            }
                        });
                    ui.add(
                        TextEdit::singleline(&mut e.value)
                            .hint_text("value")
                            .char_limit(MAX_FIELD_TEXT)
                            .desired_width(160.0),
                    );
                    if ui.button("Remove").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                form.extras.remove(i);
            }
            let full = form.extras.len() >= MAX_EXTRAS;
            if ui.add_enabled(!full, Button::new("Add extra")).clicked() {
                form.extras.push(Extra {
                    key: String::new(),
                    kind: ExtraType::String,
                    value: String::new(),
                });
            }
            if full {
                small_note(ui, EXTRAS_FULL);
            }
        });
}

fn outcome_ui(ui: &mut Ui, form: &mut LauncherForm) {
    let read = form.action == LaunchAction::ReadProviderFile;
    let mut reveal = form.reveal;
    let Some(outcome) = form.outcome() else {
        return;
    };
    ui.add_space(4.0);
    match outcome {
        Outcome::Ran {
            line,
            output,
            exit,
            cut,
            binary,
            redacted,
            at,
        } => {
            let exit = exit.map_or_else(|| "no exit code".to_owned(), |c| format!("exit {c}"));
            muted(ui, format!("Ran at {at} · {exit}"));
            ui.add(Label::new(RichText::new(line).monospace().small()).wrap());
            if read && exit == "no exit code" {
                small_note(ui, NOTE_READ_NO_EXIT);
            }
            if *cut {
                small_note(ui, "Output cut at 256 KiB.");
            }
            if *binary {
                small_note(ui, NOTE_BINARY);
            }
            if redacted.is_some() {
                ui.horizontal(|ui| {
                    if crate::widgets::switch(ui, reveal, SHOW_SECRET, true).clicked() {
                        reveal = !reveal;
                    }
                    if !reveal {
                        small_note(ui, OUTPUT_HIDDEN);
                    }
                });
            }
            let output = match redacted {
                Some(hidden) if !reveal => hidden,
                _ => output,
            };
            if output.is_empty() {
                muted(ui, "No output.");
            } else {
                ScrollArea::vertical()
                    .id_salt(("launcher-output", &form.component))
                    .max_height(OUTPUT_HEIGHT)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add(Label::new(RichText::new(output).monospace()).wrap());
                    });
            }
        }
        Outcome::Failed { error, at } => {
            let bad = palette_of(ui).bad_text;
            muted(ui, format!("Refused at {at}"));
            ui.add(
                Label::new(
                    RichText::new(clean(&error.title, NOTE_LIMIT))
                        .strong()
                        .color(bad),
                )
                .wrap(),
            );
            if !error.next_step.is_empty() {
                ui.add(Label::new(clean(&error.next_step, NOTE_LIMIT)).wrap());
            }
            if !error.details.is_empty() {
                ui.add(
                    Label::new(
                        RichText::new(sanitize_text(&error.details))
                            .monospace()
                            .small(),
                    )
                    .wrap(),
                );
            }
        }
    }
    form.reveal = reveal;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panels::app_report::tests::report;
    use aemu_core::{
        Component, DataSpec, Exported, ExtraType, IntentFilterInfo, LaunchText, NOTE_SENT_AS_TYPED,
        NOTE_SHELL_USER, ToolCommand, link_examples, preview_line, traversal_uris,
    };

    const VIEW: &str = "android.intent.action.VIEW";
    const BROWSABLE: &str = "android.intent.category.BROWSABLE";

    fn comp(kind: ComponentKind, name: &str) -> ExportedComponent {
        ExportedComponent {
            component: Component {
                kind,
                name: name.into(),
                exported: Exported::Explicit(true),
                enabled: true,
                permission: None,
                read_permission: None,
                write_permission: None,
                authorities: None,
                grant_uri: false,
                intent_filters: 0,
                actions: vec![],
                missing_exported_on_31: false,
                conditional_on_flag: None,
                differs_by_config: false,
                path_permissions: vec![],
                path_permissions_complete: true,
                filters: vec![],
                filters_complete: true,
            },
            unprotected: true,
        }
    }

    fn filter(actions: &[&str], categories: &[&str], data: Vec<DataSpec>) -> IntentFilterInfo {
        IntentFilterInfo {
            actions: actions.iter().map(|s| (*s).to_owned()).collect(),
            categories: categories.iter().map(|s| (*s).to_owned()).collect(),
            data,
            complete: true,
            auto_verify: false,
        }
    }

    fn data(scheme: &str, host: &str) -> DataSpec {
        DataSpec {
            scheme: Some(scheme.into()),
            host: Some(host.into()),
            port: None,
            path: None,
            mime_type: None,
        }
    }

    fn link_activity() -> ExportedComponent {
        let mut c = comp(ComponentKind::Activity, "com.example.app.Link");
        c.component.filters = vec![
            filter(&["android.intent.action.SEND"], &[], vec![]),
            filter(
                &[VIEW],
                &[BROWSABLE, "android.intent.category.DEFAULT"],
                vec![data("allsafe", "infosecadventures")],
            ),
        ];
        c
    }

    fn provider() -> ExportedComponent {
        let mut c = comp(ComponentKind::Provider, "com.example.app.Data");
        c.component.authorities = Some("com.example.data;com.example.other".into());
        c
    }

    /// The fixture report with every kind of component exported.
    fn full_report() -> AppReport {
        let mut r = report();
        r.exported = vec![
            comp(ComponentKind::Activity, "com.example.app.Main"),
            link_activity(),
            comp(ComponentKind::Receiver, "com.example.app.Rx"),
            comp(ComponentKind::Service, "com.example.app.Svc"),
            provider(),
        ];
        r.manifest.components = r.exported.iter().map(|e| e.component.clone()).collect();
        r
    }

    fn find(r: &AppReport, name: &str) -> ExportedComponent {
        r.exported
            .iter()
            .find(|e| e.component.name == name)
            .cloned()
            .expect("in the fixture")
    }

    fn texts_in(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_string()),
                _ => None,
            })
            .collect()
    }

    /// Draws the form a few passes; the text of the last.
    fn draw(
        form: &mut LauncherForm,
        r: &AppReport,
        device: Option<&str>,
        out: &mut Vec<Command>,
    ) -> Vec<String> {
        let ctx = egui::Context::default();
        let mut shown = vec![];
        for _ in 0..3 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(700.0, 1400.0),
                )),
                ..Default::default()
            };
            let mut o = ctx.run_ui(input, |ui| show_launcher(ui, form, r, device, out));
            o.textures_delta.clear();
            shown = texts_in(&o.shapes);
        }
        shown
    }

    #[test]
    fn each_kind_gets_its_button() {
        let labels = |c: &ExportedComponent| action_buttons(c);
        assert_eq!(
            labels(&comp(ComponentKind::Activity, "a.A")),
            [(LaunchAction::StartActivity, "Launch")]
        );
        assert_eq!(
            labels(&comp(ComponentKind::ActivityAlias, "a.B")),
            [(LaunchAction::StartActivity, "Launch")]
        );
        assert_eq!(
            labels(&comp(ComponentKind::Receiver, "a.R")),
            [(LaunchAction::SendBroadcast, "Send broadcast")]
        );
        assert_eq!(
            labels(&comp(ComponentKind::Service, "a.S")),
            [(LaunchAction::StartService, "Start service")]
        );
        assert_eq!(
            labels(&comp(ComponentKind::Provider, "a.P")),
            [
                (LaunchAction::QueryProvider, "Query provider"),
                (LaunchAction::InsertProvider, "Probe…")
            ]
        );
        // A component that isn't exported gets nothing.
        let mut hidden = comp(ComponentKind::Activity, "a.H");
        hidden.component.exported = Exported::Explicit(false);
        assert!(labels(&hidden).is_empty());
    }

    #[test]
    fn open_link_only_for_browsable_view() {
        assert_eq!(
            action_buttons(&link_activity()),
            [
                (LaunchAction::StartActivity, "Launch"),
                (LaunchAction::OpenLink, "Open link…")
            ]
        );
        // VIEW without BROWSABLE is no link a browser opens.
        let mut view_only = comp(ComponentKind::Activity, "a.V");
        view_only.component.filters = vec![filter(&[VIEW], &[], vec![data("https", "x.y")])];
        assert_eq!(
            action_buttons(&view_only),
            [(LaunchAction::StartActivity, "Launch")]
        );
        // Only activities take links.
        let mut service = comp(ComponentKind::Service, "a.S");
        service.component.filters = vec![filter(&[VIEW], &[BROWSABLE], vec![])];
        assert_eq!(
            action_buttons(&service),
            [(LaunchAction::StartService, "Start service")]
        );
    }

    #[test]
    fn with_link_prefills_plain_link_and_keeps_note_until_edited() {
        let c = link_activity();
        let mut form = LauncherForm::with_link(
            &c,
            "allsafe://infosecadventures/a.*\u{202e}",
            Some(aemu_core::PATTERN_NOTE),
        );
        assert_eq!(form.action, LaunchAction::OpenLink);
        assert_eq!(form.data, "allsafe://infosecadventures/a.*");
        assert_eq!(form.link_note(), Some(aemu_core::PATTERN_NOTE));
        let shown = draw(&mut form, &full_report(), Some("d"), &mut vec![]);
        assert!(
            shown.iter().any(|t| t == aemu_core::PATTERN_NOTE),
            "{shown:?}"
        );
        form.data.push('x');
        assert_eq!(form.link_note(), None);
        let plain = LauncherForm::with_link(&c, "allsafe://infosecadventures/x", None);
        assert_eq!(plain.link_note(), None);
    }

    #[test]
    fn form_prefills_first_link_example() {
        let c = link_activity();
        let expected = link_examples(&c.component.filters[1]);
        assert!(!expected.is_empty());
        let form = LauncherForm::new(&c, LaunchAction::OpenLink);
        assert_eq!(form.data, expected[0]);
        assert_eq!(form.links(), expected.as_slice());
        // A plain launch has no link to prefill.
        let plain = LauncherForm::new(&c, LaunchAction::StartActivity);
        assert!(plain.data.is_empty());
        // A provider's form starts on its first authority.
        let q = LauncherForm::new(&provider(), LaunchAction::QueryProvider);
        assert_eq!(q.authorities, ["com.example.data", "com.example.other"]);
        assert_eq!(q.authority, "com.example.data");
    }

    #[test]
    fn preview_updates_as_fields_change() {
        let r = full_report();
        let mut form =
            LauncherForm::new(&find(&r, "com.example.app.Rx"), LaunchAction::SendBroadcast);
        let mut out = vec![];
        let first = form.preview(&r).expect("valid");
        let words = [
            "am",
            "broadcast",
            "-n",
            "com.example.app/com.example.app.Rx",
        ];
        assert_eq!(first, preview_line(&words.map(str::to_owned)));
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(shown.contains(&first), "{shown:?}");
        form.intent_action = "com.example.PING".into();
        form.extras.push(Extra {
            key: "msg".into(),
            kind: ExtraType::String,
            value: "it's here".into(),
        });
        let second = form.preview(&r).expect("valid");
        let argv =
            aemu_core::launch_argv(&form.spec(&r.manifest.package), &r, false).expect("valid");
        assert_eq!(second, preview_line(&argv), "exactly the core's preview");
        assert!(second.contains("com.example.PING"), "{second}");
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(shown.contains(&second), "{shown:?}");
        assert!(!shown.contains(&first), "{shown:?}");
        // On a Research device the guard is part of the preview, with its note.
        form.shell_user = true;
        let guarded = form.preview(&r).expect("valid");
        assert!(guarded.starts_with("'su' '2000' "), "{guarded}");
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(shown.contains(&guarded), "{shown:?}");
        assert!(shown.iter().any(|t| t == NOTE_SHELL_USER), "{shown:?}");
        assert!(out.is_empty(), "drawing sends nothing: {out:?}");
    }

    #[test]
    fn field_error_disables_run_and_names_field() {
        let r = full_report();
        let mut form = LauncherForm::new(
            &find(&r, "com.example.app.Main"),
            LaunchAction::StartActivity,
        );
        form.extras.push(Extra {
            key: "count".into(),
            kind: ExtraType::Int,
            value: "ten".into(),
        });
        let err = form.preview(&r).expect_err("not a number");
        assert!(matches!(
            err,
            LaunchError::Field {
                field: "Extra value",
                ..
            }
        ));
        let why = form.can_run(&r, Some("d")).expect_err("Run is off");
        assert!(why.starts_with("Extra value:"), "{why}");
        let mut out = vec![];
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(
            shown.iter().any(|t| t.starts_with("Extra value:")),
            "{shown:?}"
        );
        assert!(!form.run(&r, Some("d"), &mut out));
        assert!(out.is_empty());
        // Another field's error names that field.
        form.extras.clear();
        form.intent_action = "has space".into();
        let why = form.can_run(&r, Some("d")).expect_err("bad action");
        assert!(why.starts_with("Action:"), "{why}");
        form.intent_action.clear();
        assert_eq!(form.can_run(&r, Some("d")), Ok(()));
    }

    #[test]
    fn run_sends_launch_command_once() {
        let r = full_report();
        let mut form =
            LauncherForm::new(&find(&r, "com.example.app.Svc"), LaunchAction::StartService);
        form.data = "content://x/y".into();
        let mut out = vec![];
        assert!(form.run(&r, Some("dev-1"), &mut out));
        assert!(form.running());
        assert!(!form.run(&r, Some("dev-1"), &mut out), "not while it runs");
        assert_eq!(form.can_run(&r, Some("dev-1")).map_err(|_| ()), Err(()));
        let [
            Command::Tool {
                id,
                cmd: ToolCommand::Launch { spec, request },
            },
        ] = out.as_slice()
        else {
            panic!("{out:?}");
        };
        assert_eq!(id, "dev-1");
        assert_eq!(spec, &form.spec("com.example.app"));
        assert_eq!(spec.action, LaunchAction::StartService);
        assert_eq!(spec.component, "com.example.app.Svc");
        assert_eq!(spec.data, "content://x/y");
        // Another request's answer is not this form's.
        let other = ToolUpdate::LaunchResult {
            request: request + 1000,
            line: LaunchText("x".into()),
            output: LaunchText("y".into()),
            exit: Some(0),
            cut: false,
            binary: false,
            hidden: None,
        };
        assert!(!form.take_update(&other));
        assert!(form.running());
        let mine = ToolUpdate::LaunchResult {
            request: *request,
            line: LaunchText("am startservice".into()),
            output: LaunchText("Starting service".into()),
            exit: Some(0),
            cut: false,
            binary: false,
            hidden: None,
        };
        assert!(form.take_update(&mine));
        assert!(!form.running());
        assert!(matches!(
            form.outcome(),
            Some(Outcome::Ran { exit: Some(0), .. })
        ));
        // Then Run works again, with a new request.
        let mut again = vec![];
        assert!(form.run(&r, Some("dev-1"), &mut again));
        assert!(matches!(
            again.as_slice(),
            [Command::Tool { cmd: ToolCommand::Launch { request: r2, .. }, .. }] if r2 != request
        ));
    }

    #[test]
    fn provider_fields_marked_sent_as_typed() {
        let r = full_report();
        let mut form = LauncherForm::new(&provider(), LaunchAction::QueryProvider);
        form.path = "users".into();
        form.selection = "name='admin' OR 1=1".into();
        let mut out = vec![];
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(
            shown.iter().any(|t| t.contains(NOTE_SENT_AS_TYPED)),
            "{shown:?}"
        );
        assert!(
            shown.iter().any(|t| t == "Projection, selection, sort"),
            "{shown:?}"
        );
        let preview = form.preview(&r).expect("valid");
        let argv: Vec<String> = [
            "content",
            "query",
            "--uri",
            "content://com.example.data/users",
            "--where",
            "name='admin' OR 1=1",
        ]
        .map(str::to_owned)
        .to_vec();
        assert_eq!(preview, preview_line(&argv), "selection is one argument");
        let spec = form.spec("com.example.app");
        let q = spec.provider.expect("a query");
        assert_eq!(q.selection, "name='admin' OR 1=1", "sent as typed");
        assert_eq!(q.authority, "com.example.data");
    }

    #[test]
    fn output_is_sanitized() {
        let r = full_report();
        let mut form = LauncherForm::new(
            &find(&r, "com.example.app.Main"),
            LaunchAction::StartActivity,
        );
        let mut out = vec![];
        assert!(form.run(&r, Some("d"), &mut out));
        let Some(Command::Tool {
            cmd: ToolCommand::Launch { request, .. },
            ..
        }) = out.first()
        else {
            panic!("{out:?}");
        };
        let update = ToolUpdate::LaunchResult {
            request: *request,
            line: LaunchText("am start -W -n x/y".into()),
            output: LaunchText("Status: ok\n\u{1b}[31mred\u{202e}evil\nlast".into()),
            exit: Some(0),
            cut: true,
            binary: false,
            hidden: None,
        };
        assert!(form.take_update(&update));
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        let all = shown.join("\n");
        assert!(!all.contains('\u{1b}'), "{all:?}");
        assert!(!all.contains('\u{202e}'), "{all:?}");
        assert!(all.contains("\u{241b}[31mredevil"), "{all:?}");
        assert!(all.contains("Status: ok"), "{all:?}");
        assert!(shown.iter().any(|t| t.contains("cut")), "{shown:?}");
        // The time is on the 24-hour clock (HH:MM:SS).
        let Some(Outcome::Ran { at, .. }) = form.outcome() else {
            panic!("ran");
        };
        assert_eq!(at.len(), 8, "{at}");
        assert!(shown.iter().any(|t| t.contains(at.as_str())), "{shown:?}");
        // A refusal says why, plainly.
        let mut out = vec![];
        assert!(form.run(&r, Some("d"), &mut out));
        let Some(Command::Tool {
            cmd: ToolCommand::Launch { request, .. },
            ..
        }) = out.first()
        else {
            panic!("{out:?}");
        };
        let failed = ToolUpdate::LaunchFailed {
            request: *request,
            error: UserError {
                title: "The command wasn't run".into(),
                next_step: "su couldn't\u{202e} switch".into(),
                details: "su: denied\u{7}".into(),
            },
        };
        assert!(form.take_update(&failed));
        let shown = draw(&mut form, &r, Some("d"), &mut out).join("\n");
        assert!(shown.contains("The command wasn't run"), "{shown}");
        assert!(
            !shown.contains('\u{202e}') && !shown.contains('\u{7}'),
            "{shown:?}"
        );
    }

    #[test]
    fn file_window_disables_launcher_with_reason() {
        let r = full_report();
        let mut form = LauncherForm::new(
            &find(&r, "com.example.app.Main"),
            LaunchAction::StartActivity,
        );
        let mut out = vec![];
        let shown = draw(&mut form, &r, None, &mut out);
        assert!(shown.iter().any(|t| t == NO_DEVICE), "{shown:?}");
        assert_eq!(form.can_run(&r, None), Err(NO_DEVICE.to_owned()));
        assert!(!form.run(&r, None, &mut out));
        assert!(out.is_empty());
    }

    #[test]
    fn debug_shows_lengths_only() {
        let r = full_report();
        let mut form = LauncherForm::new(
            &find(&r, "com.example.app.Main"),
            LaunchAction::StartActivity,
        );
        form.data = "https://secret.example/token=abc".into();
        form.extras.push(Extra {
            key: "password".into(),
            kind: ExtraType::String,
            value: "hunter2".into(),
        });
        let shown = format!("{form:?}");
        for word in ["secret", "token", "password", "hunter2", "Main"] {
            assert!(!shown.contains(word), "{shown}");
        }
    }

    // ---- Content provider probes (F12) ----

    fn launch_of(out: &[Command]) -> (LaunchSpec, u64) {
        match out {
            [
                Command::Tool {
                    cmd: ToolCommand::Launch { spec, request },
                    ..
                },
            ] => (spec.clone(), *request),
            other => panic!("{other:?}"),
        }
    }

    fn insert_form() -> LauncherForm {
        let mut form = LauncherForm::new(&provider(), LaunchAction::InsertProvider);
        form.path = "note".into();
        form.bindings.push(Binding {
            column: "title".into(),
            kind: BindType::String,
            value: "it's: here".into(),
        });
        form
    }

    #[test]
    fn provider_form_switches_actions_and_sends_only_their_fields() {
        let r = full_report();
        let mut form = insert_form();
        form.projection = "a".into();
        form.sort = "b".into();
        form.selection = "1=1".into();
        let q = form.spec("com.example.app").provider.expect("provider");
        assert_eq!(q.bindings.len(), 1);
        assert!(q.projection.is_empty() && q.sort.is_empty() && q.selection.is_empty());
        assert_eq!(
            form.preview(&r).expect("valid"),
            preview_line(
                &[
                    "content",
                    "insert",
                    "--uri",
                    "content://com.example.data/note",
                    "--bind",
                    "title:s:it's\\: here",
                ]
                .map(str::to_owned)
            )
        );
        form.action = LaunchAction::UpdateProvider;
        let q = form.spec("com.example.app").provider.expect("provider");
        assert_eq!((q.bindings.len(), q.selection.as_str()), (1, "1=1"));
        form.action = LaunchAction::DeleteProvider;
        let q = form.spec("com.example.app").provider.expect("provider");
        assert_eq!((q.bindings.len(), q.selection.as_str()), (0, "1=1"));
        form.action = LaunchAction::ReadProviderFile;
        let q = form.spec("com.example.app").provider.expect("provider");
        assert!(q.bindings.is_empty() && q.selection.is_empty());
        // Each form shows its action switch; Update shows the where field.
        form.action = LaunchAction::UpdateProvider;
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]);
        for label in [
            "Query provider",
            "Insert",
            "Update",
            "Delete",
            "Read file",
            "Where",
        ] {
            assert!(shown.iter().any(|t| t == label), "{label}: {shown:?}");
        }
        assert!(shown.iter().any(|t| t == "Add column"), "{shown:?}");
    }

    #[test]
    fn insert_asks_consent_naming_the_line_before_sending() {
        let r = full_report();
        let mut form = insert_form();
        let mut out = vec![];
        assert!(!form.run(&r, Some("dev-1"), &mut out), "Run only asks");
        assert!(out.is_empty());
        let (question, line) = form.consent(&r).expect("asks");
        assert_eq!(
            question,
            "Change data in com.example.app through com.example.data? This writes to another app's data."
        );
        assert_eq!(line, form.preview(&r).expect("valid"));
        let shown = draw(&mut form, &r, Some("dev-1"), &mut out);
        assert!(shown.contains(&question), "{shown:?}");
        assert!(
            shown.iter().filter(|t| **t == line).count() >= 2,
            "the line it sends: {shown:?}"
        );
        assert!(shown.iter().any(|t| t == CONSENT_YES), "{shown:?}");
        assert!(out.is_empty(), "drawing sends nothing");
        // An edit drops the consent: it was for the old line only.
        form.bindings[0].value.push('x');
        assert!(form.consent(&r).is_none());
        assert!(!form.confirm(&r, Some("dev-1"), &mut out));
        assert!(out.is_empty());
        // Asked again, Change data sends exactly that spec once.
        form.run(&r, Some("dev-1"), &mut out);
        assert!(form.confirm(&r, Some("dev-1"), &mut out));
        let (spec, _) = launch_of(&out);
        assert_eq!(spec, form.spec("com.example.app"));
        assert!(form.consent(&r).is_none());
        assert!(!form.confirm(&r, Some("dev-1"), &mut out), "once");
        assert_eq!(out.len(), 1);
        // Cancel sends nothing; update and delete ask too.
        for action in [LaunchAction::UpdateProvider, LaunchAction::DeleteProvider] {
            let mut f = insert_form();
            f.action = action;
            let mut out = vec![];
            assert!(!f.run(&r, Some("d"), &mut out));
            assert!(f.consent(&r).is_some(), "{action:?}");
            f.cancel_confirm();
            assert!(!f.confirm(&r, Some("d"), &mut out));
            assert!(out.is_empty());
        }
    }

    #[test]
    fn reads_run_without_consent() {
        let r = full_report();
        for action in [LaunchAction::QueryProvider, LaunchAction::ReadProviderFile] {
            let mut form = LauncherForm::new(&provider(), action);
            form.path = "f".into();
            let mut out = vec![];
            assert!(form.run(&r, Some("d"), &mut out), "{action:?}");
            assert!(form.consent(&r).is_none());
            assert_eq!(launch_of(&out).0.action, action);
        }
    }

    #[test]
    fn traversal_rows_each_run_one_read() {
        let r = full_report();
        let mut form = LauncherForm::new(&provider(), LaunchAction::ReadProviderFile);
        assert_eq!(form.traversal_target, "shared_prefs/");
        let paths = traversal_paths(&form.traversal_target);
        let uris = traversal_uris("com.example.data", "shared_prefs/");
        assert_eq!(paths.len(), 32);
        for (path, uri) in paths.iter().zip(&uris) {
            let line = form.preview_path(path, &r).expect("valid");
            assert!(line.contains(&format!("'{uri}'")), "{line}");
        }
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]);
        assert!(shown.iter().any(|t| t == "Try path traversal"), "{shown:?}");
        let mut out = vec![];
        let pick = &paths[9];
        assert!(form.run_path(pick, &r, Some("d"), &mut out));
        let (spec, _) = launch_of(&out);
        assert_eq!(spec.action, LaunchAction::ReadProviderFile);
        assert_eq!(spec.provider.expect("provider").path, *pick);
        assert_eq!(form.path, *pick, "the field shows what ran");
        assert!(
            !form.run_path(&paths[0], &r, Some("d"), &mut out),
            "one at a time"
        );
        assert_eq!(out.len(), 1);
        // Only a read form runs rows.
        let mut q = LauncherForm::new(&provider(), LaunchAction::QueryProvider);
        assert!(!q.run_path(pick, &r, Some("d"), &mut out));
    }

    #[test]
    fn column_limit_says_why() {
        let r = full_report();
        let mut form = insert_form();
        form.bindings = (0..MAX_BINDINGS)
            .map(|i| Binding {
                column: format!("c{i}"),
                kind: BindType::Integer,
                value: "1".into(),
            })
            .collect();
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]);
        assert!(shown.iter().any(|t| t == BINDINGS_FULL), "{shown:?}");
        // A bad column names its field and Run stays off.
        form.bindings[0].column = "1bad".into();
        let why = form.can_run(&r, Some("d")).expect_err("bad column");
        assert!(why.starts_with("Column:"), "{why}");
    }

    fn ran(
        form: &mut LauncherForm,
        output: &str,
        exit: Option<i32>,
        binary: bool,
        hidden: Option<&str>,
    ) {
        let r = full_report();
        let mut out = vec![];
        form.path = "f".into();
        assert!(form.run(&r, Some("d"), &mut out));
        let (_, request) = launch_of(&out);
        assert!(form.take_update(&ToolUpdate::LaunchResult {
            request,
            line: LaunchText("content read".into()),
            output: LaunchText(output.into()),
            exit,
            cut: false,
            binary,
            hidden: hidden.map(|h| LaunchText(h.into())),
        }));
    }

    #[test]
    fn binary_read_shows_hex_note_and_no_exit_note() {
        let r = full_report();
        let mut form = LauncherForm::new(&provider(), LaunchAction::ReadProviderFile);
        ran(&mut form, "00000000  00 01  |..|", None, true, None);
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]);
        assert!(shown.iter().any(|t| t == NOTE_BINARY), "{shown:?}");
        assert!(shown.iter().any(|t| t == NOTE_READ_NO_EXIT), "{shown:?}");
        assert!(shown.iter().any(|t| t.contains("00 01")), "{shown:?}");
    }

    #[test]
    fn secret_output_hidden_until_show_secret_text() {
        const TOKEN: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"; // secret-scan:allow
        let r = full_report();
        let mut form = LauncherForm::new(&provider(), LaunchAction::ReadProviderFile);
        // The core sends the hidden form (redacted text, or a hex dump with
        // the secret's bytes masked); the app shows it until Show secret text.
        ran(
            &mut form,
            &format!("<string name=\"t\">{TOKEN}</string>"),
            None,
            false,
            Some("<string name=\"t\">[redacted]</string>"),
        );
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]).join("\n");
        assert!(!shown.contains(TOKEN), "{shown}");
        assert!(shown.contains(SHOW_SECRET), "{shown}");
        assert!(shown.contains(OUTPUT_HIDDEN), "{shown}");
        form.reveal = true;
        let shown = draw(&mut form, &r, Some("d"), &mut vec![]).join("\n");
        assert!(shown.contains(TOKEN), "{shown}");
        // A binary read's masked dump is what shows while hidden.
        let mut bin = LauncherForm::new(&provider(), LaunchAction::ReadProviderFile);
        ran(
            &mut bin,
            "00000000  67 68 70 5f  |ghp_|",
            None,
            true,
            Some("00000000  ** ** ** **  |****|"),
        );
        let shown = draw(&mut bin, &r, Some("d"), &mut vec![]).join("\n");
        assert!(
            shown.contains("** ** ** **") && !shown.contains("67 68 70 5f"),
            "{shown}"
        );
        // Nothing hidden: no switch.
        let mut plain = LauncherForm::new(&provider(), LaunchAction::ReadProviderFile);
        ran(&mut plain, "plain", None, false, None);
        let shown = draw(&mut plain, &r, Some("d"), &mut vec![]).join("\n");
        assert!(!shown.contains(SHOW_SECRET), "{shown}");
        // The form's Debug never shows output or bindings.
        let mut f = insert_form();
        f.bindings[0].value = TOKEN.into();
        assert!(!format!("{f:?} {form:?}").contains("ghp_"));
    }

    #[test]
    fn delete_without_where_says_every_row() {
        let r = full_report();
        let mut form = LauncherForm::new(&provider(), LaunchAction::DeleteProvider);
        form.path = "note".into();
        let mut out = vec![];
        assert!(!form.run(&r, Some("d"), &mut out));
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(shown.iter().any(|t| t == NOTE_DELETE_ALL), "{shown:?}");
        form.selection = "_id=1".into();
        form.run(&r, Some("d"), &mut out);
        let shown = draw(&mut form, &r, Some("d"), &mut out);
        assert!(form.consent(&r).is_some());
        assert!(!shown.iter().any(|t| t == NOTE_DELETE_ALL), "{shown:?}");
        assert!(out.is_empty());
    }
}
