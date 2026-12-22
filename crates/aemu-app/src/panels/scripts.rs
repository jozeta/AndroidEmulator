//! The Frida tab's Scripts section (M6 decisions 1 to 4): the user's saved
//! scripts, a plain monospace editor with an explicit Save, and Run.
//!
//! - **Run saves first, then asks.** Run sends the editor's text to the
//!   store (Save, or Create for a new script) with this pane's own request
//!   number and waits for the store's answer to that number with the
//!   SHA-256 of exactly that text. Only then the consent dialog opens: it names the script and the app, says
//!   that it runs as root, and shows that hash. "Run as root" sends
//!   `FridaCommand::RunScript` with the hash, which the core checks against
//!   the saved file; Cancel sends nothing. Every run asks again: nothing
//!   remembers a consent.
//! - **The text stays here.** A script's text is never in the window's
//!   saved view settings (only the selected script's name), never logged,
//!   and `Debug` shows lengths only.
//! - **Rename** asks the store under this pane's own request number and
//!   follows the new name (the editor's title and the window's saved
//!   choice) only on the store's answer; the name is checked as the store
//!   checks it while typing, and a refusal shows the store's reason in the
//!   dialog. Unsaved changes are asked about first.
//! - A hook template from the workbench ("Hook this") opens as a new,
//!   unsaved script ([`ScriptsPane::open_template`]); a native hook for a
//!   library of another ABI than the device's says so in a note.
//! - **From a template** (collapsed, M7 D5.1) makes a "Call a static
//!   method", "Call on a live instance" or "Try every value" script from a
//!   method key and typed values; it opens as a new, unsaved script. A
//!   "Try every value" script's fact line ("Calls `<Class.method>` up to N
//!   times, about R a second.", D5.3) shows only while the editor's text
//!   still hashes to what the template produced.

use super::traces::plain;
use crate::pickers::Pick;
use crate::widgets::{self, muted, primary_button};
use aemu_core::{
    BypassPart, Command, EMPTY_TEMPLATE, Event, FridaCommand, MAX_CALL_INSTANCES, MAX_SCRIPT_BYTES,
    ScriptCommand, ScriptInfo, StopWhen, TemplateFacts, TryValues, call_instance_template,
    call_static_template, parse_overload, sha256_hex, try_every_template,
};
use egui::{Id, Label, Modal, RichText, ScrollArea, TextEdit, Ui};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

pub const SAVE_LABEL: &str = "Save";
pub const RUN_LABEL: &str = "Run";
pub const NEW_LABEL: &str = "New script";
pub const IMPORT_LABEL: &str = "Open a script file…";
pub const DELETE_LABEL: &str = "Delete…";
pub const RENAME_LABEL: &str = "Rename…";
/// The rename dialog's button.
pub const RENAME_CONFIRM: &str = "Rename";
pub const RENAMING: &str = "Renaming…";
/// Why a new name can't be used (the store's own rule and words).
pub const BAD_NAME: &str =
    "A script name is 1 to 48 lowercase letters, digits and hyphens, not only hyphens.";
pub const NAME_TAKEN: &str = "A script with that name exists already.";
pub const SAME_NAME: &str = "That is the script's name now.";
pub const REVEAL_LABEL: &str = "Show file";
/// The consent dialog's run button.
pub const RUN_AS_ROOT: &str = "Run as root";
pub const CANCEL_LABEL: &str = "Cancel";
/// The Run options' header (collapsed at first).
pub const RUN_OPTIONS: &str = "Run options";
pub const SPAWN_LABEL: &str = "Start the app";
pub const ATTACH_LABEL: &str = "Attach to it";
/// The editor's help line (decision 3).
pub const HELP_LINE: &str = "Runs as root inside the app as a strict global script, with Java \
     ready (wrap Java work in Java.perform). console.log and send lines show in the run's \
     Output, at most 200 a second. Java.registerClass isn't supported.";
pub const NO_SCRIPT: &str = "Open or write a script first";
pub const EMPTY_SCRIPT: &str = "The script is empty";
pub const TOO_LARGE: &str = "A script is at most 256 KiB.";
pub const SAVING: &str = "Saving…";
/// The name hint of a new script (the store makes it unique).
const NEW_HINT: &str = "script";
/// Most characters of a script name, a package or an ABI shown.
const NAME_CHARS: usize = 64;
const PACKAGE_CHARS: usize = 160;
/// The editor's height, where there is room.
const EDITOR_HEIGHT: f32 = 280.0;

/// The script in the editor. `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct OpenScript {
    /// Its name in the store (`None`: new, not saved yet).
    pub name: Option<String>,
    /// The name a new script is saved under (the store makes it unique).
    pub hint: String,
    pub text: String,
    /// Changed since it was opened or last saved.
    pub dirty: bool,
    /// The ABI of the library a native hook template is for.
    pub abi: Option<String>,
}

impl fmt::Debug for OpenScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenScript")
            .field("name", &self.name)
            .field("hint_len", &self.hint.len())
            .field("text_len", &self.text.len())
            .field("dirty", &self.dirty)
            .field("abi_len", &self.abi.as_ref().map(String::len))
            .finish()
    }
}

impl OpenScript {
    /// The title the editor shows.
    fn title(&self) -> String {
        match &self.name {
            Some(n) => plain(n, NAME_CHARS),
            None => format!("New script: {} (not saved)", plain(&self.hint, NAME_CHARS)),
        }
    }
}

/// What the consent dialog asks about: the saved script (by name and the
/// SHA-256 of its saved text) in `package`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    pub script: String,
    pub package: String,
    pub sha256: String,
    pub spawn: bool,
    pub also: Vec<BypassPart>,
}

/// A save on its way to the store: its request number, the SHA-256 of the
/// text sent, and the app to run it in once it is saved (Run).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Saving {
    request: u64,
    sha256: String,
    run_in: Option<String>,
}

/// A new request number for the script store, unique in this run across
/// every window (each window hears every answer and takes only its own).
fn next_request() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What opens once the user agreed to drop the editor's changes.
#[derive(Clone, PartialEq, Eq)]
enum Next {
    Load(String),
    New,
    Template(OpenScript),
    /// The rename dialog for this saved script.
    Rename(String),
}

impl fmt::Debug for Next {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Next::Load(n) => f.debug_tuple("Load").field(n).finish(),
            Next::New => f.write_str("New"),
            Next::Template(s) => f.debug_tuple("Template").field(s).finish(),
            Next::Rename(n) => f.debug_tuple("Rename").field(n).finish(),
        }
    }
}

/// The rename dialog: the script's name and the new one being typed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RenameDialog {
    from: String,
    text: String,
    /// Why the store refused the last try (our words), until the next.
    failed: Option<String>,
    /// The field takes the keyboard at its next draw (when it opens).
    focus: bool,
}

/// What the tab knows when the section draws.
#[derive(Debug, Clone, Copy)]
pub struct RunContext<'a> {
    /// The device window's id (the device).
    pub device: &'a str,
    /// The app chosen in the Apps section.
    pub package: Option<&'a str>,
    /// Why no script can run on this device or in this app now.
    pub run: Result<(), &'static str>,
    /// The device's ABI as Android names it, once known.
    pub device_abi: Option<&'static str>,
    /// The chosen app's transparent redirect is on (M7 F21).
    pub redirect_on: bool,
}

/// The Flutter proxy note under Run options (D15.4), while the Flutter part
/// is ticked and the app's redirect is off.
pub fn run_options_note(also: &[BypassPart], redirect_on: bool) -> Option<&'static str> {
    super::frida::flutter_proxy_note(also, redirect_on)
}

/// The Scripts section's state for one device window.
#[derive(Debug)]
pub struct ScriptsPane {
    /// The saved scripts (the store's last list).
    pub list: Vec<ScriptInfo>,
    pub open: Option<OpenScript>,
    /// Run by starting the app (true) or by attaching to it.
    pub spawn: bool,
    /// Bypass parts packed in before the script ("Run options").
    pub also: Vec<BypassPart>,
    /// The consent dialog, while open.
    pub consent: Option<Consent>,
    /// The list was asked for.
    listed: bool,
    /// The script asked for with Load, until its text comes.
    loading: Option<String>,
    /// The script to open once the list shows it (restored from the
    /// window's settings).
    restore: Option<String>,
    saving: Option<Saving>,
    /// The request number of an "Open a script file…", until its answer.
    importing: Option<u64>,
    /// Why the last save or import was refused (our words), until the next.
    failed: Option<String>,
    /// The discard question, while open.
    discard: Option<Next>,
    /// The delete question (the script's name), while open.
    delete: Option<String>,
    /// The rename dialog, while open.
    rename: Option<RenameDialog>,
    /// A rename on its way to the store: its request number and the old
    /// name (followed on the answer, even after the dialog closed).
    renaming: Option<(u64, String)>,
    /// Store commands to send in the next pass (a Load chosen outside one).
    outbox: Vec<ScriptCommand>,
    /// The SHA-256 of the text a "Try every value" template produced, and
    /// its facts: the fact line shows while the editor's text hashes to it.
    template_facts: Option<(String, TemplateFacts)>,
    /// The "From a template" form.
    pub form: TemplateForm,
    /// The Flutter note's button asked for the app's redirect consent.
    ask_redirect: bool,
}

impl Default for ScriptsPane {
    fn default() -> Self {
        ScriptsPane {
            list: Vec::new(),
            open: None,
            spawn: true,
            also: Vec::new(),
            consent: None,
            ask_redirect: false,
            listed: false,
            loading: None,
            restore: None,
            saving: None,
            importing: None,
            failed: None,
            discard: None,
            delete: None,
            rename: None,
            renaming: None,
            outbox: Vec::new(),
            template_facts: None,
            form: TemplateForm::default(),
        }
    }
}

/// The consent's question (decision 4): the script and the app, and that
/// it runs as root. Both names made plain.
pub fn consent_text(script: &str, package: &str) -> String {
    format!(
        "Run “{}” in {} as root? The script runs inside the app with root rights: it can read \
         and change everything the app holds, and what it prints shows in the run's Output.",
        plain(script, NAME_CHARS),
        plain(package, PACKAGE_CHARS)
    )
}

/// A store refusal as one line: our title and next step, made plain.
fn refusal_text(e: &aemu_core::UserError) -> String {
    plain(&format!("{}: {}", e.title, e.next_step), 400)
}

/// `text` as a small warning line.
fn warn(ui: &mut Ui, text: &str) {
    let p = crate::theme::palette_of(ui);
    ui.add(Label::new(RichText::new(text).color(p.warn_text).small()).wrap());
}

/// The note a native hook gets when its library's ABI isn't the device's
/// (or asks to check it, when the device's isn't known); `None` when they agree or the hook
/// isn't native.
pub fn abi_note(abi: Option<&str>, device_abi: Option<&str>) -> Option<String> {
    let abi = abi.filter(|a| !a.trim().is_empty())?;
    let shown = plain(abi, 32);
    match device_abi {
        Some(d) if d == abi => None,
        Some(d) => Some(format!(
            "This hook is for a {shown} library; the device runs {d}. The app loads its {d} \
             library, so this hook won't find the symbol unless you change it."
        )),
        None => Some(format!(
            "This hook is for a {shown} library. Check that the device runs {shown}: the app \
             loads the library for the device's ABI."
        )),
    }
}

/// The "From a template" section's header (collapsed at first).
pub const FROM_TEMPLATE: &str = "From a template";
pub const MAKE_SCRIPT: &str = "Make script";
/// Most characters of the method key field.
const KEY_CHARS: usize = 4_096;
/// Most characters of the target shown in the fact line.
const TARGET_CHARS: usize = 200;

/// D5.3's fact line for a "Try every value" script, its target made plain.
pub fn fact_line(f: &TemplateFacts) -> String {
    format!(
        "Calls `{}` up to {} times, about {} a second.",
        plain(&f.target, TARGET_CHARS),
        f.calls,
        f.per_second
    )
}

/// Which template the form makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormKind {
    #[default]
    CallStatic,
    CallInstance,
    TryEvery,
}

impl FormKind {
    const ALL: [FormKind; 3] = [
        FormKind::CallStatic,
        FormKind::CallInstance,
        FormKind::TryEvery,
    ];

    fn label(self) -> &'static str {
        match self {
            FormKind::CallStatic => "Call a static method",
            FormKind::CallInstance => "Call on a live instance",
            FormKind::TryEvery => "Try every value",
        }
    }
}

/// Where "Try every value" takes its values from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormValues {
    #[default]
    Range,
    List,
}

/// The "From a template" form: a method key and the values typed for the
/// chosen template. Its text stays in memory; `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct TemplateForm {
    pub key: String,
    pub kind: FormKind,
    /// The arguments, a JSON array (the call templates).
    pub args: String,
    pub first_n: u32,
    /// "Try every value": call on the class (static) or an instance.
    pub is_static: bool,
    pub values: FormValues,
    pub from: String,
    pub to: String,
    pub step: String,
    /// One value per line.
    pub list: String,
    /// Stop at this JSON return value (else at the first call that
    /// doesn't throw).
    pub stop_returns: bool,
    pub stop_value: String,
    /// Why the last Make script was refused, until the next.
    pub error: Option<String>,
}

impl Default for TemplateForm {
    fn default() -> Self {
        TemplateForm {
            key: String::new(),
            kind: FormKind::default(),
            args: String::from("[]"),
            first_n: 1,
            is_static: false,
            values: FormValues::default(),
            from: String::from("0"),
            to: String::from("9999"),
            step: String::from("1"),
            list: String::new(),
            stop_returns: true,
            stop_value: String::from("true"),
            error: None,
        }
    }
}

impl fmt::Debug for TemplateForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TemplateForm")
            .field("key_len", &self.key.len())
            .field("kind", &self.kind)
            .field("args_len", &self.args.len())
            .field("values", &self.values)
            .field("list_len", &self.list.len())
            .field("stop_len", &self.stop_value.len())
            .field("error", &self.error.is_some())
            .finish()
    }
}

/// A script the form made: its name hint, text and (Try every value) its
/// facts.
#[derive(Clone, PartialEq, Eq)]
pub struct MadeScript {
    pub hint: &'static str,
    pub text: String,
    pub facts: Option<TemplateFacts>,
}

impl fmt::Debug for MadeScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MadeScript")
            .field("hint", &self.hint)
            .field("text_len", &self.text.len())
            .field("facts", &self.facts)
            .finish()
    }
}

impl TemplateForm {
    /// The script the form describes, or why not (our words, plain).
    pub fn build(&self) -> Result<MadeScript, String> {
        let words = |e: aemu_core::TemplateError| e.to_string();
        let mut o = parse_overload(self.key.trim()).map_err(words)?;
        match self.kind {
            FormKind::CallStatic => Ok(MadeScript {
                hint: "call-method",
                text: call_static_template(&o, &self.args).map_err(words)?,
                facts: None,
            }),
            FormKind::CallInstance => Ok(MadeScript {
                hint: "call-method",
                text: call_instance_template(&o, &self.args, self.first_n).map_err(words)?,
                facts: None,
            }),
            FormKind::TryEvery => {
                o.is_static = self.is_static;
                let values = match self.values {
                    FormValues::Range => {
                        let number = |t: &str| t.trim().parse::<i64>();
                        match (number(&self.from), number(&self.to), number(&self.step)) {
                            (Ok(from), Ok(to), Ok(step)) => TryValues::Range { from, to, step },
                            _ => return Err("From, To and Step are whole numbers".to_owned()),
                        }
                    }
                    FormValues::List => TryValues::List(
                        self.list
                            .lines()
                            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_owned())
                            .collect(),
                    ),
                };
                let stop = if self.stop_returns {
                    StopWhen::Returns(self.stop_value.trim().to_owned())
                } else {
                    StopWhen::NoThrow
                };
                let (text, facts) = try_every_template(&o, &values, &stop).map_err(words)?;
                Ok(MadeScript {
                    hint: "try-values",
                    text,
                    facts: Some(facts),
                })
            }
        }
    }

    /// The form's fields.
    fn ui(&mut self, ui: &mut Ui, device: &str) -> bool {
        let mut make = false;
        ui.horizontal_wrapped(|ui| {
            for kind in FormKind::ALL {
                ui.radio_value(&mut self.kind, kind, kind.label());
            }
        });
        muted(
            ui,
            "Method key as the workbench shows it, such as Lcom/ex/Pin;->check(I)Z. \
             \"Call this…\" in the workbench fills one in for you.",
        );
        ui.add(
            TextEdit::singleline(&mut self.key)
                .id_salt(("frida-template-key", device))
                .char_limit(KEY_CHARS)
                .hint_text("Lcom/ex/Pin;->check(I)Z")
                .desired_width(f32::INFINITY),
        );
        match self.kind {
            FormKind::CallStatic | FormKind::CallInstance => {
                muted(
                    ui,
                    "Arguments: a JSON array, one value per parameter, such as [1, \"text\", true].",
                );
                ui.add(
                    TextEdit::singleline(&mut self.args)
                        .id_salt(("frida-template-args", device))
                        .char_limit(MAX_SCRIPT_BYTES)
                        .desired_width(f32::INFINITY),
                );
                if self.kind == FormKind::CallInstance {
                    ui.horizontal(|ui| {
                        ui.label("Instances");
                        ui.add(
                            egui::DragValue::new(&mut self.first_n).range(1..=MAX_CALL_INSTANCES),
                        );
                    });
                }
            }
            FormKind::TryEvery => {
                ui.checkbox(&mut self.is_static, "The method is static");
                ui.horizontal_wrapped(|ui| {
                    ui.radio_value(&mut self.values, FormValues::Range, "A range");
                    ui.radio_value(&mut self.values, FormValues::List, "A list");
                });
                match self.values {
                    FormValues::Range => {
                        ui.horizontal_wrapped(|ui| {
                            for (label, text, salt) in [
                                ("From", &mut self.from, "frida-template-from"),
                                ("To", &mut self.to, "frida-template-to"),
                                ("Step", &mut self.step, "frida-template-step"),
                            ] {
                                ui.label(label);
                                ui.add(
                                    TextEdit::singleline(text)
                                        .id_salt((salt, device))
                                        .char_limit(24)
                                        .desired_width(90.0),
                                );
                            }
                        });
                        muted(ui, "At most 1000000 values.");
                    }
                    FormValues::List => {
                        ui.add(
                            TextEdit::multiline(&mut self.list)
                                .id_salt(("frida-template-list", device))
                                .char_limit(MAX_SCRIPT_BYTES)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                        muted(
                            ui,
                            "One value per line: at most 10000 lines of 1 KiB, and the script \
                             within 256 KiB.",
                        );
                    }
                }
                ui.horizontal_wrapped(|ui| {
                    ui.radio_value(&mut self.stop_returns, true, "Stop when it returns");
                    ui.add_enabled(
                        self.stop_returns,
                        TextEdit::singleline(&mut self.stop_value)
                            .id_salt(("frida-template-stop", device))
                            .char_limit(aemu_core::MAX_TEMPLATE_INPUT)
                            .desired_width(120.0),
                    );
                });
                ui.radio_value(
                    &mut self.stop_returns,
                    false,
                    "Stop at the first call that doesn't throw",
                );
            }
        }
        if ui.button(MAKE_SCRIPT).clicked() {
            make = true;
        }
        if let Some(why) = &self.error {
            warn(ui, why);
        }
        make
    }
}

impl ScriptsPane {
    /// A "Try every value" script as a new unsaved script, with its facts
    /// for the fact line (shown while the text still hashes to `text`).
    pub fn open_try_template(&mut self, name_hint: String, text: String, facts: TemplateFacts) {
        self.template_facts = Some((sha256_hex(text.as_bytes()), facts));
        self.open_template(name_hint, text, None);
    }

    /// The fact line, while the editor's text is still the template's.
    pub fn fact_line_now(&self) -> Option<String> {
        let (sha, facts) = self.template_facts.as_ref()?;
        let open = self.open.as_ref()?;
        (sha256_hex(open.text.as_bytes()) == *sha).then(|| fact_line(facts))
    }

    /// The fact line for the saved text a consent is about.
    fn fact_line_for(&self, sha256: &str) -> Option<String> {
        let (sha, facts) = self.template_facts.as_ref()?;
        (sha == sha256).then(|| fact_line(facts))
    }

    /// Make script: the form's script opens as a new unsaved one, or the
    /// form says why not.
    pub fn make_from_form(&mut self) {
        match self.form.build() {
            Ok(made) => {
                self.form.error = None;
                match made.facts {
                    Some(facts) => self.open_try_template(made.hint.to_owned(), made.text, facts),
                    None => self.open_template(made.hint.to_owned(), made.text, None),
                }
            }
            Err(why) => self.form.error = Some(plain(&why, 400)),
        }
    }

    /// The selected script's name, for the window's settings (never the
    /// text).
    pub fn selected_name(&self) -> Option<String> {
        self.open
            .as_ref()
            .and_then(|o| o.name.clone())
            .or_else(|| self.loading.clone())
            .or_else(|| self.restore.clone())
    }

    /// The window's saved choice: opened once the list shows it.
    pub fn restore(&mut self, name: Option<&str>) {
        self.restore = name.map(str::to_owned);
    }

    /// A hook template from the workbench, as a new unsaved script (the
    /// device window shows the Frida tab). Unsaved changes in the editor
    /// are asked about first.
    pub fn open_template(&mut self, name_hint: String, text: String, abi: Option<String>) {
        let hint = if aemu_core::valid_store_name(&name_hint) {
            name_hint
        } else {
            NEW_HINT.to_owned()
        };
        self.go(Next::Template(OpenScript {
            name: None,
            hint,
            text,
            dirty: true,
            abi,
        }));
    }

    /// Whether the editor holds changes not saved yet.
    pub fn is_dirty(&self) -> bool {
        self.open.as_ref().is_some_and(|o| o.dirty)
    }

    /// Opens `next`, or asks first when the editor has unsaved changes.
    fn go(&mut self, next: Next) {
        if self.is_dirty() {
            self.discard = Some(next);
        } else {
            self.apply(next);
        }
    }

    fn apply(&mut self, next: Next) {
        if let Next::Rename(name) = next {
            // Changes were discarded: the saved text opens again.
            if self.is_dirty() {
                self.open = None;
                self.outbox.push(ScriptCommand::Load(name.clone()));
                self.loading = Some(name.clone());
            }
            self.rename = Some(RenameDialog {
                text: name.clone(),
                from: name,
                failed: None,
                focus: true,
            });
            return;
        }
        self.saving = None;
        self.failed = None;
        self.consent = None;
        match next {
            Next::Load(name) => {
                self.open = None;
                self.outbox.push(ScriptCommand::Load(name.clone()));
                self.loading = Some(name);
            }
            Next::New => {
                self.loading = None;
                self.open = Some(OpenScript {
                    name: None,
                    hint: NEW_HINT.to_owned(),
                    text: EMPTY_TEMPLATE.to_owned(),
                    dirty: true,
                    abi: None,
                });
            }
            Next::Template(script) => {
                self.loading = None;
                self.open = Some(script);
            }
            Next::Rename(_) => {}
        }
    }

    /// Why `new` can't be the new name of `from`, if it can't (the store
    /// checks again).
    fn rename_problem(&self, from: &str, new: &str) -> Option<&'static str> {
        if !aemu_core::valid_store_name(new) {
            Some(BAD_NAME)
        } else if new == from {
            Some(SAME_NAME)
        } else if self.list.iter().any(|s| s.name == new) {
            Some(NAME_TAKEN)
        } else if self.renaming.is_some() {
            Some(RENAMING)
        } else {
            None
        }
    }

    /// The store renamed `from` to `to`: the editor, a pending open, the
    /// window's saved choice and an open question follow.
    fn follow_rename(&mut self, from: &str, to: &str) {
        if let Some(open) = &mut self.open
            && open.name.as_deref() == Some(from)
        {
            open.name = Some(to.to_owned());
            open.hint = to.to_owned();
        }
        for name in [&mut self.loading, &mut self.restore, &mut self.delete] {
            if name.as_deref() == Some(from) {
                *name = Some(to.to_owned());
            }
        }
        if let Some(c) = &mut self.consent
            && c.script == from
        {
            c.script = to.to_owned();
        }
    }

    /// The store's answers (every window hears them; each takes its own).
    pub fn on_event(&mut self, event: &Event) {
        match event {
            Event::Scripts(list) => {
                self.list = list.clone();
                self.after_list();
            }
            Event::ScriptText { name, text, sha256 } => {
                if self.loading.as_deref() == Some(name.as_str()) {
                    self.loading = None;
                    self.open = Some(OpenScript {
                        name: Some(name.clone()),
                        hint: name.clone(),
                        text: text.0.clone(),
                        dirty: sha256_hex(text.as_bytes()) != *sha256,
                        abi: None,
                    });
                }
            }
            Event::ScriptDone { request, result } => self.on_done(*request, result),
            // Every window follows a rename (fix round 1, m-1); the asking
            // one's dialog closes, its request still waits for its answer.
            Event::ScriptRenamed { from, to } => {
                self.follow_rename(from, to);
                if self.rename.as_ref().is_some_and(|d| d.from == *from)
                    && self.renaming.as_ref().is_some_and(|(_, f)| f == from)
                {
                    self.rename = None;
                }
            }
            _ => {}
        }
    }

    /// The new list: a restored choice opens.
    fn after_list(&mut self) {
        // A restored name gone from the store opens nothing.
        if let Some(name) = self.restore.take()
            && self.open.is_none()
            && self.loading.is_none()
            && self.list.iter().any(|s| s.name == name)
        {
            self.outbox.push(ScriptCommand::Load(name.clone()));
            self.loading = Some(name);
        }
    }

    /// The store's answer to request `request`, if it is this pane's: a
    /// save is done (a Run then asks for consent, but only for the hash of
    /// the text sent), an import opens the new script, and a refusal ends
    /// the wait and says why.
    fn on_done(&mut self, request: u64, result: &Result<ScriptInfo, aemu_core::UserError>) {
        if let Some((_, from)) = self.renaming.take_if(|(r, _)| *r == request) {
            // Always the end of the wait (m-2): a rename that worked but
            // couldn't be read back answers with its reason too.
            match result {
                Ok(info) => {
                    self.follow_rename(&from, &info.name);
                    self.rename = None;
                }
                Err(e) => match &mut self.rename {
                    Some(d) if d.from == from => d.failed = Some(refusal_text(e)),
                    _ => self.failed = Some(refusal_text(e)),
                },
            }
            return;
        }
        if self.importing == Some(request) {
            self.importing = None;
            match result {
                Ok(info) => {
                    self.failed = None;
                    self.go(Next::Load(info.name.clone()));
                }
                Err(e) => self.failed = Some(refusal_text(e)),
            }
            return;
        }
        let Some(saving) = self.saving.take_if(|s| s.request == request) else {
            return;
        };
        let saved = match result {
            Ok(info) => info,
            Err(e) => {
                self.failed = Some(refusal_text(e));
                return;
            }
        };
        self.failed = None;
        let Some(open) = &mut self.open else {
            return;
        };
        if saved.sha256 != saving.sha256 {
            return;
        }
        open.name = Some(saved.name.clone());
        // Edited while the save was on its way: still unsaved.
        open.dirty = sha256_hex(open.text.as_bytes()) != saving.sha256;
        if let Some(package) = saving.run_in {
            self.consent = Some(Consent {
                script: saved.name.clone(),
                package,
                sha256: saved.sha256.clone(),
                spawn: self.spawn,
                also: self.also.clone(),
            });
        }
    }

    /// Why the editor's script can't be saved, if it can't.
    fn save_availability(&self) -> Result<(), &'static str> {
        if self.saving.is_some() {
            // One save at a time: a second would make a second new script.
            return Err(SAVING);
        }
        match &self.open {
            None => Err(NO_SCRIPT),
            Some(o) if o.text.len() > MAX_SCRIPT_BYTES => Err(TOO_LARGE),
            Some(o) if o.text.trim().is_empty() => Err(EMPTY_SCRIPT),
            Some(_) => Ok(()),
        }
    }

    /// Why Run can't be used now, if it can't.
    fn run_availability(&self, cx: &RunContext) -> Result<(), &'static str> {
        cx.run?;
        self.save_availability()
    }

    /// Sends the editor's text to the store; with `run_in`, the consent
    /// for that app follows once it is saved.
    fn save(&mut self, run_in: Option<String>, out: &mut Vec<Command>) {
        if self.saving.is_some() {
            return;
        }
        let Some(open) = &self.open else {
            return;
        };
        let sha256 = sha256_hex(open.text.as_bytes());
        let cmd = match &open.name {
            Some(name) => ScriptCommand::Save {
                name: name.clone(),
                text: open.text.clone(),
            },
            None => ScriptCommand::Create {
                hint: open.hint.clone(),
                text: open.text.clone(),
            },
        };
        let request = next_request();
        out.push(Command::ScriptsRequest { request, cmd });
        self.failed = None;
        self.saving = Some(Saving {
            request,
            sha256,
            run_in,
        });
    }

    /// The section: the list and its actions, the editor, Save and Run.
    pub fn ui(
        &mut self,
        ui: &mut Ui,
        cx: &RunContext,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        if !self.listed {
            self.listed = true;
            out.push(Command::Scripts(ScriptCommand::List));
        }
        out.extend(self.outbox.drain(..).map(Command::Scripts));
        self.list_row(ui, cx, pick, out);
        let make = egui::CollapsingHeader::new(FROM_TEMPLATE)
            .id_salt(("frida-from-template", cx.device))
            .default_open(false)
            .show(ui, |ui| self.form.ui(ui, cx.device))
            .body_returned
            .unwrap_or(false);
        if make {
            self.make_from_form();
        }
        let fact = self.fact_line_now();
        if self.loading.is_some() {
            muted(ui, "Opening the script…");
        }
        let Some(open) = &mut self.open else {
            if self.loading.is_none() {
                muted(
                    ui,
                    "No script open. Choose one, start a new one, or use \"Hook this\" in the \
                     workbench.",
                );
            }
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(open.title()).strong());
            if open.dirty && open.name.is_some() {
                muted(ui, "Edited");
            }
        });
        if let Some(note) = abi_note(open.abi.as_deref(), cx.device_abi) {
            warn(ui, &note);
        }
        if let Some(line) = fact {
            ui.label(line);
        }
        muted(ui, HELP_LINE);
        let mut edited = false;
        ScrollArea::vertical()
            .id_salt(("frida-script-editor", cx.device))
            .max_height(EDITOR_HEIGHT)
            .show(ui, |ui| {
                let r = ui.add(
                    TextEdit::multiline(&mut open.text)
                        .id(editor_id(cx.device))
                        .code_editor()
                        .char_limit(MAX_SCRIPT_BYTES)
                        .desired_rows(12)
                        .desired_width(f32::INFINITY),
                );
                edited = r.changed();
            });
        if edited {
            open.dirty = true;
            // A Run waiting for its save asks about the saved text only.
            if let Some(s) = &mut self.saving {
                s.run_in = None;
            }
        }
        self.run_row(ui, cx, out);
    }

    /// The script choice, New, Open a script file…, Show file, Delete….
    fn list_row(
        &mut self,
        ui: &mut Ui,
        cx: &RunContext,
        pick: &mut Option<Pick>,
        out: &mut Vec<Command>,
    ) {
        let current = self.open.as_ref().and_then(|o| o.name.clone());
        let mut chosen = None;
        ui.horizontal_wrapped(|ui| {
            let selected = current
                .as_deref()
                .map_or_else(|| "Choose a script".to_owned(), |n| plain(n, NAME_CHARS));
            egui::ComboBox::from_id_salt(("frida-scripts", cx.device))
                .selected_text(selected)
                .width(ui.available_width().min(240.0))
                .show_ui(ui, |ui| {
                    if self.list.is_empty() {
                        muted(ui, "No saved scripts yet");
                    }
                    for s in &self.list {
                        let on = current.as_deref() == Some(s.name.as_str());
                        let text = format!(
                            "{}  ({})",
                            plain(&s.name, NAME_CHARS),
                            crate::model::format_bytes(s.bytes)
                        );
                        if ui.selectable_label(on, text).clicked() && !on {
                            chosen = Some(s.name.clone());
                        }
                    }
                });
            if ui.button(NEW_LABEL).clicked() {
                self.go(Next::New);
            }
            if ui.button(IMPORT_LABEL).clicked() {
                let request = next_request();
                self.importing = Some(request);
                *pick = Some(Pick::OpenScriptFile { request });
            }
            let named: Result<(), &'static str> = if current.is_some() {
                Ok(())
            } else {
                Err("Save the script first")
            };
            if widgets::action_button(ui, REVEAL_LABEL, named)
                && let Some(n) = &current
            {
                out.push(Command::Scripts(ScriptCommand::Reveal(n.clone())));
            }
            let renamable = named.and(match (&self.saving, &self.renaming) {
                (Some(_), _) => Err(SAVING),
                (_, Some(_)) => Err(RENAMING),
                _ => Ok(()),
            });
            if widgets::action_button(ui, RENAME_LABEL, renamable)
                && let Some(n) = &current
            {
                self.go(Next::Rename(n.clone()));
            }
            if widgets::action_button(ui, DELETE_LABEL, named) {
                self.delete = current.clone();
            }
        });
        if current.is_none() && self.open.is_some() {
            muted(ui, "Show file, Rename and Delete need a saved script.");
        } else if current.is_some() && self.saving.is_some() {
            muted(ui, "Rename waits for the save.");
        }
        if let Some(name) = chosen {
            self.go(Next::Load(name));
        }
        if self.open.is_none()
            && let Some(why) = &self.failed
        {
            warn(ui, why);
        }
    }

    /// Save and Run with their reasons, Spawn or Attach, and the collapsed
    /// Run options.
    fn run_row(&mut self, ui: &mut Ui, cx: &RunContext, out: &mut Vec<Command>) {
        let save = self.save_availability();
        let run = self.run_availability(cx);
        ui.horizontal_wrapped(|ui| {
            if widgets::action_button(ui, SAVE_LABEL, save) {
                self.save(None, out);
            }
            if widgets::action_button(ui, RUN_LABEL, run)
                && let Some(package) = cx.package
            {
                self.save(Some(package.to_owned()), out);
            }
            ui.radio_value(&mut self.spawn, true, SPAWN_LABEL);
            ui.radio_value(&mut self.spawn, false, ATTACH_LABEL);
        });
        if let Some(why) = &self.failed {
            warn(ui, why);
        }
        // Each reason once, as text.
        let mut reasons: Vec<&str> = Vec::new();
        for why in [save.err(), run.err()].into_iter().flatten() {
            if !reasons.contains(&why) {
                reasons.push(why);
            }
        }
        for why in reasons {
            muted(ui, why);
        }
        muted(
            ui,
            if self.spawn {
                "Start the app: force-stops it, then runs the script from its start."
            } else {
                "Attach to it: runs the script in the app as it runs now; open the app first."
            },
        );
        egui::CollapsingHeader::new(RUN_OPTIONS)
            .id_salt(("frida-run-options", cx.device))
            .default_open(false)
            .show(ui, |ui| {
                muted(ui, "Also apply these bypasses in the same run:");
                ui.horizontal_wrapped(|ui| {
                    for part in BypassPart::ALL {
                        let mut on = self.also.contains(&part);
                        if ui.checkbox(&mut on, part.label()).changed() {
                            self.also = BypassPart::ALL
                                .into_iter()
                                .filter(|p| {
                                    if *p == part {
                                        on
                                    } else {
                                        self.also.contains(p)
                                    }
                                })
                                .collect();
                        }
                    }
                });
            });
        // Outside the collapsed header: the note stays in sight while the
        // part is ticked.
        if let Some(note) = run_options_note(&self.also, cx.redirect_on) {
            super::menu::small_note(ui, note);
            if ui.button(super::frida::REDIRECT_BUTTON).clicked() {
                self.ask_redirect = true;
            }
        }
    }

    /// Whether the Flutter note's button asked for the app's redirect
    /// consent (once).
    pub fn take_redirect_ask(&mut self) -> bool {
        std::mem::take(&mut self.ask_redirect)
    }

    /// The consent, discard and delete questions.
    pub fn dialogs(&mut self, ui: &mut Ui, cx: &RunContext, out: &mut Vec<Command>) {
        self.consent_dialog(ui, cx, out);
        self.discard_dialog(ui, cx);
        self.delete_dialog(ui, cx, out);
        self.rename_dialog(ui, cx, out);
        out.extend(self.outbox.drain(..).map(Command::Scripts));
    }

    /// The new name, checked while typing; Rename asks the store, which
    /// answers this pane's request (the dialog stays until it does, and
    /// shows a refusal's reason).
    fn rename_dialog(&mut self, ui: &mut Ui, cx: &RunContext, out: &mut Vec<Command>) {
        let Some(mut d) = self.rename.take() else {
            return;
        };
        let mut problem = None;
        let mut close = false;
        let mut send = false;
        let response = Modal::new(Id::unique(("frida-rename", cx.device))).show(ui.ctx(), |ui| {
            ui.set_width(380.0);
            ui.heading("Rename the script");
            ui.add(Label::new(format!("Now “{}”.", plain(&d.from, NAME_CHARS))).wrap());
            ui.add_space(4.0);
            let field = ui.add(
                TextEdit::singleline(&mut d.text)
                    .id(Id::unique(("frida-rename-text", cx.device)))
                    .char_limit(NAME_CHARS)
                    .desired_width(f32::INFINITY),
            );
            if std::mem::take(&mut d.focus) {
                field.request_focus();
            }
            let entered = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            // Checked after the field ran: the name as typed in this frame
            // (fix round 1, m-6).
            problem = self.rename_problem(&d.from, &d.text);
            muted(ui, "Lowercase letters, digits and hyphens, at most 48.");
            if let Some(why) = problem {
                warn(ui, why);
            }
            if let Some(why) = &d.failed {
                warn(ui, why);
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let can = problem.map_or(Ok(()), Err);
                if widgets::action_button(ui, RENAME_CONFIRM, can) || (entered && can.is_ok()) {
                    send = true;
                }
                if primary_button(ui, true, CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
        });
        if send && problem.is_none() {
            let request = next_request();
            out.push(Command::ScriptsRequest {
                request,
                cmd: ScriptCommand::Rename {
                    from: d.from.clone(),
                    to: d.text.clone(),
                },
            });
            d.failed = None;
            self.renaming = Some((request, d.from.clone()));
        }
        if !(close || response.should_close()) {
            self.rename = Some(d);
        }
    }

    /// Decision 4: the script, the app, root, and the saved text's hash.
    /// "Run as root" sends the run; Cancel sends nothing. The dialog is
    /// dropped either way, so the next Run asks again.
    fn consent_dialog(&mut self, ui: &mut Ui, cx: &RunContext, out: &mut Vec<Command>) {
        let Some(c) = &self.consent else {
            return;
        };
        let fact = self.fact_line_for(&c.sha256);
        let mut close = false;
        let response = Modal::new(Id::unique(("frida-consent", cx.device))).show(ui.ctx(), |ui| {
            ui.set_width(460.0);
            ui.heading("Run the script as root?");
            ui.add_space(4.0);
            ui.add(Label::new(consent_text(&c.script, &c.package)).wrap());
            if let Some(line) = &fact {
                ui.add(Label::new(line.as_str()).wrap());
            }
            ui.add_space(4.0);
            muted(
                ui,
                if c.spawn {
                    "The app is force-stopped and started again with the script."
                } else {
                    "The script is put into the app as it runs now."
                },
            );
            if !c.also.is_empty() {
                let parts: Vec<&str> = c.also.iter().map(|p| p.label()).collect();
                muted(ui, format!("Also: {}", parts.join(", ")));
            }
            muted(ui, "SHA-256 of the saved script:");
            ui.add(Label::new(RichText::new(&c.sha256).monospace().small()).wrap());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                // The risky choice is not the accent button.
                if ui.button(RUN_AS_ROOT).clicked() {
                    out.push(Command::Frida(FridaCommand::RunScript {
                        device: cx.device.to_owned(),
                        package: c.package.clone(),
                        script: c.script.clone(),
                        sha256: c.sha256.clone(),
                        spawn: c.spawn,
                        also: c.also.clone(),
                    }));
                    close = true;
                }
                if primary_button(ui, true, CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
        });
        if close || response.should_close() {
            self.consent = None;
        }
    }

    fn discard_dialog(&mut self, ui: &mut Ui, cx: &RunContext) {
        let Some(next) = &self.discard else {
            return;
        };
        let title = self
            .open
            .as_ref()
            .map_or_else(String::new, OpenScript::title);
        let mut answer = None;
        let response = Modal::new(Id::unique(("frida-discard", cx.device))).show(ui.ctx(), |ui| {
            ui.set_width(420.0);
            ui.heading("Discard your changes?");
            ui.add(
                Label::new(format!(
                    "{title} has changes that aren't saved. They are lost if you go on."
                ))
                .wrap(),
            );
            if matches!(next, Next::Template(_)) {
                muted(
                    ui,
                    "Keep editing drops the hook template; use \"Hook this\" again later.",
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Discard changes").clicked() {
                    answer = Some(true);
                }
                if primary_button(ui, true, "Keep editing").clicked() {
                    answer = Some(false);
                }
            });
        });
        if response.should_close() && answer.is_none() {
            answer = Some(false);
        }
        match answer {
            Some(true) => {
                if let Some(next) = self.discard.take() {
                    self.apply(next);
                }
            }
            Some(false) => self.discard = None,
            None => {}
        }
    }

    fn delete_dialog(&mut self, ui: &mut Ui, cx: &RunContext, out: &mut Vec<Command>) {
        let Some(name) = self.delete.clone() else {
            return;
        };
        let mut close = false;
        let response = Modal::new(Id::unique(("frida-delete", cx.device))).show(ui.ctx(), |ui| {
            ui.set_width(380.0);
            ui.heading("Delete the script?");
            ui.add(
                Label::new(format!(
                    "“{}” is deleted from this computer. This can't be undone.",
                    plain(&name, NAME_CHARS)
                ))
                .wrap(),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Delete").clicked() {
                    out.push(Command::Scripts(ScriptCommand::Delete(name.clone())));
                    if self.open.as_ref().and_then(|o| o.name.as_deref()) == Some(name.as_str()) {
                        self.open = None;
                        self.saving = None;
                    }
                    close = true;
                }
                if primary_button(ui, true, CANCEL_LABEL).clicked() {
                    close = true;
                }
            });
        });
        if close || response.should_close() {
            self.delete = None;
        }
    }
}

/// The editor's widget id in device window `device`.
pub fn editor_id(device: &str) -> Id {
    Id::unique(("frida-script-text", device))
}

#[cfg(test)]
mod tests {
    use super::super::table::testing as input;
    use super::*;
    use aemu_core::{OffsetDateTime, ScriptSource};

    /// The pane in a window of its own, with the tab's context.
    struct Bench {
        ctx: egui::Context,
        pane: ScriptsPane,
        package: Option<String>,
        run: Result<(), &'static str>,
        device_abi: Option<&'static str>,
        redirect_on: bool,
        pick: Option<Pick>,
    }

    impl Bench {
        fn new() -> Bench {
            Bench {
                ctx: egui::Context::default(),
                pane: ScriptsPane::default(),
                package: Some("com.example.app".into()),
                run: Ok(()),
                device_abi: Some("arm64-v8a"),
                redirect_on: false,
                pick: None,
            }
        }

        fn pass(&mut self, events: Vec<egui::Event>) -> (Vec<Command>, Vec<(String, egui::Rect)>) {
            let mut out = vec![];
            let (pane, pick) = (&mut self.pane, &mut self.pick);
            let cx = RunContext {
                device: "d",
                package: self.package.as_deref(),
                run: self.run,
                device_abi: self.device_abi,
                redirect_on: self.redirect_on,
            };
            let mut output = self
                .ctx
                .run_ui(input::input((900.0, 1200.0), events), |ui| {
                    pane.ui(ui, &cx, pick, &mut out);
                    pane.dialogs(ui, &cx, &mut out);
                });
            output.textures_delta.clear();
            let texts = output
                .shapes
                .iter()
                .filter_map(|c| match &c.shape {
                    egui::Shape::Text(t) => {
                        Some((t.galley.text().to_string(), t.visual_bounding_rect()))
                    }
                    _ => None,
                })
                .collect();
            (out, texts)
        }

        fn drawn(&mut self) -> Vec<String> {
            self.pass(vec![]);
            self.pass(vec![]).1.into_iter().map(|t| t.0).collect()
        }

        fn click(&mut self, label: &str) -> Vec<Command> {
            self.pass(vec![]);
            let shown = self.pass(vec![]).1;
            let at = shown
                .iter()
                .rev()
                .find(|(t, _)| t == label)
                .unwrap_or_else(|| panic!("{label} in {shown:?}"))
                .1
                .center();
            let [down, up] = input::click_at(at);
            let mut out = self.pass(down).0;
            out.extend(self.pass(up).0);
            out
        }
    }

    fn info(name: &str, text: &str) -> ScriptInfo {
        ScriptInfo {
            name: name.into(),
            bytes: text.len() as u64,
            modified: OffsetDateTime::UNIX_EPOCH,
            sha256: sha256_hex(text.as_bytes()),
        }
    }

    fn scripts(out: &[Command]) -> Vec<&ScriptCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Scripts(s) | Command::ScriptsRequest { cmd: s, .. } => Some(s),
                _ => None,
            })
            .collect()
    }

    /// The request id of the store command in `out`.
    fn request(out: &[Command]) -> u64 {
        out.iter()
            .find_map(|c| match c {
                Command::ScriptsRequest { request, .. } => Some(*request),
                _ => None,
            })
            .unwrap_or_else(|| panic!("a store request in {out:?}"))
    }

    /// The store's answer to the request in `out`: saved as `name` with
    /// `text`.
    fn complete(b: &mut Bench, out: &[Command], name: &str, text: &str) {
        b.pane.on_event(&Event::ScriptDone {
            request: request(out),
            result: Ok(info(name, text)),
        });
    }

    fn runs(out: &[Command]) -> Vec<&FridaCommand> {
        out.iter()
            .filter_map(|c| match c {
                Command::Frida(f @ FridaCommand::RunScript { .. }) => Some(f),
                _ => None,
            })
            .collect()
    }

    /// A pane with script `probe` open, saved with `text`.
    fn with_probe(b: &mut Bench, text: &str) {
        b.pane.on_event(&Event::Scripts(vec![info("probe", text)]));
        b.pane.go(Next::Load("probe".into()));
        b.pane.on_event(&Event::ScriptText {
            name: "probe".into(),
            text: ScriptSource(text.into()),
            sha256: sha256_hex(text.as_bytes()),
        });
    }

    #[test]
    fn run_saves_then_asks_consent_naming_app_and_root() {
        let mut b = Bench::new();
        with_probe(&mut b, "console.log(1);");
        let out = b.click(RUN_LABEL);
        // The text goes to the store first; nothing runs yet.
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Save { name, text }]
                if name == "probe" && text == "console.log(1);"),
            "{out:?}"
        );
        assert!(runs(&out).is_empty());
        assert!(b.pane.consent.is_none(), "no consent before the save");
        // Another window's answer (another request) doesn't open it, nor
        // does a list.
        b.pane.on_event(&Event::ScriptDone {
            request: request(&out) + 1000,
            result: Ok(info("probe", "console.log(1);")),
        });
        b.pane
            .on_event(&Event::Scripts(vec![info("probe", "console.log(1);")]));
        assert!(b.pane.consent.is_none());
        // Its own answer does: it names the app and root.
        complete(&mut b, &out, "probe", "console.log(1);");
        let shown = b.drawn();
        let question = consent_text("probe", "com.example.app");
        assert!(question.contains("“probe”") && question.contains("com.example.app"));
        assert!(question.contains("as root"), "{question}");
        assert!(shown.contains(&question), "{shown:?}");
        assert!(shown.iter().any(|t| t == RUN_AS_ROOT), "{shown:?}");
        // A new script saves with Create, and the name the store chose
        // runs.
        let mut b = Bench::new();
        b.pane
            .open_template("hook-x".into(), "send('hi');".into(), None);
        let out = b.click(RUN_LABEL);
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Create { hint, text }]
                if hint == "hook-x" && text == "send('hi');"),
            "{out:?}"
        );
        complete(&mut b, &out, "hook-x", "send('hi');");
        let c = b.pane.consent.clone().expect("consent");
        assert_eq!(c.script, "hook-x");
        assert_eq!(c.package, "com.example.app");
        assert_eq!(
            b.pane.open.as_ref().unwrap().name.as_deref(),
            Some("hook-x")
        );
        assert!(!b.pane.is_dirty());
    }

    #[test]
    fn cancel_consent_sends_nothing() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        let out = b.click(RUN_LABEL);
        complete(&mut b, &out, "probe", "x();");
        let out = b.click(CANCEL_LABEL);
        assert!(out.is_empty(), "{out:?}");
        assert!(b.pane.consent.is_none());
        assert!(!b.drawn().iter().any(|t| t == RUN_AS_ROOT));
        // The next Run asks again (saves again first).
        let out = b.click(RUN_LABEL);
        assert_eq!(scripts(&out).len(), 1);
        assert!(b.pane.consent.is_none());
        complete(&mut b, &out, "probe", "x();");
        assert!(b.pane.consent.is_some());
    }

    #[test]
    fn run_options_show_the_flutter_proxy_note_with_its_button() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.also = vec![BypassPart::Flutter];
        b.click(RUN_OPTIONS);
        for _ in 0..30 {
            b.pass(vec![]);
        }
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| aemu_core::NOTE_FLUTTER_PROXY.starts_with(t.as_str()) && t.len() > 10),
            "{shown:?}"
        );
        let out = b.click(super::super::frida::REDIRECT_BUTTON);
        // It opens the redirect's consent; it switches nothing on.
        assert!(out.is_empty(), "{out:?}");
        assert!(b.pane.take_redirect_ask());
        assert!(!b.pane.take_redirect_ask());
        // Redirected already: no note.
        b.redirect_on = true;
        let shown = b.drawn();
        assert!(
            !shown
                .iter()
                .any(|t| t == super::super::frida::REDIRECT_BUTTON),
            "{shown:?}"
        );
    }

    #[test]
    fn consent_carries_saved_sha256() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.spawn = false;
        b.pane.also = vec![BypassPart::Root];
        let out = b.click(RUN_LABEL);
        complete(&mut b, &out, "probe", "x();");
        // The hash is shown in the dialog.
        let sha = sha256_hex(b"x();");
        assert!(b.drawn().contains(&sha));
        let out = b.click(RUN_AS_ROOT);
        assert!(
            matches!(runs(&out).as_slice(), [FridaCommand::RunScript { device, package, script, sha256, spawn: false, also }]
                if device == "d" && package == "com.example.app" && script == "probe"
                    && *sha256 == sha && *also == [BypassPart::Root]),
            "{out:?}"
        );
        assert!(b.pane.consent.is_none(), "a consent is used once");
        // An edit while the save is on its way: no consent for that Run.
        let out = b.click(RUN_LABEL);
        b.pane.open.as_mut().unwrap().text.push_str(" y();");
        if let Some(s) = &mut b.pane.saving {
            s.run_in = None;
        }
        complete(&mut b, &out, "probe", "x();");
        assert!(b.pane.consent.is_none());
        assert!(b.pane.is_dirty(), "the edit isn't saved");
    }

    #[test]
    fn run_and_save_say_why_not() {
        let mut b = Bench::new();
        assert!(b.drawn().iter().any(|t| t.starts_with("No script open")));
        b.pane.go(Next::New);
        b.run = Err(aemu_core::FRIDA_NEEDS_ROOT);
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t == aemu_core::FRIDA_NEEDS_ROOT),
            "{shown:?}"
        );
        assert!(runs(&b.click(RUN_LABEL)).is_empty());
        assert!(
            scripts(&b.click(RUN_LABEL)).is_empty(),
            "disabled Run saves nothing"
        );
        b.run = Ok(());
        b.pane.open.as_mut().unwrap().text = "  \n".into();
        assert!(b.drawn().iter().any(|t| t == EMPTY_SCRIPT));
    }

    #[test]
    fn editor_caps_at_256_kib() {
        let mut b = Bench::new();
        b.pane.go(Next::New);
        b.pane.open.as_mut().unwrap().text = "a".repeat(MAX_SCRIPT_BYTES);
        b.ctx.memory_mut(|m| m.request_focus(editor_id("d")));
        b.pass(vec![]);
        b.ctx.memory_mut(|m| m.request_focus(editor_id("d")));
        b.pass(vec![egui::Event::Text("bcd".into())]);
        assert_eq!(
            b.pane.open.as_ref().unwrap().text.len(),
            MAX_SCRIPT_BYTES,
            "typing past the cap adds nothing"
        );
        // Text over the cap in bytes (several-byte characters) can't be
        // saved or run, and says why.
        b.pane.open.as_mut().unwrap().text = "é".repeat(MAX_SCRIPT_BYTES / 2 + 1);
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == TOO_LARGE), "{shown:?}");
        assert!(b.click(SAVE_LABEL).is_empty());
    }

    #[test]
    fn hook_template_note_names_an_abi_mismatch() {
        assert_eq!(abi_note(None, Some("arm64-v8a")), None);
        assert_eq!(abi_note(Some("arm64-v8a"), Some("arm64-v8a")), None);
        let note = abi_note(Some("x86_64"), Some("arm64-v8a")).unwrap();
        assert!(
            note.contains("x86_64") && note.contains("arm64-v8a"),
            "{note}"
        );
        assert!(
            abi_note(Some("x86_64"), None)
                .unwrap()
                .contains("Check that the device runs x86_64")
        );
        let mut b = Bench::new();
        b.pane.open_template(
            "hook-native".into(),
            "// native".into(),
            Some("x86_64".into()),
        );
        assert!(b.drawn().contains(&note));
    }

    #[test]
    fn template_over_unsaved_changes_asks_first() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.open.as_mut().unwrap().dirty = true;
        b.pane.open_template("hook-y".into(), "// y".into(), None);
        assert_eq!(b.pane.open.as_ref().unwrap().name.as_deref(), Some("probe"));
        b.click("Discard changes");
        let open = b.pane.open.as_ref().unwrap();
        assert_eq!(open.name, None);
        assert_eq!(open.text, "// y");
    }

    // ---- M7 T3: the template form and the fact line (D5.3) ----

    fn pin_facts() -> aemu_core::TemplateFacts {
        aemu_core::TemplateFacts {
            target: "com.a.Pin.check".into(),
            calls: 10_000,
            per_second: 2_000,
        }
    }

    #[test]
    fn fact_line_text() {
        assert_eq!(
            fact_line(&pin_facts()),
            "Calls `com.a.Pin.check` up to 10000 times, about 2000 a second."
        );
        // A hostile target is made plain.
        let mut f = pin_facts();
        f.target = "a\u{202e}b\nc".into();
        let line = fact_line(&f);
        assert!(
            !line.contains('\u{202e}') && !line.contains('\n'),
            "{line:?}"
        );
    }

    #[test]
    fn fact_line_gone_after_edit() {
        let mut b = Bench::new();
        let text = "// try every value".to_owned();
        b.pane
            .open_try_template("try-values".into(), text.clone(), pin_facts());
        let line = fact_line(&pin_facts());
        assert_eq!(b.pane.fact_line_now(), Some(line.clone()));
        assert!(b.drawn().contains(&line));
        b.pane.open.as_mut().unwrap().text.push('x');
        assert_eq!(b.pane.fact_line_now(), None);
        assert!(!b.drawn().contains(&line));
        // Back to the template's text: the claim holds again.
        b.pane.open.as_mut().unwrap().text = text;
        assert_eq!(b.pane.fact_line_now(), Some(line));
        // Another script never shows it.
        let mut b = Bench::new();
        b.pane.open_template("hook-x".into(), "// y".into(), None);
        assert_eq!(b.pane.fact_line_now(), None);
    }

    #[test]
    fn template_form_makes_scripts() {
        let mut form = TemplateForm {
            key: "Lcom/a/Pin;->check(I)Z".into(),
            kind: FormKind::TryEvery,
            from: "0".into(),
            to: "9999".into(),
            step: "1".into(),
            stop_value: "true".into(),
            ..TemplateForm::default()
        };
        let made = form.build().expect("try every value");
        assert_eq!(made.facts, Some(pin_facts()));
        assert!(made.text.contains("const TOTAL = 10000;"));
        form.kind = FormKind::CallStatic;
        form.args = "[1]".into();
        let made = form.build().expect("call");
        assert_eq!(made.facts, None);
        assert!(made.text.contains(r#"const MODE = "static";"#));
        form.args = "[1, 2]".into();
        let why = form.build().expect_err("two arguments for one parameter");
        assert!(why.contains("JSON array"), "{why}");
        form.kind = FormKind::TryEvery;
        form.values = FormValues::List;
        form.list = "1234\r\n0000\n".into();
        let made = form.build().expect("a list");
        assert_eq!(made.facts.map(|f| f.calls), Some(2));
        form.values = FormValues::Range;
        form.to = "x".into();
        assert!(form.build().is_err());
        form.key = "nonsense".into();
        assert!(form.build().is_err());
        assert!(!format!("{form:?}").contains("1234"));
    }

    #[test]
    fn template_form_opens_the_script_and_its_fact_line() {
        let mut b = Bench::new();
        b.pane.form = TemplateForm {
            key: "Lcom/a/Pin;->check(I)Z".into(),
            kind: FormKind::TryEvery,
            from: "0".into(),
            to: "9999".into(),
            step: "1".into(),
            stop_value: "true".into(),
            ..TemplateForm::default()
        };
        b.pane.make_from_form();
        let open = b.pane.open.as_ref().expect("opened");
        assert_eq!(open.name, None);
        assert!(open.text.contains("const TOTAL = 10000;"));
        assert_eq!(b.pane.fact_line_now(), Some(fact_line(&pin_facts())));
        // A refused form says why and opens nothing new.
        let mut b = Bench::new();
        b.pane.form.key = "nonsense".into();
        b.pane.make_from_form();
        assert!(b.pane.open.is_none());
        assert!(b.pane.form.error.is_some());
    }

    #[test]
    fn pane_debug_shows_lengths_only() {
        let mut pane = ScriptsPane::default();
        pane.open_template("hook-z".into(), "SECRET_BODY".into(), Some("x86".into()));
        let shown = format!("{pane:?}");
        assert!(!shown.contains("SECRET_BODY"), "{shown}");
    }

    #[test]
    fn restored_and_chosen_scripts_are_loaded_from_the_store() {
        let mut b = Bench::new();
        b.pane.restore(Some("probe"));
        // Nothing is asked for before the list shows the name.
        let out = b.pass(vec![]).0;
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::List]),
            "{out:?}"
        );
        b.pane
            .on_event(&Event::Scripts(vec![info("probe", "x();")]));
        let out = b.pass(vec![]).0;
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Load(n)] if n == "probe"),
            "{out:?}"
        );
        // Another window's text for another script isn't taken.
        b.pane.on_event(&Event::ScriptText {
            name: "other".into(),
            text: ScriptSource("y();".into()),
            sha256: sha256_hex(b"y();"),
        });
        assert!(b.pane.open.is_none());
        b.pane.on_event(&Event::ScriptText {
            name: "probe".into(),
            text: ScriptSource("x();".into()),
            sha256: sha256_hex(b"x();"),
        });
        assert_eq!(b.pane.open.as_ref().unwrap().text, "x();");
        // A name gone from the store opens nothing.
        let mut b = Bench::new();
        b.pane.restore(Some("gone"));
        b.pane
            .on_event(&Event::Scripts(vec![info("probe", "x();")]));
        let out = b.pass(vec![]).0;
        assert!(
            !scripts(&out)
                .iter()
                .any(|c| matches!(c, ScriptCommand::Load(_))),
            "{out:?}"
        );
        assert_eq!(b.pane.selected_name(), None);
    }

    #[test]
    fn open_a_script_file_opens_the_imported_script() {
        let mut b = Bench::new();
        b.click(IMPORT_LABEL);
        let pick = b.pick.take().expect("a picker");
        let Pick::OpenScriptFile { request: id } = pick else {
            panic!("{pick:?}");
        };
        let cmds = crate::pickers::commands_for("d", &pick, vec!["/tmp/a.js".into()]);
        assert!(
            matches!(cmds.as_slice(), [Command::ScriptsRequest { request, cmd: ScriptCommand::Import(_) }]
                if *request == id),
            "{cmds:?}"
        );
        // Its answer opens the new script.
        b.pane.on_event(&Event::ScriptDone {
            request: id,
            result: Ok(info("a", "x();")),
        });
        let out = b.pass(vec![]).0;
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Load(n)] if n == "a"),
            "{out:?}"
        );
    }

    #[test]
    fn failed_save_clears_saving_and_shows_why() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        let out = b.click(RUN_LABEL);
        assert!(b.drawn().iter().any(|t| t == SAVING));
        b.pane.on_event(&Event::ScriptDone {
            request: request(&out),
            result: Err(aemu_core::UserError {
                title: "Couldn't save the script".into(),
                next_step: "There are 200 scripts already. Delete one first.".into(),
                details: String::new(),
            }),
        });
        assert!(b.pane.saving.is_none());
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| t == SAVING), "{shown:?}");
        assert!(
            shown
                .iter()
                .any(|t| t.starts_with("Couldn't save the script")),
            "{shown:?}"
        );
        // A late answer to that request opens no consent.
        complete(&mut b, &out, "probe", "x();");
        assert!(b.pane.consent.is_none());
    }

    #[test]
    fn save_and_run_wait_while_a_save_is_pending() {
        let mut b = Bench::new();
        b.pane
            .open_template("hook-x".into(), "send('hi');".into(), None);
        let first = b.click(SAVE_LABEL);
        assert_eq!(scripts(&first).len(), 1);
        // A second Save or a Run before the answer sends nothing more.
        assert!(scripts(&b.click(SAVE_LABEL)).is_empty());
        assert!(scripts(&b.click(RUN_LABEL)).is_empty());
        assert!(b.drawn().iter().any(|t| t == SAVING));
        complete(&mut b, &first, "hook-x", "send('hi');");
        let out = b.click(RUN_LABEL);
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Save { name, .. }] if name == "hook-x"),
            "{out:?}"
        );
    }

    /// The rename dialog's name field, as if typed.
    fn type_new_name(b: &mut Bench, name: &str) {
        b.pane.rename.as_mut().expect("the rename dialog").text = name.into();
    }

    #[test]
    fn rename_follows_the_new_name_and_the_saved_choice() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        assert!(b.click(RENAME_LABEL).is_empty());
        let shown = b.drawn();
        assert!(shown.iter().any(|t| t == "Rename the script"), "{shown:?}");
        type_new_name(&mut b, "probe-2");
        let out = b.click(RENAME_CONFIRM);
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Rename { from, to }]
                if from == "probe" && to == "probe-2"),
            "{out:?}"
        );
        assert!(
            matches!(out.as_slice(), [Command::ScriptsRequest { .. }]),
            "a numbered request: {out:?}"
        );
        // Nothing moves before the store's answer.
        assert_eq!(b.pane.selected_name().as_deref(), Some("probe"));
        complete(&mut b, &out, "probe-2", "x();");
        let open = b.pane.open.as_ref().unwrap();
        assert_eq!(open.name.as_deref(), Some("probe-2"));
        assert!(!open.dirty);
        assert_eq!(b.pane.selected_name().as_deref(), Some("probe-2"));
        assert!(b.pane.rename.is_none(), "the dialog closes");
        // The window's saved settings follow (the Frida tab saves this name).
        let shown = b.drawn();
        assert!(!shown.iter().any(|t| t == "Rename the script"), "{shown:?}");
    }

    #[test]
    fn rename_checks_the_name_inline_and_sends_nothing_bad() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.on_event(&Event::Scripts(vec![
            info("probe", "x();"),
            info("taken", "y();"),
        ]));
        b.click(RENAME_LABEL);
        for (name, why) in [
            ("Bad Name", BAD_NAME),
            ("---", BAD_NAME),
            ("", BAD_NAME),
            ("taken", NAME_TAKEN),
            ("probe", SAME_NAME),
        ] {
            type_new_name(&mut b, name);
            let shown = b.drawn();
            assert!(shown.iter().any(|t| t == why), "{name}: {shown:?}");
            assert!(scripts(&b.click(RENAME_CONFIRM)).is_empty(), "{name}");
        }
        assert_eq!(
            BAD_NAME,
            "A script name is 1 to 48 lowercase letters, digits and hyphens, not only hyphens."
        );
    }

    #[test]
    fn a_refused_rename_shows_why_and_keeps_the_name() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.click(RENAME_LABEL);
        type_new_name(&mut b, "probe-2");
        let out = b.click(RENAME_CONFIRM);
        b.pane.on_event(&Event::ScriptDone {
            request: request(&out),
            result: Err(aemu_core::UserError {
                title: "Couldn't rename the script".into(),
                next_step: "A script with that name exists already.".into(),
                details: String::new(),
            }),
        });
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t
                == "Couldn't rename the script: A script with that name exists already."),
            "{shown:?}"
        );
        assert_eq!(b.pane.selected_name().as_deref(), Some("probe"));
        assert!(b.pane.rename.is_some(), "the dialog stays to try again");
    }

    #[test]
    fn rename_over_unsaved_changes_asks_first() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.open.as_mut().unwrap().text = "edited();".into();
        b.pane.open.as_mut().unwrap().dirty = true;
        b.click(RENAME_LABEL);
        assert!(b.pane.rename.is_none());
        let shown = b.drawn();
        assert!(
            shown.iter().any(|t| t == "Discard your changes?"),
            "{shown:?}"
        );
        // Keep editing keeps the edits and renames nothing.
        b.click("Keep editing");
        assert_eq!(b.pane.open.as_ref().unwrap().text, "edited();");
        assert!(b.pane.rename.is_none());
        // Discard reloads the saved text and then asks for the new name.
        b.click(RENAME_LABEL);
        let out = b.click("Discard changes");
        let out = [out, b.pass(vec![]).0].concat();
        assert!(
            scripts(&out)
                .iter()
                .any(|c| matches!(c, ScriptCommand::Load(n) if n == "probe")),
            "{out:?}"
        );
        assert_eq!(b.pane.rename.as_ref().unwrap().from, "probe");
    }

    #[test]
    fn rename_needs_a_saved_script_and_says_so() {
        let mut b = Bench::new();
        b.pane
            .open_template("hook-x".into(), "send(1);".into(), None);
        assert!(b.click(RENAME_LABEL).is_empty());
        assert!(b.pane.rename.is_none());
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t == "Show file, Rename and Delete need a saved script."),
            "{shown:?}"
        );
    }

    /// Fix round 1, m-1: a window that didn't ask follows a rename too
    /// (its editor, and so its saved choice).
    #[test]
    fn another_window_follows_a_rename() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.pane.on_event(&Event::ScriptRenamed {
            from: "probe".into(),
            to: "probe-2".into(),
        });
        assert_eq!(b.pane.selected_name().as_deref(), Some("probe-2"));
        // Its next Save goes to the new name, never the old one again.
        b.pane.open.as_mut().unwrap().dirty = true;
        let out = b.click(SAVE_LABEL);
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Save { name, .. }] if name == "probe-2"),
            "{out:?}"
        );
    }

    /// Fix round 1, m-2: a rename that worked but couldn't be read back
    /// ends the wait: the window follows the broadcast, says why, and
    /// Rename can be used again.
    #[test]
    fn a_rename_answered_with_an_error_after_it_worked_ends_the_wait() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.click(RENAME_LABEL);
        type_new_name(&mut b, "probe-2");
        let out = b.click(RENAME_CONFIRM);
        b.pane.on_event(&Event::ScriptRenamed {
            from: "probe".into(),
            to: "probe-2".into(),
        });
        b.pane.on_event(&Event::ScriptDone {
            request: request(&out),
            result: Err(aemu_core::UserError {
                title: "Renamed the script, but couldn't read it back".into(),
                next_step: "A script is at most 256 KiB.".into(),
                details: String::new(),
            }),
        });
        assert!(b.pane.renaming.is_none(), "not waiting any more");
        assert_eq!(b.pane.selected_name().as_deref(), Some("probe-2"));
        let shown = b.drawn();
        assert!(
            shown
                .iter()
                .any(|t| t.starts_with("Renamed the script, but couldn't read it back")),
            "{shown:?}"
        );
        assert!(!shown.iter().any(|t| t == RENAMING), "{shown:?}");
    }

    /// Fix round 1, m-6: the dialog checks the name typed in this frame:
    /// typing and Enter in one pass sends the new name (the field has the
    /// keyboard when the dialog opens).
    #[test]
    fn the_rename_dialog_checks_the_name_typed_this_frame() {
        let mut b = Bench::new();
        with_probe(&mut b, "x();");
        b.click(RENAME_LABEL);
        b.pass(vec![]);
        let (out, _) = b.pass(vec![
            egui::Event::Text("-2".into()),
            egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        assert!(
            matches!(scripts(&out).as_slice(), [ScriptCommand::Rename { from, to }]
                if from == "probe" && to.contains("-2") && to != "probe"),
            "{out:?}"
        );
    }
}
