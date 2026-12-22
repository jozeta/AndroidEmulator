//! The exported component launcher (M6 decisions 10–12): an `am` or
//! `content` command built from an app's cached manifest report and the
//! fields the user typed, so a tester can start an activity, open a link,
//! send a broadcast, start a service or query a provider.
//!
//! Every typed field is hostile: it is checked against its rule (no control
//! or invisible characters anywhere, lengths, character sets, the type of an
//! extra) and goes to the device as ONE single-quoted argument of the one
//! command line `aemu-adb` sends (`device_line`), so nothing typed is ever
//! parsed by the device's shell. The target must be one of the report's
//! exported components, of the kind the action needs, and a provider's
//! authority must be one of its own. On a Research device (adbd is root) the
//! command runs as the shell user through `su 2000`, behind a guard that
//! checks the uid before anything runs: if `su` can't switch, the run is
//! refused, never done as root. Output is capped and made plain. Field
//! values and output are never logged; `Debug` shows lengths only.

use std::fmt;
use std::time::Duration;

use aemu_adb::{Adb, LineStream, sanitize_line, valid_package_name};
use aemu_apk::{AppReport, Component, ComponentKind};
use aemu_avd::DeviceKind;
use aemu_sdk::UserError;
use tokio::time::Instant;

use crate::state::{SharedCore, uerr};
use crate::tools::ToolUpdate;

/// A launch that runs longer than this is stopped (adb is killed).
pub const LAUNCH_TIMEOUT: Duration = Duration::from_secs(20);
/// The most output kept from one launch (after it is made plain).
pub const MAX_LAUNCH_OUTPUT: usize = 256 * 1024;
/// At most this many categories.
pub const MAX_CATEGORIES: usize = 8;
/// At most this many extras.
pub const MAX_EXTRAS: usize = 16;
/// The longest action or category.
pub const MAX_INTENT_NAME: usize = 256;
/// The longest extra key.
pub const MAX_EXTRA_KEY: usize = 128;
/// The longest data URI, extra value, projection, selection or sort.
pub const MAX_FIELD_TEXT: usize = 4096;
/// The longest provider path.
pub const MAX_PROVIDER_PATH: usize = 512;
/// The longest component class name taken from a form.
pub const MAX_COMPONENT_NAME: usize = 1024;
/// The longest device command line, counted as it can grow on its way: the
/// quoted line's bytes plus one for every `"` and `\` (Windows escapes them
/// again on adb's command line). Windows' 32 767-character command line is
/// the binding limit (Linux takes 128 KiB in one argument), so this leaves
/// room for adb's path and its `-P <port> -s <serial> shell` framing.
pub const MAX_LAUNCH_LINE: usize = 30_000;
/// Why a command over [`MAX_LAUNCH_LINE`] is refused.
pub const COMMAND_TOO_LONG: &str = "is too long; shorten the fields";

/// Shown with every launch on a Research device.
pub const NOTE_SHELL_USER: &str = "Runs as the shell user (uid 2000) through su, never as root. If su can't switch, nothing runs.";
/// The label of the provider's projection, selection and sort fields.
pub const NOTE_SENT_AS_TYPED: &str = "Sent as typed to the app's provider";
/// The last output line of a launch stopped by [`LAUNCH_TIMEOUT`].
pub const NOTE_TIMED_OUT: &str = "Stopped: the command ran longer than 20 s.";

/// The shell user's uid.
const SHELL_UID: &str = "2000";
/// The line the guard prints once it runs as the shell user, just before
/// the command; taken out of the output.
const SHELL_USER_TOKEN: &str = "aemu-launch-shell-user";
/// Runs as `sh -c` under `su 2000`: refuses (exit 125, no token) unless the
/// uid is the shell user's, else prints the token and runs the command with
/// its stderr on stdout, so the token is always the first line it writes.
const SHELL_GUARD: &str =
    "[ \"$(id -u)\" = 2000 ] || exit 125; echo aemu-launch-shell-user; exec \"$@\" 2>&1";
/// The guard's exit code when the uid isn't the shell user's.
const GUARD_REFUSED: i32 = 125;
/// `$0` of the guard script.
const GUARD_NAME: &str = "aemu-launch";
/// How long to wait for the exit code after the output has ended.
const EXIT_WAIT: Duration = Duration::from_secs(5);
/// The most bytes of output put in a refusal's details.
const REFUSAL_DETAILS: usize = 512;

const VIEW: &str = "android.intent.action.VIEW";
const BROWSABLE: &str = "android.intent.category.BROWSABLE";

/// What the launcher does with a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaunchAction {
    /// `am start -W -n <pkg>/<class>`.
    StartActivity,
    /// `am start -W -a VIEW -c BROWSABLE -d <link> -p <pkg>`.
    OpenLink,
    /// `am broadcast -n <pkg>/<class>`.
    SendBroadcast,
    /// `am startservice -n <pkg>/<class>`.
    StartService,
    /// `content query --uri content://<authority>/<path> …`.
    QueryProvider,
}

impl LaunchAction {
    /// Whether a component of `kind` is a target of this action.
    fn takes(self, kind: ComponentKind) -> bool {
        match self {
            LaunchAction::StartActivity | LaunchAction::OpenLink => {
                matches!(kind, ComponentKind::Activity | ComponentKind::ActivityAlias)
            }
            LaunchAction::SendBroadcast => kind == ComponentKind::Receiver,
            LaunchAction::StartService => kind == ComponentKind::Service,
            LaunchAction::QueryProvider => kind == ComponentKind::Provider,
        }
    }
}

/// The type of an extra: `--es`, `--ei`, `--ez` or `--eu`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtraType {
    String,
    Int,
    Bool,
    Uri,
}

impl ExtraType {
    fn flag(self) -> &'static str {
        match self {
            ExtraType::String => "--es",
            ExtraType::Int => "--ei",
            ExtraType::Bool => "--ez",
            ExtraType::Uri => "--eu",
        }
    }
}

/// One typed extra.
#[derive(Clone, PartialEq, Eq)]
pub struct Extra {
    pub key: String,
    pub kind: ExtraType,
    pub value: String,
}

impl fmt::Debug for Extra {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extra")
            .field("key_len", &self.key.len())
            .field("kind", &self.kind)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// A provider query's typed fields. Empty means not given.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProviderQuery {
    /// One of the provider's authorities.
    pub authority: String,
    /// The path after the authority, `[A-Za-z0-9._~%/-]{0,512}`.
    pub path: String,
    /// `--projection`, sent as typed.
    pub projection: String,
    /// `--where`, sent as typed.
    pub selection: String,
    /// `--sort`, sent as typed.
    pub sort: String,
}

impl fmt::Debug for ProviderQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProviderQuery")
            .field("authority_len", &self.authority.len())
            .field("path_len", &self.path.len())
            .field("projection_len", &self.projection.len())
            .field("selection_len", &self.selection.len())
            .field("sort_len", &self.sort.len())
            .finish()
    }
}

/// One launch as the form describes it. Empty strings mean not given.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    /// The app's package; must be the report's.
    pub package: String,
    /// The component's class name as the report names it.
    pub component: String,
    pub action: LaunchAction,
    /// The intent's action (`-a`).
    pub intent_action: String,
    /// The intent's categories (`-c`), at most [`MAX_CATEGORIES`].
    pub categories: Vec<String>,
    /// The data URI (`-d`); the link for Open link.
    pub data: String,
    /// At most [`MAX_EXTRAS`].
    pub extras: Vec<Extra>,
    /// Query provider only.
    pub provider: Option<ProviderQuery>,
}

impl fmt::Debug for LaunchSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchSpec")
            .field("package_len", &self.package.len())
            .field("component_len", &self.component.len())
            .field("action", &self.action)
            .field("intent_action_len", &self.intent_action.len())
            .field("categories", &self.categories.len())
            .field("data_len", &self.data.len())
            .field("extras", &self.extras)
            .field("provider", &self.provider)
            .finish()
    }
}

/// Why a launch was refused before anything ran. The texts are our own:
/// no field value is ever in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchError {
    /// A field breaks its rule.
    Field {
        field: &'static str,
        why: &'static str,
    },
    /// The component isn't one of the report's exported components.
    NotExported,
    /// The component is exported but isn't a target of the action.
    WrongKind,
    /// The authority isn't one of the provider's.
    UnknownAuthority,
}

impl LaunchError {
    /// The message for the user.
    pub fn text(&self) -> String {
        match self {
            LaunchError::Field { field, why } => format!("{field}: {why}."),
            LaunchError::NotExported => {
                "That component isn't one of the app's exported components. Analyze the app again."
                    .to_owned()
            }
            LaunchError::WrongKind => "That component can't be used for this action.".to_owned(),
            LaunchError::UnknownAuthority => {
                "That authority isn't one of this provider's authorities.".to_owned()
            }
        }
    }
}

/// The exact device command line or output of a launch. Holds what the user
/// typed and device output: `Debug` shows only its length.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LaunchText(pub String);

impl fmt::Debug for LaunchText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LaunchText({} bytes)", self.0.len())
    }
}

/// The device argv for `spec` against `report`, prefixed with the shell-user
/// guard when `as_shell_user`. Every field is checked first; nothing typed is
/// ever parsed by the device's shell (each element is one quoted argument).
pub fn launch_argv(
    spec: &LaunchSpec,
    report: &AppReport,
    as_shell_user: bool,
) -> Result<Vec<String>, LaunchError> {
    check_all_plain(spec)?;
    if !valid_package_name(&spec.package) || spec.package != report.manifest.package {
        return Err(refuse("Package", "isn't this app's package"));
    }
    check_component_name(&spec.component)?;
    let target = find_target(spec, report)?;
    let mut argv: Vec<String> = Vec::new();
    if as_shell_user {
        argv.extend(["su", SHELL_UID, "sh", "-c", SHELL_GUARD, GUARD_NAME].map(str::to_owned));
    }
    let explicit = format!("{}/{}", spec.package, spec.component);
    let am = |verb: &[&str], argv: &mut Vec<String>| {
        argv.push("am".to_owned());
        argv.extend(verb.iter().map(|w| (*w).to_owned()));
        argv.push("-n".to_owned());
        argv.push(explicit.clone());
    };
    match spec.action {
        LaunchAction::StartActivity => {
            am(&["start", "-W"], &mut argv);
            intent_args(spec, &mut argv)?;
        }
        LaunchAction::SendBroadcast => {
            am(&["broadcast"], &mut argv);
            intent_args(spec, &mut argv)?;
        }
        LaunchAction::StartService => {
            am(&["startservice"], &mut argv);
            intent_args(spec, &mut argv)?;
        }
        LaunchAction::OpenLink => open_link_args(spec, &mut argv)?,
        LaunchAction::QueryProvider => query_args(spec, target, &mut argv)?,
    }
    let line = preview_line(&argv);
    let grown = line.len() + line.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
    if grown > MAX_LAUNCH_LINE {
        return Err(refuse("Command", COMMAND_TOO_LONG));
    }
    Ok(argv)
}

fn refuse(field: &'static str, why: &'static str) -> LaunchError {
    LaunchError::Field { field, why }
}

/// A control character (C0, DEL, C1: a line break would end the device's
/// command line) or an invisible format character (a bidi control would make
/// the preview read differently from what runs).
fn has_unsafe_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || aemu_adb::is_invisible_format(c))
}

/// Every text field first, so no rule after it ever sees such a character.
fn check_all_plain(spec: &LaunchSpec) -> Result<(), LaunchError> {
    const WHY: &str = "has a line break, a control character or an invisible character";
    let check = |field: &'static str, s: &str| {
        if has_unsafe_char(s) {
            Err(refuse(field, WHY))
        } else {
            Ok(())
        }
    };
    check("Package", &spec.package)?;
    check("Component", &spec.component)?;
    check("Action", &spec.intent_action)?;
    for c in &spec.categories {
        check("Category", c)?;
    }
    check(data_field(spec.action), &spec.data)?;
    for e in &spec.extras {
        check("Extra key", &e.key)?;
        check("Extra value", &e.value)?;
    }
    if let Some(q) = &spec.provider {
        check("Authority", &q.authority)?;
        check("Path", &q.path)?;
        check("Projection", &q.projection)?;
        check("Selection", &q.selection)?;
        check("Sort", &q.sort)?;
    }
    Ok(())
}

fn data_field(action: LaunchAction) -> &'static str {
    if action == LaunchAction::OpenLink {
        "Link"
    } else {
        "Data"
    }
}

/// A class name as the report names it: not empty, at most
/// [`MAX_COMPONENT_NAME`] bytes, no spaces, no `/` (it follows
/// `<package>/`), no leading dash.
fn check_component_name(name: &str) -> Result<(), LaunchError> {
    if name.is_empty()
        || name.len() > MAX_COMPONENT_NAME
        || name.starts_with('-')
        || name.chars().any(|c| c.is_whitespace() || c == '/')
    {
        return Err(refuse("Component", "isn't a class name"));
    }
    Ok(())
}

/// The report's exported component named `spec.component` that the action
/// can use. None of that name exported: `NotExported`; exported but of
/// another kind, or an activity with no browsable VIEW filter for Open link
/// (unless the report may have dropped one): `WrongKind`.
fn find_target<'a>(spec: &LaunchSpec, report: &'a AppReport) -> Result<&'a Component, LaunchError> {
    let mut named = report
        .exported
        .iter()
        .map(|e| &e.component)
        .filter(|c| c.name == spec.component && c.exported.is_exported())
        .peekable();
    if named.peek().is_none() {
        return Err(LaunchError::NotExported);
    }
    named
        .find(|c| {
            spec.action.takes(c.kind)
                && (spec.action != LaunchAction::OpenLink
                    || !c.filters_complete
                    || c.filters.iter().any(|f| f.is_browsable_view()))
        })
        .ok_or(LaunchError::WrongKind)
}

/// `[A-Za-z0-9_.$]{1,256}` (so never a leading dash).
fn valid_intent_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_INTENT_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
}

/// A URI with a scheme (`[A-Za-z][A-Za-z0-9+.-]*:`), at most
/// [`MAX_FIELD_TEXT`] bytes.
fn valid_uri(s: &str) -> bool {
    if s.len() > MAX_FIELD_TEXT {
        return false;
    }
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    let mut b = scheme.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic())
        && b.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
}

const NAME_RULE: &str = "use 1 to 256 letters, digits, '_', '.' or '$'";
const URI_RULE: &str = "must be a URI with a scheme (such as https:), at most 4 KiB";

fn categories_args(categories: &[String], argv: &mut Vec<String>) -> Result<(), LaunchError> {
    if categories.len() > MAX_CATEGORIES {
        return Err(refuse("Categories", "at most 8 are allowed"));
    }
    for c in categories {
        if !valid_intent_name(c) {
            return Err(refuse("Category", NAME_RULE));
        }
        argv.push("-c".to_owned());
        argv.push(c.clone());
    }
    Ok(())
}

fn extras_args(extras: &[Extra], argv: &mut Vec<String>) -> Result<(), LaunchError> {
    if extras.len() > MAX_EXTRAS {
        return Err(refuse("Extras", "at most 16 are allowed"));
    }
    for e in extras {
        let key_ok = !e.key.is_empty()
            && e.key.len() <= MAX_EXTRA_KEY
            && e.key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'-'));
        if !key_ok {
            return Err(refuse(
                "Extra key",
                "use 1 to 128 letters, digits, '_', '.', '$' or '-'",
            ));
        }
        if e.value.len() > MAX_FIELD_TEXT {
            return Err(refuse("Extra value", "is longer than 4 KiB"));
        }
        let why = match e.kind {
            ExtraType::String => None,
            ExtraType::Int => e
                .value
                .parse::<i32>()
                .is_err()
                .then_some("must be a whole number from -2147483648 to 2147483647"),
            ExtraType::Bool => {
                (!matches!(e.value.as_str(), "true" | "false")).then_some("must be true or false")
            }
            ExtraType::Uri => (!valid_uri(&e.value)).then_some(URI_RULE),
        };
        if let Some(why) = why {
            return Err(refuse("Extra value", why));
        }
        argv.extend([e.kind.flag().to_owned(), e.key.clone(), e.value.clone()]);
    }
    Ok(())
}

/// `[-a <action>] [-c <category>]… [-d <uri>] [extras]` of an explicit
/// intent.
fn intent_args(spec: &LaunchSpec, argv: &mut Vec<String>) -> Result<(), LaunchError> {
    if spec.provider.is_some() {
        return Err(refuse(
            "Provider",
            "only a provider query takes these fields",
        ));
    }
    if !spec.intent_action.is_empty() {
        if !valid_intent_name(&spec.intent_action) {
            return Err(refuse("Action", NAME_RULE));
        }
        argv.push("-a".to_owned());
        argv.push(spec.intent_action.clone());
    }
    categories_args(&spec.categories, argv)?;
    if !spec.data.is_empty() {
        if !valid_uri(&spec.data) {
            return Err(refuse("Data", URI_RULE));
        }
        argv.push("-d".to_owned());
        argv.push(spec.data.clone());
    }
    extras_args(&spec.extras, argv)
}

/// `am start -W -a VIEW -c BROWSABLE [-c …] -d <link> -p <package> [extras]`:
/// only this app's activities can take the link.
fn open_link_args(spec: &LaunchSpec, argv: &mut Vec<String>) -> Result<(), LaunchError> {
    if spec.provider.is_some() {
        return Err(refuse(
            "Provider",
            "only a provider query takes these fields",
        ));
    }
    if !spec.intent_action.is_empty() && spec.intent_action != VIEW {
        return Err(refuse(
            "Action",
            "Open link always uses android.intent.action.VIEW",
        ));
    }
    if spec.data.is_empty() {
        return Err(refuse("Link", "type the link to open"));
    }
    if !valid_uri(&spec.data) {
        return Err(refuse("Link", URI_RULE));
    }
    argv.extend(["am", "start", "-W", "-a", VIEW, "-c", BROWSABLE].map(str::to_owned));
    let more: Vec<String> = spec
        .categories
        .iter()
        .filter(|c| *c != BROWSABLE)
        .cloned()
        .collect();
    categories_args(&more, argv)?;
    argv.extend([
        "-d".to_owned(),
        spec.data.clone(),
        "-p".to_owned(),
        spec.package.clone(),
    ]);
    extras_args(&spec.extras, argv)
}

/// `content query --uri content://<authority>[/<path>] [--projection …]
/// [--where …] [--sort …]`, the last three sent as typed.
fn query_args(
    spec: &LaunchSpec,
    provider: &Component,
    argv: &mut Vec<String>,
) -> Result<(), LaunchError> {
    let Some(q) = &spec.provider else {
        return Err(refuse(
            "Authority",
            "choose one of the provider's authorities",
        ));
    };
    if !spec.extras.is_empty() {
        return Err(refuse("Extras", "a provider query takes no extras"));
    }
    if !spec.intent_action.is_empty() || !spec.categories.is_empty() || !spec.data.is_empty() {
        return Err(refuse(
            "Intent",
            "a provider query takes no action, categories or data",
        ));
    }
    let known = provider.authorities.as_deref().is_some_and(|all| {
        all.split(';')
            .any(|a| !a.trim().is_empty() && a.trim() == q.authority)
    });
    if q.authority.is_empty() || !known {
        return Err(LaunchError::UnknownAuthority);
    }
    // The authority is the APK's text: it must also fit a content URI.
    if q.authority.len() > MAX_INTENT_NAME
        || q.authority
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(refuse("Authority", "can't be used in a content URI"));
    }
    let path_ok = q.path.len() <= MAX_PROVIDER_PATH
        && q.path.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'%' | b'/' | b'-')
        });
    if !path_ok {
        return Err(refuse(
            "Path",
            "use at most 512 letters, digits, '.', '_', '~', '%', '/' or '-'",
        ));
    }
    let mut uri = format!("content://{}", q.authority);
    if !q.path.is_empty() {
        if !q.path.starts_with('/') {
            uri.push('/');
        }
        uri.push_str(&q.path);
    }
    argv.extend(["content", "query", "--uri"].map(str::to_owned));
    argv.push(uri);
    for (flag, field, text) in [
        ("--projection", "Projection", &q.projection),
        ("--where", "Selection", &q.selection),
        ("--sort", "Sort", &q.sort),
    ] {
        if text.len() > MAX_FIELD_TEXT {
            return Err(refuse(field, "is longer than 4 KiB"));
        }
        if !text.is_empty() {
            argv.push(flag.to_owned());
            argv.push(text.clone());
        }
    }
    Ok(())
}

/// The one line `aemu-adb` sends to the device for `argv`: the preview the
/// user sees before Run, byte for byte.
pub fn preview_line(argv: &[String]) -> String {
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    aemu_adb::device_line(&words)
}

/// Whether a launch on this device goes through `su 2000`: on a Research
/// device, and wherever adbd runs as root.
pub(crate) fn shell_user_for(kind: DeviceKind, adbd_root: bool) -> bool {
    adbd_root || kind == DeviceKind::Research
}

/// Whether a launch on a device of `kind` goes through `su 2000`, for the
/// launcher's preview and note: the rule `launch` uses. adbd runs as root
/// (`Target.root`) only on Research devices, which this rule covers.
pub fn launches_as_shell_user(kind: DeviceKind) -> bool {
    shell_user_for(kind, false)
}

/// How one launch ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LaunchRun {
    pub output: LaunchText,
    pub exit: Option<i32>,
    pub cut: bool,
}

/// Runs `argv` on the device through one `adb shell` line, for at most
/// `timeout` (then adb is killed). With `as_shell_user` the guard's token
/// must come back, or the run is refused (nothing ran as anyone else).
pub(crate) async fn run_launch(
    adb: &Adb,
    serial: &str,
    argv: &[String],
    as_shell_user: bool,
    timeout: Duration,
) -> Result<LaunchRun, UserError> {
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    let mut stream = adb.shell_lines(serial, &words, false).await.map_err(|e| {
        uerr(
            "Couldn't run the command",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let mut out = Output::default();
    // Without su there is no token to wait for.
    let mut switched = !as_shell_user;
    let timed_out = read_until(&mut stream, timeout, |line| {
        if !switched && line == SHELL_USER_TOKEN {
            switched = true;
        } else {
            out.push(&line);
        }
    })
    .await;
    if timed_out {
        stream.kill().await;
    }
    if !switched {
        // The guard never printed, so the command never started. Only su's
        // own failure (its message, or the guard's exit 125 for another uid)
        // is blamed on su; adb's errors and a time limit say what they are.
        let exit = if timed_out {
            None
        } else {
            tokio::time::timeout(EXIT_WAIT, stream.exit_code())
                .await
                .ok()
                .flatten()
        };
        let su_said = out
            .text
            .lines()
            .any(|l| l.starts_with("su:") || l.contains(" su: "));
        let why = if timed_out {
            format!(
                "The device didn't start the command in time ({} s). Nothing was run.",
                timeout.as_secs()
            )
        } else if exit == Some(GUARD_REFUSED) || su_said {
            format!(
                "su couldn't switch to the shell user ({SHELL_UID}) on this device. Nothing was run, and nothing here is ever run as root."
            )
        } else {
            "The command didn't start as the shell user (see the details). Nothing was run."
                .to_owned()
        };
        let mut details = out.text;
        details.truncate(floor_char_boundary(&details, REFUSAL_DETAILS));
        return Err(uerr("The command wasn't run", why, details));
    }
    let exit = if timed_out {
        out.note(NOTE_TIMED_OUT);
        None
    } else {
        tokio::time::timeout(EXIT_WAIT, stream.exit_code())
            .await
            .ok()
            .flatten()
    };
    Ok(LaunchRun {
        output: LaunchText(out.text),
        exit,
        cut: out.cut,
    })
}

/// Output made plain line by line and kept up to [`MAX_LAUNCH_OUTPUT`]
/// bytes; past it lines are dropped (and `cut` set) but still read, so the
/// command ends and its exit code comes.
#[derive(Default)]
struct Output {
    text: String,
    cut: bool,
}

impl Output {
    fn push(&mut self, line: &str) {
        if self.cut {
            return;
        }
        let plain = sanitize_line(line, true);
        let sep = usize::from(!self.text.is_empty());
        if self.text.len() + sep + plain.len() > MAX_LAUNCH_OUTPUT {
            self.cut = true;
            return;
        }
        if sep == 1 {
            self.text.push('\n');
        }
        self.text.push_str(&plain);
    }

    /// Our own last line, kept even when the output is full.
    fn note(&mut self, note: &str) {
        let room = MAX_LAUNCH_OUTPUT.saturating_sub(note.len() + 1);
        if self.text.len() > room {
            self.text.truncate(floor_char_boundary(&self.text, room));
            self.cut = true;
        }
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(note);
    }
}

/// The largest char boundary of `s` at or below `max`.
fn floor_char_boundary(s: &str, max: usize) -> usize {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Passes every output line to `each` until the output ends (false) or
/// `timeout` passes (true; the caller kills the stream).
async fn read_until(
    stream: &mut LineStream,
    timeout: Duration,
    mut each: impl FnMut(String),
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        tokio::select! {
            line = stream.next_line() => match line {
                Some(line) => each(line),
                None => return false,
            },
            () = tokio::time::sleep_until(deadline) => return true,
        }
    }
}

/// `ToolCommand::Launch`: the report (cached, or made now) of the spec's
/// package on device `id`, the argv checked against it, then the run.
pub(crate) async fn launch(
    core: &SharedCore,
    id: &str,
    spec: &LaunchSpec,
    request: u64,
) -> Result<ToolUpdate, UserError> {
    let report = crate::apkscan::report_for(core, id, &spec.package).await?;
    let t = crate::tools::target(core, id).await?;
    let as_shell_user = shell_user_for(t.kind, t.root);
    let argv = launch_argv(spec, &report, as_shell_user)
        .map_err(|e| uerr("The command wasn't run", e.text(), ""))?;
    let run = run_launch(&t.adb, &t.serial, &argv, as_shell_user, LAUNCH_TIMEOUT).await?;
    Ok(ToolUpdate::LaunchResult {
        request,
        line: LaunchText(preview_line(&argv)),
        output: run.output,
        exit: run.exit,
        cut: run.cut,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aemu_apk::{
        ApkEntry, AppFlags, EffectiveNsc, EffectiveRules, Exported, ExportedComponent,
        IntentFilterInfo, Manifest, PackageFacts, SigningSchemes,
    };

    const PKG: &str = "com.example.app";

    pub(crate) fn component(kind: ComponentKind, name: &str, exported: bool) -> Component {
        Component {
            kind,
            name: name.into(),
            exported: Exported::Explicit(exported),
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
        }
    }

    fn report() -> AppReport {
        let mut link = component(ComponentKind::Activity, "com.example.app.Link", true);
        link.filters = vec![IntentFilterInfo {
            actions: vec![VIEW.into()],
            categories: vec![BROWSABLE.into(), "android.intent.category.DEFAULT".into()],
            data: vec![],
            complete: true,
            auto_verify: false,
        }];
        let mut provider = component(ComponentKind::Provider, "com.example.app.Data", true);
        provider.authorities = Some("com.example.data;com.example.other".into());
        let components = vec![
            component(ComponentKind::Activity, "com.example.app.Main", true),
            link,
            component(ComponentKind::Receiver, "com.example.app.Rx", true),
            component(ComponentKind::Service, "com.example.app.Svc", true),
            provider,
            component(ComponentKind::Activity, "com.example.app.Hidden", false),
        ];
        report_of(components)
    }

    /// A report of `components` (the exported ones listed as exported).
    pub(crate) fn report_of(components: Vec<Component>) -> AppReport {
        let exported = components
            .iter()
            .filter(|c| c.exported.is_exported())
            .map(|c| ExportedComponent {
                component: c.clone(),
                unprotected: true,
            })
            .collect();
        AppReport {
            manifest: Manifest {
                package: PKG.into(),
                version_code: Some(1),
                version_name: None,
                min_sdk: Some(24),
                target_sdk: Some(34),
                exposure_target_sdk: 34,
                compile_sdk: None,
                shared_user_id: None,
                app: AppFlags::default(),
                uses_permissions: vec![],
                defined_permissions: vec![],
                components,
                notes: vec![],
                complete: true,
            },
            permissions: vec![],
            exported,
            nsc: None,
            nsc_effective: EffectiveNsc {
                base: EffectiveRules {
                    cleartext: false,
                    trusts_user: false,
                },
                domains: vec![],
                candidates: 1,
                complete: true,
            },
            notes: vec![],
            frameworks: vec![],
            package: PackageFacts {
                size: 1,
                sha256: "ab".repeat(32),
                entries: 1,
                dex_files: 1,
                native_abis: vec![],
                signing: SigningSchemes {
                    v1: true,
                    v2: false,
                    v3: false,
                    v31: false,
                },
                largest: vec![ApkEntry {
                    name: "classes.dex".into(),
                    size: 1,
                    compressed: 1,
                }],
                odd_names: 0,
                oddities: vec![],
            },
            splits: vec![],
            manifest_text: String::new(),
            manifest_cut: false,
            complete: true,
        }
    }

    fn spec(action: LaunchAction, component: &str) -> LaunchSpec {
        LaunchSpec {
            package: PKG.into(),
            component: component.into(),
            action,
            intent_action: String::new(),
            categories: vec![],
            data: String::new(),
            extras: vec![],
            provider: None,
        }
    }

    fn extra(key: &str, kind: ExtraType, value: &str) -> Extra {
        Extra {
            key: key.into(),
            kind,
            value: value.into(),
        }
    }

    fn argv(s: &LaunchSpec) -> Vec<String> {
        launch_argv(s, &report(), false).expect("accepted")
    }

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| (*s).to_owned()).collect()
    }

    fn field(r: Result<Vec<String>, LaunchError>) -> &'static str {
        match r {
            Err(LaunchError::Field { field, .. }) => field,
            other => panic!("expected a field refusal, got {other:?}"),
        }
    }

    #[test]
    fn activity_start_has_explicit_component() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        s.intent_action = "com.example.GO".into();
        s.categories = vec!["android.intent.category.DEFAULT".into()];
        s.data = "https://example.com/x?y=1".into();
        assert_eq!(
            argv(&s),
            words(&[
                "am",
                "start",
                "-W",
                "-n",
                "com.example.app/com.example.app.Main",
                "-a",
                "com.example.GO",
                "-c",
                "android.intent.category.DEFAULT",
                "-d",
                "https://example.com/x?y=1",
            ])
        );
    }

    #[test]
    fn open_link_is_view_browsable_restricted_to_package() {
        let mut s = spec(LaunchAction::OpenLink, "com.example.app.Link");
        s.data = "myapp://open/path".into();
        assert_eq!(
            argv(&s),
            words(&[
                "am",
                "start",
                "-W",
                "-a",
                VIEW,
                "-c",
                BROWSABLE,
                "-d",
                "myapp://open/path",
                "-p",
                PKG,
            ])
        );
        // A link is needed, and the action can't be changed.
        s.data.clear();
        assert_eq!(field(launch_argv(&s, &report(), false)), "Link");
        s.data = "myapp://x".into();
        s.intent_action = "com.example.OTHER".into();
        assert_eq!(field(launch_argv(&s, &report(), false)), "Action");
        // An activity without a browsable VIEW filter opens no link.
        let mut main = spec(LaunchAction::OpenLink, "com.example.app.Main");
        main.data = "myapp://x".into();
        assert_eq!(
            launch_argv(&main, &report(), false),
            Err(LaunchError::WrongKind)
        );
    }

    #[test]
    fn broadcast_is_explicit_with_string_extras() {
        let mut s = spec(LaunchAction::SendBroadcast, "com.example.app.Rx");
        s.intent_action = "com.example.PING".into();
        s.extras = vec![extra("msg", ExtraType::String, "hello world")];
        assert_eq!(
            argv(&s),
            words(&[
                "am",
                "broadcast",
                "-n",
                "com.example.app/com.example.app.Rx",
                "-a",
                "com.example.PING",
                "--es",
                "msg",
                "hello world",
            ])
        );
    }

    #[test]
    fn service_start_uses_startservice() {
        let s = spec(LaunchAction::StartService, "com.example.app.Svc");
        assert_eq!(
            argv(&s),
            words(&[
                "am",
                "startservice",
                "-n",
                "com.example.app/com.example.app.Svc"
            ])
        );
    }

    #[test]
    fn provider_query_passes_projection_selection_sort_as_one_argument_each() {
        let mut s = spec(LaunchAction::QueryProvider, "com.example.app.Data");
        s.provider = Some(ProviderQuery {
            authority: "com.example.other".into(),
            path: "users/1".into(),
            projection: "name:email".into(),
            selection: "name = 'a b' OR 1=1; --".into(),
            sort: "name DESC".into(),
        });
        assert_eq!(
            argv(&s),
            words(&[
                "content",
                "query",
                "--uri",
                "content://com.example.other/users/1",
                "--projection",
                "name:email",
                "--where",
                "name = 'a b' OR 1=1; --",
                "--sort",
                "name DESC",
            ])
        );
        // Empty fields are left out; a leading slash isn't doubled.
        s.provider = Some(ProviderQuery {
            authority: "com.example.data".into(),
            path: "/items".into(),
            ..ProviderQuery::default()
        });
        assert_eq!(
            argv(&s),
            words(&[
                "content",
                "query",
                "--uri",
                "content://com.example.data/items"
            ])
        );
        // A path with characters outside its set is refused.
        s.provider = Some(ProviderQuery {
            authority: "com.example.data".into(),
            path: "a b".into(),
            ..ProviderQuery::default()
        });
        assert_eq!(field(launch_argv(&s, &report(), false)), "Path");
        // No query fields: refused.
        s.provider = None;
        assert_eq!(field(launch_argv(&s, &report(), false)), "Authority");
        // Extras don't go to a provider query.
        s.provider = Some(ProviderQuery {
            authority: "com.example.data".into(),
            ..ProviderQuery::default()
        });
        s.extras = vec![extra("k", ExtraType::String, "v")];
        assert_eq!(field(launch_argv(&s, &report(), false)), "Extras");
    }

    #[test]
    fn extra_types_map_to_es_ei_ez_eu() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        s.extras = vec![
            extra("s", ExtraType::String, ""),
            extra("i", ExtraType::Int, "-42"),
            extra("b", ExtraType::Bool, "true"),
            extra("u", ExtraType::Uri, "content://x/y"),
        ];
        let a = argv(&s);
        assert_eq!(
            a[5..].to_vec(),
            words(&[
                "--es",
                "s",
                "",
                "--ei",
                "i",
                "-42",
                "--ez",
                "b",
                "true",
                "--eu",
                "u",
                "content://x/y",
            ])
        );
    }

    #[test]
    fn int_extra_must_parse() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        for bad in ["", "1.5", "0x10", "99999999999", "12 ", "one"] {
            s.extras = vec![extra("n", ExtraType::Int, bad)];
            assert_eq!(
                field(launch_argv(&s, &report(), false)),
                "Extra value",
                "{bad:?}"
            );
        }
        s.extras = vec![extra("n", ExtraType::Int, "2147483647")];
        assert!(launch_argv(&s, &report(), false).is_ok());
    }

    #[test]
    fn bool_extra_must_be_true_or_false() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        for bad in ["", "TRUE", "1", "yes", "false "] {
            s.extras = vec![extra("b", ExtraType::Bool, bad)];
            assert_eq!(
                field(launch_argv(&s, &report(), false)),
                "Extra value",
                "{bad:?}"
            );
        }
        for good in ["true", "false"] {
            s.extras = vec![extra("b", ExtraType::Bool, good)];
            assert!(launch_argv(&s, &report(), false).is_ok());
        }
    }

    #[test]
    fn quotes_survive_as_one_argument() {
        let mut s = spec(LaunchAction::SendBroadcast, "com.example.app.Rx");
        let nasty = "'; reboot; echo '$(id)`id` \"x\" \\ * ?";
        s.extras = vec![extra("k", ExtraType::String, nasty)];
        let a = argv(&s);
        assert_eq!(a.last().map(String::as_str), Some(nasty));
        let line = preview_line(&a);
        assert_eq!(
            line,
            aemu_adb::device_line(&a.iter().map(String::as_str).collect::<Vec<_>>())
        );
        assert!(line.ends_with(r#"'--es' 'k' ''\''; reboot; echo '\''$(id)`id` "x" \ * ?'"#));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quotes_survive_on_the_device_as_one_argument() {
        let dir = tempfile::tempdir().unwrap();
        // The fake device prints the words its shell got, one per line.
        let (bin, log) =
            aemu_testkit::scripts::fake_adb(dir.path(), r#"shift $_k; printf '%s\n' "$@""#);
        let adb = Adb::new(bin, 5137, vec![]);
        let mut s = spec(LaunchAction::SendBroadcast, "com.example.app.Rx");
        s.extras = vec![
            extra("k", ExtraType::String, "'; reboot; echo '$(id)"),
            extra("d", ExtraType::String, "--es"),
        ];
        let a = argv(&s);
        let run = run_launch(&adb, "emulator-5554", &a, false, LAUNCH_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(run.output.0.lines().collect::<Vec<_>>(), a);
        assert_eq!(run.exit, Some(0));
        let sent = aemu_testkit::scripts::argv(&log);
        assert_eq!(sent.last(), Some(&preview_line(&a)));
    }

    #[test]
    fn newline_in_any_field_is_refused() {
        let base = || {
            let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
            s.intent_action = "a.B".into();
            s.categories = vec!["c.D".into()];
            s.data = "x://y".into();
            s.extras = vec![extra("k", ExtraType::String, "v")];
            s
        };
        let query = || {
            let mut s = spec(LaunchAction::QueryProvider, "com.example.app.Data");
            s.provider = Some(ProviderQuery {
                authority: "com.example.data".into(),
                path: "p".into(),
                projection: "a".into(),
                selection: "b".into(),
                sort: "c".into(),
            });
            s
        };
        assert!(launch_argv(&base(), &report(), false).is_ok());
        assert!(launch_argv(&query(), &report(), false).is_ok());
        type Edit = fn(&mut LaunchSpec, &str);
        let edits: [Edit; 7] = [
            |s, c| s.intent_action.push_str(c),
            |s, c| s.categories[0].push_str(c),
            |s, c| s.data.push_str(c),
            |s, c| s.extras[0].key.push_str(c),
            |s, c| s.extras[0].value.push_str(c),
            |s, c| s.package.push_str(c),
            |s, c| s.component.push_str(c),
        ];
        type QEdit = fn(&mut ProviderQuery, &str);
        let qedits: [QEdit; 5] = [
            |q, c| q.authority.push_str(c),
            |q, c| q.path.push_str(c),
            |q, c| q.projection.push_str(c),
            |q, c| q.selection.push_str(c),
            |q, c| q.sort.push_str(c),
        ];
        for c in ["\n", "\r", "\0", "\u{1b}", "\u{7f}", "\u{85}", "\u{202e}"] {
            for (n, e) in edits.iter().enumerate() {
                let mut s = base();
                e(&mut s, c);
                assert!(
                    matches!(
                        launch_argv(&s, &report(), true),
                        Err(LaunchError::Field { .. })
                    ),
                    "edit {n} with {c:?}"
                );
            }
            for (n, e) in qedits.iter().enumerate() {
                let mut s = query();
                if let Some(q) = s.provider.as_mut() {
                    e(q, c);
                }
                assert!(
                    matches!(
                        launch_argv(&s, &report(), true),
                        Err(LaunchError::Field { .. })
                    ),
                    "query edit {n} with {c:?}"
                );
            }
        }
    }

    #[test]
    fn dash_value_stays_a_value() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        s.extras = vec![
            extra("-n", ExtraType::String, "-n evil/.X"),
            extra("x", ExtraType::String, "--user"),
            extra("i", ExtraType::Int, "-1"),
        ];
        let a = argv(&s);
        assert_eq!(
            a[5..].to_vec(),
            words(&[
                "--es",
                "-n",
                "-n evil/.X",
                "--es",
                "x",
                "--user",
                "--ei",
                "i",
                "-1"
            ])
        );
        // An action, category or URI can't start with a dash at all.
        s.extras.clear();
        s.intent_action = "-n".into();
        assert_eq!(field(launch_argv(&s, &report(), false)), "Action");
        s.intent_action.clear();
        s.data = "-d".into();
        assert_eq!(field(launch_argv(&s, &report(), false)), "Data");
    }

    #[test]
    fn component_not_in_report_is_refused() {
        let s = spec(LaunchAction::StartActivity, "com.example.app.Gone");
        assert_eq!(
            launch_argv(&s, &report(), false),
            Err(LaunchError::NotExported)
        );
        // Another app's package is refused, whatever the component.
        let mut other = spec(LaunchAction::StartActivity, "com.example.app.Main");
        other.package = "com.other".into();
        assert_eq!(field(launch_argv(&other, &report(), false)), "Package");
    }

    #[test]
    fn unexported_component_is_refused() {
        let s = spec(LaunchAction::StartActivity, "com.example.app.Hidden");
        assert_eq!(
            launch_argv(&s, &report(), false),
            Err(LaunchError::NotExported)
        );
    }

    #[test]
    fn kind_mismatch_is_refused() {
        for (action, name) in [
            (LaunchAction::StartActivity, "com.example.app.Rx"),
            (LaunchAction::SendBroadcast, "com.example.app.Main"),
            (LaunchAction::StartService, "com.example.app.Data"),
            (LaunchAction::QueryProvider, "com.example.app.Svc"),
            (LaunchAction::OpenLink, "com.example.app.Rx"),
        ] {
            let mut s = spec(action, name);
            s.data = "x://y".into();
            s.provider = Some(ProviderQuery {
                authority: "com.example.data".into(),
                ..ProviderQuery::default()
            });
            assert_eq!(
                launch_argv(&s, &report(), false),
                Err(LaunchError::WrongKind),
                "{action:?} {name}"
            );
        }
    }

    #[test]
    fn authority_not_of_provider_is_refused() {
        let mut s = spec(LaunchAction::QueryProvider, "com.example.app.Data");
        for bad in [
            "com.example",
            "com.example.data;com.example.other",
            "evil.auth",
        ] {
            s.provider = Some(ProviderQuery {
                authority: bad.into(),
                ..ProviderQuery::default()
            });
            assert_eq!(
                launch_argv(&s, &report(), false),
                Err(LaunchError::UnknownAuthority),
                "{bad}"
            );
        }
    }

    #[test]
    fn seventeen_extras_refused() {
        let mut s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        s.extras = (0..MAX_EXTRAS)
            .map(|n| extra(&format!("k{n}"), ExtraType::String, "v"))
            .collect();
        assert!(launch_argv(&s, &report(), false).is_ok());
        s.extras.push(extra("k16", ExtraType::String, "v"));
        assert_eq!(field(launch_argv(&s, &report(), false)), "Extras");
        // And nine categories, and over-long fields.
        let mut c = spec(LaunchAction::StartActivity, "com.example.app.Main");
        c.categories = (0..=MAX_CATEGORIES).map(|n| format!("c.C{n}")).collect();
        assert_eq!(field(launch_argv(&c, &report(), false)), "Categories");
        let mut long = spec(LaunchAction::StartActivity, "com.example.app.Main");
        long.extras = vec![extra(
            "k",
            ExtraType::String,
            &"v".repeat(MAX_FIELD_TEXT + 1),
        )];
        assert_eq!(field(launch_argv(&long, &report(), false)), "Extra value");
        long.extras = vec![extra(&"k".repeat(MAX_EXTRA_KEY + 1), ExtraType::String, "")];
        assert_eq!(field(launch_argv(&long, &report(), false)), "Extra key");
        long.extras.clear();
        long.data = format!("x://{}", "a".repeat(MAX_FIELD_TEXT));
        assert_eq!(field(launch_argv(&long, &report(), false)), "Data");
    }

    #[test]
    fn research_runs_as_shell_user() {
        let s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        let a = launch_argv(&s, &report(), true).unwrap();
        assert_eq!(
            a[..6].to_vec(),
            words(&["su", "2000", "sh", "-c", SHELL_GUARD, GUARD_NAME])
        );
        assert_eq!(a[6..].to_vec(), argv(&s));
        assert!(NOTE_SHELL_USER.contains("never as root"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn research_run_strips_the_guard_token() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(
            dir.path(),
            "echo aemu-launch-shell-user; echo 'Status: ok'; exit 0",
        );
        let adb = Adb::new(bin, 5137, vec![]);
        let a = launch_argv(
            &spec(LaunchAction::StartActivity, "com.example.app.Main"),
            &report(),
            true,
        )
        .unwrap();
        let run = run_launch(&adb, "emulator-5554", &a, true, LAUNCH_TIMEOUT)
            .await
            .unwrap();
        assert_eq!((run.output.0.as_str(), run.exit), ("Status: ok", Some(0)));
    }

    #[test]
    fn play_store_runs_without_su() {
        // The app's preview uses the same rule as `launch`.
        assert!(launches_as_shell_user(DeviceKind::Research));
        assert!(!launches_as_shell_user(DeviceKind::PlayStore));
        let s = spec(LaunchAction::StartActivity, "com.example.app.Main");
        let a = launch_argv(&s, &report(), false).unwrap();
        assert_eq!(a.first().map(String::as_str), Some("am"));
        assert!(!a.iter().any(|w| w == "su"));
        assert!(shell_user_for(DeviceKind::Research, false));
        assert!(shell_user_for(DeviceKind::Research, true));
        assert!(!shell_user_for(DeviceKind::PlayStore, false));
        // adbd as root anywhere means su.
        assert!(shell_user_for(DeviceKind::PlayStore, true));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn su_failure_is_refused_not_rooted() {
        let dir = tempfile::tempdir().unwrap();
        let a = launch_argv(
            &spec(LaunchAction::StartActivity, "com.example.app.Main"),
            &report(),
            true,
        )
        .unwrap();
        for (body, blames_su) in [
            ("echo 'su: uid 2000 not allowed to su' >&2; exit 1", true),
            // The guard saw another uid: it exits without the token.
            ("exit 125", true),
            // The token not as its own line doesn't count.
            ("echo 'x aemu-launch-shell-user'; exit 0", false),
        ] {
            let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), body);
            let adb = Adb::new(bin, 5137, vec![]);
            let err = run_launch(&adb, "emulator-5554", &a, true, LAUNCH_TIMEOUT)
                .await
                .expect_err(body);
            assert!(err.next_step.contains("Nothing was run"), "{err:?}");
            assert_eq!(
                err.next_step.contains("su couldn't switch"),
                blames_su,
                "{body}: {err:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adb_error_is_not_blamed_on_su() {
        let dir = tempfile::tempdir().unwrap();
        let a = launch_argv(
            &spec(LaunchAction::StartActivity, "com.example.app.Main"),
            &report(),
            true,
        )
        .unwrap();
        let (bin, _) =
            aemu_testkit::scripts::fake_adb(dir.path(), "echo 'error: device offline' >&2; exit 1");
        let adb = Adb::new(bin, 5137, vec![]);
        let err = run_launch(&adb, "emulator-5554", &a, true, LAUNCH_TIMEOUT)
            .await
            .expect_err("refused");
        assert!(!err.next_step.contains("su "), "{err:?}");
        assert!(err.next_step.contains("Nothing was run"), "{err:?}");
        assert!(err.details.contains("device offline"), "{err:?}");
        // A time limit before the command started says so.
        let (bin, _) = aemu_testkit::scripts::fake_adb(dir.path(), "exec sleep 600");
        let adb = Adb::new(bin, 5137, vec![]);
        let err = run_launch(&adb, "emulator-5554", &a, true, Duration::from_millis(800))
            .await
            .expect_err("refused");
        assert!(!err.next_step.contains("su "), "{err:?}");
        assert!(err.next_step.contains("in time"), "{err:?}");
        // adb that can't start at all is its own error too.
        let gone = Adb::new(dir.path().join("no-such-adb"), 5137, vec![]);
        let err = run_launch(&gone, "emulator-5554", &a, true, LAUNCH_TIMEOUT)
            .await
            .expect_err("refused");
        assert!(!err.next_step.contains("su "), "{err:?}");
    }

    #[test]
    fn overlong_command_is_refused_before_running() {
        let long = |n: usize, c: char| {
            let mut s = spec(LaunchAction::SendBroadcast, "com.example.app.Rx");
            s.extras = (0..n)
                .map(|i| {
                    extra(
                        &format!("k{i}"),
                        ExtraType::String,
                        &c.to_string().repeat(4000),
                    )
                })
                .collect();
            s
        };
        // 7 plain 4000-byte values fit; 8 don't.
        assert!(launch_argv(&long(7, 'a'), &report(), true).is_ok());
        let over = launch_argv(&long(8, 'a'), &report(), false);
        assert_eq!(
            over,
            Err(LaunchError::Field {
                field: "Command",
                why: COMMAND_TOO_LONG
            })
        );
        // Quotes count as what the line becomes: `'` is 4 bytes on the
        // device line, `"` is escaped again on Windows.
        assert!(launch_argv(&long(1, '\''), &report(), false).is_ok());
        assert_eq!(
            field(launch_argv(&long(2, '\''), &report(), false)),
            "Command"
        );
        assert_eq!(
            field(launch_argv(&long(4, '"'), &report(), false)),
            "Command"
        );
        // Within the cap whatever the fields, at the largest each allows.
        let mut s = spec(LaunchAction::SendBroadcast, "com.example.app.Rx");
        s.extras = (0..MAX_EXTRAS)
            .map(|i| {
                extra(
                    &format!("k{i}"),
                    ExtraType::String,
                    &"'".repeat(MAX_FIELD_TEXT),
                )
            })
            .collect();
        assert_eq!(field(launch_argv(&s, &report(), true)), "Command");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn output_capped_and_sanitized() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, _) = aemu_testkit::scripts::fake_adb(
            dir.path(),
            r#"printf 'a\033[31mred\001\n'; yes 0123456789abcdef0123456789abcdef | head -n 20000; exit 3"#,
        );
        let adb = Adb::new(bin, 5137, vec![]);
        let run = run_launch(&adb, "emulator-5554", &words(&["x"]), false, LAUNCH_TIMEOUT)
            .await
            .unwrap();
        assert!(run.cut);
        assert!(run.output.0.len() <= MAX_LAUNCH_OUTPUT);
        assert!(
            !run.output
                .0
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        );
        assert!(run.output.0.starts_with('a'));
        assert_eq!(run.exit, Some(3), "the exit code survives the cut");
        assert!(!format!("{run:?}").contains("0123456789abcdef"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_reports_and_kills() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let (bin, _) = aemu_testkit::scripts::fake_adb(
            dir.path(),
            &format!(
                "echo $$ > '{}'; echo started; exec sleep 600",
                pidfile.display()
            ),
        );
        let adb = Adb::new(bin, 5137, vec![]);
        let started = std::time::Instant::now();
        let run = run_launch(
            &adb,
            "emulator-5554",
            &words(&["x"]),
            false,
            Duration::from_millis(1500),
        )
        .await
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(run.exit, None);
        assert!(run.output.0.ends_with(NOTE_TIMED_OUT), "{:?}", run.output.0);
        assert!(run.output.0.starts_with("started"));
        let pid = std::fs::read_to_string(&pidfile).unwrap().trim().to_owned();
        let alive = std::process::Command::new("kill")
            .args(["-0", &pid])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "adb survived the time limit");
    }

    #[test]
    fn debug_shows_lengths_only() {
        let mut s = spec(LaunchAction::QueryProvider, "com.example.app.Data");
        s.extras = vec![extra("secretkey", ExtraType::String, "secretvalue")];
        s.provider = Some(ProviderQuery {
            authority: "secretauth".into(),
            path: "secretpath".into(),
            projection: "secretproj".into(),
            selection: "secretsel".into(),
            sort: "secretsort".into(),
        });
        s.data = "secretdata".into();
        let d = format!("{s:?} {:?}", LaunchText("secretout".into()));
        assert!(!d.contains("secret"), "{d}");
        assert!(!d.contains("com.example"), "{d}");
    }

    #[test]
    fn random_fields_never_panic() {
        fn next(state: &mut u64) -> u64 {
            *state ^= *state << 13;
            *state ^= *state >> 7;
            *state ^= *state << 17;
            *state
        }
        const PIECES: [&str; 16] = [
            "",
            "a",
            "'",
            "\"",
            "\n",
            "-",
            "--es",
            "/",
            "\u{202e}",
            "é",
            "$(id)",
            ";",
            " ",
            "com.example.app.Main",
            "com.example.data",
            "\0",
        ];
        let mut st = 0x5eed_1a0e_u64;
        let text = |st: &mut u64| {
            let n = next(st) % 6;
            (0..n)
                .map(|_| PIECES[(next(st) % PIECES.len() as u64) as usize])
                .collect::<String>()
        };
        let actions = [
            LaunchAction::StartActivity,
            LaunchAction::OpenLink,
            LaunchAction::SendBroadcast,
            LaunchAction::StartService,
            LaunchAction::QueryProvider,
        ];
        let kinds = [
            ExtraType::String,
            ExtraType::Int,
            ExtraType::Bool,
            ExtraType::Uri,
        ];
        let r = report();
        for _ in 0..5000 {
            let action = actions[(next(&mut st) % 5) as usize];
            let mut s = spec(action, "");
            s.component = if next(&mut st).is_multiple_of(2) {
                "com.example.app.Main".into()
            } else {
                text(&mut st)
            };
            s.intent_action = text(&mut st);
            s.categories = (0..next(&mut st) % 10).map(|_| text(&mut st)).collect();
            s.data = text(&mut st);
            s.extras = (0..next(&mut st) % 18)
                .map(|_| Extra {
                    key: text(&mut st),
                    kind: kinds[(next(&mut st) % 4) as usize],
                    value: text(&mut st),
                })
                .collect();
            if next(&mut st).is_multiple_of(2) {
                s.provider = Some(ProviderQuery {
                    authority: text(&mut st),
                    path: text(&mut st),
                    projection: text(&mut st),
                    selection: text(&mut st),
                    sort: text(&mut st),
                });
            }
            let shell = next(&mut st).is_multiple_of(2);
            if let Ok(a) = launch_argv(&s, &r, shell) {
                let line = preview_line(&a);
                assert!(!line.chars().any(char::is_control), "{line:?}");
                assert!(a.len() <= 6 + 5 + 2 * MAX_CATEGORIES + 4 + 3 * MAX_EXTRAS + 8);
            }
        }
    }
}
