//! The user's own Frida scripts (M6 decision 1): one owner-only file
//! `<data>/scripts/s-<name>.js` each, at most [`MAX_SCRIPTS`], each at most
//! [`MAX_SCRIPT_BYTES`] of UTF-8 without NUL.
//!
//! - **Owner-only:** the folder is made with `ensure_owner_only_dir` (0700,
//!   on Windows the protected DACL) before every write, and every file is
//!   made with `create_owner_only_file` (0600).
//! - **Atomic, never through a link:** a save writes a new temporary file in
//!   the folder and renames it over the script's name (a link under the
//!   name is replaced, its target never written). A new name (Create,
//!   Import, Rename) is claimed with a hard link, which never replaces
//!   anything. One change at a time in this process ([`STORE_LOCK`]);
//!   temporary files left by a crash are removed at the next list.
//! - **Reads** take a plain file only (no link, no FIFO), at most the cap
//!   plus one byte (`take`). Import copies a plain local file in the same
//!   way; a script is never run from anywhere but the store, and a run
//!   reads it again and checks its SHA-256 (decision 4).
//! - **Privacy:** a script's text is never logged: [`ScriptSource`] and
//!   [`ScriptCommand`] print lengths only, and errors carry our own words.

use crate::Event;
use crate::state::{SharedCore, uerr};
use aemu_frida::valid_script_name;
use aemu_sdk::UserError;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use time::OffsetDateTime;

pub use aemu_frida::MAX_SCRIPT_BYTES;
/// The method caller and "Try every value" templates (M7 D5.1) and the
/// facts a "Try every value" script's fact line states (D5.3). Every input
/// goes in as a JSON string literal; the Scripts pane shows the facts only
/// while the editor's text still hashes to what the template produced.
pub use aemu_frida::{
    MAX_CALL_INSTANCES, MAX_TEMPLATE_INPUT, MAX_TRY_LINES, MAX_TRY_VALUES, Overload,
    ScriptError as TemplateError, StopWhen, TemplateFacts, TryValues, call_instance_template,
    call_static_template, parse_overload, try_every_template,
};

/// Most scripts kept.
pub const MAX_SCRIPTS: usize = 200;
/// How a script's file name starts and ends (`s-<name>.js`).
const FILE_PREFIX: &str = "s-";
const FILE_SUFFIX: &str = ".js";
/// How the store's temporary files start (never a script's name).
const TMP_PREFIX: &str = ".tmp-";
/// Longest name made from a hint: room for `-<n>` up to [`MAX_SCRIPTS`].
const HINT_MAX: usize = 44;
/// The name of a script whose hint has nothing usable.
const DEFAULT_NAME: &str = "script";
/// Most folder entries looked at in one list.
const MAX_DIR_ENTRIES: usize = 10_000;

/// One change to the store at a time in this process (a list removes the
/// temporary files only under it, so never one being written).
static STORE_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// One saved script, as the UI lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInfo {
    pub name: String,
    /// The text's size in bytes.
    pub bytes: u64,
    pub modified: OffsetDateTime,
    /// The text's SHA-256 in lower-case hex: the consent dialog shows the
    /// text of this hash, and `FridaCommand::RunScript` carries it back.
    pub sha256: String,
}

/// A script's text. `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ScriptSource(pub String);

impl fmt::Debug for ScriptSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

impl std::ops::Deref for ScriptSource {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for ScriptSource {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

/// What the UI asks of the script store. Answered with `Event::Scripts`
/// (the list, after every change and for `List`), `Event::ScriptText` (for
/// `Load`); a refusal is an `Event::Error`. Sent as
/// `Command::ScriptsRequest`, the outcome (the name `Create` or `Import`
/// chose, or the new name of a `Rename`, included) is that request's
/// `Event::ScriptDone`, before the list.
#[derive(Clone, PartialEq, Eq)]
pub enum ScriptCommand {
    List,
    Load(String),
    /// Saves `text` under `name` (a new name counts against
    /// [`MAX_SCRIPTS`]).
    Save {
        name: String,
        text: String,
    },
    /// Saves `text` under a free name made from `hint` (`<hint>`,
    /// `<hint>-2`, …).
    Create {
        hint: String,
        text: String,
    },
    /// Never over another script.
    Rename {
        from: String,
        to: String,
    },
    Delete(String),
    /// Copies a plain local file in, under a free name made from its own.
    Import(PathBuf),
    /// Shows the script's file in the OS file manager.
    Reveal(String),
}

/// Lengths only for a script's text.
impl fmt::Debug for ScriptCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScriptCommand::List => f.write_str("List"),
            ScriptCommand::Load(name) => f.debug_tuple("Load").field(name).finish(),
            ScriptCommand::Save { name, text } => f
                .debug_struct("Save")
                .field("name", name)
                .field("text_len", &text.len())
                .finish(),
            ScriptCommand::Create { hint, text } => f
                .debug_struct("Create")
                .field("hint_len", &hint.len())
                .field("text_len", &text.len())
                .finish(),
            ScriptCommand::Rename { from, to } => f
                .debug_struct("Rename")
                .field("from", from)
                .field("to", to)
                .finish(),
            ScriptCommand::Delete(name) => f.debug_tuple("Delete").field(name).finish(),
            ScriptCommand::Import(path) => f.debug_tuple("Import").field(path).finish(),
            ScriptCommand::Reveal(name) => f.debug_tuple("Reveal").field(name).finish(),
        }
    }
}

/// Why the store refused. Our own words only, never a script's text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScriptStoreError {
    #[error("A script name is 1 to 48 lowercase letters, digits and hyphens, not only hyphens.")]
    BadName,
    #[error("A script is at most 256 KiB.")]
    TooLarge,
    #[error("The script contains a NUL character.")]
    Nul,
    #[error("The file isn't UTF-8 text.")]
    NotUtf8,
    #[error("There are 200 scripts already. Delete one first.")]
    Full,
    #[error("A script with that name exists already.")]
    Exists,
    #[error("That script doesn't exist.")]
    NotFound,
    #[error("That isn't a plain file (a link, a folder or a pipe).")]
    NotPlain,
    #[error("{0}")]
    Io(String),
}

fn io_err(e: &std::io::Error) -> ScriptStoreError {
    match e.kind() {
        std::io::ErrorKind::NotFound => ScriptStoreError::NotFound,
        _ => ScriptStoreError::Io(e.to_string()),
    }
}

/// Whether `name` may name a script in the store: [`valid_script_name`]
/// and not only hyphens (reserved: such a name says nothing and reads like
/// an option).
pub fn valid_store_name(name: &str) -> bool {
    valid_script_name(name) && !name.bytes().all(|b| b == b'-')
}

/// A text the store keeps: at most [`MAX_SCRIPT_BYTES`], no NUL (Frida
/// reads a source only up to its first NUL, so the device would run less
/// than the text the user confirmed).
fn check_text(text: &str) -> Result<(), ScriptStoreError> {
    if text.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptStoreError::TooLarge);
    }
    if text.contains('\0') {
        return Err(ScriptStoreError::Nul);
    }
    Ok(())
}

/// A script name made from `hint`: lower case, every run of other
/// characters one hyphen, none at either end, at most [`HINT_MAX`] chars;
/// [`DEFAULT_NAME`] when nothing is left.
fn name_from_hint(hint: &str) -> String {
    let mut name = String::new();
    let mut gap = false;
    for c in hint.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            if gap && !name.is_empty() {
                name.push('-');
            }
            gap = false;
            name.push(c);
            if name.len() >= HINT_MAX {
                break;
            }
        } else {
            gap = true;
        }
    }
    if name.is_empty() {
        DEFAULT_NAME.to_owned()
    } else {
        name
    }
}

/// Opens a plain file for reading, never through a link and never blocking
/// on a FIFO.
fn open_plain(path: &Path) -> Result<std::fs::File, ScriptStoreError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| io_err(&e))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ScriptStoreError::NotPlain);
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ScriptStoreError::NotFound);
        }
        // A link swapped in after the check (`ELOOP`), or anything else.
        Err(_) => return Err(ScriptStoreError::NotPlain),
    };
    match file.metadata() {
        Ok(m) if m.is_file() => Ok(file),
        Ok(_) => Err(ScriptStoreError::NotPlain),
        Err(e) => Err(io_err(&e)),
    }
}

/// A plain file's text as the store keeps it, and its modification time.
fn read_text(path: &Path) -> Result<(String, OffsetDateTime), ScriptStoreError> {
    let file = open_plain(path)?;
    let modified = file
        .metadata()
        .and_then(|m| m.modified())
        .map(OffsetDateTime::from)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let mut bytes = Vec::new();
    file.take(MAX_SCRIPT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(&e))?;
    if bytes.len() > MAX_SCRIPT_BYTES {
        return Err(ScriptStoreError::TooLarge);
    }
    let text = String::from_utf8(bytes).map_err(|_| ScriptStoreError::NotUtf8)?;
    if text.contains('\0') {
        return Err(ScriptStoreError::Nul);
    }
    Ok((text, modified))
}

fn info(name: &str, text: &str, modified: OffsetDateTime) -> ScriptInfo {
    ScriptInfo {
        name: name.to_owned(),
        bytes: text.len() as u64,
        modified,
        sha256: crate::sha256_hex(text.as_bytes()),
    }
}

/// The modification time of the file at `path` (now when it can't be read).
fn modified_of(path: &Path) -> OffsetDateTime {
    std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .map(OffsetDateTime::from)
        .unwrap_or_else(|_| OffsetDateTime::now_utc())
}

/// Makes a folder's renames and new links durable (Unix).
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(f) = std::fs::File::open(dir) {
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The script store in one folder.
#[derive(Debug, Clone)]
pub struct ScriptStore {
    dir: PathBuf,
}

impl ScriptStore {
    pub fn new(dir: PathBuf) -> ScriptStore {
        ScriptStore { dir }
    }

    /// The store's folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The file of script `name` (whether or not it exists).
    fn file(&self, name: &str) -> Result<PathBuf, ScriptStoreError> {
        if !valid_store_name(name) {
            return Err(ScriptStoreError::BadName);
        }
        Ok(self.dir.join(format!("{FILE_PREFIX}{name}{FILE_SUFFIX}")))
    }

    /// The script name of a file name in the folder, if it is one.
    fn name_of(file: &str) -> Option<&str> {
        let name = file.strip_prefix(FILE_PREFIX)?.strip_suffix(FILE_SUFFIX)?;
        valid_store_name(name).then_some(name)
    }

    fn ensure_dir(&self) -> Result<(), ScriptStoreError> {
        aemu_platform::ensure_owner_only_dir(&self.dir).map_err(|e| io_err(&e))
    }

    /// The names of the folder's script files (any kind of entry), at most
    /// [`MAX_DIR_ENTRIES`] entries looked at; with `sweep`, temporary files
    /// left behind are removed (only under [`STORE_LOCK`]).
    fn names(&self, sweep: bool) -> Result<Vec<String>, ScriptStoreError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io_err(&e)),
        };
        let mut names = Vec::new();
        for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
            let file = entry.file_name();
            let Some(file) = file.to_str() else { continue };
            if sweep && file.starts_with(TMP_PREFIX) {
                let _ = std::fs::remove_file(entry.path());
                continue;
            }
            if let Some(name) = Self::name_of(file) {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Every script, by name (at most [`MAX_SCRIPTS`]; a file that isn't a
    /// readable script, such as a link, is left out).
    pub fn list(&self) -> Result<Vec<ScriptInfo>, ScriptStoreError> {
        let _one = lock();
        let mut list = Vec::new();
        for name in self.names(true)? {
            if list.len() >= MAX_SCRIPTS {
                break;
            }
            let path = self.file(&name)?;
            if let Ok((text, modified)) = read_text(&path) {
                list.push(info(&name, &text, modified));
            }
        }
        Ok(list)
    }

    /// Script `name`'s text and facts.
    pub fn load(&self, name: &str) -> Result<(String, ScriptInfo), ScriptStoreError> {
        let path = self.file(name)?;
        let (text, modified) = read_text(&path)?;
        let facts = info(name, &text, modified);
        Ok((text, facts))
    }

    /// Writes `text` to a new owner-only temporary file in the folder.
    fn write_temp(&self, text: &str) -> Result<PathBuf, ScriptStoreError> {
        let mut random = [0u8; 8];
        aws_lc_rs::rand::fill(&mut random)
            .map_err(|_| ScriptStoreError::Io("no random name for a temporary file".into()))?;
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let tmp = self.dir.join(format!("{TMP_PREFIX}{hex}"));
        let mut file = aemu_platform::create_owner_only_file(&tmp).map_err(|e| io_err(&e))?;
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all());
        if let Err(e) = written {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(io_err(&e));
        }
        Ok(tmp)
    }

    /// Saves `text` as script `name`, replacing its text (a new name counts
    /// against [`MAX_SCRIPTS`]).
    pub fn save(&self, name: &str, text: &str) -> Result<ScriptInfo, ScriptStoreError> {
        let path = self.file(name)?;
        check_text(text)?;
        let _one = lock();
        self.ensure_dir()?;
        let exists = match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => return Err(ScriptStoreError::NotPlain),
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(io_err(&e)),
        };
        if !exists && self.names(false)?.len() >= MAX_SCRIPTS {
            return Err(ScriptStoreError::Full);
        }
        let tmp = self.write_temp(text)?;
        // A rename replaces the name itself: a link there is replaced, its
        // target never written.
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(io_err(&e));
        }
        sync_dir(&self.dir);
        Ok(info(name, text, modified_of(&path)))
    }

    /// Saves `text` under a free name made from `hint` (`<hint>`,
    /// `<hint>-2`, …); the script's facts.
    pub fn create(&self, hint: &str, text: &str) -> Result<ScriptInfo, ScriptStoreError> {
        check_text(text)?;
        let _one = lock();
        self.ensure_dir()?;
        if self.names(false)?.len() >= MAX_SCRIPTS {
            return Err(ScriptStoreError::Full);
        }
        let base = name_from_hint(hint);
        let tmp = self.write_temp(text)?;
        let mut result = Err(ScriptStoreError::Exists);
        for n in 1..=MAX_SCRIPTS + 1 {
            let name = if n == 1 {
                base.clone()
            } else {
                format!("{base}-{n}")
            };
            let path = self.file(&name)?;
            // A hard link never replaces anything under the name.
            match std::fs::hard_link(&tmp, &path) {
                Ok(()) => {
                    result = Ok(info(&name, text, modified_of(&path)));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    result = Err(io_err(&e));
                    break;
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
        sync_dir(&self.dir);
        result
    }

    /// Whether `path` is a plain file (`NotFound` when nothing is there).
    fn plain(path: &Path) -> Result<(), ScriptStoreError> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => Ok(()),
            Ok(_) => Err(ScriptStoreError::NotPlain),
            Err(e) => Err(io_err(&e)),
        }
    }

    /// Renames script `from` to `to`, never over another script.
    pub fn rename(&self, from: &str, to: &str) -> Result<(), ScriptStoreError> {
        let src = self.file(from)?;
        let dst = self.file(to)?;
        let _one = lock();
        Self::plain(&src)?;
        if from == to {
            return Ok(());
        }
        match std::fs::hard_link(&src, &dst) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ScriptStoreError::Exists);
            }
            Err(e) => return Err(io_err(&e)),
        }
        if let Err(e) = std::fs::remove_file(&src) {
            // Both names hold the text now; the new one goes again.
            let _ = std::fs::remove_file(&dst);
            return Err(io_err(&e));
        }
        sync_dir(&self.dir);
        Ok(())
    }

    /// Deletes script `name` (a link under its name is removed, never its
    /// target).
    pub fn delete(&self, name: &str) -> Result<(), ScriptStoreError> {
        let path = self.file(name)?;
        let _one = lock();
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => return Err(ScriptStoreError::NotPlain),
            Ok(_) => {}
            Err(e) => return Err(io_err(&e)),
        }
        std::fs::remove_file(&path).map_err(|e| io_err(&e))?;
        sync_dir(&self.dir);
        Ok(())
    }

    /// The file of script `name` (for Reveal), if it is a plain file.
    pub fn path_of(&self, name: &str) -> Result<PathBuf, ScriptStoreError> {
        let path = self.file(name)?;
        Self::plain(&path)?;
        Ok(path)
    }

    /// Copies the plain local file `src` in as a new script named after it
    /// (see [`create`](Self::create)). The file is read once, within the
    /// cap; nothing ever runs from `src`.
    pub fn import(&self, src: &Path) -> Result<ScriptInfo, ScriptStoreError> {
        let (text, _) = read_text(src)?;
        let hint = src
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.create(&hint, &text)
    }
}

/// Script `name`'s text and SHA-256 as saved now, for a run (decision 4).
pub(crate) fn read_for_run(dir: &Path, name: &str) -> Result<(String, String), ScriptStoreError> {
    let (text, facts) = ScriptStore::new(dir.to_path_buf()).load(name)?;
    Ok((text, facts.sha256))
}

fn refused(title: &str, e: &ScriptStoreError) -> UserError {
    uerr(title, e.to_string(), "")
}

/// Runs a script store command on a blocking worker. Without a `request`
/// a refusal is an `Event::Error`; with one, the outcome (a new script's
/// name included) is its `Event::ScriptDone`.
pub(crate) fn handle(core: &SharedCore, request: Option<u64>, cmd: ScriptCommand) {
    let c = core.clone();
    tokio::spawn(async move {
        let worker = c.clone();
        let done = tokio::task::spawn_blocking(move || {
            let store = ScriptStore::new(worker.paths.scripts.clone());
            run(&worker, &store, cmd)
        })
        .await
        .unwrap_or_else(|_| Err(uerr("Couldn't change the scripts", "Try again.", "")));
        match (request, done) {
            (Some(request), Ok(Some(info))) => c.emit(Event::ScriptDone {
                request,
                result: Ok(info),
            }),
            (Some(request), Err(e)) => c.emit(Event::ScriptDone {
                request,
                result: Err(e),
            }),
            (_, Ok(_)) => {}
            (None, Err(e)) => c.error(e),
        }
    });
}

/// Runs `cmd`; the saved, created, imported or renamed script's facts, if
/// any.
fn run(
    core: &SharedCore,
    store: &ScriptStore,
    cmd: ScriptCommand,
) -> Result<Option<ScriptInfo>, UserError> {
    let changed = match cmd {
        ScriptCommand::Load(name) => {
            let (text, facts) = store
                .load(&name)
                .map_err(|e| refused("Couldn't open the script", &e))?;
            core.emit(Event::ScriptText {
                name,
                text: ScriptSource(text),
                sha256: facts.sha256,
            });
            return Ok(None);
        }
        ScriptCommand::List => None,
        ScriptCommand::Save { name, text } => Some(
            store
                .save(&name, &text)
                .map_err(|e| refused("Couldn't save the script", &e))?,
        ),
        ScriptCommand::Create { hint, text } => Some(
            store
                .create(&hint, &text)
                .map_err(|e| refused("Couldn't create the script", &e))?,
        ),
        ScriptCommand::Rename { from, to } => {
            store
                .rename(&from, &to)
                .map_err(|e| refused("Couldn't rename the script", &e))?;
            // Every window follows the new name (fix round 1, m-1).
            core.emit(Event::ScriptRenamed {
                from,
                to: to.clone(),
            });
            // The facts under the new name, for the pane that asked; the
            // request is always answered, a failed read back too (m-2).
            match store.load(&to) {
                Ok((_, facts)) => Some(facts),
                Err(e) => {
                    // The list still shows the new name.
                    if let Ok(list) = store.list() {
                        core.emit(Event::Scripts(list));
                    }
                    return Err(refused("Renamed the script, but couldn't read it back", &e));
                }
            }
        }
        ScriptCommand::Delete(name) => {
            store
                .delete(&name)
                .map_err(|e| refused("Couldn't delete the script", &e))?;
            None
        }
        ScriptCommand::Import(path) => Some(
            store
                .import(&path)
                .map_err(|e| refused("Couldn't open the script file", &e))?,
        ),
        ScriptCommand::Reveal(name) => {
            let path = store
                .path_of(&name)
                .map_err(|e| refused("Couldn't show the script file", &e))?;
            if !aemu_platform::reveal_in_file_manager(&path) {
                return Err(uerr(
                    "Couldn't show the script file",
                    "Open the folder yourself.",
                    "",
                ));
            }
            return Ok(None);
        }
    };
    let list = store
        .list()
        .map_err(|e| refused("Couldn't list the scripts", &e))?;
    core.emit(Event::Scripts(list));
    Ok(changed)
}

#[cfg(test)]
#[path = "scripts_tests.rs"]
mod tests;
