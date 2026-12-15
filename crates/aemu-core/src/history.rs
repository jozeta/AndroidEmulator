//! The adb and Shell tabs' command histories. In memory by default; a history opened with
//! [`History::open`] is also kept in `<data>/history/<kind>.txt` (owner-only).
//! The core opens one only when the user turned "Remember command history" on.
//!
//! Typed lines can hold secrets (a token in `am start -e`, a PIN in
//! `content insert --bind`): a line that looks like one is kept in memory only
//! and never written, and no history text is logged.

use std::path::{Path, PathBuf};

/// The most lines kept.
pub const MAX_LINES: usize = 500;
/// The most bytes of one line (longer ones are cut).
pub const MAX_LINE_BYTES: usize = 4096;
/// The most bytes in the history file (the oldest lines go first).
pub const MAX_FILE_BYTES: usize = 256 * 1024;

/// Which tab a history belongs to (its file name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryKind {
    Adb,
    Shell,
}

impl HistoryKind {
    fn file_name(self) -> &'static str {
        match self {
            HistoryKind::Adb => "adb.txt",
            HistoryKind::Shell => "shell.txt",
        }
    }
}

/// What the adb tab asks of the saved history (answered, for `Load`, with
/// `ToolUpdate::AdbHistory`). Nothing is read or written unless the setting
/// "Remember command history" is on; `Clear` always removes the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryOp {
    Load,
    Add(crate::Content<String>),
    Clear,
}

/// Runs `op` on the history of `kind` in the background, one at a time.
pub(crate) fn run(core: &crate::state::SharedCore, id: String, kind: HistoryKind, op: HistoryOp) {
    // Queued here, in the order the commands arrive; the tasks below take
    // them in that order, one at a time.
    core.history_queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push_back((id, kind, op));
    let core = core.clone();
    tokio::spawn(async move {
        let _writing = core.history_write.lock().await;
        loop {
            let next = core
                .history_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front();
            let Some((id, kind, op)) = next else {
                break;
            };
            run_one(&core, id, kind, op).await;
        }
    });
}

async fn run_one(core: &crate::state::SharedCore, id: String, kind: HistoryKind, op: HistoryOp) {
    {
        let remember = core.settings().remember_history;
        let root = core.paths.root.clone();
        let done = tokio::task::spawn_blocking(move || {
            let mut h = if remember || op == HistoryOp::Clear {
                History::open(&root, kind)
            } else {
                History::in_memory()
            };
            match op {
                HistoryOp::Load => Some(h.lines().to_vec()),
                HistoryOp::Add(line) => {
                    h.add(&line);
                    None
                }
                HistoryOp::Clear => {
                    h.clear();
                    None
                }
            }
        })
        .await;
        match done {
            Ok(Some(lines)) => {
                let update = match kind {
                    HistoryKind::Adb => crate::ToolUpdate::AdbHistory(lines.into()),
                    HistoryKind::Shell => crate::ToolUpdate::ShellHistory(lines.into()),
                };
                crate::tools::emit(core, &id, update);
            }
            Ok(None) => {}
            Err(_) => tracing::warn!("the command history task failed"),
        }
    }
}

#[derive(Clone)]
pub struct History {
    lines: Vec<String>,
    path: Option<PathBuf>,
    kind: HistoryKind,
}

// Typed commands may hold secrets: Debug shows how many, never which.
impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("History")
            .field("lines", &format_args!("{} lines", self.lines.len()))
            .field("saved", &self.path.is_some())
            .field("kind", &self.kind)
            .finish()
    }
}

/// Whether `line` can't be written at all: it holds, or asks for, a secret.
fn refused(line: &str) -> bool {
    if crate::secrets::has_secret(line) {
        return true;
    }
    let lower = line.to_ascii_lowercase();
    const WORDS: [&str; 18] = [
        "pin:",
        "pass",
        "token",
        "secret",
        "--bind",
        "set-pin",
        "set-password",
        "--ela",
        "--efa",
        "--extra",
        "--arg",
        "basic ",
        "?sid=",
        "&sid=",
        "?auth=",
        "&auth=",
        "?key=",
        "&key=",
    ];
    const PARAMS: [&str; 6] = [
        "?session=",
        "&session=",
        "?code=",
        "&code=",
        "?token=",
        "&token=",
    ];
    if WORDS.iter().chain(PARAMS.iter()).any(|w| lower.contains(w)) {
        return true;
    }
    // `scheme://user:password@host`.
    let mut rest = lower.as_str();
    while let Some(i) = rest.find("://") {
        rest = &rest[i + 3..];
        let authority = rest.split(['/', ' ', '\t']).next().unwrap_or("");
        if authority.contains('@') {
            return true;
        }
    }
    // Anything shaped like a key or token: a long run of key characters
    // anywhere (inside a word, next to quotes or punctuation).
    let mut run = 0;
    for b in line.bytes() {
        if b.is_ascii_alphanumeric() || b"+/=_-".contains(&b) {
            run += 1;
            if run >= 24 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// The adb commands a history line may start with (after an optional
/// lower-case `adb`); any other first word is not written at all.
const ADB_VERBS: [&str; 20] = [
    "shell",
    "exec-out",
    "exec-in",
    "devices",
    "get-state",
    "get-serialno",
    "version",
    "logcat",
    "bugreport",
    "install",
    "install-multiple",
    "uninstall",
    "pull",
    "push",
    "forward",
    "reverse",
    "root",
    "unroot",
    "reboot",
    "wait-for-device",
];

/// The adb commands whose plain arguments are written too.
const SAFE_ADB_VERBS: [&str; 8] = [
    "devices",
    "get-state",
    "get-serialno",
    "version",
    "logcat",
    "root",
    "unroot",
    "reboot",
];

/// The device commands that may be named in a written line. A first word
/// that isn't one of these (a password typed at a prompt, an assignment, a
/// typo) is never written.
const KNOWN_DEVICE_VERBS: [&str; 52] = [
    "am",
    "awk",
    "cat",
    "cd",
    "chmod",
    "chown",
    "cmd",
    "content",
    "cp",
    "date",
    "df",
    "dumpsys",
    "echo",
    "env",
    "find",
    "getprop",
    "grep",
    "head",
    "id",
    "ifconfig",
    "input",
    "ip",
    "kill",
    "locksettings",
    "logcat",
    "ls",
    "mkdir",
    "monkey",
    "mv",
    "netstat",
    "pidof",
    "pm",
    "printenv",
    "ps",
    "rm",
    "run-as",
    "screencap",
    "screenrecord",
    "service",
    "settings",
    "setprop",
    "sh",
    "sleep",
    "stat",
    "su",
    "tail",
    "top",
    "touch",
    "uname",
    "wc",
    "whoami",
    "wm",
];

/// Characters that make a line more than words: the shell could run
/// something else, or read something else, on the device.
const SHELL_META: &[char] = &[
    ';', '&', '|', '<', '>', '$', '`', '(', ')', '{', '}', '*', '?', '!', '#', '\\', '\n', '\r',
];

/// A word that is only name-like characters (no quotes, spaces or shell
/// syntax).
fn plain_argument(w: &str) -> bool {
    (1..=128).contains(&w.len())
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:,=+@%-".contains(&b))
}

/// Whether `words` (a device command) only reads: the verb is on the safe
/// list.
fn safe_device_command(words: &[String]) -> bool {
    let w = |i: usize| words.get(i).map(String::as_str);
    match w(0) {
        Some(
            "dumpsys" | "getprop" | "ps" | "ls" | "cat" | "logcat" | "id" | "whoami" | "uname"
            | "df" | "top",
        ) => true,
        Some("pm") => w(1) == Some("list"),
        Some("wm") => w(1) == Some("size"),
        Some("settings") => w(1) == Some("get"),
        Some("cmd") => w(1) == Some("package") && w(2) == Some("list"),
        _ => false,
    }
}

/// The command name at the start of `word`: its plain leading part, when
/// nothing but shell syntax (`ls;`) follows it. `None` for an assignment
/// (`A=S`), a substitution or an empty word.
fn verb_of(word: &str) -> Option<&str> {
    let end = word
        .find(|c: char| !(c.is_ascii_alphanumeric() || "._/-".contains(c)))
        .unwrap_or(word.len());
    let (verb, tail) = word.split_at(end);
    let ok = !verb.is_empty()
        && verb.len() <= 64
        && tail.chars().next().is_none_or(|c| SHELL_META.contains(&c));
    ok.then_some(verb)
}

/// What of a device command (`device`, typed as `raw`) may be written:
/// the whole text when the verb only reads, every word is plain and the line
/// has no shell syntax; otherwise `<lead><verb>` and an ellipsis when more
/// was typed, where `lead` is what precedes it in the adb tab's line. Nothing
/// when the verb isn't a known command (`None`): the caller decides what to
/// write then.
fn device_form(lead: &str, raw: &str, device: &[String], all_plain: bool) -> Option<String> {
    let verb = verb_of(device.first()?)?;
    if !KNOWN_DEVICE_VERBS.contains(&verb) {
        return None;
    }
    if safe_device_command(device) && !raw.contains(SHELL_META) && all_plain {
        Some(raw.to_string())
    } else if device.len() == 1 && !raw.contains(SHELL_META) {
        Some(format!("{lead}{verb}"))
    } else {
        Some(format!("{lead}{verb} \u{2026}"))
    }
}

/// What of an adb tab `line` may be written, under one strict grammar:
/// nothing unless it starts with an allowed adb command (and a lower-case
/// optional `adb`); the whole line only for a reading command whose words
/// are all plain and that has no shell syntax; otherwise the command (and the
/// device command, if it is a known one) and an ellipsis. Memory keeps the
/// full line either way.
fn persist_form(line: &str) -> Option<String> {
    if refused(line) {
        return None;
    }
    let words = crate::tools::split_line(line).ok()?;
    // What the runner will see: quotes gone.
    if refused(&words.join(" ")) {
        return None;
    }
    let first = usize::from(words.first().is_some_and(|w| w == "adb"));
    let verb = words.get(first).map(String::as_str)?;
    if !ADB_VERBS.contains(&verb) {
        return None;
    }
    let lead = if first == 1 { "adb " } else { "" };
    let rest = &words[first + 1..];
    if matches!(verb, "shell" | "exec-out" | "exec-in") {
        let mut i = 0;
        if verb == "shell" {
            while let Some(o) = rest.get(i).map(String::as_str) {
                match o {
                    "-e" => i += 2,
                    "-n" | "-T" | "-t" | "-tt" | "-x" => i += 1,
                    _ => break,
                }
            }
        }
        let device = rest.get(i..).unwrap_or(&[]);
        if device.is_empty() {
            return Some(format!("{lead}{verb}"));
        }
        let all_plain = rest.iter().all(|w| plain_argument(w));
        let lead_device = format!("{lead}{verb} ");
        return Some(
            device_form(&lead_device, line.trim(), device, all_plain)
                .unwrap_or_else(|| format!("{lead}{verb} \u{2026}")),
        );
    }
    let whole = SAFE_ADB_VERBS.contains(&verb)
        && !line.contains(SHELL_META)
        && rest.iter().all(|w| plain_argument(w));
    if whole {
        Some(line.trim().to_string())
    } else if rest.is_empty() {
        Some(format!("{lead}{verb}"))
    } else {
        Some(format!("{lead}{verb} \u{2026}"))
    }
}

/// What of `line` of a history of `kind` may be written (see [`persist_form`]).
/// A Shell tab line is a device command: the same rule applies to its words,
/// with no adb prefix, and a first word that isn't a known command is never
/// written.
fn persist_line(kind: HistoryKind, line: &str) -> Option<String> {
    match kind {
        HistoryKind::Adb => persist_form(line),
        HistoryKind::Shell => {
            if refused(line) {
                return None;
            }
            let words = crate::tools::split_line(line).ok()?;
            if refused(&words.join(" ")) {
                return None;
            }
            device_form(
                "",
                line.trim(),
                &words,
                words.iter().all(|w| plain_argument(w)),
            )
        }
    }
}

/// `line` trimmed and cut to [`MAX_LINE_BYTES`] on a character boundary.
fn clean(line: &str) -> &str {
    let mut line = line.trim();
    if line.len() > MAX_LINE_BYTES {
        let mut end = MAX_LINE_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line = line[..end].trim_end();
    }
    line
}

impl Default for History {
    fn default() -> Self {
        History::in_memory()
    }
}

impl History {
    /// A history that never touches the disk.
    pub fn in_memory() -> History {
        History {
            lines: vec![],
            path: None,
            kind: HistoryKind::Adb,
        }
    }

    /// The history saved under `dir` (`<dir>/history/<kind>.txt`, created
    /// owner-only). A missing, unreadable or damaged file gives an empty
    /// history.
    pub fn open(dir: &Path, kind: HistoryKind) -> History {
        let path = dir.join("history").join(kind.file_name());
        // What was saved goes through the write rule again: a file written
        // by hand or by an older build can't bring back a refused line.
        let mut lines: Vec<String> = Vec::new();
        for line in read_lines(&path) {
            if let Some(form) = persist_line(kind, &line)
                && lines.last() != Some(&form)
            {
                lines.push(form);
            }
        }
        History {
            lines,
            path: Some(path),
            kind,
        }
    }

    /// Removes the saved file and any leftover temporary file of `kind`
    /// under `dir`, without reading it.
    pub fn forget(dir: &Path, kind: HistoryKind) -> std::io::Result<()> {
        remove_files(&dir.join("history").join(kind.file_name()))
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Adds `line` (trimmed; empty lines and a repeat of the last line are
    /// dropped; cut at 4 096 bytes) and saves when the history has a file.
    pub fn add(&mut self, line: &str) {
        let line = clean(line);
        if line.is_empty() || self.lines.last().is_some_and(|l| l == line) {
            return;
        }
        self.lines.push(line.to_string());
        let over = self.lines.len().saturating_sub(MAX_LINES);
        self.lines.drain(..over);
        if persist_line(self.kind, line).is_some() {
            self.save();
        }
    }

    /// Forgets every line and removes the file.
    pub fn clear(&mut self) {
        self.lines.clear();
        if let Some(path) = &self.path
            && let Err(e) = remove_files(path)
        {
            tracing::warn!("couldn't remove the command history file: {}", e.kind());
        }
    }

    /// Writes the lines that may be written; a failure is logged without any
    /// history text.
    fn save(&self) {
        let Some(path) = &self.path else {
            return;
        };
        if let Err(e) = self.write(path) {
            tracing::warn!("couldn't save the command history: {}", e.kind());
        }
    }

    /// The newest writable lines within the byte cap, through a private
    /// temporary file.
    fn write(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            // Never write through a link in place of the folder.
            match std::fs::symlink_metadata(dir) {
                Ok(m) if !m.is_dir() => {
                    return Err(std::io::Error::other("the history path is not a folder"));
                }
                _ => {}
            }
            match crate::tools::create_private_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            crate::tools::make_private(dir)?;
        }
        let mut kept: Vec<String> = vec![];
        let mut bytes = 0;
        for l in self
            .lines
            .iter()
            .rev()
            .filter_map(|l| persist_line(self.kind, l))
        {
            bytes += l.len() + 1;
            if bytes > MAX_FILE_BYTES {
                break;
            }
            kept.push(l);
        }
        kept.reverse();
        let mut text = kept.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        // Never write through a link or onto a folder.
        match std::fs::symlink_metadata(path) {
            Ok(m) if !m.is_file() => {
                return Err(std::io::Error::other("the history path is not a file"));
            }
            _ => {}
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(
            ".{}-{}.tmp",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(tmp);
        crate::settings::write_private_new(&tmp, text.as_bytes())
            .and_then(|()| crate::tools::make_private(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }
}

/// Removes the history file `path` and its leftover temporary files
/// (`<name>.<pid>-<n>.tmp`). A failure is logged without any text.
/// Every file is tried; the first failure (other than "not there") is
/// returned.
fn remove_files(path: &Path) -> std::io::Result<()> {
    // Never delete through a link in place of the folder.
    if let Some(dir) = path.parent() {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if !m.is_dir() => {
                return Err(std::io::Error::other("the history path is not a folder"));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            _ => {}
        }
    }
    let mut first: Option<std::io::Error> = None;
    let mut note = |r: std::io::Result<()>| {
        if let Err(e) = r
            && e.kind() != std::io::ErrorKind::NotFound
            && first.is_none()
        {
            first = Some(e);
        }
    };
    note(std::fs::remove_file(path));
    if let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
        && let Ok(entries) = std::fs::read_dir(dir)
    {
        for e in entries.flatten() {
            let f = e.file_name();
            let f = f.to_string_lossy();
            if f.starts_with(&format!("{name}.")) && f.ends_with(".tmp") {
                note(std::fs::remove_file(e.path()));
            }
        }
    }
    first.map_or(Ok(()), Err)
}

/// The lines of the history file; nothing for a missing, too big, unreadable
/// or non-text file.
fn read_lines(path: &Path) -> Vec<String> {
    if let Some(dir) = path.parent()
        && !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    {
        return vec![];
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return vec![];
    };
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES as u64 {
        return vec![];
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return vec![];
    };
    if text.contains('\0') {
        return vec![];
    }
    let mut lines: Vec<String> = vec![];
    for l in text.lines().map(clean).filter(|l| !l.is_empty()) {
        if lines.last().is_none_or(|last| last != l) {
            lines.push(l.to_string());
        }
    }
    let over = lines.len().saturating_sub(MAX_LINES);
    lines.drain(..over);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::has_secret;

    #[test]
    fn debug_shows_how_many_lines_not_the_lines() {
        let mut h = History::in_memory();
        h.add("cat notes-hunter2.txt");
        let shown = format!("{h:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("1 lines"), "{shown}");
    }

    fn file_of(dir: &Path) -> PathBuf {
        dir.join("history").join("adb.txt")
    }

    #[test]
    fn history_trims_dedups_and_caps() {
        let mut h = History::in_memory();
        h.add("  devices  ");
        h.add("devices");
        h.add("   ");
        h.add("");
        assert_eq!(h.lines(), ["devices"]);
        h.add("shell id");
        h.add("devices");
        assert_eq!(h.lines(), ["devices", "shell id", "devices"]);
        for i in 0..MAX_LINES + 10 {
            h.add(&format!("c{i}"));
        }
        assert_eq!(h.lines().len(), MAX_LINES);
        assert_eq!(h.lines().last().map(String::as_str), Some("c509"));
        let mut h = History::in_memory();
        h.add(&"é".repeat(MAX_LINE_BYTES));
        assert!(h.lines()[0].len() <= MAX_LINE_BYTES);
        assert!(h.lines()[0].chars().all(|c| c == 'é'), "cut on a char");
    }

    #[test]
    fn in_memory_history_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::in_memory();
        h.add("devices");
        assert!(!dir.path().join("history").exists());
    }

    #[cfg(unix)]
    #[test]
    fn history_persists_with_private_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.add("devices");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("history")), 0o700);
        assert_eq!(mode(&file_of(dir.path())), 0o600);
        assert_eq!(
            std::fs::read_to_string(file_of(dir.path())).unwrap(),
            "devices\n"
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path().join("history"))
            .unwrap()
            .collect();
        assert_eq!(leftovers.len(), 1, "no temporary file stays");
    }

    /// A file written by hand (or by an older build) is read through the same
    /// rule as what is written: a line that may not be saved isn't loaded.
    #[test]
    fn loaded_lines_go_through_the_write_rule() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("history")).unwrap();
        std::fs::write(
            file_of(dir.path()),
            "devices\nshell echo password=hunter2\nshell cmd --ela x 1\nshell ls\n",
        )
        .unwrap();
        let lines = History::open(dir.path(), HistoryKind::Adb).lines().to_vec();
        assert!(
            lines
                .iter()
                .all(|l| !l.contains("hunter2") && !l.contains("--ela")),
            "{lines:?}"
        );
        assert!(lines.contains(&"devices".to_string()), "{lines:?}");
        assert!(lines.contains(&"shell ls".to_string()), "{lines:?}");
    }

    #[test]
    fn corrupt_history_file_opens_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("history")).unwrap();
        std::fs::write(file_of(dir.path()), [0xff, 0xfe, 0x00, b'a']).unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        assert!(h.lines().is_empty());
        h.add("devices");
        assert_eq!(
            History::open(dir.path(), HistoryKind::Adb).lines(),
            ["devices"]
        );
        // A directory where the file should be is not a crash either.
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(file_of(other.path())).unwrap();
        assert!(
            History::open(other.path(), HistoryKind::Adb)
                .lines()
                .is_empty()
        );
    }

    #[test]
    fn secret_lines_are_not_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.add("devices");
        let secret = "shell setprop x password=hunter2";
        assert!(has_secret(secret));
        h.add(secret);
        assert_eq!(h.lines().len(), 2, "still there for the arrow keys");
        let text = std::fs::read_to_string(file_of(dir.path())).unwrap();
        assert!(!text.contains("hunter2"), "{text:?}");
        assert_eq!(text, "devices\n");
        // Argument shapes the rules can't see are kept out too.
        for line in [
            "shell content insert --uri content://x --bind pin:s:1234",
            "shell am start -n a/.B -e token xyz",
        ] {
            h.add(line);
        }
        let text = std::fs::read_to_string(file_of(dir.path())).unwrap();
        assert_eq!(text, "devices\n");
        assert_eq!(
            History::open(dir.path(), HistoryKind::Adb).lines(),
            ["devices"]
        );
    }

    fn written(dir: &Path) -> String {
        std::fs::read_to_string(file_of(dir)).unwrap_or_default()
    }

    /// Adds `line` to a fresh history of `kind` and returns what was written.
    fn written_for(kind: HistoryKind, line: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), kind);
        h.add(line);
        assert_eq!(h.lines().len(), 1, "memory keeps {line}");
        let name = match kind {
            HistoryKind::Adb => "adb.txt",
            HistoryKind::Shell => "shell.txt",
        };
        std::fs::read_to_string(dir.path().join("history").join(name)).unwrap_or_default()
    }

    #[test]
    fn the_adb_tab_writes_whole_lines_only_for_plain_reading_commands() {
        let e = "\u{2026}";
        let cases: Vec<(&str, Option<String>)> = vec![
            // Reading commands with plain arguments: whole.
            (
                "shell pm list packages -f",
                Some("shell pm list packages -f".into()),
            ),
            (
                "shell dumpsys battery",
                Some("shell dumpsys battery".into()),
            ),
            ("shell getprop ro.x", Some("shell getprop ro.x".into())),
            (
                "shell settings get global x",
                Some("shell settings get global x".into()),
            ),
            (
                "shell cmd package list packages",
                Some("shell cmd package list packages".into()),
            ),
            ("shell wm size", Some("shell wm size".into())),
            ("shell cat /sdcard/x", Some("shell cat /sdcard/x".into())),
            ("shell logcat -d -e X", Some("shell logcat -d -e X".into())),
            ("devices", Some("devices".into())),
            ("adb devices", Some("adb devices".into())),
            ("logcat -d", Some("logcat -d".into())),
            ("reboot recovery", Some("reboot recovery".into())),
            // Other adb commands: the verb only.
            ("install a.apk", Some(format!("install {e}"))),
            ("push a /sdcard/", Some(format!("push {e}"))),
            ("pull /sdcard/a", Some(format!("pull {e}"))),
            ("forward tcp:80 tcp:81", Some(format!("forward {e}"))),
            ("reverse tcp:80 tcp:81", Some(format!("reverse {e}"))),
            (
                "uninstall com.example.notes",
                Some(format!("uninstall {e}")),
            ),
            // Anything else on the device: the adb verb and the device verb.
            (
                "shell input text hunter22",
                Some(format!("shell input {e}")),
            ),
            ("exec-out input text x", Some(format!("exec-out input {e}"))),
            ("exec-in input text x", Some(format!("exec-in input {e}"))),
            (
                "shell input keyboard text x",
                Some(format!("shell input {e}")),
            ),
            ("shell input -d 1 text x", Some(format!("shell input {e}"))),
            ("shell cmd input text x", Some(format!("shell cmd {e}"))),
            ("shell sh -c 'input text x'", Some(format!("shell sh {e}"))),
            ("shell -t input text X", Some(format!("shell input {e}"))),
            ("shell -n input text X", Some(format!("shell input {e}"))),
            ("shell -T input text X", Some(format!("shell input {e}"))),
            ("shell -x input text X", Some(format!("shell input {e}"))),
            ("shell -e ^ input text X", Some(format!("shell input {e}"))),
            ("shell su -c 'input text x'", Some(format!("shell su {e}"))),
            ("shell /system/bin/input text x", Some(format!("shell {e}"))),
            (
                "shell am start-activity -n a/.B --es k v",
                Some(format!("shell am {e}")),
            ),
            (
                "shell am --user 0 start -n a/.B -d x",
                Some(format!("shell am {e}")),
            ),
            (
                "shell settings --user 0 put global a b",
                Some(format!("shell settings {e}")),
            ),
            ("shell 'input' text x", Some(format!("shell input {e}"))),
            (
                "shell content call --uri content://x --method m",
                Some(format!("shell content {e}")),
            ),
            ("shell cat 'a b'", Some(format!("shell cat {e}"))),
            // Metacharacters after a safe verb: the verb only.
            ("shell ls; input text S", Some(format!("shell ls {e}"))),
            ("shell ls $(cat /x)", Some(format!("shell ls {e}"))),
            ("shell ls `id`", Some(format!("shell ls {e}"))),
            (
                "shell cat /x | input text S",
                Some(format!("shell cat {e}")),
            ),
            ("shell ls > /sdcard/x", Some(format!("shell ls {e}"))),
            ("shell ls & input text x", Some(format!("shell ls {e}"))),
            // An escaped space makes one word that isn't a command name.
            ("shell ls\\ -l", Some(format!("shell {e}"))),
            ("shell ls {a,b}", Some(format!("shell ls {e}"))),
            ("shell ls *", Some(format!("shell ls {e}"))),
            ("shell ls #x", Some(format!("shell ls {e}"))),
            // A verb that isn't a command we know, or has an assignment.
            ("shell A=S ls", Some(format!("shell {e}"))),
            ("shell hunter2", Some(format!("shell {e}"))),
            // Not an adb command of ours, or not in plain lower case.
            ("SHELL INPUT TEXT X", None),
            ("ADB devices", None),
            ("adb adb devices", None),
            ("dvices", None),
            ("hunter2", None),
            ("shell input text 'x", None),
        ];
        for (line, want) in cases {
            let want = want.map(|w| format!("{w}\n")).unwrap_or_default();
            assert_eq!(written_for(HistoryKind::Adb, line), want, "{line}");
        }
    }

    #[test]
    fn the_shell_tab_follows_the_same_rule_without_a_prefix() {
        let e = "\u{2026}";
        let cases: Vec<(&str, Option<String>)> = vec![
            ("ls -l /sdcard", Some("ls -l /sdcard".into())),
            ("input text hunter22", Some(format!("input {e}"))),
            ("ls; input text S", Some(format!("ls {e}"))),
            ("ls $(cat /x)", Some(format!("ls {e}"))),
            ("echo shell input text x", Some(format!("echo {e}"))),
            ("settings put global a b", Some(format!("settings {e}"))),
            // A bare word (a password typed at a prompt) or an assignment.
            ("hunter2", None),
            ("A=S ls", None),
            ("S3cr3tValue", None),
            // Secrets and requests for them.
            ("setprop x password=hunter2", None),
            ("locksettings set-pin 1234", None),
            ("am start -n a/.B -e token xyz", None),
        ];
        for (line, want) in cases {
            let want = want.map(|w| format!("{w}\n")).unwrap_or_default();
            assert_eq!(written_for(HistoryKind::Shell, line), want, "{line}");
        }
    }

    #[test]
    fn key_like_runs_inside_words_and_quotes_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        for line in [
            "shell cat x=AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "shell cat 'AAAAAAAAAAAAAAAAAAAAAAAA'",
            "shell cat \"a:AAAAAAAAAAAAAAAAAAAAAAAAB\"",
            "shell cat 'AAAAAAAAAAAA'AAAAAAAAAAAAAAAA",
        ] {
            let mut h = History::open(dir.path(), HistoryKind::Adb);
            h.clear();
            h.add(line);
            assert_eq!(written(dir.path()), "", "{line}");
        }
    }

    #[test]
    fn a_link_in_place_of_the_history_folder_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(other.path(), dir.path().join("history")).unwrap();
            let mut h = History::open(dir.path(), HistoryKind::Adb);
            h.add("shell id");
            assert_eq!(std::fs::read_dir(other.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn more_secret_shapes_are_not_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        for line in [
            "shell locksettings set-pin 1234",
            "shell cmd lock_settings set-password 9",
            "shell am start -n a/.B --ela k 1,2",
            "shell am start -n a/.B --efa k 1.0",
            "shell am start -n a/.B --extra k v",
            "shell run --arg secretish",
            "shell curl http://user:pw@host/x",
            "shell x http://h/p?sid=abc123",
            "shell x http://h/p?a=1&auth=abc",
            "shell x http://h/p?a=1&key=abc",
            "shell x http://h/p?a=1&session=abc",
            "shell x http://h/p?code=abc",
            "shell x Basic dXNlcjpwdw",
            "shell cat AAAAAAAAAAAAAAAAAAAAAAAA",
            "shell cat abcdEFGH0123+/=_-abcdEFGH0123",
        ] {
            h.add(line);
        }
        assert_eq!(written(dir.path()), "", "nothing from the list is written");
        assert_eq!(h.lines().len(), 15, "all stay in memory");
        h.add("shell cat AAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(written(dir.path()), "shell cat AAAAAAAAAAAAAAAAAAAAAAA\n");
    }

    #[cfg(unix)]
    #[test]
    fn forgetting_does_not_follow_a_link_in_place_of_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("adb.txt"), "keep\n").unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("history")).unwrap();
        assert!(History::forget(dir.path(), HistoryKind::Adb).is_err());
        assert!(other.path().join("adb.txt").exists());
    }

    #[test]
    fn forget_removes_the_file_and_a_leftover_temporary_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.add("devices");
        let leftover = dir.path().join("history").join("adb.txt.123-4.tmp");
        std::fs::write(&leftover, "shell input text hunter22\n").unwrap();
        History::forget(dir.path(), HistoryKind::Adb).unwrap();
        assert!(!file_of(dir.path()).exists() && !leftover.exists());
        // Clear does the same, also for a history that never loaded it.
        std::fs::write(&leftover, "x").unwrap();
        History::in_memory().clear();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.clear();
        assert!(!leftover.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_history_file_is_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "devices\n").unwrap();
        std::fs::create_dir_all(dir.path().join("history")).unwrap();
        std::os::unix::fs::symlink(&target, file_of(dir.path())).unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        assert!(h.lines().is_empty(), "not read through the link");
        h.add("shell id");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "devices\n");
    }

    #[test]
    fn history_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut h = History::open(dir.path(), HistoryKind::Adb);
            h.add("devices");
            h.add("shell id");
        }
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        assert_eq!(h.lines(), ["devices", "shell id"]);
        h.add("shell id");
        assert_eq!(h.lines().len(), 2, "a repeat of the last line is dropped");
        // The other kind has its own file.
        assert!(
            History::open(dir.path(), HistoryKind::Shell)
                .lines()
                .is_empty()
        );
    }

    #[test]
    fn clear_forgets_and_removes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.add("devices");
        h.clear();
        assert!(h.lines().is_empty());
        assert!(!file_of(dir.path()).exists());
        assert!(
            History::open(dir.path(), HistoryKind::Adb)
                .lines()
                .is_empty()
        );
    }

    #[test]
    fn the_file_is_capped_in_bytes_and_lines() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        for i in 0..200 {
            h.add(&format!(
                "shell cat {i} {}",
                ("x.".repeat(60) + " ").repeat(25)
            ));
        }
        let len = std::fs::metadata(file_of(dir.path())).unwrap().len() as usize;
        assert!(len <= MAX_FILE_BYTES, "{len}");
        let back = History::open(dir.path(), HistoryKind::Adb);
        assert!(back.lines().last().unwrap().starts_with("shell cat 199 "));
        // A huge file from outside is not read whole.
        std::fs::write(file_of(dir.path()), vec![b'a'; MAX_FILE_BYTES * 3]).unwrap();
        assert!(
            History::open(dir.path(), HistoryKind::Adb)
                .lines()
                .is_empty()
        );
    }
}
