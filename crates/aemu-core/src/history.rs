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
    Add(String),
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
                    HistoryKind::Adb => crate::ToolUpdate::AdbHistory(lines),
                    HistoryKind::Shell => crate::ToolUpdate::ShellHistory(lines),
                };
                crate::tools::emit(core, &id, update);
            }
            Ok(None) => {}
            Err(_) => tracing::warn!("the command history task failed"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct History {
    lines: Vec<String>,
    path: Option<PathBuf>,
    kind: HistoryKind,
}

/// `am` flags that carry extra data (values the secret rules can't see).
const EXTRA_FLAGS: [&str; 17] = [
    "-e", "--es", "--ei", "--ez", "--el", "--ef", "--eu", "--esa", "--eia", "--ela", "--efa",
    "--ecn", "--esn", "--bind", "-d", "--data", "--extra",
];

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
    // Anything shaped like a key or token.
    line.split_whitespace().any(|w| {
        w.len() >= 24
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b))
    })
}

/// What of `line` may be written: nothing for a refused line; for a command
/// whose arguments are free data (`input text`, `settings put`, `content
/// insert`, `am start` with extras ...) only the command up to its verb;
/// otherwise the whole line. Memory keeps the full line either way.
fn persist_form(line: &str) -> Option<String> {
    if refused(line) {
        return None;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let Some(shell) = words.iter().position(|w| *w == "shell") else {
        return Some(line.to_string());
    };
    let rest = &words[shell + 1..];
    // The number of words to keep (up to and including the verb), when the
    // line has more than that and is one of the risky kinds.
    let keep = match rest {
        ["input", "text", ..] => Some(2),
        ["locksettings", ..] => Some(1),
        ["cmd", "lock_settings", ..] => Some(2),
        ["settings", "put", ..] => Some(2),
        ["content", "insert" | "update" | "call" | "delete", ..] => Some(2),
        [
            "am",
            "start" | "broadcast" | "startservice" | "instrument",
            args @ ..,
        ] if args.iter().any(|a| EXTRA_FLAGS.contains(a)) => Some(2),
        _ => None,
    };
    match keep {
        Some(n) if rest.len() > n => Some(words[..shell + 1 + n].join(" ")),
        _ => Some(line.to_string()),
    }
}

/// What of `line` of a history of `kind` may be written (see [`persist_form`]).
/// A Shell tab line is what follows `shell` in an adb tab line, so it goes
/// through the same filter.
fn persist_line(kind: HistoryKind, line: &str) -> Option<String> {
    match kind {
        HistoryKind::Adb => persist_form(line),
        HistoryKind::Shell => persist_form(&format!("shell {line}"))
            .and_then(|l| l.strip_prefix("shell ").map(str::to_string)),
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
        History {
            lines: read_lines(&path),
            path: Some(path),
            kind,
        }
    }

    /// Removes the saved file and any leftover temporary file of `kind`
    /// under `dir`, without reading it.
    pub fn forget(dir: &Path, kind: HistoryKind) {
        remove_files(&dir.join("history").join(kind.file_name()));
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
        if let Some(path) = &self.path {
            remove_files(path);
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
        crate::settings::write_private(&tmp, text.as_bytes())
            .and_then(|()| crate::tools::make_private(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }
}

/// Removes the history file `path` and its leftover temporary files
/// (`<name>.<pid>-<n>.tmp`). A failure is logged without any text.
fn remove_files(path: &Path) {
    let warn = |e: std::io::Error| {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!("couldn't remove a command history file: {}", e.kind());
        }
    };
    if let Err(e) = std::fs::remove_file(path) {
        warn(e);
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let f = e.file_name();
        let f = f.to_string_lossy();
        if f.starts_with(&format!("{name}.")) && f.ends_with(".tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// The lines of the history file; nothing for a missing, too big, unreadable
/// or non-text file.
fn read_lines(path: &Path) -> Vec<String> {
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

    #[test]
    fn risky_verbs_keep_only_the_command_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        for line in [
            "shell input text hunter22",
            "shell settings put global a b",
            "shell content update --uri content://x --bind a:i:1",
            "shell content call --uri content://x --method m",
            "shell cmd lock_settings foo",
            "shell am start -n a/.B --es name value",
            "shell am start -n a/.B -d http://x/y",
            "shell am broadcast -a X --ei n 1",
            "shell am start -n a/.B",
            "shell pm list packages",
        ] {
            h.add(line);
        }
        let text = written(dir.path());
        assert_eq!(
            text,
            "shell input text\nshell settings put\nshell content call\nshell cmd lock_settings\nshell am start\nshell am start\nshell am broadcast\nshell am start -n a/.B\nshell pm list packages\n"
        );
        assert!(!text.contains("hunter22"));
        // Memory keeps the full line for the arrow keys.
        assert_eq!(h.lines()[0], "shell input text hunter22");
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
            "shell echo AAAAAAAAAAAAAAAAAAAAAAAA",
            "shell echo abcdEFGH0123+/=_-abcdEFGH0123",
        ] {
            h.add(line);
        }
        assert_eq!(written(dir.path()), "", "nothing from the list is written");
        assert_eq!(h.lines().len(), 15, "all stay in memory");
        h.add("shell echo AAAAAAAAAAAAAAAAAAAAAAA");
        assert_eq!(written(dir.path()), "shell echo AAAAAAAAAAAAAAAAAAAAAAA\n");
    }

    #[test]
    fn shell_lines_are_filtered_like_the_adb_tabs_shell_lines() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("history").join("shell.txt");
        let mut h = History::open(dir.path(), HistoryKind::Shell);
        for line in [
            "ls -l /sdcard",
            "input text hunter22",
            "setprop x password=hunter2",
            "locksettings set-pin 1234",
            "am start -n a/.B -e token xyz",
            "settings put global a b",
            "echo shell input text x",
        ] {
            h.add(line);
        }
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(
            text,
            "ls -l /sdcard\ninput text\nsettings put\necho shell input text x\n"
        );
        assert!(!text.contains("hunter2"));
        assert_eq!(h.lines().len(), 7, "memory keeps every line");
        assert!(
            !dir.path().join("history").join("adb.txt").exists(),
            "its own file"
        );
    }

    #[test]
    fn forget_removes_the_file_and_a_leftover_temporary_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = History::open(dir.path(), HistoryKind::Adb);
        h.add("devices");
        let leftover = dir.path().join("history").join("adb.txt.123-4.tmp");
        std::fs::write(&leftover, "shell input text hunter22\n").unwrap();
        History::forget(dir.path(), HistoryKind::Adb);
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
            h.add(&format!("shell echo {i} {}", "x ".repeat(1500)));
        }
        let len = std::fs::metadata(file_of(dir.path())).unwrap().len() as usize;
        assert!(len <= MAX_FILE_BYTES, "{len}");
        let back = History::open(dir.path(), HistoryKind::Adb);
        assert!(back.lines().last().unwrap().starts_with("shell echo 199 "));
        // A huge file from outside is not read whole.
        std::fs::write(file_of(dir.path()), vec![b'a'; MAX_FILE_BYTES * 3]).unwrap();
        assert!(
            History::open(dir.path(), HistoryKind::Adb)
                .lines()
                .is_empty()
        );
    }
}
