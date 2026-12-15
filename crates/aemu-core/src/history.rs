//! The adb tab's command history. In memory by default; a history opened with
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

/// Runs `op` in the background, one at a time.
pub(crate) fn run(core: &crate::state::SharedCore, id: String, op: HistoryOp) {
    // Queued here, in the order the commands arrive; the tasks below take
    // them in that order, one at a time.
    core.history_queue
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push_back((id, op));
    let core = core.clone();
    tokio::spawn(async move {
        let _writing = core.history_write.lock().await;
        loop {
            let next = core
                .history_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front();
            let Some((id, op)) = next else {
                break;
            };
            run_one(&core, id, op).await;
        }
    });
}

async fn run_one(core: &crate::state::SharedCore, id: String, op: HistoryOp) {
    {
        let remember = core.settings().remember_history;
        let root = core.paths.root.clone();
        let done = tokio::task::spawn_blocking(move || {
            let mut h = if remember || op == HistoryOp::Clear {
                History::open(&root, HistoryKind::Adb)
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
                crate::tools::emit(core, &id, crate::ToolUpdate::AdbHistory(lines));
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
}

/// Argument shapes that carry values the secret rules can't recognise: `-e`
/// style `am` extras and `content --bind` values, PINs, passwords and tokens.
fn looks_private(line: &str) -> bool {
    const EXTRA_FLAGS: [&str; 10] = [
        "-e", "--es", "--ei", "--ez", "--el", "--ef", "--eu", "--esa", "--eia", "--bind",
    ];
    let lower = line.to_ascii_lowercase();
    ["pin:", "pass", "token", "secret", "--bind"]
        .iter()
        .any(|w| lower.contains(w))
        || lower.split_whitespace().any(|w| EXTRA_FLAGS.contains(&w))
}

/// Whether `line` may be written to the file.
fn persistable(line: &str) -> bool {
    !crate::secrets::has_secret(line) && !looks_private(line)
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
        }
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
        if persistable(line) {
            self.save();
        }
    }

    /// Forgets every line and removes the file.
    pub fn clear(&mut self) {
        self.lines.clear();
        if let Some(path) = &self.path
            && let Err(e) = std::fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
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
            match crate::tools::create_private_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            crate::tools::make_private(dir)?;
        }
        let mut kept: Vec<&str> = vec![];
        let mut bytes = 0;
        for l in self.lines.iter().rev().filter(|l| persistable(l)) {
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
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        crate::settings::write_private(&tmp, text.as_bytes())
            .and_then(|()| crate::tools::make_private(&tmp))
            .and_then(|()| std::fs::rename(&tmp, path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })
    }
}

/// The lines of the history file; nothing for a missing, too big, unreadable
/// or non-text file.
fn read_lines(path: &Path) -> Vec<String> {
    let Ok(meta) = std::fs::metadata(path) else {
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
            "shell am start -n a/.B --es name value",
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
            h.add(&format!("shell echo {i} {}", "x".repeat(3000)));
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
