//! A custom script run's output as plain text: one line per output line
//! (`HH:MM:SS.mmm  kind  text`, the host's local time on a 24-hour clock),
//! for the Output panel's "Copy all" and "Save as text…".
//!
//! The text came from the app under test: every line is made plain
//! ([`sanitize_line`]) before it is copied or written, and nothing of it is
//! ever logged. A save goes where the user chose in the OS dialog (which
//! asked before replacing a file); a name the host would act on by itself
//! gets `.txt` added, and such a renamed file never replaces anything.

use super::OutputLine;
use crate::sanitize_line;
use aemu_frida::OutputKind;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

/// What `Event::Saved` names a saved run output.
pub const SAVED_OUTPUT: &str = "Frida output";
/// The title of a failed save.
pub const OUTPUT_SAVE_FAILED: &str = "Couldn't save the output";

/// The Output panel's filter text, as typed. `Debug` shows its length only
/// (what a user filters for can be a secret).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct OutputFilter(pub String);

impl fmt::Debug for OutputFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
    }
}

/// The word a line's kind is shown with.
pub fn output_kind_word(kind: OutputKind) -> &'static str {
    match kind {
        OutputKind::Console => "log",
        OutputKind::Send => "send",
        OutputKind::Error => "error",
    }
}

/// `HH:MM:SS.mmm` of `at_ms` (ms since the Unix epoch) in this computer's
/// time zone, 24-hour.
pub fn output_clock(at_ms: i64) -> String {
    let unix = at_ms.div_euclid(1000);
    let local = unix + i64::from(aemu_platform::local_offset_secs(unix));
    let t = local.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t / 3600,
        t % 3600 / 60,
        t % 60,
        at_ms.rem_euclid(1000)
    )
}

/// The filter's words folded for a case-blind match (empty: everything).
fn folded(filter: &str) -> String {
    filter.trim().to_lowercase()
}

/// Whether `line`'s text holds `filter` (any case; an empty filter keeps
/// every line). Only the script's text is matched, never the time or kind.
pub fn output_matches(line: &OutputLine, filter: &str) -> bool {
    let needle = folded(filter);
    needle.is_empty() || line.text.to_lowercase().contains(&needle)
}

/// One line as text: its time, kind and plain text.
pub fn output_line_text(line: &OutputLine) -> String {
    format!(
        "{}  {}  {}",
        output_clock(line.at_ms),
        output_kind_word(line.kind),
        sanitize_line(&line.text, true)
    )
}

/// The lines that pass `filter`, one per line, ending with a newline.
pub fn output_text(lines: &[OutputLine], filter: &str) -> String {
    let mut out = String::new();
    for line in lines.iter().filter(|l| output_matches(l, filter)) {
        out.push_str(&output_line_text(line));
        out.push('\n');
    }
    out
}

/// Writes `text` to `dest`, or, when `dest`'s name is one the host acts on
/// by itself, to the same name with `.txt` added (never over an existing
/// file, as the OS dialog didn't ask about that name). The path written.
pub(crate) fn write_output(text: &str, dest: &Path) -> Result<PathBuf, String> {
    write_output_with(dest, |out| {
        out.write_all(text.as_bytes()).map_err(|e| e.to_string())
    })
}

/// [`write_output`] with the bytes from `write`: an owner-only temporary
/// file beside the destination, renamed over a plain name (a link there is
/// replaced, never followed; a failed write leaves the old file as it
/// was), or hard-linked to a renamed one (never over anything).
fn write_output_with(
    dest: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<(), String>,
) -> Result<PathBuf, String> {
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "The file name isn't usable.".to_owned())?;
    let safe = crate::tools::untar::defuse_auto_run(name.to_owned());
    let path = dest.with_file_name(&safe);
    if safe == name {
        crate::proxy::write_replacing(&path, write)?;
    } else {
        crate::proxy::write_new(&path, write)?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(at_ms: i64, kind: OutputKind, text: &str) -> OutputLine {
        OutputLine {
            at_ms,
            kind,
            text: text.into(),
        }
    }

    #[test]
    fn output_text_is_plain_filtered_and_24_hour() {
        let lines = [
            line(0, OutputKind::Console, "Script loaded"),
            line(1_500, OutputKind::Send, "token=\u{202e}abc\u{1b}[31m"),
            line(2_000, OutputKind::Error, "TypeError: boom"),
        ];
        let all = output_text(&lines, "");
        assert_eq!(all.lines().count(), 3, "{all}");
        assert!(
            !all.contains('\u{202e}') && !all.contains('\u{1b}'),
            "{all}"
        );
        assert!(all.contains("  send  token=abc"), "{all}");
        assert!(all.contains("  error  TypeError: boom"), "{all}");
        // The clock is HH:MM:SS.mmm, never AM/PM.
        let first = all.lines().next().unwrap();
        let clock = &first[..12];
        assert_eq!(clock.len(), 12);
        assert_eq!(&clock[2..3], ":");
        assert_eq!(&clock[8..9], ".");
        assert!(!all.contains("AM") && !all.contains("PM"));
        // The filter matches the text only, in any case.
        let some = output_text(&lines, "  BOOM ");
        assert_eq!(some.lines().count(), 1, "{some}");
        assert_eq!(output_text(&lines, "error").lines().count(), 1);
        assert_eq!(format!("{:?}", OutputFilter("secret".into())), "<6 bytes>");
    }

    #[test]
    fn write_output_adds_txt_to_auto_run_names_and_never_replaces_them() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("out.txt");
        std::fs::write(&plain, "old").unwrap();
        // The OS dialog asked before replacing a plain name.
        assert_eq!(write_output("new\n", &plain).unwrap(), plain);
        assert_eq!(std::fs::read_to_string(&plain).unwrap(), "new\n");
        // A name the host would run gets .txt, and never over a file.
        let cmd = dir.path().join("run.command");
        let written = write_output("x\n", &cmd).unwrap();
        assert_eq!(written, dir.path().join("run.command.txt"));
        assert!(!cmd.exists());
        assert!(write_output("y\n", &cmd).is_err(), "never replaces");
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "x\n");
    }

    /// Files in `dir` (temporary files left behind show up here).
    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        n.sort();
        n
    }

    #[cfg(unix)]
    #[test]
    fn write_output_replaces_a_link_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.path().join("out.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(write_output("new\n", &link).unwrap(), link);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        let meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(meta.file_type().is_file(), "the link was replaced");
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "new\n");
        // A renamed (auto-run) name never goes through a link either.
        let other = dir.path().join("other.txt");
        std::fs::write(&other, "keep too").unwrap();
        std::os::unix::fs::symlink(&other, dir.path().join("run.command.txt")).unwrap();
        assert!(write_output("x\n", &dir.path().join("run.command")).is_err());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep too");
        assert_eq!(
            names(dir.path()),
            ["other.txt", "out.txt", "run.command.txt", "target.txt"],
            "no temporary file is left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn written_output_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for name in ["out.txt", "run.bat"] {
            let path = write_output("x\n", &dir.path().join(name)).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
    }

    #[test]
    fn failed_write_leaves_the_old_file_intact() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out.txt");
        std::fs::write(&dest, "old").unwrap();
        let failed = write_output_with(&dest, |out| {
            out.write_all(b"partial").map_err(|e| e.to_string())?;
            Err("disk full".to_owned())
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "old");
        assert_eq!(names(dir.path()), ["out.txt"]);
    }
}
