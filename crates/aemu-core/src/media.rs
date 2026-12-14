//! Screenshots (gRPC PNG) and screen recordings (emulator console), saved to
//! `<Pictures>/AndroidEmulator/<id>-<YYYYMMDD-HHMMSS>.<ext>`.

use crate::Event;
use crate::state::{Recording, SharedCore, not_running, uerr};
use aemu_emulator::{ConsoleClient, RunState};
use aemu_sdk::UserError;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long to wait for the emulator to finish writing a recording.
const RECORDING_FLUSH: Duration = Duration::from_secs(10);

/// `YYYYMMDD-HHMMSS` (UTC) for file names.
pub(crate) fn timestamp() -> String {
    // `2026-12-14T01:01:01Z` -> `20261214-010101`
    let t: String = aemu_avd::meta::now_rfc3339()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let digits = t.trim_end_matches('Z');
    match digits.split_once('T') {
        Some((date, time)) => format!("{date}-{time}"),
        None => digits.to_string(),
    }
}

/// `<Pictures>/AndroidEmulator`.
fn output_dir(core: &SharedCore) -> PathBuf {
    let pictures = core.knobs.pictures_dir.clone().unwrap_or_else(|| {
        directories::UserDirs::new()
            .and_then(|u| u.picture_dir().map(Path::to_path_buf))
            .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().join("Pictures")))
            .unwrap_or_else(|| PathBuf::from("Pictures"))
    });
    pictures.join("AndroidEmulator")
}

/// A path in `dir` named `<stem>.<ext>` that does not exist yet (adds `-2`,
/// `-3`, ... if needed).
fn free_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let mut p = dir.join(format!("{stem}.{ext}"));
    let mut n = 2;
    while p.exists() {
        p = dir.join(format!("{stem}-{n}.{ext}"));
        n += 1;
    }
    p
}

fn save_error(e: impl std::fmt::Display) -> UserError {
    uerr(
        "Couldn't save the file",
        "Check that your Pictures folder exists and is writable.",
        e.to_string(),
    )
}

pub(crate) async fn screenshot(core: SharedCore, id: String) -> Result<(), UserError> {
    let client = core.client(&id)?;
    let png = client.screenshot_png().await.map_err(|e| {
        uerr(
            "Couldn't take a screenshot",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    let dir = output_dir(&core);
    std::fs::create_dir_all(&dir).map_err(save_error)?;
    let path = free_path(&dir, &format!("{id}-{}", timestamp()), "png");
    std::fs::write(&path, png).map_err(save_error)?;
    core.emit(Event::Saved {
        what: "Screenshot".into(),
        path,
    });
    Ok(())
}

/// A whitespace-free folder for the console to record into (the console
/// command can't carry spaces): `<temp>/aemu-rec-<pid>`.
fn staging_dir() -> Result<PathBuf, UserError> {
    let dir = std::env::temp_dir().join(format!("aemu-rec-{}", std::process::id()));
    let text = dir.to_string_lossy();
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(uerr(
            "Can't record on this computer",
            "The temporary folder's path contains spaces, which the emulator's recorder \
             doesn't accept. Set TMPDIR (macOS) or TEMP (Windows) to a folder without spaces.",
            format!("temporary folder: {text}"),
        ));
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&dir).map_err(save_error)?;
    Ok(dir)
}

async fn console(core: &SharedCore, port: u16) -> Result<ConsoleClient, UserError> {
    let home = core
        .console_token_home()
        .ok_or_else(|| uerr("Can't reach the emulator console", "", "no home folder"))?;
    ConsoleClient::connect_with_home(port, &home)
        .await
        .map_err(|e| {
            uerr(
                "Can't reach the emulator console",
                "Try again in a moment.",
                e.to_string(),
            )
        })
}

fn console_port(core: &SharedCore, id: &str) -> Result<(u16, bool), UserError> {
    let live = core.live();
    match live.get(id) {
        Some(l) if l.state == RunState::Running => l
            .console_port
            .map(|p| (p, l.recording.is_some()))
            .ok_or_else(|| not_running(id)),
        _ => Err(not_running(id)),
    }
}

pub(crate) async fn start_recording(core: SharedCore, id: String) -> Result<(), UserError> {
    let (port, recording) = console_port(&core, &id)?;
    if recording {
        return Err(uerr(
            "Already recording",
            "Stop the current recording first.",
            "",
        ));
    }
    let file = free_path(&staging_dir()?, &format!("{id}-{}", timestamp()), "webm");
    let mut c = console(&core, port).await?;
    c.start_recording(&file).await.map_err(|e| {
        uerr(
            "Couldn't start recording",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    if let Some(l) = core.live().get_mut(&id) {
        l.recording = Some(Recording { staging: file });
    }
    core.emit_devices();
    Ok(())
}

pub(crate) async fn stop_recording(core: SharedCore, id: String) -> Result<(), UserError> {
    let (port, _) = console_port(&core, &id)?;
    let staging = core
        .live()
        .get_mut(&id)
        .and_then(|l| l.recording.take())
        .map(|r| r.staging)
        .ok_or_else(|| uerr("Not recording", "", ""))?;
    core.emit_devices();
    let mut c = console(&core, port).await?;
    c.stop_recording().await.map_err(|e| {
        uerr(
            "Couldn't stop recording",
            "Try again in a moment.",
            e.to_string(),
        )
    })?;
    wait_for_file(&staging).await?;
    let dir = output_dir(&core);
    std::fs::create_dir_all(&dir).map_err(save_error)?;
    let name = staging
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| id.clone());
    let target = free_path(&dir, &name, "webm");
    move_file(&staging, &target).map_err(save_error)?;
    core.emit(Event::Saved {
        what: "Recording".into(),
        path: target,
    });
    Ok(())
}

/// Waits until the recording exists and its size has stopped changing.
async fn wait_for_file(path: &Path) -> Result<(), UserError> {
    let deadline = tokio::time::Instant::now() + RECORDING_FLUSH;
    let mut last = None;
    loop {
        let size = std::fs::metadata(path).ok().map(|m| m.len());
        if size.is_some_and(|s| s > 0) && size == last {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return match size {
                Some(s) if s > 0 => Ok(()),
                _ => Err(uerr(
                    "The recording wasn't saved",
                    "Try recording again.",
                    format!("{} was not written", path.display()),
                )),
            };
        }
        last = size;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Rename, or copy and remove when the folders are on different volumes.
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to)?;
    std::fs::remove_file(from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_has_file_name_form() {
        let t = timestamp();
        assert_eq!(t.len(), 15, "{t}");
        assert_eq!(&t[8..9], "-");
        assert!(t.chars().filter(|c| *c != '-').all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn free_path_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let a = free_path(dir.path(), "x", "png");
        assert_eq!(a, dir.path().join("x.png"));
        std::fs::write(&a, b"1").unwrap();
        assert_eq!(
            free_path(dir.path(), "x", "png"),
            dir.path().join("x-2.png")
        );
    }

    #[test]
    fn move_file_moves() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, b"data").unwrap();
        move_file(&a, &b).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read(&b).unwrap(), b"data");
    }
}
