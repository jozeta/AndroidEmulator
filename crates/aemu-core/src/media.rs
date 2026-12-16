//! Screenshots (gRPC PNG) and screen recordings (emulator console), saved to
//! `<Pictures>/AndroidEmulator/<id>-<YYYYMMDD-HHMMSS>.<ext>`.

use crate::Event;
use crate::state::{Recording, SharedCore, not_running, uerr};
use aemu_emulator::{ConsoleClient, ConsoleCommand, RunState, bare_name_required, scan_running};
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

/// `<base>/AndroidEmulator`, where `base` is `chosen` (tests), else the
/// user's own folder (`user`), else `<home>/<name>`. Never a relative path
/// (it would land in the working directory): if no absolute one is known,
/// the error says so.
fn app_folder(
    chosen: Option<PathBuf>,
    user: Option<PathBuf>,
    home: Option<PathBuf>,
    name: &str,
) -> Result<PathBuf, UserError> {
    let base = chosen
        .or_else(|| user.filter(|p| p.is_absolute()))
        .or_else(|| home.filter(|p| p.is_absolute()).map(|h| h.join(name)))
        .ok_or_else(|| {
            uerr(
                format!("Couldn't find your {name} folder"),
                "Check that your user folder exists, then try again.",
                "",
            )
        })?;
    Ok(base.join("AndroidEmulator"))
}

fn home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf())
}

/// `<Pictures>/AndroidEmulator`.
fn output_dir(core: &SharedCore) -> Result<PathBuf, UserError> {
    let user = directories::UserDirs::new();
    app_folder(
        core.knobs.pictures_dir.clone(),
        user.as_ref()
            .and_then(|u| u.picture_dir().map(Path::to_path_buf)),
        home_dir(),
        "Pictures",
    )
}

/// A path in `dir` named `<stem>.<ext>` that does not exist yet (adds `-2`,
/// `-3`, ... if needed).
pub(crate) fn free_path(dir: &Path, stem: &str, ext: &str) -> PathBuf {
    let mut p = dir.join(format!("{stem}.{ext}"));
    let mut n = 2;
    while p.exists() {
        p = dir.join(format!("{stem}-{n}.{ext}"));
        n += 1;
    }
    p
}

/// A host file name made from untrusted text (a package name, a device file
/// name): only letters, digits, `.`, `_`, `-` and spaces stay, everything
/// else becomes `_`; no leading dots or spaces (hidden files, options), no
/// trailing dots or spaces (Windows), at most 100 characters, never empty.
pub(crate) fn safe_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    let trimmed = cleaned.trim_matches(['.', ' ']);
    if trimmed.is_empty() {
        return "file".to_string();
    }
    // Windows device names (`CON`, `nul.txt`, `COM1`) can't be file names.
    let stem = trimmed.split('.').next().unwrap_or("").trim_end();
    if is_windows_device_name(stem) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn is_windows_device_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ["COM", "LPT"].iter().any(|p| {
            upper.strip_prefix(p).is_some_and(|n| {
                // The digits 1 to 9 and the superscripts ¹ ² ³ Windows also reserves.
                let mut chars = n.chars();
                matches!(
                    (chars.next(), chars.next()),
                    (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
                )
            })
        })
}

/// `<Downloads>/AndroidEmulator`: where exported APKs, app data and logs go.
pub(crate) fn exports_dir(core: &crate::state::Core) -> Result<PathBuf, UserError> {
    let user = directories::UserDirs::new();
    app_folder(
        core.knobs.exports_dir.clone(),
        user.as_ref()
            .and_then(|u| u.download_dir().map(Path::to_path_buf)),
        home_dir(),
        "Downloads",
    )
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
    let dir = output_dir(&core)?;
    std::fs::create_dir_all(&dir).map_err(save_error)?;
    let path = free_path(&dir, &format!("{id}-{}", timestamp()), "png");
    std::fs::write(&path, png).map_err(save_error)?;
    core.emit(Event::Saved {
        what: "Screenshot".into(),
        path,
    });
    Ok(())
}

/// A fresh, private, whitespace-free folder for the console to record into
/// (the console command can't carry spaces): `<temp>/<prefix>XXXXXX`,
/// created new (never an existing folder or link) and removed when dropped.
pub(crate) fn staging_dir(prefix: &str) -> Result<tempfile::TempDir, UserError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
    let dir = builder.tempdir().map_err(save_error)?;
    let text = dir.path().to_string_lossy();
    if text.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(uerr(
            "Can't record on this computer",
            "The temporary folder's path contains spaces, which the emulator's recorder \
             doesn't accept. Set TMPDIR (macOS) or TEMP (Windows) to a folder without spaces.",
            format!("temporary folder: {text}"),
        ));
    }
    Ok(dir)
}

/// Asks the console to write to `staging` (`make` builds the start
/// command). If this emulator takes only a bare file name (37.x), asks
/// again with a fresh random one, which it writes under the AVD's
/// `console_out/` (made owner-only first). Returns the file it writes.
pub(crate) async fn start_console_file(
    core: &SharedCore,
    id: &str,
    c: &mut ConsoleClient,
    staging: &Path,
    make: fn(PathBuf) -> ConsoleCommand,
) -> Result<PathBuf, String> {
    let e = match c.command(&make(staging.to_path_buf())).await {
        Ok(_) => return Ok(staging.to_path_buf()),
        Err(e) if bare_name_required(&e) => e,
        Err(e) => return Err(e.to_string()),
    };
    tracing::info!("the console of {id} takes only bare file names: {e}");
    let avd = crate::devices::find_avd(core, id).map_err(|e| e.details)?;
    let dir = avd.dir.join("console_out");
    aemu_platform::ensure_private_dir(&dir).map_err(|e| e.to_string())?;
    let ext = staging
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin");
    let name = bare_name(ext);
    c.command(&make(PathBuf::from(&name)))
        .await
        .map_err(|e| e.to_string())?;
    Ok(dir.join(name))
}

/// Whether `name` is one of ours in `console_out/`: `aemu-<16 hex
/// digits>.pcap` or `.webm` (see [`bare_name`]).
pub(crate) fn is_bare_recording(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("aemu-") else {
        return false;
    };
    let Some((hex, ext)) = rest.split_once('.') else {
        return false;
    };
    hex.len() == 16
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && matches!(ext, "pcap" | "webm")
}

/// Before a device starts nothing of ours records into its
/// `console_out/`: recordings left there (a crash, a killed app, a save
/// that failed) hold raw traffic or the screen, so they are removed. Only
/// regular files with our names go; links and other files stay.
pub(crate) fn sweep_console_out(avd_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(avd_dir.join("console_out")) else {
        return;
    };
    for e in entries.flatten() {
        let ours = e.file_name().to_str().is_some_and(is_bare_recording);
        let file = e.file_type().is_ok_and(|t| t.is_file());
        if ours && file {
            match std::fs::remove_file(e.path()) {
                Ok(()) => tracing::info!("removed a leftover recording in console_out"),
                Err(err) => tracing::warn!("couldn't remove a leftover recording: {err}"),
            }
        }
    }
}

/// `aemu-<16 hex digits>.<ext>`: a bare file name no earlier file has.
fn bare_name(ext: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    h.write_u32(std::process::id());
    format!("aemu-{:016x}.{ext}", h.finish())
}

/// Ok only while a live emulator of device `id` still owns console `port`
/// (checked against the discovery files, which drops dead processes), so the
/// console token is never sent to whatever else took the port.
pub(crate) fn verify_console(core: &SharedCore, id: &str, port: u16) -> Result<(), UserError> {
    let alive = scan_running(&core.discovery_dirs(), &core.paths.avd_home)
        .iter()
        .any(|d| d.avd_id.as_deref() == Some(id) && d.console_port == Some(port));
    if alive {
        Ok(())
    } else {
        Err(uerr(
            "Can't reach the emulator console",
            "The device may have stopped. Wait a moment and try again.",
            format!("no live emulator of this device on console port {port}"),
        ))
    }
}

pub(crate) async fn console(
    core: &SharedCore,
    id: &str,
    port: u16,
) -> Result<ConsoleClient, UserError> {
    verify_console(core, id, port)?;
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
    let dir = staging_dir("aemu-rec-")?;
    let name = format!("{id}-{}", timestamp());
    let staging = free_path(dir.path(), &name, "webm");
    let mut c = console(&core, &id, port).await?;
    let file = start_console_file(
        &core,
        &id,
        &mut c,
        &staging,
        ConsoleCommand::ScreenRecordStart,
    )
    .await
    .map_err(|e| uerr("Couldn't start recording", "Try again in a moment.", e))?;
    if let Some(l) = core.live().get_mut(&id) {
        l.recording = Some(Recording {
            _dir: dir,
            file,
            name,
        });
    }
    core.emit_devices();
    Ok(())
}

pub(crate) async fn stop_recording(core: SharedCore, id: String) -> Result<(), UserError> {
    let (port, _) = console_port(&core, &id)?;
    finish_recording(&core, &id, port).await
}

/// Before a device stops (or is left running at quit): ends a recording in
/// progress and saves it. If that fails the user is told; a recording is
/// never dropped silently.
pub(crate) async fn save_recording_before_stop(core: &SharedCore, id: &str) {
    let (port, recording) = core
        .live()
        .get(id)
        .map_or((None, false), |l| (l.console_port, l.recording.is_some()));
    if !recording {
        return;
    }
    let result = match port {
        Some(port) => finish_recording(core, id, port).await,
        None => Err(uerr("No console", "", "the device has no console port")),
    };
    if let Err(e) = result {
        // Its staging folder goes away with it.
        if let Some(l) = core.live().get_mut(id) {
            l.recording = None;
        }
        report_lost_recording(
            core,
            &core.name_of(id),
            format!("{}: {}", e.title, e.details),
        );
    }
}

/// Tells the user that the recording of device `name` is lost.
pub(crate) fn report_lost_recording(core: &SharedCore, name: &str, details: String) {
    core.error(uerr(
        format!("The recording of {name} couldn't be saved"),
        "Stop a recording before you stop its device.",
        details,
    ));
}

fn has_recording(core: &SharedCore, id: &str) -> bool {
    core.live().get(id).is_some_and(|l| l.recording.is_some())
}

/// `screenrecord stop`, then moves the file into the Pictures folder and
/// sends `Event::Saved`.
async fn finish_recording(core: &SharedCore, id: &str, port: u16) -> Result<(), UserError> {
    // A recording that is already gone was saved by another path (a stop
    // that raced with a device stop): nothing left to do.
    let Some((staging, name)) = core.live().get(id).and_then(|l| {
        l.recording
            .as_ref()
            .map(|r| (r.file.clone(), r.name.clone()))
    }) else {
        return Ok(());
    };
    let mut c = console(core, id, port).await?;
    if let Err(e) = c.stop_recording().await {
        if !has_recording(core, id) {
            return Ok(());
        }
        return Err(uerr(
            "Couldn't stop recording",
            "Try again in a moment.",
            e.to_string(),
        ));
    }
    // Stopped: from here on the recording belongs to this task; its staging
    // folder is removed when `rec` is dropped.
    let Some(rec) = core.live().get_mut(id).and_then(|l| l.recording.take()) else {
        return Ok(());
    };
    core.emit_devices();
    wait_for_file(&staging).await?;
    let dir = output_dir(core)?;
    let target = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&dir)?;
        let target = free_path(&dir, &name, "webm");
        move_file(&rec.file, &target)?;
        drop(rec);
        Ok::<_, std::io::Error>(target)
    })
    .await
    .map_err(save_error)?
    .map_err(save_error)?;
    tracing::info!("recording of {id} saved");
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
        let size = std::fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len());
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

/// Moves a regular file (never a symlink): rename, or copy and remove when
/// the folders are on different volumes. The copy opens the source without
/// following links and never overwrites the target.
fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    if !std::fs::symlink_metadata(from)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", from.display()),
        ));
    }
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    if let Err(e) = copy_no_follow(from, to) {
        let _ = std::fs::remove_file(to);
        return Err(e);
    }
    std::fs::remove_file(from)
}

fn copy_no_follow(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut open, libc::O_NOFOLLOW);
    let mut src = open.open(from)?;
    if !src.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.sync_all()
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
    fn windows_superscript_device_names_get_a_prefix() {
        // Windows treats COM¹, LPT² ... as the ports too.
        for reserved in ["COM\u{b9}", "lpt\u{b2}", "Com\u{b3}", "LPT\u{b9}"] {
            assert!(is_windows_device_name(reserved), "{reserved}");
        }
        for plain in ["COM\u{2074}", "COM", "COM\u{b9}\u{b9}", "XCOM\u{b9}"] {
            assert!(!is_windows_device_name(plain), "{plain}");
        }
        // The file-name sanitiser already turns them into plain underscores.
        assert_eq!(safe_file_name("COM\u{b9}"), "COM_");
    }

    #[test]
    fn windows_device_names_get_a_prefix() {
        for (input, want) in [
            ("CON", "_CON"),
            ("nul.txt", "_nul.txt"),
            ("Com1", "_Com1"),
            ("LPT9.tar.gz", "_LPT9.tar.gz"),
            ("aux", "_aux"),
            ("PRN", "_PRN"),
            ("COM0", "COM0"),
            ("CONSOLE", "CONSOLE"),
            ("com10", "com10"),
            ("a.con", "a.con"),
        ] {
            assert_eq!(safe_file_name(input), want, "{input}");
        }
    }

    #[test]
    fn safe_file_names_are_plain() {
        assert_eq!(safe_file_name("com.example.notes"), "com.example.notes");
        assert_eq!(safe_file_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_file_name("..hidden"), "hidden");
        assert_eq!(safe_file_name("a:b*c?.txt. "), "a_b_c_.txt");
        assert_eq!(safe_file_name("..."), "file");
        assert_eq!(safe_file_name(""), "file");
        assert_eq!(safe_file_name("na\u{202e}me\n"), "na_me_");
        assert_eq!(safe_file_name(&"x".repeat(300)).len(), 100);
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

    #[cfg(unix)]
    #[test]
    fn move_file_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"s").unwrap();
        let link = dir.path().join("rec.webm");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(move_file(&link, &dir.path().join("out1")).is_err());
        assert!(copy_no_follow(&link, &dir.path().join("out2")).is_err());
        assert!(!dir.path().join("out1").exists() && !dir.path().join("out2").exists());
        assert!(secret.exists() && link.exists());
    }

    #[test]
    fn copy_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, b"new").unwrap();
        std::fs::write(&b, b"old").unwrap();
        assert!(copy_no_follow(&a, &b).is_err());
        assert_eq!(std::fs::read(&b).unwrap(), b"old");
        std::fs::remove_file(&b).unwrap();
        copy_no_follow(&a, &b).unwrap();
        assert_eq!(std::fs::read(&b).unwrap(), b"new");
    }

    #[test]
    fn staging_dirs_are_fresh_private_and_removed() {
        let a = staging_dir("aemu-rec-").unwrap();
        let b = staging_dir("aemu-rec-").unwrap();
        assert_ne!(a.path(), b.path());
        let name = a.path().file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("aemu-rec-"), "{name}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(a.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let path = a.path().to_path_buf();
        drop(a);
        assert!(!path.exists());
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

    #[test]
    fn the_app_folder_is_never_relative() {
        let abs = |p: &str| std::env::temp_dir().join(p);
        let got = |chosen, user, home| app_folder(chosen, user, home, "Downloads");
        // A chosen folder wins, then the user's own, then one in the home.
        assert_eq!(
            got(Some(abs("t")), Some(abs("u")), Some(abs("h"))).unwrap(),
            abs("t").join("AndroidEmulator")
        );
        assert_eq!(
            got(None, Some(abs("u")), Some(abs("h"))).unwrap(),
            abs("u").join("AndroidEmulator")
        );
        assert_eq!(
            got(None, None, Some(abs("h"))).unwrap(),
            abs("h").join("Downloads").join("AndroidEmulator")
        );
        // Nothing known (or only relative paths): an error, never a folder
        // under the working directory.
        let e = got(None, None, None).unwrap_err();
        assert_eq!(e.title, "Couldn't find your Downloads folder");
        assert!(got(None, Some(PathBuf::from("Downloads")), None).is_err());
        assert!(got(None, None, Some(PathBuf::from("home"))).is_err());
    }
}
