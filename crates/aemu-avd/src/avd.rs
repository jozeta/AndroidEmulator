//! AVD create/list/edit/clone/delete.
//!
//! On disk an AVD is a pointer file `<avd_home>/<id>.ini` plus a folder
//! `<avd_home>/<id>.avd/` holding `config.ini` (the emulator's settings) and
//! `aemu.toml` (this app's metadata).
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::AvdError;
use crate::ini::IniFile;
use crate::meta::{AvdMeta, now_rfc3339};
use crate::profiles::{DeviceProfile, FormFactor, builtin_profiles};

const CONFIG_FILE: &str = "config.ini";
const META_FILE: &str = "aemu.toml";
/// Marker of a folder that is being deleted (`<id>.avd.deleting-<nanos>`).
const DELETING: &str = ".deleting-";
const MAX_NAME_CHARS: usize = 64;
/// Windows device names that cannot be used as file names.
const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Which system image flavour an AVD uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    PlayStore,
    Research,
}

impl DeviceKind {
    pub fn tag_id(self) -> &'static str {
        match self {
            DeviceKind::PlayStore => "google_apis_playstore",
            DeviceKind::Research => "google_apis",
        }
    }

    pub fn tag_display(self) -> &'static str {
        match self {
            DeviceKind::PlayStore => "Google Play",
            DeviceKind::Research => "Google APIs",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            DeviceKind::PlayStore => "Play Store",
            DeviceKind::Research => "Research",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AvdSpec {
    pub display_name: String,
    pub kind: DeviceKind,
    pub profile: DeviceProfile,
    pub api_level: String,
    pub abi: String,
    pub ram_mb: u32,
    pub storage_gb: u32,
    pub cores: u32,
}

#[derive(Debug, Clone)]
pub struct Avd {
    pub id: String,
    pub display_name: String,
    pub dir: PathBuf,
    pub config: IniFile,
    pub meta: AvdMeta,
}

impl Avd {
    /// API level from `target=android-X` (empty if missing).
    pub fn api_level(&self) -> String {
        self.config
            .get("target")
            .map(|t| t.strip_prefix("android-").unwrap_or(t).to_string())
            .unwrap_or_default()
    }

    pub fn abi(&self) -> String {
        self.config.get("abi.type").unwrap_or_default().to_string()
    }

    /// `(width, height)` in pixels; `(0, 0)` if the config lacks them.
    pub fn resolution(&self) -> (u32, u32) {
        let num = |key| {
            self.config
                .get(key)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        (num("hw.lcd.width"), num("hw.lcd.height"))
    }

    pub fn form_factor(&self) -> FormFactor {
        self.meta.form_factor
    }
}

/// Validates and trims a user-supplied display name.
fn clean_name(raw: &str) -> Result<String, AvdError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(AvdError::InvalidName("the name is empty".into()));
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(AvdError::InvalidName(format!(
            "the name is longer than {MAX_NAME_CHARS} characters"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(AvdError::InvalidName(
            "the name contains control characters".into(),
        ));
    }
    Ok(name.to_string())
}

fn is_reserved(id: &str) -> bool {
    let stem = id.split('.').next().unwrap_or(id).to_ascii_uppercase();
    RESERVED.contains(&stem.as_str())
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
}

/// Derives a file-system safe AVD id from a display name.
///
/// Keeps `[A-Za-z0-9._-]`, maps everything else to `_`, trims `_` and `.`
/// from both ends (a trailing dot is not valid on Windows), falls back to
/// `Device`, prefixes `D_` for Windows reserved names and appends `_2`, `_3`,
/// ... while the id is taken (compared case-insensitively).
pub fn avd_id_for(display_name: &str, existing: &[String]) -> String {
    let mapped: String = display_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = mapped.trim_matches(['_', '.']);
    let mut base = if trimmed.is_empty() {
        "Device".to_string()
    } else {
        trimmed.to_string()
    };
    if is_reserved(&base) {
        base = format!("D_{base}");
    }
    let taken: Vec<String> = existing.iter().map(|e| e.to_lowercase()).collect();
    let is_taken = |id: &str| taken.contains(&id.to_lowercase());
    if !is_taken(&base) {
        return base;
    }
    (2u32..)
        .map(|n| format!("{base}_{n}"))
        .find(|id| !is_taken(id))
        .unwrap_or(base)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Whether `id` is a safe AVD id to name a file by: `[A-Za-z0-9._-]` only
/// (no separators, not `.` or `..`), at most 128 characters and not a
/// Windows device name.
pub fn is_safe_id(id: &str) -> bool {
    id.len() <= 128 && valid_id(id) && !is_reserved(id)
}

/// Ids already used in `avd_home`, by pointer file or folder name.
fn existing_ids(avd_home: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(avd_home) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let lower = name.to_ascii_lowercase();
            let cut = if lower.ends_with(".ini") || lower.ends_with(".avd") {
                name.len() - 4
            } else {
                return None;
            };
            Some(name[..cut].to_string())
        })
        .collect()
}

fn path_str(p: &Path) -> Result<&str, AvdError> {
    p.to_str().ok_or_else(|| {
        AvdError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is not valid UTF-8",
        ))
    })
}

/// True if `dir` exists and lies strictly inside `avd_home` (after resolving
/// symlinks).
fn is_inside(avd_home: &Path, dir: &Path) -> bool {
    match (fs::canonicalize(avd_home), fs::canonicalize(dir)) {
        (Ok(home), Ok(dir)) => dir != home && dir.starts_with(home),
        _ => false,
    }
}

fn pointer_ini(id: &str, dir: &Path, target: &str) -> Result<IniFile, AvdError> {
    let mut ini = IniFile::default();
    ini.set("avd.ini.encoding", "UTF-8")?;
    ini.set("path", path_str(dir)?)?;
    ini.set("path.rel", &format!("avd/{id}.avd"))?;
    ini.set("target", target)?;
    Ok(ini)
}

fn absolute(path: &Path) -> Result<PathBuf, AvdError> {
    Ok(std::path::absolute(path)?)
}

fn write_meta(dir: &Path, meta: &AvdMeta) -> Result<(), AvdError> {
    fs::write(dir.join(META_FILE), meta.to_toml()?)?;
    Ok(())
}

fn build_config(id: &str, name: &str, spec: &AvdSpec) -> Result<IniFile, AvdError> {
    let kind = spec.kind;
    let api = &spec.api_level;
    let p = &spec.profile;
    let arch = if spec.abi.starts_with("arm64") {
        "arm64"
    } else {
        "x86_64"
    };
    let mut c = IniFile::default();
    let rows: Vec<(&str, String)> = vec![
        ("AvdId", id.to_string()),
        ("avd.ini.displayname", name.to_string()),
        ("avd.ini.encoding", "UTF-8".into()),
        ("abi.type", spec.abi.clone()),
        ("hw.cpu.arch", arch.into()),
        ("hw.cpu.ncore", spec.cores.to_string()),
        ("hw.ramSize", spec.ram_mb.to_string()),
        ("disk.dataPartition.size", format!("{}G", spec.storage_gb)),
        ("hw.lcd.width", p.width.to_string()),
        ("hw.lcd.height", p.height.to_string()),
        ("hw.lcd.density", p.density.to_string()),
        ("hw.device.name", p.id.clone()),
        ("hw.device.manufacturer", p.manufacturer.clone()),
        ("hw.keyboard", "yes".into()),
        ("hw.mainKeys", "no".into()),
        ("hw.gpu.enabled", "yes".into()),
        ("hw.gpu.mode", "auto".into()),
        ("hw.initialOrientation", "portrait".into()),
        ("hw.sdCard", "yes".into()),
        ("sdcard.size", "512M".into()),
        (
            "image.sysdir.1",
            format!(
                "system-images/android-{api}/{}/{}/",
                kind.tag_id(),
                spec.abi
            ),
        ),
        ("tag.id", kind.tag_id().into()),
        ("tag.display", kind.tag_display().into()),
        (
            "PlayStore.enabled",
            (kind == DeviceKind::PlayStore).to_string(),
        ),
        ("target", format!("android-{api}")),
        ("showDeviceFrame", "no".into()),
        ("fastboot.forceColdBoot", "no".into()),
    ];
    for (k, v) in rows {
        c.set(k, &v)?;
    }
    Ok(c)
}

/// Creates a new AVD in `avd_home` and returns it. Never overwrites: an
/// existing `<id>.ini` or `<id>.avd` makes it fail. The pointer file is
/// written last so it never refers to an incomplete folder; on any failure
/// everything created here is removed again.
pub fn create_avd(avd_home: &Path, spec: &AvdSpec) -> Result<Avd, AvdError> {
    let name = clean_name(&spec.display_name)?;
    fs::create_dir_all(avd_home)?;
    let avd_home = absolute(avd_home)?;
    let id = avd_id_for(&name, &existing_ids(&avd_home));
    let config = build_config(&id, &name, spec)?;
    let meta = AvdMeta {
        kind: spec.kind,
        profile_id: spec.profile.id.clone(),
        form_factor: spec.profile.form_factor,
        last_used: None,
        ca_installed: false,
        chrome_fix: None,
    };
    let target = format!("android-{}", spec.api_level);
    let dir = avd_home.join(format!("{id}.avd"));
    let pointer = pointer_ini(&id, &dir, &target)?;
    let pointer_path = avd_home.join(format!("{id}.ini"));
    if pointer_path.symlink_metadata().is_ok() {
        return Err(already_exists(&pointer_path));
    }
    fs::create_dir(&dir)?; // fails if the folder exists
    let result = (|| -> Result<(), AvdError> {
        fs::write(dir.join(CONFIG_FILE), config.to_string())?;
        write_meta(&dir, &meta)?;
        write_new(&pointer_path, &pointer.to_string())
    })();
    if let Err(err) = result {
        return Err(cleanup_failed(&dir, err));
    }
    Ok(Avd {
        id,
        display_name: name,
        dir,
        config,
        meta,
    })
}

fn already_exists(path: &Path) -> AvdError {
    AvdError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("{} already exists", path.display()),
    ))
}

/// Writes a new file, failing if it exists; removes it again on a write error.
fn write_new(path: &Path, text: &str) -> Result<(), AvdError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(err) = file.write_all(text.as_bytes()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err.into());
    }
    Ok(())
}

/// Metadata for AVDs without a readable `aemu.toml`, inferred from `config.ini`.
fn infer_meta(config: &IniFile) -> AvdMeta {
    let kind = if config.get("tag.id") == Some("google_apis_playstore")
        || config.get("PlayStore.enabled") == Some("true")
    {
        DeviceKind::PlayStore
    } else {
        DeviceKind::Research
    };
    let profile_id = config.get("hw.device.name").unwrap_or_default().to_string();
    let num = |key| -> u32 { config.get(key).and_then(|v| v.parse().ok()).unwrap_or(0) };
    let form_factor = builtin_profiles()
        .iter()
        .find(|p| p.id == profile_id)
        .map(|p| p.form_factor)
        .unwrap_or_else(|| {
            let short = num("hw.lcd.width").min(num("hw.lcd.height"));
            let density = num("hw.lcd.density");
            if density > 0 && short * 160 / density >= 600 {
                FormFactor::Tablet
            } else {
                FormFactor::Phone
            }
        });
    AvdMeta {
        kind,
        profile_id,
        form_factor,
        last_used: None,
        ca_installed: false,
        chrome_fix: None,
    }
}

/// `<avd_home>/<id>.avd` if it is a real directory (not a symlink) that
/// resolves to a direct child of `avd_home`.
fn own_dir(avd_home: &Path, id: &str) -> Option<PathBuf> {
    if !valid_id(id) {
        return None;
    }
    let dir = avd_home.join(format!("{id}.avd"));
    let meta = dir.symlink_metadata().ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() || !is_inside(avd_home, &dir) {
        return None;
    }
    let canon = fs::canonicalize(&dir).ok()?;
    (canon.parent() == fs::canonicalize(avd_home).ok().as_deref()).then_some(dir)
}

/// Best-effort removal of folders left behind by an interrupted delete.
fn sweep_deleting(avd_home: &Path) {
    let Ok(entries) = fs::read_dir(avd_home) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().contains(DELETING)
            && entry.file_type().is_ok_and(|t| t.is_dir())
            && let Err(err) = fs::remove_dir_all(entry.path())
        {
            tracing::warn!("could not remove {}: {err}", entry.path().display());
        }
    }
}

fn read_avd(avd_home: &Path, pointer_path: &Path) -> Option<Avd> {
    let id = pointer_path.file_stem()?.to_str()?.to_string();
    if !valid_id(&id) {
        return None;
    }
    // The pointer's `path=` is deliberately ignored: this app always keeps an
    // AVD in `<avd_home>/<id>.avd`.
    let dir = own_dir(avd_home, &id)?;
    let config = IniFile::parse(&fs::read_to_string(dir.join(CONFIG_FILE)).ok()?);
    let meta = fs::read_to_string(dir.join(META_FILE))
        .ok()
        .and_then(|t| AvdMeta::from_toml(&t).ok())
        .unwrap_or_else(|| infer_meta(&config));
    let display_name = config
        .get("avd.ini.displayname")
        .filter(|n| !n.is_empty())
        .unwrap_or(&id)
        .to_string();
    Some(Avd {
        id,
        display_name,
        dir,
        config,
        meta,
    })
}

/// Lists the AVDs in `avd_home`, sorted by display name. Broken entries
/// (missing folder, folder outside `avd_home`, unreadable config) are skipped.
pub fn list_avds(avd_home: &Path) -> Vec<Avd> {
    sweep_deleting(avd_home);
    let Ok(entries) = fs::read_dir(avd_home) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_pointer = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("ini"))
            && entry.file_type().is_ok_and(|t| t.is_file());
        if !is_pointer {
            continue;
        }
        match read_avd(avd_home, &path) {
            Some(avd) => out.push(avd),
            None => tracing::warn!("skipping unreadable AVD entry {}", path.display()),
        }
    }
    out.sort_by_key(|a| (a.display_name.to_lowercase(), a.id.clone()));
    out
}

/// Changes memory, cores, data size and display name of an AVD (refused while
/// it is locked, i.e. possibly running).
pub fn update_hardware(
    avd: &mut Avd,
    ram_mb: u32,
    cores: u32,
    storage_gb: u32,
    display_name: &str,
) -> Result<(), AvdError> {
    let name = clean_name(display_name)?;
    if is_locked(avd) {
        return Err(AvdError::Locked(avd.id.clone()));
    }
    let mut config = avd.config.clone();
    config.set("hw.ramSize", &ram_mb.to_string())?;
    config.set("hw.cpu.ncore", &cores.to_string())?;
    config.set("disk.dataPartition.size", &format!("{storage_gb}G"))?;
    config.set("avd.ini.displayname", &name)?;
    fs::write(avd.dir.join(CONFIG_FILE), config.to_string())?;
    avd.config = config;
    avd.display_name = name;
    Ok(())
}

/// Copies an AVD under a new name. `*.lock` entries, `snapshots/` and the
/// emulator-generated `hardware-qemu.ini` / `emulator-user.ini` (they hold
/// absolute paths of the source) are left out; symlinks are skipped.
pub fn clone_avd(avd_home: &Path, src: &Avd, new_display_name: &str) -> Result<Avd, AvdError> {
    let name = clean_name(new_display_name)?;
    if is_locked(src) {
        return Err(AvdError::Locked(src.id.clone()));
    }
    fs::create_dir_all(avd_home)?;
    let avd_home = absolute(avd_home)?;
    let src_dir = own_dir_of(&avd_home, src)?;
    let id = avd_id_for(&name, &existing_ids(&avd_home));
    let dir = avd_home.join(format!("{id}.avd"));
    let pointer_path = avd_home.join(format!("{id}.ini"));
    if pointer_path.symlink_metadata().is_ok() {
        return Err(already_exists(&pointer_path));
    }
    let mut config = src.config.clone();
    config.set("AvdId", &id)?;
    config.set("avd.ini.displayname", &name)?;
    let target = config
        .get("target")
        .map(str::to_string)
        .unwrap_or_else(|| format!("android-{}", src.api_level()));
    let pointer = pointer_ini(&id, &dir, &target)?;
    // The copy is a device the user hasn't chosen to trust the proxy
    // certificate on yet.
    let meta = AvdMeta {
        last_used: None,
        ca_installed: false,
        ..src.meta.clone()
    };

    fs::create_dir(&dir)?;
    let result = (|| -> Result<(), AvdError> {
        copy_tree(&src_dir, &dir, true)?;
        fs::write(dir.join(CONFIG_FILE), config.to_string())?;
        write_meta(&dir, &meta)?;
        write_new(&pointer_path, &pointer.to_string())
    })();
    if let Err(err) = result {
        return Err(cleanup_failed(&dir, err));
    }
    Ok(Avd {
        id,
        display_name: name,
        dir,
        config,
        meta,
    })
}

/// Removes a half-created folder; if that fails too, says where the leftover is.
fn cleanup_failed(dir: &Path, err: AvdError) -> AvdError {
    match fs::remove_dir_all(dir) {
        Ok(()) => err,
        Err(rm) => {
            tracing::warn!("could not remove {}: {rm}", dir.display());
            AvdError::Io(std::io::Error::other(format!(
                "{err}; leftover folder {} could not be removed: {rm}",
                dir.display()
            )))
        }
    }
}

fn copy_tree(from: &Path, to: &Path, top: bool) -> Result<(), AvdError> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let lossy = name.to_string_lossy();
        if lossy.to_ascii_lowercase().ends_with(".lock") {
            continue;
        }
        if top
            && matches!(
                &*lossy,
                // console_out: recordings the emulator wrote by bare name
                // (raw traffic or screen), never part of a copy.
                "snapshots" | "hardware-qemu.ini" | "emulator-user.ini" | "console_out"
            )
        {
            continue;
        }
        let kind = entry.file_type()?;
        let target = to.join(&name);
        if kind.is_symlink() {
            tracing::warn!("not copying symlink {}", entry.path().display());
        } else if kind.is_dir() {
            fs::create_dir(&target)?;
            copy_tree(&entry.path(), &target, false)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// Deletes an AVD's folder and pointer. Refused while locked, and only ever
/// touches the AVD's own folder `<avd_home>/<id>.avd`.
///
/// The folder is first renamed to `<id>.avd.deleting-<nanos>` (atomic, and it
/// fails fast if something holds it open), then the pointer is removed, then
/// the renamed tree. If that last step fails the leftover is logged and swept
/// by a later `list_avds`.
pub fn delete_avd(avd_home: &Path, avd: &Avd) -> Result<(), AvdError> {
    if is_locked(avd) {
        return Err(AvdError::Locked(avd.id.clone()));
    }
    let dir = own_dir_of(avd_home, avd)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let doomed = avd_home.join(format!("{}.avd{DELETING}{nanos}", avd.id));
    fs::rename(&dir, &doomed)?;
    if let Err(err) = fs::remove_file(avd_home.join(format!("{}.ini", avd.id)))
        && err.kind() != std::io::ErrorKind::NotFound
    {
        if let Err(back) = fs::rename(&doomed, &dir) {
            tracing::warn!("could not restore {}: {back}", dir.display());
        }
        return Err(err.into());
    }
    if let Err(err) = fs::remove_dir_all(&doomed) {
        tracing::warn!("could not remove {}: {err}", doomed.display());
    }
    Ok(())
}

/// The folder of `avd` inside `avd_home`, checked to be the AVD's own folder.
fn own_dir_of(avd_home: &Path, avd: &Avd) -> Result<PathBuf, AvdError> {
    let not_found = || {
        AvdError::NotFound(format!(
            "{} is not the AVD folder of {}",
            avd.dir.display(),
            avd.id
        ))
    };
    let dir = own_dir(avd_home, &avd.id).ok_or_else(not_found)?;
    match (fs::canonicalize(&dir), fs::canonicalize(&avd.dir)) {
        (Ok(a), Ok(b)) if a == b => Ok(dir),
        _ => Err(not_found()),
    }
}

/// Total size in bytes of the files under `path` (symlinks are not followed).
pub fn dir_size(path: &Path) -> u64 {
    let Ok(meta) = path.symlink_metadata() else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    fs::read_dir(path)
        .map(|entries| entries.flatten().map(|e| dir_size(&e.path())).sum())
        .unwrap_or(0)
}

/// True if the AVD folder holds any `*.lock` entry (the emulator is using it).
pub fn is_locked(avd: &Avd) -> bool {
    fs::read_dir(&avd.dir).is_ok_and(|mut entries| {
        entries.any(|e| {
            e.is_ok_and(|e| {
                e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".lock")
            })
        })
    })
}

/// Records now as the AVD's last launch time.
pub fn touch_last_used(avd: &mut Avd) -> Result<(), AvdError> {
    update_meta(avd, |m| m.last_used = Some(now_rfc3339()))
}

/// Changes the AVD's `aemu.toml`: read again from disk first (another
/// change may have been saved since `avd` was listed; `avd.meta` when the
/// file can't be read), then written whole through a temporary file of its
/// own, so a reader never sees half of it. One change at a time per AVD
/// folder in this process, so two changes made at once both stay.
pub fn update_meta(avd: &mut Avd, change: impl FnOnce(&mut AvdMeta)) -> Result<(), AvdError> {
    let lock = meta_lock(&avd.dir);
    let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut meta = fs::read_to_string(avd.dir.join(META_FILE))
        .ok()
        .and_then(|t| AvdMeta::from_toml(&t).ok())
        .unwrap_or_else(|| avd.meta.clone());
    change(&mut meta);
    let text = meta.to_toml()?;
    let tmp = meta_temp_name(&avd.dir);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| fs::rename(&tmp, avd.dir.join(META_FILE)));
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    avd.meta = meta;
    Ok(())
}

/// The lock of an AVD folder's `aemu.toml` (by path, kept for the process).
fn meta_lock(dir: &Path) -> std::sync::Arc<std::sync::Mutex<()>> {
    static LOCKS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<std::sync::Mutex<()>>>>,
    > = std::sync::LazyLock::new(Default::default);
    LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(dir.to_path_buf())
        .or_default()
        .clone()
}

/// A temporary file name next to `aemu.toml` used by no other change.
fn meta_temp_name(dir: &Path) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    dir.join(format!("{META_FILE}.{}.{n}.new", std::process::id()))
}
