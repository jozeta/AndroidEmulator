# M1 Emulator Manager Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A self-setting-up Rust/egui app that downloads Google's emulator, platform-tools and system images into its own folder, creates Play Store / Research devices, lists them in a library and runs each in its own minimal window with a right-hand toolbar.

**Architecture:** Cargo workspace of UI-free library crates (`aemu-platform`, `aemu-sdk`, `aemu-avd`, `aemu-emulator`, `aemu-adb`, `aemu-core`) and one egui app crate (`aemu-app`). The UI talks to `aemu-core` only through command/event channels; `aemu-core` owns a tokio runtime on a background thread.

**Tech Stack:** Rust stable (1.100), edition 2024; eframe/egui 0.38; tokio 1.54; tonic 0.14 + prost 0.14 (+ tonic-prost-build, protoc-bin-vendored); reqwest 0.13 (rustls, stream); quick-xml 0.42; sha1 0.11; zip 9; serde + toml 1; thiserror 2; tracing; directories 6; rfd 0.18; fs4 (disk space); wiremock + tempfile (dev).

**Spec:** `docs/superpowers/specs/2026-12-14-androidemulator-design.md`

## Global Constraints

- Platforms: macOS arm64 (`arm64-v8a` images, repo host `macosx`/`aarch64`) and Windows x64 (`x86_64` images, repo host `windows`/`x64`). Linux may compile but is not a target.
- Never read or write an existing Android SDK, `~/.android`, or `ANDROID_*` env of the user. Every path comes from `AppPaths`; env var `AEMU_DATA_DIR` overrides the root (tests use temp dirs).
- Data root: macOS `~/Library/Application Support/AndroidEmulator`, Windows `%LOCALAPPDATA%\AndroidEmulator`; subfolders `sdk/`, `avd/`, `android-user-home/`, `sessions/`, `logs/`, file `settings.toml`.
- Downloads only from `https://dl.google.com/android/repository/`; SHA-1 verified before unpacking; zip entries checked for traversal (`..`, absolute paths, symlinks out of the target).
- Licenses: hash = lowercase hex SHA-1 of the license text with leading/trailing whitespace trimmed; stored as a line in `sdk/licenses/<id>`; never hard-coded; accepted only by an explicit user click.
- Emulator launch always includes `-grpc <port> -grpc-use-token -qt-hide-window -port <console>`; gRPC calls send `authorization: Bearer <token>`.
- Private adb server: our own `platform-tools/adb` with `-P <port>`, default port 5137 (setting `adb_port`), env `ANDROID_USER_HOME=<root>/android-user-home`, `ANDROID_ADB_SERVER_PORT=<port>` for processes we spawn.
- Local services bind `127.0.0.1` only. No telemetry. No `unwrap()`/`expect()` on external data. No secrets in logs.
- Device kinds: `PlayStore` = tag `google_apis_playstore`, `PlayStore.enabled=true`; `Research` = tag `google_apis`, `PlayStore.enabled=false`.
- Version string from the repo `VERSION` file via `include_str!`.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` green before every commit. Tests that need a real emulator or network are `#[ignore]` and documented.
- Commits: author is the repo default; messages have no AI attribution; stage only files the task touched.

## Review Focus

1. **Executable bits lost on unpack** (macOS): the emulator and adb would fail to start. → Task 6 test `unpack_preserves_unix_exec_bit`.
2. **Failure mid-install** (network drop, checksum mismatch, disk full) must leave the previous version working and no half-installed folder. → Task 6 test `failed_install_keeps_previous_version`, Task 5 test `checksum_mismatch_deletes_part_file`.
3. **Awkward device names** (spaces, emoji, duplicates, Windows-reserved names like `CON`) → Task 9 tests `avd_id_is_sanitized_and_unique`.
4. **App crashes while devices run**: next launch must rediscover them from discovery files instead of showing "Stopped". → Task 13 test `rediscovers_running_device_from_discovery_file`.
5. **Emulator exits immediately** (no acceleration, locked AVD, missing image): the device must show "Failed" with the last stderr lines, not hang in "Starting". → Task 10 test `early_exit_reports_stderr_tail`.

---

### Task 1: Workspace, CI and `aemu-platform` paths/host

**Files:**
- Create: `Cargo.toml` (workspace, `resolver = "3"`, shared `[workspace.package]` edition 2024, license MIT, `[workspace.dependencies]` with the versions above, `[workspace.lints]` clippy `unwrap_used = "deny"` for non-test code via `#![cfg_attr(not(test), deny(clippy::unwrap_used))]` per crate), `rust-toolchain.toml` (channel stable, components clippy+rustfmt), `deny.toml`
- Create: `crates/aemu-platform/{Cargo.toml,src/lib.rs,src/paths.rs,src/host.rs}`
- Modify: `.github/workflows/ci.yml` (matrix `macos-14`, `windows-latest`: fmt, clippy, test; keep the JSON check job), `.github/dependabot.yml` (add `cargo` ecosystem, weekly)
- Test: unit tests in `paths.rs`, `host.rs`

**Interfaces:**
- Produces:
  - `pub struct AppPaths { pub root, pub sdk, pub avd_home, pub user_home, pub sessions, pub logs, pub settings_file: PathBuf }`
  - `AppPaths::from_root(root: PathBuf) -> AppPaths`, `AppPaths::resolve() -> Result<AppPaths, PlatformError>` (`AEMU_DATA_DIR` else OS default), `AppPaths::ensure_dirs(&self) -> io::Result<()>`
  - `pub enum HostOs { MacOs, Windows, Linux }`, `pub enum HostArch { Aarch64, X64 }`, `pub struct Host { pub os, pub arch }`, `Host::current() -> Host`, `Host::repo_os(&self) -> &'static str` (`macosx`/`windows`/`linux`), `Host::repo_arch(&self) -> &'static str` (`aarch64`/`x64`), `Host::image_abi(&self) -> &'static str` (`arm64-v8a`/`x86_64`), `Host::exe(&self, name: &str) -> String` (adds `.exe` on Windows)
  - `pub const APP_VERSION: &str` (trimmed `include_str!("../../../VERSION")`) via `pub fn app_version() -> &'static str`

- [ ] Step 1: Write failing tests: `from_root_lays_out_subfolders` (asserts `sdk == root/"sdk"`, `avd_home == root/"avd"`, `user_home == root/"android-user-home"`, `settings_file == root/"settings.toml"`); `resolve_honours_env_override` (set `AEMU_DATA_DIR` to a temp dir); `host_maps_repo_names` (MacOs+Aarch64 → `macosx`,`aarch64`,`arm64-v8a`; Windows+X64 → `windows`,`x64`,`x86_64`); `app_version_matches_file` (`"0.1.0"`).
- [ ] Step 2: `cargo test -p aemu-platform` → fails (missing items).
- [ ] Step 3: Implement; OS default via `directories::BaseDirs` (`data_dir()` on macOS = Application Support, `data_local_dir()` on Windows) + `"AndroidEmulator"`.
- [ ] Step 4: `cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` → all pass.
- [ ] Step 5: Commit `Add Cargo workspace, CI matrix and platform paths`.

### Task 2: Acceleration check and disk space (`aemu-platform`)

**Files:** Create `crates/aemu-platform/src/accel.rs`, `src/disk.rs`; Test inline.

**Interfaces:**
- Produces: `pub enum AccelStatus { Ready { detail: String }, NeedsSetup { reason: String, help: &'static str }, Unsupported { reason: String } }`; `pub fn parse_accel_check(stdout: &str, exit_code: i32, host: &Host) -> AccelStatus`; `pub fn free_space(path: &Path) -> io::Result<u64>` (fs4 `available_space` on the nearest existing ancestor).
- Help text constant for Windows: "Turn on 'Windows Hypervisor Platform' in Windows Features (needs administrator rights and a restart)." The app never enables it itself.

- [ ] Step 1: Failing tests with captured outputs: `accel_ready_on_mac` (exit 0, `"Hypervisor.Framework OS X Version 27.2\nHypervisor.Framework is installed and usable."` → Ready); `accel_whpx_missing` (exit non-zero, text containing `WHPX is not installed` → NeedsSetup with the Windows help); `accel_inside_vm` (text containing `nested` or `virtual machine` → Unsupported); `free_space_of_missing_dir_uses_ancestor`.
- [ ] Step 2: Run → fail. Step 3: Implement (match on exit code first, then keywords; unknown non-zero → NeedsSetup with the raw first line as reason). Step 4: Run all checks → pass. Step 5: Commit `Add acceleration check parsing and disk space helper`.

### Task 3: Repository XML parser (`aemu-sdk`)

**Files:** Create `crates/aemu-sdk/{Cargo.toml,src/lib.rs,src/repo.rs,src/error.rs}`; fixtures already in `crates/aemu-sdk/tests/fixtures/` (`repository2-3.xml`, `sys-img-google_apis_playstore.xml`, `sys-img-google_apis.xml`, fetched 2026-12-14); Test `crates/aemu-sdk/tests/repo_parse.rs`.

**Interfaces:**
- Produces:
  - `pub enum Channel { Stable, Beta, Dev, Canary }` (from `channel-0..3`; missing → Stable)
  - `pub struct Revision { pub major: u32, pub minor: u32, pub micro: u32, pub preview: Option<u32> }` (`Ord`, `Display` `"37.3.10"`; preview sorts before release)
  - `pub struct Archive { pub host_os: Option<String>, pub host_arch: Option<String>, pub size: u64, pub sha1: String, pub url: String /* absolute */ }`
  - `pub struct SysImgDetails { pub api_level: String /* "36", "37.2" */, pub tags: Vec<String>, pub abi: String, pub extension_level: Option<u32> }`
  - `pub struct RemotePackage { pub path: String, pub display_name: String, pub revision: Revision, pub channel: Channel, pub license_ref: Option<String>, pub dependencies: Vec<(String, Option<Revision>)>, pub archives: Vec<Archive>, pub sys_img: Option<SysImgDetails>, pub obsolete: bool }` with `fn archive_for(&self, host: &Host) -> Option<&Archive>` (host_os must match or be absent; host_arch must match or be absent)
  - `pub struct License { pub id: String, pub text: String }`
  - `pub struct Repository { pub licenses: Vec<License>, pub packages: Vec<RemotePackage> }`
  - `pub fn parse_repository(xml: &str, base_url: &str) -> Result<Repository, SdkError>` (namespace-agnostic: match local names; relative URLs resolved against `base_url`'s directory)
  - `pub const REPO_BASE: &str = "https://dl.google.com/android/repository/"`, `pub fn sys_img_url(tag: &str) -> String` (`{REPO_BASE}sys-img/{tag}/sys-img2-3.xml`)
  - `SdkError` (thiserror): `Network(String)`, `Xml(String)`, `ChecksumMismatch { expected: String, actual: String }`, `SizeMismatch { expected: u64, actual: u64 }`, `DiskFull { needed: u64, available: u64 }`, `LicenseNotAccepted { id: String }`, `UnsafeArchivePath(String)`, `NoArchiveForHost(String)`, `NotFound(String)`, `Cancelled`, `Io(#[from] std::io::Error)`

- [ ] Step 1: Failing tests: `parses_stable_emulator_for_both_hosts` (find `path == "emulator"`, `Channel::Stable`, revision `37.3.10`; `archive_for(MacOs/Aarch64)` url ends with `.zip` and starts with `REPO_BASE`; `archive_for(Windows/X64)` exists; sha1 is 40 hex chars); `parses_platform_tools` (stable `37.0.3`, darwin and windows archives); `parses_licenses` (contains ids `android-sdk-license`, `android-sdk-preview-license`, text non-empty); `parses_sys_img_details` (playstore fixture: package `system-images;android-36;google_apis_playstore;arm64-v8a` has `api_level "36"`, tags contain `google_apis_playstore`, abi `arm64-v8a`, url starts with `…/sys-img/google_apis_playstore/`); `parses_minor_api_levels` (google_apis fixture has a package with `api_level "37.2"`); `rejects_garbage` (`"<not-xml"` → `SdkError::Xml`); `revision_orders_preview_before_release`.
- [ ] Step 2: Run → fail. Step 3: Implement with `quick_xml::Reader` streaming events (no DOM); keep a small state machine. Step 4: Checks → pass. Step 5: Commit `Parse Google SDK repository XML`.

### Task 4: License store (`aemu-sdk`)

**Files:** Create `crates/aemu-sdk/src/license.rs`; Test inline.

**Interfaces:**
- Consumes: `License`, `AppPaths.sdk`.
- Produces: `pub fn license_hash(text: &str) -> String`; `pub struct LicenseStore { dir: PathBuf }` with `new(sdk_root: &Path)`, `is_accepted(&self, l: &License) -> bool`, `accept(&self, l: &License) -> io::Result<()>` (create dir, append `\n<hash>` only if absent).

- [ ] Step 1: Failing tests: `hash_trims_whitespace` (`license_hash("  abc \n") == license_hash("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d"`); `preview_license_hash_matches_known_value` (preview license from fixture → `79120722343a6f314e0719f863036c702b0e6b2a`); `accept_then_is_accepted`; `accept_is_idempotent` (file has one hash line after two accepts); `other_hash_in_file_does_not_count`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add SDK license store`.

### Task 5: Verified, resumable download (`aemu-sdk`)

**Files:** Create `crates/aemu-sdk/src/download.rs`; Test `crates/aemu-sdk/tests/download.rs` (wiremock).

**Interfaces:**
- Produces: `pub struct DownloadProgress { pub done: u64, pub total: u64 }`; `pub async fn download_verified(client: &reqwest::Client, archive: &Archive, dest: &Path, on_progress: &(dyn Fn(DownloadProgress) + Send + Sync), cancel: &tokio_util::sync::CancellationToken) -> Result<(), SdkError>` — writes `dest.part`, resumes with `Range: bytes=<len>-` if a `.part` exists and the server answers 206 (restarts on 200), checks size then SHA-1, renames to `dest`; on mismatch deletes `.part`. `pub fn http_client() -> reqwest::Client` (rustls, user agent `AndroidEmulator/<version>`, 30 s connect timeout).

- [ ] Step 1: Failing tests: `downloads_and_verifies`; `checksum_mismatch_deletes_part_file` (→ `ChecksumMismatch`, no `.part`, no dest); `resumes_partial_download` (pre-write first half to `.part`, server honours Range → final file correct and request had a Range header); `cancel_stops_download` (→ `Cancelled`); `http_error_is_network_error` (404 → `Network`).
- [ ] Steps 2–5: run → fail, implement (stream with `bytes_stream`, hash incrementally after a resume by re-hashing the existing part first), checks pass, commit `Add verified resumable downloads`.

### Task 6: Safe unpack, atomic install, inventory (`aemu-sdk`)

**Files:** Create `crates/aemu-sdk/src/install.rs`, `src/inventory.rs`; Test inline + `tests/install.rs`.

**Interfaces:**
- Produces:
  - `pub fn install_dir(sdk_root: &Path, package_path: &str) -> PathBuf` (`;`-separated segments become folders: `system-images;android-36;google_apis;arm64-v8a` → `sdk/system-images/android-36/google_apis/arm64-v8a`; `emulator` → `sdk/emulator`)
  - `pub fn unpack_zip(zip: &Path, staging: &Path) -> Result<(), SdkError>` — rejects unsafe entries; strips a single shared top-level folder; on unix applies `unix_mode()` permissions (keeps exec bits)
  - `pub fn install_atomically(zip: &Path, sdk_root: &Path, pkg: &RemotePackage) -> Result<InstalledComponent, SdkError>` — unpack into `sdk/.staging/<uuid>`, write marker, move any existing target to `<target>.previous`, rename staging into place, delete `.previous` only on success; on any error restore `.previous`
  - `pub struct InstalledComponent { pub path: String, pub revision: Revision, pub dir: PathBuf }`; marker file `aemu-package.toml` (`path`, `revision`, `sha1`, `installed_at` RFC3339)
  - `pub fn scan_installed(sdk_root: &Path) -> Vec<InstalledComponent>` (walk for markers, max depth 5)

- [ ] Step 1: Failing tests (build zips in temp dirs with the `zip` crate): `install_dir_maps_semicolons`; `unpack_strips_top_folder`; `unpack_rejects_parent_traversal` (`../evil` → `UnsafeArchivePath`); `unpack_rejects_absolute_path`; `#[cfg(unix)] unpack_preserves_unix_exec_bit` (entry with mode 0o755 → file mode & 0o111 != 0); `failed_install_keeps_previous_version` (install v1, then a corrupt zip for v2 → error, v1 marker and files still there, no `.staging` leftovers); `scan_finds_installed_components`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add safe unpack and atomic component install`.

### Task 7: Component manager and user-facing errors (`aemu-sdk`)

**Files:** Create `crates/aemu-sdk/src/manager.rs`, `src/source.rs`, `src/user_error.rs`; Test `tests/manager.rs` (wiremock serving fixture XML + tiny zips).

**Interfaces:**
- Consumes: Tasks 3–6, `Host`, `AppPaths`, `free_space`.
- Produces:
  - `#[async_trait]`-free trait: `pub trait ComponentSource: Send + Sync { fn name(&self) -> &str; fn fetch<'a>(&'a self, client: &'a reqwest::Client) -> BoxFuture<'a, Result<Repository, SdkError>>; }`; `pub struct GoogleRepoSource { pub urls: Vec<String> }` with `GoogleRepoSource::default_urls()` = repository2-3.xml + `sys_img_url("google_apis_playstore")` + `sys_img_url("google_apis")` + `sys_img_url("google_apis_tablet")`
  - `pub enum Phase { Downloading, Verifying, Unpacking, Finalizing }`; `pub enum ComponentEvent { Progress { path: String, phase: Phase, done: u64, total: u64 }, Installed(InstalledComponent), Failed { path: String, error: UserError } }`
  - `pub struct ComponentManager` with `new(paths: AppPaths, host: Host, sources: Vec<Box<dyn ComponentSource>>)`, `async refresh(&mut self) -> Result<(), SdkError>`, `licenses(&self) -> &[License]`, `installed(&self) -> Vec<InstalledComponent>`, `available(&self, channel_max: Channel) -> Vec<&RemotePackage>` (only packages with an archive for this host), `system_images(&self, tag: &str, channel_max: Channel) -> Vec<&RemotePackage>` (abi = `host.image_abi()`, newest API first), `missing(&self, paths: &[&str]) -> Vec<String>`, `updates(&self) -> Vec<(InstalledComponent, &RemotePackage)>`, `required_licenses(&self, path: &str) -> Vec<&License>` (package + transitive deps, not yet accepted), `async install(&self, path: &str, events: tokio::sync::mpsc::Sender<ComponentEvent>, cancel: CancellationToken) -> Result<InstalledComponent, SdkError>` (refuses with `LicenseNotAccepted` if any required license is unaccepted; checks free space ≥ 2.2 × archive size else `DiskFull`; installs missing dependencies first; picks the highest revision on Stable unless the setting allows more)
  - `pub struct UserError { pub title: String, pub next_step: String, pub details: String }`, `impl From<&SdkError> for UserError` — copy: Network → "Couldn't reach Google's download server" / "Check your internet connection and try again."; ChecksumMismatch → "The download was damaged" / "Try again. If it keeps happening, your network may be altering downloads."; DiskFull → "Not enough disk space" / "Free up {needed_gb} GB and try again."; LicenseNotAccepted → "License not accepted" / "Read and accept the license to continue."; NoArchiveForHost → "Not available for this computer" / "Choose another version."; Cancelled → "Download cancelled" / "Start it again when you're ready."; others → "Something went wrong installing {path}" / "Try again; see Details for the technical cause."

- [ ] Step 1: Failing tests: `refresh_merges_sources`; `system_images_filtered_by_host_abi_and_tag`; `install_requires_license`; `install_pulls_dependencies_first` (image depends on `emulator` → events show emulator installed before image); `install_reports_progress_phases_in_order`; `disk_full_is_reported` (inject a tiny free-space fn via `ComponentManager::with_free_space_fn` test hook); `user_error_copy_for_checksum`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add component manager with progress events and user errors`.

### Task 8: INI files, device profiles, Android versions (`aemu-avd`)

**Files:** Create `crates/aemu-avd/{Cargo.toml,src/lib.rs,src/ini.rs,src/profiles.rs,src/profiles.toml,src/versions.rs}`; Test inline.

**Interfaces:**
- Produces:
  - `pub struct IniFile` (ordered `Vec<(String,String)>`; comments/blank lines dropped): `parse(&str) -> IniFile`, `get(&self, k) -> Option<&str>`, `set(&mut self, k, v)` (replace in place or append), `to_string()` (`key=value\n`)
  - `pub enum FormFactor { Phone, Tablet }`; `pub struct DeviceProfile { pub id: String, pub name: String, pub manufacturer: String, pub form_factor: FormFactor, pub width: u32, pub height: u32, pub density: u32, pub ram_mb: u32, pub storage_gb: u32, pub cores: u32 }`; `pub fn builtin_profiles() -> Vec<DeviceProfile>` from `profiles.toml` (`include_str!`): `medium_phone` (Generic, 1080×2400, 420, 2048 MB, 8 GB, 4), `pixel_9` (Google, 1080×2424, 420, 2048, 8, 4), `pixel_9_pro_xl` (Google, 1344×2992, 480, 2048, 8, 4), `medium_tablet` (Generic, 2560×1600, 320, 3072, 8, 4), `pixel_tablet` (Google, 2560×1600, 320, 3072, 8, 4)
  - `pub fn android_version_name(api_level: &str) -> String`: 21 "5.0", 22 "5.1", 23 "6", 24 "7.0", 25 "7.1", 26 "8.0", 27 "8.1", 28 "9", 29 "10", 30 "11", 31 "12", 32 "12L", 33 "13", 34 "14", 35 "15", 36 / 36.x "16", 37 / 37.x "17", 38 / 38.x "18", unknown → `"API {level}"`

- [ ] Step 1: Failing tests: `ini_round_trips_real_config` (the Pixel 10 config from the plan's reference: parse → `get("hw.lcd.width") == Some("1080")` → `to_string` re-parses equal); `ini_set_replaces_in_place`; `ini_ignores_comments_and_keeps_equals_in_values` (`a=b=c` → `b=c`); `builtin_profiles_include_phone_and_tablet`; `version_names` (`"34"`→`"14"`, `"37.2"`→`"17"`, `"99"`→`"API 99"`).
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add INI handling, device profiles and Android version names`.

### Task 9: AVD create/list/edit/clone/delete and metadata (`aemu-avd`)

**Files:** Create `crates/aemu-avd/src/avd.rs`, `src/meta.rs`, `src/snapshots.rs`; Test `crates/aemu-avd/tests/avd.rs`.

**Interfaces:**
- Consumes: Task 8.
- Produces:
  - `pub enum DeviceKind { PlayStore, Research }` with `tag_id()` (`google_apis_playstore`/`google_apis`), `tag_display()` (`Google Play`/`Google APIs`), `label()` (`Play Store`/`Research`), serde
  - `pub struct AvdSpec { pub display_name: String, pub kind: DeviceKind, pub profile: DeviceProfile, pub api_level: String, pub abi: String, pub ram_mb: u32, pub storage_gb: u32, pub cores: u32 }`
  - `pub fn avd_id_for(display_name: &str, existing: &[String]) -> String` — keep `[A-Za-z0-9._-]`, others → `_`, trim `_`, empty → `Device`, prefix `D_` if it matches a Windows reserved name (CON, PRN, AUX, NUL, COM1–9, LPT1–9; case-insensitive), append `_2`, `_3`… if taken (case-insensitive)
  - `pub struct AvdMeta { pub kind: DeviceKind, pub profile_id: String, pub form_factor: FormFactor, pub last_used: Option<String> /* RFC3339 */ }` in `<id>.avd/aemu.toml`
  - `pub struct Avd { pub id: String, pub display_name: String, pub dir: PathBuf, pub config: IniFile, pub meta: AvdMeta }` with getters `api_level()` (from `target=android-X`), `abi()`, `resolution() -> (u32,u32)`, `form_factor()`
  - `pub fn create_avd(avd_home: &Path, spec: &AvdSpec) -> Result<Avd, AvdError>` writes `<id>.ini` (`avd.ini.encoding=UTF-8`, `path=<abs>`, `path.rel=avd/<id>.avd`, `target=android-<api>`) and `config.ini` with: `AvdId`, `avd.ini.displayname`, `avd.ini.encoding=UTF-8`, `abi.type`, `hw.cpu.arch` (`arm64`/`x86_64`), `hw.cpu.ncore`, `hw.ramSize`, `disk.dataPartition.size=<n>G`, `hw.lcd.width/height/density`, `hw.device.name=<profile id>`, `hw.device.manufacturer`, `hw.keyboard=yes`, `hw.mainKeys=no`, `hw.gpu.enabled=yes`, `hw.gpu.mode=auto`, `hw.initialOrientation=portrait`, `hw.sdCard=yes`, `sdcard.size=512M`, `image.sysdir.1=system-images/android-<api>/<tag>/<abi>/`, `tag.id`, `tag.display`, `PlayStore.enabled`, `target=android-<api>`, `showDeviceFrame=no`, `fastboot.forceColdBoot=no`; plus `aemu.toml`
  - `pub fn list_avds(avd_home: &Path) -> Vec<Avd>` (skips unreadable entries; AVDs without `aemu.toml` get `kind` inferred from `tag.id`)
  - `pub fn update_hardware(avd: &mut Avd, ram_mb: u32, cores: u32, storage_gb: u32, display_name: &str) -> Result<(), AvdError>`
  - `pub fn clone_avd(avd_home: &Path, src: &Avd, new_display_name: &str) -> Result<Avd, AvdError>` — copies the folder except `*.lock` and `snapshots/` (snapshots are tied to the original), rewrites ids/paths
  - `pub fn delete_avd(avd_home: &Path, avd: &Avd) -> Result<(), AvdError>`; `pub fn dir_size(path: &Path) -> u64`; `pub fn is_locked(avd: &Avd) -> bool` (any `*.lock` present)
  - `pub fn touch_last_used(avd: &mut Avd) -> Result<(), AvdError>`
  - `pub struct SnapshotInfo { pub name: String, pub created: Option<SystemTime>, pub size: u64 }`; `pub fn list_snapshots(avd: &Avd) -> Vec<SnapshotInfo>` (dirs under `snapshots/`, skipping `default_boot`)

- [ ] Step 1: Failing tests: `avd_id_is_sanitized_and_unique` (`"Pixel 9 😀"`→`Pixel_9`; with existing `["pixel_9"]` → `Pixel_9_2`; `"CON"`→`D_CON`; `""`→`Device`); `create_writes_expected_config` (Research API 36 arm64 → `image.sysdir.1 == "system-images/android-36/google_apis/arm64-v8a/"`, `PlayStore.enabled == "false"`, `tag.id == "google_apis"`; pointer ini has `target=android-36`); `create_play_store_sets_flag`; `list_reads_created_avds_and_meta`; `list_infers_kind_without_meta`; `clone_skips_snapshots_and_locks`; `delete_removes_folder_and_pointer`; `update_hardware_changes_values`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add AVD management`.

### Task 10: Emulator launch, discovery and process supervision (`aemu-emulator`)

**Files:** Create `crates/aemu-emulator/{Cargo.toml,src/lib.rs,src/launch.rs,src/discovery.rs,src/process.rs,src/ports.rs}`; Test inline + `tests/process.rs` (uses a fake emulator script built in the test: a shell script on unix, a `.cmd` on Windows).

**Interfaces:**
- Produces:
  - `pub struct LaunchOptions { pub avd_id: String, pub console_port: u16, pub grpc_port: u16, pub cold_boot: bool, pub snapshot: Option<String>, pub http_proxy: Option<String>, pub tcpdump: Option<PathBuf>, pub writable_system: bool, pub wipe_data: bool }` + `fn args(&self) -> Vec<OsString>`: always, in this order, `-avd <id> -port <console> -grpc <grpc> -grpc-use-token -qt-hide-window`; then `-no-snapshot-load` if cold_boot, `-snapshot <name>` if set, `-http-proxy <p>`, `-tcpdump <file>`, `-writable-system`, `-wipe-data`
  - `pub fn emulator_env(paths: &AppPaths, adb_port: u16) -> Vec<(OsString, OsString)>`: `ANDROID_SDK_ROOT`, `ANDROID_HOME` = sdk; `ANDROID_AVD_HOME` = avd_home; `ANDROID_USER_HOME` and `ANDROID_EMULATOR_HOME` = user_home; `ANDROID_ADB_SERVER_PORT` = adb_port
  - `pub fn pick_ports(in_use: &[u16]) -> Option<(u16 /*console*/, u16 /*grpc*/)>`: console = first even port in 5554..=5682 where console and console+1 are free (bind-test on 127.0.0.1) and not in `in_use`; grpc = 8554 + (console − 5554)
  - `pub struct DiscoveryInfo { pub pid: u32, pub grpc_port: Option<u16>, pub grpc_token: Option<String>, pub avd_id: Option<String>, pub avd_dir: Option<PathBuf>, pub console_port: Option<u16>, pub adb_port: Option<u16> }`; `pub fn parse_discovery(text: &str, pid: u32) -> DiscoveryInfo` (keys `grpc.port`, `grpc.token`, `avd.name`, `avd.dir`, `port.serial`, `port.adb`); `pub fn discovery_dirs(user_home: &Path) -> Vec<PathBuf>` (candidates, in order: `<user_home>/avd/running`, macOS `~/Library/Caches/TemporaryItems/avd/running`, `$TMPDIR/avd/running`, Windows `%TEMP%\avd\running`; **Step 0 confirms the real one**); `pub fn scan_running(dirs: &[PathBuf], our_avd_home: &Path) -> Vec<DiscoveryInfo>` (only entries whose `avd.dir` is under our avd home and whose pid is alive)
  - `Debug` for `DiscoveryInfo` redacts the token
  - `pub enum RunState { Stopped, Starting, Booting, Running, Stopping, Failed(String) }`
  - `pub struct EmulatorProcess` with `spawn(emulator_bin: &Path, opts: &LaunchOptions, env: &[(OsString, OsString)]) -> Result<EmulatorProcess, EmuError>` (stdout/stderr captured into a 50-line ring buffer), `pid()`, `async wait_ready(&mut self, discovery_dirs: &[PathBuf], timeout: Duration) -> Result<DiscoveryInfo, EmuError>` (polls for its `pid_<pid>.ini`; if the child exits first → `EmuError::ExitedEarly { code, stderr_tail }`), `async kill(&mut self)`, `has_exited(&mut self) -> Option<i32>`

- [ ] Step 0 (manual check, no product code): start the existing Android Studio emulator binary once with `ANDROID_USER_HOME`/`ANDROID_EMULATOR_HOME` pointed at a scratch dir and `-grpc-use-token -qt-hide-window -no-window`, list where `pid_*.ini` appears and its keys; record the result in the spec's §10 table and order `discovery_dirs` accordingly. Do not modify the Android Studio SDK or its AVDs (use `-read-only`).
- [ ] Step 1: Failing tests: `args_contain_required_flags`; `args_optional_flags`; `env_points_at_app_paths`; `pick_ports_skips_used`; `parse_discovery_reads_keys` (sample ini text); `discovery_debug_redacts_token`; `early_exit_reports_stderr_tail` (fake emulator prints `ERROR | x86_64 emulation currently requires hardware acceleration!` to stderr and exits 1 → `ExitedEarly` whose `stderr_tail` contains that line); `wait_ready_finds_discovery_file` (fake emulator writes `pid_<its pid>.ini` into a temp discovery dir then sleeps).
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add emulator launch, discovery and process supervision`.

### Task 11: gRPC client and console client (`aemu-emulator`)

**Files:** Create `crates/aemu-emulator/build.rs` (tonic-prost-build, `protoc-bin-vendored` sets `PROTOC`; compiles `proto/emulator_controller.proto`, `proto/snapshot_service.proto`, `proto/snapshot.proto`, client only), `src/grpc.rs`, `src/console.rs`, `src/input.rs`; Test inline + `tests/console.rs` (fake TCP console server) + `#[ignore]` `tests/live_emulator.rs`.

**Interfaces:**
- Produces:
  - `pub struct Frame { pub width: u32, pub height: u32, pub seq: u32, pub rgb: Vec<u8> }`
  - `pub struct EmulatorClient` — `async connect(grpc_port: u16, token: &str) -> Result<Self, EmuError>` (endpoint `http://127.0.0.1:<port>`, interceptor adds `authorization: Bearer <token>`); `async stream_screen(&self, width: u32, height: u32) -> Result<impl Stream<Item = Result<Frame, EmuError>>, EmuError>` (RGB888); `async screenshot_png(&self) -> Result<Vec<u8>, EmuError>`; `async send_touch(&self, x: i32, y: i32, pressed: bool)`; `async send_key(&self, key: KeyPress)`; `async send_text(&self, text: &str)`; `async rotate(&self, o: Orientation)` (setPhysicalModel ROTATION: Portrait 0°, Landscape 90° (z = -90), ReversePortrait 180, ReverseLandscape 270); `async is_booted(&self) -> Result<bool, EmuError>` (getStatus `booted`); `async save_snapshot(&self, name)`, `load_snapshot(&self, name)`, `delete_snapshot(&self, name)`, `list_snapshots(&self) -> Vec<String>`; `async shutdown(&self)` (setVmState SHUTDOWN)
  - `pub enum KeyPress { Back, Home, AppSwitch, Power, VolumeUp, VolumeDown, Named(String) }` (sent as `KeyboardEvent` with `key` = `GoBack`, `Home`, `AppSwitch`, `Power`, `AudioVolumeUp`, `AudioVolumeDown`, eventType `keypress`)
  - `pub enum Orientation { Portrait, Landscape, ReversePortrait, ReverseLandscape }` with `next_clockwise()`
  - `pub fn map_view_to_device(view_pos: (f32, f32), view_size: (f32, f32), device_size: (u32, u32)) -> Option<(i32, i32)>` (letterboxed fit; None outside the image)
  - `pub struct ConsoleClient` — `async connect(port: u16, auth_token: &str)`, `async command(&mut self, cmd: &str) -> Result<String, EmuError>` (reads until `OK` or `KO: <msg>` line); `pub fn console_token_path(user_home: &Path) -> PathBuf` (`<user_home>/.emulator_console_auth_token`; Step 0 of Task 10 confirms; fall back to `~/.emulator_console_auth_token`); helpers `start_recording(&mut self, file: &Path)` (`screenrecord start <file>`), `stop_recording(&mut self)`

- [ ] Step 1: Failing tests: `map_view_to_device_letterboxed` (view 500×1000, device 1080×2400 → centre maps to (540,1200); point in the letterbox → None); `orientation_cycles`; `console_auth_and_command` (fake server sends banner, expects `auth <token>`, replies `OK`, then `screenrecord start x.webm` → `OK`); `console_ko_is_error` (`KO: bad` → `EmuError::Console("bad")`); proto compiles (`cargo build -p aemu-emulator`); `#[ignore] live_stream_gets_frames` (needs `AEMU_LIVE_GRPC_PORT` + `AEMU_LIVE_GRPC_TOKEN`; receives 10 frames with non-empty rgb of `width*height*3` bytes).
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add emulator gRPC and console clients`.

### Task 12: Private adb server wrapper (`aemu-adb`)

**Files:** Create `crates/aemu-adb/{Cargo.toml,src/lib.rs}`; Test inline with a fake `adb` script.

Deviation from the spec's `adb_client` suggestion, recorded in CLAUDE.md: M1 shells out to the downloaded `adb` binary (`-P <port>`) — zero extra dependencies, exact behaviour of the real tool. Revisit for M2 logcat streaming.

**Interfaces:**
- Produces: `pub struct Adb { bin: PathBuf, port: u16, env: Vec<(OsString, OsString)> }` with `new(bin, port, env)`, `async start_server(&self)`, `async kill_server(&self)`, `async devices(&self) -> Result<Vec<(String /*serial*/, String /*state*/)>, AdbError>`, `async shell(&self, serial: &str, args: &[&str]) -> Result<String, AdbError>` (args passed as separate argv entries, never through a host shell), `async wait_boot_completed(&self, serial: &str, timeout: Duration) -> Result<(), AdbError>` (polls `getprop sys.boot_completed` == `1` every 1 s), `async open_android_settings(&self, serial: &str)` (`am start -a android.settings.SETTINGS`), `async reboot_poweroff(&self, serial: &str)` (`reboot -p`), `async root(&self, serial: &str) -> Result<bool, AdbError>`; `pub fn serial_for_console_port(port: u16) -> String` (`emulator-<port>`); `pub fn tools_env_line(port: u16) -> String` (`ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>`)

- [ ] Step 1: Failing tests: `parses_devices_output` (`"List of devices attached\nemulator-5554\tdevice\n\n"`); `shell_passes_args_without_host_shell` (fake adb echoes argv; an arg containing `; rm -rf /` arrives verbatim as one argument); `uses_private_port` (fake adb records `-P 5137`); `tools_env_line_format`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add private adb server wrapper`.

### Task 13: Core orchestration (`aemu-core`)

**Files:** Create `crates/aemu-core/{Cargo.toml,src/lib.rs,src/commands.rs,src/state.rs,src/devices.rs,src/settings.rs,src/supervisor.rs}`; Test `tests/core.rs` (fake emulator + fake adb from Tasks 10/12 test helpers moved to a `aemu-testkit` dev-only crate under `crates/aemu-testkit`).

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `pub struct Settings { pub adb_port: u16 /*5137*/, pub channel: Channel /*Stable*/, pub stop_devices_on_quit: bool /*true*/ }` (TOML at `settings_file`; unknown keys ignored; invalid file → defaults + warning event)
  - `pub struct DeviceSummary { pub id: String, pub display_name: String, pub kind: DeviceKind, pub form_factor: FormFactor, pub android_version: String, pub api_level: String, pub abi: String, pub resolution: (u32, u32), pub state: RunState, pub last_used: Option<String>, pub disk_bytes: u64, pub snapshots: Vec<SnapshotInfo> }`
  - `pub enum Command { RefreshComponents, AcceptLicense(String), InstallComponent(String), CancelInstall(String), CreateDevice(AvdSpec), StartDevice { id: String, cold_boot: bool, snapshot: Option<String> }, StopDevice(String), RestartDevice(String), EditDevice { id, display_name, ram_mb, cores, storage_gb }, CloneDevice { id, new_name }, DeleteDevice(String), SaveSnapshot { id, name }, LoadSnapshot { id, name }, DeleteSnapshot { id, name }, OpenAndroidSettings(String), Screenshot(String), StartRecording(String), StopRecording(String), Rotate(String), Key { id, key: KeyPress }, Touch { id, x, y, pressed }, Text { id, text }, OpenStream { id, width, height }, CloseStream(String), CopyToolsEnv, Quit { stop_devices: bool } }`
  - `pub enum Event { Components(ComponentsView), ComponentProgress(ComponentEvent), Devices(Vec<DeviceSummary>), Frame { id: String, frame: Frame }, Saved { what: String, path: PathBuf }, Clipboard(String), Error(UserError), Accel(AccelStatus), QuitReady }`
  - `pub struct ComponentsView { pub licenses_pending: Vec<License>, pub installed: Vec<InstalledComponent>, pub missing_base: Vec<String>, pub updates: Vec<(String, Revision, Revision)>, pub images: Vec<ImageChoice> }`, `pub struct ImageChoice { pub kind: DeviceKind, pub api_level: String, pub android_version: String, pub package_path: String, pub installed: bool, pub size: u64, pub channel: Channel, pub tablet_image: bool }`
  - `pub struct CoreHandle { pub commands: std::sync::mpsc::Sender<Command>, pub events: std::sync::mpsc::Receiver<Event> }`; `pub fn start(paths: AppPaths, repaint: Box<dyn Fn() + Send + Sync>) -> CoreHandle` (spawns a thread with a multi-thread tokio runtime; `repaint` is called after every event so egui wakes up)
  - Supervisor behaviour: start → `Starting` (ports picked, process spawned) → `Booting` (discovery file found, gRPC connected) → `Running` (`is_booted` or adb `sys.boot_completed`), timeout 180 s → `Failed`; stop → `Stopping`: gRPC `shutdown`, wait 20 s, then kill; exit while Running → `Failed("The emulator stopped unexpectedly")` with stderr tail in details; restart = stop then start; startup scan rediscovers running devices of our avd home and attaches (no process handle: stop uses gRPC shutdown, then kills by pid); Edit/Clone/Delete refuse with UserError "Stop the device to …" if running or locked; `touch_last_used` on start; screenshot saved as `~/Pictures/AndroidEmulator/<id>-<YYYYMMDD-HHMMSS>.png` (macOS) / `%USERPROFILE%\Pictures\AndroidEmulator\…` (Windows); recordings `…/<id>-<timestamp>.webm` via console.

- [ ] Step 1: Failing tests: `settings_defaults_and_roundtrip`; `create_then_list_device`; `start_runs_through_states` (fake emulator writes discovery file and exits on SIGTERM; fake gRPC not needed: core treats "no gRPC" with `AEMU_TEST_SKIP_GRPC=1` test hook as booted after discovery) → events contain `Starting`, `Booting`, `Running`; `edit_refused_while_running`; `rediscovers_running_device_from_discovery_file` (pre-write a discovery file for a live sleeper process whose `avd.dir` is under the test avd home → first `Devices` event shows it `Running`); `unexpected_exit_marks_failed`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add core orchestration with device supervisor`.

### Task 14: App shell, first run and device library (`aemu-app`)

**Files:** Create `crates/aemu-app/{Cargo.toml,src/main.rs,src/app.rs,src/theme.rs,src/first_run.rs,src/library.rs,src/components_view.rs,src/widgets.rs}`; Test inline (pure view-model helpers) + egui_kittest optional later.

**Interfaces:**
- Consumes: `aemu-core::{start, Command, Event, DeviceSummary, ComponentsView}`.
- Produces: `fn main()` (eframe native, window title `AndroidEmulator`, min size 720×480); `pub fn format_bytes(u64) -> String` (`"1.9 GB"`), `pub fn format_last_used(Option<&str>, now) -> String` (`"today 18:20"`, `"yesterday"`, `"2026-12-10"`, `"never"`), `pub fn action_availability(state: &RunState) -> Actions { start, stop, restart, edit, clone, delete, save_snapshot, restore_snapshot, open_settings: Result<(), &'static str> }` (Err = reason text shown as tooltip, e.g. "Stop the device to edit it").
- Behaviour: theme follows OS light/dark (`ctx.options(|o| o.theme_preference = ThemePreference::System)`), system-ish font sizes, Låda Glass colour tokens in `theme.rs` (accent, surface, text, danger) — check `~/Desktop/code/tools/design` for token values; first run screen when `licenses_pending` or `missing_base` non-empty: shows each license text in a scroll area with "Accept" / "Decline" (decline quits), then acceleration status (Ready: green text; NeedsSetup: steps + "Check again"), then base download with per-component progress bars and Cancel; library lists `DeviceSummary` rows exactly as the spec mock (name · kind; type · Android version (API) · abi · W×H; Last used; Running/Stopped text + dot; buttons Open/Start, Stop, Restart, Snapshots ▾, ⋯ menu with Open device settings, Edit, Clone, Delete (confirm dialog), Show disk use); empty state "No devices yet" + "New device" button; footer `v{app_version()}` and "Components" link; Settings dialog (channel, adb port, stop-on-quit) and About dialog (version, license notice for Google components); "Use with my tools" button copies `tools_env_line`.

- [ ] Step 1: Failing tests: `format_bytes_units`; `format_last_used_cases`; `actions_when_running` (edit Err "Stop the device to edit it", stop Ok); `actions_when_stopped` (stop Err, start Ok, restore_snapshot Ok).
- [ ] Step 2–4: run → fail, implement, `cargo run -p aemu-app` with `AEMU_DATA_DIR=<scratch>` shows the first-run screen (manual check, screenshot saved to `docs/screenshots/first-run.png`).
- [ ] Step 5: Commit `Add app shell, first run and device library`.

### Task 15: New-device wizard (`aemu-app`)

**Files:** Create `crates/aemu-app/src/wizard.rs`; Test inline.

**Interfaces:**
- Produces: `pub struct WizardState { step: WizardStep, kind: Option<DeviceKind>, form: Option<FormFactor>, image: Option<ImageChoice>, profile: Option<DeviceProfile>, name: String, ram_mb, storage_gb, cores, show_previews: bool }`; `pub enum WizardStep { Kind, FormFactor, Version, Profile, Details, Confirm }`; `pub fn versions_for(images: &[ImageChoice], kind: DeviceKind, show_previews: bool) -> Vec<&ImageChoice>` (Stable only unless previews; newest first; tablet images preferred for Tablet when present); `pub fn build_spec(&self, host_abi: &str) -> Result<AvdSpec, &'static str>`; `pub fn default_name(profile: &DeviceProfile, kind: DeviceKind, api: &str) -> String` (`"Pixel 9 · Research · 16"` → id-safe handled by core).
- Copy: Kind step — "Play Store: for normal app testing. Has the Play Store. No root, so HTTPS decryption and Frida are limited." / "Research: for security testing. Root, system certificates and Frida. No Play Store app." Version step note under Play Store: "Apps that check device integrity (some banking apps and games) don't run on any emulator." Confirm shows download size if the image isn't installed, then `Command::InstallComponent` (if needed) followed by `Command::CreateDevice`.

- [ ] Step 1: Failing tests: `versions_hide_previews_by_default`; `versions_newest_first`; `build_spec_requires_all_choices`; `default_name_format`.
- [ ] Steps 2–5: run → fail, implement, checks pass, commit `Add new-device wizard`.

### Task 16: Device window (`aemu-app`)

**Files:** Create `crates/aemu-app/src/device_window.rs`, `src/toolbar.rs`; Test inline.

**Interfaces:**
- Consumes: `Command::{OpenStream, Touch, Key, Text, Rotate, Screenshot, StartRecording, StopRecording, SaveSnapshot, LoadSnapshot, StopDevice, RestartDevice, CloseStream}`, `Event::Frame`, `map_view_to_device`.
- Produces: one deferred viewport per open device (`ViewportId::from_hash_of(id)`), title `"{display_name} — AndroidEmulator"`; screen drawn from a reused `TextureHandle` updated with `ColorImage::from_rgb`; frames requested at the on-screen pixel size (re-request after the size settles for 300 ms); toolbar 44 px wide on the right with tooltips: Power, Volume up, Volume down, Rotate, Back, Home, Recents, Screenshot, Record (toggles, shows "● REC"), Snapshot (popup: save with name / restore list), Settings (Android settings), Library; mouse: press/drag/release → Touch; keyboard text → Text, Backspace/Enter/arrows → Named keys; closing the window asks "Stop this device?" (Stop / Keep running in background / Cancel).
- `pub fn key_for_egui(key: egui::Key) -> Option<KeyPress>`.

- [ ] Step 1: Failing tests: `key_mapping_basics` (Backspace → `Named("Backspace")`, Enter → `Named("Enter")`, ArrowUp → `Named("ArrowUp")`); `toolbar_buttons_have_tooltips` (the button table has non-empty tooltip for every entry).
- [ ] Step 2–3: run → fail, implement.
- [ ] Step 4: Live check (`#[ignore]` docs + manual): create a Research device for API 36 in a scratch data dir, start it, see the home screen, click/scroll, rotate, screenshot, record 5 s, save and restore a snapshot; save screenshots to `docs/screenshots/` (library, wizard, device window).
- [ ] Step 5: Commit `Add device window with toolbar and input`.

### Task 17: Packaging, signing scaffold, docs and standards

**Files:** Modify `crates/aemu-app/Cargo.toml` (`[package.metadata.packager]` for cargo-packager: product name AndroidEmulator, identifier `io.github.jozeta.androidemulator`, macOS `.app`/`.dmg`, Windows NSIS), Create `.github/workflows/release.yml` (manual `workflow_dispatch`; builds both targets; signs only when the secrets `APPLE_CERTIFICATE`, `APPLE_ID`, `WINDOWS_CERTIFICATE` exist, otherwise uploads unsigned artifacts), Modify `README.md` (Installation from source, Configuration with every setting and default, How to: first run, create device, start/stop, snapshots, screenshot/recording, use with my tools; screenshot grid), `CLAUDE.md` (real commands, layout, the adb deviation), `CHANGELOG.md` (Unreleased: M1 features), `.claude-standards` (any reasoned waivers).

- [ ] Step 1: `cargo packager --release` (if installed; otherwise document) builds a `.app` locally.
- [ ] Step 2: `claude-check --repo .` → fix findings or record waivers.
- [ ] Step 3: Full checks pass. Step 4: Commit `Add packaging config, release workflow and M1 docs`.

---

## Later milestones

M2 (developer tools) and M3a (traffic and certificates) get their own plans, written after M1 lands, so they can build on the real `aemu-core` command/event API.
