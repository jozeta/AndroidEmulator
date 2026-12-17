//! Component manager: the merged list of remote packages, what is installed, and installs
//! with license checks, dependency order, disk-space checks and progress events.

use crate::download::{DownloadProgress, download_verified, http_client};
use crate::error::SdkError;
use crate::frida::{
    FRIDA_LICENSE_ID, FridaPins, check_pinned, is_case_variant_frida_path, is_frida_path,
};
use crate::install::{MAX_XZ_UNPACKED_BYTES, install_atomically};
use crate::inventory::{InstalledComponent, scan_installed};
use crate::license::LicenseStore;
use crate::repo::{Archive, ArchiveFormat, Channel, License, RemotePackage, Repository, Revision};
use crate::source::ComponentSource;
use crate::user_error::UserError;
use aemu_platform::{AppPaths, Host};
use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;
use tokio::sync::mpsc::Sender;
use tokio_util::sync::CancellationToken;

/// Reports the free bytes on the volume holding a path.
pub type FreeSpaceFn = Box<dyn Fn(&Path) -> io::Result<u64> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Downloading,
    Verifying,
    Unpacking,
    Finalizing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentEvent {
    Progress {
        path: String,
        phase: Phase,
        done: u64,
        total: u64,
    },
    Installed(InstalledComponent),
    Failed {
        path: String,
        error: UserError,
    },
}

type SharedFreeSpaceFn = Arc<dyn Fn(&Path) -> io::Result<u64> + Send + Sync>;

pub struct ComponentManager {
    paths: AppPaths,
    host: Host,
    sources: Arc<Vec<Box<dyn ComponentSource>>>,
    licenses: Vec<License>,
    packages: Vec<RemotePackage>,
    warnings: Vec<String>,
    /// Newest channel `install` may pick a revision from (default: stable only).
    channel_max: Channel,
    free_space: SharedFreeSpaceFn,
    /// Held for a whole install so two installs never race on the same target directory.
    install_lock: Arc<Mutex<()>>,
    /// What a `frida;` package must be exactly to be installed.
    frida_pins: FridaPins,
}

/// Fetches the component list without borrowing the manager, so a caller can
/// fetch without holding a lock on it; see [`ComponentManager::fetcher`].
pub struct Fetcher {
    sources: Arc<Vec<Box<dyn ComponentSource>>>,
}

/// A fetched component list, to [`apply`](ComponentManager::apply).
pub struct Fetched {
    licenses: Vec<License>,
    packages: Vec<RemotePackage>,
    warnings: Vec<String>,
}

impl Fetched {
    /// Sources that failed while at least one other succeeded.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

impl Fetcher {
    /// Fetches every source. A failing source becomes a warning as long as at
    /// least one other source succeeded; if all fail, the first error is returned.
    pub async fn fetch(&self) -> Result<Fetched, SdkError> {
        let client = http_client()?;
        let mut licenses: Vec<License> = vec![];
        let mut packages = vec![];
        let mut warnings = vec![];
        let mut first_err: Option<SdkError> = None;
        let mut ok = 0usize;
        for source in self.sources.iter() {
            match source.fetch(&client).await {
                Ok(mut repo) => {
                    ok += 1;
                    drop_case_variant_frida(&mut repo);
                    if !source.provides_frida() {
                        drop_frida(&mut repo);
                    }
                    for l in repo.licenses {
                        if !licenses.contains(&l) {
                            licenses.push(l);
                        }
                    }
                    packages.extend(repo.packages);
                }
                Err(e) => {
                    warnings.push(format!("{}: {e}", source.name()));
                    first_err.get_or_insert(e);
                }
            }
        }
        if ok == 0
            && let Some(e) = first_err
        {
            return Err(e);
        }
        Ok(Fetched {
            licenses,
            packages,
            warnings,
        })
    }
}

/// Removes Frida's packages and license from a source other than [`crate::FridaSource`]:
/// they come only from the pins. Logs each dropped path (nothing else of the entry).
fn drop_frida(repo: &mut Repository) {
    repo.packages.retain(|p| {
        let frida = is_frida_path(&p.path);
        if frida {
            tracing::warn!(path = %p.path, "ignored a Frida package from another source");
        }
        !frida
    });
    repo.licenses.retain(|l| l.id != FRIDA_LICENSE_ID);
}

/// Removes packages whose first path segment is `frida` in another case (`Frida;…`), from
/// every source: they would install into Frida's folder on case-insensitive filesystems.
fn drop_case_variant_frida(repo: &mut Repository) {
    repo.packages.retain(|p| {
        let variant = is_case_variant_frida_path(&p.path);
        if variant {
            tracing::warn!(path = %p.path, "ignored a package that names Frida in another case");
        }
        !variant
    });
}

/// One package of an install plan.
struct Step {
    pkg: RemotePackage,
    /// Minimum revision a dependency needs (`None`: any).
    min: Option<Revision>,
    /// The requested package itself: installed even if present.
    requested: bool,
}

/// An install planned by [`ComponentManager::prepare_install`]. It owns
/// everything it needs, so the manager need not stay borrowed (or locked)
/// while it downloads.
pub struct InstallJob {
    path: String,
    plan: Result<Vec<Step>, SdkError>,
    paths: AppPaths,
    host: Host,
    free_space: SharedFreeSpaceFn,
    lock: Arc<Mutex<()>>,
}

/// Disk needed for an archive: download plus unpacked copy plus the previous version. An xz
/// file may unpack to many times its size, so its cap is counted instead.
fn space_needed(archive: &Archive) -> u64 {
    match archive.format {
        ArchiveFormat::Zip => archive.size.saturating_mul(22) / 10,
        ArchiveFormat::Xz { .. } => archive.size.saturating_add(MAX_XZ_UNPACKED_BYTES),
    }
}

/// `api_level` as comparable numbers (`"36"` -> (36, 0), `"37.2"` -> (37, 2)).
fn api_key(api: &str) -> (u32, u32) {
    let mut it = api.split('.');
    let major = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    let minor = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    (major, minor)
}

impl ComponentManager {
    pub fn new(paths: AppPaths, host: Host, sources: Vec<Box<dyn ComponentSource>>) -> Self {
        Self {
            paths,
            host,
            sources: Arc::new(sources),
            licenses: vec![],
            packages: vec![],
            warnings: vec![],
            channel_max: Channel::Stable,
            free_space: Arc::new(aemu_platform::free_space),
            install_lock: Arc::new(Mutex::new(())),
            frida_pins: FridaPins::pinned(),
        }
    }

    /// Tests serve Frida assets from a local server, with pins to match.
    #[cfg(test)]
    pub(crate) fn with_frida_pins(mut self, pins: FridaPins) -> Self {
        self.frida_pins = pins;
        self
    }

    /// Replace the free-space probe (tests inject a small or fixed value).
    pub fn with_free_space_fn(mut self, f: FreeSpaceFn) -> Self {
        self.free_space = Arc::from(f);
        self
    }

    /// Changes the newest channel offered, for a manager already in use.
    pub fn set_channel_max(&mut self, max: Channel) {
        self.channel_max = max;
    }

    /// Allow `install` to pick revisions from channels up to `max` (default `Stable`).
    pub fn with_channel_max(mut self, max: Channel) -> Self {
        self.channel_max = max;
        self
    }

    /// Fetch every source and replace the merged list. A failing source is recorded in
    /// [`warnings`](Self::warnings) as long as at least one other source succeeded; if all
    /// fail, the first error is returned and the previous list is kept.
    pub async fn refresh(&mut self) -> Result<(), SdkError> {
        let fetched = self.fetcher().fetch().await?;
        self.apply(fetched);
        Ok(())
    }

    /// A fetcher for the component list that does not borrow the manager.
    pub fn fetcher(&self) -> Fetcher {
        Fetcher {
            sources: self.sources.clone(),
        }
    }

    /// Replaces the merged list with a fetched one.
    pub fn apply(&mut self, fetched: Fetched) {
        self.licenses = fetched.licenses;
        self.packages = fetched.packages;
        self.warnings = fetched.warnings;
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn licenses(&self) -> &[License] {
        &self.licenses
    }

    pub fn installed(&self) -> Vec<InstalledComponent> {
        scan_installed(&self.paths.sdk)
    }

    fn offered(&self, p: &RemotePackage, channel_max: Channel) -> bool {
        !p.obsolete && p.channel <= channel_max && p.archive_for(&self.host).is_some()
    }

    /// Non-obsolete packages with an archive for this host, up to `channel_max`.
    pub fn available(&self, channel_max: Channel) -> Vec<&RemotePackage> {
        self.packages
            .iter()
            .filter(|p| self.offered(p, channel_max))
            .collect()
    }

    /// System images for this host's ABI with `tag`, newest API level first.
    pub fn system_images(&self, tag: &str, channel_max: Channel) -> Vec<&RemotePackage> {
        let abi = self.host.image_abi();
        let mut v: Vec<&RemotePackage> = self
            .packages
            .iter()
            .filter(|p| self.offered(p, channel_max))
            .filter(|p| {
                p.sys_img
                    .as_ref()
                    .is_some_and(|s| s.abi == abi && s.tags.iter().any(|t| t == tag))
            })
            .collect();
        v.sort_by_key(|p| {
            let api = p.sys_img.as_ref().map_or((0, 0), |s| api_key(&s.api_level));
            std::cmp::Reverse((api, p.revision))
        });
        v
    }

    /// The paths in `paths` that are not installed at any revision.
    pub fn missing(&self, paths: &[&str]) -> Vec<String> {
        let installed = self.installed();
        paths
            .iter()
            .filter(|p| !installed.iter().any(|c| c.path == **p))
            .map(|p| p.to_string())
            .collect()
    }

    /// Installed components with a newer stable revision available.
    pub fn updates(&self) -> Vec<(InstalledComponent, &RemotePackage)> {
        self.installed()
            .into_iter()
            .filter_map(|c| {
                let newest = self.latest(&c.path, Channel::Stable)?;
                (newest.revision > c.revision).then_some((c, newest))
            })
            .collect()
    }

    /// Highest revision of `path` offered for this host within `channel_max`.
    pub(crate) fn latest(&self, path: &str, channel_max: Channel) -> Option<&RemotePackage> {
        self.packages
            .iter()
            .filter(|p| p.path == path && self.offered(p, channel_max))
            .max_by_key(|p| p.revision)
    }

    /// Install order for `path`: missing dependencies first (depth first), then `path`.
    fn plan(&self, path: &str) -> Result<Vec<&RemotePackage>, SdkError> {
        Ok(self
            .plan_steps(path)?
            .into_iter()
            .map(|(pkg, _, _)| pkg)
            .collect())
    }

    /// [`plan`](Self::plan) with each package's minimum revision and whether
    /// it is the requested one.
    fn plan_steps(&self, path: &str) -> Result<PlanSteps<'_>, SdkError> {
        let installed = self.installed();
        let mut order = vec![];
        let mut seen = HashSet::new();
        self.plan_into(path, None, true, &installed, &mut seen, &mut order)?;
        Ok(order)
    }

    fn plan_into<'a>(
        &'a self,
        path: &str,
        min: Option<Revision>,
        force: bool,
        installed: &[InstalledComponent],
        seen: &mut HashSet<String>,
        order: &mut PlanSteps<'a>,
    ) -> Result<(), SdkError> {
        if !seen.insert(path.to_string()) {
            return Ok(());
        }
        if !force
            && installed
                .iter()
                .any(|c| c.path == path && min.is_none_or(|m| c.revision >= m))
        {
            return Ok(());
        }
        let pkg = match self.latest(path, self.channel_max) {
            Some(p) => p,
            None if self.packages.iter().any(|p| p.path == path) => {
                return Err(SdkError::NoArchiveForHost(path.to_string()));
            }
            None => return Err(SdkError::NotFound(path.to_string())),
        };
        for (dep, dep_min) in &pkg.dependencies {
            self.plan_into(dep, *dep_min, false, installed, seen, order)?;
        }
        order.push((pkg, min, force));
        Ok(())
    }

    /// Licenses of `path` and its missing dependencies that the user has not accepted yet.
    pub fn required_licenses(&self, path: &str) -> Vec<&License> {
        let Ok(plan) = self.plan(path) else {
            return vec![];
        };
        let store = LicenseStore::new(&self.paths.sdk);
        let mut out: Vec<&License> = vec![];
        for id in plan.iter().filter_map(|p| p.license_ref.as_deref()) {
            if let Some(l) = self.licenses.iter().find(|l| l.id == id)
                && !store.is_accepted(l)
                && !out.iter().any(|o| o.id == l.id)
            {
                out.push(l);
            }
        }
        out
    }

    /// Install `path` and any missing dependencies, one at a time. Fails with
    /// `LicenseNotAccepted` before downloading anything if a license is unaccepted.
    pub async fn install(
        &self,
        path: &str,
        events: Sender<ComponentEvent>,
        cancel: CancellationToken,
    ) -> Result<InstalledComponent, SdkError> {
        self.prepare_install(path).run(events, cancel).await
    }

    /// Plans installing `path` (checking licenses) and returns a job that
    /// owns what it needs: run it after letting go of the manager.
    pub fn prepare_install(&self, path: &str) -> InstallJob {
        let plan = self.check_plan(path).map(|steps| {
            steps
                .into_iter()
                .map(|(pkg, min, requested)| Step {
                    pkg: pkg.clone(),
                    min,
                    requested,
                })
                .collect()
        });
        InstallJob {
            path: path.to_string(),
            plan,
            paths: self.paths.clone(),
            host: self.host,
            free_space: self.free_space.clone(),
            lock: self.install_lock.clone(),
        }
    }

    /// The plan, after checking that every license it needs is known and accepted.
    fn check_plan(&self, path: &str) -> Result<PlanSteps<'_>, SdkError> {
        let plan = self.plan_steps(path)?;
        // Before any license check or download: a Frida package must be exactly the pin.
        for (p, _, _) in &plan {
            check_pinned(p, &self.frida_pins)?;
        }
        let store = LicenseStore::new(&self.paths.sdk);
        for id in plan.iter().filter_map(|(p, _, _)| p.license_ref.as_deref()) {
            let accepted = self
                .licenses
                .iter()
                .find(|l| l.id == id)
                .is_some_and(|l| store.is_accepted(l));
            if !accepted {
                return Err(SdkError::LicenseNotAccepted { id: id.to_string() });
            }
        }
        Ok(plan)
    }
}

/// Packages in install order with their minimum revision and whether each is
/// the requested one.
type PlanSteps<'a> = Vec<(&'a RemotePackage, Option<Revision>, bool)>;

impl InstallJob {
    /// Installs the planned packages, one install at a time across the
    /// manager. Dependencies another install has put in place meanwhile are
    /// skipped. Every failure is also sent as `ComponentEvent::Failed`.
    pub async fn run(
        mut self,
        events: Sender<ComponentEvent>,
        cancel: CancellationToken,
    ) -> Result<InstalledComponent, SdkError> {
        let lock = self.lock.clone();
        let _guard = lock.lock().await;
        let plan = match std::mem::replace(&mut self.plan, Ok(vec![])) {
            Ok(p) => p,
            Err(e) => {
                emit_failed(&events, &self.path, &e).await;
                return Err(e);
            }
        };
        let installed = scan_installed(&self.paths.sdk);
        let mut last = None;
        for step in &plan {
            let present = !step.requested
                && installed
                    .iter()
                    .any(|c| c.path == step.pkg.path && step.min.is_none_or(|m| c.revision >= m));
            if present {
                continue;
            }
            match self.install_one(&step.pkg, &events, &cancel).await {
                Ok(c) => {
                    let _ = events.send(ComponentEvent::Installed(c.clone())).await;
                    last = Some(c);
                }
                Err(e) => {
                    emit_failed(&events, &step.pkg.path, &e).await;
                    return Err(e);
                }
            }
        }
        last.ok_or_else(|| SdkError::NotFound(self.path.clone()))
    }

    async fn install_one(
        &self,
        pkg: &RemotePackage,
        events: &Sender<ComponentEvent>,
        cancel: &CancellationToken,
    ) -> Result<InstalledComponent, SdkError> {
        let archive = pkg
            .archive_for(&self.host)
            .ok_or_else(|| SdkError::NoArchiveForHost(pkg.path.clone()))?;
        // The checksum names the download file, so it must be plain hex.
        if !archive.checksum.is_valid() {
            return Err(SdkError::Xml(format!("invalid checksum for {}", pkg.path)));
        }
        let needed = space_needed(archive);
        let available = (self.free_space)(&self.paths.sdk)?;
        if available < needed {
            return Err(SdkError::DiskFull { needed, available });
        }

        let client = http_client()?;
        let ext = match archive.format {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::Xz { .. } => "xz",
        };
        let download = self
            .paths
            .sdk
            .join(".downloads")
            .join(format!("{}.{ext}", archive.checksum.hex()));
        let progress = |phase: Phase, done: u64, total: u64| ComponentEvent::Progress {
            path: pkg.path.clone(),
            phase,
            done,
            total,
        };
        let on_progress = |p: DownloadProgress| {
            // Progress is best effort: drop it if the receiver is behind.
            let _ = events.try_send(progress(Phase::Downloading, p.done, p.total));
        };
        download_verified(&client, archive, &download, &on_progress, cancel).await?;
        // The verified archive is removed on every exit path from here on.
        let _download_guard = RemoveOnDrop(download.clone());

        let send = |phase: Phase| events.send(progress(phase, archive.size, archive.size));
        let _ = send(Phase::Verifying).await;
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled);
        }
        let _ = send(Phase::Unpacking).await;
        let sdk = self.paths.sdk.clone();
        let (download2, pkg2) = (download.clone(), pkg.clone());
        let (checksum, format) = (archive.checksum.clone(), archive.format.clone());
        let installed = tokio::task::spawn_blocking(move || {
            install_atomically(&download2, &sdk, &pkg2, &checksum, &format)
        })
        .await
        .map_err(|e| SdkError::Io(io::Error::other(e.to_string())))??;
        let _ = send(Phase::Finalizing).await;
        Ok(installed)
    }
}

/// Deletes a file when dropped.
struct RemoveOnDrop(std::path::PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            tracing::warn!(error = %e, "could not remove the downloaded archive");
        }
    }
}

async fn emit_failed(events: &Sender<ComponentEvent>, path: &str, err: &SdkError) {
    let _ = events
        .send(ComponentEvent::Failed {
            path: path.to_string(),
            error: UserError::for_component(err, path),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::Checksum;

    #[test]
    fn xz_space_counts_the_unpack_cap() {
        let mut a = Archive {
            host_os: None,
            host_arch: None,
            size: 1000,
            checksum: Checksum::Sha256("ab".repeat(32)),
            format: ArchiveFormat::Zip,
            url: String::new(),
        };
        assert_eq!(space_needed(&a), 2200);
        a.format = ArchiveFormat::Xz {
            file_name: "aemu-fs".into(),
        };
        assert_eq!(space_needed(&a), 1000 + MAX_XZ_UNPACKED_BYTES);
    }
}
