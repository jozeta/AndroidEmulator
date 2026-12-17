//! Frida's Android device binaries (`frida-server`, `frida-inject`) as pinned components.
//!
//! Nothing is fetched to list them: the version, the download URLs, the sizes and the
//! SHA-256 digests are constants here, and they are the only trust anchor (GitHub's asset
//! hosts serve any repository's assets). An unpacked binary must be a 64-bit little-endian
//! ELF executable for its ABI ([`check_elf`]) before it is put in place.

use crate::error::SdkError;
use crate::inventory::parse_revision;
use crate::repo::{
    Archive, ArchiveFormat, Channel, Checksum, License, RemotePackage, Repository, Revision,
};
use crate::source::ComponentSource;
use futures::future::BoxFuture;
use std::io::Read;
use std::path::Path;

/// The pinned Frida release. A version bump updates this and every size and digest in
/// [`FRIDA_ASSETS`] together, read from the release's metadata (never from a download):
/// `gh api repos/frida/frida/releases/tags/<v> --jq '.assets[]|select(.name|test("^frida-(server|inject)-.*-android-(arm64|x86_64)\\.xz$"))|{name,size,digest}'`
pub const FRIDA_VERSION: &str = "17.32.1";
/// Where Frida's release assets are downloaded from: `{BASE}{VERSION}/<asset>`.
pub const FRIDA_DOWNLOAD_BASE: &str = "https://github.com/frida/frida/releases/download/";
/// The license id Frida's packages refer to (wxWindows Library Licence 3.1).
pub const FRIDA_LICENSE_ID: &str = "frida-wxwindows-3.1";
/// Frida's `COPYING`, verbatim from the tagged source.
pub const FRIDA_LICENSE_TEXT: &str = include_str!("frida/COPYING");
/// The most a Frida binary may unpack to.
pub const MAX_FRIDA_BINARY: u64 = 256 << 20;

/// The first path segment of every Frida package.
const PACKAGE_ROOT: &str = "frida";
/// Bytes of the ELF64 header that [`check_elf`] reads (through `e_machine`).
const ELF_HEADER_READ: usize = 20;
const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;

/// One of Frida's device binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FridaTool {
    Server,
    Inject,
}

/// A device ABI Frida's binaries are offered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FridaAbi {
    Arm64,
    X86_64,
}

/// One pinned release asset: the exact size and SHA-256 (lowercase hex) of its `.xz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FridaAsset {
    pub tool: FridaTool,
    pub abi: FridaAbi,
    pub size: u64,
    pub sha256: &'static str,
}

/// The four pinned assets of [`FRIDA_VERSION`], from the release's asset `digest` fields.
pub const FRIDA_ASSETS: [FridaAsset; 4] = [
    FridaAsset {
        tool: FridaTool::Server,
        abi: FridaAbi::Arm64,
        size: 25_046_768,
        sha256: "c417116ac5903bc8c0e5941abe43d5d88bf86f61837ee3c8c78b1c743c54c276",
    },
    FridaAsset {
        tool: FridaTool::Server,
        abi: FridaAbi::X86_64,
        size: 45_684_704,
        sha256: "8f3ae0a4218fb02122ff5a193597d65c301538010ecceaa30b6e2a342c6dd2bb",
    },
    FridaAsset {
        tool: FridaTool::Inject,
        abi: FridaAbi::Arm64,
        size: 24_973_732,
        sha256: "7c0ce6493fcc3cd76558c405f86cc81e2456f251ac0be644155b023a1e4b5518",
    },
    FridaAsset {
        tool: FridaTool::Inject,
        abi: FridaAbi::X86_64,
        size: 45_606_540,
        sha256: "b18c4a48279432fe2682bd1ddec7a588e2373fbf9402acbc5a270548839ff76a",
    },
];

const TOOLS: [FridaTool; 2] = [FridaTool::Server, FridaTool::Inject];
const ABIS: [FridaAbi; 2] = [FridaAbi::Arm64, FridaAbi::X86_64];

impl FridaTool {
    /// The name the binary is stored under, in the SDK and on the device (not the names
    /// apps commonly look for).
    pub fn file_name(self) -> &'static str {
        match self {
            FridaTool::Server => "aemu-fs",
            FridaTool::Inject => "aemu-fi",
        }
    }

    /// `server` or `inject`, as in the asset names and package paths.
    fn id(self) -> &'static str {
        match self {
            FridaTool::Server => "server",
            FridaTool::Inject => "inject",
        }
    }

    fn display(self) -> &'static str {
        match self {
            FridaTool::Server => "Frida server",
            FridaTool::Inject => "Frida inject",
        }
    }
}

impl FridaAbi {
    /// The ABI for a device's `ro.product.cpu.abi` (surrounding whitespace ignored);
    /// `None` for every other ABI, the 32-bit ones included.
    pub fn from_device_abi(abi: &str) -> Option<FridaAbi> {
        match abi.trim() {
            "arm64-v8a" => Some(FridaAbi::Arm64),
            "x86_64" => Some(FridaAbi::X86_64),
            _ => None,
        }
    }

    /// The release asset's suffix: `android-arm64` or `android-x86_64`.
    pub fn asset_suffix(self) -> &'static str {
        match self {
            FridaAbi::Arm64 => "android-arm64",
            FridaAbi::X86_64 => "android-x86_64",
        }
    }

    /// The ELF `e_machine` of its binaries: 183 (AArch64) or 62 (x86-64).
    pub fn elf_machine(self) -> u16 {
        match self {
            FridaAbi::Arm64 => 183,
            FridaAbi::X86_64 => 62,
        }
    }
}

/// The component path of a Frida binary, such as `frida;server;android-arm64`.
pub fn frida_package_path(tool: FridaTool, abi: FridaAbi) -> String {
    format!("{PACKAGE_ROOT};{};{}", tool.id(), abi.asset_suffix())
}

/// The tool and ABI of a Frida package path; `None` for any other path.
fn parse_package_path(path: &str) -> Option<(FridaTool, FridaAbi)> {
    TOOLS
        .iter()
        .flat_map(|t| ABIS.iter().map(move |a| (*t, *a)))
        .find(|(t, a)| frida_package_path(*t, *a) == path)
}

/// Frida's packages, built from the pinned constants. Never touches the network.
pub struct FridaSource;

impl ComponentSource for FridaSource {
    fn name(&self) -> &str {
        PACKAGE_ROOT
    }

    fn provides_frida(&self) -> bool {
        true
    }

    fn fetch<'a>(
        &'a self,
        _client: &'a reqwest::Client,
    ) -> BoxFuture<'a, Result<Repository, SdkError>> {
        let repo = repository(FRIDA_DOWNLOAD_BASE, FRIDA_VERSION, &FRIDA_ASSETS);
        Box::pin(async move { repo })
    }
}

/// The license and one package per asset, downloaded from
/// `{base}{version}/frida-{tool}-{version}-{suffix}.xz`.
fn repository(base: &str, version: &str, assets: &[FridaAsset]) -> Result<Repository, SdkError> {
    let revision: Revision = parse_revision(version)
        .ok_or_else(|| SdkError::Xml(format!("invalid Frida version {version:?}")))?;
    let packages = assets
        .iter()
        .map(|a| {
            Ok(RemotePackage {
                path: frida_package_path(a.tool, a.abi),
                display_name: format!("{} {version} ({})", a.tool.display(), a.abi.asset_suffix()),
                revision,
                channel: Channel::Stable,
                license_ref: Some(FRIDA_LICENSE_ID.to_string()),
                dependencies: vec![],
                archives: vec![Archive {
                    host_os: None,
                    host_arch: None,
                    size: a.size,
                    checksum: Checksum::sha256(a.sha256)?,
                    format: ArchiveFormat::Xz {
                        file_name: a.tool.file_name().to_string(),
                    },
                    url: format!(
                        "{base}{version}/frida-{}-{version}-{}.xz",
                        a.tool.id(),
                        a.abi.asset_suffix()
                    ),
                }],
                sys_img: None,
                obsolete: false,
            })
        })
        .collect::<Result<Vec<_>, SdkError>>()?;
    Ok(Repository {
        licenses: vec![License {
            id: FRIDA_LICENSE_ID.to_string(),
            text: FRIDA_LICENSE_TEXT.to_string(),
        }],
        packages,
    })
}

fn refuse(what: impl Into<String>) -> SdkError {
    SdkError::UnexpectedBinary(what.into())
}

/// Checks that `path` is an ELF64 little-endian executable (`ET_EXEC` or `ET_DYN`) for `abi`.
/// Anything else, a short file included, is [`SdkError::UnexpectedBinary`].
pub fn check_elf(path: &Path, abi: FridaAbi) -> Result<(), SdkError> {
    let mut header = Vec::with_capacity(ELF_HEADER_READ);
    std::fs::File::open(path)?
        .take(ELF_HEADER_READ as u64)
        .read_to_end(&mut header)?;
    let u16_at = |i: usize| {
        header
            .get(i..i + 2)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_le_bytes)
    };
    if header.len() < ELF_HEADER_READ {
        return Err(refuse("too short to be an ELF file"));
    }
    if header.get(..4) != Some(&ELF_MAGIC[..]) {
        return Err(refuse("not an ELF file"));
    }
    if header.get(4) != Some(&ELFCLASS64) {
        return Err(refuse("not a 64-bit ELF file"));
    }
    if header.get(5) != Some(&ELFDATA2LSB) {
        return Err(refuse("not a little-endian ELF file"));
    }
    if !matches!(u16_at(16), Some(ET_EXEC | ET_DYN)) {
        return Err(refuse("not an ELF executable"));
    }
    let machine = u16_at(18).unwrap_or(0);
    if machine != abi.elf_machine() {
        return Err(refuse(format!(
            "ELF machine {machine} is not {} ({})",
            abi.elf_machine(),
            abi.asset_suffix()
        )));
    }
    Ok(())
}

/// Whether `path` is a Frida package path: its first segment is `frida` in any ASCII case.
/// Case counts because `Frida;…` installs into the same folder as `frida;…` on
/// case-insensitive filesystems. Non-ASCII lookalikes are ordinary paths: they install into
/// folders of their own.
pub fn is_frida_path(path: &str) -> bool {
    path.split(';')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case(PACKAGE_ROOT))
}

/// A Frida path whose first segment is not exactly `frida` (such as `Frida;…`). Refused
/// from every source, the Frida source included.
pub(crate) fn is_case_variant_frida_path(path: &str) -> bool {
    is_frida_path(path) && path.split(';').next() != Some(PACKAGE_ROOT)
}

/// What a Frida package must be exactly: the release it comes from and its assets. The
/// app always uses [`FridaPins::pinned`]; tests point the base at a local server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FridaPins {
    pub(crate) base: String,
    pub(crate) version: String,
    pub(crate) assets: Vec<FridaAsset>,
}

impl FridaPins {
    /// The constants: [`FRIDA_DOWNLOAD_BASE`], [`FRIDA_VERSION`], [`FRIDA_ASSETS`].
    pub(crate) fn pinned() -> Self {
        Self {
            base: FRIDA_DOWNLOAD_BASE.to_string(),
            version: FRIDA_VERSION.to_string(),
            assets: FRIDA_ASSETS.to_vec(),
        }
    }
}

/// Refuses, before any download, a `frida;` package that is not exactly one of `pins`:
/// the same revision, `license_ref` [`FRIDA_LICENSE_ID`] and archive (URL under
/// `{base}{version}/`, SHA-256, size, xz file name, any host). Other packages pass.
pub(crate) fn check_pinned(pkg: &RemotePackage, pins: &FridaPins) -> Result<(), SdkError> {
    if !is_frida_path(&pkg.path) {
        return Ok(());
    }
    let unpinned = || SdkError::UnpinnedFrida(pkg.path.clone());
    let expected = repository(&pins.base, &pins.version, &pins.assets)?;
    let want = expected
        .packages
        .iter()
        .find(|p| p.path == pkg.path)
        .ok_or_else(unpinned)?;
    let same = pkg.revision == want.revision
        && pkg.license_ref == want.license_ref
        && pkg.archives == want.archives;
    if same { Ok(()) } else { Err(unpinned()) }
}

/// The install-time check of a package unpacked into `staging`, before it is moved into
/// place: a `frida;` package must be a known Frida path, unpacked from xz to its tool's file
/// name, and that file must pass [`check_elf`] for the path's ABI. Other packages pass.
pub(crate) fn check_unpacked(
    package_path: &str,
    format: &ArchiveFormat,
    staging: &Path,
) -> Result<(), SdkError> {
    if !is_frida_path(package_path) {
        return Ok(());
    }
    let (tool, abi) = parse_package_path(package_path)
        .ok_or_else(|| refuse(format!("unknown Frida package {package_path}")))?;
    match format {
        ArchiveFormat::Xz { file_name } if file_name == tool.file_name() => {
            check_elf(&staging.join(file_name), abi)
        }
        _ => Err(refuse(format!(
            "{package_path} is not packaged as {}",
            tool.file_name()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::{ArchiveFormat, Checksum, Repository};
    use crate::source::ComponentSource;
    use crate::{ComponentEvent, ComponentManager, LicenseStore, license_hash};
    use aemu_platform::{AppPaths, Host, HostArch, HostOs};
    use futures::future::BoxFuture;
    use std::io::Write;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SERVER_ARM64: &str = "frida;server;android-arm64";

    fn client() -> reqwest::Client {
        reqwest::Client::new()
    }

    async fn pinned() -> Repository {
        FridaSource.fetch(&client()).await.unwrap()
    }

    fn host() -> Host {
        Host {
            os: HostOs::MacOs,
            arch: HostArch::Aarch64,
        }
    }

    fn big_free(_: &Path) -> std::io::Result<u64> {
        Ok(u64::MAX / 2)
    }

    /// A 64-byte ELF64 little-endian header of type DYN for `machine`.
    fn elf(machine: u16) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2; // ELFCLASS64
        h[5] = 1; // ELFDATA2LSB
        h[6] = 1; // EV_CURRENT
        h[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    fn xz(data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        let mut w =
            lzma_rust2::XzWriter::new(&mut body, lzma_rust2::XzOptions::with_preset(6)).unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap();
        body
    }

    fn sha256_hex(data: &[u8]) -> String {
        hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref())
    }

    /// Serves a fixed repository; `frida` says whether it stands in for [`FridaSource`].
    struct ListSource {
        frida: bool,
        repo: Repository,
    }

    impl ComponentSource for ListSource {
        fn name(&self) -> &str {
            if self.frida { "frida-test" } else { "other" }
        }
        fn provides_frida(&self) -> bool {
            self.frida
        }
        fn fetch<'a>(
            &'a self,
            _client: &'a reqwest::Client,
        ) -> BoxFuture<'a, Result<Repository, SdkError>> {
            let r = self.repo.clone();
            Box::pin(async move { Ok(r) })
        }
    }

    fn accept_frida_license(paths: &AppPaths) {
        LicenseStore::new(&paths.sdk)
            .accept(&crate::License {
                id: FRIDA_LICENSE_ID.into(),
                text: FRIDA_LICENSE_TEXT.into(),
            })
            .unwrap();
    }

    /// The pinned arm64 server package under another path.
    async fn pinned_as(path: &str) -> crate::RemotePackage {
        let mut p = pinned()
            .await
            .packages
            .into_iter()
            .find(|p| p.path == SERVER_ARM64)
            .unwrap();
        p.path = path.to_string();
        p
    }

    const CASE_VARIANTS: [&str; 3] = [
        "Frida;server;android-arm64",
        "FRIDA;server;android-arm64",
        "fRiDa",
    ];

    #[tokio::test]
    async fn case_variant_frida_path_is_dropped_and_refused() {
        // `install_dir` maps `Frida;…` to `<sdk>/Frida/…`, the same folder as `frida/…` on
        // case-insensitive filesystems (APFS, NTFS), so case variants are Frida paths.
        for v in CASE_VARIANTS {
            assert!(is_frida_path(v), "{v}");
        }
        // Merging: dropped from every source, the Frida source included.
        let mut variants = Vec::new();
        for v in CASE_VARIANTS {
            variants.push(pinned_as(v).await);
        }
        let repo = |packages: Vec<crate::RemotePackage>| Repository {
            licenses: vec![],
            packages,
        };
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let sources: Vec<Box<dyn ComponentSource>> = vec![
            Box::new(ListSource {
                frida: false,
                repo: repo(variants.clone()),
            }),
            Box::new(ListSource {
                frida: true,
                repo: repo(variants.clone()),
            }),
            Box::new(FridaSource),
        ];
        let mut m = ComponentManager::new(paths.clone(), host(), sources)
            .with_free_space_fn(Box::new(big_free));
        m.refresh().await.unwrap();
        let listed: Vec<&str> = m
            .available(crate::Channel::Canary)
            .iter()
            .map(|p| p.path.as_str())
            .collect();
        assert_eq!(listed.len(), 4, "{listed:?}");
        assert!(listed.iter().all(|p| p.starts_with("frida;")), "{listed:?}");
        accept_frida_license(&paths);
        let (tx, _rx) = mpsc::channel(16);
        let err = m
            .install("Frida;server;android-arm64", tx, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SdkError::NotFound(_)), "{err:?}");

        // Install: refused before any download, and again before the swap.
        let pins = FridaPins::pinned();
        let sdk = d.path().join("sdk2");
        let src = d.path().join("f.xz");
        std::fs::write(&src, xz(&elf(183))).unwrap();
        for p in &variants {
            let err = check_pinned(p, &pins).unwrap_err();
            assert!(
                matches!(err, SdkError::UnpinnedFrida(_)),
                "{}: {err:?}",
                p.path
            );
            let err = crate::install_atomically(
                &src,
                &sdk,
                p,
                &p.archives[0].checksum,
                &p.archives[0].format,
            )
            .unwrap_err();
            assert!(
                matches!(err, SdkError::UnexpectedBinary(_)),
                "{}: {err:?}",
                p.path
            );
        }
        assert!(crate::scan_installed(&sdk).is_empty());
    }

    #[tokio::test]
    async fn lookalike_frida_path_is_an_ordinary_path() {
        // A non-ASCII lookalike (Cyrillic `а` U+0430, Ukrainian `і` U+0456) is not a Frida
        // path: it is listed and installed like any other package. That is safe, because it
        // installs into its own folder, which no filesystem folds into `frida` (case folding
        // and Unicode normalization never map Cyrillic letters to Latin ones), so it can
        // never stand in for the pinned binaries.
        let lookalikes = [
            "frid\u{0430};server;android-arm64",
            "fr\u{0456}da;server;android-arm64",
        ];
        let d = tempfile::tempdir().unwrap();
        let real = crate::install_dir(d.path(), SERVER_ARM64).unwrap();
        let mut packages = Vec::new();
        for l in lookalikes {
            assert!(!is_frida_path(l), "{l}");
            assert_ne!(crate::install_dir(d.path(), l).unwrap(), real);
            let p = pinned_as(l).await;
            assert!(check_pinned(&p, &FridaPins::pinned()).is_ok());
            packages.push(p);
        }
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let source = ListSource {
            frida: false,
            repo: Repository {
                licenses: vec![],
                packages,
            },
        };
        let mut m = ComponentManager::new(paths, host(), vec![Box::new(source)]);
        m.refresh().await.unwrap();
        assert_eq!(m.available(crate::Channel::Canary).len(), 2);
    }

    #[tokio::test]
    async fn repository_frida_entry_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        // Another source (as Google's XML could) offers the arm64 server at revision 99,
        // with its own digest, URL and an already accepted license, plus a look-alike
        // Frida license listed first.
        let mut rogue = pinned().await;
        rogue.licenses = vec![crate::License {
            id: FRIDA_LICENSE_ID.into(),
            text: "anything".into(),
        }];
        rogue.packages.retain(|p| p.path == SERVER_ARM64);
        let p = &mut rogue.packages[0];
        p.revision = Revision {
            major: 99,
            ..Default::default()
        };
        p.license_ref = Some("android-sdk-license".into());
        p.archives[0].checksum = Checksum::Sha256("ab".repeat(32));
        p.archives[0].url = "https://dl.google.com/android/repository/frida.xz".into();
        let sources: Vec<Box<dyn ComponentSource>> = vec![
            Box::new(ListSource {
                frida: false,
                repo: rogue,
            }),
            Box::new(FridaSource),
        ];
        let mut m = ComponentManager::new(paths, host(), sources);
        m.refresh().await.unwrap();
        let latest = m.latest(SERVER_ARM64, crate::Channel::Canary).unwrap();
        assert_eq!(latest.revision.to_string(), FRIDA_VERSION);
        assert_eq!(latest.license_ref.as_deref(), Some(FRIDA_LICENSE_ID));
        assert_eq!(
            latest.archives[0].checksum,
            Checksum::Sha256(FRIDA_ASSETS[0].sha256.into())
        );
        assert_eq!(
            m.available(crate::Channel::Canary)
                .iter()
                .filter(|p| p.path == SERVER_ARM64)
                .count(),
            1
        );
        let frida_licenses: Vec<&crate::License> = m
            .licenses()
            .iter()
            .filter(|l| l.id == FRIDA_LICENSE_ID)
            .collect();
        assert_eq!(frida_licenses.len(), 1);
        assert_eq!(frida_licenses[0].text, FRIDA_LICENSE_TEXT);
    }

    #[tokio::test]
    async fn unpinned_frida_archive_is_refused_before_download() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(xz(&elf(183))))
            .mount(&server)
            .await;
        let base = format!("{}/", server.uri());
        let asset = FRIDA_ASSETS[0];
        let pins = FridaPins {
            base: base.clone(),
            version: FRIDA_VERSION.into(),
            assets: vec![asset],
        };
        let good = repository(&base, FRIDA_VERSION, &[asset]).unwrap();
        type Change = fn(&mut crate::RemotePackage);
        let changes: [(&str, Change); 6] = [
            ("url", |p| p.archives[0].url.push_str("?x")),
            ("digest", |p| {
                p.archives[0].checksum = Checksum::Sha256("ab".repeat(32))
            }),
            ("size", |p| p.archives[0].size += 1),
            ("license", |p| {
                p.license_ref = Some("android-sdk-license".into())
            }),
            ("revision", |p| p.revision.micro += 1),
            ("file name", |p| {
                p.archives[0].format = ArchiveFormat::Xz {
                    file_name: "frida-server".into(),
                }
            }),
        ];
        for (what, change) in changes {
            let mut repo = good.clone();
            change(&mut repo.packages[0]);
            let d = tempfile::tempdir().unwrap();
            let paths = AppPaths::from_root(d.path().to_path_buf());
            let source = ListSource { frida: true, repo };
            let mut m = ComponentManager::new(paths.clone(), host(), vec![Box::new(source)])
                .with_free_space_fn(Box::new(big_free))
                .with_frida_pins(pins.clone());
            m.refresh().await.unwrap();
            accept_frida_license(&paths);
            // An accepted Google license too, so a swapped `license_ref` would pass otherwise.
            LicenseStore::new(&paths.sdk)
                .accept(&crate::License {
                    id: "android-sdk-license".into(),
                    text: "Terms".into(),
                })
                .unwrap();
            let (tx, _rx) = mpsc::channel(16);
            let err = m
                .install(SERVER_ARM64, tx, CancellationToken::new())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, SdkError::UnpinnedFrida(p) if p == SERVER_ARM64),
                "{what}: {err:?}"
            );
            assert!(!paths.sdk.join(".downloads").exists(), "{what}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        // The pinned real release is refused only for its license here, never as unpinned.
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let mut m = ComponentManager::new(paths, host(), vec![Box::new(FridaSource)]);
        m.refresh().await.unwrap();
        let (tx, _rx) = mpsc::channel(16);
        let err = m
            .install(SERVER_ARM64, tx, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::LicenseNotAccepted { .. }),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn frida_source_lists_four_packages_without_network() {
        // The source never uses the client: a client whose every request would fail
        // through an unreachable proxy still gets the list.
        let offline = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all("http://127.0.0.1:9").unwrap())
            .build()
            .unwrap();
        let repo = FridaSource.fetch(&offline).await.unwrap();
        assert_eq!(
            repo.licenses,
            vec![crate::License {
                id: FRIDA_LICENSE_ID.into(),
                text: FRIDA_LICENSE_TEXT.into(),
            }]
        );
        let mut paths: Vec<&str> = repo.packages.iter().map(|p| p.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "frida;inject;android-arm64",
                "frida;inject;android-x86_64",
                "frida;server;android-arm64",
                "frida;server;android-x86_64",
            ]
        );
        let revision = Revision {
            major: 17,
            minor: 32,
            micro: 1,
            preview: None,
        };
        for p in &repo.packages {
            assert_eq!(p.revision, revision, "{}", p.path);
            assert_eq!(p.revision.to_string(), FRIDA_VERSION);
            assert_eq!(p.channel, crate::Channel::Stable);
            assert_eq!(p.license_ref.as_deref(), Some(FRIDA_LICENSE_ID));
            assert!(p.dependencies.is_empty() && p.sys_img.is_none() && !p.obsolete);
            assert_eq!(p.archives.len(), 1);
            let a = &p.archives[0];
            assert_eq!((a.host_os.as_deref(), a.host_arch.as_deref()), (None, None));
            assert!(matches!(a.checksum, Checksum::Sha256(_)), "{a:?}");
            let tool = if p.path.contains(";server;") {
                FridaTool::Server
            } else {
                FridaTool::Inject
            };
            assert_eq!(
                a.format,
                ArchiveFormat::Xz {
                    file_name: tool.file_name().into()
                }
            );
            // Offered on every host.
            for os in [HostOs::MacOs, HostOs::Windows] {
                for arch in [HostArch::Aarch64, HostArch::X64] {
                    assert!(p.archive_for(&Host { os, arch }).is_some());
                }
            }
        }
    }

    #[tokio::test]
    async fn asset_urls_are_under_the_pinned_release() {
        assert_eq!(FRIDA_VERSION, "17.32.1");
        assert_eq!(
            FRIDA_DOWNLOAD_BASE,
            "https://github.com/frida/frida/releases/download/"
        );
        let repo = pinned().await;
        let url = |path: &str| {
            let p = repo.packages.iter().find(|p| p.path == path).unwrap();
            p.archives[0].url.clone()
        };
        let base = format!("{FRIDA_DOWNLOAD_BASE}{FRIDA_VERSION}/");
        for (path, asset) in [
            (
                "frida;server;android-arm64",
                "frida-server-17.32.1-android-arm64.xz",
            ),
            (
                "frida;server;android-x86_64",
                "frida-server-17.32.1-android-x86_64.xz",
            ),
            (
                "frida;inject;android-arm64",
                "frida-inject-17.32.1-android-arm64.xz",
            ),
            (
                "frida;inject;android-x86_64",
                "frida-inject-17.32.1-android-x86_64.xz",
            ),
        ] {
            assert_eq!(url(path), format!("{base}{asset}"));
        }
        // The pins: every asset once, real sizes, 64 lowercase hex digits each.
        for a in &FRIDA_ASSETS {
            assert_eq!(a.sha256.len(), 64, "{a:?}");
            assert!(
                a.sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{a:?}"
            );
            assert!(a.size > 1 << 20 && a.size < MAX_FRIDA_BINARY, "{a:?}");
            let n = FRIDA_ASSETS
                .iter()
                .filter(|b| (b.tool, b.abi) == (a.tool, a.abi))
                .count();
            assert_eq!(n, 1, "{a:?}");
        }
        let p = repo
            .packages
            .iter()
            .find(|p| p.path == "frida;server;android-arm64")
            .unwrap();
        assert_eq!(p.archives[0].size, 25_046_768);
        assert_eq!(
            p.archives[0].checksum,
            Checksum::Sha256(
                "c417116ac5903bc8c0e5941abe43d5d88bf86f61837ee3c8c78b1c743c54c276".into()
            )
        );
    }

    #[test]
    fn abi_mapping() {
        assert_eq!(
            FridaAbi::from_device_abi("arm64-v8a"),
            Some(FridaAbi::Arm64)
        );
        assert_eq!(FridaAbi::from_device_abi("x86_64"), Some(FridaAbi::X86_64));
        for other in ["armeabi-v7a", "x86", "", "arm64", "X86_64"] {
            assert_eq!(FridaAbi::from_device_abi(other), None, "{other:?}");
        }
        assert_eq!(FridaAbi::Arm64.asset_suffix(), "android-arm64");
        assert_eq!(FridaAbi::X86_64.asset_suffix(), "android-x86_64");
        assert_eq!(FridaAbi::Arm64.elf_machine(), 183);
        assert_eq!(FridaAbi::X86_64.elf_machine(), 62);
        assert_eq!(FridaTool::Server.file_name(), "aemu-fs");
        assert_eq!(FridaTool::Inject.file_name(), "aemu-fi");
        assert_eq!(
            frida_package_path(FridaTool::Server, FridaAbi::Arm64),
            SERVER_ARM64
        );
        assert_eq!(
            frida_package_path(FridaTool::Inject, FridaAbi::X86_64),
            "frida;inject;android-x86_64"
        );
    }

    #[test]
    fn license_text_is_the_wxwindows_licence() {
        assert_eq!(
            FRIDA_LICENSE_TEXT.lines().next().map(str::trim),
            Some("wxWindows Library Licence, Version 3.1")
        );
        assert_eq!(FRIDA_LICENSE_TEXT.lines().count(), 50);
        // Frida 17.32.1's COPYING, byte for byte (a CRLF checkout would change it).
        assert_eq!(
            sha256_hex(FRIDA_LICENSE_TEXT.as_bytes()),
            "5ea1544b51a28bc823b03159190d4108f9fb4f4ef912389f5137c6d295e175b2"
        );
    }

    #[tokio::test]
    async fn frida_install_needs_accepted_license() {
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let mut m = ComponentManager::new(paths.clone(), host(), vec![Box::new(FridaSource)])
            .with_free_space_fn(Box::new(big_free));
        m.refresh().await.unwrap();
        let required = m.required_licenses(SERVER_ARM64);
        assert_eq!(required.len(), 1);
        assert_eq!(required[0].id, FRIDA_LICENSE_ID);
        assert_eq!(
            license_hash(&required[0].text),
            license_hash(FRIDA_LICENSE_TEXT)
        );
        let (tx, _rx) = mpsc::channel(16);
        // Refused before any download (the pinned URLs are never requested in tests).
        let err = m
            .install(SERVER_ARM64, tx, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, SdkError::LicenseNotAccepted { id } if id == FRIDA_LICENSE_ID),
            "{err:?}"
        );
        assert!(!paths.sdk.join(".downloads").exists());
        assert!(m.installed().is_empty());
    }

    #[test]
    fn wrong_elf_machine_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("bin");
        std::fs::write(&f, elf(62)).unwrap();
        assert!(check_elf(&f, FridaAbi::X86_64).is_ok());
        let err = check_elf(&f, FridaAbi::Arm64).unwrap_err();
        assert!(matches!(err, SdkError::UnexpectedBinary(_)), "{err:?}");
        std::fs::write(&f, elf(183)).unwrap();
        assert!(check_elf(&f, FridaAbi::Arm64).is_ok());
        assert!(check_elf(&f, FridaAbi::X86_64).is_err());
    }

    #[test]
    fn non_elf_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("bin");
        let mut bad: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("text", b"#!/system/bin/sh\necho hi\n".to_vec()),
            ("short", elf(183)[..19].to_vec()),
        ];
        let mut class32 = elf(183);
        class32[4] = 1;
        bad.push(("32-bit", class32));
        let mut big_endian = elf(183);
        big_endian[5] = 2;
        bad.push(("big-endian", big_endian));
        let mut relocatable = elf(183);
        relocatable[16..18].copy_from_slice(&1u16.to_le_bytes());
        bad.push(("relocatable", relocatable));
        let mut core = elf(183);
        core[16..18].copy_from_slice(&4u16.to_le_bytes());
        bad.push(("core", core));
        for (what, bytes) in bad {
            std::fs::write(&f, &bytes).unwrap();
            let err = check_elf(&f, FridaAbi::Arm64).unwrap_err();
            assert!(
                matches!(err, SdkError::UnexpectedBinary(_)),
                "{what}: {err:?}"
            );
        }
        let mut exec = elf(183);
        exec[16..18].copy_from_slice(&2u16.to_le_bytes());
        std::fs::write(&f, &exec).unwrap();
        assert!(check_elf(&f, FridaAbi::Arm64).is_ok());
        assert!(check_elf(&d.path().join("missing"), FridaAbi::Arm64).is_err());
    }

    /// A manager whose Frida list and pins come from `assets` served at `server`, with the
    /// license accepted.
    async fn served_manager(
        server: &MockServer,
        assets: Vec<FridaAsset>,
    ) -> (tempfile::TempDir, AppPaths, ComponentManager) {
        let d = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(d.path().to_path_buf());
        let pins = FridaPins {
            base: format!("{}/", server.uri()),
            version: FRIDA_VERSION.into(),
            assets,
        };
        let source = ListSource {
            frida: true,
            repo: repository(&pins.base, &pins.version, &pins.assets).unwrap(),
        };
        let mut m = ComponentManager::new(paths.clone(), host(), vec![Box::new(source)])
            .with_free_space_fn(Box::new(big_free))
            .with_frida_pins(pins);
        m.refresh().await.unwrap();
        accept_frida_license(&paths);
        (d, paths, m)
    }

    /// Serves `binary`, xz-compressed, as the server arm64 asset; returns its pin.
    async fn serve_server_arm64(server: &MockServer, binary: &[u8]) -> FridaAsset {
        let body = xz(binary);
        Mock::given(method("GET"))
            .and(path(format!(
                "/{FRIDA_VERSION}/frida-server-{FRIDA_VERSION}-android-arm64.xz"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
            .mount(server)
            .await;
        FridaAsset {
            tool: FridaTool::Server,
            abi: FridaAbi::Arm64,
            size: body.len() as u64,
            sha256: Box::leak(sha256_hex(&body).into_boxed_str()),
        }
    }

    #[tokio::test]
    async fn installs_server_from_a_local_fixture_server() {
        let server = MockServer::start().await;
        let binary = elf(183);
        let asset = serve_server_arm64(&server, &binary).await;
        let (_d, paths, m) = served_manager(&server, vec![asset]).await;
        let (tx, mut rx) = mpsc::channel(256);
        let c = m
            .install(SERVER_ARM64, tx, CancellationToken::new())
            .await
            .unwrap();
        while let Some(e) = rx.recv().await {
            assert!(!matches!(e, ComponentEvent::Failed { .. }), "{e:?}");
        }
        assert_eq!(c.dir, paths.sdk.join("frida/server/android-arm64"));
        assert_eq!(c.revision.to_string(), FRIDA_VERSION);
        assert_eq!(std::fs::read(c.dir.join("aemu-fs")).unwrap(), binary);
        assert!(
            m.installed()
                .iter()
                .any(|i| i.path == SERVER_ARM64 && i.revision == c.revision)
        );
        assert!(!paths.sdk.join(".staging").exists());
    }

    #[tokio::test]
    async fn install_refuses_a_binary_for_another_abi() {
        let server = MockServer::start().await;
        // An x86-64 binary served as the arm64 server: right digest, wrong machine.
        let asset = serve_server_arm64(&server, &elf(62)).await;
        let (_d, paths, m) = served_manager(&server, vec![asset]).await;
        let (tx, _rx) = mpsc::channel(256);
        let err = m
            .install(SERVER_ARM64, tx, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SdkError::UnexpectedBinary(_)), "{err:?}");
        assert!(!paths.sdk.join("frida").exists());
        assert!(!paths.sdk.join(".staging").exists());
        assert!(m.installed().is_empty());
    }
}
