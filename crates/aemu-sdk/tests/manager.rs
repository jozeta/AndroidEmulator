use std::io::Write;
use std::path::Path;

use aemu_platform::{AppPaths, Host, HostArch, HostOs};
use aemu_sdk::repo::{
    Archive, ArchiveFormat, Channel, Checksum, License, RemotePackage, Repository, Revision,
    SysImgDetails,
};
use aemu_sdk::{
    ComponentEvent, ComponentManager, ComponentSource, LicenseStore, Phase, SdkError, UserError,
};
use futures::future::BoxFuture;
use sha1::{Digest, Sha1};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Serves a prebuilt `Repository` (archive URLs point at wiremock, which the production
/// parser would reject, so tests build the structs directly).
struct FixtureSource {
    name: String,
    repo: Result<Repository, String>,
}

impl ComponentSource for FixtureSource {
    fn name(&self) -> &str {
        &self.name
    }
    fn fetch<'a>(
        &'a self,
        _client: &'a reqwest::Client,
    ) -> BoxFuture<'a, Result<Repository, SdkError>> {
        let r = self.repo.clone().map_err(SdkError::Network);
        Box::pin(async move { r })
    }
}

fn host() -> Host {
    Host {
        os: HostOs::MacOs,
        arch: HostArch::Aarch64,
    }
}

fn rev(major: u32) -> Revision {
    Revision {
        major,
        minor: 0,
        micro: 0,
        preview: None,
    }
}

fn make_zip(marker_name: &str) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut buf);
        w.start_file(marker_name, SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"hello").unwrap();
        w.finish().unwrap();
    }
    buf.into_inner()
}

fn pkg(p: &str, major: u32, channel: Channel) -> RemotePackage {
    RemotePackage {
        path: p.to_string(),
        display_name: p.to_string(),
        revision: rev(major),
        channel,
        license_ref: None,
        dependencies: vec![],
        archives: vec![Archive {
            host_os: None,
            host_arch: None,
            size: 100,
            checksum: Checksum::Sha1("0".repeat(40)),
            format: ArchiveFormat::Zip,
            url: "https://example.invalid/x.zip".to_string(),
        }],
        sys_img: None,
        obsolete: false,
    }
}

fn image(p: &str, api: &str, tag: &str, abi: &str) -> RemotePackage {
    let mut r = pkg(p, 1, Channel::Stable);
    r.sys_img = Some(SysImgDetails {
        api_level: api.to_string(),
        tags: vec![tag.to_string()],
        abi: abi.to_string(),
        extension_level: None,
    });
    r
}

fn repo(packages: Vec<RemotePackage>) -> Repository {
    Repository {
        licenses: vec![],
        packages,
    }
}

fn source(name: &str, r: Repository) -> Box<dyn ComponentSource> {
    Box::new(FixtureSource {
        name: name.to_string(),
        repo: Ok(r),
    })
}

fn failing(name: &str) -> Box<dyn ComponentSource> {
    Box::new(FixtureSource {
        name: name.to_string(),
        repo: Err("boom".to_string()),
    })
}

fn temp_paths() -> (tempfile::TempDir, AppPaths) {
    let dir = tempfile::tempdir().unwrap();
    let p = AppPaths::from_root(dir.path().to_path_buf());
    (dir, p)
}

/// A package whose archive is a real zip served by `server` at `/<name>.zip`.
async fn served(
    server: &MockServer,
    p: &str,
    major: u32,
    deps: &[&str],
    license: Option<&str>,
) -> RemotePackage {
    let file = p.replace('/', "_");
    let body = make_zip("file.txt");
    Mock::given(method("GET"))
        .and(path(format!("/{file}.zip")))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(server)
        .await;
    let mut r = pkg(p, major, Channel::Stable);
    r.archives[0] = Archive {
        host_os: None,
        host_arch: None,
        size: body.len() as u64,
        checksum: Checksum::Sha1(hex::encode(Sha1::digest(&body))),
        format: ArchiveFormat::Zip,
        url: format!("{}/{file}.zip", server.uri()),
    };
    r.dependencies = deps.iter().map(|d| (d.to_string(), None)).collect();
    r.license_ref = license.map(str::to_string);
    r
}

async fn drain(mut rx: mpsc::Receiver<ComponentEvent>) -> Vec<ComponentEvent> {
    let mut out = vec![];
    while let Some(e) = rx.recv().await {
        out.push(e);
    }
    out
}

fn big_free(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX / 2)
}

#[tokio::test]
async fn refresh_merges_sources() {
    let (_d, paths) = temp_paths();
    let mut m = ComponentManager::new(
        paths,
        host(),
        vec![
            source(
                "a",
                Repository {
                    licenses: vec![License {
                        id: "l1".into(),
                        text: "t".into(),
                    }],
                    packages: vec![pkg("emulator", 1, Channel::Stable)],
                },
            ),
            source("b", repo(vec![pkg("platform-tools", 1, Channel::Stable)])),
            failing("c"),
        ],
    );
    m.refresh().await.unwrap();
    assert_eq!(m.available(Channel::Stable).len(), 2);
    assert_eq!(m.licenses().len(), 1);
    assert_eq!(m.warnings().len(), 1);
    assert!(m.warnings()[0].contains('c'));

    let (_d2, p2) = temp_paths();
    let mut all_fail = ComponentManager::new(p2, host(), vec![failing("x"), failing("y")]);
    assert!(matches!(
        all_fail.refresh().await,
        Err(SdkError::Network(_))
    ));
}

#[tokio::test]
async fn system_images_filtered_by_host_abi_and_tag() {
    let (_d, paths) = temp_paths();
    let mut obsolete = image(
        "system-images;android-30;google_apis;arm64-v8a",
        "30",
        "google_apis",
        "arm64-v8a",
    );
    obsolete.obsolete = true;
    let mut m = ComponentManager::new(
        paths,
        host(),
        vec![source(
            "a",
            repo(vec![
                image(
                    "system-images;android-34;google_apis;arm64-v8a",
                    "34",
                    "google_apis",
                    "arm64-v8a",
                ),
                image(
                    "system-images;android-36;google_apis;arm64-v8a",
                    "36",
                    "google_apis",
                    "arm64-v8a",
                ),
                image(
                    "system-images;android-36;google_apis;x86_64",
                    "36",
                    "google_apis",
                    "x86_64",
                ),
                image(
                    "system-images;android-36;google_apis_playstore;arm64-v8a",
                    "36",
                    "google_apis_playstore",
                    "arm64-v8a",
                ),
                {
                    let mut c = image(
                        "system-images;android-37;google_apis;arm64-v8a",
                        "37",
                        "google_apis",
                        "arm64-v8a",
                    );
                    c.channel = Channel::Canary;
                    c
                },
                obsolete,
            ]),
        )],
    );
    m.refresh().await.unwrap();
    let got: Vec<_> = m
        .system_images("google_apis", Channel::Stable)
        .iter()
        .map(|p| p.path.clone())
        .collect();
    assert_eq!(
        got,
        vec![
            "system-images;android-36;google_apis;arm64-v8a",
            "system-images;android-34;google_apis;arm64-v8a"
        ]
    );
    let with_canary = m.system_images("google_apis", Channel::Canary);
    assert_eq!(
        with_canary[0].path,
        "system-images;android-37;google_apis;arm64-v8a"
    );
}

#[tokio::test]
async fn install_requires_license() {
    let server = MockServer::start().await;
    let (_d, paths) = temp_paths();
    let lic = License {
        id: "android-sdk-license".into(),
        text: "Terms".into(),
    };
    let p = served(&server, "emulator", 1, &[], Some("android-sdk-license")).await;
    let sdk = paths.sdk.clone();
    let mut m = ComponentManager::new(
        paths,
        host(),
        vec![source(
            "a",
            Repository {
                licenses: vec![lic.clone()],
                packages: vec![p],
            },
        )],
    )
    .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    assert_eq!(m.required_licenses("emulator").len(), 1);

    let (tx, _rx) = mpsc::channel(256);
    let err = m
        .install("emulator", tx, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, SdkError::LicenseNotAccepted { .. }),
        "{err:?}"
    );
    assert!(m.installed().is_empty());

    LicenseStore::new(&sdk).accept(&lic).unwrap();
    assert!(m.required_licenses("emulator").is_empty());
    let (tx, _rx) = mpsc::channel(256);
    let done = m
        .install("emulator", tx, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(done.path, "emulator");
    assert_eq!(m.installed().len(), 1);
    assert!(m.missing(&["emulator", "platform-tools"]) == vec!["platform-tools".to_string()]);
    // The downloaded archive is removed after a successful install.
    assert!(
        std::fs::read_dir(sdk.join(".downloads"))
            .map(|d| d.count() == 0)
            .unwrap_or(true)
    );
}

#[tokio::test]
async fn install_pulls_dependencies_first() {
    let server = MockServer::start().await;
    let (_d, paths) = temp_paths();
    let emu = served(&server, "emulator", 1, &[], None).await;
    let img = served(
        &server,
        "system-images;android-36;google_apis;arm64-v8a",
        1,
        &["emulator"],
        None,
    )
    .await;
    let mut m = ComponentManager::new(paths, host(), vec![source("a", repo(vec![emu, img]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(256);
    let res = m
        .install(
            "system-images;android-36;google_apis;arm64-v8a",
            tx,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let installed_order: Vec<String> = drain(rx)
        .await
        .into_iter()
        .filter_map(|e| match e {
            ComponentEvent::Installed(c) => Some(c.path),
            _ => None,
        })
        .collect();
    assert_eq!(
        installed_order,
        vec!["emulator", "system-images;android-36;google_apis;arm64-v8a"]
    );
    assert_eq!(res.path, "system-images;android-36;google_apis;arm64-v8a");
    assert_eq!(m.installed().len(), 2);
}

#[tokio::test]
async fn installs_a_sha256_xz_package() {
    let server = MockServer::start().await;
    let (_d, paths) = temp_paths();
    let sdk = paths.sdk.clone();
    let mut body = Vec::new();
    {
        let mut w =
            lzma_rust2::XzWriter::new(&mut body, lzma_rust2::XzOptions::with_preset(6)).unwrap();
        w.write_all(b"server binary").unwrap();
        w.finish().unwrap();
    }
    Mock::given(method("GET"))
        .and(path("/frida-server.xz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let sha = hex::encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &body).as_ref());
    let mut p = pkg("frida;17.0.0;arm64", 17, Channel::Stable);
    p.archives[0] = Archive {
        host_os: None,
        host_arch: None,
        size: body.len() as u64,
        checksum: Checksum::Sha256(sha.clone()),
        format: ArchiveFormat::Xz {
            file_name: "frida-server".into(),
        },
        url: format!("{}/frida-server.xz", server.uri()),
    };
    let mut m = ComponentManager::new(paths, host(), vec![source("a", repo(vec![p]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(256);
    let c = m
        .install("frida;17.0.0;arm64", tx, CancellationToken::new())
        .await
        .unwrap();
    drop(drain(rx).await);
    assert_eq!(
        std::fs::read(c.dir.join("frida-server")).unwrap(),
        b"server binary"
    );
    let marker = std::fs::read_to_string(c.dir.join("aemu-package.toml")).unwrap();
    assert!(marker.contains(&format!("sha256 = \"{sha}\"")), "{marker}");
    // The verified download is gone once installed.
    assert!(!sdk.join(".downloads").join(format!("{sha}.xz")).exists());
}

#[tokio::test]
async fn install_reports_progress_phases_in_order() {
    let server = MockServer::start().await;
    let (_d, paths) = temp_paths();
    let emu = served(&server, "emulator", 1, &[], None).await;
    let mut m = ComponentManager::new(paths, host(), vec![source("a", repo(vec![emu]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(256);
    m.install("emulator", tx, CancellationToken::new())
        .await
        .unwrap();
    let events = drain(rx).await;
    let mut phases: Vec<Phase> = vec![];
    for e in &events {
        if let ComponentEvent::Progress { phase, .. } = e
            && phases.last() != Some(phase)
        {
            phases.push(*phase);
        }
    }
    assert_eq!(
        phases,
        vec![
            Phase::Downloading,
            Phase::Verifying,
            Phase::Unpacking,
            Phase::Finalizing
        ]
    );
    assert!(matches!(events.last(), Some(ComponentEvent::Installed(_))));
    // Downloading reports a total.
    assert!(events.iter().any(|e| matches!(
        e,
        ComponentEvent::Progress { phase: Phase::Downloading, total, .. } if *total > 0
    )));
}

#[tokio::test]
async fn disk_full_is_reported() {
    let (_d, paths) = temp_paths();
    let mut m = ComponentManager::new(
        paths,
        host(),
        vec![source("a", repo(vec![pkg("emulator", 1, Channel::Stable)]))],
    )
    .with_free_space_fn(Box::new(|_| Ok(150)));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(16);
    let err = m
        .install("emulator", tx, CancellationToken::new())
        .await
        .unwrap_err();
    // 100 bytes * 2.2 = 220 needed.
    assert!(
        matches!(
            err,
            SdkError::DiskFull {
                needed: 220,
                available: 150
            }
        ),
        "{err:?}"
    );
    let events = drain(rx).await;
    assert!(matches!(
        events.last(),
        Some(ComponentEvent::Failed { error, .. }) if error.title == "Not enough disk space"
    ));
}

#[test]
fn user_error_copy_for_checksum() {
    let e = UserError::from(&SdkError::ChecksumMismatch {
        expected: "a".into(),
        actual: "b".into(),
    });
    assert_eq!(e.title, "The download was damaged");
    assert_eq!(
        e.next_step,
        "Try again. If it keeps happening, your network may be altering downloads."
    );
    assert!(e.details.contains("checksum"));
}

#[tokio::test]
async fn cyclic_dependencies_terminate() {
    let server = MockServer::start().await;
    let (_d, paths) = temp_paths();
    let a = served(&server, "a", 1, &["b"], None).await;
    let b = served(&server, "b", 1, &["a"], None).await;
    let mut m = ComponentManager::new(paths, host(), vec![source("s", repo(vec![a, b]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(256);
    let res = m.install("a", tx, CancellationToken::new()).await.unwrap();
    assert_eq!(res.path, "a");
    let order: Vec<String> = drain(rx)
        .await
        .into_iter()
        .filter_map(|e| match e {
            ComponentEvent::Installed(c) => Some(c.path),
            _ => None,
        })
        .collect();
    assert_eq!(order, vec!["b", "a"]);
}

#[tokio::test]
async fn cancel_reports_and_keeps_part_file() {
    let (_d, paths) = temp_paths();
    let sdk = paths.sdk.clone();
    let mut p = pkg("emulator", 1, Channel::Stable);
    p.archives[0].checksum = Checksum::Sha1("ab".repeat(20));
    let part = sdk
        .join(".downloads")
        .join(format!("{}.zip.part", "ab".repeat(20)));
    std::fs::create_dir_all(part.parent().unwrap()).unwrap();
    std::fs::write(&part, b"partial").unwrap();
    let mut m = ComponentManager::new(paths, host(), vec![source("s", repo(vec![p]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let (tx, rx) = mpsc::channel(16);
    let err = m.install("emulator", tx, cancel).await.unwrap_err();
    assert!(matches!(err, SdkError::Cancelled), "{err:?}");
    let events = drain(rx).await;
    assert!(matches!(
        events.last(),
        Some(ComponentEvent::Failed { error, .. }) if error.title == "Download cancelled"
    ));
    assert!(part.exists(), "the .part file must stay for resuming");
}

#[tokio::test]
async fn updates_lists_newer_stable_revisions() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mk = || AppPaths::from_root(dir.path().to_path_buf());
    let v1 = served(&server, "emulator", 1, &[], None).await;
    let mut m = ComponentManager::new(mk(), host(), vec![source("s", repo(vec![v1]))])
        .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, _rx) = mpsc::channel(256);
    m.install("emulator", tx, CancellationToken::new())
        .await
        .unwrap();
    assert!(m.updates().is_empty());

    let v2 = pkg("emulator", 2, Channel::Stable);
    let v3_beta = pkg("emulator", 3, Channel::Beta);
    let mut m2 = ComponentManager::new(mk(), host(), vec![source("s", repo(vec![v2, v3_beta]))]);
    m2.refresh().await.unwrap();
    let ups = m2.updates();
    assert_eq!(ups.len(), 1);
    assert_eq!(ups[0].0.revision, rev(1));
    assert_eq!(ups[0].1.revision, rev(2));
}

#[tokio::test]
async fn license_refusal_emits_failed_event() {
    let (_d, paths) = temp_paths();
    let mut p = pkg("emulator", 1, Channel::Stable);
    p.license_ref = Some("lic".into());
    let mut m = ComponentManager::new(
        paths,
        host(),
        vec![source(
            "s",
            Repository {
                licenses: vec![License {
                    id: "lic".into(),
                    text: "t".into(),
                }],
                packages: vec![p],
            },
        )],
    )
    .with_free_space_fn(Box::new(big_free));
    m.refresh().await.unwrap();
    let (tx, rx) = mpsc::channel(16);
    let err = m
        .install("emulator", tx, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::LicenseNotAccepted { .. }));
    let events = drain(rx).await;
    assert_eq!(events.len(), 1);
    assert!(matches!(
        &events[0],
        ComponentEvent::Failed { path, error } if path == "emulator" && error.title == "License not accepted"
    ));
}
