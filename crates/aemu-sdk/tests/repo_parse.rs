use aemu_platform::{Host, HostArch, HostOs};
use aemu_sdk::{
    ArchiveFormat, Channel, Checksum, REPO_BASE, Repository, Revision, SdkError, parse_repository,
    sys_img_url,
};

const MAIN: &str = include_str!("fixtures/repository2-3.xml");
const PLAYSTORE: &str = include_str!("fixtures/sys-img-google_apis_playstore.xml");
const GOOGLE_APIS: &str = include_str!("fixtures/sys-img-google_apis.xml");

fn main_repo() -> Repository {
    parse_repository(MAIN, REPO_BASE).expect("parse main repository")
}

fn host(os: HostOs, arch: HostArch) -> Host {
    Host { os, arch }
}

fn is_sha1(c: &Checksum) -> bool {
    matches!(c, Checksum::Sha1(s) if s.len() == 40 && s.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')))
}

#[test]
fn parses_stable_emulator_for_both_hosts() {
    let repo = main_repo();
    let emu = repo
        .packages
        .iter()
        .find(|p| p.path == "emulator" && p.channel == Channel::Stable)
        .expect("stable emulator");
    assert_eq!(emu.revision.to_string(), "37.3.10");
    let mac = emu
        .archive_for(&host(HostOs::MacOs, HostArch::Aarch64))
        .expect("mac archive");
    assert!(mac.url.starts_with(REPO_BASE), "{}", mac.url);
    assert!(mac.url.ends_with(".zip"), "{}", mac.url);
    assert!(is_sha1(&mac.checksum), "{:?}", mac.checksum);
    assert!(mac.size > 0);
    let win = emu
        .archive_for(&host(HostOs::Windows, HostArch::X64))
        .expect("windows archive");
    assert!(win.url.starts_with(REPO_BASE), "{}", win.url);
    assert_ne!(win.url, mac.url);
}

#[test]
fn parses_platform_tools() {
    let repo = main_repo();
    let pt = repo
        .packages
        .iter()
        .find(|p| p.path == "platform-tools" && p.channel == Channel::Stable)
        .expect("stable platform-tools");
    assert_eq!(pt.revision.to_string(), "37.0.3");
    assert!(
        pt.archive_for(&host(HostOs::MacOs, HostArch::Aarch64))
            .is_some()
    );
    assert!(
        pt.archive_for(&host(HostOs::Windows, HostArch::X64))
            .is_some()
    );
}

#[test]
fn parses_licenses() {
    let repo = main_repo();
    for id in ["android-sdk-license", "android-sdk-preview-license"] {
        let l = repo
            .licenses
            .iter()
            .find(|l| l.id == id)
            .unwrap_or_else(|| panic!("license {id}"));
        assert!(!l.text.trim().is_empty());
        assert!(!l.text.contains("&quot;") && !l.text.contains("&amp;"));
    }
}

#[test]
fn parses_sys_img_details() {
    let base = "https://dl.google.com/android/repository/sys-img/google_apis_playstore/";
    let repo = parse_repository(PLAYSTORE, base).expect("parse");
    let p = repo
        .packages
        .iter()
        .find(|p| p.path == "system-images;android-36;google_apis_playstore;arm64-v8a")
        .expect("android-36 playstore arm64");
    let d = p.sys_img.as_ref().expect("sys img details");
    assert_eq!(d.api_level, "36");
    assert!(d.tags.iter().any(|t| t == "google_apis_playstore"));
    assert_eq!(d.abi, "arm64-v8a");
    assert!(p.license_ref.is_some());
    assert!(!p.dependencies.is_empty());
    let a = &p.archives[0];
    assert!(a.url.starts_with(base), "{}", a.url);
    assert!(is_sha1(&a.checksum));
}

#[test]
fn parses_minor_api_levels() {
    let base = "https://dl.google.com/android/repository/sys-img/google_apis/";
    let repo = parse_repository(GOOGLE_APIS, base).expect("parse");
    assert!(
        repo.packages
            .iter()
            .any(|p| p.sys_img.as_ref().is_some_and(|d| d.api_level == "37.2"))
    );
}

#[test]
fn rejects_garbage() {
    assert!(matches!(
        parse_repository("<not-xml", REPO_BASE),
        Err(SdkError::Xml(_))
    ));
    assert!(matches!(
        parse_repository("", REPO_BASE),
        Err(SdkError::Xml(_))
    ));
}

#[test]
fn revision_orders_preview_before_release() {
    let rc = Revision {
        major: 37,
        minor: 4,
        micro: 0,
        preview: Some(2),
    };
    let rel = Revision {
        major: 37,
        minor: 4,
        micro: 0,
        preview: None,
    };
    let older = Revision {
        major: 37,
        minor: 3,
        micro: 10,
        preview: None,
    };
    assert!(rc < rel);
    assert!(older < rc);
    assert_eq!(older.to_string(), "37.3.10");
}

#[test]
fn builds_sys_img_url() {
    assert_eq!(
        sys_img_url("google_apis"),
        "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml"
    );
}

fn one_archive_xml(url: &str, sha1: &str, size: &str) -> String {
    format!(
        r#"<sdk:sdk-repository xmlns:sdk="x"><remotePackage path="p"><revision><major>1</major></revision><archives><archive><complete><size>{size}</size><checksum type="sha1">{sha1}</checksum><url>{url}</url></complete></archive></archives></remotePackage></sdk:sdk-repository>"#
    )
}

#[test]
fn rejects_unsafe_archive_urls_and_bad_checksums() {
    let sha = "a".repeat(40);
    for url in ["https://evil.com/x.zip", "../../x.zip", "x.zip?://evil"] {
        let xml = one_archive_xml(url, &sha, "5");
        assert!(
            matches!(parse_repository(&xml, REPO_BASE), Err(SdkError::Xml(_))),
            "{url}"
        );
    }
    for (sha1, size) in [("", "5"), ("zz", "5"), (sha.as_str(), "0")] {
        let xml = one_archive_xml("x.zip", sha1, size);
        assert!(matches!(
            parse_repository(&xml, REPO_BASE),
            Err(SdkError::Xml(_))
        ));
    }
    let ok = one_archive_xml("x.zip", &sha.to_uppercase(), "5");
    let repo = parse_repository(&ok, REPO_BASE).expect("valid");
    assert_eq!(repo.packages[0].archives[0].checksum, Checksum::Sha1(sha));
}

#[test]
fn repository_archives_are_zip_and_sha1() {
    let sys_base = "https://dl.google.com/android/repository/sys-img/";
    let repos = [
        main_repo(),
        parse_repository(PLAYSTORE, &format!("{sys_base}google_apis_playstore/")).unwrap(),
        parse_repository(GOOGLE_APIS, &format!("{sys_base}google_apis/")).unwrap(),
    ];
    let mut seen = 0;
    for repo in &repos {
        for a in repo.packages.iter().flat_map(|p| &p.archives) {
            assert_eq!(a.format, ArchiveFormat::Zip, "{}", a.url);
            assert!(is_sha1(&a.checksum), "{:?}", a.checksum);
            assert_eq!(a.checksum.hex().len(), 40);
            seen += 1;
        }
    }
    assert!(seen > 10, "{seen}");
}
