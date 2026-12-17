//! Parser for Google's SDK repository XML (`repository2-3.xml`, `sys-img2-3.xml`).
//!
//! The documents use XML namespaces with varying prefixes, so elements are matched on
//! their local names only. Parsing is a streaming state machine over `quick_xml` events.

use crate::error::SdkError;
use aemu_platform::Host;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::cmp::Ordering;
use std::fmt;

pub const REPO_BASE: &str = "https://dl.google.com/android/repository/";

pub fn sys_img_url(tag: &str) -> String {
    format!("{REPO_BASE}sys-img/{tag}/sys-img2-3.xml")
}

/// Ordered by risk: `Stable < Beta < Dev < Canary`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    Stable,
    Beta,
    Dev,
    Canary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Revision {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
    pub preview: Option<u32>,
}

impl Ord for Revision {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.micro)
            .cmp(&(other.major, other.minor, other.micro))
            .then_with(|| match (self.preview, other.preview) {
                (None, None) => Ordering::Equal,
                // A preview sorts before the release it leads up to.
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(a), Some(b)) => a.cmp(&b),
            })
    }
}

impl PartialOrd for Revision {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.micro)?;
        if let Some(p) = self.preview {
            write!(f, "-rc{p}")?;
        }
        Ok(())
    }
}

/// The expected digest of a download, as lowercase hex. The constructors lowercase
/// and check the length; a value built directly is checked by [`Checksum::is_valid`]
/// before any download or install uses it (the hex also names the download file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checksum {
    /// Google's repository archives.
    Sha1(String),
    /// Frida release assets.
    Sha256(String),
}

impl Checksum {
    pub fn sha1(hex: &str) -> Result<Self, SdkError> {
        Self::checked(Checksum::Sha1(hex.trim().to_ascii_lowercase()))
    }

    pub fn sha256(hex: &str) -> Result<Self, SdkError> {
        Self::checked(Checksum::Sha256(hex.trim().to_ascii_lowercase()))
    }

    fn checked(c: Self) -> Result<Self, SdkError> {
        if c.is_valid() {
            Ok(c)
        } else {
            Err(SdkError::Xml(format!("invalid {} checksum", c.algorithm())))
        }
    }

    /// The digest as hex.
    pub fn hex(&self) -> &str {
        match self {
            Checksum::Sha1(h) | Checksum::Sha256(h) => h,
        }
    }

    /// `"sha1"` or `"sha256"`.
    pub fn algorithm(&self) -> &'static str {
        match self {
            Checksum::Sha1(_) => "sha1",
            Checksum::Sha256(_) => "sha256",
        }
    }

    /// Hex digits the algorithm's digest length (40 or 64), lowercase only.
    pub fn is_valid(&self) -> bool {
        let len = match self {
            Checksum::Sha1(_) => 40,
            Checksum::Sha256(_) => 64,
        };
        let h = self.hex();
        h.len() == len && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }
}

/// How a verified download becomes an installed component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// A zip whose single top folder is stripped (Google's archives).
    Zip,
    /// One xz-compressed file, unpacked to `file_name` (one plain path segment).
    Xz { file_name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    pub host_os: Option<String>,
    pub host_arch: Option<String>,
    pub size: u64,
    pub checksum: Checksum,
    pub format: ArchiveFormat,
    /// Absolute URL.
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysImgDetails {
    /// `"36"`, or `"37.2"` for releases with a minor API level.
    pub api_level: String,
    pub tags: Vec<String>,
    pub abi: String,
    pub extension_level: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePackage {
    pub path: String,
    pub display_name: String,
    pub revision: Revision,
    pub channel: Channel,
    pub license_ref: Option<String>,
    pub dependencies: Vec<(String, Option<Revision>)>,
    pub archives: Vec<Archive>,
    pub sys_img: Option<SysImgDetails>,
    pub obsolete: bool,
}

impl RemotePackage {
    /// The archive for `host`: its `host-os` and `host-arch` must match or be absent.
    /// An archive that names the host explicitly wins over a generic one.
    pub fn archive_for(&self, host: &Host) -> Option<&Archive> {
        let matches =
            |field: &Option<String>, want: &str| field.as_deref().is_none_or(|v| v == want);
        self.archives
            .iter()
            .filter(|a| {
                matches(&a.host_os, host.repo_os()) && matches(&a.host_arch, host.repo_arch())
            })
            .max_by_key(|a| a.host_os.is_some() as u8 + a.host_arch.is_some() as u8)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct License {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    pub licenses: Vec<License>,
    pub packages: Vec<RemotePackage>,
}

fn xml_err(e: impl fmt::Display) -> SdkError {
    SdkError::Xml(e.to_string())
}

fn parse_num<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, SdkError> {
    text.trim()
        .parse()
        .map_err(|_| SdkError::Xml(format!("invalid {what}: {:?}", text.trim())))
}

fn channel_from_ref(r: &str) -> Channel {
    match r
        .strip_prefix("channel-")
        .and_then(|n| n.parse::<u32>().ok())
    {
        Some(0) => Channel::Stable,
        Some(1) => Channel::Beta,
        Some(2) => Channel::Dev,
        // Unknown channels are never treated as stable.
        _ => Channel::Canary,
    }
}

/// `https://host/a/b/file.xml` + `x.zip` -> `https://host/a/b/x.zip`.
///
/// The result must lie under [`REPO_BASE`]: an absolute URL is accepted only if it already
/// starts with it, and relative URLs must be plain paths (no scheme, `..`, query, etc.).
fn resolve_url(base_url: &str, url: &str) -> Result<String, SdkError> {
    let bad = || SdkError::Xml(format!("unsafe archive URL: {url:?}"));
    let path = url.strip_prefix(REPO_BASE).unwrap_or(url);
    let plain = !path.is_empty()
        && path.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && !seg
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || "?#\\@:".contains(c))
        });
    if !plain {
        return Err(bad());
    }
    if path.len() != url.len() {
        return Ok(url.to_string());
    }
    let dir = match base_url.rfind('/') {
        Some(i) => &base_url[..=i],
        None => return Err(bad()),
    };
    let full = format!("{dir}{url}");
    if full.starts_with(REPO_BASE) {
        Ok(full)
    } else {
        Err(bad())
    }
}

fn validate_archive(a: &Archive) -> Result<(), SdkError> {
    if !matches!(a.checksum, Checksum::Sha1(_)) || !a.checksum.is_valid() {
        return Err(SdkError::Xml(format!("invalid sha1 for {}", a.url)));
    }
    if a.size == 0 {
        return Err(SdkError::Xml(format!("missing size for {}", a.url)));
    }
    Ok(())
}

fn local_name(e: &BytesStart<'_>) -> String {
    e.local_name().as_ref().to_string()
}

fn attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>, SdkError> {
    for a in e.attributes() {
        let a = a.map_err(xml_err)?;
        if a.key.local_name().as_ref() == name {
            return Ok(Some(
                a.normalized_value(XmlVersion::Implicit1_0)
                    .map_err(xml_err)?
                    .into_owned(),
            ));
        }
    }
    Ok(None)
}

/// Fields of the package under construction.
struct PkgBuilder {
    pkg: RemotePackage,
    api_level: Option<String>,
    tags: Vec<String>,
    abi: Option<String>,
    extension_level: Option<u32>,
    rev: Revision,
    archive: Archive,
}

impl PkgBuilder {
    fn new(path: String, obsolete: bool) -> Self {
        PkgBuilder {
            pkg: RemotePackage {
                path,
                display_name: String::new(),
                revision: Revision::default(),
                channel: Channel::Stable,
                license_ref: None,
                dependencies: Vec::new(),
                archives: Vec::new(),
                sys_img: None,
                obsolete,
            },
            api_level: None,
            tags: Vec::new(),
            abi: None,
            extension_level: None,
            rev: Revision::default(),
            archive: new_archive(),
        }
    }
}

fn new_archive() -> Archive {
    Archive {
        host_os: None,
        host_arch: None,
        size: 0,
        checksum: Checksum::Sha1(String::new()),
        format: ArchiveFormat::Zip,
        url: String::new(),
    }
}

struct Parser<'a> {
    base_url: &'a str,
    /// Local names of the currently open elements.
    stack: Vec<String>,
    text: String,
    license_id: Option<String>,
    pkg: Option<PkgBuilder>,
    out: Repository,
    saw_root: bool,
}

impl Parser<'_> {
    fn open(&mut self, e: &BytesStart<'_>) -> Result<(), SdkError> {
        let name = local_name(e);
        if self.stack.is_empty() {
            if name != "sdk-repository" && name != "sdk-sys-img" {
                return Err(SdkError::Xml(format!("unexpected root element <{name}>")));
            }
            self.saw_root = true;
        }
        self.text.clear();
        match name.as_str() {
            "license" if self.stack.len() == 1 => self.license_id = attr(e, "id")?,
            "remotePackage" if self.stack.len() == 1 => {
                let path = attr(e, "path")?
                    .ok_or_else(|| SdkError::Xml("remotePackage without path".into()))?;
                let obsolete = attr(e, "obsolete")?.is_some_and(|v| v == "true");
                self.pkg = Some(PkgBuilder::new(path, obsolete));
            }
            _ => {
                if let Some(b) = self.pkg.as_mut() {
                    match name.as_str() {
                        "revision" | "min-revision" => b.rev = Revision::default(),
                        "uses-license" => b.pkg.license_ref = attr(e, "ref")?,
                        "channelRef" => {
                            b.pkg.channel = channel_from_ref(&attr(e, "ref")?.unwrap_or_default());
                        }
                        "dependency" => {
                            let path = attr(e, "path")?.unwrap_or_default();
                            b.pkg.dependencies.push((path, None));
                        }
                        "archive" => b.archive = new_archive(),
                        _ => {}
                    }
                }
            }
        }
        self.stack.push(name);
        Ok(())
    }

    fn close(&mut self) -> Result<(), SdkError> {
        let Some(name) = self.stack.pop() else {
            return Ok(());
        };
        let parent = self.stack.last().map(String::as_str).unwrap_or("");
        let text = std::mem::take(&mut self.text);
        let t = text.trim();
        match name.as_str() {
            "license" if self.stack.len() == 1 => {
                if let Some(id) = self.license_id.take() {
                    self.out.licenses.push(License {
                        id,
                        text: t.to_string(),
                    });
                }
            }
            "remotePackage" if self.stack.len() == 1 => {
                if let Some(b) = self.pkg.take() {
                    self.out.packages.push(b.pkg);
                }
            }
            _ => {
                let Some(b) = self.pkg.as_mut() else {
                    return Ok(());
                };
                match (name.as_str(), parent) {
                    ("display-name", "remotePackage") => b.pkg.display_name = t.to_string(),
                    ("major", "revision" | "min-revision") => b.rev.major = parse_num(t, "major")?,
                    ("minor", "revision" | "min-revision") => b.rev.minor = parse_num(t, "minor")?,
                    ("micro", "revision" | "min-revision") => b.rev.micro = parse_num(t, "micro")?,
                    ("preview", "revision" | "min-revision") => {
                        b.rev.preview = Some(parse_num(t, "preview")?);
                    }
                    ("revision", "remotePackage") => b.pkg.revision = b.rev,
                    ("min-revision", "dependency") => {
                        if let Some(dep) = b.pkg.dependencies.last_mut() {
                            dep.1 = Some(b.rev);
                        }
                    }
                    ("api-level", "type-details") => b.api_level = Some(t.to_string()),
                    ("extension-level", "type-details") => {
                        b.extension_level = Some(parse_num(t, "extension-level")?);
                    }
                    ("abi", "type-details") => b.abi = Some(t.to_string()),
                    ("id", "tag") => b.tags.push(t.to_string()),
                    ("type-details", _) => {
                        if let (Some(api_level), Some(abi)) = (b.api_level.take(), b.abi.take()) {
                            b.pkg.sys_img = Some(SysImgDetails {
                                api_level,
                                tags: std::mem::take(&mut b.tags),
                                abi,
                                extension_level: b.extension_level.take(),
                            });
                        }
                    }
                    ("host-os", "archive") => b.archive.host_os = Some(t.to_string()),
                    ("host-arch", "archive") => b.archive.host_arch = Some(t.to_string()),
                    ("size", "complete") => b.archive.size = parse_num(t, "size")?,
                    ("checksum", "complete") => {
                        b.archive.checksum = Checksum::Sha1(t.to_ascii_lowercase());
                    }
                    ("url", "complete") => b.archive.url = resolve_url(self.base_url, t)?,
                    ("archive", "archives") => {
                        let a = std::mem::replace(&mut b.archive, new_archive());
                        // Archives without a complete download (e.g. patch-only) are skipped.
                        if !a.url.is_empty() {
                            validate_archive(&a)?;
                            b.pkg.archives.push(a);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// Parses an SDK repository or system-image manifest. Relative archive URLs are resolved
/// against the directory of `base_url`.
pub fn parse_repository(xml: &str, base_url: &str) -> Result<Repository, SdkError> {
    let mut reader = Reader::from_str(xml);
    let mut p = Parser {
        base_url,
        stack: Vec::new(),
        text: String::new(),
        license_id: None,
        pkg: None,
        out: Repository {
            licenses: Vec::new(),
            packages: Vec::new(),
        },
        saw_root: false,
    };
    loop {
        match reader.read_event().map_err(xml_err)? {
            Event::Start(e) => p.open(&e)?,
            Event::Empty(e) => {
                p.open(&e)?;
                p.close()?;
            }
            Event::End(_) => p.close()?,
            Event::Text(t) => p.text.push_str(&t.xml10_content()),
            Event::CData(t) => p.text.push_str(&t.xml10_content()),
            Event::GeneralRef(r) => {
                if let Some(c) = r.resolve_char_ref().map_err(xml_err)? {
                    p.text.push(c);
                } else {
                    match r.xml10_content().as_ref() {
                        "lt" => p.text.push('<'),
                        "gt" => p.text.push('>'),
                        "amp" => p.text.push('&'),
                        "quot" => p.text.push('"'),
                        "apos" => p.text.push('\''),
                        other => return Err(SdkError::Xml(format!("unknown entity &{other};"))),
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !p.saw_root || !p.stack.is_empty() {
        return Err(SdkError::Xml("document is empty or truncated".into()));
    }
    Ok(p.out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml";

    #[test]
    fn resolves_safe_urls() {
        assert_eq!(
            resolve_url(DIR, "x.zip").ok().as_deref(),
            Some("https://dl.google.com/android/repository/sys-img/google_apis/x.zip")
        );
        let abs = "https://dl.google.com/android/repository/sys-img/google_apis/x.zip";
        assert_eq!(resolve_url(DIR, abs).ok().as_deref(), Some(abs));
    }

    #[test]
    fn rejects_unsafe_urls() {
        for u in [
            "https://evil.com/x.zip",
            "http://dl.google.com/android/repository/x.zip",
            "//evil.com/x.zip",
            "/x.zip",
            "\\evil\\x.zip",
            "../../x.zip",
            "a/./x.zip",
            "a//x.zip",
            "x.zip?://evil",
            "x.zip#f",
            "user@evil.com/x.zip",
            "https://dl.google.com/android/repository/../x.zip",
            "",
        ] {
            assert!(resolve_url(DIR, u).is_err(), "{u} should be rejected");
        }
        assert!(resolve_url("https://evil.com/a.xml", "x.zip").is_err());
    }

    #[test]
    fn rejects_bad_checksum_or_size() {
        let ok = Archive {
            host_os: None,
            host_arch: None,
            size: 1,
            checksum: Checksum::Sha1("a".repeat(40)),
            format: ArchiveFormat::Zip,
            url: "u".into(),
        };
        assert!(validate_archive(&ok).is_ok());
        for bad in [
            Archive {
                checksum: Checksum::Sha1(String::new()),
                ..ok.clone()
            },
            Archive {
                checksum: Checksum::Sha1("g".repeat(40)),
                ..ok.clone()
            },
            Archive {
                checksum: Checksum::Sha1("a".repeat(39)),
                ..ok.clone()
            },
            Archive {
                size: 0,
                ..ok.clone()
            },
        ] {
            assert!(validate_archive(&bad).is_err());
        }
    }
}
