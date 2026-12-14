//! Accepted-license store: one file per license id under `<sdk>/licenses/`,
//! one SHA-1 hash line per accepted license text.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

use crate::repo::License;

/// Lowercase hex SHA-1 of the license text with surrounding whitespace trimmed.
pub fn license_hash(text: &str) -> String {
    hex::encode(Sha1::digest(text.trim().as_bytes()))
}

#[derive(Debug, Clone)]
pub struct LicenseStore {
    dir: PathBuf,
}

impl LicenseStore {
    pub fn new(sdk_root: &Path) -> Self {
        Self {
            dir: sdk_root.join("licenses"),
        }
    }

    /// File for a license id. The id comes from untrusted XML and becomes a
    /// file name, so only `[A-Za-z0-9._-]+` without `..` is accepted.
    fn file_for(&self, id: &str) -> io::Result<PathBuf> {
        let ok = !id.is_empty()
            && !id.contains("..")
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if ok {
            Ok(self.dir.join(id))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe license id",
            ))
        }
    }

    pub fn is_accepted(&self, l: &License) -> bool {
        let Ok(path) = self.file_for(&l.id) else {
            return false;
        };
        let hash = license_hash(&l.text);
        fs::read_to_string(path)
            .map(|c| c.lines().any(|line| line.trim() == hash))
            .unwrap_or(false)
    }

    pub fn accept(&self, l: &License) -> io::Result<()> {
        let path = self.file_for(&l.id)?;
        if self.is_accepted(l) {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        write!(f, "\n{}", license_hash(&l.text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lic(id: &str, text: &str) -> License {
        License {
            id: id.into(),
            text: text.into(),
        }
    }

    #[test]
    fn hash_trims_whitespace() {
        let h = "a9993e364706816aba3e25717850c26c9cd0d89d";
        assert_eq!(license_hash("  abc \n"), h);
        assert_eq!(license_hash("abc"), h);
    }

    #[test]
    fn preview_license_hash_matches_known_value() {
        let xml = include_str!("../tests/fixtures/repository2-3.xml");
        let repo = crate::repo::parse_repository(
            xml,
            "https://dl.google.com/android/repository/repository2-3.xml",
        )
        .unwrap();
        let l = repo
            .licenses
            .iter()
            .find(|l| l.id == "android-sdk-preview-license")
            .unwrap();
        assert_eq!(
            license_hash(&l.text),
            "79120722343a6f314e0719f863036c702b0e6b2a"
        );
    }

    #[test]
    fn accept_then_is_accepted() {
        let d = tempfile::tempdir().unwrap();
        let s = LicenseStore::new(d.path());
        let l = lic("android-sdk-license", "terms");
        assert!(!s.is_accepted(&l));
        s.accept(&l).unwrap();
        assert!(s.is_accepted(&l));
    }

    #[test]
    fn accept_is_idempotent() {
        let d = tempfile::tempdir().unwrap();
        let s = LicenseStore::new(d.path());
        let l = lic("android-sdk-license", "terms");
        s.accept(&l).unwrap();
        s.accept(&l).unwrap();
        let content =
            std::fs::read_to_string(d.path().join("licenses/android-sdk-license")).unwrap();
        let hash = license_hash("terms");
        assert_eq!(content.lines().filter(|x| *x == hash).count(), 1);
        assert_eq!(content.lines().filter(|x| !x.is_empty()).count(), 1);
    }

    #[test]
    fn other_hash_in_file_does_not_count() {
        let d = tempfile::tempdir().unwrap();
        let s = LicenseStore::new(d.path());
        std::fs::create_dir_all(d.path().join("licenses")).unwrap();
        std::fs::write(d.path().join("licenses/android-sdk-license"), "\ndeadbeef").unwrap();
        let l = lic("android-sdk-license", "terms");
        assert!(!s.is_accepted(&l));
        s.accept(&l).unwrap();
        assert!(s.is_accepted(&l));
        let content =
            std::fs::read_to_string(d.path().join("licenses/android-sdk-license")).unwrap();
        assert!(content.contains("deadbeef"));
    }

    #[test]
    fn accept_rejects_unsafe_id() {
        let d = tempfile::tempdir().unwrap();
        let s = LicenseStore::new(d.path());
        for id in ["../evil", "a/b", "a\\b", "", "..", "a..b", "x y"] {
            let e = s.accept(&lic(id, "t")).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "id {id:?}");
            assert!(!s.is_accepted(&lic(id, "t")));
        }
        assert!(!d.path().join("licenses").exists());
    }
}
