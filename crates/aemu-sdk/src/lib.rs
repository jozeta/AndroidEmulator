#![cfg_attr(not(test), deny(clippy::unwrap_used))]
//! Google SDK repository access: manifest parsing, downloads and installs.

pub mod error;
pub mod license;
pub mod repo;

pub use error::SdkError;
pub use license::{LicenseStore, license_hash};
pub use repo::{
    Archive, Channel, License, REPO_BASE, RemotePackage, Repository, Revision, SysImgDetails,
    parse_repository, sys_img_url,
};
