#![cfg_attr(not(test), deny(clippy::unwrap_used))]
//! Google SDK repository access: manifest parsing, downloads and installs.

pub mod download;
pub mod error;
pub mod frida;
pub mod install;
pub mod inventory;
pub mod license;
pub mod manager;
pub mod repo;
pub mod source;
pub mod user_error;

pub use download::{DownloadProgress, download_verified, http_client};
pub use error::SdkError;
pub use frida::{
    FRIDA_ASSETS, FRIDA_DOWNLOAD_BASE, FRIDA_LICENSE_ID, FRIDA_LICENSE_TEXT, FRIDA_VERSION,
    FridaAbi, FridaAsset, FridaSource, FridaTool, MAX_FRIDA_BINARY, check_elf, frida_package_path,
    is_frida_path,
};
pub use install::{MAX_XZ_UNPACKED_BYTES, install_atomically, install_dir, unpack_xz, unpack_zip};
pub use inventory::{InstalledComponent, MARKER_FILE, scan_installed};
pub use license::{LicenseStore, license_hash};
pub use manager::{
    ComponentEvent, ComponentManager, Fetched, Fetcher, FreeSpaceFn, InstallJob, Phase,
};
pub use repo::{
    Archive, ArchiveFormat, Channel, Checksum, License, REPO_BASE, RemotePackage, Repository,
    Revision, SysImgDetails, parse_repository, sys_img_url,
};
pub use source::{ComponentSource, GoogleRepoSource};
pub use user_error::UserError;
