//! AVD management: INI handling, device profiles, Android version names and
//! create/list/edit/clone/delete of AVDs.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod avd;
pub mod error;
pub mod ini;
pub mod meta;
pub mod profiles;
pub mod snapshots;
pub mod versions;

pub use avd::{
    Avd, AvdSpec, DeviceKind, avd_id_for, clone_avd, create_avd, delete_avd, dir_size, is_locked,
    is_safe_id, list_avds, touch_last_used, update_hardware, update_meta,
};
pub use error::AvdError;
pub use ini::{IniError, IniFile};
pub use meta::AvdMeta;
pub use profiles::{DeviceProfile, FormFactor, builtin_profiles};
pub use snapshots::{SnapshotInfo, list_snapshots};
pub use versions::android_version_name;
