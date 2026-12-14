//! AVD foundations: INI handling, device profiles and Android version names.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod ini;
pub mod profiles;
pub mod versions;

pub use ini::{IniError, IniFile};
pub use profiles::{DeviceProfile, FormFactor, builtin_profiles};
pub use versions::android_version_name;
