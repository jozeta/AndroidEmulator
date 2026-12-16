//! `aemu.toml` metadata kept next to an AVD's `config.ini`, and timestamps.
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::avd::DeviceKind;
use crate::error::AvdError;
use crate::profiles::FormFactor;

/// Contents of `<id>.avd/aemu.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvdMeta {
    pub kind: DeviceKind,
    pub profile_id: String,
    pub form_factor: FormFactor,
    /// RFC3339 UTC timestamp of the last launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,
    /// The user installed the proxy certificate on this device with the app
    /// at least once (Research devices): only then is it installed again by
    /// itself after the device boots.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ca_installed: bool,
    /// The Chrome graphics fix (Chrome's command line without Vulkan) as
    /// the user set it; `None`: the default (see [`AvdMeta::chrome_fix_on`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chrome_fix: Option<bool>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl AvdMeta {
    /// Whether the Chrome graphics fix applies: on Research devices only
    /// (it needs root), on unless the user turned it off.
    pub fn chrome_fix_on(&self) -> bool {
        self.kind == DeviceKind::Research && self.chrome_fix.unwrap_or(true)
    }
}

impl AvdMeta {
    pub fn to_toml(&self) -> Result<String, AvdError> {
        toml::to_string(self).map_err(|e| AvdError::Toml(e.to_string()))
    }

    pub fn from_toml(text: &str) -> Result<AvdMeta, AvdError> {
        toml::from_str(text).map_err(|e| AvdError::Toml(e.to_string()))
    }
}

/// Formats seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339_utc(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339_utc(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_797_210_061), "2026-12-14T01:01:01Z");
        assert_eq!(rfc3339_utc(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    #[test]
    fn meta_round_trips() {
        let m = AvdMeta {
            kind: DeviceKind::Research,
            profile_id: "pixel_9".into(),
            form_factor: FormFactor::Phone,
            last_used: Some("2026-12-14T10:00:00Z".into()),
            ca_installed: true,
            chrome_fix: Some(false),
        };
        assert_eq!(AvdMeta::from_toml(&m.to_toml().unwrap()).unwrap(), m);
    }

    #[test]
    fn the_chrome_fix_is_on_by_default_for_research_only() {
        let mut m = AvdMeta::from_toml(
            "kind = \"research\"\nprofile_id = \"pixel_9\"\nform_factor = \"phone\"\n",
        )
        .unwrap();
        assert_eq!(m.chrome_fix, None);
        assert!(m.chrome_fix_on());
        assert!(!m.to_toml().unwrap().contains("chrome_fix"));
        m.chrome_fix = Some(false);
        assert!(!m.chrome_fix_on());
        m.kind = DeviceKind::PlayStore;
        m.chrome_fix = Some(true);
        assert!(!m.chrome_fix_on(), "never on a Play Store device");
    }

    #[test]
    fn older_meta_files_load_without_the_install_record() {
        let text = "kind = \"research\"\nprofile_id = \"pixel_9\"\nform_factor = \"phone\"\n";
        let m = AvdMeta::from_toml(text).unwrap();
        assert!(!m.ca_installed);
        // Not written while unset.
        assert!(!m.to_toml().unwrap().contains("ca_installed"));
    }
}
