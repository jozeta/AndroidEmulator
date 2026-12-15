//! Built-in device profiles.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FormFactor {
    Phone,
    Tablet,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub id: String,
    pub name: String,
    pub manufacturer: String,
    pub form_factor: FormFactor,
    pub width: u32,
    pub height: u32,
    pub density: u32,
    pub ram_mb: u32,
    pub storage_gb: u32,
    pub cores: u32,
}

#[derive(Deserialize)]
struct ProfileFile {
    profile: Vec<DeviceProfile>,
}

/// The built-in device profiles, parsed from the embedded `profiles.toml`.
///
/// The input is a compile-time constant covered by unit tests, so a parse
/// failure is a programming error: it trips a debug assertion and yields an
/// empty list in release builds rather than panicking.
pub fn builtin_profiles() -> Vec<DeviceProfile> {
    match toml::from_str::<ProfileFile>(include_str!("profiles.toml")) {
        Ok(file) => file.profile,
        Err(err) => {
            debug_assert!(false, "profiles.toml is invalid: {err}");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: &str) -> DeviceProfile {
        builtin_profiles()
            .into_iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    }

    #[test]
    fn builtin_profiles_include_phone_and_tablet() {
        let all = builtin_profiles();
        assert_eq!(all.len(), 4);
        assert!(all.iter().any(|p| p.form_factor == FormFactor::Phone));
        assert!(all.iter().any(|p| p.form_factor == FormFactor::Tablet));
    }

    #[test]
    fn profiles_have_no_medium_phone() {
        assert!(builtin_profiles().iter().all(|p| p.id != "medium_phone"));
        assert!(builtin_profiles().iter().any(|p| p.id == "pixel_9"));
    }

    #[test]
    fn builtin_profiles_have_exact_values() {
        let check = |id: &str, m: &str, ff, w, h, d, ram| {
            let x = p(id);
            assert_eq!(x.manufacturer, m, "{id}");
            assert_eq!(x.form_factor, ff, "{id}");
            assert_eq!(
                (x.width, x.height, x.density, x.ram_mb),
                (w, h, d, ram),
                "{id}"
            );
            assert_eq!((x.storage_gb, x.cores), (8, 4), "{id}");
        };
        check(
            "pixel_9",
            "Google",
            FormFactor::Phone,
            1080,
            2424,
            420,
            2048,
        );
        check(
            "pixel_9_pro_xl",
            "Google",
            FormFactor::Phone,
            1344,
            2992,
            480,
            2048,
        );
        check(
            "medium_tablet",
            "Generic",
            FormFactor::Tablet,
            2560,
            1600,
            320,
            3072,
        );
        check(
            "pixel_tablet",
            "Google",
            FormFactor::Tablet,
            2560,
            1600,
            320,
            3072,
        );
    }
}
