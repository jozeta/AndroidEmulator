//! Marketing names for Android API levels.

/// Returns the Android version name for an API level such as `"34"` or
/// `"37.2"`; unknown levels give `"API {level}"`.
pub fn android_version_name(api_level: &str) -> String {
    // Minor releases such as "37.2" share the name of their major level.
    let major = api_level.split('.').next().unwrap_or(api_level);
    let name = match major {
        "21" => "5.0",
        "22" => "5.1",
        "23" => "6",
        "24" => "7.0",
        "25" => "7.1",
        "26" => "8.0",
        "27" => "8.1",
        "28" => "9",
        "29" => "10",
        "30" => "11",
        "31" => "12",
        "32" => "12L",
        "33" => "13",
        "34" => "14",
        "35" => "15",
        "36" => "16",
        "37" => "17",
        "38" => "18",
        _ => return format!("API {api_level}"),
    };
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_names() {
        assert_eq!(android_version_name("34"), "14");
        assert_eq!(android_version_name("37.2"), "17");
        assert_eq!(android_version_name("99"), "API 99");
        assert_eq!(android_version_name("21"), "5.0");
        assert_eq!(android_version_name("32"), "12L");
        assert_eq!(android_version_name("36"), "16");
        assert_eq!(android_version_name("38.1"), "18");
    }
}
