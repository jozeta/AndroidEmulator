//! Minimal ordered `key=value` INI handling for AVD files.

/// Why an INI key or value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IniError {
    #[error("invalid INI key: {0:?}")]
    InvalidKey(String),
    #[error("invalid INI value: {0:?}")]
    InvalidValue(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IniFile {
    entries: Vec<(String, String)>,
}

impl IniFile {
    /// Parses `key=value` lines. Comments (`#`, `;`), blank lines and lines
    /// without `=` are dropped; keys and values are trimmed. Accepts CRLF and
    /// a leading UTF-8 BOM. Only the first `=` splits, so values may contain `=`.
    /// Duplicate keys collapse: the last value wins and the key keeps the
    /// position of its first occurrence.
    pub fn parse(text: &str) -> IniFile {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut ini = IniFile::default();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                // Lines that `set` would reject (control characters, spaces
                // in keys, ...) are dropped, like other malformed lines.
                let _ = ini.set(key.trim(), value.trim());
            }
        }
        ini
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Replaces the value of an existing key in place, or appends a new entry.
    ///
    /// Rejects anything that would not survive a write and re-parse: keys that
    /// are empty, contain `=`, whitespace or control characters, or start with
    /// `#` or `;`; values with control characters (including newlines) or
    /// leading/trailing whitespace. Nothing is changed on error.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), IniError> {
        if key.is_empty()
            || key.starts_with(['#', ';'])
            || key.contains('=')
            || key.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(IniError::InvalidKey(key.to_string()));
        }
        if value.trim() != value || value.chars().any(char::is_control) {
            return Err(IniError::InvalidValue(value.to_string()));
        }
        match self.entries.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.to_string(),
            None => self.entries.push((key.to_string(), value.to_string())),
        }
        Ok(())
    }
}

impl std::fmt::Display for IniFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (key, value) in &self.entries {
            writeln!(f, "{key}={value}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIXEL_10: &str = "PlayStore.enabled=true
abi.type=arm64-v8a
avd.ini.displayname=Pixel 10
avd.ini.encoding=UTF-8
AvdId=Pixel_10
disk.dataPartition.size=10G
hw.cpu.arch=arm64
hw.cpu.ncore=4
hw.device.manufacturer=Google
hw.device.name=pixel_10
hw.gpu.enabled=yes
hw.gpu.mode=auto
hw.keyboard=yes
hw.lcd.density=420
hw.lcd.height=2424
hw.lcd.width=1080
hw.ramSize=2048
image.sysdir.1=system-images/android-37.2/google_apis_playstore_ps16k/arm64-v8a/
tag.display=Google APIs PlayStore
tag.displaynames=Google APIs PlayStore,Page Size 16KB
tag.id=google_apis_playstore
tag.ids=google_apis_playstore,page_size_16kb
target=android-37.2
";

    #[test]
    fn ini_round_trips_real_config() {
        let ini = IniFile::parse(PIXEL_10);
        assert_eq!(ini.get("hw.lcd.width"), Some("1080"));
        assert_eq!(
            ini.get("tag.displaynames"),
            Some("Google APIs PlayStore,Page Size 16KB")
        );
        let out = ini.to_string();
        assert_eq!(out, PIXEL_10);
        assert_eq!(IniFile::parse(&out), ini);
    }

    #[test]
    fn ini_set_replaces_in_place() {
        let mut ini = IniFile::parse("a=1\nb=2\nc=3\n");
        ini.set("b", "20").unwrap();
        ini.set("d", "4").unwrap();
        assert_eq!(ini.to_string(), "a=1\nb=20\nc=3\nd=4\n");
    }

    #[test]
    fn ini_ignores_comments_and_keeps_equals_in_values() {
        let ini = IniFile::parse("# comment\n; other\n\na=b=c\n");
        assert_eq!(ini.get("a"), Some("b=c"));
        assert_eq!(ini.to_string(), "a=b=c\n");
    }

    #[test]
    fn ini_handles_crlf() {
        let ini = IniFile::parse("a=1\r\nb=2\r\n");
        assert_eq!(ini.get("a"), Some("1"));
        assert_eq!(ini.get("b"), Some("2"));
    }

    #[test]
    fn ini_strips_bom() {
        let ini = IniFile::parse("\u{feff}a=1\nb=2\n");
        assert_eq!(ini.get("a"), Some("1"));
    }

    #[test]
    fn ini_skips_lines_without_equals_and_trims() {
        let ini = IniFile::parse("garbage\n  k  =  v  \n");
        assert_eq!(ini.get("k"), Some("v"));
        assert_eq!(ini.to_string(), "k=v\n");
    }

    #[test]
    fn ini_keys_are_case_sensitive() {
        let ini = IniFile::parse("AvdId=A\n");
        assert_eq!(ini.get("avdid"), None);
        assert_eq!(ini.get("AvdId"), Some("A"));
    }

    #[test]
    fn ini_set_rejects_injection_and_non_round_tripping_input() {
        let mut ini = IniFile::parse("k=v\n");
        for value in ["x\nk2=v", "x\r", "a\tb", " lead", "trail ", "nul\0"] {
            assert!(
                matches!(ini.set("k", value), Err(IniError::InvalidValue(_))),
                "{value:?}"
            );
        }
        for key in ["", "a=b", "a\nb", "a b", "#c", ";c", "a\rb"] {
            assert!(
                matches!(ini.set(key, "v"), Err(IniError::InvalidKey(_))),
                "{key:?}"
            );
        }
        assert_eq!(ini.get("k2"), None);
        assert_eq!(ini.to_string(), "k=v\n");
    }

    #[test]
    fn ini_set_accepted_values_round_trip() {
        let mut ini = IniFile::default();
        ini.set("avd.ini.displayname", "Pixel 9 \u{b7} Research \u{b7} 16")
            .unwrap();
        ini.set("empty", "").unwrap();
        ini.set("eq", "a=b").unwrap();
        ini.set("hash", "#not a comment").unwrap();
        assert_eq!(IniFile::parse(&ini.to_string()), ini);
    }
}
