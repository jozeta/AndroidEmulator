//! Minimal ordered `key=value` INI handling for AVD files.

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IniFile {
    entries: Vec<(String, String)>,
}

impl IniFile {
    /// Parses `key=value` lines. Comments (`#`, `;`), blank lines and lines
    /// without `=` are dropped; keys and values are trimmed. Accepts CRLF and
    /// a leading UTF-8 BOM. Only the first `=` splits, so values may contain `=`.
    pub fn parse(text: &str) -> IniFile {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut ini = IniFile::default();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                if !key.is_empty() {
                    ini.set(key, value.trim());
                }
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
    pub fn set(&mut self, key: &str, value: &str) {
        match self.entries.iter_mut().find(|(k, _)| k == key) {
            Some(entry) => entry.1 = value.to_string(),
            None => self.entries.push((key.to_string(), value.to_string())),
        }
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
        ini.set("b", "20");
        ini.set("d", "4");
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
}
