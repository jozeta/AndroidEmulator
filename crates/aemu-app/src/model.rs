//! UI-free helpers: formatting and which actions a device state allows.
//! Everything here is pure so it can be tested without a window.

use aemu_core::{DeviceSummary, RunState};

/// Why an action isn't available, shown as the disabled button's tooltip.
pub type Availability = Result<(), &'static str>;

/// Which actions a device row offers in its current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actions {
    /// Start a stopped device, or open the window of a running one.
    pub start: Availability,
    pub stop: Availability,
    pub restart: Availability,
    pub edit: Availability,
    pub clone: Availability,
    pub delete: Availability,
    pub save_snapshot: Availability,
    pub restore_snapshot: Availability,
    pub open_settings: Availability,
}

/// `1.9 GB`-style size with 1024-based units.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// Seconds since the Unix epoch for an RFC 3339 timestamp, or `None` if it
/// isn't one.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    let num = |from: usize, len: usize| -> Option<i64> {
        let part = text.get(from..from + len)?;
        part.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| part.parse().ok())
            .flatten()
    };
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (hour, minute, second) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Skip fractional seconds, then read the zone.
    let mut i = 19;
    if b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if b.len() == i + 6 && b[i + 3] == b':' => {
            let secs = num(i + 1, 2)? * 3600 + num(i + 4, 2)? * 60;
            if *sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second - offset)
}

/// `today 18:20`, `yesterday`, `2026-12-10` or `never`, from a stored
/// RFC 3339 timestamp and the current time (Unix seconds). Day boundaries
/// and the time are local; `offset` gives the local offset from UTC in
/// seconds at a Unix time.
pub fn format_last_used(
    last_used: Option<&str>,
    now_unix: i64,
    offset: impl Fn(i64) -> i32,
) -> String {
    let Some(text) = last_used else {
        return "never".into();
    };
    let Some(ts) = parse_rfc3339(text) else {
        return "unknown".into();
    };
    // The offset is taken at each timestamp, so a daylight saving change
    // between the two is handled.
    let local = ts + i64::from(offset(ts));
    let now_local = now_unix + i64::from(offset(now_unix));
    let (day, now_day) = (local.div_euclid(86_400), now_local.div_euclid(86_400));
    if day == now_day {
        let secs = local.rem_euclid(86_400);
        format!("today {:02}:{:02}", secs / 3600, secs % 3600 / 60)
    } else if day == now_day - 1 {
        "yesterday".into()
    } else {
        let (y, m, d) = civil_from_days(day);
        format!("{y:04}-{m:02}-{d:02}")
    }
}

/// What each action does in this state.
pub fn action_availability(state: &RunState) -> Actions {
    const NOT_RUNNING: &str = "The device isn't running";
    const WAIT: &str = "Wait until the device has started";
    match state {
        RunState::Stopped | RunState::Failed(_) => Actions {
            start: Ok(()),
            stop: Err(NOT_RUNNING),
            restart: Err(NOT_RUNNING),
            edit: Ok(()),
            clone: Ok(()),
            delete: Ok(()),
            save_snapshot: Err("Start the device to save a snapshot"),
            restore_snapshot: Ok(()),
            open_settings: Err("Start the device to open its settings"),
        },
        RunState::Starting | RunState::Booting => Actions {
            start: Err("The device is starting"),
            stop: Ok(()),
            restart: Err(WAIT),
            edit: Err("Stop the device to edit it"),
            clone: Err("Stop the device to clone it"),
            delete: Err("Stop the device to delete it"),
            save_snapshot: Err(WAIT),
            restore_snapshot: Err(WAIT),
            open_settings: Err(WAIT),
        },
        RunState::Running => Actions {
            start: Ok(()),
            stop: Ok(()),
            restart: Ok(()),
            edit: Err("Stop the device to edit it"),
            clone: Err("Stop the device to clone it"),
            delete: Err("Stop the device to delete it"),
            save_snapshot: Ok(()),
            restore_snapshot: Ok(()),
            open_settings: Ok(()),
        },
        RunState::Stopping => {
            const STOPPING: &str = "The device is stopping";
            Actions {
                start: Err(STOPPING),
                stop: Err(STOPPING),
                restart: Err(STOPPING),
                edit: Err(STOPPING),
                clone: Err(STOPPING),
                delete: Err(STOPPING),
                save_snapshot: Err(STOPPING),
                restore_snapshot: Err(STOPPING),
                open_settings: Err(STOPPING),
            }
        }
    }
}

/// A device that has a live emulator process (or is about to).
pub fn is_active(state: &RunState) -> bool {
    !matches!(state, RunState::Stopped | RunState::Failed(_))
}

/// Short state text for the row ("Running", "Stopped", ...).
pub fn state_label(state: &RunState) -> &'static str {
    match state {
        RunState::Stopped => "Stopped",
        RunState::Starting => "Starting",
        RunState::Booting => "Booting",
        RunState::Running => "Running",
        RunState::Stopping => "Stopping",
        RunState::Failed(_) => "Failed",
    }
}

/// The state text of a device row: the run state, and "Screen off" while a
/// running device's screen is off.
pub fn state_text(d: &DeviceSummary) -> String {
    let label = state_label(&d.state);
    if d.state == RunState::Running && d.screen_on == Some(false) {
        format!("{label} · Screen off")
    } else {
        label.to_string()
    }
}

/// Snapshot names become folder names: letters, digits, `-` and `_`, 1 to 40.
pub fn valid_snapshot_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// `done / total` as 0.0 to 1.0 (0 when the total is unknown).
pub fn fraction(done: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (done as f64 / total as f64).clamp(0.0, 1.0) as f32
    }
}

/// "Android 16 (API 36)", or "API 99" when the version has no name.
pub fn android_label(android_version: &str, api_level: &str) -> String {
    if android_version.starts_with("API ") {
        android_version.to_string()
    } else {
        format!("Android {android_version} (API {api_level})")
    }
}

/// A readable name for an SDK package path.
pub fn component_title(path: &str) -> String {
    match path {
        "emulator" => return "Android Emulator".into(),
        "platform-tools" => return "Platform tools (adb)".into(),
        _ => {}
    }
    let parts: Vec<&str> = path.split(';').collect();
    if let ["system-images", api, tag, abi] = parts[..] {
        let tag = match tag {
            "google_apis" => "Google APIs",
            "google_apis_playstore" => "Google Play",
            other => other,
        };
        let api = api.strip_prefix("android-").unwrap_or(api);
        return format!("System image: API {api}, {tag}, {abi}");
    }
    path.to_string()
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`]: `(year, month, day)`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-14T18:30:00Z";

    fn now() -> i64 {
        parse_rfc3339(NOW).expect("valid timestamp")
    }

    #[test]
    fn format_bytes_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(format_bytes(2_040_109_466), "1.9 GB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024 * 1024), "5.0 TB");
    }

    #[test]
    fn parse_rfc3339_cases() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-14T10:00:00Z"), Some(1_797_242_400));
        assert_eq!(
            parse_rfc3339("2026-12-14T10:00:00.250Z"),
            Some(1_797_242_400)
        );
        assert_eq!(
            parse_rfc3339("2026-12-14T12:00:00+02:00"),
            Some(1_797_242_400)
        );
        assert_eq!(parse_rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        assert_eq!(parse_rfc3339("garbage"), None);
        assert_eq!(parse_rfc3339("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339(""), None);
    }

    #[test]
    fn format_last_used_cases() {
        let n = now();
        assert_eq!(format_last_used(None, n, |_| 0), "never");
        assert_eq!(
            format_last_used(Some("2026-12-14T18:20:11Z"), n, |_| 0),
            "today 18:20"
        );
        assert_eq!(
            format_last_used(Some("2026-12-14T00:00:00Z"), n, |_| 0),
            "today 00:00"
        );
        assert_eq!(
            format_last_used(Some("2026-12-13T23:59:59Z"), n, |_| 0),
            "yesterday"
        );
        assert_eq!(
            format_last_used(Some("2026-12-10T10:00:00Z"), n, |_| 0),
            "2026-12-10"
        );
        assert_eq!(format_last_used(Some("not a date"), n, |_| 0), "unknown");
        // Month boundary: the day before the 1st.
        let first = parse_rfc3339("2026-12-01T09:00:00Z").expect("valid");
        assert_eq!(
            format_last_used(Some("2026-11-30T20:00:00Z"), first, |_| 0),
            "yesterday"
        );
    }

    #[test]
    fn format_last_used_uses_local_time() {
        let now = parse_rfc3339("2026-12-15T08:00:00Z").expect("valid");
        let ts = Some("2026-12-14T23:30:00Z");
        assert_eq!(format_last_used(ts, now, |_| 3600), "today 00:30");
        assert_eq!(format_last_used(ts, now, |_| 0), "yesterday");
        let now = parse_rfc3339("2026-12-15T20:00:00Z").expect("valid");
        assert_eq!(
            format_last_used(Some("2026-12-15T03:00:00Z"), now, |_| -18000),
            "yesterday"
        );
    }

    #[test]
    fn actions_when_running() {
        let a = action_availability(&RunState::Running);
        assert_eq!(a.edit, Err("Stop the device to edit it"));
        assert_eq!(a.clone, Err("Stop the device to clone it"));
        assert_eq!(a.delete, Err("Stop the device to delete it"));
        assert_eq!(a.stop, Ok(()));
        assert_eq!(a.restart, Ok(()));
        assert_eq!(a.start, Ok(()));
        assert_eq!(a.save_snapshot, Ok(()));
        assert_eq!(a.restore_snapshot, Ok(()));
        assert_eq!(a.open_settings, Ok(()));
    }

    #[test]
    fn actions_when_stopped() {
        let a = action_availability(&RunState::Stopped);
        assert_eq!(a.stop, Err("The device isn't running"));
        assert_eq!(a.restart, Err("The device isn't running"));
        assert_eq!(a.start, Ok(()));
        assert_eq!(a.restore_snapshot, Ok(()));
        assert_eq!(a.edit, Ok(()));
        assert_eq!(a.clone, Ok(()));
        assert_eq!(a.delete, Ok(()));
        assert!(a.save_snapshot.is_err());
        assert!(a.open_settings.is_err());
        assert_eq!(action_availability(&RunState::Failed("x".into())), a);
    }

    #[test]
    fn actions_while_starting_and_stopping() {
        for s in [RunState::Starting, RunState::Booting] {
            let a = action_availability(&s);
            assert_eq!(a.stop, Ok(()));
            assert!(a.start.is_err());
            assert!(a.restart.is_err());
            assert!(a.delete.is_err());
        }
        let a = action_availability(&RunState::Stopping);
        assert!(a.start.is_err() && a.stop.is_err() && a.delete.is_err());
    }

    #[test]
    fn active_states() {
        assert!(is_active(&RunState::Running));
        assert!(is_active(&RunState::Booting));
        assert!(is_active(&RunState::Stopping));
        assert!(!is_active(&RunState::Stopped));
        assert!(!is_active(&RunState::Failed("boom".into())));
        assert_eq!(state_label(&RunState::Running), "Running");
        assert_eq!(state_label(&RunState::Stopped), "Stopped");
        assert_eq!(state_label(&RunState::Failed("x".into())), "Failed");
    }

    #[test]
    fn library_shows_screen_off() {
        let mut d = DeviceSummary {
            id: "d".into(),
            display_name: "d".into(),
            kind: aemu_core::DeviceKind::Research,
            form_factor: aemu_core::FormFactor::Phone,
            android_version: "16".into(),
            api_level: "36".into(),
            abi: "arm64-v8a".into(),
            resolution: (1080, 2400),
            state: RunState::Running,
            last_used: None,
            disk_bytes: 0,
            snapshots: vec![],
            recording: false,
            ram_mb: None,
            cores: None,
            storage_gb: None,
            screen_on: None,
            chrome_fix: false,
        };
        assert_eq!(state_text(&d), "Running");
        d.screen_on = Some(true);
        assert_eq!(state_text(&d), "Running");
        d.screen_on = Some(false);
        assert_eq!(state_text(&d), "Running · Screen off");
        // A stopped device has no screen state to show.
        d.state = RunState::Stopped;
        assert_eq!(state_text(&d), "Stopped");
    }

    /// The workspace manifest's rule is the app's rule, on the same inputs.
    #[test]
    fn snapshot_name_rule_matches_the_workspace_rule() {
        let long40 = "a".repeat(40);
        let long41 = "a".repeat(41);
        for name in [
            "",
            "a",
            "before-update_2",
            "a b",
            "../x",
            "a/b",
            "a.b",
            "ÅÄÖ",
            "a\n",
            "-",
            "_",
            "x\u{202e}y",
            long40.as_str(),
            long41.as_str(),
        ] {
            assert_eq!(
                valid_snapshot_name(name),
                aemu_core::is_snapshot_name(name),
                "{name:?}"
            );
        }
    }

    #[test]
    fn snapshot_names() {
        assert!(valid_snapshot_name("before-update_2"));
        assert!(!valid_snapshot_name(""));
        assert!(!valid_snapshot_name("a b"));
        assert!(!valid_snapshot_name("../x"));
        assert!(!valid_snapshot_name(&"a".repeat(41)));
    }

    #[test]
    fn fractions() {
        assert_eq!(fraction(0, 0), 0.0);
        assert_eq!(fraction(50, 100), 0.5);
        assert_eq!(fraction(200, 100), 1.0);
    }

    #[test]
    fn android_labels() {
        assert_eq!(android_label("16", "36"), "Android 16 (API 36)");
        assert_eq!(android_label("API 99", "99"), "API 99");
    }

    #[test]
    fn component_titles() {
        assert_eq!(component_title("emulator"), "Android Emulator");
        assert_eq!(component_title("platform-tools"), "Platform tools (adb)");
        assert_eq!(
            component_title("system-images;android-36;google_apis;arm64-v8a"),
            "System image: API 36, Google APIs, arm64-v8a"
        );
        assert_eq!(
            component_title("system-images;android-36;google_apis_playstore;arm64-v8a"),
            "System image: API 36, Google Play, arm64-v8a"
        );
        assert_eq!(component_title("something;else"), "something;else");
    }
}
