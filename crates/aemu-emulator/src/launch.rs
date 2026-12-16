//! Command line and environment for the emulator.

use aemu_platform::AppPaths;
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct LaunchOptions {
    pub avd_id: String,
    pub console_port: u16,
    pub grpc_port: u16,
    pub cold_boot: bool,
    /// `-no-snapshot-save`: the quick-boot snapshot isn't saved at exit.
    pub no_snapshot_save: bool,
    pub snapshot: Option<String>,
    pub http_proxy: Option<String>,
    pub tcpdump: Option<PathBuf>,
    pub writable_system: bool,
    pub wipe_data: bool,
    /// `-feature -WiFiPacketStream`: Wi-Fi goes through the QEMU (slirp)
    /// network again instead of the network simulator (the default from
    /// emulator 36.5), so `-tcpdump` and `network capture` see it.
    pub legacy_wifi: bool,
}

impl LaunchOptions {
    pub fn args(&self) -> Vec<OsString> {
        let mut a: Vec<OsString> = vec![
            "-avd".into(),
            (&self.avd_id).into(),
            "-port".into(),
            self.console_port.to_string().into(),
            "-grpc".into(),
            self.grpc_port.to_string().into(),
            "-grpc-use-token".into(),
            "-qt-hide-window".into(),
            // No usage statistics and no crash reports to Google.
            "-no-metrics".into(),
            "-crash-report-mode".into(),
            "never".into(),
        ];
        if self.cold_boot {
            a.push("-no-snapshot-load".into());
        }
        if self.no_snapshot_save {
            a.push("-no-snapshot-save".into());
        }
        if let Some(name) = &self.snapshot {
            a.push("-snapshot".into());
            a.push(name.into());
        }
        if let Some(proxy) = &self.http_proxy {
            a.push("-http-proxy".into());
            a.push(proxy.into());
        }
        if let Some(file) = &self.tcpdump {
            a.push("-tcpdump".into());
            a.push(file.into());
        }
        if self.writable_system {
            a.push("-writable-system".into());
        }
        if self.wipe_data {
            a.push("-wipe-data".into());
        }
        if self.legacy_wifi {
            a.push("-feature".into());
            a.push("-WiFiPacketStream".into());
        }
        a
    }
}

/// Environment for the emulator: every path comes from the app's own folders,
/// never from the user's Android Studio setup.
pub fn emulator_env(paths: &AppPaths, adb_port: u16) -> Vec<(OsString, OsString)> {
    vec![
        ("ANDROID_SDK_ROOT".into(), paths.sdk.clone().into()),
        ("ANDROID_HOME".into(), paths.sdk.clone().into()),
        ("ANDROID_AVD_HOME".into(), paths.avd_home.clone().into()),
        ("ANDROID_USER_HOME".into(), paths.user_home.clone().into()),
        (
            "ANDROID_EMULATOR_HOME".into(),
            paths.user_home.clone().into(),
        ),
        (
            "ANDROID_ADB_SERVER_PORT".into(),
            adb_port.to_string().into(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> LaunchOptions {
        LaunchOptions {
            avd_id: "Pixel_10".into(),
            console_port: 5556,
            grpc_port: 8556,
            cold_boot: false,
            no_snapshot_save: false,
            snapshot: None,
            http_proxy: None,
            tcpdump: None,
            writable_system: false,
            wipe_data: false,
            legacy_wifi: false,
        }
    }

    fn strs(v: Vec<OsString>) -> Vec<String> {
        v.into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn args_contain_required_flags() {
        assert_eq!(
            strs(base().args()),
            [
                "-avd",
                "Pixel_10",
                "-port",
                "5556",
                "-grpc",
                "8556",
                "-grpc-use-token",
                "-qt-hide-window",
                "-no-metrics",
                "-crash-report-mode",
                "never"
            ]
        );
    }

    #[test]
    fn args_optional_flags() {
        let mut o = base();
        o.cold_boot = true;
        o.no_snapshot_save = true;
        o.snapshot = Some("snap1".into());
        o.http_proxy = Some("http://127.0.0.1:8080".into());
        o.tcpdump = Some(PathBuf::from("/tmp/x.pcap"));
        o.writable_system = true;
        o.wipe_data = true;
        o.legacy_wifi = true;
        let a = strs(o.args());
        assert_eq!(
            a[11..],
            [
                "-no-snapshot-load",
                "-no-snapshot-save",
                "-snapshot",
                "snap1",
                "-http-proxy",
                "http://127.0.0.1:8080",
                "-tcpdump",
                "/tmp/x.pcap",
                "-writable-system",
                "-wipe-data",
                "-feature",
                "-WiFiPacketStream"
            ]
        );
    }

    #[test]
    fn env_points_at_app_paths() {
        let p = AppPaths::from_root(PathBuf::from("/data/root"));
        let env: std::collections::HashMap<String, PathBuf> = emulator_env(&p, 5137)
            .into_iter()
            .map(|(k, v)| (k.to_string_lossy().into_owned(), PathBuf::from(v)))
            .collect();
        assert_eq!(env["ANDROID_SDK_ROOT"], p.sdk);
        assert_eq!(env["ANDROID_HOME"], p.sdk);
        assert_eq!(env["ANDROID_AVD_HOME"], p.avd_home);
        assert_eq!(env["ANDROID_USER_HOME"], p.user_home);
        assert_eq!(env["ANDROID_EMULATOR_HOME"], p.user_home);
        assert_eq!(env["ANDROID_ADB_SERVER_PORT"], PathBuf::from("5137"));
        assert_eq!(env.len(), 6);
    }
}
