//! Host operating system and CPU architecture, mapped to Android repository names.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    MacOs,
    Windows,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostArch {
    Aarch64,
    X64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Host {
    pub os: HostOs,
    pub arch: HostArch,
}

impl Host {
    /// The host this binary was compiled for.
    pub fn current() -> Host {
        let os = if cfg!(target_os = "macos") {
            HostOs::MacOs
        } else if cfg!(target_os = "windows") {
            HostOs::Windows
        } else {
            HostOs::Linux
        };
        let arch = if cfg!(target_arch = "aarch64") {
            HostArch::Aarch64
        } else {
            HostArch::X64
        };
        Host { os, arch }
    }

    /// OS name used by the Android repository (`macosx`, `windows`, `linux`).
    pub fn repo_os(&self) -> &'static str {
        match self.os {
            HostOs::MacOs => "macosx",
            HostOs::Windows => "windows",
            HostOs::Linux => "linux",
        }
    }

    /// Architecture name used by the Android repository (`aarch64`, `x64`).
    pub fn repo_arch(&self) -> &'static str {
        match self.arch {
            HostArch::Aarch64 => "aarch64",
            HostArch::X64 => "x64",
        }
    }

    /// System image ABI that runs natively on this host.
    pub fn image_abi(&self) -> &'static str {
        match self.arch {
            HostArch::Aarch64 => "arm64-v8a",
            HostArch::X64 => "x86_64",
        }
    }

    /// Executable file name for this host (adds `.exe` on Windows).
    pub fn exe(&self, name: &str) -> String {
        match self.os {
            HostOs::Windows => format!("{name}.exe"),
            _ => name.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_maps_repo_names() {
        let mac = Host {
            os: HostOs::MacOs,
            arch: HostArch::Aarch64,
        };
        assert_eq!(mac.repo_os(), "macosx");
        assert_eq!(mac.repo_arch(), "aarch64");
        assert_eq!(mac.image_abi(), "arm64-v8a");
        assert_eq!(mac.exe("adb"), "adb");

        let win = Host {
            os: HostOs::Windows,
            arch: HostArch::X64,
        };
        assert_eq!(win.repo_os(), "windows");
        assert_eq!(win.repo_arch(), "x64");
        assert_eq!(win.image_abi(), "x86_64");
        assert_eq!(win.exe("adb"), "adb.exe");
    }

    #[test]
    fn current_host_is_consistent() {
        let h = Host::current();
        assert!(!h.repo_os().is_empty());
        assert!(!h.image_abi().is_empty());
    }
}
