//! Interpretation of `emulator -accel-check` output.

use crate::host::{Host, HostOs};

/// Help shown on Windows when the hypervisor feature is missing.
pub const WINDOWS_ACCEL_HELP: &str = "Turn on 'Windows Hypervisor Platform' in Windows Features (needs administrator rights and a restart).";

const MAC_ACCEL_HELP: &str = "Hardware acceleration is not available. Update macOS and make sure no other tool blocks Hypervisor.Framework.";

const GENERIC_ACCEL_HELP: &str = "Hardware acceleration is not available. Enable virtualization in the BIOS/UEFI or your OS settings.";

/// Result of the hardware acceleration check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccelStatus {
    Ready { detail: String },
    NeedsSetup { reason: String, help: &'static str },
    Unsupported { reason: String },
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn help_for(host: &Host) -> &'static str {
    match host.os {
        HostOs::Windows => WINDOWS_ACCEL_HELP,
        HostOs::MacOs => MAC_ACCEL_HELP,
        HostOs::Linux => GENERIC_ACCEL_HELP,
    }
}

/// Parse the output and exit code of `emulator -accel-check`. Never panics.
pub fn parse_accel_check(stdout: &str, exit_code: i32, host: &Host) -> AccelStatus {
    if exit_code == 0 {
        let detail = stdout
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("Hardware acceleration is available.")
            .to_string();
        return AccelStatus::Ready { detail };
    }

    let lower = stdout.to_lowercase();
    if lower.contains("nested") || lower.contains("virtual machine") {
        return AccelStatus::Unsupported {
            reason: first_line(stdout),
        };
    }
    let reason = match first_line(stdout) {
        l if l.is_empty() => format!("Acceleration check failed (exit code {exit_code})."),
        l => l,
    };
    AccelStatus::NeedsSetup {
        reason,
        help: help_for(host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostArch;

    const MAC: Host = Host {
        os: HostOs::MacOs,
        arch: HostArch::Aarch64,
    };
    const WIN: Host = Host {
        os: HostOs::Windows,
        arch: HostArch::X64,
    };

    #[test]
    fn accel_ready_on_mac() {
        let out =
            "Hypervisor.Framework OS X Version 27.2\nHypervisor.Framework is installed and usable.";
        match parse_accel_check(out, 0, &MAC) {
            AccelStatus::Ready { detail } => assert!(detail.contains("usable")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn accel_whpx_missing() {
        let out = "WHPX is not installed on this machine\n";
        match parse_accel_check(out, 1, &WIN) {
            AccelStatus::NeedsSetup { reason, help } => {
                assert!(reason.contains("WHPX is not installed"));
                assert_eq!(help, WINDOWS_ACCEL_HELP);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn accel_inside_vm() {
        let out = "Running inside a virtual machine without nested virtualization.";
        assert!(matches!(
            parse_accel_check(out, 1, &WIN),
            AccelStatus::Unsupported { .. }
        ));
    }

    #[test]
    fn unknown_failure_uses_first_line_and_empty_is_safe() {
        match parse_accel_check("\n  odd failure\nmore", 2, &MAC) {
            AccelStatus::NeedsSetup { reason, .. } => assert_eq!(reason, "odd failure"),
            other => panic!("unexpected {other:?}"),
        }
        match parse_accel_check("", 2, &MAC) {
            AccelStatus::NeedsSetup { reason, .. } => assert!(reason.contains("exit code 2")),
            other => panic!("unexpected {other:?}"),
        }
    }
}
