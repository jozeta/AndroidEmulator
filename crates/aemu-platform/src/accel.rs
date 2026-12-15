//! Interpretation of `emulator -accel-check` output.

use crate::host::{Host, HostOs};

/// Help shown on Windows when the hypervisor feature is missing.
pub const WINDOWS_ACCEL_HELP: &str = "Turn on 'Windows Hypervisor Platform' in Windows Features (needs administrator rights and a restart).";

const MAC_ACCEL_HELP: &str = "Hardware acceleration is not available. Update macOS and make sure no other tool blocks Hypervisor.Framework.";

const GENERIC_ACCEL_HELP: &str = "Hardware acceleration is not available. Enable virtualization in the BIOS/UEFI or your OS settings.";

/// Longest `raw` text kept in `AccelStatus::Unknown` (bytes, before the ellipsis).
pub const ACCEL_RAW_CAP: usize = 4096;

/// Result of the hardware acceleration check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccelStatus {
    Ready {
        detail: String,
    },
    NeedsSetup {
        reason: String,
        help: &'static str,
    },
    Unsupported {
        reason: String,
    },
    /// The output was not in the expected form; `raw` is what the check printed.
    Unknown {
        raw: String,
    },
}

fn help_for(host: &Host) -> &'static str {
    match host.os {
        HostOs::Windows => WINDOWS_ACCEL_HELP,
        HostOs::MacOs => MAC_ACCEL_HELP,
        HostOs::Linux => GENERIC_ACCEL_HELP,
    }
}

/// Status code the emulator prints when the CPU or hypervisor can't run a
/// nested virtual machine (`ANDROID_CPU_ACCELERATION_NESTED_NOT_SUPPORTED`).
const STATUS_NESTED_NOT_SUPPORTED: i32 = 1;

/// The status code and message between the `accel:` and `accel` lines:
///
/// ```text
/// accel:
/// 0
/// Hypervisor.Framework OS X Version 27.2
/// accel
/// ```
fn framed(output: &str) -> Option<(i32, String)> {
    let mut lines = output
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "accel:")
        .skip(1);
    let status = lines.next()?.parse::<i32>().ok()?;
    let mut message: Vec<&str> = vec![];
    for line in lines.by_ref() {
        if line == "accel" {
            return Some((status, message.join(" ")));
        }
        if !line.is_empty() {
            message.push(line);
        }
    }
    // No closing `accel` line.
    None
}

/// Whether the message says the Windows hypervisor feature is missing.
fn is_windows_hypervisor_missing(lower: &str) -> bool {
    lower.contains("whpx") || lower.contains("windows hypervisor platform")
}

/// `text` cut to at most `ACCEL_RAW_CAP` bytes on a char boundary, with an
/// ellipsis when something was cut.
fn capped(text: &str) -> String {
    if text.len() <= ACCEL_RAW_CAP {
        return text.to_string();
    }
    let mut end = ACCEL_RAW_CAP;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// Parses the output of `emulator -accel-check`. The status line decides (0 is
/// ready); the exit code is only used in messages. Output without the
/// `accel:` ... `accel` framing is `Unknown`. Never panics.
pub fn parse_accel_check(output: &str, exit_code: i32, host: &Host) -> AccelStatus {
    let Some((status, message)) = framed(output) else {
        return AccelStatus::Unknown {
            raw: capped(output),
        };
    };
    if status == 0 {
        let detail = if message.is_empty() {
            "Hardware acceleration is available.".to_string()
        } else {
            message
        };
        return AccelStatus::Ready { detail };
    }
    let reason = if message.is_empty() {
        format!("Acceleration check failed (status {status}, exit code {exit_code}).")
    } else {
        message
    };
    let lower = reason.to_lowercase();
    if is_windows_hypervisor_missing(&lower) {
        return AccelStatus::NeedsSetup {
            reason,
            help: WINDOWS_ACCEL_HELP,
        };
    }
    if status == STATUS_NESTED_NOT_SUPPORTED || lower.contains("nested virtualization") {
        return AccelStatus::Unsupported { reason };
    }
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

    /// Real output of `emulator -accel-check` (emulator 37.1.11, macOS arm64, exit code 0).
    const REAL_MAC_READY: &str = "accel:\n0\nHypervisor.Framework OS X Version 27.2\naccel\n";

    #[test]
    fn real_mac_output_is_ready() {
        assert_eq!(
            parse_accel_check(REAL_MAC_READY, 0, &MAC),
            AccelStatus::Ready {
                detail: "Hypervisor.Framework OS X Version 27.2".into()
            }
        );
    }

    #[test]
    fn non_zero_status_is_not_ready_and_gives_the_message() {
        let out =
            "accel:\n6\nWHPX (Windows Hypervisor Platform) is not installed or enabled.\naccel\n";
        // The status line counts, not the exit code.
        for code in [0, 1] {
            match parse_accel_check(out, code, &WIN) {
                AccelStatus::NeedsSetup { reason, help } => {
                    assert_eq!(
                        reason,
                        "WHPX (Windows Hypervisor Platform) is not installed or enabled."
                    );
                    assert_eq!(help, WINDOWS_ACCEL_HELP);
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn virtual_machine_platform_is_not_mistaken_for_nested() {
        let out = "accel:\n9\nVirtual Machine Platform is turned off\naccel\n";
        assert!(matches!(
            parse_accel_check(out, 1, &WIN),
            AccelStatus::NeedsSetup { .. }
        ));
        let nested = "accel:\n1\nThis CPU does not support nested virtualization.\naccel\n";
        assert!(matches!(
            parse_accel_check(nested, 1, &WIN),
            AccelStatus::Unsupported { .. }
        ));
    }

    #[test]
    fn unknown_accel_output_is_capped() {
        let big = "x".repeat(8000);
        match parse_accel_check(&big, 0, &MAC) {
            AccelStatus::Unknown { raw } => {
                assert!(raw.len() <= ACCEL_RAW_CAP + "…".len(), "{}", raw.len());
                assert!(raw.ends_with('…'));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_accel_check("short text", 0, &MAC) {
            AccelStatus::Unknown { raw } => assert_eq!(raw, "short text"),
            other => panic!("unexpected {other:?}"),
        }
        // Multi-byte characters are cut on a char boundary.
        let wide = "é".repeat(5000);
        match parse_accel_check(&wide, 0, &MAC) {
            AccelStatus::Unknown { raw } => {
                assert!(raw.len() <= ACCEL_RAW_CAP + "…".len());
                assert!(raw.ends_with('…'));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn missing_framing_is_unknown_with_the_raw_text() {
        for out in [
            "Hypervisor.Framework is usable",
            "accel:\nnot-a-number\nx\naccel",
            "",
        ] {
            assert_eq!(
                parse_accel_check(out, 0, &MAC),
                AccelStatus::Unknown { raw: out.into() },
                "{out:?}"
            );
        }
    }
}
