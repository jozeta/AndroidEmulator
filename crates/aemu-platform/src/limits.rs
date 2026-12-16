//! Process resource limits.

/// The open-file limit the app asks for (macOS caps the soft limit at
/// `OPEN_MAX`, 10240).
pub const WANTED_OPEN_FILES: u64 = 10_240;

/// Raises the soft limit on open files to `min(hard, 10240)` (never lowers
/// it), so the proxy's connections can't exhaust the default 256 on macOS.
/// Returns the soft limit now in force. A no-op returning `None` on Windows,
/// whose C runtime limit doesn't apply to sockets.
pub fn raise_open_file_limit() -> Option<u64> {
    imp::raise(WANTED_OPEN_FILES)
}

#[cfg(unix)]
// `rlim_t` is u64 on the supported targets but not on every unix.
#[allow(clippy::unnecessary_cast)]
mod imp {
    pub fn raise(wanted: u64) -> Option<u64> {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `lim` is a valid, writable rlimit for the call.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
            return None;
        }
        let target = target(lim.rlim_cur as u64, lim.rlim_max as u64, wanted);
        if target > lim.rlim_cur as u64 {
            let new = libc::rlimit {
                rlim_cur: target as libc::rlim_t,
                rlim_max: lim.rlim_max,
            };
            // SAFETY: `new` is a valid rlimit; the hard limit is unchanged.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) } != 0 {
                return Some(lim.rlim_cur as u64);
            }
            return Some(target);
        }
        Some(lim.rlim_cur as u64)
    }

    /// The soft limit to set: `min(hard, wanted)`, never below `current`.
    pub fn target(current: u64, hard: u64, wanted: u64) -> u64 {
        hard.min(wanted).max(current)
    }
}

#[cfg(not(unix))]
mod imp {
    pub fn raise(_wanted: u64) -> Option<u64> {
        None
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unnecessary_cast)]
mod tests {
    use super::*;

    #[test]
    fn target_is_min_of_hard_and_wanted_never_lower() {
        assert_eq!(imp::target(256, u64::MAX, 10_240), 10_240);
        assert_eq!(imp::target(256, 4_096, 10_240), 4_096);
        assert_eq!(imp::target(20_000, 50_000, 10_240), 20_000);
    }

    fn soft_limit() -> u64 {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: valid, writable rlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        lim.rlim_cur as u64
    }

    /// The raise may be refused (macOS `kern.maxfilesperproc` below the
    /// hard limit); it must never lower the limit, and it reports the
    /// limit in force.
    #[test]
    fn raising_never_lowers_and_reports_the_limit_in_force() {
        let before = soft_limit();
        let now = raise_open_file_limit().unwrap();
        let after = soft_limit();
        assert_eq!(now, after);
        assert!(after >= before, "lowered from {before} to {after}");
    }
}
