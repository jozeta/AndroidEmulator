//! Local time zone offset.

/// Offset of local time from UTC in seconds at the given Unix time (positive
/// east of UTC), including daylight saving. Returns 0 if it can't be found.
pub fn local_offset_secs(unix: i64) -> i32 {
    imp::local_offset_secs(unix)
}

#[cfg(unix)]
mod imp {
    pub fn local_offset_secs(unix: i64) -> i32 {
        // `time_t` is 64 bits on every supported target.
        let t = unix as libc::time_t;
        // SAFETY: `tm` is plain old data that `localtime_r` fills in; both
        // pointers are valid for the call.
        let tm = unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&t, &mut tm).is_null() {
                return 0;
            }
            tm
        };
        i32::try_from(tm.tm_gmtoff).unwrap_or(0)
    }
}

#[cfg(windows)]
mod imp {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };

    /// Seconds from 1601-01-01 (FILETIME epoch) to 1970-01-01.
    const UNIX_TO_FILETIME_SECS: i64 = 11_644_473_600;
    const TICKS_PER_SEC: i64 = 10_000_000;

    fn to_secs(ft: &FILETIME) -> i64 {
        let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        (ticks / TICKS_PER_SEC as u64) as i64
    }

    pub fn local_offset_secs(unix: i64) -> i32 {
        let Some(ticks) = unix
            .checked_add(UNIX_TO_FILETIME_SECS)
            .and_then(|s| s.checked_mul(TICKS_PER_SEC))
            .and_then(|t| u64::try_from(t).ok())
        else {
            return 0;
        };
        let utc_ft = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        // SAFETY: all structs are plain old data owned by this function and the
        // pointers are valid for each call; a null time zone means the
        // current one. Every call's result is checked.
        unsafe {
            let mut utc: SYSTEMTIME = std::mem::zeroed();
            let mut local: SYSTEMTIME = std::mem::zeroed();
            let mut local_ft: FILETIME = std::mem::zeroed();
            if FileTimeToSystemTime(&utc_ft, &mut utc) == 0
                || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0
                || SystemTimeToFileTime(&local, &mut local_ft) == 0
            {
                return 0;
            }
            i32::try_from(to_secs(&local_ft) - to_secs(&utc_ft)).unwrap_or(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_offset_is_plausible() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        for t in [now, now - 180 * 86_400] {
            let off = local_offset_secs(t);
            assert!(off.abs() <= 14 * 3600, "{off}");
            assert_eq!(off % 900, 0, "{off}");
        }
    }
}
