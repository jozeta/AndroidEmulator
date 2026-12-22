//! Time across the Logcat and the traffic tab: the device's clock (read once
//! per device run with `date +%s:%z`), conversions between a Logcat time
//! (`MM-DD HH:MM:SS.mmm`, device-local) and this computer's time, and the
//! merge of flows and log lines into one time-ordered list.
//!
//! The device's answer is untrusted: it is read with a small cap and parsed
//! strictly; anything else is refused with a message.

use crate::Event;
use crate::state::{SharedCore, uerr};
use aemu_proxy::FlowId;
use aemu_sdk::UserError;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// "Show Logcat around this": this far each side of a flow.
pub const AROUND: Duration = Duration::from_secs(10);
/// "Show traffic before this crash": this far before it ...
pub const BEFORE_CRASH: Duration = Duration::from_secs(60);
/// ... and this far after it.
pub const AFTER_CRASH: Duration = Duration::from_secs(2);

/// The most items [`merge_timeline`] returns.
pub const MAX_TIMELINE: usize = 5_000;

/// Longest answer of `date +%s:%z` read from the device, in bytes.
const OUT_CAP: usize = 64;
/// Longest line accepted by [`parse_device_clock`], in bytes.
const MAX_CLOCK_LINE: usize = 32;
const TIMEOUT: Duration = Duration::from_secs(10);
const TRY_AGAIN: &str = "Try again when the device has started.";

/// How the device's clock differs from this computer's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceClock {
    /// The device's UTC offset, in seconds (positive east).
    pub offset_secs: i32,
    /// The device's Unix time minus this computer's, in seconds.
    pub skew_secs: i64,
}

/// Reads `date +%s:%z` (for example `1765880000:+0100`). `host_now_unix` is
/// this computer's Unix time when the answer arrived. `None` for anything
/// else: no sign, a wrong length, non-digits, an hour over 14 or a minute
/// over 59.
pub fn parse_device_clock(out: &str, host_now_unix: i64) -> Option<DeviceClock> {
    let line = out.trim_end_matches(['\n', '\r']);
    if line.len() > MAX_CLOCK_LINE {
        return None;
    }
    let (secs, zone) = line.split_once(':')?;
    if secs.is_empty() || secs.len() > 12 || !secs.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let device_unix: i64 = secs.parse().ok()?;
    let zb = zone.as_bytes();
    if zb.len() != 5 || !zb[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let sign: i32 = match zb[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let num = |r: std::ops::Range<usize>| -> Option<i32> { zone.get(r)?.parse().ok() };
    let (h, m) = (num(1..3)?, num(3..5)?);
    if h > 14 || m > 59 {
        return None;
    }
    Some(DeviceClock {
        offset_secs: sign * (h * 3600 + m * 60),
        skew_secs: device_unix.checked_sub(host_now_unix)?,
    })
}

fn device_offset(clock: DeviceClock) -> Option<UtcOffset> {
    UtcOffset::from_whole_seconds(clock.offset_secs).ok()
}

fn stamp(t: OffsetDateTime) -> String {
    format!(
        "{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// The Logcat time (`MM-DD HH:MM:SS.mmm`, device-local) of the instant `t`
/// on this computer.
pub fn log_time_of(t: OffsetDateTime, clock: DeviceClock) -> String {
    let device = t.saturating_add(time::Duration::seconds(clock.skew_secs));
    match device_offset(clock) {
        Some(o) => stamp(device.to_offset(o)),
        None => stamp(device),
    }
}

/// Days of each month, February with 29 (as in `parse_log_time_ms`).
const DAYS: [u64; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// The instant on this computer (in its local time) of a Logcat time in the
/// milliseconds of [`crate::parse_log_time_ms`], in `year` on the device.
/// `None` when that day doesn't exist in `year` (February 29).
pub fn host_time_of(log_ms: u64, year: i32, clock: DeviceClock) -> Option<OffsetDateTime> {
    let day_ms = 86_400_000;
    let mut days = log_ms / day_ms;
    let in_day = log_ms % day_ms;
    let mut month = 0usize;
    while month < 12 && days >= DAYS[month] {
        days -= DAYS[month];
        month += 1;
    }
    if month >= 12 {
        return None;
    }
    let date = Date::from_calendar_date(
        year,
        Month::try_from(u8::try_from(month + 1).ok()?).ok()?,
        u8::try_from(days + 1).ok()?,
    )
    .ok()?;
    let at = Time::from_hms_milli(
        u8::try_from(in_day / 3_600_000).ok()?,
        u8::try_from(in_day / 60_000 % 60).ok()?,
        u8::try_from(in_day / 1000 % 60).ok()?,
        u16::try_from(in_day % 1000).ok()?,
    )
    .ok()?;
    let device_local = PrimitiveDateTime::new(date, at).assume_offset(device_offset(clock)?);
    let host = device_local.checked_sub(time::Duration::seconds(clock.skew_secs))?;
    Some(local(host))
}

/// `t` in this computer's local time as `MM-DD HH:MM:SS.mmm`, the form the
/// traffic filter's `after:` and `before:` take.
pub fn query_time(t: OffsetDateTime) -> String {
    stamp(local(t))
}

pub(crate) fn local(t: OffsetDateTime) -> OffsetDateTime {
    let secs = aemu_platform::local_offset_secs(t.unix_timestamp());
    t.to_offset(UtcOffset::from_whole_seconds(secs).unwrap_or(UtcOffset::UTC))
}

/// `t` in this computer's local time, in the milliseconds of
/// [`crate::parse_log_time_ms`] (so it compares with `after:` and `before:`).
pub(crate) fn local_log_ms(t: OffsetDateTime) -> u64 {
    let t = local(t);
    let before: u64 = DAYS
        .iter()
        .take(usize::from(u8::from(t.month())).saturating_sub(1))
        .sum();
    let days = before + u64::from(t.day()) - 1;
    (((days * 24 + u64::from(t.hour())) * 60 + u64::from(t.minute())) * 60 + u64::from(t.second()))
        * 1000
        + u64::from(t.millisecond())
}

/// One entry of the merged timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimelineItem {
    Flow(FlowId),
    /// A log line, by its sequence number.
    Log(u64),
    /// One of our own actions, by its `Marker::id` (D7.5).
    Marker(u64),
}

/// Flows, log lines and markers (by id) in one list ordered by time (Unix
/// milliseconds); items with the same time keep their order, flows before
/// lines before markers. At most `max` (and never more than
/// [`MAX_TIMELINE`]) of the earliest.
pub fn merge_timeline(
    flows: &[(FlowId, i64)],
    logs: &[(u64, i64)],
    markers: &[(u64, i64)],
    max: usize,
) -> Vec<TimelineItem> {
    let mut all: Vec<(i64, TimelineItem)> = flows
        .iter()
        .map(|&(id, t)| (t, TimelineItem::Flow(id)))
        .chain(logs.iter().map(|&(seq, t)| (t, TimelineItem::Log(seq))))
        .chain(markers.iter().map(|&(id, t)| (t, TimelineItem::Marker(id))))
        .collect();
    all.sort_by_key(|&(t, _)| t);
    all.truncate(max.min(MAX_TIMELINE));
    all.into_iter().map(|(_, item)| item).collect()
}

/// The device clocks read so far: device id, the run (`Live::generation`)
/// they were read in, and the clock.
#[derive(Default)]
pub(crate) struct ClockCache {
    clocks: Mutex<HashMap<String, (u64, DeviceClock)>>,
}

impl ClockCache {
    fn get(&self, id: &str, generation: u64) -> Option<DeviceClock> {
        let map = self.clocks.lock().unwrap_or_else(|e| e.into_inner());
        map.get(id)
            .filter(|(g, _)| *g == generation)
            .map(|(_, c)| *c)
    }

    fn put(&self, id: &str, generation: u64, clock: DeviceClock) {
        self.clocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.to_owned(), (generation, clock));
    }

    fn forget(&self, id: &str) {
        self.clocks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id);
    }
}

/// A device came up (start, attach, snapshot load) or went down: its clock
/// is read again at the next request.
pub(crate) fn on_device_change(core: &SharedCore, id: &str) {
    core.clocks.forget(id);
}

fn clock_error(details: impl Into<String>) -> UserError {
    uerr("Couldn't read the device's clock", TRY_AGAIN, details)
}

/// `Command::DeviceClock`: answers with `Event::DeviceClock`, from the cache
/// when the device's clock was read in this run.
pub(crate) fn handle(core: &SharedCore, id: String) {
    let core = core.clone();
    tokio::spawn(async move {
        let clock = read(&core, &id).await;
        core.emit(Event::DeviceClock { device: id, clock });
    });
}

pub(crate) async fn read(core: &SharedCore, id: &str) -> Result<DeviceClock, UserError> {
    let (adb, serial, generation) = crate::tools::plain_target(core, id).await?;
    if let Some(c) = core.clocks.get(id, generation) {
        return Ok(c);
    }
    let out = adb
        .exec_out_bytes(&serial, &["date", "+%s:%z"], OUT_CAP, TIMEOUT)
        .await
        .map_err(|e| clock_error(e.to_string()))?;
    if out.truncated {
        return Err(clock_error("the device's answer was too long"));
    }
    let text = std::str::from_utf8(&out.bytes)
        .map_err(|_| clock_error("the device's answer wasn't text"))?;
    let clock = parse_device_clock(text, OffsetDateTime::now_utc().unix_timestamp())
        .ok_or_else(|| clock_error("the device's answer wasn't a time"))?;
    // Not kept when the device was restarted meanwhile.
    if core.live().get(id).map(|l| l.generation) == Some(generation) {
        core.clocks.put(id, generation, clock);
    }
    Ok(clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clock(offset_secs: i32, skew_secs: i64) -> DeviceClock {
        DeviceClock {
            offset_secs,
            skew_secs,
        }
    }

    #[test]
    fn device_clock_parses_offset_and_skew() {
        let c = parse_device_clock("1765880005:+0100\n", 1_765_880_000).unwrap();
        assert_eq!(c, clock(3600, 5));
        let c = parse_device_clock("1765879990:-0330", 1_765_880_000).unwrap();
        assert_eq!(c, clock(-(3 * 3600 + 30 * 60), -10));
        assert_eq!(
            parse_device_clock("1765880000:+0000\r\n", 1_765_880_000),
            Some(clock(0, 0))
        );
    }

    #[test]
    fn device_clock_refuses_garbage() {
        let now = 1_765_880_000;
        for bad in [
            "abc",
            "",
            "1765880000",
            "1765880000:0100",
            "1765880000:+01",
            "1765880000:+0160",
            "1765880000:+1500",
            "1765880000:+01a0",
            "-5:+0100",
            ":+0100",
            "1765880000:+0100 extra",
            "1765880000:+0100\n1765880000:+0100",
            "99999999999999999999:+0100",
            "1765880000 :+0100",
        ] {
            assert_eq!(parse_device_clock(bad, now), None, "{bad:?}");
        }
        let long = format!("1765880000:+0100{}", " ".repeat(1 << 20));
        assert_eq!(parse_device_clock(&long, now), None, "1 MiB line");
    }

    #[test]
    fn log_time_of_applies_offset_and_skew() {
        // 2025-12-16 00:00:00 UTC; the device runs 5 s ahead, at UTC+1.
        let t = OffsetDateTime::from_unix_timestamp(1_765_843_200).unwrap();
        assert_eq!(log_time_of(t, clock(3600, 5)), "12-16 01:00:05.000");
        assert_eq!(log_time_of(t, clock(-3600, -5)), "12-15 22:59:55.000");
        let t = t + time::Duration::milliseconds(123);
        assert_eq!(log_time_of(t, clock(0, 0)), "12-16 00:00:00.123");
    }

    #[test]
    fn host_time_of_roundtrips_log_time_of() {
        let t = OffsetDateTime::from_unix_timestamp(1_765_843_200).unwrap()
            + time::Duration::milliseconds(987);
        for c in [clock(3600, 5), clock(-9 * 3600, -42), clock(19_800, 0)] {
            let text = log_time_of(t, c);
            let ms = crate::parse_log_time_ms(&text).unwrap();
            let back = host_time_of(ms, 2025, c).unwrap();
            assert_eq!(back, t, "{text}");
        }
        // A day that doesn't exist that year.
        let ms = crate::parse_log_time_ms("02-29 12:00:00.000").unwrap();
        assert_eq!(host_time_of(ms, 2025, clock(0, 0)), None);
        assert!(host_time_of(ms, 2024, clock(0, 0)).is_some());
        // Out of range.
        assert_eq!(host_time_of(400 * 86_400_000, 2025, clock(0, 0)), None);
    }

    #[test]
    fn query_time_is_local_and_matches_local_log_ms() {
        let t = OffsetDateTime::from_unix_timestamp(1_765_843_200).unwrap()
            + time::Duration::milliseconds(7);
        let text = query_time(t);
        assert_eq!(crate::parse_log_time_ms(&text), Some(local_log_ms(t)));
    }

    #[test]
    fn merge_is_time_ordered_and_capped() {
        let flows = [(FlowId(1), 300), (FlowId(2), 100), (FlowId(3), 200)];
        let logs = [(10, 150), (11, 100), (12, 400)];
        let all = merge_timeline(&flows, &logs, &[], 100);
        assert_eq!(
            all,
            vec![
                TimelineItem::Flow(FlowId(2)),
                TimelineItem::Log(11),
                TimelineItem::Log(10),
                TimelineItem::Flow(FlowId(3)),
                TimelineItem::Flow(FlowId(1)),
                TimelineItem::Log(12),
            ]
        );
        assert_eq!(merge_timeline(&flows, &logs, &[], 2), all[..2].to_vec());
        assert!(merge_timeline(&[], &[], &[], 5).is_empty());
        let many: Vec<(u64, i64)> = (0..6_000).map(|i| (i, i as i64)).collect();
        assert_eq!(
            merge_timeline(&[], &many, &[], usize::MAX).len(),
            MAX_TIMELINE
        );
        assert_eq!(
            merge_timeline(&[], &[], &many, usize::MAX).len(),
            MAX_TIMELINE
        );
    }

    #[test]
    fn merge_timeline_orders_markers_with_flows_and_lines() {
        let flows = [(FlowId(1), 300), (FlowId(2), 100)];
        let logs = [(10, 200), (11, 100)];
        let markers = [(7, 50), (8, 100), (9, 400)];
        assert_eq!(
            merge_timeline(&flows, &logs, &markers, 100),
            vec![
                TimelineItem::Marker(7),
                // Same time: flows, then lines, then markers.
                TimelineItem::Flow(FlowId(2)),
                TimelineItem::Log(11),
                TimelineItem::Marker(8),
                TimelineItem::Log(10),
                TimelineItem::Flow(FlowId(1)),
                TimelineItem::Marker(9),
            ]
        );
        assert_eq!(
            merge_timeline(&flows, &logs, &markers, 1),
            vec![TimelineItem::Marker(7)]
        );
    }

    #[test]
    fn the_windows_are_the_decided_ones() {
        assert_eq!(AROUND, Duration::from_secs(10));
        assert_eq!(BEFORE_CRASH, Duration::from_secs(60));
        assert_eq!(AFTER_CRASH, Duration::from_secs(2));
    }
}
