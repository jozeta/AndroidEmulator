//! Tests of route playback's schedule (`play.rs`).

use super::*;

fn pt(lat: f64, lon: f64, time_ms: Option<i64>) -> RoutePoint {
    RoutePoint {
        lat,
        lon,
        ele: None,
        time_ms,
    }
}

fn plan(points: Vec<RoutePoint>, multiplier: u8, repeat: Repeat) -> PlayPlan {
    PlayPlan {
        points,
        multiplier,
        kmh: DEFAULT_KMH,
        repeat,
    }
}

/// Points recorded `gaps_ms` apart (the first at 0).
fn timed(gaps_ms: &[i64]) -> Vec<RoutePoint> {
    let mut t = 1_704_103_200_000;
    let mut out = vec![pt(0.0, 0.0, Some(t))];
    for (i, g) in gaps_ms.iter().enumerate() {
        t += g;
        out.push(pt(0.0, 0.0001 * (i + 1) as f64, Some(t)));
    }
    out
}

fn times(items: &[(Duration, GpsFix, usize)]) -> Vec<Duration> {
    items.iter().map(|(t, _, _)| *t).collect()
}

fn indexes(items: &[(Duration, GpsFix, usize)]) -> Vec<usize> {
    items.iter().map(|(_, _, i)| *i).collect()
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn timed_points_replay_at_recorded_intervals_clamped() {
    // 0 s, 0.1 s and 100.1 s: gaps of 0.1 s (clamped up to 0.2 s) and
    // 100 s (clamped down to 60 s).
    let points = timed(&[100, 100_000]);
    let one: Vec<_> = fixes(&plan(points.clone(), 1, Repeat::Off)).collect();
    assert_eq!(times(&one), [ms(0), ms(200), ms(60_200)]);
    assert_eq!(indexes(&one), [0, 1, 2]);
    // 10× is faster: every interval is divided by ten.
    let ten: Vec<_> = fixes(&plan(points, 10, Repeat::Off)).collect();
    assert_eq!(times(&ten), [ms(0), ms(20), ms(6_020)]);
    // Each fix is the point itself.
    assert_eq!(ten[2].1.lat, 0.0);
    assert_eq!(ten[2].1.lon, 0.0002);
}

#[test]
fn sends_at_most_one_fix_a_second() {
    // Five points scheduled 0.2 s apart: one setGps in that second (the
    // first, as the start), then the newest of the rest a second later;
    // the ones in between are never sent.
    let points = timed(&[200, 200, 200, 200]);
    let fx: Vec<_> = fixes(&plan(points.clone(), 1, Repeat::Off)).collect();
    assert_eq!(times(&fx), [ms(0), ms(200), ms(400), ms(600), ms(800)]);
    let sent: Vec<_> = sends(&plan(points, 1, Repeat::Off)).collect();
    assert_eq!(times(&sent), [ms(0), ms(1_000)]);
    assert_eq!(indexes(&sent), [0, 4]);
    assert_eq!(sent[1].1.lon, 0.0004);
    // A long timed route at 10×: never two sends less than a second apart.
    let gaps = vec![300; 200];
    let sent: Vec<_> = sends(&plan(timed(&gaps), 10, Repeat::Off)).collect();
    assert!(
        sent.windows(2)
            .all(|w| w[1].0 >= w[0].0 + Duration::from_secs(1))
    );
    // The last point is always sent.
    assert_eq!(sent.last().map(|s| s.2), Some(200));
}

#[test]
fn untimed_points_interpolate_at_kmh_and_emit_at_most_1_hz() {
    assert_eq!(DEFAULT_KMH, 50.0);
    // About 1 km east along the equator at 50 km/h: about 72 s.
    let points = vec![pt(0.0, 0.0, None), pt(0.0, 0.008_993_2, None)];
    let length = great_circle_m(&points[0], &points[1]);
    assert!((length - 1_000.0).abs() < 1.0, "{length}");
    let sent: Vec<_> = sends(&plan(points.clone(), 1, Repeat::Off)).collect();
    assert!(
        sent.windows(2)
            .all(|w| w[1].0 >= w[0].0 + Duration::from_secs(1))
    );
    let end = sent.last().expect("sent");
    let secs = 1_000.0 / (50.0 / 3.6);
    assert!((end.0.as_secs_f64() - secs).abs() < 1.1, "{:?}", end.0);
    // It ends on the last point, with its index.
    assert_eq!((end.1.lat, end.1.lon, end.2), (0.0, 0.008_993_2, 1));
    // In between, positions move east at 50 km/h, heading east.
    let mid = &sent[36];
    assert_eq!(mid.0, Duration::from_secs(36));
    let travelled = 36.0 * 50.0 / 3.6;
    let at = great_circle_m(&points[0], &pt(mid.1.lat, mid.1.lon, None));
    assert!((at - travelled).abs() < 0.5, "{at} vs {travelled}");
    assert!((mid.1.speed_mps - 50.0 / 3.6).abs() < 1e-9);
    assert!((mid.1.bearing_deg - 90.0).abs() < 1e-6);
    assert_eq!(mid.2, 0);
    // The multiplier speeds it up: 10× is ten times the distance a second.
    let fast: Vec<_> = sends(&plan(points, 10, Repeat::Off)).collect();
    // 0 to 7 s, and the end (7.2 s) held to 8 s.
    assert_eq!(fast.len(), 9, "{}", fast.len());
    assert_eq!(fast.last().map(|s| s.0), Some(Duration::from_secs(8)));
}

#[test]
fn bearing_and_speed_from_consecutive_points() {
    let o = pt(0.0, 0.0, None);
    assert!((great_circle_m(&o, &pt(1.0, 0.0, None)) - 111_195.0).abs() < 1.0);
    assert!(bearing_deg(&o, &pt(1.0, 0.0, None)).abs() < 1e-9);
    assert!((bearing_deg(&o, &pt(0.0, 1.0, None)) - 90.0).abs() < 1e-9);
    assert!((bearing_deg(&o, &pt(-1.0, 0.0, None)) - 180.0).abs() < 1e-9);
    assert!((bearing_deg(&o, &pt(0.0, -1.0, None)) - 270.0).abs() < 1e-9);
    // Across the antimeridian: west to east is a short hop east.
    let w = pt(0.0, 179.9, None);
    let e = pt(0.0, -179.9, None);
    assert!((bearing_deg(&w, &e) - 90.0).abs() < 1e-6);
    assert!(great_circle_m(&w, &e) < 30_000.0);
    // Timed: 10 s apart and about 111 m north, then 20 s and 111 m east.
    let t0 = 1_704_103_200_000;
    let points = vec![
        pt(0.0, 0.0, Some(t0)),
        pt(0.001, 0.0, Some(t0 + 10_000)),
        pt(0.001, 0.001, Some(t0 + 30_000)),
    ];
    let fx: Vec<_> = fixes(&plan(points.clone(), 1, Repeat::Off)).collect();
    // The first fix stands still, heading for the next point.
    assert_eq!(fx[0].1.speed_mps, 0.0);
    assert!(fx[0].1.bearing_deg.abs() < 1e-6);
    assert!(
        (fx[1].1.speed_mps - 11.1195).abs() < 0.01,
        "{}",
        fx[1].1.speed_mps
    );
    assert!(fx[1].1.bearing_deg.abs() < 1e-6);
    assert!(
        (fx[2].1.speed_mps - 5.5597).abs() < 0.01,
        "{}",
        fx[2].1.speed_mps
    );
    assert!((fx[2].1.bearing_deg - 90.0).abs() < 0.01);
    // At 2× the same distance takes half the time: twice the speed.
    let fx: Vec<_> = fixes(&plan(points, 2, Repeat::Off)).collect();
    assert!((fx[1].1.speed_mps - 22.239).abs() < 0.01);
    // Every fix passes the emulator crate's own checks.
    assert!(fx.iter().all(|(_, f, _)| f.check().is_ok()));
}

#[test]
fn elevation_is_kept_and_clamped_to_the_altitude_range() {
    let mut points = timed(&[1_000, 1_000]);
    points[0].ele = Some(12.5);
    points[1].ele = Some(20_000.0);
    let fx: Vec<_> = fixes(&plan(points, 1, Repeat::Off)).collect();
    assert_eq!(fx[0].1.alt_m, 12.5);
    assert_eq!(fx[1].1.alt_m, 9_000.0);
    assert_eq!(fx[2].1.alt_m, 0.0);
}

#[test]
fn repeat_loop_and_back_and_forth() {
    let points = timed(&[1_000, 1_000]);
    let off: Vec<_> = fixes(&plan(points.clone(), 1, Repeat::Off)).collect();
    assert_eq!(indexes(&off), [0, 1, 2]);
    // Loop starts over from the first point, 0.2 s after the last.
    let looped: Vec<_> = fixes(&plan(points.clone(), 1, Repeat::Loop))
        .take(7)
        .collect();
    assert_eq!(indexes(&looped), [0, 1, 2, 0, 1, 2, 0]);
    assert_eq!(
        times(&looped),
        [
            ms(0),
            ms(1_000),
            ms(2_000),
            ms(2_200),
            ms(3_200),
            ms(4_200),
            ms(4_400)
        ]
    );
    // The jump back stands still.
    assert_eq!(looped[3].1.speed_mps, 0.0);
    // Back and forth turns at each end, with the recorded intervals.
    let bf: Vec<_> = fixes(&plan(points, 1, Repeat::BackAndForth))
        .take(7)
        .collect();
    assert_eq!(indexes(&bf), [0, 1, 2, 1, 0, 1, 2]);
    assert_eq!(times(&bf)[6], ms(6_000));
    // Coming back heads west.
    assert!((bf[3].1.bearing_deg - 270.0).abs() < 1e-6);
    // One point, or points all in one place, play once even with Repeat.
    let one = vec![pt(1.0, 1.0, None)];
    assert_eq!(fixes(&plan(one.clone(), 1, Repeat::Loop)).count(), 1);
    let same = vec![pt(1.0, 1.0, None), pt(1.0, 1.0, None)];
    assert!(fixes(&plan(same, 1, Repeat::BackAndForth)).count() <= 2);
    let one_timed = vec![pt(1.0, 1.0, Some(0))];
    assert_eq!(fixes(&plan(one_timed, 1, Repeat::Loop)).count(), 1);
    // An untimed loop closes the path and keeps going at 1 Hz.
    let square = vec![
        pt(0.0, 0.0, None),
        pt(0.0, 0.001, None),
        pt(0.001, 0.001, None),
    ];
    let lap: Vec<_> = sends(&plan(square.clone(), 1, Repeat::Loop))
        .take(200)
        .collect();
    assert_eq!(lap.len(), 200);
    assert!(
        lap.windows(2)
            .all(|w| w[1].0 >= w[0].0 + Duration::from_secs(1))
    );
    let idx = indexes(&lap);
    // Around the loop: 0, 1, 2 (the closing leg) and back to 0.
    let first_two = idx.iter().position(|&i| i == 2).expect("reaches 2");
    assert!(idx[first_two..].contains(&0), "{idx:?}");
    let bf: Vec<_> = sends(&plan(square, 1, Repeat::BackAndForth))
        .take(200)
        .collect();
    let idx = indexes(&bf);
    let at_two = idx.iter().position(|&i| i == 2);
    // Back and forth never takes the closing leg: after the far end it
    // comes back through 1.
    assert!(at_two.is_none() || idx.contains(&1));
}

#[test]
fn check_plan_refuses_bad_values() {
    let good = plan(timed(&[1_000]), 1, Repeat::Off);
    assert_eq!(check_play_plan(&good), Ok(()));
    for m in [1, 2, 5, 10] {
        assert!(check_play_plan(&plan(timed(&[1_000]), m, Repeat::Off)).is_ok());
    }
    for m in [0, 3, 4, 11, 255] {
        assert!(check_play_plan(&plan(timed(&[1_000]), m, Repeat::Off)).is_err());
    }
    for kmh in [0.5, 500.5, f64::NAN, f64::INFINITY] {
        let mut p = good.clone();
        p.kmh = kmh;
        assert!(check_play_plan(&p).is_err(), "{kmh}");
    }
    let mut p = good.clone();
    p.points.clear();
    assert!(check_play_plan(&p).is_err());
    let mut p = good.clone();
    p.points = vec![pt(0.0, 0.0, None); MAX_ROUTE_POINTS + 1];
    assert!(check_play_plan(&p).is_err());
    let mut p = good.clone();
    p.points[0].lat = 91.0;
    assert!(check_play_plan(&p).is_err());
    let mut p = good;
    p.points[0].ele = Some(f64::NAN);
    assert!(check_play_plan(&p).is_err());
}

#[test]
fn plan_debug_shows_counts_only() {
    let mut p = plan(timed(&[1_000]), 2, Repeat::Loop);
    p.points[0].lat = 59.123_456;
    let s = format!("{p:?}");
    assert!(!s.contains("59.12"), "{s}");
    assert!(s.contains("points: 2"), "{s}");
    let cmd = crate::sim::SimCommand::PlayRoute(p);
    let s = format!("{cmd:?}");
    assert!(!s.contains("59.12"), "{s}");
}

#[tokio::test]
async fn hooks_end_the_playback_task() {
    let routes = Playbacks::default();
    let mut tasks = vec![];
    for id in ["a", "b", "c"] {
        let task = tokio::spawn(std::future::pending::<()>());
        routes.insert_for_test(id, task.abort_handle());
        tasks.push(task);
    }
    // A window close, a device stop and quit each end what they own.
    routes.end("a");
    assert!(tasks.remove(0).await.unwrap_err().is_cancelled());
    assert!(!routes.is_playing("a"));
    assert!(routes.is_playing("b"));
    routes.end_all();
    for t in tasks {
        assert!(t.await.unwrap_err().is_cancelled());
    }
    assert!(!routes.is_playing("b") && !routes.is_playing("c"));
}
