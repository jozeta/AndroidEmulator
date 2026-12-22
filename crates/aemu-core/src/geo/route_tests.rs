//! Tests of the GPX and KML reader (`route.rs`).

use super::*;

fn gpx(body: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\"?><gpx version=\"1.1\">{body}</gpx>").into_bytes()
}

fn kml(body: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\"?><kml xmlns=\"http://www.opengis.net/kml/2.2\" \
         xmlns:gx=\"http://www.google.com/kml/ext/2.2\"><Document>{body}</Document></kml>"
    )
    .into_bytes()
}

fn latlon(t: &Track) -> Vec<(f64, f64)> {
    t.points.iter().map(|p| (p.lat, p.lon)).collect()
}

#[test]
fn doctype_and_entities_refused() {
    let gpx = br#"<?xml version="1.0"?><!DOCTYPE gpx [<!ENTITY a "x">]><gpx><wpt lat="1" lon="2"/></gpx>"#;
    assert!(matches!(
        parse_route(gpx, RouteKind::Gpx),
        Err(RouteError::Doctype)
    ));
    // A bare entity declaration, and a DOCTYPE with no internal subset.
    let ent = br#"<gpx><!ENTITY b "y"><wpt lat="1" lon="2"/></gpx>"#;
    assert_eq!(
        parse_route(ent, RouteKind::Gpx).unwrap_err(),
        RouteError::Doctype
    );
    let plain = br#"<!DOCTYPE kml><kml><Placemark><Point><coordinates>1,2</coordinates></Point></Placemark></kml>"#;
    assert_eq!(
        parse_route(plain, RouteKind::Kml).unwrap_err(),
        RouteError::Doctype
    );
    // An undeclared entity reference is never expanded: in a number it is
    // malformed.
    let reference =
        br#"<kml><Placemark><Point><coordinates>&a;1,2</coordinates></Point></Placemark></kml>"#;
    assert!(matches!(
        parse_route(reference, RouteKind::Kml),
        Err(RouteError::Malformed { .. })
    ));
}

#[test]
fn non_finite_coordinate_refuses_file_naming_line() {
    let kml = b"<kml>\n<Placemark><LineString><coordinates>\n18.0,59.0\nNaN,59.1\n</coordinates></LineString></Placemark></kml>";
    assert_eq!(
        parse_route(kml, RouteKind::Kml).unwrap_err(),
        RouteError::NotFinite { line: 4 }
    );
    let gpx = b"<gpx>\n<trk><trkseg>\n<trkpt lat=\"1\" lon=\"2\"/>\n<trkpt lat=\"inf\" lon=\"2\"/>\n</trkseg></trk></gpx>";
    assert_eq!(
        parse_route(gpx, RouteKind::Gpx).unwrap_err(),
        RouteError::NotFinite { line: 4 }
    );
    let ele = b"<gpx><wpt lat=\"1\" lon=\"2\">\n<ele>NaN</ele></wpt></gpx>";
    assert_eq!(
        parse_route(ele, RouteKind::Gpx).unwrap_err(),
        RouteError::NotFinite { line: 2 }
    );
    assert!(RouteError::NotFinite { line: 4 }.text().contains("Line 4"));
}

#[test]
fn out_of_range_latitude_refused() {
    let gpx_doc = b"<gpx>\n<wpt lat=\"1\" lon=\"2\"/>\n\n<wpt lat=\"90.5\" lon=\"2\"/></gpx>";
    assert_eq!(
        parse_route(gpx_doc, RouteKind::Gpx).unwrap_err(),
        RouteError::OutOfRange { line: 4 }
    );
    let lon =
        b"<kml><Placemark><Point><coordinates>180.1,1</coordinates></Point></Placemark></kml>";
    assert_eq!(
        parse_route(lon, RouteKind::Kml).unwrap_err(),
        RouteError::OutOfRange { line: 1 }
    );
    // The edges are in range.
    let t = parse_route(&gpx_edges(), RouteKind::Gpx).unwrap();
    assert_eq!(latlon(&t[0]), vec![(-90.0, -180.0), (90.0, 180.0)]);
}

fn gpx_edges() -> Vec<u8> {
    gpx(r#"<wpt lat="-90" lon="-180"/><wpt lat="90" lon="180"/>"#)
}

#[test]
fn gpx_trkpt_rtept_wpt_in_document_order() {
    let doc = gpx(r#"
        <wpt lat="1" lon="1"><name>first</name></wpt>
        <trk><name>Walk</name>
          <trkseg>
            <trkpt lat="2" lon="2"><ele>12.5</ele><time>2024-01-01T10:00:00Z</time></trkpt>
            <trkpt lat="3" lon="3"><time>2024-01-01T10:00:05.5+01:00</time></trkpt>
          </trkseg>
          <trkseg><trkpt lat="4" lon="4"/></trkseg>
        </trk>
        <rte><rtept lat="5" lon="5"/><rtept lat="6" lon="6"/></rte>
        <wpt lat="7" lon="7"/>
    "#);
    let t = parse_route(&doc, RouteKind::Gpx).unwrap();
    let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["Waypoints", "Walk", "Route 3"]);
    assert_eq!(latlon(&t[0]), vec![(1.0, 1.0), (7.0, 7.0)]);
    assert_eq!(latlon(&t[1]), vec![(2.0, 2.0), (3.0, 3.0), (4.0, 4.0)]);
    assert_eq!(latlon(&t[2]), vec![(5.0, 5.0), (6.0, 6.0)]);
    let p = &t[1].points;
    assert_eq!(p[0].ele, Some(12.5));
    assert_eq!(p[0].time_ms, Some(1_704_103_200_000));
    // 10:00:05.5 at +01:00 is 09:00:05.5 UTC.
    assert_eq!(p[1].time_ms, Some(1_704_103_200_000 - 3_600_000 + 5_500));
    assert_eq!(p[2].time_ms, None);
}

#[test]
fn kml_point_linestring_linearring_and_gx_track_with_when() {
    let doc = kml(r#"
        <Placemark><name>Home</name><Point><coordinates>18.1,59.3,12</coordinates></Point></Placemark>
        <Placemark><name>Line</name><LineString><coordinates>
            18.0,59.0,0 18.1,59.1
            18.2, 59.2
        </coordinates></LineString></Placemark>
        <Placemark><name>Ring</name><Polygon><outerBoundaryIs><LinearRing>
            <coordinates>1,1 2,1 2,2 1,1</coordinates>
        </LinearRing></outerBoundaryIs></Polygon></Placemark>
        <Folder><Placemark><name>Drive</name><gx:Track>
            <when>2024-01-01T10:00:00Z</when>
            <when>2024-01-01T10:00:10Z</when>
            <gx:coord>18.0 59.0 10</gx:coord>
            <gx:coord>18.01 59.01 11</gx:coord>
        </gx:Track></Placemark></Folder>
        <Placemark><name>Office</name><Point><coordinates>18.2,59.4</coordinates></Point></Placemark>
    "#);
    let t = parse_route(&doc, RouteKind::Kml).unwrap();
    let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["Points", "Line", "Ring", "Drive"]);
    // Point placemarks are collected in document order, in one track
    // listed where the first of them is.
    assert_eq!(latlon(&t[0]), vec![(59.3, 18.1), (59.4, 18.2)]);
    assert_eq!(t[0].points[0].ele, Some(12.0));
    assert_eq!(
        latlon(&t[1]),
        vec![(59.0, 18.0), (59.1, 18.1), (59.2, 18.2)]
    );
    assert_eq!(t[1].points[0].ele, Some(0.0));
    assert_eq!(t[1].points[1].ele, None);
    assert_eq!(t[2].points.len(), 4);
    assert_eq!(latlon(&t[3]), vec![(59.0, 18.0), (59.01, 18.01)]);
    assert_eq!(t[3].points[0].time_ms, Some(1_704_103_200_000));
    assert_eq!(t[3].points[1].time_ms, Some(1_704_103_210_000));
    assert_eq!(t[3].points[1].ele, Some(11.0));
}

#[test]
fn gx_track_with_unequal_when_and_coord_counts_is_malformed() {
    let doc = kml("<Placemark><gx:Track><when>2024-01-01T10:00:00Z</when>\
         <gx:coord>1 2</gx:coord><gx:coord>1 3</gx:coord></gx:Track></Placemark>");
    assert!(matches!(
        parse_route(&doc, RouteKind::Kml),
        Err(RouteError::Malformed { .. })
    ));
}

#[test]
fn bad_time_or_number_is_malformed_naming_the_line() {
    let doc = b"<gpx><wpt lat=\"1\" lon=\"2\">\n\n<time>yesterday</time></wpt></gpx>";
    assert_eq!(
        parse_route(doc, RouteKind::Gpx).unwrap_err(),
        RouteError::Malformed { line: 3 }
    );
    let doc = b"<gpx>\n<wpt lat=\"one\" lon=\"2\"/></gpx>";
    assert_eq!(
        parse_route(doc, RouteKind::Gpx).unwrap_err(),
        RouteError::Malformed { line: 2 }
    );
    // A point inside a point.
    let doc = b"<gpx><wpt lat=\"1\" lon=\"2\"><wpt lat=\"1\" lon=\"2\"/></wpt></gpx>";
    assert!(matches!(
        parse_route(doc, RouteKind::Gpx),
        Err(RouteError::Malformed { .. })
    ));
    let doc = b"<gpx><wpt lon=\"2\"/></gpx>";
    assert!(matches!(
        parse_route(doc, RouteKind::Gpx),
        Err(RouteError::Malformed { .. })
    ));
    // The wrong kind of file.
    assert!(matches!(
        parse_route(&gpx_edges(), RouteKind::Kml),
        Err(RouteError::Malformed { .. })
    ));
    // Truncated: the root never closes.
    assert!(matches!(
        parse_route(b"<gpx><wpt lat=\"1\" lon=\"2\"/>", RouteKind::Gpx),
        Err(RouteError::Malformed { .. })
    ));
}

#[test]
fn several_tracks_listed_by_name() {
    let doc = gpx(
        "<trk><name>Morning</name><trkseg><trkpt lat=\"1\" lon=\"1\"/></trkseg></trk>\
         <trk><name>Evening &amp; night\u{7}</name><trkseg><trkpt lat=\"2\" lon=\"2\"/></trkseg></trk>\
         <trk><trkseg><trkpt lat=\"3\" lon=\"3\"/></trkseg></trk>\
         <trk><name>Empty</name></trk>",
    );
    let t = parse_route(&doc, RouteKind::Gpx).unwrap();
    let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
    // Control characters are dropped, and a track without points isn't
    // listed.
    assert_eq!(names, ["Morning", "Evening & night", "Track 3"]);
    let long = gpx(&format!(
        "<trk><name>{}</name><trkseg><trkpt lat=\"1\" lon=\"1\"/></trkseg></trk>",
        "n".repeat(5_000)
    ));
    let t = parse_route(&long, RouteKind::Gpx).unwrap();
    assert_eq!(t[0].name.chars().count(), MAX_TRACK_NAME);
}

#[test]
fn over_20000_points_refused() {
    let at_cap = gpx(&"<wpt lat=\"1\" lon=\"1\"/>".repeat(MAX_ROUTE_POINTS));
    assert_eq!(
        parse_route(&at_cap, RouteKind::Gpx).unwrap()[0]
            .points
            .len(),
        MAX_ROUTE_POINTS
    );
    let over = gpx(&"<wpt lat=\"1\" lon=\"1\"/>".repeat(MAX_ROUTE_POINTS + 1));
    assert_eq!(
        parse_route(&over, RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(TOO_MANY_POINTS)
    );
    let coords = "1,1 ".repeat(MAX_ROUTE_POINTS + 1);
    let over = kml(&format!(
        "<Placemark><LineString><coordinates>{coords}</coordinates></LineString></Placemark>"
    ));
    assert_eq!(
        parse_route(&over, RouteKind::Kml).unwrap_err(),
        RouteError::TooLarge(TOO_MANY_POINTS)
    );
}

#[test]
fn over_64_tracks_refused() {
    let one = "<trk><trkseg><trkpt lat=\"1\" lon=\"1\"/></trkseg></trk>";
    let at_cap = gpx(&one.repeat(MAX_TRACKS));
    assert_eq!(
        parse_route(&at_cap, RouteKind::Gpx).unwrap().len(),
        MAX_TRACKS
    );
    let over = gpx(&one.repeat(MAX_TRACKS + 1));
    assert_eq!(
        parse_route(&over, RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(TOO_MANY_TRACKS)
    );
    // Many point placemarks are one track, not one each.
    let pts = "<Placemark><Point><coordinates>1,1</coordinates></Point></Placemark>".repeat(100);
    assert_eq!(parse_route(&kml(&pts), RouteKind::Kml).unwrap().len(), 1);
}

#[test]
fn depth_65_refused() {
    // `depth` elements in all: the root, `depth - 2` wrappers and the
    // point.
    let nest = |depth: usize| {
        gpx(&format!(
            "{}<wpt lat=\"1\" lon=\"1\"/>{}",
            "<x>".repeat(depth - 2),
            "</x>".repeat(depth - 2)
        ))
    };
    assert!(parse_route(&nest(MAX_XML_DEPTH), RouteKind::Gpx).is_ok());
    assert_eq!(
        parse_route(&nest(MAX_XML_DEPTH + 1), RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(TOO_DEEP)
    );
    // Start tags only, far past the cap: refused at the cap.
    let deep = gpx(&"<x>".repeat(100_000));
    assert_eq!(
        parse_route(&deep, RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(TOO_DEEP)
    );
}

#[test]
fn attribute_over_1_kib_refused() {
    let ok = gpx(&format!(
        "<wpt lat=\"1\" lon=\"1\" x=\"{}\"/>",
        "a".repeat(MAX_ATTR_BYTES)
    ));
    assert!(parse_route(&ok, RouteKind::Gpx).is_ok());
    let over = gpx(&format!(
        "<other y=\"{}\"/><wpt lat=\"1\" lon=\"1\"/>",
        "a".repeat(MAX_ATTR_BYTES + 1)
    ));
    assert_eq!(
        parse_route(&over, RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(ATTR_TOO_LONG)
    );
}

#[test]
fn coordinates_text_over_4_mib_refused() {
    let pad = " ".repeat(MAX_COORD_TEXT - 2);
    let over = kml(&format!(
        "<Placemark><LineString><coordinates>1,1{pad}</coordinates></LineString></Placemark>"
    ));
    assert_eq!(
        parse_route(&over, RouteKind::Kml).unwrap_err(),
        RouteError::TooLarge(COORDS_TOO_LONG)
    );
    let pad = " ".repeat(MAX_COORD_TEXT - 3);
    let at_cap = kml(&format!(
        "<Placemark><LineString><coordinates>1,1{pad}</coordinates></LineString></Placemark>"
    ));
    assert!(parse_route(&at_cap, RouteKind::Kml).is_ok());
}

#[test]
fn file_over_8_mib_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.gpx");
    let mut doc = gpx("<wpt lat=\"1\" lon=\"1\"/>");
    doc.resize(MAX_ROUTE_BYTES as usize + 1, b' ');
    std::fs::write(&path, &doc).unwrap();
    assert_eq!(
        open_route(&path).unwrap_err(),
        RouteError::TooLarge(FILE_TOO_LARGE)
    );
    assert_eq!(
        parse_route(&doc, RouteKind::Gpx).unwrap_err(),
        RouteError::TooLarge(FILE_TOO_LARGE)
    );
    // At the cap it opens (whitespace after the root is fine).
    doc.truncate(MAX_ROUTE_BYTES as usize);
    std::fs::write(&path, &doc).unwrap();
    assert_eq!(open_route(&path).unwrap()[0].points.len(), 1);
}

#[test]
fn open_route_picks_the_kind_by_extension() {
    let dir = tempfile::tempdir().unwrap();
    let k = dir.path().join("a.KML");
    std::fs::write(
        &k,
        kml("<Placemark><Point><coordinates>1,2</coordinates></Point></Placemark>"),
    )
    .unwrap();
    assert_eq!(latlon(&open_route(&k).unwrap()[0]), vec![(2.0, 1.0)]);
    let g = dir.path().join("a.gpx");
    std::fs::write(&g, gpx("<wpt lat=\"1\" lon=\"2\"/>")).unwrap();
    assert_eq!(latlon(&open_route(&g).unwrap()[0]), vec![(1.0, 2.0)]);
    assert_eq!(
        open_route(&dir.path().join("missing.gpx")).unwrap_err(),
        RouteError::Unreadable
    );
    // A folder is not a route file.
    assert_eq!(open_route(dir.path()).unwrap_err(), RouteError::Unreadable);
}

#[cfg(unix)]
#[test]
fn open_route_refuses_a_link_to_a_valid_route() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.gpx");
    std::fs::write(&real, gpx("<wpt lat=\"1\" lon=\"2\"/>")).unwrap();
    assert!(open_route(&real).is_ok());
    let link = dir.path().join("link.gpx");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(open_route(&link).unwrap_err(), RouteError::Unreadable);
}

#[cfg(unix)]
#[test]
fn open_route_refuses_a_fifo_without_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe.gpx");
    let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(open_route(&fifo));
    });
    // With no writer, a blocking open of a FIFO never returns.
    let got = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("open_route hung on a FIFO");
    assert_eq!(got.unwrap_err(), RouteError::Unreadable);
}

#[test]
fn kmz_refused_with_unzip_hint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trip.kmz");
    std::fs::write(&path, b"PK\x03\x04rest").unwrap();
    let e = open_route(&path).unwrap_err();
    assert_eq!(e, RouteError::Kmz);
    assert!(e.text().contains("Unzip the .kmz and open the .kml inside"));
    // A zip named .kml is still a KMZ.
    let renamed = dir.path().join("trip.kml");
    std::fs::write(&renamed, b"PK\x03\x04rest").unwrap();
    assert_eq!(open_route(&renamed).unwrap_err(), RouteError::Kmz);
}

#[test]
fn debug_shows_counts_only() {
    let t = Track {
        name: "Secret place".into(),
        points: vec![RoutePoint {
            lat: 59.123_456,
            lon: 18.654_321,
            ele: Some(42.5),
            time_ms: Some(1_704_103_200_000),
        }],
    };
    for s in [
        format!("{t:?}"),
        format!("{t:#?}"),
        format!("{:?}", t.points[0]),
    ] {
        for leak in ["59.12", "18.65", "42.5", "1704103200000", "Secret"] {
            assert!(!s.contains(leak), "{s}");
        }
    }
    assert!(format!("{t:?}").contains("points: 1"), "{t:?}");
}

#[test]
fn every_error_has_a_sentence() {
    for e in [
        RouteError::Doctype,
        RouteError::NotFinite { line: 2 },
        RouteError::OutOfRange { line: 3 },
        RouteError::TooLarge(TOO_MANY_POINTS),
        RouteError::Kmz,
        RouteError::Malformed { line: 9 },
        RouteError::Unreadable,
    ] {
        let t = e.text();
        assert!(t.ends_with('.'), "{t}");
    }
    assert!(RouteError::Malformed { line: 9 }.text().contains("line 9"));
    assert!(
        RouteError::TooLarge(TOO_MANY_POINTS)
            .text()
            .contains("20 000")
    );
}

/// A small seeded generator, so the random inputs are the same each run.
fn rng(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn sample_docs() -> Vec<(Vec<u8>, RouteKind)> {
    vec![
        (
            gpx(
                r#"<trk><name>a</name><trkseg><trkpt lat="1.5" lon="2.5"><ele>3</ele><time>2024-01-01T10:00:00Z</time></trkpt><trkpt lat="1.6" lon="2.6"/></trkseg></trk><rte><rtept lat="1" lon="1"/></rte><wpt lat="3" lon="4"/>"#,
            ),
            RouteKind::Gpx,
        ),
        (
            kml(
                r#"<Placemark><name>x</name><LineString><coordinates>1,2,3 4,5</coordinates></LineString></Placemark><Placemark><gx:Track><when>2024-01-01T10:00:00Z</when><gx:coord>1 2 3</gx:coord></gx:Track></Placemark><Placemark><Point><coordinates>1,1</coordinates></Point></Placemark>"#,
            ),
            RouteKind::Kml,
        ),
    ]
}

#[test]
fn random_and_truncated_xml_never_panics() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let alphabet: &[u8] = b"<>/=\"' \n,.-0123456789abcdegklnprtwxyzEGKLMNPT:![]&;?";
    for _ in 0..20_000 {
        let len = (rng(&mut seed) % 200) as usize;
        let doc: Vec<u8> = (0..len)
            .map(|_| alphabet[(rng(&mut seed) as usize) % alphabet.len()])
            .collect();
        let _ = parse_route(&doc, RouteKind::Gpx);
        let _ = parse_route(&doc, RouteKind::Kml);
    }
    for (doc, kind) in sample_docs() {
        assert!(parse_route(&doc, kind).is_ok());
        for cut in 0..doc.len() {
            let _ = parse_route(&doc[..cut], kind);
        }
    }
}

#[test]
fn route_mutations_never_panic() {
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    for (doc, kind) in sample_docs() {
        for _ in 0..5_000 {
            let mut m = doc.clone();
            for _ in 0..(1 + rng(&mut seed) % 4) {
                let at = (rng(&mut seed) as usize) % m.len().max(1);
                match rng(&mut seed) % 4 {
                    0 => {
                        if let Some(b) = m.get_mut(at) {
                            *b = rng(&mut seed) as u8;
                        }
                    }
                    1 => {
                        if at < m.len() {
                            m.remove(at);
                        }
                    }
                    2 => m.insert(at.min(m.len()), rng(&mut seed) as u8),
                    _ => {
                        let end = (at + (rng(&mut seed) % 16) as usize).min(m.len());
                        let piece: Vec<u8> = m[at.min(end)..end].to_vec();
                        let to = (rng(&mut seed) as usize) % (m.len() + 1);
                        for (k, b) in piece.into_iter().enumerate() {
                            m.insert(to + k, b);
                        }
                    }
                }
            }
            let _ = parse_route(&m, kind);
        }
    }
}
