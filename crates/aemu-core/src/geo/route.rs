//! GPX and KML routes (F1 D1.4): hostile input, read by `quick-xml`'s pull
//! reader with an explicit element stack (no recursion), capped at every
//! step, and refused whole at the first bad value, naming its line (a
//! silently shortened route misleads a geofence test).
//!
//! - GPX 1.0/1.1: `trkpt`, `rtept` and `wpt` (`lat`/`lon` attributes,
//!   optional `ele` and `time`). Each `trk` and `rte` is a track; the
//!   `wpt`s together are one track, "Waypoints".
//! - KML 2.2: `<coordinates>` inside `Point`, `LineString` and
//!   `LinearRing`, and `gx:coord` inside `gx:Track` (with `when`). Each
//!   `Placemark` with a line is a track; Point-only placemarks together are
//!   one track, "Points".
//!
//! Tracks are listed in the order they first appear, and points keep
//! document order. A track without points isn't listed.

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event as Xml};
use std::io::Read;
use std::path::Path;

/// The largest route file read (D1.4).
pub const MAX_ROUTE_BYTES: u64 = 8 << 20;
/// The most points in one file, all tracks together.
pub const MAX_ROUTE_POINTS: usize = 20_000;
/// The most tracks in one file.
pub const MAX_TRACKS: usize = 64;
/// The deepest element nesting, the root being level 1.
pub const MAX_XML_DEPTH: usize = 64;
/// The longest attribute value, in bytes.
pub const MAX_ATTR_BYTES: usize = 1024;
/// The longest text of one `<coordinates>` (or `gx:coord`) element.
pub const MAX_COORD_TEXT: usize = 4 << 20;
/// The longest track name kept, in characters (the rest is cut).
pub const MAX_TRACK_NAME: usize = 200;
/// The longest `ele`, `time` or `when` text; longer is malformed.
const MAX_VALUE_TEXT: usize = 64;

/// The `TooLarge` reasons, each completing "The route is too large: …".
pub const FILE_TOO_LARGE: &str = "the file is over 8 MiB";
pub const TOO_MANY_POINTS: &str = "it has over 20 000 points";
pub const TOO_MANY_TRACKS: &str = "it has over 64 tracks";
pub const TOO_DEEP: &str = "its elements nest over 64 levels deep";
pub const ATTR_TOO_LONG: &str = "an attribute value is over 1 KiB";
pub const COORDS_TOO_LONG: &str = "a coordinates text is over 4 MiB";

/// One point of a route: decimal degrees, metres, and Unix milliseconds.
#[derive(Clone, Copy, PartialEq)]
pub struct RoutePoint {
    pub lat: f64,
    pub lon: f64,
    pub ele: Option<f64>,
    pub time_ms: Option<i64>,
}

// Coordinates are personal data: what a point has, never its values.
impl std::fmt::Debug for RoutePoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutePoint")
            .field("ele", &self.ele.is_some())
            .field("timed", &self.time_ms.is_some())
            .finish()
    }
}

/// A named list of points. The name comes from the file: untrusted text
/// (control characters dropped, at most [`MAX_TRACK_NAME`] characters).
#[derive(Clone, PartialEq)]
pub struct Track {
    pub name: String,
    pub points: Vec<RoutePoint>,
}

impl std::fmt::Debug for Track {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Track")
            .field("name_len", &self.name.chars().count())
            .field("points", &self.points.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Gpx,
    Kml,
}

/// Why a route file was refused. Lines count from 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// A `<!DOCTYPE` or an entity declaration (never expanded).
    Doctype,
    /// A coordinate or elevation that is NaN or infinite.
    NotFinite { line: u64 },
    /// A latitude outside −90..90 or a longitude outside −180..180.
    OutOfRange { line: u64 },
    /// Past a cap; one of the `*_TOO_*` reasons above.
    TooLarge(&'static str),
    /// A zipped KML.
    Kmz,
    /// Not well-formed, not this kind of file, or a value that isn't one.
    Malformed { line: u64 },
    /// The file couldn't be opened or read (or isn't a plain file).
    Unreadable,
}

impl RouteError {
    /// A plain sentence for the UI.
    pub fn text(&self) -> String {
        match self {
            RouteError::Doctype => "The file declares a DOCTYPE or entities, which a route never \
                                    needs, so it wasn't read."
                .into(),
            RouteError::NotFinite { line } => format!(
                "Line {line} has a coordinate that isn't a number (NaN or infinity), so the \
                 whole file was refused."
            ),
            RouteError::OutOfRange { line } => format!(
                "Line {line} has a latitude outside −90 to 90 or a longitude outside −180 to \
                 180, so the whole file was refused."
            ),
            RouteError::TooLarge(why) => format!("The route is too large: {why}."),
            RouteError::Kmz => "Unzip the .kmz and open the .kml inside.".into(),
            RouteError::Malformed { line } => {
                format!("This isn't a valid route file: see line {line}.")
            }
            RouteError::Unreadable => "The file couldn't be read.".into(),
        }
    }
}

/// Reads a route file: at most [`MAX_ROUTE_BYTES`] (read with
/// `take(cap + 1)`), a plain file only (never a link or a FIFO). `.kml` is KML and anything else
/// GPX; a `.kmz`, or any zip, is refused with the way round.
pub fn open_route(path: &Path) -> Result<Vec<Track>, RouteError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref() == Some("kmz") {
        return Err(RouteError::Kmz);
    }
    // Never through a link, and never blocking on a FIFO: checked before
    // the open, opened with `O_NOFOLLOW | O_NONBLOCK`, checked again.
    let file = crate::filebackup::open_plain(path).map_err(|_| RouteError::Unreadable)?;
    let mut bytes = Vec::new();
    file.take(MAX_ROUTE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RouteError::Unreadable)?;
    let kind = match ext.as_deref() {
        Some("kml") => RouteKind::Kml,
        _ => RouteKind::Gpx,
    };
    parse_route(&bytes, kind)
}

/// Reads GPX or KML text into its tracks (see the module comment).
pub fn parse_route(bytes: &[u8], kind: RouteKind) -> Result<Vec<Track>, RouteError> {
    if bytes.len() as u64 > MAX_ROUTE_BYTES {
        return Err(RouteError::TooLarge(FILE_TOO_LARGE));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return Err(RouteError::Kmz);
    }
    // Refused before parsing, wherever they are (a comment too): no
    // entity is ever expanded.
    if contains_ignore_case(bytes, b"<!DOCTYPE") || contains_ignore_case(bytes, b"<!ENTITY") {
        return Err(RouteError::Doctype);
    }
    let mut p = Parser::new(bytes, kind);
    let mut reader = Reader::from_reader(bytes);
    loop {
        let start = reader.buffer_position();
        let event = match reader.read_event() {
            Ok(e) => e,
            Err(_) => {
                let at = reader.error_position();
                return Err(p.malformed(at));
            }
        };
        match event {
            Xml::Start(e) => p.open(&e, start, false)?,
            Xml::Empty(e) => p.open(&e, start, true)?,
            Xml::End(_) => p.close(start)?,
            Xml::Text(t) => p.text(t.as_bytes(), start)?,
            // The content starts after `<![CDATA[`.
            Xml::CData(t) => p.text(t.as_bytes(), start + 9)?,
            Xml::GeneralRef(r) => p.reference(&r, start)?,
            Xml::DocType(_) => return Err(RouteError::Doctype),
            Xml::Decl(_) | Xml::PI(_) | Xml::Comment(_) => {}
            Xml::Eof => break,
        }
    }
    p.finish(reader.buffer_position())
}

/// Whether `needle` (which starts with `<`) is in `hay`, ignoring ASCII
/// case.
fn contains_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    hay.iter().enumerate().any(|(i, &b)| {
        b == b'<'
            && hay
                .get(i..i + needle.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(needle))
    })
}

/// Line numbers from byte offsets, counted forward from the last one.
struct Lines<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: u64,
}

impl Lines<'_> {
    fn at(&mut self, offset: u64) -> u64 {
        let off = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        if off < self.pos {
            self.pos = 0;
            self.line = 1;
        }
        let newlines = self
            .bytes
            .get(self.pos..off)
            .map_or(0, |s| s.iter().filter(|&&b| b == b'\n').count());
        self.line += newlines as u64;
        self.pos = off;
        self.line
    }
}

/// Text gathered for one element, with where each piece starts in the
/// file (for line numbers).
struct Acc {
    buf: Vec<u8>,
    /// (offset in `buf`, offset in the file) of each piece.
    pieces: Vec<(usize, u64)>,
    cap: usize,
    /// Past the cap: `Err` (numbers) or cut silently (names).
    cut: bool,
}

impl Acc {
    fn new(cap: usize, cut: bool) -> Acc {
        Acc {
            buf: Vec::new(),
            pieces: Vec::new(),
            cap,
            cut,
        }
    }

    /// Adds a piece; `false` when it would pass the cap (and the text is
    /// not one that is cut).
    fn push(&mut self, piece: &[u8], file_off: u64) -> bool {
        let room = self.cap.saturating_sub(self.buf.len());
        if piece.len() > room {
            if !self.cut {
                return false;
            }
            if room == 0 {
                return true;
            }
            self.pieces.push((self.buf.len(), file_off));
            self.buf
                .extend_from_slice(piece.get(..room).unwrap_or_default());
            return true;
        }
        self.pieces.push((self.buf.len(), file_off));
        self.buf.extend_from_slice(piece);
        true
    }

    /// The file offset of `buf[at]`.
    fn file_off(&self, at: usize) -> u64 {
        let i = self.pieces.partition_point(|(b, _)| *b <= at);
        match i.checked_sub(1).and_then(|i| self.pieces.get(i)) {
            Some((b, f)) => f + (at - b) as u64,
            None => self.pieces.first().map_or(0, |(_, f)| *f),
        }
    }
}

/// What an open element is to us.
enum Tag {
    /// The root, or any element we don't read.
    Other,
    /// GPX `trk` or `rte`.
    Container,
    /// GPX `trkpt`, `rtept` or `wpt`, with the point being read.
    Point,
    /// A name being read (of a GPX track or a KML placemark).
    Name(Acc),
    /// GPX `ele` or `time` of the open point.
    Ele(Acc),
    Time(Acc),
    /// KML `Placemark`.
    Placemark,
    /// KML `Point`, `LineString` or `LinearRing`.
    Geometry,
    /// KML `coordinates` of the open geometry.
    Coordinates(Acc),
    /// KML `gx:Track`.
    GxTrack,
    /// KML `when` and `gx:coord` of the open `gx:Track`.
    When(Acc),
    GxCoord(Acc),
}

/// A KML placemark (or a geometry outside any) being read.
struct Mark {
    name: Option<String>,
    points: Vec<RoutePoint>,
    /// It has a line (`LineString`, `LinearRing`, `gx:Track`): its own
    /// track. Otherwise its points join the "Points" track.
    line: bool,
    /// The stack depth of the element that opened it (closing that element
    /// ends it).
    depth: usize,
}

/// The open GPX point: its point and the line of its element.
struct OpenPoint {
    point: RoutePoint,
    /// The track it goes to.
    track: usize,
}

struct Parser<'a> {
    kind: RouteKind,
    lines: Lines<'a>,
    stack: Vec<Tag>,
    saw_root: bool,
    tracks: Vec<Track>,
    points: usize,
    /// GPX: the open `trk`/`rte`'s track, and the waypoints' track.
    container: Option<usize>,
    waypoints: Option<usize>,
    open_point: Option<OpenPoint>,
    /// KML: the open placemark, the "Points" track, and the open
    /// `gx:Track`'s times and points.
    mark: Option<Mark>,
    points_track: Option<usize>,
    whens: Vec<i64>,
    gx_points: Vec<RoutePoint>,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8], kind: RouteKind) -> Parser<'a> {
        Parser {
            kind,
            lines: Lines {
                bytes,
                pos: 0,
                line: 1,
            },
            stack: Vec::new(),
            saw_root: false,
            tracks: Vec::new(),
            points: 0,
            container: None,
            waypoints: None,
            open_point: None,
            mark: None,
            points_track: None,
            whens: Vec::new(),
            gx_points: Vec::new(),
        }
    }

    fn malformed(&mut self, at: u64) -> RouteError {
        RouteError::Malformed {
            line: self.lines.at(at),
        }
    }

    fn new_track(&mut self, name: String) -> Result<usize, RouteError> {
        if self.tracks.len() >= MAX_TRACKS {
            return Err(RouteError::TooLarge(TOO_MANY_TRACKS));
        }
        self.tracks.push(Track {
            name,
            points: Vec::new(),
        });
        Ok(self.tracks.len() - 1)
    }

    /// Counts one more point against the cap.
    fn count_point(&mut self) -> Result<(), RouteError> {
        if self.points >= MAX_ROUTE_POINTS {
            return Err(RouteError::TooLarge(TOO_MANY_POINTS));
        }
        self.points += 1;
        Ok(())
    }

    fn parent(&self) -> Option<&Tag> {
        self.stack.last()
    }

    fn open(&mut self, e: &BytesStart, start: u64, empty: bool) -> Result<(), RouteError> {
        if self.stack.len() >= MAX_XML_DEPTH {
            return Err(RouteError::TooLarge(TOO_DEEP));
        }
        for attr in e.attributes() {
            let attr = attr.map_err(|_| self.malformed(start))?;
            if attr.value.len() > MAX_ATTR_BYTES {
                return Err(RouteError::TooLarge(ATTR_TOO_LONG));
            }
        }
        let local = e.local_name();
        let name = local.as_ref().as_bytes();
        let tag = if self.stack.is_empty() {
            let root: &[u8] = match self.kind {
                RouteKind::Gpx => b"gpx",
                RouteKind::Kml => b"kml",
            };
            if self.saw_root || name != root {
                return Err(self.malformed(start));
            }
            self.saw_root = true;
            Tag::Other
        } else {
            match self.kind {
                RouteKind::Gpx => self.open_gpx(e, name, start)?,
                RouteKind::Kml => self.open_kml(name, start)?,
            }
        };
        self.stack.push(tag);
        if empty {
            self.close(start)?;
        }
        Ok(())
    }

    fn open_gpx(&mut self, e: &BytesStart, name: &[u8], start: u64) -> Result<Tag, RouteError> {
        Ok(match name {
            b"trk" | b"rte" => {
                let what = if name == b"trk" { "Track" } else { "Route" };
                let n = self.tracks.len() + 1;
                self.container = Some(self.new_track(format!("{what} {n}"))?);
                Tag::Container
            }
            b"trkpt" | b"rtept" | b"wpt" => {
                // A point inside a point would drop the outer one.
                if self.open_point.is_some() {
                    return Err(self.malformed(start));
                }
                self.count_point()?;
                let lat = self.attr_number(e, b"lat", start)?;
                let lon = self.attr_number(e, b"lon", start)?;
                let line = self.lines.at(start);
                check_lat_lon(lat, lon, line)?;
                let track = match (name, self.container, self.waypoints) {
                    (b"wpt", _, Some(w)) => w,
                    (b"wpt", _, None) => {
                        let w = self.new_track("Waypoints".into())?;
                        self.waypoints = Some(w);
                        w
                    }
                    (_, Some(c), _) => c,
                    // A track point outside any `trk`: a track of its own.
                    (_, None, _) => {
                        let n = self.tracks.len() + 1;
                        let c = self.new_track(format!("Track {n}"))?;
                        self.container = Some(c);
                        c
                    }
                };
                self.open_point = Some(OpenPoint {
                    point: RoutePoint {
                        lat,
                        lon,
                        ele: None,
                        time_ms: None,
                    },
                    track,
                });
                Tag::Point
            }
            b"name" if matches!(self.parent(), Some(Tag::Container)) => {
                Tag::Name(Acc::new(MAX_TRACK_NAME * 4, true))
            }
            b"ele" if matches!(self.parent(), Some(Tag::Point)) => {
                Tag::Ele(Acc::new(MAX_VALUE_TEXT, false))
            }
            b"time" if matches!(self.parent(), Some(Tag::Point)) => {
                Tag::Time(Acc::new(MAX_VALUE_TEXT, false))
            }
            _ => Tag::Other,
        })
    }

    fn open_kml(&mut self, name: &[u8], start: u64) -> Result<Tag, RouteError> {
        let depth = self.stack.len() + 1;
        Ok(match name {
            b"Placemark" => {
                if self.mark.is_some() {
                    return Err(self.malformed(start));
                }
                self.mark = Some(Mark {
                    name: None,
                    points: Vec::new(),
                    line: false,
                    depth,
                });
                Tag::Placemark
            }
            b"name" if matches!(self.parent(), Some(Tag::Placemark)) => {
                Tag::Name(Acc::new(MAX_TRACK_NAME * 4, true))
            }
            b"Point" | b"LineString" | b"LinearRing" => {
                let mark = self.mark.get_or_insert(Mark {
                    name: None,
                    points: Vec::new(),
                    line: false,
                    depth,
                });
                mark.line |= name != b"Point";
                Tag::Geometry
            }
            b"coordinates" if matches!(self.parent(), Some(Tag::Geometry)) => {
                Tag::Coordinates(Acc::new(MAX_COORD_TEXT, false))
            }
            b"Track" => {
                if self.stack.iter().any(|t| matches!(t, Tag::GxTrack)) {
                    return Err(self.malformed(start));
                }
                let mark = self.mark.get_or_insert(Mark {
                    name: None,
                    points: Vec::new(),
                    line: false,
                    depth,
                });
                mark.line = true;
                self.whens.clear();
                self.gx_points.clear();
                Tag::GxTrack
            }
            b"when" if matches!(self.parent(), Some(Tag::GxTrack)) => {
                Tag::When(Acc::new(MAX_VALUE_TEXT, false))
            }
            b"coord" if matches!(self.parent(), Some(Tag::GxTrack)) => {
                Tag::GxCoord(Acc::new(MAX_COORD_TEXT, false))
            }
            _ => Tag::Other,
        })
    }

    /// A number attribute, required.
    fn attr_number(&mut self, e: &BytesStart, key: &[u8], start: u64) -> Result<f64, RouteError> {
        let mut found = None;
        for attr in e.attributes().flatten() {
            if attr.key.local_name().as_ref().as_bytes() == key {
                found = Some(attr.value.into_owned().into_bytes());
            }
        }
        let line = self.lines.at(start);
        let raw = found.ok_or(RouteError::Malformed { line })?;
        number(&raw, line)
    }

    fn close(&mut self, start: u64) -> Result<(), RouteError> {
        let Some(tag) = self.stack.pop() else {
            return Err(self.malformed(start));
        };
        match tag {
            Tag::Other | Tag::Geometry => {}
            Tag::Container => self.container = None,
            Tag::Point => {
                if let Some(open) = self.open_point.take()
                    && let Some(t) = self.tracks.get_mut(open.track)
                {
                    t.points.push(open.point);
                }
            }
            Tag::Name(acc) => {
                let name = clean_name(&acc.buf);
                match self.kind {
                    RouteKind::Gpx => {
                        if let Some(t) = self.container.and_then(|c| self.tracks.get_mut(c)) {
                            t.name = name;
                        }
                    }
                    RouteKind::Kml => {
                        if let Some(m) = self.mark.as_mut() {
                            m.name = Some(name);
                        }
                    }
                }
            }
            Tag::Ele(acc) => {
                let (text, line) = self.value_text(&acc, start)?;
                let ele = number(text.as_bytes(), line)?;
                if let Some(p) = self.open_point.as_mut() {
                    p.point.ele = Some(ele);
                }
            }
            Tag::Time(acc) => {
                let (text, line) = self.value_text(&acc, start)?;
                let ms = parse_time(&text).ok_or(RouteError::Malformed { line })?;
                if let Some(p) = self.open_point.as_mut() {
                    p.point.time_ms = Some(ms);
                }
            }
            Tag::Coordinates(acc) => self.coordinates(&acc)?,
            Tag::When(acc) => {
                let (text, line) = self.value_text(&acc, start)?;
                let ms = parse_time(&text).ok_or(RouteError::Malformed { line })?;
                if self.whens.len() >= MAX_ROUTE_POINTS {
                    return Err(RouteError::TooLarge(TOO_MANY_POINTS));
                }
                self.whens.push(ms);
            }
            Tag::GxCoord(acc) => {
                let at = acc.buf.iter().position(|b| !b.is_ascii_whitespace());
                let line = self.lines.at(at.map_or(start, |i| acc.file_off(i)));
                let parts: Vec<&[u8]> = acc
                    .buf
                    .split(|b| b.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .collect();
                let point = tuple(&parts, line)?;
                self.count_point()?;
                self.gx_points.push(point);
            }
            Tag::GxTrack => {
                let mut points = std::mem::take(&mut self.gx_points);
                let whens = std::mem::take(&mut self.whens);
                if !whens.is_empty() {
                    if whens.len() != points.len() {
                        return Err(self.malformed(start));
                    }
                    for (p, t) in points.iter_mut().zip(whens) {
                        p.time_ms = Some(t);
                    }
                }
                if let Some(m) = self.mark.as_mut() {
                    m.points.append(&mut points);
                }
            }
            Tag::Placemark => {}
        }
        // The placemark (or the lone geometry) ends with the element that
        // opened it.
        if self
            .mark
            .as_ref()
            .is_some_and(|m| m.depth > self.stack.len())
            && let Some(mark) = self.mark.take()
        {
            self.end_mark(mark)?;
        }
        Ok(())
    }

    fn end_mark(&mut self, mark: Mark) -> Result<(), RouteError> {
        if mark.points.is_empty() {
            return Ok(());
        }
        if mark.line {
            let n = self.tracks.len() + 1;
            let name = mark.name.unwrap_or_else(|| format!("Placemark {n}"));
            let t = self.new_track(name)?;
            if let Some(t) = self.tracks.get_mut(t) {
                t.points = mark.points;
            }
        } else {
            let t = match self.points_track {
                Some(t) => t,
                None => {
                    let t = self.new_track("Points".into())?;
                    self.points_track = Some(t);
                    t
                }
            };
            if let Some(t) = self.tracks.get_mut(t) {
                t.points.extend(mark.points);
            }
        }
        Ok(())
    }

    /// The trimmed UTF-8 text of a value element and the line it is on.
    fn value_text(&mut self, acc: &Acc, start: u64) -> Result<(String, u64), RouteError> {
        let at = acc.buf.iter().position(|b| !b.is_ascii_whitespace());
        let line = self.lines.at(at.map_or(start, |i| acc.file_off(i)));
        let text = std::str::from_utf8(&acc.buf).map_err(|_| RouteError::Malformed { line })?;
        Ok((text.trim().to_owned(), line))
    }

    /// The tuples of a `<coordinates>` text: `lon,lat[,alt]`, separated by
    /// whitespace (whitespace next to a comma stays inside a tuple).
    fn coordinates(&mut self, acc: &Acc) -> Result<(), RouteError> {
        let buf = &acc.buf;
        let mut i = 0;
        let mut points = Vec::new();
        while i < buf.len() {
            while buf.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
                i += 1;
            }
            if i >= buf.len() {
                break;
            }
            let first = i;
            let mut parts: Vec<Vec<u8>> = vec![Vec::new()];
            loop {
                match buf.get(i) {
                    None => break,
                    Some(b',') => {
                        parts.push(Vec::new());
                        i += 1;
                        // Whitespace after a comma belongs to the tuple.
                        while buf.get(i).is_some_and(|b| b.is_ascii_whitespace()) {
                            i += 1;
                        }
                    }
                    Some(b) if b.is_ascii_whitespace() => {
                        // So does whitespace before one.
                        let mut j = i;
                        while buf.get(j).is_some_and(|b| b.is_ascii_whitespace()) {
                            j += 1;
                        }
                        if buf.get(j) == Some(&b',') {
                            i = j;
                        } else {
                            break;
                        }
                    }
                    Some(&b) => {
                        if let Some(p) = parts.last_mut() {
                            p.push(b);
                        }
                        i += 1;
                    }
                }
            }
            let line = self.lines.at(acc.file_off(first));
            let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
            let point = tuple(&slices, line)?;
            self.count_point()?;
            points.push(point);
        }
        if let Some(m) = self.mark.as_mut() {
            m.points.append(&mut points);
        }
        Ok(())
    }

    fn text(&mut self, t: &[u8], start: u64) -> Result<(), RouteError> {
        let over = match self.stack.last_mut() {
            Some(
                Tag::Name(acc)
                | Tag::Ele(acc)
                | Tag::Time(acc)
                | Tag::Coordinates(acc)
                | Tag::When(acc)
                | Tag::GxCoord(acc),
            ) => !acc.push(t, start),
            _ => false,
        };
        if over {
            return Err(match self.stack.last() {
                Some(Tag::Coordinates(_) | Tag::GxCoord(_)) => {
                    RouteError::TooLarge(COORDS_TOO_LONG)
                }
                _ => self.malformed(start),
            });
        }
        Ok(())
    }

    /// An entity or character reference (`&…;`): never expanded beyond the
    /// five XML ones and character references, and only in a name. In a
    /// number it is malformed.
    fn reference(&mut self, r: &quick_xml::events::BytesRef, start: u64) -> Result<(), RouteError> {
        match self.stack.last_mut() {
            Some(Tag::Name(acc)) => {
                let c = match r.as_bytes() {
                    b"lt" => Some('<'),
                    b"gt" => Some('>'),
                    b"amp" => Some('&'),
                    b"apos" => Some('\''),
                    b"quot" => Some('"'),
                    _ => r.resolve_char_ref().ok().flatten(),
                };
                if let Some(c) = c {
                    let mut b = [0; 4];
                    acc.push(c.encode_utf8(&mut b).as_bytes(), start);
                }
                Ok(())
            }
            Some(
                Tag::Ele(_) | Tag::Time(_) | Tag::Coordinates(_) | Tag::When(_) | Tag::GxCoord(_),
            ) => Err(self.malformed(start)),
            _ => Ok(()),
        }
    }

    fn finish(mut self, end: u64) -> Result<Vec<Track>, RouteError> {
        if !self.saw_root || !self.stack.is_empty() {
            return Err(self.malformed(end));
        }
        self.tracks.retain(|t| !t.points.is_empty());
        Ok(self.tracks)
    }
}

/// A track name: UTF-8 (bad bytes replaced), control characters dropped,
/// whitespace runs as one space, at most [`MAX_TRACK_NAME`] characters.
fn clean_name(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    let mut count = 0;
    for word in text.split_whitespace() {
        let gap = (!out.is_empty()).then_some(' ');
        for c in gap
            .into_iter()
            .chain(word.chars().filter(|c| !c.is_control()))
        {
            if count == MAX_TRACK_NAME {
                return out;
            }
            out.push(c);
            count += 1;
        }
    }
    out
}

/// A decimal number; NaN or infinity is `NotFinite`, anything else that
/// isn't a number is malformed.
fn number(raw: &[u8], line: u64) -> Result<f64, RouteError> {
    let v: f64 = std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .ok_or(RouteError::Malformed { line })?;
    if !v.is_finite() {
        return Err(RouteError::NotFinite { line });
    }
    Ok(v)
}

fn check_lat_lon(lat: f64, lon: f64, line: u64) -> Result<(), RouteError> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return Err(RouteError::OutOfRange { line });
    }
    Ok(())
}

/// `lon`, `lat` and an optional altitude, as KML writes them. Every part is
/// read before the range check, so a NaN anywhere is `NotFinite`.
fn tuple(parts: &[&[u8]], line: u64) -> Result<RoutePoint, RouteError> {
    let (lon, lat, alt) = match parts {
        [lon, lat] => (number(lon, line)?, number(lat, line)?, None),
        [lon, lat, alt] => (
            number(lon, line)?,
            number(lat, line)?,
            Some(number(alt, line)?),
        ),
        _ => return Err(RouteError::Malformed { line }),
    };
    check_lat_lon(lat, lon, line)?;
    Ok(RoutePoint {
        lat,
        lon,
        ele: alt,
        time_ms: None,
    })
}

/// An RFC 3339 time (`2024-01-01T10:00:00Z`, with fractions or an offset)
/// as Unix milliseconds; a time without an offset is UTC.
fn parse_time(text: &str) -> Option<i64> {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    let at = OffsetDateTime::parse(text, &Rfc3339)
        .or_else(|_| OffsetDateTime::parse(&format!("{text}Z"), &Rfc3339))
        .ok()?;
    i64::try_from(at.unix_timestamp_nanos() / 1_000_000).ok()
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
