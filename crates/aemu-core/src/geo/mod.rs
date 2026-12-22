//! Routes for the location simulation (F1 D1.4–D1.5): GPX and KML files
//! read into tracks of points (`route`), and their playback to the
//! emulator's GPS at most once a second (`play`).
//!
//! Coordinates are personal data: the types that hold them show only
//! counts in `Debug`, and nothing here logs them.

pub mod play;
pub mod route;

pub use play::{
    DEFAULT_KMH, KMH_RANGE, MAX_INTERVAL, MIN_INTERVAL, MULTIPLIERS, PlayPlan, Repeat, bearing_deg,
    check_play_plan, fixes, great_circle_m, sends,
};
pub use route::{
    MAX_ATTR_BYTES, MAX_COORD_TEXT, MAX_ROUTE_BYTES, MAX_ROUTE_POINTS, MAX_TRACK_NAME, MAX_TRACKS,
    MAX_XML_DEPTH, RouteError, RouteKind, RoutePoint, Track, open_route, parse_route,
};
