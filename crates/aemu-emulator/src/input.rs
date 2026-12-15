//! Input types and coordinate mapping for the emulator screen.

/// A hardware key the toolbar can send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyPress {
    Back,
    /// Android's Home button (`GoHome`). The keyboard's Home key is
    /// `Named("Home")`.
    Home,
    AppSwitch,
    Power,
    VolumeUp,
    VolumeDown,
    /// Any other DOM `KeyboardEvent.key` name.
    Named(String),
}

impl KeyPress {
    /// The `KeyboardEvent.key` value the emulator expects.
    pub fn key_name(&self) -> &str {
        match self {
            KeyPress::Back => "GoBack",
            KeyPress::Home => "GoHome",
            KeyPress::AppSwitch => "AppSwitch",
            KeyPress::Power => "Power",
            KeyPress::VolumeUp => "AudioVolumeUp",
            KeyPress::VolumeDown => "AudioVolumeDown",
            KeyPress::Named(n) => n,
        }
    }
}

/// Screen orientation (rotation of the virtual device).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orientation {
    Portrait,
    /// Turned a quarter, one way only: rotate never turns upside down.
    Landscape,
}

impl Orientation {
    /// The orientation after the user taps "rotate": portrait and landscape
    /// take turns.
    pub fn toggled(self) -> Self {
        match self {
            Orientation::Portrait => Orientation::Landscape,
            Orientation::Landscape => Orientation::Portrait,
        }
    }

    /// The z angle (degrees) of the ROTATION physical model: Portrait 0,
    /// Landscape +90 (the emulator's LANDSCAPE skin rotation; with Android
    /// at `user_rotation` 1 the picture is upright, at -90 upside down).
    pub fn z_degrees(self) -> f32 {
        match self {
            Orientation::Portrait => 0.0,
            Orientation::Landscape => 90.0,
        }
    }

    /// The orientation of a ROTATION z angle: a quarter turn either way is
    /// landscape, anything nearer upright or upside down is portrait.
    pub fn from_z_degrees(z: f32) -> Self {
        let a = z.rem_euclid(180.0);
        if (45.0..135.0).contains(&a) {
            Orientation::Landscape
        } else {
            Orientation::Portrait
        }
    }
}

/// Maps a position inside the view to device pixels. The device image is drawn
/// letterboxed (scaled to fit, centred); positions in the bars, or outside the
/// view, return `None`.
pub fn map_view_to_device(
    view_pos: (f32, f32),
    view_size: (f32, f32),
    device_size: (u32, u32),
) -> Option<(i32, i32)> {
    let (vw, vh) = view_size;
    let (dw, dh) = (device_size.0 as f32, device_size.1 as f32);
    let finite = [view_pos.0, view_pos.1, vw, vh]
        .iter()
        .all(|v| v.is_finite());
    if !finite || vw <= 0.0 || vh <= 0.0 || dw <= 0.0 || dh <= 0.0 {
        return None;
    }
    let scale = (vw / dw).min(vh / dh);
    let (drawn_w, drawn_h) = (dw * scale, dh * scale);
    let rel_x = view_pos.0 - (vw - drawn_w) / 2.0;
    let rel_y = view_pos.1 - (vh - drawn_h) / 2.0;
    if rel_x < 0.0 || rel_y < 0.0 || rel_x >= drawn_w || rel_y >= drawn_h {
        return None;
    }
    let x = ((rel_x / scale) as i32).min(device_size.0 as i32 - 1);
    let y = ((rel_y / scale) as i32).min(device_size.1 as i32 - 1);
    Some((x, y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_view_to_device_letterboxed() {
        // View 500x1000, device 1080x2400: scale 0.41666, drawn 450x1000, 25px bars.
        assert_eq!(
            map_view_to_device((250.0, 500.0), (500.0, 1000.0), (1080, 2400)),
            Some((540, 1200))
        );
        assert_eq!(
            map_view_to_device((10.0, 500.0), (500.0, 1000.0), (1080, 2400)),
            None
        );
        assert_eq!(
            map_view_to_device((490.0, 500.0), (500.0, 1000.0), (1080, 2400)),
            None
        );
        assert_eq!(
            map_view_to_device((26.0, 0.5), (500.0, 1000.0), (1080, 2400)),
            Some((2, 1))
        );
    }

    #[test]
    fn map_view_to_device_horizontal_bars_and_edges() {
        // Wide view, square device: bars left and right (250 px each).
        assert_eq!(
            map_view_to_device((100.0, 250.0), (1000.0, 500.0), (1000, 1000)),
            None
        );
        // Tall view, wide device: bars above and below.
        assert_eq!(
            map_view_to_device((250.0, 10.0), (500.0, 1000.0), (1000, 500)),
            None
        );
        assert_eq!(
            map_view_to_device((500.0, 250.0), (1000.0, 500.0), (1000, 1000)),
            Some((500, 500))
        );
        // Never returns a coordinate outside the device.
        let (x, y) = map_view_to_device((749.9, 499.9), (1000.0, 500.0), (1000, 1000)).unwrap();
        assert!((0..1000).contains(&x) && (0..1000).contains(&y));
    }

    #[test]
    fn map_view_to_device_rejects_degenerate_input() {
        assert_eq!(map_view_to_device((1.0, 1.0), (0.0, 10.0), (10, 10)), None);
        assert_eq!(map_view_to_device((1.0, 1.0), (10.0, 10.0), (0, 10)), None);
        assert_eq!(
            map_view_to_device((f32::NAN, 1.0), (10.0, 10.0), (10, 10)),
            None
        );
    }

    #[test]
    fn rotate_toggles_portrait_and_landscape() {
        use Orientation::*;
        assert_eq!(Portrait.toggled(), Landscape);
        assert_eq!(Landscape.toggled(), Portrait);
        assert_eq!(Portrait.toggled().toggled(), Portrait);
        // The emulator's LANDSCAPE skin rotation (z = +90) shows Android's
        // ROTATION_90 upright; -90 showed it upside down.
        assert_eq!(Landscape.z_degrees(), 90.0);
        assert_eq!(Portrait.z_degrees(), 0.0);
    }

    #[test]
    fn key_names_match_emulator() {
        assert_eq!(KeyPress::Back.key_name(), "GoBack");
        // Android's Home button, not the keyboard's Home key (that is
        // `Named("Home")`).
        assert_eq!(KeyPress::Home.key_name(), "GoHome");
        assert_eq!(KeyPress::Named("Home".into()).key_name(), "Home");
        assert_eq!(KeyPress::VolumeUp.key_name(), "AudioVolumeUp");
        assert_eq!(KeyPress::Named("Enter".into()).key_name(), "Enter");
    }
}
