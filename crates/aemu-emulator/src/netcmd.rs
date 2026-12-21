//! Typed values for the console's `network` and `gsm` commands. Each one
//! renders to a fixed word or checked numbers, so no free text reaches the
//! console (D7.1). Bounds: speeds 1 to 1 000 000 kbps, delays 0 to
//! 60 000 ms with `min ≤ max` (plan call 3), `gsm signal` rssi 0–31 or 99
//! and ber 0–7 or 99, `gsm signal-profile` 0–4.

use crate::EmuError;

/// Slowest and fastest network speed, in kbps.
pub const SPEED_KBPS: (u32, u32) = (1, 1_000_000);
/// Longest network delay, in ms.
pub const MAX_DELAY_MS: u32 = 60_000;
/// Highest `gsm signal-profile`.
pub const MAX_SIGNAL_PROFILE: u8 = 4;
/// "Not known or not detectable" for rssi and ber.
pub const SIGNAL_UNKNOWN: u8 = 99;

/// The console's named network speeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpeedPreset {
    Gsm,
    Hscsd,
    Gprs,
    Edge,
    Umts,
    Hsdpa,
    Lte,
    Evdo,
    Full,
}

impl SpeedPreset {
    pub fn word(self) -> &'static str {
        match self {
            SpeedPreset::Gsm => "gsm",
            SpeedPreset::Hscsd => "hscsd",
            SpeedPreset::Gprs => "gprs",
            SpeedPreset::Edge => "edge",
            SpeedPreset::Umts => "umts",
            SpeedPreset::Hsdpa => "hsdpa",
            SpeedPreset::Lte => "lte",
            SpeedPreset::Evdo => "evdo",
            SpeedPreset::Full => "full",
        }
    }
}

/// `network speed <preset | kbps | up:down>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetSpeed {
    Preset(SpeedPreset),
    /// The same speed both ways, in kbps.
    Kbps(u32),
    /// Upload and download speeds, in kbps.
    UpDown {
        up: u32,
        down: u32,
    },
}

fn check_kbps(v: u32) -> Result<u32, EmuError> {
    if (SPEED_KBPS.0..=SPEED_KBPS.1).contains(&v) {
        Ok(v)
    } else {
        Err(EmuError::InvalidArgument(format!(
            "a network speed is {} to {} kbps",
            SPEED_KBPS.0, SPEED_KBPS.1
        )))
    }
}

impl NetSpeed {
    /// The same speed both ways, checked.
    pub fn kbps(v: u32) -> Result<Self, EmuError> {
        Ok(NetSpeed::Kbps(check_kbps(v)?))
    }

    /// Upload and download speeds, checked.
    pub fn up_down(up: u32, down: u32) -> Result<Self, EmuError> {
        Ok(NetSpeed::UpDown {
            up: check_kbps(up)?,
            down: check_kbps(down)?,
        })
    }

    /// The command's argument, after checking the bounds again.
    pub(crate) fn arg(&self) -> Result<String, EmuError> {
        match *self {
            NetSpeed::Preset(p) => Ok(p.word().to_string()),
            NetSpeed::Kbps(v) => Ok(check_kbps(v)?.to_string()),
            NetSpeed::UpDown { up, down } => {
                Ok(format!("{}:{}", check_kbps(up)?, check_kbps(down)?))
            }
        }
    }
}

/// The console's named network delays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DelayPreset {
    Gprs,
    Edge,
    Umts,
    None,
}

impl DelayPreset {
    pub fn word(self) -> &'static str {
        match self {
            DelayPreset::Gprs => "gprs",
            DelayPreset::Edge => "edge",
            DelayPreset::Umts => "umts",
            DelayPreset::None => "none",
        }
    }
}

/// `network delay <preset | ms | min:max>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetDelay {
    Preset(DelayPreset),
    /// A fixed delay, in ms.
    Ms(u32),
    /// A delay between `min` and `max` ms.
    MinMax {
        min: u32,
        max: u32,
    },
}

fn check_ms(v: u32) -> Result<u32, EmuError> {
    if v <= MAX_DELAY_MS {
        Ok(v)
    } else {
        Err(EmuError::InvalidArgument(format!(
            "a network delay is 0 to {MAX_DELAY_MS} ms"
        )))
    }
}

impl NetDelay {
    /// A fixed delay, checked.
    pub fn ms(v: u32) -> Result<Self, EmuError> {
        Ok(NetDelay::Ms(check_ms(v)?))
    }

    /// A delay range, checked (`min ≤ max`).
    pub fn min_max(min: u32, max: u32) -> Result<Self, EmuError> {
        let d = NetDelay::MinMax { min, max };
        d.arg()?;
        Ok(d)
    }

    /// The command's argument, after checking the bounds again.
    pub(crate) fn arg(&self) -> Result<String, EmuError> {
        match *self {
            NetDelay::Preset(p) => Ok(p.word().to_string()),
            NetDelay::Ms(v) => Ok(check_ms(v)?.to_string()),
            NetDelay::MinMax { min, max } => {
                let (min, max) = (check_ms(min)?, check_ms(max)?);
                if min > max {
                    return Err(EmuError::InvalidArgument(
                        "the shortest network delay is above the longest".into(),
                    ));
                }
                Ok(format!("{min}:{max}"))
            }
        }
    }
}

/// A `gsm data` or `gsm voice` registration state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GsmState {
    Unregistered,
    Home,
    Roaming,
    Searching,
    Denied,
    Off,
    On,
}

impl GsmState {
    pub fn word(self) -> &'static str {
        match self {
            GsmState::Unregistered => "unregistered",
            GsmState::Home => "home",
            GsmState::Roaming => "roaming",
            GsmState::Searching => "searching",
            GsmState::Denied => "denied",
            GsmState::Off => "off",
            GsmState::On => "on",
        }
    }
}

/// `gsm signal <rssi> <ber>`: rssi 0–31 or 99, ber 0–7 or 99.
pub(crate) fn signal_args(rssi: u8, ber: u8) -> Result<String, EmuError> {
    if !(rssi <= 31 || rssi == SIGNAL_UNKNOWN) || !(ber <= 7 || ber == SIGNAL_UNKNOWN) {
        return Err(EmuError::InvalidArgument(
            "the signal strength is 0 to 31 or 99, the bit error rate 0 to 7 or 99".into(),
        ));
    }
    Ok(format!("{rssi} {ber}"))
}

/// `gsm signal-profile <0–4>`.
pub(crate) fn signal_profile_arg(p: u8) -> Result<u8, EmuError> {
    if p > MAX_SIGNAL_PROFILE {
        return Err(EmuError::InvalidArgument(format!(
            "the signal profile is 0 to {MAX_SIGNAL_PROFILE}"
        )));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::ConsoleCommand;

    #[test]
    fn gsm_data_states_render() {
        for (state, word) in [
            (GsmState::Unregistered, "unregistered"),
            (GsmState::Home, "home"),
            (GsmState::Roaming, "roaming"),
            (GsmState::Searching, "searching"),
            (GsmState::Denied, "denied"),
            (GsmState::Off, "off"),
            (GsmState::On, "on"),
        ] {
            assert_eq!(
                ConsoleCommand::GsmData(state).render().unwrap(),
                format!("gsm data {word}")
            );
            assert_eq!(
                ConsoleCommand::GsmVoice(state).render().unwrap(),
                format!("gsm voice {word}")
            );
        }
    }

    #[test]
    fn speed_caps_1_to_1_000_000_kbps() {
        let line = |s: NetSpeed| ConsoleCommand::NetworkSpeed(s).render();
        assert_eq!(line(NetSpeed::Kbps(1)).unwrap(), "network speed 1");
        assert_eq!(
            line(NetSpeed::Kbps(1_000_000)).unwrap(),
            "network speed 1000000"
        );
        assert!(line(NetSpeed::Kbps(0)).is_err());
        assert!(line(NetSpeed::Kbps(1_000_001)).is_err());
        assert!(line(NetSpeed::UpDown { up: 0, down: 10 }).is_err());
        assert!(
            line(NetSpeed::UpDown {
                up: 10,
                down: 1_000_001
            })
            .is_err()
        );
        assert_eq!(
            line(NetSpeed::UpDown {
                up: 1,
                down: 1_000_000
            })
            .unwrap(),
            "network speed 1:1000000"
        );
        // The typed constructors check the same bounds.
        assert!(NetSpeed::kbps(0).is_err());
        assert_eq!(NetSpeed::kbps(64).unwrap(), NetSpeed::Kbps(64));
        assert!(NetSpeed::up_down(1, 1_000_001).is_err());
        assert_eq!(
            NetSpeed::up_down(128, 1024).unwrap(),
            NetSpeed::UpDown {
                up: 128,
                down: 1024
            }
        );
        for (p, w) in [
            (SpeedPreset::Gsm, "gsm"),
            (SpeedPreset::Hscsd, "hscsd"),
            (SpeedPreset::Gprs, "gprs"),
            (SpeedPreset::Edge, "edge"),
            (SpeedPreset::Umts, "umts"),
            (SpeedPreset::Hsdpa, "hsdpa"),
            (SpeedPreset::Lte, "lte"),
            (SpeedPreset::Evdo, "evdo"),
            (SpeedPreset::Full, "full"),
        ] {
            assert_eq!(
                line(NetSpeed::Preset(p)).unwrap(),
                format!("network speed {w}")
            );
        }
    }

    #[test]
    fn delay_caps_0_to_60_000_ms() {
        let line = |d: NetDelay| ConsoleCommand::NetworkDelay(d).render();
        assert_eq!(line(NetDelay::Ms(0)).unwrap(), "network delay 0");
        assert_eq!(line(NetDelay::Ms(60_000)).unwrap(), "network delay 60000");
        assert!(line(NetDelay::Ms(60_001)).is_err());
        assert_eq!(
            line(NetDelay::MinMax {
                min: 0,
                max: 60_000
            })
            .unwrap(),
            "network delay 0:60000"
        );
        assert_eq!(
            line(NetDelay::MinMax { min: 50, max: 50 }).unwrap(),
            "network delay 50:50"
        );
        assert!(
            line(NetDelay::MinMax {
                min: 0,
                max: 60_001
            })
            .is_err()
        );
        assert!(line(NetDelay::MinMax { min: 100, max: 40 }).is_err());
        assert!(NetDelay::ms(60_001).is_err());
        assert_eq!(NetDelay::ms(400).unwrap(), NetDelay::Ms(400));
        assert!(NetDelay::min_max(100, 40).is_err());
        assert_eq!(
            NetDelay::min_max(40, 100).unwrap(),
            NetDelay::MinMax { min: 40, max: 100 }
        );
        for (p, w) in [
            (DelayPreset::Gprs, "gprs"),
            (DelayPreset::Edge, "edge"),
            (DelayPreset::Umts, "umts"),
            (DelayPreset::None, "none"),
        ] {
            assert_eq!(
                line(NetDelay::Preset(p)).unwrap(),
                format!("network delay {w}")
            );
        }
    }
}
