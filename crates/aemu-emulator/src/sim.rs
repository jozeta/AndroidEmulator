//! Typed values for the emulator's device simulation calls (location,
//! phone, fingerprint, battery, sensors and posture), their checks and their
//! mapping to and from the vendored proto.
//!
//! Phone numbers and SMS text are user data: refusals never quote them.

use crate::EmuError;
use crate::pb;
use pb::battery_state::{BatteryCharger, BatteryHealth as PbHealth, BatteryStatus as PbStatus};
use pb::phone_call::Operation;
use pb::phone_response::Response;
use pb::physical_model_value::PhysicalType;
use pb::posture::PostureValue;

/// Satellites reported with every fix: a typical good fix (D1.3).
pub const GPS_SATELLITES: i32 = 8;
/// Lowest and highest altitude accepted, in metres.
pub const ALTITUDE_RANGE_M: (f64, f64) = (-500.0, 9_000.0);
/// Most characters of an SMS sender (`[0-9A-Za-z+ ]`).
pub const MAX_SMS_SENDER: usize = 20;
/// Most characters of an SMS text (the emulator splits long messages).
pub const MAX_SMS_TEXT: usize = 1_600;
/// Shortest and longest phone number, in characters.
pub const PHONE_NUMBER_LEN: (usize, usize) = (3, 20);
/// Fingerprint ids the emulator takes (fingers 1 to 10).
pub const FINGER_IDS: (u8, u8) = (1, 10);
/// Most values accepted from a `getPhysicalModel` answer.
const MAX_MODEL_VALUES: usize = 16;

/// One location fix for `setGps`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpsFix {
    pub lat: f64,
    pub lon: f64,
    pub alt_m: f64,
    pub speed_mps: f64,
    pub bearing_deg: f64,
}

impl GpsFix {
    /// Checks every field: finite, latitude −90..90, longitude −180..180,
    /// altitude −500..9 000 m, speed ≥ 0, bearing 0..360.
    pub fn check(&self) -> Result<(), EmuError> {
        let bad = |what: &str| {
            Err(EmuError::InvalidArgument(format!(
                "the {what} is out of range"
            )))
        };
        let in_range = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
        if !in_range(self.lat, -90.0, 90.0) {
            return bad("latitude");
        }
        if !in_range(self.lon, -180.0, 180.0) {
            return bad("longitude");
        }
        if !in_range(self.alt_m, ALTITUDE_RANGE_M.0, ALTITUDE_RANGE_M.1) {
            return bad("altitude");
        }
        if !in_range(self.speed_mps, 0.0, f64::MAX) {
            return bad("speed");
        }
        if !in_range(self.bearing_deg, 0.0, 360.0) {
            return bad("bearing");
        }
        Ok(())
    }

    /// The proto message: 8 satellites, never a passive update (D1.3).
    pub(crate) fn to_pb(self) -> pb::GpsState {
        pb::GpsState {
            passive_update: false,
            latitude: self.lat,
            longitude: self.lon,
            speed: self.speed_mps,
            bearing: self.bearing_deg,
            altitude: self.alt_m,
            satellites: GPS_SATELLITES,
        }
    }
}

/// A phone call action (`sendPhone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhoneOp {
    /// An incoming call rings (InitCall).
    Ring,
    /// AcceptCall.
    Answer,
    /// RejectCallExplicit.
    RejectExplicit,
    /// RejectCallBusy.
    RejectBusy,
    /// DisconnectCall.
    End,
    /// PlaceCallOnHold.
    Hold,
    /// TakeCallOffHold.
    Resume,
}

impl PhoneOp {
    pub(crate) fn to_pb(self) -> Operation {
        match self {
            PhoneOp::Ring => Operation::InitCall,
            PhoneOp::Answer => Operation::AcceptCall,
            PhoneOp::RejectExplicit => Operation::RejectCallExplicit,
            PhoneOp::RejectBusy => Operation::RejectCallBusy,
            PhoneOp::End => Operation::DisconnectCall,
            PhoneOp::Hold => Operation::PlaceCallOnHold,
            PhoneOp::Resume => Operation::TakeCallOffHold,
        }
    }
}

/// The emulator's answer to a phone or SMS call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhoneResult {
    Ok,
    BadNumber,
    InvalidAction,
    RadioOff,
    /// BadOperation, ActionFailed or a value the proto doesn't name (plan
    /// call 2).
    Failed,
}

impl PhoneResult {
    /// The fixed text shown for a refusal; `None` for `Ok`.
    pub fn message(self) -> Option<&'static str> {
        match self {
            PhoneResult::Ok => None,
            PhoneResult::BadNumber => Some("The number isn't valid"),
            PhoneResult::InvalidAction => Some("No call in that state"),
            PhoneResult::RadioOff => Some("The phone radio is off"),
            PhoneResult::Failed => Some("The emulator couldn't do that"),
        }
    }

    pub(crate) fn from_pb(code: i32) -> Self {
        match Response::try_from(code) {
            Ok(Response::Ok) => PhoneResult::Ok,
            Ok(Response::BadNumber) => PhoneResult::BadNumber,
            Ok(Response::InvalidAction) => PhoneResult::InvalidAction,
            Ok(Response::RadioOff) => PhoneResult::RadioOff,
            Ok(Response::BadOperation | Response::ActionFailed) | Err(_) => PhoneResult::Failed,
        }
    }
}

/// A phone number: digits with an optional leading `+`, 3 to 20 characters.
pub(crate) fn check_phone_number(number: &str) -> Result<(), EmuError> {
    let digits = number.strip_prefix('+').unwrap_or(number);
    let len = number.chars().count();
    if !(PHONE_NUMBER_LEN.0..=PHONE_NUMBER_LEN.1).contains(&len)
        || digits.is_empty()
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return Err(EmuError::InvalidArgument(format!(
            "a phone number is digits with an optional leading +, {} to {} characters",
            PHONE_NUMBER_LEN.0, PHONE_NUMBER_LEN.1
        )));
    }
    Ok(())
}

/// An SMS: a sender of 1 to 20 characters of `[0-9A-Za-z+ ]` and a text of
/// 1 to 1 600 characters without NUL.
pub(crate) fn check_sms(sender: &str, text: &str) -> Result<(), EmuError> {
    let sender_len = sender.chars().count();
    if !(1..=MAX_SMS_SENDER).contains(&sender_len)
        || !sender
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == ' ')
    {
        return Err(EmuError::InvalidArgument(format!(
            "an SMS sender is 1 to {MAX_SMS_SENDER} letters, digits, spaces or +"
        )));
    }
    let text_len = text.chars().count();
    if !(1..=MAX_SMS_TEXT).contains(&text_len) || text.contains('\0') {
        return Err(EmuError::InvalidArgument(format!(
            "an SMS text is 1 to {MAX_SMS_TEXT} characters without NUL"
        )));
    }
    Ok(())
}

/// A fingerprint id: 1 to 10.
pub(crate) fn check_finger(id: u8) -> Result<(), EmuError> {
    if !(FINGER_IDS.0..=FINGER_IDS.1).contains(&id) {
        return Err(EmuError::InvalidArgument(format!(
            "a finger id is {} to {}",
            FINGER_IDS.0, FINGER_IDS.1
        )));
    }
    Ok(())
}

/// What powers the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Charger {
    None,
    Ac,
    Usb,
    Wireless,
}

/// The battery's health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BatteryHealth {
    Good,
    Failed,
    Dead,
    Overvoltage,
    Overheated,
}

/// The battery's charging status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BatteryStatus {
    Unknown,
    Charging,
    Discharging,
    NotCharging,
    Full,
}

/// The whole battery state, as `setBattery` and `getBattery` carry it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatteryState {
    pub has_battery: bool,
    pub present: bool,
    pub charger: Charger,
    /// Charge level in percent, 0 to 100.
    pub level: u8,
    pub health: BatteryHealth,
    pub status: BatteryStatus,
}

impl BatteryState {
    pub(crate) fn to_pb(self) -> Result<pb::BatteryState, EmuError> {
        if self.level > 100 {
            return Err(EmuError::InvalidArgument(
                "the battery level is 0 to 100".into(),
            ));
        }
        let charger = match self.charger {
            Charger::None => BatteryCharger::None,
            Charger::Ac => BatteryCharger::Ac,
            Charger::Usb => BatteryCharger::Usb,
            Charger::Wireless => BatteryCharger::Wireless,
        };
        let health = match self.health {
            BatteryHealth::Good => PbHealth::Good,
            BatteryHealth::Failed => PbHealth::Failed,
            BatteryHealth::Dead => PbHealth::Dead,
            BatteryHealth::Overvoltage => PbHealth::Overvoltage,
            BatteryHealth::Overheated => PbHealth::Overheated,
        };
        let status = match self.status {
            BatteryStatus::Unknown => PbStatus::Unknown,
            BatteryStatus::Charging => PbStatus::Charging,
            BatteryStatus::Discharging => PbStatus::Discharging,
            BatteryStatus::NotCharging => PbStatus::NotCharging,
            BatteryStatus::Full => PbStatus::Full,
        };
        Ok(pb::BatteryState {
            has_battery: self.has_battery,
            is_present: self.present,
            charger: charger as i32,
            charge_level: i32::from(self.level),
            health: health as i32,
            status: status as i32,
        })
    }

    /// Reads the emulator's answer (untrusted): a value the proto doesn't
    /// name, or a level outside 0..=100, is refused rather than guessed.
    pub(crate) fn from_pb(b: &pb::BatteryState) -> Result<Self, EmuError> {
        let odd =
            |what: &str| EmuError::Grpc(format!("the emulator sent an unknown battery {what}"));
        let charger = match BatteryCharger::try_from(b.charger).map_err(|_| odd("charger"))? {
            BatteryCharger::None => Charger::None,
            BatteryCharger::Ac => Charger::Ac,
            BatteryCharger::Usb => Charger::Usb,
            BatteryCharger::Wireless => Charger::Wireless,
        };
        let health = match PbHealth::try_from(b.health).map_err(|_| odd("health"))? {
            PbHealth::Good => BatteryHealth::Good,
            PbHealth::Failed => BatteryHealth::Failed,
            PbHealth::Dead => BatteryHealth::Dead,
            PbHealth::Overvoltage => BatteryHealth::Overvoltage,
            PbHealth::Overheated => BatteryHealth::Overheated,
        };
        let status = match PbStatus::try_from(b.status).map_err(|_| odd("status"))? {
            PbStatus::Unknown => BatteryStatus::Unknown,
            PbStatus::Charging => BatteryStatus::Charging,
            PbStatus::Discharging => BatteryStatus::Discharging,
            PbStatus::NotCharging => BatteryStatus::NotCharging,
            PbStatus::Full => BatteryStatus::Full,
        };
        let level = u8::try_from(b.charge_level)
            .ok()
            .filter(|l| *l <= 100)
            .ok_or_else(|| odd("level"))?;
        Ok(BatteryState {
            has_battery: b.has_battery,
            present: b.is_present,
            charger,
            level,
            health,
            status,
        })
    }
}

/// A physical model target the app sets or reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensorTarget {
    /// x, y, z in degrees (three values).
    Rotation,
    /// Degrees Celsius.
    Temperature,
    /// Centimetres.
    Proximity,
    /// Lux.
    Light,
    /// hPa.
    Pressure,
    /// Percent relative humidity.
    Humidity,
    /// The first hinge's angle, in degrees (foldables only).
    HingeAngle0,
}

impl SensorTarget {
    pub(crate) fn to_pb(self) -> PhysicalType {
        match self {
            SensorTarget::Rotation => PhysicalType::Rotation,
            SensorTarget::Temperature => PhysicalType::Temperature,
            SensorTarget::Proximity => PhysicalType::Proximity,
            SensorTarget::Light => PhysicalType::Light,
            SensorTarget::Pressure => PhysicalType::Pressure,
            SensorTarget::Humidity => PhysicalType::Humidity,
            SensorTarget::HingeAngle0 => PhysicalType::HingeAngle0,
        }
    }

    /// How many values the target takes: three for ROTATION, one otherwise.
    pub fn value_count(self) -> usize {
        match self {
            SensorTarget::Rotation => 3,
            _ => 1,
        }
    }

    /// Checks the values sent: the target's count, every one finite. Ranges
    /// per sensor are the form's job.
    pub(crate) fn check_values(self, values: &[f32]) -> Result<(), EmuError> {
        if values.len() != self.value_count() || !values.iter().all(|v| v.is_finite()) {
            return Err(EmuError::InvalidArgument(format!(
                "{self:?} takes {} finite value(s)",
                self.value_count()
            )));
        }
        Ok(())
    }
}

/// Reads a `getPhysicalModel` answer (untrusted): `None` unless its status
/// is OK; at most 16 values, all finite.
pub(crate) fn model_values(m: pb::PhysicalModelValue) -> Result<Option<Vec<f32>>, EmuError> {
    if m.status != pb::physical_model_value::State::Ok as i32 {
        return Ok(None);
    }
    let data = m.value.map(|v| v.data).unwrap_or_default();
    if data.len() > MAX_MODEL_VALUES || !data.iter().all(|v| v.is_finite()) {
        return Err(EmuError::Grpc(
            "the emulator sent an unusable sensor value".into(),
        ));
    }
    Ok(Some(data))
}

/// A foldable's posture (`setPosture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Posture {
    Closed,
    HalfOpened,
    Opened,
    Flipped,
    Tent,
}

impl Posture {
    pub(crate) fn to_pb(self) -> PostureValue {
        match self {
            Posture::Closed => PostureValue::PostureClosed,
            Posture::HalfOpened => PostureValue::PostureHalfOpened,
            Posture::Opened => PostureValue::PostureOpened,
            Posture::Flipped => PostureValue::PostureFlipped,
            Posture::Tent => PostureValue::PostureTent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_results_have_fixed_messages() {
        assert_eq!(
            PhoneResult::BadNumber.message(),
            Some("The number isn't valid")
        );
        assert_eq!(
            PhoneResult::InvalidAction.message(),
            Some("No call in that state")
        );
        assert_eq!(
            PhoneResult::RadioOff.message(),
            Some("The phone radio is off")
        );
        assert_eq!(
            PhoneResult::Failed.message(),
            Some("The emulator couldn't do that")
        );
        assert_eq!(PhoneResult::Ok.message(), None);
    }
}
