//! Device simulation (F1): location, phone and SMS, fingerprint, battery,
//! sensors and posture, through the emulator's gRPC (`aemu-emulator`'s
//! typed calls). The UI sends `ToolCommand::Sim` and gets
//! `ToolUpdate::Sim` back; every refusal is a `SimUpdate::Failed` naming
//! the command it answers.
//!
//! Phone numbers and SMS text are user data (D1.6): the types that hold them
//! show only lengths in `Debug`, refusals never quote them, and nothing here
//! logs them.

use crate::state::{SharedCore, not_running, uerr};
use crate::tools::ToolUpdate;
use aemu_emulator::sim::{
    ALTITUDE_RANGE_M, FINGER_IDS, MAX_SMS_SENDER, MAX_SMS_TEXT, PHONE_NUMBER_LEN,
};
pub use aemu_emulator::{
    BatteryHealth, BatteryState, BatteryStatus, Charger, PhoneOp, PhoneResult, Posture,
    SensorTarget,
};
use aemu_emulator::{EmuError, GpsFix};
use aemu_sdk::UserError;
use std::sync::Arc;
use std::time::Duration;

/// How long a fingerprint touch lasts before the finger is lifted (D1.7).
pub const FINGER_HOLD: Duration = Duration::from_millis(500);

/// A device simulation request.
#[derive(Clone, PartialEq)]
pub enum SimCommand {
    /// Sets the location (D1.3): decimal degrees and metres.
    SetLocation { lat: f64, lon: f64, alt_m: f64 },
    /// A phone call action for `number` (D1.6).
    Phone { op: PhoneOp, number: String },
    /// An incoming SMS.
    Sms { sender: String, text: String },
    /// The device's own phone number.
    SetOwnNumber(String),
    /// Touches the sensor with finger 1 to 10, lifted after [`FINGER_HOLD`].
    Fingerprint(u8),
    /// Sets the whole battery state; the first change of a device run
    /// snapshots the state it replaces (D1.8).
    SetBattery(BatteryState),
    /// Restores the snapshot taken at this run's first battery change.
    ResetBattery,
    /// Sets an ambient sensor or the rotation (D1.9).
    SetSensor {
        target: SensorTarget,
        values: Vec<f32>,
    },
    /// A foldable's posture.
    SetPosture(Posture),
    /// Asks whether the device has a hinge (`HingePresent`).
    ProbeHinge,
    /// Plays a route (D1.5), replacing any playing on the device; its
    /// progress comes as `RouteAt`.
    PlayRoute(crate::geo::PlayPlan),
    /// Pauses the playing route, or resumes it when paused.
    PauseRoute,
    /// Stops the route.
    StopRoute,
}

/// Which [`SimCommand`] an update is about (pre-flight #33).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SimCommandKind {
    SetLocation,
    Phone,
    Sms,
    SetOwnNumber,
    Fingerprint,
    SetBattery,
    ResetBattery,
    SetSensor,
    SetPosture,
    ProbeHinge,
    PlayRoute,
    PauseRoute,
    StopRoute,
}

impl SimCommandKind {
    /// Route playback, handled as it arrives (see `tools::handle`).
    pub fn is_route(self) -> bool {
        matches!(
            self,
            SimCommandKind::PlayRoute | SimCommandKind::PauseRoute | SimCommandKind::StopRoute
        )
    }
}

impl SimCommand {
    pub fn kind(&self) -> SimCommandKind {
        match self {
            SimCommand::SetLocation { .. } => SimCommandKind::SetLocation,
            SimCommand::Phone { .. } => SimCommandKind::Phone,
            SimCommand::Sms { .. } => SimCommandKind::Sms,
            SimCommand::SetOwnNumber(_) => SimCommandKind::SetOwnNumber,
            SimCommand::Fingerprint(_) => SimCommandKind::Fingerprint,
            SimCommand::SetBattery(_) => SimCommandKind::SetBattery,
            SimCommand::ResetBattery => SimCommandKind::ResetBattery,
            SimCommand::SetSensor { .. } => SimCommandKind::SetSensor,
            SimCommand::SetPosture(_) => SimCommandKind::SetPosture,
            SimCommand::ProbeHinge => SimCommandKind::ProbeHinge,
            SimCommand::PlayRoute(_) => SimCommandKind::PlayRoute,
            SimCommand::PauseRoute => SimCommandKind::PauseRoute,
            SimCommand::StopRoute => SimCommandKind::StopRoute,
        }
    }
}

// Numbers and SMS text are user data (D1.6): lengths only. A location is
// personal data too: none of its coordinates.
impl std::fmt::Debug for SimCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = |s: &str| s.chars().count();
        match self {
            SimCommand::SetLocation { .. } => f.write_str("SetLocation"),
            SimCommand::Phone { op, number } => f
                .debug_struct("Phone")
                .field("op", op)
                .field("number_len", &len(number))
                .finish(),
            SimCommand::Sms { sender, text } => f
                .debug_struct("Sms")
                .field("sender_len", &len(sender))
                .field("text_len", &len(text))
                .finish(),
            SimCommand::SetOwnNumber(number) => f
                .debug_struct("SetOwnNumber")
                .field("number_len", &len(number))
                .finish(),
            SimCommand::Fingerprint(id) => f.debug_tuple("Fingerprint").field(id).finish(),
            SimCommand::SetBattery(b) => f.debug_tuple("SetBattery").field(b).finish(),
            SimCommand::ResetBattery => f.write_str("ResetBattery"),
            SimCommand::SetSensor { target, values } => f
                .debug_struct("SetSensor")
                .field("target", target)
                .field("values", values)
                .finish(),
            SimCommand::SetPosture(p) => f.debug_tuple("SetPosture").field(p).finish(),
            SimCommand::ProbeHinge => f.write_str("ProbeHinge"),
            // The plan's `Debug` shows its point count, never a point.
            SimCommand::PlayRoute(plan) => f.debug_tuple("PlayRoute").field(plan).finish(),
            SimCommand::PauseRoute => f.write_str("PauseRoute"),
            SimCommand::StopRoute => f.write_str("StopRoute"),
        }
    }
}

/// An answer to a [`SimCommand`]. None carries a number or SMS text.
#[derive(Debug, Clone, PartialEq)]
pub enum SimUpdate {
    /// The command went through.
    Done(SimCommandKind),
    /// The emulator's answer to a phone, SMS or own-number command; an `Ok`
    /// is followed by `Done`.
    PhoneReply(PhoneResult),
    /// The answer to `ProbeHinge`.
    HingePresent(bool),
    /// The battery state this run's first change replaced (what
    /// `ResetBattery` restores).
    BatteryBaseline(BatteryState),
    /// The command `kind` was refused or failed (a route's playback that
    /// failed later names `PlayRoute`); a plain sentence.
    Failed {
        kind: SimCommandKind,
        error: UserError,
    },
    /// A route's progress: the index of the point last sent, and whether
    /// it plays (false once paused, stopped or ended).
    RouteAt { index: usize, playing: bool },
}

/// Latitude −90..90, longitude −180..180 (finite decimal degrees) and
/// altitude −500..9 000 m (D1.3).
pub fn check_location(lat: f64, lon: f64, alt: f64) -> Result<(), &'static str> {
    let ok = |v: f64, lo: f64, hi: f64| v.is_finite() && (lo..=hi).contains(&v);
    if !ok(lat, -90.0, 90.0) {
        return Err("The latitude is −90 to 90 degrees");
    }
    if !ok(lon, -180.0, 180.0) {
        return Err("The longitude is −180 to 180 degrees");
    }
    if !ok(alt, ALTITUDE_RANGE_M.0, ALTITUDE_RANGE_M.1) {
        return Err("The altitude is −500 to 9 000 metres");
    }
    Ok(())
}

/// An SMS sender: 1 to 20 characters of `[0-9A-Za-z+ ]` (D1.6).
pub fn check_sms_sender(sender: &str) -> Result<(), &'static str> {
    let n = sender.chars().count();
    if !(1..=MAX_SMS_SENDER).contains(&n)
        || !sender
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == ' ')
    {
        return Err("A sender is 1 to 20 letters, digits, spaces or +");
    }
    Ok(())
}

/// An SMS text: 1 to 1 600 characters without NUL (D1.6).
pub fn check_sms_text(text: &str) -> Result<(), &'static str> {
    if !(1..=MAX_SMS_TEXT).contains(&text.chars().count()) || text.contains('\0') {
        return Err("A message is 1 to 1 600 characters, without NUL");
    }
    Ok(())
}

/// A phone number: digits with an optional leading `+`, 3 to 20 characters
/// (D1.6).
pub fn check_number(number: &str) -> Result<(), &'static str> {
    let digits = number.strip_prefix('+').unwrap_or(number);
    if !(PHONE_NUMBER_LEN.0..=PHONE_NUMBER_LEN.1).contains(&number.chars().count())
        || digits.is_empty()
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return Err("A number is 3 to 20 digits, with an optional leading +");
    }
    Ok(())
}

/// A fingerprint id: fingers 1 to 10 (D1.7).
pub fn check_finger(id: u8) -> Result<(), &'static str> {
    if !(FINGER_IDS.0..=FINGER_IDS.1).contains(&id) {
        return Err("The finger is 1 to 10");
    }
    Ok(())
}

/// The bounds of each value of `target` and the refusal naming them (D1.9).
/// D1.9 asks for numeric bounds without values; these are this plan's:
/// rotation −180..180°, temperature −273.1..100 °C, proximity 0..10 cm,
/// light 0..100 000 lx, pressure 300..1 100 hPa, humidity 0..100 %, and the
/// hinge 0..360°.
fn sensor_bounds(target: SensorTarget) -> ((f32, f32), &'static str) {
    match target {
        SensorTarget::Rotation => (
            (-180.0, 180.0),
            "Rotation is −180 to 180 degrees on each axis",
        ),
        SensorTarget::Temperature => ((-273.1, 100.0), "The temperature is −273.1 to 100 °C"),
        SensorTarget::Proximity => ((0.0, 10.0), "Proximity is 0 to 10 cm"),
        SensorTarget::Light => ((0.0, 100_000.0), "Light is 0 to 100 000 lx"),
        SensorTarget::Pressure => ((300.0, 1_100.0), "Pressure is 300 to 1 100 hPa"),
        SensorTarget::Humidity => ((0.0, 100.0), "Humidity is 0 to 100 %"),
        SensorTarget::HingeAngle0 => ((0.0, 360.0), "The hinge angle is 0 to 360 degrees"),
    }
}

/// The values for `target`: its count (three for rotation, one otherwise),
/// each finite and in its range.
pub fn check_sensor(target: SensorTarget, values: &[f32]) -> Result<(), &'static str> {
    let ((lo, hi), why) = sensor_bounds(target);
    if values.len() != target.value_count()
        || !values
            .iter()
            .all(|v| v.is_finite() && (lo..=hi).contains(v))
    {
        return Err(why);
    }
    Ok(())
}

/// A refusal at the field: nothing was sent.
pub(crate) fn refused(why: &str) -> UserError {
    uerr(why, "Change the value and try again.", "")
}

/// A call that failed: the gRPC status name only, never the emulator's
/// message (it could echo what was sent).
pub(crate) fn failed(what: &str, e: &EmuError) -> UserError {
    uerr(
        format!("Couldn't {what}: {}", crate::tools::grpc_code(e)),
        "Try again.",
        "",
    )
}

/// This run's battery snapshot slot (see `Live::battery_baseline`).
type BatterySlot = Arc<tokio::sync::Mutex<Option<BatteryState>>>;

/// The client and this run's battery snapshot slot of a running device.
fn running(
    core: &SharedCore,
    id: &str,
) -> Result<(aemu_emulator::EmulatorClient, BatterySlot), UserError> {
    let client = core.client(id)?;
    let slot = core
        .live()
        .get(id)
        .map(|l| l.battery_baseline.clone())
        .ok_or_else(|| not_running(id))?;
    Ok((client, slot))
}

/// Runs one simulation command; every answer, refusals too, is a
/// `ToolUpdate::Sim`. A command that went through ends with `Done`, except
/// a probe (its answer is `HingePresent`) and a phone reply other than
/// `Ok`.
pub(crate) async fn run(core: &SharedCore, id: &str, cmd: SimCommand) -> Vec<ToolUpdate> {
    let kind = cmd.kind();
    let result = if kind.is_route() {
        route(core, id, cmd)
    } else {
        run_inner(core, id, cmd).await
    };
    answers(kind, result)
}

/// Runs a route command at once (`PlayRoute` starts its task); answered as
/// [`run`] answers.
pub(crate) fn run_route(core: &SharedCore, id: &str, cmd: SimCommand) -> Vec<ToolUpdate> {
    answers(cmd.kind(), route(core, id, cmd))
}

fn route(core: &SharedCore, id: &str, cmd: SimCommand) -> Result<Vec<SimUpdate>, UserError> {
    use crate::geo::play;
    match cmd {
        SimCommand::PlayRoute(plan) => play::play(core, id, plan).map(|()| vec![]),
        SimCommand::PauseRoute => play::pause(core, id).map(|u| vec![u]),
        SimCommand::StopRoute => Ok(play::stop(core, id).into_iter().collect()),
        _ => Ok(vec![]),
    }
}

/// The updates of a command's result: `Done` after one that went through.
fn answers(kind: SimCommandKind, result: Result<Vec<SimUpdate>, UserError>) -> Vec<ToolUpdate> {
    let updates = match result {
        Ok(mut u) => {
            let refused_reply =
                matches!(u.last(), Some(SimUpdate::PhoneReply(r)) if *r != PhoneResult::Ok);
            if !refused_reply && kind != SimCommandKind::ProbeHinge {
                u.push(SimUpdate::Done(kind));
            }
            u
        }
        Err(error) => vec![SimUpdate::Failed { kind, error }],
    };
    updates.into_iter().map(ToolUpdate::Sim).collect()
}

async fn run_inner(
    core: &SharedCore,
    id: &str,
    cmd: SimCommand,
) -> Result<Vec<SimUpdate>, UserError> {
    // Field checks first: a refused value reaches nothing.
    match &cmd {
        SimCommand::SetLocation { lat, lon, alt_m } => check_location(*lat, *lon, *alt_m),
        SimCommand::Phone { number, .. } | SimCommand::SetOwnNumber(number) => check_number(number),
        SimCommand::Sms { sender, text } => check_sms_sender(sender).and(check_sms_text(text)),
        SimCommand::Fingerprint(f) => check_finger(*f),
        SimCommand::SetBattery(b) if b.level > 100 => Err("The level is 0 to 100 %"),
        SimCommand::SetSensor { target, values } => check_sensor(*target, values),
        _ => Ok(()),
    }
    .map_err(refused)?;
    let (client, battery) = running(core, id)?;
    let phone = |r: Result<PhoneResult, EmuError>, what: &str| {
        r.map(|r| vec![SimUpdate::PhoneReply(r)])
            .map_err(|e| failed(what, &e))
    };
    match cmd {
        SimCommand::SetLocation { lat, lon, alt_m } => {
            let fix = GpsFix {
                lat,
                lon,
                alt_m,
                speed_mps: 0.0,
                bearing_deg: 0.0,
            };
            client
                .set_gps(&fix)
                .await
                .map_err(|e| failed("set the location", &e))?;
            Ok(vec![])
        }
        SimCommand::Phone { op, number } => {
            phone(client.send_phone(op, &number).await, "reach the phone")
        }
        SimCommand::Sms { sender, text } => {
            phone(client.send_sms(&sender, &text).await, "send the SMS")
        }
        SimCommand::SetOwnNumber(number) => phone(
            client.set_phone_number(&number).await,
            "set the phone number",
        ),
        SimCommand::Fingerprint(finger) => {
            client
                .send_fingerprint(true, finger)
                .await
                .map_err(|e| failed("touch the fingerprint sensor", &e))?;
            lift_later(core, id, finger);
            Ok(vec![])
        }
        SimCommand::SetBattery(state) => {
            // Held across the calls: battery changes of one run go one at a
            // time, so the snapshot is taken once, before the first set.
            let mut baseline = battery.lock().await;
            let mut out = vec![];
            if baseline.is_none() {
                // No snapshot, no change: Reset must always be possible.
                let now = client
                    .get_battery()
                    .await
                    .map_err(|e| failed("read the battery", &e))?;
                *baseline = Some(now);
                out.push(SimUpdate::BatteryBaseline(now));
            }
            client
                .set_battery(&state)
                .await
                .map_err(|e| failed("set the battery", &e))?;
            Ok(out)
        }
        SimCommand::ResetBattery => {
            let baseline = battery.lock().await;
            // Nothing was changed in this run: nothing to restore.
            if let Some(b) = *baseline {
                client
                    .set_battery(&b)
                    .await
                    .map_err(|e| failed("reset the battery", &e))?;
            }
            Ok(vec![])
        }
        SimCommand::SetSensor { target, values } => {
            client
                .set_physical_model(target, &values)
                .await
                .map_err(|e| failed("set the sensor", &e))?;
            Ok(vec![])
        }
        SimCommand::SetPosture(p) => {
            client
                .set_posture(p)
                .await
                .map_err(|e| failed("set the posture", &e))?;
            Ok(vec![])
        }
        SimCommand::ProbeHinge => {
            let hinge = client
                .get_physical_model(SensorTarget::HingeAngle0)
                .await
                .map_err(|e| failed("ask for the hinge", &e))?;
            Ok(vec![SimUpdate::HingePresent(hinge.is_some())])
        }
        // `run` sends these to `route`.
        cmd @ (SimCommand::PlayRoute(_) | SimCommand::PauseRoute | SimCommand::StopRoute) => {
            route(core, id, cmd)
        }
    }
}

/// Lifts `finger` after [`FINGER_HOLD`], from its own task, through the
/// client of the device as it is then: a device that stopped meanwhile ends
/// it (nothing is sent).
fn lift_later(core: &SharedCore, id: &str, finger: u8) {
    let (core, id) = (core.clone(), id.to_owned());
    tokio::spawn(async move {
        tokio::time::sleep(FINGER_HOLD).await;
        let Ok(client) = core.client(&id) else {
            return;
        };
        if let Err(e) = client.send_fingerprint(false, finger).await {
            crate::tools::emit(
                &core,
                &id,
                ToolUpdate::Sim(SimUpdate::Failed {
                    kind: SimCommandKind::Fingerprint,
                    error: failed("lift the finger", &e),
                }),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_bounds() {
        assert!(check_location(90.0, 180.0, 9_000.0).is_ok());
        assert!(check_location(-90.0, -180.0, -500.0).is_ok());
        assert!(check_location(90.0001, 0.0, 0.0).is_err());
        assert!(check_location(0.0, -180.0001, 0.0).is_err());
        assert!(check_location(f64::NAN, 0.0, 0.0).is_err());
        assert!(check_location(0.0, f64::INFINITY, 0.0).is_err());
        assert!(check_location(0.0, 0.0, -500.1).is_err());
        assert!(check_location(0.0, 0.0, 9_000.1).is_err());
    }

    #[test]
    fn sms_sender_rule() {
        assert!(check_sms_sender("BANK OTP").is_ok());
        assert!(check_sms_sender("+46701234567").is_ok());
        assert!(check_sms_sender("").is_err());
        assert!(check_sms_sender("a".repeat(21).as_str()).is_err());
        assert!(check_sms_sender("x;y").is_err());
        assert!(check_sms_sender("Bänk").is_err());
        assert!(check_sms_text(&"a".repeat(1_600)).is_ok());
        assert!(
            check_sms_text(&"å".repeat(1_600)).is_ok(),
            "characters, not bytes"
        );
        assert!(check_sms_text(&"a".repeat(1_601)).is_err());
        assert!(check_sms_text("").is_err());
        assert!(check_sms_text("a\0b").is_err());
        assert!(check_number("+4670").is_ok());
        assert!(check_number("12").is_err());
        assert!(check_number("+").is_err());
        assert!(check_number("+12a4").is_err());
        assert!(check_number(&"1".repeat(21)).is_err());
    }

    #[test]
    fn fingers_1_to_10_only() {
        assert!(check_finger(0).is_err());
        assert!(check_finger(11).is_err());
        for f in 1..=10 {
            assert!(check_finger(f).is_ok(), "{f}");
        }
    }

    #[test]
    fn rotation_degrees_minus_180_to_180() {
        let rot = SensorTarget::Rotation;
        assert!(check_sensor(rot, &[-180.0, 0.0, 180.0]).is_ok());
        assert!(check_sensor(rot, &[180.01, 0.0, 0.0]).is_err());
        assert!(check_sensor(rot, &[0.0, -180.01, 0.0]).is_err());
        assert!(check_sensor(rot, &[0.0, 0.0, f32::NAN]).is_err());
        assert!(check_sensor(rot, &[0.0, 0.0]).is_err(), "three values");
        assert!(check_sensor(rot, &[0.0, 0.0, 0.0, 0.0]).is_err());
    }

    #[test]
    fn ambient_bounds_refused_at_field() {
        use SensorTarget::*;
        let cases: [(SensorTarget, f32, f32); 5] = [
            (Temperature, -273.1, 100.0),
            (Proximity, 0.0, 10.0),
            (Light, 0.0, 100_000.0),
            (Pressure, 300.0, 1_100.0),
            (Humidity, 0.0, 100.0),
        ];
        for (t, lo, hi) in cases {
            assert!(check_sensor(t, &[lo]).is_ok(), "{t:?} {lo}");
            assert!(check_sensor(t, &[hi]).is_ok(), "{t:?} {hi}");
            let below = lo - lo.abs().max(1.0) * 0.001;
            let above = hi + hi.abs().max(1.0) * 0.001;
            assert!(check_sensor(t, &[below]).is_err(), "{t:?} {below}");
            assert!(check_sensor(t, &[above]).is_err(), "{t:?} {above}");
            assert!(check_sensor(t, &[f32::NAN]).is_err(), "{t:?} NaN");
            assert!(check_sensor(t, &[f32::INFINITY]).is_err(), "{t:?} inf");
            assert!(check_sensor(t, &[lo, hi]).is_err(), "{t:?} takes one value");
            assert!(check_sensor(t, &[]).is_err(), "{t:?} takes one value");
            // The refusal names the field's range, never the value typed.
            let msg = check_sensor(t, &[above]).unwrap_err();
            assert!(!msg.contains(&above.to_string()), "{msg}");
        }
        assert!(check_sensor(HingeAngle0, &[0.0]).is_ok());
        assert!(check_sensor(HingeAngle0, &[360.0]).is_ok());
        assert!(check_sensor(HingeAngle0, &[-0.1]).is_err());
        assert!(check_sensor(HingeAngle0, &[360.1]).is_err());
    }

    #[test]
    fn debug_shows_lengths_only() {
        let number = "+46701234567";
        let sender = "BANK OTP";
        let text = "Your code is 918273";
        let cmds = [
            SimCommand::Phone {
                op: PhoneOp::Ring,
                number: number.into(),
            },
            SimCommand::Sms {
                sender: sender.into(),
                text: text.into(),
            },
            SimCommand::SetOwnNumber(number.into()),
        ];
        for cmd in cmds {
            let kind = cmd.kind();
            for shown in [
                format!("{cmd:?}"),
                format!("{cmd:#?}"),
                format!("{:?}", crate::ToolCommand::Sim(cmd.clone())),
                format!(
                    "{:?}",
                    crate::Command::Tool {
                        id: "dev".into(),
                        cmd: crate::ToolCommand::Sim(cmd.clone()),
                    }
                ),
            ] {
                for secret in [number, "4670123", sender, "BANK", text, "918273"] {
                    assert!(!shown.contains(secret), "{secret} in {shown}");
                }
                assert!(shown.contains("len"), "lengths are shown: {shown}");
                assert!(shown.contains(&format!("{kind:?}")), "{shown}");
            }
        }
        assert!(format!("{:?}", SimCommand::SetOwnNumber(number.into())).contains("12"));
        let sms = format!(
            "{:?}",
            SimCommand::Sms {
                sender: sender.into(),
                text: text.into()
            }
        );
        assert!(
            sms.contains("sender_len: 8") && sms.contains("text_len: 19"),
            "{sms}"
        );
        // Commands without user text still show their values.
        assert_eq!(
            format!("{:?}", SimCommand::Fingerprint(3)),
            "Fingerprint(3)"
        );
        // No update carries a number or SMS text.
        let u = SimUpdate::PhoneReply(PhoneResult::BadNumber);
        assert_eq!(format!("{u:?}"), "PhoneReply(BadNumber)");
    }

    #[test]
    fn set_location_debug_shows_no_coordinates() {
        let cmd = SimCommand::SetLocation {
            lat: 59.329_323,
            lon: 18.068_581,
            alt_m: 28.5,
        };
        for shown in [
            format!("{cmd:?}"),
            format!("{cmd:#?}"),
            format!("{:?}", crate::ToolCommand::Sim(cmd.clone())),
        ] {
            for exact in ["59.3", "18.06", "28.5", "329323", "068581"] {
                assert!(!shown.contains(exact), "{exact} in {shown}");
            }
            assert!(shown.contains("SetLocation"), "{shown}");
        }
    }

    #[test]
    fn a_failure_names_its_command() {
        let e = refused("The finger is 1 to 10");
        let updates = answers(SimCommandKind::Fingerprint, Err(e.clone()));
        assert_eq!(updates.len(), 1);
        assert!(
            matches!(
                &updates[0],
                ToolUpdate::Sim(SimUpdate::Failed { kind: SimCommandKind::Fingerprint, error })
                    if *error == e
            ),
            "{updates:?}"
        );
    }

    #[test]
    fn every_command_has_its_kind() {
        let b = BatteryState {
            has_battery: true,
            present: true,
            charger: Charger::Ac,
            level: 50,
            health: BatteryHealth::Good,
            status: BatteryStatus::Full,
        };
        let pairs = [
            (
                SimCommand::SetLocation {
                    lat: 0.0,
                    lon: 0.0,
                    alt_m: 0.0,
                },
                SimCommandKind::SetLocation,
            ),
            (
                SimCommand::Phone {
                    op: PhoneOp::End,
                    number: "123".into(),
                },
                SimCommandKind::Phone,
            ),
            (
                SimCommand::Sms {
                    sender: "a".into(),
                    text: "b".into(),
                },
                SimCommandKind::Sms,
            ),
            (
                SimCommand::SetOwnNumber("123".into()),
                SimCommandKind::SetOwnNumber,
            ),
            (SimCommand::Fingerprint(1), SimCommandKind::Fingerprint),
            (SimCommand::SetBattery(b), SimCommandKind::SetBattery),
            (SimCommand::ResetBattery, SimCommandKind::ResetBattery),
            (
                SimCommand::SetSensor {
                    target: SensorTarget::Light,
                    values: vec![1.0],
                },
                SimCommandKind::SetSensor,
            ),
            (
                SimCommand::SetPosture(Posture::Opened),
                SimCommandKind::SetPosture,
            ),
            (SimCommand::ProbeHinge, SimCommandKind::ProbeHinge),
            (
                SimCommand::PlayRoute(crate::geo::PlayPlan {
                    points: vec![],
                    multiplier: 1,
                    kmh: 50.0,
                    repeat: crate::geo::Repeat::Off,
                }),
                SimCommandKind::PlayRoute,
            ),
            (SimCommand::PauseRoute, SimCommandKind::PauseRoute),
            (SimCommand::StopRoute, SimCommandKind::StopRoute),
        ];
        for (cmd, kind) in pairs {
            assert_eq!(cmd.kind(), kind);
        }
    }
}
