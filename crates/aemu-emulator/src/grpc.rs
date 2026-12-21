//! gRPC client for the emulator controller (`127.0.0.1:<grpc_port>`).
//!
//! Connects to loopback only, authenticates with `authorization: Bearer
//! <token>` and treats everything the emulator sends as untrusted: frames are
//! size-checked before they are handed out.

use crate::EmuError;
use crate::input::{KeyPress, Orientation};
use crate::pb;
use crate::pb::emulator_controller_client::EmulatorControllerClient;
use crate::pb::snapshot_service_client::SnapshotServiceClient;
use crate::secret::Secret;
use crate::sim::{self, BatteryState, GpsFix, PhoneOp, PhoneResult, Posture, SensorTarget};
use futures::{Stream, StreamExt};
use std::future::Future;
use std::time::Duration;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, Endpoint};

/// Largest accepted frame width or height.
pub const MAX_DIMENSION: u32 = 8192;
/// Largest accepted PNG screenshot.
const MAX_PNG_BYTES: usize = 64 * 1024 * 1024;
/// Room for protobuf framing around the pixel data.
const FRAME_SLACK: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes of text the host sets as the device clipboard.
pub const MAX_CLIPBOARD_SET: usize = 4 * 1024;
/// Most bytes of clipboard text accepted from the emulator; the rest is cut.
pub const MAX_CLIPBOARD_GET: usize = 64 * 1024;
/// Largest clipboard answer decoded at all (the rest of the message is
/// refused before it is read into memory).
const CLIPBOARD_DECODE_LIMIT: usize = 1024 * 1024;
/// Saving or loading a snapshot can take a while.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(120);

/// One screen frame, RGB888 (three bytes per pixel, row by row).
#[derive(Clone, PartialEq, Eq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub seq: u32,
    pub rgb: Vec<u8>,
}

impl std::fmt::Debug for Frame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("seq", &self.seq)
            .field("rgb_len", &self.rgb.len())
            .finish()
    }
}

impl Frame {
    /// Builds a frame from untrusted parts: both sides must be 1..=8192 and
    /// `rgb.len()` must equal `width * height * 3`.
    pub fn validated(width: u32, height: u32, seq: u32, rgb: Vec<u8>) -> Result<Frame, EmuError> {
        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(EmuError::InvalidArgument(format!(
                "frame size {width}x{height} is outside 1..={MAX_DIMENSION}"
            )));
        }
        let expected = u64::from(width) * u64::from(height) * 3;
        if rgb.len() as u64 != expected {
            return Err(EmuError::InvalidArgument(format!(
                "frame has {} bytes, expected {expected}",
                rgb.len()
            )));
        }
        Ok(Frame {
            width,
            height,
            seq,
            rgb,
        })
    }
}

#[derive(Clone)]
struct AuthInterceptor(MetadataValue<Ascii>);

impl Interceptor for AuthInterceptor {
    fn call(&mut self, mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
        req.metadata_mut().insert("authorization", self.0.clone());
        Ok(req)
    }
}

type Service = InterceptedService<Channel, AuthInterceptor>;

/// A connected emulator controller.
#[derive(Clone)]
pub struct EmulatorClient {
    controller: EmulatorControllerClient<Service>,
    snapshots: SnapshotServiceClient<Service>,
}

impl std::fmt::Debug for EmulatorClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmulatorClient").finish_non_exhaustive()
    }
}

fn grpc_err(s: tonic::Status) -> EmuError {
    let msg: String = s.message().chars().take(200).collect();
    EmuError::Grpc(format!("{:?}: {msg}", s.code()))
}

async fn call<T>(
    limit: Duration,
    fut: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, EmuError> {
    tokio::time::timeout(limit, fut)
        .await
        .map_err(|_| EmuError::Deadline)?
        .map_err(grpc_err)
}

/// A clipboard call: a missing service and an oversize answer are told
/// apart from other failures (which may be transient).
async fn clipboard_call<T>(
    fut: impl Future<Output = Result<T, tonic::Status>>,
) -> Result<T, EmuError> {
    tokio::time::timeout(CALL_TIMEOUT, fut)
        .await
        .map_err(|_| EmuError::Deadline)?
        .map_err(|s| match s.code() {
            tonic::Code::Unimplemented | tonic::Code::NotFound => EmuError::ClipboardUnsupported,
            tonic::Code::OutOfRange => EmuError::ClipboardTooLarge,
            _ => grpc_err(s),
        })
}

impl EmulatorClient {
    /// Connects to `http://127.0.0.1:<grpc_port>` with the discovery-file token.
    pub async fn connect(grpc_port: u16, token: &str) -> Result<Self, EmuError> {
        let secret = Secret::new(token);
        if token.is_empty() {
            return Err(EmuError::InvalidArgument("the gRPC token is empty".into()));
        }
        let mut value: MetadataValue<Ascii> =
            format!("Bearer {}", secret.expose()).parse().map_err(|_| {
                EmuError::InvalidArgument("the gRPC token is not a valid header".into())
            })?;
        value.set_sensitive(true);
        let endpoint = Endpoint::from_shared(format!("http://127.0.0.1:{grpc_port}"))
            .map_err(|e| EmuError::Connect(e.to_string()))?
            .connect_timeout(CONNECT_TIMEOUT);
        let channel = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect())
            .await
            .map_err(|_| EmuError::Deadline)?
            .map_err(|e| EmuError::Connect(e.to_string()))?;
        let interceptor = AuthInterceptor(value);
        Ok(EmulatorClient {
            controller: EmulatorControllerClient::with_interceptor(
                channel.clone(),
                interceptor.clone(),
            ),
            snapshots: SnapshotServiceClient::with_interceptor(channel, interceptor),
        })
    }

    /// Streams screen frames as RGB888 at `width` x `height`. Frames whose
    /// byte length does not match are skipped.
    pub async fn stream_screen(
        &self,
        width: u32,
        height: u32,
    ) -> Result<impl Stream<Item = Result<Frame, EmuError>> + use<>, EmuError> {
        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
            return Err(EmuError::InvalidArgument(format!(
                "frame size must be 1..={MAX_DIMENSION} pixels"
            )));
        }
        let format = pb::ImageFormat {
            format: pb::image_format::ImgFormat::Rgb888 as i32,
            width,
            height,
            ..Default::default()
        };
        // tonic's default limit is 4 MiB; a frame at the requested size is bigger.
        let limit = (width as usize) * (height as usize) * 3 + FRAME_SLACK;
        let mut c = self.controller.clone().max_decoding_message_size(limit);
        let stream = call(CALL_TIMEOUT, c.stream_screenshot(format))
            .await?
            .into_inner();
        Ok(stream.filter_map(move |item| async move {
            match item {
                Err(s) => Some(Err(grpc_err(s))),
                Ok(img) => {
                    let (w, h) = img.format.as_ref().map_or((0, 0), |f| (f.width, f.height));
                    // The emulator may scale down, never up.
                    if w > width || h > height {
                        tracing::warn!("dropped a screen frame larger than requested");
                        return None;
                    }
                    match Frame::validated(w, h, img.seq, img.image) {
                        Ok(f) => Some(Ok(f)),
                        Err(e) => {
                            tracing::warn!("dropped a screen frame: {e}");
                            None
                        }
                    }
                }
            }
        }))
    }

    /// One screenshot as PNG bytes.
    pub async fn screenshot_png(&self) -> Result<Vec<u8>, EmuError> {
        let format = pb::ImageFormat {
            format: pb::image_format::ImgFormat::Png as i32,
            ..Default::default()
        };
        let mut c = self
            .controller
            .clone()
            .max_decoding_message_size(MAX_PNG_BYTES + FRAME_SLACK);
        let img = call(CALL_TIMEOUT, c.get_screenshot(format))
            .await?
            .into_inner()
            .image;
        if img.len() > MAX_PNG_BYTES || !img.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(EmuError::Grpc("the screenshot is not a valid PNG".into()));
        }
        Ok(img)
    }

    /// Sends a touch (`pressed`) or release at device pixel `x`, `y`.
    pub async fn send_touch(&self, x: i32, y: i32, pressed: bool) -> Result<(), EmuError> {
        let touch = pb::Touch {
            x,
            y,
            identifier: 0,
            pressure: if pressed { 1024 } else { 0 },
            ..Default::default()
        };
        let event = pb::TouchEvent {
            touches: vec![touch],
            display: 0,
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.send_touch(event)).await?;
        Ok(())
    }

    /// Scrolls with one wheel event: 120 is one notch, positive `dy` moves the
    /// content down (scrolls up).
    pub async fn send_wheel(&self, dx: i32, dy: i32) -> Result<(), EmuError> {
        let event = pb::WheelEvent { dx, dy, display: 0 };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.inject_wheel(futures::stream::iter([event]))).await?;
        Ok(())
    }

    /// Presses and releases a key.
    pub async fn send_key(&self, key: KeyPress) -> Result<(), EmuError> {
        let event = pb::KeyboardEvent {
            event_type: pb::keyboard_event::KeyEventType::Keypress as i32,
            key: key.key_name().to_string(),
            ..Default::default()
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.send_key(event)).await?;
        Ok(())
    }

    /// Types text into the focused field.
    pub async fn send_text(&self, text: &str) -> Result<(), EmuError> {
        let event = pb::KeyboardEvent {
            event_type: pb::keyboard_event::KeyEventType::Keypress as i32,
            text: text.to_string(),
            ..Default::default()
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.send_key(event)).await?;
        Ok(())
    }

    /// The device's primary clipboard text (untrusted). Text over
    /// [`MAX_CLIPBOARD_GET`] bytes is cut at a character boundary.
    pub async fn get_clipboard(&self) -> Result<String, EmuError> {
        let mut c = self
            .controller
            .clone()
            .max_decoding_message_size(CLIPBOARD_DECODE_LIMIT);
        let mut text = clipboard_call(c.get_clipboard(())).await?.into_inner().text;
        if text.len() > MAX_CLIPBOARD_GET {
            let mut end = MAX_CLIPBOARD_GET;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        Ok(text)
    }

    /// Sets the device's primary clipboard text: at most
    /// [`MAX_CLIPBOARD_SET`] bytes, no NUL. The caller makes sure the user
    /// asked for it; nothing here reads the host's clipboard.
    pub async fn set_clipboard(&self, text: &str) -> Result<(), EmuError> {
        if text.len() > MAX_CLIPBOARD_SET {
            return Err(EmuError::InvalidArgument(format!(
                "clipboard text is over {MAX_CLIPBOARD_SET} bytes"
            )));
        }
        if text.contains('\0') {
            return Err(EmuError::InvalidArgument(
                "clipboard text holds a NUL character".into(),
            ));
        }
        let mut c = self.controller.clone();
        clipboard_call(c.set_clipboard(pb::ClipData {
            text: text.to_string(),
        }))
        .await?;
        Ok(())
    }

    /// Rotates the virtual device (physical model ROTATION).
    pub async fn rotate(&self, o: Orientation) -> Result<(), EmuError> {
        let model = pb::PhysicalModelValue {
            target: pb::physical_model_value::PhysicalType::Rotation as i32,
            status: pb::physical_model_value::State::Ok as i32,
            value: Some(pb::ParameterValue {
                data: vec![0.0, 0.0, o.z_degrees()],
            }),
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_physical_model(model)).await?;
        Ok(())
    }

    /// The orientation the emulator's ROTATION sensor is in.
    pub async fn orientation(&self) -> Result<Orientation, EmuError> {
        let ask = pb::PhysicalModelValue {
            target: pb::physical_model_value::PhysicalType::Rotation as i32,
            ..Default::default()
        };
        let mut c = self.controller.clone();
        let model = call(CALL_TIMEOUT, c.get_physical_model(ask))
            .await?
            .into_inner();
        let z = model
            .value
            .and_then(|v| v.data.get(2).copied())
            .filter(|z| z.is_finite())
            .ok_or_else(|| EmuError::Grpc("the rotation sensor sent no angle".into()))?;
        Ok(Orientation::from_z_degrees(z))
    }

    /// Sets the device's location (`setGps`): 8 satellites, never a passive
    /// update. The fix is checked first.
    pub async fn set_gps(&self, fix: &GpsFix) -> Result<(), EmuError> {
        fix.check()?;
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_gps(fix.to_pb())).await?;
        Ok(())
    }

    /// Delivers an incoming SMS from `sender`.
    pub async fn send_sms(&self, sender: &str, text: &str) -> Result<PhoneResult, EmuError> {
        sim::check_sms(sender, text)?;
        let msg = pb::SmsMessage {
            src_address: sender.to_string(),
            text: text.to_string(),
        };
        let mut c = self.controller.clone();
        let r = call(CALL_TIMEOUT, c.send_sms(msg)).await?.into_inner();
        Ok(PhoneResult::from_pb(r.response))
    }

    /// A phone call action for `number`.
    pub async fn send_phone(&self, op: PhoneOp, number: &str) -> Result<PhoneResult, EmuError> {
        sim::check_phone_number(number)?;
        let msg = pb::PhoneCall {
            operation: op.to_pb() as i32,
            number: number.to_string(),
        };
        let mut c = self.controller.clone();
        let r = call(CALL_TIMEOUT, c.send_phone(msg)).await?.into_inner();
        Ok(PhoneResult::from_pb(r.response))
    }

    /// Sets the device's own phone number.
    pub async fn set_phone_number(&self, number: &str) -> Result<PhoneResult, EmuError> {
        sim::check_phone_number(number)?;
        let msg = pb::PhoneNumber {
            number: number.to_string(),
        };
        let mut c = self.controller.clone();
        let r = call(CALL_TIMEOUT, c.set_phone_number(msg))
            .await?
            .into_inner();
        Ok(PhoneResult::from_pb(r.response))
    }

    /// Puts finger `id` (1 to 10) on the sensor, or lifts it.
    pub async fn send_fingerprint(&self, touching: bool, id: u8) -> Result<(), EmuError> {
        sim::check_finger(id)?;
        let msg = pb::Fingerprint {
            is_touching: touching,
            touch_id: i32::from(id),
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.send_fingerprint(msg)).await?;
        Ok(())
    }

    /// The emulated battery's state.
    pub async fn get_battery(&self) -> Result<BatteryState, EmuError> {
        let mut c = self.controller.clone();
        let b = call(CALL_TIMEOUT, c.get_battery(())).await?.into_inner();
        BatteryState::from_pb(&b)
    }

    /// Sets the whole battery state at once.
    pub async fn set_battery(&self, s: &BatteryState) -> Result<(), EmuError> {
        let msg = s.to_pb()?;
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_battery(msg)).await?;
        Ok(())
    }

    /// Sets a physical model target: three finite values for ROTATION, one
    /// for the others.
    pub async fn set_physical_model(
        &self,
        t: SensorTarget,
        values: &[f32],
    ) -> Result<(), EmuError> {
        t.check_values(values)?;
        let model = pb::PhysicalModelValue {
            target: t.to_pb() as i32,
            status: pb::physical_model_value::State::Ok as i32,
            value: Some(pb::ParameterValue {
                data: values.to_vec(),
            }),
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_physical_model(model)).await?;
        Ok(())
    }

    /// A physical model target's values; `None` when the emulator answers a
    /// status other than OK (no such sensor, as a hinge on a phone).
    pub async fn get_physical_model(&self, t: SensorTarget) -> Result<Option<Vec<f32>>, EmuError> {
        let ask = pb::PhysicalModelValue {
            target: t.to_pb() as i32,
            ..Default::default()
        };
        let mut c = self.controller.clone();
        let model = call(CALL_TIMEOUT, c.get_physical_model(ask))
            .await?
            .into_inner();
        sim::model_values(model)
    }

    /// Sets a foldable's posture.
    pub async fn set_posture(&self, p: Posture) -> Result<(), EmuError> {
        let msg = pb::Posture {
            value: p.to_pb() as i32,
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_posture(msg)).await?;
        Ok(())
    }

    /// Whether Android has finished booting.
    pub async fn is_booted(&self) -> Result<bool, EmuError> {
        let mut c = self.controller.clone();
        Ok(call(CALL_TIMEOUT, c.get_status(()))
            .await?
            .into_inner()
            .booted)
    }

    /// Asks the emulator to shut down cleanly.
    pub async fn shutdown(&self) -> Result<(), EmuError> {
        let state = pb::VmRunState {
            state: pb::vm_run_state::RunState::Shutdown as i32,
        };
        let mut c = self.controller.clone();
        call(CALL_TIMEOUT, c.set_vm_state(state)).await?;
        Ok(())
    }

    /// Saves a quick-boot style snapshot under `name`.
    pub async fn save_snapshot(&self, name: &str) -> Result<(), EmuError> {
        let mut c = self.snapshots.clone();
        let r = call(SNAPSHOT_TIMEOUT, c.save_snapshot(snapshot_package(name)?)).await?;
        snapshot_result(r.into_inner())
    }

    /// Loads the snapshot `name`.
    pub async fn load_snapshot(&self, name: &str) -> Result<(), EmuError> {
        let mut c = self.snapshots.clone();
        let r = call(SNAPSHOT_TIMEOUT, c.load_snapshot(snapshot_package(name)?)).await?;
        snapshot_result(r.into_inner())
    }

    /// Deletes the snapshot `name`.
    pub async fn delete_snapshot(&self, name: &str) -> Result<(), EmuError> {
        let mut c = self.snapshots.clone();
        let r = call(CALL_TIMEOUT, c.delete_snapshot(snapshot_package(name)?)).await?;
        snapshot_result(r.into_inner())
    }

    /// Names of all snapshots of the running device.
    pub async fn list_snapshots(&self) -> Result<Vec<String>, EmuError> {
        let filter = pb::SnapshotFilter {
            status_filter: pb::snapshot_filter::LoadStatus::All as i32,
        };
        let mut c = self.snapshots.clone();
        let list = call(CALL_TIMEOUT, c.list_snapshots(filter))
            .await?
            .into_inner();
        Ok(list.snapshots.into_iter().map(|s| s.snapshot_id).collect())
    }
}

fn snapshot_package(name: &str) -> Result<pb::SnapshotPackage, EmuError> {
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(EmuError::InvalidArgument("invalid snapshot name".into()));
    }
    Ok(pb::SnapshotPackage {
        snapshot_id: name.to_string(),
        ..Default::default()
    })
}

fn snapshot_result(p: pb::SnapshotPackage) -> Result<(), EmuError> {
    if p.success {
        return Ok(());
    }
    let msg: String = String::from_utf8_lossy(&p.err).chars().take(200).collect();
    Err(EmuError::Grpc(format!("snapshot operation failed: {msg}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_validation_accepts_exact_length() {
        let f = Frame::validated(2, 3, 7, vec![0; 18]).unwrap();
        assert_eq!((f.width, f.height, f.seq, f.rgb.len()), (2, 3, 7, 18));
    }

    #[test]
    fn frame_validation_rejects_bad_length() {
        assert!(Frame::validated(2, 3, 0, vec![0; 17]).is_err());
        assert!(Frame::validated(2, 3, 0, vec![0; 19]).is_err());
        assert!(Frame::validated(2, 3, 0, vec![]).is_err());
    }

    #[test]
    fn frame_validation_rejects_bad_dimensions() {
        assert!(Frame::validated(0, 3, 0, vec![]).is_err());
        assert!(Frame::validated(3, 0, 0, vec![]).is_err());
        assert!(Frame::validated(8193, 1, 0, vec![0; 8193 * 3]).is_err());
        assert!(Frame::validated(1, 8193, 0, vec![0; 8193 * 3]).is_err());
        assert!(Frame::validated(u32::MAX, u32::MAX, 0, vec![0; 3]).is_err());
        assert!(Frame::validated(8192, 1, 0, vec![0; 8192 * 3]).is_ok());
    }

    #[test]
    fn frame_debug_hides_pixels() {
        let f = Frame::validated(1, 1, 0, vec![1, 2, 3]).unwrap();
        let s = format!("{f:?}");
        assert!(s.contains("rgb_len") && !s.contains("[1, 2, 3]"));
    }

    #[test]
    fn snapshot_names_are_checked() {
        assert!(snapshot_package("clean").is_ok());
        assert!(snapshot_package("").is_err());
        assert!(snapshot_package("a\nb").is_err());
    }
}
