//! An in-process fake emulator gRPC server: checks the bearer token,
//! records the calls it receives and serves a few canned answers.

use aemu_emulator::pb;
use aemu_emulator::pb::emulator_controller_server::{EmulatorController, EmulatorControllerServer};
use aemu_emulator::pb::physical_model_value::{PhysicalType, State as ModelState};
use aemu_emulator::pb::snapshot_service_server::{SnapshotService, SnapshotServiceServer};
use futures::{Stream, StreamExt};
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tonic::codegen::tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

pub type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

/// Physical model targets (`PhysicalType` as i32) to their status
/// (`State` as i32) and values.
pub type PhysicalModels = HashMap<i32, (i32, Vec<f32>)>;

/// Smallest valid PNG header; the client only checks the signature.
pub const FAKE_PNG: &[u8] = b"\x89PNG\r\n\x1a\nrest";

#[derive(Clone)]
pub struct Fake {
    pub log: Arc<Mutex<Vec<String>>>,
    pub snapshots: Arc<Mutex<Vec<String>>>,
    /// When set, stream frames one pixel wider than requested.
    pub oversize: Arc<std::sync::atomic::AtomicBool>,
    /// When set, screen streams stay open after their frames (like a still
    /// screen on a real emulator); otherwise they end.
    pub hold_streams: Arc<std::sync::atomic::AtomicBool>,
    /// Milliseconds each touch reply is held back (a busy emulator).
    pub touch_delay_ms: Arc<std::sync::atomic::AtomicU64>,
    /// Milliseconds each wheel reply is held back.
    pub wheel_delay_ms: Arc<std::sync::atomic::AtomicU64>,
    /// When set, physical model changes (rotations) fail after being logged.
    pub fail_physical_model: Arc<std::sync::atomic::AtomicBool>,
    /// The ROTATION sensor's z angle (degrees): set by `setPhysicalModel`,
    /// read by `getPhysicalModel`.
    pub rotation_z: Arc<Mutex<f32>>,
    /// The device clipboard: set by `setClipboard`, read by `getClipboard`.
    pub clipboard: Arc<Mutex<String>>,
    /// When set, clipboard calls fail (an image without a clipboard service).
    pub fail_clipboard: Arc<std::sync::atomic::AtomicBool>,
    /// When set, `setClipboard` answers but the text is not kept.
    pub drop_clipboard_sets: Arc<std::sync::atomic::AtomicBool>,
    /// When set, clipboard calls fail with a transient error (Unavailable).
    pub transient_clipboard_error: Arc<std::sync::atomic::AtomicBool>,
    /// The `PhoneResponse` code `sendSms`, `sendPhone` and `setPhoneNumber`
    /// answer (default OK).
    pub phone_response: Arc<Mutex<i32>>,
    /// The battery: set by `setBattery`, read by `getBattery`.
    pub battery: Arc<Mutex<pb::BatteryState>>,
    /// Physical model targets (`PhysicalType` as i32) to their status and
    /// values: set by `setPhysicalModel`, read by `getPhysicalModel`; a
    /// target that isn't here answers `NO_SERVICE`. Seeded with ROTATION,
    /// whose z angle stays in [`Fake::rotation_z`].
    pub physical: Arc<Mutex<PhysicalModels>>,
    /// The last fix `setGps` received, read by `getGps`.
    pub gps: Arc<Mutex<Option<pb::GpsState>>>,
}

impl Default for Fake {
    fn default() -> Self {
        let rotation = (
            PhysicalType::Rotation as i32,
            (ModelState::Ok as i32, vec![0.0, 0.0, 0.0]),
        );
        Fake {
            log: Arc::default(),
            snapshots: Arc::default(),
            oversize: Arc::default(),
            hold_streams: Arc::default(),
            touch_delay_ms: Arc::default(),
            wheel_delay_ms: Arc::default(),
            fail_physical_model: Arc::default(),
            rotation_z: Arc::default(),
            clipboard: Arc::default(),
            fail_clipboard: Arc::default(),
            drop_clipboard_sets: Arc::default(),
            transient_clipboard_error: Arc::default(),
            phone_response: Arc::new(Mutex::new(pb::phone_response::Response::Ok as i32)),
            // What a fresh emulator reports: on AC, full and healthy.
            battery: Arc::new(Mutex::new(pb::BatteryState {
                has_battery: true,
                is_present: true,
                charger: pb::battery_state::BatteryCharger::Ac as i32,
                charge_level: 100,
                health: pb::battery_state::BatteryHealth::Good as i32,
                status: pb::battery_state::BatteryStatus::Charging as i32,
            })),
            physical: Arc::new(Mutex::new(HashMap::from([rotation]))),
            gps: Arc::default(),
        }
    }
}

impl Fake {
    fn record(&self, entry: String) {
        if let Ok(mut l) = self.log.lock() {
            l.push(entry);
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.log.lock().map(|l| l.clone()).unwrap_or_default()
    }

    fn phone_reply(&self) -> Result<Response<pb::PhoneResponse>, Status> {
        let response = self.phone_response.lock().map(|r| *r).unwrap_or_default();
        Ok(Response::new(pb::PhoneResponse { response }))
    }
}

/// Starts the fake on `127.0.0.1:0`; returns its port and the shared state.
pub async fn start(token: &str) -> (u16, Fake, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake emulator");
    let port = listener.local_addr().expect("local addr").port();
    let fake = Fake::default();
    let expected = format!("Bearer {token}");
    let check = move |req: Request<()>| -> Result<Request<()>, Status> {
        match req.metadata().get("authorization") {
            Some(v) if v.as_bytes() == expected.as_bytes() => Ok(req),
            _ => Err(Status::unauthenticated("bad or missing token")),
        }
    };
    let controller = EmulatorControllerServer::with_interceptor(fake.clone(), check.clone());
    let snapshots = SnapshotServiceServer::with_interceptor(fake.clone(), check);
    let task = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(controller)
            .add_service(snapshots)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (port, fake, task)
}

fn image(width: u32, height: u32, seq: u32, bytes: usize) -> pb::Image {
    pb::Image {
        format: Some(pb::ImageFormat {
            width,
            height,
            ..Default::default()
        }),
        image: vec![seq as u8; bytes],
        seq,
        ..Default::default()
    }
}

#[tonic::async_trait]
impl EmulatorController for Fake {
    type streamSensorStream = BoxStream<pb::SensorValue>;
    type streamPhysicalModelStream = BoxStream<pb::PhysicalModelValue>;
    type streamClipboardStream = BoxStream<pb::ClipData>;
    type streamScreenshotStream = BoxStream<pb::Image>;
    type streamAudioStream = BoxStream<pb::AudioPacket>;
    type streamLogcatStream = BoxStream<pb::LogMessage>;
    type streamNotificationStream = BoxStream<pb::Notification>;

    async fn get_status(&self, _r: Request<()>) -> Result<Response<pb::EmulatorStatus>, Status> {
        Ok(Response::new(pb::EmulatorStatus {
            booted: true,
            ..Default::default()
        }))
    }

    async fn get_screenshot(
        &self,
        r: Request<pb::ImageFormat>,
    ) -> Result<Response<pb::Image>, Status> {
        self.record(format!("get_screenshot format={}", r.get_ref().format));
        Ok(Response::new(pb::Image {
            image: FAKE_PNG.to_vec(),
            ..Default::default()
        }))
    }

    async fn stream_screenshot(
        &self,
        r: Request<pb::ImageFormat>,
    ) -> Result<Response<Self::streamScreenshotStream>, Status> {
        let f = r.into_inner();
        self.record(format!(
            "stream_screenshot format={} {}x{}",
            f.format, f.width, f.height
        ));
        let (w, h) = if self.oversize.load(std::sync::atomic::Ordering::SeqCst) {
            (f.width + 1, f.height)
        } else {
            (f.width, f.height)
        };
        let n = (w * h * 3) as usize;
        // One truncated frame (must be dropped), then three good ones.
        let items = vec![
            Ok(image(w, h, 0, n - 1)),
            Ok(image(w, h, 1, n)),
            Ok(image(w, h, 2, n)),
            Ok(image(w, h, 3, n)),
        ];
        let frames = futures::stream::iter(items);
        if self.hold_streams.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(Response::new(
                frames.chain(futures::stream::pending()).boxed(),
            ))
        } else {
            Ok(Response::new(frames.boxed()))
        }
    }

    async fn send_touch(&self, r: Request<pb::TouchEvent>) -> Result<Response<()>, Status> {
        let t = r.get_ref().touches.first().cloned().unwrap_or_default();
        self.record(format!(
            "send_touch {} {} pressure={}",
            t.x, t.y, t.pressure
        ));
        let delay = self
            .touch_delay_ms
            .load(std::sync::atomic::Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
        }
        Ok(Response::new(()))
    }

    async fn send_key(&self, r: Request<pb::KeyboardEvent>) -> Result<Response<()>, Status> {
        let k = r.into_inner();
        self.record(format!(
            "send_key key={:?} text={:?} type={}",
            k.key, k.text, k.event_type
        ));
        Ok(Response::new(()))
    }

    async fn set_physical_model(
        &self,
        r: Request<pb::PhysicalModelValue>,
    ) -> Result<Response<()>, Status> {
        let m = r.into_inner();
        let data = m.value.map(|v| v.data).unwrap_or_default();
        self.record(format!("set_physical_model target={} {:?}", m.target, data));
        if self
            .fail_physical_model
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(Status::unavailable("sensor busy"));
        }
        if m.target == PhysicalType::Rotation as i32
            && let (Some(z), Ok(mut at)) = (data.get(2), self.rotation_z.lock())
        {
            *at = *z;
        }
        if let Ok(mut p) = self.physical.lock() {
            p.insert(m.target, (ModelState::Ok as i32, data));
        }
        Ok(Response::new(()))
    }

    async fn set_vm_state(&self, r: Request<pb::VmRunState>) -> Result<Response<()>, Status> {
        self.record(format!("set_vm_state {}", r.get_ref().state));
        Ok(Response::new(()))
    }

    async fn stream_sensor(
        &self,
        _request: tonic::Request<pb::SensorValue>,
    ) -> Result<tonic::Response<Self::streamSensorStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_sensor(
        &self,
        _request: tonic::Request<pb::SensorValue>,
    ) -> Result<tonic::Response<pb::SensorValue>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_sensor(
        &self,
        _request: tonic::Request<pb::SensorValue>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_physical_model(
        &self,
        r: Request<pb::PhysicalModelValue>,
    ) -> Result<Response<pb::PhysicalModelValue>, Status> {
        let target = r.into_inner().target;
        self.record(format!("get_physical_model target={target}"));
        let known = self
            .physical
            .lock()
            .ok()
            .and_then(|p| p.get(&target).cloned());
        let Some((status, mut data)) = known else {
            return Ok(Response::new(pb::PhysicalModelValue {
                target,
                status: ModelState::NoService as i32,
                value: None,
            }));
        };
        // ROTATION's z angle lives in `rotation_z`, which tests set directly.
        if target == PhysicalType::Rotation as i32
            && let (Some(at), Ok(z)) = (data.get_mut(2), self.rotation_z.lock())
        {
            *at = *z;
        }
        Ok(Response::new(pb::PhysicalModelValue {
            target,
            status,
            value: Some(pb::ParameterValue { data }),
        }))
    }

    async fn stream_physical_model(
        &self,
        _request: tonic::Request<pb::PhysicalModelValue>,
    ) -> Result<tonic::Response<Self::streamPhysicalModelStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_clipboard(
        &self,
        request: tonic::Request<pb::ClipData>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let text = request.into_inner().text;
        // Only the size is logged: the text never goes into a log.
        self.record(format!("set_clipboard len={}", text.len()));
        if self
            .fail_clipboard
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(tonic::Status::unimplemented("no clipboard service"));
        }
        if self
            .transient_clipboard_error
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(tonic::Status::unavailable("busy"));
        }
        if !self
            .drop_clipboard_sets
            .load(std::sync::atomic::Ordering::SeqCst)
            && let Ok(mut c) = self.clipboard.lock()
        {
            *c = text;
        }
        Ok(tonic::Response::new(()))
    }

    async fn get_clipboard(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::ClipData>, tonic::Status> {
        self.record("get_clipboard".to_string());
        if self
            .fail_clipboard
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(tonic::Status::unimplemented("no clipboard service"));
        }
        if self
            .transient_clipboard_error
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(tonic::Status::unavailable("busy"));
        }
        let text = self.clipboard.lock().map(|c| c.clone()).unwrap_or_default();
        Ok(tonic::Response::new(pb::ClipData { text }))
    }

    async fn stream_clipboard(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<Self::streamClipboardStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_battery(
        &self,
        request: tonic::Request<pb::BatteryState>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let b = request.into_inner();
        self.record(format!(
            "set_battery has={} present={} charger={} level={} health={} status={}",
            b.has_battery, b.is_present, b.charger, b.charge_level, b.health, b.status
        ));
        if let Ok(mut at) = self.battery.lock() {
            *at = b;
        }
        Ok(Response::new(()))
    }

    async fn get_battery(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::BatteryState>, tonic::Status> {
        self.record("get_battery".to_string());
        let b = self.battery.lock().map(|b| *b).unwrap_or_default();
        Ok(Response::new(b))
    }

    async fn set_gps(
        &self,
        request: tonic::Request<pb::GpsState>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let g = request.into_inner();
        self.record(format!(
            "set_gps lat={} lon={} alt={} speed={} bearing={} sats={} passive={}",
            g.latitude, g.longitude, g.altitude, g.speed, g.bearing, g.satellites, g.passive_update
        ));
        if let Ok(mut at) = self.gps.lock() {
            *at = Some(g);
        }
        Ok(Response::new(()))
    }

    async fn get_gps(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::GpsState>, tonic::Status> {
        self.record("get_gps".to_string());
        let g = self.gps.lock().ok().and_then(|g| *g).unwrap_or_default();
        Ok(Response::new(g))
    }

    async fn send_fingerprint(
        &self,
        request: tonic::Request<pb::Fingerprint>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let f = request.into_inner();
        self.record(format!(
            "send_fingerprint touching={} id={}",
            f.is_touching, f.touch_id
        ));
        Ok(Response::new(()))
    }

    async fn send_mouse(
        &self,
        _request: tonic::Request<pb::MouseEvent>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn inject_wheel(
        &self,
        request: tonic::Request<tonic::Streaming<pb::WheelEvent>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        let mut events = request.into_inner();
        while let Some(w) = events.message().await? {
            self.record(format!(
                "inject_wheel dx={} dy={} display={}",
                w.dx, w.dy, w.display
            ));
            let delay = self
                .wheel_delay_ms
                .load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
        Ok(Response::new(()))
    }

    async fn stream_input_event(
        &self,
        _request: tonic::Request<tonic::Streaming<pb::InputEvent>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn send_phone(
        &self,
        request: tonic::Request<pb::PhoneCall>,
    ) -> Result<tonic::Response<pb::PhoneResponse>, tonic::Status> {
        let p = request.into_inner();
        // Numbers are user data: only their length is recorded.
        self.record(format!(
            "send_phone op={} number_len={}",
            p.operation,
            p.number.len()
        ));
        self.phone_reply()
    }

    async fn send_sms(
        &self,
        request: tonic::Request<pb::SmsMessage>,
    ) -> Result<tonic::Response<pb::PhoneResponse>, tonic::Status> {
        let m = request.into_inner();
        // The sender and the text are user data: only their lengths are recorded.
        self.record(format!(
            "send_sms sender_len={} text_len={}",
            m.src_address.len(),
            m.text.len()
        ));
        self.phone_reply()
    }

    async fn set_phone_number(
        &self,
        request: tonic::Request<pb::PhoneNumber>,
    ) -> Result<tonic::Response<pb::PhoneResponse>, tonic::Status> {
        let n = request.into_inner();
        self.record(format!("set_phone_number len={}", n.number.len()));
        self.phone_reply()
    }

    async fn stream_audio(
        &self,
        _request: tonic::Request<pb::AudioFormat>,
    ) -> Result<tonic::Response<Self::streamAudioStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn inject_audio(
        &self,
        _request: tonic::Request<tonic::Streaming<pb::AudioPacket>>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_logcat(
        &self,
        _request: tonic::Request<pb::LogMessage>,
    ) -> Result<tonic::Response<pb::LogMessage>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn stream_logcat(
        &self,
        _request: tonic::Request<pb::LogMessage>,
    ) -> Result<tonic::Response<Self::streamLogcatStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_vm_state(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::VmRunState>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_display_configurations(
        &self,
        _request: tonic::Request<pb::DisplayConfigurations>,
    ) -> Result<tonic::Response<pb::DisplayConfigurations>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_display_configurations(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::DisplayConfigurations>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn stream_notification(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<Self::streamNotificationStream>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn rotate_virtual_scene_camera(
        &self,
        _request: tonic::Request<pb::RotationRadian>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_virtual_scene_camera_velocity(
        &self,
        _request: tonic::Request<pb::Velocity>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_posture(
        &self,
        request: tonic::Request<pb::Posture>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        self.record(format!("set_posture value={}", request.get_ref().value));
        Ok(Response::new(()))
    }

    async fn get_brightness(
        &self,
        _request: tonic::Request<pb::BrightnessValue>,
    ) -> Result<tonic::Response<pb::BrightnessValue>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_brightness(
        &self,
        _request: tonic::Request<pb::BrightnessValue>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_display_mode(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::DisplayMode>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_display_mode(
        &self,
        _request: tonic::Request<pb::DisplayMode>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn set_xr_options(
        &self,
        _request: tonic::Request<pb::XrOptions>,
    ) -> Result<tonic::Response<()>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }

    async fn get_xr_options(
        &self,
        _request: tonic::Request<()>,
    ) -> Result<tonic::Response<pb::XrOptions>, tonic::Status> {
        Err(tonic::Status::unimplemented(
            "not part of the fake emulator",
        ))
    }
}

fn done(id: String, success: bool) -> Result<Response<pb::SnapshotPackage>, Status> {
    Ok(Response::new(pb::SnapshotPackage {
        snapshot_id: id,
        success,
        err: if success {
            vec![]
        } else {
            b"no such snapshot".to_vec()
        },
        ..Default::default()
    }))
}

#[tonic::async_trait]
impl SnapshotService for Fake {
    type PullSnapshotStream = BoxStream<pb::SnapshotPackage>;

    async fn list_snapshots(
        &self,
        _r: Request<pb::SnapshotFilter>,
    ) -> Result<Response<pb::SnapshotList>, Status> {
        let names = self.snapshots.lock().map(|s| s.clone()).unwrap_or_default();
        Ok(Response::new(pb::SnapshotList {
            snapshots: names
                .into_iter()
                .map(|n| pb::SnapshotDetails {
                    snapshot_id: n,
                    ..Default::default()
                })
                .collect(),
        }))
    }

    async fn save_snapshot(
        &self,
        r: Request<pb::SnapshotPackage>,
    ) -> Result<Response<pb::SnapshotPackage>, Status> {
        let id = r.into_inner().snapshot_id;
        self.record(format!("save_snapshot {id}"));
        if let Ok(mut s) = self.snapshots.lock() {
            s.push(id.clone());
        }
        done(id, true)
    }

    async fn load_snapshot(
        &self,
        r: Request<pb::SnapshotPackage>,
    ) -> Result<Response<pb::SnapshotPackage>, Status> {
        let id = r.into_inner().snapshot_id;
        self.record(format!("load_snapshot {id}"));
        let known = self
            .snapshots
            .lock()
            .map(|s| s.contains(&id))
            .unwrap_or(false);
        done(id, known)
    }

    async fn delete_snapshot(
        &self,
        r: Request<pb::SnapshotPackage>,
    ) -> Result<Response<pb::SnapshotPackage>, Status> {
        let id = r.into_inner().snapshot_id;
        self.record(format!("delete_snapshot {id}"));
        let mut known = false;
        if let Ok(mut s) = self.snapshots.lock() {
            known = s.contains(&id);
            s.retain(|n| *n != id);
        }
        done(id, known)
    }

    async fn pull_snapshot(
        &self,
        _r: Request<pb::SnapshotPackage>,
    ) -> Result<Response<Self::PullSnapshotStream>, Status> {
        Err(Status::unimplemented("not part of the fake emulator"))
    }

    async fn push_snapshot(
        &self,
        _r: Request<tonic::Streaming<pb::SnapshotPackage>>,
    ) -> Result<Response<pb::SnapshotPackage>, Status> {
        Err(Status::unimplemented("not part of the fake emulator"))
    }

    async fn track_process(
        &self,
        _r: Request<pb::IceboxTarget>,
    ) -> Result<Response<pb::IceboxTarget>, Status> {
        Err(Status::unimplemented("not part of the fake emulator"))
    }

    async fn update_snapshot(
        &self,
        _r: Request<pb::SnapshotUpdateDescription>,
    ) -> Result<Response<pb::SnapshotDetails>, Status> {
        Err(Status::unimplemented("not part of the fake emulator"))
    }

    async fn get_screenshot(
        &self,
        _r: Request<pb::SnapshotId>,
    ) -> Result<Response<pb::SnapshotScreenshotFile>, Status> {
        Err(Status::unimplemented("not part of the fake emulator"))
    }
}
