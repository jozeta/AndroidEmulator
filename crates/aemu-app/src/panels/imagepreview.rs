//! The Traffic inspector's image preview: a PNG or JPEG response body
//! decoded only when the user clicks "Show image", on a worker thread, with
//! hard limits (16 MiB in, 4096 × 4096 pixels, 64 MiB while decoding). The
//! body is untrusted network data; other image types show facts only.

use aemu_core::{BodyForm, FlowId, FlowStore, Side};
use egui::ColorImage;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};

/// The largest body decoded.
pub const MAX_INPUT: usize = 16 * 1024 * 1024;
/// The widest and tallest image decoded.
pub const MAX_SIDE: u32 = 4096;
/// The most the decoder may allocate.
pub const MAX_DECODE: u64 = 64 * 1024 * 1024;

pub const TOO_LARGE_INPUT: &str = "The image is larger than 16 MiB, so it isn't shown";
pub const TOO_LARGE_PIXELS: &str = "The image is larger than 4096 × 4096 pixels, so it isn't shown";
pub const NOT_SUPPORTED: &str = "Only PNG and JPEG images are shown";
pub const DAMAGED: &str = "The image couldn't be decoded";
pub const GONE: &str = super::inspector::GONE;

/// `bytes` (a PNG or JPEG) as an image to draw, within the limits; the
/// reason when not.
pub fn decode_preview(bytes: &[u8]) -> Result<ColorImage, &'static str> {
    use image::{ImageFormat, ImageReader, Limits};
    use std::io::Cursor;
    if bytes.len() > MAX_INPUT {
        return Err(TOO_LARGE_INPUT);
    }
    // The format comes from the bytes (never the content type), and only
    // the two decoders built in are tried.
    let format = match image::guess_format(bytes) {
        Ok(f @ (ImageFormat::Png | ImageFormat::Jpeg)) => f,
        _ => return Err(NOT_SUPPORTED),
    };
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE);
    // The header alone first: a huge image is refused before any pixel
    // buffer is made.
    let mut header = ImageReader::with_format(Cursor::new(bytes), format);
    header.limits(limits.clone());
    let (w, h) = match header.into_dimensions() {
        Ok(d) => d,
        Err(image::ImageError::Limits(_)) => return Err(TOO_LARGE_PIXELS),
        Err(_) => return Err(DAMAGED),
    };
    if w > MAX_SIDE || h > MAX_SIDE {
        return Err(TOO_LARGE_PIXELS);
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits);
    let decoded = match reader.decode() {
        Ok(d) => d,
        Err(image::ImageError::Limits(_)) => return Err(TOO_LARGE_PIXELS),
        Err(_) => return Err(DAMAGED),
    };
    let rgba = decoded.into_rgba8();
    let size = [rgba.width() as usize, rgba.height() as usize];
    Ok(ColorImage::from_rgba_unmultiplied(size, rgba.as_raw()))
}

/// A preview being decoded on a worker thread.
#[derive(Debug)]
pub struct PreviewJob {
    rx: Receiver<Result<ColorImage, &'static str>>,
}

impl PreviewJob {
    /// Reads the body (`form` of `side` of flow `id`, at most
    /// [`MAX_INPUT`] + 1 bytes) and decodes it on a new thread; `wake` is
    /// called when the result is there.
    pub fn spawn(
        store: Arc<FlowStore>,
        id: FlowId,
        side: Side,
        form: BodyForm,
        wake: impl Fn() + Send + 'static,
    ) -> PreviewJob {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = match store.body(id, side, form, 0, MAX_INPUT + 1) {
                Some(bytes) => decode_preview(&bytes),
                None => Err(GONE),
            };
            let _ = tx.send(result);
            wake();
        });
        PreviewJob { rx }
    }

    /// The result, once it is there.
    pub fn poll(&mut self) -> Option<Result<ColorImage, &'static str>> {
        match self.rx.try_recv() {
            Ok(r) => Some(r),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(DAMAGED)),
        }
    }

    /// Waits for the result (tests).
    #[cfg(test)]
    pub fn wait(&mut self) -> Result<ColorImage, &'static str> {
        self.rx.recv().unwrap_or(Err(DAMAGED))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CRC-32 (IEEE) of `bytes`, for hand-made PNG chunks.
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    /// A PNG signature and IHDR chunk claiming `w` × `h` RGBA pixels (no
    /// pixel data).
    fn png_header(w: u32, h: u32) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut chunk = b"IHDR".to_vec();
        chunk.extend_from_slice(&w.to_be_bytes());
        chunk.extend_from_slice(&h.to_be_bytes());
        chunk.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&crc32(&chunk).to_be_bytes());
        out
    }

    fn encoded(format: image::ImageFormat, w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbImage::from_fn(w, h, |x, y| {
            image::Rgb([(x % 6) as u8 * 40, (y % 4) as u8 * 60, 90])
        });
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, format).expect("encode");
        out.into_inner()
    }

    #[test]
    fn image_preview_respects_limits() {
        // A header claiming 100 000 × 100 000 is refused before decoding.
        assert_eq!(
            decode_preview(&png_header(100_000, 100_000)).err(),
            Some(TOO_LARGE_PIXELS)
        );
        assert_eq!(
            decode_preview(&png_header(4097, 10)).err(),
            Some(TOO_LARGE_PIXELS)
        );
        // More than 16 MiB in is refused without looking at it.
        let mut big = encoded(image::ImageFormat::Png, 2, 2);
        big.resize(MAX_INPUT + 1, 0);
        assert_eq!(decode_preview(&big).err(), Some(TOO_LARGE_INPUT));
        // Not an image we decode; a damaged one.
        assert_eq!(decode_preview(b"GIF89a....").err(), Some(NOT_SUPPORTED));
        assert_eq!(decode_preview(b"hello").err(), Some(NOT_SUPPORTED));
        let mut cut = encoded(image::ImageFormat::Png, 8, 8);
        cut.truncate(cut.len() - 20);
        assert_eq!(decode_preview(&cut).err(), Some(DAMAGED));
    }

    #[test]
    fn jpeg_and_png_decode() {
        for format in [image::ImageFormat::Png, image::ImageFormat::Jpeg] {
            let img = decode_preview(&encoded(format, 5, 3)).expect("decodes");
            assert_eq!(img.resolution(), [5, 3], "{format:?}");
            assert_eq!(img.pixels().len(), 15);
        }
        // At the limit it still decodes.
        let edge = decode_preview(&encoded(image::ImageFormat::Png, MAX_SIDE, 1)).expect("edge");
        assert_eq!(edge.resolution(), [MAX_SIDE as usize, 1]);
    }

    #[test]
    fn preview_runs_on_a_worker_and_wakes_the_ui() {
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(FlowStore::new(
            dir.path().join("spill"),
            aemu_core::StoreLimits::default(),
        ));
        let id = store.begin(
            aemu_core::NewFlow {
                started: aemu_core::OffsetDateTime::UNIX_EPOCH,
                device: "d".into(),
                conn: 1,
                method: "GET".into(),
                scheme: "https".into(),
                host: "img.test".into(),
                path: "/a.png".into(),
                protocol: None,
                transport: aemu_core::Transport::Tcp,
                origin: aemu_core::Origin::Device,
            },
            vec![],
        );
        let mut sink = store.body_sink(id, Side::Response);
        sink.write(&encoded(image::ImageFormat::Png, 4, 4));
        sink.close();
        // The worker sends the result, then wakes the UI: `wait` can return
        // before the wake, so the wake is waited for on its own.
        let (woke_tx, woke_rx) = std::sync::mpsc::channel::<()>();
        let woke_tx = std::sync::Mutex::new(woke_tx);
        let mut job = PreviewJob::spawn(
            Arc::clone(&store),
            id,
            Side::Response,
            BodyForm::Raw,
            move || {
                let _ = woke_tx.lock().map(|tx| tx.send(()));
            },
        );
        assert_eq!(job.wait().expect("decoded").resolution(), [4, 4]);
        assert!(
            woke_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .is_ok()
        );
        // A flow that is gone says so.
        let mut gone = PreviewJob::spawn(store, FlowId(999), Side::Response, BodyForm::Raw, || {});
        assert_eq!(gone.wait().err(), Some(GONE));
    }
}
