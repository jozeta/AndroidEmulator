//! Latest screen frame per device, shared with the UI.
//!
//! Frames do not travel through the event channel (it is unbounded and the UI
//! may fall behind). The stream task stores each frame here, replacing the
//! previous one, and sends `Event::FrameReady(id)` only when the UI has read
//! the frame before; so at most one `FrameReady` per device is pending.
//!
//! **UI contract:** call [`FrameStore::latest`] for every `FrameReady(id)`
//! received. Until it does, no further `FrameReady` for that device is sent.
//!
//! Each stream registers with [`FrameStore::begin`] and gets a generation;
//! frames from an older generation (a replaced or aborted stream, or a device
//! that has stopped) are dropped.

use aemu_emulator::Frame;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

struct Slot {
    generation: u64,
    seq: u64,
    frame: Option<Arc<Frame>>,
    /// The UI has not read the current frame yet (a `FrameReady` is pending).
    unread: bool,
}

/// Cheap to clone; all clones share the same store.
#[derive(Clone, Default)]
pub struct FrameStore {
    inner: Arc<Mutex<HashMap<String, Slot>>>,
    generations: Arc<AtomicU64>,
}

impl std::fmt::Debug for FrameStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameStore").finish_non_exhaustive()
    }
}

impl FrameStore {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Slot>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The newest frame of device `id` with its sequence number (counting up
    /// from 1 per stream), and marks it read.
    pub fn latest(&self, id: &str) -> Option<(u64, Arc<Frame>)> {
        let mut map = self.lock();
        let slot = map.get_mut(id)?;
        let frame = slot.frame.clone()?;
        slot.unread = false;
        Some((slot.seq, frame))
    }

    /// The size of the device's newest frame, without marking it read.
    pub(crate) fn shape(&self, id: &str) -> Option<(u32, u32)> {
        let map = self.lock();
        let f = map.get(id)?.frame.as_ref()?;
        Some((f.width, f.height))
    }

    /// Starts a new stream for `id`: forgets any old frame and returns the
    /// generation the stream must pass to [`put`](Self::put).
    pub(crate) fn begin(&self, id: &str) -> u64 {
        let generation = self.generations.fetch_add(1, Ordering::Relaxed) + 1;
        self.lock().insert(
            id.to_string(),
            Slot {
                generation,
                seq: 0,
                frame: None,
                unread: false,
            },
        );
        generation
    }

    /// Stores a frame of stream `generation`. Returns true if the UI should be
    /// told (`FrameReady`), i.e. no notification for this device is pending.
    /// Frames of a stream that is no longer current are dropped.
    pub(crate) fn put(&self, id: &str, generation: u64, frame: Frame) -> bool {
        let mut map = self.lock();
        let Some(slot) = map.get_mut(id).filter(|s| s.generation == generation) else {
            return false;
        };
        slot.seq += 1;
        slot.frame = Some(Arc::new(frame));
        let notify = !slot.unread;
        slot.unread = true;
        notify
    }

    /// Whether stream `generation` is still the device's current stream (not
    /// replaced, closed or stopped).
    pub(crate) fn is_current(&self, id: &str, generation: u64) -> bool {
        self.lock()
            .get(id)
            .is_some_and(|s| s.generation == generation)
    }

    /// Forgets the device's frame and stream (closed or device stopped).
    pub(crate) fn remove(&self, id: &str) {
        self.lock().remove(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: u32) -> Frame {
        Frame::validated(1, 1, seq, vec![0, 0, 0]).unwrap()
    }

    #[test]
    fn shape_peeks_without_marking_read() {
        let s = FrameStore::default();
        let g = s.begin("a");
        assert_eq!(s.shape("a"), None);
        let wide = Frame::validated(2, 1, 1, vec![0; 6]).unwrap();
        assert!(s.put("a", g, wide));
        assert_eq!(s.shape("a"), Some((2, 1)));
        // Still unread: the next frame waits for the UI's read.
        assert!(!s.put("a", g, frame(2)));
    }

    #[test]
    fn notifies_once_until_read() {
        let s = FrameStore::default();
        assert!(s.latest("a").is_none());
        let g = s.begin("a");
        assert!(s.latest("a").is_none());
        assert!(s.put("a", g, frame(1)));
        assert!(!s.put("a", g, frame(2)));
        assert!(!s.put("a", g, frame(3)));
        let (seq, f) = s.latest("a").unwrap();
        assert_eq!((seq, f.seq), (3, 3));
        assert!(s.put("a", g, frame(4)));
        // Another device has its own slot.
        let gb = s.begin("b");
        assert!(s.put("b", gb, frame(1)));
        s.remove("a");
        assert!(s.latest("a").is_none());
        assert!(s.latest("b").is_some());
    }

    #[test]
    fn a_new_stream_resets_the_slot_and_drops_old_frames() {
        let s = FrameStore::default();
        let old = s.begin("a");
        assert!(s.put("a", old, frame(1)));
        // Never read; the stream is reopened.
        let new = s.begin("a");
        assert!(s.latest("a").is_none());
        assert!(!s.put("a", old, frame(2)), "an old stream's frame was kept");
        assert!(
            s.put("a", new, frame(1)),
            "the new stream was not announced"
        );
        assert_eq!(s.latest("a").unwrap().0, 1);
        assert!(!s.is_current("a", old) && s.is_current("a", new));
        // After the device stopped, a late frame is dropped.
        s.remove("a");
        assert!(!s.is_current("a", new));
        assert!(!s.put("a", new, frame(2)));
        assert!(s.latest("a").is_none());
    }
}
