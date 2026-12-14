//! Latest screen frame per device, shared with the UI.
//!
//! Frames do not travel through the event channel (it is unbounded and the UI
//! may fall behind). The stream task stores each frame here, replacing the
//! previous one, and sends `Event::FrameReady(id)` only when the UI has read
//! the frame before; so at most one `FrameReady` per device is pending.

use aemu_emulator::Frame;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

struct Slot {
    seq: u64,
    frame: Arc<Frame>,
    /// The UI has not read this frame yet (a `FrameReady` is pending).
    unread: bool,
}

/// Cheap to clone; all clones share the same store.
#[derive(Clone, Default)]
pub struct FrameStore {
    inner: Arc<Mutex<HashMap<String, Slot>>>,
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
        slot.unread = false;
        Some((slot.seq, slot.frame.clone()))
    }

    /// Stores a frame. Returns true if the UI should be told (`FrameReady`),
    /// i.e. no notification for this device is still pending.
    pub(crate) fn put(&self, id: &str, frame: Frame) -> bool {
        let mut map = self.lock();
        let frame = Arc::new(frame);
        match map.get_mut(id) {
            Some(slot) => {
                slot.seq += 1;
                slot.frame = frame;
                let notify = !slot.unread;
                slot.unread = true;
                notify
            }
            None => {
                map.insert(
                    id.to_string(),
                    Slot {
                        seq: 1,
                        frame,
                        unread: true,
                    },
                );
                true
            }
        }
    }

    /// Forgets the device's frame (stream closed or device stopped).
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
    fn notifies_once_until_read() {
        let s = FrameStore::default();
        assert!(s.latest("a").is_none());
        assert!(s.put("a", frame(1)));
        assert!(!s.put("a", frame(2)));
        assert!(!s.put("a", frame(3)));
        let (seq, f) = s.latest("a").unwrap();
        assert_eq!((seq, f.seq), (3, 3));
        assert!(s.put("a", frame(4)));
        // Another device has its own slot.
        assert!(s.put("b", frame(1)));
        s.remove("a");
        assert!(s.latest("a").is_none());
        assert!(s.latest("b").is_some());
    }
}
