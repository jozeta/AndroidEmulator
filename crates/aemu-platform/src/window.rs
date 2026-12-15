//! Native window helpers. The device window's panel opens and closes by
//! changing the window's width; on macOS AppKit can animate that itself
//! (smoothly, on its own clock), which a stream of per-frame size requests
//! can't match.

/// A window frame in AppKit's coordinates: `x`, `y` is the bottom-left
/// corner, the size is the whole window with its title bar.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Frame {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// `frame` made `delta` points wider (negative: narrower). The left and top
/// edges stay where they are: the bottom-left origin and the height don't
/// change, so only the right edge moves.
pub fn widened(frame: Frame, delta: f64) -> Frame {
    Frame {
        width: (frame.width + delta).max(1.0),
        ..frame
    }
}

/// Animates the window titled exactly `title` to be `delta` points wider
/// (negative: narrower) and returns true, or returns false when that isn't
/// possible here (not macOS, not the main thread, no such window): the
/// caller then resizes the window itself. With "Reduce motion" on the
/// change is immediate.
pub fn animate_window_width(title: &str, delta: f64) -> bool {
    imp::animate_window_width(title, delta)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{Frame, widened};
    use objc2::MainThreadMarker;
    use objc2_app_kit::{NSApplication, NSWorkspace};
    use objc2_foundation::{NSPoint, NSRect, NSSize};

    pub fn animate_window_width(title: &str, delta: f64) -> bool {
        // AppKit windows belong to the main thread.
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        let app = NSApplication::sharedApplication(mtm);
        let windows = app.windows();
        let Some(window) = windows.iter().find(|w| w.title().to_string() == title) else {
            return false;
        };
        let now = window.frame();
        let frame = widened(
            Frame {
                x: now.origin.x,
                y: now.origin.y,
                width: now.size.width,
                height: now.size.height,
            },
            delta,
        );
        let rect = NSRect::new(
            NSPoint::new(frame.x, frame.y),
            NSSize::new(frame.width, frame.height),
        );
        let reduce = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion();
        window.setFrame_display_animate(rect, true, !reduce);
        true
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn animate_window_width(_title: &str, _delta: f64) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_width_change_keeps_the_left_and_top_edges() {
        let frame = Frame {
            x: 120.0,
            y: 300.0,
            width: 444.0,
            height: 828.0,
        };
        let top = |f: Frame| f.y + f.height;
        let wider = widened(frame, 440.0);
        assert_eq!(wider.width, 884.0);
        assert_eq!((wider.x, wider.y, wider.height), (120.0, 300.0, 828.0));
        assert_eq!(top(wider), top(frame));
        let back = widened(wider, -440.0);
        assert_eq!(back, frame);
        // Never an empty window.
        assert_eq!(widened(frame, -10_000.0).width, 1.0);
    }

    #[test]
    fn without_a_window_or_the_main_thread_nothing_is_animated() {
        assert!(!animate_window_width(
            "No such window — AndroidEmulator",
            100.0
        ));
    }
}
