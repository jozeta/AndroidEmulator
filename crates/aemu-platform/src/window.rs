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

/// The content size limits to hold while a window goes from `from_width` to
/// `to_width` (content widths) at `height`: wide enough for both, so AppKit
/// doesn't clamp the animation to limits the window had (the panel's
/// left + minimum width) and stall. Returns `(min, max)` as (width, height).
pub fn animation_limits(from_width: f64, to_width: f64, height: f64) -> ((f64, f64), (f64, f64)) {
    (
        (from_width.min(to_width), height),
        (from_width.max(to_width), height),
    )
}

/// Whether [`animate_window_width`] can animate the window titled `title`
/// (macOS, the main thread, the window exists). Cheap and has no effect.
pub fn can_animate(title: &str) -> bool {
    imp::can_animate(title)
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

    /// The window titled `title`, on the main thread only.
    fn find(
        title: &str,
    ) -> Option<(
        MainThreadMarker,
        objc2::rc::Retained<objc2_app_kit::NSWindow>,
    )> {
        // AppKit windows belong to the main thread.
        let mtm = MainThreadMarker::new()?;
        let windows = NSApplication::sharedApplication(mtm).windows();
        let window = windows.iter().find(|w| w.title().to_string() == title)?;
        Some((mtm, window))
    }

    pub fn can_animate(title: &str) -> bool {
        find(title).is_some()
    }

    pub fn animate_window_width(title: &str, delta: f64) -> bool {
        let Some((_mtm, window)) = find(title) else {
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
        // The window may still hold the panel's size limits (they are only
        // released after the frame): hold limits that cover both widths for
        // the animation, then none; the app locks its own again when settled.
        let content = window.contentRectForFrameRect(now);
        let chrome = now.size.width - content.size.width;
        let ((min_w, min_h), (max_w, max_h)) = super::animation_limits(
            content.size.width,
            frame.width - chrome,
            content.size.height,
        );
        window.setContentMinSize(NSSize::new(min_w, min_h));
        window.setContentMaxSize(NSSize::new(max_w, max_h));
        window.setFrame_display_animate(rect, true, !reduce);
        window.setContentMinSize(NSSize::new(0.0, 0.0));
        window.setContentMaxSize(NSSize::new(f64::from(f32::MAX), f64::from(f32::MAX)));
        true
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn can_animate(_title: &str) -> bool {
        false
    }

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
    fn animation_limits_cover_both_widths_at_a_fixed_height() {
        assert_eq!(
            animation_limits(884.0, 444.0, 800.0),
            ((444.0, 800.0), (884.0, 800.0))
        );
        assert_eq!(
            animation_limits(444.0, 884.0, 800.0),
            ((444.0, 800.0), (884.0, 800.0))
        );
    }

    #[test]
    fn without_a_window_or_the_main_thread_nothing_is_animated() {
        assert!(!can_animate("No such window — AndroidEmulator"));
        assert!(!animate_window_width(
            "No such window — AndroidEmulator",
            100.0
        ));
    }
}
