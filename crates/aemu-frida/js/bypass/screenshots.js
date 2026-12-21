// The screenshot-block bypass (the Screenshots part of a bypass run,
// imported by the generated `/bypass/main.js`). FLAG_SECURE (0x2000) keeps
// a window out of screenshots, recordings and the emulator's screen
// stream; these hooks clear it, each in its own try and retried for classes
// loaded later (`hookWhenLoaded`):
//
// - Window.setFlags, addFlags and setAttributes clear 0x2000 before the
//   window sees it;
// - SurfaceView.setSecure always passes false;
// - PhoneWindows that exist already are cleared on the main thread.
//
// Reports once which hooks were placed and which weren't found (part
// `screenshots`), and sends a `hit` naming the hook each time it cleared
// the flag. No app value is ever sent.
//
// Not covered: windows a native library marks secure through its own
// copy of the window manager's calls.

import Java from 'frida-java-bridge';
import { hookWhenLoaded, sendEvent, sendReport } from '../trace/common.js';

const FLAG_SECURE = 0x2000;
const PHONE_WINDOW = 'com.android.internal.policy.PhoneWindow';
// Most open windows cleared.
const MAX_WINDOWS = 64;

function hit (what) {
  sendEvent({ kind: 'hit', what: what });
}

function withoutSecure (flags) {
  return flags & ~FLAG_SECURE;
}

function isSecure (flags) {
  return typeof flags === 'number' && (flags & FLAG_SECURE) !== 0;
}

// A hook spec for cls.method (every overload): `make(ov, what)` gives the
// replacement.
function spec (className, method, make) {
  const what = className + '.' + method;
  return {
    id: what,
    cls: className,
    method: method,
    make: (ov) => make(ov, what)
  };
}

// The windows that exist already: cleared on the main thread, where a
// window's flags may be changed.
function clearOpenWindows () {
  const windows = [];
  Java.choose(PHONE_WINDOW, {
    onMatch (w) {
      windows.push(w);
      return (windows.length >= MAX_WINDOWS) ? 'stop' : undefined;
    },
    onComplete () {
      if (windows.length === 0) {
        return;
      }
      Java.scheduleOnMainThread(() => {
        for (const w of windows) {
          try {
            if (isSecure(w.getAttributes().flags.value)) {
              w.clearFlags(FLAG_SECURE);
              hit(PHONE_WINDOW + '.clearFlags');
            }
          } catch (e) {
            // This window is gone or can't be changed; the others go on.
          }
        }
      });
    }
  });
}

const placed = [];
const notPlaced = [];

Java.perform(() => {
  try {
    clearOpenWindows();
    placed.push(PHONE_WINDOW + ' (open windows)');
  } catch (e) {
    notPlaced.push(PHONE_WINDOW + ' (open windows)');
  }
  hookWhenLoaded([
    // setFlags(flags, mask): with the flag cleared and the mask kept, a
    // secure window is made not secure.
    spec('android.view.Window', 'setFlags', (ov, what) => function (...a) {
      if (isSecure(a[0])) {
        hit(what);
      }
      return ov.call(this, withoutSecure(a[0]), a[1]);
    }),
    spec('android.view.Window', 'addFlags', (ov, what) => function (...a) {
      if (isSecure(a[0])) {
        hit(what);
      }
      return ov.call(this, withoutSecure(a[0]));
    }),
    spec('android.view.Window', 'setAttributes', (ov, what) => function (...a) {
      try {
        if (a[0] !== null && isSecure(a[0].flags.value)) {
          a[0].flags.value = withoutSecure(a[0].flags.value);
          hit(what);
        }
      } catch (e) {
        // Not readable: the call goes on as it came.
      }
      return ov.apply(this, a);
    }),
    spec('android.view.SurfaceView', 'setSecure', (ov, what) => function (...a) {
      if (a[0] === true) {
        hit(what);
      }
      return ov.call(this, false);
    })
  ], (hooked, missing) => {
    sendReport({ kind: 'hooks', part: 'screenshots', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });
  });
});
