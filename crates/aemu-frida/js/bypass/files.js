// The one java.io.File.exists hook that the Root and Emulator parts share
// (as `props.js` is for SystemProperties.get): each part registers which
// paths it hides while it is evaluated, and both place the same spec, so
// whichever replacement Java keeps hides every part's paths.

import { sendEvent } from '../trace/common.js';

const hiders = [];

export const FILES_HOOK_ID = 'java.io.File.exists';

// Adds a test `(path) => bool`; called once by each part while it is
// evaluated.
export function hideFiles (fn) {
  hiders.push(fn);
}

// Whether a part hides `path`.
export function fileHidden (path) {
  if (typeof path !== 'string' || path.length === 0) {
    return false;
  }
  for (const fn of hiders) {
    try {
      if (fn(path) === true) {
        return true;
      }
    } catch (e) {
      // This part has no answer.
    }
  }
  return false;
}

// The hook spec for `hookWhenLoaded`: File.exists answers false for a
// hidden path, else runs as it is.
export function fileExistsSpec () {
  return {
    id: FILES_HOOK_ID,
    cls: 'java.io.File',
    method: 'exists',
    make: (ov) => function (...a) {
      let hide = false;
      try {
        hide = fileHidden(this.getAbsolutePath());
      } catch (e) {
        hide = false;
      }
      if (hide) {
        sendEvent({ kind: 'hit', what: FILES_HOOK_ID });
        return false;
      }
      return ov.apply(this, a);
    }
  };
}
