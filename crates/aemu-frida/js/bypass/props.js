// The one SystemProperties.get hook that the Root and Emulator parts share.
// Both parts register what they answer here while they are evaluated, and
// both place the same hook spec: whichever replacement Java keeps, it asks
// every registered part, so one part never undoes the other's answers.
//
// An answerer takes a property key and returns its value (a string), null
// for "unset" (get(key) gives '' and get(key, def) gives def), or
// undefined when it has no answer (the next one is asked, then the real
// method runs).

import { sendEvent } from '../trace/common.js';

const answerers = [];

export const PROPS_HOOK_ID = 'android.os.SystemProperties.get';

// Adds an answerer; called once by each part while it is evaluated.
export function answerProps (fn) {
  answerers.push(fn);
}

// What the parts answer for `key`: a string, null (unset) or undefined.
export function propAnswer (key) {
  if (typeof key !== 'string') {
    return undefined;
  }
  for (const fn of answerers) {
    let v;
    try {
      v = fn(key);
    } catch (e) {
      v = undefined;
    }
    if (v !== undefined) {
      return v;
    }
  }
  return undefined;
}

// The hook spec for `hookWhenLoaded`: every overload of
// SystemProperties.get answers from the parts, else runs as it is.
export function propsSpec () {
  return {
    id: PROPS_HOOK_ID,
    cls: 'android.os.SystemProperties',
    method: 'get',
    make: (ov) => function (...a) {
      const v = propAnswer(a[0]);
      if (v === undefined) {
        return ov.apply(this, a);
      }
      sendEvent({ kind: 'hit', what: PROPS_HOOK_ID });
      if (v === null) {
        return (a.length > 1) ? a[1] : '';
      }
      return v;
    }
  };
}
