// Shared by the pinning bypass and the trace presets: the event channel to
// the host, its rate cap, value reducers and hook placement.
//
// Events go only through post() (send()): the host reads {"aemu": 1, "kind": …}
// payloads. Nothing here logs to the console, because app values must
// never reach the output as plain text. App values are reduced before they
// are sent: names and short text are cut, byte arrays become their length,
// other objects their class name.

import Java from 'frida-java-bridge';

const RATE_PER_SECOND = 200;
const TEXT_MAX = 256;
const API_MAX = 200;
const MAX_ARGS = 8;
const RETRY_MS = 500;
const RETRY_FOR_MS = 10000;

let windowStart = 0;
let sentInWindow = 0;
let dropped = 0;

// Frida's own `_send` (what send() and console.* call) as it was when this
// module loaded: before a custom script's runner put its rate cap in front
// of the global one. That cap is for the script's output; our events keep
// their own cap below. Null if Frida has no `_send` (then send() is used).
export const rawSend = (typeof globalThis._send === 'function') ? globalThis._send : null;
const stringify = JSON.stringify;

// A custom script run's nonce (set once, by the generated
// `/custom/nonce.js`, before any part is evaluated); null in bypass and
// trace runs. The host takes an event of a script run only with it, so
// text the app controls can't pass for one. There is no getter; it is not
// a secret from the user's own script, which shares this JS realm.
let nonce = null;

export function setNonce (n) {
  if (nonce === null && typeof n === 'string') {
    nonce = n;
  }
}

// Posts one message as Frida's send(payload) does, with the run's nonce
// (an own data property of a new object, so no setter sees it).
function post (payload) {
  const stamped = (nonce === null) ? payload : { ...payload, nonce: nonce };
  if (rawSend !== null) {
    rawSend(stringify({ type: 'send', payload: stamped }), null);
  } else {
    send(stamped);
  }
}

// Sends one event, at most RATE_PER_SECOND in each fixed one-second window;
// the rest are counted and reported as one `dropped` event a second. The
// window is fixed, not sliding: up to twice the rate can pass in a second
// that spans a window boundary. A clock that steps back starts a new window.
export function sendEvent (event) {
  const now = Date.now();
  if (now < windowStart || now - windowStart >= 1000) {
    windowStart = now;
    sentInWindow = 0;
  }
  if (sentInWindow >= RATE_PER_SECOND) {
    dropped++;
    return;
  }
  sentInWindow++;
  post(Object.assign({ aemu: 1 }, event));
}

// Sends an event outside the rate cap (for the one-off unpin report).
export function sendReport (event) {
  post(Object.assign({ aemu: 1 }, event));
}

setInterval(() => {
  if (dropped > 0) {
    const count = dropped;
    dropped = 0;
    post({ aemu: 1, kind: 'dropped', n: count });
  }
}, 1000);

// `s` with every unpaired surrogate replaced by U+FFFD (the host's JSON
// parser refuses a lone surrogate escape), cut to `max` UTF-16 units and
// never ending in half a pair.
export function cut (s, max = TEXT_MAX) {
  let out = '';
  for (let i = 0; i < s.length && out.length < max; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = (i + 1 < s.length) ? s.charCodeAt(i + 1) : 0;
      if (d >= 0xdc00 && d <= 0xdfff) {
        if (out.length + 2 > max) {
          break;
        }
        out += s[i] + s[i + 1];
        i++;
      } else {
        out += '\ufffd';
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      out += '\ufffd';
    } else {
      out += s[i];
    }
  }
  return out;
}

// A URL path without path parameters: each segment is cut at its first `;`
// (so `;jsessionid=…` never leaves the app).
export function pathOnly (path) {
  if (typeof path !== 'string') {
    return '';
  }
  return path.split('/').map((segment) => segment.split(';')[0]).join('/');
}

// A string argument as text (cut); anything else as its class name.
export function text (v) {
  return (typeof v === 'string') ? cut(v) : cls(v);
}

// A name (algorithm, key, type): strings cut, numbers and booleans as they
// are, objects as their class name. Never the contents of an array.
export function name (v) {
  if (typeof v === 'number' || typeof v === 'boolean') {
    return v;
  }
  return text(v);
}

// The length of an array or string; null for anything else.
export function len (v) {
  if (v === null || v === undefined) {
    return null;
  }
  return (typeof v.length === 'number') ? v.length : null;
}

// Whether `v` is a 64-bit integer object: frida-java-bridge gives a Java
// `long` as an Int64 (an unsigned one as a UInt64), not a number.
export function isLong (v) {
  if (v === null || typeof v !== 'object') {
    return false;
  }
  if (typeof Int64 !== 'undefined' && v instanceof Int64) {
    return true;
  }
  if (typeof UInt64 !== 'undefined' && v instanceof UInt64) {
    return true;
  }
  return typeof v.toNumber === 'function' && typeof v.toString === 'function';
}

// A 64-bit integer object as its decimal text (a sign and at most 20
// digits), or null.
export function longText (v) {
  if (!isLong(v)) {
    return null;
  }
  try {
    const s = String(v.toString(10));
    return /^-?[0-9]{1,20}$/.test(s) ? s : null;
  } catch (e) {
    return null;
  }
}

// A number, a Java `long` as its decimal text, or null.
export function num (v) {
  if (typeof v === 'number' && isFinite(v)) {
    return v;
  }
  return longText(v);
}

// A boolean, or null.
export function bool (v) {
  return (typeof v === 'boolean') ? v : null;
}

// The class name of a Java object; the JS type of anything else.
export function cls (v) {
  if (v === null || v === undefined) {
    return null;
  }
  if (typeof v === 'object' && typeof v.$className === 'string') {
    return cut(v.$className);
  }
  return Array.isArray(v) ? 'array' : typeof v;
}

// A key's or parameter set's algorithm name; its class name without one.
export function algOf (v) {
  try {
    return name(v.getAlgorithm());
  } catch (e) {
    return cls(v);
  }
}

// A Java object known to be a String (a map key) as text.
export function javaText (v) {
  if (typeof v === 'string') {
    return cut(v);
  }
  try {
    return (cls(v) === 'java.lang.String') ? cut(v.toString()) : cls(v);
  } catch (e) {
    return null;
  }
}

function safe (v) {
  if (v === null || v === undefined) {
    return null;
  }
  if (typeof v === 'string') {
    return cut(v);
  }
  if (typeof v === 'number' || typeof v === 'boolean') {
    return v;
  }
  return cls(v);
}

// Sends one trace event; every value is reduced again on the way out.
export function trace (p, api, args, ret) {
  sendEvent({
    kind: 'trace',
    p: p,
    api: cut(api, API_MAX),
    args: args.slice(0, MAX_ARGS).map(safe),
    ret: safe(ret),
    tid: Process.getCurrentThreadId(),
    ts: Date.now()
  });
}

// A hook spec that records each call of `cls.method` (every overload) as a
// trace event. `describe(a, self, sig)` runs before the call and returns
// the reduced arguments; `result(r)`, if given, reduces the return value.
export function traced (p, className, method, describe, result) {
  const api = className + '.' + (method === '$init' ? '<init>' : method);
  return {
    id: api,
    cls: className,
    method: method,
    make: (ov) => {
      const sig = ov.argumentTypes.map((t) => t.className);
      return function (...a) {
        let args;
        try {
          args = describe(a, this, sig);
        } catch (e) {
          args = [];
        }
        let r;
        try {
          r = ov.apply(this, a);
        } catch (e) {
          trace(p, api, args, 'threw');
          throw e;
        }
        let ret = null;
        if (result !== undefined) {
          try {
            ret = result(r);
          } catch (e) {
            ret = null;
          }
        }
        trace(p, api, args, ret);
        return r;
      };
    }
  };
}

// The class in the app's class loader, else in any other loader; null.
function findClass (className, loaders) {
  try {
    return Java.use(className);
  } catch (e) {
    // Not in the app's loader: try the others below.
  }
  for (const loader of loaders) {
    try {
      return Java.ClassFactory.get(loader).use(className);
    } catch (e) {
      // Not in this loader.
    }
  }
  return null;
}

// Replaces every overload of the spec's method; true if any was replaced.
function place (spec, loaders) {
  const C = findClass(spec.cls, loaders);
  if (C === null) {
    return false;
  }
  const method = C[spec.method];
  if (method === undefined || method === null || method.overloads === undefined) {
    return false;
  }
  let placed = 0;
  for (const ov of method.overloads) {
    try {
      ov.implementation = spec.make(ov);
      placed++;
    } catch (e) {
      // This overload can't be replaced (abstract or native); skip it.
    }
  }
  return placed > 0;
}

// Places every spec, each in its own try, and retries the missing ones
// every RETRY_MS for RETRY_FOR_MS (classes the app loads later, searched
// through every class loader). Then calls onDone(hooked, missing) once with
// the spec ids.
export function hookWhenLoaded (specs, onDone) {
  let pending = specs.slice();
  const hooked = [];
  const started = Date.now();
  function round () {
    Java.perform(() => {
      let loaders = [];
      try {
        loaders = Java.enumerateClassLoadersSync();
      } catch (e) {
        loaders = [];
      }
      const still = [];
      for (const spec of pending) {
        let ok = false;
        try {
          ok = place(spec, loaders);
        } catch (e) {
          ok = false;
        }
        if (ok) {
          hooked.push(spec.id);
        } else {
          still.push(spec);
        }
      }
      pending = still;
      if (pending.length === 0 || Date.now() - started >= RETRY_FOR_MS) {
        if (onDone !== undefined) {
          onDone(hooked, pending.map((s) => s.id));
        }
      } else {
        setTimeout(round, RETRY_MS);
      }
    });
  }
  round();
}

// Installs the chosen presets, each on its own, then reports once that the
// script runs (the host then takes a later error for a hook's, not for
// Frida failing to start the script).
export function start (presets) {
  for (const install of presets) {
    try {
      install();
    } catch (e) {
      // One preset failing leaves the others running.
    }
  }
  sendReport({ kind: 'ready' });
}
