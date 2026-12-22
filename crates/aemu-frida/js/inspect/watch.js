// Watched calls (M7 D8.3–D8.5): each ticked overload is hooked, and every
// call of it is sent with its thread, its arguments and its return value or
// thrown exception (and a backtrace when asked), rendered here as text.
// The values are the app's, often secrets: they go only to the host (as the
// run's nonce-stamped payloads), never to console output.
//
// Rendering (D8.4): primitives exactly; String and other CharSequences of
// the platform up to STRING_MAX chars, cut with "…(N more)"; byte[] as hex
// up to BYTES_MAX bytes plus its length; other arrays as their first
// ARRAY_MAX elements; null; boxed types, Uri, Intent (its cloneFilter()'s
// toUri(0), and its extras' keys), Bundle keys, File paths and enums by
// name; any other object as ClassName@identityHash. A platform method is
// called only on an object whose runtime class is exactly that final or
// framework-only class, so no app override runs, and a parcelled Bundle is
// never unparcelled (that would build the app's Parcelables and
// Serializables): its keys show as "(extras not read)". With the opt-in
// off, our rendering runs no app code. Two ways app code still runs:
// "Use toString() on other objects" (config.toString, off by default,
// which also reads parcelled Bundles), and a thrown exception, whose
// message Frida's bridge builds with the exception's own toString().
//
// Payloads (each at most PAYLOAD_MAX bytes, counted at worst six bytes a
// non-ASCII unit, as the class listing does: adb cuts a line at 4 KiB):
//   { hooks: { hooked: [index, ...], missing: [index, ...] } }   after the
//       first round of hooking, when more are hooked, and at the end
//   { w: call number, i: part, n: parts, d: text }   a call's JSON in parts
//   { dropped: n }                                    once a second, if any
// A call's JSON is { m: index, t: thread, a: [arg, ...], b: [frame, ...],
// and one of r: returned, x: thrown, v: 1 (void) }. At most
// CALLS_PER_SECOND calls and LINES_PER_SECOND lines go out a second; the
// rest are counted as dropped, never sent in part.

import Java from 'frida-java-bridge';
import { sendReport, cut, longText } from '../trace/common.js';

const STRING_MAX = 4096;
const BYTES_MAX = 1024;
const ARRAY_MAX = 16;
const FRAMES_MAX = 16;
// Longest backtrace frame and thread name, in chars.
const FRAME_MAX = 512;
const THREAD_MAX = 256;
// Most methods one run hooks (the host refuses more).
const MAX_METHODS = 64;
// A call's kept text, in bytes (the host's WATCH_CALL_BYTES), and the part
// of it a backtrace may take.
const CALL_MAX = 16384;
const FRAMES_BUDGET = 4096;
// One payload's JSON (with Frida's send wrapper and the nonce around it, a
// line stays under adb's 4 KiB), and the room a part's text has in it.
const PAYLOAD_MAX = 3584;
const PART_MAX = PAYLOAD_MAX - 128;
const CALLS_PER_SECOND = 200;
// Lines a second, under the host's 500 a run.
const LINES_PER_SECOND = 400;
const RETRY_MS = 500;
const RETRY_FOR_MS = 10000;

let windowStart = 0;
let callsInWindow = 0;
let linesInWindow = 0;
let dropped = 0;
let callNumber = 0;
// Threads rendering a value: a watched method our rendering calls runs
// through unrecorded.
const rendering = new Set();
const classes = {};

// A platform class by name, looked up once.
function use (name) {
  if (classes[name] === undefined) {
    classes[name] = Java.use(name);
  }
  return classes[name];
}

// The bytes the host keeps of one char of a value (made plain), at most.
function keptCost (c) {
  if (c < 0x20 || c === 0x7f) {
    return 3;
  }
  return (c < 0x80) ? 1 : 3;
}

// The size of `s` inside a line's JSON (escaped once more), at most.
function lineCost (c) {
  if (c === 0x22 || c === 0x5c) {
    return 2;
  }
  if (c < 0x20) {
    return 6;
  }
  return (c < 0x80) ? 1 : 6;
}

function kept (s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    n += keptCost(s.charCodeAt(i));
  }
  return n;
}

// `s` with at most `budget` kept bytes: cut, never in half a pair, with
// "…(N more)" naming the chars left out.
function fit (s, budget) {
  if (kept(s) <= budget) {
    return s;
  }
  const room = Math.max(0, budget - 24);
  let n = 0;
  let end = 0;
  while (end < s.length) {
    const c = s.charCodeAt(end);
    const pair = c >= 0xd800 && c <= 0xdbff && end + 1 < s.length;
    const step = pair ? 2 : 1;
    const add = keptCost(c) + (pair ? keptCost(s.charCodeAt(end + 1)) : 0);
    if (n + add > room) {
      break;
    }
    n += add;
    end += step;
  }
  return s.substring(0, end) + '…(' + (s.length - end) + ' more)';
}

// A string value: quoted, at most STRING_MAX chars.
function quoted (s) {
  const text = cut(s, STRING_MAX);
  const more = s.length - text.length;
  return '"' + text + '"' + (more > 0 ? '…(' + more + ' more)' : '');
}

// The runtime class name of a Java object, or null.
function className (v) {
  try {
    return String(v.getClass().getName());
  } catch (e) {
    return null;
  }
}

// ClassName@identityHash.
function identity (v, name) {
  let hash = '?';
  try {
    hash = (use('java.lang.System').identityHashCode(v) >>> 0).toString(16);
  } catch (e) {
    // Shown without a hash.
  }
  return cut(name === null ? 'object' : name, FRAME_MAX) + '@' + hash;
}

// Byte values (-128..127) as hex, at most BYTES_MAX, with the length.
function hex (arr) {
  const n = arr.length;
  let out = '';
  for (let i = 0; i < n && i < BYTES_MAX; i++) {
    const b = Number(arr[i]) & 0xff;
    out += (b < 16 ? '0' : '') + b.toString(16);
  }
  return out + (n > BYTES_MAX ? '…' : '') + ' (' + n + ' bytes)';
}

// The element type of array type `type` (`[I` → `int`), or null.
function elementType (type) {
  if (typeof type !== 'string' || type[0] !== '[') {
    return null;
  }
  const rest = type.substring(1);
  const prim = { Z: 'boolean', B: 'byte', C: 'char', S: 'short', I: 'int', J: 'long', F: 'float', D: 'double' };
  if (prim[rest] !== undefined) {
    return prim[rest];
  }
  if (rest[0] === 'L' && rest[rest.length - 1] === ';') {
    return rest.substring(1, rest.length - 1);
  }
  return rest;
}

// An array (a JS array from the bridge, or its primitive array wrapper):
// byte[] as hex, others as their first ARRAY_MAX elements.
function array (v, type, depth) {
  const n = v.length;
  if (type === '[B') {
    return hex(v);
  }
  if (depth > 0) {
    return 'array (' + n + ' elements)';
  }
  const inner = elementType(type);
  const items = [];
  for (let i = 0; i < n && i < ARRAY_MAX; i++) {
    items.push(render(v[i], inner, depth + 1));
  }
  return '[' + items.join(', ') + (n > ARRAY_MAX ? ', …' : '') + '] (' + n + ' elements)';
}

// Final classes whose toString() is the platform's.
const BOXED = new Set([
  'java.lang.Boolean', 'java.lang.Byte', 'java.lang.Character', 'java.lang.Short',
  'java.lang.Integer', 'java.lang.Long', 'java.lang.Float', 'java.lang.Double'
]);
// CharSequences whose text is read exactly (final, or framework classes
// matched by their exact runtime name).
const TEXTS = new Set([
  'java.lang.String', 'java.lang.StringBuilder', 'java.lang.StringBuffer',
  'android.text.SpannableString', 'android.text.SpannableStringBuilder', 'android.text.SpannedString'
]);
// Uri's own subclasses (its constructor is private: an app has none).
const URIS = new Set(['android.net.Uri$StringUri', 'android.net.Uri$OpaqueUri', 'android.net.Uri$HierarchicalUri']);

// A Bundle's keys. A parcelled Bundle is never unparcelled without the
// opt-in: keySet() would unparcel it, and on API 32 and older that builds
// the app's Parcelables and Serializables (app code). Then, or when it
// can't be told, "(extras not read)".
function bundleKeys (bundle, depth) {
  let parcelled = true;
  try {
    parcelled = bundle.isParcelled() === true;
  } catch (e) {
    parcelled = true;
  }
  if (parcelled && current.toString !== true) {
    return '(extras not read)';
  }
  const keys = bundle.keySet().toArray();
  const shown = [];
  for (let i = 0; i < keys.length && i < ARRAY_MAX; i++) {
    shown.push(render(keys[i], 'java.lang.String', depth + 1));
  }
  return '{' + shown.join(', ') + (keys.length > ARRAY_MAX ? ', …' : '') + '} (' +
    keys.length + ' keys)';
}

// A Java object by the rules above.
function object (v, depth) {
  const name = className(v);
  if (name === null) {
    return identity(v, null);
  }
  try {
    if (BOXED.has(name)) {
      return name.substring(10) + '(' + cut(String(v.toString()), 64) + ')';
    }
    if (TEXTS.has(name)) {
      return quoted(String(v.toString()));
    }
    if (URIS.has(name)) {
      return 'Uri(' + quoted(String(v.toString())) + ')';
    }
    if (name === 'android.content.Intent') {
      // The intent without its extras (cloneFilter copies action, data,
      // type, package, component and categories): its toUri(0) never
      // unparcels the app's Parcelables or Serializables.
      const intent = Java.cast(v, use('android.content.Intent'));
      const uri = 'Intent(' + quoted(String(intent.cloneFilter().toUri(0))) + ')';
      const extras = intent.getExtras();
      return (extras === null) ? uri : uri + ' extras ' + bundleKeys(extras, depth);
    }
    if (name === 'android.os.Bundle') {
      return 'Bundle' + bundleKeys(Java.cast(v, use('android.os.Bundle')), depth);
    }
    if (name === 'java.io.File') {
      return 'File(' + quoted(String(Java.cast(v, use('java.io.File')).getPath())) + ')';
    }
    if (use('java.lang.Enum').class.isInstance(v)) {
      return cut(name, FRAME_MAX) + '.' + cut(String(Java.cast(v, use('java.lang.Enum')).name()), 256);
    }
    if (current.toString === true) {
      return identity(v, name) + ' ' + quoted(String(v.toString()));
    }
  } catch (e) {
    // Shown by its identity below.
  }
  return identity(v, name);
}

// The run's settings (set once by run()).
let current = { toString: false, backtraces: false };

// One value of declared type `type` (a type name as Class.getName() gives
// it; null for an element of unknown type) as text.
function render (v, type, depth) {
  if (v === null || v === undefined) {
    return 'null';
  }
  if (typeof v === 'boolean') {
    return String(v);
  }
  if (typeof v === 'number') {
    return Object.is(v, -0) ? '-0' : String(v);
  }
  if (typeof v === 'string') {
    return (type === 'char') ? '\'' + cut(v, 2) + '\'' : quoted(v);
  }
  const long = longText(v);
  if (long !== null) {
    return long;
  }
  if (typeof v === 'object' && typeof v.length === 'number' && typeof v.getClass !== 'function') {
    return array(v, type, depth);
  }
  if (typeof v === 'object') {
    return object(v, depth);
  }
  return typeof v;
}

// The calling thread's name.
function thread () {
  try {
    return cut(String(use('java.lang.Thread').currentThread().getName()), THREAD_MAX);
  } catch (e) {
    return '?';
  }
}

// Up to FRAMES_MAX frames of the calling thread, within FRAMES_BUDGET.
function backtrace () {
  const out = [];
  try {
    const frames = use('java.lang.Thread').currentThread().getStackTrace();
    let budget = FRAMES_BUDGET;
    for (let i = 0; i < frames.length && out.length < FRAMES_MAX; i++) {
      const f = cut(String(frames[i].toString()), FRAME_MAX);
      if (f.startsWith('dalvik.system.VMStack.') || f.startsWith('java.lang.Thread.getStackTrace')) {
        continue;
      }
      const n = kept(f) + 16;
      if (n > budget) {
        break;
      }
      budget -= n;
      out.push(f);
    }
  } catch (e) {
    // No backtrace.
  }
  return out;
}

// Shares what is left of CALL_MAX among the values (the longest are cut
// first), so the call's kept text fits.
function share (values, budget) {
  const costs = values.map((s) => kept(s) + 16);
  let total = 0;
  for (const c of costs) {
    total += c;
  }
  if (total <= budget) {
    return values;
  }
  const order = costs.map((c, i) => i).sort((a, b) => costs[a] - costs[b]);
  const out = values.slice();
  let left = Math.max(0, budget);
  for (let k = 0; k < order.length; k++) {
    const i = order[k];
    const each = Math.floor(left / (order.length - k));
    if (costs[i] > each) {
      out[i] = fit(values[i], Math.max(0, each - 16));
    }
    left -= Math.min(costs[i], each);
  }
  return out;
}

// Whether a new one-second window began; resets the counts.
function tick () {
  const now = Date.now();
  if (now < windowStart || now - windowStart >= 1000) {
    windowStart = now;
    callsInWindow = 0;
    linesInWindow = 0;
  }
}

// `json` in parts of at most PART_MAX line bytes each, never in half a pair.
function parts (json) {
  const out = [];
  let start = 0;
  let n = 0;
  let i = 0;
  while (i < json.length) {
    const c = json.charCodeAt(i);
    const pair = c >= 0xd800 && c <= 0xdbff && i + 1 < json.length;
    const add = lineCost(c) + (pair ? lineCost(json.charCodeAt(i + 1)) : 0);
    if (n + add > PART_MAX && i > start) {
      out.push(json.substring(start, i));
      start = i;
      n = 0;
    }
    n += add;
    i += pair ? 2 : 1;
  }
  out.push(json.substring(start));
  return out;
}

function sendPayload (data) {
  sendReport({ kind: 'payload', data: data });
}

// Sends one call whole, or counts it dropped.
function sendCall (call) {
  const pieces = parts(JSON.stringify(call));
  tick();
  if (linesInWindow + pieces.length > LINES_PER_SECOND) {
    dropped++;
    return;
  }
  linesInWindow += pieces.length;
  const w = callNumber++;
  for (let i = 0; i < pieces.length; i++) {
    sendPayload({ w: w, i: i, n: pieces.length, d: pieces[i] });
  }
}

// The replacement of overload `ov` (method `index` of the config).
function watcher (index, spec, ov) {
  const isVoid = spec.r === 'void';
  return function (...args) {
    const tid = Process.getCurrentThreadId();
    if (rendering.has(tid)) {
      return ov.apply(this, args);
    }
    tick();
    if (callsInWindow >= CALLS_PER_SECOND) {
      dropped++;
      return ov.apply(this, args);
    }
    callsInWindow++;
    let shown;
    let name;
    let frames = [];
    rendering.add(tid);
    try {
      shown = args.map((a, i) => render(a, spec.p[i], 0));
      name = thread();
      if (current.backtraces === true) {
        frames = backtrace();
      }
    } catch (e) {
      shown = args.map(() => '?');
      name = '?';
    } finally {
      rendering.delete(tid);
    }
    let result;
    let threw = null;
    try {
      result = ov.apply(this, args);
    } catch (e) {
      threw = e;
    }
    let outcome = null;
    rendering.add(tid);
    try {
      if (threw !== null) {
        outcome = String((threw && threw.message !== undefined) ? threw.message : threw);
      } else if (!isVoid) {
        outcome = render(result, spec.r, 0);
      }
    } catch (e) {
      outcome = '?';
    } finally {
      rendering.delete(tid);
    }
    try {
      let room = CALL_MAX - 64 - kept(name) - 16;
      for (const f of frames) {
        room -= kept(f) + 16;
      }
      const values = (outcome === null) ? shown : shown.concat([outcome]);
      const fitted = share(values, room);
      const call = { m: index, t: name, a: fitted.slice(0, shown.length), b: frames };
      if (threw !== null) {
        call.x = fitted[shown.length];
      } else if (isVoid) {
        call.v = 1;
      } else {
        call.r = fitted[shown.length];
      }
      sendCall(call);
    } catch (e) {
      dropped++;
    }
    if (threw !== null) {
      throw threw;
    }
    return result;
  };
}

// The class `name` in the app's loader, else in any other; null.
function findClass (name, loaders) {
  try {
    return Java.use(name);
  } catch (e) {
    // Not in the app's loader: the others below.
  }
  for (const loader of loaders) {
    try {
      return Java.ClassFactory.get(loader).use(name);
    } catch (e) {
      // Not in this loader.
    }
  }
  return null;
}

// Whether `spec` is one the host made: class, method, parameter and return
// type names as strings.
function valid (spec) {
  return spec !== null && typeof spec === 'object' && typeof spec.c === 'string' &&
    typeof spec.m === 'string' && typeof spec.r === 'string' && Array.isArray(spec.p) &&
    spec.p.every((t) => typeof t === 'string');
}

// Hooks method `index`; whether it was placed.
function place (index, spec, loaders) {
  const C = findClass(spec.c, loaders);
  if (C === null) {
    return false;
  }
  const method = C[spec.m];
  if (method === undefined || method === null || typeof method.overload !== 'function') {
    return false;
  }
  const ov = method.overload.apply(method, spec.p);
  ov.implementation = watcher(index, spec, ov);
  return true;
}

export default function run (config) {
  // toString() of other objects runs app code: only when asked.
  current = { toString: config.toString === true, backtraces: config.backtraces === true };
  const specs = Array.isArray(config.methods) ? config.methods.slice(0, MAX_METHODS) : [];
  let pending = [];
  const missing = [];
  for (let i = 0; i < specs.length; i++) {
    if (valid(specs[i])) {
      pending.push(i);
    } else {
      missing.push(i);
    }
  }
  const hooked = [];
  const started = Date.now();
  let reported = -1;
  setInterval(() => {
    if (dropped > 0) {
      const n = dropped;
      dropped = 0;
      sendPayload({ dropped: n });
    }
  }, 1000);
  function round () {
    Java.perform(() => {
      let loaders = [];
      try {
        loaders = Java.enumerateClassLoadersSync();
      } catch (e) {
        loaders = [];
      }
      const still = [];
      for (const i of pending) {
        let ok = false;
        try {
          ok = place(i, specs[i], loaders);
        } catch (e) {
          ok = false;
        }
        (ok ? hooked : still).push(i);
      }
      pending = still;
      const last = pending.length === 0 || Date.now() - started >= RETRY_FOR_MS;
      // Said after the first round, when more were hooked, and at the end
      // (until then, `missing` holds the ones still tried).
      if (last || hooked.length !== reported) {
        reported = hooked.length;
        sendPayload({ hooks: { hooked: hooked, missing: missing.concat(pending) } });
      }
      if (!last) {
        setTimeout(round, RETRY_MS);
      }
    });
  }
  round();
}
