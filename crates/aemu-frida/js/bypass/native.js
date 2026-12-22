// Native hook helpers shared by the Frida-detection and Emulator parts:
// libc's exports, placing a hook in its own try with its report entry, the
// `hit` event, and whether a call comes from the platform's own code.

import { sendEvent } from '../trace/common.js';

// Sends a `hit` naming the hook (never an app value).
export function hit (what) {
  sendEvent({ kind: 'hit', what: what });
}

let libc = null;
try {
  libc = Process.getModuleByName('libc.so');
} catch (e) {
  libc = null;
}

// The address of libc's `name`, or null.
export function libcExport (name) {
  try {
    return (libc === null) ? null : libc.findExportByName(name);
  } catch (e) {
    return null;
  }
}

// libc's `name` as a NativeFunction, or null.
export function libcFunction (name, ret, args) {
  const address = libcExport(name);
  return (address === null) ? null : new NativeFunction(address, ret, args);
}

// A part's report lists: the hooks placed and those that weren't.
export function hookReport () {
  return { placed: [], notPlaced: [] };
}

// Attaches `callbacks` (an object or a CModule) to libc's `name` as `id`,
// in its own try; records it in `report` as placed or not.
export function attachNamed (report, id, name, callbacks) {
  const placed = report.placed;
  const notPlaced = report.notPlaced;
  try {
    const address = libcExport(name);
    if (address === null) {
      notPlaced.push(id);
      return false;
    }
    Interceptor.attach(address, callbacks);
    placed.push(id);
    return true;
  } catch (e) {
    notPlaced.push(id);
    return false;
  }
}

// The platform's own code: a call from a module under these folders (the
// GL stack, libc itself, the runtime) is never changed, so the app's
// rendering and libc's internal calls see the real device. Only the app's
// own code (under /data, or not in any module) gets the answers.
const PLATFORM_DIRS = ['/system/', '/system_ext/', '/vendor/', '/apex/', '/product/', '/odm/'];
let platform = null;
let observed = false;
let stale = true;
let refreshed = 0;

// Sets up the platform's module map and its observer now (a part calls it
// once while it is evaluated, outside any hooked call).
export function watchPlatform () {
  platformModules();
}

function platformModules () {
  if (platform === null) {
    platform = new ModuleMap((m) => PLATFORM_DIRS.some((d) => m.path.startsWith(d)));
    refreshed = Date.now();
    stale = false;
    try {
      // Modules loaded later (the GL stack loads at the first frame) mark
      // the map stale; it is refreshed at the next lookup.
      Process.attachModuleObserver({
        onAdded () {
          stale = true;
        },
        onRemoved () {
          stale = true;
        }
      });
      observed = true;
    } catch (e) {
      observed = false;
    }
  }
  return platform;
}

// Whether `address` (a hooked call's return address) lies in the
// platform's code. Any doubt answers true: the call is left alone.
export function fromPlatform (address) {
  try {
    const map = platformModules();
    const now = Date.now();
    // Without the observer, the map is refreshed at most once a second.
    if (stale || (!observed && now - refreshed >= 1000)) {
      map.update();
      refreshed = now;
      stale = false;
    }
    return map.has(address);
  } catch (e) {
    return true;
  }
}
