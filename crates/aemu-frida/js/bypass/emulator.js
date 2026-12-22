// The emulator-detection bypass (the Emulator part of a bypass run,
// imported by the generated `/bypass/main.js`). Our own hooks, each in its
// own try, the Java ones retried for classes loaded later
// (`hookWhenLoaded`):
//
// - android.os.Build's FINGERPRINT, MODEL, MANUFACTURER, BRAND, DEVICE,
//   PRODUCT, HARDWARE, BOARD and HOST read the profile below. They are
//   `static final` and may be inlined by the compiler, so they are set as
//   the app starts (a bypass always restarts it) and the report says
//   "Build fields set at start";
// - SystemProperties.get (shared with the Root part, `props.js`) and libc
//   __system_property_get and __system_property_read_callback answer the
//   QEMU properties as unset and the device's properties from the profile;
// - libc access, stat, lstat, fstatat, open and fopen fail with ENOENT for
//   the emulator's device files (their path is swapped for one that never
//   exists, so nothing is opened), and File.exists answers false for them
//   (shared with the Root part, `files.js`);
// - the native hooks answer only the app's own code: a call from the
//   platform's modules (/system, /vendor, /apex and the like, where the GL
//   stack that draws the app reads the QEMU properties and opens
//   /dev/goldfish_*) is left alone;
// - TelephonyManager answers a neutral "Carrier" on MCC/MNC 001/01 (the ITU
//   test network), a fixed test IMEI and the profile's numbers.
//
// Reports once which hooks were placed and which weren't (part
// `emulator`), and sends a `hit` naming the hook each time one answers. No
// app value is ever sent.
//
// Not covered: hardware-backed key attestation and Play Integrity (an
// emulator can't fake them); the contents of /proc/cpuinfo and
// /proc/tty/drivers; sensors, battery and other behaviour.
//
// The profile is a Pixel 8 ("shiba"), copied from Google's factory image
// shiba-ap1a.240305.019.a1 (Android 14, AP1A.240305.019.A1, March 2024;
// build "shiba-user 14 AP1A.240305.019.A1 11445699 release-keys").
// HOST is in the form of Google's release build hosts.
//
// Written for this app. References, read only and nothing copied: the
// OWASP MASTG Android anti-reversing pages, "Testing Emulator Detection"
// and "Testing Reverse Engineering Tools Detection".

import Java from 'frida-java-bridge';
import { hookWhenLoaded, sendReport } from '../trace/common.js';
import { fileExistsSpec, hideFiles } from './files.js';
import { attachNamed, fromPlatform, hit, hookReport, watchPlatform } from './native.js';
import { answerProps, propsSpec } from './props.js';

const PROFILE = {
  FINGERPRINT: 'google/shiba/shiba:14/AP1A.240305.019.A1/11445699:user/release-keys',
  MODEL: 'Pixel 8',
  MANUFACTURER: 'Google',
  BRAND: 'google',
  DEVICE: 'shiba',
  PRODUCT: 'shiba',
  HARDWARE: 'shiba',
  BOARD: 'shiba',
  HOST: 'abfarm-release-rbe-64-00043'
};
// ro.build.characteristics of a phone.
const CHARACTERISTICS = 'nosdcard';

// The ITU test network (MCC 001, MNC 01) and a neutral operator name.
const MCC = '001';
const MNC = '01';
const OPERATOR = 'Carrier';
const COUNTRY_ISO = 'us';
// A fixed, Luhn-valid test IMEI; a subscriber id on the test network; a
// number in the fictional 555-01xx range.
const IMEI = '350000112345679';
const IMSI = MCC + MNC + '0123456789';
const LINE1 = '+12025550123';
const PHONE_TYPE_GSM = 1;

// The note the report carries (`NOTE_BUILD_AT_START`).
const BUILD_NOTE = 'Build fields set at start';

// Properties that give the emulator away: answered as unset.
const QEMU_PROPS = ['ro.kernel.qemu', 'ro.boot.qemu', 'ro.kernel.android.qemud', 'qemu.hw.mainkeys'];
const QEMU_PROP_PREFIX = 'ro.boot.qemu.';
// ro.product.<field> and ro.product.<partition>.<field>.
const PRODUCT_PROP = /^ro\.product\.(?:[a-z_]+\.)?(model|manufacturer|brand|device|name|board)$/;
const PRODUCT_FIELD = {
  model: 'MODEL',
  manufacturer: 'MANUFACTURER',
  brand: 'BRAND',
  device: 'DEVICE',
  name: 'PRODUCT',
  board: 'BOARD'
};
const PROFILE_PROPS = {
  'ro.hardware': PROFILE.HARDWARE,
  'ro.boot.hardware': PROFILE.HARDWARE,
  'ro.build.fingerprint': PROFILE.FINGERPRINT,
  'ro.build.product': PROFILE.DEVICE,
  'ro.build.characteristics': CHARACTERISTICS
};

// What the part answers for a property: a string, null (unset) or
// undefined (the real value).
function emulatorProp (key) {
  if (typeof key !== 'string') {
    return undefined;
  }
  if (QEMU_PROPS.indexOf(key) >= 0 || key.startsWith(QEMU_PROP_PREFIX)) {
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(PROFILE_PROPS, key)) {
    return PROFILE_PROPS[key];
  }
  const m = PRODUCT_PROP.exec(key);
  return (m === null) ? undefined : PROFILE[PRODUCT_FIELD[m[1]]];
}

answerProps(emulatorProp);

// The emulator's device files: existence checks fail with ENOENT.
const QEMU_FILES = [
  '/dev/qemu_pipe',
  '/dev/goldfish_pipe',
  '/dev/socket/qemud',
  '/sys/qemu_trace',
  '/system/bin/qemu-props',
  '/vendor/bin/qemu-props'
];
const QEMU_FILE_PREFIX = '/dev/goldfish_';
const QEMU_MALLOC_DEBUG = /^\/system\/lib[^/]*\/libc_malloc_debug_qemu\.so$/;

function isQemuFile (p) {
  return typeof p === 'string' &&
    (QEMU_FILES.indexOf(p) >= 0 || p.startsWith(QEMU_FILE_PREFIX) || QEMU_MALLOC_DEBUG.test(p));
}

// File.exists (shared with the Root part, `files.js`): the app's Java
// checks of the same files.
hideFiles(isQemuFile);

// Longest property value (PROP_VALUE_MAX), with its NUL.
const PROP_VALUE_MAX = 92;

const report = hookReport();
const placed = report.placed;

// The platform's module map and its observer are set up here, on the
// script's thread, never first inside a hooked call.
try {
  watchPlatform();
} catch (e) {
  // fromPlatform then treats every caller as the platform's.
}
const notPlaced = report.notPlaced;

// What a hidden file's path is swapped for: a name that never exists, so
// the real call fails with ENOENT itself and opens nothing.
const NO_FILE = Memory.allocUtf8String('/proc/self/fd/-1');

// libc's file checks of `name` (path argument `index`) fail with ENOENT
// for the emulator's files when the app's own code asks: the path is
// swapped for NO_FILE before the call, so nothing is opened (no
// descriptor or FILE* to leak). The platform's calls (the GL stack opens
// /dev/goldfish_* to draw) are left alone.
function fileHook (name, index) {
  const id = 'libc.' + name;
  attachNamed(report, id, name, {
    onEnter (args) {
      try {
        if (!args[index].isNull() && isQemuFile(args[index].readCString()) &&
            !fromPlatform(this.returnAddress)) {
          args[index] = NO_FILE;
          hit(id);
        }
      } catch (e) {
        // Left as it was.
      }
    }
  });
}

// `value` written as a property value (cut to PROP_VALUE_MAX - 1 bytes of
// ASCII, which every profile value is); its length.
function writeProp (buf, value) {
  const v = value.substring(0, PROP_VALUE_MAX - 1);
  buf.writeUtf8String(v);
  return v.length;
}

// __system_property_get(name, value): the answered keys are written into
// `value` and their length returned (0 for unset).
function hookPropertyGet () {
  attachNamed(report, 'libc.__system_property_get', '__system_property_get', {
    onEnter (args) {
      this.answer = undefined;
      try {
        // The caller is looked up only for a key we answer: every other
        // read stays a plain string check.
        if (!args[0].isNull() && !args[1].isNull()) {
          const answer = emulatorProp(args[0].readCString());
          if (answer !== undefined && !fromPlatform(this.returnAddress)) {
            this.answer = answer;
            this.value = args[1];
          }
        }
      } catch (e) {
        this.answer = undefined;
      }
    },
    onLeave (retval) {
      if (this.answer === undefined) {
        return;
      }
      try {
        if (this.answer === null) {
          this.value.writeU8(0);
          retval.replace(ptr(0));
        } else {
          retval.replace(ptr(writeProp(this.value, this.answer)));
        }
        hit('libc.__system_property_get');
      } catch (e) {
        // Left as it was.
      }
    }
  });
}

// __system_property_read_callback(pi, callback, cookie): the callback is
// swapped for ours, which hands the original the answered value. The call
// is synchronous, so the original waits per thread.
const MAX_CALLBACKS = 64;
const callbacks = new Map();
const pendingRead = new Map();
const valueBuf = new Map();

function originalCallback (address) {
  const key = address.toString();
  let f = callbacks.get(key);
  if (f === undefined) {
    if (callbacks.size >= MAX_CALLBACKS) {
      return null;
    }
    f = new NativeFunction(address, 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
    callbacks.set(key, f);
  }
  return f;
}

// This thread's buffer for an answered value.
function threadValue (tid) {
  let b = valueBuf.get(tid);
  if (b === undefined) {
    b = Memory.alloc(PROP_VALUE_MAX);
    valueBuf.set(tid, b);
  }
  return b;
}

function hookPropertyReadCallback () {
  const wrapper = new NativeCallback((cookie, name, value, serial) => {
    const tid = Process.getCurrentThreadId();
    const pending = pendingRead.get(tid);
    if (pending === undefined) {
      return;
    }
    let out = value;
    try {
      // The caller is looked up only for a key we answer.
      const answer = name.isNull() ? undefined : emulatorProp(name.readCString());
      if (answer !== undefined && !fromPlatform(pending.caller)) {
        out = threadValue(tid);
        writeProp(out, (answer === null) ? '' : answer);
        hit('libc.__system_property_read_callback');
      }
    } catch (e) {
      out = value;
    }
    pending.original(cookie, name, out, serial);
  }, 'void', ['pointer', 'pointer', 'pointer', 'uint32']);
  attachNamed(report, 'libc.__system_property_read_callback', '__system_property_read_callback', {
    onEnter (args) {
      this.swapped = false;
      try {
        if (args[1].isNull()) {
          return;
        }
        const original = originalCallback(args[1]);
        if (original === null) {
          return;
        }
        pendingRead.set(Process.getCurrentThreadId(), { original: original, caller: this.returnAddress });
        args[1] = wrapper;
        this.swapped = true;
      } catch (e) {
        this.swapped = false;
      }
    },
    onLeave () {
      if (this.swapped) {
        pendingRead.delete(Process.getCurrentThreadId());
      }
    }
  });
  // The wrapper lives as long as the script.
  return wrapper;
}

try {
  for (const [name, index] of [
    ['access', 0], ['stat', 0], ['lstat', 0], ['fstatat', 1], ['open', 0], ['fopen', 0]
  ]) {
    fileHook(name, index);
  }
} catch (e) {
  // Each hook reports itself; nothing more to do.
}
try {
  hookPropertyGet();
} catch (e) {
  notPlaced.push('libc.__system_property_get');
}
let readCallbackWrapper = null;
try {
  readCallbackWrapper = hookPropertyReadCallback();
} catch (e) {
  notPlaced.push('libc.__system_property_read_callback');
}

// A hook spec for TelephonyManager.method (every overload) that answers
// `value`.
function telephony (method, value) {
  const what = 'android.telephony.TelephonyManager.' + method;
  return {
    id: what,
    cls: 'android.telephony.TelephonyManager',
    method: method,
    make: () => function () {
      hit(what);
      return value;
    }
  };
}

const BUILD_FIELDS = ['FINGERPRINT', 'MODEL', 'MANUFACTURER', 'BRAND', 'DEVICE', 'PRODUCT', 'HARDWARE', 'BOARD', 'HOST'];

Java.perform(() => {
  let set = 0;
  for (const field of BUILD_FIELDS) {
    try {
      Java.use('android.os.Build')[field].value = PROFILE[field];
      set++;
    } catch (e) {
      notPlaced.push('android.os.Build.' + field);
    }
  }
  if (set > 0) {
    placed.push(BUILD_NOTE);
  }
  hookWhenLoaded([
    propsSpec(),
    fileExistsSpec(),
    telephony('getNetworkOperatorName', OPERATOR),
    telephony('getSimOperatorName', OPERATOR),
    telephony('getNetworkOperator', MCC + MNC),
    telephony('getSimOperator', MCC + MNC),
    telephony('getLine1Number', LINE1),
    telephony('getDeviceId', IMEI),
    telephony('getImei', IMEI),
    telephony('getSubscriberId', IMSI),
    telephony('getPhoneType', PHONE_TYPE_GSM),
    telephony('getNetworkCountryIso', COUNTRY_ISO)
  ], (hooked, missing) => {
    sendReport({ kind: 'hooks', part: 'emulator', hooked: hooked.concat(placed), missing: missing.concat(notPlaced) });
  });
});

// Keeps the callback wrapper referenced for the script's life.
export const keep = readCallbackWrapper;
