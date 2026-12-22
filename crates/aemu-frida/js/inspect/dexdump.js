// Code the app loads at runtime (M7 D6.1–D6.3): the constructors of
// BaseDexClassLoader (Path, Dex and DelegateLast loaders and any other
// subclass), InMemoryDexClassLoader (one ByteBuffer and ByteBuffer[]) and
// DexFile (DexFile.loadDex and the constructors) are hooked, and every DEX
// they load is reported to the host, which copies it to the computer.
//
// - A file loader's path (each entry of a dex path list) is sent with the
//   loader's class and a stack of up to FRAMES_MAX frames; the host copies
//   the file as root only when it lies in the app's folders.
// - An in-memory buffer is written here, before the loader reads it, to
//   <the app's data folder>/cache/<config.dir>/d-<n>.dex: a new file
//   (O_EXCL, never through a link), 0600 and the app's own, in a folder
//   (0700) this script makes. The name comes from the run's folder name
//   and a counter only, never from the app. The device's free space is
//   checked first (StatFs), and the host removes the folder when the run
//   ends.
// - At most MAX_DUMPS dumps and MAX_TOTAL bytes a run, MAX_ONE bytes each;
//   past them dumps are refused and counted ({ refused: n }).
//
// Our hooks never run app code: a buffer is read through duplicate() (no
// app can subclass ByteBuffer), a File's path is read from its field, and
// a constructor that our own work causes (a loader building its DexFile)
// is not recorded again. Nothing is logged.
//
// Payloads (each at most PAYLOAD_MAX bytes as a line, counting a
// non-ASCII unit as six: adb cuts a line at 4 KiB):
//   { hooks: { hooked: [index, ...], missing: [index, ...] } }   once
//   { d: 'f', p: path, l: loader, s: [frame, ...], sm: frames left out }
//   { d: 'f', long: 1, l: loader, s: [...] }   a path too long to send
//   { d: 'm', n: counter, u: user, z: size, l: loader, s: [...] }
//       and e: 'big' | 'total' | 'space' | 'write' when it wasn't written
//   { refused: n }, { dropped: n }   once a second, if any

import Java from 'frida-java-bridge';
import { sendReport, cut } from '../trace/common.js';

const MAX_DUMPS = 16;
const MAX_TOTAL = 536870912;
const MAX_ONE = 134217728;
// Free space the device keeps after a dump is written.
const SPARE = 67108864;
const FRAMES_MAX = 16;
const FRAME_MAX = 512;
const LOADER_MAX = 200;
// One payload's line (with Frida's send wrapper and the nonce around it, a
// line stays under adb's 4 KiB), and the room its data has in it.
const PAYLOAD_MAX = 3584;
const DATA_MAX = PAYLOAD_MAX - 256;
// The hooks, by index (the host's DUMP_HOOKS): BaseDexClassLoader,
// InMemoryDexClassLoader, DexFile.loadDex, DexFile.

let config = { package: '', dir: '' };
let dumps = 0;
let total = 0;
let counter = 0;
let refused = 0;
let dropped = 0;
// Threads inside a hooked constructor: what it loads is recorded once.
const inside = new Set();
const classes = {};

function use (name) {
  if (classes[name] === undefined) {
    classes[name] = Java.use(name);
  }
  return classes[name];
}

// The size of text in a line: a non-ASCII unit counts six bytes.
function lineSize (s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    n += (s.charCodeAt(i) < 0x80) ? 1 : 6;
  }
  return n;
}

function sendPayload (data) {
  sendReport({ kind: 'payload', data: data });
}

// Up to FRAMES_MAX frames of the calling thread (ours left out).
function stack () {
  const out = [];
  try {
    const frames = use('java.lang.Thread').currentThread().getStackTrace();
    for (let i = 0; i < frames.length && out.length < FRAMES_MAX; i++) {
      const f = cut(String(frames[i].toString()), FRAME_MAX);
      if (f.startsWith('dalvik.system.VMStack.') || f.startsWith('java.lang.Thread.getStackTrace')) {
        continue;
      }
      out.push(f);
    }
  } catch (e) {
    // No stack.
  }
  return out;
}

// Sends `data` with as many of `frames` as fit in DATA_MAX; the rest are
// counted in `sm`. False when even no frame fits.
function sendDump (data, frames) {
  data.s = [];
  if (lineSize(JSON.stringify(data)) > DATA_MAX) {
    return false;
  }
  for (let i = 0; i < frames.length; i++) {
    data.s.push(frames[i]);
    if (lineSize(JSON.stringify(data)) > DATA_MAX - 16) {
      data.s.pop();
      data.sm = frames.length - i;
      break;
    }
  }
  sendPayload(data);
  return true;
}

// Whether one more dump may be listed; counts the refusal otherwise.
function room () {
  if (dumps >= MAX_DUMPS) {
    refused++;
    return false;
  }
  dumps++;
  return true;
}

// The runtime class of a loader (getClass() is final: no app code runs).
function loaderName (self, fallback) {
  try {
    return cut(String(self.getClass().getName()), LOADER_MAX);
  } catch (e) {
    return fallback;
  }
}

// A file a loader opens.
function recordFile (path, loader) {
  if (!room()) {
    return;
  }
  const frames = stack();
  const p = (typeof path === 'string') ? cut(path, 4096) : null;
  if (p === null || !sendDump({ d: 'f', p: p, l: loader }, frames)) {
    sendDump({ d: 'f', long: 1, l: loader }, frames);
  }
}

// Every entry of a dex path list (`:`-separated).
function recordPaths (list, loader) {
  if (typeof list !== 'string') {
    return;
  }
  for (const p of list.split(':')) {
    if (p.length > 0) {
      recordFile(p, loader);
    }
  }
}

// A File's path, read from its field (no app override runs).
function filePath (f) {
  try {
    return (f === null) ? null : String(f.path.value);
  } catch (e) {
    return null;
  }
}

// The app's user (its uid / 100000) and the run's folder in its cache.
function dumpDir () {
  const uid = use('android.system.Os').getuid();
  const user = Math.floor(uid / 100000);
  return { user: user, uid: uid, dir: '/data/user/' + user + '/' + config.package + '/cache/' + config.dir };
}

// Makes the run's folder (0700) and checks it is a real folder of the
// app's own (never a link someone put there).
function ensureDir (where) {
  const Os = use('android.system.Os');
  const C = use('android.system.OsConstants');
  try {
    Os.mkdir(where.dir, 448);
  } catch (e) {
    // It is there already (checked below).
  }
  const st = Os.lstat(where.dir);
  return C.S_ISDIR(st.st_mode.value) && st.st_uid.value === where.uid;
}

// Writes `buf`'s remaining bytes (through a duplicate: the loader still
// reads them all) to the next d-<n>.dex; what went wrong, or null.
function writeBuffer (buf, n, size, where) {
  if (size > MAX_ONE) {
    return 'big';
  }
  if (total + size > MAX_TOTAL) {
    return 'total';
  }
  if (!ensureDir(where)) {
    return 'write';
  }
  const free = use('android.os.StatFs').$new(where.dir).getAvailableBytes();
  if (free < size + SPARE) {
    return 'space';
  }
  const Os = use('android.system.Os');
  const C = use('android.system.OsConstants');
  const flags = C.O_WRONLY.value | C.O_CREAT.value | C.O_EXCL.value | C.O_NOFOLLOW.value;
  const fd = Os.open(where.dir + '/d-' + n + '.dex', flags, 384);
  const FileOutputStream = use('java.io.FileOutputStream');
  const out = FileOutputStream.$new.overload('java.io.FileDescriptor').call(FileOutputStream, fd);
  try {
    const channel = out.getChannel();
    const write = channel.write.overload('java.nio.ByteBuffer');
    const dup = buf.duplicate();
    while (dup.hasRemaining()) {
      write.call(channel, dup);
    }
  } finally {
    out.close();
  }
  total += size;
  return null;
}

// An in-memory buffer a loader is given.
function recordBuffer (buf, loader) {
  if (buf === null || !room()) {
    return;
  }
  const frames = stack();
  const n = counter++;
  let user = -1;
  let size = 0;
  let failed = null;
  try {
    const where = dumpDir();
    user = where.user;
    size = buf.duplicate().remaining();
    failed = writeBuffer(buf, n, size, where);
  } catch (e) {
    failed = 'write';
  }
  const data = { d: 'm', n: n, u: user, z: size, l: loader };
  if (failed !== null) {
    data.e = failed;
  }
  sendDump(data, frames);
}

function recordBuffers (bufs, loader) {
  if (bufs === null) {
    return;
  }
  for (let i = 0; i < bufs.length; i++) {
    recordBuffer(bufs[i], loader);
  }
}

// The replacement of `ov`: `record(self, args)` once per outermost
// constructor or call on a thread, then the original.
function guarded (ov, record) {
  return function (...args) {
    const tid = Process.getCurrentThreadId();
    if (inside.has(tid)) {
      return ov.apply(this, args);
    }
    inside.add(tid);
    try {
      try {
        record(this, args);
      } catch (e) {
        dropped++;
      }
      return ov.apply(this, args);
    } finally {
      inside.delete(tid);
    }
  };
}

// The class name of an overload's first parameter.
function firstType (ov) {
  const types = ov.argumentTypes;
  return (types.length > 0) ? types[0].className : '';
}

// Hooks every overload of `method` whose first parameter `pick` knows;
// whether any was hooked.
function hookAll (method, pick) {
  let placed = 0;
  for (const ov of method.overloads) {
    const record = pick(firstType(ov));
    if (record === null) {
      continue;
    }
    try {
      ov.implementation = guarded(ov, record);
      placed++;
    } catch (e) {
      // This overload can't be replaced.
    }
  }
  return placed > 0;
}

function hookBase () {
  return hookAll(use('dalvik.system.BaseDexClassLoader').$init, (t) => {
    if (t === 'java.lang.String') {
      return (self, args) => recordPaths(args[0], loaderName(self, 'dalvik.system.BaseDexClassLoader'));
    }
    if (t === '[Ljava.nio.ByteBuffer;') {
      return (self, args) => recordBuffers(args[0], loaderName(self, 'dalvik.system.BaseDexClassLoader'));
    }
    return null;
  });
}

function hookInMemory () {
  return hookAll(use('dalvik.system.InMemoryDexClassLoader').$init, (t) => {
    if (t === 'java.nio.ByteBuffer') {
      return (self, args) => recordBuffer(args[0], loaderName(self, 'dalvik.system.InMemoryDexClassLoader'));
    }
    if (t === '[Ljava.nio.ByteBuffer;') {
      return (self, args) => recordBuffers(args[0], loaderName(self, 'dalvik.system.InMemoryDexClassLoader'));
    }
    return null;
  });
}

function hookLoadDex () {
  return hookAll(use('dalvik.system.DexFile').loadDex, (t) => {
    if (t === 'java.lang.String') {
      return (self, args) => recordFile(args[0], 'dalvik.system.DexFile');
    }
    return null;
  });
}

function hookDexFile () {
  return hookAll(use('dalvik.system.DexFile').$init, (t) => {
    if (t === 'java.lang.String') {
      return (self, args) => recordFile(args[0], 'dalvik.system.DexFile');
    }
    if (t === 'java.io.File') {
      return (self, args) => recordFile(filePath(args[0]), 'dalvik.system.DexFile');
    }
    if (t === 'java.nio.ByteBuffer') {
      return (self, args) => recordBuffer(args[0], 'dalvik.system.DexFile');
    }
    if (t === '[Ljava.nio.ByteBuffer;') {
      return (self, args) => recordBuffers(args[0], 'dalvik.system.DexFile');
    }
    return null;
  });
}

export default function run (cfg) {
  config = {
    package: (typeof cfg.package === 'string') ? cfg.package : '',
    dir: (typeof cfg.dir === 'string') ? cfg.dir : ''
  };
  setInterval(() => {
    if (refused > 0) {
      const n = refused;
      refused = 0;
      sendPayload({ refused: n });
    }
    if (dropped > 0) {
      const n = dropped;
      dropped = 0;
      sendPayload({ dropped: n });
    }
  }, 1000);
  Java.perform(() => {
    const hooked = [];
    const missing = [];
    const hooks = [hookBase, hookInMemory, hookLoadDex, hookDexFile];
    for (let i = 0; i < hooks.length; i++) {
      let ok = false;
      try {
        ok = hooks[i]();
      } catch (e) {
        ok = false;
      }
      (ok ? hooked : missing).push(i);
    }
    sendPayload({ hooks: { hooked: hooked, missing: missing } });
  });
}
