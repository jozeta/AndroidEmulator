// The Frida-detection bypass (the AntiFrida part of a bypass run, imported
// by the generated `/bypass/main.js`). Our own hooks, each placed in its
// own try:
//
// - open, __open_2, openat, __openat_2 and fopen of /proc/self/maps,
//   /proc/self/smaps, /proc/self/status and /proc/self/task/*/status and
//   comm (also by the app's own pid) open a filtered copy from a memfd
//   instead: lines naming one of WORDS are left out, a `Name:` line or a
//   comm naming one reads NEUTRAL_NAME, and TracerPid reads 0;
// - strstr and strcasestr answer NULL for a needle naming one of WORDS,
//   through a CModule so every other call stays native. Without CModule
//   they report "String checks not covered" and the rest still applies;
// - pthread_getname_np answers NEUTRAL_NAME for a thread named after one
//   of WORDS. Threads are never renamed.
//
// Reports once which hooks were placed and which weren't (part
// `antifrida`), and sends a `hit` naming the hook when one hides Frida. No
// app value (a path, a line, a name) is ever sent.
//
// Not done: the default-port probe (27042) needs nothing, since our server
// is off by default and listens on a random port. Not covered: checks that
// make system calls directly, read other /proc files, or scan memory for
// Frida's code.
//
// Written for this app. References, read only and nothing copied: the
// OWASP MASTG Android anti-reversing pages, "Testing Reverse Engineering
// Tools Detection" and "Testing Emulator Detection".

import { sendEvent, sendReport } from '../trace/common.js';

// What gives Frida (and our copies of its tools) away, matched without
// case (all lower case here).
const WORDS = ['frida', 'gum-js-loop', 'gmain', 'gdbus', 'linjector', 'pool-frida', 'aemu-fs', 'aemu-fi'];
// What a thread named after one of WORDS is called instead.
const NEUTRAL_NAME = 'Thread-0';
// The note a missing string hook reports (`NOTE_STRING_CHECKS`).
const STRING_CHECKS_NOTE = 'String checks not covered';

// A /proc file larger than this is passed through unchanged.
const MAX_PROC_BYTES = 16 * 1024 * 1024;
const CHUNK = 64 * 1024;
const O_RDONLY_CLOEXEC = 0x80000;
const MFD_CLOEXEC = 1;
// memfd_create's system call number where libc has no export (before
// Android 11).
const MEMFD_SYSCALL = { arm64: 279, x64: 319, ia32: 356, arm: 385 };

const PROC_FILE = new RegExp('^/proc/(?:self|' + Process.id + ')/(?:(maps|smaps|status)|task/[0-9]+/(status|comm))$');
// Reads of these names are listed: /proc/self/maps, /proc/self/smaps,
// /proc/self/status, /proc/self/task/*/status, /proc/self/task/*/comm.

const placed = [];
const notPlaced = [];

function hit (what) {
  sendEvent({ kind: 'hit', what: what });
}

// The function's address in libc, or null.
let libc = null;
try {
  libc = Process.getModuleByName('libc.so');
} catch (e) {
  libc = null;
}

function libcExport (name) {
  try {
    return (libc === null) ? null : libc.findExportByName(name);
  } catch (e) {
    return null;
  }
}

function fn (name, ret, args) {
  const address = libcExport(name);
  return (address === null) ? null : new NativeFunction(address, ret, args);
}

// Attaches `callbacks` (an object or a CModule) to libc's `name` as `id`,
// in its own try; records it as placed or not.
function attachNamed (id, name, callbacks) {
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

// Whether `text` names one of WORDS (without case).
function namesWord (text) {
  const low = text.toLowerCase();
  for (const w of WORDS) {
    if (low.indexOf(w) >= 0) {
      return true;
    }
  }
  return false;
}

// Bytes as text, one character per byte (Latin-1), so any byte survives
// the round trip through `bytesOf`.
function latin1 (bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 8192) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 8192, bytes.length)));
  }
  return out;
}

function bytesOf (text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) {
    out[i] = text.charCodeAt(i) & 0xff;
  }
  return out;
}

// The file as the app may see it: `kind` is maps, smaps, status or comm.
function filtered (bytes, kind) {
  const lines = latin1(bytes).split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // The text after the last newline (usually none) has no newline.
    const last = i === lines.length - 1;
    let kept = null;
    if (kind === 'status' && line.startsWith('TracerPid:')) {
      kept = 'TracerPid:\t0';
    } else if (!namesWord(line)) {
      kept = line;
    } else if (kind === 'comm') {
      kept = NEUTRAL_NAME;
    } else if (kind === 'status' && line.startsWith('Name:')) {
      kept = 'Name:\t' + NEUTRAL_NAME;
    }
    if (kept !== null) {
      out.push(last ? kept : kept + '\n');
    }
  }
  return bytesOf(out.join(''));
}

const libcOpen = fn('open', 'int', ['pointer', 'int']);
const libcRead = fn('read', 'int', ['int', 'pointer', 'size_t']);
const libcWrite = fn('write', 'int', ['int', 'pointer', 'size_t']);
const libcClose = fn('close', 'int', ['int']);
const libcMemfd = fn('memfd_create', 'int', ['pointer', 'uint']);
const libcSyscall = fn('syscall', 'long', ['long', 'pointer', 'uint']);

// Threads inside our own reads: their hooked calls pass through.
const busy = new Set();

// The whole file at `path`, or null (unreadable or too large).
function readAll (path) {
  const fd = libcOpen(Memory.allocUtf8String(path), O_RDONLY_CLOEXEC);
  if (fd < 0) {
    return null;
  }
  const parts = [];
  let total = 0;
  let ok = true;
  try {
    const buf = Memory.alloc(CHUNK);
    for (;;) {
      const n = libcRead(fd, buf, CHUNK);
      if (n < 0) {
        ok = false;
        break;
      }
      if (n === 0) {
        break;
      }
      total += n;
      if (total > MAX_PROC_BYTES) {
        ok = false;
        break;
      }
      parts.push(new Uint8Array(buf.readByteArray(n)));
    }
  } finally {
    libcClose(fd);
  }
  if (!ok) {
    return null;
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return all;
}

function memfd () {
  const name = Memory.allocUtf8String('mem');
  if (libcMemfd !== null) {
    return libcMemfd(name, MFD_CLOEXEC);
  }
  const nr = MEMFD_SYSCALL[Process.arch];
  if (libcSyscall === null || nr === undefined) {
    return -1;
  }
  return Number(libcSyscall(nr, name, MFD_CLOEXEC));
}

// A memfd holding `bytes`, or -1.
function memfdOf (bytes) {
  const fd = memfd();
  if (fd < 0) {
    return -1;
  }
  let at = 0;
  if (bytes.length > 0) {
    const buf = Memory.alloc(bytes.length);
    buf.writeByteArray(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length));
    while (at < bytes.length) {
      const n = libcWrite(fd, buf.add(at), bytes.length - at);
      if (n <= 0) {
        libcClose(fd);
        return -1;
      }
      at += n;
    }
  }
  return fd;
}

// The kind of /proc file `path` is (maps, smaps, status or comm), or null.
function procKind (path) {
  const m = PROC_FILE.exec(path);
  if (m === null) {
    return null;
  }
  return (m[1] !== undefined) ? m[1] : m[2];
}

// For a hooked open of `pathPtr`: the filtered copy as a memfd and the
// `/proc/self/fd/<n>` path that opens it, or null to let the call go on.
function substitute (pathPtr) {
  const tid = Process.getCurrentThreadId();
  if (busy.has(tid) || pathPtr.isNull()) {
    return null;
  }
  busy.add(tid);
  try {
    const path = pathPtr.readCString();
    const kind = (path === null) ? null : procKind(path);
    if (kind === null) {
      return null;
    }
    const bytes = readAll(path);
    if (bytes === null) {
      return null;
    }
    const fd = memfdOf(filtered(bytes, kind));
    if (fd < 0) {
      return null;
    }
    return { fd: fd, path: Memory.allocUtf8String('/proc/self/fd/' + fd) };
  } catch (e) {
    return null;
  } finally {
    busy.delete(tid);
  }
}

// The proc-read hook of `name`, whose path is argument `index`.
function procHook (name, index) {
  const id = 'libc.' + name;
  attachNamed(id, name, {
    onEnter (args) {
      this.sub = null;
      if (libcOpen === null || libcRead === null || libcWrite === null || libcClose === null) {
        return;
      }
      const sub = substitute(args[index]);
      if (sub !== null) {
        this.sub = sub;
        args[index] = sub.path;
      }
    },
    onLeave (retval) {
      if (this.sub !== null) {
        // The call opened the copy anew; our own descriptor goes.
        libcClose(this.sub.fd);
        hit(id);
      }
    }
  });
}

try {
  for (const [name, index] of [['open', 0], ['__open_2', 0], ['openat', 1], ['__openat_2', 1], ['fopen', 0]]) {
    procHook(name, index);
  }
} catch (e) {
  // Each hook reports itself; nothing more to do.
}

// strstr and strcasestr: compiled by Frida's CModule, so no call leaves
// native code. `hidden` counts the needles answered NULL.
const STRING_HOOK = `
#include <glib.h>
#include <gum/guminterceptor.h>

#define MAX_NEEDLE 256

volatile gint hidden = 0;

static const char * const words[] = {
  ${WORDS.map((w) => JSON.stringify(w)).join(', ')},
  NULL
};

static int lower (int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

static int names_word (const char * s)
{
  for (int i = 0; i < MAX_NEEDLE && s[i] != 0; i++)
  {
    for (int k = 0; words[k] != NULL; k++)
    {
      const char * w = words[k];
      int j = 0;
      while (w[j] != 0 && i + j < MAX_NEEDLE && s[i + j] != 0 && lower (s[i + j]) == w[j])
        j++;
      if (w[j] == 0)
        return 1;
    }
  }
  return 0;
}

void onEnter (GumInvocationContext * ic)
{
  const char * needle = gum_invocation_context_get_nth_argument (ic, 1);
  int * hide = GUM_IC_GET_INVOCATION_DATA (ic, int);
  *hide = (needle != NULL && names_word (needle)) ? 1 : 0;
}

void onLeave (GumInvocationContext * ic)
{
  int * hide = GUM_IC_GET_INVOCATION_DATA (ic, int);
  if (*hide)
  {
    gum_invocation_context_replace_return_value (ic, NULL);
    g_atomic_int_add (&hidden, 1);
  }
}
`;

function hookStrings () {
  let cm = null;
  try {
    cm = (typeof CModule === 'function') ? new CModule(STRING_HOOK) : null;
  } catch (e) {
    cm = null;
  }
  if (cm === null) {
    notPlaced.push(STRING_CHECKS_NOTE);
    return;
  }
  const placedAny = [attachNamed('libc.strstr', 'strstr', cm), attachNamed('libc.strcasestr', 'strcasestr', cm)];
  if (placedAny.indexOf(true) < 0) {
    notPlaced.push(STRING_CHECKS_NOTE);
    return;
  }
  // One hit a second at most, when needles were hidden.
  let seen = 0;
  setInterval(() => {
    try {
      const now = cm.hidden.readS32();
      if (now !== seen) {
        seen = now;
        hit('libc.strstr');
      }
    } catch (e) {
      // Nothing to report.
    }
  }, 1000);
}

try {
  hookStrings();
} catch (e) {
  notPlaced.push(STRING_CHECKS_NOTE);
}

// pthread_getname_np(thread, buf, len): a name naming one of WORDS reads
// NEUTRAL_NAME (cut to the buffer).
try {
  attachNamed('libc.pthread_getname_np', 'pthread_getname_np', {
    onEnter (args) {
      this.buf = args[1];
      this.len = args[2].toInt32();
    },
    onLeave (retval) {
      try {
        if (retval.toInt32() !== 0 || this.buf.isNull() || this.len <= 0) {
          return;
        }
        const name = this.buf.readCString(this.len);
        if (name === null || !namesWord(name)) {
          return;
        }
        this.buf.writeUtf8String(NEUTRAL_NAME.substring(0, this.len - 1));
        hit('libc.pthread_getname_np');
      } catch (e) {
        // Left as it was.
      }
    }
  });
} catch (e) {
  notPlaced.push('libc.pthread_getname_np');
}

sendReport({ kind: 'hooks', part: 'antifrida', hooked: placed, missing: notPlaced });
