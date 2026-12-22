// Process memory search (M7 D9.2, D9.3): the byte patterns the host made
// (hex pairs and `??`, from the user's text, hex or regex prefix; no regex
// runs here) are looked for with Memory.scanSync over the readable ranges
// of the process (Process.enumerateRanges('r--')), each range in its own
// try, so an unmapped or faulting page ends that range, not the app.
//
// - Skipped, each counted: our own agent's ranges (cloaked by Frida, its exact
//   memfd names, or our own folder), ranges without a read right (guard
//   pages), device mappings under /dev/ other than ashmem, and ranges over
//   MAX_RANGE.
// - Caps: MAX_TOTAL bytes scanned in all, MAX_HITS hits, LIMIT_MS for the
//   whole run (the scan stops RESERVE_MS before it, so the hits are sent in
//   time). Whatever a cap or a fault left out is counted in the summary.
// - A range is scanned in CHUNK pieces (overlapping by the pattern's length
//   less one, each match taken once), so one scan never builds a huge list.
// - Each hit: its address, module and offset (or none), the range's
//   protection, and an excerpt of BEFORE bytes before it and AFTER bytes
//   from it (within its range), as hex.
//
// Payloads (each at most PAYLOAD_MAX bytes as a line, counting a non-ASCII
// unit as six: adb cuts a line at 4 KiB), PER_TICK every TICK_MS:
//   { hits: [{ a: address hex, m: module | null, o: offset hex | null,
//              p: protection, x: excerpt hex, at: hit's index in it, k: pattern }, ...] }
//   { summary: { ranges, scanned, big, skipped (our agent's), noread, devices,
//                failed, totalOver, timedOut, hitsOver, unsent, names } }
// then `done`. Nothing is logged.

import { payload, done } from './runtime.js';

const MAX_RANGE = 536870912;
const MAX_TOTAL = 4294967296;
const MAX_HITS = 1000;
const LIMIT_MS = 60000;
// The time the hits need to be sent after the scan.
const RESERVE_MS = 15000;
const BEFORE = 64;
const AFTER = 192;
const CHUNK = 65536;
// At most two patterns (the text and its UTF-16LE form) of 256 bytes.
const MAX_PATTERNS = 2;
const MAX_PATTERN_BYTES = 256;
// A payload's JSON, counted at worst six bytes a non-ASCII unit: with
// Frida's send wrapper and the nonce around it, the line stays under the
// 4 KiB at which adb cuts the run's output.
const PAYLOAD_MAX = 3584;
// Longest module name sent, counted as above; a longer one is left out
// (counted in `names`).
const NAME_BYTES = 512;
// 150 payloads a second, under the event rate cap of 200.
const PER_TICK = 15;
const TICK_MS = 100;
const HEX = '0123456789abcdef';

// The size of `json` as the host may read it, in bytes.
function size (json) {
  let n = 0;
  for (let i = 0; i < json.length; i++) {
    n += (json.charCodeAt(i) < 0x80) ? 1 : 6;
  }
  return n;
}

// The host's pattern text when it is pairs of lower-case hex digits or
// `??`, one space apart, at most MAX_PATTERN_BYTES of them, neither first
// nor last a wildcard; its length in bytes, or 0.
function patternLength (text) {
  if (typeof text !== 'string' || text.length === 0 || text.length % 3 !== 2) {
    return 0;
  }
  const n = (text.length + 1) / 3;
  if (n > MAX_PATTERN_BYTES) {
    return 0;
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charAt(i);
    if (i % 3 === 2) {
      if (c !== ' ') {
        return 0;
      }
    } else if (c !== '?' && HEX.indexOf(c) === -1) {
      return 0;
    }
  }
  for (let i = 0; i < text.length; i += 3) {
    if ((text.charAt(i) === '?') !== (text.charAt(i + 1) === '?')) {
      return 0;
    }
  }
  if (text.charAt(0) === '?' || text.charAt(text.length - 1) === '?') {
    return 0;
  }
  return n;
}

// The config's patterns, each { text, length, matcher }.
function patternsOf (config) {
  const out = [];
  const list = Array.isArray(config.patterns) ? config.patterns : [];
  for (let i = 0; i < list.length && out.length < MAX_PATTERNS; i++) {
    const length = patternLength(list[i]);
    if (length === 0) {
      continue;
    }
    let matcher = list[i];
    if (typeof MatchPattern === 'function') {
      matcher = new MatchPattern(list[i]);
    }
    out.push({ length: length, matcher: matcher, k: i });
  }
  return out;
}

// Our device folder: our own Frida files are under it, never the app's.
const OUR_FOLDER = '/data/local/tmp/aemu-frida/';
// The names Frida's injected agent has in memory (a memfd), exactly.
const AGENT_NAMES = [
  '/memfd:frida-agent-64.so',
  '/memfd:frida-agent-64.so (deleted)',
  '/memfd:frida-agent-32.so',
  '/memfd:frida-agent-32.so (deleted)'
];

// Whether `range` is our own injected agent's: Frida cloaks its memory, and
// otherwise only its exact memfd names or our own folder tell. An app's file
// whose name merely contains "frida" or "guard" is searched.
function isAgent (range) {
  try {
    if (typeof Cloak !== 'undefined' && Cloak.hasRangeContaining(range.base)) {
      return true;
    }
  } catch (e) {
    // No cloak check: the exact names still tell.
  }
  const path = (range.file && typeof range.file.path === 'string') ? range.file.path : '';
  return AGENT_NAMES.indexOf(path) !== -1 || path.indexOf(OUR_FOLDER) === 0;
}

// Whether `range` can't be read (a guard page has no read right).
function isUnreadable (range) {
  const p = (typeof range.protection === 'string') ? range.protection : '';
  if (p.charAt(0) !== 'r') {
    return true;
  }
  return false;
}

// Whether `range` maps a device (reading one can fault or stall it);
// ashmem is ordinary memory.
function isDevice (range) {
  const path = (range.file && typeof range.file.path === 'string') ? range.file.path : '';
  return path.indexOf('/dev/') === 0 && path.indexOf('/dev/ashmem') !== 0;
}

// `bytes` (an ArrayBuffer) as lower-case hex.
function hexOf (bytes) {
  const u = new Uint8Array(bytes);
  let s = '';
  for (let i = 0; i < u.length; i++) {
    s += HEX.charAt(u[i] >> 4) + HEX.charAt(u[i] & 15);
  }
  return s;
}

// `n` (a NativePointer or UInt64) as hex without 0x.
function addressHex (n) {
  const s = n.toString(16);
  return (s.indexOf('0x') === 0) ? s.substring(2) : s;
}

// The module of `address` and the offset in it, or nulls; a name too long
// to send is left out and counted.
function moduleOf (address, summary) {
  try {
    const m = Process.findModuleByAddress(address);
    if (m === null) {
      return [null, null];
    }
    const name = m.name;
    if (typeof name !== 'string' || name.length > NAME_BYTES || size(JSON.stringify(name)) > NAME_BYTES) {
      summary.names++;
      return [null, addressHex(address.sub(m.base))];
    }
    return [name, addressHex(address.sub(m.base))];
  } catch (e) {
    return [null, null];
  }
}

// One hit at `offset` in `range` (a match of pattern `k`), or null when its
// excerpt can't be read.
function hitAt (range, offset, k, summary) {
  const before = Math.min(BEFORE, offset);
  const after = Math.min(AFTER, range.size - offset);
  let bytes;
  try {
    bytes = range.base.add(offset - before).readByteArray(before + after);
  } catch (e) {
    return null;
  }
  if (bytes === null) {
    return null;
  }
  const address = range.base.add(offset);
  const mod = moduleOf(address, summary);
  return {
    a: addressHex(address),
    m: mod[0],
    o: mod[1],
    p: range.protection,
    x: hexOf(bytes),
    at: before,
    k: k
  };
}

// Scans `range` for `patterns` in 64 KiB chunks, adding hits to `hits`
// until `stop()` says so; the offset it got to (range.size when whole).
function scanRange (range, patterns, hits, summary, stop) {
  let off = 0;
  while (off < range.size) {
    if (stop()) {
      return off;
    }
    const len = Math.min(CHUNK, range.size - off);
    for (const p of patterns) {
      const span = Math.min(len + p.length - 1, range.size - off);
      if (span < p.length) {
        continue;
      }
      const start = range.base.add(off);
      const limit = start.add(len);
      const found = Memory.scanSync(start, span, p.matcher);
      for (const f of found) {
        if (f.address.compare(limit) >= 0) {
          continue;
        }
        if (hits.length >= MAX_HITS) {
          summary.hitsOver = true;
          return off;
        }
        const at = uint64(f.address.sub(range.base).toString()).toNumber();
        const hit = hitAt(range, at, p.k, summary);
        if (hit === null) {
          summary.unsent++;
        } else {
          hits.push(hit);
        }
      }
    }
    off += len;
  }
  return off;
}

// The hits and the summary of one search.
function search (config) {
  const summary = {
    ranges: 0,
    scanned: 0,
    big: 0,
    skipped: 0,
    noread: 0,
    devices: 0,
    failed: 0,
    totalOver: 0,
    timedOut: 0,
    hitsOver: false,
    unsent: 0,
    names: 0
  };
  const hits = [];
  const patterns = patternsOf(config);
  if (patterns.length === 0) {
    summary.error = 'pattern';
    return { hits: hits, summary: summary };
  }
  const deadline = Date.now() + LIMIT_MS - RESERVE_MS;
  let ranges;
  try {
    ranges = Process.enumerateRanges('r--');
  } catch (e) {
    summary.error = 'ranges';
    return { hits: hits, summary: summary };
  }
  summary.ranges = ranges.length;
  let late = false;
  const stop = () => {
    if (Date.now() > deadline) {
      late = true;
    }
    return late || hits.length >= MAX_HITS;
  };
  for (let i = 0; i < ranges.length; i++) {
    const r = ranges[i];
    if (isAgent(r)) {
      summary.skipped++;
      continue;
    }
    if (isUnreadable(r)) {
      summary.noread++;
      continue;
    }
    if (isDevice(r)) {
      summary.devices++;
      continue;
    }
    if (r.size > MAX_RANGE) {
      summary.big++;
      continue;
    }
    if (summary.scanned + r.size > MAX_TOTAL) {
      summary.totalOver = ranges.length - i;
      break;
    }
    if (stop()) {
      if (late) {
        summary.timedOut = ranges.length - i;
      } else {
        summary.hitsOver = true;
      }
      break;
    }
    let got = 0;
    try {
      got = scanRange(r, patterns, hits, summary, stop);
    } catch (e) {
      summary.failed++;
      continue;
    }
    summary.scanned += got;
    if (got < r.size) {
      if (late) {
        summary.timedOut = ranges.length - i;
      } else {
        summary.hitsOver = true;
      }
      break;
    }
  }
  return { hits: hits, summary: summary };
}

// The payloads of `found`: hits grouped under PAYLOAD_MAX, then the
// summary.
function payloads (found) {
  const out = [];
  let group = [];
  let bytes = 64;
  for (const hit of found.hits) {
    const n = size(JSON.stringify(hit)) + 1;
    if (n + 64 > PAYLOAD_MAX) {
      found.summary.unsent++;
      continue;
    }
    if (group.length > 0 && bytes + n > PAYLOAD_MAX) {
      out.push({ hits: group });
      group = [];
      bytes = 64;
    }
    group.push(hit);
    bytes += n;
  }
  if (group.length > 0) {
    out.push({ hits: group });
  }
  out.push({ summary: found.summary });
  return out;
}

// Sends `items` from `i` on, PER_TICK every TICK_MS; then `done`.
function pace (items, i) {
  const end = Math.min(i + PER_TICK, items.length);
  for (; i < end; i++) {
    payload(items[i]);
  }
  if (i < items.length) {
    setTimeout(() => pace(items, i), TICK_MS);
  } else {
    done();
  }
}

export default function run (config) {
  setTimeout(() => {
    let items;
    try {
      items = payloads(search(config));
    } catch (e) {
      items = [{ summary: { error: 'search' } }];
    }
    pace(items, 0);
  }, 0);
}
