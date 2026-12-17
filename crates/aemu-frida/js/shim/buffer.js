// The `buffer` module frida-java-bridge imports (lib/mkdex.js, which builds
// DEX files for Java.registerClass). Our scripts never call registerClass, so
// only the bridge's module-level Buffer.from calls run; the rest of what
// mkdex uses is here so the bridge stays whole. Anything else throws.

const NOT_AVAILABLE = 'Not available in AndroidEmulator scripts';

function notAvailable () {
  throw new Error(NOT_AVAILABLE);
}

function utf8 (text) {
  const bytes = [];
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const d = text.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        c = 0x10000 + ((c - 0xd800) << 10) + (d - 0xdc00);
        i++;
      }
    }
    if (c >= 0xd800 && c <= 0xdfff) {
      c = 0xfffd;
    }
    if (c < 0x80) {
      bytes.push(c);
    } else if (c < 0x800) {
      bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c < 0x10000) {
      bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    } else {
      bytes.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return bytes;
}

function checkEncoding (encoding) {
  if (encoding !== undefined && encoding !== 'utf8' && encoding !== 'utf-8') {
    notAvailable();
  }
}

function checkOffset (buf, offset, size) {
  if (!Number.isInteger(offset) || offset < 0 || offset + size > buf.length) {
    throw new RangeError('Offset out of range');
  }
}

export class Buffer extends Uint8Array {
  static from (value, encoding) {
    if (typeof value === 'string') {
      checkEncoding(encoding);
      return Buffer.from(utf8(value));
    }
    if (encoding !== undefined) {
      notAvailable();
    }
    if (value instanceof ArrayBuffer) {
      return Buffer.from(new Uint8Array(value));
    }
    if (Array.isArray(value) || value instanceof Uint8Array) {
      const buf = new Buffer(value.length);
      buf.set(value);
      return buf;
    }
    return notAvailable();
  }

  static alloc (size) {
    if (!Number.isInteger(size) || size < 0) {
      throw new RangeError('Invalid size');
    }
    return new Buffer(size);
  }

  static concat (list, totalLength) {
    if (!Array.isArray(list)) {
      notAvailable();
    }
    const length = (totalLength === undefined)
      ? list.reduce((sum, b) => sum + b.length, 0)
      : totalLength;
    const out = Buffer.alloc(length);
    let offset = 0;
    for (const b of list) {
      if (offset >= length) {
        break;
      }
      const part = b.subarray(0, length - offset);
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  copy (target, targetStart = 0, sourceStart = 0, sourceEnd = this.length) {
    const room = target.length - targetStart;
    if (room <= 0 || sourceEnd <= sourceStart) {
      return 0;
    }
    const part = this.subarray(sourceStart, Math.min(sourceEnd, sourceStart + room));
    target.set(part, targetStart);
    return part.length;
  }

  // As Node's: a view of the same memory, not a copy.
  slice (start, end) {
    return this.subarray(start, end);
  }

  write (text, offset = 0) {
    if (typeof text !== 'string') {
      notAvailable();
    }
    checkOffset(this, offset, 0);
    const bytes = utf8(text);
    const n = Math.min(bytes.length, this.length - offset);
    this.set(bytes.slice(0, n), offset);
    return n;
  }

  writeUInt16LE (value, offset = 0) {
    checkOffset(this, offset, 2);
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    return offset + 2;
  }

  writeUInt32LE (value, offset = 0) {
    checkOffset(this, offset, 4);
    this[offset] = value & 0xff;
    this[offset + 1] = (value >>> 8) & 0xff;
    this[offset + 2] = (value >>> 16) & 0xff;
    this[offset + 3] = (value >>> 24) & 0xff;
    return offset + 4;
  }

  toString () {
    return notAvailable();
  }
}

for (const name of ['allocUnsafe', 'allocUnsafeSlow', 'byteLength', 'compare', 'isBuffer', 'isEncoding']) {
  Object.defineProperty(Buffer, name, { value: notAvailable });
}

for (const name of [
  'equals', 'compare', 'toJSON', 'readUInt8', 'readUInt16LE', 'readUInt16BE', 'readUInt32LE',
  'readUInt32BE', 'readInt8', 'readInt16LE', 'readInt32LE', 'writeUInt8', 'writeUInt16BE',
  'writeUInt32BE', 'writeInt8', 'writeInt16LE', 'writeInt32LE', 'swap16', 'swap32'
]) {
  Object.defineProperty(Buffer.prototype, name, { value: notAvailable });
}

export default { Buffer };
