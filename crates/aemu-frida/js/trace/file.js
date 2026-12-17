// File preset: which files the app opens and deletes (paths, cut), never
// what it reads or writes.

import Java from 'frida-java-bridge';
import { bool, cls, hookWhenLoaded, text, traced } from './common.js';

const P = 'file';

// A path from a String or File argument; a FileDescriptor or other object
// as its class name.
function where (v) {
  if (typeof v === 'string') {
    return text(v);
  }
  if (v === null || v === undefined) {
    return null;
  }
  if (cls(v) === 'java.io.FileDescriptor') {
    return 'java.io.FileDescriptor';
  }
  try {
    return text(v.getPath());
  } catch (e) {
    return cls(v);
  }
}

export default function install () {
  Java.perform(() => {
    hookWhenLoaded([
      traced(P, 'java.io.FileInputStream', '$init', (a) => [where(a[0])]),
      traced(P, 'java.io.FileOutputStream', '$init', (a) => [where(a[0]), bool(a[1])]),
      traced(P, 'java.io.RandomAccessFile', '$init', (a) => [where(a[0]), text(a[1])]),
      traced(P, 'java.io.File', 'delete', (a, self) => [where(self)], bool)
    ]);
  });
}
