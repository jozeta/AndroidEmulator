// JNI registrations preset: every native method the app registers with
// RegisterNatives, as its class, method name, JNI signature, the module
// that holds the function and the function's offset in that module
// (address - module.base). Names and offsets only: no argument values, no
// bytes of the function.
//
// RegisterNatives is taken from the JNIEnv function table, slot 215 per the
// JNI specification's Interface Function Table, rather than from libart's
// mangled symbol, which differs by release.

import Java from 'frida-java-bridge';
import { cut, trace } from './common.js';

const P = 'jni';
const API = 'JNIEnv.RegisterNatives';
// Most methods read from one call (the event rate cap applies as well).
const MAX_METHODS = 4096;

// A C string from the app's memory, cut; '' when it can't be read.
function cString (p) {
  try {
    if (p.isNull()) {
      return '';
    }
    const s = p.readCString(1024);
    return (s === null) ? '' : cut(s);
  } catch (e) {
    return '';
  }
}

// The class name of a jclass, through the calling thread's JNIEnv; ''.
function classNameOf (handle) {
  try {
    const env = Java.vm.tryGetEnv();
    if (env === null) {
      return '';
    }
    return cut(env.getClassName(handle));
  } catch (e) {
    return '';
  }
}

// The module holding `fn` and fn's offset in it as '0x…'; both '' when no
// module holds it.
function where (fn) {
  try {
    const m = Process.findModuleByAddress(fn);
    if (m === null) {
      return ['', ''];
    }
    const hex = fn.sub(m.base).toString(16);
    return [cut(m.name), hex.startsWith('0x') ? hex : '0x' + hex];
  } catch (e) {
    return ['', ''];
  }
}

// One JNINativeMethod array: { const char *name; const char *signature;
// void *fnPtr; } per method.
function report (clazz, methods, count) {
  const className = classNameOf(clazz);
  const size = 3 * Process.pointerSize;
  const n = Math.min(count, MAX_METHODS);
  for (let i = 0; i < n; i++) {
    let entry;
    let name = '';
    let signature = '';
    let fn = null;
    try {
      entry = methods.add(i * size);
      name = cString(entry.readPointer());
      signature = cString(entry.add(Process.pointerSize).readPointer());
      fn = entry.add(2 * Process.pointerSize).readPointer();
    } catch (e) {
      return;
    }
    const [moduleName, offset] = where(fn);
    trace(P, API, [className, name, signature, moduleName, offset], null);
  }
}

export default function install () {
  Java.perform(() => {
    const env = Java.vm.getEnv();
    const table = env.handle.readPointer();
    const registerNatives = table.add(215 * Process.pointerSize).readPointer();
    Interceptor.attach(registerNatives, {
      // jint RegisterNatives(JNIEnv *env, jclass clazz,
      //     const JNINativeMethod *methods, jint nMethods)
      onEnter (args) {
        try {
          const count = args[3].toInt32();
          if (count > 0 && !args[2].isNull()) {
            report(args[1], args[2], count);
          }
        } catch (e) {
          // A call we can't read is left out; the app's call goes on.
        }
      }
    });
  });
}
