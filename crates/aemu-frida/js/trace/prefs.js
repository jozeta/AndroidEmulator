// Prefs preset: which SharedPreferences keys the app reads and writes. A
// value (read, written or given as a default) is recorded only as its type
// and length, never itself.

import Java from 'frida-java-bridge';
import { bool, cls, hookWhenLoaded, isLong, name, traced } from './common.js';

const P = 'prefs';
const PREFS = 'android.app.SharedPreferencesImpl';
const EDITOR = 'android.app.SharedPreferencesImpl$EditorImpl';

// A value as its type and size: "string(12)", "number", "boolean",
// "java.util.HashSet(3)", or null.
function shape (v) {
  if (v === null || v === undefined) {
    return null;
  }
  if (typeof v === 'string') {
    return 'string(' + v.length + ')';
  }
  if (typeof v === 'number' || typeof v === 'boolean' || isLong(v)) {
    return isLong(v) ? 'number' : typeof v;
  }
  try {
    if (typeof v.size === 'function') {
      return cls(v) + '(' + v.size() + ')';
    }
  } catch (e) {
    // Fall back to the class name.
  }
  return cls(v);
}

const keyAndValue = (a) => [name(a[0]), shape(a[1])];
const keyOnly = (a) => [name(a[0])];
const none = () => [];

export default function install () {
  Java.perform(() => {
    const specs = [];
    for (const getter of ['getString', 'getStringSet', 'getInt', 'getLong', 'getFloat', 'getBoolean']) {
      specs.push(traced(P, PREFS, getter, keyAndValue, shape));
    }
    specs.push(traced(P, PREFS, 'contains', keyOnly, bool));
    specs.push(traced(P, PREFS, 'getAll', none, shape));
    for (const put of ['putString', 'putStringSet', 'putInt', 'putLong', 'putFloat', 'putBoolean']) {
      specs.push(traced(P, EDITOR, put, keyAndValue));
    }
    specs.push(traced(P, EDITOR, 'remove', keyOnly));
    specs.push(traced(P, EDITOR, 'clear', none));
    specs.push(traced(P, EDITOR, 'commit', none, bool));
    specs.push(traced(P, EDITOR, 'apply', none));
    hookWhenLoaded(specs);
  });
}
