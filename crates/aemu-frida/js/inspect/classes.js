// Class listing (M7 D8.1, D8.2): the names of the classes the app has
// loaded under a prefix, then the declared methods and constructors (each
// overload) of the first of them, as their names and type names only. No
// class is initialised (Class.forName with initialize false) and no app
// method is called. The host checks every name and cap again.
//
// Payloads (each at most PAYLOAD_MAX bytes of JSON, sent at most
// PER_TICK every TICK_MS, under the event rate cap). Nothing is left out
// uncounted: a name or method that can't be read or sent is in the
// summary, and so are the classes a time limit left unread.
//   { names: [class name, ...] }                        at most `batch` names
//   { classes: [{ c: class name, m: [[name, [param type names], return type name], ...], more: n }] }
//   { summary: { matched, namesOver, skipped, failed, classesOver, methodsOver, totalOver,
//                methodsSkipped, timedOut } }
// then `done`.

import Java from 'frida-java-bridge';
import { payload, done } from './runtime.js';

// A payload's JSON, counted at worst six bytes a non-ASCII unit (an
// escape): with Frida's send wrapper and the nonce around it, the line
// stays under the 4 KiB at which adb cuts the run's output.
const PAYLOAD_MAX = 3584;
// Longest class, method or type name sent, counted as above.
const NAME_BYTES = 1024;
// Largest one method's entry; a larger one is skipped and counted.
const METHOD_MAX = 2048;
// 150 payloads a second, under the event rate cap of 200: nothing is
// dropped.
const PER_TICK = 15;
const TICK_MS = 100;
// The methods of classes still unread after this are left out (counted).
const DEADLINE_MS = 60000;

// A whole number from the config within [0, max]; `fallback` otherwise.
function count (value, fallback, max) {
  return (typeof value === 'number' && Number.isInteger(value) && value >= 0 && value <= max)
    ? value
    : fallback;
}

// The size of `json` as the host may read it, in bytes.
function size (json) {
  let n = 0;
  for (let i = 0; i < json.length; i++) {
    n += (json.charCodeAt(i) < 0x80) ? 1 : 6;
  }
  return n;
}

// Whether `name` can be sent whole: a non-empty string within NAME_BYTES.
function sendable (name) {
  return typeof name === 'string' && name.length > 0 && name.length <= NAME_BYTES &&
    size(JSON.stringify(name)) <= NAME_BYTES;
}

// The name of a java.lang.Class wrapper, or null.
function typeName (cls) {
  try {
    const n = cls.getName();
    return sendable(n) ? n : null;
  } catch (e) {
    return null;
  }
}

// One method or constructor as [name, [param type names], return type
// name], or null when it can't be read or is too large.
function entry (name, params, ret) {
  if (!sendable(name) || ret === null) {
    return null;
  }
  const types = [];
  for (let i = 0; i < params.length; i++) {
    const t = typeName(params[i]);
    if (t === null) {
      return null;
    }
    types.push(t);
  }
  const e = [name, types, ret];
  return (size(JSON.stringify(e)) > METHOD_MAX) ? null : e;
}

// The class `name` through the first loader that has it, without
// initialising it; null when none does. The loader that worked last is
// tried first.
function find (ClassClass, loaders, name) {
  for (let i = 0; i < loaders.length; i++) {
    try {
      const cls = ClassClass.forName(name, false, loaders[i]);
      if (i > 0) {
        const hit = loaders.splice(i, 1)[0];
        loaders.unshift(hit);
      }
      return cls;
    } catch (e) {
      // Not this loader's class.
    }
  }
  return null;
}

// Groups `items` into payloads of at most `max` items and PAYLOAD_MAX
// bytes, each `wrap(group)`.
function batches (items, max, wrap, out) {
  let group = [];
  let bytes = 64;
  for (const item of items) {
    const n = size(JSON.stringify(item)) + 1;
    if (group.length > 0 && (group.length >= max || bytes + n > PAYLOAD_MAX)) {
      out.push(wrap(group));
      group = [];
      bytes = 64;
    }
    group.push(item);
    bytes += n;
  }
  if (group.length > 0) {
    out.push(wrap(group));
  }
}

// The payloads of one listing.
function collect (config) {
  const prefix = (typeof config.prefix === 'string') ? config.prefix : '';
  const maxNames = count(config.maxNames, 20000, 20000);
  const maxClasses = count(config.maxClasses, 2000, 2000);
  const maxPerClass = count(config.maxPerClass, 200, 200);
  const maxTotal = count(config.maxTotal, 100000, 100000);
  const batch = count(config.batch, 500, 500);
  const summary = {
    matched: 0,
    namesOver: 0,
    skipped: 0,
    failed: 0,
    classesOver: 0,
    methodsOver: 0,
    totalOver: 0,
    methodsSkipped: 0,
    timedOut: 0
  };
  const deadline = Date.now() + DEADLINE_MS;
  const out = [];
  let names = [];
  Java.performNow(() => {
    for (const name of Java.enumerateLoadedClassesSync()) {
      if (typeof name !== 'string' || !name.startsWith(prefix) || name.startsWith('[')) {
        continue;
      }
      summary.matched++;
      if (!sendable(name)) {
        summary.skipped++;
      } else {
        names.push(name);
      }
    }
    names.sort();
    names = names.filter((n, i) => i === 0 || names[i - 1] !== n);
    if (names.length > maxNames) {
      summary.namesOver = names.length - maxNames;
      names = names.slice(0, maxNames);
    }
    batches(names, batch, (g) => ({ names: g }), out);

    const ClassClass = Java.use('java.lang.Class');
    const loaders = [];
    if (Java.classFactory.loader !== null) {
      loaders.push(Java.classFactory.loader);
    }
    try {
      for (const l of Java.enumerateClassLoadersSync()) {
        loaders.push(l);
      }
    } catch (e) {
      // Only the app's loader, then the boot one.
    }
    loaders.push(null);

    const read = [];
    let total = 0;
    for (let i = 0; i < names.length; i++) {
      if (i >= maxClasses) {
        summary.classesOver = names.length - maxClasses;
        break;
      }
      if (Date.now() > deadline) {
        summary.timedOut = Math.min(names.length, maxClasses) - i;
        break;
      }
      const cls = find(ClassClass, loaders, names[i]);
      if (cls === null) {
        summary.failed++;
        continue;
      }
      const methods = [];
      let more = 0;
      try {
        const ctors = cls.getDeclaredConstructors();
        for (let k = 0; k < ctors.length; k++) {
          const e = entry('<init>', ctors[k].getParameterTypes(), 'void');
          if (e !== null) {
            methods.push(e);
          } else {
            summary.methodsSkipped++;
          }
        }
        const ms = cls.getDeclaredMethods();
        for (let k = 0; k < ms.length; k++) {
          const m = ms[k];
          const e = entry(m.getName(), m.getParameterTypes(), typeName(m.getReturnType()));
          if (e !== null) {
            methods.push(e);
          } else {
            summary.methodsSkipped++;
          }
        }
      } catch (e) {
        summary.failed++;
        continue;
      }
      if (methods.length > maxPerClass) {
        more = methods.length - maxPerClass;
        summary.methodsOver += more;
        methods.length = maxPerClass;
      }
      if (total + methods.length > maxTotal) {
        const keep = maxTotal - total;
        summary.totalOver += methods.length - keep;
        methods.length = keep;
      }
      total += methods.length;
      read.push({ c: names[i], m: methods, more: more });
    }
    // One class's methods may span several payloads.
    const parts = [];
    for (const r of read) {
      let group = [];
      let bytes = size(JSON.stringify(r.c)) + 64;
      for (const m of r.m) {
        const n = size(JSON.stringify(m)) + 1;
        if (group.length > 0 && bytes + n > PAYLOAD_MAX - 128) {
          parts.push({ c: r.c, m: group, more: 0 });
          group = [];
          bytes = size(JSON.stringify(r.c)) + 64;
        }
        group.push(m);
        bytes += n;
      }
      parts.push({ c: r.c, m: group, more: r.more });
    }
    batches(parts, batch, (g) => ({ classes: g }), out);
  });
  out.push({ summary: summary });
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
      items = collect(config);
    } catch (e) {
      items = [{ summary: { error: true } }];
    }
    pace(items, 0);
  }, 0);
}
