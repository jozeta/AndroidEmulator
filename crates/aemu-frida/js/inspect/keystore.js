// Android Keystore view (M7 D11.2–D11.4): the app's AndroidKeyStore
// entries with each key's attributes from KeyInfo (through the provider's
// own KeyFactory or SecretKeyFactory, getKeySpec(key, KeyInfo.class)) and
// each certificate's subject, issuer and not-after. Key bytes are never
// read: no key is encoded or exported, and no key material is asked for.
//
// With `watch` the run stays alive and says which AndroidKeyStore key each
// Cipher.init, Signature.initSign/initVerify and Mac.init uses: the
// operation, the transformation and the alias (from keys the app got with
// KeyStore.getKey/getEntry in this run, else none). Only the opmode and
// the key argument of those calls are looked at: no data, IV, parameter or
// output is read or sent.
//
// Only framework objects are called (their class comes from the boot class
// loader, checked first): no method of an app class runs. The provider is
// picked from Security.getProviders() before anything is asked of it, and
// every lookup goes to that provider object, so an app's provider placed
// ahead of AndroidKeyStore never runs. A key use is reported once per call
// of the app (the outermost hooked call on its thread), after it returned.
//
// Every text sent goes through common.js `cut`: a lone surrogate becomes
// U+FFFD (the host's JSON parser refuses one) and a pair is never split.
//
// Payloads (each at most PAYLOAD_MAX bytes of JSON, non-ASCII counted six
// bytes, sent at most PER_TICK every TICK_MS):
//   { k: { a: alias, t: type, at: [[name, value], ...], c: [[subject, issuer, notAfterMs], ...] } }
//       one alias may span several payloads; later ones add to it
//   { summary: { aliases, over, failed, cut, unsent, timedOut, error, watch, hooksFailed, sdk } }
//   { use: { op, tf, a } }          a key use (watch only); `a` null: unknown alias
//   { usesDropped: n }              uses over USES_PER_SECOND (watch only)
// then `done` (unless watching).

import Java from 'frida-java-bridge';
import { payload, done } from './runtime.js';
import { cut } from '../trace/common.js';

const PAYLOAD_MAX = 3584;
// Longest alias, algorithm, mode or padding name sent; a longer one is cut
// and counted.
const NAME_BYTES = 512;
// Longest subject or issuer sent; a longer one is cut and counted.
const DN_BYTES = 1024;
// Most entries of one string list (block modes, paddings, digests).
const LIST_MAX = 16;
// Most certificates of one chain.
const CHAIN_MAX = 16;
// Most aliases read (D11.2); the rest are counted.
const MAX_ALIASES = 500;
// Most aliases enumerated at all.
const ENUM_MAX = 100000;
const PER_TICK = 15;
const TICK_MS = 100;
// Aliases still unread after this are counted as timed out.
const LIST_MS = 20000;
// Key uses sent a second (watch); the rest are counted.
const USES_PER_SECOND = 40;
// Keys remembered with their alias (watch); later ones are counted.
const REMEMBER_MAX = 1024;

// The size of `json` as the host may read it, in bytes.
function size (json) {
  let n = 0;
  for (let i = 0; i < json.length; i++) {
    n += (json.charCodeAt(i) < 0x80) ? 1 : 6;
  }
  return n;
}

// `s` with every lone surrogate made U+FFFD and cut to at most `max` bytes
// as `size` counts them, never between a surrogate pair; `onCut()` is told
// of either change.
function capped (s, max, onCut) {
  if (typeof s !== 'string') {
    return null;
  }
  const whole = cut(s, s.length);
  if (size(JSON.stringify(whole)) <= max) {
    if (whole !== s) {
      onCut();
    }
    return whole;
  }
  onCut();
  let out = '';
  for (let i = 0; i < whole.length;) {
    const c = whole.charCodeAt(i);
    // `whole` has no lone surrogate: a high one starts a pair.
    const n = (c >= 0xd800 && c <= 0xdbff) ? 2 : 1;
    const next = out + whole.slice(i, i + n);
    if (size(JSON.stringify(next)) > max - 8) {
      break;
    }
    out = next;
    i += n;
  }
  return out;
}

// Whether `o` is an object of a class the boot class loader defined (a
// framework object, never an app's): getClass and getName are final.
function boot (o) {
  if (o === null || o === undefined) {
    return false;
  }
  try {
    const loader = o.getClass().getClassLoader();
    return loader === null || loader.getClass().getName() === 'java.lang.BootClassLoader';
  } catch (e) {
    return false;
  }
}

// The class name of a framework object `o`, or null.
function className (o) {
  try {
    return boot(o) ? o.getClass().getName() : null;
  } catch (e) {
    return null;
  }
}

// Whether `o` is an AndroidKeyStore key object of the framework.
function keystoreKey (o) {
  const n = className(o);
  return n !== null && n.startsWith('android.security.keystore');
}

// The value of `fn()`, or `undefined` when it throws (a method missing on
// this release, or a key that can't say).
function read (fn) {
  try {
    return fn();
  } catch (e) {
    return undefined;
  }
}

// A java.util.Date as epoch milliseconds, null for none.
function millis (d) {
  if (d === null || d === undefined) {
    return null;
  }
  const t = read(() => Number(d.getTime()));
  return (typeof t === 'number' && Number.isFinite(t)) ? t : undefined;
}

// A String[] as at most LIST_MAX names.
function names (arr, onCut) {
  if (arr === null || arr === undefined) {
    return undefined;
  }
  const out = [];
  for (let i = 0; i < arr.length; i++) {
    if (out.length >= LIST_MAX) {
      onCut();
      break;
    }
    const s = capped(arr[i], NAME_BYTES, onCut);
    if (s !== null) {
      out.push(s);
    }
  }
  return out;
}

// The framework's AndroidKeyStore provider (set by `collect`).
let ksProvider = null;

// The framework's AndroidKeyStore provider, picked from the installed list
// by its class loader before anything is asked of it, or null. Listing the
// providers runs no provider's code.
function provider () {
  const all = Java.use('java.security.Security').getProviders();
  for (let i = 0; i < all.length; i++) {
    const p = all[i];
    if (boot(p) && read(() => p.getName()) === 'AndroidKeyStore') {
      return p;
    }
  }
  return null;
}

// The KeyInfo of framework key `key`, through the provider's own factory.
function keyInfo (key, secret) {
  const alg = key.getAlgorithm();
  const KeyInfo = Java.use('android.security.keystore.KeyInfo');
  const factory = secret
    ? Java.use('javax.crypto.SecretKeyFactory').getInstance
      .overload('java.lang.String', 'java.security.Provider').call(null, alg, ksProvider)
    : Java.use('java.security.KeyFactory').getInstance
      .overload('java.lang.String', 'java.security.Provider').call(null, alg, ksProvider);
  const spec = factory.getKeySpec(key, KeyInfo.class);
  if (!boot(spec)) {
    return null;
  }
  return Java.cast(spec, KeyInfo);
}

// A key's attributes (D11.2) as [name, value] pairs; API-level ones only
// where they exist.
function attributes (key, secret, sdk, onCut) {
  const at = [];
  const put = (name, value) => {
    if (value !== undefined) {
      at.push([name, value]);
    }
  };
  put('algorithm', capped(read(() => key.getAlgorithm()), NAME_BYTES, onCut));
  const info = keyInfo(key, secret);
  if (info === null) {
    return null;
  }
  put('size', read(() => info.getKeySize()));
  put('purposes', read(() => info.getPurposes()));
  put('blockModes', names(read(() => info.getBlockModes()), onCut));
  put('encryptionPaddings', names(read(() => info.getEncryptionPaddings()), onCut));
  put('signaturePaddings', names(read(() => info.getSignaturePaddings()), onCut));
  put('digests', names(read(() => info.getDigests()), onCut));
  put('userAuthRequired', read(() => info.isUserAuthenticationRequired()));
  put('authValiditySeconds', read(() => info.getUserAuthenticationValidityDurationSeconds()));
  if (sdk >= 30) {
    put('authType', read(() => info.getUserAuthenticationType()));
  }
  if (sdk >= 31) {
    put('securityLevel', read(() => info.getSecurityLevel()));
  } else {
    put('insideSecureHardware', read(() => info.isInsideSecureHardware()));
  }
  put('origin', read(() => info.getOrigin()));
  put('invalidatedByBiometricEnrollment', read(() => info.isInvalidatedByBiometricEnrollment()));
  // Only on releases that have it.
  if (typeof info.isUnlockedDeviceRequired === 'function') {
    put('unlockedDeviceRequired', read(() => info.isUnlockedDeviceRequired()));
  }
  put('validityStart', millis(read(() => info.getKeyValidityStart())));
  put('validityOriginationEnd', millis(read(() => info.getKeyValidityForOriginationEnd())));
  put('validityConsumptionEnd', millis(read(() => info.getKeyValidityForConsumptionEnd())));
  return at;
}

// A certificate as [subject, issuer, notAfterMs], or null.
function certificate (cert, onCut) {
  if (!boot(cert)) {
    return null;
  }
  const X509 = Java.use('java.security.cert.X509Certificate');
  const x = Java.cast(cert, X509);
  const subject = capped(read(() => x.getSubjectX500Principal().getName()), DN_BYTES, onCut);
  const issuer = capped(read(() => x.getIssuerX500Principal().getName()), DN_BYTES, onCut);
  const notAfter = millis(read(() => x.getNotAfter()));
  if (subject === null || issuer === null || notAfter === undefined) {
    return null;
  }
  return [subject, issuer, notAfter];
}

// One alias: its type, attributes and chain.
function entry (ks, alias, sdk, summary) {
  const onCut = () => { summary.cut++; };
  const KS = 'java.security.KeyStore$';
  const is = (c) => read(() => ks.entryInstanceOf(alias, Java.use(KS + c).class)) === true;
  let type = 'unknown';
  if (is('PrivateKeyEntry')) {
    type = 'private';
  } else if (is('SecretKeyEntry')) {
    type = 'secret';
  } else if (is('TrustedCertificateEntry')) {
    type = 'certificate';
  }
  let at = [];
  if (type === 'private' || type === 'secret') {
    const key = read(() => ks.getKey(alias, null));
    if (!keystoreKey(key)) {
      summary.failed++;
      return null;
    }
    const read_ = read(() => attributes(key, type === 'secret', sdk, onCut));
    if (read_ === null || read_ === undefined) {
      summary.failed++;
      return null;
    }
    at = read_;
  }
  const chain = [];
  let certs = null;
  if (type === 'private') {
    certs = read(() => ks.getCertificateChain(alias));
  } else if (type === 'certificate') {
    const one = read(() => ks.getCertificate(alias));
    certs = (one === null || one === undefined) ? null : [one];
  }
  if (certs !== null && certs !== undefined) {
    for (let i = 0; i < certs.length; i++) {
      if (chain.length >= CHAIN_MAX) {
        onCut();
        break;
      }
      const c = read(() => certificate(certs[i], onCut));
      if (c === null || c === undefined) {
        summary.failed++;
      } else {
        chain.push(c);
      }
    }
  }
  return { t: type, at: at, c: chain };
}

// One alias's payloads, each within PAYLOAD_MAX: the attributes and the
// chain spread over as many as they need.
function parts (alias, e, summary, out) {
  const base = size(JSON.stringify({ k: { a: alias, t: e.t, at: [], c: [] } })) + 16;
  if (base > PAYLOAD_MAX) {
    summary.unsent++;
    return;
  }
  let cur = { a: alias, t: e.t, at: [], c: [] };
  let bytes = base;
  const flush = () => {
    out.push({ k: cur });
    cur = { a: alias, t: e.t, at: [], c: [] };
    bytes = base;
  };
  const add = (list, item) => {
    const n = size(JSON.stringify(item)) + 1;
    if (base + n > PAYLOAD_MAX) {
      summary.unsent++;
      return;
    }
    if (bytes + n > PAYLOAD_MAX) {
      flush();
    }
    cur[list].push(item);
    bytes += n;
  };
  for (const a of e.at) {
    add('at', a);
  }
  for (const c of e.c) {
    add('c', c);
  }
  flush();
}

// The SDK level of the device.
function sdkInt () {
  const v = read(() => Java.use('android.os.Build$VERSION').SDK_INT.value);
  return (typeof v === 'number') ? v : 0;
}

// The app's AndroidKeyStore from the framework's provider `p`, loaded.
function keystore (p) {
  const ks = Java.use('java.security.KeyStore').getInstance
    .overload('java.lang.String', 'java.security.Provider').call(null, 'AndroidKeyStore', p);
  ks.load.overload('java.security.KeyStore$LoadStoreParameter').call(ks, null);
  return ks;
}

// The payloads of the listing.
function collect (config, summary) {
  const out = [];
  const maxAliases = (typeof config.maxAliases === 'number' && config.maxAliases >= 0 &&
    config.maxAliases <= MAX_ALIASES) ? config.maxAliases : MAX_ALIASES;
  const deadline = Date.now() + LIST_MS;
  const sdk = sdkInt();
  summary.sdk = sdk;
  ksProvider = provider();
  if (ksProvider === null) {
    summary.error = true;
    return out;
  }
  const ks = keystore(ksProvider);
  let all = [];
  const en = ks.aliases();
  while (en.hasMoreElements()) {
    if (all.length >= ENUM_MAX) {
      summary.over++;
      break;
    }
    const a = en.nextElement();
    // String is final: its toString is no app code.
    const s = (typeof a === 'string')
      ? a
      : (className(a) === 'java.lang.String' ? read(() => a.toString()) : null);
    if (typeof s === 'string') {
      all.push(s);
    } else {
      summary.failed++;
    }
  }
  all.sort();
  summary.aliases = all.length;
  if (all.length > maxAliases) {
    summary.over += all.length - maxAliases;
    all = all.slice(0, maxAliases);
  }
  for (let i = 0; i < all.length; i++) {
    if (Date.now() > deadline) {
      summary.timedOut = all.length - i;
      break;
    }
    const alias = capped(all[i], NAME_BYTES, () => { summary.cut++; });
    const e = read(() => entry(ks, all[i], sdk, summary));
    if (e === null || e === undefined) {
      continue;
    }
    parts(alias, e, summary, out);
  }
  return out;
}

// Sends `items` from `i` on, PER_TICK every TICK_MS; then `then()`.
function pace (items, i, then) {
  const end = Math.min(i + PER_TICK, items.length);
  for (; i < end; i++) {
    payload(items[i]);
  }
  if (i < items.length) {
    setTimeout(() => pace(items, i, then), TICK_MS);
  } else {
    then();
  }
}

// Watching key use (D11.3).
const listing = new Set();
const remembered = new Map();
let rememberedCount = 0;
let rememberOver = 0;
let usesInWindow = 0;
let windowStart = 0;
let usesDropped = 0;

// Notes `key` as the key of `alias` (a key the app got from the keystore).
function remember (key, alias) {
  if (!keystoreKey(key) || typeof alias !== 'string') {
    return;
  }
  const h = key.hashCode();
  const bucket = remembered.get(h) || [];
  for (const r of bucket) {
    if (r.alias === alias && read(() => r.key.equals(key)) === true) {
      return;
    }
  }
  if (rememberedCount >= REMEMBER_MAX) {
    rememberOver++;
    return;
  }
  bucket.push({ key: Java.retain(key), alias: capped(alias, NAME_BYTES, () => {}) });
  remembered.set(h, bucket);
  rememberedCount++;
}

// The alias of `key`, or null when this run didn't see it come from the
// keystore (or two aliases could be meant).
function aliasOf (key) {
  const bucket = remembered.get(key.hashCode()) || [];
  let found = null;
  for (const r of bucket) {
    if (read(() => r.key.equals(key)) === true) {
      if (found !== null && found !== r.alias) {
        return null;
      }
      found = r.alias;
    }
  }
  return found;
}

const CIPHER_OPS = { 1: 'encrypt', 2: 'decrypt', 3: 'wrap', 4: 'unwrap' };

// A use of `key` by `self` (a Cipher, Signature or Mac) for `op`.
function used (self, op, key) {
  if (listing.has(Process.getCurrentThreadId()) || !keystoreKey(key)) {
    return;
  }
  const now = Date.now();
  if (now - windowStart >= 1000) {
    windowStart = now;
    usesInWindow = 0;
  }
  if (usesInWindow >= USES_PER_SECOND) {
    usesDropped++;
    return;
  }
  usesInWindow++;
  // getAlgorithm is final on Cipher, Signature and Mac.
  const tf = capped(read(() => self.getAlgorithm()), NAME_BYTES, () => {});
  payload({ use: { op: op, tf: (typeof tf === 'string') ? tf : '', a: aliasOf(key) } });
}

// Hooked calls running on each thread: init(int, Key) calls the hooked
// init(int, Key, SecureRandom), and one call of the app is one use.
const depth = new Map();

// Hooks every overload of `method` of class `cls` whose argument `at` is of
// type `type`; `note(self, args)` sees only the opmode and the key, and only
// for the outermost hooked call on its thread, once it returned (an init
// that threw is no use).
function hookAll (cls, method, at, type, note, summary) {
  let C;
  try {
    C = Java.use(cls);
  } catch (e) {
    summary.hooksFailed++;
    return;
  }
  for (const ov of C[method].overloads) {
    const types = ov.argumentTypes.map((t) => t.className);
    if (types[at] !== type) {
      continue;
    }
    try {
      ov.implementation = function (...args) {
        const tid = Process.getCurrentThreadId();
        const level = depth.get(tid) || 0;
        const outer = level === 0;
        depth.set(tid, level + 1);
        try {
          const result = ov.apply(this, args);
          if (outer) {
            try {
              note(this, args);
            } catch (e) {
              // Never in the app's way.
            }
          }
          return result;
        } finally {
          if (outer) {
            depth.delete(tid);
          } else {
            depth.set(tid, level);
          }
        }
      };
    } catch (e) {
      summary.hooksFailed++;
    }
  }
}

// Hooks getKey/getEntry (to name aliases) and the key uses.
function watch (summary) {
  const KS = Java.use('java.security.KeyStore');
  for (const name of ['getKey', 'getEntry']) {
    for (const ov of KS[name].overloads) {
      try {
        ov.implementation = function (...args) {
          const result = ov.apply(this, args);
          try {
            if (!listing.has(Process.getCurrentThreadId()) && this.getType() === 'AndroidKeyStore') {
              let key = result;
              const n = className(result);
              if (n === 'java.security.KeyStore$PrivateKeyEntry') {
                key = Java.cast(result, Java.use(n)).getPrivateKey();
              } else if (n === 'java.security.KeyStore$SecretKeyEntry') {
                key = Java.cast(result, Java.use(n)).getSecretKey();
              }
              remember(key, args[0]);
            }
          } catch (e) {
            // Never in the app's way.
          }
          return result;
        };
      } catch (e) {
        summary.hooksFailed++;
      }
    }
  }
  hookAll('javax.crypto.Cipher', 'init', 1, 'java.security.Key',
    (self, a) => used(self, CIPHER_OPS[a[0]] || 'cipher', a[1]), summary);
  hookAll('java.security.Signature', 'initSign', 0, 'java.security.PrivateKey',
    (self, a) => used(self, 'sign', a[0]), summary);
  hookAll('java.security.Signature', 'initVerify', 0, 'java.security.PublicKey',
    (self, a) => used(self, 'verify', a[0]), summary);
  hookAll('javax.crypto.Mac', 'init', 0, 'java.security.Key',
    (self, a) => used(self, 'mac', a[0]), summary);
  setInterval(() => {
    if (usesDropped > 0) {
      const n = usesDropped;
      usesDropped = 0;
      payload({ usesDropped: n });
    }
  }, 1000);
}

export default function run (config) {
  const watching = config.watch === true;
  setTimeout(() => {
    Java.perform(() => {
      const summary = {
        aliases: 0,
        over: 0,
        failed: 0,
        cut: 0,
        unsent: 0,
        timedOut: 0,
        watch: watching,
        hooksFailed: 0,
        sdk: 0
      };
      if (watching) {
        try {
          watch(summary);
        } catch (e) {
          summary.hooksFailed++;
        }
      }
      let items;
      const tid = Process.getCurrentThreadId();
      listing.add(tid);
      try {
        items = collect(config, summary);
      } catch (e) {
        items = [];
        summary.error = true;
      } finally {
        listing.delete(tid);
      }
      if (rememberOver > 0) {
        summary.rememberOver = rememberOver;
      }
      items.push({ summary: summary });
      pace(items, 0, () => {
        if (!watching) {
          done();
        }
      });
    });
  }, 0);
}
