// Crypto preset: which algorithms, modes and key types the app uses, and
// how many bytes go in and out. Never key, IV, password or data bytes:
// every argument is reduced to a name, a length, a number or a class name.

import Java from 'frida-java-bridge';
import { algOf, cls, hookWhenLoaded, len, name, num, traced } from './common.js';

const P = 'crypto';

const MODES = { 1: 'ENCRYPT_MODE', 2: 'DECRYPT_MODE', 3: 'WRAP_MODE', 4: 'UNWRAP_MODE' };

function mode (v) {
  return (typeof v === 'number' && MODES[v] !== undefined) ? MODES[v] : num(v);
}

// The bytes left in a ByteBuffer, or null.
function remaining (v) {
  try {
    return num(v.remaining());
  } catch (e) {
    return null;
  }
}

// How many input bytes a doFinal overload takes, from its signature.
function inputLength (a, sig) {
  if (sig.length === 0) {
    return 0;
  }
  if (sig.length === 1) {
    return len(a[0]);
  }
  if (sig.length === 2) {
    // (byte[] output, int offset) takes no input; (ByteBuffer, ByteBuffer) does.
    return (sig[0] === '[B') ? 0 : remaining(a[0]);
  }
  return num(a[2]);
}

// How many bytes came out: a returned array's length or a returned count.
function outputLength (r) {
  return (typeof r === 'number') ? num(r) : len(r);
}

// SecretKeySpec(byte[] key, String alg) or (byte[] key, int off, int len, String alg).
function keySpec (a, sig) {
  return (sig.length === 2) ? [name(a[1]), len(a[0])] : [name(a[3]), num(a[2])];
}

export default function install () {
  Java.perform(() => {
    hookWhenLoaded([
      traced(P, 'javax.crypto.Cipher', 'getInstance', (a) => [name(a[0]), name(a[1])]),
      traced(P, 'javax.crypto.Cipher', 'init',
        (a, self) => [name(self.getAlgorithm()), mode(a[0]), algOf(a[1]), cls(a[2])]),
      traced(P, 'javax.crypto.Cipher', 'doFinal',
        (a, self, sig) => [name(self.getAlgorithm()), inputLength(a, sig)], outputLength),
      traced(P, 'java.security.MessageDigest', 'getInstance', (a) => [name(a[0]), name(a[1])]),
      traced(P, 'javax.crypto.Mac', 'getInstance', (a) => [name(a[0]), name(a[1])]),
      traced(P, 'javax.crypto.KeyGenerator', 'getInstance', (a) => [name(a[0]), name(a[1])]),
      traced(P, 'javax.crypto.spec.SecretKeySpec', '$init', (a, self, sig) => keySpec(a, sig)),
      traced(P, 'java.security.KeyStore', 'getInstance', (a) => [name(a[0]), name(a[1])]),
      traced(P, 'java.security.KeyStore', 'load', (a, self) => [name(self.getType()), cls(a[0])])
    ]);
  });
}
