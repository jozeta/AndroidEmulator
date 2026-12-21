// The pinning bypass (the Unpin part of a bypass run, imported by the
// generated `/bypass/main.js`). Hooks the platform's and common libraries'
// pinning and trust checks so they pass, each in its own try, retrying for
// classes the app loads later. Reports once which hooks were placed and
// which classes or methods weren't found (part `unpin`), and sends a `hit`
// (with the host only) each time a check is bypassed.
//
// Not covered: Flutter and other native TLS (BoringSSL in libflutter.so),
// Cronet's native pinning, custom native checks, and obfuscated copies of
// the libraries below.

import Java from 'frida-java-bridge';
import { cut, hookWhenLoaded, sendEvent, sendReport } from './trace/common.js';

const HOST_MAX = 253;

function hit (what, host) {
  const h = (typeof host === 'string' && host.length > 0) ? cut(host, HOST_MAX) : null;
  sendEvent({ kind: 'hit', what: what, host: h });
}

// A hook spec for cls.method (every overload) that reports a hit and
// returns answer(a, ov) instead of running the check.
function bypass (className, method, answer, hostOf) {
  const what = className + '.' + method;
  return {
    id: what,
    cls: className,
    method: method,
    make: (ov) => function (...a) {
      let host = null;
      try {
        host = hostOf(a);
      } catch (e) {
        host = null;
      }
      hit(what, host);
      return answer(a, ov);
    }
  };
}

// The argument at `i` if it is a string.
const stringAt = (i) => (a) => (typeof a[i] === 'string') ? a[i] : null;
// The first string argument.
const firstString = (a) => {
  for (const v of a) {
    if (typeof v === 'string') {
      return v;
    }
  }
  return null;
};
const noHost = () => null;

// A pass: nothing for void checks, true for boolean ones.
function pass (a, ov) {
  return (ov.returnType.className === 'boolean') ? true : undefined;
}

// A java.util.ArrayList holding the certificates of a Java array.
function listOf (certs) {
  const list = Java.use('java.util.ArrayList').$new();
  if (certs !== null && certs !== undefined) {
    for (let i = 0; i < certs.length; i++) {
      list.add(certs[i]);
    }
  }
  return list;
}

function sslErrorHost (a) {
  const url = a[2].getUrl();
  return (url === null) ? null : Java.use('android.net.Uri').parse(url).getHost();
}

Java.perform(() => {
  hookWhenLoaded([
    // Conscrypt: accept the chain as the server sent it.
    bypass('com.android.org.conscrypt.TrustManagerImpl', 'verifyChain', (a) => a[0], stringAt(2)),
    bypass('com.android.org.conscrypt.TrustManagerImpl', 'checkTrustedRecursive',
      () => Java.use('java.util.ArrayList').$new(), firstString),
    // (X509Certificate[] chain, String authType, String host) -> List.
    bypass('android.net.http.X509TrustManagerExtensions', 'checkServerTrusted',
      (a) => listOf(a[0]), stringAt(2)),
    bypass('android.security.net.config.NetworkSecurityTrustManager', 'checkPins', pass, noHost),
    bypass('okhttp3.CertificatePinner', 'check', pass, stringAt(0)),
    bypass('okhttp3.CertificatePinner', 'check$okhttp', pass, stringAt(0)),
    bypass('com.squareup.okhttp.CertificatePinner', 'check', pass, stringAt(0)),
    bypass('com.android.org.conscrypt.CertPinManager', 'checkChainPinning', pass, stringAt(0)),
    // The default WebViewClient cancels on any TLS error; proceed instead.
    bypass('android.webkit.WebViewClient', 'onReceivedSslError', (a) => {
      a[1].proceed();
    }, sslErrorHost),
    bypass('com.datatheorem.android.trustkit.pinning.OkHostnameVerifier', 'verify',
      () => true, stringAt(0))
  ], (hooked, missing) => {
    sendReport({ kind: 'hooks', part: 'unpin', hooked: hooked, missing: missing });
  });
});
