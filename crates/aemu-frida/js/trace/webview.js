// WebView preset: what the app loads into WebViews, which JavaScript
// bridges it adds and which risky settings it turns on. URLs keep scheme,
// host and path (no query or fragment); other content only its length;
// never request headers.

import Java from 'frida-java-bridge';
import { bool, cls, cut, hookWhenLoaded, len, text, traced } from './common.js';

const P = 'webview';
// WebSettings is abstract; Chromium's implementation lives in the WebView
// provider's class loader, found once the app creates a WebView.
const SETTINGS = ['android.webkit.WebSettings', 'com.android.webview.chromium.ContentSettingsAdapter'];

// http(s) URLs as scheme://host/path; anything else (javascript:, data:,
// file:, …) as its scheme and length.
function urlText (v) {
  if (typeof v !== 'string') {
    return cls(v);
  }
  const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(v);
  if (m === null) {
    return 'text (' + v.length + ' chars)';
  }
  const scheme = m[1].toLowerCase();
  if (scheme === 'http' || scheme === 'https') {
    // Without query, fragment or user info (user:password@).
    const rest = v.split(/[?#]/)[0].slice(m[0].length).replace(/^\/\/[^/]*@/, '//');
    return cut(scheme + ':' + rest);
  }
  return cut(scheme) + ': (' + v.length + ' chars)';
}

function sizeOf (what, v) {
  const n = len(v);
  return (n === null) ? null : what + ' (' + n + ' chars)';
}

export default function install () {
  Java.perform(() => {
    const specs = [
      traced(P, 'android.webkit.WebView', 'loadUrl', (a) => [urlText(a[0])]),
      traced(P, 'android.webkit.WebView', 'loadData', (a) => [sizeOf('data', a[0]), text(a[1]), text(a[2])]),
      traced(P, 'android.webkit.WebView', 'evaluateJavascript', (a) => [sizeOf('script', a[0])]),
      traced(P, 'android.webkit.WebView', 'addJavascriptInterface', (a) => [cls(a[0]), text(a[1])])
    ];
    for (const settings of SETTINGS) {
      for (const setter of ['setJavaScriptEnabled', 'setAllowFileAccess', 'setAllowUniversalAccessFromFileURLs']) {
        specs.push(traced(P, settings, setter, (a) => [bool(a[0])]));
      }
    }
    hookWhenLoaded(specs);
  });
}
