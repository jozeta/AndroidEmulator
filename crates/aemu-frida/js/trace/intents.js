// Intents preset: what the app starts, binds and broadcasts. An intent is
// recorded as its action, component, data scheme and host, and the keys of
// its extras; never extra values or the data's path and query.

import Java from 'frida-java-bridge';
import { cut, hookWhenLoaded, javaText, text, traced } from './common.js';

const P = 'intents';
const MAX_KEYS = 32;

function extraKeys (intent) {
  const extras = intent.getExtras();
  if (extras === null) {
    return null;
  }
  const keys = [];
  const it = extras.keySet().iterator();
  while (it.hasNext() && keys.length < MAX_KEYS) {
    keys.push(javaText(it.next()));
  }
  return cut('extras: ' + keys.join(', '));
}

// The data URI as scheme://host, or only its scheme when it has no host
// (tel:, mailto: and other opaque URIs).
function dataText (data) {
  const host = data.getHost();
  return (host === null) ? text(data.getScheme()) : text(data.getScheme() + '://' + host);
}

// The first Intent among the arguments, described; [null] without one.
function intentArgs (a, sig) {
  const i = sig.indexOf('android.content.Intent');
  const intent = (i === -1) ? null : a[i];
  if (intent === null || intent === undefined) {
    return [null];
  }
  const out = [text(intent.getAction())];
  const c = intent.getComponent();
  out.push(c === null ? null : text(c.getPackageName() + '/' + c.getClassName()));
  const data = intent.getData();
  out.push(data === null ? null : dataText(data));
  try {
    out.push(extraKeys(intent));
  } catch (e) {
    // Extras that can't be unparcelled here (an app class) are left out.
    out.push(null);
  }
  return out;
}

function describe (a, self, sig) {
  return intentArgs(a, sig);
}

export default function install () {
  Java.perform(() => {
    hookWhenLoaded([
      traced(P, 'android.content.ContextWrapper', 'startActivity', describe),
      traced(P, 'android.content.ContextWrapper', 'startService', describe),
      traced(P, 'android.content.ContextWrapper', 'sendBroadcast', describe),
      traced(P, 'android.content.ContextWrapper', 'bindService', describe),
      // Activity declares its own startActivity; the other three it inherits.
      traced(P, 'android.app.Activity', 'startActivity', describe)
    ]);
  });
}
