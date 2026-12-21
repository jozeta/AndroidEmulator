// The runner of a custom script (imported by the generated
// `/custom/main.js`, after any bypass parts the user added). It is the only
// one of our files that may call Script.evaluate.
//
// - Sets the global `Java` (Frida 17 no longer has one) to the bridge.
// - Puts a rate cap of RATE_PER_SECOND in front of Frida's global `_send`,
//   through which every console.* line and every send() of the script
//   leaves the agent (one shared, fixed one-second window). What goes over
//   is counted and reported as one `dropped` event a second. A script
//   error always passes, so a failure is never hidden. Our own events don't
//   pass the cap: common.js posts through Frida's `_send` as it was before
//   this module ran, and has its own cap for hook events.
// - Runs the script with Script.evaluate (a strict global script, named
//   /user/<name>.js in its stack traces), then sends `ready` once. A throw
//   (a syntax error too) is thrown again from a timer, where Frida reports
//   it as any other script error, and `ready` is not sent.
//
// The script's text arrives as a string (`/custom/source.js` exports it as
// a JSON literal); nothing here builds code from it.

import Java from 'frida-java-bridge';
import { rawSend, sendReport } from '../trace/common.js';

const RATE_PER_SECOND = 200;

let windowStart = 0;
let sentInWindow = 0;
let dropped = 0;

// Whether one more message fits in this second's window; counts it.
function allow () {
  const now = Date.now();
  if (now < windowStart || now - windowStart >= 1000) {
    windowStart = now;
    sentInWindow = 0;
  }
  if (sentInWindow >= RATE_PER_SECOND) {
    dropped++;
    return false;
  }
  sentInWindow++;
  return true;
}

// Frida's error messages are JSON objects whose first field is the type.
function isError (message) {
  return typeof message === 'string' && message.startsWith('{"type":"error"');
}

if (rawSend !== null) {
  globalThis._send = function (message, data) {
    if (isError(message) || allow()) {
      rawSend(message, (data === undefined) ? null : data);
    }
  };
}

setInterval(() => {
  if (dropped > 0) {
    const count = dropped;
    dropped = 0;
    sendReport({ kind: 'dropped', n: count });
  }
}, 1000);

// Runs the script `source` under the module name `path`.
export function run (path, source) {
  globalThis.Java = Java;
  try {
    Script.evaluate(path, source);
  } catch (e) {
    setTimeout(() => {
      throw e;
    }, 0);
    return;
  }
  sendReport({ kind: 'ready' });
}
