// The runner of a custom script (imported by the generated
// `/custom/main.js`, after the run's nonce and any bypass parts the user
// added). It is the only one of our files that may call Script.evaluate.
//
// - Sets the global `Java` (Frida 17 no longer has one) to the bridge.
// - Puts a gate in front of Frida's global `_send`, through which every
//   console.* line, every send() and every error of the script leaves the
//   agent:
//   - console.* messages (and Frida's raw stdout and stderr sends) leave as
//     our `log` event: frida-inject prints a log message's text raw, so a
//     newline in a logged app value would start a line of its own that
//     could pass for an event. As an event, the text is an escaped JSON
//     string on one line, and the event carries the run's nonce.
//   - Output (logs and sends) has RATE_PER_SECOND in one fixed one-second
//     window.
//   - Errors all pass while Script.evaluate runs and the first
//     ERRORS_AFTER_READY after it returned or threw, so a failure is never
//     hidden; then ERROR_RATE_PER_SECOND.
//   - What a window refuses is counted and reported as one `dropped` event
//     a second.
//   Our own events don't pass the gate: common.js posts through Frida's
//   `_send` as it was before this module ran, and has its own cap for hook
//   events.
// - Runs the script with Script.evaluate (a strict global script, named
//   /user/<name>.js in its stack traces), then sends `ready` once. A throw
//   (a syntax error too) is thrown again from a timer, where Frida reports
//   it as any other script error, and `ready` is not sent.
//
// The script's text arrives as a string (`/custom/source.js` exports it as
// a JSON literal); nothing here builds code from it.

import Java from 'frida-java-bridge';
import { cut, rawSend, sendReport } from '../trace/common.js';

const RATE_PER_SECOND = 200;
const ERRORS_AFTER_READY = 20;
const ERROR_RATE_PER_SECOND = 50;
// Longest logged text sent, in UTF-16 units (the host keeps 4 KiB).
const TEXT_MAX = 4096;
// How Frida's send() of `['frida:stdout' | 'frida:stderr', text]` starts.
const STDIO = '{"type":"send","payload":["frida:std';

let dropped = 0;
// Set once Script.evaluate has returned or thrown: from then on errors
// are capped, whether or not `ready` was sent.
let evaluated = false;
let freeErrors = ERRORS_AFTER_READY;

// A fixed one-second window of `rate` messages: the returned function says
// whether one more fits, and counts it (or counts it as dropped). A clock
// that steps back starts a new window.
function rateWindow (rate) {
  let start = 0;
  let sent = 0;
  return function () {
    const now = Date.now();
    if (now < start || now - start >= 1000) {
      start = now;
      sent = 0;
    }
    if (sent >= rate) {
      dropped++;
      return false;
    }
    sent++;
    return true;
  };
}

const allowOutput = rateWindow(RATE_PER_SECOND);
const allowErrorRate = rateWindow(ERROR_RATE_PER_SECOND);

function allowError () {
  if (!evaluated) {
    return true;
  }
  if (freeErrors > 0) {
    freeErrors--;
    return true;
  }
  return allowErrorRate();
}

// One line of the script's text output, as our `log` event.
function relay (level, text) {
  sendReport({ kind: 'log', level: cut(String(level), 16), text: cut(String(text), TEXT_MAX) });
}

// A console.* message: {"type":"log","level":…,"payload":text}.
function relayLog (message) {
  let parsed = null;
  try {
    parsed = JSON.parse(message);
  } catch (e) {
    parsed = null;
  }
  if (parsed !== null && typeof parsed === 'object') {
    relay(parsed.level, parsed.payload);
  } else {
    relay('info', message);
  }
}

// A send of ['frida:stdout' | 'frida:stderr', text].
function relayStdio (message) {
  let parsed = null;
  try {
    parsed = JSON.parse(message);
  } catch (e) {
    parsed = null;
  }
  const payload = (parsed !== null && typeof parsed === 'object') ? parsed.payload : null;
  if (Array.isArray(payload)) {
    relay(payload[0] === 'frida:stderr' ? 'error' : 'info', payload[1]);
  } else {
    relay('info', message);
  }
}

if (rawSend !== null) {
  globalThis._send = function (message, data) {
    if (typeof message !== 'string') {
      return;
    }
    if (message.startsWith('{"type":"error"')) {
      if (allowError()) {
        rawSend(message, null);
      }
      return;
    }
    if (!allowOutput()) {
      return;
    }
    if (message.startsWith('{"type":"log"')) {
      relayLog(message);
      return;
    }
    if (message.startsWith(STDIO)) {
      relayStdio(message);
      return;
    }
    rawSend(message, (data === undefined) ? null : data);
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
  let ok = false;
  try {
    Script.evaluate(path, source);
    ok = true;
  } catch (e) {
    setTimeout(() => {
      throw e;
    }, 0);
  } finally {
    evaluated = true;
  }
  if (ok) {
    sendReport({ kind: 'ready' });
  }
}
