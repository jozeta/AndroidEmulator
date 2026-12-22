// Shared by the inspection runs (class listing, watch, DEX dump, memory
// search, keystore): the run's events to the host.
//
// Every event goes through common.js, which stamps it with the run's nonce
// (set first by the generated `/inspect/nonce.js`). Payloads are rate
// capped there (the rest counted as `dropped`); `ready` and `done` are not,
// so no flood can hide them. A payload is one JSON value that the kind's
// module has reduced and capped already: the host reads a line of at most
// 64 KiB. Nothing here writes console output.

import { sendEvent, sendReport } from '../trace/common.js';

// The kind's module started without a throw.
export function ready () {
  sendReport({ kind: 'ready' });
}

// One result (a class, a call, a hit, a key): `data` is plain JSON.
export function payload (data) {
  sendEvent({ kind: 'payload', data: data });
}

// A short run is complete: the host stops it.
export function done () {
  sendReport({ kind: 'done' });
}
