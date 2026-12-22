// The module of an inspection kind whose script is added in a later step:
// it sends nothing and says it is done, so a short run ends at once.

import { done } from './runtime.js';

export default function run (config) {
  done();
}
