// DSH remote gateway — login KDF Web Worker (control plane, Wave 2).
//
// Runs PBKDF2-SHA256 off the main thread so a 600k-iteration token stretch
// (or the 300k custom-passphrase floor) never blocks UI rendering on the
// login page. This is a ONE-SHOT worker: it computes a single PBKDF2 result
// and then self-terminates (self.close()), so the password bytes it received
// never linger in the worker beyond the stretch.
//
// Message protocol (main thread -> worker):
//   { id: number, password: Uint8Array, salt: Uint8Array, iterations: number }
//   worker -> main thread:
//     { id: number, ok: true,  out: Uint8Array }        // success
//     { id: number, ok: false, error: string }          // failure
// Uint8Array payloads travel via structured clone (no transfer of buffers),
// so the caller keeps its copies intact and does not need to restore them.
//
// CRITICAL — engine import: this module must import pbkdf2 DIRECTLY from
// '../protocol/engines/browser-engine.js' and must NEVER route through protocol
// core.js's engine() selector. A worker has no `window`, so core.js's
// `typeof window !== 'undefined'` check would pick node-engine.js, whose
// import('node:crypto') explodes in a browser worker. browser-engine.js is
// pure noble — it runs identically in the worker.

import { pbkdf2 } from '../protocol/engines/browser-engine.js';

self.addEventListener('message', (ev) => {
  const { id, password, salt, iterations } = ev.data || {};
  pbkdf2(password, salt, iterations)
    .then((out) => {
      self.postMessage({ id, ok: true, out });
      self.close(); // one-shot: drop the password bytes and go away.
    })
    .catch((err) => {
      self.postMessage({
        id,
        ok: false,
        error: err && err.message ? err.message : String(err),
      });
      self.close();
    });
});
