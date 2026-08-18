// Zero-dependency shim: restores crypto.randomUUID (UUID v4) on origins where
// the browser exposes crypto but gates randomUUID behind a Secure Context
// (e.g. plain http://<LAN-IP>). Only installs when the native function is
// missing; a no-op everywhere else (loopback/localhost keep the native one).
//
// randomUUID is used by DSH bundles for message/RPC/command IDs, never for key
// material — getRandomValues is a sufficient source and works on any origin.
// Missing getRandomValues means we simply don't install (same behaviour as
// today, no crypto surface is regressed).
const c = globalThis.crypto;
if (c && typeof c.randomUUID !== 'function') {
  const getRandomValues = c.getRandomValues;
  if (typeof getRandomValues === 'function') {
    Object.defineProperty(c, 'randomUUID', {
      value: function randomUUID() {
        const b = getRandomValues.call(c, new Uint8Array(16)) as Uint8Array;
        b[6] = (b[6] & 0x0f) | 0x40; // version 4
        b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
        let hex = '';
        for (let i = 0; i < 16; i++) hex += b[i].toString(16).padStart(2, '0');
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
      },
      writable: true,
      configurable: true,
    });
  }
}
