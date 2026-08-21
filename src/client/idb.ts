// @ts-nocheck
// IndexedDB storage layer for the DSH remote-my-dsh client data-plane wrapper
// (remember-this-device persistent Ks + device-bound refresh credential).
// Extracted from src/client/transport.ts in the A1 split (拆分方案.md §3 A1) —
// verbatim move of openIdb / idbGet / idbClear / idbPutRecord / idbRemoveKs,
// no behavior change; the device fields are the v3 record extension
// (REMOTE_PASSIVE_MITM_PLAN §10.1).
//
// Record shape is the documented { v:3, sessionId, ks, seqC2s, seqS2cNext,
// remember, ridHex?, deviceId?, devicePriv?, devicePub? } JSON written by
// login.js / session-state.ts. A v2 record (remember-this-device, no device
// fields) is STILL readable for its Ks/resume path; it cannot be upgraded to a
// device-bound record without a fresh login because the server mints device
// slots only at login. Consumer:
// session-state.ts (restore chain) — dependency direction idb ← session-state,
// no cycles.

const IDB_NAME = 'remote-my-dsh';
const IDB_STORE = 'ks';
const IDB_KEY = 'persist';

function openIdb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('IndexedDB open failed'));
  });
}

async function idbGet() {
  const db = await openIdb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_KEY);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

async function idbClear() {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(IDB_KEY);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

/** Overwrite the whole remembered record (put with the fixed key). */
async function idbPutRecord(record) {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(record, IDB_KEY);
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

/**
 * Drop only the dead Ks/session fields from a device-bound remembered record,
 * keeping ridHex and the device key pair for device-proof refresh. The complete
 * refresh credential R is never persisted. Called after a resume 401 when the
 * main session is gone but the device binding can still mint a new session.
 */
async function idbRemoveKs() {
  const db = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      const store = tx.objectStore(IDB_STORE);
      const req = store.get(IDB_KEY);
      req.onsuccess = () => {
        const rec = req.result;
        if (!rec) {
          tx.oncomplete = resolve;
          return;
        }
        delete rec.sessionId;
        delete rec.ks;
        delete rec.seqC2s;
        delete rec.seqS2cNext;
        store.put(rec, IDB_KEY);
        tx.oncomplete = resolve;
      };
      req.onerror = () => reject(req.error);
      tx.onerror = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

export { openIdb, idbGet, idbClear, idbPutRecord, idbRemoveKs };
