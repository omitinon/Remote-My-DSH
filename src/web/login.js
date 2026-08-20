// DSH remote gateway — login page logic (browser, ES module, control plane).
// Plaintext page: it never touches the encrypted data plane. Flow (PLAN §5.1):
//   GET /remote/login-params -> { salt, challenge, preSessionId, serverPub, cryptoOff, iterations }
//   k = PBKDF2(token, salt) ; kp = HKDF(k, 'proof')
//   proof = AEAD(kp, nonce, challenge || clientPub)   // clientPub only inside the proof (v7)
//   POST /login { preSessionId, nonce, proof }
//   crypto-on: Ks = HKDF(k || ss, 'session', server-salt) ; verify the server's
//              conf frame (v7) before the session exists.
// Session key storage (D19): sessionStorage by default; optional IndexedDB
// persistent Ks bytes (v9: plain Uint8Array, b64 in the record) when "remember
// this device".
//
// Visual layer (PLAN §5.4 / D22): DSH design tokens + BootScreen skeleton,
// system-following light/dark theme (body[data-ds-dark-theme] + colorScheme,
// official ThemePresenter mechanism), zh/en copy with zh fallback.
//
// NOTE — build/runtime topology (Wave 2): this file is bundled by
// scripts/build-login.mjs into lib/web/login.bundle.js, which inlines the
// protocol core, the noble engine (browser-engine.js) and every noble module
// reachable from it. login.html references /remote/login.bundle.js; the page
// no longer depends on a separately served /protocol/core.js. The PBKDF2
// stretch runs in a dedicated one-shot worker (src/web/login-worker.js →
// lib/web/login-worker.js, served at /remote/login-worker.js); the engine
// import below is the main-thread fallback used when the Worker API is
// unavailable or the worker times out.
import {
  randomBytes,
  deriveProofKey,
  generateEcdhKeyPair,
  ecdhSecret,
  deriveSessionKey,
  deriveDirectionKeys,
  aeadKeyFromBytes,
  aeadEncrypt,
  decodeFrame,
  parsePayload,
  unb64,
  b64,
  PBKDF2_ITERATIONS_DEFAULT,
  DIR_S2C,
} from '../protocol/core.js';
// Main-thread PBKDF2 fallback (see workerPbkdf2 below). Imported directly
// from the noble engine — never via core.js's engine() selector (that path
// branches on `typeof window`; in a browser it is fine here, but the worker
// side must not use it). esbuild de-duplicates this module with the one the
// core's dynamic import resolves to, so noble is inlined exactly once.
import { pbkdf2 as pbkdf2Engine } from '../protocol/engines/browser-engine.js';

const SESSION_KEY = 'dsh_remote_ks';
const IDB_NAME = 'dsh-remote';
const IDB_STORE = 'ks';
const IDB_KEY = 'persist';

// --- i18n (zh/en, zh fallback; DSH locale rule, PLAN §5.4) -------------------
const I18N = {
  zh: {
    title: 'DSH 远程网关 · 登录',
    lang: 'zh-CN',
    wordmark: '远程访问',
    subtitle: '输入访问令牌以连接远程工作区',
    tokenLabel: '访问令牌',
    tokenPlaceholder: '粘贴访问令牌',
    rememberLabel: '记住此设备',
    rememberHint: '（浏览器重开仍可恢复会话；持久化密钥存于本机浏览器存储）',
    submit: '登录',
    submitting: '登录中…',
    connecting: '连接中…',
    retry: '重试',
    waitSec: (n) => `请等待 ${n} 秒`,
    notice:
      '请核对地址：确认浏览器地址栏中的主机名与端口与本网关的访问地址一致。' +
      '登录页与登录过程为明文，页面可被在途攻击者替换（后果仅限骗取本次输入的令牌）；数据面传输采用端到端加密。' +
      '如需抵御页面级篡改，请启用 TLS。',
    errParamsIncomplete: '参数不完整',
    errLoadParams: '无法获取登录参数。请确认已连接到网关地址，然后点「重试」。',
    errTokenRequired: '请输入访问令牌。',
    errNetwork: '网络错误，请重试。',
    errBadToken: '访问令牌错误。',
    errRateLimited: '尝试过于频繁，请稍后重试。',
    errHttp: (status) => `登录失败（HTTP ${status}）。`,
    errIncomplete: '登录响应不完整。',
    errConf: '会话建立失败。',
    errGeneric: '登录失败，请重试。',
  },
  en: {
    title: 'DSH Remote Gateway · Sign in',
    lang: 'en',
    wordmark: 'Remote Access',
    subtitle: 'Enter your access token to connect to the remote workspace',
    tokenLabel: 'Access token',
    tokenPlaceholder: 'Paste your access token',
    rememberLabel: 'Remember this device',
    rememberHint: '(session restorable after a browser restart; a persistent key is stored in this browser)',
    submit: 'Sign in',
    submitting: 'Signing in…',
    connecting: 'Connecting…',
    retry: 'Retry',
    waitSec: (n) => `Wait ${n}s`,
    notice:
      'Verify the address: confirm the hostname and port in your address bar match this gateway\'s access address. ' +
      'This page and the sign-in exchange travel in plaintext; an on-path attacker could replace the page ' +
      '(limited to tricking you out of the token you type now). The data plane is end-to-end encrypted. ' +
      'Enable TLS to resist page-level tampering.',
    errParamsIncomplete: 'Incomplete parameters',
    errLoadParams: 'Could not fetch login parameters. Make sure you are connected to the gateway address, then click "Retry".',
    errTokenRequired: 'Please enter your access token.',
    errNetwork: 'Network error. Please try again.',
    errBadToken: 'Incorrect access token.',
    errRateLimited: 'Too many attempts. Please try again later.',
    errHttp: (status) => `Sign-in failed (HTTP ${status}).`,
    errIncomplete: 'Incomplete sign-in response.',
    errConf: 'Could not establish the session.',
    errGeneric: 'Sign-in failed. Please try again.',
  },
};

/** DSH locale rule: zh prefix wins, then en; anything else falls back to zh. */
function detectBrowserLocale() {
  try {
    const langs = navigator.languages && navigator.languages.length
      ? navigator.languages
      : [navigator.language];
    for (const tag of langs) {
      if (String(tag).toLowerCase().startsWith('zh')) return 'zh';
      if (String(tag).toLowerCase().startsWith('en')) return 'en';
    }
  } catch { /* keep fallback */ }
  return null;
}

const locale = detectBrowserLocale() ?? 'zh';
const t = I18N[locale];

// --- theme (PLAN §5.4, official ThemePresenter mechanism) -------------------
const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

function applyTheme() {
  const dark = darkQuery.matches;
  if (dark) document.body.setAttribute('data-ds-dark-theme', '');
  else document.body.removeAttribute('data-ds-dark-theme');
  document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
}

applyTheme();
darkQuery.addEventListener?.('change', applyTheme);

// --- static copy ------------------------------------------------------------
document.documentElement.lang = t.lang;
document.title = t.title;
for (const el of document.querySelectorAll('[data-i18n]')) {
  const key = el.getAttribute('data-i18n');
  if (key && typeof t[key] === 'string') el.textContent = t[key];
}
for (const el of document.querySelectorAll('[data-i18n-placeholder]')) {
  const key = el.getAttribute('data-i18n-placeholder');
  if (key && typeof t[key] === 'string') el.setAttribute('placeholder', t[key]);
}

const form = document.getElementById('login-form');
const tokenInput = document.getElementById('token');
const rememberInput = document.getElementById('remember');
const submitBtn = document.getElementById('submit');
const errorEl = document.getElementById('error');

let params = null;
let loadFailed = false;
let countdownTimer = null;

// --- IndexedDB (remember-this-device persistent Ks) -------------------------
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

/** Persist the Ks bytes record so a later tab can resume (v9: plain bytes,
 * b64-encoded — no CryptoKey involved; the record carries a version field). */
async function idbPut(record) {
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

// --- tiny UI helpers --------------------------------------------------------
function showError(msg) {
  errorEl.textContent = msg;
  errorEl.hidden = false;
}

function clearError() {
  errorEl.hidden = true;
  errorEl.textContent = '';
}

function setButtonLabel(text, disabled) {
  submitBtn.textContent = text;
  submitBtn.disabled = disabled;
}

class LoginError extends Error {
  constructor(message, kind, retryAfterMs) {
    super(message);
    this.kind = kind; // 'bad-token' | 'ratelimited' | 'conf' | 'http' | 'network'
    this.retryAfterMs = retryAfterMs;
  }
}

function countdown(ms) {
  clearTimeout(countdownTimer);
  let left = Math.max(1, Math.ceil(ms / 1000));
  const tick = () => {
    if (left <= 0) {
      setButtonLabel(t.submit, false);
      countdownTimer = null;
      return;
    }
    setButtonLabel(t.waitSec(left), true);
    left -= 1;
    countdownTimer = setTimeout(tick, 1000);
  };
  tick();
}

// --- challenge loading ------------------------------------------------------
async function loadParams() {
  clearError();
  setButtonLabel(t.connecting, true);
  loadFailed = false;
  try {
    const res = await fetch('/remote/login-params', { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    params = await res.json();
    if (
      !params ||
      typeof params.salt !== 'string' ||
      typeof params.challenge !== 'string' ||
      typeof params.preSessionId !== 'string'
    ) {
      throw new Error(t.errParamsIncomplete);
    }
    setButtonLabel(t.submit, false);
    tokenInput.focus();
  } catch (err) {
    params = null;
    loadFailed = true;
    showError(t.errLoadParams);
    setButtonLabel(t.retry, false);
  }
}

// --- PBKDF2 via a one-shot Web Worker (Wave 2) -------------------------------
// The 600k-iteration token stretch (or the 300k passphrase floor) blocks the
// main thread for a noticeable time in pure JS; run it in a dedicated worker.
// URL contract: the gateway maps lib/web/login-worker.js to /remote/login-worker.js.
// The worker imports pbkdf2 directly from browser-engine.js (noble) — it never
// touches core.js's engine() selector, which would pick node-engine.js in a
// window-less worker and explode on import('node:crypto').
const LOGIN_WORKER_URL = '/remote/login-worker.js';
const WORKER_TIMEOUT_MS = 10_000; // no reply in 10s → fall back to main thread

let workerRequestId = 0;

/**
 * PBKDF2-SHA256 off the main thread with a main-thread fallback.
 * @param {Uint8Array} password
 * @param {Uint8Array} salt
 * @param {number} iterations
 * @returns {Promise<Uint8Array>}
 */
function workerPbkdf2(password, salt, iterations) {
  return new Promise((resolve) => {
    let worker;
    try {
      worker = new Worker(LOGIN_WORKER_URL, { type: 'module' });
    } catch (err) {
      // Worker unavailable (CSP block, platform without Worker): the engine is
      // already inlined in this bundle — just run it on the main thread.
      console.warn('[dsh-remote] Worker unavailable, PBKDF2 on the main thread:', err);
      resolve(pbkdf2Engine(password, salt, iterations));
      return;
    }
    const id = ++workerRequestId;
    let settled = false;
    const settle = (out) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { worker.terminate(); } catch { /* already gone */ }
      resolve(out);
    };
    const timer = setTimeout(() => {
      // Timeout guard: terminate and recompute on the main thread rather than
      // leaving the login hanging.
      settle(pbkdf2Engine(password, salt, iterations));
    }, WORKER_TIMEOUT_MS);
    worker.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg || msg.id !== id) return; // stale message — ignore
      if (msg.ok === true && msg.out) {
        settle(msg.out);
      } else {
        // Worker reported an error — fall back to the main-thread engine.
        console.warn('[dsh-remote] login worker failed, PBKDF2 on the main thread:', msg.error);
        settle(pbkdf2Engine(password, salt, iterations));
      }
    };
    worker.onerror = (ev) => {
      console.warn('[dsh-remote] login worker error, PBKDF2 on the main thread:', ev && ev.message);
      settle(pbkdf2Engine(password, salt, iterations));
    };
    worker.postMessage({ id, password, salt, iterations });
  });
}

// --- login submission -------------------------------------------------------
async function doLogin(token, remember) {
  const salt = unb64(params.salt);
  const challenge = unb64(params.challenge);
  const iterations = Number(params.iterations) || PBKDF2_ITERATIONS_DEFAULT;

  // 1. Proof-of-token: k + kp; k itself never participates in AEAD.
  const k = await workerPbkdf2(new TextEncoder().encode(token), salt, iterations);
  const kp = await deriveProofKey(k);
  const kpKey = await aeadKeyFromBytes(kp);

  // 2. One-shot client ECDH pair (private key destroyed right after use, D17).
  const pair = await generateEcdhKeyPair();

  // 3. proof = AEAD(kp, nonce, challenge || clientPub). The public key lives
  //    only inside the proof — the outer envelope carries no client key (v7).
  const proofNonce = randomBytes(12);
  const proofPlain = new Uint8Array(challenge.length + pair.publicKey.length);
  proofPlain.set(challenge, 0);
  proofPlain.set(pair.publicKey, challenge.length);
  const proof = await aeadEncrypt(kpKey, proofNonce, proofPlain);

  let res;
  try {
    res = await fetch('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        preSessionId: params.preSessionId,
        nonce: b64(proofNonce),
        proof: b64(proof),
        remember: !!remember,
      }),
    });
  } catch (err) {
    throw new LoginError(t.errNetwork, 'network');
  }

  if (res.status === 401) throw new LoginError(t.errBadToken, 'bad-token');
  if (res.status === 429) {
    let retryAfterMs;
    try {
      const body = await res.json();
      retryAfterMs = body && body.retryAfterMs;
    } catch { /* body may be non-JSON */ }
    if (!retryAfterMs) {
      const header = res.headers.get('retry-after');
      if (header) retryAfterMs = Number(header) * 1000;
    }
    throw new LoginError(t.errRateLimited, 'ratelimited', retryAfterMs);
  }
  if (!res.ok) throw new LoginError(t.errHttp(res.status), 'http');

  const data = await res.json();

  // crypto:off — the server already Set-Cookie; the cookie is the identity for
  // 2h (Max-Age=7200). The response may still carry an R refresh credential as
  // the cross-cookie-expiry backup: persist it when "remember this device", so
  // a later tab (cookie already gone) can refresh into a new session without
  // re-typing the token. No sessionId/ks here — transport.restoreSession
  // detects the absent ks and jumps straight to the refresh tier.
  if (params.cryptoOff === true) {
    if (remember && data && typeof data.r === 'string') {
      try {
        await idbPut({ v: 2, sessionId: null, remember: true, r: data.r });
      } catch (err) {
        console.error('[dsh-remote] failed to persist remembered refresh credential:', err);
      }
    }
    location.href = '/';
    return;
  }

  // crypto:on — derive Ks and verify the server's conf frame (v7). Nothing is
  // sent on the data plane until the conf frame validates.
  if (!data || typeof data.sessionId !== 'string' || typeof data.salt !== 'string' || typeof data.frame !== 'string') {
    throw new LoginError(t.errIncomplete, 'http');
  }
  const ss = await ecdhSecret(pair.privateKey, unb64(params.serverPub));
  // NOTE: data.salt is the per-login SESSION salt, NOT the login-params
  // verifier salt used by PBKDF2 above (PLAN §5.1).
  const ksBytes = await deriveSessionKey(k, ss, unb64(data.salt));

  // v9: Ks is plain bytes (noble engine) — no CryptoKey import. The raw bytes
  // below exist to build the sessionStorage restore material (same record
  // shape transport.ts reads back). Residual risk (documented, PLAN §5.3):
  // while the tab lives, that material is readable by any same-origin XSS.
  const ksKey = ksBytes;
  const { c2s, s2c } = await deriveDirectionKeys(ksKey);
  const s2cKey = await aeadKeyFromBytes(s2c);

  let decoded;
  try {
    decoded = await decodeFrame(s2cKey, unb64(data.frame));
  } catch {
    throw new LoginError(t.errConf, 'conf');
  }
  const conf = parsePayload(decoded.payload);
  if (decoded.dir !== DIR_S2C || conf.t !== 'conf' || conf.v !== 1 || conf.sessionId !== data.sessionId) {
    throw new LoginError(t.errConf, 'conf');
  }
  // The server's conf frame consumed s2c seq `decoded.seq` (the first frame of
  // this session's s2c stream), so the receiving side resumes at seq+1.
  const seqS2cNext = decoded.seq + 1;

  // 4. Store the session (D19). Default: sessionStorage, gone with the tab.
  //    v9: record version 2 stores Ks bytes (b64), same shape transport.ts
  //    reads back (v1 b64-byte sessionStorage records still restore cleanly).
  //    The record carries the optional `r` refresh credential (R blob) so a
  //    same-tab reload that no longer finds a sessionStorage Ks can still
  //    refresh without the token. `r` is inert while the Ks record exists —
  //    restoreSession only reaches the refresh tier when the Ks tier is empty
  //    or rejected.
  const record = {
    v: 2,
    sessionId: data.sessionId,
    ks: b64(ksBytes),
    seqC2s: 0,
    seqS2cNext,
    remember,
  };
  if (data && typeof data.r === 'string') record.r = data.r;
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(record));
  } catch (err) {
    console.error('[dsh-remote] sessionStorage write failed:', err);
  }

  // Remember-this-device: persist the Ks bytes (b64) so a fresh tab can run
  // the resume handshake (D19, v7); the R blob rides along so a session that
  // dies while the device is away can still refresh. Best-effort. v9: plain
  // bytes, no CryptoKey structured clone involved.
  if (remember) {
    const persisted = {
      v: 2,
      sessionId: data.sessionId,
      ks: b64(ksBytes),
      seqC2s: 0,
      seqS2cNext,
      remember: true,
    };
    if (data && typeof data.r === 'string') persisted.r = data.r;
    try {
      await idbPut(persisted);
    } catch (err) {
      console.error('[dsh-remote] failed to persist remembered key:', err);
    }
  }

  location.href = '/';
}

// --- form wiring ------------------------------------------------------------
form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  clearError();

  if (loadFailed || !params) {
    loadParams();
    return;
  }
  if (submitBtn.disabled) return;

  const token = tokenInput.value;
  if (!token) {
    showError(t.errTokenRequired);
    tokenInput.focus();
    return;
  }

  setButtonLabel(t.submitting, true);
  try {
    await doLogin(token, rememberInput.checked);
    // Navigation happens inside doLogin on success; if we reach this point the
    // success path chose not to navigate (kept here for future flows).
  } catch (err) {
    if (err instanceof LoginError && err.kind === 'ratelimited') {
      countdown(err.retryAfterMs || 30000);
      showError(t.errRateLimited);
    } else {
      setButtonLabel(t.submit, false);
      const message = err && err.message ? err.message : t.errGeneric;
      // A failed login consumed the one-shot challenge (v7) — the server
      // invalidates it on success or failure — so the current `params` (whose
      // preSessionId is bound to that challenge) can never be used again.
      // Fetch fresh login params before showing the error: otherwise every
      // retry hits the no-challenge gate and reports "访问令牌错误" until a
      // manual reload. loadParams() never throws and re-focuses the input.
      await loadParams();
      showError(message);
    }
  }
});

// Start.
loadParams();
