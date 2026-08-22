// DSH remote-my-dsh — login page logic (browser, ES module, control plane).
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
  deriveRidProofKey,
  encodeRidProofPlain,
  generateEcdhKeyPair,
  ecdhSecret,
  deriveSessionKey,
  deriveRefreshEnvelopeKey,
  decodeRefreshEnvelopePlain,
  deriveDirectionKeys,
  aeadKeyFromBytes,
  aeadEncrypt,
  aeadDecrypt,
  decodeFrame,
  encodeFrame,
  jsonPayload,
  parsePayload,
  unb64,
  b64,
  PBKDF2_ITERATIONS_DEFAULT,
  DIR_S2C,
  DIR_C2S,
  CONTROL_PATH_REGISTER_DEVICE,
  PROTOCOL_VERSION,
} from '../protocol/core.js';
// Main-thread PBKDF2 fallback (see workerPbkdf2 below). Imported directly
// from the noble engine — never via core.js's engine() selector (that path
// branches on `typeof window`; in a browser it is fine here, but the worker
// side must not use it). esbuild de-duplicates this module with the one the
// core's dynamic import resolves to, so noble is inlined exactly once.
import { pbkdf2 as pbkdf2Engine, ed25519Verify } from '../protocol/engines/browser-engine.js';

const SESSION_KEY = 'remote_my_dsh_ks';
const IDB_NAME = 'remote-my-dsh';
const IDB_STORE = 'ks';
const IDB_KEY = 'persist';

// --- i18n (zh/en, zh fallback; DSH locale rule, PLAN §5.4) -------------------
const I18N = {
  zh: {
    title: 'Remote My DSH · 登录',
    lang: 'zh-CN',
    wordmark: 'Remote My DSH',
    subtitle: '输入访问令牌以连接远程工作区',
    tokenLabel: '访问令牌',
    tokenPlaceholder: '粘贴访问令牌',
    rememberLabel: '记住此设备',
    rememberHint: '令牌轮换周期内可以直接登录',
    qrPlanned: '二维码登录功能将要实现；当前请手动输入访问令牌。',
    submit: '登录',
    submitting: '登录中…',
    connecting: '连接中…',
    retry: '重试',
    waitSec: (n) => `请等待 ${n} 秒`,
    notice:
      '请核对地址：确认浏览器地址栏中的主机名与端口与本网关的访问地址一致。' +
      '数据面传输采用端到端加密；如需抵御页面级篡改，请启用 TLS。',
    errParamsIncomplete: '参数不完整',
    errLoadParams: '无法获取登录参数。请确认已连接到网关地址，然后点「重试」。',
    errTokenRequired: '请输入访问令牌。',
    pasteToken: '粘贴',
    errClipboard: '无法读取剪贴板：请先在电脑上复制令牌，或在键盘可用时手动输入。',
    errNetwork: '网络错误，请重试。',
    errBadToken: '访问令牌错误。',
    errRateLimited: '尝试过于频繁，请稍后重试。',
    errHttp: (status) => `登录失败（HTTP ${status}）。`,
    errIncomplete: '登录响应不完整。',
    errConf: '会话建立失败。',
    errStorage: '记住此设备保存失败，请重试。',
    errGeneric: '登录失败，请重试。',
    sigUnavailable: '当前网关未提供登录参数签名，将沿用兼容登录路径。',
    sigFail: '登录参数校验失败，连接可能被篡改或网络异常，已中止登录。',
    httpsRequired: '当前页面不是安全上下文（非 HTTPS），无法完成登录验签。请在网关启用 TLS（gateway.yml 的 tls: auto 或真实证书）后，改用 https:// 地址访问。',
    fingerprintTitle: '连接核对',
    verifyHint: '请在另一设备或服务器控制台核对以下信息；这里不保存信任记录。',
    fingerprintCert: '证书指纹',
    fingerprintSan: '证书 SAN',
    fingerprintPubId: '签名公钥 ID',
    fingerprintLoading: '正在获取服务器核对信息…',
    fingerprintUnavailable: '服务器核对信息暂不可用。',
    tlsOff: 'TLS 未启用（仅供参考）',
  },
  en: {
    title: 'Remote My DSH · Sign in',
    lang: 'en',
    wordmark: 'Remote My DSH',
    subtitle: 'Enter your access token to connect to the remote workspace',
    tokenLabel: 'Access token',
    tokenPlaceholder: 'Paste your access token',
    rememberLabel: 'Remember this device',
    rememberHint: 'Sign in directly during the token rotation period',
    qrPlanned: 'QR-code sign-in is planned; for now, enter the access token manually.',
    submit: 'Sign in',
    submitting: 'Signing in…',
    connecting: 'Connecting…',
    retry: 'Retry',
    waitSec: (n) => `Wait ${n}s`,
    notice:
      'Verify the address: confirm the hostname and port in your address bar match this gateway\'s access address. ' +
      'The data plane is end-to-end encrypted. Enable TLS to resist page-level tampering.',
    errParamsIncomplete: 'Incomplete parameters',
    errLoadParams: 'Could not fetch login parameters. Make sure you are connected to the gateway address, then click "Retry".',
    errTokenRequired: 'Please enter your access token.',
    pasteToken: 'Paste',
    errClipboard: 'Could not read the clipboard. Copy the token on the PC first, or type it manually if the keyboard allows.',
    errNetwork: 'Network error. Please try again.',
    errBadToken: 'Incorrect access token.',
    errRateLimited: 'Too many attempts. Please try again later.',
    errHttp: (status) => `Sign-in failed (HTTP ${status}).`,
    errIncomplete: 'Incomplete sign-in response.',
    errConf: 'Could not establish the session.',
    errStorage: 'Could not save this device. Please try again.',
    errGeneric: 'Sign-in failed. Please try again.',
    sigUnavailable: 'This gateway does not provide signed login parameters; using the compatible login path.',
    sigFail: 'Login parameter verification failed. The connection may be tampered with; sign-in was stopped.',
    httpsRequired: 'This page is not a secure context (no HTTPS), so the login signature cannot be verified here. Enable TLS on the gateway (gateway.yml: tls auto or a real certificate) and open the https:// URL.',
    fingerprintTitle: 'Connection verification',
    verifyHint: 'Compare these details on another device or with the server console; no trust record is saved here.',
    fingerprintCert: 'Certificate fingerprint',
    fingerprintSan: 'Certificate SAN',
    fingerprintPubId: 'Signing key ID',
    fingerprintLoading: 'Loading server verification details…',
    fingerprintUnavailable: 'Server verification details are unavailable.',
    tlsOff: 'TLS is not enabled (reference only)',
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

// Paste helper (login.html #paste): reads the clipboard under the click's
// user gesture instead of relying on a long-press paste. The token field is a
// masked text input (see style.css #token), so mobile platforms do not swap
// in the "secure keyboard", which disables clipboard paste. navigator.clipboard
// only exists in secure contexts (https) — we require those for login anyway;
// if it is missing, drop the button rather than show a dead control.
const pasteBtn = document.getElementById('paste');
if (pasteBtn && typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.readText === 'function') {
  pasteBtn.addEventListener('click', async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (typeof text !== 'string' || text.length === 0) {
        showError(t.errClipboard);
        return;
      }
      tokenInput.value = text;
      clearError();
      tokenInput.focus();
    } catch {
      showError(t.errClipboard);
    }
  });
} else if (pasteBtn) {
  pasteBtn.remove();
}

let params = null;
let loadFailed = false;
let loadParamsInFlight = null;
let countdownTimer = null;

const fingerprintEls = {
  root: document.getElementById('fingerprint'),
  status: document.getElementById('fingerprint-status'),
  cert: document.getElementById('fingerprint-cert'),
  san: document.getElementById('fingerprint-san'),
  pubId: document.getElementById('fingerprint-pubid'),
};

function setFingerprintText(el, value) {
  if (el) el.textContent = value || '—';
}

async function loadFingerprintInfo() {
  if (!fingerprintEls.root) return;
  setFingerprintText(fingerprintEls.status, t.fingerprintLoading);
  try {
    const [fingerprintRes, keyRes] = await Promise.all([
      fetch('/remote/server-fingerprint', { cache: 'no-store' }),
      fetch('/remote/server-signing-key', { cache: 'no-store' }),
    ]);
    if (!fingerprintRes.ok || !keyRes.ok) throw new Error('verification endpoint unavailable');
    const fingerprint = await fingerprintRes.json();
    const key = await keyRes.json();
    setFingerprintText(fingerprintEls.cert, fingerprint?.sha256);
    setFingerprintText(fingerprintEls.san, Array.isArray(fingerprint?.san) ? fingerprint.san.join(', ') : '—');
    setFingerprintText(fingerprintEls.pubId, key.pubId);
    setFingerprintText(fingerprintEls.status, fingerprint?.tls === 'off' || fingerprint?.referenceOnly === true ? t.tlsOff : t.verifyHint);
  } catch {
    setFingerprintText(fingerprintEls.status, t.fingerprintUnavailable);
  }
}

function canonicalLoginParams(value) {
  // Must remain byte-for-byte aligned with server/signing-key.ts.
  return JSON.stringify({
    v: 1,
    salt: value.salt,
    challenge: value.challenge,
    preSessionId: value.preSessionId,
    serverPub: value.serverPub,
    cryptoOff: value.cryptoOff === true,
    iterations: Number(value.iterations),
  });
}

function b64ToBytes(value) {
  const binary = atob(String(value));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function verifyLoginParams(value) {
  const complete = typeof value.sig === 'string' && typeof value.sigAlg === 'string' &&
    typeof value.pubId === 'string';
  if (!complete) return { verified: false, legacy: true };
  if (value.sigAlg !== 'ed25519') throw new Error(t.sigFail);
  let keyRes;
  try {
    keyRes = await fetch('/remote/server-signing-key', { cache: 'no-store' });
  } catch {
    return { verified: false, legacy: true };
  }
  if (!keyRes.ok) return { verified: false, legacy: true };
  let keyData;
  try {
    keyData = await keyRes.json();
  } catch {
    throw new Error(t.sigFail);
  }
  if (!keyData || typeof keyData.publicKeyPem !== 'string' || keyData.pubId !== value.pubId) {
    throw new Error(t.sigFail);
  }
  let publicKey;
  try {
    const pem = keyData.publicKeyPem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, '');
    const der = b64ToBytes(pem);
    const message = new TextEncoder().encode(canonicalLoginParams(value));
    const signature = b64ToBytes(value.sig);
    if (typeof crypto === 'undefined' || !crypto.subtle) {
      // Non-secure context (plaintext HTTP on a non-localhost host): WebCrypto
      // is unavailable, so the Ed25519 signature cannot be verified here.
      // Deliberately refuse to continue — the page itself could have been
      // replaced by an on-path attacker. Tell the user how to proceed instead
      // of the misleading generic "params invalid" message (sigFail).
      throw new Error(t.httpsRequired);
    }
    let valid;
    try {
      const imported = await crypto.subtle.importKey(
        'spki', der, { name: 'Ed25519' }, false, ['verify'],
      );
      valid = await crypto.subtle.verify('Ed25519', imported, signature, message);
    } catch (innerErr) {
      if (innerErr && innerErr.name === 'NotSupportedError') {
        // Secure context, but this browser lacks native Ed25519 WebCrypto
        // (Safari < 17, Firefox < 128, …): fall back to the bundled noble
        // pure-JS verifier. Same key material (raw 32B = tail of the SPKI DER),
        // same verified-signature path, still HTTPS-only.
        valid = await ed25519Verify(signature, message, der.subarray(der.length - 32));
      } else {
        throw innerErr;
      }
    }
    if (!valid) throw new Error(t.sigFail);
  } catch (err) {
    if (err instanceof Error && (err.message === t.sigFail || err.message === t.httpsRequired)) throw err;
    throw new Error(t.sigFail);
  }
  return { verified: true, legacy: false };
}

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

/** Read the business status from the AEAD-framed /api/rpc response carrier. */
async function readRegisterStatus(res, s2cKey) {
  const raw = new Uint8Array(await res.arrayBuffer());
  if (raw.length < 4) throw new Error('device registration response is truncated');
  const length = new DataView(raw.buffer, raw.byteOffset, 4).getUint32(0);
  if (length <= 0 || raw.length !== 4 + length) {
    throw new Error('device registration response has invalid framing');
  }
  const decoded = await decodeFrame(s2cKey, raw.subarray(4));
  if (decoded.dir !== DIR_S2C || decoded.seq !== 1) {
    throw new Error('device registration response has invalid sequence');
  }
  const payload = parsePayload(decoded.payload);
  if (!payload || payload.t !== 'res' || payload.v !== 1 || payload.status !== 200) {
    return { ok: false, status: typeof payload?.status === 'number' ? payload.status : 0 };
  }
  return { ok: true, status: payload.status };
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
function loadParams() {
  if (loadParamsInFlight) return loadParamsInFlight;
  clearError();
  setButtonLabel(t.connecting, true);
  loadFailed = false;
  loadParamsInFlight = (async () => {
    try {
      const res = await fetch('/remote/login-params', { cache: 'no-store' });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const nextParams = await res.json();
      if (
        !nextParams ||
        typeof nextParams.salt !== 'string' ||
        typeof nextParams.challenge !== 'string' ||
        typeof nextParams.preSessionId !== 'string'
      ) {
        throw new Error(t.errParamsIncomplete);
      }
      try {
        const integrity = await verifyLoginParams(nextParams);
        if (integrity.legacy) showError(t.sigUnavailable);
      } catch (err) {
        params = null;
        loadFailed = true;
        showError(err && (err.message === t.sigFail || err.message === t.httpsRequired) ? err.message : t.errLoadParams);
        setButtonLabel(t.retry, false);
        return;
      }
      params = nextParams;
      setButtonLabel(t.submit, false);
      tokenInput.focus();
    } catch (err) {
      params = null;
      loadFailed = true;
      showError(t.errLoadParams);
      setButtonLabel(t.retry, false);
    } finally {
      loadParamsInFlight = null;
    }
  })();
  return loadParamsInFlight;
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
      console.warn('[remote-my-dsh] Worker unavailable, PBKDF2 on the main thread:', err);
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
        console.warn('[remote-my-dsh] login worker failed, PBKDF2 on the main thread:', msg.error);
        settle(pbkdf2Engine(password, salt, iterations));
      }
    };
    worker.onerror = (ev) => {
      console.warn('[remote-my-dsh] login worker error, PBKDF2 on the main thread:', ev && ev.message);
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

  // crypto:off has no authenticated carrier for a remembered refresh
  // credential. The server rejects before issuing R/pending state; fail closed
  // and never persist or attempt a bare-R recovery record.
  if (params.cryptoOff === true) {
    if (remember) throw new LoginError(t.errHttp(400), 'http');
    location.href = '/';
    return;
  }

  // crypto:on — derive Ks and verify the server's conf frame (v7). Nothing is
  // sent on the data plane until the conf frame validates.
  if (!data || typeof data.sessionId !== 'string' || typeof data.salt !== 'string' || typeof data.frame !== 'string') {
    throw new LoginError(t.errIncomplete, 'http');
  }
  const ss = await ecdhSecret(pair.privateKey, unb64(params.serverPub));
  // Derive Ks before opening the remember envelope. The envelope is bound to
  // this complete login session key, not to the raw ECDH secret alone.
  const ksBytes = await deriveSessionKey(k, ss, unb64(data.salt));
  let refreshRidHex = null;
  let envelopeDeviceId = null;
  if (remember) {
    if (typeof data.refreshEnvelope !== 'string' || typeof data.deviceId !== 'string') {
      throw new LoginError(t.errIncomplete, 'http');
    }
    const envelopeBytes = unb64(data.refreshEnvelope);
    if (envelopeBytes.length <= 12 + 16) throw new LoginError(t.errIncomplete, 'http');
    // The login envelope key is derived from the complete Ks, matching the
    // server. It is not a raw-ECDH-only credential channel.
    const envelopeKey = await aeadKeyFromBytes(await deriveRefreshEnvelopeKey(ksBytes, unb64(data.salt)));
    let envelope;
    try {
      envelope = decodeRefreshEnvelopePlain(await aeadDecrypt(
        envelopeKey,
        envelopeBytes.subarray(0, 12),
        envelopeBytes.subarray(12),
      ));
    } catch {
      throw new LoginError(t.errConf, 'conf');
    }
    const expectedDeviceId = data.deviceId;
    if (
      envelope.op !== 'refresh-envelope' ||
      envelope.version !== PROTOCOL_VERSION ||
      envelope.deviceId !== expectedDeviceId ||
      envelope.sessionId !== data.sessionId ||
      envelope.challenge !== params.challenge ||
      envelope.refresh.length === 0
    ) throw new LoginError(t.errConf, 'conf');
    refreshRidHex = envelope.ridHex;
    envelopeDeviceId = envelope.deviceId;
  }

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
  let seqS2cNext = decoded.seq + 1;
  const c2sKey = await aeadKeyFromBytes(c2s);

  // Device binding (REMOTE_PASSIVE_MITM_PLAN §5.1): when "remember this device",
  // mint a fresh P-256 device key pair and register the public key through the
  // ALREADY-AUTHENTICATED session (an AEAD control frame on /api/rpc, handled
  // by the gateway's controlHandler — never an anonymous HTTP call). The
  // private key stays in the browser (persisted to IndexedDB); the server binds
  // it to the login's deviceId + R so a later device-proof refresh can prove
  // device possession without sending the R over HTTP.
  //
  // rid-possession proof (审查修复 F4): the registration body must carry
  // `ridProof` — an AEAD envelope under Kp_rid = HKDF(rid, info=ridProof) over
  // the canonical encodeRidProofPlain plaintext (rid-proof ‖ version ‖
  // deviceId). The rid is the 32-byte device key inside the login's R blob; it
  // is derived locally and NEVER sent over the wire. The server's pending slot
  // is keyed by this rid, so only the genuine rid holder (this browser) can
  // bind its own device public key.
  //
  // Frame seq: the register control frame is the FIRST c2s frame of this fresh
  // session. It uses seq 0, and — because encodeFrame/decodeFrame ALWAYS derive
  // the AEAD nonce from the header seq (seqNonce(seq), no custom-nonce path in
  // the core) — it is encrypted under seqNonce(0). The gateway's rpc-proxy runs
  // the register-device interceptor AFTER the session's frame gate
  // (tryDecryptC2s + checkFrame/acceptFrame), so this frame CONSUMES c2s seq 0:
  // the window advances to 1 before any business traffic (REMOTE_PASSIVE_MITM
  // PLAN 审查修复 C1). Business data therefore starts at seq 1, and the AEAD
  // (key, nonce) pair for seq 0 is used exactly once — no nonce reuse. The
  // persisted `seqC2s: 1` below is the business-stream resume offset.
  let deviceId = null;
  let devicePriv = null;
  let devicePub = null;
  // The register control response is a framed s2c response, which consumes
  // s2c seq 1 on the server (the login conf consumed seq 0). When the register
  // request was actually handled (HTTP 200), the next expected s2c seq is 2;
  // when it was refused (HTTP non-200: 401/400/409/413 rejects) no s2c frame
  // was emitted, so the next expected s2c seq stays 1.
  let s2cConsumedByReg = false;
  let deviceRegistered = false;
  if (remember) {
    const devPair = await generateEcdhKeyPair();
    devicePriv = devPair.privateKey;
    devicePub = devPair.publicKey;
    deviceId = envelopeDeviceId || null; // server mints it inside the authenticated envelope
    if (deviceId && devicePub && refreshRidHex) {
      try {
        // Kp_rid = HKDF(rid, info=ridProof). The rid is recovered from the
        // already-authenticated login envelope only; it is never sent in the
        // registration request and the full R is never stored by this page.
        if (!/^[0-9a-f]{64}$/.test(refreshRidHex)) throw new Error('malformed refresh envelope rid');
        const rid = new Uint8Array(refreshRidHex.match(/../g).map((x) => Number.parseInt(x, 16)));
        const rpKp = await aeadKeyFromBytes(await deriveRidProofKey(rid));
        const rpNonce = randomBytes(12);
        const rpCt = await aeadEncrypt(
          rpKp,
          rpNonce,
          encodeRidProofPlain({ op: 'rid-proof', version: PROTOCOL_VERSION, deviceId }),
        );
        const ridProofBody = new Uint8Array(rpNonce.length + rpCt.length);
        ridProofBody.set(rpNonce, 0);
        ridProofBody.set(rpCt, rpNonce.length);
        // Register control frame: c2s seq 0 under seqNonce(0) — the standard
        // frame encoder (encodeFrame derives the nonce from the seq; there is
        // no custom-nonce path). The gateway's register-device interceptor
        // runs after the frame gate, so seq 0 is consumed by the session
        // window; business frames start at seq 1 (见上方 Frame seq 注释, C1).
        const regFrame = await encodeFrame(
          c2sKey,
          unb64(data.sessionId),
          DIR_C2S,
          0, // first c2s seq — consumed by the register control frame (C1)
          jsonPayload({
            t: 'req',
            v: 1,
            rpcId: 'reg-device',
            method: 'POST',
            path: CONTROL_PATH_REGISTER_DEVICE,
            headers: { 'content-type': 'application/json' },
            body: b64(new TextEncoder().encode(JSON.stringify({ deviceId, devicePub: b64(devicePub), ridProof: b64(ridProofBody) }))),
          }),
          0,
        );
        const regRes = await fetch('/api/rpc', {
          method: 'POST',
          headers: { 'content-type': 'application/octet-stream' },
          body: regFrame,
        });
        if (!regRes.ok) {
          console.warn('[remote-my-dsh] device registration control carrier rejected:', regRes.status);
        } else {
          // HTTP 200 means the gateway handled the authenticated carrier and
          // emitted s2c seq 1. Mark it consumed before reading/decoding the
          // body: a truncated body or decode failure still leaves the server's
          // sequence window at 2, even though binding success is unknown.
          s2cConsumedByReg = true;
          const registration = await readRegisterStatus(regRes, s2cKey);
          // A valid framed response consumes s2c seq 1 even when its inner
          // business status is an error; only the device binding is rejected.
          if (registration.ok) {
            deviceRegistered = true;
          } else {
            console.warn('[remote-my-dsh] device registration rejected:', registration.status);
          }
        }
      } catch (err) {
        // Best-effort: a failed registration only loses the device-proof path;
        // the Ks record (sessionStorage + idb) still enables resume.
        console.error('[remote-my-dsh] device registration control frame failed:', err);
      }
    }
  }

  // 4. Store the session (D19). Default: sessionStorage, gone with the tab.
  //    v9: record version 2 stores only Ks bytes (b64), same shape transport.ts
  //    reads back (v1 b64-byte sessionStorage records still restore cleanly).
  //    The complete refresh credential is never placed in sessionStorage.
  const record = {
    v: 2,
    sessionId: data.sessionId,
    ks: b64(ksBytes),
    // seqC2s 1: the register control frame consumed c2s seq 0 through the
    // session's frame gate (seqNonce(0) + window, 审查修复 C1), so business
    // data starts at seq 1.
    seqC2s: 1,
    // seqS2cNext 2 when the register response was framed (conf 0 + reg 1),
    // else 1 (conf 0 only).
    seqS2cNext: s2cConsumedByReg ? seqS2cNext + 1 : seqS2cNext,
    remember,
  };
  // Remembered device metadata is kept in IndexedDB only; the complete R is
  // not retained by this page or sent to the transport layer.
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(record));
  } catch (err) {
    console.error('[remote-my-dsh] sessionStorage write failed:', err);
  }

  // Remember-this-device: persist the Ks bytes (b64) so a fresh tab can run
  // the resume handshake (D19, v7). The v3 record (REMOTE_PASSIVE_MITM_PLAN
  // §10.1) carries only ridHex plus the device key pair, so a no-Ks restore can
  // run device-proof refresh without retaining or sending the complete R.
  if (remember) {
    const persisted = {
      v: 3,
      sessionId: data.sessionId,
      ks: b64(ksBytes),
      seqC2s: 1, // the register control frame consumed c2s seq 0 via the frame gate (C1)
      seqS2cNext: s2cConsumedByReg ? seqS2cNext + 1 : seqS2cNext,
      remember: true,
    };
    if (deviceRegistered) {
      persisted.ridHex = refreshRidHex;
      persisted.deviceId = deviceId;
      persisted.devicePriv = b64(devicePriv);
      persisted.devicePub = b64(devicePub);
    }
    try {
      await idbPut(persisted);
    } catch (err) {
      console.error('[remote-my-dsh] failed to persist remembered key:', err);
      throw new LoginError(t.errStorage, 'storage');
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

  // Preserve the token exactly as entered. Leading/trailing spaces may be
  // meaningful for configured passphrases, so never trim before PBKDF2.
  const token = tokenInput.value;
  if (token.length === 0) {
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
loadFingerprintInfo();
loadParams();
