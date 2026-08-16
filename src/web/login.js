// DSH remote gateway — login page logic (browser, ES module, control plane).
// Plaintext page: it never touches the encrypted data plane. Flow (PLAN §5.1):
//   GET /remote/login-params -> { salt, challenge, preSessionId, serverPub, cryptoOff, iterations }
//   k = PBKDF2(token, salt) ; kp = HKDF(k, 'proof')
//   proof = AES-GCM(kp, nonce, challenge || clientPub)   // clientPub only inside the proof (v7)
//   POST /login { preSessionId, nonce, proof }
//   crypto-on: Ks = HKDF(k || ss, 'session', server-salt) ; verify the server's
//              conf frame (v7) before the session exists.
// Session key storage (D19): sessionStorage by default; optional IndexedDB
// persistent Ks (non-extractable CryptoKey) when "remember this device".
//
// Visual layer (PLAN §5.4 / D22): DSH design tokens + BootScreen skeleton,
// system-following light/dark theme (body[data-ds-dark-theme] + colorScheme,
// official ThemePresenter mechanism), zh/en copy with zh fallback.
//
// NOTE — module path: this file imports the protocol core as
// '../protocol/core.js', which a browser resolves (relative to /remote/login.js)
// as /protocol/core.js. The gateway must serve that same-origin file (build
// output lib/protocol/core.js, shared verbatim with bootstrap.js).
import {
  randomBytes,
  pbkdf2,
  deriveProofKey,
  generateEcdhKeyPair,
  ecdhSecret,
  deriveSessionKey,
  deriveDirectionKeys,
  aesKeyFromBytes,
  aesGcmEncrypt,
  decodeFrame,
  parsePayload,
  unb64,
  b64,
  PBKDF2_ITERATIONS_DEFAULT,
  DIR_S2C,
} from '../protocol/core.js';

// --- Secure Contexts probe (P0, must run before any crypto call) ------------
// http://<LAN-IP>:<port> (non-loopback, plaintext) is NOT a secure context per
// the Secure Contexts spec: window.crypto.subtle is unavailable there, which
// breaks the whole WebCrypto login handshake (PBKDF2/ECDH/AES-GCM) and the
// data-plane AEAD. Probed here at module load, before any crypto use; when
// unavailable we refuse to start the login flow and show remediation instead
// of a silent dead end.
const subtleAvailable = !!(globalThis.crypto && globalThis.crypto.subtle);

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
    // Secure Contexts gate (P0): shown instead of the login form when
    // window.crypto.subtle is unavailable (plaintext non-loopback origin).
    cryptoBlockTitle: '当前页面环境无法执行加密登录',
    cryptoBlockDesc:
      '浏览器只在本机回环地址（localhost）或 HTTPS 页面中启用 WebCrypto 加密。当前地址无法执行登录，请改用以下任一方式：',
    cryptoBlockLocal: '本机访问：使用 http://localhost:{port}（回环地址为安全上下文，可直接登录）',
    cryptoBlockTls:
      '局域网/远程访问：先在网关配置中开启 TLS（tls: auto 自签证书，或 tls: <证书路径>），再访问 https://<网关IP>:{port}。' +
      'HTTPS 即使使用自签证书也是安全上下文；自签证书首次访问需在浏览器中点击「继续访问」一次。',
    cryptoBlockOff:
      '说明：即使配置 crypto: off（数据面明文），登录握手本身仍依赖 WebCrypto，因此上述地址下 crypto: off 也无法登录。',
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
    // Secure Contexts gate (P0): shown instead of the login form when
    // window.crypto.subtle is unavailable (plaintext non-loopback origin).
    cryptoBlockTitle: 'Encrypted sign-in is unavailable on this page',
    cryptoBlockDesc:
      'Browsers enable WebCrypto only on localhost (loopback) or HTTPS pages. Sign-in cannot proceed on this address. Use one of the following instead:',
    cryptoBlockLocal: 'On this machine: open http://localhost:{port} (loopback is a secure context)',
    cryptoBlockTls:
      'LAN / remote access: enable TLS in the gateway config first (tls: auto self-signed, or tls: <cert path>), then open https://<gateway-ip>:{port}. ' +
      'HTTPS is a secure context even with a self-signed certificate; click "Continue" once when the browser warns about it.',
    cryptoBlockOff:
      'Note: even with crypto: off (plaintext data plane), the sign-in handshake itself still requires WebCrypto, so it cannot work on this address either.',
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

/** Persist the non-extractable HKDF CryptoKey so a later tab can resume. */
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

/** Import raw Ks bytes as a non-extractable HKDF CryptoKey (usable as HKDF ikm). */
function importHkdfKey(bytes) {
  return globalThis.crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits']);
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

// --- login submission -------------------------------------------------------
async function doLogin(token, remember) {
  const salt = unb64(params.salt);
  const challenge = unb64(params.challenge);
  const iterations = Number(params.iterations) || PBKDF2_ITERATIONS_DEFAULT;

  // 1. Proof-of-token: k + kp; k itself never participates in AEAD.
  const k = await pbkdf2(new TextEncoder().encode(token), salt, iterations);
  const kp = await deriveProofKey(k);
  const kpKey = await aesKeyFromBytes(kp);

  // 2. One-shot client ECDH pair (private key destroyed right after use, D17).
  const pair = await generateEcdhKeyPair();

  // 3. proof = AES-GCM(kp, nonce, challenge || clientPub). The public key lives
  //    only inside the proof — the outer envelope carries no client key (v7).
  const proofNonce = randomBytes(12);
  const proofPlain = new Uint8Array(challenge.length + pair.publicKey.length);
  proofPlain.set(challenge, 0);
  proofPlain.set(pair.publicKey, challenge.length);
  const proof = await aesGcmEncrypt(kpKey, proofNonce, proofPlain);

  let res;
  try {
    res = await fetch('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        preSessionId: params.preSessionId,
        nonce: b64(proofNonce),
        proof: b64(proof),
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

  // crypto:off — the server already Set-Cookie; just navigate.
  if (params.cryptoOff === true) {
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

  // D19 storage fix: all in-memory crypto runs on a non-extractable CryptoKey.
  // The raw Ks bytes below exist only long enough to build the sessionStorage
  // restore material (same record shape bootstrap.js reads back). Residual
  // risk (documented): while the tab lives, that material is readable by any
  // same-origin XSS — non-extractable keys prevent "theft", not "use".
  const ksKey = await importHkdfKey(ksBytes);
  const { c2s, s2c } = await deriveDirectionKeys(ksKey);
  const s2cKey = await aesKeyFromBytes(s2c);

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
  const record = {
    v: 1,
    sessionId: data.sessionId,
    ks: b64(ksBytes),
    seqC2s: 0,
    seqS2cNext,
    remember,
  };
  try {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(record));
  } catch (err) {
    console.error('[dsh-remote] sessionStorage write failed:', err);
  }

  // Remember-this-device: persist the non-extractable Ks CryptoKey itself so a
  // fresh tab can run the resume handshake (D19, v7). Best-effort. IndexedDB
  // structured clone keeps the CryptoKey non-extractable — untouched.
  if (remember) {
    try {
      await idbPut({
        sessionId: data.sessionId,
        ks: ksKey,
        seqC2s: 0,
        seqS2cNext,
        remember: true,
      });
    } catch (err) {
      console.error('[dsh-remote] failed to persist remembered key:', err);
    }
  }

  location.href = '/';
}

// --- form wiring ------------------------------------------------------------
form.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  // P0 gate: crypto.subtle unavailable → the flow never started; stay inert.
  if (!subtleAvailable) return;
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
      showError(err && err.message ? err.message : t.errGeneric);
    }
  }
});

// --- Secure Contexts gate: start the login flow only when WebCrypto works ---
// Fail-loud (P0): with crypto.subtle unavailable the login handshake cannot
// run, so we never fetch /remote/login-params and never accept a submit. The
// #crypto-block section (already filled by the data-i18n pass above) is shown
// with the port placeholder resolved; the "verify the address" notice below it
// stays visible. No session, cookie or plaintext fallback is attempted.
function showCryptoBlock() {
  console.error(
    '[dsh-remote] WebCrypto (window.crypto.subtle) is unavailable — this origin is not a secure context. ' +
      'On this machine use http://localhost:' + (location.port || '') + '; for LAN/remote access enable TLS and open https://<IP>:' + (location.port || '') + '.',
  );
  const block = document.getElementById('crypto-block');
  if (block) {
    // The static data-i18n copy already rendered above; only resolve {port}.
    for (const el of block.querySelectorAll('[data-i18n]')) {
      const key = el.getAttribute('data-i18n');
      const text = t[key];
      if (typeof text === 'string') el.textContent = text.split('{port}').join(location.port || '');
    }
    block.hidden = false;
  }
  // Never start the login flow (no params fetch, form stays inert).
}

// Start.
if (subtleAvailable) {
  loadParams();
} else {
  showCryptoBlock();
}
