// @ts-nocheck
// DSH remote gateway — client plugin entry (browser, v8 dsh.client module).
// This file is the bundle's export surface (lib/client.js) and is loaded by
// the official client-modules loader via window.__ModuleLoader__.load before
// the application mounts (PLAN.md §4.2 / §4.3 / §4.6).
//
// Responsibilities:
//   1. Data-plane wrapper: installDataPlaneWrapper() from transport.ts. The
//      wrapper probes for a gateway session (sessionStorage Ks / IndexedDB
//      resume); with one it wraps fetch/WebSocket in AEAD frames, without one
//      (direct loopback / crypto:off) it leaves the globals untouched, and a
//      boot failure fails loud to /login. We do NOT re-implement any of it.
//   2. Stylesheet injection: tokens.css + panel.css are esbuild text-imports
//      and are injected as <style data-plugin data-plugin-css> tags so the
//      official loader's claimStyles() can inventory them (deduplicated).
//   3. Settings panel: the "Remote Access" section registers into the official
//      settings.section slot (same mechanism as the theme package's
//      settings.general.item row). Defensive: when ctx.slots is absent (host
//      without a settings UI) we warn and skip — the data-plane wrapper is
//      still installed.
//
// The panel is self-contained: zh/en dictionaries are bundled (zh fallback,
// detectBrowserLocale() ?? 'zh') and the component ignores host-injected
// props. All /api/remote-gateway/* calls ride the (possibly AEAD-wrapped)
// fetch — the same security boundary as the CLI (PLAN.md §4.6).

// RandomUUID shim MUST be the first import: ES modules evaluate imports in
// source order, so on plain-HTTP (non-Secure-Context) origins the shim is
// installed before DSH bundles start minting message/RPC IDs at runtime. On
// loopback/localhost the native randomUUID exists and the shim is a no-op.
import './random-uuid-shim.js';
import { jsx as h, jsxs as hs } from 'react/jsx-runtime';
import { useCallback, useEffect, useState } from 'react';
import QRCode from 'qrcode';
import tokensCss from '../web/tokens.css';
import panelCss from './panel.css';
import { installDataPlaneWrapper, setPadding, hasGatewaySession } from './transport.js';

const PLUGIN_ID = '@dsh1/dsh-remote-gateway';
// Front-end mirror of PBKDF2_ITERATIONS_MIN (src/protocol/core.js) — the v9
// hard floor for custom-passphrase mode, raised from 100k to 300k.
const PBKDF2_ITERATIONS_MIN = 300_000;

const API_STATE = '/api/remote-gateway/state';
const API_CONFIG = '/api/remote-gateway/config';
const API_ENABLE = '/api/remote-gateway/enable';
const API_TOKEN_ROTATE = '/api/remote-gateway/token/rotate';
const API_TOKEN_DISABLE = '/api/remote-gateway/token/disable';

// Front-end mirror of the server's refresh-credential TTL enumeration
// (REMOTE_AUTH_REFRESH_PLAN §3.2). 'once' and 'permanent' both mean exp=0 —
// the server distinguishes single-use (consumed set) from multi-use.
const REFRESH_OPTIONS = ['once', '10m', '30m', '1h', '3h', '6h', '12h', '1d', 'permanent'];

// ---------------------------------------------------------------------------
// Stylesheet injection (claimStyles-compatible, deduplicated)
// ---------------------------------------------------------------------------
function injectStyles() {
  if (typeof document === 'undefined' || !document.head) return;
  const injectOne = (tagId, cssText) => {
    try {
      // Same probe the official loader uses (JSON.stringify gives quoted CSS).
      if (document.querySelector(`style[data-plugin-css=${JSON.stringify(tagId)}]`)) return;
      const tag = document.createElement('style');
      tag.dataset.plugin = PLUGIN_ID;
      tag.dataset.pluginCss = tagId;
      tag.textContent = cssText;
      document.head.appendChild(tag);
    } catch {
      // best effort — styles are cosmetic, never a security boundary
    }
  };
  injectOne(`${PLUGIN_ID}/tokens.css`, tokensCss);
  injectOne(`${PLUGIN_ID}/panel.css`, panelCss);
}

// Run at module load (the official packages inject CSS the same way, at
// bundle evaluation time) and again from apply for module-loader reruns.
// The document guard inside injectStyles makes this safe in non-browser
// require shims (html-level smoke tests).
injectStyles();

// Install the transport gate while the client module is being evaluated.
// DSH's runtime may start its ConnectionController before calling plugin
// apply(), so waiting until apply() can let the first WebSocket escape as a
// native, unencrypted connection. The installer is idempotent and the
// apply() path below keeps the explicit lifecycle hook for hosts that invoke
// modules in a different order.
if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  installDataPlaneWrapper();
}

// ---------------------------------------------------------------------------
// i18n (bundled dictionaries; zh default fallback, same rule as DSH locales)
// ---------------------------------------------------------------------------
const zh = {
  'state.title': '状态',
  'state.loading': '正在加载网关状态…',
  'state.error': '网关状态加载失败',
  'state.listening': '监听地址',
  'state.crypto': '加密模式',
  'state.sessions': '活跃会话',
  'state.tls': 'TLS',
  'state.audit': '最近审计',
  'audit.empty': '暂无审计记录',
  'crypto.on': '已开启',
  'crypto.off': '已关闭',
  'enable.title': '启用远程访问',
  'enable.desc': '开启后网关开始监听并接受远程连接；停用只停止监听，配置与令牌保留。',
  'enable.on': '启用',
  'enable.off': '停用',
  'enable.onDone': '网关已启用，远程访问可用。',
  'enable.offDone': '网关已停用，监听已停止，配置已保留。',
  'enable.fail': '操作失败，请重试或查看配置错误。',
  'access.title': '访问地址',
  'access.qr': '使用已安装的 DSH 客户端扫描下方二维码，或手动输入访问令牌完成登录。',
  'token.title': '访问令牌',
  'token.copy': '复制',
  'token.copied': '已复制',
  'token.copyFailed': '复制失败，请手动选中令牌文本。',
  'token.rotate': '轮换令牌',
  'token.disable': '禁用令牌',
  'token.rotateConfirm': '轮换后已保持的会话与 2 小时恢复窗口不受影响，无需重新登录；旧令牌登录与旧的刷新凭据将失效。确定轮换令牌吗？',
  'token.disableConfirm': '禁用将删除验证器与密钥材料并停止网关监听。确定禁用令牌吗？',
  'token.rotated': '令牌已轮换：已保持的连接会话保留，2 小时内可免登录恢复；旧令牌登录与旧的刷新凭据已失效。',
  'token.disabled': '令牌已禁用，验证器与密钥材料已删除。',
  'config.title': '配置',
  'config.port': '监听端口',
  'config.crypto': '加密模式',
  'config.crypto.auto': '自动（跟随 TLS）',
  'config.crypto.on': '强制开启',
  'config.crypto.off': '关闭',
  'config.tls': 'TLS',
  'config.tls.off': '关闭',
  'config.tls.auto': '自动（自签证书）',
  'config.tls.path': '自定义证书',
  'config.tls.pathHint': '证书文件路径',
  'config.session': '会话策略',
  'config.sessionHint': '例如 browser+12h（浏览器会话）或 fixed:8h（固定时长）',
  'config.padding': '帧填充',
  'config.padding.off': '关闭',
  'config.padding.4k': '4KB',
  'config.padding.16k': '16KB',
  'config.refresh': '凭据刷新时间',
  'config.refreshHint': '「记住此设备」的刷新凭据有效期；过期后需重新输入访问令牌',
  'config.refresh.once': '一次性',
  'config.refresh.10m': '10 分钟',
  'config.refresh.30m': '30 分钟',
  'config.refresh.1h': '1 小时',
  'config.refresh.3h': '3 小时',
  'config.refresh.6h': '6 小时',
  'config.refresh.12h': '12 小时',
  'config.refresh.1d': '1 天',
  'config.refresh.permanent': '永久',
  'config.refreshError': '刷新时间取值无效。',
  'config.remoteLocked': '当前处于远程访问模式，此面板不可用。',
  'config.allowIps': '允许 IP 列表',
  'config.allowIpsHint': '逗号分隔；留空表示允许所有来源',
  'config.knownProxy': '已知反向代理',
  'config.knownProxyHint': '逗号分隔的代理地址，其 X-Forwarded-For 用于限流',
  'config.iterations': 'PBKDF2 迭代数',
  'config.iterationsHint': '自定义口令模式必须 ≥ 300,000',
  'config.save': '保存配置',
  'config.saving': '保存中…',
  'config.saved': '配置已保存。',
  'config.iterationsError': 'PBKDF2 迭代数必须 ≥ 300,000。',
  'config.reloaded': '监听器已热重载（端口 / TLS / 加密 / 填充变更已生效）。',
  'config.reloadFailed': '配置保存失败，已自动回滚到之前的配置。',
  'config.sessionsKilled': '加密或 TLS 模式已切换，所有会话已被终止，需要重新登录。',
  'config.needsRestart': '以下变更需要重启 DSH 才能生效',
  'misc.na': '—',
};

const en = {
  'state.title': 'Status',
  'state.loading': 'Loading gateway status…',
  'state.error': 'Failed to load gateway status',
  'state.listening': 'Listening address',
  'state.crypto': 'Encryption',
  'state.sessions': 'Active sessions',
  'state.tls': 'TLS',
  'state.audit': 'Recent audit',
  'audit.empty': 'No audit entries yet',
  'crypto.on': 'On',
  'crypto.off': 'Off',
  'enable.title': 'Enable remote access',
  'enable.desc': 'Enabling starts the gateway listener and accepts remote connections; disabling only stops the listener and keeps the config and token.',
  'enable.on': 'Enable',
  'enable.off': 'Disable',
  'enable.onDone': 'Gateway enabled, remote access is available.',
  'enable.offDone': 'Gateway disabled, the listener is stopped and the config is kept.',
  'enable.fail': 'Operation failed, please retry or check the config error.',
  'access.title': 'Access addresses',
  'access.qr': 'Scan the QR code below with an installed DSH client, or type the access token to sign in.',
  'token.title': 'Access token',
  'token.copy': 'Copy',
  'token.copied': 'Copied',
  'token.copyFailed': 'Copy failed, please select the token text manually.',
  'token.rotate': 'Rotate token',
  'token.disable': 'Disable token',
  'token.rotateConfirm': 'Rotating keeps connected sessions and the 2-hour recovery window intact — no re-login needed. The old token login and old refresh credentials will no longer work. Rotate now?',
  'token.disableConfirm': 'Disabling deletes the verifier and key material and stops the gateway listener. Disable now?',
  'token.rotated': 'Token rotated: kept sessions survive and stay recoverable within 2 hours without signing in; the old token and old refresh credentials are now invalid.',
  'token.disabled': 'Token disabled, verifier and key material deleted.',
  'config.title': 'Configuration',
  'config.port': 'Listen port',
  'config.crypto': 'Encryption mode',
  'config.crypto.auto': 'Auto (follows TLS)',
  'config.crypto.on': 'Always on',
  'config.crypto.off': 'Off',
  'config.tls': 'TLS',
  'config.tls.off': 'Off',
  'config.tls.auto': 'Auto (self-signed)',
  'config.tls.path': 'Custom certificate',
  'config.tls.pathHint': 'Certificate file path',
  'config.session': 'Session policy',
  'config.sessionHint': 'e.g. browser+12h (browser session) or fixed:8h (fixed duration)',
  'config.padding': 'Frame padding',
  'config.padding.off': 'Off',
  'config.padding.4k': '4KB',
  'config.padding.16k': '16KB',
  'config.refresh': 'Credential refresh TTL',
  'config.refreshHint': 'Validity of the "remember this device" refresh credential; re-enter the access token after it expires',
  'config.refresh.once': 'Once',
  'config.refresh.10m': '10 minutes',
  'config.refresh.30m': '30 minutes',
  'config.refresh.1h': '1 hour',
  'config.refresh.3h': '3 hours',
  'config.refresh.6h': '6 hours',
  'config.refresh.12h': '12 hours',
  'config.refresh.1d': '1 day',
  'config.refresh.permanent': 'Permanent',
  'config.refreshError': 'Invalid refresh TTL value.',
  'config.remoteLocked': 'Unavailable: this panel is disabled in remote access mode.',
  'config.allowIps': 'Allowed IPs',
  'config.allowIpsHint': 'Comma-separated; empty allows all origins',
  'config.knownProxy': 'Known reverse proxies',
  'config.knownProxyHint': 'Comma-separated proxy addresses trusted for X-Forwarded-For rate limiting',
  'config.iterations': 'PBKDF2 iterations',
  'config.iterationsHint': 'Must be ≥ 300,000 in custom-passphrase mode',
  'config.save': 'Save configuration',
  'config.saving': 'Saving…',
  'config.saved': 'Configuration saved.',
  'config.iterationsError': 'PBKDF2 iterations must be ≥ 300,000.',
  'config.reloaded': 'Listener hot-reloaded (port / TLS / encryption / padding changes are live).',
  'config.reloadFailed': 'Configuration save failed and was rolled back.',
  'config.sessionsKilled': 'Encryption or TLS mode changed: all sessions were terminated, sign in again.',
  'config.needsRestart': 'These changes require a DSH restart to take effect',
  'misc.na': '—',
};

function detectBrowserLocale() {
  try {
    const langs =
      typeof navigator !== 'undefined' && navigator.languages && navigator.languages.length
        ? navigator.languages
        : typeof navigator !== 'undefined' && navigator.language
          ? [navigator.language]
          : [];
    for (const raw of langs) {
      const code = String(raw).toLowerCase();
      if (code.startsWith('zh')) return 'zh';
      if (code.startsWith('en')) return 'en';
    }
  } catch {
    // ignore
  }
  return 'zh';
}

function useI18n() {
  const [locale] = useState(detectBrowserLocale);
  const dict = locale === 'en' ? en : zh;
  const t = useCallback((key, fallback) => dict[key] ?? en[key] ?? fallback ?? key, [dict]);
  return t;
}

// ---------------------------------------------------------------------------
// Settings API helpers — plain fetch, the transport wrapper (when a gateway
// session exists) protects /api/remote-gateway/* automatically; direct
// loopback leaves it unwrapped (PLAN.md §4.6 security boundary).
// ---------------------------------------------------------------------------
async function fetchJson(url, init) {
  const res = await fetch(url, init);
  let data = null;
  try {
    data = await res.json();
  } catch {
    // non-JSON error body — keep data null
  }
  return { ok: res.ok, status: res.status, data };
}

function postJson(url) {
  return fetchJson(url, { method: 'POST' });
}

function putJson(url, body) {
  return fetchJson(url, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

function splitList(value) {
  return String(value || '')
    .split(',')
    .map((x) => x.trim())
    .filter(Boolean);
}

function formatAuditTs(ts) {
  try {
    return new Date(ts).toLocaleString();
  } catch {
    return String(ts);
  }
}

function formFromConfig(config) {
  const isPath = config.tls !== 'off' && config.tls !== 'auto';
  return {
    port: String(config.port),
    crypto: config.crypto,
    tlsMode: isPath ? 'path' : config.tls,
    tlsPath: isPath ? config.tls : '',
    session: config.session,
    padding: config.padding,
    refresh: config.refresh,
    allowIps: (config.allowIps || []).join(', '),
    knownProxy: (config.knownProxy || []).join(', '),
    iterations: String(config.iterations),
  };
}

// JSX helper: single child → h, multiple children → hs (jsx/jsxs split keeps
// the production runtime happy and the bundle free of Fragment clutter).
function E(type, props, ...children) {
  if (children.length === 0) return h(type, props || null);
  if (children.length === 1) return h(type, props ? { ...props, children: children[0] } : { children: children[0] });
  return hs(type, props ? { ...props, children } : { children });
}

// ---------------------------------------------------------------------------
// RemoteAccessPanel — settings.section content (PLAN.md §4.6)
// ---------------------------------------------------------------------------
function RemoteAccessPanel() {
  const t = useI18n();
  // Remote-access backstop (REMOTE_AUTH_REFRESH_PLAN §3.1): if the panel was
  // registered before the transport wrapper probed a gateway session (fresh-tab
  // resume is async, so apply() may register the slot before the session is
  // restored), re-check here and render an "unavailable" placeholder instead of
  // the gateway's own configuration UI. Always first — the early return must
  // come after every hook declaration (hooks-order rule).
  const [remoteLocked] = useState(() => hasGatewaySession());
  const [run, setRun] = useState(null); // GET /state payload
  const [cfg, setCfg] = useState(null); // GET /config → config object
  const [form, setForm] = useState(null); // editable form fields
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null); // {kind:'ok'|'error'|'info', text}
  const [qrToken, setQrToken] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState(null);
  const [copied, setCopied] = useState(false);

  const syncConfig = useCallback((config) => {
    setCfg(config);
    setForm(formFromConfig(config));
    // Keep the transport wrapper's padding in lock-step with the saved config.
    try {
      setPadding(config.padding);
    } catch {
      // ignore
    }
  }, []);

  const refresh = useCallback(async () => {
    const [s, c] = await Promise.all([fetchJson(API_STATE), fetchJson(API_CONFIG)]);
    if (s.ok && s.data) setRun(s.data);
    if (c.ok && c.data && c.data.config) {
      syncConfig(c.data.config);
      if (s.ok && s.data) setQrToken(s.data.qrcodeData || s.data.token || null);
    }
    return { state: s, config: c };
  }, [syncConfig]);

  // --- initial load ---------------------------------------------------------
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const [s, c] = await Promise.all([fetchJson(API_STATE), fetchJson(API_CONFIG)]);
        if (cancelled) return;
        const sOk = s.ok && s.data;
        const cOk = c.ok && c.data && c.data.config;
        if (sOk) {
          setRun(s.data);
          setQrToken(s.data.qrcodeData || s.data.token || null);
        }
        if (cOk) syncConfig(c.data.config);
        if (!sOk && !cOk) {
          setLoadError(
            (s.data && s.data.error) || (c.data && c.data.error) || t('state.error'),
          );
        }
      } catch (err) {
        if (!cancelled) setLoadError((err && err.message) || String(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [syncConfig, t]);

  // --- QR code rendering ----------------------------------------------------
  useEffect(() => {
    if (!qrToken) {
      setQrDataUrl(null);
      return;
    }
    let cancelled = false;
    QRCode.toDataURL(qrToken, { margin: 1, width: 168, errorCorrectionLevel: 'M' })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setQrDataUrl(null);
      });
    return () => {
      cancelled = true;
    };
  }, [qrToken]);

  const setField = (key) => (e) => {
    const value = e && e.target && e.target.value !== undefined ? e.target.value : '';
    setForm((f) => (f ? { ...f, [key]: value } : f));
  };

  // --- enable / disable switch (disable keeps config; §4.6) -----------------
  const toggleEnabled = async () => {
    if (!cfg || !run || busy) return;
    setBusy(true);
    setNotice(null);
    try {
      if (run.enabled) {
        // Disable = gateway stops listening, config retained → PUT enabled:false.
        const res = await putJson(API_CONFIG, { ...cfg, enabled: false });
        if (!res.ok) {
          setNotice({ kind: 'error', text: (res.data && res.data.error) || t('enable.fail') });
          return;
        }
      } else {
        const res = await postJson(API_ENABLE);
        if (!res.ok) {
          setNotice({ kind: 'error', text: (res.data && res.data.error) || t('enable.fail') });
          return;
        }
      }
      await refresh();
      setNotice({ kind: 'ok', text: run.enabled ? t('enable.offDone') : t('enable.onDone') });
    } catch (err) {
      setNotice({ kind: 'error', text: (err && err.message) || String(err) });
    } finally {
      setBusy(false);
    }
  };

  // --- token copy / rotate / disable ---------------------------------------
  const copyToken = async () => {
    const text = run && run.token ? run.token : '';
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      // Fallback: hidden textarea + execCommand select/copy.
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.focus();
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        if (!ok) throw new Error('execCommand failed');
        setCopied(true);
      } catch {
        setNotice({ kind: 'error', text: t('token.copyFailed') });
      }
    }
    setTimeout(() => setCopied(false), 2000);
  };

  const rotateToken = async () => {
    if (!window.confirm(t('token.rotateConfirm'))) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await postJson(API_TOKEN_ROTATE);
      if (res.ok) {
        setNotice({ kind: 'ok', text: t('token.rotated') });
        await refresh();
      } else {
        setNotice({ kind: 'error', text: (res.data && res.data.error) || t('enable.fail') });
      }
    } catch (err) {
      setNotice({ kind: 'error', text: (err && err.message) || String(err) });
    } finally {
      setBusy(false);
    }
  };

  const disableToken = async () => {
    if (!window.confirm(t('token.disableConfirm'))) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await postJson(API_TOKEN_DISABLE);
      if (res.ok) {
        setNotice({ kind: 'ok', text: t('token.disabled') });
        await refresh();
      } else {
        setNotice({ kind: 'error', text: (res.data && res.data.error) || t('enable.fail') });
      }
    } catch (err) {
      setNotice({ kind: 'error', text: (err && err.message) || String(err) });
    } finally {
      setBusy(false);
    }
  };

  // --- config form ----------------------------------------------------------
  const saveConfig = async (e) => {
    if (e && e.preventDefault) e.preventDefault();
    if (!cfg || !form || busy) return;
    // Hard validation before submit: PBKDF2 iterations must be >= 300k.
    const iterations = parseInt(form.iterations, 10);
    if (!Number.isFinite(iterations) || iterations < PBKDF2_ITERATIONS_MIN) {
      setNotice({ kind: 'error', text: t('config.iterationsError') });
      return;
    }
    // The refresh TTL must be one of the server's enumerated values.
    if (!REFRESH_OPTIONS.includes(form.refresh)) {
      setNotice({ kind: 'error', text: t('config.refreshError') });
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const tls = form.tlsMode === 'path' ? form.tlsPath.trim() || cfg.tls : form.tlsMode;
      const next = {
        ...cfg,
        port: parseInt(form.port, 10) || cfg.port,
        crypto: form.crypto,
        tls,
        session: form.session.trim(),
        padding: form.padding,
        refresh: form.refresh,
        allowIps: splitList(form.allowIps),
        knownProxy: splitList(form.knownProxy),
        iterations,
      };
      const res = await putJson(API_CONFIG, next);
      if (res.ok) {
        const data = res.data || {};
        const lines = [];
        if (data.reloaded) lines.push(t('config.reloaded'));
        if (next.crypto !== cfg.crypto || next.tls !== cfg.tls) {
          lines.push(t('config.sessionsKilled'));
        }
        if (Array.isArray(data.needsRestart) && data.needsRestart.length > 0) {
          lines.push(`${t('config.needsRestart')}: ${data.needsRestart.join(', ')}`);
        }
        setNotice({ kind: 'ok', text: lines.length ? lines.join(' ') : t('config.saved') });
        await refresh();
      } else if (res.status === 400 || res.status === 409) {
        // 400: backend validation errors (weak iterations, malformed config) —
        // show the original error text; 409 additionally means rolled back.
        const msg = res.data && res.data.error ? String(res.data.error) : t('config.reloadFailed');
        setNotice({
          kind: 'error',
          text: res.status === 409 ? `${t('config.reloadFailed')} — ${msg}` : msg,
        });
      } else {
        setNotice({ kind: 'error', text: (res.data && res.data.error) || t('config.reloadFailed') });
      }
    } catch (err) {
      setNotice({ kind: 'error', text: `${t('config.reloadFailed')}: ${(err && err.message) || String(err)}` });
    } finally {
      setBusy(false);
    }
  };

  // --- render ---------------------------------------------------------------
  if (remoteLocked) {
    return E(
      'div',
      { className: 'dsh-remote-panel' },
      E('p', { className: 'dsh-remote-remote-locked' }, t('config.remoteLocked')),
    );
  }
  if (loading) {
    return E('div', { className: 'dsh-remote-panel' }, E('p', { className: 'dsh-remote-hint' }, t('state.loading')));
  }
  if (loadError) {
    return E(
      'div',
      { className: 'dsh-remote-panel' },
      E('p', { className: 'dsh-remote-error' }, `${t('state.error')}: ${loadError}`),
    );
  }

  const enabled = !!run.enabled;
  const addresses = Array.isArray(run.addresses) ? run.addresses : [];
  const audit = Array.isArray(run.auditTail) ? run.auditTail : [];
  const tokenText = run.token || '';

  const noticeNode = notice
    ? E(
        'p',
        {
          className:
            notice.kind === 'error'
              ? 'dsh-remote-error'
              : notice.kind === 'ok'
                ? 'dsh-remote-success'
                : 'dsh-remote-info',
        },
        notice.text,
      )
    : null;

  return E(
    'div',
    { className: 'dsh-remote-panel' },
    noticeNode,
    // --- status row ---------------------------------------------------------
    E(
      'section',
      { className: 'dsh-remote-section' },
      E('h3', { className: 'dsh-remote-section-title' }, t('state.title')),
      E(
        'div',
        { className: 'dsh-remote-row' },
        E('span', { className: 'dsh-remote-field-label' }, t('state.listening')),
        E('span', { className: 'dsh-remote-field-value' }, run.listeningAddress || t('misc.na')),
      ),
      E(
        'div',
        { className: 'dsh-remote-row' },
        E('span', { className: 'dsh-remote-field-label' }, t('state.crypto')),
        E('span', { className: 'dsh-remote-field-value' }, run.cryptoEnabled ? t('crypto.on') : t('crypto.off')),
      ),
      E(
        'div',
        { className: 'dsh-remote-row' },
        E('span', { className: 'dsh-remote-field-label' }, t('state.tls')),
        E('span', { className: 'dsh-remote-field-value' }, String(run.tls ?? t('misc.na'))),
      ),
      E(
        'div',
        { className: 'dsh-remote-row' },
        E('span', { className: 'dsh-remote-field-label' }, t('state.sessions')),
        E('span', { className: 'dsh-remote-field-value' }, String(run.activeSessions ?? 0)),
      ),
      E('div', { className: 'dsh-remote-field-label' }, t('state.audit')),
      audit.length === 0
        ? E('p', { className: 'dsh-remote-hint' }, t('audit.empty'))
        : E(
            'div',
            { className: 'dsh-remote-audit-list' },
            audit.map((a, i) =>
              E(
                'p',
                { key: i, className: 'dsh-remote-audit' },
                `${formatAuditTs(a.ts)} [${a.level}] ${a.event}`,
              ),
            ),
          ),
    ),
    // --- enable / disable switch --------------------------------------------
    E(
      'section',
      { className: 'dsh-remote-section' },
      E(
        'div',
        { className: 'dsh-remote-row' },
        E(
          'div',
          { className: 'dsh-remote-toggle-copy' },
          E('div', { className: 'dsh-remote-field-label' }, t('enable.title')),
          E('div', { className: 'dsh-remote-field-desc' }, t('enable.desc')),
        ),
        E(
          'button',
          {
            type: 'button',
            className: 'dsh-remote-btn ' + (enabled ? 'dsh-remote-btn--danger' : 'dsh-remote-btn--primary'),
            onClick: toggleEnabled,
            disabled: busy,
          },
          enabled ? t('enable.off') : t('enable.on'),
        ),
      ),
    ),
    // --- access addresses + QR + token ---------------------------------------
    E(
      'section',
      { className: 'dsh-remote-section' },
      E('h3', { className: 'dsh-remote-section-title' }, t('access.title')),
      addresses.length === 0
        ? E('p', { className: 'dsh-remote-hint' }, t('misc.na'))
        : E(
            'ul',
            { className: 'dsh-remote-address-list' },
            addresses.map((a) => E('li', { key: a, className: 'dsh-remote-address' }, a)),
          ),
      E(
        'div',
        { className: 'dsh-remote-qr-row' },
        qrDataUrl
          ? E('img', { className: 'dsh-remote-qr', src: qrDataUrl, alt: t('access.qr') })
          : null,
        E(
          'div',
          { className: 'dsh-remote-token-col' },
          E('div', { className: 'dsh-remote-field-label' }, t('token.title')),
          E(
            'div',
            { className: 'dsh-remote-token-box' },
            E('code', { className: 'dsh-remote-token-text' }, tokenText || t('misc.na')),
            E(
              'button',
              { type: 'button', className: 'dsh-remote-btn', onClick: copyToken, disabled: busy || !tokenText },
              copied ? t('token.copied') : t('token.copy'),
            ),
          ),
        ),
      ),
      E('div', { className: 'dsh-remote-field-desc' }, t('access.qr')),
      E(
        'div',
        { className: 'dsh-remote-actions' },
        E(
          'button',
          { type: 'button', className: 'dsh-remote-btn dsh-remote-btn--danger', onClick: rotateToken, disabled: busy || !enabled },
          t('token.rotate'),
        ),
        E(
          'button',
          { type: 'button', className: 'dsh-remote-btn dsh-remote-btn--danger', onClick: disableToken, disabled: busy },
          t('token.disable'),
        ),
      ),
    ),
    // --- config form ---------------------------------------------------------
    E(
      'section',
      { className: 'dsh-remote-section' },
      E('h3', { className: 'dsh-remote-section-title' }, t('config.title')),
      E(
        'form',
        { className: 'dsh-remote-form', onSubmit: saveConfig },
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-port' }, t('config.port')),
          E('input', {
            id: 'dsh-remote-port',
            className: 'dsh-remote-input',
            type: 'number',
            min: 1,
            max: 65535,
            value: form.port,
            onChange: setField('port'),
          }),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-crypto' }, t('config.crypto')),
          E(
            'select',
            { id: 'dsh-remote-crypto', className: 'dsh-remote-select', value: form.crypto, onChange: setField('crypto') },
            E('option', { value: 'auto' }, t('config.crypto.auto')),
            E('option', { value: 'on' }, t('config.crypto.on')),
            E('option', { value: 'off' }, t('config.crypto.off')),
          ),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-tls' }, t('config.tls')),
          E(
            'select',
            { id: 'dsh-remote-tls', className: 'dsh-remote-select', value: form.tlsMode, onChange: setField('tlsMode') },
            E('option', { value: 'off' }, t('config.tls.off')),
            E('option', { value: 'auto' }, t('config.tls.auto')),
            E('option', { value: 'path' }, t('config.tls.path')),
          ),
        ),
        form.tlsMode === 'path'
          ? E(
              'div',
              { className: 'dsh-remote-form-row' },
              E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-tls-path' }, t('config.tls.pathHint')),
              E('input', {
                id: 'dsh-remote-tls-path',
                className: 'dsh-remote-input',
                type: 'text',
                value: form.tlsPath,
                onChange: setField('tlsPath'),
                placeholder: '/path/to/cert.pem',
              }),
            )
          : null,
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-session' }, t('config.session')),
          E('input', {
            id: 'dsh-remote-session',
            className: 'dsh-remote-input',
            type: 'text',
            value: form.session,
            onChange: setField('session'),
            placeholder: 'browser+12h',
          }),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-refresh' }, t('config.refresh')),
          E(
            'select',
            { id: 'dsh-remote-refresh', className: 'dsh-remote-select', value: form.refresh, onChange: setField('refresh') },
            ...REFRESH_OPTIONS.map((value) => E('option', { key: value, value }, t(`config.refresh.${value}`))),
          ),
          E('div', { className: 'dsh-remote-field-desc' }, t('config.refreshHint')),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-padding' }, t('config.padding')),
          E(
            'select',
            { id: 'dsh-remote-padding', className: 'dsh-remote-select', value: form.padding, onChange: setField('padding') },
            E('option', { value: 'off' }, t('config.padding.off')),
            E('option', { value: '4k' }, t('config.padding.4k')),
            E('option', { value: '16k' }, t('config.padding.16k')),
          ),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-allowips' }, t('config.allowIps')),
          E('input', {
            id: 'dsh-remote-allowips',
            className: 'dsh-remote-input',
            type: 'text',
            value: form.allowIps,
            onChange: setField('allowIps'),
            placeholder: '192.168.1.0/24, 10.0.0.5',
          }),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-knownproxy' }, t('config.knownProxy')),
          E('input', {
            id: 'dsh-remote-knownproxy',
            className: 'dsh-remote-input',
            type: 'text',
            value: form.knownProxy,
            onChange: setField('knownProxy'),
            placeholder: '127.0.0.1:8080',
          }),
        ),
        E(
          'div',
          { className: 'dsh-remote-form-row' },
          E('label', { className: 'dsh-remote-form-label', htmlFor: 'dsh-remote-iterations' }, t('config.iterations')),
          E('input', {
            id: 'dsh-remote-iterations',
            className: 'dsh-remote-input',
            type: 'number',
            min: PBKDF2_ITERATIONS_MIN,
            step: 10000,
            value: form.iterations,
            onChange: setField('iterations'),
          }),
        ),
        E(
          'div',
          { className: 'dsh-remote-actions' },
          E(
            'button',
            { type: 'submit', className: 'dsh-remote-btn dsh-remote-btn--primary', disabled: busy || !cfg },
            busy ? t('config.saving') : t('config.save'),
          ),
        ),
      ),
    ),
  );
}

// ---------------------------------------------------------------------------
// Plugin entry (export surface of the dsh.client bundle)
// ---------------------------------------------------------------------------
export const inject = ['slots'];

export function apply(ctx) {
  // 1. Data plane wrapper (session probe + gated install; fail-loud inside).
  try {
    installDataPlaneWrapper();
  } catch (err) {
    // Data-plane installation is a security boundary. Do not mount the UI if
    // its synchronous setup failed; send the host through the login path and
    // rethrow so the plugin host also observes a failed apply().
    try {
      if (typeof location !== 'undefined' && typeof location.replace === 'function') {
        location.replace('/login');
      }
    } catch {
      // Preserve the original installation error if navigation is unavailable.
    }
    throw err;
  }

  // 2. Styles (idempotent — the module-level injection already ran).
  injectStyles();

  // 3. Settings-section registration (defensive: missing slots → warn + skip,
  //    never fail — the data-plane wrapper must still be installed).
  //    Double lock (REMOTE_AUTH_REFRESH_PLAN §3.1): a gateway session on this
  //    origin means the user is accessing DSH *through* the gateway — they
  //    should not see (or operate) the gateway's own config panel remotely, so
  //    skip registering the section entirely. The panel component carries its
  //    own backstop for the fresh-tab-resume race where apply() runs before
  //    the session probe completes.
  if (hasGatewaySession()) {
    console.debug('[dsh-remote] gateway session detected — Remote Access settings panel is not registered (remote access mode)');
  } else if (ctx && ctx.slots && typeof ctx.slots.inject === 'function' && typeof ctx.slots.register === 'function') {
    try {
      ctx.slots.inject('settings.section', () =>
        ctx.slots.register(
          {
            name: 'settings.section',
            id: 'remote-access',
            order: 50,
            // DSH list slots accept a string or a locale-aware label thunk;
            // the panel owns its dictionaries, so it must not claim a host
            // locale namespace that it never registers.
            label: () => (detectBrowserLocale() === 'en' ? 'Remote Access' : '远程访问'),
          },
          RemoteAccessPanel,
        ),
      );
    } catch (err) {
      console.warn('[dsh-remote] settings.section registration failed:', err);
    }
  } else {
    console.warn(
      '[dsh-remote] settings slots unavailable on this host — the Remote Access settings panel is not registered (data-plane wrapper is still installed)',
    );
  }
}
