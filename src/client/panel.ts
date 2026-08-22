// @ts-nocheck
// DSH remote-my-dsh — client settings panel ("Remote Access" section).
//
// Extracted from src/client/index.ts (A2 split, 拆分方案.md §3): the plain
// fetch helpers, the JSX helper and the RemoteAccessPanel component moved here
// verbatim — no string changed, no behavior change. Only the client entry
// (index.ts) imports this module; i18n comes from ./i18n.js; no cycles.
//
// The gateway-facing constants (API paths, PBKDF2_ITERATIONS_MIN and
// REFRESH_OPTIONS) live here with the panel because they are used exclusively
// inside this module — keeping them in the entry file would create a cycle
// (index.ts → panel.ts → index.ts), which 拆分方案.md §2 forbids.
//
// @ts-nocheck is historical (inherited from the pre-split entry file) — this
// batch does not touch TS strictness or add type annotations (拆分方案.md §7).
import { jsx as h, jsxs as hs } from 'react/jsx-runtime';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useI18n } from './i18n.js';
import { setPadding, hasGatewaySession } from './transport.js';

// Front-end mirror of PBKDF2_ITERATIONS_MIN (src/protocol/core.js) — the v9
// hard floor for custom-passphrase mode, raised from 100k to 300k.
const PBKDF2_ITERATIONS_MIN = 300_000;

const API_STATE = '/api/remote-my-dsh/state';
const API_CONFIG = '/api/remote-my-dsh/config';
const API_ENABLE = '/api/remote-my-dsh/enable';
const API_TOKEN_ROTATE = '/api/remote-my-dsh/token/rotate';
const API_TOKEN_DISABLE = '/api/remote-my-dsh/token/disable';
const API_TLS_CA = '/api/remote-my-dsh/tls/ca';
const API_TLS_IMPORT = '/api/remote-my-dsh/tls/import';

// Front-end mirror of the server's refresh-credential TTL enumeration
// (REMOTE_AUTH_REFRESH_PLAN §3.2). 'once' and 'permanent' both mean exp=0 —
// the server distinguishes single-use (consumed set) from multi-use.
const REFRESH_OPTIONS = ['once', '10m', '30m', '1h', '3h', '6h', '12h', '1d', 'permanent'];

// Front-end mirror of the server's token auto-rotation enumeration — the same
// value space as REFRESH_OPTIONS (both validate against config.ts
// REFRESH_POLICIES): duration tiers rotate on a schedule, 'once' rotates right
// after the next successful login, 'permanent' never auto-rotates.
const TOKEN_LIFETIME_OPTIONS = ['once', '10m', '30m', '1h', '3h', '6h', '12h', '1d', 'permanent'];

// ---------------------------------------------------------------------------
// Settings API helpers — plain fetch, the transport wrapper (when a gateway
// session exists) protects /api/remote-my-dsh/* automatically; direct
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

async function readSelectedFile(file) {
  if (!file) return '';
  return file.text();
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

const SESSION_DURATION_RE = /^(\d+)([smh])$/;

function sessionDurationFromConfig(value) {
  const raw = String(value || '').trim();
  const match = raw.match(/^(?:browser\+|fixed:)(\d+)([smhd])$/);
  if (!match) return raw;
  if (match[2] === 'd') return `${Number(match[1]) * 24}h`;
  return `${match[1]}${match[2]}`;
}

function normalizeSessionDuration(value) {
  const raw = String(value || '').trim();
  if (!SESSION_DURATION_RE.test(raw)) {
    if (raw !== '0') return null;
    return { value: '30s', isZero: true };
  }
  const match = raw.match(SESSION_DURATION_RE);
  const amount = Number(match[1]);
  // Every zero-duration spelling is shown explicitly and submitted using the
  // server's canonical 30-second fallback.
  return { value: amount === 0 ? '30s' : raw, isZero: amount === 0 };
}

// Keep saveConfig's form checks independent from React state and translations.
// Returning stable error keys lets the event handler preserve the existing
// localized notice behavior while making the validation logic directly
// testable in isolation if needed.
function validateConfigForm(form) {
  const iterations = parseInt(form.iterations, 10);
  if (!Number.isFinite(iterations) || iterations < PBKDF2_ITERATIONS_MIN) {
    return { ok: false, error: 'iterations' };
  }
  if (!REFRESH_OPTIONS.includes(form.refresh)) {
    return { ok: false, error: 'refresh' };
  }
  if (!TOKEN_LIFETIME_OPTIONS.includes(form.tokenLifetime)) {
    return { ok: false, error: 'tokenLifetime' };
  }
  const session = normalizeSessionDuration(form.session);
  if (!session) {
    return { ok: false, error: 'session' };
  }
  return { ok: true, iterations, session };
}

function configPayloadFromForm(cfg, form, validation) {
  const tls = form.tlsMode === 'path' ? form.tlsPath.trim() || cfg.tls : form.tlsMode;
  return {
    ...cfg,
    port: parseInt(form.port, 10) || cfg.port,
    crypto: form.crypto,
    tls,
    // The UI edits only the duration; the API continues to receive the
    // browser sliding-session policy and never receives refresh here.
    session: `browser+${validation.session.value}`,
    padding: form.padding,
    mobileAdapt: form.mobileAdapt,
    refresh: form.refresh,
    tokenLifetime: form.tokenLifetime,
    allowIps: splitList(form.allowIps),
    knownProxy: splitList(form.knownProxy),
    iterations: validation.iterations,
  };
}

function formFromConfig(config) {
  const isPath = config.tls !== 'off' && config.tls !== 'auto';
  return {
    port: String(config.port),
    crypto: config.crypto,
    tlsMode: isPath ? 'path' : config.tls,
    tlsPath: isPath ? config.tls : '',
    session: sessionDurationFromConfig(config.session),
    padding: config.padding,
    mobileAdapt: config.mobileAdapt || 'auto',
    refresh: config.refresh,
    tokenLifetime: config.tokenLifetime,
    allowIps: (config.allowIps || []).join(', '),
    knownProxy: (config.knownProxy || []).join(', '),
    iterations: String(config.iterations),
  };
}

// Accessible replacement for a native select. It keeps the original field id
// and controlled value while providing a themed menu and keyboard interaction.
function CustomSelect({ id, label, openLabel, closeLabel, value, options, onChange, disabled = false }) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const rootRef = useRef(null);
  const buttonRef = useRef(null);
  const listId = `${id}-menu`;
  const selected = options.find((option) => option.value === value) || options[0];
  const selectedIndex = Math.max(0, options.findIndex((option) => option.value === selected.value));
  const active = options[activeIndex] || selected;

  useEffect(() => {
    if (open) setActiveIndex(selectedIndex);
  }, [open, selectedIndex]);

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  useEffect(() => {
    if (!open) return undefined;
    const closeOnOutsideClick = (event) => {
      if (rootRef.current && !rootRef.current.contains(event.target)) setOpen(false);
    };
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setOpen(false);
        buttonRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', closeOnOutsideClick);
    document.addEventListener('touchstart', closeOnOutsideClick);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('mousedown', closeOnOutsideClick);
      document.removeEventListener('touchstart', closeOnOutsideClick);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [open]);

  const choose = (option) => {
    if (disabled || !option || option.disabled) return;
    onChange({ target: { id, value: option.value } });
    setOpen(false);
    buttonRef.current?.focus();
  };

  const nextEnabledIndex = (step) => {
    if (!options.length) return activeIndex;
    let index = activeIndex;
    for (let i = 0; i < options.length; i += 1) {
      index = (index + step + options.length) % options.length;
      if (!options[index].disabled) return index;
    }
    return activeIndex;
  };

  const onButtonKeyDown = (event) => {
    if (disabled) return;
    if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
      event.preventDefault();
      if (!open) setOpen(true);
      else setActiveIndex(nextEnabledIndex(1));
    } else if (event.key === 'ArrowUp' || event.key === 'ArrowLeft') {
      event.preventDefault();
      if (!open) setOpen(true);
      else setActiveIndex(nextEnabledIndex(-1));
    } else if (event.key === 'Home' && open) {
      event.preventDefault();
      setActiveIndex(options.findIndex((option) => !option.disabled));
    } else if (event.key === 'End' && open) {
      event.preventDefault();
      for (let i = options.length - 1; i >= 0; i -= 1) {
        if (!options[i].disabled) {
          setActiveIndex(i);
          break;
        }
      }
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (open) choose(active);
      else setOpen(true);
    }
  };

  return E(
    'div',
    { ref: rootRef, className: 'remote-my-dsh-custom-select' },
    E(
      'button',
      {
        ref: buttonRef,
        id,
        type: 'button',
        className: 'remote-my-dsh-select',
        role: 'combobox',
        'aria-haspopup': 'listbox',
        'aria-expanded': open,
        'aria-controls': listId,
        'aria-activedescendant': open && active ? `${listId}-${active.value}` : undefined,
        'aria-label': `${label}: ${selected ? selected.label : ''} — ${open ? closeLabel : openLabel}`,
        disabled,
        onClick: () => setOpen((isOpen) => !isOpen),
        onKeyDown: onButtonKeyDown,
      },
      selected ? selected.label : '',
      E('span', { className: 'remote-my-dsh-select-chevron', 'aria-hidden': 'true' }, '⌄'),
    ),
    open
      ? E(
          'ul',
          { id: listId, className: 'remote-my-dsh-select-menu', role: 'listbox', 'aria-labelledby': id },
          options.map((option, index) =>
            E(
              'li',
              {
                id: `${listId}-${option.value}`,
                key: option.value,
                className:
                  'remote-my-dsh-select-option' +
                  (option.value === selected.value ? ' is-selected' : '') +
                  (index === activeIndex ? ' is-active' : ''),
                role: 'option',
                'aria-selected': option.value === selected.value,
                'aria-disabled': option.disabled || undefined,
                onMouseEnter: () => setActiveIndex(index),
                onClick: () => choose(option),
              },
              option.label,
            ),
          ),
        )
      : null,
  );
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
export function RemoteAccessPanel() {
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
  const [copied, setCopied] = useState(false);
  const [tlsImportMeta, setTlsImportMeta] = useState(null);
  const [tlsImportBusy, setTlsImportBusy] = useState(false);
  const tlsCertRef = useRef(null);
  const tlsKeyRef = useRef(null);
  const tlsBundleRef = useRef(null);
  const [pickedTls, setPickedTls] = useState({ bundle: null, cert: null, key: null });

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

  const loadPanelData = useCallback(async (isCancelled = () => false) => {
    const [s, c] = await Promise.all([fetchJson(API_STATE), fetchJson(API_CONFIG)]);
    if (isCancelled()) return { state: s, config: c };

    const sOk = s.ok && s.data;
    const cOk = c.ok && c.data && c.data.config;
    if (sOk) setRun(s.data);
    if (cOk) syncConfig(c.data.config);

    return { state: s, config: c, stateOk: sOk, configOk: cOk };
  }, [syncConfig]);

  const refresh = useCallback(() => loadPanelData(), [loadPanelData]);

  // --- initial load ---------------------------------------------------------
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const result = await loadPanelData(() => cancelled);
        if (cancelled || !result) return;
        if (!result.stateOk && !result.configOk) {
          const { state: s, config: c } = result;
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
  }, [loadPanelData, t]);

  const setField = (key) => (e) => {
    const value = e && e.target && e.target.value !== undefined ? e.target.value : '';
    setForm((f) => (f ? { ...f, [key]: value } : f));
  };

  // --- enable / disable switch (disable keeps config; §4.6) -----------------
  const toggleEnabled = async () => {
    if (!cfg || !run || busy) return;
    const wasEnabled = !!run.enabled;
    setBusy(true);
    setNotice(null);
    try {
      if (wasEnabled) {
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
      const refreshed = await refresh();
      const enabledAfter = refreshed.stateOk && refreshed.state.data ? !!refreshed.state.data.enabled : !wasEnabled;
      setNotice({ kind: 'ok', text: enabledAfter ? t('enable.onDone') : t('enable.offDone') });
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
    const validation = validateConfigForm(form);
    if (!validation.ok) {
      const errorText = {
        iterations: 'config.iterationsError',
        refresh: 'config.refreshError',
        session: 'config.sessionError',
      }[validation.error];
      setNotice({ kind: 'error', text: t(errorText) });
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const next = configPayloadFromForm(cfg, form, validation);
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

  // --- TLS certificate helpers ----------------------------------------------
  const pickTlsFile = (slot) => (e) => {
    const name = e.target.files?.[0]?.name || null;
    setPickedTls((prev) => ({ ...prev, [slot]: name }));
  };
  const downloadTlsCa = async () => {
    if (busy || tlsImportBusy) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await fetch(API_TLS_CA);
      if (!res.ok) {
        let data = null;
        try { data = await res.json(); } catch { /* non-JSON body */ }
        throw new Error((data && data.error) || `${t('tls.caFailed')} (${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'remote-my-dsh-ca.pem';
      anchor.click();
      setTimeout(() => URL.revokeObjectURL(url), 0);
      setNotice({ kind: 'ok', text: t('tls.caDone') });
    } catch (err) {
      setNotice({ kind: 'error', text: (err && err.message) || String(err) });
    } finally {
      setBusy(false);
    }
  };

  const importTlsCertificate = async () => {
    if (busy || tlsImportBusy) return;
    const bundle = tlsBundleRef.current?.files?.[0];
    const cert = tlsCertRef.current?.files?.[0];
    const key = tlsKeyRef.current?.files?.[0];
    if (!bundle && (!cert || !key)) {
      setNotice({ kind: 'error', text: t('tls.importRequired') });
      return;
    }
    setTlsImportBusy(true);
    setNotice(null);
    setTlsImportMeta(null);
    try {
      const body = bundle
        ? { bundlePem: await readSelectedFile(bundle) }
        : { certPem: await readSelectedFile(cert), keyPem: await readSelectedFile(key) };
      const res = await fetchJson(API_TLS_IMPORT, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const error = res.data && res.data.error;
        const suffix = res.status === 409 ? t('tls.importBusy') : (error || t('tls.importFailed'));
        setNotice({ kind: 'error', text: suffix });
        return;
      }
      // Only retain non-sensitive server metadata; never retain PEM or key text.
      const metadata = res.data && (res.data.metadata || res.data);
      if (metadata && typeof metadata === 'object') {
        const safe = {};
        for (const keyName of ['subject', 'issuer', 'validTo', 'expiresAt', 'reloaded', 'needsRestart']) {
          if (metadata[keyName] !== undefined) safe[keyName] = metadata[keyName];
        }
        setTlsImportMeta(safe);
      }
      setNotice({ kind: 'ok', text: t('tls.importDone') });
      await refresh();
    } catch (err) {
      setNotice({ kind: 'error', text: `${t('tls.importFailed')}: ${(err && err.message) || String(err)}` });
    } finally {
      setTlsImportBusy(false);
      if (tlsCertRef.current) tlsCertRef.current.value = '';
      if (tlsKeyRef.current) tlsKeyRef.current.value = '';
      if (tlsBundleRef.current) tlsBundleRef.current.value = '';
    }
  };

  // --- render ---------------------------------------------------------------
  if (remoteLocked) {
    return E(
      'div',
      { className: 'remote-my-dsh-panel' },
      E('p', { className: 'remote-my-dsh-locked' }, t('config.remoteLocked')),
    );
  }
  if (loading) {
    return E('div', { className: 'remote-my-dsh-panel' }, E('p', { className: 'remote-my-dsh-hint' }, t('state.loading')));
  }
  if (loadError) {
    return E(
      'div',
      { className: 'remote-my-dsh-panel' },
      E('p', { className: 'remote-my-dsh-error' }, `${t('state.error')}: ${loadError}`),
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
              ? 'remote-my-dsh-error'
              : notice.kind === 'ok'
                ? 'remote-my-dsh-success'
                : 'remote-my-dsh-info',
        },
        notice.text,
      )
    : null;

  return E(
    'div',
    { className: 'remote-my-dsh-panel' },
    noticeNode,
    // --- status row ---------------------------------------------------------
    E(
      'section',
      { className: 'remote-my-dsh-section remote-my-dsh-section--status' },
      E('h3', { className: 'remote-my-dsh-section-title' }, t('state.title')),
      E(
        'div',
        { className: 'remote-my-dsh-row' },
        E('span', { className: 'remote-my-dsh-field-label' }, t('state.listening')),
        E('span', { className: 'remote-my-dsh-field-value' }, run.listeningAddress || t('misc.na')),
      ),
      E(
        'div',
        { className: 'remote-my-dsh-row' },
        E('span', { className: 'remote-my-dsh-field-label' }, t('state.crypto')),
        E('span', { className: 'remote-my-dsh-field-value' }, run.cryptoEnabled ? t('crypto.on') : t('crypto.off')),
      ),
      E(
        'div',
        { className: 'remote-my-dsh-row' },
        E('span', { className: 'remote-my-dsh-field-label' }, t('state.tls')),
        E('span', { className: 'remote-my-dsh-field-value' }, String(run.tls ?? t('misc.na'))),
      ),
      E(
        'div',
        { className: 'remote-my-dsh-row' },
        E('span', { className: 'remote-my-dsh-field-label' }, t('state.sessions')),
        E('span', { className: 'remote-my-dsh-field-value' }, String(run.activeSessions ?? 0)),
      ),
      E('div', { className: 'remote-my-dsh-field-label' }, t('state.audit')),
      audit.length === 0
        ? E('p', { className: 'remote-my-dsh-hint' }, t('audit.empty'))
        : E(
            'div',
            { className: 'remote-my-dsh-audit-list' },
            audit.map((a, i) =>
              E(
                'p',
                { key: i, className: 'remote-my-dsh-audit' },
                `${formatAuditTs(a.ts)} [${a.level}] ${a.event}`,
              ),
            ),
          ),
    ),
    // --- enable / disable switch --------------------------------------------
    E(
      'section',
      { className: 'remote-my-dsh-section remote-my-dsh-section--enable' },
      E(
        'div',
        { className: 'remote-my-dsh-row' },
        E(
          'div',
          { className: 'remote-my-dsh-toggle-copy' },
          E('div', { className: 'remote-my-dsh-field-label' }, t('enable.title')),
          E('div', { className: 'remote-my-dsh-field-desc' }, t('enable.desc')),
        ),
        E(
          'button',
          {
            type: 'button',
            className: 'remote-my-dsh-btn ' + (enabled ? 'remote-my-dsh-btn--danger' : 'remote-my-dsh-btn--primary'),
            onClick: toggleEnabled,
            disabled: busy,
          },
          enabled ? t('enable.off') : t('enable.on'),
        ),
      ),
    ),
    // --- access addresses + token ---------------------------------------------
    E(
      'section',
      { className: 'remote-my-dsh-section remote-my-dsh-section--access' },
      E('h3', { className: 'remote-my-dsh-section-title' }, t('access.title')),
      addresses.length === 0
        ? E('p', { className: 'remote-my-dsh-hint' }, t('misc.na'))
        : E(
            'ul',
            { className: 'remote-my-dsh-address-list' },
            addresses.map((a) => E('li', { key: a, className: 'remote-my-dsh-address' }, a)),
          ),
      E(
        'div',
        { className: 'remote-my-dsh-token-col' },
        E('div', { className: 'remote-my-dsh-field-label' }, t('token.title')),
        E(
          'div',
          { className: 'remote-my-dsh-token-box' },
          E('code', { className: 'remote-my-dsh-token-text' }, tokenText || t('misc.na')),
          E(
            'button',
            { type: 'button', className: 'remote-my-dsh-btn', onClick: copyToken, disabled: busy || !tokenText },
            copied ? t('token.copied') : t('token.copy'),
          ),
        ),
      ),
      E('div', { className: 'remote-my-dsh-field-desc' }, t('access.qr')),
      E(
        'div',
        { className: 'remote-my-dsh-actions' },
        E(
          'button',
          { type: 'button', className: 'remote-my-dsh-btn remote-my-dsh-btn--danger', onClick: rotateToken, disabled: busy || !enabled },
          t('token.rotate'),
        ),
        E(
          'button',
          { type: 'button', className: 'remote-my-dsh-btn remote-my-dsh-btn--danger', onClick: disableToken, disabled: busy },
          t('token.disable'),
        ),
      ),
    ),
    // --- config form ---------------------------------------------------------
    E(
      'section',
      { className: 'remote-my-dsh-section remote-my-dsh-section--config' },
      E('h3', { className: 'remote-my-dsh-section-title' }, t('config.title')),
      E(
        'form',
        { className: 'remote-my-dsh-form', onSubmit: saveConfig },
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-port' }, t('config.port')),
          E('input', {
            id: 'remote-my-dsh-port',
            className: 'remote-my-dsh-input',
            type: 'number',
            min: 1,
            max: 65535,
            value: form.port,
            onChange: setField('port'),
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-crypto' }, t('config.crypto')),
          E(CustomSelect, {
            id: 'remote-my-dsh-crypto',
            label: t('config.crypto'),
            openLabel: t('select.open'),
            closeLabel: t('select.close'),
            value: form.crypto,
            onChange: setField('crypto'),
            options: [
              { value: 'auto', label: t('config.crypto.auto') },
              { value: 'on', label: t('config.crypto.on') },
              { value: 'off', label: t('config.crypto.off') },
            ],
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-tls' }, t('config.tls')),
          E(CustomSelect, {
            id: 'remote-my-dsh-tls',
            label: t('config.tls'),
            openLabel: t('select.open'),
            closeLabel: t('select.close'),
            value: form.tlsMode,
            onChange: setField('tlsMode'),
            options: [
              { value: 'off', label: t('config.tls.off') },
              { value: 'auto', label: t('config.tls.auto') },
              { value: 'path', label: t('config.tls.path') },
            ],
          }),
        ),
        form.tlsMode === 'path'
          ? E(
              'div',
              { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--tls' },
              E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-tls-path' }, t('config.tls.pathHint')),
              E(
                'div',
                { className: 'remote-my-dsh-form-control' },
                E('input', {
                  id: 'remote-my-dsh-tls-path',
                  className: 'remote-my-dsh-input',
                  type: 'text',
                  value: form.tlsPath,
                  onChange: setField('tlsPath'),
                  placeholder: '/path/to/cert.pem',
                }),
                E('div', { className: 'remote-my-dsh-field-desc' }, t('config.tls.pathHintDesc')),
                E(
                  'div',
                  { className: 'remote-my-dsh-tls-import' },
                  E('div', { className: 'remote-my-dsh-field-label' }, t('config.tls.importTitle')),
                  E('div', { className: 'remote-my-dsh-field-desc' }, t('config.tls.importHint')),
                  E(
                    'label',
                    { className: 'remote-my-dsh-file-picker' },
                    E('input', { ref: tlsBundleRef, className: 'remote-my-dsh-file-input', type: 'file', accept: '.pem,.crt,.key,application/x-pem-file,text/plain', 'aria-label': t('config.tls.bundle'), onChange: pickTlsFile('bundle') }),
                    E('span', { className: pickedTls.bundle ? 'remote-my-dsh-file-picker-name' : 'remote-my-dsh-file-picker-hint' }, pickedTls.bundle || t('config.tls.bundle')),
                    E('span', { className: 'remote-my-dsh-file-picker-btn' }, t('config.tls.pickFile')),
                  ),
                  E('div', { className: 'remote-my-dsh-tls-import-separator' }, t('config.tls.orPair')),
                  E(
                    'div',
                    { className: 'remote-my-dsh-tls-file-pair' },
                    E(
                      'label',
                      { className: 'remote-my-dsh-file-picker' },
                      E('input', { ref: tlsCertRef, className: 'remote-my-dsh-file-input', type: 'file', accept: '.pem,.crt,application/x-pem-file,text/plain', 'aria-label': t('config.tls.certFile'), onChange: pickTlsFile('cert') }),
                      E('span', { className: pickedTls.cert ? 'remote-my-dsh-file-picker-name' : 'remote-my-dsh-file-picker-hint' }, pickedTls.cert || t('config.tls.certFile')),
                      E('span', { className: 'remote-my-dsh-file-picker-btn' }, t('config.tls.pickFile')),
                    ),
                    E(
                      'label',
                      { className: 'remote-my-dsh-file-picker' },
                      E('input', { ref: tlsKeyRef, className: 'remote-my-dsh-file-input', type: 'file', accept: '.pem,.key,application/x-pem-file,text/plain', 'aria-label': t('config.tls.keyFile'), onChange: pickTlsFile('key') }),
                      E('span', { className: pickedTls.key ? 'remote-my-dsh-file-picker-name' : 'remote-my-dsh-file-picker-hint' }, pickedTls.key || t('config.tls.keyFile')),
                      E('span', { className: 'remote-my-dsh-file-picker-btn' }, t('config.tls.pickFile')),
                    ),
                  ),
                  E('button', { type: 'button', className: 'remote-my-dsh-btn', onClick: importTlsCertificate, disabled: busy || tlsImportBusy }, tlsImportBusy ? t('config.tls.importing') : t('config.tls.import')),
                  tlsImportMeta
                    ? E('div', { className: 'remote-my-dsh-field-desc remote-my-dsh-tls-meta' }, t('config.tls.importMetadata'), Object.entries(tlsImportMeta).map(([keyName, value]) => ` ${keyName}: ${Array.isArray(value) ? value.join(', ') : String(value)}` ).join(' · '))
                    : null,
                ),
              ),
            )
          : null,
        E(
          'div',
          { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--tls-ca' },
          E('label', { className: 'remote-my-dsh-form-label' }, t('config.tls.ca')),
          E(
            'div',
            { className: 'remote-my-dsh-form-control' },
            E('button', { type: 'button', className: 'remote-my-dsh-btn', onClick: downloadTlsCa, disabled: busy || tlsImportBusy || form.tlsMode !== 'auto' }, t('config.tls.downloadCa')),
            E('div', { className: 'remote-my-dsh-field-desc' }, t('config.tls.caHint')),
          ),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--session' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-session' }, t('config.session')),
          E(
            'div',
            { className: 'remote-my-dsh-form-control' },
            E('input', {
              id: 'remote-my-dsh-session',
              className: 'remote-my-dsh-input',
              type: 'text',
              inputMode: 'text',
              value: form.session,
              onChange: setField('session'),
              placeholder: '30m',
              'aria-describedby': 'remote-my-dsh-session-hint',
            }),
            E('div', { id: 'remote-my-dsh-session-hint', className: 'remote-my-dsh-field-desc' }, t('config.sessionHint')),
            /^0(?:s|m|h)?$/.test(String(form.session || '').trim())
              ? E('div', { className: 'remote-my-dsh-field-warning' }, t('config.sessionZeroHint'))
              : null,
          ),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--with-hint' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-refresh' }, t('config.refresh')),
          E(
            'div',
            { className: 'remote-my-dsh-form-control' },
            E(CustomSelect, {
              id: 'remote-my-dsh-refresh',
              label: t('config.refresh'),
              openLabel: t('select.open'),
              closeLabel: t('select.close'),
              value: form.refresh,
              onChange: setField('refresh'),
              options: REFRESH_OPTIONS.map((value) => ({ value, label: t(`config.refresh.${value}`) })),
            }),
            E('div', { className: 'remote-my-dsh-field-desc' }, t('config.refreshHint')),
          ),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--with-hint' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-token-lifetime' }, t('config.tokenLifetime')),
          E(
            'div',
            { className: 'remote-my-dsh-form-control' },
            E(CustomSelect, {
              id: 'remote-my-dsh-token-lifetime',
              label: t('config.tokenLifetime'),
              openLabel: t('select.open'),
              closeLabel: t('select.close'),
              value: form.tokenLifetime,
              onChange: setField('tokenLifetime'),
              options: TOKEN_LIFETIME_OPTIONS.map((value) => ({ value, label: t(`config.tokenLifetime.${value}`) })),
            }),
            E('div', { className: 'remote-my-dsh-field-desc' }, t('config.tokenLifetimeHint')),
          ),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-padding' }, t('config.padding')),
          E(CustomSelect, {
            id: 'remote-my-dsh-padding',
            label: t('config.padding'),
            openLabel: t('select.open'),
            closeLabel: t('select.close'),
            value: form.padding,
            onChange: setField('padding'),
            options: [
              { value: 'off', label: t('config.padding.off') },
              { value: '4k', label: t('config.padding.4k') },
              { value: '16k', label: t('config.padding.16k') },
            ],
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row remote-my-dsh-form-row--with-hint' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-mobileadapt' }, t('config.mobileAdapt')),
          E(
            'div',
            { className: 'remote-my-dsh-form-control' },
            E(CustomSelect, {
              id: 'remote-my-dsh-mobileadapt',
              label: t('config.mobileAdapt'),
              openLabel: t('select.open'),
              closeLabel: t('select.close'),
              value: form.mobileAdapt,
              onChange: setField('mobileAdapt'),
              options: [
                { value: 'off', label: t('config.mobileAdapt.off') },
                { value: 'auto', label: t('config.mobileAdapt.auto') },
                { value: 'on', label: t('config.mobileAdapt.on') },
              ],
            }),
            E('div', { className: 'remote-my-dsh-field-desc' }, t('config.mobileAdaptHint')),
          ),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-allowips' }, t('config.allowIps')),
          E('input', {
            id: 'remote-my-dsh-allowips',
            className: 'remote-my-dsh-input',
            type: 'text',
            value: form.allowIps,
            onChange: setField('allowIps'),
            placeholder: '192.168.1.0/24, 10.0.0.5',
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-knownproxy' }, t('config.knownProxy')),
          E('input', {
            id: 'remote-my-dsh-knownproxy',
            className: 'remote-my-dsh-input',
            type: 'text',
            value: form.knownProxy,
            onChange: setField('knownProxy'),
            placeholder: '127.0.0.1:8080',
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-form-row' },
          E('label', { className: 'remote-my-dsh-form-label', htmlFor: 'remote-my-dsh-iterations' }, t('config.iterations')),
          E('input', {
            id: 'remote-my-dsh-iterations',
            className: 'remote-my-dsh-input',
            type: 'number',
            min: PBKDF2_ITERATIONS_MIN,
            step: 10000,
            value: form.iterations,
            onChange: setField('iterations'),
          }),
        ),
        E(
          'div',
          { className: 'remote-my-dsh-actions' },
          E(
            'button',
            { type: 'submit', className: 'remote-my-dsh-btn remote-my-dsh-btn--primary', disabled: busy || !cfg },
            busy ? t('config.saving') : t('config.save'),
          ),
        ),
      ),
    ),
  );
}
