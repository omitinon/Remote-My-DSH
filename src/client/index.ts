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
//   3. Settings panel: the "Remote Access" section (RemoteAccessPanel from
//      panel.ts, label thunk via detectBrowserLocale() from i18n.ts) registers
//      into the official settings.section slot (same mechanism as the theme
//      package's settings.general.item row). Defensive: when ctx.slots is
//      absent (host without a settings UI) we warn and skip — the data-plane
//      wrapper is still installed.
//
// A2 split (拆分方案.md §3): the bundled zh/en dictionaries + locale helpers
// now live in i18n.ts; the settings-panel component and its plain-fetch/JSX
// helpers live in panel.ts. Both are imported only from this entry (no cycles).
// The panel is self-contained: zh/en dictionaries are bundled (zh fallback,
// detectBrowserLocale() ?? 'zh') and the component ignores host-injected
// props. All /api/remote-gateway/* calls ride the (possibly AEAD-wrapped)
// fetch — the same security boundary as the CLI (PLAN.md §4.6).

// RandomUUID shim MUST be the first import: ES modules evaluate imports in
// source order, so on plain-HTTP (non-Secure-Context) origins the shim is
// installed before DSH bundles start minting message/RPC IDs at runtime. On
// loopback/localhost the native randomUUID exists and the shim is a no-op.
import './random-uuid-shim.js';
import tokensCss from '../web/tokens.css';
import panelCss from './panel.css';
import { installDataPlaneWrapper, hasGatewaySession } from './transport.js';
import { installMobileAdapt } from './mobile-adapt.js';
import { detectBrowserLocale } from './i18n.js';
import { RemoteAccessPanel } from './panel.js';

const PLUGIN_ID = '@dsh1/dsh-remote-gateway';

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
// Remote mobile adaptation (REMOTE_MOBILE_ADAPT_PLAN §3, phase-1 v1)
// ---------------------------------------------------------------------------
// The mobileAdapt value is only reachable via an async GET — the module
// evaluation cannot read it synchronously. Read it with the (possibly
// AEAD-wrapped) global fetch and hand the decision to installMobileAdapt:
//   'on'  → always enabled;
//   'auto' → enabled only while accessing remotely (a gateway session exists;
//            direct 127.0.0.1 has none and is never scaled);
//   'off' / read failure / no session → disabled.
// The GET is deliberately NOT routed through the settings panel's syncConfig
// (it is not registered in remote access mode, REMOTE_MOBILE_ADAPT_PLAN §2.3
// 修正 2) and does NOT depend on window.__DSH_REMOTE__ (dead code, §2.3
// 修正 3). Failures degrade silently — never affect DSH startup.
function initMobileAdapt() {
  if (typeof document === 'undefined') return;
  const decide = (mode) => {
    if (mode === 'on') return true;
    if (mode === 'auto') return hasGatewaySession();
    return false; // 'off', unknown, or read failure
  };
  fetch('/api/remote-gateway/config')
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => {
      const mode = data && data.config && data.config.mobileAdapt;
      installMobileAdapt(decide(mode));
    })
    .catch(() => {
      installMobileAdapt(false);
    });
}
initMobileAdapt();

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
