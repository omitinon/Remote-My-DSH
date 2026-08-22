// @ts-nocheck
// DSH remote-my-dsh — mobile adaptation layer (browser).
//
// Phase-1 (REMOTE_MOBILE_ADAPT_PLAN.md §3): remote-only staircase scaling —
// when installed (enabled=true) the layer detects portrait/narrow viewports,
// applies `zoom` on <html> plus the `remote-my-dsh-mobile` class, and restores
// both on landscape / wide (>= 800 CSS px) / disabled.
//
// Phase-2 (§3.1 graceful-injection principles / §4.1): three presentation
// tweaks on top of the same `html.remote-my-dsh-mobile` scope:
//   1. sidebar overlay — the sidebar floats above a full-width conversation,
//      closed through the official toggle (CSS + a minimal mask element);
//   2. settings-nav icon rail — labels collapse to the 16px SVG icons,
//      hover / active re-expands them (pure CSS, anchor-probed); the settings
//      dialog itself additionally zooms 0.8 (user feedback 2026-08-20);
//   3. stats-bar compaction — the five segments map to compact text that stays
//      compact; clicking / hovering shows the full text in a small floating
//      bubble above the bar (user feedback 2026-08-20: the bar itself must NOT
//      flip back to the original text);
//   4. per-message clock-line compaction — each message's IconActions row is a
//      single span whose text is `02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s`;
//      on a phone that row overflows / wraps, so the layer rewrites it to
//      `02:25 · 11s · TTFT2.3s · 34t/s` (same cache-and-restore contract as the
//      stats bar; pure-clock rows and unknown shapes are untouched).
// Every tweak probes its anchor first and skips with a one-time warning when
// missing (DSH upgrade → silent fallback to the official layout, fail-safe).
// SEL is the single point of update for DSH's CSS-module hashes.
//
// installMobileAdapt(enabled) is this file's stable contract (index.ts drives
// it from the remote-my-dsh config). The <style> tag reuses the data-plugin /
// data-plugin-css pattern of index.ts injectStyles. The document guard keeps
// vm tests / non-browser requires safe.

const PLUGIN_ID = 'remote-my-dsh';
const CSS_TAG_ID = 'remote-my-dsh/mobile-adapt.css';
const MOBILE_CLASS = 'remote-my-dsh-mobile';
const DEBOUNCE_MS = 150;

// Phase-2 anchor map (REMOTE_MOBILE_ADAPT_PLAN §3.1 principle 4): every DSH
// hash class used below lives here — single point of update on DSH upgrades.
const SEL = {
  sidebarFrame: '.pI_x6G_frame',
  sidebarCol: '.pI_x6G_sidebarCol',
  centerCol: '.pI_x6G_centerCol',
  detailsCol: '.pI_x6G_detailsCol',
  sidebarToggle: '.hHd-Xa_toggle',
  settingsNav: '.VOzbGW_nav',
  settingsNavCell: '.VOzbGW_navCell',
  settingsNavIcon: '.VOzbGW_navIcon',
  settingsNavLabel: '.VOzbGW_navLabel',
  settingsNavActive: '.VOzbGW_active',
  settingsPanel: '.VOzbGW_panel', // settings dialog root (user feedback 2026-08-20: zoom 0.8)
  statsBar: '.FJxK0a_root',
  // Tweak-4 anchors: the two IconActions clock spans. DSH's MessageIconActions
  // renders exactly one of them per message (clock === "start" → timeStart at
  // the top, else timeEnd at the bottom); both carry the same run/ttft/tps
  // segments, so the same compaction applies to either.
  clockStart: '.p-xYUq_timeStart',
  clockEnd: '.p-xYUq_timeEnd',
};

const SIDEBAR_MASK_CLASS = 'remote-my-dsh-sidebar-mask';
const STATS_TIP_CLASS = 'remote-my-dsh-stats-tip';

// Base styles for the remote-mobile scope (phase-1).
const MOBILE_CSS = `
/* Remote mobile layout scope (REMOTE_MOBILE_ADAPT_PLAN §3 / §4.1). */
html.remote-my-dsh-mobile {
  -webkit-text-size-adjust: 100%;
  text-size-adjust: 100%;
}
`;

// Phase-2 tweak 1 — sidebar overlay. Only the expanded state (no
// data-sidebar-collapsed attribute) is overlaid; the rail state and desktop
// widths stay untouched. The mask is appended INSIDE the frame: absolute
// positioning takes it out of the grid flow while the frame's own
// `position: relative` (added below) makes it the covering box for the
// conversation area, under the sidebar (z-25 < z-30).
//
// Two DSH details make this more than a one-line overlay, both verified in the
// rc.7 bundle (dsh-client-ui-layout/lib/client.js, 2026-08-20):
// 1. The three frame children (sidebar / centerCol / detailsCol) carry NO
//    explicit grid-column — DSH auto-places them by DOM order. Making the
//    sidebar absolute takes it out of flow, which would auto-shift the
//    conversation into column 1 (0px) and hide it entirely; hence the explicit
//    grid-column pins below keep the conversation in the full-width track.
// 2. The frame animates the sidebar pull via `transition: grid-template-columns`
//    (DSH itself kills it under [data-dragging] / prefers-reduced-motion). That
//    animation would make the conversation fly in/out on toggle, so mobile
//    scope disables it — open/close snap with the conversation frozen.
//
// The expanded-state first track is DSH `computeColumns`'s rail constant
// (`sidebar === 0 ? 56` — the collapsed rail is 56px): taking the same value
// for the expanded overlay's first track keeps the middle track geometry
// pixel-identical between both states ([56, viewport]) so toggling the drawer
// never reflows or shifts the conversation. Single point of update — bump here
// if a DSH upgrade changes the rail constant (same SEL-hash-constant style).
const SIDEBAR_CSS = `
html.remote-my-dsh-mobile ${SEL.sidebarFrame} {
  position: relative;
  transition: none !important;
}
html.remote-my-dsh-mobile ${SEL.sidebarFrame}:not([data-sidebar-collapsed]) {
  grid-template-columns: 56px minmax(0, 1fr) 0px !important;
}
html.remote-my-dsh-mobile ${SEL.sidebarFrame}:not([data-sidebar-collapsed]) ${SEL.sidebarCol} {
  position: absolute; left: 0; top: 0; bottom: 0;
  width: min(280px, 84vw); z-index: 30;
  box-shadow: 0 0 24px rgba(0, 0, 0, 0.35);
}
html.remote-my-dsh-mobile ${SEL.sidebarFrame}:not([data-sidebar-collapsed]) ${SEL.centerCol} {
  grid-column: 2;
}
html.remote-my-dsh-mobile ${SEL.sidebarFrame}:not([data-sidebar-collapsed]) ${SEL.detailsCol} {
  grid-column: 3;
}
html.remote-my-dsh-mobile .${SIDEBAR_MASK_CLASS} {
  position: absolute; inset: 0; z-index: 25;
  background: rgba(0, 0, 0, 0.35);
}
`;

// Phase-2 tweak 2 — settings-nav icon rail (pure CSS + minimal label sync):
// the cells show ONLY their 16px SVG icon; the label <span> is removed from
// the flex layout entirely (display:none — unlike font-size:0, which left the
// flex:1 span occupying all free space and pushed the icon to the left edge,
// defeating justify-content:center). Hovering / selecting a cell shows the
// item's exact name in a small tooltip ABOVE the icon, never beside it (user
// feedback 2026-08-20: no text next to the icon). The label text is copied
// into each cell's data-label attribute by syncSettingsLabels() (JS, driven
// by the same body observer that lazily mounts the dialog), so the CSS
// tooltip has content to render. The rail stays a narrow icon column.
const SETTINGS_NAV_CSS = `
html.remote-my-dsh-mobile ${SEL.settingsNav} { width: 80px; }
html.remote-my-dsh-mobile ${SEL.settingsNavCell} {
  position: relative;
  display: flex; align-items: center; justify-content: center;
  width: 100%; gap: 0; padding: 0;
}
html.remote-my-dsh-mobile ${SEL.settingsNavCell} ${SEL.settingsNavIcon} {
  flex: none; margin: 0 auto; font-size: 16px;
}
html.remote-my-dsh-mobile ${SEL.settingsNavCell} ${SEL.settingsNavLabel} {
  display: none;
}
html.remote-my-dsh-mobile ${SEL.settingsNavCell}:hover,
html.remote-my-dsh-mobile ${SEL.settingsNavCell}${SEL.settingsNavActive} {
  border-radius: 8px;
  background: var(--dsw-alias-bg-layer-1, #fff);
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
}
html.remote-my-dsh-mobile ${SEL.settingsNavCell}:hover::after,
html.remote-my-dsh-mobile ${SEL.settingsNavCell}${SEL.settingsNavActive}::after {
  content: attr(data-label);
  position: absolute; bottom: calc(100% + 6px); left: 50%;
  transform: translateX(-50%);
  font-size: 14px; white-space: nowrap;
  padding: 6px 10px; border-radius: 8px;
  background: var(--dsw-alias-bg-layer-1, #fff);
  box-shadow: 0 2px 8px rgba(0, 0, 0, 0.2);
}
`;

// Phase-2 tweak 2b — settings dialog fills the whole view (user feedback
// 2026-08-20): instead of zooming the dialog into a smaller centered box
// (zoom shrinks the layout box too — html 0.8 × panel 0.8 ≈ 0.64 left a
// 56%-wide centered blob on a phone), enlarge the layout box so the VISUAL
// result exactly fills the screen while the content stays dense.
// --remote-my-dsh-zoom is the active page zoom tier (set on <html> in apply());
// the panel's own zoom compounds with it, so the layout width must be
// 100vw / (pageZoom × panelZoom) to visually fill the viewport. Both zoom
// and the variable come from the same tier, so this stays adaptive on
// resize / tier changes.
const SETTINGS_PANEL_CSS = `
html.remote-my-dsh-mobile ${SEL.settingsPanel} {
  width: calc(100vw / (var(--remote-my-dsh-zoom) * 0.8));
  max-width: none;
  height: calc(100vh / (var(--remote-my-dsh-zoom) * 0.8));
  max-height: none;
  zoom: 0.8;
}
`;

// Phase-2 tweak 3 — stats-bar full-text bubble. The bar itself stays compact
// (user feedback 2026-08-20); click / hover shows the original full text in a
// small floating bubble anchored above the bar. The bar needs `position:
// relative` for the absolute bubble.
const STATS_TIP_CSS = `
html.remote-my-dsh-mobile ${SEL.statsBar} { position: relative; }
html.remote-my-dsh-mobile .${STATS_TIP_CLASS} {
  position: absolute; bottom: calc(100% + 6px); left: 0; right: 0;
  z-index: 50;
  box-sizing: border-box;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--dsw-surface, #fff);
  box-shadow: 0 4px 16px rgba(0, 0, 0, 0.3);
  color: var(--dsw-text, inherit);
  font-size: 12px;
  line-height: 1.5;
  white-space: nowrap;
  overflow-x: auto;
}
`;

// Stair-step zoom tiers (REMOTE_MOBILE_ADAPT_PLAN §3, ladder B — user decided).
// v1 initial thresholds / values, tunable after real-device checks: a wider
// CSS viewport keeps the desktop layout readable, so narrower screens get a
// smaller zoom (wider logical viewport) to pack more content per screen.
const ZOOM_TIERS = [
  { min: 800, zoom: 1 }, // wide — no scaling
  { min: 520, zoom: 0.9 }, // XHDPI (~540 CSS px)
  { min: 310, zoom: 0.8 }, // XXHDPI (~360 CSS px; user's 20:9 phone; the visual-validation base tier)
  { min: 0, zoom: 0.7 }, // XXXHDPI (~270 CSS px)
];

function zoomForWidth(width) {
  for (const tier of ZOOM_TIERS) {
    if (width >= tier.min) return tier.zoom;
  }
  return ZOOM_TIERS[ZOOM_TIERS.length - 1].zoom;
}

let installed = false;
let debounceTimer = null;
let mql = null;
let onResize = null;
let onOrientationChange = null;
let onMqlChange = null;

function isPortrait() {
  // Primary signal: CSS orientation media query. Fallback for engines without
  // matchMedia: a phone-class CSS viewport width.
  if (typeof matchMedia === 'function') {
    try {
      return matchMedia('(orientation: portrait)').matches;
    } catch {
      // ignore — fall through to the width fallback
    }
  }
  return globalThis.innerWidth < 520;
}

function apply() {
  if (!installed) return;
  const zoom = isPortrait() ? zoomForWidth(globalThis.innerWidth) : null;
  const root = document.documentElement;
  if (zoom === null || zoom === 1) {
    root.classList.remove(MOBILE_CLASS);
    root.style.removeProperty('--remote-my-dsh-zoom');
    if (root.style.zoom) root.style.zoom = '';
  } else {
    root.classList.add(MOBILE_CLASS);
    root.style.setProperty('--remote-my-dsh-zoom', String(zoom));
    root.style.zoom = String(zoom);
  }
  // Phase-2: mount/unmount the tweaks to follow the mobile scope class.
  syncPhase2();
}

function scheduleApply() {
  if (debounceTimer !== null) clearTimeout(debounceTimer);
  debounceTimer = setTimeout(apply, DEBOUNCE_MS);
}

function injectMobileCss() {
  if (!document.head) return;
  try {
    let tag = document.head.querySelector(`style[data-plugin-css=${JSON.stringify(CSS_TAG_ID)}]`);
    if (!tag) {
      tag = document.createElement('style');
      tag.dataset.plugin = PLUGIN_ID;
      tag.dataset.pluginCss = CSS_TAG_ID;
      document.head.appendChild(tag);
    }
    cssTag = tag;
    syncCssBlocks();
  } catch {
    // best effort — styles are cosmetic, never a security boundary
  }
}

function resetState() {
  const root = document.documentElement;
  root.classList.remove(MOBILE_CLASS);
  root.style.removeProperty('--remote-my-dsh-zoom');
  if (root.style.zoom) root.style.zoom = '';
}

function uninstall() {
  if (!installed) return;
  installed = false;
  if (debounceTimer !== null) {
    clearTimeout(debounceTimer);
    debounceTimer = null;
  }
  if (onResize) {
    globalThis.removeEventListener('resize', onResize);
    onResize = null;
  }
  if (onOrientationChange) {
    globalThis.removeEventListener('orientationchange', onOrientationChange);
    onOrientationChange = null;
  }
  if (mql) {
    if (onMqlChange && typeof mql.removeEventListener === 'function') {
      mql.removeEventListener('change', onMqlChange);
    } else if (mql.onchange) {
      mql.onchange = null;
    }
    mql = null;
    onMqlChange = null;
  }
  teardownPhase2();
  resetState();
}

// ===== Phase-2 injection layer (REMOTE_MOBILE_ADAPT_PLAN §3.1 / §4.1) =====
let cssTag = null;
let bodyObserver = null;
let phase2Timer = null;
let sidebarFrame = null;
let frameObserver = null;
let sidebarMask = null;
let statsRoot = null;
let statsTip = null;
let statsPinned = false;
let statsHovered = false;
const phase2Warned = new Set();

function query(selector) {
  if (typeof document.querySelector !== 'function') return null;
  try {
    return document.querySelector(selector);
  } catch {
    return null;
  }
}

function probe(selector) {
  return !!query(selector);
}

// One-time warning per missing anchor (principle 5 — visible diagnostics,
// no repeated spam on every re-render).
function warnOnce(key, selector) {
  if (phase2Warned.has(key)) return;
  phase2Warned.add(key);
  console.warn(`[remote-my-dsh] mobile-adapt: ${key} 未生效（锚点缺失 ${selector}）`);
}

// Phase-2 CSS blocks are appended to the injected <style> only when their
// anchors probe OK (fail-safe: DSH hash change → block omitted → official
// layout untouched). Re-run on demand — a lazily rendered dialog (settings
// nav) or late sidebar gets its block appended when it appears.
function syncCssBlocks() {
  if (!cssTag) return;
  const sidebar =
    probe(SEL.sidebarFrame) && probe(SEL.sidebarCol) && probe(SEL.centerCol) && probe(SEL.detailsCol);
  const nav = probe(SEL.settingsNav);
  const panel = probe(SEL.settingsPanel);
  const stats = probe(SEL.statsBar);
  const css =
    MOBILE_CSS +
    (sidebar ? SIDEBAR_CSS : '') +
    // SETTINGS_NAV_CSS is always included (not gated on the nav anchor): every
    // selector is scoped by html.remote-my-dsh-mobile, so it never leaks into the
    // non-mobile view, and if DSH renames the hash classes the rules simply
    // match nothing (official layout, zero breakage). Gating it on the
    // lazily-rendered dialog delayed the rule until the first open, which made
    // the nav flash at its official layout (icon + label) before snapping to
    // the icon bar — same class of flash the panel rule below was fixed for.
    SETTINGS_NAV_CSS +
    // The settings-panel fill rule is always included (not gated on the panel
    // anchor): it only applies inside the mobile scope and depends on the
    // --remote-my-dsh-zoom variable already set on <html>. Gating it on the
    // lazily-rendered dialog delayed the rule until the first open, which made
    // the dialog flash at its official size before snapping to full-bleed.
    SETTINGS_PANEL_CSS +
    (stats ? STATS_TIP_CSS : '');
  if (css !== cssTag.textContent) cssTag.textContent = css;
  if (!nav) warnOnce('settingsNav', SEL.settingsNav);
  if (!panel) warnOnce('settingsPanel', SEL.settingsPanel);
}

// Tweak-3 stat segment mapping (user-approved; the `|` separators stay as-is
// and no spaces are introduced). Unknown shapes are returned untouched —
// fail-safe for DSH copy changes.
export function compactStatText(text) {
  const t = String(text).trim();
  let m;
  if ((m = /^(\d+(?:\.\d+)?) 轮 · (\d+(?:\.\d+)?) 步$/.exec(t))) return `${m[1]}/${m[2]}`;
  if ((m = /^LLM ([\d.]+m[\d.]+s) · 工具调用 .+$/.exec(t))) return m[1];
  if ((m = /^首 token 平均 .+ · ([\d.]+) tok\/s$/.exec(t))) return `${m[1]}t/s`;
  if ((m = /^缓存命中 ([\d.]+%)$/.exec(t))) return `命中${m[1]}`;
  if ((m = /^输入 ([\d.]+K?) tok · 输出 ([\d.]+K?) tok$/.exec(t))) return `${m[1]}/${m[2]}`;
  return text;
}

// Tweak-4 per-message clock-line mapping. DSH's MessageIconActions concatenates
// the clock, run duration, TTFT and throughput into one text node separated by
// ` · ` (the dots are separate runTimeDot spans, so the text itself holds the
// three segments with ` · ` between them). The compaction drops the Chinese
// units but keeps the original ` · ` separators (readability on the phone):
// `HH:MM · 用时 11秒 · 首 token 2.3秒 · 34 tok/s` → `02:25 · 11s · TTFT2.3s ·
// 34t/s`. The run duration may be `{n}分{ss}秒` when a turn exceeds a minute.
// Rows without a clock (started turns), partial shapes (e.g. still-streaming
// TTFT-less text) and unknown copies are returned untouched — fail-safe for DSH
// copy changes.
export function compactMessageClock(text) {
  const t = String(text).trim();
  let m;
  if (!(m = /^(\d{2}:\d{2}) · (?:用时 )?(?:(\d+)分)?(\d+)秒(?: · 首 token ([\d.]+)秒)?(?: · ([\d.]+) tok\/s)?$/.exec(t))) return text;
  const [clock, mins, secs, ttft, tps] = [m[1], m[2], m[3], m[4], m[5]];
  let out = clock;
  if (mins || secs) out += ` · ${mins ? `${mins}m` : ''}${secs}s`;
  if (ttft !== undefined) out += ` · TTFT${ttft}s`;
  if (tps !== undefined) out += ` · ${tps}t/s`;
  return out;
}

function isSeparator(text) {
  return String(text).trim() === '|';
}

// Avoid feeding our own text writes back into the body MutationObserver. DSH
// may deliver a mutation for every assignment, so unchanged values must stay
// untouched while genuine data/language changes still flow through normally.
function setTextContentIfChanged(el, value) {
  if (el.textContent !== value) el.textContent = value;
}

// Compact render of the stats bar. Original segment texts are cached in
// el.dataset.dshFull; separators and unknown shapes are never rewritten. The
// bar ALWAYS shows the compact text (user feedback 2026-08-20: it must not flip
// back to the full text) — the full text lives in the floating bubble (statsTip)
// instead.
//
// The cache must keep tracking DSH's live numbers: the body observer re-renders
// on every data update, and once a segment is compacted its textContent no
// longer matches the full original, so an existing element must NOT be treated
// as "already cached". We detect the current text via the known-good compacted
// form — if the current text equals the cached text's compaction, the cache is
// still valid (same numbers, re-render no-op); otherwise the text is a fresh
// update and becomes the new cache. This keeps the compaction live-following
// (real-device bug: the compact bar froze on first paint once data updated).
function renderStats() {
  const root = statsRoot || query(SEL.statsBar);
  if (!root || !root.children) return;
  for (const el of root.children) {
    if (el.className === STATS_TIP_CLASS) continue; // the bubble is our own child
    const cur = el.textContent;
    if (cur === undefined || cur === null || isSeparator(cur) || !el.dataset) continue;
    if (!el.dataset.dshFull) {
      el.dataset.dshFull = cur;
    } else {
      const cached = el.dataset.dshFull;
      const compacted = compactStatText(cached);
      // `cur` is a fresh update when it is neither the cached original nor its
      // compaction (i.e. new numbers, and not a re-render of the same value).
      if (cur !== cached && cur !== compacted) {
        el.dataset.dshFull = cur; // external re-render replaced the text
      }
    }
    setTextContentIfChanged(el, compactStatText(el.dataset.dshFull));
  }
}

// The full text of every segment, joined with the original separators — this
// is what the floating bubble shows. Unknown shapes fall back to their cached
// original (or their current text).
function statsFullText() {
  const root = statsRoot || query(SEL.statsBar);
  if (!root || !root.children) return '';
  let out = '';
  for (const el of root.children) {
    if (el.className === STATS_TIP_CLASS) continue; // the bubble is our own child
    if (out) out += ' ';
    if (isSeparator(el.textContent)) out += '|';
    else if (el.dataset && el.dataset.dshFull) out += el.dataset.dshFull;
    else out += el.textContent;
  }
  return out;
}

// Toggle / show / hide the full-text bubble. `statsPinned` records a click
// (touch) so hover-leave does not close what the user opened.
function showStatsTip() {
  const root = statsRoot || query(SEL.statsBar);
  if (!root || !root.appendChild) return;
  if (!statsTip || !statsTip.isConnected) {
    statsTip = document.createElement('div');
    statsTip.className = STATS_TIP_CLASS;
    root.appendChild(statsTip);
  }
  setTextContentIfChanged(statsTip, statsFullText());
  statsTip.style.display = '';
}

function hideStatsTip() {
  if (statsTip && statsTip.isConnected) statsTip.style.display = 'none';
}

function setStatsTip(visible) {
  if (visible) showStatsTip();
  else hideStatsTip();
}

function onStatsClick(event) {
  statsPinned = !statsPinned;
  setStatsTip(statsPinned);
  // The bar sits inside a details panel — do not let the click bubble into
  // the panel's own toggle (presentation-only contract).
  if (event && typeof event.stopPropagation === 'function') event.stopPropagation();
}

function onStatsEnter() {
  if (statsPinned) return;
  statsHovered = true;
  showStatsTip();
}

function onStatsLeave() {
  statsHovered = false;
  if (statsPinned) return;
  hideStatsTip();
}

// Re-check the live stats root every pass. DSH's StatsLine maps each stat
// segment with key={group} and re-renders on every data update — the root div
// (and its segment spans) are replaced wholesale once the numbers change
// (real-device bug: after the first paint the bar flipped back to the official
// layout because statsRoot pointed at a detached element and never re-bound).
// A cheap identity probe keeps the listeners and compaction on the CURRENT
// root instead of a stale reference.
function syncStatsRoot() {
  const root = query(SEL.statsBar);
  if (!root) {
    unbindStats();
    return;
  }
  if (root !== statsRoot) {
    unbindStats();
    statsRoot = root;
    root.addEventListener('click', onStatsClick);
    root.addEventListener('mouseenter', onStatsEnter);
    root.addEventListener('mouseleave', onStatsLeave);
  }
}

function bindStats() {
  syncStatsRoot();
  renderStats();
}

function unbindStats() {
  if (!statsRoot) return;
  statsRoot.removeEventListener('click', onStatsClick);
  statsRoot.removeEventListener('mouseenter', onStatsEnter);
  statsRoot.removeEventListener('mouseleave', onStatsLeave);
  statsRoot = null;
  removeStatsTip();
}

function removeStatsTip() {
  if (!statsTip) return;
  if (typeof statsTip.remove === 'function') statsTip.remove();
  else if (statsTip.parentNode) statsTip.parentNode.removeChild(statsTip);
  statsTip = null;
}

function restoreStats() {
  const root = statsRoot || query(SEL.statsBar);
  if (!root || !root.children) return;
  for (const el of root.children) {
    if (el.className === STATS_TIP_CLASS) continue; // the bubble is our own child
    if (el.dataset && el.dataset.dshFull !== undefined) {
      setTextContentIfChanged(el, el.dataset.dshFull);
      delete el.dataset.dshFull;
    }
  }
  removeStatsTip();
}

// Tweak-4 clock-line compaction. Every message's IconActions clock span is an
// independent element (one per message), so unlike the single stats root these
// are scanned as a live set on every phase-2 pass. The per-element cache and
// freshness check mirror the stats-segment logic exactly: a re-render with the
// same numbers is a no-op, fresh numbers become the new cache, and unknown
// shapes / pure-clock rows pass through untouched (their no-op cache is dropped
// so untouched rows never carry our bookkeeping).
function renderClockLines() {
  for (const sel of [SEL.clockStart, SEL.clockEnd]) {
    const els = queryAll(sel);
    if (!els) continue;
    for (const el of els) {
      if (!el.dataset) continue;
      const cur = el.textContent;
      if (cur === undefined || cur === null) continue;
      if (!el.dataset.dshFull) {
        el.dataset.dshFull = cur;
      } else {
        const cached = el.dataset.dshFull;
        const compacted = compactMessageClock(cached);
        if (cur !== cached && cur !== compacted) {
          el.dataset.dshFull = cur; // external re-render replaced the text
        }
      }
      const compacted = compactMessageClock(el.dataset.dshFull);
      if (compacted === el.dataset.dshFull) {
        delete el.dataset.dshFull; // no-op compaction — leave the row untouched
      } else {
        setTextContentIfChanged(el, compacted);
      }
    }
  }
}

function restoreClockLines() {
  for (const sel of [SEL.clockStart, SEL.clockEnd]) {
    const els = queryAll(sel);
    if (!els) continue;
    for (const el of els) {
      if (el.dataset && el.dataset.dshFull !== undefined) {
        setTextContentIfChanged(el, el.dataset.dshFull);
        delete el.dataset.dshFull;
      }
    }
  }
}

// Live-set probe for tweak-4 (multi-instance anchors). Falls back to a null
// result so callers can treat "engine without querySelectorAll" like "nothing
// rendered".
function queryAll(selector) {
  if (typeof document.querySelectorAll !== 'function') return null;
  try {
    return document.querySelectorAll(selector);
  } catch {
    return null;
  }
}

// Tweak-1 mask click routes through the official sidebar toggle (flips the
// layout store — DSH state untouched).
function onMaskClick() {
  const toggle = query(SEL.sidebarToggle);
  if (toggle && typeof toggle.click === 'function') toggle.click();
}

function ensureSidebarMask() {
  if (sidebarMask && sidebarMask.isConnected) return;
  const mask = document.createElement('div');
  mask.className = SIDEBAR_MASK_CLASS;
  mask.addEventListener('click', onMaskClick);
  sidebarFrame.appendChild(mask);
  sidebarMask = mask;
}

function removeSidebarMask() {
  if (!sidebarMask) return;
  if (typeof sidebarMask.remove === 'function') sidebarMask.remove();
  else if (sidebarMask.parentNode) sidebarMask.parentNode.removeChild(sidebarMask);
  sidebarMask = null;
}

function syncSidebarMask() {
  if (!sidebarFrame) return;
  const active = document.documentElement.classList.contains(MOBILE_CLASS);
  const expanded = active && !sidebarFrame.hasAttribute('data-sidebar-collapsed');
  if (expanded) ensureSidebarMask();
  else removeSidebarMask();
}

function mountSidebar() {
  const frame = query(SEL.sidebarFrame);
  if (!frame || frame === sidebarFrame) return;
  unmountSidebar();
  sidebarFrame = frame;
  frameObserver = new MutationObserver(syncSidebarMask);
  frameObserver.observe(sidebarFrame, {
    attributes: true,
    attributeFilter: ['data-sidebar-collapsed'],
  });
  syncSidebarMask();
}

function unmountSidebar() {
  if (frameObserver) {
    frameObserver.disconnect();
    frameObserver = null;
  }
  sidebarFrame = null;
  removeSidebarMask();
}

function schedulePhase2Sync() {
  if (phase2Timer !== null) clearTimeout(phase2Timer);
  phase2Timer = setTimeout(() => {
    phase2Timer = null;
    syncPhase2();
  }, DEBOUNCE_MS);
}

// Copy each settings-nav cell's label text into its data-label attribute so
// the CSS tooltip (::after content: attr(data-label)) can show the item's
// exact name ABOVE the icon. The label <span> holds the text; we only read it
// (the span itself is hidden from layout by display:none in SETTINGS_NAV_CSS,
// which also removes it from the flex centering math). Idempotent (skips
// cells already labeled), so re-renders / re-syncs are cheap.
function syncSettingsLabels() {
  const cells = document.querySelectorAll(SEL.settingsNavCell);
  for (const cell of cells) {
    if (!cell.dataset) continue;
    const span = cell.querySelector(SEL.settingsNavLabel);
    const label = (span && span.textContent ? span.textContent.trim() : '') || cell.textContent.trim();
    if (cell.dataset.label !== label) cell.dataset.label = label;
  }
}

// Lazy mounting: the body observer catches late-rendered anchors (stats bar,
// settings dialog, re-rendered sidebar) and re-applies after a debounce.
function setupPhase2() {
  syncCssBlocks();
  syncSettingsLabels();
  if (!bodyObserver && document.body && typeof MutationObserver === 'function') {
    bodyObserver = new MutationObserver(schedulePhase2Sync);
    bodyObserver.observe(document.body, {
      subtree: true,
      childList: true,
      characterData: true,
    });
  }
  if (!sidebarFrame) {
    const missingCols = [SEL.sidebarCol, SEL.centerCol, SEL.detailsCol].filter((s) => !probe(s));
    if (!probe(SEL.sidebarFrame)) warnOnce('sidebar', SEL.sidebarFrame);
    else if (missingCols.length) warnOnce('sidebarCols', missingCols.join(' '));
    else mountSidebar();
  }
  if (!statsRoot || query(SEL.statsBar) !== statsRoot) {
    if (!probe(SEL.statsBar)) warnOnce('statsBar', SEL.statsBar);
    else bindStats(); // rebind when DSH replaced the root (statsRoot is stale)
  }
  // Tweak-4: clock lines are probed as a live set (no cached root to rebind).
  if (!probe(SEL.clockStart) && !probe(SEL.clockEnd)) warnOnce('clockLines', `${SEL.clockStart} ${SEL.clockEnd}`);
  else renderClockLines();
}

function teardownPhase2() {
  if (phase2Timer !== null) {
    clearTimeout(phase2Timer);
    phase2Timer = null;
  }
  if (bodyObserver) {
    bodyObserver.disconnect();
    bodyObserver = null;
  }
  unmountSidebar();
  restoreStats();
  unbindStats();
  restoreClockLines();
  statsPinned = false;
  statsHovered = false;
}

function syncPhase2() {
  if (!installed) return;
  if (document.documentElement.classList.contains(MOBILE_CLASS)) {
    setupPhase2();
    syncSidebarMask();
    renderStats();
    renderClockLines();
  } else {
    teardownPhase2();
  }
}

export function installMobileAdapt(enabled) {
  if (typeof document === 'undefined') return;
  if (enabled) {
    if (installed) {
      apply();
      return;
    }
    installed = true;
    injectMobileCss();
    onResize = scheduleApply; // resize is debounced (rapid viewport drags)
    onOrientationChange = apply; // orientation flips apply immediately
    onMqlChange = apply;
    globalThis.addEventListener('resize', onResize);
    globalThis.addEventListener('orientationchange', onOrientationChange);
    if (typeof matchMedia === 'function') {
      try {
        mql = matchMedia('(orientation: portrait)');
        if (mql) {
          if (typeof mql.addEventListener === 'function') mql.addEventListener('change', onMqlChange);
          else mql.onchange = onMqlChange;
        }
      } catch {
        mql = null;
      }
    }
    apply();
  } else {
    uninstall();
  }
}
