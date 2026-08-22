import { test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import vm from 'node:vm';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// vm harness (same pattern as tests/transport.test.js): esbuild-bundle
// mobile-adapt.ts, run it in a fresh node:vm realm with hand-mocked browser
// globals (no jsdom). The ladder B tiers under test (REMOTE_MOBILE_ADAPT_PLAN
// §3, user decision 2026-08-19): >=800 -> 1.0 (no scale), >=520 -> 0.9,
// >=310 -> 0.8, <310 -> 0.7.
//
// Phase-2 (REMOTE_MOBILE_ADAPT_PLAN §4.1): the harness additionally mocks the
// DOM bits the injection layer needs — document.body, document.querySelector
// (anchor registry), MutationObserver, and generic elements (classList-free
// mock with dataset / children / listeners / attributes). Anchors register
// through helpers.register*(); the style-tag textContent is asserted via
// getCssText() and warnings via getWarns().
const root = fileURLToPath(new URL('..', import.meta.url));

function makeEl(props = {}) {
  const listeners = {};
  const fire = (type) => { for (const fn of [...(listeners[type] || [])]) fn(); };
  let textWrites = 0;
  let textValue = props.textContent ?? '';
  const el = {
    dataset: {},
    get textContent() { return textValue; },
    set textContent(value) { textWrites++; textValue = value; },
    style: {},
    className: '',
    attrs: {},
    parentNode: null,
    isConnected: false,
    children: [],
    addEventListener(type, fn) { (listeners[type] ||= new Set()).add(fn); },
    removeEventListener(type, fn) { (listeners[type] ||= new Set()).delete(fn); },
    appendChild(child) { child.parentNode = el; child.isConnected = true; el.children.push(child); },
    removeChild(child) {
      el.children = el.children.filter((c) => c !== child);
      child.parentNode = null;
      child.isConnected = false;
    },
    remove() { if (el.parentNode) el.parentNode.removeChild(el); },
    querySelector(sel) {
      const want = sel.startsWith('.') ? sel.slice(1) : null;
      return (
        el.children.find((c) =>
          want ? c.className === want : (c.tagName || '').toLowerCase() === sel.toLowerCase(),
        ) ?? null
      );
    },
    hasAttribute(name) { return Object.prototype.hasOwnProperty.call(el.attrs, name); },
    setAttribute(name, value) { el.attrs[name] = value; },
    removeAttribute(name) { delete el.attrs[name]; },
    getAttribute(name) { return Object.prototype.hasOwnProperty.call(el.attrs, name) ? el.attrs[name] : null; },
    click() { fire('click'); },
    fire,
    ...props,
  };
  Object.defineProperty(el, 'textContent', {
    configurable: true,
    get() { return textValue; },
    set(value) { textWrites++; textValue = value; },
  });
  el.getTextWrites = () => textWrites;
  return el;
}

class MockMutationObserver {
  static instances = [];
  constructor(callback) {
    this.callback = callback;
    this.target = null;
    this.disconnected = false;
    MockMutationObserver.instances.push(this);
  }
  observe(target, options) { this.target = target; this.options = options; }
  disconnect() { this.disconnected = true; }
  // Real MutationObserver queues (microtask, merged) mutation callbacks. This
  // mirrors that: `take()` schedules the callback for the current microtask
  // queue, and a tick later fires each pending observer once. The 150ms
  // debounce in schedulePhase2Sync then runs exactly like it does in the
  // browser (one merged mutation burst -> one re-render), which is what the
  // live-following stats re-render test must exercise (real-device bug: the
  // compact bar froze once data updated).
  take() {
    queueMicrotask(() => {
      for (const o of MockMutationObserver.instances) {
        if (!o.disconnected && o.pending) {
          o.pending = false;
          o.callback([], o);
        }
      }
    });
  }
  // Synchronous delivery for tests that assert immediately after a fire (the
  // frame attribute observer — real browsers also run the callback body
  // synchronously once the queued microtask runs).
  takeSync() { this.callback([], this); }
  pending = false;
}

async function loadMobileAdapt({ withMatchMedia = true } = {}) {
  MockMutationObserver.instances.length = 0;
  const result = await build({
    entryPoints: [path.join(root, 'src', 'client', 'mobile-adapt.ts')],
    bundle: true,
    format: 'cjs',
    platform: 'browser',
    target: ['es2020'],
    write: false,
    logLevel: 'silent',
  });

  const classSet = new Set();
  const styleProps = new Map();
  const rootEl = {
    classList: {
      add(c) { classSet.add(c); },
      remove(c) { classSet.delete(c); },
      contains(c) { return classSet.has(c); },
    },
    style: {
      zoom: '',
      setProperty(name, value) { styleProps.set(name, value); },
      removeProperty(name) { styleProps.delete(name); },
    },
  };
  const headChildren = [];
  const head = {
    appendChild(el) { headChildren.push(el); },
    // Dedup probe: after the first injection a tag exists, so re-inject skips.
    querySelector() { return headChildren.length ? headChildren[0] : null; },
  };
  const body = makeEl();

  let innerWidth = 800;
  let portrait = true;
  const mqlChangeHandlers = new Set();
  const winHandlers = { resize: new Set(), orientationchange: new Set() };
  const matchMedia = (query) => ({
    media: query,
    get matches() { return portrait; },
    addEventListener(type, fn) { if (type === 'change') mqlChangeHandlers.add(fn); },
    removeEventListener(type, fn) { if (type === 'change') mqlChangeHandlers.delete(fn); },
    onchange: null,
  });

  // Phase-2 anchor registry (selector -> mock element; absent = not rendered).
  const elements = {};
  const navCells = [];
  const clockEls = [];
  const warns = [];
  const frameEl = makeEl();
  const sidebarColEl = makeEl();
  const centerColEl = makeEl();
  const detailsColEl = makeEl();
  const statsEl = makeEl();
  const navEl = makeEl();
  const toggleEl = makeEl();

  const context = {
    console: {
      error() {},
      warn(msg) { warns.push(String(msg)); },
      log() {},
    },
    Promise,
    setTimeout,
    clearTimeout,
    MutationObserver: MockMutationObserver,
    innerWidth,
    addEventListener(type, fn) { (winHandlers[type] ||= new Set()).add(fn); },
    removeEventListener(type, fn) { (winHandlers[type] ||= new Set()).delete(fn); },
  };
  if (withMatchMedia) context.matchMedia = matchMedia;
  context.globalThis = context;
  context.window = context;
  context.document = {
    documentElement: rootEl,
    head,
    body,
    createElement() { return makeEl(); },
    querySelector(sel) { return elements[sel] ?? null; },
    querySelectorAll(sel) {
      if (sel === '.VOzbGW_navCell') return navCells;
      if (sel === '.p-xYUq_timeStart' || sel === '.p-xYUq_timeEnd') return clockEls.filter((c) => c.clockSel === sel);
      return [];
    },
  };
  const module = { exports: {} };
  context.module = module;
  context.exports = module.exports;
  context.require = () => { throw new Error('unexpected external require'); };
  vm.runInNewContext(result.outputFiles[0].text, context, { filename: 'mobile-adapt.test.bundle.js' });

  const fire = (set) => { for (const fn of [...set]) fn(); };
  const fireObservers = (target, sync) => {
    // Mirror the real MutationObserver merge: a mutation burst is delivered as
    // one batched callback per observer (microtask queue), then the 150ms
    // debounce collapses repeated bursts into one phase-2 re-sync.
    for (const o of MockMutationObserver.instances) {
      if (o.target === target && !o.disconnected) {
        if (sync) o.takeSync();
        else {
          o.pending = true;
          o.take();
        }
      }
    }
  };
  return {
    context,
    adapt: module.exports,
    helpers: {
      setInnerWidth(w) { context.innerWidth = w; },
      setPortrait(p) { portrait = p; },
      getZoom() { return rootEl.style.zoom; },
      getZoomVar() { return styleProps.get('--remote-my-dsh-zoom') ?? null; },
      hasMobileClass() { return classSet.has('remote-my-dsh-mobile'); },
      getStyleTags() { return [...headChildren]; },
      getCssText() { return headChildren.length ? headChildren[0].textContent : ''; },
      getWarns() { return [...warns]; },
      fireResize() { fire(winHandlers.resize); },
      fireOrientationChange() { fire(winHandlers.orientationchange); },
      fireMqlChange() { fire(mqlChangeHandlers); },
      countResize() { return winHandlers.resize.size; },
      countOrientation() { return winHandlers.orientationchange.size; },
      countMql() { return mqlChangeHandlers.size; },
      // ---- phase-2 helpers ----
      registerFrame(includeCols = true) {
        elements['.pI_x6G_frame'] = frameEl;
        if (includeCols) {
          elements['.pI_x6G_sidebarCol'] = sidebarColEl;
          elements['.pI_x6G_centerCol'] = centerColEl;
          elements['.pI_x6G_detailsCol'] = detailsColEl;
        }
        return frameEl;
      },
      getFrame() { return frameEl; },
      setFrameCollapsed(collapsed) {
        if (collapsed) frameEl.setAttribute('data-sidebar-collapsed', 'true');
        else frameEl.removeAttribute('data-sidebar-collapsed');
      },
      getMask() {
        return frameEl.children.find((c) => c.className === 'remote-my-dsh-sidebar-mask') ?? null;
      },
      registerToggle() { elements['.hHd-Xa_toggle'] = toggleEl; return toggleEl; },
      registerStats() { elements['.FJxK0a_root'] = statsEl; return statsEl; },
      // DSH's StatsLine re-renders the root with fresh keyed segments on every
      // data update — the OLD root (and any bubble we appended) is replaced by
      // a NEW element. `replaceStats()` simulates that wholesale swap, which is
      // the real-device scenario behind "compact on first paint, then the bar
      // flips back to the official layout".
      replaceStats() {
        const next = makeEl();
        elements['.FJxK0a_root'] = next;
        return next;
      },
      getCurrentStats() { return elements['.FJxK0a_root']; },
      registerNav() { elements['.VOzbGW_nav'] = navEl; return navEl; },
      registerNavCell(label) {
        const cell = makeEl({ tagName: 'BUTTON', className: 'VOzbGW_navCell' });
        cell.appendChild(makeEl({ tagName: 'SVG', className: 'VOzbGW_navIcon' }));
        cell.appendChild(makeEl({ tagName: 'SPAN', className: 'VOzbGW_navLabel', textContent: label }));
        navCells.push(cell);
        return cell;
      },
      getNavCells() { return navCells; },
      // Tweak-4: register a per-message IconActions clock span. `side` selects
      // the anchor (`start` -> timeStart, `end` -> timeEnd, the default); the
      // element is tracked in the clockEls live set so querySelectorAll picks
      // it up on the next phase-2 pass.
      registerClock(text, side = 'end') {
        const el = makeEl({
          textContent: text,
          className: side === 'start' ? 'p-xYUq_timeStart' : 'p-xYUq_timeEnd',
          clockSel: side === 'start' ? '.p-xYUq_timeStart' : '.p-xYUq_timeEnd',
        });
        clockEls.push(el);
        return el;
      },
      getClockEls() { return clockEls; },
      registerPanel() {
        if (!elements['.VOzbGW_panel']) elements['.VOzbGW_panel'] = makeEl();
        return elements['.VOzbGW_panel'];
      },
      getStatsTip() {
        return statsEl.children.find((c) => c.className === 'remote-my-dsh-stats-tip') ?? null;
      },
      fireBodyObserver() { fireObservers(body, false); },
      fireFrameObserver() { fireObservers(frameEl, true); },
    },
  };
}

// Debounced resize apply uses a real 150ms timer; wait past it.
async function settle() {
  await new Promise((resolve) => setTimeout(resolve, 200));
}

async function resizeToWidth(adapt, helpers, width) {
  helpers.setInnerWidth(width);
  helpers.fireResize();
  await settle();
}

test('installMobileAdapt(false) is side-effect free', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  adapt.installMobileAdapt(false);
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
  assert.equal(helpers.getStyleTags().length, 0);
  assert.equal(helpers.countResize(), 0);
  assert.equal(helpers.countOrientation(), 0);
  assert.equal(helpers.countMql(), 0);
});

test('portrait narrow viewport injects style + class + tiered zoom', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);

  // <style data-plugin data-plugin-css> tag injected exactly once.
  const tags = helpers.getStyleTags();
  assert.equal(tags.length, 1);
  assert.equal(tags[0].dataset.plugin, 'remote-my-dsh');
  assert.equal(tags[0].dataset.pluginCss, 'remote-my-dsh/mobile-adapt.css');

  // Ladder-B tier assertions on debounced resize.
  await resizeToWidth(adapt, helpers, 360); // XXHDPI, user phone band
  assert.equal(helpers.hasMobileClass(), true);
  assert.equal(helpers.getZoom(), '0.8');
  assert.equal(helpers.getZoomVar(), '0.8', '--remote-my-dsh-zoom tracks the active tier');

  await resizeToWidth(adapt, helpers, 540); // XHDPI
  assert.equal(helpers.getZoom(), '0.9');
  assert.equal(helpers.getZoomVar(), '0.9');

  await resizeToWidth(adapt, helpers, 270); // XXXHDPI
  assert.equal(helpers.getZoom(), '0.7');
  assert.equal(helpers.getZoomVar(), '0.7');

  await resizeToWidth(adapt, helpers, 1280); // desktop width — no scaling
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
  assert.equal(helpers.getZoomVar(), null, 'variable removed when scaling exits');
});

test('ladder boundaries clamp to the expected tier', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  await resizeToWidth(adapt, helpers, 800); // >=800 -> no scale (exact boundary)
  assert.equal(helpers.getZoom(), '');
  await resizeToWidth(adapt, helpers, 520); // >=520 -> 0.9
  assert.equal(helpers.getZoom(), '0.9');
  await resizeToWidth(adapt, helpers, 310); // >=310 -> 0.8
  assert.equal(helpers.getZoom(), '0.8');
  await resizeToWidth(adapt, helpers, 309); // <310 -> 0.7
  assert.equal(helpers.getZoom(), '0.7');
});

test('leaving portrait / becoming wide restores class and zoom', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  await resizeToWidth(adapt, helpers, 360);
  assert.equal(helpers.getZoom(), '0.8');

  // Landscape: the media query flips and fires change -> immediate restore.
  helpers.setPortrait(false);
  helpers.fireMqlChange();
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');

  // Back to portrait + wide -> no scale either.
  helpers.setPortrait(true);
  await resizeToWidth(adapt, helpers, 900);
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
});

test('orientationchange applies immediately (no debounce)', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  helpers.setInnerWidth(360);
  helpers.fireOrientationChange();
  assert.equal(helpers.getZoom(), '0.8');
  helpers.setPortrait(false);
  helpers.fireOrientationChange();
  assert.equal(helpers.getZoom(), '');
});

test('listeners mount exactly once and are removed by uninstall', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  adapt.installMobileAdapt(true);
  assert.equal(helpers.countResize(), 1);
  assert.equal(helpers.countOrientation(), 1);
  assert.equal(helpers.countMql(), 1);
  // A second install(true) re-applies but must not duplicate listeners.
  adapt.installMobileAdapt(true);
  assert.equal(helpers.countResize(), 1);
  assert.equal(helpers.countOrientation(), 1);
  assert.equal(helpers.countMql(), 1);
  assert.equal(helpers.getStyleTags().length, 1);

  adapt.installMobileAdapt(false);
  assert.equal(helpers.countResize(), 0);
  assert.equal(helpers.countOrientation(), 0);
  assert.equal(helpers.countMql(), 0);
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
});

test('installMobileAdapt(false) after enabled cleans up a live zoom', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  await resizeToWidth(adapt, helpers, 360);
  assert.equal(helpers.getZoom(), '0.8');
  assert.equal(helpers.getZoomVar(), '0.8');
  adapt.installMobileAdapt(false);
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
  assert.equal(helpers.getZoomVar(), null, 'zoom variable cleaned up on uninstall');
  assert.equal(helpers.countResize(), 0);
});

test('reinstall after uninstall re-wires listeners and re-applies', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  adapt.installMobileAdapt(true);
  adapt.installMobileAdapt(false);
  assert.equal(helpers.countResize(), 0);
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  await resizeToWidth(adapt, helpers, 360);
  assert.equal(helpers.countResize(), 1);
  assert.equal(helpers.getZoom(), '0.8');
});

test('portrait fallback uses innerWidth < 520 when matchMedia is absent', async () => {
  const { adapt, helpers } = await loadMobileAdapt({ withMatchMedia: false });
  adapt.installMobileAdapt(true);
  await resizeToWidth(adapt, helpers, 360); // narrow -> portrait fallback
  assert.equal(helpers.hasMobileClass(), true);
  assert.equal(helpers.getZoom(), '0.8');
  await resizeToWidth(adapt, helpers, 600); // wide -> not portrait -> no scale
  assert.equal(helpers.hasMobileClass(), false);
  assert.equal(helpers.getZoom(), '');
});

// ===== Phase-2 tests (REMOTE_MOBILE_ADAPT_PLAN §4.1) =====

test('compactStatText maps the five stat shapes and leaves others alone', async () => {
  const { adapt } = await loadMobileAdapt();
  assert.equal(adapt.compactStatText('10 轮 · 19 步'), '10/19');
  assert.equal(adapt.compactStatText('LLM 9m28s · 工具调用 7.3s'), '9m28s');
  assert.equal(adapt.compactStatText('首 token 平均 2.3s · 94 tok/s'), '94t/s');
  assert.equal(adapt.compactStatText('缓存命中 94%'), '命中94%');
  assert.equal(adapt.compactStatText('输入 624K tok · 输出 49.5K tok'), '624K/49.5K');
  // The `|` separator and unknown shapes pass through untouched.
  assert.equal(adapt.compactStatText('|'), '|');
  assert.equal(adapt.compactStatText('未知文案 something'), '未知文案 something');
});

// ===== Tweak-4 (REMOTE_MOBILE_ADAPT_PLAN §4.1): per-message clock line =====

test('compactMessageClock maps the clock + run + ttft + tps line', async () => {
  const { adapt } = await loadMobileAdapt();
  // Full row (the user-visible shape).
  assert.equal(
    adapt.compactMessageClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s'),
    '02:25 · 11s · TTFT2.3s · 34t/s',
  );
  // Run duration crossing a minute (duration.minutes template).
  assert.equal(
    adapt.compactMessageClock('01:02 · 用时 1分05秒 · 首 token 1.2秒 · 41 tok/s'),
    '01:02 · 1m05s · TTFT1.2s · 41t/s',
  );
  // Seconds run duration with zero minutes.
  assert.equal(
    adapt.compactMessageClock('09:30 · 用时 0分08秒 · 首 token 0.9秒 · 12.5 tok/s'),
    '09:30 · 0m08s · TTFT0.9s · 12.5t/s',
  );
  // Throughput under ten keeps its decimal (formatTokensPerSecond contract).
  assert.equal(
    adapt.compactMessageClock('10:00 · 用时 30秒 · 首 token 3秒 · 8.4 tok/s'),
    '10:00 · 30s · TTFT3s · 8.4t/s',
  );
  // Partial shapes: a running turn (run duration but no ttft/tps yet) compacts
  // to the clock + duration — it is a genuine mid-generation state and the
  // shorter form is still complete. A bare clock (turn not started yet) and
  // unknown copy pass through untouched — never half-compressed.
  assert.equal(adapt.compactMessageClock('02:25'), '02:25');
  assert.equal(adapt.compactMessageClock('02:25 · 用时 11秒'), '02:25 · 11s');
  assert.equal(adapt.compactMessageClock('02:25 · 首 token 2.3秒'), '02:25 · 首 token 2.3秒');
  assert.equal(adapt.compactMessageClock('02:25 · 34 tok/s'), '02:25 · 34 tok/s');
  // Unknown copy (DSH wording change) is left alone.
  assert.equal(adapt.compactMessageClock('02:25 · 未知统计 something'), '02:25 · 未知统计 something');
});

test('clock lines compact in the mobile scope and restore on uninstall', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  const end = helpers.registerClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'end');
  const start = helpers.registerClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'start');
  adapt.installMobileAdapt(true);

  assert.equal(end.textContent, '02:25 · 11s · TTFT2.3s · 34t/s', 'timeEnd row compacts');
  assert.equal(start.textContent, '02:25 · 11s · TTFT2.3s · 34t/s', 'timeStart row compacts too');
  assert.equal(end.dataset.dshFull, '02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'original cached');
  assert.equal(start.dataset.dshFull, '02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'original cached');

  // Uninstall restores the originals and clears the cache.
  adapt.installMobileAdapt(false);
  assert.equal(end.textContent, '02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'restored on uninstall');
  assert.equal(start.textContent, '02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s', 'restored on uninstall');
  assert.equal(end.dataset.dshFull, undefined, 'cache cleared');
  assert.equal(start.dataset.dshFull, undefined, 'cache cleared');
});

test('clock-line compaction live-follows an external re-render', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  const clock = helpers.registerClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s');
  adapt.installMobileAdapt(true);
  assert.equal(clock.textContent, '02:25 · 11s · TTFT2.3s · 34t/s');

  // DSH re-renders the same span with fresh numbers.
  clock.textContent = '02:40 · 用时 15秒 · 首 token 2.0秒 · 31 tok/s';
  helpers.fireBodyObserver();
  await settle();
  assert.equal(clock.textContent, '02:40 · 15s · TTFT2.0s · 31t/s', 'fresh numbers re-compact');
  assert.equal(clock.dataset.dshFull, '02:40 · 用时 15秒 · 首 token 2.0秒 · 31 tok/s');
});

test('clock-line rows without stats are never touched in the mobile scope', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  // A bare clock (started / still-streaming turn) and an unknown copy must
  // stay exactly as DSH rendered them.
  const bare = helpers.registerClock('02:25');
  const unknown = helpers.registerClock('02:25 · 未知统计 something');
  adapt.installMobileAdapt(true);
  assert.equal(bare.textContent, '02:25', 'bare clock untouched');
  assert.equal(unknown.textContent, '02:25 · 未知统计 something', 'unknown copy untouched');
  assert.equal(bare.dataset.dshFull, undefined, 'no cache written for untouched rows');
  assert.equal(unknown.dataset.dshFull, undefined, 'no cache written for untouched rows');
});

test('sidebar mask follows the frame expanded/collapsed attribute', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  helpers.registerFrame();
  adapt.installMobileAdapt(true);
  // Expanded frame (no data-sidebar-collapsed) -> mask is created.
  assert.ok(helpers.getMask(), 'expanded frame shows the mask');
  assert.equal(helpers.getFrame().children.filter((c) => c.className === 'remote-my-dsh-sidebar-mask').length, 1);

  // Collapse: the attribute appears -> observer removes the mask.
  helpers.setFrameCollapsed(true);
  helpers.fireFrameObserver();
  assert.equal(helpers.getMask(), null, 'collapsed frame removes the mask');

  // Re-expand: attribute disappears -> mask recreated.
  helpers.setFrameCollapsed(false);
  helpers.fireFrameObserver();
  assert.ok(helpers.getMask(), 're-expanding recreates the mask');
});

test('sidebar mask is idempotent across re-installs and removed on uninstall', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  helpers.registerFrame();
  adapt.installMobileAdapt(true);
  adapt.installMobileAdapt(true); // re-install must not duplicate the mask
  assert.ok(helpers.getMask());
  assert.equal(helpers.getFrame().children.filter((c) => c.className === 'remote-my-dsh-sidebar-mask').length, 1);

  adapt.installMobileAdapt(false);
  assert.equal(helpers.getMask(), null, 'uninstall removes the mask');
  // The frame attribute observer is disconnected (no mask sync after toggle).
  helpers.setFrameCollapsed(true);
  assert.equal(helpers.getMask(), null);
});

test('mask click routes to the official sidebar toggle', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  helpers.registerFrame();
  const toggle = helpers.registerToggle();
  let toggled = 0;
  toggle.addEventListener('click', () => { toggled++; });
  adapt.installMobileAdapt(true);
  helpers.getMask().fire('click');
  assert.equal(toggled, 1);
});

test('phase-2 CSS blocks are probed: missing anchors skip, appearing anchors inject', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  // The mobile scope must be active for the injection layer to mount
  // (narrow portrait viewport -> zoom + class -> setupPhase2 + observer).
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  // No anchors rendered yet -> base block + the always-on settings-panel and
  // settings-nav rules (neither depends on the lazily-rendered dialog anchor;
  // both are scoped by html.remote-my-dsh-mobile so they cannot leak, and keeping
  // them resident kills the open-dialog flash — SETTINGS_PANEL_CSS precedent).
  assert.ok(helpers.getCssText().includes('text-size-adjust'), 'base CSS always present');
  assert.ok(helpers.getCssText().includes('.VOzbGW_panel'), 'settings-panel fill CSS always present (no anchor needed)');
  assert.ok(helpers.getCssText().includes('.VOzbGW_nav'), 'settings-nav icon-bar CSS always present (no anchor needed)');
  assert.ok(!helpers.getCssText().includes('.pI_x6G_frame'), 'sidebar CSS skipped while anchor missing');

  // The sidebar anchor appears -> its block is appended without reinstall.
  helpers.registerFrame();
  helpers.fireBodyObserver();
  await settle();
  assert.ok(helpers.getCssText().includes('.pI_x6G_frame:not([data-sidebar-collapsed])'), 'sidebar CSS injected after probe OK');
  assert.ok(helpers.getCssText().includes('.VOzbGW_nav'), 'nav CSS remains resident (not re-probed)');

  // The settings dialog is opened later -> panel + nav rules are already in
  // the style tag (no injection gap to flash the official layout).
  helpers.registerNav();
  helpers.registerPanel();
  helpers.fireBodyObserver();
  await settle();
  assert.ok(helpers.getCssText().includes('.VOzbGW_nav'), 'settings-nav CSS present when the dialog opens (no flash gap)');
  assert.ok(
    helpers.getCssText().includes('.VOzbGW_panel') &&
      helpers.getCssText().includes('var(--remote-my-dsh-zoom)'),
    'settings-panel fill-view CSS present when the dialog opens (adaptive to the zoom tier)',
  );
});

// The sidebar overlay must guarantee the user-facing contract (REMOTE_MOBILE_
// ADAPT_PLAN §3 微调 1, 2026-08-20 revisit): the conversation stays exactly in
// place (full width, no reflow) while the sidebar floats over it as a drawer
// and the content beneath is dimmed. Assert the injected CSS text itself — the
// mask lifecycle alone (other tests) would stay green even if the grid override
// or the overlay rules were silently dropped.
test('sidebar overlay CSS locks the content-unmoved + dim contract', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  helpers.registerFrame();
  adapt.installMobileAdapt(true);
  const css = helpers.getCssText();

  // 1. Conversation keeps full width — the !important grid override beats the
  //    React inline grid when the sidebar expands. The first track matches the
  //    collapsed rail (DSH computeColumns `sidebar === 0 ? 56`), so the middle
  //    track geometry is identical in both states ([56, viewport]) and toggling
  //    the drawer never reflows / shifts the conversation.
  assert.ok(
    css.includes('grid-template-columns: 56px minmax(0, 1fr) 0px !important'),
    'expanded sidebar must not shrink the conversation column',
  );
  // 2. The sidebar becomes an absolute overlay floating on the left.
  assert.ok(
    css.includes('.pI_x6G_sidebarCol') &&
      css.includes('position: absolute; left: 0; top: 0; bottom: 0'),
    'sidebar renders as an absolute overlay above the conversation',
  );
  // 3. The overlay sits above the dim mask (30 > 25), and the mask dims the
  //    conversation beneath it.
  assert.ok(css.includes('z-index: 30'), 'sidebar floats above the mask');
  assert.ok(css.includes('z-index: 25'), 'mask sits under the sidebar');
  assert.ok(
    css.includes('background: rgba(0, 0, 0, 0.35)'),
    'mask dims (semi-transparent) the conversation underneath',
  );
  // 4. DSH auto-places its three frame children by DOM order; making the
  //    sidebar absolute would shift the conversation back into the 0px column
  //    and hide it (real-device bug 2026-08-20). The explicit pins keep the
  //    conversation in the full-width track.
  assert.ok(
    css.includes('.pI_x6G_centerCol') && css.includes('grid-column: 2'),
    'conversation pinned to the full-width column',
  );
  assert.ok(
    css.includes('.pI_x6G_detailsCol') && css.includes('grid-column: 3'),
    'details column stays out of the way',
  );
  // 5. The official `transition: grid-template-columns` slide is disabled in
  //    the mobile scope so opening/closing never animates the conversation
  //    (real-device bug: content flew in/out from the screen edge).
  assert.ok(
    css.includes('transition: none !important'),
    'frame slide animation disabled in the mobile scope',
  );
});

test('sidebar overlay CSS is skipped when a column anchor is missing (fail-safe)', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  helpers.registerFrame(false); // frame present, but the column anchors are not rendered
  adapt.installMobileAdapt(true);
  const css = helpers.getCssText();
  assert.ok(!css.includes('.pI_x6G_sidebarCol'), 'overlay rules skipped while a column anchor is absent');
  assert.ok(!css.includes('grid-column: 2'), 'column pins not injected either');
  assert.ok(helpers.getMask() === null, 'no unstyled mask div leaks into the grid');
  assert.ok(helpers.getWarns().some((w) => w.includes('sidebarCols')), 'missing column anchors warn once');
});

test('settings-nav labels refresh when the translated span text changes', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);
  helpers.registerNav();
  const cell = helpers.registerNavCell('通用设置');
  helpers.fireBodyObserver();
  await settle();
  assert.equal(cell.dataset.label, '通用设置');

  // Simulate DSH/i18n replacing the label after the initial sync.
  const span = cell.querySelector('.VOzbGW_navLabel');
  span.textContent = 'General settings';
  helpers.fireBodyObserver();
  await settle();
  assert.equal(cell.dataset.label, 'General settings', 'tooltip label follows the current language');
});

test('unchanged compact text is not written back on observer re-sync', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  const stats = helpers.registerStats();
  const seg = makeEl({ textContent: '10 轮 · 19 步' });
  stats.appendChild(seg);
  const clock = helpers.registerClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s');
  adapt.installMobileAdapt(true);
  const statsWrites = seg.getTextWrites();
  const clockWrites = clock.getTextWrites();

  helpers.fireBodyObserver();
  await settle();
  assert.equal(seg.getTextWrites(), statsWrites, 'stats compaction skips identical text');
  assert.equal(clock.getTextWrites(), clockWrites, 'clock compaction skips identical text');
});

test('settings-nav cell labels are copied to data-label for the above-icon tooltip', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true);

  // The dialog renders later; cells get their labels synced by the observer.
  helpers.registerNav();
  const c1 = helpers.registerNavCell('通用设置');
  const c2 = helpers.registerNavCell('远程访问');
  helpers.fireBodyObserver();
  await settle();
  assert.equal(c1.dataset.label, '通用设置', 'label copied from the <span>');
  assert.equal(c2.dataset.label, '远程访问', 'label copied from the <span>');

  // Re-sync must be idempotent (no clobbering, no duplicate work).
  helpers.fireBodyObserver();
  await settle();
  assert.equal(c1.dataset.label, '通用设置', 'idempotent re-sync keeps the label');

  // The tooltip CSS uses attr(data-label) above the icon (never beside it).
  assert.ok(helpers.getCssText().includes('attr(data-label)'), 'tooltip renders the synced label');
  assert.ok(helpers.getCssText().includes('bottom: calc(100% + 6px)'), 'tooltip floats above the icon');
});

test('stats bar stays compact; click/hover shows a bubble with the full text', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  const stats = helpers.registerStats();
  const full = ['10 轮 · 19 步', '|', 'LLM 9m28s · 工具调用 7.3s', '首 token 平均 2.3s · 94 tok/s', '缓存命中 94%', '输入 624K tok · 输出 49.5K tok'];
  const compact = ['10/19', '|', '9m28s', '94t/s', '命中94%', '624K/49.5K'];
  const segs = full.map((t) => makeEl({ textContent: t }));
  segs.forEach((s) => stats.appendChild(s));

  adapt.installMobileAdapt(true);
  assert.deepEqual(segs.map((s) => s.textContent), compact);
  assert.equal(segs[0].dataset.dshFull, '10 轮 · 19 步', 'original text cached');
  assert.equal(segs[1].dataset.dshFull, undefined, 'separator is never touched');
  assert.equal(helpers.getStatsTip(), null, 'no bubble before interaction');

  // Click pins the bubble: the BAR stays compact, the bubble shows the full text.
  stats.fire('click');
  assert.deepEqual(segs.map((s) => s.textContent), compact, 'bar text must NOT flip back to full');
  const tip = helpers.getStatsTip();
  assert.ok(tip, 'click creates the bubble');
  assert.equal(tip.textContent, full.join(' '), 'bubble carries the full text');
  assert.notEqual(tip.style.display, 'none', 'bubble visible');

  // Hover while pinned keeps the bubble open.
  stats.fire('mouseenter');
  assert.equal(helpers.getStatsTip().style.display !== 'none', true, 'hover keeps the pinned bubble open');

  // Click again unpins -> bubble hides, bar stays compact.
  stats.fire('click');
  assert.deepEqual(segs.map((s) => s.textContent), compact, 'bar still compact');
  assert.equal(helpers.getStatsTip().style.display, 'none', 'bubble hidden after second click');

  // Desktop hover (unpinned): bubble appears on enter, hides on leave.
  stats.fire('mouseenter');
  assert.equal(helpers.getStatsTip().style.display !== 'none', true, 'hover shows the bubble');
  stats.fire('mouseleave');
  assert.equal(helpers.getStatsTip().style.display, 'none', 'leave hides the bubble');

  // Uninstall restores the originals, clears the cache and removes the bubble.
  adapt.installMobileAdapt(false);
  assert.deepEqual(segs.map((s) => s.textContent), full);
  assert.equal(segs[0].dataset.dshFull, undefined);
  assert.equal(helpers.getStatsTip(), null, 'uninstall removes the bubble');
});

test('stats bubble text follows an external re-render of the bar', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  const stats = helpers.registerStats();
  const seg = makeEl({ textContent: '10 轮 · 19 步' });
  stats.appendChild(seg);
  adapt.installMobileAdapt(true);
  assert.equal(seg.textContent, '10/19');

  // DSH re-renders the same element with fresh numbers.
  seg.textContent = '12 轮 · 25 步';
  helpers.fireBodyObserver();
  await settle();
  assert.equal(seg.textContent, '12/25');
  assert.equal(seg.dataset.dshFull, '12 轮 · 25 步');

  // The bubble reflects the fresh full text.
  stats.fire('click');
  const tip = helpers.getStatsTip();
  assert.ok(tip, 'click creates the bubble');
  assert.equal(tip.textContent, '12 轮 · 25 步', 'bubble uses the re-rendered text');
  stats.fire('click'); // unpin, keep state clean
  assert.equal(helpers.getStatsTip().style.display, 'none');
});

test('missing anchors warn once per feature without breaking the others', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);
  adapt.installMobileAdapt(true); // no anchors rendered at all
  assert.equal(helpers.getMask(), null, 'no mask without a frame');
  const warns = helpers.getWarns();
  assert.equal(warns.filter((w) => w.includes('sidebar')).length, 1);
  assert.equal(warns.filter((w) => w.includes('statsBar')).length, 1);
  assert.equal(warns.filter((w) => w.includes('settingsNav')).length, 1);
  assert.equal(warns.filter((w) => w.includes('settingsPanel')).length, 1);
  assert.equal(warns.filter((w) => w.includes('clockLines')).length, 1);

  // Another apply cycle must not repeat the warnings.
  helpers.fireResize();
  await settle();
  assert.equal(helpers.getWarns().filter((w) => w.includes('sidebar')).length, 1);

  // Anchors appearing later are picked up and work.
  helpers.registerFrame();
  const stats = helpers.registerStats();
  const seg = makeEl({ textContent: '缓存命中 94%' });
  stats.appendChild(seg);
  const clock = helpers.registerClock('02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s');
  helpers.fireBodyObserver();
  await settle();
  assert.ok(helpers.getMask(), 'late frame mounts the sidebar tweak');
  assert.equal(seg.textContent, '命中94%', 'late stats bar compacts');
  assert.equal(clock.textContent, '02:25 · 11s · TTFT2.3s · 34t/s', 'late clock line compacts');
});

// The real-device bug: DSH's StatsLine re-renders on data updates and REPLACES
// the root div (keyed segments) with a brand-new element. The old binding
// pointed at a detached node, so the new bar showed the official full text
// until the page reloaded. The layer must re-probe the live anchor, drop the
// stale listeners, re-bind the new root and re-compact it.
test('stats bar re-binds and re-compacts when DSH replaces the root element', async () => {
  const { adapt, helpers } = await loadMobileAdapt();
  helpers.setInnerWidth(360);
  helpers.setPortrait(true);

  // First render: root #1 with the full text.
  const first = helpers.registerStats();
  const seg1 = makeEl({ textContent: '10 轮 · 19 步' });
  const sep1 = makeEl({ textContent: '|' });
  const seg1b = makeEl({ textContent: 'LLM 9m28s · 工具调用 7.3s' });
  first.appendChild(seg1); first.appendChild(sep1); first.appendChild(seg1b);
  adapt.installMobileAdapt(true);
  assert.equal(seg1.textContent, '10/19', 'first root compacts on mount');

  // DSH re-renders with fresh numbers and a NEW root element (real-device
  // scenario: statsRoot held a detached reference -> bar flipped to full text).
  const second = helpers.replaceStats();
  const seg2 = makeEl({ textContent: '12 轮 · 25 步' });
  const sep2 = makeEl({ textContent: '|' });
  const seg2b = makeEl({ textContent: 'LLM 10m12s · 工具调用 8.1s' });
  second.appendChild(seg2); second.appendChild(sep2); second.appendChild(seg2b);
  helpers.fireBodyObserver();
  await settle();

  // The NEW root must be compacted (this is the exact regression we fixed).
  assert.equal(seg2.textContent, '12/25', 'replaced root re-compacts with fresh numbers');
  assert.equal(seg2b.textContent, '10m12s', 'replaced second segment re-compacts');

  // The new root is clickable and shows the fresh full text in the bubble.
  second.fire('click');
  const tip = second.children.find((c) => c.className === 'remote-my-dsh-stats-tip');
  assert.ok(tip, 'replaced root gets click binding and a bubble');
  assert.equal(tip.textContent, '12 轮 · 25 步 | LLM 10m12s · 工具调用 8.1s', 'bubble reflects the replaced root');
  second.fire('click'); // unpin

  // The STALE root must have been unbound: clicking it does nothing (no bubble).
  first.fire('click');
  assert.equal(helpers.getCurrentStats().children.some((c) => c.className === 'remote-my-dsh-stats-tip' && c.style.display !== 'none'), false, 'stale root is unbound');

  // Uninstall cleans up against the CURRENT root.
  adapt.installMobileAdapt(false);
  assert.equal(helpers.getCurrentStats().children.find((c) => c.className === 'remote-my-dsh-stats-tip'), undefined, 'uninstall removes the bubble from the current root');
});

