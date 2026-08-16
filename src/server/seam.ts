// Seam probe (PLAN.md §4.4): fail-loud startup assertions on the webServer
// service contract and the "gateway is the only entry" invariant. Anything that
// does not hold is a DSH version incompatibility — the plugin refuses to start
// instead of silently degrading.
import type { Context } from '@deepseek-ai/cordis';

export const DSH_VERSION = '0.1.0-rc.6';

/** Run the seam probe; throws a clear incompatibility error on any failure. */
export function probeSeam(ctx: Context): void {
  const fail = (reason: string): never => {
    throw new Error(
      `remote-gateway: incompatible with DSH ${DSH_VERSION} (seam-probe: ${reason})`,
    );
  };
  const ws = ctx.webServer;
  if (!ws || typeof ws !== 'object') {
    fail('webServer service missing');
  }
  if (typeof ws.register !== 'function') fail('webServer.register missing');
  if (typeof ws.registerUpgrade !== 'function') fail('webServer.registerUpgrade missing');
  if (typeof ws.registerFallback !== 'function') fail('webServer.registerFallback missing');
  if (typeof ws.tapIndex !== 'function') fail('webServer.tapIndex missing');
  if (typeof ws.applyIndexTaps !== 'function') fail('webServer.applyIndexTaps missing');
  if (typeof ws.port !== 'number' || !Number.isFinite(ws.port) || ws.port <= 0) {
    fail('webServer.port is not a bound port');
  }
  if (typeof ws.host !== 'string') fail('webServer.host missing');
  // The inner web server must stay loopback-only: the gateway is the only
  // network-facing entry, everything else is the fence the proxy rewrites for.
  // This also guards the settings API (/api/remote-gateway/*, registered on
  // webServer) — the /api trust fence treats a loopback Host as trusted, so a
  // 0.0.0.0-bound inner server would expose the settings API to the LAN.
  // PLAN.md §4.4/§4.6, risk 19.
  if (ws.host !== '127.0.0.1') {
    throw new Error(
      `remote-gateway: inner webServer is bound to ${ws.host}, not 127.0.0.1; ` +
        'the gateway must be the only network entry (set the inner host to 127.0.0.1)',
    );
  }
}
