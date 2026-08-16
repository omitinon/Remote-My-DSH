// Minimal ambient typings for the DSH `webServer` service (dsh-host-webserver).
// The upstream package is installed under @deepseek-ai/dsh's own node_modules and
// is not a dependency of this package, so we re-declare the seam contract here.
// Verified against D:/npm-global/node_modules/@deepseek-ai/dsh/node_modules/
// @deepseek-ai/dsh-host-webserver/lib/index.js (rc.6), PLAN.md §4.2.

import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Duplex } from 'node:stream';

export interface WebRouteKind {
  kind: 'exact' | 'prefix';
  path: string;
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>;
}

export interface WebUpgradeRoute {
  path: string;
  handler: (req: IncomingMessage, socket: Duplex, head: Buffer) => void | Promise<void>;
}

export interface WebServerLike {
  /** Configured bind host; only loopback and all-interfaces are allowed by the upstream schema. */
  readonly host: '127.0.0.1' | '0.0.0.0';
  /** Actual listening port (OS-assigned when configured as 0). */
  readonly port: number;
  register(route: WebRouteKind): () => void;
  registerUpgrade(route: WebUpgradeRoute): () => void;
  registerFallback(handler: WebRouteKind['handler']): () => void;
  tapIndex(transform: (html: string) => string): () => void;
  applyIndexTaps(html: string): string;
}

declare module '@deepseek-ai/cordis' {
  interface Context {
    webServer: WebServerLike;
  }
}
