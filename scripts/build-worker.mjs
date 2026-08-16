// Build the login KDF worker (src/web/login-worker.js + noble engine) into
// lib/web/login-worker.js with esbuild (PLAN.md v9 wave 2).
//
// The gateway maps lib/web/login-worker.js to /remote/login-worker.js; the
// login bundle instantiates it as a module worker. browser-engine.js and every
// noble module it reaches are inlined — no external. login-worker.js imports
// only browser-engine.js (never protocol core.js), so the node-engine branch
// of core.js's engine selector is not part of this bundle.
import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

mkdirSync(join(root, 'lib', 'web'), { recursive: true });

await build({
  entryPoints: [join(root, 'src', 'web', 'login-worker.js')],
  outfile: join(root, 'lib', 'web', 'login-worker.js'),
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: ['es2020'],
  minify: true,
  sourcemap: false,
  logLevel: 'info',
});

console.log('built lib/web/login-worker.js (login KDF worker bundle)');
