// Build the login page bundle (src/web/login.js + protocol core + noble) into
// lib/web/login.bundle.js with esbuild (PLAN.md v9 §3 / v8 ⑧).
//
// Current contract (wave 2): login.html references /remote/login.bundle.js;
// the login KDF worker is built separately by build-worker.mjs into
// lib/web/login-worker.js (/remote/login-worker.js). This bundle inlines the
// protocol core, the noble engine (browser-engine.js) and every noble module
// reachable from it — one copy, de-duplicated with the main-thread PBKDF2
// fallback import (src/web/login.js imports browser-engine.js directly, which
// esbuild resolves to the same module the core's engine selector dynamic-
// imports). The node-engine branch of core.js's engine selector is also
// inlined (esbuild resolves the relative dynamic import) but its
// `import('node:crypto')` is marked external so the browser bundle never
// fails to resolve it — that branch is dead code at runtime
// (`typeof window !== 'undefined'` picks the noble engine).
import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

mkdirSync(join(root, 'lib', 'web'), { recursive: true });

await build({
  entryPoints: [join(root, 'src', 'web', 'login.js')],
  outfile: join(root, 'lib', 'web', 'login.bundle.js'),
  bundle: true,
  platform: 'browser',
  format: 'esm',
  target: ['es2020'],
  // node:crypto is only reachable through core.js's node-engine branch, which
  // never executes in a browser (dead code path); keep it external so esbuild
  // emits a plain dynamic import instead of failing to resolve the builtin.
  external: ['node:crypto'],
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  minify: true,
  sourcemap: false,
  logLevel: 'info',
});

console.log('built lib/web/login.bundle.js (login page bundle)');
