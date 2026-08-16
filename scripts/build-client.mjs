// Build the browser client half (dsh.client module) with esbuild into
// lib/client.js. The output replicates the official bundle shape consumed by
// the client-module system (PLAN.md §4.5 / §4.2):
//
//   window.__ModuleLoader__.load({
//     id: "@dsh1/dsh-remote-gateway",
//     factory: (require) => {
//       var module = { exports: {} };
//       var exports = module.exports;
//       ... esbuild CJS output ...
//       return module.exports;
//     }
//   });
//
// Externals are limited to the platform seed words the DSH shell provides:
// react and react/jsx-runtime (we import no @deepseek-ai/cordis on the client
// side — the settings panel self-localizes). Everything else — protocol core,
// qrcode, tokens.css — is inlined into the single bundle. CSS files are loaded
// as text and injected by the module as <style data-plugin> tags so the
// official loader's claimStyles() can inventory them (HMR bookkeeping).
import { build } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const id = '@dsh1/dsh-remote-gateway';

const banner = `window.__ModuleLoader__.load({
    id: ${JSON.stringify(id)},
    factory: (require) => {
        var module = { exports: {} };
        var exports = module.exports;`;

const footer = `
        return module.exports;
    }
});`;

mkdirSync(join(root, 'lib'), { recursive: true });

await build({
  entryPoints: [join(root, 'src', 'client', 'index.ts')],
  outfile: join(root, 'lib', 'client.js'),
  bundle: true,
  format: 'cjs',
  platform: 'browser',
  target: ['es2020'],
  // Externals: only the platform seed words below stay external; everything
  // else is bundled. 'node:crypto' is external so the bundled core.js can keep
  // its node-engine dynamic import without esbuild trying to resolve it — the
  // browser bundle's `typeof window !== 'undefined'` branch picks
  // browser-engine.js (noble), so that require never executes.
  external: ['react', 'react/jsx-runtime', 'node:crypto'],
  loader: {
    '.css': 'text',
  },
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  banner: { js: banner },
  footer: { js: footer },
  minify: true,
  sourcemap: false,
  logLevel: 'info',
});

console.log('built lib/client.js (dsh.client bundle)');
