// Copy browser assets (src/web) into lib/web so the built package serves them
// from /remote/*. The protocol core is copied by tsc (allowJs).
//
// login.js (the unpackaged login page source) is excluded: the served artifact
// is the esbuild bundle lib/web/login.bundle.js (built by build-login.mjs), and
// WEB_FILES routes /remote/login.bundle.js — the raw login.js is not referenced
// anywhere at runtime. A leftover copy in lib/web from an older build is also
// removed so the package never carries the orphan.
import { cpSync, mkdirSync, rmSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const src = join(root, 'src', 'web');
const dst = join(root, 'lib', 'web');
mkdirSync(dst, { recursive: true });
cpSync(src, dst, { recursive: true, filter: (p) => basename(p) !== 'login.js' });
rmSync(join(dst, 'login.js'), { force: true });
console.log('copied src/web -> lib/web (excluding unpackaged login.js)');
