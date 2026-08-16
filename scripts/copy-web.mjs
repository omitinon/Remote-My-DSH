// Copy browser assets (src/web) into lib/web so the built package serves them
// from /remote/*. The protocol core is copied by tsc (allowJs).
import { cpSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const src = join(root, 'src', 'web');
const dst = join(root, 'lib', 'web');
mkdirSync(dst, { recursive: true });
cpSync(src, dst, { recursive: true });
console.log('copied src/web -> lib/web');
