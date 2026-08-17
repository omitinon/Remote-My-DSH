import { existsSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const lib = join(root, 'lib');
if (existsSync(lib)) rmSync(lib, { recursive: true, force: true });
console.log('cleaned lib/');
