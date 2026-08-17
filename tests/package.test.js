// Package metadata regression tests for DSH client module discovery.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const packageJsonPath = path.join(packageRoot, 'package.json');
const clientSourcePath = path.join(packageRoot, 'src', 'client', 'index.ts');

function readPackageJson() {
  return JSON.parse(fs.readFileSync(packageJsonPath, 'utf8'));
}

test('package metadata: dsh.client is reachable through the package.json export', () => {
  const pkg = readPackageJson();
  const resolved = require.resolve(`${pkg.name}/package.json`);
  assert.equal(path.resolve(resolved), packageJsonPath);
  assert.deepEqual(pkg.dsh?.client, {
    platform: 'web',
    inject: [
      '@deepseek-ai/dsh-client-runtime',
      '@deepseek-ai/dsh-client-ui-settings',
    ],
    immediately: true,
  });
  assert.equal(pkg.exports['./package.json'], './package.json');
});

test('package metadata: package entry exports remain unchanged', () => {
  const pkg = readPackageJson();
  assert.deepEqual(pkg.exports['.'], {
    types: './lib/index.d.ts',
    import: './lib/index.js',
  });
  assert.equal(pkg.exports['./client']?.default, './lib/client.js');
});

test('client settings section follows the DSH list-slot label contract', () => {
  const source = fs.readFileSync(clientSourcePath, 'utf8');
  assert.match(source, /label:\s*\(\)\s*=>\s*\(detectBrowserLocale\(\) === 'en'/);
  assert.doesNotMatch(source, /label:\s*\{\s*zh:/);
  assert.doesNotMatch(source, /locale:\s*'remote-access'/);
});
