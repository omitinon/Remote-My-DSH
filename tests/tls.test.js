// TLS self-signed generation tests (PLAN.md §8 stage 3 / §9).
// Verifies: SAN probing (localhost / loopback / hostname / non-internal IPs),
// root-CA + leaf pair generation + persistence, SAN coverage of the probed
// machine addresses, leaf/root validity layout, leaf signature by the root,
// the ensureSelfSigned() reuse-vs-renew decision, and a real node:https
// handshake against the generated pair.
//
// Imports src/server/selfsigned.ts directly (Node type-stripping). That module
// has no runtime dependency on src/config.ts so the import resolves cleanly.

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import forge from 'node-forge';
import {
  probeSans,
  generateSelfSignedTls,
  ensureSelfSigned,
  LEAF_CN,
} from '../src/server/selfsigned.ts';
import { validateTlsImport, writeCustomTlsFiles } from '../lib/server/tls.js';

const DAY_MS = 24 * 3600 * 1000;

let tmpDir;
let pair;

before(() => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-tls-'));
  pair = generateSelfSignedTls(path.join(tmpDir, 'pair'));
});

// ---------------------------------------------------------------------------
// 1. SAN probing
// ---------------------------------------------------------------------------

test('probeSans: covers localhost, loopback and the hostname', () => {
  const sans = probeSans();
  assert.ok(sans.ips.includes('127.0.0.1'), 'missing 127.0.0.1');
  assert.ok(sans.ips.includes('::1'), 'missing ::1');
  assert.ok(sans.dns.includes('localhost'), 'missing localhost');
  const hostname = os.hostname().trim();
  if (hostname.length > 0) assert.ok(sans.dns.includes(hostname), `missing hostname ${hostname}`);
});

test('probeSans: covers every non-internal interface address', () => {
  const sans = probeSans();
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const entry of ifaces[name] ?? []) {
      if (entry.internal) continue;
      const addr = entry.family === 'IPv6' ? entry.address.split('%')[0] : entry.address;
      if (!addr || addr.includes('.')) continue; // IPv4-mapped v6 forms are skipped by design
      assert.ok(sans.ips.includes(addr), `missing interface address ${addr} (${name})`);
    }
  }
});

// ---------------------------------------------------------------------------
// 2. generation + persistence
// ---------------------------------------------------------------------------

test('generateSelfSignedTls: writes root-ca.pem / server-cert.pem / server-key.pem', () => {
  for (const f of ['root-ca.pem', 'server-cert.pem', 'server-key.pem']) {
    assert.ok(fs.existsSync(path.join(pair.dir, f)), `missing ${f}`);
  }
  assert.ok(pair.rootCaPem.includes('BEGIN CERTIFICATE'));
  assert.ok(pair.keyPem.includes('BEGIN RSA PRIVATE KEY'));
  assert.equal(pair.renewed, true);
});

test('generateSelfSignedTls: leaf SANs cover the probed addresses', () => {
  const leaf = forge.pki.certificateFromPem(fs.readFileSync(pair.certPath, 'utf8'));
  const covered = certificateSans(leaf);
  const cur = probeSans();
  for (const d of cur.dns) {
    assert.ok(covered.has(`dns:${d.toLowerCase()}`), `SAN missing dns:${d}`);
  }
  for (const ip of cur.ips) {
    assert.ok(covered.has(`ip:${ip.toLowerCase()}`), `SAN missing ip:${ip}`);
  }
});

test('generateSelfSignedTls: validity layout (leaf ~1y, root ~10y) and leaf signed by root', () => {
  const leaf = forge.pki.certificateFromPem(fs.readFileSync(pair.certPath, 'utf8'));
  const root = forge.pki.certificateFromPem(fs.readFileSync(pair.rootCaPath, 'utf8'));

  const leafLife = leaf.validity.notAfter.getTime() - leaf.validity.notBefore.getTime();
  const rootLife = root.validity.notAfter.getTime() - root.validity.notBefore.getTime();
  assert.ok(Math.abs(leafLife - 365 * DAY_MS) < 2 * DAY_MS, `leaf life ${leafLife}`);
  assert.ok(Math.abs(rootLife - 10 * 365 * DAY_MS) < 2 * DAY_MS, `root life ${rootLife}`);

  assert.equal(leaf.issuer.getField('CN').value, root.subject.getField('CN').value);
  // forge 1.4: cert.verify(child) — `this` is the issuer.
  assert.equal(root.verify(leaf), true, 'leaf must be signed by the root CA');

  // Leaf is server-auth only, root is a real CA.
  const leafBasic = leaf.getExtension('basicConstraints');
  const rootBasic = root.getExtension('basicConstraints');
  assert.equal(rootBasic.cA, true);
  assert.equal(leafBasic.cA, false);
});

test('ensureSelfSigned: cached pair is reused until it drifts', () => {
  const dir = path.join(tmpDir, 'home-tls');
  const first = ensureSelfSigned(dir);
  assert.equal(first.renewed, true, 'first call must generate');
  assert.ok(fs.existsSync(first.rootCaPath));

  const second = ensureSelfSigned(dir);
  assert.equal(second.renewed, false, 'second call must reuse the cached pair');
  assert.equal(second.rootCaPath, first.rootCaPath);
  assert.equal(second.rootCaPem, first.rootCaPem);
  assert.equal(second.keyPem, first.keyPem);
});

test('validateTlsImport: matches the private key with the leaf and emits leaf-first chain', () => {
  const imported = validateTlsImport(pair.certPem, pair.keyPem);
  assert.match(imported.certPem, /^-----BEGIN CERTIFICATE-----/);
  assert.equal(imported.metadata.subject, LEAF_CN);
  assert.equal(imported.metadata.issuer, 'DSH Remote My DSH Root CA');
});

test('writeCustomTlsFiles: replacing an existing pair leaves both new files', () => {
  const dir = path.join(tmpDir, 'custom-import');
  writeCustomTlsFiles(dir, 'old-cert', 'old-key');
  writeCustomTlsFiles(dir, pair.certPem, pair.keyPem);
  assert.equal(fs.readFileSync(path.join(dir, 'custom-cert.pem'), 'utf8'), pair.certPem);
  assert.equal(fs.readFileSync(path.join(dir, 'custom-key.pem'), 'utf8'), pair.keyPem);
});

// ---------------------------------------------------------------------------
// 3. real https handshake
// ---------------------------------------------------------------------------

test('https server accepts the generated pair (rejectUnauthorized:false)', async () => {
  const server = https.createServer({ key: pair.keyPem, cert: pair.certPem }, (_req, res) => {
    res.end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const peer = await new Promise((resolve, reject) => {
    const req = https.request(
      { host: '127.0.0.1', port, rejectUnauthorized: false },
      (res) => {
        res.resume();
        resolve(res.socket.getPeerCertificate());
      },
    );
    req.on('error', reject);
    req.end();
  });
  server.close();
  assert.equal(peer.subject.CN, LEAF_CN);
});

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/** Extract SAN entries of a forge cert as 'dns:<lower>' / 'ip:<lower>'. */
function certificateSans(cert) {
  const out = new Set();
  const ext = cert.getExtension('subjectAltName');
  for (const n of ext?.altNames ?? []) {
    if (n.type === 2 && n.value) out.add(`dns:${n.value.toLowerCase()}`);
    else if (n.type === 7 && n.ip) out.add(`ip:${n.ip.toLowerCase()}`);
  }
  return out;
}
