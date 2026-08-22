// Integrity primitives: login-parameter signatures, stable signing identity,
// and the TLS certificate fingerprint format consumed by clients.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { canonicalLoginParams, loadOrCreateSigningKey } from '../lib/server/signing-key.js';
import { fingerprintCertificate } from '../lib/server/tls.js';
import { generateSelfSignedTls } from '../lib/server/selfsigned.js';

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-integrity-'));
}

const loginParams = {
  salt: 'c2FsdA',
  challenge: 'Y2hhbGxlbmdl',
  preSessionId: 'pre-session-1',
  serverPub: 'server-public-key',
  cryptoOff: false,
  iterations: 100_000,
};

describe('integrity primitives', () => {
  test('canonicalLoginParams signs and verifies, while every field mutation fails', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const signature = crypto.sign(null, canonicalLoginParams(loginParams), privateKey);
    assert.equal(crypto.verify(null, canonicalLoginParams(loginParams), publicKey, signature), true);

    for (const field of Object.keys(loginParams)) {
      const mutated = { ...loginParams, [field]: field === 'iterations'
        ? loginParams.iterations + 1
        : field === 'cryptoOff'
          ? !loginParams.cryptoOff
          : `${loginParams[field]}-tampered` };
      assert.equal(
        crypto.verify(null, canonicalLoginParams(mutated), publicKey, signature),
        false,
        `${field} mutation must invalidate the signature`,
      );
    }
  });

  test('signing public identity remains stable across loadOrCreateSigningKey', () => {
    const dir = tmpdir();
    try {
      const first = loadOrCreateSigningKey(dir);
      const second = loadOrCreateSigningKey(dir);
      assert.equal(first.pubId, second.pubId);
      assert.deepEqual(first.publicKeySpki, second.publicKeySpki);
      const data = Buffer.from('integrity-round-trip');
      const signature = first.sign(data);
      assert.equal(crypto.verify(null, data, second.publicKey, signature), true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test('fingerprintCertificate returns a stable client-verifiable format', () => {
    const dir = tmpdir();
    try {
      const generated = generateSelfSignedTls(dir);
      const certPem = fs.readFileSync(generated.certPath, 'utf8');
      const leafPem = certPem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0];
      assert.ok(leafPem, 'generated TLS fixture contains a certificate');
      const fingerprint = fingerprintCertificate(new crypto.X509Certificate(leafPem));
      assert.equal(fingerprint.algorithm, 'sha256');
      assert.match(fingerprint.sha256, /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/);
      assert.ok(Array.isArray(fingerprint.san));
      assert.ok(Number.isFinite(Date.parse(fingerprint.notAfter)));
      assert.equal(fingerprint.sha256, fingerprintCertificate(new crypto.X509Certificate(leafPem)).sha256);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
