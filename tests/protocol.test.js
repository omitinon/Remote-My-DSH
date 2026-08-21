// Protocol unit tests (PLAN.md §9 — 协议单元测试).
// Covers nonce/seq uniqueness, AEAD frame round-trip, v7 cross-direction
// nonce isolation, direction subkey derivation, seq window semantics
// (incl. reconnect replay), tamper rejection, chained key rotation,
// padding alignment, login key derivation, ECDH round-trip, Ks_tab resume
// derivation and login-proof payload serialization.
//
// All crypto calls are awaited; only src/protocol/core.js is imported.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  PROTOCOL_VERSION,
  KEY_LEN,
  SESSION_ID_LEN,
  NONCE_LEN,
  PBKDF2_ITERATIONS_DEFAULT,
  PBKDF2_ITERATIONS_MIN,
  PBKDF2_ITERATIONS_TOKEN,
  HEADER_LEN,
  DIR_C2S,
  DIR_S2C,
  randomBytes,
  randomSessionId,
  bytesEqual,
  ProtocolError,
  pbkdf2,
  hkdf,
  aeadKeyFromBytes,
  aeadEncrypt,
  aeadDecrypt,
  generateEcdhKeyPair,
  importEcdhPublicKey,
  ecdhSecret,
  deriveProofKey,
  deriveResumeProofKey,
  encodeResumeProofPlain,
  deriveRidProofKey,
  encodeRidProofPlain,
  deriveRefreshProofKey,
  encodeRefreshProofPlain,
  deriveDeviceProofResponseKey,
  deriveRefreshEnvelopeKey,
  encodeRefreshEnvelopePlain,
  decodeRefreshEnvelopePlain,
  b64,
  deriveSessionKey,
  deriveDirectionKeys,
  deriveRotatedKey,
  deriveTabKey,
  seqNonce,
  encodeFrame,
  decodeFrame,
  jsonPayload,
  parsePayload,
  SeqState,
} from '../src/protocol/core.js';

const te = new TextEncoder();
const td = new TextDecoder();

/** Assert a promise rejects with a ProtocolError carrying the given code. */
async function assertProtocolError(promise, code) {
  await assert.rejects(promise, (e) => e instanceof ProtocolError && e.code === code);
}

/** Build an AEAD key (v9: plain 32-byte Uint8Array, no CryptoKey) from a fresh
 * random Ks. */
async function freshKey() {
  return aeadKeyFromBytes(randomBytes(KEY_LEN));
}

// ---------------------------------------------------------------------------
// 1. nonce / seq
// ---------------------------------------------------------------------------

test('seqNonce: 12-byte big-endian integer of seq, monotonic, unique', () => {
  const seen = new Set();
  for (let seq = 0; seq < 256; seq++) {
    const n = seqNonce(seq);
    assert.equal(n.length, NONCE_LEN);
    // big-endian: value sits in the last 4 bytes
    assert.equal(n[NONCE_LEN - 5], 0);
    const hex = Buffer.from(n).toString('hex');
    assert.ok(!seen.has(hex), `duplicate nonce for seq ${seq}`);
    seen.add(hex);
  }
});

test('seqNonce: different seq -> different nonce; same seq -> same nonce', () => {
  const a = seqNonce(1);
  const b = seqNonce(2);
  const c = seqNonce(1);
  assert.ok(!bytesEqual(a, b));
  assert.deepEqual(a, c); // deterministic
  // 32-bit wrap-around still distinct from 0
  assert.ok(!bytesEqual(seqNonce(0), seqNonce(0xffffffff)));
});

// ---------------------------------------------------------------------------
// 2. frame encrypt/decrypt round-trip
// ---------------------------------------------------------------------------

test('encodeFrame -> decodeFrame restores payload/sessionId/dir/seq', async () => {
  const key = await freshKey();
  const sid = randomSessionId();
  const payload = randomBytes(37);
  const frame = await encodeFrame(key, sid, DIR_C2S, 42, payload);
  // wire layout: header(21B) || ciphertext(4+len+16)
  assert.equal(frame.length, HEADER_LEN + 4 + payload.length + 16);
  assert.deepEqual(frame.slice(0, SESSION_ID_LEN), sid);
  assert.equal(frame[SESSION_ID_LEN], DIR_C2S);

  const back = await decodeFrame(key, frame);
  assert.equal(back.seq, 42);
  assert.equal(back.dir, DIR_C2S);
  assert.deepEqual(back.sessionId, sid);
  assert.deepEqual(back.payload, payload);
});

test('decodeFrame with the wrong key fails with ProtocolError(mac)', async () => {
  const key = await freshKey();
  const other = await freshKey();
  const frame = await encodeFrame(key, randomSessionId(), DIR_S2C, 3, randomBytes(20));
  await assertProtocolError(decodeFrame(other, frame), 'mac');
  // round-trip still works with the right key
  assert.deepEqual((await decodeFrame(key, frame)).payload.length, 20);
});

test('decodeFrame rejects truncated frames', async () => {
  const key = await freshKey();
  const frame = await encodeFrame(key, randomSessionId(), DIR_C2S, 0, randomBytes(16));
  await assertProtocolError(decodeFrame(key, frame.slice(0, HEADER_LEN - 1)), 'short');
  await assertProtocolError(decodeFrame(key, frame.slice(0, 4)), 'short');
});

// ---------------------------------------------------------------------------
// 3. cross-direction nonce isolation (v7)
// ---------------------------------------------------------------------------

test('v7: a frame encrypted with Ks_c2s cannot be opened with Ks_s2c (and vice versa)', async () => {
  const ks = randomBytes(KEY_LEN);
  const { c2s, s2c } = await deriveDirectionKeys(ks);
  const keyC2s = await aeadKeyFromBytes(c2s);
  const keyS2c = await aeadKeyFromBytes(s2c);
  const sid = randomSessionId();

  const frameC2s = await encodeFrame(keyC2s, sid, DIR_C2S, 5, randomBytes(24));
  await assertProtocolError(decodeFrame(keyS2c, frameC2s), 'mac');
  assert.deepEqual((await decodeFrame(keyC2s, frameC2s)).payload.length, 24);

  const frameS2c = await encodeFrame(keyS2c, sid, DIR_S2C, 5, randomBytes(24));
  await assertProtocolError(decodeFrame(keyC2s, frameS2c), 'mac');
  assert.deepEqual((await decodeFrame(keyS2c, frameS2c)).payload.length, 24);
});

// ---------------------------------------------------------------------------
// 4. direction subkey derivation
// ---------------------------------------------------------------------------

test('deriveDirectionKeys: two directions differ, are 256-bit and stable', async () => {
  const ks = randomBytes(KEY_LEN);
  const { c2s, s2c } = await deriveDirectionKeys(ks);
  assert.equal(c2s.length, KEY_LEN);
  assert.equal(s2c.length, KEY_LEN);
  assert.ok(!bytesEqual(c2s, s2c));
  // stable across repeated derivation
  const again = await deriveDirectionKeys(ks);
  assert.deepEqual(again.c2s, c2s);
  assert.deepEqual(again.s2c, s2c);
  // different Ks -> different subkeys
  const other = await deriveDirectionKeys(randomBytes(KEY_LEN));
  assert.ok(!bytesEqual(other.c2s, c2s));
});

// ---------------------------------------------------------------------------
// 5. seq window (SeqState)
// ---------------------------------------------------------------------------

test('SeqState: fresh seq is ok; consumed/replayed seq is stale', () => {
  const s = new SeqState(8);
  assert.equal(s.check(0), 'ok');
  s.accept(0);
  assert.equal(s.check(0), 'stale'); // replay of consumed seq
  assert.equal(s.check(1), 'ok');
});

test('SeqState: window semantics — inside ok, beyond window ahead', () => {
  const s = new SeqState(4);
  assert.equal(s.check(3), 'ok'); // 3 < next(0)+size(4)
  assert.equal(s.check(4), 'ahead'); // 4 >= 0+4
  s.accept(3); // out-of-order, buffered
  assert.equal(s.check(3), 'dup');
  assert.equal(s.check(4), 'ahead'); // next still 0
  s.accept(0); // window slides
  assert.equal(s.next, 1);
  assert.equal(s.check(4), 'ok'); // 4 >= 1+4? no -> now in window
});

test('SeqState: out-of-order within window accepted once, then dup', () => {
  const s = new SeqState(8);
  s.accept(0);
  assert.equal(s.check(5), 'ok'); // inside window, not yet seen
  s.accept(5);
  assert.equal(s.check(5), 'dup');
  // fill the gap: next collapses through the buffered seq
  for (let i = 1; i <= 4; i++) s.accept(i);
  assert.equal(s.next, 6);
  assert.equal(s.check(5), 'stale'); // now below next
  assert.equal(s.check(6), 'ok');
});

test('SeqState: take() hands out monotonic sender seqs', () => {
  const s = new SeqState();
  assert.equal(s.take(), 0);
  assert.equal(s.take(), 1);
  assert.equal(s.take(), 2);
  assert.equal(s.next, 3);
});

test('SeqState: reconnect scenario — the session-scoped state is kept, so old frames replay as stale', () => {
  // Receiver keeps the SAME SeqState across reconnects (session-scoped).
  const s = new SeqState(8);
  s.accept(0);
  s.accept(1);
  s.accept(2);
  assert.equal(s.check(2), 'stale'); // replay of an already-accepted frame
  assert.equal(s.check(0), 'stale');
  assert.equal(s.check(3), 'ok'); // the session continues cleanly

  // A fresh SeqState has identical window semantics but NO memory — this is
  // exactly why the receiver must not recreate the state on reconnect: a
  // replayed old seq would be accepted as a brand-new frame.
  const fresh = new SeqState(8);
  assert.equal(fresh.check(2), 'ok'); // a fresh receiver would accept the replay
  fresh.accept(2);
  assert.equal(fresh.check(2), 'dup'); // still one-shot within the fresh window
});

test('SeqState: out-of-order seq accepted pre-reconnect is rejected after reconnect (dup -> stale)', () => {
  const s = new SeqState(8);
  s.accept(0);
  s.accept(7); // buffered out-of-order
  assert.equal(s.check(7), 'dup');
  // "reconnect" — same object keeps its window and memory
  for (let i = 1; i <= 7; i++) s.accept(i);
  assert.equal(s.next, 8);
  assert.equal(s.check(7), 'stale'); // replay of the pre-reconnect ooo seq is rejected
});

// ---------------------------------------------------------------------------
// 6. tamper rejection
// ---------------------------------------------------------------------------

test('tamper: any flipped ciphertext byte breaks the MAC', async () => {
  const key = await freshKey();
  const payload = randomBytes(64);
  const frame = await encodeFrame(key, randomSessionId(), DIR_C2S, 9, payload);
  const flips = [HEADER_LEN, HEADER_LEN + 5, frame.length - 1, Math.floor((HEADER_LEN + frame.length) / 2)];
  for (const at of flips) {
    const bad = frame.slice();
    bad[at] ^= 0x01;
    await assertProtocolError(decodeFrame(key, bad), 'mac');
  }
});

test('tamper: flipped header sessionId/dir decodes but mismatches; flipped seq breaks MAC (nonce)', async () => {
  const key = await freshKey();
  const sid = randomSessionId();
  const frame = await encodeFrame(key, sid, DIR_C2S, 0, randomBytes(16));

  // sessionId byte flip: header not authenticated -> decodes, id differs
  const badSid = frame.slice();
  badSid[3] ^= 0x01;
  const out1 = await decodeFrame(key, badSid);
  assert.ok(!bytesEqual(out1.sessionId, sid));

  // dir byte flip
  const badDir = frame.slice();
  badDir[16] = DIR_S2C;
  const out2 = await decodeFrame(key, badDir);
  assert.equal(out2.dir, DIR_S2C);
  assert.notEqual(out2.dir, DIR_C2S);

  // seq byte flip -> nonce is derived from seq -> MAC fails
  const badSeq = frame.slice();
  badSeq[19] ^= 0x80;
  await assertProtocolError(decodeFrame(key, badSeq), 'mac');
});

// ---------------------------------------------------------------------------
// 7. chained key rotation
// ---------------------------------------------------------------------------

test('rotation: deriveRotatedKey(Ks, serverRandom) differs from Ks and is chained', async () => {
  const ks = randomBytes(KEY_LEN);
  const sr = randomBytes(32);
  const r1 = await deriveRotatedKey(ks, sr);
  assert.equal(r1.length, KEY_LEN);
  assert.ok(!bytesEqual(r1, ks));
  // different serverRandom -> different rotated key
  const r2 = await deriveRotatedKey(ks, randomBytes(32));
  assert.ok(!bytesEqual(r1, r2));
  // chained: rotating the rotated key again differs from a single rotation
  const r3 = await deriveRotatedKey(r1, sr);
  assert.ok(!bytesEqual(r3, r1));
  assert.ok(!bytesEqual(r3, r2));
});

test('rotation: never returns to k nor to a plain HKDF of k', async () => {
  const k = randomBytes(KEY_LEN); // token-derived k
  const ss = randomBytes(KEY_LEN);
  const loginSalt = randomBytes(32);
  const Ks = await deriveSessionKey(k, ss, loginSalt);
  const sr = randomBytes(32);
  const rotated = await deriveRotatedKey(Ks, sr);
  assert.ok(!bytesEqual(rotated, k));
  assert.ok(!bytesEqual(rotated, Ks));
  // not equal to HKDF(k, rotate-info, salt=sr) taken directly on k
  const directK = await hkdf(k, te.encode('remote-my-dsh-rotate'), sr);
  assert.ok(!bytesEqual(rotated, directK));
});

test('rotation: a frame under the old key no longer opens under the new Ks direction key', async () => {
  const ks = randomBytes(KEY_LEN);
  const sid = randomSessionId();
  const sr = randomBytes(32);
  const { c2s } = await deriveDirectionKeys(ks);
  const oldKey = await aeadKeyFromBytes(c2s);
  const frame = await encodeFrame(oldKey, sid, DIR_C2S, 0, randomBytes(24));

  // grace period: the old key still decodes it
  assert.deepEqual((await decodeFrame(oldKey, frame)).payload.length, 24);

  // after rotation the frame must fail under the new direction key
  const newKs = await deriveRotatedKey(ks, sr);
  const { c2s: c2sNew } = await deriveDirectionKeys(newKs);
  const newKey = await aeadKeyFromBytes(c2sNew);
  await assertProtocolError(decodeFrame(newKey, frame), 'mac');
});

// ---------------------------------------------------------------------------
// 8. padding alignment
// ---------------------------------------------------------------------------

test('padding: 4k/16k align ciphertext (incl. AEAD tag) to the fixed block; off adds no rounding', async () => {
  const key = await freshKey();
  const sid = randomSessionId();
  for (const [block, plen] of [[4096, 100], [4096, 5000], [16384, 100], [16384, 20000]]) {
    const frame = await encodeFrame(key, sid, DIR_C2S, 0, new Uint8Array(plen), block);
    const ctLen = frame.length - HEADER_LEN;
    assert.equal(ctLen % block, 0, `ciphertext not aligned for block ${block} len ${plen}`);
    assert.ok(ctLen >= 4 + plen + 16);
    const back = await decodeFrame(key, frame);
    assert.equal(back.payload.length, plen);
  }
  // off mode: exact plaintext overhead, no rounding
  const frame = await encodeFrame(key, sid, DIR_C2S, 0, new Uint8Array(100), 0);
  assert.equal(frame.length - HEADER_LEN, 4 + 100 + 16);
});

// ---------------------------------------------------------------------------
// 9. login key derivation
// ---------------------------------------------------------------------------

test('deriveProofKey(k) differs from k and is deterministic', async () => {
  const k = randomBytes(KEY_LEN);
  const kp = await deriveProofKey(k);
  assert.equal(kp.length, KEY_LEN);
  assert.ok(!bytesEqual(kp, k));
  assert.deepEqual(kp, await deriveProofKey(k));
  assert.ok(!bytesEqual(kp, await deriveProofKey(randomBytes(KEY_LEN))));
});

test('deriveSessionKey: different salt -> different Ks for the same k/ss (v6: two logins differ)', async () => {
  const k = randomBytes(KEY_LEN);
  const ss = randomBytes(KEY_LEN);
  const s1 = randomBytes(32);
  const s2 = randomBytes(32);
  const k1 = await deriveSessionKey(k, ss, s1);
  const k2 = await deriveSessionKey(k, ss, s2);
  assert.equal(k1.length, KEY_LEN);
  assert.ok(!bytesEqual(k1, k2));
  // same inputs -> same output (stability)
  assert.deepEqual(k1, await deriveSessionKey(k, ss, s1));

  // same token, two separate logins (fresh ss + fresh server salt) -> Ks differ
  const k3 = await deriveSessionKey(k, randomBytes(KEY_LEN), randomBytes(32));
  assert.ok(!bytesEqual(k1, k3));
  assert.ok(!bytesEqual(k2, k3));
});

test('hkdf: length parameter takes effect; salt changes the output', async () => {
  const ikm = randomBytes(KEY_LEN);
  const info = te.encode('remote-my-dsh-session');
  const out = await hkdf(ikm, info, null, 48);
  assert.equal(out.length, 48);
  assert.equal((await hkdf(ikm, info)).length, KEY_LEN);
  const a = await hkdf(ikm, info, randomBytes(16));
  const b = await hkdf(ikm, info, randomBytes(16));
  assert.ok(!bytesEqual(a, b));
});

test('pbkdf2: iterations parameter changes the output (stretch effective)', async () => {
  const pw = te.encode('custom-passphrase');
  const salt = randomBytes(16);
  const a = await pbkdf2(pw, salt, 100_000);
  const b = await pbkdf2(pw, salt, 600_000);
  assert.equal(a.length, KEY_LEN);
  assert.ok(!bytesEqual(a, b));
});

// ---------------------------------------------------------------------------
// 10. ECDH round-trip
// ---------------------------------------------------------------------------

test('ECDH: both sides derive the same shared secret; raw pubkey is 65 bytes', async () => {
  const alice = await generateEcdhKeyPair();
  const bob = await generateEcdhKeyPair();
  assert.equal(alice.publicKey.length, 65);
  assert.equal(bob.publicKey.length, 65);
  const a = await ecdhSecret(alice.privateKey, bob.publicKey);
  const b = await ecdhSecret(bob.privateKey, alice.publicKey);
  assert.equal(a.length, 32);
  assert.deepEqual(a, b);
});

test('ECDH: importEcdhPublicKey is a no-op passthrough (v9 raw-key model)', async () => {
  // v9: engines consume the raw 65B public key directly, so the import helper
  // returns the same bytes instead of building a WebCrypto CryptoKey.
  const raw = randomBytes(65);
  assert.deepEqual(await importEcdhPublicKey(raw), raw);
  const short = randomBytes(32);
  assert.deepEqual(await importEcdhPublicKey(short), short);
});

test('ECDH: a malformed peer public key fails at the secret derivation', async () => {
  const alice = await generateEcdhKeyPair();
  // Not a valid P-256 point (node engine's webcrypto importKey rejects it;
  // noble's getSharedSecret rejects an out-of-bounds point too).
  await assert.rejects(ecdhSecret(alice.privateKey, randomBytes(32)));
  await assert.rejects(ecdhSecret(alice.privateKey, new Uint8Array(65).fill(0x00)));
});

// ---------------------------------------------------------------------------
// 11. Ks_tab resume-handshake derivation
// ---------------------------------------------------------------------------

test('deriveTabKey: sensitive to tabNonce/serverRandom/Ks, stable for identical inputs', async () => {
  const ks = randomBytes(KEY_LEN);
  const tabNonce = randomBytes(16);
  const sr = randomBytes(32);
  const t1 = await deriveTabKey(ks, tabNonce, sr);
  assert.equal(t1.length, KEY_LEN);
  assert.deepEqual(t1, await deriveTabKey(ks, tabNonce, sr));
  assert.ok(!bytesEqual(t1, await deriveTabKey(ks, randomBytes(16), sr))); // different tabNonce
  assert.ok(!bytesEqual(t1, await deriveTabKey(ks, tabNonce, randomBytes(32)))); // different serverRandom
  assert.ok(!bytesEqual(t1, await deriveTabKey(randomBytes(KEY_LEN), tabNonce, sr))); // different Ks
  assert.ok(!bytesEqual(t1, ks)); // a subkey, not Ks itself
});

test('deriveTabKey: recorded handshake params without Ks cannot reproduce the key', async () => {
  const ks = randomBytes(KEY_LEN);
  const tabNonce = randomBytes(16);
  const sr = randomBytes(32);
  const real = await deriveTabKey(ks, tabNonce, sr);
  // An attacker replaying the same recorded (tabNonce, serverRandom) but with
  // any other Ks guess gets a completely different key — nothing usable.
  const guess = await deriveTabKey(randomBytes(KEY_LEN), tabNonce, sr);
  assert.ok(!bytesEqual(real, guess));
  const guess2 = await deriveTabKey(await deriveSessionKey(randomBytes(KEY_LEN), randomBytes(KEY_LEN), randomBytes(32)), tabNonce, sr);
  assert.ok(!bytesEqual(real, guess2));
});

test('deriveTabKey: byte-ikm only (v9: the CryptoKey branch was removed)', async () => {
  const ks = randomBytes(KEY_LEN);
  const tabNonce = randomBytes(16);
  const sr = randomBytes(32);
  // raw bytes are the only ikm form — stability and sensitivity hold.
  assert.deepEqual(await deriveTabKey(ks, tabNonce, sr), await deriveTabKey(ks, tabNonce, sr));
  assert.ok(!bytesEqual(await deriveTabKey(ks, tabNonce, sr), await deriveTabKey(randomBytes(KEY_LEN), tabNonce, sr)));
});

// ---------------------------------------------------------------------------
// 11b. resume-proof key + canonical plaintext (REMOTE_PASSIVE_MITM_PLAN §6)
// ---------------------------------------------------------------------------

test('deriveResumeProofKey: domain-separated from login proof and direction keys', async () => {
  const ks = randomBytes(KEY_LEN);
  const kpResume = await deriveResumeProofKey(ks);
  assert.equal(kpResume.length, KEY_LEN);
  // Deterministic for the same Ks.
  assert.deepEqual(kpResume, await deriveResumeProofKey(ks));
  // Domain separation: a resume proof key is NOT the login proof key, NOT a
  // direction subkey and NOT Ks itself.
  assert.ok(!bytesEqual(kpResume, await deriveProofKey(ks)));
  const dirs = await deriveDirectionKeys(ks);
  assert.ok(!bytesEqual(kpResume, dirs.c2s));
  assert.ok(!bytesEqual(kpResume, dirs.s2c));
  assert.ok(!bytesEqual(kpResume, ks));
  // A different Ks yields a different resume proof key.
  assert.ok(!bytesEqual(kpResume, await deriveResumeProofKey(randomBytes(KEY_LEN))));
});

test('encodeResumeProofPlain: canonical, unambiguous, and round-trips through AEAD', async () => {
  const ks = randomBytes(KEY_LEN);
  const kp = await aeadKeyFromBytes(await deriveResumeProofKey(ks));
  const plain = encodeResumeProofPlain({
    op: 'resume',
    version: PROTOCOL_VERSION,
    sessionId: b64(randomSessionId()),
    tabNonce: b64(randomBytes(32)),
    challenge: b64(randomBytes(32)),
    serverRandom: b64(randomBytes(32)),
  });
  // NUL-joined UTF-8 string.
  const decoded = td.decode(plain);
  assert.ok(decoded.startsWith('resume\u0000'));
  const nonce = randomBytes(NONCE_LEN);
  const ct = await aeadEncrypt(kp, nonce, plain);
  const back = await aeadDecrypt(kp, nonce, ct);
  assert.deepEqual(back, plain);
  // A different field (e.g. op) changes every byte-string.
  const other = encodeResumeProofPlain({
    op: 'refresh',
    version: PROTOCOL_VERSION,
    sessionId: b64(randomSessionId()),
    tabNonce: b64(randomBytes(32)),
    challenge: b64(randomBytes(32)),
    serverRandom: b64(randomBytes(32)),
  });
  assert.ok(!bytesEqual(plain, other));
});

// ---------------------------------------------------------------------------
// 11c. rid-proof key + canonical plaintext (审查修复 F4: register-device
// possession proof) — and the client-compat refresh-proof primitives (F2)
// ---------------------------------------------------------------------------

test('deriveRidProofKey: domain-separated from every other proof key; deterministic per rid', async () => {
  const rid = randomBytes(32);
  const kpRid = await deriveRidProofKey(rid);
  assert.equal(kpRid.length, KEY_LEN);
  // Deterministic for the same rid.
  assert.deepEqual(kpRid, await deriveRidProofKey(rid));
  // A different rid yields a different key.
  assert.ok(!bytesEqual(kpRid, await deriveRidProofKey(randomBytes(32))));
  // Domain separation: NOT the login proof key, NOT the resume proof key, NOT
  // a direction subkey, NOT the refresh-proof key.
  assert.ok(!bytesEqual(kpRid, await deriveProofKey(rid)));
  assert.ok(!bytesEqual(kpRid, await deriveResumeProofKey(rid)));
  assert.ok(!bytesEqual(kpRid, await deriveRefreshProofKey(rid)));
  const dirs = await deriveDirectionKeys(rid);
  assert.ok(!bytesEqual(kpRid, dirs.c2s));
  assert.ok(!bytesEqual(kpRid, dirs.s2c));
});

test('encodeRidProofPlain: canonical and round-trips through AEAD; op is bound', async () => {
  const rid = randomBytes(32);
  const deviceId = b64(randomBytes(16));
  const kp = await aeadKeyFromBytes(await deriveRidProofKey(rid));
  const plain = encodeRidProofPlain({ op: 'rid-proof', version: PROTOCOL_VERSION, deviceId });
  const decoded = td.decode(plain);
  assert.ok(decoded.startsWith('rid-proof\u0000'), 'op domain is rid-proof');
  const nonce = randomBytes(NONCE_LEN);
  const ct = await aeadEncrypt(kp, nonce, plain);
  assert.deepEqual(await aeadDecrypt(kp, nonce, ct), plain);
  // A different op (e.g. a recorded device proof op) changes every byte-string.
  const other = encodeRidProofPlain({ op: 'refresh', version: PROTOCOL_VERSION, deviceId });
  assert.ok(!bytesEqual(plain, other));
});

test('refresh-proof primitives are CLIENT-COMPAT only (F2): present but the server no longer verifies them', async () => {
  const rid = randomBytes(32);
  const deviceId = b64(randomBytes(32));
  const kp = await aeadKeyFromBytes(await deriveRefreshProofKey(rid));
  assert.equal(kp.length, KEY_LEN);
  const plain = encodeRefreshProofPlain({ op: 'refresh', version: PROTOCOL_VERSION, deviceId, ridHex: Buffer.from(rid).toString('hex') });
  const nonce = randomBytes(NONCE_LEN);
  const ct = await aeadEncrypt(kp, nonce, plain);
  assert.deepEqual(await aeadDecrypt(kp, nonce, ct), plain);
  assert.ok(!bytesEqual(await deriveRefreshProofKey(rid), await deriveRidProofKey(rid)));
});

test('refresh envelope and device response use strict bound fields and separate keys', async () => {
  const ikm = randomBytes(KEY_LEN);
  const rid = randomBytes(32);
  const deviceId = b64(randomBytes(32));
  const sessionId = b64(randomSessionId());
  const challenge = b64(randomBytes(32));
  const refresh = b64(new Uint8Array(88));
  const ridHex = Buffer.from(rid).toString('hex');
  const plain = encodeRefreshEnvelopePlain({ op: 'refresh-envelope', version: PROTOCOL_VERSION, deviceId, sessionId, challenge, ridHex, refresh });
  const decoded = decodeRefreshEnvelopePlain(plain);
  assert.deepEqual(decoded, { op: 'refresh-envelope', version: PROTOCOL_VERSION, deviceId, sessionId, challenge, ridHex, refresh });
  const loginKey = await deriveRefreshEnvelopeKey(ikm, randomBytes(32));
  const responseKey = await deriveDeviceProofResponseKey(ikm);
  assert.ok(!bytesEqual(loginKey, responseKey));
  assert.throws(() => decodeRefreshEnvelopePlain(new TextEncoder().encode(`${decoded.op}\u0000${decoded.version}\u0000${deviceId}\u0000${sessionId}\u0000${challenge}\u0000${ridHex}\u0000${refresh}!`)));
});

// ---------------------------------------------------------------------------
// 12. login-proof payload serialization
// ---------------------------------------------------------------------------

test('jsonPayload/parsePayload round-trip for every payload type', () => {
  const fixtures = {
    req: { t: 'req', v: PROTOCOL_VERSION, url: '/api/dsh/example', method: 'GET' },
    res: { t: 'res', v: PROTOCOL_VERSION, ok: true, status: 200 },
    evt: { t: 'evt', v: PROTOCOL_VERSION, type: 'update', data: { n: 1 } },
    conf: { t: 'conf', v: PROTOCOL_VERSION, padding: 'off' },
    rot: { t: 'rot', v: PROTOCOL_VERSION, serverRandom: 'base64...' },
    close: { t: 'close', v: PROTOCOL_VERSION, reason: 'logout' },
  };
  for (const type of ['req', 'res', 'evt', 'conf', 'rot', 'close']) {
    const obj = fixtures[type];
    const bytes = jsonPayload(obj);
    assert.ok(bytes instanceof Uint8Array);
    assert.deepEqual(parsePayload(bytes), obj);
    // plaintext is valid UTF-8 JSON
    assert.deepEqual(JSON.parse(td.decode(bytes)), obj);
  }
});

test('jsonPayload/parsePayload: UTF-8 (Chinese/emoji) survives', () => {
  const obj = { t: 'evt', v: 1, text: '中文🔐 安全' };
  assert.deepEqual(parsePayload(jsonPayload(obj)), obj);
});

test('parsePayload: malformed JSON throws', () => {
  assert.throws(() => parsePayload(te.encode('{not json')));
  assert.throws(() => parsePayload(new Uint8Array([0xff, 0xfe, 0x00])));
});

// ---------------------------------------------------------------------------
// integration: full login derivation -> frame -> rotation (mirrors §5.1/§5.2)
// ---------------------------------------------------------------------------

test('integration: k -> Ks -> direction keys -> AEAD frame, then rotated key rejects old frame', async () => {
  const token = te.encode('demo-token');
  const loginSalt = randomBytes(16);
  const k = await pbkdf2(token, loginSalt, 10_000);
  const kp = await deriveProofKey(k);
  assert.ok(!bytesEqual(kp, k)); // k itself never participates in AEAD

  // server-side login produces a fresh ss and per-login salt
  const ss = randomBytes(32);
  const serverSalt = randomBytes(32);
  const Ks = await deriveSessionKey(k, ss, serverSalt);
  assert.equal(Ks.length, KEY_LEN);
  const { c2s, s2c } = await deriveDirectionKeys(Ks);
  // both peers hold the same direction subkeys; a c2s frame is encrypted by
  // the client and decrypted by the server with the c2s subkey.
  const clientKey = await aeadKeyFromBytes(c2s);
  const serverRecvKey = await aeadKeyFromBytes(c2s);
  const serverSendKey = await aeadKeyFromBytes(s2c);
  assert.ok(!bytesEqual(c2s, s2c));

  const sid = randomSessionId();
  const frame = await encodeFrame(clientKey, sid, DIR_C2S, 0, jsonPayload({ t: 'conf', v: 1 }));
  const back = await decodeFrame(serverRecvKey, frame);
  assert.equal(back.seq, 0);
  assert.deepEqual(parsePayload(back.payload), { t: 'conf', v: 1 });

  // response frame (server -> client, DIR_S2C) round-trips on the s2c subkey
  const resp = await encodeFrame(serverSendKey, sid, DIR_S2C, 0, jsonPayload({ t: 'res', v: 1, ok: true }));
  const respBack = await decodeFrame(serverSendKey, resp);
  assert.equal(respBack.dir, DIR_S2C);
  assert.deepEqual(parsePayload(respBack.payload), { t: 'res', v: 1, ok: true });

  // server-triggered rotation: old frames no longer open under the new key
  const sr = randomBytes(32);
  const Ks2 = await deriveRotatedKey(Ks, sr);
  const { c2s: c2s2 } = await deriveDirectionKeys(Ks2);
  const rotatedKey = await aeadKeyFromBytes(c2s2);
  await assertProtocolError(decodeFrame(rotatedKey, frame), 'mac');
  // grace: the pre-rotation subkey still opens it
  assert.equal((await decodeFrame(serverRecvKey, frame)).payload.length > 0, true);

  // same token, second login -> different Ks (per-login salt, v6)
  const KsSecond = await deriveSessionKey(k, randomBytes(32), randomBytes(32));
  assert.ok(!bytesEqual(KsSecond, Ks));
});

test('constants sanity: v9 iteration tiers + PROTOCOL_VERSION 2', () => {
  assert.equal(PBKDF2_ITERATIONS_DEFAULT, 600_000);
  assert.equal(PBKDF2_ITERATIONS_MIN, 300_000);
  assert.equal(PBKDF2_ITERATIONS_TOKEN, 100_000);
  assert.ok(PBKDF2_ITERATIONS_DEFAULT >= PBKDF2_ITERATIONS_MIN);
  assert.equal(PROTOCOL_VERSION, 2);
  assert.equal(HEADER_LEN, 21);
  assert.equal(SESSION_ID_LEN, 16);
  assert.equal(NONCE_LEN, 12);
});

test('v9 version isolation: a v1 (AES-GCM) frame cannot be decoded by the v2 (ChaCha) engine', async () => {
  // Construct a hand-made v1 frame exactly per the old wire spec: header(21B) ‖
  // AES-256-GCM(ct ‖ 16B tag). The v2 engine must reject it with a MAC error.
  const { createCipheriv } = await import('node:crypto');
  const key = randomBytes(KEY_LEN);
  const sid = randomSessionId();
  const seq = 7;
  const payload = randomBytes(24);
  const header = new Uint8Array(HEADER_LEN);
  header.set(sid, 0);
  header[SESSION_ID_LEN] = DIR_C2S;
  new DataView(header.buffer).setUint32(17, seq, false);
  const plain = new Uint8Array(4 + payload.length);
  new DataView(plain.buffer).setUint32(0, payload.length, false);
  plain.set(payload, 4);
  const cipher = createCipheriv('aes-256-gcm', key, seqNonce(seq));
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const v1Frame = new Uint8Array(HEADER_LEN + ct.length + tag.length);
  v1Frame.set(header, 0);
  v1Frame.set(new Uint8Array(ct), HEADER_LEN);
  v1Frame.set(new Uint8Array(tag), HEADER_LEN + ct.length);
  // The v2 ChaCha20-Poly1305 engine cannot authenticate this AES-GCM frame.
  await assertProtocolError(decodeFrame(key, v1Frame), 'mac');
});
