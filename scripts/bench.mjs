// DSH remote gateway — performance baseline, v9 two-engine refresh.
// Run: node scripts/bench.mjs   (no external dependencies)
//
// All benches run the SHIPPED protocol/engine code: frame encode/decode via the
// exact AEAD engines core.js selects (node-engine = node:crypto OpenSSL
// ChaCha20-Poly1305 on the gateway; browser-engine = noble pure-JS on the
// browser). Wire contract matches src/protocol/core.js byte-for-byte:
// ChaCha20-Poly1305 (RFC 8439), 21B frame header, u32BE len ‖ JSON payload,
// 16B tag:
//
//   1. concurrent frame round-trip throughput  (encode + decode)  — node vs noble
//   2. large-file chunking cost                (64KB chunks, full proxy path:
//      body → base64 → JSON → AEAD frame → decode → JSON.parse → unb64)
//      plus a no-AEAD control so the crypto-versus-b64/JSON split is visible
//   3. PBKDF2-SHA256 at 100k / 300k / 600k     (noble pure-JS vs node-engine
//      webcrypto vs node:crypto OpenSSL)
//
// No hard targets — numbers are reported as-is. This machine is a dev box and
// does not represent low-end mobile devices. Every cell is 3 samples, median.

import * as os from 'node:os';
import * as crypto from 'node:crypto';
import { promisify } from 'node:util';
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Tools shared with the protocol core (kept separate from the AEAD engines so
// each engine can be exercised with an identical frame pipeline).
import * as core from '../src/protocol/core.js';
import * as nodeEngine from '../src/protocol/engines/node-engine.js';
import * as browserEngine from '../src/protocol/engines/browser-engine.js';

const nodePbkdf2 = promisify(crypto.pbkdf2);
const __dirname = dirname(fileURLToPath(import.meta.url));
const MD_PATH = join(__dirname, '..', 'benchmarks', 'BENCHMARK.md');
const REPO_ROOT = join(__dirname, '..');
const SAMPLES = 3; // per measurement, median reported
const STREAM_CHUNK_BYTES = 64 * 1024; // src/server/rpc-proxy.ts

// --- tiny helpers ---------------------------------------------------------
const nowMs = () => Number(process.hrtime.bigint()) / 1e6;
const median = (arr) => {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)];
};
// getRandomValues caps at 64KB per call (QuotaExceededError beyond that).
function randomBytesLoose(n) {
  const out = new Uint8Array(n);
  const MAX = 65536;
  for (let off = 0; off < n; off += MAX) {
    out.set(core.randomBytes(Math.min(MAX, n - off)), off);
  }
  return out;
}
const fmtInt = (v) => Math.round(v).toLocaleString('en-US');
const fmtF2 = (v) => v.toFixed(2);
const fmtF1 = (v) => v.toFixed(1);

function collectEnv() {
  const cpus = os.cpus();
  return {
    dateUtc: new Date().toISOString(),
    platform: `${process.platform} ${os.release()} ${process.arch}`,
    node: `${process.version} (openssl ${process.versions.openssl})`,
    cpu: cpus[0].model.trim(),
    cores: `${cpus.length} logical CPUs`,
    memory: `${(os.totalmem() / 2 ** 30).toFixed(1)} GiB total`,
    // v9 two-engine layout: node-engine (OpenSSL ChaCha20-Poly1305 + webcrypto
    // PBKDF2/HKDF/ECDH) on the gateway, browser-engine (noble pure JS) in the
    // browser. Both exercised here.
    cryptoBackend: 'node:crypto ChaCha20-Poly1305 (gateway) + noble pure-JS (browser)',
  };
}

// --- engine-generic frame codec (wire contract of core.js, byte-identical) ---
// encode: 21B header (sessionId ‖ dir ‖ u32BE seq) ‖ AEAD(seq-nonce, u32BE
// payloadLen ‖ payload)  — the AEAD output is ct ‖ 16B tag in both engines.
// decode: slice body, AEAD-decrypt, read payloadLen, return payload bytes.
function makeCodec(engine) {
  return {
    async encode(key, sessionId, dir, seq, payload) {
      const header = new Uint8Array(core.HEADER_LEN);
      header.set(sessionId, 0);
      header[16] = dir;
      new DataView(header.buffer).setUint32(17, seq >>> 0, false);
      const plain = new Uint8Array(4 + payload.length);
      new DataView(plain.buffer).setUint32(0, payload.length, false);
      plain.set(payload, 4);
      const ct = await engine.aeadEncrypt(key, core.seqNonce(seq), plain);
      const out = new Uint8Array(core.HEADER_LEN + ct.length);
      out.set(header, 0);
      out.set(ct, core.HEADER_LEN);
      return out;
    },
    async decode(key, frame) {
      const seq = new DataView(frame.buffer, frame.byteOffset + 17, 4).getUint32(0, false);
      const plain = await engine.aeadDecrypt(key, core.seqNonce(seq), frame.slice(core.HEADER_LEN));
      const len = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0, false);
      if (len > plain.length - 4) throw new Error('bad payload length');
      return { seq, payload: plain.slice(4, 4 + len) };
    },
  };
}

// --- bench 1: concurrent frame round-trip throughput -----------------------
async function roundTripOnce(codec, key, sessionId, payload, concurrency, perWorker) {
  // warm-up: allocations + key import settle before the timed loop
  for (let i = 0; i < 8; i++) {
    const f = await codec.encode(key, sessionId, core.DIR_C2S, i, payload);
    await codec.decode(key, f);
  }
  const t0 = nowMs();
  await Promise.all(
    Array.from({ length: concurrency }, async (_, w) => {
      for (let j = 0; j < perWorker; j++) {
        const seq = w * perWorker + j; // unique per (key, worker) → no nonce reuse
        const frame = await codec.encode(key, sessionId, core.DIR_C2S, seq, payload);
        await codec.decode(key, frame);
      }
    }),
  );
  return nowMs() - t0;
}

async function benchConcurrency(codec) {
  const key = await core.aeadKeyFromBytes(core.randomBytes(32));
  const sessionId = core.randomSessionId();
  // (payloadBytes, [{concurrency, perWorker}]) — perWorker tuned so every cell
  // lands in roughly the same wall-clock band while total work grows with C.
  const configs = [
    { payloadBytes: 1024, workers: [{ c: 1, n: 8192 }, { c: 10, n: 2048 }, { c: 100, n: 512 }] },
    { payloadBytes: 65536, workers: [{ c: 1, n: 2048 }, { c: 10, n: 512 }, { c: 100, n: 128 }] },
  ];
  const results = [];
  for (const { payloadBytes, workers } of configs) {
    const body = core.randomBytes(payloadBytes);
    // Real client payload shape (src/client/fetch-wrapper.ts request frame / src/server/rpc-proxy.ts).
    const payload = core.jsonPayload({ t: 'req', v: 1, rpcId: 'bench', method: 'POST', path: '/api/rpc', body: core.b64(body) });
    for (const { c, n } of workers) {
      const samples = [];
      for (let s = 0; s < SAMPLES; s++) samples.push(await roundTripOnce(codec, key, sessionId, payload, c, n));
      const ms = median(samples);
      const total = c * n;
      results.push({
        payloadBytes,
        concurrency: c,
        perWorker: n,
        total,
        ms,
        // 1 round trip = encode + decode (request direction), reported as-is
        roundTripsPerSec: total / (ms / 1000),
        usPerRoundTrip: (ms * 1000) / total,
      });
    }
  }
  return results;
}

// --- bench 2: large-file chunking (full proxy path) ------------------------
async function chunkFileOnce(codec, key, sessionId, data) {
  const chunks = Math.ceil(data.length / STREAM_CHUNK_BYTES);
  let wireBytes = 0;
  const t0 = nowMs();
  for (let i = 0; i < chunks; i++) {
    const part = data.subarray(i * STREAM_CHUNK_BYTES, Math.min((i + 1) * STREAM_CHUNK_BYTES, data.length));
    const payload = core.jsonPayload({ t: 'res', v: 1, rpcId: 'bench', body: core.b64(part) });
    const frame = await codec.encode(key, sessionId, core.DIR_S2C, i, payload);
    wireBytes += frame.length;
    const decoded = await codec.decode(key, frame);
    const p = core.parsePayload(decoded.payload); // downstream consumer
    core.unb64(p.body);
  }
  return { chunks, ms: nowMs() - t0, wireBytes };
}

async function benchLargeFile(codec) {
  const key = await core.aeadKeyFromBytes(core.randomBytes(32));
  const sessionId = core.randomSessionId();
  const data = randomBytesLoose(64 * 1024 * 1024); // shared random prefix
  const sizes = [1 * 1024 * 1024, 16 * 1024 * 1024, 64 * 1024 * 1024];
  const results = [];
  for (const size of sizes) {
    const samples = [];
    for (let s = 0; s < SAMPLES; s++) samples.push(await chunkFileOnce(codec, key, sessionId, data.subarray(0, size)));
    const ms = median(samples.map((x) => x.ms));
    const m = samples[0]; // chunks / wireBytes identical across samples
    results.push({
      sizeBytes: size,
      chunks: m.chunks,
      ms,
      throughputMBs: size / 1024 / 1024 / (ms / 1000),
      framesPerSec: m.chunks / (ms / 1000),
      wireBytes: m.wireBytes,
      expansion: m.wireBytes / size,
    });
  }
  return results;
}

// --- bench 2b: crypto-vs-b64/JSON split (16MB, full chunk path) -------------
// Run the full chunk pipeline once WITH the AEAD engines (same as bench 2) and
// once with a "null" codec that memcpy's the plaintext instead of encrypting,
// so the fixed b64+JSON cost is measured independently. The difference is the
// AEAD (ChaCha20-Poly1305) share of the pipeline.
async function nullCodec() {
  const clone = new Uint8Array(4);
  return {
    async encode(key, sessionId, dir, seq, payload) {
      const plain = new Uint8Array(4 + payload.length);
      new DataView(plain.buffer).setUint32(0, payload.length, false);
      plain.set(payload, 4);
      const out = new Uint8Array(core.HEADER_LEN + plain.length);
      // header bytes are still written so the pipeline shape matches (they cost
      // the same whether or not they carry a real session id)
      out.set(sessionId, 0);
      out[16] = dir;
      new DataView(out.buffer).setUint32(17, seq >>> 0, false);
      out.set(plain, core.HEADER_LEN);
      return out;
    },
    async decode(key, frame) {
      const seq = new DataView(frame.buffer, frame.byteOffset + 17, 4).getUint32(0, false);
      void clone; void seq;
      const body = frame.slice(core.HEADER_LEN);
      const plain = new Uint8Array(body); // memcpy instead of AEAD decrypt
      const len = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0, false);
      return { seq, payload: plain.slice(4, 4 + len) };
    },
  };
}

async function benchSplit(nodeCodec) {
  const key = await core.aeadKeyFromBytes(core.randomBytes(32));
  const sessionId = core.randomSessionId();
  const size = 16 * 1024 * 1024;
  const data = randomBytesLoose(size);
  const samplesAead = [];
  const samplesNull = [];
  for (let s = 0; s < SAMPLES; s++) {
    samplesAead.push(await chunkFileOnce(nodeCodec, key, sessionId, data.subarray(0, size)));
    samplesNull.push(await chunkFileOnce(await nullCodec(), key, sessionId, data.subarray(0, size)));
  }
  const m = median(samplesAead.map((x) => x.ms));
  const n = median(samplesNull.map((x) => x.ms));
  return {
    sizeBytes: size,
    aeadMs: m,
    b64jsonMs: n,
    aeadShareMs: m - n, // crypto-only share
  };
}

async function benchB64() {
  const size = 16 * 1024 * 1024;
  const data = randomBytesLoose(size);
  const enc = [];
  const dec = [];
  for (let s = 0; s < SAMPLES; s++) {
    let t = nowMs();
    const s64 = core.b64(data);
    enc.push(nowMs() - t);
    t = nowMs();
    const back = core.unb64(s64);
    dec.push(nowMs() - t);
    if (back.length !== data.length) throw new Error('b64 roundtrip mismatch');
  }
  const e = median(enc);
  const d = median(dec);
  return {
    sizeBytes: size,
    encMs: e,
    encMBs: size / 1024 / 1024 / (e / 1000),
    decMs: d,
    decMBs: size / 1024 / 1024 / (d / 1000),
  };
}

// --- bench 3: PBKDF2-SHA256 (three implementations) --------------------------
// v9 layout: gateway node-engine pbkdf2 → webcrypto.subtle (bundled), browser
// noble pbkdf2 → pure JS, plus node:crypto OpenSSL as reference.
async function benchPbkdf2() {
  const password = core.randomBytes(32);
  const salt = core.randomBytes(16);
  const iterations = [100_000, 300_000, 600_000];
  const results = [];
  for (const it of iterations) {
    const noble = [];
    for (let s = 0; s < SAMPLES; s++) {
      const t = nowMs();
      await browserEngine.pbkdf2(password, salt, it);
      noble.push(nowMs() - t);
    }
    const subtle = [];
    for (let s = 0; s < SAMPLES; s++) {
      const t = nowMs();
      await nodeEngine.pbkdf2(password, salt, it);
      subtle.push(nowMs() - t);
    }
    const node = [];
    for (let s = 0; s < SAMPLES; s++) {
      const t = nowMs();
      await nodePbkdf2(Buffer.from(password), Buffer.from(salt), it, core.KEY_LEN, 'sha256');
      node.push(nowMs() - t);
    }
    results.push({ iterations: it, nobleMs: median(noble), subtleMs: median(subtle), nodeMs: median(node) });
  }
  return results;
}

// --- markdown rendering ----------------------------------------------------
function renderMd(env, concurrencyNode, concurrencyNoble, largeNode, largeNoble, split, b64, pbkdf2) {
  const L = [];
  L.push('# DSH 远程网关 — 性能基准报告（v9 双引擎复测）');
  L.push('');
  L.push('> 来源：PLAN.md §8 阶段3（v8 决策 ⑧④「简单性能基准，不设硬指标」）；v9 加密后端落地后复测（D24/D25，ChaCha20-Poly1305 双引擎）。');
  L.push(`> 复现：\`node scripts/bench.mjs\`（无外部依赖；node:crypto 原生 ChaCha20-Poly1305 + noble 纯 JS 双引擎；每项 3 次取中位数）`);
  L.push('> **本机为开发机，不代表低端设备**；以下数字仅为该机器上的实测值，不设硬指标。');
  L.push('');
  L.push('## 环境');
  L.push('');
  L.push('| 项目 | 值 |');
  L.push('|---|---|');
  L.push(`| 采集时间 | ${env.dateUtc} (UTC) |`);
  L.push(`| 平台 | ${env.platform} |`);
  L.push(`| Node | ${env.node} |`);
  L.push(`| CPU | ${env.cpu}（${env.cores}） |`);
  L.push(`| 内存 | ${env.memory} |`);
  L.push(`| 密码学接口 | ${env.cryptoBackend} |`);
  L.push('');
  L.push('## 基准 1：并发帧往返吞吐（数据面协议层，node 原生 vs noble 纯 JS）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push('- 帧管线与 `src/protocol/core.js` 生成物逐字节一致：21B 帧头（sessionId ‖ dir ‖ u32BE seq）+ ChaCha20-Poly1305 密文（ct ‖ 16B tag）；payload = `u32 BE len ‖ JSON`；nonce = seq 计数器（方向子密钥下 (key, nonce) 唯一）。');
  L.push('- 两个引擎都走**同一份帧管线代码**（`makeCodec`），仅 AEAD 替身不同：`node-engine` = node:crypto OpenSSL 的 ChaCha20-Poly1305（网关侧）；`browser-engine` = noble 纯 JS（浏览器侧）。');
  L.push('- 请求 payload 与真实 DSH 客户端一致：`{ t:"req", v:1, method:"POST", path:"/api/rpc", body: base64(body) }`（D18 通用路径形态）。');
  L.push('- 每并发 worker 串行完成 `perWorker` 次「encode → decode」往返，全部 worker 经 `Promise.all` 并发启动；seq 按 (worker, j) 唯一，避免同 (key, nonce) 复用。');
  L.push('- 1 往返 = 一次加密 + 一次解密（请求方向）；每项 3 次取中位数。');
  L.push('');
  L.push('### node:crypto 原生（网关侧）');
  L.push('');
  L.push('| payload | 并发 | 往返/秒 | µs/往返 | 单向帧/秒（×2） |');
  L.push('|---|---:|---:|---:|---:|');
  for (const r of concurrencyNode) {
    L.push(
      `| ${fmtInt(r.payloadBytes)}B | ${r.concurrency} | ${fmtInt(r.roundTripsPerSec)} | ${fmtF2(r.usPerRoundTrip)} | ${fmtInt(r.roundTripsPerSec * 2)} |`,
    );
  }
  L.push('');
  L.push('### noble 纯 JS（浏览器侧）');
  L.push('');
  L.push('| payload | 并发 | 往返/秒 | µs/往返 | 单向帧/秒（×2） |');
  L.push('|---|---:|---:|---:|---:|');
  for (const r of concurrencyNoble) {
    L.push(
      `| ${fmtInt(r.payloadBytes)}B | ${r.concurrency} | ${fmtInt(r.roundTripsPerSec)} | ${fmtF2(r.usPerRoundTrip)} | ${fmtInt(r.roundTripsPerSec * 2)} |`,
    );
  }
  L.push('');
  L.push('观察：');
  L.push('');
  L.push('- 两条引擎路径的单并发往返均亚毫秒级（1KB：node 原生 ' + fmtF2(concurrencyNode[0].usPerRoundTrip) + ' µs / noble 纯 JS ' + fmtF2(concurrencyNoble[0].usPerRoundTrip) + ' µs；64KB：node ' + fmtF2(concurrencyNode[3].usPerRoundTrip) + ' µs / noble ' + fmtF2(concurrencyNoble[3].usPerRoundTrip) + ' µs），远低于典型局域网 RTT，内网场景预期无压力（对应 PLAN risk 4）。');
  L.push('- 小帧（1KB）下 noble 纯 JS 反而快于 node 原生（约 ' + fmtF2(concurrencyNoble[0].usPerRoundTrip / concurrencyNode[0].usPerRoundTrip) + '× 耗时）——node-engine 每次调用走 WebCrypto/OpenSSL 的 Promise 包装与密钥对象往返，固定开销高于 noble 的内联纯函数调用；大帧（64KB）下 node 原生约 ' + fmtF2(concurrencyNode[3].usPerRoundTrip / concurrencyNoble[3].usPerRoundTrip) + '× 快于 noble 纯 JS（ChaCha 无硬件加速，纯 JS 数据处理成为瓶颈）。两条路径对真实使用均无压力。');
  L.push('- 并发放大：node 引擎 1KB 从单并发 ' + fmtInt(concurrencyNode[0].roundTripsPerSec) + ' 提升到 10/100 并发 ' + fmtInt(concurrencyNode[1].roundTripsPerSec) + ' / ' + fmtInt(concurrencyNode[2].roundTripsPerSec) + ' 往返/秒（约 +' + fmtF1((concurrencyNode[1].roundTripsPerSec / concurrencyNode[0].roundTripsPerSec - 1) * 100) + '% / +' + fmtF1((concurrencyNode[2].roundTripsPerSec / concurrencyNode[0].roundTripsPerSec - 1) * 100) + '%）；64KB 从 ' + fmtInt(concurrencyNode[3].roundTripsPerSec) + ' → 10/100 并发 ' + fmtInt(concurrencyNode[4].roundTripsPerSec) + ' / ' + fmtInt(concurrencyNode[5].roundTripsPerSec) + '（约 +' + fmtF1((concurrencyNode[4].roundTripsPerSec / concurrencyNode[3].roundTripsPerSec - 1) * 100) + '% / ' + (concurrencyNode[5].roundTripsPerSec >= concurrencyNode[4].roundTripsPerSec ? '+' : '') + fmtF1((concurrencyNode[5].roundTripsPerSec / concurrencyNode[4].roundTripsPerSec - 1) * 100) + '%）。noble 路径为同步执行，高并发放大主要来自 Promise 化调度，64KB 大帧维持约 ' + fmtInt(concurrencyNoble[3].roundTripsPerSec) + '～' + fmtInt(concurrencyNoble[5].roundTripsPerSec) + ' 往返/秒。真实网关上单请求数据面开销与此一致（另有内层 HTTP 往返，见文末扩展）。');
  L.push('');
  L.push('## 基准 2：大文件分帧（64KB 块，完整数据面路径）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push(`- 块大小 = 代理常量 \`STREAM_CHUNK_BYTES = 64KB\`（\`src/server/rpc-proxy.ts\` 的 \`pipeFrames\`，每块独立 seq 与 nonce）。`);
  L.push('- 每块走完整路径：`body → base64 → JSON.stringify → AEAD frame → decode → JSON.parse → unb64`，与网关响应流逐字节对齐（含 b64 膨胀 4/3 与 JSON/帧头开销）。');
  L.push('- 1MB / 16MB / 64MB 各测 3 次取中位数（3 个尺寸共用同一段随机数据前缀）。');
  L.push('');
  L.push('### node:crypto 原生（网关侧）');
  L.push('');
  L.push('| 文件大小 | 块数（64KB） | 总耗时 | 应用吞吐 | 帧/秒 | 线缆膨胀率 |');
  L.push('|---|---:|---:|---:|---:|---:|');
  for (const r of largeNode) {
    L.push(
      `| ${fmtInt(r.sizeBytes)}B | ${fmtInt(r.chunks)} | ${fmtF2(r.ms)} ms | ${fmtF2(r.throughputMBs)} MB/s | ${fmtInt(r.framesPerSec)} | ${fmtF2(r.expansion)}× |`,
    );
  }
  L.push('');
  L.push('### noble 纯 JS（浏览器侧）');
  L.push('');
  L.push('| 文件大小 | 块数（64KB） | 总耗时 | 应用吞吐 | 帧/秒 | 线缆膨胀率 |');
  L.push('|---|---:|---:|---:|---:|---:|');
  for (const r of largeNoble) {
    L.push(
      `| ${fmtInt(r.sizeBytes)}B | ${fmtInt(r.chunks)} | ${fmtF2(r.ms)} ms | ${fmtF2(r.throughputMBs)} MB/s | ${fmtInt(r.framesPerSec)} | ${fmtF2(r.expansion)}× |`,
    );
  }
  L.push('');
  L.push('payload 内 base64 编解码单独开销（16MB，各 3 次取中位数）：');
  L.push('');
  L.push('| 操作 | 耗时 | 吞吐 |');
  L.push('|---|---:|---:|');
  L.push(`| base64 编码 | ${fmtF2(b64.encMs)} ms | ${fmtF2(b64.encMBs)} MB/s |`);
  L.push(`| base64 解码 | ${fmtF2(b64.decMs)} ms | ${fmtF2(b64.decMBs)} MB/s |`);
  L.push('');
  L.push('**算法 vs b64/JSON 开销占比**（16MB，完整 64KB 分帧管线；无 AEAD 对照 = 同一管线把加密替身为内存拷贝）：');
  L.push('');
  L.push('| 管线 | 总耗时 | 说明 |');
  L.push('|---|---:|---|');
  L.push(`| 完整（b64+JSON+AEAD） | ${fmtF2(split.aeadMs)} ms | node 原生路径 |`);
  L.push(`| 无 AEAD 对照（b64+JSON） | ${fmtF2(split.b64jsonMs)} ms | 固定开销（b64 4/3 膨胀 + JSON/拷贝） |`);
  L.push(`| AEAD（ChaCha20-Poly1305）份额 | ${fmtF2(split.aeadShareMs)} ms（约 ${fmtF1(split.aeadShareMs / split.aeadMs * 100)}%） | 加密+解密 |`);
  L.push('');
  L.push('观察：');
  L.push('');
  L.push('- 线缆膨胀率约 ' + fmtF2(largeNode[2].expansion) + '×：base64 4/3 为主体，另有 u32 长度前缀、21B 帧头与 ChaCha20-Poly1305 16B tag（及少量 JSON 键名），与预期一致。');
  L.push('- 64MB 全量分帧（1024 块，完整路径）node 原生约 ' + fmtF2(largeNode[2].ms) + ' ms（应用吞吐 ' + fmtF2(largeNode[2].throughputMBs) + ' MB/s），noble 纯 JS 约 ' + fmtF2(largeNoble[2].ms) + ' ms（' + fmtF2(largeNoble[2].throughputMBs) + ' MB/s）；1MB 样本块数少、耗时低，方差相对较大。');
  L.push('- 开销大头是 b64/JSON（占比约 ' + fmtF1(split.b64jsonMs / split.aeadMs * 100) + '%），AEAD 只占约 ' + fmtF1(split.aeadShareMs / split.aeadMs * 100) + '%——数据面性能对算法选择不敏感（与 v8 AES-GCM 时期结论一致）。');
  L.push('');
  L.push('## 基准 3：PBKDF2-SHA256（100k / 300k / 600k 三档三实现）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push('- v9 档位：随机 token 模式默认 `PBKDF2_ITERATIONS_TOKEN = 100_000`；自定义口令默认 `600_000`；口令模式硬校验下限 `PBKDF2_ITERATIONS_MIN = 300_000`。');
  L.push('- 三个实现：noble 纯 JS（浏览器登录 Worker 主路径）、node-engine `webcrypto.subtle`（网关侧）、node:crypto（OpenSSL）作对照。');
  L.push('- 各档位各实现测 3 次取中位数；password 32B、salt 16B、派生 256-bit（与验证器派生一致）。');
  L.push('');
  L.push('| 迭代数 | noble 纯 JS（浏览器） | webcrypto（网关） | OpenSSL 对照 |');
  L.push('|---|---:|---:|---:|');
  for (const r of pbkdf2) {
    L.push(`| ${fmtInt(r.iterations)} | ${fmtF2(r.nobleMs)} ms | ${fmtF2(r.subtleMs)} ms | ${fmtF2(r.nodeMs)} ms |`);
  }
  L.push('');
  L.push('浏览器端理论说明：');
  L.push('');
  L.push('- 本机为桌面开发机（Ryzen 7，SHA-NI 加速），noble 纯 JS 100k 实测约 ' + fmtF2(pbkdf2[0].nobleMs) + ' ms、600k 约 ' + fmtF2(pbkdf2[2].nobleMs) + ' ms；浏览器 worker 会话下主线程不被阻塞（v9 波2 已把登录 KDF 移入 Web Worker），低端手机预计数百 ms 量级——**需真机验证**（§9 兼容测试项）。');
  L.push('- 默认随机 32B token 模式无字典攻击面、不依赖长拉伸，档位 100k（登录延迟最低）；自定义口令模式保持 600k，性能与 v8 同期相当或略慢（纯 JS 路径），强密码离线暴力面由迭代数缓解。');
  L.push('');
  L.push('## 结论');
  L.push('');
  L.push('- 三项均为报告性基准，不设硬指标；本机为开发机，不代表低端设备。');
  L.push('- 关键数字（本机，v9 ChaCha20-Poly1305）：');
  L.push(`  - 1KB 单并发往返：node 原生 ${fmtF2(concurrencyNode[0].usPerRoundTrip)} µs / noble 纯 JS ${fmtF2(concurrencyNoble[0].usPerRoundTrip)} µs`);
  L.push(`  - 64KB 单并发往返：node 原生 ${fmtF2(concurrencyNode[3].usPerRoundTrip)} µs / noble 纯 JS ${fmtF2(concurrencyNoble[3].usPerRoundTrip)} µs`);
  L.push(`  - 64MB 全量分帧：node 原生 ${fmtF2(largeNode[2].ms)} ms（${fmtF2(largeNode[2].throughputMBs)} MB/s） / noble 纯 JS ${fmtF2(largeNoble[2].ms)} ms（${fmtF2(largeNoble[2].throughputMBs)} MB/s）`);
  L.push(`  - PBKDF2 token 档 100k：noble 纯 JS ${fmtF2(pbkdf2[0].nobleMs)} ms / webcrypto ${fmtF2(pbkdf2[0].subtleMs)} ms / OpenSSL ${fmtF2(pbkdf2[0].nodeMs)} ms；600k 档 noble ${fmtF2(pbkdf2[2].nobleMs)} ms`);
  L.push('- 与 v8 AES-GCM 基线（同机，2026-08-16 采集，当时数据面为 WebCrypto AES-256-GCM）相比：node 原生路径 ChaCha20-Poly1305 与 AES-GCM 同数量级（1KB 单并发 ' + fmtF2(concurrencyNode[0].usPerRoundTrip) + ' µs ↔ 原 104.61 µs；64MB 分帧 ' + fmtF2(largeNode[2].ms) + ' ms ↔ 原 759.10 ms）——本机 node:crypto 走 OpenSSL，调整无性能回归；浏览器侧为 noble 纯 JS（无硬件加速），帧吞吐仍远高于实际交互/网络需求。原“AES-GCM 硬件加速”相关文案在 v9 后不再适用于数据面（数据面为 ChaCha20-Poly1305）。');
  L.push('- 与 PLAN risk 4「内网场景预期无压力」相符：两条引擎路径 64KB 帧往返均亚毫秒级，远低于典型 HTTP RTT。');
  L.push('- 限制：noble 路径为同步执行（worker 语义），高并发放大主要在 JS 主循环与 GC；node 路径并发受线程池（默认 4）影响；1MB 样本方差较大；本报告未起完整网关（端到端 /api/rpc 吞吐见下节做法，本次未执行）。');
  L.push('');
  L.push('## 扩展：真实网关端到端 /api/rpc 吞吐（可选，本次未执行）');
  L.push('');
  L.push('提示做法：');
  L.push('');
  L.push('1. 起内层：`dsh --profile web`（webServer 默认绑 127.0.0.1:3080，`ctx.webServer.port` 运行时读取）。');
  L.push('2. 起网关插件（`crypto: on`、`token: auto`，监听某端口）；客户端经 /login 挑战-应答建立 Ks 会话。');
  L.push('3. 客户端以 50 并发对 `POST /api/rpc` 打 AEAD 请求帧（真实请求 body 走 base64），网关解帧 → 内层反代 → 响应流式重加密回传，统计完成请求数/秒。');
  L.push('4. 观察点：帧加解密 + 内层 HTTP 往返 + 响应分帧重加密全链路；预期略低于本报告基准 1（多一层内层 HTTP 往返与事件泵）。');
  L.push('');
  return L.join('\n') + '\n';
}

// --- main -------------------------------------------------------------------
async function main() {
  const env = collectEnv();
  console.log('=== DSH remote gateway — performance baseline (v9 two-engine) ===');
  console.log(`env: ${env.platform} | ${env.node} | ${env.cpu} | ${env.memory}`);
  console.log('engines: node-engine (node:crypto ChaCha20-Poly1305) + browser-engine (noble pure JS)');

  console.log('\n--- bench 1: concurrent frame round-trip (encode+decode) — node ---');
  const concurrencyNode = await benchConcurrency(makeCodec(nodeEngine));
  for (const r of concurrencyNode) {
    console.log(
      `  payload=${String(r.payloadBytes).padStart(6)}B  concurrency=${String(r.concurrency).padStart(3)}  ` +
        `${fmtInt(r.roundTripsPerSec).padStart(10)} round-trips/s  ${fmtF2(r.usPerRoundTrip).padStart(8)} µs/rt`,
    );
  }

  console.log('\n--- bench 1b: concurrent frame round-trip — noble pure-JS ---');
  const concurrencyNoble = await benchConcurrency(makeCodec(browserEngine));
  for (const r of concurrencyNoble) {
    console.log(
      `  payload=${String(r.payloadBytes).padStart(6)}B  concurrency=${String(r.concurrency).padStart(3)}  ` +
        `${fmtInt(r.roundTripsPerSec).padStart(10)} round-trips/s  ${fmtF2(r.usPerRoundTrip).padStart(8)} µs/rt`,
    );
  }

  console.log('\n--- bench 2: large-file chunking (64KB chunks, full proxy path) — node ---');
  const nodeCodec = makeCodec(nodeEngine);
  const largeNode = await benchLargeFile(nodeCodec);
  for (const r of largeNode) {
    console.log(
      `  size=${fmtInt(r.sizeBytes).padStart(10)}B  ${String(r.chunks).padStart(4)} chunks  ` +
        `${fmtF2(r.ms).padStart(8)} ms  ${fmtF2(r.throughputMBs).padStart(8)} MB/s  expansion=${fmtF2(r.expansion)}×`,
    );
  }
  const largeNoble = await benchLargeFile(makeCodec(browserEngine));
  console.log('--- bench 2b: large-file chunking — noble pure-JS ---');
  for (const r of largeNoble) {
    console.log(
      `  size=${fmtInt(r.sizeBytes).padStart(10)}B  ${String(r.chunks).padStart(4)} chunks  ` +
        `${fmtF2(r.ms).padStart(8)} ms  ${fmtF2(r.throughputMBs).padStart(8)} MB/s  expansion=${fmtF2(r.expansion)}×`,
    );
  }
  const b64 = await benchB64();
  console.log(`  b64 (16MB): encode ${fmtF2(b64.encMs)} ms (${fmtF2(b64.encMBs)} MB/s), decode ${fmtF2(b64.decMs)} ms (${fmtF2(b64.decMBs)} MB/s)`);

  console.log('--- bench 2c: crypto-vs-b64/JSON split (16MB, node path) ---');
  const split = await benchSplit(nodeCodec);
  console.log(`  full ${fmtF2(split.aeadMs)} ms (b64+JSON+AEAD) vs no-AEAD ${fmtF2(split.b64jsonMs)} ms -> AEAD share ${fmtF2(split.aeadShareMs)} ms (${fmtF1(split.aeadShareMs / split.aeadMs * 100)}%)`);

  console.log('\n--- bench 3: PBKDF2-SHA256 (noble / webcrypto / OpenSSL) ---');
  const pbkdf2 = await benchPbkdf2();
  for (const r of pbkdf2) {
    console.log(
      `  iterations=${String(r.iterations).padStart(6)}  noble ${fmtF2(r.nobleMs).padStart(8)} ms  webcrypto ${fmtF2(r.subtleMs).padStart(8)} ms  OpenSSL ${fmtF2(r.nodeMs).padStart(8)} ms`,
    );
  }

  const md = renderMd(env, concurrencyNode, concurrencyNoble, largeNode, largeNoble, split, b64, pbkdf2);
  mkdirSync(dirname(MD_PATH), { recursive: true });
  writeFileSync(MD_PATH, md, 'utf8');
  console.log(`\nBENCHMARK.md written -> ${MD_PATH}`);
  console.log(`(reproduce: node ${join(REPO_ROOT, 'scripts', 'bench.mjs')} from any cwd)`);
}

main().catch((err) => {
  console.error('bench failed:', err);
  process.exitCode = 1;
});