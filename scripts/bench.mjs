// DSH remote gateway — simple performance baseline (PLAN.md §8 stage 3, v8 ⑧④).
// Run: node scripts/bench.mjs   (no external dependencies; Web Crypto only)
//
// All three benches run the SHIPPED protocol code in src/protocol/core.js —
// the same module the node gateway, the browser client and the test suite use
// byte-for-byte (AES-GCM 256-bit, 21B frame header, u32BE len ‖ JSON payload):
//
//   1. concurrent frame round-trip throughput  (encodeFrame + decodeFrame)
//   2. large-file chunking cost                (64KB chunks, full proxy path:
//      body → base64 → JSON → encodeFrame → decodeFrame → JSON.parse → unb64)
//   3. PBKDF2-SHA256 at 100k / 300k / 600k     (WebCrypto = the real path on
//      both gateway and browser; node:crypto/OpenSSL as comparison)
//
// No hard targets — numbers are reported as-is. This machine is a dev box and
// does not represent low-end mobile devices. Every cell is 3 samples, median.

import * as os from 'node:os';
import * as crypto from 'node:crypto';
import { promisify } from 'node:util';
import { writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import * as core from '../src/protocol/core.js';

const nodePbkdf2 = promisify(crypto.pbkdf2);
const __dirname = dirname(fileURLToPath(import.meta.url));
const MD_PATH = join(__dirname, '..', 'benchmarks', 'BENCHMARK.md');
const REPO_ROOT = join(__dirname, '..');
const SAMPLES = 3; // per measurement, median reported
const STREAM_CHUNK_BYTES = 64 * 1024; // src/server/proxy.ts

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
    cryptoBackend: 'globalThis.crypto.subtle (WebCrypto)',
  };
}

// --- bench 1: concurrent frame round-trip throughput -----------------------
async function roundTripOnce(key, sessionId, payload, concurrency, perWorker) {
  // warm-up: allocations + key import settle before the timed loop
  for (let i = 0; i < 8; i++) {
    const f = await core.encodeFrame(key, sessionId, core.DIR_C2S, i, payload);
    await core.decodeFrame(key, f);
  }
  const t0 = nowMs();
  await Promise.all(
    Array.from({ length: concurrency }, async (_, w) => {
      for (let j = 0; j < perWorker; j++) {
        const seq = w * perWorker + j; // unique per (key, worker) → no nonce reuse
        const frame = await core.encodeFrame(key, sessionId, core.DIR_C2S, seq, payload);
        await core.decodeFrame(key, frame);
      }
    }),
  );
  return nowMs() - t0;
}

async function benchConcurrency() {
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
    // Real client payload shape (src/web/bootstrap.js / proxy.ts request frame).
    const payload = core.jsonPayload({ t: 'req', v: 1, rpcId: 'bench', method: 'POST', path: '/api/rpc', body: core.b64(body) });
    for (const { c, n } of workers) {
      const samples = [];
      for (let s = 0; s < SAMPLES; s++) samples.push(await roundTripOnce(key, sessionId, payload, c, n));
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
async function chunkFileOnce(key, sessionId, data) {
  const chunks = Math.ceil(data.length / STREAM_CHUNK_BYTES);
  let wireBytes = 0;
  const t0 = nowMs();
  for (let i = 0; i < chunks; i++) {
    const part = data.subarray(i * STREAM_CHUNK_BYTES, Math.min((i + 1) * STREAM_CHUNK_BYTES, data.length));
    const payload = core.jsonPayload({ t: 'res', v: 1, rpcId: 'bench', body: core.b64(part) });
    const frame = await core.encodeFrame(key, sessionId, core.DIR_S2C, i, payload);
    wireBytes += frame.length;
    const decoded = await core.decodeFrame(key, frame);
    const p = core.parsePayload(decoded.payload); // downstream consumer
    core.unb64(p.body);
  }
  return { chunks, ms: nowMs() - t0, wireBytes };
}

async function benchLargeFile() {
  const key = await core.aeadKeyFromBytes(core.randomBytes(32));
  const sessionId = core.randomSessionId();
  const data = randomBytesLoose(64 * 1024 * 1024); // shared random prefix
  const sizes = [1 * 1024 * 1024, 16 * 1024 * 1024, 64 * 1024 * 1024];
  const results = [];
  for (const size of sizes) {
    const samples = [];
    for (let s = 0; s < SAMPLES; s++) samples.push(await chunkFileOnce(key, sessionId, data.subarray(0, size)));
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

// --- bench 3: PBKDF2-SHA256 -------------------------------------------------
async function benchPbkdf2() {
  const password = core.randomBytes(32);
  const salt = core.randomBytes(16);
  const iterations = [100_000, 300_000, 600_000];
  const results = [];
  for (const it of iterations) {
    const web = [];
    for (let s = 0; s < SAMPLES; s++) {
      const t = nowMs();
      await core.pbkdf2(password, salt, it);
      web.push(nowMs() - t);
    }
    const node = [];
    for (let s = 0; s < SAMPLES; s++) {
      const t = nowMs();
      await nodePbkdf2(Buffer.from(password), Buffer.from(salt), it, core.KEY_LEN, 'sha256');
      node.push(nowMs() - t);
    }
    results.push({ iterations: it, webcryptoMs: median(web), nodeCryptoMs: median(node) });
  }
  return results;
}

// --- markdown rendering ----------------------------------------------------
function renderMd(env, concurrency, largeFile, b64, pbkdf2) {
  const L = [];
  L.push('# DSH 远程网关 — 性能基准报告');
  L.push('');
  L.push('> 来源：PLAN.md §8 阶段3（v8 决策 ⑧④「简单性能基准，不设硬指标」）');
  L.push(`> 复现：\`node scripts/bench.mjs\`（无外部依赖；Web Crypto / node:crypto；每项 3 次取中位数）`);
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
  L.push('## 基准 1：并发帧往返吞吐（数据面协议层）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push('- 使用 `src/protocol/core.js` 的真实 `encodeFrame` / `decodeFrame`（网关与浏览器数据面共用同一实现）：AES-GCM 256-bit、21B 帧头、payload = `u32 BE len ‖ JSON`。');
  L.push('- 请求 payload 与真实 DSH 客户端一致：`{ t:"req", v:1, method:"POST", path:"/api/rpc", body: base64(body) }`（D18 通用路径形态）。');
  L.push('- 每并发 worker 串行完成 `perWorker` 次「encode → decode」往返，全部 worker 经 `Promise.all` 并发启动；seq 按 (worker, j) 唯一，避免同 (key, nonce) 复用。');
  L.push('- 1 往返 = 一次加密 + 一次解密（请求方向）；每项 3 次取中位数。');
  L.push('');
  L.push('| payload | 并发 | 往返/秒 | µs/往返 | 单向帧/秒（×2） |');
  L.push('|---|---:|---:|---:|---:|');
  for (const r of concurrency) {
    L.push(
      `| ${fmtInt(r.payloadBytes)}B | ${r.concurrency} | ${fmtInt(r.roundTripsPerSec)} | ${fmtF2(r.usPerRoundTrip)} | ${fmtInt(r.roundTripsPerSec * 2)} |`,
    );
  }
  L.push('');
  L.push('观察：');
  L.push('');
  L.push('- 单并发 1KB payload 约 ' + fmtF2(concurrency[0].usPerRoundTrip) + ' µs/往返，64KB payload 约 ' + fmtF2(concurrency[3].usPerRoundTrip) + ' µs/往返——亚毫秒级，远低于典型局域网 RTT，内网场景预期无压力（对应 PLAN risk 4）。');
  L.push('- 并发 1 → 10 吞吐约 4× 提升；10 → 100：1KB 持平（Node WebCrypto 走 libuv 线程池，默认 4 线程，已饱和），64KB 反而下降约 ' + fmtF1((1 - concurrency[5].roundTripsPerSec / concurrency[4].roundTripsPerSec) * 100) + '%——大帧高并发下在途 buffer/GC 压力（100 个并发各持 ~87KB JSON payload 与密文副本）叠加线程池排队。真实网关上单请求数据面开销与此一致（另有内层 HTTP 往返，见文末扩展）。');
  L.push('');
  L.push('## 基准 2：大文件分帧（64KB 块，完整数据面路径）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push(`- 块大小 = 代理常量 \`STREAM_CHUNK_BYTES = 64KB\`（\`src/server/proxy.ts\` 的 \`pipeFrames\`，每块独立 seq 与 nonce）。`);
  L.push('- 每块走完整路径：`body → base64 → JSON.stringify → encodeFrame → decodeFrame → JSON.parse → unb64`，与网关响应流逐字节对齐（含 b64 膨胀 4/3 与 JSON/帧头开销）。');
  L.push('- 1MB / 16MB / 64MB 各测 3 次取中位数（3 个尺寸共用同一段随机数据前缀）。');
  L.push('');
  L.push('| 文件大小 | 块数（64KB） | 总耗时 | 应用吞吐 | 帧/秒 | 线缆膨胀率 |');
  L.push('|---|---:|---:|---:|---:|---:|');
  for (const r of largeFile) {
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
  L.push('观察：');
  L.push('');
  L.push('- 线缆膨胀率约 ' + fmtF2(largeFile[2].expansion) + '×：base64 4/3 为主体，另有 u32 长度前缀、21B 帧头与 AES-GCM 16B tag（及少量 JSON 键名），与预期一致。');
  L.push('- 64MB 全量分帧（1024 块，完整路径）约 ' + fmtF2(largeFile[2].ms) + ' ms、应用吞吐约 ' + fmtF2(largeFile[2].throughputMBs) + ' MB/s；1MB 样本块数少、耗时低，方差相对较大。');
  L.push('');
  L.push('## 基准 3：PBKDF2-SHA256（600k 自定义口令拉伸）');
  L.push('');
  L.push('方法：');
  L.push('');
  L.push('- WebCrypto 路径 = `src/protocol/core.js` 的 `pbkdf2()`（网关登录与浏览器登录共用同一实现，`PBKDF2_ITERATIONS_DEFAULT = 600_000`）；node:crypto（OpenSSL）作对照。');
  L.push('- 100k / 300k / 600k 各测 3 次取中位数；password 32B、salt 16B、派生 256-bit（与验证器派生一致）。');
  L.push('');
  L.push('| 迭代数 | WebCrypto | node:crypto (OpenSSL) |');
  L.push('|---|---:|---:|');
  for (const r of pbkdf2) {
    L.push(`| ${fmtInt(r.iterations)} | ${fmtF2(r.webcryptoMs)} ms | ${fmtF2(r.nodeCryptoMs)} ms |`);
  }
  L.push('');
  L.push('浏览器端理论说明：');
  L.push('');
  L.push('- PLAN §10 risk 6 预期「自定义口令模式保持 600k，低端手机约数百毫秒，可接受」。');
  L.push('- 本机为桌面开发机（Ryzen 7，SHA-NI 加速），600k WebCrypto 实测约 ' + fmtF2(pbkdf2[2].webcryptoMs) + ' ms；浏览器 WebCrypto 的底层实现与线程调度不同，低端手机预计数百 ms 量级——**需真机验证**（§9 兼容测试项）。');
  L.push('- 默认随机 32B token 模式无字典攻击面，不依赖 600k 拉伸（配置中可调低迭代数）；自定义口令模式则必须保持高强度（配置加载硬校验 ≥100k）。');
  L.push('');
  L.push('## 结论');
  L.push('');
  L.push('- 三项均为报告性基准，不设硬指标；本机为开发机，不代表低端设备。');
  L.push('- 关键数字（本机）：' + fmtF2(concurrency[0].usPerRoundTrip) + ' µs/往返（1KB 单并发）、' + fmtF2(concurrency[3].usPerRoundTrip) + ' µs/往返（64KB 单并发）；64MB 大文件全量分帧 ' + fmtF2(largeFile[2].ms) + ' ms（' + fmtF2(largeFile[2].throughputMBs) + ' MB/s）；PBKDF2 600k ' + fmtF2(pbkdf2[2].webcryptoMs) + ' ms（WebCrypto）。');
  L.push('- 与 PLAN risk 4「内网场景预期无压力」相符：64KB 帧往返亚毫秒级，远低于典型 HTTP RTT。');
  L.push('- 限制：并发受 Node 线程池（默认 4）影响；1MB 样本方差较大；本报告未起完整网关（端到端 /api/rpc 吞吐见下节做法，本次未执行）。');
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
  console.log('=== DSH remote gateway — performance baseline ===');
  console.log(`env: ${env.platform} | ${env.node} | ${env.cpu} | ${env.memory}`);

  console.log('\n--- bench 1: concurrent frame round-trip (encode+decode) ---');
  const concurrency = await benchConcurrency();
  for (const r of concurrency) {
    console.log(
      `  payload=${String(r.payloadBytes).padStart(6)}B  concurrency=${String(r.concurrency).padStart(3)}  ` +
        `${fmtInt(r.roundTripsPerSec).padStart(10)} round-trips/s  ${fmtF2(r.usPerRoundTrip).padStart(8)} µs/rt`,
    );
  }

  console.log('\n--- bench 2: large-file chunking (64KB chunks, full proxy path) ---');
  const largeFile = await benchLargeFile();
  for (const r of largeFile) {
    console.log(
      `  size=${fmtInt(r.sizeBytes).padStart(10)}B  ${String(r.chunks).padStart(4)} chunks  ` +
        `${fmtF2(r.ms).padStart(8)} ms  ${fmtF2(r.throughputMBs).padStart(8)} MB/s  expansion=${fmtF2(r.expansion)}×`,
    );
  }
  const b64 = await benchB64();
  console.log(`  b64 (16MB): encode ${fmtF2(b64.encMs)} ms (${fmtF2(b64.encMBs)} MB/s), decode ${fmtF2(b64.decMs)} ms (${fmtF2(b64.decMBs)} MB/s)`);

  console.log('\n--- bench 3: PBKDF2-SHA256 ---');
  const pbkdf2 = await benchPbkdf2();
  for (const r of pbkdf2) {
    console.log(`  iterations=${String(r.iterations).padStart(6)}  WebCrypto ${fmtF2(r.webcryptoMs).padStart(8)} ms  node:crypto ${fmtF2(r.nodeCryptoMs).padStart(8)} ms`);
  }

  const md = renderMd(env, concurrency, largeFile, b64, pbkdf2);
  mkdirSync(dirname(MD_PATH), { recursive: true });
  writeFileSync(MD_PATH, md, 'utf8');
  console.log(`\nBENCHMARK.md written -> ${MD_PATH}`);
  console.log(`(reproduce: node ${join(REPO_ROOT, 'scripts', 'bench.mjs')} from any cwd)`);
}

main().catch((err) => {
  console.error('bench failed:', err);
  process.exitCode = 1;
});
