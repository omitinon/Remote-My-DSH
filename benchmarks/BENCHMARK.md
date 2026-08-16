# DSH 远程网关 — 性能基准报告

> 来源：PLAN.md §8 阶段3（v8 决策 ⑧④「简单性能基准，不设硬指标」）
> 复现：`node scripts/bench.mjs`（无外部依赖；Web Crypto / node:crypto；每项 3 次取中位数）
> **本机为开发机，不代表低端设备**；以下数字仅为该机器上的实测值，不设硬指标。

## 环境

| 项目 | 值 |
|---|---|
| 采集时间 | 2026-08-16T09:50:15.177Z (UTC) |
| 平台 | win32 10.0.19045 x64 |
| Node | v24.19.0 (openssl 3.5.7) |
| CPU | AMD Ryzen 7 5700X 8-Core Processor（16 logical CPUs） |
| 内存 | 31.9 GiB total |
| 密码学接口 | globalThis.crypto.subtle (WebCrypto) |

## 基准 1：并发帧往返吞吐（数据面协议层）

方法：

- 使用 `src/protocol/core.js` 的真实 `encodeFrame` / `decodeFrame`（网关与浏览器数据面共用同一实现）：AES-GCM 256-bit、21B 帧头、payload = `u32 BE len ‖ JSON`。
- 请求 payload 与真实 DSH 客户端一致：`{ t:"req", v:1, method:"POST", path:"/api/rpc", body: base64(body) }`（D18 通用路径形态）。
- 每并发 worker 串行完成 `perWorker` 次「encode → decode」往返，全部 worker 经 `Promise.all` 并发启动；seq 按 (worker, j) 唯一，避免同 (key, nonce) 复用。
- 1 往返 = 一次加密 + 一次解密（请求方向）；每项 3 次取中位数。

| payload | 并发 | 往返/秒 | µs/往返 | 单向帧/秒（×2） |
|---|---:|---:|---:|---:|
| 1,024B | 1 | 9,560 | 104.61 | 19,119 |
| 1,024B | 10 | 41,749 | 23.95 | 83,498 |
| 1,024B | 100 | 41,950 | 23.84 | 83,899 |
| 65,536B | 1 | 4,179 | 239.29 | 8,358 |
| 65,536B | 10 | 9,665 | 103.47 | 19,329 |
| 65,536B | 100 | 6,193 | 161.48 | 12,385 |

观察：

- 单并发 1KB payload 约 104.61 µs/往返，64KB payload 约 239.29 µs/往返——亚毫秒级，远低于典型局域网 RTT，内网场景预期无压力（对应 PLAN risk 4）。
- 并发 1 → 10 吞吐约 4× 提升；10 → 100：1KB 持平（Node WebCrypto 走 libuv 线程池，默认 4 线程，已饱和），64KB 反而下降约 35.9%——大帧高并发下在途 buffer/GC 压力（100 个并发各持 ~87KB JSON payload 与密文副本）叠加线程池排队。真实网关上单请求数据面开销与此一致（另有内层 HTTP 往返，见文末扩展）。

## 基准 2：大文件分帧（64KB 块，完整数据面路径）

方法：

- 块大小 = 代理常量 `STREAM_CHUNK_BYTES = 64KB`（`src/server/proxy.ts` 的 `pipeFrames`，每块独立 seq 与 nonce）。
- 每块走完整路径：`body → base64 → JSON.stringify → encodeFrame → decodeFrame → JSON.parse → unb64`，与网关响应流逐字节对齐（含 b64 膨胀 4/3 与 JSON/帧头开销）。
- 1MB / 16MB / 64MB 各测 3 次取中位数（3 个尺寸共用同一段随机数据前缀）。

| 文件大小 | 块数（64KB） | 总耗时 | 应用吞吐 | 帧/秒 | 线缆膨胀率 |
|---|---:|---:|---:|---:|---:|
| 1,048,576B | 16 | 14.22 ms | 70.33 MB/s | 1,125 | 1.33× |
| 16,777,216B | 256 | 208.29 ms | 76.81 MB/s | 1,229 | 1.33× |
| 67,108,864B | 1,024 | 759.10 ms | 84.31 MB/s | 1,349 | 1.33× |

payload 内 base64 编解码单独开销（16MB，各 3 次取中位数）：

| 操作 | 耗时 | 吞吐 |
|---|---:|---:|
| base64 编码 | 87.22 ms | 183.45 MB/s |
| base64 解码 | 26.78 ms | 597.46 MB/s |

观察：

- 线缆膨胀率约 1.33×：base64 4/3 为主体，另有 u32 长度前缀、21B 帧头与 AES-GCM 16B tag（及少量 JSON 键名），与预期一致。
- 64MB 全量分帧（1024 块，完整路径）约 759.10 ms、应用吞吐约 84.31 MB/s；1MB 样本块数少、耗时低，方差相对较大。

## 基准 3：PBKDF2-SHA256（600k 自定义口令拉伸）

方法：

- WebCrypto 路径 = `src/protocol/core.js` 的 `pbkdf2()`（网关登录与浏览器登录共用同一实现，`PBKDF2_ITERATIONS_DEFAULT = 600_000`）；node:crypto（OpenSSL）作对照。
- 100k / 300k / 600k 各测 3 次取中位数；password 32B、salt 16B、派生 256-bit（与验证器派生一致）。

| 迭代数 | WebCrypto | node:crypto (OpenSSL) |
|---|---:|---:|
| 100,000 | 13.11 ms | 13.09 ms |
| 300,000 | 38.48 ms | 38.21 ms |
| 600,000 | 76.59 ms | 75.96 ms |

浏览器端理论说明：

- PLAN §10 risk 6 预期「自定义口令模式保持 600k，低端手机约数百毫秒，可接受」。
- 本机为桌面开发机（Ryzen 7，SHA-NI 加速），600k WebCrypto 实测约 76.59 ms；浏览器 WebCrypto 的底层实现与线程调度不同，低端手机预计数百 ms 量级——**需真机验证**（§9 兼容测试项）。
- 默认随机 32B token 模式无字典攻击面，不依赖 600k 拉伸（配置中可调低迭代数）；自定义口令模式则必须保持高强度（配置加载硬校验 ≥100k）。

## 结论

- 三项均为报告性基准，不设硬指标；本机为开发机，不代表低端设备。
- 关键数字（本机）：104.61 µs/往返（1KB 单并发）、239.29 µs/往返（64KB 单并发）；64MB 大文件全量分帧 759.10 ms（84.31 MB/s）；PBKDF2 600k 76.59 ms（WebCrypto）。
- 与 PLAN risk 4「内网场景预期无压力」相符：64KB 帧往返亚毫秒级，远低于典型 HTTP RTT。
- 限制：并发受 Node 线程池（默认 4）影响；1MB 样本方差较大；本报告未起完整网关（端到端 /api/rpc 吞吐见下节做法，本次未执行）。

## 扩展：真实网关端到端 /api/rpc 吞吐（可选，本次未执行）

提示做法：

1. 起内层：`dsh --profile web`（webServer 默认绑 127.0.0.1:3080，`ctx.webServer.port` 运行时读取）。
2. 起网关插件（`crypto: on`、`token: auto`，监听某端口）；客户端经 /login 挑战-应答建立 Ks 会话。
3. 客户端以 50 并发对 `POST /api/rpc` 打 AEAD 请求帧（真实请求 body 走 base64），网关解帧 → 内层反代 → 响应流式重加密回传，统计完成请求数/秒。
4. 观察点：帧加解密 + 内层 HTTP 往返 + 响应分帧重加密全链路；预期略低于本报告基准 1（多一层内层 HTTP 往返与事件泵）。

