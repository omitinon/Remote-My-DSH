# GLM 5.3 深度诊断报告：远程访问时 "loading plugins" 冻结 + 浏览器 OOM 崩溃

- 日期：2026-08-17
- 诊断对象：`@dsh1/dsh-remote-gateway`（v9，DSH 0.1.0-rc.6 基线）
- 症状：
  1. 手机远程访问：停留 "loading plugins"，加载一段时间后**整个浏览器崩溃退出**；
  2. 桌面 Chrome 远程连接真实 DSH：`Aw, Snap! ... Error code: Out of Memory`（标签页 GB 级内存）。
- 诊断方法：全量精读数据面六层代码（`client/transport.ts`、`server/proxy.ts`、`server/wsutil.ts`、`session/manager.ts`、`protocol/core.js`、`protocol/engines/browser-engine.js`）+ 全库 grep 静态验证 + Node 下可执行复现实验（SeqState 空洞、单帧成本微基准）。

---

## 0. 结论（TLDR）

这不是单一泄漏点，而是**下行数据面缺少端到端背压（backpressure）**的结构性缺陷，叠加一个**会话序号空洞永久锁死**的协议缺陷。两条独立故障链都能产生用户看到的症状：

- **链 A（无背压 → 无界内存）**：真实 DSH 首页连接时有一个初始突发（一批 `/api` 响应 + `events.mux` 事件流回放）。生产端（网关，loopback 极快）与消费端（浏览器**主线程**上的纯 JS ChaCha20 解密 + JSON/base64 流水线）速度差被三段**无上限缓冲**吸收：网关外层 socket 写缓冲、浏览器 WS 消息事件队列、`ReadableStream` 内部队列。内存曲线只涨不降 → 手机先到天花板（浏览器进程被杀）、桌面 Chrome 涨到 GB 级（Aw, Snap OOM）。
- **链 B（seq 空洞 → 409 锁死 + 重试风暴）**：一次标签页在途请求被杀（手机后台回收是高发场景）就会让客户端恢复后的序号永远超前服务端 1，实测该会话**从此每一帧都被判 409**，客户端不清理会话、应用层无限重试、每次重试消耗新序号 → "loading plugins" 永久挂起 + CPU/内存 churn。

"loading plugins" 是冻结前的最后一帧画面：主线程被解密流水线占满（链 A）或所有 `/api` 请求都在吃 409（链 B）。

---

## 1. 已确认缺陷（按因果链排序）

### BUG-1（严重）：WS 下行事件泵完全没有背压 — 服务端

- `src/server/wsutil.ts:190-193`：`WsEndpoint.sendFrame` 直接 `this.socket.write(...)`，**忽略返回值、无 drain 处理**。外层客户端（手机/桌面浏览器）读不动时，数据在 Node 的 socket 写缓冲区无界堆积。
- `src/server/proxy.ts:302-304`：`startEventPump` 对内层每条消息立即加密（`sendWsEvent`）并写外层 socket；`src/server/proxy.ts:296-301` 只挂了 close 处理，**从不因外层拥塞暂停读取内层**。内层是 127.0.0.1 loopback，供数速度远超外端消费速度。
- 静态验证：全库 grep `pause()/resume()` 命中为零（仅 `res.resume()` 两处与注释无关）；`drainWrite`（`proxy.ts:856-884`）只服务于 HTTP 帧路径（`FrameWriter`），**WS 路径完全没有等价物**。
- 后果：网关 Node 进程内存随外端拥塞时长线性增长（可在任务管理器复现确认）；客户端恢复读取后收到的是一整段积压洪峰，直接灌进 BUG-3 的串行流水线。

### BUG-2（严重）：客户端 fetch 流式响应是推模式，无背压

- `src/client/transport.ts:712-762`：`rebuildResponse` 在 `ReadableStream` 的 `start()` 里用 `for await` 全速解密并 `controller.enqueue`。
- 静态验证：`transport.ts` 全文 grep `pull(` / `desiredSize` / `highWaterMark` 命中为**零**。`enqueue` 从不因 `desiredSize < 0` 而等待——应用消费慢时，流内部队列在渲染进程里无界增长。
- 讽刺的是服务端同路径是自律的（`FrameWriter.writeFrame` 经 `drainWrite` 等 drain），唯独浏览器内部这一段没有闸门。
- 插件加载阶段 DSH 并发发起多个 `/api` 请求，每个响应各自全速泵入各自的 ReadableStream 队列——这正是桌面 Chrome 涨到 GB 级的最直接通道。

### BUG-3（严重，手机端致命）：全部解密在浏览器主线程串行执行，含 Blob 中转拷贝

- 引擎是 noble 纯 JS ChaCha20-Poly1305（`src/protocol/engines/browser-engine.js:49-69`），**同步阻塞**；数据面没有任何 Worker 卸载（登录的 PBKDF2 有 Worker——`src/web/login.js:289` 起——但数据面没有）。
- WS 路径用 `_msgChain` 把所有消息**串行**排进一条 Promise 链（`transport.ts:819-834`）；每帧流水线 = noble 解密 + `JSON.parse`（~87KB base64 字符串）+ `atob` 二进制字符串 + 逐字符 `charCodeAt` 拷贝（`transport.ts:958-1037`、`core.js:109-114`）。
- 默认 `binaryType='blob'`（`transport.ts:785`），每条消息额外一次 `await data.arrayBuffer()` 拷贝（`transport.ts:977`）。
- 微基准（桌面级 V8，Node 24 实测）：64KB chunk 帧 → 单帧解密 0.49ms、JSON+atob+拷贝 0.19ms，合计 ~0.7ms/帧。**手机 CPU 按 5–20 倍折算即 3.5–14ms/帧，全部阻塞主线程**。生产-消费速度差由此被拉大一到两个数量级，是链 A 公式的核心放大项，同时解释 UI 冻结在 "loading plugins"。

### BUG-4（严重，独立故障链）：SeqState 序号空洞永久锁死 → 409 + 应用重试风暴

- 成因：`transport.ts:607` 先 `takeC2s()`（**立即 persist 到 sessionStorage**）再发帧。标签页在"已 persist、帧未达服务端"窗口被杀（手机后台回收标签页是高发场景），重载后客户端从 seq+1 恢复，服务端 `next` 仍停在旧值 → 永久超前 1。
- 复现实验（Node，直接驱动 `src/protocol/core.js` 的 `SeqState`）：服务端 `next=0`、客户端发 1..300 → `ok=127, ahead=173, firstAhead=128, outOfOrder=127, next=0`。**`next` 永不推进**：窗口内 127 帧囤进 `outOfOrder`，之后每帧判 `ahead` → `proxy.ts:374-384` 全部 409 `stale frame`。
- 客户端把 409 当普通响应原样交给应用（`transport.ts:623`，只有 401 才清会话），应用层重试 → 每次重试 `takeC2s()` 又消耗新序号 → 服务端更超前 → **无限 409 循环**。症状：所有 `/api` 请求永久失败 → "loading plugins" 永久挂起 + 持续 CPU/内存 churn。
- 该故障在会话过期或网关重启前不可自愈。手机"杀标签页再回来"几乎必踩。

### 放大项（非独立致因，但加剧链 A）

- **base64-in-JSON 载体**：`proxy.ts:533-541` 每 64KB chunk base64（~87KB）塞进 JSON；客户端 `JSON.parse` 复制字符串、`atob` 产生 V8 二进制字符串、再拷成 Uint8Array——每 chunk 瞬时 ~3–4 倍放大（实测线上帧 64KB→87.4KB，1.33×；浏览器内字符串拷贝合计 ~3–4×）。纯放大器，本身有界。
- **帧填充（条件性）**：默认 `off`（`src/config.ts:61`，examples 也默认注释掉）。若部署时开了 4k/16k，事件流小帧会被放大至上百倍且每帧都要 `crypto.getRandomValues`——需确认生产 `gateway.yml` 未开启；若开了，这是手机端第一嫌疑人。

### 已排查并排除的项（诚实降级）

- **`persist()` 每帧同步写 sessionStorage**：微基准实测等价 JSON.parse+stringify 仅 **0.66µs/次**，CPU 开销可忽略。降级为次要问题（同步 I/O 的尾延迟在低端手机上仍不理想，但不是致因）。
- **审计缓冲**：文件轮转有界（`src/auth/audit.ts`，默认 10MB×3），不是网关侧泄漏源。
- **登录 KDF**：PBKDF2 已在 Worker 执行且带回退（`src/web/login.js:270-330`），登录路径无问题。
- **服务端 HTTP 帧路径**：`FrameWriter`+`drainWrite` 背压正确，唯独 WS 路径缺失（BUG-1）。
- **会话表/别名/cookieIndex**：`session/manager.ts` 有 MAX_SESSIONS=1024 上限 + 30s sweeper，无界增长不成立。

---

## 2. 两条症状的完整因果链

**手机："loading plugins" → 浏览器整体崩溃退出**

```
初始突发（/api 批量响应 + events.mux 回放）
  → 网关 WS 泵无背压（BUG-1）：外端读不动也照常全速加密写入
  → 手机主线程串行解密流水线（BUG-3，3.5-14ms/帧）
  → 浏览器 WS 事件队列 + _msgChain 积压无界增长
  → UI 冻结在最后一帧（"loading plugins"）+ 内存只涨不降
  → 移动 OS 杀浏览器进程
```

桌面 Chrome 同链路，只是标签页配额更大 → 表现为 GB 级内存后 "Aw, Snap! Out of Memory"（渲染进程配额，通常 ~2-4GB）。**桌面与手机是同一缺陷的不同配额表现**。

**链 B（可单独成立）：后台回收标签页 → seq 空洞 → 永久 409 → loading 永久挂起 + 重试 churn**（BUG-4，见复现数据）。

## 3. 为什么现有测试没有暴露

- `tests/integration.test.js` 全部小负载、单请求、无并发初始突发；SSE 测试（1059 行）只验证"能流过"，不验证消费端慢于生产端时的内存行为。
- `scripts/bench.mjs` 只测吞吐（生产端视角），不测背压（消费端限速视角）。
- headless 验收此前已确认读不到真实 DSH 运行时 DOM/API——真实首页的事件量级与 API 并发模式是第一次被压上这条数据面。
- BUG-4 需要"kill 在途请求的标签页再恢复"这个时序，任何单进程测试都构造不出来。

## 4. 判别实验（改代码前先做，区分链 A / 链 B）

1. **内存曲线双观察**：复现时开 Chrome 任务管理器（Shift+Esc）看标签页内存，同时看网关 Node 进程内存。两者同步持续上涨 → 链 A 坐实（BUG-1 的服务端写缓冲 + 客户端队列）。
2. **crypto:off 对照**：同场景切 `crypto: off`（cookie 明文代理）再连真实 DSH。不 OOM → 锁定 AEAD 数据面；仍 OOM → DSH 本体或明文代理层问题，排查方向需重估。
3. **看 409**：复现时观察网关审计日志（`audit.log`）`frame-error reason=seq` 是否高频出现。是 → 链 B（BUG-4）参与甚至主导；手机端尤其值得先查这条。
4. **查生产配置 padding**：确认 `gateway.yml` 未开 `4k/16k`。

## 5. 修复建议（按性价比排序）

1. **WS 下行背压**（BUG-1）：`WsEndpoint.sendFrame` 检查 `write()` 返回值，false 时暂停内层读取（`socket.pause()`），drain 后恢复；加发送队列上限熔断（超限断开并审计）。服务端单点修复，收益最大。
2. **客户端流改拉模式**（BUG-2）：`rebuildResponse` 用 `pull(controller)` 驱动，`desiredSize <= 0` 时停在已解密帧边界；天然配合 fetch body reader 的读取节奏。
3. **解密卸载 + 去 Blob 中转**（BUG-3）：数据面 WS 消息设 `binaryType='arraybuffer'`（消一次拷贝）；中期把帧解密搬进 Worker（复用登录 Worker 的加载机制），主线程只做拼装。
4. **seq 空洞 fail-loud**（BUG-4）：客户端对 409 `stale frame` 不再当普通响应——引导重登录或走 resume 重同步；服务端可对"连续 N 帧 ahead"发明确的会话失效信号。杜绝应用层无限重试。
5. `persist()` 节流合并写（低优先级，实测开销小）。
6. 中期：载体从 base64-in-JSON 换二进制帧，砍掉 3–4 倍放大（改动面大，单列）。

## 6. 附：实测数据汇总

| 项目 | 数值 | 来源 |
|---|---|---|
| 64KB chunk → 线上帧大小 | 87,424 B（1.33×） | Node 微基准 |
| 单帧 noble ChaCha20 解密（桌面 V8） | 0.49 ms | Node 微基准 |
| 单帧 JSON.parse+atob+拷贝（桌面 V8） | 0.19 ms | Node 微基准 |
| 手机折算全流水线（×5–20） | 3.5–14 ms/帧（主线程阻塞） | 推算 |
| SeqState 空洞复现（next=0，发 1..300） | ok=127, ahead=173, next 永停 0 | `core.js` 直接驱动 |
| `persist()` 等价成本 | 0.66 µs/次 | Node 微基准 |
| 全库 `pause()/resume()`（socket 级） | 0 处 | grep |
| transport.ts `pull/desiredSize/highWaterMark` | 0 处 | grep |
