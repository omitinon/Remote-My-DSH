# GPT-5.6-terra 综合诊断报告：远程 DSH 加载插件卡住与浏览器 Out of Memory

> 诊断日期：2026-08-17  
> 项目：`@dsh1/dsh-remote-gateway`，目标 DSH：`0.1.0-rc.6`  
> 范围：真实 DSH Harness 的远程 Chrome 与移动浏览器访问  
> 状态：仅诊断和记录；未修改业务源码、未生成发布包、未提交 Git

## 1. 结论摘要

用户症状：

```text
Loading plugins...
Aw, Snap!
Something went wrong while displaying this webpage.
Error code: Out of Memory
```

当前至少存在一个**已运行时验证的 P0 根因**，足以单独解释页面长期卡在加载阶段、渲染进程内存持续增长、桌面 Chrome 报 OOM 以及移动端浏览器被系统终止：

> 远程会话恢复完成后，`DshWebSocket` 错误地把此前安装的 `GatedWebSocket` 当成底层传输；`GatedWebSocket` 在 `close()` 时又从全局取得 `DshWebSocket` 并创建它。一次关闭会异步地继续创建下一层包装对象，形成无界的 WebSocket / Promise 递归。

此外，代码中还有两组会独立造成内存增长、加载停滞或重试风暴的高风险缺陷：

1. WS 和流式 HTTP 下行缺少完整背压及队列上限；真实 Harness 的事件突发会使网关写缓冲、浏览器事件队列和 `ReadableStream` 队列增长。
2. c2s 序号在真正发送前写入 `sessionStorage`。若页面在此窗口被杀，服务端会永久等候缺失序号；窗口耗尽后稳定返回 `409 stale frame`，客户端没有对此失效并重新登录。

三者中，P0 构造器递归已通过隔离运行时探针确认；背压和序号问题由现有源码直接确认，但其在本次用户设备上各自占比仍需结合日志和内存曲线量化。

## 2. 现象与适用条件

### 已观察到的现象

- 手机远程打开真实 DSH 后停在 `Loading plugins`，一段时间后浏览器整体退出。
- 桌面 Chrome 远程打开真实 DSH 后出现 `Aw, Snap!` 和 `Error code: Out of Memory`。
- 问题集中在远程访问与客户端插件加载后的连接生命周期，不像单纯的布局、二维码或设置面板故障。

### P0 的触发条件

构造器递归主要在浏览器已恢复远程加密会话时发生：

- `sessionStorage` 存在 `dsh_remote_ks`；或
- IndexedDB 存在 remembered session，并成功经过 `/remote/resume` 恢复；或
- 运行时在启动期间建立了被 gate 暂存的事件 WebSocket，随后会话恢复完成。

全新且无会话的浏览器 profile 最终会恢复原生 `fetch` / `WebSocket`，因此未必复现。这与“某些本机直连或全新浏览器曾成功打开”并不矛盾。

## 3. P0：WebSocket 包装器自递归（已验证）

### 设计目标

正确层级应始终为：

```text
GatedWebSocket -> 原生 WebSocket
DshWebSocket   -> 原生 WebSocket
```

gate 的目的只是等待会话恢复，不能成为加密 WebSocket 包装器的底层 transport。

### 当前实际链路

`src/client/transport.ts` 的执行顺序如下：

1. `installDataPlaneWrapper()` 在第 1124 行捕获 `OrigWebSocket = globalThis.WebSocket`，此时它是原生构造器。
2. 第 1279 行立即把全局构造器替换成 `GatedWebSocket`，以避免 boot 期间明文连接逃逸。
3. 会话恢复成功后，`finalize(state)` 在第 1290 行调用 `wrapWebSocket(state, paddingBytes)`。
4. 但 `wrapWebSocket()` 在第 770-771 行再次执行 `const OrigWebSocket = globalThis.WebSocket`。此时全局值已经是 `GatedWebSocket`，不是最初保存的原生构造器。
5. 对 `/api/events.mux` 和 `/api/events.host`，`DshWebSocket` 在第 815 行以该错误构造器创建 carrier，等价于 `new GatedWebSocket(...)`。

因此，恢复后实际结构为：

```text
原生 WebSocket
  -> GatedWebSocket
  -> DshWebSocket
  -> GatedWebSocket   // 被 DshWebSocket 错误用作 _raw
```

`GatedWebSocket` 自身并不会在构造时创建原生 socket。它仅在 `send()` 或 `close()` 中通过 `_ready()` 延迟安装底层对象（第 1265-1270 行）。恢复完成后，`_install()` 在第 1163 行动态读取全局 `WebSocket`；此时全局已经变为 `DshWebSocket`，于是它再创建一个 `DshWebSocket`，新对象又会创建一个 `GatedWebSocket`。

### 为什么会造成 OOM

第一个 `DshWebSocket` 的 `_raw` 是未安装的 gate，因此不会真正完成 native WebSocket 的连接或触发 `open`。DSH 的连接控制器在连接超时、卸载或重连时会调用 `close()`：

```text
DshWebSocket.close()
  -> GatedWebSocket.close()
     -> bootReady.then(_install)
        -> new DshWebSocket(...)
           -> new GatedWebSocket(...)
        -> 新 DshWebSocket.close()
           -> 下一轮
```

这是 Promise 微任务链，不一定先表现为同步栈溢出。每一轮都会保留对象、参数、监听器和 Promise reaction；浏览器渲染进程的堆持续增长，最终可触发 Chrome 的 OOM 页面。移动端内存上限更低，通常会直接由浏览器或操作系统终止。

### 隔离运行时验证

使用当前构建产物 `lib/client.js`，以 mock 浏览器环境模拟一个有效的 `sessionStorage` 会话恢复，得到两项结果：

```json
{"outerConstructor":"r","carrierConstructor":"b","nativeWasUsed":false}
```

其中构造器名经 esbuild 压缩；关键事实是 `nativeWasUsed: false`：恢复后创建事件流对象时，其 `_raw` 不是保存的 native mock，而是 gate。

随后将全局构造器替换为带计数和 6 次阈值的诊断包装器，对一个事件流对象只调用一次 `close()`：

```json
{"wrappersCreatedFromOneClose":7,"cutoffReached":true}
```

第 7 次由探针主动抛出并被现有 `catch()` 吸收，用于安全停止链路。没有阈值时，这条链没有自然终止条件。该结果将根因从静态推断提升为可重复的运行时证据。

### 与 `Loading plugins` 的关系

`Loading plugins` 是 DSH client-modules loader 的启动画面，不表示某个插件在无限下载。客户端模块在 `src/client/index.ts:73-80` 的模块求值阶段安装 transport gate，早于应用完整挂载；因此错误连接和内存增长很容易发生在 loader 画面仍可见时。该文字是发生时机，不是根因。

## 4. P1：下行背压缺失与无界队列（静态确认）

即使修复 P0，也必须处理这一组问题，否则真实 DSH 的批量 API 返回和 events.mux 初始事件回放仍可能将手机或低配电脑压垮。

### 4.1 网关 WS 下行无背压

- `src/server/wsutil.ts:190-193` 的 `WsEndpoint.sendFrame()` 直接调用 `socket.write()`，忽略布尔返回值，也没有 `drain` 等待。
- `src/server/proxy.ts:302-304` 收到每一个 inner WS 消息后执行 `void sendWsEvent(...)`，没有串行发送、暂停 inner socket 或队列上限。
- 内层 DSH 位于 `127.0.0.1`，生产速度往往远高于 WAN 或移动端浏览器的消费速度。

当外侧 socket 已背压时，Node 仍会继续接受新的 `write()`，数据持续进入写缓冲；同时多个异步 `sendWsEvent()` 可并发排队。客户端后来恢复读取时，又会接收一段集中积压的数据洪峰。

HTTP RPC 响应路径的 `FrameWriter` 使用 `drainWrite()`，但这个约束没有延伸到 WS 事件泵。

### 4.2 浏览器端 WS 消息队列无上限

`src/client/transport.ts:819-834` 为每条 raw WebSocket message 追加到 `_msgChain`：

```ts
this._msgChain = this._msgChain
  .then(() => this._handleRawMessage(ev))
  .catch(...)
```

这是串行处理，但不是背压：浏览器仍会不断投递 `message` 事件，未处理的 `ev`、Blob 和 Promise closure 都会留在链上。没有长度、字节数或超时上限。

默认 `binaryType` 是 `blob`（第 785 行），处理时还会经过 `await data.arrayBuffer()`（第 977 行）。每帧还要执行 AEAD 解密、JSON 解析、base64 解码和字节复制。浏览器 crypto 后端是 noble 的纯 JS 实现，数据面没有 Worker 卸载；低端手机的主线程更容易被长期占满。

### 4.3 浏览器端流式 HTTP 响应无背压

`src/client/transport.ts:712-762` 在 `ReadableStream.start()` 中立即开始 `for await` 读取网关响应，并对每个解密帧调用 `controller.enqueue()`。代码未检查 `controller.desiredSize`，也没有 `pull()` 驱动的读取逻辑。

如果 DSH 应用消费该 Response body 较慢，网关响应仍会被全速读出、解密后推入新 `ReadableStream` 的内部队列。多个并发 API 请求会形成多个独立队列。

### 4.4 置信度与需要验证的点

上述无背压路径均可由源码直接确认；但尚未在用户同一生产环境量化其速率。复现时应同时观察：

- Chrome 任务管理器中标签页内存和 CPU；
- 网关 Node 进程 RSS；
- `/api/rpc` WS upgrade 数量、外层 WS 写缓冲和 inner message 数量；
- 客户端 `_msgChain` 深度、event 收到/解密/分发计数；
- Response 流生产与消费的字节数差。

若修复 P0 后仍出现内存曲线持续上涨，此组问题就是最高优先级。

## 5. P1：c2s 序号空洞导致会话永久失步（静态确认）

### 成因

客户端 `SessionState.takeC2s()` 在 `src/client/transport.ts:273-276` 中执行：

1. `c2sSeq.take()` 预留并递增序号；
2. 立即把新序号写入 `sessionStorage`；
3. 调用者随后才编码并实际发送 frame。

若浏览器在步骤 2 与服务器收到 frame 之间被关闭、后台回收、网络切换或请求 abort，客户端下一次重载会从较大的序号开始；服务端仍在等待缺失的旧序号。

服务端 `SeqState`（`src/protocol/core.js:283-316`）允许窗口内乱序，所以故障并非立刻全部变成 409：在默认 128 窗口内，后续帧可被暂存并有机会成功处理。然而缺失序号永远不会补齐，`next` 无法前进；窗口填满后，新帧均判为 `ahead`。

`src/server/proxy.ts:374-384` 将非 `ok` 序号响应为 `409 stale frame`。浏览器包装器仅对 401 失效会话并跳转登录（`src/client/transport.ts:617-624`）；409 会作为普通响应返回给 DSH 应用。若应用重试，重试会继续消耗新序号，使会话无法自行恢复，并可能导致请求/日志/内存 churn。

### 影响

- 手机浏览器被系统回收后恢复是高风险时序。
- DSH 初始化期间有大量并发请求时，128 个窗口很容易耗尽。
- 这可单独造成长期 `Loading plugins`，但是否形成高频重试风暴取决于 DSH runtime 对失败请求的重试策略，需在真实环境记录 409 与请求次数确认。

## 6. 现有测试为何未发现

- `tests/integration.test.js` 从 Node 直接连接 gateway WS，验证网关协议帧，不会执行浏览器端 `GatedWebSocket` / `DshWebSocket` 生命周期。
- 现有 WS 测试只发送一条 inner event，不模拟慢客户端、初始突发、连续重连或外层 socket 高水位。
- 协议测试覆盖 `SeqState` 的正常乱序和 replay 语义，但没有“发送端已持久化、接收端未收到该序号、页面重启后继续发送”的断点恢复场景。
- 之前“能成功登录、首页可见、收到一条 WS event”的验收不覆盖 timeout/close 后对象数量是否有界。

## 7. 修复优先级和约束

### P0：固定原生构造器并修复 gate 生命周期

1. 在 `installDataPlaneWrapper()` 中捕获原生 `WebSocket` 后，将它显式传入 `wrapWebSocket(state, paddingBytes, nativeWebSocket)`。
2. `wrapWebSocket()` 禁止再读取 `globalThis.WebSocket` 作为底层 carrier。
3. `GatedWebSocket` 同样只允许最终安装为原生构造器，不能动态解析为新 wrapper。
4. `close()` 必须幂等：boot pending、boot failed、已关闭时不得为了关闭而创建底层对象。
5. 保持 crypto:on 的 fail-closed 策略。修复不是恢复未加密的 native `/api/events.*` 连接；而是让加密 wrapper 使用 native `/api/rpc` carrier。

### P1：端到端背压和熔断

1. 将 `WsEndpoint` 的发送接口改为可等待：`write() === false` 时等待 `drain`，并在错误/close 时 reject。
2. `startEventPump()` 必须按发送能力暂停/恢复 inner socket，或使用严格有界的异步队列；超过字节或帧数上限应审计并关闭该连接。
3. 客户端流式 Response 改为 `pull(controller)` 驱动，在 `desiredSize <= 0` 时停止读取上游。
4. 为客户端 WS 加入入站帧/字节上限；至少在过载时关闭 carrier 并报告明确错误，不能无限追加 `_msgChain`。
5. 可将 wrapped WS 的 `binaryType` 设为 `arraybuffer`，减少 Blob -> ArrayBuffer 的额外复制；中期可将数据面解密迁移到 Worker。

### P1：序号失步 fail-closed

1. 对 `409 stale frame` 明确执行会话失效和重新登录/安全恢复，而不是交给应用无限重试。
2. 评估协议层是否需要确认发送、服务端重同步或恢复握手，以消除“持久化成功但服务器未收到”的不可恢复空洞。
3. 新增断点恢复测试：预留序号后中断发送、重载浏览器、连续发送超过窗口并确认不会卡死或重试风暴。

## 8. 修复后的验收标准

至少覆盖以下组合，每组连续观察 60 秒以上：

1. 桌面 Chrome，全新 profile。
2. 桌面 Chrome，已有 `sessionStorage` 会话。
3. 桌面 Chrome，仅 IndexedDB resume。
4. 手机浏览器，全新会话与恢复会话各一次。
5. 真实 DSH 首页同时建立 mux/host 事件流，主动 close、超时和重连。
6. 慢速网络或限速消费下的 events.mux 初始突发与大型流式 HTTP 响应。
7. 中断一条已预留 c2s 序号的请求后重新加载。

每组必须确认：

- 不再停留在 `Loading plugins`；
- 不再出现 Chrome `Out of Memory` 或移动端进程退出；
- 每个逻辑事件流最多创建一个 native carrier，`close()` 不创建新 wrapper；
- wrapper、Promise、监听器、WS upgrade 数与时间保持有界；
- 网关和浏览器的内存曲线稳定；
- `/api/rpc` 的 AEAD HTTP/WS 数据面仍能正常收发；
- 无持续 `409 stale frame`；
- crypto:on 恢复失败仍保持 fail-closed，不出现明文回退。

## 9. 排除项

当前证据不支持把以下内容当作本次 OOM 的首要根因：

- 设置面板 API 的尾斜杠或 `slots` 注册问题；它们会造成设置加载失败，不会自行生成无界 WebSocket/Promise 链。
- 二维码、CSS 或约 160 KB 的客户端 bundle；它们可能影响初始加载时间，但不能解释一次 `close()` 后连续创建包装对象。
- 单纯的网关会话表或审计日志泄漏；会话容量和审计轮转均有设计上的边界。

## 10. 最终判断

本次线上故障应优先按以下因果关系处理：

```text
已有远程会话
  -> 客户端模块立即安装 gate
  -> 恢复后 DshWebSocket 错用 GatedWebSocket 作 carrier
  -> 事件流无法建立 native socket
  -> timeout / close / reconnect
  -> 无界 WebSocket + Promise 包装器链
  -> Loading plugins 停滞、主线程和堆增长、Chrome OOM / 手机退出
```

修复 P0 后仍需立刻验证并修复背压与序号失步问题。前者是实际 DSH 高吞吐事件流下的 OOM 风险，后者是移动端或请求中断后的会话永久不可用风险；二者都不应依赖应用层重试来恢复。
