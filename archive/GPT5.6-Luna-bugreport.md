# GPT5.6-Luna：DSH Harness 加载插件阶段 Chrome Out of Memory 分析报告

> 分析日期：2026-08-17  
> 分析范围：真实 DSH Harness + Chrome 远程访问，移动端浏览器同样复现  
> 本报告状态：仅分析和记录，未修改业务代码，未创建 Git commit

## 1. 结论摘要

用户看到的：

```text
Loading plugins...
Aw, Snap!
Something went wrong while displaying this webpage.
Error code: Out of Memory
```

最高概率根因位于客户端数据面 `WebSocket` 包装器，而不是网关设置接口、二维码、CSS 或单纯的插件包体积。

当前代码在恢复远程加密会话后，先把原生 `WebSocket` 替换成 `GatedWebSocket`，随后 `wrapWebSocket()` 又从全局读取已经被替换过的 `WebSocket`，并把这个 gate 当成自己的底层构造器。最终形成以下错误层级：

```text
原生 WebSocket
  -> GatedWebSocket
  -> DshWebSocket
  -> GatedWebSocket
```

这会导致远程事件流不能创建真正的原生连接。连接处于 `CONNECTING` 或无法正常完成打开/关闭流程；当 DSH 的连接控制器超时、abort 或重连时，`close()` 路径会继续创建新的包装对象和 Promise。该循环是异步展开的，不一定表现为同步调用栈溢出，更可能表现为 renderer 堆持续增长，最终被 Chrome 报为 `Out of Memory`。

结论等级：

- **静态代码根因：高置信度。** 构造器引用链和关闭路径可以从源码直接推导。
- **运行时最终证明：尚未完成。** 还需要记录各层构造次数、原生连接次数、关闭次数和 `/api/rpc` WebSocket upgrade 次数。
- **修复优先级：最高。** 该问题可以让桌面 Chrome renderer 和手机浏览器同时崩溃，且远程会话恢复会使问题持续复现。

## 2. 用户现象与影响范围

### 2.1 已观察现象

1. 手机访问真实远程 DSH Harness 时长期显示 `Loading plugins`，随后浏览器崩溃退出。
2. 电脑 Chrome 远程连接时显示 `Aw, Snap!` 和 `Error code: Out of Memory`。
3. 两种设备都在插件加载阶段出现，说明问题发生在浏览器端启动/插件生命周期附近，而不是只发生在某一种设备的 UI 布局上。

### 2.2 预计受影响的条件

问题主要在浏览器已经恢复远程网关会话时出现：

- `sessionStorage` 中存在 `dsh_remote_ks`；或
- IndexedDB 中存在可恢复的持久会话，随后执行 `/remote/resume`；或
- 启动阶段已有插件/DSH runtime 创建了事件 WebSocket，之后会话恢复完成并替换了全局构造器。

没有远程会话时，`finalize(null)` 会恢复原生 `fetch` 和原生 `WebSocket`，因此本问题不一定在本机直连或全新无会话 profile 中复现。这也解释了为什么此前某些“首页可以打开”的验证不能排除本问题：不同浏览器 profile 的会话状态和事件流启动时序可能不同。

移动浏览器更容易较早达到内存上限，桌面 Chrome 则会明确显示 renderer 的 `Out of Memory` 页面；两者可以由同一对象/Promise 增长问题触发。

## 3. 启动时序分析

### 3.1 插件加载方式

`package.json` 的 `dsh.client` 声明为：

```json
{
  "platform": "web",
  "inject": [
    "@deepseek-ai/dsh-client-runtime",
    "@deepseek-ai/dsh-client-ui-settings"
  ],
  "immediately": true
}
```

`immediately: true` 表示客户端模块会在 DSH 应用完全挂载前进入官方 client-modules 生命周期。`src/client/index.ts` 在模块求值阶段就调用 `installDataPlaneWrapper()`，原因是避免 DSH 的 `ConnectionController` 在插件 `apply()` 之前创建一个未加密的原生连接。

关键位置：

- `src/client/index.ts:75-80`：模块加载时安装数据面 gate。
- `src/client/index.ts:853` 附近：`apply()` 中再次调用安装函数。
- `src/client/transport.ts:1105`：安装入口。
- `src/client/transport.ts:1124`：保存当前全局 `WebSocket`。
- `src/client/transport.ts:1279`：立即把全局 `WebSocket` 替换成 gate。
- `src/client/transport.ts:1290`：会话恢复后替换为 DSH WebSocket 包装器。

### 3.2 正常设计意图

启动时应当有如下逻辑：

```text
保存真正的原生 WebSocket
  -> 安装 GatedWebSocket，阻止启动期间的数据面明文连接
  -> 异步恢复会话并派生 AEAD 密钥
  -> 安装 DshWebSocket
  -> DshWebSocket 的底层必须仍然是保存的原生 WebSocket
```

### 3.3 当前实际构造器引用链

在 `installDataPlaneWrapper()` 中：

```ts
const OrigWebSocket = globalThis.WebSocket;
...
globalThis.WebSocket = gatedWebSocket;
```

此时 `OrigWebSocket` 确实指向原生构造器。

会话恢复成功后，`finalize(state)` 执行：

```ts
globalThis.WebSocket = wrapWebSocket(state, paddingBytes);
```

但是 `wrapWebSocket()` 内部又执行：

```ts
const OrigWebSocket = globalThis.WebSocket;
```

此处读取到的已经不是原生构造器，而是之前安装的 `GatedWebSocket`。因此 `DshWebSocket` 中的：

```ts
this._raw = new OrigWebSocket(wsUrl.href);
```

实际等价于：

```ts
this._raw = new GatedWebSocket(wsUrl.href);
```

随后全局又被设置为 `DshWebSocket`，形成：

```text
installDataPlaneWrapper()
  保存 native WebSocket 为 install 局部变量
  全局 WebSocket = GatedWebSocket

finalize(state)
  wrapWebSocket()
    错误地读取全局 WebSocket = GatedWebSocket
    DshWebSocket 的 OrigWebSocket = GatedWebSocket
  全局 WebSocket = DshWebSocket
```

### 3.4 关闭路径如何放大问题

`GatedWebSocket` 的 `_install()` 会动态读取全局构造器：

```ts
const Ctor = globalThis.WebSocket;
const ctor = Ctor === GatedWebSocket ? OrigWebSocket : Ctor;
const raw = new ctor(...this._args);
```

在会话恢复后，当前全局是 `DshWebSocket`，而该 gate 自己保存的 `OrigWebSocket` 也是 `GatedWebSocket`。所以：

```text
GatedWebSocket._install()
  Ctor = DshWebSocket
  ctor = DshWebSocket
  new DshWebSocket()
    new OrigWebSocket()
      new GatedWebSocket()
```

`GatedWebSocket.close()` 并不直接关闭一个原生 socket，而是：

```ts
this._ready().then((raw) => raw.close(code, reason)).catch(() => {});
```

`_ready()` 在 boot 完成后调用 `_install()`。因此一个尚未真正连接的 `DshWebSocket` 收到 `close()` 时，会通过 Promise 微任务进入上述递归构造链。

DSH 连接控制器通常会在事件流无法打开时执行超时、abort、close 和重连。当前代码中 `DshWebSocket` 的目标路径包括：

- `/api/events.mux`
- `/api/events.host`

如果 mux 和 host 两个流同时启动，构造和关闭数量会进一步放大。

### 3.5 为什么最终是 OOM 而不是普通连接失败

这个问题不是典型的同步函数递归：

- `GatedWebSocket.close()` 通过 `Promise.then()` 异步进入 `_install()`；
- 新建对象会继续挂载 listener、保存参数和创建 Promise 链；
- 连接控制器可能在超时后重试；
- 若多个事件流并行，增长速度更快。

因此浏览器可能先看到加载状态，之后 renderer 堆、对象数或微任务相关闭包持续增长，最终由 Chrome 报 `Out of Memory`。手机浏览器可能直接退出，不一定显示完整错误页。

## 4. `Loading plugins` 的含义

`Loading plugins` 是 DSH 官方客户端模块系统的启动状态文案，表示插件引导图、模块执行或 loader 等待阶段尚未完成。它本身不是“某个插件一定在下载”的诊断信息，也不说明网关服务器正在消耗全部内存。

本次现象中需要区分两件事：

1. 插件模块的确被设置为立即加载，并且数据面包装器在模块求值阶段运行。
2. `Loading plugins` 画面出现的时刻，不一定就是第一次错误 WebSocket 构造的精确时刻。其他启动插件可能提前创建 socket，或者页面刚从 loader 状态切换时，关闭/重连循环才开始。

因此该文案是问题发生的生命周期背景，不是根因本身。根因仍需通过构造计数和 WebSocket upgrade 计数验证。

## 5. 证据分级

### 5.1 已由源码确认的事实

| 事实 | 代码位置 |
| --- | --- |
| 客户端插件立即加载 | `package.json` 的 `dsh.client.immediately` |
| 模块求值阶段安装 wrapper | `src/client/index.ts:75-80` |
| 安装时先把全局 WebSocket 替换为 gate | `src/client/transport.ts:1124`, `1279` |
| 会话完成后再次通过全局值包装 WebSocket | `src/client/transport.ts:770-771`, `1290` |
| Dsh wrapper 使用捕获的 `OrigWebSocket` 创建底层对象 | `src/client/transport.ts:800`, `815` |
| Gated wrapper 动态读取当前全局 WebSocket | `src/client/transport.ts:1161-1165` |
| Gated close 通过 `_ready().then()` 延迟创建/关闭底层对象 | `src/client/transport.ts:1269-1270` |
| 事件流路径被重新包装到通用 `/api/rpc` WebSocket | `src/client/transport.ts:770`, `1069` |
| 启动失败会保持 gate 并跳转登录，避免明文降级 | `src/client/transport.ts:1317-1322` |

### 5.2 高置信度推断

由上述事实可以直接推导：会话恢复后 `DshWebSocket` 的底层构造器不是 native，而是 `GatedWebSocket`；在 close/abort 路径上会重新进入 `DshWebSocket`。这与“加载插件阶段持续占用内存并最终 renderer OOM”高度吻合。

### 5.3 尚未直接证明的部分

当前尚未在用户复现的同一浏览器 profile 中记录：

- `DshWebSocket` 构造总数；
- `GatedWebSocket` 构造总数；
- 原生 `WebSocket` 构造总数；
- `close()` 调用总数；
- `/api/rpc` WebSocket upgrade 总数；
- 复现前后的 renderer JS heap、DOM 节点和 Promise/任务增长。

因此报告不把“高概率根因”表述为已经完成运行时闭环证明。

## 6. 排除和降级判断

### 6.1 设置 API 尾斜杠问题

此前发现的 `/api/remote-gateway/` 与路由 `/api/remote-gateway` 尾斜杠不一致，只会影响设置面板状态接口是否返回成功。它不会在插件加载阶段创建 WebSocket，也无法解释 Chrome renderer 的持续内存增长，因此不是本次 OOM 根因。

### 6.2 二维码、CSS 和 bundle 体积

二维码生成、设置面板 CSS 和客户端 bundle 体积可能影响加载速度，但没有证据能解释两个浏览器在加载插件时无限创建 WebSocket/Promise。它们不是当前首要排查方向。

### 6.3 插件元数据或 `slots` 注入错误

之前的 client-modules 元数据和 `slots` 注入契约问题已经修复，真实 DSH rc.6 的 boot manifest 和 `/plugins/<id>/client.js` 接缝也已验证。若该问题再次出现，应观察浏览器控制台是否有 loader error；但单独的 metadata error 通常表现为插件加载失败，不会自然产生当前推导出的 WebSocket 构造递归。

### 6.4 网关服务端内存不足

Chrome 显示的是 renderer 的 `Error code: Out of Memory`，优先指向浏览器页面进程。但服务端仍应记录 WebSocket upgrade 数量和连接是否快速增长，以排除服务端也被重连风暴拖垮。客户端构造器递归是目前更直接、也更能同时解释手机和桌面现象的原因。

### 6.5 此前一次成功验收的限制

此前曾完成真实登录、首页、设置面板和 AEAD WebSocket 探针验收，但那次结果不能覆盖所有浏览器状态：

- 可能使用了不同 profile 或没有相同的持久会话；
- 探针可能没有覆盖 DSH 自己的 mux/host 长连接生命周期；
- 连接启动、超时和重连时序可能没有触发 close 路径；
- “能成功连接一次”不能证明异常关闭后的对象数量有界。

这说明问题可能是时序相关或会话状态相关，而不是说明当前静态推导不成立。

## 7. 不改代码前的最小验证方案

本节是后续验证计划，本次只记录方案，不执行代码修改。

### 7.1 对照矩阵

至少比较以下场景：

| 场景 | 目的 |
| --- | --- |
| 全新 profile，无远程会话 | 验证 native passthrough 是否稳定 |
| 已登录但无事件流页面 | 验证仅会话恢复是否会触发问题 |
| 已登录，打开会创建 mux/host 的首页 | 验证真实事件流触发条件 |
| 清除 `sessionStorage` 但保留/删除 IndexedDB | 区分 tab 会话与 resume 路径 |
| 暂时禁用 WebSocket wrapper 的实验构建 | 验证 OOM 是否随该层消失 |
| 仅 fetch wrapper 的实验构建 | 区分 fetch 加密链路与 WS 链路 |

### 7.2 需要记录的计数器

在一次性诊断构建或 DevTools 断点中记录：

1. `installDataPlaneWrapper()` 执行次数。
2. `wrapWebSocket()` 执行次数。
3. `DshWebSocket` 构造次数。
4. `GatedWebSocket` 构造次数。
5. 真正 native WebSocket 构造次数。
6. 每个对象的 `close()` 调用次数和最终 `readyState`。
7. 服务端 `/api/rpc` WebSocket upgrade、inner open、outer close 数量。

### 7.3 最有判别力的结果

若问题推导正确，复现时应看到：

- `DshWebSocket` 和 `GatedWebSocket` 构造次数持续增长；
- 事件流对象的 native WebSocket 构造次数为零，或明显少于逻辑 socket 数；
- `close()` 次数和重连次数持续增长；
- `/api/rpc` upgrade 数量与页面实际需要的连接数不匹配，或快速增长；
- 堆快照中的 WebSocket wrapper、Promise reaction、listener 闭包数量持续增加。

修复后的对照结果应为：每个逻辑事件流最多对应一个 native carrier，关闭后对象数量有界，60 秒内不出现构造器/Promise 失控增长。

## 8. 修复方向

### 8.1 固定保存真正的 native constructor

安装阶段只保存一次真正的原生 WebSocket 构造器，并将它显式传给 `wrapWebSocket()`。`wrapWebSocket()` 不应再次从 `globalThis.WebSocket` 推断底层构造器。

目标约束：

```text
GatedWebSocket -> native WebSocket
DshWebSocket   -> native WebSocket
```

任何 wrapper 都不能把另一个 wrapper 当成底层 transport。

### 8.2 关闭路径必须幂等

需要保证：

- 一个逻辑 socket 只创建一个底层 socket；
- `close()` 重复调用不会创建新对象；
- `close()` 在 boot pending、boot failed、already closed 三种状态下都不会触发构造器循环；
- 失败时应释放已登记的 gated socket，并发出一致的 close/error 生命周期事件。

### 8.3 处理重复初始化和生命周期

保留现有的明文 fail-closed 安全策略，但需要进一步保证：

- 模块求值和 `apply()` 重入不会形成新的 wrapper 层；
- 会话恢复成功、失败、超时、登出都能恢复到明确的单一状态；
- 页面重新加载或 client bundle 重评估时，不会把旧 wrapper 继续当成 native。

### 8.4 安全约束不能回退

修复不能通过“恢复原生 WebSocket 直连”来掩盖问题。已有远程加密会话必须继续走 AEAD；恢复失败时仍需 fail-closed，不能静默降级为明文数据面。

## 9. 建议新增的测试覆盖

### 9.1 构造器层级测试

- 安装 gate 后再安装 DSH wrapper，断言两者底层均为原生构造器。
- 断言 `new DshWebSocket('/api/events.mux')` 最终创建一个 native carrier。
- 断言非事件路径也不会经过 wrapper 套 wrapper。

### 9.2 关闭与失败测试

- boot 完成后立即 close；
- boot pending 时 close；
- boot reject 后 close；
- 重复 close；
- raw socket 已经 close 后再次 close；
- 两个并发事件流同时超时和重连。

### 9.3 生命周期和安全测试

- 模块求值后再 `apply()` 不新增 wrapper 层；
- sessionStorage 会话恢复成功仍使用 AEAD；
- sessionStorage/IndexedDB 无会话时使用 native passthrough；
- 恢复失败或超时不会转为明文；
- logout 后旧 session 的 wrapper 不可继续发起数据面请求。

## 10. 修复后验收标准

修复完成后应分别在以下组合中验收：

1. 桌面 Chrome，全新 profile。
2. 桌面 Chrome，已有远程会话和 IndexedDB resume。
3. 手机浏览器，全新会话。
4. 手机浏览器，已有远程会话。
5. 真实 DSH rc.6，首页正常完成插件加载。
6. mux/host 两条事件流同时启动、关闭并重连。

每个组合至少稳定观察 60 秒，并确认：

- 不再停留在 `Loading plugins`；
- 不再出现 `Aw, Snap! / Out of Memory`；
- renderer heap 和 wrapper 对象数量保持有界；
- `/api/rpc` AEAD RPC 和 WebSocket 数据面仍然成功；
- 服务器 inner open/close 与客户端逻辑 socket 数量匹配；
- 浏览器控制台没有持续增长的构造、关闭或重连错误；
- 设置面板状态接口仍返回 HTTP 200。

## 11. 最终判断

当前最合理的定位是：

> 远程会话恢复后，`DshWebSocket` 误把已安装的 `GatedWebSocket` 保存为底层构造器；`GatedWebSocket` 又在关闭时动态读取当前全局 `DshWebSocket`，导致异步的 WebSocket/Promise 自递归和对象增长，最终触发 Chrome renderer `Out of Memory`。

该定位与用户在手机、桌面 Chrome 上的共同现象相符，也解释了为什么问题集中在插件加载和远程会话场景。下一步应先通过构造器和 close 计数完成运行时闭环，再按第 8 节修复，并用第 10 节的浏览器矩阵验收。
