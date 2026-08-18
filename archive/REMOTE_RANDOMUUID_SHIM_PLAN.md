# 方案二实施记录：`crypto.randomUUID` shim

> 计划日期：2026-08-18
> 项目：`@dsh1/dsh-remote-gateway`
> 背景：`REMOTE_DEBUG_STATUS_2026-08-18.md` 记录的远程困境（`crypto.randomUUID is not a function`）
> 状态：**已实施**（2026-08-18）。改动与测试已完成并部署；远程浏览器实测待验收。

## 1. 目标与验收

**目标**：纯 HTTP（非 Secure Context）远程访问下，DSH 页面完整加载，工作区 / Agent preset / 设置可见。

**验收标准**（在远程浏览器控制台执行）：

- `typeof crypto.randomUUID` → `"function"`（shim 生效）
- `window.isSecureContext` → `false`（环境仍是 HTTP，符合预期，shim 不改变环境、只补 API）
- 控制台无 `crypto.randomUUID is not a function`
- 工作区列表正常渲染
- 回环 `127.0.0.1` 访问无回归（shim 在 randomUUID 存在时是 no-op）

## 2. 为什么这样就够

- DSH 客户端 9 处 `randomUUID` 调用点全部在**运行时**（创建消息、mint RPC ID），没有一处是模块初始化期调用；DSH 客户端 bundle 里也没搜到其他 Secure Context 专属 API（无 `crypto.subtle`）。
- 数据面 `/api/rpc` 的 AEAD 用 noble 纯 JS，任何 origin 都能跑，HTTP 下照常加密——工作区内容正是走这条链，它不挑环境。
- `crypto.getRandomValues` 在非 Secure Context 下也可用，正好做 UUID v4 的随机源。

## 3. 改动清单（2 个文件，约 30 行）

### 3.1 新增 `src/client/random-uuid-shim.ts`（零依赖，约 20 行）

```ts
// Zero-dependency shim: restores crypto.randomUUID (UUID v4) on origins where
// the browser exposes crypto but gates randomUUID behind a Secure Context.
// Only installs when the native function is missing; a no-op elsewhere.
// randomUUID is used by DSH bundles for message/RPC IDs, never for key
// material — getRandomValues is a sufficient source and works everywhere.
const c = globalThis.crypto;
if (c && typeof c.randomUUID !== 'function') {
  const getRandomValues = c.getRandomValues;
  if (typeof getRandomValues === 'function') {
    Object.defineProperty(c, 'randomUUID', {
      value: function randomUUID() {
        const b = getRandomValues.call(c, new Uint8Array(16));
        b[6] = (b[6] & 0x0f) | 0x40; // version 4
        b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
        let hex = '';
        for (let i = 0; i < 16; i++) hex += b[i].toString(16).padStart(2, '0');
        return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
      },
      writable: true,
      configurable: true,
    });
  }
}
```

设计要点：

- **只装缺失时**：Secure Context 下是 no-op，不覆盖原生实现。
- **只用 getRandomValues，不用 Math.random 兜底**：DSH 的 command 实例 token 也走 `randomUUID`（`dsh-commands` 205 行），Math.random 会弱化它；getRandomValues 全浏览器可用，没有降级的必要。getRandomValues 缺失就不安装（fail soft，行为与现状一致）。
- **不碰密钥路径**：协议密钥仍走 `protocol/core` 的 `randomBytes`（getRandomValues 系），shim 只补 ID 生成，不构成安全边界变更。
- 用 `Object.defineProperty` 而非赋值，避免个别环境上 crypto 对象有 getter 的问题。

### 3.2 修改 `src/client/index.ts`：加一行 import（放在最顶部）

```ts
import './random-uuid-shim.js';
import { jsx as h, jsxs as hs } from 'react/jsx-runtime';
// ...其余 import 不变
```

**时机论证**：ES module 按源码顺序求值依赖，shim 零依赖、排第一，会在 react/qrcode 之前求值——即使后续某个依赖求值失败，shim 也已完成安装。DSH 的 loader 先求值全部 client 模块、再挂载应用，而 9 处调用点都是运行时调用，所以"应用挂载前 shim 就位"就覆盖了全部已知调用点。这个模块就是数据面包装的宿主模块，远程页面必然加载它。

### 3.3 升级路径（首版不做，只写触发条件）

如果实测发现某个未检查的 bundle **在模块初始化期**就调用了 `randomUUID`（模块级 shim 装晚了一步），升级为 HTML 注入：`src/server/proxy.ts` 对 `text/html` 且无 `content-encoding` 的响应，在第一个 chunk 开头插入 `<script src="/remote/random-uuid-shim.js"></script>`（`/remote/*` 已免认证，静态文件放 `src/web/`，DSH 页面自带 CSP 若为 `script-src 'self'` 允许同源文件）。首版不做，避免动安全关键的代理路径。

## 4. 测试

### 4.1 新增 `tests/randomuuid-shim.test.js`（沿用 `tests/transport.test.js` 的 esbuild+vm 模式）

- **用例 1**：把 `globalThis.crypto` 替换为 `{ getRandomValues }`（无 randomUUID，模拟非 Secure Context 浏览器）→ 打包并求值 shim → 断言 `randomUUID` 变成函数、生成格式为 `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`、version 位 = 4、variant 位 = 10、多次调用不重复。
- **用例 2**：已有 randomUUID（Node 20 原生有，且删不掉——它在原型上）→ shim no-op，不覆盖。
- **用例 3**：getRandomValues 缺失 → 不安装、不抛错。

### 4.2 回归

- `npm test`（pretest 自动 build）全绿，`npm run pack:smoke` 通过。
- 构建产物抽查：`lib/client.js` 顶部包含 shim 代码（打包顺序由 import 顺序保证，测试里可断言字符串存在）。

## 5. 部署与实测

1. `npm run build` → 生成 `lib/client.js`；
2. 复制到 profile（与上次验收一致）：`C:\Users\猫猫\.dsh\profiles\web\node_modules\@dsh1\dsh-remote-gateway\lib\client.js`；
3. **无需重启 DSH**——client bundle 是页面加载时获取的，远程浏览器硬刷新（Ctrl+Shift+R，必要时清缓存）即可；
4. 远程浏览器执行第 1 节的验收清单；
5. 回环打开一次确认无回归；
6. 若冒出新报错（非 randomUUID），记录报错内容——那将是"DSH 还用了其他 gated API"的新证据，届时回来补充，不会白干。

## 6. 风险与边界

- **残余风险**：未覆盖 bundle 在模块初始化期调用 randomUUID（概率低，9 个已知调用点全是运行时）→ 触发 3.3 升级路径。
- **安全说明**：randomUUID 用于消息/RPC ID，不是密钥；shim 只在缺失时生效，是能力恢复而非绕过；不补丁 DSH 安装目录；不开 TLS、不改登录页、不动协议。
- **范围外**：登录页不需要（login.js 用 randomBytes，且远程登录本身是通的）；如果将来登录页也报此错再单独处理。
