# HTTP 被动中间人防护增强计划

> **实施状态（2026-08-21）**：§13 规划的 HTTP 数据面约束、resume proof、设备绑定 R、恢复链整合及第 15 节列出的 P0/P1 收口项均已实施，并通过自动化验收；不再处于“安全验收暂不通过”状态。`npm test` **294/295**（19 套件，1 skipped，0 failed）、`npm run test:protocol` 41/41、`npm run build`、`npm run pack:smoke`（94 文件）通过；真实集成目标 22/22、完整 integration 53/53 通过。HTTP 入口目标未改变：HTTP 仍可用，非 loopback 的 `crypto:auto/on` 使用应用层 AEAD，loopback `crypto:off` 保留，非 loopback `crypto:off` 默认拒绝且仅显式 `allowInsecureRemote` 才允许明文降级。普通裸 `{r}`、匿名 AEAD refresh 和 `crypto:off` 的 R-only 恢复均不是当前可用路径，见下文历史设计说明。正常登录、`Ks` 派生、AEAD 业务帧、SeqState、session rotation、WebSocket 与在线会话逻辑保持不变。真实浏览器、部署环境和抓包验证未由本批次执行，留作用户后续现场验证，不影响上述自动化验收结论。

> **审查补充（2026-08-20）**：本文在只读审查后补充了不影响正常访问的具体细节。新增/修订点集中在：§2.1 非 loopback HTTP + `crypto:off` 的**运行时判定与显式降级开关**；§5.4 旧格式 R 的**温和降级**；§6.3 新增 **resume 错误语义**（`no-session`/`no-challenge`/`bad-proof` 区分）；§9/§10 新增**存储与持久化**小节（IndexedDB 记录版本兼容 + R 状态落盘）。全文以「（2026-08-20 审查补充）」标注新增内容。

## 1. 目标与范围

本计划只针对**被动中间人**：攻击者可以监听、记录和重放 HTTP 流量，但不考虑其替换 HTML/JavaScript 或修改请求响应的能力。

目标是在不破坏当前正常会话逻辑的前提下，让攻击者即使记录完整 HTTP 流量，也尽量不能：

- 得到 `Ks`；
- 仅凭 Cookie 访问业务数据；
- 重放 resume 请求创建新会话；
- 仅凭 refresh credential `R` 恢复新会话；
- 重放设备恢复请求；
- 在网关重启后重新使用已消费的恢复凭据。

本计划不把“网页被主动替换后窃取用户输入或内存中的 `Ks`”作为本次目标。`Ks` 继续允许保存在 SessionStorage、IndexedDB 和运行时内存中；只要它不出现在 HTTP 明文中，这些存储位置本身不会使其暴露给被动中间人。

## 2. 必须做的四项改动

### 2.1 HTTP 远程访问强制使用 `crypto:on`

HTTP 仍然可以正常访问，但非 loopback 的 HTTP 远程模式不得使用明文数据面：

```text
tls:off + crypto:off + 非 loopback host => 启动失败
```

`crypto:off` 仅保留给 loopback、开发和测试场景。HTTP + `crypto:auto` 必须最终启用应用层加密。

所有 `/api/rpc`、加密 WebSocket、恢复和业务请求失败路径都必须 fail-closed，不能回退到原生明文 fetch、原始 WebSocket 或普通 HTTP 业务代理。

**判定位置与实现细节（2026-08-20 审查补充）：**

- **运行时判定，不进 config schema 校验。** `host` 是配置字符串（`::`/`0.0.0.0`/具体 IP），`validateConfig` 不感知实际监听地址；把「非 loopback HTTP + `crypto:off`」写进 `validateConfig` 会误伤合法配置（代理/本机回环场景）。改为在 `applyConfig`/`listener.start` 拿到实际绑定地址后运行时判定，不满足即 fail-loud 拒绝启动。
- **保留显式降级开关。** 新增配置字段 `allowInsecureRemote: boolean`（默认 `false`，schemastery 可空默认）。仅当 `tls:off + crypto:off` 且绑定地址非 loopback 时：缺省/`false` → 启动失败；显式 `true` → 允许（开发、内网 overlay 等场景）并打 warn 审计日志。`crypto:off` 的默认语义仍是「仅 loopback 可用」，不改变现有 `examples/` 配置的既有行为。
- **`crypto:auto` 在 HTTP 下的单点判定。** 当前 `cryptoEnabled()`（`src/config.ts`）在 `auto` 下已对非 TLS 返回 `true`（HTTP 默认即加密数据面，现状基线已满足）。新增规则必须收敛到同一个判定入口，让 `handleLogin` 的 `cryptoOff` 响应字段、cookie 语义、`decideAuth`、`settingsApi` 状态显示共用同一真值，避免控制面与数据面判断漂移。
- **现状基线（核实）**：`decideAuth`（`src/server/proxy.ts`）在 crypto:on 下已对 `/api/*`（除精确 `/api/rpc`）一律 `deny`、`/api/rpc` 在 crypto:off 下也 `deny`；WS 在 crypto:on 下强制走 `/api/rpc` 且首帧必须通过 AEAD 认证。「只有 Cookie 不能进数据面」在 crypto:on 下已成立；本项主要是补 crypto:off 的远程明文缺口。

### 2.2 `R` 设备绑定并避免明文独立传输

当前安全边界是：`R` 不得作为普通 HTTP 请求体发送，监听者不能复制独立调用 refresh。本计划收口后的要求是：

- 登录和 device-proof response 中，`R` 只能放在加密的 `refreshEnvelope` 密文内；
- 不存在可用的匿名裸 `{r}` 或匿名 AEAD refresh 铸会话路径；
- 无当前 `Ks` 时使用设备密钥证明，`R` 不独立出现在 HTTP 中；
- `R` 必须绑定设备公钥；
- refresh 成功后立即轮换旧 `R`；
- 已消费/已撤销状态持久化，不能只依赖进程内 Map；
- 旧格式、无设备绑定的 R 不再作为安全恢复凭据接受。

### 2.3 resume 使用现有 `Ks` 做一次性证明

resume 不再仅凭 `sessionId + tabNonce` 创建 tab session。服务端必须先发放一次性短期 challenge，客户端使用当前 main `Ks` 对 challenge、sessionId、tabNonce 和操作域生成 AEAD proof；proof 验证成功后才创建 tab session。

正常 resume 仍使用当前 `Ks_tab` 派生、conf 帧、SeqState 和会话结构；新增步骤只拦截缺少密钥证明或被重放的恢复请求。

### 2.4 Cookie 不能单独获得数据权限

Cookie 只能帮助服务端定位 session，不能单独：

- 调用 `/api/rpc`；
- 建立加密 WebSocket；
- 得到 `Ks`；
- resume；
- refresh；
- 进入明文业务代理。

业务数据仍必须通过现有 AEAD session、方向校验、序列号和重放检查。

## 3. 明确不做的事情

本次改动不得：

1. 改变正常登录流程；
2. 改变正常登录时的 `Ks` 派生方式；
3. 改变当前 ChaCha20-Poly1305 AEAD；
4. 引入新的密码学库或新的数据面加密算法；
5. 修改现有业务帧格式、`PROTOCOL_VERSION`、方向密钥或 SeqState；
6. 修改正常 session rotation、conf 帧和在线会话生命周期；
7. 强制删除 SessionStorage/IndexedDB 中的 `Ks`；
8. 使用 localStorage 保存认证秘密；
9. 保存原始 token；
10. 做内容镜像回传校验或固定当前登录 `serverPub`；
11. 复用 TLS 证书私钥作为设备密钥；
12. 为兼容旧客户端保留无证明的旧恢复路径；
13. 因网络超时、429、临时 5xx 或响应格式错误清除仍可能有效的恢复材料；
14. 任何新增流程失败后回退到明文 fetch/WebSocket。

核心原则：**正常会话继续使用当前协议；新增逻辑只拦截缺少证明、重复使用、过期或格式异常的恢复请求。**

## 4. 现有密码学基础与兼容要求

当前协议已有可直接复用的：

- P-256 ECDH；
- HKDF-SHA256；
- ChaCha20-Poly1305 AEAD；
- 随机数；
- 一次性 challenge 与 TTL；
- Node/browser 兼容 crypto engine。

主要代码位于：

- `src/protocol/core.js`
- `src/protocol/engines/node-engine.js`
- `src/protocol/engines/browser-engine.js`
- `src/auth/challenge.ts`

新证明必须复用现有 `generateEcdhKeyPair`、`ecdhSecret`、`hkdf`、`aeadKeyFromBytes`、`aeadEncrypt`、`aeadDecrypt`、`randomBytes`、`b64`、`unb64`，不新增库。

新增用途使用独立 HKDF 信息，建议为：

```text
remote-my-dsh-resume-proof-v1
remote-my-dsh-device-proof-v1
remote-my-dsh-refresh-proof-v1
```

不能直接复用 c2s/s2c 方向密钥，也不能把新 proof 混入正常业务帧、SeqState 或 rotation frame。

以下现有路径必须保持不变：

```text
正常登录：token → PBKDF2 → login proof → P-256 ECDH → Ks → conf
正常业务：Ks → c2s/s2c → AEAD frame → SeqState → /api/rpc
正常轮换：当前 Ks → rotation → 新 sessionId → 新方向密钥
```

## 5. R 设备绑定设计

### 5.1 设备密钥

正常登录成功后，浏览器生成独立的 P-256 设备密钥对：

```text
devicePrivateKey
devicePublicKey
```

设备私钥只保存在浏览器本地，不进入 Cookie、URL、普通 HTTP body 或日志。设备公钥必须通过已经认证的正常会话控制消息注册，不能通过匿名 HTTP 请求直接注册。

服务端为设备保存至少：

```text
deviceId
devicePublicKey
rid
expiresAt
revoked
consumedAt
createdAt
lastUsedAt
```

### 5.2 有 `Ks` 时的 refresh（历史设计，已删除路径）

以下是早期设计，**不是当前可用实现**：曾计划在浏览器仍有有效 main `Ks` 时，经现有 AEAD 控制层发送 refresh 控制消息：

```text
HTTP → 现有加密 carrier → AEAD 控制消息 → refresh/R
```

该匿名/控制层 AEAD refresh 铸会话路径已删除，不得按当前功能依赖或重新启用。当前登录和 device-proof refresh 的 R 仅通过加密 `refreshEnvelope` 返回；R 不得作为普通 `/remote/refresh` HTTP JSON body 出现。当前控制层仅保留已认证的设备注册等必要控制操作，不改变业务帧格式和现有 `Ks` 派生。

### 5.3 无 `Ks` 时的设备证明 refresh

如果浏览器没有当前 `Ks`，不能把完整 `R` 发回明文 HTTP。流程如下：

1. 客户端发送 `deviceId`；
2. 服务端查找设备记录，生成一次性 challenge 和临时 P-256 ECDH 密钥对；
3. 服务端返回 `deviceId`、challenge、临时公钥和短期过期时间；
4. 客户端使用设备私钥与服务端临时公钥计算 ECDH shared secret；
5. 双方使用 HKDF 信息 `remote-my-dsh-device-proof-v1` 派生 proof key；
6. 客户端用现有 ChaCha20-Poly1305 AEAD 加密证明内容；
7. 服务端验证 proof、设备公钥、challenge、设备状态和 R 状态；
8. 验证成功后才创建新 session，并生成新的设备绑定 R；新 R 只放入加密的 `refreshEnvelope` response 密文，不能作为普通 JSON 字段返回。

证明内容至少绑定：

```text
操作类型 refresh
协议版本
deviceId
challenge
serverEphemeralPublicKey
devicePublicKey
```

网络中不出现完整 `R`、设备私钥或 `Ks`。

### 5.4 R 轮换与持久化

每次 refresh 成功：

1. 旧 `rid` 立即标记为 consumed/revoked；
2. 生成新的 `rid` 和 R；
3. 新 R 绑定同一设备公钥；
4. 新 R 仅通过登录或 device-proof response 的加密 `refreshEnvelope` 返回；
5. 客户端替换旧 R；
6. 旧 R 再次使用返回 401。

refresh registry 必须持久化，复用项目现有文件存储方式，不引入数据库依赖。网关重启后仍必须保留消费、撤销、绑定和过期状态。

旧版本 R 没有设备绑定，升级后拒绝旧格式 R，客户端清理后重新登录建立新设备绑定；不得保留旧 R 的无证明兼容路径。

**旧格式 R 的温和降级（2026-08-20 历史设计，已废止）：**

以下条目保留为历史审查背景，不代表当前可用实现。P0 收口后，普通裸 `{r}` refresh（包括旧格式、无设备绑定或设备绑定 R）均永久拒绝，不能铸造 session；当前不存在匿名 R-only 恢复路径，也不再通过匿名 AEAD refresh 兼容旧客户端。

- **仍应优先用现有 `Ks`。** 升级后首次 restore 时，若 sessionStorage/IndexedDB 中仍有有效 `Ks`，先走正常 resume（新 resume proof），不触碰 R。
- 历史上曾计划对可解析但无设备绑定的 R 返回 `R_NO_DEVICE` 并温和保留其他记录；当前实际策略是裸 `{r}` 永久拒绝，无法完成恢复时重新登录并重新建立设备绑定。
- 网络/超时/MAC/conf 错误仍保持 fail-closed，不清除可能有效的恢复材料，不回退明文。

## 6. resume proof 设计

### 6.1 申请 challenge

客户端发送：

```json
{
  "sessionId": "...",
  "tabNonce": "..."
}
```

服务端检查 session 后生成一次性短期 challenge，绑定 `sessionId`、`tabNonce` 和操作类型，暂时不创建 tab session，返回 challenge、`serverRandom` 和过期时间。

### 6.2 使用 `Ks` 证明

客户端使用现有 main `Ks`，通过 HKDF 信息 `remote-my-dsh-resume-proof-v1` 派生 proof key，并用 AEAD 保护：

```text
操作类型 resume
协议版本
sessionId
tabNonce
challenge
serverRandom
```

客户端提交 proof 后，服务端验证：

1. challenge 存在、未过期、未使用；
2. challenge 绑定的 sessionId 和 tabNonce 一致；
3. proof 能由该 session 的 main `Ks` 验证；
4. proof 内容完全一致；
5. 操作类型和版本正确。

全部通过后才消费 challenge、派生现有 `Ks_tab`、创建 tab session、发送当前格式 conf 和 Cookie。

同一 resume 请求重放时不得创建第二个 session、返回新的 Cookie 或返回新的会话材料。

### 6.3 正常会话兼容

有正确 `Ks` 的正常浏览器只增加一次 challenge/proof 步骤；以下内容不变：

- `Ks_tab` 派生；
- tab session；
- conf 帧；
- SeqState；
- 业务请求；
- WebSocket；
- session rotation。

没有 `Ks` 时，不再允许无证明 resume；只能进入设备绑定 refresh 或重新登录。

**resume 错误语义（2026-08-20 审查补充，必改项）：**

- **401 必须区分「无 session」与「challenge 过期/证明失败」。** 当前 `handleResume` 的 401 语义是「无 session」（客户端据此剥离 Ks、降级到 R 恢复，`session-state.ts:363`）。改造后必须把「证明失败」与「无 session」分开：无 session / 无 Ks → 401 `no-session`；challenge 不存在/过期/已消费 → 401 `no-challenge`（客户端**不得**因此清除 Ks）；proof 校验失败 → 401 `bad-proof`（同样不清 Ks）。否则网络抖动导致 challenge 过期会被误判为「会话死了」，误删 Ks 降级到 refresh/login——这是正常使用中最容易触发的回归点。
- **客户端判定规则**：resume 仅当 `no-session` 时才剥离 Ks 并降级到 refresh；`no-challenge`/`bad-proof` 一律保持 fail-closed（重试或回登录页，不清除任何恢复材料）。
- **challenge 需要独立于登录 challenge 的 TTL 与消费集**：`challenge.ts` 的 `ChallengeTable` 目前是登录专用（一次性消费 + `CHALLENGE_TTL_MS`）。resume/device challenge 若复用同一张表，会被登录流互相消耗。需新增独立表或带操作域（`resume`/`device`）的条目，绑定 `sessionId`/`deviceId`/`tabNonce` 与 TTL，并各自 startSweeper。

## 7. Cookie 权限边界

### `/api/rpc`

必须同时满足 Cookie 对应有效 session、session 存在 `Ks`、AEAD sessionId 正确、解密成功、方向正确、序列号有效且未重放。只有 Cookie 必须失败。

### 加密 WebSocket

必须完成现有 AEAD 首帧认证后才连接内层。只有 Cookie 不能完成升级、连接内层或得到新的 `Ks`。

### resume/refresh

Cookie 不能单独 resume 或 refresh：

```text
resume = sessionId + tabNonce + challenge + main Ks proof
refresh = deviceId + challenge + device proof
```

> 早期设计中的“当前 Ks 下 AEAD refresh 控制消息”已删除，不是当前可用路径；当前 R 只在登录或 device-proof 的加密 `refreshEnvelope` 内返回。

### logout

logout 可以继续使用当前 Cookie 与 session 的绑定检查，因为 logout 只会销毁权限，不会授予权限。不得接受仅凭 body 中 sessionId 注销其他 session。

## 8. 客户端恢复链与错误语义

当前恢复顺序为：

```text
1. sessionStorage Ks
2. IndexedDB Ks → resume challenge + Ks proof
3. 没有 Ks 且有设备记录 → device proof refresh
4. 失败后登录
```

> 历史设计曾列出“当前仍有 Ks → AEAD refresh”，该匿名/控制层 refresh 路径已删除；普通裸 `{r}` 和 crypto:off 的 R-only 恢复同样不是当前可用实现。

现有 fail-closed 语义必须保持：

- resume 只有明确 401 才进入后续恢复分支；
- resume 网络错误、超时、429、5xx、畸形响应、conf/MAC 错误不清除 R/Ks，不回退明文；
- refresh 只有明确 401 才清除已明确失效的 R 并转登录；
- refresh 网络错误、超时、429、5xx、畸形响应、conf 错误不清除 R；
- 任一恢复失败都不能安装明文 transport wrapper。

## 9. 代码改动范围

### 服务端

- `src/config.ts`：增加非 loopback HTTP + `crypto:off` 拒绝；保持 `crypto:auto` 语义。新增 `allowInsecureRemote` 显式降级开关；`crypto:auto` 的 HTTP 判定收敛到 `cryptoEnabled()` 单点（详见 §2.1）。
- `src/server/loopback.ts`（新增，建议）：绑定地址/实际监听地址 → `isLoopback` 判定纯函数（处理 `127.x`/`::1`/`::ffff:` 映射/IPv6 展开），供 `applyConfig`/`listener.start` 复用，避免在 config 校验层做运行时判定。
- `src/protocol/core.js`：只增加必要的 proof domain/编码辅助；不改业务帧和协议版本。
- `src/auth/challenge.ts`：增加 resume/device challenge，绑定操作、session/device、tabNonce 和 TTL；登录 challenge 保持不变。resume/device challenge 用独立表/操作域，与登录 challenge 表互不消耗（详见 §6.3）。
- `src/auth/login.ts`：正常登录不变；增加设备注册、resume proof、设备 refresh、R 轮换和 Cookie-only 边界。resume/refresh 的 401 错误语义区分 `no-session`/`no-challenge`/`bad-proof`（详见 §6.3）。
- `src/auth/verifier.ts`：保留现有 R HMAC、过期和 verifier fingerprint 校验；增加设备绑定、持久化消费/撤销和旧格式拒绝。旧格式 R 返回 `R_NO_DEVICE` 而非裸 401（详见 §5.4）。
- `src/session/manager.ts`：提供 proof 验证所需 session/Ks 查找；不改 session 创建、方向密钥、SeqState 和 rotation。
- `src/server/proxy.ts`：确保 HTTP 远程始终走 crypto，Cookie-only 不能进入业务代理，crypto:on 不回退原始 WS。
- `src/server/rpc-proxy.ts`：保持 `/api/rpc` AEAD 数据面和已认证控制消息路由；已删除匿名 AEAD refresh 铸会话路径，refresh/resume 不扩大明文路径，不改变业务 RPC。
- `src/server/ws-proxy.ts`：保持首帧 AEAD 验证和现有 WS 事件泵。

### 客户端

- `src/client/session-state.ts`：resume challenge/proof、无 Ks 的 device proof、加密 `refreshEnvelope` 响应解封和现有 fail-closed 语义。普通裸 `{r}` 与匿名 AEAD refresh 不再作为恢复路径；resume 仅 `no-session` 才剥离 Ks 降级，`no-challenge`/`bad-proof` 不清除任何恢复材料（详见 §6.3）。
- `src/client/idb.ts`：增加 device private key、deviceId、R 和存储版本；不改变 Ks 记录逻辑。存储版本升级与旧记录兼容（详见 §10.1）。
- `src/client/transport.ts`：保持 gates，恢复未成功前不放行业务请求。
- `src/client/fetch-wrapper.ts`：将控制消息交给现有加密封装，禁止 R 出现在普通 HTTP body。
- `src/client/frame-io.ts`：仅复用现有长度读取和限制，不改变帧格式。

## 10. 存储与持久化

### 10.1 IndexedDB 记录版本兼容（2026-08-20 审查补充）

- **目标**：已登录 + 已 remember 的用户升级后不能丢 `Ks`/`R`、不能被强制重登。
- **现状**：`restoreSession`（`session-state.ts:441`）对 `v !== 2` 的记录直接 `idbClear`；`idb.ts` 的 record shape 是 `{ v:2, sessionId, ks, seqC2s, seqS2cNext, remember, r? }`。
- **历史方案（已收敛）**：曾计划新增 `v:3` 并让缺设备字段的 v2 记录走设备注册补绑；读到 `v:2` 且缺设备字段时不整条清库的兼容原则仍保留，但无服务端槽位的旧 R 不走裸 `{r}`，也不走匿名 AEAD refresh。仅当既无 `Ks` 又无 `R` 且版本不识别时才 `idbClear`。禁止把「缺设备字段」当作「坏记录」清掉。
- **实施收敛（2026-08-20 客户端审查修复，后续路径收口）**：「走一次设备注册流程补绑」在无服务端配合下**无法落地**，已在客户端删除（`session-state.ts` 不再有 `maybeUpgradeToV3`/`sendRegisterDeviceControl`）。核对结论：服务端 `DeviceRegistry` 槽位（deviceId）只在登录 `remember=true` 时刻铸造；`handleRegisterDeviceControl` 对未知 deviceId 返回 401 `no-device`、对已绑不同 pub 返回 `bad-proof`、ridProof 必须由 registry **当前 ridHex** 派生——而 v2/crypto:off 旧记录不带 deviceId，客户端无法自造存在槽位的 id。当前 v2 记录优先保持 `Ks`→resume；无设备字段的 R 不走裸 `{r}`，而是拒绝并要求重新登录绑定；device-proof 离线恢复需用户重新登录（remember=true）重新绑定设备。
- **私钥存储形态**：`crypto.subtle` 的不可导出私钥（`CryptoKey`，`extractable:false`）与 noble 字节模型不兼容（v9 已去 `CryptoKey`）。需明确设备私钥用**不可导出的 `CryptoKey` 存 IndexedDB、仅用于 `crypto.subtle.sign`**，或降级为可导出字节（`extractable:true`）与 noble 引擎一致。**推荐后者**（与 Ks 现有 v9 字节模型一致、实现简单），但必须接受「IndexedDB 泄露 = 设备私钥泄露」的等价残余风险，并在文档注明。

### 10.2 R 状态持久化（2026-08-20 审查补充）

- **历史缺口（已修复）**：此前 `consumedOnce` 与 refresh registry 仅为内存状态，网关重启会清空；现已改为持久化并通过回归验证重启后的拒绝语义。
- **已实施**：`DeviceRegistry` 将 refresh registry / 消费/撤销状态落盘到 profile 目录，采用原子写入替换与权限收紧；rotate/tombstone 保留旧 rid 的永久失效状态，新 rid 明确为未消费、未撤销。
- **规模约束**：registry 保持上限与过期清理，避免无界增长；`refresh:once` 消费集合继续使用有界方法。
- **不引入数据库依赖**：继续使用文件存储，与「不引入新依赖」约束一致。

## 11. 兼容性要求

### 已建立会话

升级后不主动杀死已有正常 session；已有 `Ks`、业务帧、WebSocket、rotation 和在线生命周期继续有效。

### 新客户端恢复

- 有 Ks：走新 resume proof；
- 无 Ks 但有设备私钥和新 R：走设备证明 refresh；
- 只有 Cookie：不能恢复业务权限；
- 只有旧 R：普通裸 `{r}` 路径永久拒绝，不能恢复新 session；客户端优先用现有 `Ks` 走 resume，Ks 失效时提示重新登录以绑定设备。早期 `R_NO_DEVICE` 温和降级描述见 §5.4，属于历史设计。

### 旧客户端

旧客户端不了解新 proof。新服务端不保留无证明恢复路径；旧客户端恢复请求返回明确协议错误或 401，不返回新会话材料、不回退明文。已建立的在线会话不受影响。

## 12. 测试计划

### 配置与回退

- 非 loopback HTTP + `crypto:off` 启动失败；
- loopback HTTP + `crypto:off` 可用于开发；
- HTTP + `crypto:auto` 最终启用 crypto；
- 所有异常路径不开放明文 transport。

### 正常会话回归

- 正常登录、Ks、conf、`/api/rpc`、响应解密、WebSocket、多标签页、rotation、Browser 在线 session 和 logout 全部保持通过。

### resume

- 正确 Ks proof 成功；
- 缺失/错误 proof、过期/重放 challenge、错误 sessionId/tabNonce、跨操作 proof 全部失败；
- 重放不创建第二个 session；
- 网络错误不清除恢复材料；
- 非 401 不进入 refresh fallback；
- **`no-challenge`/`bad-proof` 不清除 Ks，仅 `no-session` 才剥离 Ks 并降级（§6.3）**；
- **正常 resume 多一轮 challenge/proof 后，`Ks_tab`/conf/SeqState 与业务请求全部回归通过（§6.3 兼容性）**。

### 存储与持久化

- **升级兼容**：v2 记录（有 Ks/R、无设备字段）不整条清库，`Ks` 继续用 resume；无设备字段的 R 不走 legacy `{r}`，而是拒绝并要求重新登录绑定。**设备补绑已收敛删除**（2026-08-20 客户端审查修复，见 §10.1）：服务端槽位仅登录时刻铸造，无设备字段旧记录无法在无服务端配合下补绑，保持 v2（不假装 v3）；仅无 Ks 且无 R 的不可识别记录才清（§10.1）；
- **重启保留**：refresh registry / 消费/撤销状态从磁盘加载并保留，重启后旧 R 仍被拒绝（§10.2）；
- **registry 规模**：上限 + 过期清理，无界增长时旧条目被裁剪（§10.2）。

### R/设备绑定

- 登录成功注册设备公钥；
- 普通 HTTP refresh body 不出现完整 R；
- 登录和 device-proof response 的 R 只在加密 `refreshEnvelope` 密文中传输；早期 AEAD refresh 控制消息路径已删除；
- 无 Ks 时 HTTP 中不出现完整 R；
- 只有 deviceId、错误设备 proof、错误 deviceId、过期/重放 challenge 全部失败；
- refresh 成功后旧 R 立即失效；
- 重启后消费/撤销状态仍有效（依赖 §10.2 的持久化 registry，非纯内存）；
- 旧格式 R 与所有普通裸 `{r}` 均被拒绝；早期 `R_NO_DEVICE` 温和降级属于历史设计，当前无法恢复时重新登录绑定设备；
- 撤销设备不能恢复。

### Cookie

- 只有 Cookie 不能调用 `/api/rpc`；
- 不能建立加密 WS；
- 不能 resume、refresh 或获得 Ks；
- Cookie 不能进入明文代理；
- logout 仍只允许当前绑定 session。

### 被动抓包模型

只记录 HTTP 流量后，攻击者不能：

- 计算 Ks；
- 解密 AEAD 业务流量；
- 用 Cookie 调用业务 API；
- 重放 resume；
- 用 R 或设备证明重放 refresh。

同时验证 HTTP 中不出现原始 token、Ks 或未受 AEAD 保护的完整 R。

## 13. 实施顺序

### 第一批：HTTP 数据面约束

1. 非 loopback HTTP 禁止 `crypto:off`；
2. 检查明文回退；
3. 增加 Cookie-only 测试；
4. 验证不影响已建立会话。

### 第二批：resume proof

1. 增加 resume challenge；
2. 增加 main Ks proof；
3. 验证成功后才创建 tab session；
4. 保持 `Ks_tab`、conf、SeqState；
5. 增加重放和异常测试。

### 第三批：设备绑定 R

1. 生成设备密钥；
2. 正常登录后注册公钥；
3. 增加 refresh registry；
4. ~~有 Ks 时走 AEAD 控制层~~（历史设计，已删除匿名 AEAD refresh 路径）；
5. 无 Ks 时走 device proof；
6. refresh 成功后轮换旧 R，并以加密 `refreshEnvelope` 返回新 R；
7. 持久化消费/撤销状态；
8. 拒绝旧格式 R。

### 第四批：恢复链整合

最终恢复链：

```text
sessionStorage Ks
→ IndexedDB Ks + resume proof
→ device proof refresh
→ 登录

> “当前 Ks + AEAD refresh”是历史设计，已删除；普通裸 `{r}` 与 crypto:off R-only 恢复也不再存在。
```

保持：

```text
只有明确 401 才清理明确失效材料
网络错误和协议异常保持 fail-closed
任何失败都不能恢复明文
```

## 14. 最终验收标准

完成后，正常登录、正常业务帧、正常 WebSocket、正常 session rotation 和在线会话生命周期与当前一致。

新增逻辑只拦截：

- 非 loopback HTTP 的 `crypto:off`；
- 无 Ks 的无证明 resume；
- resume 重放或 challenge 过期；
- 只有 Cookie 的数据面请求；
- 只有 R 的 refresh；
- 无设备证明的 refresh；
- 已消费/撤销/旧格式 R；
- 试图从恢复异常回退到明文的路径。

最终应达到：被动中间人即使记录全部 HTTP 流量，也不能仅凭 Cookie、deviceId、rid、challenge、临时公钥、设备 proof 或加密业务帧计算 `Ks`、解密业务数据、伪造业务请求、重放 resume 或单独恢复新会话。

> 正常会话完全沿用当前加解密和会话逻辑；新机制只给恢复流程增加一次性证明和设备绑定，专门拦截被动中间人录制后重放的异常会话。

## 15. 历史审查清单与完成验收（2026-08-21）

本节保留 2026-08-21 审查时的问题背景、整改要求和验收锚点，作为历史审查清单；其中列出的 P0/P1/P2 收口项现已完成并通过自动化验收，不再是待办事项。真实浏览器、部署环境和抓包验证不在本批次执行，属于后续维护/现场验证要求。

### 15.1 P0：彻底关闭 R 的普通 HTTP 明文路径

当前问题：

- `src/auth/login.ts` 在 remember 登录响应中直接返回 `r`；
- `src/auth/login.ts` 的 `handleLegacyRRefresh()` 接受普通 HTTP `{ r }`；
- 设备绑定完成后，新签发的 R 与旧版本 R 没有可验证的格式/版本区别，因此“legacy 仅兼容旧 R”的注释不成立；
- device-proof refresh 成功后返回的新 R 也直接进入普通 JSON 响应。

继续修改要求：

1. 删除或永久拒绝普通 `/remote/refresh` 的 `{ r }` 会话铸造路径；不能仅靠“R 已绑定公钥”作为替代，因为持有 R 的被动监听者仍然没有设备私钥却可以调用该路径。
2. remember 登录不得在普通 `/login` JSON 中返回完整 R。推荐流程是：登录响应只返回正常登录所需材料和待绑定的 `deviceId`；客户端通过已认证的 AEAD 控制帧提交设备公钥；服务端在该控制帧的加密响应中返回 R。
3. device-proof refresh 的新 R 不得明文出现在 HTTP JSON 中。应使用设备 proof 派生的响应密钥加密返回 R，并绑定 `deviceId`、challenge、操作类型、协议版本和新 rid；客户端只有验证响应 AEAD 后才替换本地 R。
4. 如果 `crypto:off` 没有可用的认证载体，不能继续同时声称“remember 可跨 Cookie 过期自动恢复”与“R 永不进入普通 HTTP body”。推荐在 `crypto:off` 下禁用 remember，或明确要求切换到 `crypto:on/auto` 后才允许 remember；不得保留当前“创建 pending 槽位 + 返回裸 R + 之后裸 R refresh”的半成品路径。
5. 若确实需要支持 `crypto:off + remember`，必须另设计一个不依赖普通明文 R 的设备注册/证明协议，并单独完成威胁建模；不能把当前 legacy `{r}` 作为兼容方案保留。

**已完成/验收（2026-08-21）**：普通裸 `{r}` refresh 已永久拒绝，不能铸造 session；登录和 device-proof response 的 R 仅存在于加密 `refreshEnvelope` 密文内，普通 HTTP body/header 不出现完整 R；crypto:off remember 已拒绝且不写入 pending R/device 槽位。自动化回归覆盖旧/新 R、device-proof response envelope、重放与明文泄漏边界；本批次未执行浏览器真机或抓包。

### 15.2 P0/P1：让 R 消费与轮换成为原子操作

当前问题：

- `completeRefresh()` 先消费旧 rid，再异步生成和注册新 R；
- 并发请求可以在消费检查与消费动作之间同时通过；
- `DeviceRegistry.registerDevice()` 会把旧记录的 `consumedAt` 复制到新 rid，可能导致新 R 一生成就被判定为已消费。

继续修改要求：

1. 在 `DeviceRegistry` 增加按 rid 的原子领取/消费操作，或在 `LoginHandler` 增加按 rid/deviceId 的互斥门；检查、消费和成功轮换必须处于同一临界区。
2. 轮换注册新 rid 时，新记录必须明确为 `consumedAt: null`、`revoked: false`；旧 rid 的 consumed/revoked 状态要作为独立历史记录保留，不能复制到当前新 rid。
3. 失败语义要明确：如果新 R 生成或持久化失败，不能留下“旧 R 已消费但新 R 不可用”的静默状态；需要返回可诊断错误并保持 registry 与响应一致。
4. `refresh:once` 的消费集合必须调用既有有界方法，不能直接 `Map.set()` 绕过容量上限。

**已完成/验收（2026-08-21）**：`DeviceRegistry` 已采用原子 rotate/tombstone 语义，检查、消费、生成新 rid、持久化和响应保持一致；同一旧 R 并发提交 N 次最多创建一个 session，旧 R 永久拒绝，新 R 可立即且只能按策略使用；网关重启后消费/撤销 tombstone 仍一致。`refresh:once` 继续使用有界消费集合。并发 refresh、轮换失败和重启恢复均有自动化回归覆盖。

### 15.3 P1：修复 `crypto:off` remember 语义

在 15.1 的方案落地前，先不要让 `crypto:off` 生成 pending device registry 记录。二选一：

- **推荐方案**：`crypto:off + remember=true` 在服务端返回明确的“不支持设备恢复”错误，客户端 UI 提示用户切换 `crypto:auto/on`；不写入 R、不写入 pending 槽位。
- **完整支持方案**：为 crypto:off 增加独立的设备证明注册和加密响应协议，并覆盖 HTTP 被动监听威胁；完成前不宣称 remember 可用。

需要同步检查：`src/auth/login.ts`、`src/web/login.js`、`src/client/session-state.ts`、设置面板文案和 `crypto:off` 集成测试。

**已完成/验收（2026-08-21）**：`crypto:off + remember=true` 已明确拒绝，不生成 pending device registry 记录、不写入 R；客户端保持 fail-closed，不回退明文业务通道。首次登录、Cookie 过期、网关重启和浏览器重开相关回归已覆盖；远程恢复需切换到 `crypto:auto/on`。

### 15.4 P1：修复明文门控的热更新与失败回滚

继续修改要求：

1. `listenerChange` 必须包含 `host` 和 `allowInsecureRemote`；修改这两个字段时立即重新绑定或执行等价的运行时安全检查。
2. 安全检查最好在候选 listener 成功绑定后、提交全局 `state` 前完成；如果只能在 swap 后检查，必须完整恢复旧 listener、旧 `state`、旧 `activeCfg` 和磁盘配置。
3. `GatewayListener.stop()` 需要清理 `activeCfg`，或明确区分“已停止但待恢复”的事务状态；不能让下一次 rebuild 使用被拒绝的配置作为 `prevCfg`。
4. 配置 PUT 应具备事务语义：失败后旧端口仍可访问，`state.cfg`、`activeCfg`、gateway.yml 和 settings API 必须一致。
5. 安全判断应使用 `server.address()` 返回的实际绑定地址；不要把 `localhost` 的名称解析结果和配置字符串直接当作安全证明。

**已完成/验收（2026-08-21）**：`host`/`allowInsecureRemote` 热更新已纳入 listener 事务；运行中的明文远程降级关闭后立即拒绝并回滚到旧 listener，host 修改反映到实际 socket 地址，guard 失败不会造成停机或状态分裂，并发 PUT 保持单一配置提交者。listener rollback、allow 热修改、host 重绑和实际地址安全判定均有自动化覆盖。

### 15.5 P1：恢复链并发与协议行为

1. `ResumeChallengeTable` 不应以 sessionId 只保留一个 challenge；应按 challengeId 存储，并保留 sessionId/tabNonce 绑定及容量限制，使同一 main session 的多个 tab 可以并发各自完成一次 resume。
2. 每个 challenge 仍必须一次性消费、过期清理、绑定完整 proof；不能为了支持多 tab 而放宽重放检查。
3. 增加同一 session 并发 resume、一个 challenge 重放、错误 tabNonce 和 challenge 超时测试。

**已完成/验收（2026-08-21）**：`ResumeChallengeTable` 已按 challenge 独立保存并保留 session/tab 绑定；同一 main session 的多个 tab 可并发各自完成一次 resume，每个 challenge 仍一次性消费并拒绝重放。多 tab resume、错误 tabNonce、超时和重放回归均已覆盖。

### 15.6 P2：边界、日志、文档与真实 HTTP 验收（历史问题，已完成自动化收口）

1. `isLoopbackHost()` 严格校验 IPv4 每个 octet 在 0..255；不要无条件信任 `localhost`，安全判定优先使用解析后的实际监听地址。
2. `allowInsecureRemote:true` 必须产生明确的 warn/audit 记录，并在状态 API 或启动日志中标明当前处于明文远程降级；文档与实现保持一致。
3. 更新 `examples/gateway-lan.yml`，删除“非回环 HTTP 因 WebCrypto 不可用、必须先开 TLS”的过时说明。
4. 更新 `examples/gateway-ipv6.yml` 及相关文档，删除 AES-GCM/双层 AES-GCM 等旧协议描述，统一为当前 ChaCha20-Poly1305 与应用层 AEAD 语义。
5. 增加真实非 loopback HTTP 的端到端测试：登录、`/api/rpc`、加密 WS、页面加载和恢复链都要经过非 loopback listener，而不是只访问内层 127.0.0.1 设置 API。
6. 补充 P0/P1 回归测试：R 不出普通 HTTP、旧/新 R 重放、并发 refresh、crypto:off remember、allowInsecureRemote 热修改、host 重绑、guard 失败回滚和多 tab resume。

**已完成/验收（2026-08-21）**：`isLoopbackHost()` 边界、显式明文降级审计/状态、当前 ChaCha20-Poly1305 与应用层 AEAD 文档语义，以及 P0/P1 回归项均已覆盖。真实非回环 HTTP 集成目标已覆盖登录、应用层 AEAD `/api/rpc`、恢复和相关 listener 路径；显式 `allowInsecureRemote` 明文降级与默认拒绝也已覆盖。自动化验收为真实集成目标 22/22、完整 integration 53/53；真实浏览器真机和抓包仍未执行，作为后续现场验证事项。

### 15.7 完成后门槛已达到/后续维护要求

**完成状态（2026-08-21）**：上述 P0/P1 收口项已完成，自动化验收门槛已达到；HTTP 可用性、应用层数据面加密、恢复凭据不被被动录制单独重放三项结果已分别核对。`npm test` 294/295（19 suites, 1 skipped, 0 failed）、`npm run test:protocol` 41/41、`npm run build`、`npm run pack:smoke`（94 files）通过；真实集成目标 22/22、完整 integration 53/53 通过。

后续维护要求：

- 保持 HTTP 入口目标不变：非 loopback `crypto:auto/on` 继续使用应用层 AEAD，loopback `crypto:off` 保留，非 loopback `crypto:off` 默认拒绝，只有显式 `allowInsecureRemote` 才能明文降级；
- 不得重新引入普通裸 `{r}`、匿名 AEAD refresh 或 crypto:off R-only 恢复路径；登录和 device-proof response 的 R 必须继续只存在于加密 `refreshEnvelope` 密文内；
- 保持 DeviceRegistry 的原子 rotate/tombstone、resume challenge 一次性消费和多 tab 绑定语义；
- 真实浏览器、实际部署拓扑和抓包验证由用户后续执行；本批次不声称这些现场验证已完成，也不将其未执行视为自动化批次失败。
