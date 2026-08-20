# HTTP 被动中间人防护增强计划

> **实施状态（2026-08-20）**：§13 规划的内容（第一批 · HTTP 数据面约束、第二批 · resume proof、第三批 · 设备绑定 R + AEAD 控制层 refresh、第四批 · 恢复链整合，后者随第三批客户端改造落地）**已全部实施完成**，并经历两轮审查修复——服务端 F1–F5、客户端 C1/C4/C5 + P1–P4。全量 `npm test` **285/285**（19 套件）、`npm run test:protocol` 40/40、`npm run pack:smoke`（94 文件）通过。正常登录、`Ks` 派生、AEAD 业务帧、SeqState、session rotation、WebSocket 与在线会话逻辑均保持不变。§10.1/§12 的 v2→v3 补绑已收敛并核对到与代码一致：客户端已删除补绑死代码（`maybeUpgradeToV3`/`sendRegisterDeviceControl`），「旧记录无法自动补绑」是真实限制（服务端 `DeviceRegistry` 槽位只在登录 `remember=true` 时刻铸造），补绑需服务端新增「为现存 R 铸造 deviceId」控制端点（待主 Agent 后续裁决）。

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

当前 `R` 如果作为普通 HTTP 请求体发送，监听者可以复制它并独立调用 refresh。本计划要求：

- 有当前 `Ks` 时，`R` 只能放入现有 AEAD 控制层；
- 无当前 `Ks` 时，不发送完整 `R`，改用设备密钥证明；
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
dsh-remote-resume-proof-v1
dsh-remote-device-proof-v1
dsh-remote-refresh-proof-v1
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

### 5.2 有 `Ks` 时的 refresh

如果浏览器仍有有效 main `Ks`，refresh 控制消息必须进入现有 AEAD 控制层：

```text
HTTP → 现有加密 carrier → AEAD 控制消息 → refresh/R
```

`R` 不得作为普通 `/remote/refresh` HTTP JSON body 出现。控制消息必须有明确的操作类型和版本，并与普通业务 RPC 分离；不改变业务帧格式和现有 `Ks` 派生。

### 5.3 无 `Ks` 时的设备证明 refresh

如果浏览器没有当前 `Ks`，不能把完整 `R` 发回明文 HTTP。流程如下：

1. 客户端发送 `deviceId`；
2. 服务端查找设备记录，生成一次性 challenge 和临时 P-256 ECDH 密钥对；
3. 服务端返回 `deviceId`、challenge、临时公钥和短期过期时间；
4. 客户端使用设备私钥与服务端临时公钥计算 ECDH shared secret；
5. 双方使用 HKDF 信息 `dsh-remote-device-proof-v1` 派生 proof key；
6. 客户端用现有 ChaCha20-Poly1305 AEAD 加密证明内容；
7. 服务端验证 proof、设备公钥、challenge、设备状态和 R 状态；
8. 验证成功后才创建新 session，并生成新的设备绑定 R。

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
4. 新 R 通过 AEAD 控制层返回，或在设备证明流程中由服务端关联；
5. 客户端替换旧 R；
6. 旧 R 再次使用返回 401。

refresh registry 必须持久化，复用项目现有文件存储方式，不引入数据库依赖。网关重启后仍必须保留消费、撤销、绑定和过期状态。

旧版本 R 没有设备绑定，升级后拒绝旧格式 R，客户端清理后重新登录建立新设备绑定；不得保留旧 R 的无证明兼容路径。

**旧格式 R 的温和降级（2026-08-20 审查补充）：**

- **优先用现有 `Ks`，不要因旧 R 格式而被强制重登。** 升级后首次 restore 时，若 sessionStorage/IndexedDB 中仍有有效 `Ks`，先走正常 resume（新 resume proof），不触碰 R；仅当 `Ks` 失效（resume 401）才评估 R。
- **旧格式 R 的处置分两种**：结构可解析但无设备绑定字段 → 返回明确 `R_NO_DEVICE` 错误（非 401），客户端 `idbRemoveKs` 保留 R 之外的记录、不整条 `idbClear`，落到登录页并提示「设备凭据已过期，请重新登录以绑定此设备」；结构不可解析/长度不符 → 按现有 `bad-refresh` 处理。
- **现状基线（核实）**：`restoreSession`（`src/client/session-state.ts`）对 refresh 只有 HTTP 401 才清理记录（`idbClear`），网络/超时/MAC/conf 错误保持 fail-closed。因此服务端不能用裸 401 表达「旧格式 R」——否则客户端会误删仍有效的 `Ks` 与 R、被踢去登录。新错误语义必须与现有「仅明确 401 清理」的恢复链兼容。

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

客户端使用现有 main `Ks`，通过 HKDF 信息 `dsh-remote-resume-proof-v1` 派生 proof key，并用 AEAD 保护：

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
refresh = 当前 Ks 下的 AEAD 控制消息，或 deviceId + challenge + device proof
```

### logout

logout 可以继续使用当前 Cookie 与 session 的绑定检查，因为 logout 只会销毁权限，不会授予权限。不得接受仅凭 body 中 sessionId 注销其他 session。

## 8. 客户端恢复链与错误语义

恢复顺序调整为：

```text
1. sessionStorage Ks
2. IndexedDB Ks → resume challenge + Ks proof
3. 当前仍有 Ks → AEAD refresh
4. 没有 Ks → device proof refresh
5. 失败后登录
```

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
- `src/server/rpc-proxy.ts`：增加 AEAD 控制消息路由；refresh/resume 不扩大明文路径，不改变业务 RPC。
- `src/server/ws-proxy.ts`：保持首帧 AEAD 验证和现有 WS 事件泵。

### 客户端

- `src/client/session-state.ts`：resume challenge/proof、AEAD refresh、无 Ks 的 device proof、旧 R 401 清理和现有 fail-closed 语义。resume 仅 `no-session` 才剥离 Ks 降级；`no-challenge`/`bad-proof` 不清除任何恢复材料（详见 §6.3）。
- `src/client/idb.ts`：增加 device private key、deviceId、R 和存储版本；不改变 Ks 记录逻辑。存储版本升级与旧记录兼容（详见 §10.1）。
- `src/client/transport.ts`：保持 gates，恢复未成功前不放行业务请求。
- `src/client/fetch-wrapper.ts`：将控制消息交给现有加密封装，禁止 R 出现在普通 HTTP body。
- `src/client/frame-io.ts`：仅复用现有长度读取和限制，不改变帧格式。

## 10. 存储与持久化

### 10.1 IndexedDB 记录版本兼容（2026-08-20 审查补充）

- **目标**：已登录 + 已 remember 的用户升级后不能丢 `Ks`/`R`、不能被强制重登。
- **现状**：`restoreSession`（`session-state.ts:441`）对 `v !== 2` 的记录直接 `idbClear`；`idb.ts` 的 record shape 是 `{ v:2, sessionId, ks, seqC2s, seqS2cNext, remember, r? }`。
- **方案**：新增 `v:3`（在 v2 基础上增加 `deviceId`/`devicePub`/`devicePriv` 或仅设备私钥的存储字段）。读到 `v:2` 且缺设备字段时**不整条清库**：`Ks`/`R`/seq 继续用（可先走 resume/Ks），并走一次设备注册流程补绑；仅当既无 `Ks` 又无 `R` 且版本不识别时才 `idbClear`。禁止把「缺设备字段」当作「坏记录」清掉。
- **实施收敛（2026-08-20 客户端审查修复）**：「走一次设备注册流程补绑」在无服务端配合下**无法落地**，已在客户端收敛删除（`session-state.ts` 不再有 `maybeUpgradeToV3`/`sendRegisterDeviceControl`）。核对结论：服务端 `DeviceRegistry` 槽位（deviceId）只在登录 `remember=true` 时刻铸造；`handleRegisterDeviceControl` 对未知 deviceId 返回 401 `no-device`、对已绑不同 pub 返回 `bad-proof`、ridProof 必须由 registry **当前 ridHex** 派生——而 v2/crypto:off 旧记录不带 deviceId，客户端无法自造存在槽位的 id。「不能补绑」是真实限制而非 bug：补绑需服务端新增「为现存 R 铸造 deviceId」控制端点（待主 Agent 后续裁决）。本批次客户端契约内：v2 记录保持 `Ks`→resume、device-bound R→legacy `{r}` refresh、其余 C4 拒绝落登录；要获得 device-proof 离线恢复需用户重新登录（remember=true）重新绑定设备。
- **私钥存储形态**：`crypto.subtle` 的不可导出私钥（`CryptoKey`，`extractable:false`）与 noble 字节模型不兼容（v9 已去 `CryptoKey`）。需明确设备私钥用**不可导出的 `CryptoKey` 存 IndexedDB、仅用于 `crypto.subtle.sign`**，或降级为可导出字节（`extractable:true`）与 noble 引擎一致。**推荐后者**（与 Ks 现有 v9 字节模型一致、实现简单），但必须接受「IndexedDB 泄露 = 设备私钥泄露」的等价残余风险，并在文档注明。

### 10.2 R 状态持久化（2026-08-20 审查补充）

- **现状缺口**：`consumedOnce`（`login.ts:61`，refresh `once` 消费集）与 refresh registry 都是纯内存 Map；网关重启即清空，§12 的「重启后消费/撤销状态仍有效」目前无法实现。
- **方案**：refresh registry / 消费/撤销状态落盘到 profile 目录（复用 `verifier.ts` 的 `<profile>` 路径模式），如 `remote-refresh-registry.json`（`{ ridHex, deviceId, devicePub, expiresAt, revoked, consumedAt, createdAt, lastUsedAt }`）。启动时加载、写时 `fs.writeFileSync` 原子替换 + `chmod 0600`（Windows best-effort，与 `verifier.ts` 一致）。
- **规模约束**：registry 需有上限（参照 `consumedOnce` 的 4096 上限）与过期清理（基于 `expiresAt`/`revoked` 的启动时 + 定时裁剪），避免无界增长。
- **不引入数据库依赖**：继续用文件存储，与「不引入新依赖」约束一致。

## 11. 兼容性要求

### 已建立会话

升级后不主动杀死已有正常 session；已有 `Ks`、业务帧、WebSocket、rotation 和在线生命周期继续有效。

### 新客户端恢复

- 有 Ks：走新 resume proof；
- 无 Ks 但有设备私钥和新 R：走设备证明 refresh；
- 只有 Cookie：不能恢复业务权限；
- 只有旧 R：返回 `R_NO_DEVICE`，客户端优先用现有 `Ks` 恢复，仅当 `Ks` 失效时提示重新登录以绑定设备（温和降级，见 §5.4）。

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

- **升级兼容**：v2 记录（有 Ks/R、无设备字段）不整条清库，`Ks` 继续用（resume）或 device-bound R 走 legacy `{r}` refresh；**设备补绑已收敛删除**（2026-08-20 客户端审查修复，见 §10.1）：服务端槽位仅登录时刻铸造，无设备字段旧记录无法在无服务端配合下补绑，保持 v2（不假装 v3）；仅无 Ks 且无 R 的不可识别记录才清（§10.1）；
- **重启保留**：refresh registry / 消费/撤销状态从磁盘加载并保留，重启后旧 R 仍被拒绝（§10.2）；
- **registry 规模**：上限 + 过期清理，无界增长时旧条目被裁剪（§10.2）。

### R/设备绑定

- 登录成功注册设备公钥；
- 普通 HTTP refresh body 不出现完整 R；
- 有 Ks 时 R 只在 AEAD 控制消息中传输；
- 无 Ks 时 HTTP 中不出现完整 R；
- 只有 deviceId、错误设备 proof、错误 deviceId、过期/重放 challenge 全部失败；
- refresh 成功后旧 R 立即失效；
- 重启后消费/撤销状态仍有效（依赖 §10.2 的持久化 registry，非纯内存）；
- 旧格式 R 被拒绝（返回 `R_NO_DEVICE`，客户端走温和降级不误删 `Ks`，见 §5.4）；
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
4. 有 Ks 时走 AEAD 控制层；
5. 无 Ks 时走 device proof；
6. refresh 成功后轮换旧 R；
7. 持久化消费/撤销状态；
8. 拒绝旧格式 R。

### 第四批：恢复链整合

最终恢复链：

```text
sessionStorage Ks
→ IndexedDB Ks + resume proof
→ 当前 Ks + AEAD refresh
→ device proof refresh
→ 登录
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
