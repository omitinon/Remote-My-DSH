# REMOTE_AUTH_REFRESH_PLAN - 远程访问凭据刷新与设置页收敛

> 状态：**已实施（2026-08-18 提交）。** 用户拍板 4 个决策点后形成本 plan，随后完整实施并通过 `npm test` 177/177、`test:protocol` 35/35、`pack:smoke`。
> 本文档记录设计事实、困境与改动落点。

## 1. 背景与动机

用户提出三条需求：

1. **远程访问时"远程访问"设置页不可见**（用户在远程会话中不应看到/操作网关自身的配置入口）。
2. **"保存此设备"应存登录凭据，下次自动登录**（现状 remember-me 存的是会话密钥 Ks，撑不过网关重启/12h 会话过期，不满足长期自动登录）。
3. **设置页可选"Token 刷新时间"**（默认 12h；可选 once/10m/30m/1h/3h/6h/12h/1d/permanent）；刷新后**已登录会话不受影响**继续可用；断线恢复改 2h；超 2h 靠自动登录恢复；token 轮换后需重新输入新 token。

核心矛盾：现状的"记住此设备"存的是会话密钥 Ks（IndexedDB），其生命周期被服务端主会话的内存存活期框死--网关重启或会话过期后 Ks 记录失效，无法自动登录。而客户端**不能直接存访问 token**（token 是 PBKDF2 主输入材料，等同长期主密钥，XSS 即获永久登录能力）。需要一个介于 Ks 与 token 之间的长效可撤销凭据。

## 2. 现状调研结论（2026-08-18，基于当前工作树）

### 2.1 认证与会话：无"登录 Token"概念

- 登录是两步 challenge-response + 一次性 ECDH（`src/auth/login.ts:62-208`）。成功后服务端只下发两样：HttpOnly cookie `dsh_remote_session` + JSON body（crypto:on 含 sessionId/sessionSalt/conf 帧；crypto:off 仅 `{ok:true, cryptoOff:true}`）。
- **不存在独立"登录 Token"**：访问 token 仅在登录前用于派生 `k = PBKDF2(token, salt)`，登录后不再以明文形式参与任何东西。token 落盘在 gateway.yml（`src/config.ts:238-249`，plaintext，mode 0600 best-effort）；服务端另存 verifier（V）+ pepper。
- 三套密钥各司其职：
  - `k = PBKDF2(token, salt)`：token 派生密钥，从不出现在数据面。
  - `Ks = HKDF(k ‖ ECDH_ss, sessionSalt)`：会话主密钥，每次登录新派生。服务端只存内存（`Session.ksBytes`，`manager.ts:99`）；客户端存 sessionStorage（key `dsh_remote_ks`）/ IndexedDB（remember 时）。
  - cookie `dsh_remote_session`：crypto:on 时只是静态资产门控标记；crypto:off 时是数据面唯一身份。

### 2.2 remember-me 现状：存的是 Ks，不是 token

- 登录页 checkbox（`src/web/login.html:43-49`）：commit `cace17c` 把它设为默认勾选。
- remember=true 时，`login.js:446-459` 把 Ks record（v2, sessionId, ks:b64, seqC2s:0, seqS2cNext, remember:true）写入 IndexedDB（db=`dsh-remote`, store=`ks`, key=`persist`）。
- transport.ts 恢复链（`src/client/transport.ts:421-479`）：先查 sessionStorage（tab 内），没有再查 IndexedDB 跑 `resumeHandshake`：POST `/remote/resume { sessionId, tabNonce }` -> 服务端用主 session 的 `ksBytes` 派生 `Ks_tab`（`login.ts:216-281`）。
- **关键限制**：resume 依赖服务端内存里主 session 还活着。`SessionManager` 纯内存（`manager.ts:58-63` 三个 Map），网关重启清空所有 session（`manager.ts:1-8` 注释 PLAN §5.2）。所以 remember 只在主 session TTL 内有效，**不是跨重启自动登录**。
- `cace17c` 还改了 resume 401 处理：服务端不认识此 session 时清 IndexedDB 记录并跳 `/login`（`transport.ts:457-465`），不再静默退化明文 passthrough。

### 2.3 会话 TTL 与"断线恢复"

- 默认会话 TTL = `browser+12h`（`src/config.ts:60,83`），解析后 `durationMs = 12h`。`manager.ts:106` `expiresAt = now + durationMs`。
- **代码里不存在"2 小时"常量**：全仓 grep `7200/2h/断线恢复` 无命中。最接近的是会话总寿命 12h 和密钥轮换 5 分钟在途宽限（`KEY_GRACE_MS`，`manager.ts:16`）。
- cookie 属性（`login.ts:325-329`）：`HttpOnly; SameSite=Strict; Path=/`，**无 Max-Age/Expires** -> 浏览器视为 session cookie，关浏览器即丢。
- 服务端密钥轮换：每 24h 一次（`ROTATE_INTERVAL_MS`，`manager.ts:15`），链式 HKDF 派生，旧 id + 旧 c2s key 保留 5 分钟宽限。
- token 轮换：verifier 文件指纹变化触发 `killAll('token-rotated')`（`manager.ts:327-342`），踢掉所有会话。这是"轮换即踢人"，不是"刷新"。

### 2.4 设置面板与"远程访问"页

- 设置面板不是 DSH 官方固定页面，而是基于官方 slot 机制由 client module 注入。`src/client/index.ts:878-892` 向 `settings.section` slot 注册 `RemoteAccessPanel`。
- 面板是网关插件自带的 React 组件（`index.ts:316-848`），手写 JSX，自带 zh/en i18n 字典（`index.ts:91-219`）。
- 配置项持久化在服务端 gateway.yml（`config.ts:239` `saveGatewayConfigFile`），前端不缓存配置，每次从 `GET /api/remote-gateway/config` 拉取。
- **没有现成"是否远程"标志位**：`globalThis.__dshRemoteWrapped` 恒为 true（只要模块加载），`__dshRemoteLogout` 仅远程路径赋值。但 sessionStorage 有 `dsh_remote_ks` 记录 = 远程登录过（本机直连没有），可据此判断。

### 2.5 客户端持久化

- sessionStorage（key `dsh_remote_ks`）：tab 级，关 tab 即丢。`{v:2, sessionId, ks:b64, seqC2s, seqS2cNext, remember}`。
- IndexedDB（db=`dsh-remote`, store=`ks`, key=`persist`）：remember 时存 Ks 字节，跨 tab/跨浏览器重启持久化。
- ECDH 密钥对：一次性、不持久化、每次登录重新生成（`login.js:345-346`）。
- **token 从不被前端持久化**（`login.js:475` 只在内存用于本次 PBKDF2）。

## 3. 设计方案

### 3.1 决策固化（用户已拍板）

| 决策点 | 选择 |
|---|---|
| 自动登录凭据 | **刷新凭据 R**（服务端用 pepper 签发的无状态 blob，存 IndexedDB） |
| 刷新时间语义 | R 的 TTL；过期后**未登录设备**不能再用 R 换会话，**已登录会话不受影响**继续活到自身 12h 寿命 |
| 断线恢复 2h | cookie 加 `Max-Age=7200`（2h），关浏览器 2h 内重开免重登 |
| 隐藏远程访问页 | **双保险**：客户端藏面板 + 网关层拒绝非 GET 的 `/api/remote-gateway/*` |

### 3.2 核心设计：R 刷新凭据（无状态、pepper 绑定）

#### 为什么 R 不需要客户端持有 token

现有 resume 能工作，是因为客户端和服务端**对称持有 Ks**（客户端 IDB 存 Ks，服务端内存有 Ks），`Ks_tab = HKDF(Ks, 'tab'‖nonce‖random)` 两边都能算。

但 refresh 的前提是服务端内存会话**已没了**（重启/过期）。没有 `main.ksBytes` 可派生。而客户端**不能存 token/k**（XSS 即获永久登录 = 主密钥泄露）。

解法：R 里嵌入一个 32B 随机 `rid`（设备密钥），`Ks = HKDF(rid, 'refresh' ‖ serverRandom)`。服务端从 R 解出 rid，客户端从自己存的 R 解出 rid，两边对称派生新 Ks。rid 是随机设备密钥，不是主 token；泄露窗口有界（TTL + token 轮换即撤销）。与 `deriveTabKey` 同构，零新密码学。

#### R blob 结构（88 字节，b64 ≈ 120 字符）

```
R = b64( rid(32) ‖ fp(32) ‖ exp_be(8) ‖ tag(16) )
```

- `rid`：32B 随机设备密钥（登录时 `core.randomBytes(32)`）
- `fp`：32B 当前 verifier 文件指纹（sha256 digest 的 raw bytes）
- `exp`：8B 大端过期时间戳（ms）；`0` = 永久（once/permanent 模式）
- `tag`：`HMAC-SHA256(pepper, rid ‖ fp ‖ exp_be)` 前 16 字节（128-bit MAC，防伪造）

客户端只需从 R 切出前 32 字节 = rid（无需验 tag，tag 由服务端验）。

#### 刷新时间配置枚举（cfg.refresh）

`'once' | '10m' | '30m' | '1h' | '3h' | '6h' | '12h' | '1d' | 'permanent'`，默认 `'12h'`。

| 值 | exp 语义 | 单用？ |
|---|---|---|
| `once` | exp=0（不过期） | **单用**：服务端 in-memory consumed-rid 集合，用过即拒 |
| `10m`..`1d` | exp = iat + 时长 | 多用（TTL 内） |
| `permanent` | exp=0 | 多用，永不过期 |

所有模式均受 **token 轮换撤销**：R 里的 `fp` ≠ 当前 verifier 指纹 -> 401，必须重输 token。

#### 'once' 单用机制

服务端维护 in-memory `Set<ridHex>`（consumed），有界（4096，超限淘汰最旧），重启清空（重启本身就是信任边界，所有会话也清了）。`refresh==='once'` 时成功 refresh 后加入 consumed；再次使用 -> 401。其他模式不查此集合。

### 3.3 恢复链时序（用户视角）

| 场景 | sessionStorage | IDB Ks | IDB R | 服务端会话 | 行为 |
|---|---|---|---|---|---|
| 同标签页刷新 | 有 | 有 | 有 | 活(12h) | sessionStorage 直恢复，0 网络往返 |
| 关浏览器 5min 重开（remember） | 空 | 有 | 有 | 活(12h) | resume 握手换 tab 会话 |
| 关浏览器 3h 重开（remember，cookie 已过期） | 空 | 有 | 有 | 活(12h) | resume 握手（cookie 不影响 crypto:on resume） |
| 关浏览器 13h 重开（remember，R 12h） | 空 | 有 | 有 | **死**(12h 过期) | resume 401 -> **refresh**（R 未过期）-> 新主会话 |
| 关浏览器 13h 重开（remember，R permanent） | 空 | 有 | 有 | 死 | resume 401 -> refresh -> 新主会话 |
| 关浏览器 13h 重开（remember，R 'once' 已用） | 空 | 有 | 有(once,已消耗) | 死 | resume 401 -> refresh 401（consumed）-> 清 R，跳 /login 重输 token |
| 网关重启后重开 | 空 | 有 | 有 | 死(重启清空) | resume 401 -> refresh -> 新主会话（R 无状态，重启不影响） |
| token 轮换后 | 空 | 有 | 有(fp 旧) | 死(killAll) | resume 401 -> refresh 401(fp 不匹配) -> 跳 /login 重输新 token |
| 未勾 remember，关浏览器重开 | 空 | 无 | 无 | - | cookie 2h 内：cookie 直登（crypto:off）；超 2h：跳 /login |

**关键性质**：refresh 成功不影响任何其他在线会话（新会话是独立主会话）；R 失效只影响"下次自动登录"入口。

## 4. 文件级改动落点

### 服务端

#### `src/config.ts`
- `GatewayConfig` 接口加 `refresh: string`（:37 附近）
- `defaultConfig()` 加 `refresh: '12h'`（:60 附近）
- `GatewaySchema` 加 `refresh: z.string().default('12h')`（:83 附近）
- `validateConfig` 加枚举校验：值必须在那 9 个里，否则 throw（:103 块内）
- 新增 `parseRefreshExp(refresh: string, now: number): number` -> 返回 exp（ms；0=once/permanent）。`once`/`permanent` -> 0；`10m`->now+600000 等。复用 `parseSessionPolicy` 的乘数表思路。

#### `src/auth/verifier.ts`
- 新增 `issueRefresh(verifier, refreshCfg: string): Promise<string>`
  - rid = `core.randomBytes(32)`；fp = `await verifier.verifyFileFingerprint()` -> hex -> raw 32B
  - exp = `parseRefreshExp(refreshCfg, Date.now())` -> 8B BE
  - tag = `createHmac('sha256', pepper).update(rid ‖ fp ‖ exp).digest().slice(0,16)`
  - return `core.b64(rid ‖ fp ‖ exp ‖ tag)`
- 新增 `verifyRefresh(verifier, blob: string): Promise<{ ok: true; rid: Uint8Array } | { ok: false; reason: string }>`
  - unb64 -> 拆 4 段；重算 tag，`crypto.timingSafeEqual` 比较；exp≠0 且 now>exp -> expired；fp≠当前 -> rotated；否则返回 rid
- 头部 `import { createHash, createHmac } from 'node:crypto'`（createHash 已有，加 createHmac）

#### `src/protocol/core.js`（+ `.d.ts`）
- 新增 `deriveRefreshKey(rid: Uint8Array, serverRandom: Uint8Array): Promise<Uint8Array>`
  - `hkdf(rid, info = 'refresh' ‖ serverRandom)`，输出 32B
  - 与 `deriveTabKey(ks, tabNonce, serverRandom)` = `hkdf(ks, 'tab' ‖ tabNonce ‖ serverRandom)` 同构

#### `src/auth/login.ts`
- `handleLogin`（:84-208）：remember=true 时，成功后调 `issueRefresh(verifier, cfg.refresh)`，JSON 加 `r: <R blob>`。crypto:off 模式 R 也下发（cookie 是身份，但 R 用于跨 cookie 过期自动登录）。
- 新增 `handleRefresh(req, body): Promise<LoginResponse>`（仿 `handleResume` :216-281 结构）
  - 解析 `{ r }`；`verifyRefresh` -> rid 或 401
  - 限流 key = `refresh:${ridHex}`（仿 resume 的 `resume:${sessionId}`）
  - `cfg.refresh === 'once'` -> 查 consumed 集合，命中则 401；成功后加入
  - mint：sessionId = `core.randomSessionId()`；cookieValue = `b64(randomBytes(32))`；serverRandom = `randomBytes(32)`；Ks = `deriveRefreshKey(rid, serverRandom)`
  - `sessions.create(sessionId, Ks, { cookieValue })` - **主会话**（parentId=null，与 resume 的子会话不同）
  - 发 conf 帧；返回 `{ ok, sessionId, salt: b64(serverRandom), ttlMs, frame: b64(conf), setCookie }`（与 login 响应同构，客户端复用同一套 conf 验证逻辑）
- cookie `Max-Age`：`cookieHeader`（:325-329）加 `Max-Age=7200`（常量 `COOKIE_PERSIST_S = 2*60*60`）。login/resume/refresh cookie 统一。
- consumed-rid 集合：在 `LoginHandler` 持有 `Map<string, number>`（ridHex -> consumedAt ts），有界 4096，超限淘汰最旧。only 'once' refresh 用。

#### `src/index.ts`
- 路由 `handleRequest`（:712-839）：在 `/remote/logout` 之后、`/remote/` 资产之前，加 `pathname === '/remote/refresh' && req.method === 'POST'` 分支 -> `readBody` + `state.login.handleRefresh` + `writeLoginResponse`
- **双保险**：`handleRequest` 代理缝（:786 `// Everything else...` 前）加判断：`pathname.startsWith('/api/remote-gateway/') && req.method !== 'GET'` -> `writeJson(res, 403, { ok:false, error:'remote-mutations-disabled' })`。GET /state、GET /config 放行（只读，远程可见）。PUT /config、POST enable/token/disable/logout-all 全拒。
- `applyConfig`/`syncManagerOpts`：`cfg.refresh` 不影响运行时 listener，只需透传存盘（`saveGatewayConfigFile(next)` 已统一处理）。`syncManagerOpts` 无需改（refresh 不进 managerOpts）。

#### `src/session/manager.ts`
- 无需改。`create()` 已支持主会话（parentId=null）。refresh 铸造的主会话与 login 铸造的完全一致。
- 注意：refresh 会话**不**触发 `killAll`（与 token 轮换不同）。token 轮换的 killAll 仍踢所有会话--这是 token 泄露后的强失效，与"R 刷新不影响已登录会话"不冲突（轮换是安全事件，刷新是正常续期）。

### 客户端

#### `src/client/transport.ts`
- 导出 `hasGatewaySession(): boolean`（读 `sessionStorage['dsh_remote_ks']` 是否有 v1/v2 记录，:1200-1206 的 `hasPotentialSession` 逻辑抽成函数导出）
- 新增 `refreshHandshake(origFetch, rBlob)`（仿 `resumeHandshake` :357-419）
  - POST `/remote/refresh { r: rBlob }`；`withTimeout` BOOT_TIMEOUT_MS
  - 解析 `{ sessionId, salt, frame }`
  - 从 rBlob 解出 rid（unb64 切前 32B）
  - `ksBytes = await deriveRefreshKey(rid, unb64(salt))`（salt 即 serverRandom）
  - `deriveDirectionKeys` -> c2s/s2c；`decodeFrame(s2cKey, frame)` 验 conf；返回 `SessionState`（remember=true）
- `restoreSession`（:421-479）链改为三级：
  1. sessionStorage Ks -> `restoreFromRecord`（同现）
  2. IDB Ks v2 -> `resumeHandshake`。**401 时不再 throw**，改为 fall through 到 3（清 IDB Ks 记录但不清 R）
  3. IDB 有 `r` 字段 -> `refreshHandshake`。401 -> `idbClear()`（含 R）+ throw（跳 /login）。其他错误 -> throw
  4. 无 -> null
- IDB 记录 shape：v2 加可选 `r` 字段（b64 R blob）。`idbGet`/`idbPut` 透传。`restoreSession` 读 `idb.r` 判断是否走 refresh。

#### `src/web/login.js`
- `doLogin`（:335-462）：remember=true 时，登录成功响应里若有 `data.r`，连同 Ks 一起写 IndexedDB（v2 记录加 `r` 字段）。crypto:off 模式也存 R（用于跨 cookie 过期自动登录）。
- 记录 shape：`{ v:2, sessionId, ks, seqC2s:0, seqS2cNext, remember:true, r: data.r }`

#### `src/client/index.ts`
- **藏面板**：`apply`（:855-892）里 slot 注册前查 `hasGatewaySession()`，为真则跳过 `ctx.slots.inject`（远程时 nav 不显示"远程访问"）。日志记一条 debug。
- **面板内兜底**：`RemoteAccessPanel`（:316）首帧渲染时再查 `hasGatewaySession()`，为真返回"远程模式下不可用"提示（处理 fresh-tab resume 前注册的边角）。
- **刷新时间配置项**：
  - `formFromConfig`（:290-303）加 `refresh: config.refresh`
  - `saveConfig`（:513-523）的 `next` 加 `refresh: form.refresh`
  - i18n `zh`/`en`（:91-219）加 `config.refresh` 标签 + `config.refreshOnce`/`refresh10m`... 选项文案
  - JSX 配置表单（:711-846）加一个 `dsh-remote-form-row`：`<select>` 9 选项
  - `stateData`（:912-932）可选加 `refresh: st.cfg.refresh` 供状态显示

### 构建 / 测试

#### `lib/` 生成
- 改完 `src/` 跑构建脚本（`scripts/build-*.mjs`），生成 `lib/`（不直接编辑 lib，AGENTS.md 约束）。

#### `tests/` 新增
- `tests/refresh.test.js`（或扩展现有 auth 测试）：
  - `issueRefresh`/`verifyRefresh` 往返；tag 篡改 -> 401；exp 过期 -> 401；fp 不匹配（模拟 token 轮换）-> 401；'once' 二次使用 -> 401；'permanent' 多次 -> ok
- `tests/login.test.js` 扩展：remember=true 响应含 `r`；handleRefresh 成功路径（新会话 + conf 帧 MAC 通过）；限流 key 维度
- `tests/integration.test.js` 扩展：
  - 完整链：login(remember) -> 拿 R -> kill 会话模拟过期 -> POST /remote/refresh -> 新会话 -> 数据面可用
  - cookie `Max-Age=7200` 断言
  - 网关层：远程 PUT /api/remote-gateway/config -> 403；GET /state -> 200
  - resume 401 -> 自动 fall through 到 refresh（不再跳 /login）
- `tests/transport.test.js` 扩展：`hasGatewaySession` 导出；refreshHandshake 三级恢复链
- 跑 `npm test` 全套 + `npm run test:protocol` + `npm run pack:smoke`

## 5. 安全权衡（直说）

1. **不存原 token**：R 的 rid 是随机设备密钥，泄露窗口 = R TTL + token 轮换前。比存 token（主密钥永久有效）风险低一个量级。
2. **轮换仍 killAll 在线会话**：token 轮换是安全事件，强失效优先。R 的 fp 校验让所有 R 同时失效--这是"重登需新 token"的实现。在线会话活到自身 12h 过期；要立即踢需 `logout-all`（现已被网关层远程拒，本地可用）。
3. **'once' 重启漏洞**：consumed 集合重启清空，'once' R 重启后可再用一次。可接受（重启罕见，且重启本身已清所有会话，攻击者需在重启窗口内持有 R）。
4. **rid 同源 XSS 残余风险**：与现有 Ks-in-IDB 同级（`transport.ts:18-20` 已记录）。R 不比现状更差。
5. **cookie Max-Age=2h 在 crypto:on 主要影响静态资产门控**：crypto:on 真正的会话恢复靠 IDB Ks/resume/refresh，cookie 只是资产 gate。2h 足够覆盖"关浏览器重开"窗口；超 2h 由 resume/refresh 接管。crypto:off 模式 cookie 是身份，2h 后靠 R refresh。

## 6. 不做的事（边界）

- 不改 `/api/rpc` 唯一数据面载体；`/remote/refresh` 是控制面（同 `/remote/resume`）。
- 不新增文件 readFile/readdir/静态下载接口。
- 不改 verifier/pepper 文件格式（R 复用 pepper，不新增密钥文件）。
- 不改 SessionManager 存储（仍纯内存；R 无状态，refresh 跨重启靠 pepper 解 R，不靠内存）。
- 不改 ECDHE one-shot 登录协议；refresh 是登录后的补充凭据流，不替换 challenge-response。
- 不引入 localStorage（沿用 sessionStorage + IndexedDB 两级）。
- mobileAdapt、remote browse picker 等既有计划不在此范围。

## 7. 验收

### 自动验收（已通过）
- `npm test` 177/177 全绿（含新增 `tests/refresh.test.js`、`tests/transport-refresh.test.js` 及 integration 扩展）
- `npm run test:protocol` 35/35 通过
- `npm run pack:smoke` 通过

### 实施补充说明（与设计略异的落地细节）
- `issueRefresh`/`verifyRefresh` 放在 `src/auth/verifier.ts`；`parseRefreshExp` 在 `src/config.ts` 导出，verifier.ts 内复制了一份乘数表并注释要求两者 lockstep（避免 verifier.ts 运行时依赖 config.ts）。
- `handleRefresh` 限流 key=`refresh:<ridHex>`，在 `verifyRefresh` 之前先从 blob 提取 ridHex（结构合法但伪造的 R 也进入 backoff）。
- 'once' consumed 集合为 `LoginHandler` 内 `Map<string,number>`，有界 4096 淘汰最旧；重启清空（信任边界）。
- resume 401 后若 IDB 有 `r`：`idbRemoveKs()` 清 Ks 保留 R 并 fall through 到 refresh 层；无 `r` 则 `idbClear()` + throw（保留旧 fail-closed 行为，`tests/transport.test.js` 既有测试断言此路径）。
- refresh 成功后回写 IDB（新 sessionId/ks/seq，保留 `r`），`r` 保留使下次可复用（once 模式由服务端拒绝）。
- 远程隐藏设置页双保险：`apply` 里 `hasGatewaySession()` 为真则跳过 slot 注册；`RemoteAccessPanel` 首帧 `useState(()=>hasGatewaySession())` 兜底渲染"远程不可用"。
- `handleRequest` 在 `/remote/` 资产分支后、代理缝前加 `pathname.startsWith('/api/remote-gateway/') && method!=='GET'` -> 403 `remote-mutations-disabled`；GET /state、GET /config 放行走正常 auth。
- `stateData()` 增加 `refresh` 字段。

### 待手测（live 实测交用户）
- login(remember) -> 重启网关 -> 刷新页面 -> 自动 refresh 登录（不重输 token）
- token 轮换后 -> 自动 refresh 失败 -> 跳 /login 要求新 token
- 远程访问时设置页无"远程访问"入口；远程 PUT /api/remote-gateway/config -> 403
- 设置页"刷新时间"下拉 9 选项，改后存盘，新登录的 R 用新 TTL
