# 远程会话滑动续期 + Token 轮换周期（tokenLifetime）方案

> 独立方案文档。背景：用户希望远程访问的会话模型从"固定 TTL + 静态 token"改为
> "滑动续期（2h 窗口）+ token 可配置轮换周期"；本文记录目标语义、与当前实现的差距、
> 回退兼容（发布清单）与安全权衡。配套实现完成后在 `ACCEPTANCE_STATUS.md` 回填验收。
>
> **状态：已实现（2026-08-18）**，实现与验收回填见 `ACCEPTANCE_STATUS.md`；§6 发布清单（上架前切 `'12h'`）仍为发布期待办。

## 1. 目标语义（最终模型）

### 1.1 会话侧（滑动续期）

| 场景 | 期望行为 |
|---|---|
| 浏览器一直保持连接 | 会话一直存在，**不需要重新输入 token** |
| 断线 ≤ 2 小时 | 可直接恢复会话（resume），**恢复后 2h 倒计时重新计满** |
| 断线 > 2 小时 | 会话被清，服务端密钥完全刷新，需重新登录 |
| token 轮换发生时 | **已保持会话 / 2h 可恢复窗口不受影响** |

实现载体：`session: browser+<dur>` 增加**滑动**语义（browser 模式），
`fixed:<dur>` 保持固定到期不滑动。默认值由 `browser+12h` 改为 **`browser+2h`**。

### 1.2 Token 侧（新增配置 `tokenLifetime`）

"密钥"= 随机生成的用户输入 Token（32B base64，明文存 `gateway.yml`）。

| 取值 | 行为 |
|---|---|
| `permanent` | token 永久有效（仅手动 `dsh-remote token --rotate` 轮换）。**测试期默认** |
| `once` | 任一客户端用当前 token 登录成功后，服务端**立即生成新 token 并轮换** |
| `10m/30m/1h/3h/6h/12h/1d` | 到期服务端**自动生成新 token 并轮换**（新 token 写回 gateway.yml） |

轮换后的统一行为（所有轮换路径一致）：

- **R 刷新凭据跟随失效**：R 内嵌 verifier 文件指纹（fp），轮换重写 verifier → fp 不匹配 → `verifyRefresh` 返回 `rotated`（当前已天然成立）。
- **已保持会话与 2h 恢复窗口不受影响**：会话密钥 Ks 独立于 token/verifier，轮换不触碰会话对象（当前是 `killAll('token-rotated')`，需反转）。
- 新 token 自动写回 `gateway.yml`，操作者用 `dsh-remote token` 查看。

**发布清单（上架前人工动作）**：`defaultConfig()` / `GatewaySchema` 中
`tokenLifetime` 默认由 `'permanent'` 切为 `'12h'`，同步 README 默认值说明。

## 2. 当前实现与差距（现状证据，2026-08-18）

### 2.1 会话生命周期（现状）

- `expiresAt` 在 `create` 时一次性设定：`now + policy.durationMs`
  （`src/session/manager.ts:106`）；30s sweeper 到期 `kill`（`manager.ts:311-325`）。
- **没有任何滑动续期**：全仓库 `expiresAt` 只有三处读写——设置（`manager.ts:106`）、
  sweeper 读（`manager.ts:314`）、`ttlMs` 上报读（`src/auth/login.ts:234`/`:412`）。
- `parseSessionPolicy`（`src/config.ts:216-223`）的 `fixed` 标志当前是文档性的：
  服务端只用 `durationMs` 设硬顶，`browser+` 与 `fixed:` 无行为差异
  （浏览器关闭语义由客户端 sessionStorage 承担）。
- 默认 `session: browser+12h`（`src/config.ts:66`/`:90`）。
- `ROTATE_INTERVAL_MS = 24h` 服务端密钥轮换（`manager.ts:15`）不重置 `expiresAt`，
  只重置 `rotateAt`（`manager.ts:303`），换新 sessionId 但保留会话对象与 TTL。

### 2.2 resume（现状）

- `handleResume`（`src/auth/login.ts:251-316`）：主会话必须仍在内存
  （`login.ts:269-275`，不存在 → 401 `no-session`）；成功派生子会话
  （`manageer.ts` 内 `create`，`login.ts:292-295`），子会话 TTL 全新。
- **resume 不延长主会话 expiresAt**（`login.ts:251-316` 无一处写 `main.expiresAt`）。
- 子会话过期独立被 sweep；父会话被 sweep 清除时级联杀子会话（`manager.ts:170-191`）。

### 2.3 token / verifier（现状）

- token 物化（`token:auto` → 32B b64）写回 `gateway.yml` 明文（`src/index.ts:263`、
  `src/config.ts:277-287`）；日志/控制端点不含 token（`src/index.ts:16-17`）。
- verifier 文件 `remote-verifier.json` 只含 salt/V/iterations（`src/auth/verifier.ts:12-13`,
  `:102-110`）；写入入口：首启引导（`src/index.ts:349-357` `writeVerifier`）、
  enable（`src/index.ts:1042-1045`）、rotate 端点（`src/index.ts:1094`）、
  CLI `generateVerifier`（`src/cli/verifier-ops.ts:33-42`）。
- 指纹 = verifier 文件 sha256（`src/auth/verifier.ts:141-145`）。
- R = b64( rid(32) ‖ fp(32) ‖ exp_be(8) ‖ tag(16) )，tag = HMAC-SHA256(pepper, …)
  （`src/auth/verifier.ts:15-21`, `:190-207`）；校验含 fp 逐位比对
  （`src/auth/verifier.ts:246-249`）→ 轮换后旧 R 全部 `rotated`（现状即符合语义）。
- refresh 用 R 铸新主会话：Ks = HKDF(rid, 'refresh'‖serverRandom)（`src/auth/login.ts:386`,
  `src/protocol/core.js:219-224`），与 token 无关。

### 2.4 token 轮换 → 杀会话（现状，需反转）

所有 `killAll` 触发点（轮换 / 吊销相关）：

| 路径 | 位置 | 处置 |
|---|---|---|
| 30s 指纹 watcher `checkFingerprint` | `src/session/manager.ts:327-342` | **只审计，不杀会话** |
| API `POST token/rotate` | `src/index.ts:1098` | **去掉 killAll** |
| API enable 且 freshToken | `src/index.ts:1051` | **去掉 killAll** |
| CLI `dsh-remote token --rotate` | 直写 verifier（`src/cli/commands.ts:146-161`） | 不经网关代码；watcher 不杀即生效，仅改提示文案 |
| `logout-all` / `token/disable` / mode-switch | `src/index.ts:914`/`:1115`/`:670` | **保留**（显式吊销口） |
| 热重载 session/refresh/padding 变化 | `src/index.ts:340-344` | 现状即不杀会话，不动 |

### 2.5 cookie 维度（现状，不需要改）

- `dsh_remote_session` cookie `Max-Age=7200`（`src/auth/login.ts:27` 统一用于
  login/resume/refresh，:461-471）与滑动窗口 2h 对齐，正好覆盖"2h 内重开可恢复"。
- crypto:on 下 cookie 只是静态资源门（`src/server/proxy.ts:129-143`），resume/refresh
  端点豁免 cookie 门（`proxy.ts:135`）；crypto:off 下 cookie 是数据面身份。
- 超过 2h 无 cookie → 资产 302→/login，客户端恢复链不运行 → 需手动登录（符合目标语义）。

### 2.6 客户端（浏览器，现状大部分可复用，需补一项适配）

- 三层恢复链（`src/client/transport.ts:568-696`）：sessionStorage → IDB resume →
  IDB refresh。resume 401 且有 R → 落 refresh 层（`transport.ts:613-628`）；
  refresh 401（含 rotated）→ 清 IDB 回登录页（`transport.ts:672-682`）。
- 轮换后 R 失效 → refresh 401 rotated → 客户端回落登录页，行为正确，无需改。
- **需补的适配**：Chromium 149+ bfcache 会主动断开 WebSocket，客户端需在
  `pageshow(event.persisted)` / `visibilitychange` 时重建连接
  （改动见 §3.8，现状无此逻辑）。

## 3. 改动清单

### 3.1 `src/config.ts` — 配置与校验

- 默认 `session` 从 `'browser+12h'` 改为 `'browser+2h'`
  （`defaultConfig()` `src/config.ts:66` 与 `GatewaySchema` `:90` 两处）。
- 新增字段 `tokenLifetime: string`，默认 `'permanent'`
  （defaultConfig + schema + 类型定义 `GatewayConfig`），
  注释标注：上架前切 `'12h'`（见发布清单）。
- `validateConfig` 校验 `tokenLifetime` ∈ `REFRESH_POLICIES`
  （复用 `['once','10m','30m','1h','3h','6h','12h','1d','permanent']`，`config.ts:226`）。
- 新增 `parseTokenLifetimeExp(lt, now): number`：时长档返回绝对过期时间，
  `once`/`permanent` 返回 0（结构同 `parseRefreshExp`，`config.ts:233-246`）。

### 3.2 `src/session/manager.ts` — 滑动续期 + 轮换不杀会话

- 新增 `touch(idB64): boolean`：会话存在时 `expiresAt = now + durationMs`
  （browser 语义；`fixed` 模式由调用方跳过或不续）。纯内存写，无 IO。
- **设计约束（注意事项 1）**：续期必须由**数据帧到达驱动**（`acceptFrame` 与
  `handleResume` 内 touch），**禁止另起 `setTimeout` 心跳帧**——后台隐藏标签 >5min
  时 JS 定时器被节流到约 1 次/分钟，定时器心跳会在 5~7 分钟窗口内被服务端误判断线
  （Chrome 88 三档节流基线，详证见 §5.2）。`touch` 不改变 `rotateAt`
  （24h 密钥轮换时序不受影响）。
- `checkFingerprint`：指纹变化时**只审计 `warn`、不再 `killAll('token-rotated')`**
  （保留首轮基线建立逻辑 `manager.ts:329-336`）。

### 3.3 `src/auth/login.ts` — resume 续期

- `handleResume` 成功派生子会话后 `this.sessions.touch(main.idB64)`
  （延长 resume 锚点主会话；`browser` 模式生效）。
- `handleLogin`/`handleRefresh` 不变（新会话 expiresAt 天然全新）。

### 3.4 `src/server/proxy.ts` — 数据面活动续期

- 每个成功处理的 c2s 帧（`handleRpcFrame` / WS 帧统一处理点，`acceptFrame` 之后）
  `sessions.touch(帧所属会话.idB64)`。
- 浏览器一直连接 → 会话永不过期（滑动语义的核心）。

### 3.5 `src/index.ts` — Token 自动轮换

- 抽出 `rotateTokenInternal()`：`cfg.token = b64(randomBytes(32))` →
  `saveGatewayConfigFile(cfg)` → `writeVerifier()`（新 salt/new V，TOKEN 档 100k）
  → 审计。**不含 killAll**。
- `handleTokenRotate`（API rotate 端点）：去掉 `sessions.killAll('token-rotated')`。
- enable freshToken 分支：去掉 `killAll('token-rotated')`。
- `once`：`/login` 路由处理中，login 成功（status 200）后若
  `cfg.tokenLifetime === 'once'` 则 `await rotateTokenInternal()` 再返回响应
  （响应到达时 token 已轮换；R 用旧 fp 签发、随轮换失效，符合已确认语义）。
- 时长档：启动时 `tokenExpiresAt = parseTokenLifetimeExp(...)`，非 0 时起
  检查定时器（约 60s 周期），到点 `rotateTokenInternal()` 并重置下一周期；
  热重载时 dispose 重建。

### 3.6 `src/cli/commands.ts` — 文案

- `token --rotate` 帮助与打印（`src/cli/commands.ts:44`/`:158-159`）：
  "旧会话全部失效" → "已保持会话与 2 小时恢复窗口保留；R 刷新凭据与旧 token 登录失效"。

### 3.7 文档

- `AGENTS.md`：批次索引补一行。
- `README.md` / `PROJECT.md` / `PLAN.md`：`session` 滑动语义、
  `tokenLifetime` 配置与轮换语义、发布清单标注。
- `ACCEPTANCE_STATUS.md`：实现完成后回填验收。

### 3.8 客户端适配：bfcache / pageshow 重连（注意事项 2，Chrome 149+ / Edge 同源）

- **背景**：Chromium 149+（2025 年中）起，带活动 WebSocket 的页面进入 back-forward
  cache 时，Chrome **主动断开 WebSocket**（页面 JS 堆还在、socket 已死）；恢复缓存时
  可能不触发 close/error，部分移动端 app-switch 场景甚至不触发 pagehide/pageshow。
  WHATWG 提案 #12085（2026-01）正推动将该行为写进规范，Edge 同源跟进。
- **改法**（`src/client/transport.ts`）：在 `pageshow`（`event.persisted === true`）
  与 `visibilitychange`（配合 bfcache 恢复）时**校验并重建数据面连接**；不能只监听
  close/error，否则会出现"页面在、连接死、无事件"的静默卡死。重建复用既有恢复链
  （sessionStorage → IDB resume → IDB refresh，`transport.ts:568-696`），
  2h 窗口内无感。
- **位置**：`transport.ts` 的建连/恢复入口（`restoreSession` 附近）。
- **验收**：桌面切走标签页 5 分钟后切回、移动端切 App 后台 30s+ 后切回，各实测一次
  工作台连接自动重建、无手动登录。

## 4. 测试改动

### 4.1 修改

- `tests/integration.test.js` `POST token/rotate -> old session 401`（:1255-1278）：
  改为 rotate 后**旧会话数据面仍可用**、旧 token 登录被拒、R 失效。
- `tests/integration.test.js` enable freshToken（:1322-1348）：同步检查新断言
  （token 换新、旧 token 被拒；会话处理按新语义）。

### 4.2 新增

- 新建 `tests/session.test.js`（滑动续期单测）（✔ 已实施，2026-08-18）：
  browser 模式 resume/数据面活动后 `expiresAt` 延长；fixed 模式不延长；
  sweeper 清理不受影响。
- tokenLifetime `once` 集成测试：登录成功后 verifier 指纹变化、
  新 token 落盘 gateway.yml、旧 token 登录 401、已保持会话保留。（✔ 已实施）
- bfcache 重连（§3.8）：浏览器层手测清单（桌面切走 5min 切回、移动端切 App 切回）
  填入验收步骤；（✔ 手测清单已落入 ACCEPTANCE_STATUS.md，待真机执行）
  transport 层可测的 pageshow 触发路径加单测（若环境允许伪造事件）。

### 4.3 保持不变（已验证天然成立）

- `tests/refresh.test.js` `verifyRefresh: verifier file change -> rotated`（:171-195）。
- `tests/transport-refresh.test.js` refresh 401（含 rotated）清记录回登录（:364）。
- `tests/verifier.test.js` 指纹（:152-203）。
- 全量 `npm test` 验证（当前基线 177/177）。

## 5. 浏览器兼容性核查（Chrome/Edge，2026-08 经 sub-agent 检索核实）

> 检索基于 Chromium 源码（GitHub main 分支）、MDN、WICG/WHATWG 规范、
> 微软官方支持/政策文档、WebKit 官方博客交叉确认；Google 系站点（developer.chrome.com
> 等）网络直连不可达，已用官方 GitHub 镜像替代。详见实现时的检索记录。

### 5.1 存储与凭据层（结论：无阻塞）

| 机制 | 核实结论 | 影响 |
|---|---|---|
| 持久 Cookie（`Max-Age=7200; HttpOnly; SameSite=Strict`） | 关闭浏览器重开**默认保留到过期**；SameSite 只影响发送时机不影响寿命；Chrome 400 天上限（104+）只截断 >400 天 cookie，2h 不受影响 | 无影响 |
| "关闭时清除 Cookie 和网站数据" | Chrome/Edge 均**默认关闭**（`ClearBrowsingDataOnExit` 需显式策略）；InPrivate/无痕关闭即清 | 无影响（用户主动开启属预期失效场景） |
| IndexedDB 自动清理 | Chrome 现行为是**存储压力 LRU（磁盘 80% 上限）**，无"闲置 N 天清除"；"7 天清除"是 Safari/WebKit 特性，且提案未落地为 Chrome 默认 | 无影响（2h 窗口 << 任何阈值；磁盘压力大的移动设备才需注意） |
| 存储分区 / CHIPS | 只分区**第三方 iframe/子资源**；用户直接访问的第一方站点存储不分区 | 无影响 |
| Edge 差异 | 与 Chrome 同源存储代码；跟踪防护 Balanced 默认只挡跨站第三方跟踪器，不动第一方 cookie/存储 | 无影响 |
| iOS（Chrome/Edge=WebKit 内核） | ITP：脚本写 cookie 上限 7 天（**服务端 Set-Cookie 不受限**）；7 天无交互清 JS 可写存储 | 无影响（2h 窗口远小于 7 天；方案用服务端 HttpOnly cookie） |

### 5.2 网络与后台行为层（结论：可完整实现，两条实现注意事项）

| 机制 | 核实结论 | 影响 |
|---|---|---|
| 后台标签定时器节流 | 隐藏 >5min 节流到约 **1 次/分钟**（Intensive Wake Up Throttling，Chrome 88+ 现行基线） | **注意事项 1**：心跳禁止用 `setTimeout` 驱动，否则服务端会误判断线。方案续期在 `SessionManager.acceptFrame` 内（数据帧到达驱动），天然免疫 |
| 后台标签 WebSocket | 页面隐藏时 **WS 不主动断开**（有 WS 的页面默认豁免激进节流；MDN 明文）；frozen 仅 Mobile 默认启用 | 无影响 |
| Memory Saver（Chrome 108+） | 隐藏标签约 **120 分钟**丢弃渲染进程（socket 随之终止）；与 2h 滑动窗口恰好同位——丢弃后 <2h 内重开页面走 resume 即可保持会话 | 无影响 + 语义自洽；服务端以"收到最后一帧时间"续期即可 |
| Energy Saver | 电量 ≤20% 自动激活（笔记本电池），只降视觉/后台活动，**不关网络连接** | 无影响 |
| 睡眠/切网/切 App | 浏览器**不自动重连**，只给 close（代码 1006）；TCP 半开需应用层重连 | 已在 DSH 官方层指数退避重连的职责内 |
| **Chrome 149+（2025 年中）bfcache 断 WS** | 带活动 WebSocket 的页面进入 bfcache 时 Chrome **主动断开 WS**（页面恢复 JS 堆还在、socket 已死）；WHATWG #12085 正推动写进规范 | **注意事项 2**：客户端 transport 需在 `pageshow(event.persisted)` / `visibilitychange` 时重建连接，不能只监听 close（补充为客户端适配项，不在本方案服务端改动范围内） |
| SameSite=Strict 第一方直达 | 输入 URL/书签/历史/刷新**均正常携带**；仅跨站顶层导航（如多域 302 跳入）不发送 | 无影响（直达第一方场景） |
| fetch 流式响应 | 后台隐藏页**不被节流**、持续投递；冻结时数据排队、恢复续吐；无续传断点 | 无影响（DSH 流式拉取已带 offset 语义） |
| 3P cookie 大限 | 2024-07 Google 宣布取消按原计划废弃；Chrome 默认不拦 | 无影响 |

### 5.3 净结论

期望行为（连接保持 / 断线 ≤2h 恢复 / 轮换周期内免密 / 轮换不影响已保持会话）
在**默认配置的桌面 Chrome/Edge 上可完整完美实现**，无阻塞项。两条实现注意事项已落入
改动清单：续期必须**数据帧驱动**（§3.2 设计约束）；客户端需补 **bfcache/pageshow 重连**
（§3.8 客户端适配）。移动端 iOS 受 ITP 约束但 2h 窗口不受影响；用户开启"关闭时清除"/
InPrivate、磁盘压力驱逐属预期失效场景，服务端滑动续期兜底。

### 5.4 待实测项（诚实声明，均不影响净结论）

1. Chromium 149+ 之后"带活动 fetch 流/ReadableStream 的页面进入 bfcache"时流的
   断开与续投行为（本环境未取得一手官方文档；工作台场景在实现后实测确认，偏低风险）。
2. `AllowAggressiveThrottlingWithWebSocket` 在当前调度器源码中的确切实现（官方博客
   可反推"有 WS 的页面默认豁免激进节流"，Blink scheduler 源码未逐行复核）。
3. Energy Saver / Memory Saver 各版本默认开关与激进档存在 feature-flag/rollout 差异
   （Memory Saver 默认弃用时间 120min 为中等档常量），影响评级"低"，不改变净结论。

## 6. 发布清单（上架前人工动作）

1. `src/config.ts`：`tokenLifetime` 默认 `'permanent'` → `'12h'`
   （defaultConfig 与 GatewaySchema 两处）。
2. `README.md` 默认值说明同步。
3. 重新跑 `npm test` 与 `npm run pack:smoke`。

## 7. 安全权衡（明示）

- 取消"token 轮换杀会话"后：轮换仅吊销 R 与旧 token 登录，不吊销已建立会话。
- 需要立即吊销全部会话时使用既有 `/remote/logout-all`（`src/index.ts:913-918`）
  或 `token/disable`（`src/index.ts:1107-1124`）。
- `once` 模式并发登录：两个客户端同时用同一 token 登录时可能各自触发一次轮换，
  旧 token 均失效，行为仍安全（服务端按 verifier 当前状态校验）。
- R 在 `once` 模式下登录即随轮换失效，"记住我"在 `once` 模式下无实际续命效果
  （签发即死，由 fp 校验天然保证），已获用户确认接受。