# Changelog

本项目的所有显著变更都会记录在此文件中。

### 本批次：审查修复（2026-08-19）｜✅ 已同步

#### Changed

- **F-1 回归修复**：`src/client/session-state.ts` `readSession` 拆两个 try，区分「存储访问异常」（`sessionStorage.getItem` 抛错，如隐私模式/策略禁用 → 一律返回 `null` 视同无记录，IndexedDB resume 层保持可达）与「记录内容损坏」（JSON 解析失败/非对象/Array → strict 下才抛 `DSH_CORRUPT_SESSION`），收敛错误构造到 `corruptSessionError()` helper；修复存储被禁环境下 boot 硬失败 → 无限 /login 循环的回归。
- **F-2 错误传播顺序**：`src/client/fetch-wrapper.ts` 流式响应 pull 错误路径先 `controller.error(err)` 再 `void cancelReader()`，避免错误传播被无界上游 cancel 阻塞导致消费者 read() 永不 reject。
- **F-3 连接销毁兜底**：`src/server/rpc-proxy.ts` 413 超限后补 `res.once('close')` 兜底（`!res.writableFinished && !req.destroyed` 时 destroy），客户端 RST 走 close 而非 finish 时超大上传连接仍被关闭。
- **S-1 模板收敛**：`src/server/proxy-util.ts` 新增 `readReqBody(req, {prefix?, limit?, initial?, guardClose?, tooLargeMessage?, destroyOnTooLarge?})`，统一收口 `settings-api.ts readBody` / `rpc-proxy.ts readPrefix` / `readBodyLimited` 三份重复的 settled+cleanup 模板，行为逐字保持（错误消息、destroy、prefix 跨 chunk + overflow、close 守卫、initial 初始超限）；删除旧函数无死代码。
- **S-3/S-4 死代码清理**：`src/client/session-state.ts` `decodeHandshakeConf` 直接返回 `seq`（省中间变量）；`src/client/panel.ts` `validateConfigForm` 去掉 `ok:false` 分支无用的 `iterations` 字段。
- **杂项**：删除根目录 `NUL` 文件（Windows `> NUL` 重定向意外产物）。

#### Verification

- `npm test`：**233/233**（16 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：审查修复方案.md 批次 1-4，3 个 CodingAgent 执行，主 Agent 复核验收。）

### 本批次：安全边界与资源清理修复（2026-08-19）｜✅ 已同步

#### Changed

- `src/server/proxy.ts`：crypto:off 下精确 `/api/rpc` 明确拒绝，避免有效会话 cookie 触发明文回源。
- `src/server/rpc-proxy.ts`：已知会话的请求体首块及后续数据均执行 frame body 上限检查；超限先返回 413，再关闭上传连接，避免客户端等待响应永久挂起。
- `src/client/fetch-wrapper.ts`：流式响应错误路径幂等取消底层 reader，并校验非法 HTTP 状态及禁止带 body 的 204/205/304。
- `src/server/settings-api.ts`：请求体读取处理 aborted/incomplete close 并清理监听器。
- `src/server/listener.ts`：监听器绑定/热重载失败时关闭失败实例，避免资源泄漏。
- 相关安全、传输、设置 API 与热重载测试同步补充回归覆盖。

#### Verification

- `npm test`：232/232 通过。
- `tests/security.test.js`：11/11 通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：总体审查修复批次，主 Agent 复核。）

### 本批次：恢复链 fail-closed 与数据流读取重构（2026-08-19）｜✅ 已同步

#### Changed

- `src/client/session-state.ts`、`src/client/transport.ts`：已识别的 sessionStorage、IndexedDB、resume 握手损坏/网络/非 401 失败统一保持数据面 gate 并跳转登录，避免恢复失败落入明文 passthrough；保留 resume 401→refresh、明确 401 清理和 refresh 既有语义，瞬时启动失败不再无条件删除 remembered record。
- `src/client/frame-io.ts`：`AsyncFrameReader` 改为 chunk queue + 偏移消费，避免未消费缓冲区反复全量复制；保持 u32 BE、跨 chunk、零长度、多帧、截断错误和独立 frame 副本语义。
- `src/server/settings-api.ts`、`src/server/rpc-proxy.ts`：请求体读取增加 settled guard 与 listener cleanup，保持 body limit、overflow、错误文本、`req.destroy()` 和 `/api/rpc` header-first 鉴权边界；`settings-api.ts` 继续直接依赖 `proxy-util.ts` 的安全响应头。
- `src/client/fetch-wrapper.ts`、`src/client/panel.ts`、`src/index.ts`：保留前一批握手/响应流/面板纯逻辑提取与 proxy context 复用改动。
- `tests/transport-refresh.test.js`、`tests/transport.test.js`：新增恢复失败 fail-closed、记录保留、跨 chunk/EOF/截断/reader 异常及响应重建回归覆盖。

#### Verification

- `npm test`：225/225（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发安全修复/客户端重构/服务端健壮性 Agent，主 Agent 复核。）

### 本批次：Browser 在线会话与远程访问面板 UI 优化（2026-08-19）｜✅ 已同步

#### Changed

- `src/config.ts`：session 支持设置页使用的简洁 `数字+s/m/h` 格式，0 值统一按 30 秒兜底；旧 `browser+<dur>` / `fixed:<dur>` 配置继续读取，并统一解析为 Browser 在线策略。
- `src/session/manager.ts`：增加 WS 在线连接计数、父子会话连接继承、幂等 attach/detach 和断线宽限窗口；连接打开时不因 TTL 到期清理，最后一条连接关闭后才开始保留时间倒计时。
- `src/server/ws-proxy.ts`、`src/server/proxy.ts`：加密 WS 与 `crypto:off` WS 隧道均接入连接生命周期，所有关闭、升级失败和背压终止路径释放连接。
- `src/client/panel.ts`：session 设置改为只编辑 `60s` / `30m` / `1h` 形式并提交兼容的 `browser+<dur>`；原生下拉替换为支持键盘、Escape、外部点击和 ARIA 的主题化菜单。
- `src/client/i18n.ts`、`src/client/panel.css`：同步中英文 Browser 在线/断线保留/0 值兜底说明，重做设置页卡片层次、表单响应式布局、输入框和下拉菜单视觉。
- `tests/config.test.js`、`tests/session.test.js`：覆盖新时长格式、单位上限、0→30 秒、旧配置兼容、多连接和父子会话生命周期。
- 活跃文档同步目标为 `README.md`、`PROJECT.md`、`PLAN.md`、`examples/` 与 `AGENTS.md` 批次索引；本批次已统一整理同步，归档历史不改。

#### Verification

- `npm test`：215/215（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：后端会话生命周期与前端面板编码 Agent，主 Agent 复核。）

### 本批次：会话策略与设置页文案对齐（2026-08-19）｜✅ 已同步

#### Changed

- `src/client/i18n.ts`：将 session 设置项改为“会话有效期与续期方式 / Session lifetime & renewal”，明确 `browser+2h` 活动续期、断线两小时内恢复和 `fixed` 固定到期；将 refresh 设置项改为““记住此设备”有效期 / Remembered-device validity”，明确免登录恢复凭据和 `once` 一次成功使用后失效。
- `src/client/panel.ts`：session placeholder 改为 `browser+2h`，并实际显示 session 说明；未改变配置字段、API payload 或后端策略。
- `PLAN.md`：活跃设计说明统一为默认 `browser+2h` 滑动续期和两小时断线恢复窗口，保留归档历史记录不变。
- `tests/config.test.js`：增加默认 session 为 `browser+2h` 的断言，并明确覆盖 2h 解析值。
- `tests/session.test.js`：修正显式 12h 测试时长注释，避免误称为默认值。
- `tests/integration/token-tier.test.js`：非专门时长测试使用 `browser+2h`。

#### Verification

- `npm test`：211/211（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发 UI/测试/文档 Agent，主 Agent 复核。）

### 本批次：客户端去冗余重构（2026-08-18）｜✅ 已同步

#### Changed

- `src/client/fetch-wrapper.ts`：提取请求元数据组装函数，合并 `readRequestMeta()` 的标准输入分支；保留带 body 的 `Request` 特殊重建、body 限制、hop-by-hop 过滤和 401/409 fail-closed 语义。
- `src/client/panel.ts`：合并初始加载与 `refresh()` 的重复请求逻辑，保留卸载取消保护；启用/禁用提示改用刷新后的状态，避免异步旧闭包状态造成反向提示。
- `src/client/transport.ts`：缓存同一安装作用域内的 `injectedConfig()` 结果，不改变配置快照、gate 安装、恢复链和 crypto fail-closed 行为。
- `src/client/ws-wrapper.ts`：抽取严格等价的终止清理辅助函数；close code、reason、事件顺序、raw close 行为以及 MAC、协议、队列和 bfcache 防护保持不变。

#### Verification

- `npm test`：211/211（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发重构 Agent，主 Agent 复核；已同步到 README.md、PROJECT.md 与 AGENTS.md。）

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。语言为中文（对外文档中文原则）。

> **统一变更记录入口**：任何主/Sub Agent 改完一批文件后，只在「### 本批次：…」节追加记录（文件路径 + 详细改动 + 来源），不直接改 README 等其他文档；git 提交前由整理 Agent 读本文件未同步节，统一同步到 README.md / PROJECT.md / archive/ACCEPTANCE_STATUS.md / archive/REMOTE_PARITY_PLAN.md / AGENTS.md 批次索引等，再将节标题标记为「✅ 已同步」（未同步为「⏳ 未同步」），同步后内容保留、兼作完整变更史。流程细则见 `AGENTS.md`「任务编排与文档流程」。

## [0.1.0] - 2026-08-16（未发布）

> **未发布**：本项目当前以本地安装为主（`npm pack` + `dsh plugin add`），尚未发布到 npm（发布步骤见 README「发布」一节）。
> 本版本代码与自动化测试已完成；真实浏览器、真实 DSH loader/client.js 加载及 relay 拓扑现场验收待完成。历史章节中的“全部完成”仅为当时记录。
> 对应提交：`7931954`（v8 波2 五模块）→ `f06a55c`（v8 波3 审查修复 + tls:auto）→ `fcc1cd0`（v8 P0 处置）→ `560ff85`（v8 波4 文档/基准收尾）→ `36909d6`（v9 波1 引擎层）→ `421f67e`（v9 波2 消费方）→ `282fd87`（v9 波3 审查修复）→ `586074b`（v9 波3 文档收尾），另含实施前期存量编译修复。
> 测试：138/138 全绿（protocol / engine / config / verifier / challenge / ratelimit / integration / security / tls）。

### 本批次：代码拆分批次 A（拆分方案.md §3）｜✅ 已同步

纯结构搬运、行为零变化；执行前基线 187/187，本批验收 201/201（187 原断言守恒 + 新增 14 个 allowips 单测），收尾聚合补入后全量口径 **211/211**（15 套件，见「代码拆分总审查 + 收尾修复」节）。全量 `npm test` + `npm run pack:smoke` 通过（2026-08-18，主 Agent 统一验收）。

#### A1 `src/client/transport.ts` 五拆（来源：A1 拆分 agent）

- 新增 `src/client/idb.ts`（110 行）：IndexedDB 层 `openIdb` / `idbGet` / `idbClear` / `idbPutRecord` / `idbRemoveKs`，原样搬移。
- 新增 `src/client/session-state.ts`（505 行）：`SessionState` 类 + 三层恢复链（`restoreFromRecord` / `resumeHandshake` / `refreshHandshake` / `restoreSession`）+ `handleRot` / `decodeS2c`（依赖 `SessionState.persist` 随模块搬移）；随搬 `SESSION_KEY` / `KEY_GRACE_MS` / `BOOT_TIMEOUT_MS` 与 `withTimeout` / `readSession` / `toNonNeg` 辅助。
- 新增 `src/client/frame-io.ts`（72 行）：`AsyncFrameReader` / `splitFrames` / `messageByteLength`。
- 新增 `src/client/fetch-wrapper.ts`（341 行）：`wrapFetch` / `rebuildResponse` / `readRequestMeta` / `pickHeaders` / `HOP_BY_HOP` / `isExemptPath` / `MAX_BODY_BYTES`（连同 `RPC_ENDPOINT` / `CARRIER_PATHS` / `genRpcId` / `readBody`）。
- 新增 `src/client/ws-wrapper.ts`（443 行）：`DshWebSocket` / `wrapWebSocket` / `isEventPath` / `liveSockets` 注册表 / `checkDeadSockets`（`liveSockets` 随 WS 包装搬移，`checkDeadSockets` 从本模块导出、transport.ts re-export）。
- 修改 `src/client/transport.ts`（1779 → 412 行）：薄壳保留安装/引导流程（`gatedFetch` / `GatedWebSocket` / `finalize` / bfcache 守卫 / boot）、`hasGatewaySession` / `setPadding` / `injectedConfig` / `logout`；re-export `refreshHandshake` 与 `checkDeadSockets`。
- **导出面实测**：esbuild 打包 transport.ts 后 `module.exports` 含全部 5 个公开符号（`installDataPlaneWrapper` / `hasGatewaySession` / `refreshHandshake` / `checkDeadSockets` / `setPadding`），`src/client/index.ts` import 不受影响；依赖单向无循环（idb ← session-state ← frame-io/fetch-wrapper/ws-wrapper ← transport），相对路径 import，新模块保留 `@ts-nocheck`（无类型改动）。`tests/transport.test.js` / `tests/transport-refresh.test.js` 15/15 通过（断言一字未改）。

#### A2 `src/client/index.ts` 三拆（来源：A2 拆分 agent）

- 新增 `src/client/i18n.ts`（196 行）：zh/en 双语词典（各 77 项，逐字搬运）、`detectBrowserLocale` / `useI18n`。
- 新增 `src/client/panel.ts`（670 行）：`fetchJson` / `postJson` / `putJson` / `splitList` / `formatAuditTs` / `formFromConfig` / `E` 助手 + `RemoteAccessPanel` 组件（含 QR、token 操作、配置表单）。
- 修改 `src/client/index.ts`（973 → 142 行）：薄壳保留 `@ts-nocheck`、**random-uuid-shim 仍为第一个 import**（`tests/randomuuid-shim.test.js` 打包断言通过）、`PLUGIN_ID` / `injectStyles` / `inject` / `apply` 入口（label thunk 原样）。
- 网关常量（API 路径 ×5、`PBKDF2_ITERATIONS_MIN`、`REFRESH_OPTIONS`）随 panel.ts 移入——仅被 panel 内部使用，留在 index.ts 会形成 index↔panel 循环依赖（对方案字面的必要偏离，内容逐字未变）。
- 821 行代码逐字守恒（自动比对验证，唯一差异是 `RemoteAccessPanel` 加 `export` 前缀）；esbuild 以 index.ts 为唯一入口打包无感。

#### A3+A4 allowips 提取 + 集成测试拆分（来源：A3+A4 拆分 agent）

- 新增 `src/server/allowips.ts`（154 行）：从 `src/index.ts` 整体搬入 allowIps 匹配纯函数（`normalizeIp` / `ipv4Bytes` / `ipv6Bytes` / `ipBytes` / `compileAllowIps` / `prefixMatch` / 编译缓存 / `allowIpAllowed` / `AllowEntry`），全部导出；编译缓存为模块级，fail-loud 语义不变（非法 CIDR 仍启动/热重载抛错）。
- 修改 `src/index.ts`（1231 → 1083 行）：删除上述函数改 import，删未使用 `node:net` import；其余逻辑一字未动。
- 新增 `tests/allowips.test.js`（14 用例）：合法/非法 CIDR、IPv4-mapped 归一化、前缀匹配、编译缓存、非法条目抛错；已加入 `tests/index.js` 聚合（全量口径 187 → 201）。
- 新增 `tests/integration/` 目录：`tests/integration.test.js`（1955 行）按 7 个 describe 整段拆分为 login-dataplane / settings-api / token-once / crypto-off / hot-reload / token-tier / refresh 共 7 个 test 文件 + `helpers.js` 公共夹具（fake Cordis ctx、inner webServer、登录/数据面/WS 辅助全部导出）；断言一字未改（与原文逐行 EXACT MATCH 验证），文件级 after 钩子随 login-dataplane。
- 修改 `tests/index.js`（28 → 35 行）：聚合替换为 7 个新文件 import + allowips.test.js；删除 `tests/integration.test.js`。

### 本批次：代码拆分批次 B1（拆分方案.md §4 B1）｜✅ 已同步

`src/server/proxy.ts` 四拆（来源：B1 拆分 agent）；全量 `npm test` 201/201 断言守恒 + `npm run build` + `npm run pack:smoke` 通过（主 Agent 复核）。

- 新增 `src/server/proxy-util.ts`（131 行）：共享常量/类型/工具——`SESSION_COOKIE` / `MAX_BODY_BYTES` / `MAX_FRAME_BODY_BYTES` / `CSP` / `HOP_BY_HOP` / `ProxyContext` / `AuthDecision` / `secureResponseHeaders` / `getCookie` / `passthroughHeaders` / `drainWrite` / `prefixLen`。
- 新增 `src/server/rpc-proxy.ts`（453 行）：AEAD 帧代理——`handleRpcFrame`（仅此导出）/ `FrameWriter` / `streamInnerResponse` / `pipeFrames` / `collectBody` / `sendFramedError` / `rpcOuterHeaders` / `semanticHeaders` / `innerRequestHeaders` / `rejectRpc` / `contentLength` / `readPrefix` / `readBodyLimited`；M1 帧头预鉴权与 `frame-error` 审计逐字搬移。
- 新增 `src/server/ws-proxy.ts`（187 行）：WS 升级机制——`confirmConnectFrame` / `startEventPump`（仅导出两个入口）/ `sendWsEvent` / `sendWsClose` / `innerUpgradeHeaders`；事件队列背压（EVENT_QUEUE_MAX_FRAMES/MAX_BYTES/PAUSE/RESUME、stopForBackpressure）与 `upgrade-reject` 审计逐字搬移。
- 修改 `src/server/proxy.ts`（1050 → 350 行）：薄壳主体——`decideAuth` / `proxyRequest` / `proxyUpgrade` / `proxyToInner` / `tunnelUpgrade` / `rejectUpgrade` / `rewriteHeaders` / `stripGatewayCookie` / `handleInnerResponse` / `passthroughSecurityHeaders` / `pipeBody`；re-export `secureResponseHeaders`。
- 落位说明：`proxyUpgrade` 留在 proxy.ts（其依赖 `tunnelUpgrade` / `rejectUpgrade` / `rewriteHeaders` 同文件，避免 ws-proxy 反向依赖 proxy.ts）；`MAX_FRAME_BODY_BYTES` 等共享常量入 proxy-util 避免 rpc-proxy/ws-proxy 反向依赖。
- 依赖方向 `proxy-util ← {proxy, rpc-proxy, ws-proxy}` 无环；`src/index.ts` 4 个导入符号（`decideAuth` / `proxyRequest` / `proxyUpgrade` / `secureResponseHeaders`）均仍从 `./server/proxy.js` 解析，未改动 index.ts 与任何测试；45 个搬移声明块与 HEAD 逐字比对一致。
- 附注：`scripts/bench.mjs` 注释指向 `src/server/proxy.ts` 的 `STREAM_CHUNK_BYTES`，该常量现居 `rpc-proxy.ts`（bench 自带副本不受影响），随文档批次修正。

### 本批次：代码拆分批次 B2（拆分方案.md §4 B2）｜✅ 已同步

`src/index.ts` 拆 listener + settings-api（来源：B2 拆分 agent）；全量 `npm test` 201/201 断言守恒 + `npm run build` + `npm run pack:smoke` 通过（主 Agent 复核）。

- 新增 `src/server/listener.ts`（219 行）：`GatewayListener` 类——`buildGatewayServer` / `bindServer` / `start(cfg)` / `stop` / `rebuild(nextCfg, nextEnabled, sync)`（同端口热重载先关后绑 + 失败回滚逻辑原样搬移；服务器状态与 state 提交解耦，swap/rollback 经 sync hooks 回调）/ `closeServer` / 绑定状态 getter（`isListening` / `listeningAddress` / `currentBound`）；构造参数 `{ resolveTlsOptions, logger }`，控制面 handler 经 `setHandlers()` 注入（listener 无法闭包捕获 handleRequest/handleUpgrade）；回滚基准由类内 `activeCfg`（上次成功启动/重建的 cfg）维护。
- 新增 `src/server/settings-api.ts`（456 行）：`SettingsApi` 类——`handleApi`（state/config GET、config PUT、enable、token/rotate、token/disable、logout-all 6 端点）/ `stateData` / `handlePutConfig` / `handleEnable` / `handleTokenRotate` / `handleTokenDisable` + http 助手 `writeJson` / `writeLoginResponse` / `readBody` / `serveFile` / `serveRemoteAsset` / `serveLoginPage`；`BODY_LIMIT` / `WEB_FILES` / `WEB_DIR` 随迁（**WEB_DIR 改 `../web`**：构建产物位于 lib/server/，原相对路径是热重载 /login 404 根因，已修复）；共享纯函数 `activeSessionCount` / `auditTailLines(dir, maxLines)` / `accessAddresses` 模块级导出供 index.ts 复用；`RuntimeState` 类型导出。
- 闭包依赖全部显式化为构造参数：任务清单 11 项（stateRef / verifier / sessions / audit / writeVerifier / removeVerifierFiles / syncManagerOpts / scheduleTokenRotation / rotateTokenInternal / refreshControl / saveGatewayConfigFile）全部传参，另补 5 项代码必需依赖（applyConfig、makeLogin、stopGateway、logger、auditDir）；stateRef 扩展为 read/write/listening/listeningAddress。listener 构造参数仅 `{ resolveTlsOptions, logger }`。
- `src/index.ts` 薄壳化（1083 → 669 行，<700 未触发 control-plane 兜底）：apply() 组装——seam-probe、配置引导、运行时组件装配（new GatewayListener + setHandlers + new SettingsApi）、token 轮换工厂与定时器、控制面 `handleRequest` / `handleUpgrade`（readBody/writeJson/writeLoginResponse/serveLoginPage/serveRemoteAsset 改经 settingsApi 助手）、`paramsPullAllowed` 配额、`applyConfig`（rebuild 经 `rebuildListener` 包装注入 sync hooks）、`refreshControl` / `startControl` / `controlStatus`、注册与 dispose。导出面不变（name/inject/apply + default）。
- 行为零变化：热重载回滚、crypto/TLS 切换杀会话、验证器指纹 30s 监视、`127.0.0.1:<controlPort>` 只读状态端点、Windows 防火墙提示、远端 settings API 只读双保险全部原样保留；两个新模块均不反向依赖 index.ts，无循环依赖。
- 验证：三步各全量 `npm test`（基线 201/201 断言守恒）+ `npm run build`（tsc strict 零错误 + esbuild 打包）；`tests/security.test.js` 9/9（M1 头预鉴权 / M2 前缀拒绝 / M3 resume 限流 / m1 login-params 配额）；hot-reload / settings-api describe 全覆盖通过；期间修复：`LoginHandler` 改值 import、`WEB_DIR` 相对路径。

### 本批次：代码拆分总审查 + 收尾修复（2026-08-18）｜✅ 已同步

总审查（高级审查 agent）结论：**通过**——符合拆分原则（纯结构搬运、行为零变化）、公开导出面不变（`transport.ts` 5 符号 esbuild 实测）、39 文件 import 图无环；安全逻辑与 HEAD 逐字一致（M1 帧头预鉴权 / M2 前缀拒绝 / WS 事件背压 / frame-error×2 + upgrade-reject×6 审计守恒 / 热重载回滚 / allowIps fail-loud / crypto fail-closed）。

#### Fixed（来源：总审查 agent / 主 agent）

- `scripts/bench.mjs` 3 处陈旧注释修正：`:39` `STREAM_CHUNK_BYTES` 指向改 `src/server/rpc-proxy.ts`；`:138` bootstrap.js 引用改 `src/client/fetch-wrapper.ts` / `rpc-proxy.ts`；`:371` `pipeFrames` 指向改 `rpc-proxy.ts`。
- `tests/index.js` 聚合补入 `./session.test.js` 与 `./randomuuid-shim.test.js`（原 HEAD 存量遗漏，`npm test` 未覆盖这两组回归；现全量 211/211）。
- `src/server/rpc-proxy.ts` 头注释「per src/web/bootstrap.js」改为「per the archived v7 bootstrap.js contract」（bootstrap.js 已删）；`src/client/transport.ts` 头注释的 v7 bootstrap 渊源说明保留（历史事实）。

> 测试口径：全量 `npm test` **211/211**（15 套件；拆分前 187 + allowips 单测 14 + 聚合补入 10），`npm run build` 通过，`npm run pack:smoke` 通过（84 文件）。



- 明确 token proof 不上线仅指登录网络链路；管理员 token 会明文写入受限 `gateway.yml`，CLI 与 loopback 设置 API 可读取。
- 明确 `token: auto` 首次物化后复用，只有显式 rotate 换 token；CLI rotate/disable 通过文件 watcher 通常 ≤30 秒影响运行中会话，面板端点可即时执行。
- 明确 `PROTOCOL_VERSION=2` 是算法/实现隔离常量，帧头没有版本字段；payload `v:1` 是业务信封版本。
- 明确 `crypto:on` 静态资源 cookie 是 presence gate，不是有效会话认证；node/browser 原语后端分工已在 README 记录。
- **验收状态修正**：自动化构建/测试完成；真实浏览器、真实 DSH loader/client.js 与 relay 现场验收待完成。历史章节中的“全部完成”保留为历史记录，不代表当前真实验收已完成。

### 本批次：远程调试修复 + remote parity 集成覆盖（2026-08-18）｜✅ 已同步

对应提交 `bb98d0e`（fix: remote transport streaming pull and WebSocket gating）；此节为 CHANGELOG 缺失记录的补记——改动已在历史提交中落地，内容依据 `bb98d0e` 实际 diff 与 `AGENTS.md` 批次索引「远程调试修复」「remote parity 集成覆盖」条目；设计/验收背景见 `archive/REMOTE_PARITY_PLAN.md` 与 `archive/REMOTE_DEBUG_STATUS_2026-08-18.md`。

#### Fixed

- **流式响应 header-only `res` 帧拉取修复**（`src/client/transport.ts` `rebuildResponse`）：此前 pull 在仅含头部、无 body 的 `res` 帧处直接返回，而浏览器 ReadableStream 算法在同一 read 请求 pending 期间不保证再次调用 pull——导致所有分块 DSH API 的 `response.json()/text()` 永久挂起；现改为持续拉取直到 body 帧或终结 close 帧。
- **WebSocket 最终构造器门控**（`src/client/transport.ts` `installDataPlaneWrapper`）：会话探测期间打开的 socket 交给最终确定的构造器（`finalWebSocketCtor` 显式引用而非 `globalThis.WebSocket`，避免探测期包装器递归包装 GatedWebSocket）；探测期 socket 不再依赖 send() 触发安装——DSH 启动期只收不发的事件流 socket 此前会永远停在 CONNECTING。
- 回归测试在 `tests/transport.test.js`（header-only 帧消费后 body 字节可见、恢复后事件流 socket 交给加密载体、pending 关闭不构造 native socket）。

#### Added

- **remote parity 集成覆盖**（`tests/integration.test.js`）：raw API 封闭（`/api/rpc` 唯一数据面载体、未认证不透传）、DSH 信封经 AEAD 保持、业务错误结构化透传、HTTP/WS 信任头（XFF 仅信 `knownProxy`）。
- 配套文档与配置：README 远程/本地 UI 一致性、`examples/remote-browse-picker.patch.yml`、`archive/REMOTE_PARITY_PLAN.md` 归档、`REMOTE_DEBUG_STATUS_2026-08-18.md` 建档（后已闭环）、ACCEPTANCE_STATUS 148/148 回填。

（来源：主 agent，提交 `bb98d0e`）

### 本批次：会话滑动续期 + tokenLifetime 自动轮换（2026-08-18）｜✅ 已同步

对应设计文档：`archive/REMOTE_SESSION_TOKEN_POLICY_PLAN.md`；验收回填见 `archive/ACCEPTANCE_STATUS.md`（2026-08-18 文档整理时随该方案一并归档）。

#### Added

- **会话滑动续期**：`session` 默认由 `browser+12h` 改为 `browser+2h`（`src/config.ts` defaultConfig 与 GatewaySchema 两处）；`src/session/manager.ts` 新增 `touch(idB64)`——browser 模式由**数据帧到达驱动**续期（`acceptFrame` / `handleResume` 内 touch，无心跳帧，防空闲标签页定时器节流），浏览器持续连接会话一直续命；断线 ≤2h 重开可 resume 且 2h 倒计时重新计满，断线 >2h 会话被清需重新登录；`fixed:` 固定到期不滑动；`touch` 不改变 `rotateAt`（24h 密钥轮换时序不受影响）。
- **新增配置 `tokenLifetime`**（取值同 refresh：`once`/`10m`/`30m`/`1h`/`3h`/`6h`/`12h`/`1d`/`permanent`），默认 `'permanent'`（测试期默认，**上架前人工切 `'12h'`**，见发布清单）；`permanent` 永久有效仅手动 `token --rotate` 轮换；`once` 任一客户端登录成功后服务端立即轮换；时长档到期自动轮换并写回 `gateway.yml`（`src/index.ts` `rotateTokenInternal()` / `scheduleTokenRotation()`，热重载 dispose 重建）。
- **轮换不再杀已保持会话**：移除 token 轮换路径的 `killAll('token-rotated')`——已保持会话与 2h 恢复窗口不影响；R 刷新凭据随 verifier 指纹变化失效（fp 不匹配 → `verifyRefresh` 返回 `rotated`），旧 token 登录失效；需要立即吊销全部会话时用 `/remote/logout-all` 或 `token/disable`（显式吊销口保留）。
- **客户端 bfcache 重连守卫（Chromium 149+ / WHATWG #12085）**：`src/client/transport.ts` 在 `pageshow(event.persisted)` / `visibilitychange` 时校验并上报静默断开的死连接（伪 close 1006），触达上层指数退避重连；2h 窗口内无感；不动直连回环 / crypto:off 路径。
- **CLI 文案**：`dsh-remote token --rotate` 帮助与打印改为"已保持会话与 2 小时恢复窗口保留；R 刷新凭据与旧 token 登录失效"。

#### Changed

- `session` 默认值 `browser+12h` → `browser+2h`；`README.md` / `PROJECT.md` / `PLAN.md` / `examples/gateway-*.yml` 的会话策略、轮换语义与配置默认值描述同步。
- `checkFingerprint`（`src/session/manager.ts`）：指纹变化只审计 `warn`，不再 `killAll('token-rotated')`。

> 测试：本批次回归在 `tests/session.test.js` 与 `tests/integration.test.js`；全量 `npm test` 187/187 通过（2026-08-18，15 个套件，含 `tests/transport.test.js` bfcache 守卫回归 5 例），`npm run pack:smoke` 通过；后续批次数量以 CHANGELOG 为准。



#### Fixed

- `src/config.ts` 适配 schemastery 3.18 API 变更：`nullable` → `required(false)`（修复存量编译错误）。
- 修正 `parseSessionPolicy` 的时间戳/元数据读取偏移（`slice(8)`）。
- `CryptoKey` 类型引用改为 `webcrypto.CryptoKey`（Node 类型命名空间差异导致编译失败）。

### 波2：数据面 / 插件入口 / 客户端模块 / 登录页 / 测试（7931954）

#### Added

- **数据面服务端**：`src/server/proxy.ts` 重写为 v8 帧解密代理——D18 通用路径（`POST /api/rpc`）、WS 首帧密钥确认后再升级、SSE 流式加密分帧、静态资产 cookie 授权门、统一 CSP 响应头；删除 v7 index.html 注入方案。
- **插件入口** `src/index.ts`：网关监听器（`::` 双栈、`EADDRNOTAVAIL` 回退 `0.0.0.0`）、`/login` 与 `/remote/*` 接线、`/api/remote-gateway/*` 六端点（state / config / enable / token-rotate / token-disable / logout-all）、热重载（重建监听器 + 失败回滚 + crypto/TLS 切换杀全部会话）、`127.0.0.1:<controlPort>` 只读状态端点、验证器指纹监视（30 秒轮询）、Windows 防火墙首启放行提示。
- **认证与限流模块**：`login.ts`（挑战-应答 / ECDHE / Ks 派生 / 密钥确认帧）、`challenge.ts`（一次性 challenge + 60s TTL）、`verifier.ts`（pepper 加密存储）、`audit.ts`（JSONL 审计，轮转 10MB×3 可配，新增 6 个事件类型）、`ratelimit.ts`（指数退避，上限可配，IPv6 映射规范化）。
- **客户端模块机制**：package.json 声明 `dsh.client` + `exports["./client"]`；`scripts/build-client.mjs` 用 esbuild 构建 `__ModuleLoader__.load` bundle（外部化 react 等 seed 词）；`transport.ts` 数据面包装（会话探测区分直连/经网关、fetch-WS AEAD、D18 通用路径、轮转帧、Ks 非导出、fail-loud）。
- **设置面板**：`settings.section` 插槽 + `/api/remote-gateway/*` 自建 API（二维码 / 轮换 / 禁用 / 配置表单 / zh-en 文案）。
- **登录页 DSH 风格重做**：`tokens.css`（官方设计令牌）、BootScreen 骨架、明暗主题跟随系统、zh/en 中文兜底、严格 CSP。
- **测试套件** `tests/`：protocol / config / verifier / challenge / ratelimit 共 78 用例全绿。

#### Changed

- `src/config.ts` 追加 `enabled` / `audit` / `maxBackoffMs` 字段与校验。
- `wsutil.ts`：挂起 WS upgrade 增加 10 秒超时 destroy。
- CLI `readAuditTail` 字段名 `time` → `ts`。

#### Fixed

- `wsutil.ts` 两处 bug：close 帧处理与 `onClose` 回调。
- `login.ts`：恢复握手路径补写 Set-Cookie（登录引导 cookie 缺失）。
- `session/manager.ts` 补数据面辅助：`sessionForFrame` / `activeCount` / `sendFrameParts`，以及 `findByCookie` Map 索引。

#### Security

- 登录页 Ks 存储修正为非导出 CryptoKey（不落可跨站持久存储）。
- 统一 CSP 响应头；静态资产经 cookie 授权明文反代（公开代码，泄露无损）。

### 波3：双审查闭环修复 + tls:auto 阶段3（f06a55c）

#### Added

- **tls:auto 阶段3**：`src/server/selfsigned.ts` 根 CA + 叶证书链（2048-bit RSA）、SAN 自动枚举本机 IPv4/IPv6/localhost/主机名、30 天续期与 SAN 漂移自动重签、`<profile>/tls/` 持久化；`dsh-remote ca` 导出根证书（PEM + 平台安装指引）。
- 集成测试 19 例（登录闭环 / 数据面帧代理 / WS 密钥确认 / 设置 API / crypto:off / 热重载回滚）+ TLS 测试 7 例。

#### Fixed

- **审查 F1（鉴权配置层）**：首启验证器指纹基线竞态（`lastFingerprint` 初始 null、首个监视周期只建基线不杀会话）；`allowIps` 改 CIDR 前缀匹配（IPv4/IPv6）+ IPv4-mapped 归一化 + 非法条目 fail-loud；`activeSessionCount` 改公开 getter；`controlPort` 运行中变更生效；challenge 表满返回 429；padding 变更不再重建监听器。
- **审查 F2（CLI/审计/代理）**：`token --disable` 写 `enabled:false`、`enable` 写 `enabled:true`（跨重启不再复活）；审计补 `frame-error` / `upgrade-reject` 事件；proxy 注释统一 /api/rpc 载体；透传剥离网关自有 cookie；`gateway.yml` 落盘 0600。
- **审查 F3（清理/测试固化）**：删除 v7 死资产 `src/web/bootstrap.js`；transport.ts 失真注释与 `__origFetch` 守卫清理。

#### Changed

- 测试用例 78 → 104 例。

### P0 处置：WebCrypto 非安全上下文 fail-loud 引导（fcc1cd0）

> 真机验证闭环：非回环 IP 明文 HTTP（如 `http://192.168.1.5:3443`）下浏览器按 Secure Contexts 规范禁用 WebCrypto（`crypto.subtle` 不可用），登录握手与数据面均无法工作；回环 localhost 与 https（含自签）可用。

#### Fixed

- `login.js` 模块加载即探测 `crypto.subtle` 可用性；不可用则不发起登录流程，显示 zh/en 引导（本机回环 / 开 TLS 两条解决路径；如实说明 `crypto: off` 也不能解——登录握手本身依赖 WebCrypto）。
- `transport.ts` 安装前探测：清除死会话 + 页面提示条 + console.error；不静默明文直通、不跳 /login 死循环。
- `index.ts` 首启日志：明文监听 + crypto 有效时追加 TLS 引导提示。
- `login.html` 新增 `#crypto-block` 区块（CSP 合规）+ `style.css` 令牌样式。

### 波4：文档 / 场景模板 / 性能基准 + 最终总审查收尾（560ff85）

#### Added

- **README.md** 13 节中文文档（安装启用 / 默认场景含 P0 平台限制 / 访问流程 / CLI / 配置参考 / 安全边界诚实声明 / tls:auto / 审计轮转 / 升级回归 / 发布 / 性能基准 / 开发）。
- **examples/** 三场景配置模板：`gateway-lan`（零步骤）/ `gateway-ipv6`（tls:auto）/ `gateway-relay`（crypto:on + knownProxy 必配），均通过项目 parseConfig 校验。
- **性能基准**：`scripts/bench.mjs` + `benchmarks/BENCHMARK.md`——并发帧吞吐 / 大文件分帧 / PBKDF2 三项（本机实测，诚实不设硬指标，可复现）。
- 集成测试 +3：篡改 MAC 帧 → 400 + `frame-error` 审计行；`token --disable`（验证器 + pepper 删除 + `enabled:false` + 杀会话）；`enable`（新 token + 监听恢复 + 旧 token 拒）。

#### Fixed

- `index.ts` 两处 proxyCtx 补 audit：`frame-error` / `upgrade-reject` 审计真实生效。
- `transport.ts` 空 if 块删除；`proxy.ts` 过时注释更正。

#### Changed

- README 修订：热重载 padding 表述修正、补风险 19（内层必须 127.0.0.1）与 risk 18 残余边界、`enable` 每次轮换 token 语义如实说明、基准引用清理。

### v9 波1：加密后端引擎层（noble + ChaCha20-Poly1305 协议切换，36909d6）

#### Added

- **依赖**：引入 `@noble/hashes` / `@noble/ciphers` / `@noble/curves`（2.3.0，均经独立审计）作为浏览器统一加密引擎。
- **engines 双引擎层** `src/protocol/engines/`：`browser-engine.js`（noble 全家：ChaCha20-Poly1305 / PBKDF2 / HKDF / P-256 ECDH，纯 JS 任意源可用）+ `node-engine.js`（node:crypto OpenSSL ChaCha20-Poly1305 + webcrypto 其余），接口同形；core.js 按环境懒加载（浏览器 noble / node 原生，node:crypto 动态 import 在 esbuild 中 external）。
- **KDF 分模式档位常量**（D26）：`PBKDF2_ITERATIONS_TOKEN = 100_000`（随机 token）／`PBKDF2_ITERATIONS_DEFAULT = 600_000`（口令）／`PBKDF2_ITERATIONS_MIN = 300_000`（口令硬校验下限）。
- **测试** `engine.test.js`（7 例）：双引擎 ChaCha20-Poly1305 输出逐字节一致、RFC 8439 A.5 官方向量、PBKDF2/HKDF 互操作、ECDH 共享秘密互认、篡改密文双引擎 MAC 失败、core.js 在 node 下解析到 node-engine。

#### Changed

- **AEAD 全面切换 AES-256-GCM → ChaCha20-Poly1305（RFC 8439）**（D25）：`PROTOCOL_VERSION 1 → 2`；帧格式同构（21B 帧头 + 密文 + 16B tag 尾缀、nonce = seq 计数器、方向子密钥 Ks_c2s/Ks_s2c 不变）；`aesKeyFromBytes`/`aesGcmEncrypt`/`aesGcmDecrypt` 更名 `aeadKeyFromBytes`/`aeadEncrypt`/`aeadDecrypt`。
- **密钥表示全面去 CryptoKey**：Ks/K 均为 JS 字节（Uint8Array），不再有"非导出 CryptoKey"概念（`config.ts` 的 `webcrypto.CryptoKey` 等类型适配）；transport 删 `importHkdfKey`；IndexedDB 记录升 v2 存字节，v1 记录判不可用清除。
- **构建**：`build-client.mjs` external `node:crypto`；新增 `build-login.mjs`（登录页 bundle 内联协议核心 + noble，约 68KB）；package.json `build` 链接入。

#### Fixed

- 协议/KDF/会话边界适配新迭代下限（300k）与 ChaCha 帧。

> 测试：116/116 全绿。

### v9 波2：消费方适配（删 P0 探测 + KDF Web Worker + token 档位 100k，421f67e）

#### Removed

- **删除 WebCrypto fail-loud 探测**（P0 处置反向回滚）：`login.js` 模块加载即探测 `crypto.subtle`、`transport.ts` 安装前探测与页面提示条、`login.html#crypto-block` 引导区块及 style.css 配套样式**全部移除**——noble 引擎任意安全上下文可用，明文非回环 LAN HTTP 下登录握手与数据面直接工作，不再依赖 `crypto.subtle`。
- **路由收窄**：`index.ts` 的 `WEB_FILES` 换 `login.bundle.js` / `login-worker.js`，删除 `/remote/login.js`、`/remote/protocol-core.js` 直 serve 路由及 `/protocol/core.js` 直 serve 与 `PROTOCOL_CORE_SRC`（登录页不再依赖独立分发的协议核心文件）。

#### Added

- **登录 KDF 移入 Web Worker**：`src/web/login-worker.js`（一次性 worker，直接 import browser-engine 避开 core.js 引擎选择器在 worker 无 `window` 时的误选；完成后 `self.close()`）+ `scripts/build-worker.mjs`；`login.js` 经 worker 跑 PBKDF2（默认 `/remote/login-worker.js`），Worker API 不可用/超时（10s）回退主线程 noble 引擎——600k 口令迭代不冻结登录页 UI。
- **token 档位 100k 接线**（D26）：`config.ts` 新增 `effectiveIterations()`——随机 token 模式返回 `PBKDF2_ITERATIONS_TOKEN = 100_000`、自定义口令模式返回 `cfg.iterations`（默认 600k）；index.ts 与 cli/commands.ts 8 处验证器派生点接线，token 轮换恒用 TOKEN 档；`PBKDF2_ITERATIONS_MIN = 300_000` 硬校验保留。

#### Changed

- **面板 iterations 下限文案 100k → 300k**：客户端常量与 zh/en 文案、校验注释同步（口令模式下限 = `PBKDF2_ITERATIONS_MIN`）。
- **测试 116 → 119**：config +18（档位/迭代校验）、integration +1（自定义口令闭环）；全量 119 绿，`tsc` 零错误。

### v9 波3：审查修复 + 文档收尾（282fd87 + 586074b）

#### Fixed

- **effectiveIterations 判据改形态识别**（`isRandomToken`：`'auto'` 或 b64-32B 形态）：修复随机 token 物化写盘后判据失效的三个联动问题——① disable→enable 循环回落到口令档 600k（现保持 TOKEN 档 100k）；② 手写 `token: auto` + 低迭代配置物化后二次启动被口令下限拒启（毒配置，现豁免）；③ enable 跳过重写护栏比较错值导致每次 disable→enable 重写验证器、30 秒后误杀全部会话（现比较写盘有效档）。
- **B1（blocker）WS 超长帧未捕获异常**：`wsutil.ts` 对 64 位长度场超限直接 throw，外层 socket `data` 事件无 try/catch，远端匿名客户端发一个声称大尺寸的 WS 帧头即可崩溃进程/OOM——现 `onData` 全量捕获并 `close(1009)`，单帧与分片累计长度设上限（与 AEAD 载波上限一致）。
- **M1 `/api/rpc` 匿名内存 DoS**：先读 21B 帧头鉴权（未知会话 401 早退不读 body），再限长读余下密文——不再先全量缓冲（原上限约 213MB）后鉴权。
- **M2 `/api/rpc/*` 前缀明文透传**：`decideAuth` 豁免从 `RPC_PATH + '/'` 收窄为精确 `/api/rpc`，未认证的 `/api/rpc/任意后缀` 一律 401，不再被明文转发到内层 webServer。
- **M3 resume 无限流 + 会话表无上限**：`/remote/resume` 接入共享限流器（按 sessionId 维度）；SessionManager 增加 1024 容量上限，超限最老淘汰（级联清理子会话并审计）。
- **M4 多 Set-Cookie 损坏**：内层响应 `set-cookie` 数组不再 `join(', ')` 成单头，改为数组直传（node `writeHead` 输出多行），AEAD 帧内同样以数组承载；多 cookie 应用经网关不再损坏。
- **次要加固**：`/remote/login-params` 固定窗口限流（60 次/60s/IP）；会话 `kill` 同时清理指向该会话的 aliases 条目（轮换后旧 id 不再被受理）；`allowIps` 改为启动/热重载时编译缓存（不再每请求重编译）；`secureCookie` 按实际协议判定（tls:auto 下 HTTPS 也加 Secure）；`browser-engine.pbkdf2` 改 `async`（同步 throw 落 Promise reject 契约）。
- **注释统一**：proxy/transport 的「v7 /api/ws alias 仍通过」陈旧表述（实际已 deny）、verifier/cli/login/protocol 测试的 AES-GCM/CryptoKey 注释全部改为 v9 ChaCha20-Poly1305 现状。

#### Added

- **tests/security.test.js（9 条）**：超长 WS 帧 → 连接关闭进程存活；声称大 body 的未知会话帧 → 仅凭帧头 401 且内层未被触达；未认证 `/api/rpc/xxx`（crypto:on/off）→ 401 不透传；多 Set-Cookie 明文代理与 AEAD 帧双路径；resume 快乐路径 + 未知会话高频 429；login-params 突发 429。
- **测试 119 → 135**：config +3（isRandomToken 形态 / 毒配置豁免 / 物化档位）、integration +4（disable→enable 档位保持与验证器不重写、毒配置重启不拒启、随机 token 低迭代 PUT 接受）、security +9。

### 文档收尾（586074b）

- README「默认场景」平台限制整段替换为 v9 现状（noble 任意源可用、明文 LAN HTTP 可直接登录与加密、TLS 降为推荐项）；威胁模型 XSS 行改「可用且可偷」；性能节 v9 双引擎复测数据；配置表补 token 档 100k / 口令下限 300k；开发节测试数同步 135。
- PLAN v9 修订要点实施状态回填（三波全部完成）、验收标准修订、历史章节加 v9 修订注。
- `bench.mjs` 重写为双引擎基准，`benchmarks/BENCHMARK.md` 重建（帧往返 1KB node 64.65µs / noble 25.61µs；64MB 分帧 84.3 / 44.6 MB/s；开销占比 b64/JSON ≈75%；PBKDF2 100k noble 90.2ms / webcrypto 13.5ms；ChaCha vs AES-GCM 无回归）。

### 本批次：编排规则与 CHANGELOG 文档流程落地（2026-08-18）｜✅ 已同步

对应 `AGENTS.md`「任务编排与文档流程」；设计来源为用户拍板的协作流程调整（2026-08-18 会话确认）。

#### Changed

- **`AGENTS.md`**：新增「任务编排与文档流程」小节，共七节——任务派发（简短任务主 Agent 直接执行、长/大任务拆散派 Sub Agent；并发 1~5 个推荐 1~3 个；小而相关任务串行或合并；不用 general-purpose-pro；后台派发、不阻塞等待）、派发契约（精炼而详细：改动/禁止修改文件清单、接口签名与存储格式等接合约定、被否决方案；并行 Sub Agent 靠固定契约对齐、预置公共资产）、代码审查（初级审查并入编码 Sub Agent：自审自修自己范围内问题，越界问题回报主 Agent）、异常处理与任务收尾（Sub Agent 崩溃先查残留再派续作只补缺口；**任务结束后询问用户**是否「整理文档并提交 Git」合并操作、是否总审查，用户同意才执行，不自动提交）、协作中断（暂停/压缩指令立即停止派发并总结续接点）、自主度与边界（明确 PLAN 后自主跑完整项目；live 实测留用户；架构决策先通俗讲解再提问确认）、CHANGELOG 文档流程（本小节为用户偏好约定，用户可随时解除）。
- **`AGENTS.md`**：快速结构补充 `CHANGELOG.md` 行；「当前工作区批次索引」追加本批次。
- **`CHANGELOG.md`**：顶部补充"统一变更记录入口 + 「✅ 已同步 / ⏳ 未同步」标记"约定；既有「会话滑动续期」批次节标记为已同步；本批次节为未同步。

（来源：主 agent）

### 本批次：文档整理 + 拆分方案（2026-08-18）｜✅ 已同步

用户指令执行（2026-08-18 会话：「整理文档 然后写一个拆分方案.md」）：把项目文档整理为精炼且详细，落一份代码拆分方案。

#### Changed

- **`PLAN.md`**：标题与顶部状态块修正——旧包名 `@name/remote-my-dsh` → `@dsh1/dsh-remote-gateway`；过时验收措辞更新（187/187 全量测试 + rc.6 真实验收事实 + 本机已升 rc.7 的环境注记）；v2–v11 共约 121 行修订史压缩为「版本沿革（v1–v11）」导航表；§4.1/§4.5 旧包名清理、§8 阶段 0 状态更新、§10 风险 1/7 补「✅ 已闭环」标注。**正文 §1–§11 一字未动，章节编号保持为代码/测试引用锚点。**
- **`AGENTS.md`**：快速结构文档清单更新（`ACCEPTANCE_STATUS.md` / `REMOTE_PARITY_PLAN.md` 指向 `archive/`，新增 `拆分方案.md` 与 `REMOTE_MOBILE_ADAPT_PLAN.md` 行，archive 描述改全）；关键约束 / 验证入口 / CHANGELOG 同步目标 / 批次索引的路径与测试数量修正（148/148 → 注明工作树 187/187）；批次索引追加本批次。
- **`PROJECT.md`**：文档导航更新（archive 路径、`拆分方案.md`、`archive/README.md` 索引）；§8 测试数量 141 → 187 并指认 `archive/ACCEPTANCE_STATUS.md` 为权威事实来源。
- **`README.md`**：开发节目录结构后补充「`拆分方案.md`」指针。
- **`CHANGELOG.md`**：顶部同步目标路径更新（指向 `archive/ACCEPTANCE_STATUS.md` / `archive/REMOTE_PARITY_PLAN.md`）。

#### Moved

- `REMOTE_AUTH_REFRESH_PLAN.md` / `REMOTE_RANDOMUUID_SHIM_PLAN.md` / `REMOTE_SESSION_TOKEN_POLICY_PLAN.md` → `archive/`（三者均已实施完成，与既有 `REMOTE_PARITY_PLAN.md` 归档先例一致；各文件小节编号仍是代码注释引用锚点，路径移动不破坏引用）。（来源：主 agent）

#### Added

- **`archive/README.md`**：归档索引——逐档案标注对应批次/提交/状态，含 rc.6→rc.7 环境说明与「归档规则（已实施/已闭环入 archive，根目录只留活档）」。
- **`拆分方案.md`**（根目录，新增）：代码拆分与重构方案——背景（5 个上帝文件合计约 6100 行，含现状行数表）、拆分原则（行为零变化、公开导出面不变、依赖方向不变、每批全量验收）、批次 A（transport 5 拆 / client index 3 拆 / allowips 提取 / integration 测试 7 拆）、批次 B（proxy 4 拆 / index 拆 listener+settings-api）、拆分后目标结构、执行顺序与风险。**待用户批准后分批次执行**，执行结果另行记录。（来源：主 agent）

### 本批次：文档二次合并整理（2026-08-18）｜✅ 已同步

用户指令（审读跨文档重复 + 「AGENTS.md 保持独立，缺内容补回，其余按条目合并」）。合并原则：**同一主题只留一份权威全文（README），其余文档压缩为指向**；PLAN 保持不变章节编号与协议定义。

#### Changed

- **`AGENTS.md`**：快速结构恢复为完整独立索引——补回被首轮整理移除的「`archive/ACCEPTANCE_STATUS.md` 当前验收事实」「`archive/REMOTE_PARITY_PLAN.md` 远程与本地 UI 一致性落地计划（已实施，归档）」两行，archive/ 汇总行列出全部归档内容（REMOTE_*_PLAN 一次性方案、REMOTE_DEBUG_STATUS 已闭环、GPT5.6-terra / GPT5.6-Luna / GLM5.3 历史诊断报告）；批次索引测试数量口径改为「最新值以 PROJECT.md §8 与 CHANGELOG 为准」；新增「文档二次合并整理」批次项。
- **`PROJECT.md`**：§3.2「已实现能力」15 条压缩为 6 条分组摘要（详述在 §4/§5/§6）；§5.1 配置全表压缩为「字段+默认值」速查表（语义指向 README「配置参考」权威表）；§6 设置 API 端点清单与 CLI 命令表压缩为一句描述（指向 `src/index.ts` `handleApi` / README「CLI」）；§2 文档导航移除已归档的 `REMOTE_DEBUG_STATUS` 行。
- **`PLAN.md`**：§7 命令代码块压缩为一句命令清单（指向 README「CLI」）；3 份内联 YAML 配置示例压缩为 `examples/` 模板路径（保留 relay 拓扑区分段落）；修正 §7 一处过时语义——CLI `rotate` 由 watcher 感知后「杀活跃会话」改为「只失效旧 token 登录与 R 刷新凭据、不杀会话」（v11 语义，与 README/§4.6 一致）。
- **`archive/ACCEPTANCE_STATUS.md`**：「测试数量待填」占位回填 → 187/187（2026-08-18，以 CHANGELOG 为准）。
- **`archive/README.md`**：补 `REMOTE_DEBUG_STATUS_2026-08-18.md` 表行（✅ 已闭环）。

#### Moved

- `REMOTE_DEBUG_STATUS_2026-08-18.md` → `archive/`：顶部补「✅ 已闭环」归档注记（核心困境 `crypto.randomUUID` 已由 `src/client/random-uuid-shim.ts` 落地 `cace17c`；手机 401 根因=不同入口 origin 隔离 + 旧会话过期，已落地登录页默认勾选记住 + resume 401 跳登录；真机复测留用户）。（来源：主 agent）

（来源：主 agent，用户指令「AGENTS.md 保持独立…其余内容按条目合并整理」）

### 本批次：归档索引精简（2026-08-18）｜✅ 已同步

用户指令（「归档的索引还是删除一下，要让它索引精确、规范完整，归档的就不索引了」）：归档内容不再索引，索引只覆盖根目录活档。

#### Removed

- **`archive/README.md`**：归档索引文件整体删除（此前两批新增）。归档目录自此只按"已实施/已闭环/验收/诊断"四类存放档案，不再维护索引；档案明细见各文件首部与 CHANGELOG 对应批次记录。
- **`AGENTS.md`**：快速结构移除两条显式归档索引行（`archive/ACCEPTANCE_STATUS.md`、`archive/REMOTE_PARITY_PLAN.md`）与归档明细汇总行，收敛为一行「archive/ = 归档冻结，不索引」；批次索引两条记录同步改口径（归档内容不再索引）。

#### Changed

- **`PROJECT.md`**：§2 文档导航移除 `archive/README.md` 索引行，改为「archive/ = 归档冻结，不再索引」一行说明。（来源：主 agent）

（来源：主 agent，用户指令「归档的索引还是删除一下」）
