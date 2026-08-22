# Round1 审查报告的审查

- 复核日期：2026-08-22
- 复核对象：`round1-auth-protocol.md`、`round1-client-core.md`、`round1-login-page.md`、`round1-server.md`
- 复核方式：逐条对照当前工作树 `src/`、相关测试及调用点；本次只新增本文件，未修改源码、测试或既有文档。
- 结论标记：**确认**=源码事实与问题机制成立；**部分确认**=事实成立但影响/定级或修复边界需收窄；**误报/不成立**=关键前提不成立；**重复**=与另一条本质同一修复面。

## 一、总览

四份报告共提出 21 条编号问题：

| 类别 | 数量 | 编号 |
|---|---:|---|
| 确认、建议修复 | 13 | auth F1/F2/F3/F4/F7/F8；client R1-1/R1-2/R2-1；login F1/F2；server P1-1/P1-2/P1-3/P2-2/P2-4/P2-5/P2-6 |
| 确认但应降级/待验证/需产品裁决 | 5 | client R1-3/R2-2；server P2-1/P2-3；auth F5 |
| 误报或不宜按问题处理 | 1 | auth F6 |
| 与其他条目重复或应合并 | 2 | auth F8 与 server P2-2 的 verifier/配置落盘部分；其余没有重复 |

其中“确认”不等于必须立即改码：凡会改变限流聚合、padding、异常恢复或会话淘汰策略的条目，仍需按后文批次执行并补回归测试。

## 二、认证、协议与 CLI（round1-auth-protocol.md）

### F1 · RateLimiter 到期后删除条目，指数退避不升级

- **原报告来源**：`round1-auth-protocol.md:F1`，原报 `src/auth/ratelimit.ts:50-54`、`src/auth/login.ts:161-170`。
- **源码核验**：确认。`check()` 在 `wait <= 0` 时删除状态并返回 0；随后失败请求才调用 `recordFailure()`，而 `recordFailure()` 只能从仍存在的 `prev.level` 累加（`src/auth/ratelimit.ts:42-65`）。因此“等待窗口到期后再失败”会重新从 level 1 开始。模块注释仍承诺 `1s → 2s → 4s...`。
- **结论/风险**：真实功能缺陷，**P1**（纵深防御失效；不是直接认证绕过）。
- **业务/安全语义**：修复会使连续失败在跨窗口重试时更严，是预期限流行为改变；成功登录语义不变。
- **是否建议修复**：建议。保留到期状态直至 `entryTtlMs` 过期，或另存累计等级；必须新增“到期后再次失败仍升级”的测试。现有“到期清零”测试与规格目标冲突，应重写而非机械保留。

### F2 · knownProxy 下取 XFF 首跳

- **原报告来源**：`round1-auth-protocol.md:F2`，原报 `src/auth/ratelimit.ts:88-108`、`examples/gateway-relay.yml:28`。
- **源码核验**：部分确认。代码确实在 peer 命中 `knownProxy` 时取 `firstHop()`（首段），而 `firstHop()` 明确取逗号分隔第一项。若反代采用“保留客户端自带 XFF 后追加真实 peer”的常见语义，攻击者可伪造首段并分散限流键；但 XFF 的可信追加/覆盖策略由部署反代决定，不能仅凭网关源码证明所有 knownProxy 拓扑都可伪造。
- **结论/风险**：在当前示例所描述的 relay 追加语义下是真实的限流绕过，**P1**；对覆盖式/清洗式反代则不成立，应在配置契约中明确。
- **业务/安全语义**：会改变限流键和聚合维度，不改变认证判定；错误改成“右向左第一个非可信代理”前必须定义可信代理链、校验 IP 格式和多级 relay 行为。
- **是否建议修复**：建议，但先定协议。优先让 knownProxy 场景从受信代理链右侧解析，并同步 examples/测试；不可只替换 firstHop 而不更新信任模型。

### F3 · refreshFlights 跨 challenge/提交者共享完整响应

- **原报告来源**：`round1-auth-protocol.md:F3`，原报 `src/auth/login.ts:583-592`。
- **源码核验**：确认。flight key 仅为 `${deviceId}:${current.ridHex}`；不同 challenge、nonce、proof 的并发请求会命中同一 Promise，返回同一 `LoginResponse`（包括 `setCookie`、sessionId 和 envelope）。一次性 challenge/CAS 防止重复铸造，但不能防止 HTTP 响应被错误共享。
- **结论/风险**：真实凭据响应混淆/可造成 DoS，**P1**（利用需要同设备挑战可见且并发窗口极窄；不宜评 P0）。
- **业务/安全语义**：修复会隔离不同提交，不改变正确单提交流程；相同提交是否需要幂等共享必须明确，简单加入 challenge key 是较小修复。
- **是否建议修复**：强烈建议。key 至少加入规范化 challenge（并验证 nonce/proof 绑定），或移除 single-flight 仅依赖一次性消费和 CAS；补充“不同 challenge 并发不会共享 cookie/session”的判别测试。该条不是与其他报告重复。

### F4 · audit 记录 ridHex

- **原报告来源**：`round1-auth-protocol.md:F4`，原报 `src/auth/login.ts:264/874/898/914`、`src/auth/audit.ts`。
- **源码核验**：确认。上述审计事件把当前 32-byte R 的 ridHex 写入日志；虽然完整 R 不写入，rid 是派生 proof key 的 IKM，不应按普通关联 ID 处理。
- **结论/风险**：真实日志卫生问题，**P2**；泄露 rid 单独未必立即可刷新，但扩大凭据材料暴露面。
- **业务/安全语义**：不改变业务逻辑。改为 deviceId 或不可逆短指纹即可。
- **是否建议修复**：建议，且与 F3/F7 分离成低风险日志批次；补测试保证日志不含 64 hex rid（注意不要把测试凭据写入源码/日志样例）。

### F5 · verifyRefresh 死代码及 refresh 测试头注释漂移

- **原报告来源**：`round1-auth-protocol.md:F5`，原报 `src/auth/verifier.ts:218-251`、`tests/refresh.test.js:4-11`。
- **源码核验**：部分确认。生产 `handleRefresh` 当前确实不调用 `verifyRefresh`，但它仍被 `tests/refresh.test.js`、`tests/device-binding.test.js` 直接覆盖；因此函数不是“无用途死代码”，而是兼容/历史原语仍有测试契约。测试头部关于当前线上 refresh 路径的描述确有漂移。
- **结论/风险**：维护性问题，**P2**，不应直接删除实现和测试；“死代码”表述过强。
- **业务/安全语义**：删除会改变导出/测试契约，未证明安全；加 CLIENT-COMPAT/历史兼容注释并修正测试注释更稳妥。
- **是否建议修复**：建议只修注释和命名说明；是否删除需单独确认包内导出契约，不纳入功能修复批次。

### F6 · core.js PBKDF2 token-mode 注释说“wave 2”

- **原报告来源**：`round1-auth-protocol.md:F6`，原报 `src/protocol/core.js:41-43`、`src/config.ts:226-227`、`src/cli/commands.ts`。
- **源码核验**：注释与实现确有措辞漂移，TOKEN tier 已在 config/CLI 接线；但这是纯注释陈旧，不是源码行为问题。
- **结论/风险**：**误报（不计为缺陷）**，风险无；最多属于普通注释维护项。
- **业务/安全语义**：无变化。
- **是否建议修复**：不作为本轮问题修复；若以后整理注释可顺手改，不能据此宣称存在协议 bug。

### F7 · register-device ridProof 失败无限流

- **原报告来源**：`round1-auth-protocol.md:F7`，原报 `src/auth/login.ts:877-905`。
- **源码核验**：确认。bad base64/短输入直接返回，AEAD 失败和明文不匹配只 audit，不调用 `recordFailure()`；登录、resume、device-refresh 的失败路径则有 limiter。
- **结论/风险**：真实防御一致性缺口，**P2**。前提是已有 authenticated session，且 rid 高熵使其不是现实猜解漏洞。
- **业务/安全语义**：会新增失败限流行为；正确注册不受影响，但限流键必须避免跨设备误伤。
- **是否建议修复**：建议低优先级修复，按 session/device/IP 选择有界键并补测试；不要未经容量/共享出口评估直接复用会误伤合法设备的全局键。

### F8 · verifier 覆盖写与 CLI rotate 双文件失败窗口

- **原报告来源**：`round1-auth-protocol.md:F8`，原报 `src/auth/verifier.ts:102-110`、`src/cli/commands.ts:151-156`。
- **源码核验**：确认两部分事实：verifier `save()` 直接覆盖写；CLI 先落 gateway.yml 后生成 verifier。前者崩溃可能留下截断 JSON；后者生成失败会留下配置/凭据不一致。该条与 server 报告 P2-2 的“自动轮换先写 verifier、后写 gateway.yml”属于同一类持久化一致性问题，但调用路径和回滚方案不同。
- **结论/风险**：真实低概率可用性/一致性问题，**P2**；与 server P2-2 **重复归并为“凭据与配置原子提交”批次**，不重复开两个独立 P2。
- **业务/安全语义**：成功路径不变；错误路径由不可用/错位改为回滚或保持旧状态。
- **是否建议修复**：建议，但统一设计事务顺序、临时文件/rename 和回滚，不能只改单个 `writeFileSync` 造成另一条路径仍不一致。补模拟磁盘失败测试。

## 三、客户端数据面核心（round1-client-core.md）

### R1-1 · mobile-adapt DOM 写入触发 observer 自激循环

- **原报告来源**：`round1-client-core.md:R1-1`，原报 `src/client/mobile-adapt.ts:459/603-608/720-727/691-697/760-770`。
- **源码核验**：确认。`renderStats()` 每轮无条件写 compact 文本；`renderClockLines()` 在真正压缩时也无条件写；body observer 监听 childList/characterData，写 textContent 会产生 mutation，随后 150ms debounce 再同步。当前缓存逻辑虽已避免数据冻结，但没有避免相同值写回。
- **结论/风险**：真实性能/电量问题，**P1**（低端移动设备长期空转）；不是业务或协议安全问题。
- **业务/安全语义**：加值比较只抑制恒等 DOM 写入，输出和用户行为不变，属于可安全修复的非业务 Bug。
- **是否建议修复**：强烈建议，`textContent` 写入前比较；补真实 DOM/MutationObserver 回归，而非只依赖普通 mock。

### R1-2 · normalizePadding 不识别 4k/16k

- **原报告来源**：`round1-client-core.md:R1-2`，原报 `src/client/transport.ts:60-69/310-313`、`src/client/panel.ts:341`、`src/config.ts`、settings API。
- **源码核验**：确认。配置/API/panel 传递字符串 `4k`/`16k`，`normalizePadding()` 仅接受数字 4096/16384；因此客户端 c2s 的 `paddingBytes` 实际为 0。服务端 manager 仍按配置处理 s2c，造成方向不对称。
- **结论/风险**：真实配置失效，**P1**（安全性/流量长度掩码特性静默失效；非认证绕过）。
- **业务/安全语义**：修复会改变 c2s wire 长度，是配置承诺的预期行为；需确认 padding 单位和所有 bootstrap 来源后落地。
- **是否建议修复**：建议。映射字符串或统一 API 传数值，并补 off/4k/16k 双向帧长度测试。修复前不应把它描述为协议不兼容。

### R1-3 · wrapFetch 对 Abort/瞬时网络错误一律 dropTab/login

- **原报告来源**：`round1-client-core.md:R1-3`，原报 `src/client/fetch-wrapper.ts:169-177`。
- **源码核验**：确认代码行为，但影响依赖宿主：catch 覆盖请求 signal、网络读取和解码，所有异常均 `dropTab()`、跳 `/login`；当前代码没有 AbortError 分支。报告没有证明内层 DSH 一定传入 signal，也没有证明所有网络错误都应保留会话。
- **结论/风险**：真实可用性语义争议，暂定 **P1 待产品/集成验证**，不是已确认安全漏洞。
- **业务/安全语义**：改 AbortError 行为会改变 fail-closed 取舍；网络异常是否保留 Ks 还涉及重放、服务端重启和用户体验，不能作为无条件安全修复。
- **是否建议修复**：先验证 DSH bundle 的 signal 使用及真机断网场景，再由 owner 决定。若仅处理 caller-aborted，应只在明确 `signal.aborted`/AbortError 且请求未被服务端鉴权拒绝时 rethrow，不要宽泛吞掉数据面失败。

### R2-1 · settings 导航 data-label 一次写入，语言切换后旧 tooltip

- **原报告来源**：`round1-client-core.md:R2-1`，原报 `src/client/mobile-adapt.ts:705-713`。
- **源码核验**：确认。`dataset.label === undefined` 门导致首个语言文本永久缓存；observer 只会触发同步，但门阻止更新。
- **结论/风险**：真实展示缺陷，**P2**；不影响权限/业务。
- **业务/安全语义**：无变化；比较后覆盖当前 span 文本即可。
- **是否建议修复**：建议，与 R1-1 合并为 mobile-adapt 低风险批次，补语言切换测试。

### R2-2 · readSession strict 返回 Error 作为 truthy 记录

- **原报告来源**：`round1-client-core.md:R2-2`，原报 `src/client/session-state.ts:64-91/502-512`。
- **源码核验**：确认当前实现是 sentinel：strict 解析/形状错误返回 Error，唯一当前调用链 `restoreSession()` 随后通过形状检查抛出。当前行为正确，但类型契约脆弱。
- **结论/风险**：维护性陷阱，**P2 待 API 设计确认**，不是当前功能 bug。
- **业务/安全语义**：改为 throw 可能改变其他潜在调用方/测试行为；当前没有证据证明需要改。
- **是否建议修复**：低优先级。优先加明确返回类型/注释或集中 sentinel 判定；若改 throw，必须审计全部调用方并补损坏 session 测试。

## 四、登录页（round1-login-page.md）

### F1 · 注册响应读取失败导致 s2c seq 持久化错位

- **原报告来源**：`round1-login-page.md:F1`，原报 `src/web/login.js:534/584-601/619/640`、`src/server/rpc-proxy.ts`、`src/session/manager.ts`。
- **源码核验**：确认。服务端对已通过帧门的 register control 请求在写 framed response 时已消耗 s2c seq 1；客户端仅在 `readRegisterStatus()` 完成后置 `s2cConsumedByReg=true`，而 HTTP 200 body 截断、读取异常或帧校验失败会进入 catch 并仍持久化 seqS2cNext=1。后续服务端从 seq 2 发帧，客户端窗口无法正常推进。
- **结论/风险**：真实低概率持久化状态 bug，**P1**（可用性/恢复链断裂，不是认证绕过）。
- **业务/安全语义**：建议修复只改变错误响应路径的恢复 offset，不改变正常协议语义；但“HTTP 200 必然已消耗 seq”依赖当前 rpc-proxy 保证，未来应保留注释/契约测试。
- **是否建议修复**：建议。HTTP 200 后进入读取阶段即标记 carrier 已消费，或在更底层返回“帧是否已发出”的结构；补截断 body/解码失败回归。

### F2 · IndexedDB 写失败硬编码中文与 kind 注释漂移

- **原报告来源**：`round1-login-page.md:F2`，原报 `src/web/login.js:653`、`:251`。
- **源码核验**：确认。`new LoginError('记住此设备保存失败，请重试', 'storage')` 未走双语字典，kind 注释缺 storage；fail-closed 本身正确。
- **结论/风险**：真实 i18n/维护问题，**P2**；非业务逻辑 Bug，可安全修复。
- **业务/安全语义**：不变。
- **是否建议修复**：建议，加入 zh/en 字典并补 kind 注释/英文断言。

### F3 · SeqState 未使用导入

- **原报告来源**：`round1-login-page.md:F3`，原报 `src/web/login.js:51`。
- **源码核验**：若当前工作树仍存在该导入，结论为事实成立；全文无使用点，构建摇树后无运行时影响。
- **结论/风险**：**P2 代码卫生**，不属于业务逻辑问题。
- **业务/安全语义**：无变化。
- **是否建议修复**：可顺手删除，但低于所有行为缺陷；无需单独批次或测试。

## 五、服务端（round1-server.md）

### P1-1 · 内层响应中断时外层永久挂起

- **原报告来源**：`round1-server.md:P1-1`，原报 `src/server/proxy.ts:205-230/265-269`。
- **源码核验**：确认。`handleInnerResponse()` 只 `writeHead()` 后 `innerRes.pipe(res)`，没有 source `error`/`aborted` 或 pipeline 收敛；Node pipe 在 source error 时不会保证目标 response 结束。报告的独立探针与源码机制一致。
- **结论/风险**：真实可用性缺陷，**P1**；影响明文反代和非 RPC 数据面。
- **业务/安全语义**：错误路径由无限挂起变为快速断开，不改变成功路径或认证语义；属于可安全修复的非业务 Bug。
- **是否建议修复**：强烈建议，用 `pipeline` 或补齐 error/aborted/close 的一次性收敛处理，并防止 headers 已发送时二次写入；补中途 reset 集成测试。

### P1-2 · rot 只进入首个并发流

- **原报告来源**：`round1-server.md:P1-2`，原报 `src/session/manager.ts:368-403`。
- **源码核验**：确认。rotation mutex 的 follower 只 await existing，`parts` 不含首个发送者拿到的 rotFrame，随后直接以新 s2c key 编码业务帧；不同 carrier 的客户端确实可能拿不到 serverRandom。
- **结论/风险**：真实协议可用性竞态，**P1**；窗口小但长连接场景可命中。
- **业务/安全语义**：修复是为每个 follower carrier 前置同一合法 rot frame，属于既有协议语义的正确传播；客户端已有重复 rot 容忍逻辑。注意实现必须避免重复消费 seq、必须缓存本轮 rotFrame 并在 rotation promise 中返回。
- **是否建议修复**：强烈建议，补并发 HTTP/WS/SSE carrier 测试。该条与客户端报告的 rot 排除项不矛盾：客户端“重复 rot 安全”不等于服务端“每流必收到 rot”。

### P1-3 · 外层 WS 预鉴权帧上限约 223MB

- **原报告来源**：`round1-server.md:P1-3`，原报 `src/server/wsutil.ts:29/214-238/407-420`、`src/server/proxy.ts:126-191`。
- **源码核验**：确认。WS cap 直接复用 160MB HTTP RPC body 的 base64 扩展上限；外层匿名阶段实际只需小型 connect frame，但 `WsEndpoint` 会在声明长度未满足前持续累积 buffer。多连接可形成明显内存 DoS 面。
- **结论/风险**：真实安全加固缺口，**P1**；影响可用性/资源，不是认证绕过。
- **业务/安全语义**：收紧外层 connect 帧上限不会影响当前合法客户端；但若未来外层承载协议扩展，需分 endpoint 配置而非全局硬编码。
- **是否建议修复**：强烈建议为 gateway outer WS 设独立小上限并超限 1009；保留内层可信/大 RPC 上限；补 fragmented/declared-length 内存测试。

### P2-1 · settings-api 总 catch 二次故障 unhandled rejection

- **原报告来源**：`round1-server.md:P2-1`，原报 `src/server/settings-api.ts:297-361`。
- **源码核验**：部分确认/待验证。catch 确实无 `headersSent` 守卫并调用 `writeJson()`；若 headers 已发送，可能同步抛 `ERR_HTTP_HEADERS_SENT`，且 IIFE 由 `void` 启动。可是报告没有证明当前 handler 存在可达的“已发送后再抛”路径，且 Node 进程对 unhandled rejection 的处理受启动参数/版本策略影响，不能把“可能”写成确定崩溃。
- **结论/风险**：防御性错误处理缺口，**P2 待验证**，不评 P1。
- **业务/安全语义**：加守卫只改变二次故障路径，不改变正常 API。
- **是否建议修复**：建议顺手补 `headersSent/destroyed` 守卫并给 IIFE 加最终 rejection 兜底；先补测试验证 headers 已发送场景，不能以 Node 默认行为直接断言必然退出。

### P2-2 · token 轮换 verifier/config 两步落盘非原子

- **原报告来源**：`round1-server.md:P2-2`，原报 `src/index.ts:237-249/266-274`。
- **源码核验**：确认。`rotateTokenInternal()` 先 `writeVerifier()` 再 `saveGatewayConfigFile()`；后者失败时运行时仍旧状态、磁盘 verifier 已新。重启后存在新 verifier/旧 token 错位。与 auth F8 的 CLI/Verifier 写入问题归并处理。
- **结论/风险**：真实低概率一致性/可用性问题，**P2**；自动轮换失败窗口不应留存半完成状态。
- **业务/安全语义**：成功路径不变；回滚/原子提交只收窄失败状态。
- **是否建议修复**：建议，与 auth F8 统一设计；不能只在定时器 catch 中重试，因为重启前仍可能锁死。

### P2-3 · drainWrite 缺少 close 守卫

- **原报告来源**：`round1-server.md:P2-3`，原报 `src/server/proxy-util.ts:202-230`，对照 `wsutil.ts:306-329`。
- **源码核验**：代码确实只等待 drain/error；报告自身的 Node v24 探针未复现挂起。因而“可能悬挂”仍是合理审查疑点，但不是当前已证实缺陷。
- **结论/风险**：**P2 待验证**。不能按已确认内存泄漏计数。
- **业务/安全语义**：补 close reject 只影响已关闭连接的错误收敛；理论上安全，但需确认 close 与 error/drain 的竞态不会造成重复 settle 或掩盖原错误。
- **是否建议修复**：低优先级；先写最小 EventEmitter/真实 socket 回归，确认确有等待窗口，再补守卫。

### P2-4 · login-params 未限定 GET

- **原报告来源**：`round1-server.md:P2-4`，原报 `src/index.ts:423-446`。
- **源码核验**：确认。pathname 匹配分支未检查 method，POST/PUT 也会执行配额检查、ECDH/challenge 创建和 200 JSON；同文件 `/login` 则明确 405。
- **结论/风险**：真实接口规范/资源消耗问题，**P2**；不是认证绕过，配额仍生效。
- **业务/安全语义**：改非 GET 为 405 会改变异常客户端响应，但不影响合法登录流程；属于可安全收紧的非业务 Bug。
- **是否建议修复**：建议；在方法检查前后决定是否计 quota，通常应先 405，避免任意方法消耗挑战和审计噪声；补 GET/POST/OPTIONS 契约测试。

### P2-5 · 502/framed error 透传 err.message

- **原报告来源**：`round1-server.md:P2-5`，原报 `src/server/proxy.ts:213-218`、`src/server/rpc-proxy.ts:210-212`。
- **源码核验**：确认。明文 inner request error 直接 `res.end(String(err.message))`，RPC 错误也把 message 传入 framed error；错误通常需要已认证会话才能到达，但仍泄露内部端口/拓扑/底层错误。
- **结论/风险**：真实信息卫生问题，**P2**；不是权限绕过。
- **业务/安全语义**：会改变错误文案，正常业务不变；属于可安全修复但需保留服务端日志上下文。
- **是否建议修复**：建议固定远端错误码/文案、内部 logger 记录原始错误；补断言客户端看不到 `127.0.0.1`/`ECONNREFUSED` 等细节。

### P2-6 · evictOldest 可能淘汰在线会话

- **原报告来源**：`round1-server.md:P2-6`，原报 `src/session/manager.ts:137/143-159`。
- **源码核验**：确认。容量达到 1024 时按 createdAt 无条件选择最老 session，不检查 connectionCount；`kill()` 还会级联 resume children。有效凭据持有者可制造会话洪泛并优先杀老在线会话。
- **结论/风险**：真实容量策略/可用性问题，**P2**；需要有效认证，非匿名 DoS，且容量本身是有界防护。
- **业务/安全语义**：修复改变容量满时的淘汰公平性；优先 idle 会话符合在线保活语义，但“全部在线时”仍需明确退化策略。
- **是否建议修复**：建议低于 P1，优先淘汰 `connectionCount===0`，无 idle 时再按现有规则；补容量满、在线、父子级联测试。不能称为纯无业务逻辑修复，因为会改变会话被淘汰对象。

## 六、重复、误报与排除项

1. **auth F8 与 server P2-2 重复归并**：两者都是 verifier/config 两步写入的原子性/失败窗口，但覆盖 CLI 与自动轮换路径。修复批次应共享临时文件、快照和回滚设计；保留两个调用点的独立回归测试。
2. **auth F6 不计缺陷**：只是注释陈旧，源码和配置接线已经正确；不能与真实行为问题混列。
3. **client rot 候选与 server P1-2 不重复**：客户端报告排除的是重复 rot 帧/接收窗口竞态；服务端报告指出 follower 根本拿不到 rot，属于相反方向的遗漏。
4. 四份报告列出的其余“已排查无问题”项目（one-shot challenge、resume 三态、crypto fail-closed、allowIps/loopback、TLS 校验、WS 背压、XSS/CSP、worker 生命周期、IDB 事务等）与当前源码/测试契约未发现新的矛盾，不建议为其创建修复项。

## 七、建议后续修复批次

### 批次 A：协议/安全边界与高影响可用性（优先）

- auth F3：隔离 refresh flight 响应并补跨 challenge 并发测试。
- auth F1/F2：修正退避等级持久性及 trusted XFF 解析；先冻结 relay 信任链规范。
- client R1-2：让 padding 字符串配置真正作用于 c2s，并补双向 wire 测试。
- server P1-1/P1-2/P1-3：内层流错误收敛、rotation rot 向每个 carrier 传播、outer WS 独立小帧上限。
- login F1：HTTP 200 后注册响应读取失败仍持久化正确 s2c offset。

### 批次 B：持久化一致性与防御性错误处理

- auth F8 + server P2-2：统一 verifier/config 原子提交、快照回滚、磁盘失败测试。
- server P2-1：headersSent/destroyed 守卫及异步入口 rejection 收敛。
- server P2-3：先以测试确认 close 悬挂，再决定是否补 close listener。
- auth F7：register-device bad proof 限流，先确定不会误伤合法设备。

### 批次 C：非业务逻辑清理

- client R1-1/R2-1：DOM 写入值比较、导航 label 随当前语言更新。
- login F2/F3：i18n 文案、kind 注释和未使用导入。
- auth F4/F5/F6：日志脱敏；F5 只修兼容说明/测试注释，F6 可选注释整理。
- server P2-4/P2-5：方法 405、固定对外错误文案。

### 批次 D：需 owner 裁决或专项验证

- client R1-3：先验证 DSH 是否传 AbortSignal，再决定 abort 与瞬时网络错误的会话保留策略。
- client R2-2：决定 `readSession` 的 strict API 是 throw 还是显式 Result 类型。
- server P2-6：确认“在线会话优先保留”是否为正式容量策略。

每批完成后应运行与范围匹配的单测，并在涉及认证、协议、反代、transport 或打包元数据时运行完整 `npm test`、协议测试和 pack smoke；本次复核本身未运行项目测试，也未修改任何既有文件。
