# remote-my-dsh 静态代码审查 · Round1 — 认证、协议与 CLI

- 仓库：`E:\deepseekh project\project dsh1`（main @ `37e8003`，工作区干净）
- 审查范围：`src/auth/`（8 文件）、`src/protocol/`（core.js / core.d.ts / engines ×2）、`src/cli/`（6 文件），约 3500 行；对照测试快速核对（ratelimit / challenge / verifier / device-binding / refresh / protocol / engine）。
- 方法：逐行读源码 + 关键交叉验证（调用点 grep、PLAN.md / README / examples 契约对照、测试断言核对）。未运行任何测试或构建。
- 排除：`lib/`（生成）、`archive/`、`node_modules/`。

## 概览与统计

认证链路的密码学设计整体扎实：域分离完整且每个 proof op 有独立 HKDF info 与常量 op 字段；三张一次性挑战表全部 consume-before-verify、TTL + 容量上限 + sweeper 齐全；registry 轮换的快照回滚正确处理了 in-place 字段修改的共享引用问题；fail-closed 方向（crypto:off 拒绝 remember、challenge 消费不可逆、损坏 registry fail-loud）执行到位。主要问题集中在**限流子系统的两个真实缺陷**（指数退避实际永不升级、knownProxy 下 XFF 取最可伪造的首跳）和**refresh single-flight 的跨请求响应混淆**。

| 级别 | 数量 | 编号 |
|---|---|---|
| P0 | 0 | — |
| P1 | 3 | F1 F2 F3 |
| P2 | 5 | F4 F5 F6 F7 F8 |

---

## P1 发现

### F1 · RateLimiter：check() 到期即删条目，指数退避永不升级

- **级别**：P1（限流功能缺陷，规格行为未达成）
- **位置**：`src/auth/ratelimit.ts:50-54`（check 的 `wait <= 0` 分支 `this.state.delete(key)`）；交互方 `src/auth/login.ts:161-165 → 170`（check 后失败才 recordFailure）
- **问题**：`check()` 在退避到期时直接删除该 key 的记录。调用方的时序是「先 check → 请求继续 → 失败才 recordFailure」，于是每一次「等待退避到期后的重试」都会以空记录进入 recordFailure，`level` 从 1 重新开始（ratelimit.ts:62 的 level 累积依赖 state 中存在 prev）。等级只在**同一退避窗口内连续失败**才会累积，而正常攻击节奏恰恰是等到期再试。
- **实际影响**：在线猜测者获得恒定约 1 req/s 的稳定速率——模块头注释与 PLAN.md D14 承诺的 `1s→2s→4s…300s` 指数退避从不发生。`resume:<sessionId>`、`device:<deviceId>` 键同样受影响。缓解因素：登录 proof 是 AEAD under `HKDF(PBKDF2(token))`，token 高熵/PBKDF2 拉伸使在线爆破本就不可行，此为纵深防御层失效而非直接可利用漏洞。
- **建议修法**：`check()` 到期分支不删除条目（只返回 0），让 level 由既有的 `entryTtlMs` 过期检查（touched 超 TTL 才清）和容量驱逐负责清理；或把 level 累积改为独立于条目存续的计数。
- **关键判定**：**会**改变对外行为——被限流客户端观察到的重试时序变严（恢复为规格承诺的指数曲线），成功登录不受影响。注意 `tests/ratelimit.test.js:63-76` 只测了「单次到期后清零」、所有升级用例都是不经 check 的连续 recordFailure，修复后应补「到期→再失败」的等级保留用例。

### F2 · rateKeyFor：knownProxy 场景取 XFF 首跳（最可伪造的位置）

- **级别**：P1（限流绕过）
- **位置**：`src/auth/ratelimit.ts:88-94`（`return \`ip:${xff}\``，xff = firstHop）、`:102-108`（firstHop 取逗号分割第一段）；契约锁定 `tests/ratelimit.test.js:128-135`
- **问题**：XFF 头的第一个 hop 恰恰是**客户端可以自行预置**的位置。relay 拓扑（client → 反代 → 网关）中反代做的是追加语义（`examples/gateway-relay.yml:28` 自己写明「中转反代会附加 X-Forwarded-For 头」）：恶意客户端带 `X-Forwarded-For: <伪造IP>` 出站，反代追加真实地址后到达网关的头是 `<伪造IP>, <真实IP>`，`firstHop` 取到的是伪造值。注释与测试把它称为 "real X-Forwarded-For first hop / (client) hop"，是对 XFF 方向语义的误解；可信来源应是「从右往左第一个非受信代理的跳」。
- **实际影响**：knownProxy 必配的 relay 场景下，攻击者每次请求换一个伪造首跳即得到全新限流键，per-source 指数退避被完全绕过（叠加 F1 则连单键退避也形同虚设）。缓解：登录 proof 高熵、ChallengeTable 全局 256 上限 + RateLimitedError 429 兜底；无 knownProxy 分支的会话维度退化是 PLAN 决策 16 已声明接受的设计，不在本条范围。
- **建议修法**：peer 匹配 knownProxy 时从右向左取第一个不属于 knownProxy 列表的 IP 作为键（单层 relay 即最后一跳）；同步修 tests 与 examples 注释。
- **关键判定**：**会**改变对外行为（限流键取值变化）；仅影响 relay 配置场景的退避聚合维度，不影响任何认证判定结果。

### F3 · refreshFlights 以 deviceId:ridHex 为键，并发请求共享完整 LoginResponse（含 Set-Cookie）

- **级别**：P1（竞态导致的凭据混淆；利用前提苛刻故不评 P0）
- **位置**：`src/auth/login.ts:583-592`（`flightKey = \`${deviceId}:${current.ridHex}\``；`if (existing) return existing;`）
- **问题**：single-flight 去重的键只有 `deviceId:当前ridHex`，不含 challenge/nonce/proof。任何两个针对同一设备的并发 refresh 提交——即使是**完全不同的 challenge 和不同提交者**——都会拿到同一个 promise 的同一个 `LoginResponse` 对象，包括 `Set-Cookie`、sessionId、conf frame 与 refreshEnvelope。注释声称的目的（"one challenge cannot mint multiple sessions"）实际上已由 `DeviceChallengeTable.verifyDeviceChallenge` 的同步一次性消费（device-challenge.ts:87-98）+ `rotateRid` 的 CAS 校验（device-registry.ts:124-130）双重保证；flight 层是多余的去重面，且把共享范围错误扩大到了跨提交者。
- **实际影响**：在 REMOTE_PASSIVE_MITM_PLAN 的明文 HTTP 威胁模型下：login 响应以明文暴露 deviceId，主动 MITM 在受害者浏览器自动 resume 触发 device-proof refresh 时并发提交垃圾 proof——若受害者的 flight 先安装并成功，MITM 的请求将原样收到受害者的 `Set-Cookie`（一个有效会话 cookie）与 sessionId。crypto:on 下 cookie 不能替代 Ks（无法读业务数据），危害限于静态资产访问、踢除受害者会话（logout 仅需 cookie）与审计污染；若 MITM 的垃圾请求先占 flight，则受害者收到一次 401（瞬时拒绝服务）。时间窗为 flight 安装到 settle 之间的若干 await（文件指纹 IO、ECDH、AEAD、session 创建，毫秒~几十毫秒级）。
- **建议修法**：flightKey 加入 challengeB64（`${deviceId}:${ridHex}:${challenge}`），只有完全相同的重复提交才共享结果——现有并发契约测试 `tests/device-binding.test.js:245-252`（相同提交共享 sessionId）仍通过；或直接移除 flight，依赖底层一次性消费 + rotateRid CAS 保证不双铸。
- **关键判定**：**会**轻微改变并发边缘场景行为（不同提交不再互相拿到对方响应），正常单客户端流程不变。

---

## P2 发现

### F4 · audit 日志记录 ridHex，触碰「敏感值不入日志」红线

- **级别**：P2（日志卫生 / 注释矛盾）
- **位置**：`src/auth/login.ts:264、874、898、914`（audit fields 含 `ridHex`）
- **问题**：rid 是 R 凭据内的 32 字节设备密钥（`deriveRefreshKey`/`deriveRidProofKey` 的 IKM）。registry 文件存 ridHex 属持久化必需，但 audit.log 常被转发/集中收集到 registry 之外的存储面。`src/auth/audit.ts:2` 头注释承诺 "Never records token, proof bytes or ciphertext content"——ridHex 属凭据机密材料，落入灰区并与该承诺矛盾。当前代码下持有 rid 单独可做的事有限（rid-proof 还需配合有效会话），故评 P2。
- **实际影响**：日志外泄面的扩大把「服务器本机泄露」升级为「任意日志消费方泄露」。
- **建议修法**：审计字段改记 deviceId 或 ridHex 的短前缀指纹（如 SHA-256 前 8 hex），满足排障关联需求即可。
- **关键判定**：**不会**改变业务逻辑或对外行为。

### F5 · verifyRefresh 为死代码，refresh 测试头注释描述已删除的行为

- **级别**：P2（可读性 / 死代码）
- **位置**：`src/auth/verifier.ts:218-251`（`verifyRefresh` 无生产调用点，仅 `tests/refresh.test.js`、`tests/device-binding.test.js` 引用）；`tests/refresh.test.js:4-11` 头注释仍声称 "the limiter key is refresh:<ridHex>"、"login remember=true carries `r` in the response"——前者只存在于 `test.skip` 用例（refresh.test.js:297 起），后者现为加密 refreshEnvelope
- **问题**：legacy 匿名 `{r}` 刷新路径已被 `DEVICE_PROOF_REQUIRED` 一刀切拒绝（login.ts:508-511，审查修复 F2 之后又收紧），`handleRefresh` 不再走 R-blob 验证；`verifyRefresh` 保留会造成「存在可用裸 R 刷新路径」的误读，与 "Don't revive the control-layer refresh" 的防回归意图相悖。
- **实际影响**：维护误导；后续改动者可能基于它复活已否决的路径。
- **建议修法**：删除 `verifyRefresh` 并同步精简其专属测试；或比照 `deriveRefreshProofKey` 先例加 CLIENT-COMPAT 注释明确「无服务端调用方」。同时更新 refresh.test.js 头注释。
- **关键判定**：**不会**改变业务逻辑或对外行为（纯删除/注释）。

### F6 · core.js 注释失实："the token-mode wiring to TOKEN lands in wave 2"

- **级别**：P2（注释失实）
- **位置**：`src/protocol/core.js:41-43`（PBKDF2 tier 注释）；事实核对 `src/config.ts:226-227`（`effectiveIterations` 已返回 `PBKDF2_ITERATIONS_TOKEN`）、`src/cli/commands.ts:68、156`（CLI 同规则）
- **问题**：TOKEN tier 到 random-token 模式的接线已经落地（config + CLI 双侧），注释仍停留在 wave 1 视角说 "lands in wave 2"。
- **实际影响**：误导读者以为 TOKEN 档尚未生效。
- **建议修法**：更新该三行注释为已完成态（保留 tier 数值依据说明）。
- **关键判定**：**不会**改变业务逻辑或对外行为。

### F7 · handleRegisterDeviceControl 的 ridProof 验证无失败限流

- **级别**：P2（防御一致性缺口）
- **位置**：`src/auth/login.ts:877-905`（bad-rid-proof 路径只 audit，不 `recordFailure` 任何键）
- **问题**：login/resume/device-refresh 三类 proof 全部接入 RateLimiter（含 F3 修复补的 phase one），唯独 register-device 的 rid-proof AEAD 解密失败无任何失败计数。到达前提是一个有效 AEAD 会话（外层 `/api/rpc` 已认证 + seq 防重放），且 rid 为 256-bit 随机，在线猜解不可行——故仅为与其他 proof 端点的防御一致性缺口，非可利用漏洞。会话劫持者是该端点现实威胁模型内的角色（横向尝试绑定他人 pending slot），限流可提高其成本。
- **实际影响**：持有效会话者可对该端点无限次提交 rid-proof 尝试（每次一次 AEAD 解密），产生审计噪音且无退避。
- **建议修法**：按会话或 IP 维度对失败路径 `recordFailure`（如沿用 `device:${deviceId}` 或新增 `regdev:<ip>` 键）。
- **关键判定**：**会**新增限流行为（该端点滥用时序变化），正常注册流程（proof 正确即一次成功）不受影响。

### F8 · 认证文件写入原子性不一致：verifier 直接覆盖写、CLI 双文件更新有失败窗口

- **级别**：P2（可用性 / 错误处理）
- **位置**：`src/auth/verifier.ts:109`（`save()` 直接 `writeFileSync` 覆盖 verifier 文件）；`src/cli/commands.ts:151-156`（`cmdToken --rotate` 先写 gateway.yml 再 `generateVerifier`）；对比 `src/auth/device-registry.ts:280-301`（tmp + rename 原子替换）
- **问题**：(a) verifier.json 覆盖写在写入中途崩溃会留下截断 JSON，`load()` 解析失败返回 null → 登录入口 fail-closed 全关，需重新 enable（方向安全但可用性损失；同仓库 registry/persist 已示范 tmp+rename 模式）。(b) CLI rotate 若 gateway.yml 写盘成功而 generateVerifier 失败，磁盘处于「新 token 配置 + 旧 verifier」不一致态，登录全挂直到重跑 rotate。
- **实际影响**：低概率（崩溃/磁盘错误窗口）但后果是认证入口不可用；registry 的原子写先例说明项目已认可该模式，此处属遗漏而非风格取舍。
- **建议修法**：`VerifierStore.save` 改 tmp+rename（照抄 persist 实现）；CLI rotate 调整顺序为先 `generateVerifier(token, iterations)` 再提交 gateway.yml（generateVerifier 只吃 token+iterations 参数，不依赖新配置落盘）。
- **关键判定**：**不会**改变业务逻辑或对外行为（成功路径字节不变，仅失败窗口收窄）。

---

## 低风险备注（不计入发现）

- `src/protocol/core.js:408-412` seqNonce 仅编码 u32：发送计数器越过 2^32 会回绕导致 (key, nonce) 重用。24h 会话策略下需持续 ~5 万帧/秒才可达，实际不可达，不建议改码；若未来放宽会话时长需回头审视。
- `src/server/rpc-proxy.ts:113-121` 的 checkFrame/acceptFrame 两步之间无 await，Node 单线程下原子，SeqState 的 check/accept 分离 API 无 TOCTOU。
- `ResumeChallengeTable`/limiter 的键含客户端可控字符串（sessionIdB64）：表容量均有界（256 / maxEntries 4096），且 b64 字符集不含 `:` 使跨字段碰撞构造不出合法 tabNonce；无 XFF 时 login 键退化为 per-challenge 维度是 PLAN 决策 16 已声明的取舍。
- node-engine `aeadDecrypt` 的 `setAuthTag` 位于 try 外（node-engine.js:92），短于 tag 的输入会抛原生长度错误而非 MAC 消息；唯一入口 decodeFrame 统一 catch 转 `'mac'`，无实际影响。

## 测试契约核对结论

- `tests/challenge.test.js` / `verifier.test.js` / `protocol.test.js` / `engine.test.js` 与实现一致：one-shot 消费、consume-before-verify、TTL 边界、双引擎字节一致（RFC 8439 向量）、方向子键隔离、轮换链不回到 k 均有判别性断言。
- `tests/device-binding.test.js:245-252` 锁定的是「相同提交共享 flight」，与 F3 修法兼容。
- `tests/ratelimit.test.js` 缺「退避到期后再失败的等级保留」用例，正是 F1 逃逸的原因；`:128-135` 把 F2 的错误 XFF 方向锁成了契约，修复时需一并改断言与注释。
