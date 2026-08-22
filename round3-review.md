# Round3 第二次完整审查报告

- 审查日期：2026-08-22
- 审查范围：当前工作区相对 HEAD 的全部源码/测试改动；重点核验 `src/auth/audit.ts`、`src/auth/verifier.ts`、`src/client/mobile-adapt.ts`、`src/client/transport.ts`、`src/index.ts`、`src/server/proxy.ts`、`src/server/rpc-proxy.ts`、`src/server/wsutil.ts`、`src/session/manager.ts`、`src/web/login.js` 及全部对应测试。
- 对照材料：`round1-review.md`、`round1-auth-protocol.md`、`round1-client-core.md`、`round1-login-page.md`、`round1-server.md`、`round2-review.md`、当前 `git diff`。
- 约束确认：本轮未修改任何源码、测试、CHANGELOG 或既有报告，未提交 Git；仅新增本报告。

## 一、结论

**需修复。**

本轮改动已闭环 round2 指出的主要实现项：padding 配置映射、登录注册响应的序号 bookkeeping、并发轮换 rot 广播、外层 WS 小帧上限、RPC 错误文案脱敏，以及 round2 已确认的审计脱敏、mobile-adapt 自激写入抑制、login-params 方法限制、明文反代错误收敛等。新增测试覆盖了这些路径，完整验证命令全部通过。

但仍有 round2 标记为 P1 的认证/限流问题未处理，且存在一个需要继续修复的 WS 资源上限边界：`proxyUpgrade()` 在早到的大于 connect cap 的 `head` 数据路径中会先把整个 `head` 交给 `WsEndpoint`，而 `WsEndpoint` 构造函数立即 `Buffer.from(head)`；这条路径依赖 Node HTTP upgrade 的 head 大小，代码自身没有在构造前截断/拒绝，因此不能把“declared length 不缓冲”测试等同于所有早到数据的内存上限已闭环。该项按 P2（资源防护/防御性边界）列出，不改变本轮总体结论：当前仍不能宣称 round1/round2 的全部高优先级问题已闭环。

## 二、命令验证结果

| 命令 | 准确结果 |
|---|---|
| `npm test` | 通过：315 tests，314 pass，0 fail，1 skipped；19 suites。执行过程含 pretest 的完整 build。 |
| `npm run test:protocol` | 通过：41 pass，0 fail。 |
| `npm run build` | 通过：`tsc`、web 资源复制、client/login/worker bundle 全部完成。 |
| `npm run pack:smoke` | 通过：build + `npm pack --dry-run`；96 files。 |
| `git diff --check` | 通过；无 whitespace error，仅显示现有文件的 LF/CRLF 转换 warning。 |

验证期间 `git status` 显示的 tracked 改动仍为本轮既有 20 个源码/测试文件；未因审查修改源码或测试。工作区另有未跟踪的 `NUL`、round1 报告和 `round2-review.md`，均未触碰。

## 三、本轮改动逐项审查

### 1. `src/auth/audit.ts` 与 `tests/device-binding.test.js`

**结论：已修复，低风险。**

- `audit()` 对 legacy `ridHex` 字段改为 SHA-256 前 16 个 hex 字符的 `ridFp`，并删除原字段；完整 32-byte rid 不再落入 JSONL。
- 短指纹稳定、可用于关联日志，不能从日志直接恢复 rid；不改变认证、协议或会话逻辑。
- 测试确认日志不含完整 64 hex rid 且保留 16 hex 指纹。
- 非字符串 `ridHex` 不会被替换，但当前敏感调用点传入字符串；这属于可选增强，不构成当前缺陷。

### 2. `src/auth/verifier.ts` 与 `tests/refresh.test.js`

**结论：兼容性处理正确，行为未变。**

- `verifyRefresh` 未被贸然删除，改为明确的 `CLIENT-COMPAT` 历史/测试契约说明。
- 当前生产 refresh 仍走 device-bound proof，不接受裸 R HTTP JSON；未发现因本轮注释修改造成认证或协议回归。
- round1 F5 的“死代码”描述已收窄为兼容性维护项，符合 round2 判断。

### 3. `src/client/mobile-adapt.ts` 与 `tests/mobile-adapt.test.js`

**结论：已修复，低风险。**

- `setTextContentIfChanged()` 覆盖 stats、clock、tooltip、restore 写入点，避免相同文本反复写入触发 MutationObserver 自激循环。
- `syncSettingsLabels()` 每次读取当前翻译后的 span 文本，语言切换时会更新 `data-label`。
- 测试覆盖语言变更和相同文本不重复写入；现有测试仍是 DOM/mock 层面，不是真实浏览器黑盒，但行为和 bundle 构建均正常。
- 未发现破坏压缩格式、` · ` 分隔符、restore bookkeeping 或 root 替换重绑定的回归。

### 4. `src/client/transport.ts` 与 `tests/transport.test.js`

**结论：round2 P1 R1-2 已修复。**

- `normalizePadding()` 现在明确将 `off`、`4k`、`16k` 及数字形式映射到正确字节数。
- 测试覆盖 off、字符串 4k/16k、数字 4096，并按 wire frame 长度校验 c2s 对齐。
- 未发现默认配置、注入 bootstrap 配置或已存在 session record 的兼容回归。

### 5. `src/index.ts` 与 `tests/integration/login-dataplane.test.js`

**结论：方法限制和诊断接线正确；策略性持久化遗留仍在。**

- `/remote/login-params` 非 GET 立即返回 405 + `Allow: GET`，不消耗 challenge/quota；集成测试确认 POST 后 GET 仍可成功。
- proxy 的 `onError` 只进入服务端 logger，不把底层错误直接返回给调用者。
- round1/round2 已确认的 verifier/config 双文件非原子落盘问题仍未处理：token rotation 的成功/失败一致性仍需专项批次修复，见第六节。

### 6. `src/server/proxy.ts`、`src/server/rpc-proxy.ts` 与集成测试

**结论：明文/RPC 错误卫生已修复；响应中断测试有覆盖但仍不是完整契约证明。**

- 明文 inner request、request body、inner response error/aborted/close 都进入收敛路径；未发 header 时固定返回 502 `bad gateway`，不再透传 `err.message`。
- `res` 出错会销毁 inner response，避免源流继续占用资源。
- RPC inner transport error 记录内部诊断到 audit，向已认证客户端只发送 `bad gateway`；新增集成测试确认公共 body 不含 inner secret detail，同时 audit 保留诊断。
- “已写外层响应头后 inner reset”天然不能把已发出的 2xx 改为 502；当前测试探针确认请求不挂起并得到预期 502，但未严格判别每次都进入 response 已发头后的中途中断分支。该项是测试增强建议，不足以单独定 P1。
- 使用 `innerRes.pipe(res)` 而非 `pipeline` 仍依赖 error/close 事件组合；目前有一次性结束守卫，未从测试观察到挂起或重复结束。

### 7. `src/server/wsutil.ts`、`src/server/proxy.ts` 与 `tests/wsutil.test.js`

**结论：主体 P1 已修复，但早到 head 仍有 P2 资源边界疑点。**

已确认：

- 新增 `MAX_WS_CONNECT_BODY_BYTES = 64 KiB`，外层未认证 connect 阶段使用小上限。
- 认证成功后切换到 `MAX_WS_FRAME_BODY_BYTES`，保留可信 RPC 大帧能力。
- 64-bit declared length 在解析阶段先比较 cap；碎片累计也受当前 cap 约束；超限关闭 1009，不会等待声明的 GB body 才处理。
- 测试覆盖声明长度超限和碎片累计超限；完整 WS 集成仍通过。

剩余边界：

- `proxyUpgrade()` 的 early-data catch 分支在构造 `WsEndpoint(socket, ..., head, { maxMessageBodyBytes: 64 KiB })` 前，仍接收并复制整个 `head`。因此“帧声明长度不导致后续 body 缓冲”已成立，但不能证明“HTTP upgrade 同一 packet 中的任意超大 head 在进入 endpoint 前已被网关自身限制”。建议后续在 endpoint 构造前建立 head 上限/分段处理，或明确依赖 Node HTTP parser 的 upgrade head 上限并补契约测试。
- 该问题是资源防护边界，不是认证绕过；定 P2，不将其误升为 P1。

### 8. `src/session/manager.ts` 与 `tests/session.test.js`

**结论：round2 P1 P1-2 已修复，协议序号检查通过。**

- rotation mutex 改为以稳定 `Session` 对象为 key，避免 mutable session id 变化导致 follower 找不到锁。
- rotation promise 返回同一 rot carrier；所有在 rotation flight 中加入的 s2c carrier 都将同一 rot 帧放在自己的业务帧前。
- rot 的 `s2c seq` 只在 `rotate()` 中消费一次，followers 不重复消费；业务帧使用新 key、连续新序号。
- 新测试并发 8 个 carrier，确认每个得到两帧、rot 字节完全相同、rot seq=0、业务 seq 为 1..8，且新旧 key/新 session id 关系正确。
- 未发现 session id alias、cookie index、old c2s grace 或 sweep 逻辑的新增回归。

### 9. `src/web/login.js` 与 `tests/login-page.test.js`

**结论：round2 P1 login F1 已修复，fail-closed/i18n 维持。**

- HTTP 200 注册 carrier 到达后，先将 `s2cConsumedByReg = true`，再读取/解码 body；因此截断、读取失败或帧校验失败时，持久化 offset 不会错误地保留 seq 1 未消费状态。
- 设备注册失败仍不伪装成成功；IDB 写失败仍抛 `LoginError(..., 'storage')`，并按当前 locale 使用中英文文案。
- 删除未使用 `SeqState` 导入。
- 测试以源码契约断言 bookkeeping 顺序、截断/解码失败路径和持久化表达式；登录集成与完整测试通过。

## 四、round1/round2 问题闭环清单

### 已闭环

- auth F4：audit 不再写完整 ridHex。
- auth F5：verifyRefresh 保留并明确 CLIENT-COMPAT，避免破坏契约。
- client R1-1：mobile-adapt 相同文本不再自激写入。
- client R1-2：4k/16k padding label 正确映射到 c2s wire block。
- client R2-1：settings label 跟随当前语言文本更新。
- login F1：注册 carrier HTTP 200 后先记录 s2c seq 消耗。
- login F2/F3：IDB 错误文案本地化、SeqState 导入清理。
- server P1-1：明文 inner response 错误/中断收敛，不再永久挂起。
- server P1-2：rotation follower 获得同一 rot frame。
- server P1-3：outer WS connect 阶段独立 64 KiB cap。
- server P2-4：login-params 限定 GET。
- server P2-5：明文与 RPC 对外错误固定为 `bad gateway`，底层详情只进服务端 audit/logger。

### 仍未闭环且属于本轮必须继续修复的问题

1. **P1 auth F1：限流到期后等级清零。** `src/auth/ratelimit.ts` 仍在等待窗口结束时删除状态，跨窗口连续失败无法按模块承诺的指数退避继续升级；本轮未改该文件，也没有新增跨窗口升级测试。
2. **P1 auth F2：knownProxy 的可信 XFF 解析策略未定/未改。** `rateKeyFor()` 仍采用 first hop；在 relay 保留客户端 XFF 再追加真实来源的拓扑中，可被伪造首段并分散限流。该项需先明确可信代理链/覆盖语义，再实现和补契约测试。
3. **P1 auth F3：refresh single-flight 仍按 `deviceId:ridHex` 共享完整 LoginResponse。** 不同 challenge/提交者可在同一窄并发窗口共享同一 Promise；第二提交者得到第一提交者的响应（通常无法用自己的 response key 解密，构成响应混淆/DoS）。应至少将规范化 challenge 纳入 flight key，或取消跨 challenge 共享，并补并发判别测试。
4. **P2 server：early WS upgrade head 的构造前内存边界。** 解析器 cap 已正确，但 `WsEndpoint` 构造会先复制传入 head；建议补入口级 head 限制/分段消费。

## 五、已确认但本轮未处理的策略性遗留项

以下项目在 round1/round2 中已确认或列为待裁决，但不是本轮新增回归；本轮只核对其仍未修改，不把它们冒充为本轮改动造成的问题：

- **P2 auth F7：** register-device ridProof 失败没有独立限流；需先确定按 device/session/IP 的键，避免误伤合法设备。
- **P2 auth F8 + server P2-2：** verifier 与 gateway.yml 的双文件落盘非原子，CLI rotate 与自动 rotation 都存在失败窗口；应统一做临时文件、rename、快照和回滚。
- **P2 server P2-1：** settings-api 总 catch 的 `headersSent`/`destroyed` 与异步 rejection 防御仍待加强。
- **P2 server P2-3：** `drainWrite` close 守卫仍待真实事件顺序验证；现有证据不足以定性为确定挂起。
- **P2 server P2-6：** session 容量满时可能淘汰在线会话；是否“在线优先保留”属于会话容量策略，需要 owner 裁决。
- **P2 client R1-3：** fetch Abort/瞬时网络错误是否保留 tab session 尚需 DSH signal 使用和真机/集成行为裁决，不能无条件改成保留 Ks。
- **P2 client R2-2：** `readSession(strict)` 返回 truthy `Error` sentinel 的 API 设计脆弱，但当前唯一调用链有形状检查，尚未构成功能回归。
- round2 提到的明文反代“已发响应头后中断”测试分支判别仍可加强，但当前已能证明请求不会挂起，不单列为本轮阻塞 P1。

## 六、兼容性、认证、协议和资源上限核验

- **认证：** 未发现本轮让裸 R、未绑定设备、未知 session 或错误 challenge 获得新会话的路径；remember/crypto:off 仍 fail-closed；注册失败不伪装成功。
- **协议/序号：** rot 只消费一次旧 s2c seq；followers 复用 rot carrier 但不重复消费；注册 HTTP 200 后客户端 offset bookkeeping 与服务端 carrier 消耗一致；protocol 41/41 通过。
- **业务：** login-params 非 GET 收紧为 405；错误文案变为固定 `bad gateway`，正常业务响应和内层非 2xx 结构保持不变。
- **资源上限：** HTTP/RPC 既有上限未见回归；WS declared length/fragment cap 已加强，但 early upgrade head 仍建议入口级边界。
- **兼容性：** padding 同时接受 schema label 和数字形式；verifyRefresh 保留导出/测试契约；bundle、package exports、pack smoke 正常。

## 七、最终判定

本轮源码与测试改动整体质量良好，所有要求的验证命令均通过，round2 的主要修复项均已实际落地并有对应回归。但 refresh single-flight 的 challenge 隔离和限流/可信 XFF 两项 P1 仍未处理，另有 early WS head 的 P2 资源边界疑点。

**最终结论：需修复。**
