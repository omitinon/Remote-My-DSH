# Round2 修复后完整审查报告

- 审查日期：2026-08-22
- 审查对象：当前工作区相对 HEAD 的全部源码/测试改动，重点为 `src/auth/audit.ts`、`src/auth/verifier.ts`、`src/client/mobile-adapt.ts`、`src/index.ts`、`src/server/proxy.ts`、`src/web/login.js` 及对应 tests。
- 输入材料：`round1-review.md`、`round1-auth-protocol.md`、`round1-client-core.md`、`round1-login-page.md`、`round1-server.md`、`git diff`。
- 约束：本次未修改源码、测试、CHANGELOG 或其他审查报告，未提交 Git。

## 结论

**需修复，暂不通过。**

本轮改动正确落地了若干低风险修复（审计脱敏、mobile-adapt 自激写入抑制和语言更新、login-params 方法限制、明文反代错误收敛/对外文案、登录页 i18n 与死导入清理），且构建和现有回归均通过。但 round1 确认的高优先级认证/协议/资源防护问题仍有多项完全未修复；此外，RPC 数据面仍直接透传底层错误消息，说明“错误信息不向远端暴露”的修复不完整。现有新增反代测试也未充分证明“内层已发响应头后中断”这一关键场景的状态码/收敛语义。

## 验证结果

| 命令 | 结果 |
|---|---|
| `npm test` | 通过：309 pass，0 fail，1 skipped；19 suites，310 tests。执行前置 build 也通过。 |
| `npm run test:protocol` | 通过：41/41。 |
| `npm run build` | 通过：tsc、web copy、client/login/worker bundle 全部完成。 |
| `npm run pack:smoke` | 通过：build + `npm pack --dry-run`，96 files。 |
| `git diff --check` | 通过；仅有 CRLF 转换提示，无 whitespace error。 |

## 本轮改动逐项判断

### 1. `src/auth/audit.ts`：确认修复，低风险

- `ridHex` 不再写入 JSONL，改为 SHA-256 前 16 hex 的 `ridFp`；已有调用点无需逐一改写，能覆盖当前 `ridHex` 字段来源。
- 新增测试确认日志不含完整 64 hex rid，并保留短指纹。
- 不改变认证、协议或会话行为。rid 为高熵材料，短指纹作为关联键的可逆风险可接受。
- 建议补充一个字段覆盖测试（非字符串 `ridHex` 或同一 rid 多事件稳定性）不是阻塞项。

### 2. `src/auth/verifier.ts`：方向正确，但仅修正文档

- `verifyRefresh` 未删除，而是明确标注 `CLIENT-COMPAT`；这符合 round1 对“不要贸然破坏导出/测试契约”的判断。
- 代码行为未变，当前生产 refresh 路径没有恢复为裸 R HTTP 刷新。
- `tests/refresh.test.js` 头注释同步更新，属于必要的维护性修复。

### 3. `src/client/mobile-adapt.ts`：确认修复，低风险

- `setTextContentIfChanged` 覆盖 stats、clock、tooltip、restore 路径，消除了相同文本反复写入导致的 MutationObserver 自激循环。
- `syncSettingsLabels` 改为读取当前 span 文本并按变化更新，修复语言切换后的旧 tooltip。
- 新增测试覆盖标签更新和不重复写入；全量测试通过。
- 测试仍是 mock MutationObserver，未真正模拟浏览器 textContent setter 生成 mutation record，因此只能证明写入计数逻辑，不能完全证明真实浏览器闭环不会再次触发。建议后续增加真实 DOM/jsdom 或浏览器黑盒验证，但不构成本轮阻塞缺陷。

### 4. `src/index.ts`：login-params 修复确认；代理日志接线基本正确

- `/remote/login-params` 非 GET 立即返回 405、`Allow: GET`，且不会消耗配额或 challenge；新增集成测试覆盖 POST 后 GET 仍可成功。
- `proxyRequest` 增加内部 `onError` 日志回调，不把原始错误直接交给调用方，方向正确。
- 日志仍记录底层错误 message；这是服务器内部日志，符合保留诊断信息的目标，但应确认 logger 的敏感日志策略和权限。

### 5. `src/server/proxy.ts`：部分修复确认，存在测试/语义盲点

- 明文 `http.request` 错误和内层 response 的 `error`/`aborted`/`close` 均有收敛处理，外层未发头时固定返回 `502 bad gateway`，不再透传 `err.message`。
- 外层 response 错误会销毁内层 response，避免反向资源滞留。
- `endOnce`/`ended` 基本避免重复结束，成功路径继续保留内层 headers。
- 但 `handleInnerResponse` 一旦已写外层响应头，随后内层中断只能 `res.end()`，不能把已经发出的 2xx 改成 502；这属于 HTTP 的客观限制。新增 helper 中“先写 200、再销毁 socket”的测试未明确保证事件一定走到 `handleInnerResponse` 后才发生，实际可能走的是外层 `ClientRequest` error 路径，因此该测试不足以锁定“已发头中途中断”分支。建议增加一个确定收到 `response` 事件、写出部分 body 后再 reset 的探针，并断言客户端不会挂起，接受状态码可能已是原始 200/连接终止，而不要把 502 作为所有中断的普遍契约。
- 成功响应上的 `innerRes.once('error', fail)` 与 `pipe()` 并用时，仍依赖 Node stream 事件顺序；更稳妥的实现是 `pipeline` 或明确的 source/destination 双向终止契约。

### 6. `src/web/login.js`：确认修复，低风险

- 删除未使用 `SeqState` 导入。
- IndexedDB 写失败改用当前 locale 的 `errStorage`，并保留 `LoginError(..., 'storage')`，fail-closed 行为未改变。
- 新测试覆盖中英文文案、kind 和删除导入；构建 bundle 通过。
- round1 P1 的注册响应截断后 `s2c` 序号持久化问题本轮**没有改动**，见未修复项。

## round1 问题闭环状态

### 已修复

- auth F4：审计日志记录完整 ridHex —— 已修复。
- auth F5：verifyRefresh/refresh 测试语义漂移 —— 已通过兼容性注释和测试头注释修正，未破坏导出契约。
- client R1-1：mobile-adapt 自激 DOM 写入 —— 已修复，测试补强但非真实 DOM。
- client R2-1：settings label 语言切换不更新 —— 已修复。
- login F2：IDB 写失败硬编码中文 —— 已修复。
- login F3：SeqState 未使用导入 —— 已修复。
- server P1-1：明文反代内层中断外层挂起 —— 实现已修复，新增集成覆盖；测试分支判别仍需加强。
- server P2-4：login-params 未限制 GET —— 已修复。
- server P2-5：明文反代透传 err.message —— 明文路径已修复，但 RPC 路径仍未修复，故整体只能算部分修复。

### 未修复且应列为后续阻塞项

1. **P1 auth F1：限流到期后删除 entry，指数退避仍不会跨窗口升级。** `src/auth/ratelimit.ts` 仍在 `wait <= 0` 时 `state.delete(key)`；本轮未改该文件，也没有“到期后再次失败仍升级”的测试。
2. **P1 auth F2：knownProxy 下仍取 XFF 首跳。** `rateKeyFor` 仍用 `firstHop()`；round1 已指出在 relay 追加语义下首跳可由客户端伪造，限流可被分散绕过。本轮未改限流实现、示例或契约测试。
3. **P1 auth F3：refresh single-flight 仍跨 challenge/提交者共享完整 `LoginResponse`。** `flightKey` 仍为 `${deviceId}:${current.ridHex}`，没有 challenge/proof 绑定；本轮没有修复该响应混淆竞态，也未新增不同 challenge 并发判别测试。
4. **P1 client R1-2：客户端 padding 仍可能把 `'4k'/'16k'` 解析为 0。** 本轮未修改 `src/client/transport.ts`；设置配置与客户端 c2s 行为的失配仍存在。应补双向 wire 长度测试。
5. **P1 login F1：注册响应读取失败后的 s2c offset 仍未修复。** `s2cConsumedByReg` 仍只在 `readRegisterStatus()` 成功后置 true；HTTP 200 body 截断/解码失败时仍可能把服务端已消耗的 seq 1 持久化为未消耗。
6. **P1 server P1-2：rotation follower 仍可能拿不到 rot 帧。** 本轮未改 `src/session/manager.ts`；并发 carrier 在轮换窗口仍有协议可用性竞态，也没有补并发 HTTP/WS/SSE 测试。
7. **P1 server P1-3：外层 WS 预鉴权帧上限仍继承约 223 MB。** 本轮未改 `src/server/wsutil.ts`/`proxy.ts` 的 outer WS 独立上限，匿名并发连接的内存 DoS 面仍在。
8. **P2 server P2-5：RPC framed error 仍透传底层错误。** `src/server/rpc-proxy.ts:211` 仍调用 `sendFramedError(..., String(err.message))`。因此本轮只修复 plaintext proxy，crypto/RPC 数据面仍可能向已认证客户端泄露内部错误详情；若目标是统一错误卫生，该项必须继续修复并增加 RPC 断言测试。

### 已确认但本轮未处理的 P2/待裁决项

- auth F7：register-device ridProof 失败没有限流。
- auth F8 + server P2-2：verifier/config 双文件落盘不原子，自动轮换和 CLI 路径均未改。
- server P2-1：settings-api 总 catch 的 headersSent/rejection 防御未改。
- server P2-3：drainWrite close 守卫仍待验证，未改。
- server P2-6：容量满时 evictOldest 仍可能淘汰在线会话。
- client R1-3：Abort/瞬时网络失败是否保留 tab 会话，仍需产品/集成裁决。
- client R2-2：readSession strict 返回 Error sentinel 的 API 设计问题，未改。

## 越界改动检查

- 相对 HEAD 的 tracked diff 共 13 个文件，范围集中在用户指定源码/对应 tests，以及 `tests/integration/helpers.js` 为反代探针提供 fixture；未发现与本轮目标无关的业务功能改动。
- `src/auth/verifier.ts` 仅改注释，属于 round1 F5 的合理边界。
- 工作区另有未跟踪 `NUL` 以及四份 round1 报告和 `round1-review.md`。这些不是本轮源码 diff；`NUL` 应由工作区维护者确认来源后清理或加入适当忽略规则，但本次按要求未修改。
- build 生成的 `lib/` 未列入 Git 改动，符合“修改 src 后由构建生成”的约束。

## 优先级建议

### P1：必须修复后再通过

1. 修复限流到期等级保持和 knownProxy 可信 XFF 解析，并补对应判别测试。
2. 隔离 refresh flight（至少绑定规范化 challenge；同时验证 proof/nonce 绑定），补不同 challenge 并发测试。
3. 修复客户端 padding 字符串映射和登录注册响应失败时的 s2c seq 持久化。
4. 修复 rotation follower 的 rot frame 传播，补多 carrier 并发测试。
5. 为 outer WS connect/预鉴权阶段设置独立小帧上限并补碎片/声明长度 DoS 测试。

### P2：建议随后修复

1. 统一 plaintext 与 RPC framed error 的固定对外文案，底层详情只进内部日志。
2. verifier/config 原子提交与失败回滚，覆盖自动轮换和 CLI rotate。
3. register-device proof 失败限流、settings-api catch 防御、容量淘汰在线会话策略。
4. 加强明文反代“响应头后中断”测试，明确状态码与连接收敛契约。

最终判定：**需修复**。本轮局部修复质量良好且所有验证命令通过，但不能据此宣称 round1 的安全/协议高优先级问题已整体闭环。
