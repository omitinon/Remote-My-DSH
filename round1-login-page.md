# remote-my-dsh 静态代码审查 · Round1 · 登录页部分

- 日期：2026-08-22
- 基线：main @ 37e8003，工作区干净
- 审查对象：`src/web/login.html`、`src/web/login.js`、`src/web/style.css`
- 对照契约：`tests/login-page.test.js`、`tests/integration/login-register-seq.test.js`、`src/auth/login.ts`、`src/server/rpc-proxy.ts`、`src/server/proxy-util.ts`（prefixLen）、`src/session/manager.ts`（sendFrameParts）、`src/client/session-state.ts` / `src/client/idb.ts`（记录字段对齐）、`src/web/login-worker.js`（消息协议）
- 只读审查：未修改、创建、删除任何项目文件；未运行测试或构建。

## 统计

| 级别 | 数量 | 说明 |
|---|---|---|
| P0 | 0 | 无崩溃/安全漏洞/破坏性竞态 |
| P1 | 1 | 错误处理缺失 → 低概率持久化 seq 状态失真 |
| P2 | 2 | 硬编码中文文案 + kind 注释漂移；死导入 |

## 逐条发现

### F1 · P1 · 注册响应读取失败后 `s2cConsumedByReg` 判定失真，持久化 `seqS2cNext` 与服务端错位

- 位置：`src/web/login.js:534`（声明）、`584–601`（判定）、`619` 与 `640`（持久化）；对照 `src/server/rpc-proxy.ts:161–199, 352–393`、`src/session/manager.ts:368–403`
- 问题：注册控制帧通过网关帧门后，rpc-proxy 对 control path 的**所有**出口都是外层 HTTP 200 + FrameWriter 帧化响应；`FrameWriter.writeFrame → sendFrameParts` 在编码时即 `seqState.take()` 消耗 s2c seq 1。客户端侧只有当 `regRes.ok === true` **且** `readRegisterStatus` 未抛错时才置 `s2cConsumedByReg = true`；若 HTTP 200 的响应体在传输中被截断/中断（`res.arrayBuffer()` reject）或帧校验失败（长度不符/MAC/seq≠1），异常落入外层 catch，`s2cConsumedByReg` 保持 false。
- 实际影响：服务端已消耗 s2c seq 1（next=2），而 sessionStorage/IndexedDB 记录持久化 `seqS2cNext=1`。恢复链按 next=1 初始化接收窗口：业务帧从 seq 2 到达时被当作 out-of-order 接受但不推进 `next`，累计 128 帧（`SEQ_WINDOW_DEFAULT=128`）后全部判 'ahead' 拒收，数据面断链需重新登录。同一 catch 还把 `deviceRegistered` 保持 false，v3 绑定字段不落盘（该场景下 devicePriv 本就不可用，无额外损失）。触发条件苛刻（已认证+MAC 保护的 200 响应体损坏），概率低但属真实状态失真路径。
- 建议修法：catch 分支内区分信号——`regRes.ok === true` 即置 `s2cConsumedByReg = true`（HTTP 200 强蕴含拦截器走了 FrameWriter 路径并消耗了 s2c seq 1；非 200 仅存在于帧门之前的 400/401/409/413 reject，那些路径确实无 s2c 帧）。即把「读不到响应体」归入「已消耗」而非「未消耗」。
- 关键判定：**不会**改变业务逻辑或对外行为。正常路径判定结果不变；仅修正错误路径下持久化的 seq 恢复值，协议字节与交互序列均不变。
- 验证方法：在 `handleRpcFrame` control 分支的 `writeFrame` 后人为截断响应体（或在客户端 mock `readRegisterStatus` 抛错），对比持久化记录 `seqS2cNext` 与服务端 `session.s2cSeq.next`。

### F2 · P2 · IndexedDB 写失败文案硬编码中文，且 `kind` 注释清单漂移

- 位置：`src/web/login.js:653`（`throw new LoginError('记住此设备保存失败，请重试', 'storage')`）、`:251`（注释 `// 'bad-token' | 'ratelimited' | 'conf' | 'http' | 'network'`）
- 问题：全页错误文案均经 `I18N[locale]` 双语字典下发，唯独这一处硬编码中文，en 环境用户会看到 zh 文案；同时 `'storage'` 这个实际会抛出的 kind 未列入第 251 行的 kind 枚举注释。
- 实际影响：纯文案/i18n 一致性问题；行为本身 fail-closed 正确（IndexedDB 写失败不再伪装成功，与 AGENTS.md 记录一致）。
- 建议修法：在 I18N zh/en 各加一条（如 `errStorageSave`），改为 `new LoginError(t.errStorageSave, 'storage')`，并在 kind 注释补 `'storage'`。
- 关键判定：**不会**。仅文案来源与注释修正。

### F3 · P2 · `SeqState` 导入未使用

- 位置：`src/web/login.js:51`
- 问题：`SeqState` 出现在 `../protocol/core.js` 的导入列表中，全文无任何使用点（grep 确认仅此一处）。
- 实际影响：无运行时影响（esbuild 会摇树消除）；属源码噪音，易误导读者以为登录页直接操作 seq 窗口。
- 建议修法：删除该导入项。
- 关键判定：**不会**。bundle 输出本就不含它。

## 已核对无问题的要点（不计发现）

- **XSS/DOM 注入面**：`src/web/` 全目录无 `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`；i18n 替换与错误展示全部走 `textContent`。CSP（login.html:21-22）`script-src 'self'` + `worker-src 'self'` 与 `new Worker('/remote/login-worker.js', { type: 'module' })` 匹配，无内联脚本/样式。
- **worker 生命周期**：每次调用新建一次性 worker；`settled` 门保证超时回退/正常回包/错误回退三路只结算一次并 terminate；消息契约 `{id, ok, out}` 与 `login-worker.js` 一致；`msg.id !== id` 陈旧消息判断冗余但无害。
- **参数重拉竞态**：`loadParamsInFlight` 去重 + `finally` 清理，与 tests/login-page.test.js 第三条断言一致；submit 处理器中 `!params/loadFailed` 分支先于 disabled 检查，双击/连点由单线程事件循环 + 按钮 disabled + 去重共同覆盖，未发现重入窗口。失败后先 `await loadParams()` 再 `showError` 的顺序正确。
- **令牌兼容与二维码清理**：`tokenInput.value` 不 trim、无 URLSearchParams；`getUserMedia`/`BarcodeDetector`/`jsQR`/扫码 DOM 均无残留，与 tests/login-page.test.js 第 1、2 条吻合。
- **注册控制帧协议对齐**：`readRegisterStatus` 的 `u32 BE len ‖ AEAD frame` 解析与 `proxy-util.prefixLen` 逐字节一致；conf s2c0 → 注册响应 s2c1 → 业务 c2s1 契约被 `tests/integration/login-register-seq.test.js:51–86` 锁定；「非 200 时无 s2c 帧」的注释（login.js:529-534）与 rpc-proxy 实现相符——非 200 只出现在帧门之前。
- **fail-closed 语义**：cryptoOff+remember 服务端 400 先于建会话/R/pending slot（login.ts:212-215），客户端 login.js:428-431 再兜底；envelope 七字段校验齐全；ridHex 有 `/^[0-9a-f]{64}$/` 白名单且从不进请求体；sessionStorage 写失败降级继续（可用性优先）与 IndexedDB 写失败 throw（remember 不伪装成功）的取舍符合既定设计。
- **记录形状对齐**：v2/v3 记录字段（sessionId/ks/seqC2s/seqS2cNext/remember/ridHex/deviceId/devicePriv/devicePub）与 `session-state.ts restoreFromRecord`、`idb.ts` v3 语义一致；v3 绑定字段仅在 `deviceRegistered` 时写入，符合 AGENTS.md 记录。
- **style.css**：纯样式，全部走 DSH tokens，无硬编码色值；按要求不做吹毛求疵。

## 待验证项

无。两条 P2 为静态可确认事实；P1 的机制链已对照 rpc-proxy/session-manager 源码逐环确认，仅触发概率依赖网络层异常，复现方法见 F1「验证方法」。
