# 最终全量总审查报告

- 审查日期：2026-08-22
- 审查范围：当前工作区相对 `HEAD` 的全部 tracked diff（源码与测试）、未跟踪的 `round1/round2/round3` 审查报告；只读审查，未修改源码、测试、CHANGELOG 或既有审查报告，未提交 Git。
- 工作区：`E:\deepseekh project\project dsh1`

## 结论

**通过**

当前批次的实现与回归测试已闭环本轮要求核验的 refresh single-flight challenge 隔离、WS early head 入口 cap，以及此前审查指出的 audit/mobile/padding/login seq/rotation/outer WS/RPC/plaintext proxy/login-params 修复。未发现由当前 diff 引入、或阻塞发布的业务、认证、安全、协议序号、资源上限或兼容性回归。

## 验证命令

| 命令 | 结果 |
|---|---|
| `npm test -- --test-concurrency=1` | 通过：317 tests，316 pass，0 fail，1 skipped；19 suites。该命令包含 pretest build。串行运行用于避免本机并发测试夹具的时序干扰。 |
| `npm run test:protocol` | 通过：41 pass，0 fail。 |
| `npm run build` | 通过：TypeScript、web 资源复制、client/login/worker bundle 均完成。 |
| `npm run pack:smoke` | 通过：build + `npm pack --dry-run`，96 files。 |
| `git diff --check` | 通过：无 whitespace error；仅有现有文件 LF/CRLF 转换 warning。 |

直接运行 `npm test` 时，本机并发执行暴露了已有测试夹具/端口时序干扰（出现若干与当前批次无关的集成测试失败并持续等待）；随后按同一测试入口串行重跑完整 `tests/`，结果为上述 316/316 有效用例通过。该现象未在串行全量验证中复现，也未形成源码失败证据。

## 重点核验

### 1. Refresh single-flight challenge 隔离

`src/auth/login.ts` 不再以 `deviceId:rid` 跨请求共享完整 `LoginResponse`。flight key 现在包含 device、当前 rid 以及规范化后的 challenge、nonce、proof；等价 Base64 表示可幂等共享，不同一次性 challenge 或不同 proof 提交不会共享 session、cookie 或 envelope。`tests/device-binding.test.js` 的不同 challenge 并发回归通过；现有相同提交幂等契约也通过。

同时复核了 challenge 一次性消费、rid CAS/轮换、设备公钥绑定和 crypto fail-closed 路径，未发现认证升级、裸 R 恢复或跨设备响应混淆回归。

### 2. WS early head 入口 cap

`src/server/proxy.ts` 在构造 `WsEndpoint` 前检查 upgrade `head`，超过 `MAX_WS_CONNECT_BODY_BYTES`（64 KiB）即走 WS 1009 关闭路径，不再把超大 early head 交给 endpoint 构造器复制。`src/server/wsutil.ts` 同时对未认证 connect 阶段设置独立 64 KiB cap，并在解析声明长度、单帧累计和 fragmented message 累计时拒绝超限；认证后才切换到既有可信大帧 cap。

`tests/wsutil.test.js` 覆盖了入口 oversized head、超大声明长度和碎片累计超限，均通过。此前 round3 提出的“构造前未限制 head”疑点已由本轮入口检查闭环；Node 在调用 upgrade handler 前可能已经持有的 parser-owned `head` 不属于 endpoint 的二次复制路径，未发现当前代码可控的额外缓冲回归。

### 3. 此前修复逐项核对

- **audit**：`ridHex` 不再写入 JSONL，改为短 SHA-256 指纹；无完整 R 泄露。
- **mobile**：stats/clock/tooltip/restore 写入均做值比较，避免 MutationObserver 自激；settings label 随语言变化；已有压缩、restore、root 重绑定行为保持。
- **padding**：客户端接受 `off`、`4k`、`16k` 与数字形式，c2s wire 对齐回归通过。
- **login seq**：注册 HTTP 200 carrier 在读取/解码 body 前先记账 s2c seq 1；截断或解码失败不会造成后续序号错位。
- **rotation**：rotation mutex 以稳定 Session 对象为键；同一 rotation flight 的每个 carrier 都收到同一 rot frame，rot seq 只消费一次，后续业务帧使用新 key 连续编号。
- **outer WS**：未认证 WS 使用独立 64 KiB cap，认证后切换可信 cap；无大帧能力被错误施加到合法数据面。
- **RPC/plaintext proxy**：内层 transport error 对外均固定为 `bad gateway`，详情只进入服务端诊断；明文内层 response error/aborted/close 会收敛，不再永久挂起；正常结构化业务错误保持不变。
- **login-params**：非 GET 立即 405 + `Allow: GET`，不消耗 quota 或 challenge。
- **verifier compatibility**：`verifyRefresh` 保留并标明 CLIENT-COMPAT，未破坏既有导出/测试契约；生产 refresh 仍为设备 proof 路径。

### 4. 业务、认证、协议序号、资源和兼容性

- 未发现新建会话绕过设备绑定、challenge、Ks 或 cookie/session 绑定校验的路径。
- 未发现 seq 重复消费、rot 重复消费、注册 carrier offset 错位或旧/新 key 混用回归。
- HTTP/RPC 既有 body cap、WS 认证后 frame cap、背压与连接释放路径保持；outer WS 匿名阶段 cap 收紧而非放宽。
- schema label 与数字 padding 兼容；verifyRefresh 导出保留；构建、bundle、package exports 与 pack smoke 正常。

## 明确区分的未处理项

以下是此前报告已确认、但不属于本轮新增缺陷，也不据此否定本轮结论的策略/owner 裁决或专项后续项：

- 限流到期后的指数退避保留策略；
- `knownProxy` 场景的可信 XFF 链解析语义；
- verifier 与 gateway.yml 的原子落盘/回滚事务；
- session 满容量时在线会话淘汰策略；
- register-device proof 失败的限流键设计；
- settings-api catch 防御、`drainWrite` close 守卫的专项验证；
- fetch Abort/瞬时网络错误是否保留会话，以及 `readSession` strict sentinel API 设计。

这些项目在本轮 diff 中没有被误改为其他语义，也没有观察到由本轮修复引起的回归；应按各自 owner/策略决定单独立项。

## 工作区备注

工作区另有未跟踪的 `NUL` 和 round1/round2/round3 报告文件。本报告已按用户要求新增；未跟踪 `NUL` 未触碰，且不计入 tracked diff 的发布审查结论。
