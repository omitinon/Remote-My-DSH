# remote-my-dsh 静态代码审查 · Round1 服务端（2026-08-22）

- 仓库：`E:\deepseekh project\project dsh1`，分支 main，HEAD `37e8003`，工作区干净。
- 范围：`src/index.ts`、`src/config.ts`、`src/server/` 全部（seam/listener/settings-api/proxy/proxy-util/rpc-proxy/ws-proxy/tls/selfsigned/allowips/loopback，另核对 wsutil.ts）、`src/session/manager.ts`；对照测试仅做行为契约核对（tests/integration/、session、config、loopback、tls、listener）。
- 方法：只读静态审查 + 对两处不确定行为用独立 Node 探针（临时目录，未触碰项目文件、未运行项目测试/构建）实证。lib/、archive/、node_modules 未审。

## 概览

整体质量较高：fail-closed 边界（seam/loopback/allowIps/crypto 门控）实现与文档一致；listener 热重载事务（candidate-first / same-port 先关后绑 + 回滚）路径经 serialize 串行化且分支完整；M1 帧头预鉴权、seq 窗口、rot 并发互斥等此前审查修复均在位；settings API 变更串行化 + 凭据文件快照回滚设计合理。本轮未发现 P0。主要问题集中在：明文反代对内层中断的悬挂（已实证）、24h 密钥轮换 rot 帧只投给一条并发流、外层 WS 预鉴权帧上限过松（继承自 POST body 的 223MB 档）。

| 级别 | 数量 | 说明 |
|---|---|---|
| P0 | 0 | 无崩溃/安全漏洞/竞态破坏状态级发现 |
| P1 | 3 | 功能缺陷 / DoS 加固面 |
| P2 | 6 | 可读性 / 低概率错误处理 / 边缘一致性 |

---

## 发现清单

### P1-1 内层响应中途断连时，外层请求永久挂起（无 error/end/abort）

- **文件:行号**：`src/server/proxy.ts:205-230`（`proxyToInner`）、`src/server/proxy.ts:265-269`（`handleInnerResponse`）
- **级别**：P1
- **描述**：`handleInnerResponse` 只做 `res.writeHead(...); innerRes.pipe(res);`，没有注册 `innerRes` 的 `'error'`/`'aborted'` 处理。Node 的 `readable.pipe(dest)` 在源流出错时只解除管道、**不会**结束目标流；而内层连接在响应中途被 reset 时，`innerRes` 会触发 `aborted`+`error(ECONNRESET)`（无人处理），外层 `res` 既不 end 也不 destroy。
- **实际影响**：**已用 Node 探针实证**（复刻生产形态：内层 server 写部分 body 后 `socket.destroy()`，网关层无任何监听器）：6 秒后外层客户端仍处于"已收到响应头、body 永不结束"的悬挂态，且进程不崩溃、无任何日志。该路径是两种 crypto 模式下所有非 `/api/rpc` 数据面（SPA 页面、静态资源、crypto:off 全部 API）的唯一通道；远程浏览器侧表现为无限转圈直到用户手动刷新。触发条件为内层 DSH 重启/异常断连恰好落在流式响应中段。
- **建议修法**：在 `handleInnerResponse` 中补 `innerRes.on('error', () => res.destroy())`（或改用 `stream.pipeline(innerRes, res, ...)`）。正常路径行为不变，仅错误路径从"永久挂起"变为"连接中断"。
- **关键判定（修复是否改变业务逻辑/对外行为）**：不会——正常代理路径零变化，只有原本就失败的场景从挂起改为快速失败。

### P1-2 24h 密钥轮换的 rot 帧只发给"首个"到达的流，其余并发流的客户端拿不到新密钥材料

- **文件:行号**：`src/session/manager.ts:368-403`（`sendFrameParts`），关联 `rotate()`（425-459）
- **级别**：P1
- **描述**：两条并发的 S2C 发送（例如同一会话同时挂着 SSE 流和另一个 `/api/rpc` 响应，或 WS 事件泵 + HTTP RPC 同时在飞）恰跨 `rotateAt` 时：首个发送者进入 rotate 分支并把 `rot` 帧（含 `serverRandom`/`newSessionId`）写进**自己那条流**；follower 走 `if (existing) await existing;` 分支后直接用新 key 编码业务帧写进**另一条流**——该流上从未出现 rot 帧。
- **实际影响**：follower 流对应的客户端没有 `serverRandom`，无法派生 Ks' ：该响应 MAC 校验失败 → 客户端按 502 处理（`src/client/fetch-wrapper.ts:216-222`）；此后服务端所有 S2C 都是新 key，该标签页所有请求持续解码失败；c2s 侧靠 `oldC2s` 5 分钟宽限勉强可解，宽限过后 c2s 也失败，最终被迫重新登录。窗口极窄（两个请求须精确跨越 24h 截止点），但长开标签页数周内可预期命中一次；属功能性缺陷而非状态破坏（服务端自身一致）。
- **建议修法**：follower 分支同样把已完成的 rotFrame 字节前置进自己的 `parts` 再发业务帧。客户端已明确容忍重复 rot（`fetch-wrapper.ts:198/283`、`ws-wrapper.ts:289` 均为读到 rot 即 skip/continue），wire 兼容。
- **关键判定**：不会改变协议语义与对外行为（多出的 rot 帧是既有客户端已处理的合法帧）；仅消除竞态。

### P1-3 外层 WS 单帧上限 ~223MB 用于匿名预鉴权阶段，内存型 DoS 加固面过大

- **文件:行号**：`src/server/wsutil.ts:29`（`MAX_WS_FRAME_BODY_BYTES = ceil(160MB*4/3)+8192`）、`wsutil.ts:214-238`（`onData` 无上限累积至声明长度）、`wsutil.ts:407-420`（127 长度档按此 cap 放行）；入口 `src/server/proxy.ts:126-191`（`proxyUpgrade`）
- **级别**：P1（安全隐患 · DoS 加固）
- **描述**：该 cap 的注释理由是"AHEAD RPC 载体的最大 wire frame"——但那是 HTTP POST `/api/rpc` 的 body 上限（且有 M1 帧头预鉴权兜底），**不是 WS**。外层 WS 在 crypto:on 下合法承载的唯一上行帧是 connect 帧（几百字节 JSON；确认后的后续上行消息一律 close(1008)，见 ws-proxy `outer.onMessage`）。当前实现对匿名升级连接放行最大 ~223MB 的单帧缓冲（`tryParseWsFrame` 返回 null 期间 `this.buffer` 持续累积全部已到字节，另有 `Buffer.from` 拷贝翻倍），仅受 10s `PENDING_UPGRADE_TIMEOUT_MS` 时间窗约束，无跨连接总量约束。
- **实际影响**：端口暴露（本项目默认场景即公网映射）+ `allowIps` 为空时，攻击者并发 N 条 upgrade 连接、各在 10s 内灌入 ≤223MB，即可造成数百 MB×2 的外部内存峰值/OOM。LAN 场景同理更易达成。
- **建议修法**：为网关侧 `WsEndpoint` 设独立的紧凑上限（connect 帧语义下 64KB–1MB 足够），内层（loopback 可信端）保留大上限；超出即 1009 关闭。合法客户端零感知。
- **关键判定**：不会——没有任何真实客户端在外层 WS 发送大帧；纯收紧攻击面。

### P2-1 settings-api 总 catch 里二次故障会变成 unhandled rejection（进程退出风险）

- **文件:行号**：`src/server/settings-api.ts:297-361`（`handleApi`，catch 位于 357-360）
- **级别**：P2
- **描述**：`handleApi` 用 `void (async () => {...})()` 承载；若进入 catch 时 `res.headersSent` 已为真，catch 内 `writeJson` 的 `writeHead` 同步抛 `ERR_HTTP_HEADERS_SENT`，该 async IIFE 以无 handler 的 rejection 结束——Node ≥15 默认直接 crash 进程。当前各 handler 都是"先 await 后写响应"，触发需要罕见的双重故障时序，故列 P2。
- **实际影响**：低概率的整进程崩溃面（其余所有 502/403/429 路径都有 headersSent 守卫，唯独总 catch 没有）。
- **建议修法**：catch 内比照 `rpc-proxy.rejectRpc` 加 `res.headersSent || res.destroyed ? res.destroy() : writeJson(...)`。
- **关键判定**：不会。

### P2-2 token 轮换的两步落盘非原子：verifier 已写、gateway.yml 写失败 → 新旧令牌永久错位

- **文件:行号**：`src/index.ts:237-249`（`rotateTokenInternal`）、`266-274`（定时器 catch 仅 warn）
- **级别**：P2
- **描述**：顺序为 `writeVerifier`（成功落盘新 token 的 V）→ `saveGatewayConfigFile(next)`。第二步因磁盘故障/权限抛错时，运行时 state 不变（旧 token 仍在用、当次 rotation 失败被捕获），但盘上 verifier 已经对应新 token。此后每次重启都走 `verifier.load()` 成功分支，不会触发 missing-regen；旧 token 登录全量失配。
- **实际影响**：边缘场景（写 yml 恰好失败）下，重启后所有登录失效，远程-only 用户被锁死直到本机执行一次 rotate/disable 自愈。自动轮换定时器下一周期重试可自愈（前提是磁盘恢复且进程未重启），窗口取决于重启时机。
- **建议修法**：`writeVerifier` 前快照 verifier/pepper 文件字节（`SettingsApi.snapshotCredentialFiles` 已有同款机制），`saveGatewayConfigFile` 抛错时回写快照，让失败保持"完全未发生"语义。
- **关键判定**：不会。

### P2-3 drainWrite 缺少 'close' 守卫，与 waitForSocketDrain 不对称（待验证）

- **文件:行号**：`src/server/proxy-util.ts:202-230`（`drainWrite`），对照 `src/server/wsutil.ts:306-329`
- **级别**：P2（待验证）
- **描述**：`drainWrite` 在 `write()==false` 后只等 `'drain'|'error'`；而同仓 `waitForSocketDrain` 明确还监听 `'close'`（说明作者认可"drain 等待中连接关闭"是真实形态）。若存在 res 被销毁但不触发 error/drain 的路径，`FrameWriter.writeFrame` promise 永久 pending → `pipeFrames` 挂起并连带滞留 innerRes/buffer（缓慢资源泄漏）。
- **验证方法与结果**：已在 Node v24 用三种探针实测客户端 abort / 服务端 socket.destroy / 不读窗口饱和等形态——均观察到 destroy 前 `'drain'` 或 `'error'` 先行触发，**未能复现悬挂**；故降为 P2 待验证。剩余可疑触发点是错误路径里对 `res.destroy()` 的直接调用与 pending write 的交叠。
- **建议修法**：与 `waitForSocketDrain` 对齐，补 `once('close', reject)`。
- **关键判定**：不会。

### P2-4 `/remote/login-params` 未限定 GET，任意方法同权重消耗配额并铸造一次性挑战

- **文件:行号**：`src/index.ts:423-446`
- **级别**：P2
- **描述**：该分支只匹配 pathname 不匹配 method；POST/PUT 到达同样执行 `handleLoginParams()`（一次性 ECDH keygen + challenge 表占用）并计入每 IP 配额。安全性无差别（配额照常生效），但与同函数内 `/login` 的 405 处理不一致。
- **实际影响**：仅规范性与日志/审计口径噪声。
- **建议修法**：非 GET 回 405。
- **关键判定**：不会（无客户端以非 GET 使用该端点）。

### P2-5 反代 502 / framed error 直接透传底层 err.message 给远端

- **文件:行号**：`src/server/proxy.ts:213-218`（`res.end(String(err.message))`）、`src/server/rpc-proxy.ts:210-212` 与 `sendFramedError`（352-393）
- **级别**：P2
- **描述**：内层连接失败的原始 message（如 `connect ECONNREFUSED 127.0.0.1:3080`）原样返回客户端。可见者均为已通过 cookie/AEAD 鉴权的会话持有者，泄露量小（回环拓扑本就是公开设计），故仅 P2 信息卫生。
- **建议修法**：对外固定文案（如 "inner server unreachable"），细节留 logger。
- **关键判定**：会——错误响应可见文案变化（仅错误路径；不影响任何业务逻辑）。

### P2-6 evictOldest 按 createdAt 盲选，容量满时可先杀活着的最长会话

- **文件:行号**：`src/session/manager.ts:137`、`143-159`
- **级别**：P2
- **描述**：达到 MAX_SESSIONS=1024 时逐出最早创建的会话，不排除 `connectionCount>0` 的在线会话；一个长期在线的主会话（createdAt 最老）会在洪泛中最先被 kill 级联。
- **实际影响**：需持有效凭据制造洪泛才有意义（匿名不可达），属可用性小疵；注释自称"无 operator-visible failure mode"，此处与之略有出入。
- **建议修法**：优先在 `connectionCount===0` 的会话里选最老，全部在线时再退化为现有行为。
- **关键判定**：会（仅容量打满这一非默认场景下的逐出选择不同；常规规模无影响）。

---

## 已排查、确认无问题的重点面（简录）

- **listener.ts 热重载事务**：same-port 先关后绑 + 三层回滚、different-port candidate-first + onSwap 失败指针还原、serialize 队列防并发重入，分支闭合；`closeServer` resolve-only 无拒绝路径。与 tests/listener.test.js、integration/hot-reload.test.js 契约一致。
- **index.ts applyConfig/refreshControl 回滚链**：持久化置于可逆变更之后、session 失效置末、control 端口同/异port 两分支的错误还原对称；insecure-remote 门控（actual bound 地址判定）有集成测试覆盖。
- **rpc-proxy M1 预鉴权 / seq 窗口 / control-path 拦截**：未知 session 401 不缓冲 body、MAC 失败不掉 session、F2 移除后的 404 兜底、`sendFramedError` 的 headersSent 双守卫，均正确。
- **allowips/loopback/seam**：纯函数 fail-loud、IPv4-mapped 归一、`::/0.0.0.0` 判非 loopback，均有单测锚定；cache 按数组引用键控与 config 替换式更新兼容。
- **config.ts**：random-token 形状识别、iterations 分层、session 策略归一（fixed→browser）、gateway.yml 0600+temp/rename 原子写，与 config.test.js 全量契约吻合。
- **tls.ts validateTlsImport 链排序**：初看疑似 `cert.verify(child)` 方向反了，经 forge 1.x 语义（`this` 为签发方）与 tests/tls.test.js:97-98 对照确认方向正确，撤销该疑点。
- **ws-proxy 事件泵背压**：128 帧/8MB 队列上限 + pause/resume + backpressure 即 1013 断开，downlink-only 上行守卫齐全；connection attach/detach 各终态收敛于 releaseConnection 且幂等。

## 附：实证探针记录（Node v24.19.0，临时目录）

1. probeB/probeC（复刻 `proxyToInner` 生产形态）：内层 mid-body `socket.destroy()` → `innerRes` 触发 aborted/ECONNRESET/close(complete=false)，外层客户端 6s 后仍悬挂（exit code 3）；生产形态（无监听器）不崩溃 → 支撑 P1-1。
2. probeA 系列（复刻 `drainWrite`）：abort/destroy/不读饱和三形态均先收到 drain/error → 未能复现 P2-3 悬挂，维持待验证定级。
