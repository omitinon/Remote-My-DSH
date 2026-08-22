# Agent 项目索引

## 项目定位

`remote-my-dsh` 是 DSH Web UI 的 Node.js/Cordis 远程访问网关插件。核心链路是：DSH `webServer` 接缝 → 网关监听器 → challenge-response 登录 → 会话密钥 → `/api/rpc` AEAD HTTP/WS 反代 → DSH 内层 Web UI。当前对接基线为 DSH `0.1.0-rc.6`，运行时要求 Node.js `>=20`。

## 快速结构

```text
src/index.ts                 插件入口、控制面路由、热重载（listener/settings-api 已拆出）
src/config.ts                gateway.yml schema、默认值、路径、校验
src/protocol/                协议常量、KDF、ECDH、AEAD、帧、序号窗口
src/auth/                    challenge、登录、验证器、限流、审计
src/auth/device-registry.ts  设备 + R 绑定注册表（持久化 <profile>/remote-refresh-registry.json）
src/auth/device-challenge.ts 一次性 device/refresh challenge（一次性服务器临时 ECDH 密钥对）
src/auth/resume-challenge.ts 一次性 resume challenge（ResumeChallengeTable）
src/session/manager.ts       会话密钥、序号、轮换、容量和失效
src/server/                  seam probe、HTTP/WS 反代、TLS、自签证书、allowIps、监听器、设置 API
src/server/loopback.ts       isLoopbackHost 纯函数（非 loopback + crypto:off 运行时拒绝）
src/server/proxy.ts          反代薄壳（认证决策、明文反代、WS 升级）
src/server/rpc-proxy.ts      AEAD RPC 帧代理（M1 帧头预鉴权）
src/server/ws-proxy.ts       WS 事件泵与升级拦截（背压）
src/server/proxy-util.ts     反代共享常量/类型/工具
src/server/listener.ts       网关监听器（热重载先关后绑 + 回滚）
src/server/settings-api.ts   设置 API（6 端点）
src/server/allowips.ts       allowIps 匹配纯函数（fail-loud）
src/client/                  DSH client module、fetch/WS 包装、设置面板
src/client/transport.ts      transport 薄壳（安装/引导、bfcache 守卫）
src/client/fetch-wrapper.ts  fetch 包装与响应重建
src/client/ws-wrapper.ts     WebSocket 包装与死连接守卫
src/client/session-state.ts  会话状态与三层恢复链
src/client/idb.ts            IndexedDB 层
src/client/frame-io.ts       帧读取器
src/client/i18n.ts           双语词典
src/client/panel.ts          设置面板组件
src/web/                     登录页、worker、样式和 DSH 设计令牌
src/cli/                     remote-my-dsh 命令、配置、二维码和 token 操作
tests/                       单元、协议、TLS、安全、集成（tests/integration/）和包元数据测试
scripts/                     构建、清理、资源复制和性能基准
examples/                    LAN、IPv6、自签 TLS、relay 配置模板、browse picker overlay
PROJECT.md                   完整项目说明
README.md                    用户使用说明
PLAN.md                      设计决策、协议规格和规划记录（章节编号为代码引用锚点）
REMOTE_PARAMS_INTEGRITY_PLAN.md  登录参数 Ed25519 签名 + TLS 叶证书指纹核对契约（已实施）
CHANGELOG.md                 统一变更记录入口（批次分节、已同步/未同步标记）
archive/                     已实施的一次性方案、验收记录、历史诊断报告、一次性审查记录与已执行完毕的方案（归档冻结，不索引）
```

## 文件定位

| 任务 | 首先阅读 | 关联文件 |
|---|---|---|
| 插件启动、路由、热重载 | `src/index.ts` | `src/config.ts`, `src/server/seam.ts`, `src/server/listener.ts`, `src/server/settings-api.ts`, `src/server/loopback.ts` |
| 协议或密码学 | `src/protocol/core.js` | `src/protocol/core.d.ts`, `src/protocol/engines/*`, `tests/protocol.test.js`, `tests/engine.test.js` |
| 登录、token、challenge | `src/auth/login.ts` | `src/auth/challenge.ts`, `src/auth/verifier.ts`, `src/auth/resume-challenge.ts`, `src/auth/device-registry.ts`, `src/auth/device-challenge.ts`, `tests/challenge.test.js`, `tests/verifier.test.js`, `tests/device-binding.test.js` |
| 限流与来源识别 | `src/auth/ratelimit.ts` | `src/server/allowips.ts`, `src/index.ts`, `tests/ratelimit.test.js` |
| 会话与密钥轮换 | `src/session/manager.ts` | `src/auth/login.ts`, `src/client/transport.ts` |
| HTTP/WS/SSE 反代 | `src/server/proxy.ts` | `src/server/proxy-util.ts`, `src/server/rpc-proxy.ts`, `src/server/ws-proxy.ts`, `tests/integration/` |
| TLS/自签证书 | `src/server/tls.ts` | `src/server/selfsigned.ts`, `tests/tls.test.js` |
| 浏览器数据面 | `src/client/transport.ts` | `src/client/fetch-wrapper.ts`, `src/client/ws-wrapper.ts`, `src/client/session-state.ts`, `src/web/login.js`, `src/protocol/*` |
| DSH 设置入口 | `src/client/index.ts` | `src/client/panel.ts`, `src/client/i18n.ts`, `src/server/settings-api.ts` |
| CLI | `src/cli/commands.ts` | `src/cli/config-file.ts`, `src/cli/verifier-ops.ts`, `src/cli/qrcode.ts` |
| 构建和打包 | `package.json` | `scripts/clean.mjs`, `scripts/build-*.mjs`, `scripts/copy-web.mjs` |
| 包元数据契约 | `package.json` | `tests/package.test.js` |

## 关键约束

- 内层 DSH `webServer` 必须绑定 `127.0.0.1`；`src/server/seam.ts` 会 fail-loud 拒绝不满足条件的宿主。
- `crypto:on` 的启动、恢复和客户端包装失败必须 fail-closed，不能静默恢复 native fetch/WebSocket 明文通道。
- `/api/rpc` 是当前唯一数据面载体；不要重新引入未加密的旧 WS 载体或扩大 RPC 路径匹配范围。
- `remote_my_dsh_session` cookie 不能单独替代加密模式下的 `Ks`；注销必须验证当前 cookie 与 session 的绑定。
- relay 场景只有配置了 `knownProxy` 才能信任 `X-Forwarded-For`；不要把任意 XFF 当作真实来源。
- 远程与本地共享同一个 DSH 进程/`DSH_HOME`/启动工作目录；不新增任意路径 readFile/readdir/静态文件下载接口，远程目录选择只能通过 profile overlay 换成 browse 包（`examples/remote-browse-picker.patch.yml`），详见 `archive/REMOTE_PARITY_PLAN.md`。
- `lib/` 是生成目录，修改 `src/` 后用构建脚本生成，不直接编辑或提交。
- 包发布依赖 `exports["./package.json"]`、`exports["./client"]` 和 `dsh.client.inject`；改动 package metadata 要运行包元数据测试。
- token、proof、私钥、测试凭据不得写入源码、文档、日志样例或 Git。

## 任务编排与文档流程

### 任务派发
- 简短任务主 Agent 直接执行，不派发；长/大任务拆散为可独立交付的子任务派 Sub Agent。
- 并发 1~5 个，推荐 1~3 个；小而相关的任务串行或合并进同一 Sub Agent；多角度研究/改码同理合并，不按角度铺开。
- 类型用 general-purpose / Explore / CodingAgent1（CodingAgent1 用中文派发）；不用 general-purpose-pro。
- 后台派发（`run_in_background: true`），派发后不阻塞等待（不用 TaskOutput），等完成通知。

### 派发契约
- 契约精炼而详细：写明改动文件清单与禁止修改清单、接口签名/存储格式等接合约定、被否决的方案。
- 并行 Sub Agent 靠固定契约对齐，接口接合点写进双方契约、完成后核对。
- 主 Agent 预置公共资产（下载参考包、拼样式等非业务操作）消除并行依赖。

### 代码审查
- 初级审查并入编码 Sub Agent：写完代码后自审全量改动，自己范围内的问题在自己内部修复；超出自己范围的问题回报主 Agent。
- 任务收尾时主 Agent 按下方「任务收尾」规则询问用户是否总审查。

### 异常处理与任务收尾
- Sub Agent 崩溃：先查残留（文件清单 + grep）确认已完成部分质量，再派续作 Agent 只补缺口，不重做。
- **任务收尾**（统一询问制，用户同意才执行，不自动提交）：
  1. 任务结束后主 Agent 询问用户是否**整理文档并提交 Git**——合并操作：整理 Agent 读 CHANGELOG 未同步区块 → 统一同步到各文档 → 标记「已同步」→ git 提交（描述性提交信息）。
  2. 同时询问用户是否需要**总审查**——高级审查，由用户指定多角度 Agent 或单 Agent 总体审查。

### 协作中断
- 收到「暂停/等待/压缩」指令：立即停止派发并结束回合；压缩时总结运行中 Sub Agent 状态、剩余波次与续接点供恢复。
- 后台 Sub Agent 完成自动唤起时，若用户处于暂停状态，只做状态确认不推进新工作，直到用户恢复。

### 自主度与边界
- 拿到明确 PLAN 后自主跑完整项目（含测试），不逐步敲细节；git 提交、审查、方向/质量节点仍交用户裁决。
- live 实测留用户，Agent 只做无副作用探活并留操作清单。
- 架构决策先通俗讲解再提问确认；纯技术修复直接做。

### CHANGELOG 文档流程
- 主/Sub Agent 每次改完一批文件，只追加一条 CHANGELOG.md 记录（文件路径 + 详细改动 + 来源），不直接改其他文档。
- CHANGELOG.md 按批次分节，同步后内容保留，兼作完整变更史；同步目标含 README.md / PROJECT.md / archive/ACCEPTANCE_STATUS.md / archive/REMOTE_PARITY_PLAN.md / AGENTS.md 批次索引，不含 archive/ 下的诊断报告与一次性方案。
- 整理 + 提交在任务收尾询问中合并执行（见上节）；本小节为用户偏好约定，用户可随时解除。

## 验证入口

```bash
npm test
npm run test:protocol
npm run pack:smoke
```

修改认证、协议、反代、客户端 transport 或构建元数据时优先执行完整 `npm test`（当前全量 **316/317**，19 套件，1 skipped；`npm run test:protocol` 41/41）。修改 DSH 接缝或 client module 时，额外查看 `tests/integration/`、`tests/package.test.js` 和 `archive/ACCEPTANCE_STATUS.md`。性能基准由 `node scripts/bench.mjs` 生成，结果只用于观察，不是硬门槛。

## 当前工作区批次索引

> 本批次文档整理已同步：登录参数 Ed25519 签名、TLS 叶证书指纹端点与兼容策略、密钥持久化和审查修复，以及源码改动、设置面板新增 Token 轮换周期、手机消息底部统计行压缩、恢复链行为、手机布局启动时序、profile 强制重部署和启动回归均以 `CHANGELOG.md` 当前批次为准。

当前索引覆盖本次收尾批次——**登录参数完整性与 TLS 叶证书指纹（2026-08-22，本次）**：`/remote/login-params` 使用 profile 持久化 Ed25519 身份签名，登录页验签并兼容旧网关；新增签名公钥与 TLS 叶证书 SHA-256/SAN 核对端点，非 leaf-first 链按私钥匹配识别叶证书，指纹异常 503；收紧签名密钥权限并保留跨重启身份，相关回归与全量 `npm test` **316/317**（19 套件，1 skipped）、protocol 41/41、build、pack:smoke 通过。上一批为**设置面板新增「Token 轮换周期」设置项（2026-08-22）**：「记住此设备」有效期下方新增「“访问令牌”轮换周期」下拉（`tokenLifetime`，可选项与 `refresh` 完全一致 9 档、默认保持 `permanent`）；后端 schema/校验/自动轮换定时器早已实现，本轮仅前端暴露——`panel.ts` 新增 `TOKEN_LIFETIME_OPTIONS` 常量 + form 透传/校验/UI 行、`i18n.ts` 中英文案；全量 `npm test` **316/317**（19 套件，1 skipped）+ build + pack:smoke 95 文件通过。上一批为**手机消息底部统计行压缩（2026-08-22）**：DSH 每条消息底部操作栏的时钟/统计行在手机竖屏下溢出/折行，新增 `compactMessageClock()`/`renderClockLines()`/`restoreClockLines()` 逐消息压缩（`02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s` → `02:25 · 11s · TTFT2.3s · 34t/s`，保留 ` · ` 分隔符），cache-and-restore 跟随逻辑与底部统计栏一致，no-op 压缩清除缓存、未触碰行不带 bookkeeping；`tests/mobile-adapt.test.js` 新增 4 测试。全量 `npm test` **303/304**（19 套件，1 skipped）通过。上一批为**记住此设备恢复链与手机布局修复（2026-08-21）**：数据面失效只丢 tab 会话并保留 IndexedDB 设备材料；401/409 记住设备重新启动恢复链；`mobileAdapt:auto` 等待 transport boot 后按实际恢复状态判定；登录页仅在设备注册成功时写入 v3 绑定字段，IndexedDB 写失败不再伪装成功；修复 client module `hasGatewaySession` import 回归；强制移除旧 profile 依赖后重新部署；294/295。更早为**总审查与修复（2026-08-21）**：并发安全/条件终止（P0×2）、算法效率（P1×3）、可读性（P1×3）三路 SubAgent 并行审查修复，业务/权限维度抽查无 P0；285/285、protocol 40/40、build + pack smoke 通过。更早为**HTTP 被动中间人加固（REMOTE_PASSIVE_MITM_PLAN，2026-08-20）**：按计划四批内容实施加总审查后两轮修复（服务端 F1–F5、客户端 P1–P4）。

- **全仓改名 remote-my-dsh（2026-08-21）**：包名/插件名 `@dsh1/dsh-remote-gateway` → `remote-my-dsh`；CLI `dsh-remote` → `remote-my-dsh`；cookie `dsh_remote_session` → `remote_my_dsh_session`；sessionStorage 键 `dsh_remote_ks` → `remote_my_dsh_ks`；IndexedDB 库 `dsh-remote` → `remote-my-dsh`；设置 API `/api/remote-gateway/*` → `/api/remote-my-dsh/*`；协议 info 域分离串 `dsh-remote-*` → `remote-my-dsh-*`；logger 名 `remote-gateway` → `remote-my-dsh`；CSS 类 `dsh-remote-*` → `remote-my-dsh-*`；死代码兼容位 `__DSH_REMOTE__` → `__REMOTE_MY_DSH__`；展示名 `DSH Remote Gateway` → `Remote My DSH`。影响：旧会话与「记住此设备」IndexedDB 材料失效一次，DSH 部署需 `dsh plugin --profile web remove remote-my-dsh` 后 add 新包并重启；已实测部署到本机 DSH web profile（重启 PID 39848、网关 3443 与内层 3080 正常、client bundle 新名 100 处旧名 0 残留）；npm test 294/295、protocol 41/41、pack:smoke 94 文件。
- **开源准备（2026-08-21）**：新增 `LICENSE`（MIT © 2026 OneCat2015）、`SECURITY.md`（GitHub Security Advisory 渠道 + 安全模型摘要）、`.github/workflows/ci.yml`（Node 20/22 矩阵跑 test + protocol + pack:smoke）与 `release.yml`（push `v*` tag 自动 `npm publish`，需 `secrets.NPM_TOKEN`）；package.json 补 `license: MIT` + `repository`（github.com/OneCat2015/remote-my-dsh.git）；卫生核查无凭证/token/日志泄露；`npm publish --dry-run` 通过（95 文件）；npm 裸名 `remote-my-dsh` 官方源空闲；GitHub 用户已预建公开空仓库 `OneCat2015/Remote-My-DSH`，本地首推待 archive/ 决定与提交授权。
- **修复记住此设备的注册响应判定（2026-08-21）**：`src/web/login.js` 解析 `/api/rpc` 注册控制帧 AEAD 响应的内层 `payload.status` 判定设备公钥绑定成功，不再把外层 HTTP 200 误当业务成功；`src/client/idb.ts` 更新恢复材料注释（完整 R 从不落盘）；`tests/integration/login-register-seq.test.js` 补 HTTP 200 carrier 与内层状态/序号契约回归。
- **TLS 证书引导、登录页扫码与令牌兼容修复（2026-08-21）**：`settings-api.ts`/`tls.ts` 新增受控自签 Root CA 下载 + 证书 bundle/cert/key PEM 导入接口（校验用途/有效期/密钥匹配、0600、临时文件+备份交换、Windows 重复替换、RSA/EC 公钥匹配、非 leaf-first bundle、热重载失败回滚、不返回私钥无任意路径下载）；`panel.ts`/`i18n.ts`/`panel.css` 设置页加 CA 导出/证书上传/服务器路径配置入口；`login.html`/`login.js`/`style.css` 登录页品牌改 `Remote My DSH`、记住此设备说明改 token 轮换周期内直登、本地摄像头二维码扫描；令牌兼容——登录提交不 `trim()`、二维码 URL 参数手动提取 + `decodeURIComponent` 避免 `+` 被解析为空格；`tests/login-page.test.js` 新增品牌/文案/摄像头生命周期/扫码来源限制/Base64 令牌字符保留回归；npm test 294/295、protocol 41/41、pack:smoke 通过。
- **二维码入口暂时禁用（2026-08-22）**：`panel.ts`/`panel.css`/`i18n.ts` 移除设置页二维码生成展示、`login.html`/`login.js`/`style.css` 移除扫码按钮/摄像头状态机/BarcodeDetector/jsQR fallback/URL 令牌预填，保留手动令牌登录，二维码显示「将要实现」提示；`package.json` 删 `qrcode` 依赖（保留 `qrcode-terminal` 供 CLI）；`tests/login-page.test.js` 更新断言。
- **记住设备后同标签页刷新被踢回登录页修复（2026-08-22）**：`session-state.ts` `persist()` 非轮换路径始终回写 tab 会话 Ks 字节（此前只写 sessionId/seq 不写 ks，导致同标签刷新 `hasGatewaySession` 判无会话跳 `/login`，新标签页走 IndexedDB resume 正常）；新增 `tests/transport-refresh.test.js` 两阶段回归；npm test 298/299、protocol 41/41、pack:smoke 通过。
- **手机底部统计栏数据更新后样式还原修复（2026-08-22）**：修复 stats bar 首显紧凑、数据更新后变回完整原文——root 被 React 替换（StatsLine keyed 重渲染）+ 缓存不刷新；`syncStatsRoot` 每次重探测、`setupPhase2` 门控改为「缓存 root 与当前不一致即重绑」、`renderStats` 缓存「当前文本既非原文也非压缩态即新数据」；新增 `replaceStats` helper + 回归测试；npm test 300。

- **总审查与修复（2026-08-21，本次）**：
  - 并发安全/条件终止 P0×2：`SessionManager.sendFrameParts` 24h 轮换并发竞态 → `rotating` Map 互斥（仅首个发 `rot` 帧）+ `rotating.clear()`；`fpTimer` async 未 catch → `void…catch`；`GatewayListener.rebuild` 并发重入门 → `rebuilding` 布尔门 + `finally`。
  - 算法效率 P1×3：`core.js b64/unb64` 增加 `Buffer` 原生快路径（16 MB 7×提升）；`rpc-proxy` 合并重复 `Buffer.concat`；`ws-proxy` `shift()` → 头指针 `O(1)` 均摊。
  - 可读性 P1×3：修正 `login.ts` `Kp=HKDF(rid)` 注释 + 删 `CONTROL_PATH_REGISTER_DEVICE` re-export；更新 `proxy-util` 控制路径注释；合并 `rpc-proxy` 重复 `sendFramedError`。
  - 业务/权限维度两次派发异常，主 Agent 轻量兜底：`decideAuth`/`allowIps`/`knownProxy`/`crypto` 门控/`R_NO_DEVICE`/`resume` 三态/`logout` 校验链路抽查无 P0，未改业务语义。

- **HTTP 被动中间人加固（REMOTE_PASSIVE_MITM_PLAN，2026-08-20）**：
  - 第一批 · HTTP 数据面约束：新增 `src/server/loopback.ts`（`isLoopbackHost` 纯函数）；`src/config.ts` 新增 `allowInsecureRemote`（默认 `false`，显式降级开关）；`src/index.ts` 运行时判定「非 loopback + `crypto:off`」启动 fail-loud（`crypto:auto/on` 任何 host 不触发、loopback 开发场景照常）。新增 `tests/loopback.test.js` 与 `tests/integration/insecure-remote.test.js`。
  - 第二批 · resume proof 两阶段：新增 `src/auth/resume-challenge.ts`（独立于登录表的 `ResumeChallengeTable`，一次性 challenge + serverRandom）；`src/auth/login.ts` `handleResume` 改单路径两阶段——先发 challenge、客户端用 main Ks 派生的 proof key 提交 AEAD proof（`INFO.resumeProof` 域分离），逐字节比对规范明文后才创建 tab session；错误三态 `no-session`/`no-challenge`/`bad-proof`——resume 降级仅在 `no-session` 触发，其余 fail-closed 保留 Ks。`src/protocol/core.js` 新增 `deriveResumeProofKey`/`encodeResumeProofPlain`。
  - 第三批 · 设备绑定 R + AEAD 控制层 refresh：新增 `src/auth/device-registry.ts`（持久化 `<profile>/remote-refresh-registry.json`，4096 上限、revoked/consumed 跨重启保留）与 `src/auth/device-challenge.ts`；`handleRefresh` 三入口——legacy 匿名 `{r}`（设备绑定 gate，无绑定 401 `R_NO_DEVICE`）、AEAD 控制层（`/api/rpc` 帧内、R 永不进 HTTP body）、device-proof 两阶段（无 Ks 时）；`handleRegisterDeviceControl` 设备注册；refresh 成功即轮换 R 并消费旧 rid；`src/client/idb.ts` record 升 v3（含设备字段，v2 缺设备字段不整条清库）、`session-state.ts` 新增 `deviceRefreshHandshake`/`buildAeadRefreshProof`、`src/web/login.js` remember 登录用 AEAD 控制帧注册公钥。
  - 服务端审查修复（F1–F5）：F1 空 pub pending 槽绕设备绑定门修复（补查 `!rec.devicePubB64` → 401 `R_NO_DEVICE`）；F2 删除匿名 ② AEAD 控制层 refresh 铸会话能力（`handleAeadRefresh` 整体删除 + `CONTROL_PATH_REFRESH` 死代码清除，core.js 保留 refresh-proof 原语为客户端兼容导出）；F3 `handleDeviceChallenge` 补限流（`device:<deviceId>` key，phase two 同策略）；F4 register-device 增加 rid 持有证明（`deriveRidProofKey` = `HKDF(rid, info=ridProof)`，rid 永不进请求体）；F5 `device-registry.ts` `load` 损坏提示 + `pruneIfFull` 优先逐出未撤销最旧、保留 revoked/consumed。
  - 客户端审查修复（C1/C4/C5 + P1–P4）：`src/web/login.js` nonce 机制注释修正（注册帧实际用 c2s seq 0 + seqNonce(0)，删假 `regNonce` 与「独立一次性 nonce」虚假注释）；`tests/integration/login-register-seq.test.js` 新增判别断言（注册帧后重发 seq 0 必须 409 stale）；`session-state.ts` 删除 `maybeUpgradeToV3`/`sendRegisterDeviceControl` 补绑死代码（服务端槽位仅登录时刻铸造，「v2 无法补绑」是真实限制）；refresh 成功无设备字段记录 persist 保持 v2（不假装 v3）；`core.js` CLIENT-COMPAT 注释更新。
  - 全量 `npm test` **285/285**（19 套件）+ `npm run test:protocol` 40/40 + `npm run build` + `npm run pack:smoke`（94 文件）通过。

- **侧边栏 overlay 系列（2026-08-20）**：抽屉位移 F1——`mobile-adapt.ts` `SIDEBAR_CSS` 展开态首轨 `0px`→`56px`（`grid-template-columns: 56px minmax(0,1fr) 0px !important`，56px = DSH `computeColumns` rail 常量），两态中间轨道逐像素一致、对话零重排零位移；overlay 修复——`SEL` 新增 `centerCol`/`detailsCol` 锚点、展开态钉 `grid-column: 2/3`（修复 auto-placement 致内容宽度归零「整个消失」）、frame `transition: none !important`（修复收起时从最左滑回）、四锚点齐全才注入 fail-safe；效果确认 + 内容不动契约回归锁——三层诊断确认功能已实现已部署，tests 新增「content-unmoved + dim contract」断言（grid 全宽覆盖 `0px minmax(0,1fr) 0px !important`、`sidebarCol` 绝对浮层 z-30、遮罩 `rgba(0,0,0,0.35)` z-25）。**⚠️ 其中「对话永久让出侧边栏车道」让位方案（常驻 `padding-left: min(280px,84vw)`）经真机验证改炸已回滚**，最终采用 overlay 修复方案。npm test 253/253、252/252。
- **登录失败后自动重拉 login-params（2026-08-20）**：`src/web/login.js` 非限流登录失败先 `await loadParams()` 重拉一次性挑战再展示错误；429 限流不重拉；修复「no-challenge 反复显示访问令牌错误」。仅改浏览器端登录页。
- **设置导航图标条去闪烁（mobile-adapt 方案 A）（2026-08-20）**：`syncCssBlocks()` 的 `SETTINGS_NAV_CSS` 由锚点门控改为无条件包含（与 `SETTINGS_PANEL_CSS` 同范式），修复设置 dialog 懒挂载导致首次打开闪「调整前→调整后」。npm test 251/251。
- **HTTP 层威胁模型只读评估（2026-08-20）**：产出 `archive/THREAT_MODEL_REMOTE_HTTP.md`（只读评估、不改码）——内容镜像回传校验收益≈0不建议、固定 serverPub 与前向安全冲突慎用、证书指纹核对推荐、HTTPS + 官方 bootstrap 是正统路线；分层风险评级表 + 代码事实索引。
- **远程手机适配阶段一/二（2026-08-19）**：阶段一新增 `src/client/mobile-adapt.ts` 核心适配层——阶梯缩放（Ladder B：≥800→1.0 / ≥520→0.9 / ≥310→0.8 / <310→0.7）+ `mobileAdapt` 配置 `off|auto|on`（默认 auto）+ `installMobileAdapt(enabled)` 稳定契约 + 竖屏/窄屏检测 + tests 9 用例；`src/config.ts` 加字段、`src/client/index.ts` `initMobileAdapt()`、`panel.ts`/`i18n.ts` 加下拉与文案。阶段二注入层骨架（`SEL` 锚点表、`probe`/`query`/`warnOnce`、`syncCssBlocks`、`setupPhase2`/`teardownPhase2`/`syncPhase2`、body `MutationObserver` 150ms 防抖）+ 微调 1 侧边栏 overlay（`SIDEBAR_CSS` 浮层化 + 遮罩 + 走官方 toggle）+ 微调 2 设置导航图标条（收窄 52px、`font-size:0` 可访问性取舍）+ 微调 3 底部显示栏精简（`compactStatText` 5 正则映射 + `dataset.dshFull` 缓存 + hover/click 切换）；tests 新增 8 条阶段二用例。npm test 242/242、250/250、protocol 35/35。

- **提交4 · Browser 在线会话 + 面板 UI（2026-08-19）**：
  - `src/config.ts`：`session` 支持设置面板简洁 `数字+s/m/h` 格式，0 值统一按 30 秒兜底；旧 `browser+<dur>` / `fixed:<dur>` 继续读取并统一解析为 Browser 在线策略（`fixed:` 不再固定到期）。
  - `src/session/manager.ts`：WS 在线连接计数、父子会话连接继承、幂等 attach/detach 和断线宽限窗口；连接打开时不因 TTL 到期清理，最后一条连接关闭后才开始保留时间倒计时。
  - `src/server/ws-proxy.ts`、`src/server/proxy.ts`：加密 WS 与 `crypto:off` WS 隧道均接入连接生命周期，所有关闭、升级失败和背压终止路径释放连接。
  - `src/client/panel.ts`：session 设置改为只编辑 `60s` / `30m` / `1h` 形式并提交兼容的 `browser+<dur>`；原生下拉替换为支持键盘、Escape、外部点击和 ARIA 的主题化菜单。
  - `src/client/i18n.ts`、`src/client/panel.css`：同步中英文 Browser 在线/断线保留/0 值兜底说明，重做设置页卡片层次、表单响应式布局、输入框和下拉菜单视觉。
  - `tests/config.test.js`、`tests/session.test.js`：覆盖新时长格式、单位上限、0→30 秒、旧配置兼容、多连接和父子会话生命周期。
  - 全量 `npm test` **215/215**（15 套件）+ `npm run test:protocol` 35/35 + `npm run build` + `npm run pack:smoke`（84 文件）通过。
- **会话策略与设置页文案对齐（2026-08-19）**：设置面板明确 `session` 的 `browser+2h` 活动续期/断线两小时恢复与 `fixed` 固定到期，并明确 `refresh`（“记住此设备”）恢复凭据的有效期与 `once` 一次成功使用后失效；配置字段、API payload 和后端策略不变。`npm test` 211/211、`npm run test:protocol` 35/35、`npm run build`、`npm run pack:smoke`（84 文件）通过。
- **提交3 · 代码拆分批次**：
  - 批次 A（`archive/拆分方案.md` §3）：`src/client/transport.ts` 五拆——新增 `idb.ts` / `session-state.ts` / `frame-io.ts` / `fetch-wrapper.ts` / `ws-wrapper.ts`，transport 薄壳化（1779 → 412 行，公开导出面 5 符号 esbuild 实测不变）；`src/client/index.ts` 三拆——新增 `i18n.ts` / `panel.ts`（821 行逐字守恒）；`src/server/allowips.ts` 提取（14 个单测）；`tests/integration.test.js`（1955 行）按 7 个 describe 拆为 `tests/integration/` 7 个 test 文件 + `helpers.js` 公共夹具。
  - 批次 B1（`archive/拆分方案.md` §4 B1）：`src/server/proxy.ts` 四拆——新增 `proxy-util.ts` / `rpc-proxy.ts` / `ws-proxy.ts`，proxy 薄壳化（1050 → 350 行）；45 个搬移声明块与 HEAD 逐字一致，依赖方向 `proxy-util ← {proxy, rpc-proxy, ws-proxy}` 无环。
  - 批次 B2（`archive/拆分方案.md` §4 B2）：`src/index.ts` 拆 listener + settings-api——新增 `src/server/listener.ts`（热重载先关后绑 + 失败回滚）/ `settings-api.ts`（6 端点），index 薄壳化（1083 → 669 行）；导出面（name/inject/apply + default）不变。
  - 总审查 + 收尾修复：总审查通过（导出面 / 39 文件 import 图无环 / 安全逻辑与 HEAD 逐字一致）；`scripts/bench.mjs` 3 处陈旧注释修正（指向 `rpc-proxy.ts`）；`tests/index.js` 聚合补入 `session.test.js` / `randomuuid-shim.test.js`（原 HEAD 存量遗漏）；`rpc-proxy.ts` 头注释改指归档 v7 bootstrap.js 契约。
  - 全量 `npm test` **211/211**（15 套件）+ `npm run build` + `npm run pack:smoke` 通过（84 文件）。
  - 客户端去冗余重构（2026-08-18）：`fetch-wrapper.ts` 集中请求元数据组装，`panel.ts` 合并刷新请求，`transport.ts` 缓存安装作用域配置，`ws-wrapper.ts` 抽取终止清理辅助；原有请求重建、取消保护、配置快照、协议/事件顺序与 crypto fail-closed 语义保持不变。`npm test` 211/211、`npm run test:protocol` 35/35、`npm run build`、`npm run pack:smoke`（84 文件）通过。
- **会话策略与设置页文案对齐（2026-08-19）**：设置面板明确 `session` 的 `browser+2h` 活动续期/断线两小时恢复与 `fixed` 固定到期，并明确 `refresh`（“记住此设备”）恢复凭据的有效期与 `once` 一次成功使用后失效；配置字段、API payload 和后端策略不变。`npm test` 211/211、`npm run test:protocol` 35/35、`npm run build`、`npm run pack:smoke`（84 文件）通过。
- **提交1 · 功能批次**：会话滑动续期 + tokenLifetime 自动轮换——`src/session/manager.ts` 新增 `touch()`（数据帧驱动滑动续期，`session` 默认改为 `browser+2h`，断线 ≤2h 可 resume、倒计时重新计满；`fixed:` 固定到期不滑动）；`src/index.ts` 新增 `rotateTokenInternal()`/`scheduleTokenRotation()`（`tokenLifetime` 配置：默认 `permanent`，`once`/时长档自动轮换并写回 gateway.yml，轮换**不再杀已保持会话**，R 刷新凭据随 verifier 指纹失效、旧 token 登录失效）；客户端 `src/client/transport.ts` 新增 Chromium 149+ bfcache 断 WS 重连守卫（pageshow(persisted)/visibilitychange 校验静默死连接）；`src/auth/login.ts` resume 触达 `touch()`、`src/server/proxy.ts` 数据帧 `touch()`；CLI/面板 token 轮换文案同步（`src/cli/commands.ts`、`src/client/index.ts`）；`examples/gateway-*.yml` 会话默认值同步；回归测试在 `tests/session.test.js`（新增）与 `tests/config.test.js` / `tests/integration.test.js` / `tests/transport.test.js`；全量 `npm test` 187/187 通过。
- **提交2 · 文档批次**：
  - 编排规则与 CHANGELOG 文档流程落地：`AGENTS.md` 新增「任务编排与文档流程」小节（派发/契约/审查/异常与收尾询问制/协作中断/自主度边界/CHANGELOG 流程）；新建根目录 `CHANGELOG.md`（按批次分节、回填批次 01-05 并收录本批次，未同步节收尾统一同步后标记「✅ 已同步」）。
  - 文档整理 + 代码拆分方案：PLAN.md 压缩 v2–v11 修订史为「版本沿革」表并修正过时验收/包名；3 个已实施的一次性方案（REMOTE_AUTH_REFRESH / REMOTE_RANDOMUUID_SHIM / REMOTE_SESSION_TOKEN_POLICY）归入 `archive/`（归档内容不再索引）；新增根目录「拆分方案.md」（代码拆分批次 A/B）；AGENTS/PROJECT/README 文档路径与测试数量修正。
  - 文档二次合并整理（2026-08-18）：跨文档重复内容按条目合并压缩——配置/CLI/设置 API 三份表格统一指向 README（README 保留全表）；PLAN §7 内联配置示例改为指向 `examples/`；PROJECT §3.2 与 §5.1 压缩；测试数量收敛为单一口径（PROJECT §8 + CHANGELOG）；`REMOTE_DEBUG_STATUS_2026-08-18.md` 已闭环并归档（randomUUID shim 已实施、手机 401 根因已定位，真机复测留用户）。
  - 归档索引精简：`archive/README.md` 索引文件删除，归档内容不再索引（AGENTS/PROJECT 收敛为「归档冻结，不索引」）。
  - 远程调试修复 CHANGELOG 补记：`bb98d0e` 的流式响应 header-only `res` 帧拉取修复、WebSocket 最终构造器门控与 remote parity 集成覆盖（`tests/integration.test.js`）补记 CHANGELOG 节（源码已在历史提交）。

完整变更背景、配置字段和安全边界见 `PROJECT.md`，不要把本索引当作协议规范；远程浏览器问题的排查记录见 `archive/REMOTE_DEBUG_STATUS_2026-08-18.md`（2026-08-18 已闭环归档）。
