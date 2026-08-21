# DSH 远程网关当前进度与验收状态

> 更新时间：2026-08-22
>
> 本文件记录本轮真实安装、测试和验收的最新事实。若本文件与历史 `PLAN.md`、`CHANGELOG.md` 中的旧状态描述冲突，以本文件为准。

## 一句话结论

**代码、自动化测试、真实 DSH 加载接缝、relay 数据链路和真实浏览器 UI 验收均已通过；本批次进一步修复了记住设备恢复链、手机布局、底部统计栏/统计行压缩与同标签页刷新踢回等问题，并完成开源准备与全仓改名。当前工作树全量 `npm test` 303/304（19 套件，1 skipped）通过，`npm run test:protocol` 41/41。**

## 当前目标

用户目标：

> 继续直到任务完成，验收通过。

最终验收要求：

- 使用真实 headless Chromium 或真实可视浏览器；
- 完成一次真实表单登录；
- 确认登录后进入 DSH 首页；
- 在首页运行时 UI 中确认“远程访问”设置分区可见；
- 在同一登录会话中确认 `/api/remote-gateway/state` 返回 HTTP 200 和可解析 JSON；
- 完成 relay TLS termination → gateway → AEAD RPC 端到端验证；
- 验收结束后停止临时服务和浏览器，不提交测试凭据或 Git commit。

## 已完成事项

### 1. 代码修复与安全审查

已完成并保留在当前工作树中的主要修复：

- 客户端插件入口声明官方 `slots` inject 契约；
- `package.json` 暴露 `./package.json`，满足 DSH rc.6 client-modules 的元数据解析；
- 客户端通过 `ctx.slots.inject('settings.section', ...)` 注册“远程访问”设置分区；
- crypto-on 数据面保持 AEAD，异步启动失败不会恢复 native fetch/WebSocket 明文降级；
- 启动流程增加超时，避免 IndexedDB 或 `/remote/resume` 永久 pending；
- logout 绑定当前认证 session，不能注销其他 session；
- challenge 并发容量竞态修复；
- rate limit TTL、容量、淘汰和不可信 X-Forwarded-For 处理修复；
- 构建前清理旧 `lib/`，避免 stale bundle 混入产物；
- 包元数据和 `dsh.client.inject: ["slots"]` 回归测试补齐。
- remote parity API 回归覆盖已补齐：workspace/host/settings/credentials/session 通过 AEAD RPC、业务错误信封、未认证 raw API、HTTP/WS 信任头以及 mux/host 基线与增量事件。

### 2. 自动化构建与测试

最近一次完整执行：

```text
npm test
```

结果：

```text
294 tests
294 pass
0 fail
1 skipped
```

（当前工作树 2026-08-21 全量跑通，19 套件；随批次逐批增长的数字见 `CHANGELOG.md`。本批次 `npm test` 294/295（1 skipped）、`npm run test:protocol` 41/41、`npm run pack:smoke` 94 文件均通过。）

构建也已通过：

```text
npm run build
```

`git diff --check` 无空白错误。

### 3. 真实 DSH rc.6 安装与加载接缝

目标环境：

```text
DeepSeek Harness DSH 0.1.0-rc.6
profile: web
```

已实际完成：

- 构建并打包插件；
- 将 tgz 从带空格的项目路径复制到无空格临时路径安装；
- 修正 rc.6 profile patch 格式：

```yaml
- insert:
    - id: '@dsh1/dsh-remote-gateway'
      name: '@dsh1/dsh-remote-gateway'
```

- 强制重新安装插件，确认新 client bundle 进入 profile；
- 启动 DSH 后确认真实 boot manifest 中包含：

```json
{
  "id": "@dsh1/dsh-remote-gateway",
  "inject": ["slots"],
  "immediately": true
}
```

- `/plugins/@dsh1/dsh-remote-gateway/client.js` 真实加载接缝已确认；
- 之前出现的 “cannot get property slots without inject” loader 错误已通过 metadata 修复消失。

### 4. 真实浏览器登录与首页导航

使用真实 headless Edge/Chromium，并通过同一页面的真实表单控件完成：

- 打开 `/login`；
- 填写 token 输入框；
- 点击登录按钮；
- 服务器审计出现 `login-ok` 和 `session-create`；
- 同一页面导航历史确认：

```text
http://127.0.0.1:3443/login
→ http://127.0.0.1:3443/
```

- 首页标题确认：

```text
DeepSeek Harness
```

这证明真实表单登录和首页导航链路已经工作。

### 5. relay 场景端到端

已完成一次临时三层 relay 验收：

```text
浏览器/客户端
  → HTTPS relay（TLS termination）
  → gateway（crypto-on，tls:off）
  → loopback inner webServer
```

临时端口为：

```text
relay:   127.0.0.1:13715
 gateway: 127.0.0.1:13713
 inner:   127.0.0.1:13712
```

直接证据：

- `/remote/login-params` 成功；
- `/login` 成功；
- AEAD `/api/rpc` 返回 HTTP 200；
- 解密响应为：

```json
{"t":"res","status":200,"rpcId":"relay-1"}
```

- inner webServer 收到 `/api/ping?via=relay`；
- relay 正确改写 Host 到 `127.0.0.1:13712`；
- relay 终止 TLS 后，数据面仍保持 AEAD。

临时 relay 服务、证书和配置已清理。

## 真实浏览器验收

已在同一次真实浏览器登录会话中完成：

- 真实表单登录后进入 DSH 首页，并保持稳定超过 10 秒；
- 首页运行时设置中出现“远程访问”；
- 打开详情后成功显示状态、监听地址、加密模式、TLS、活跃会话和配置项，没有“网关状态加载失败”；
- 服务端审计记录 `config-read`，证明设置面板成功读取 `/api/remote-gateway/state` 的 JSON 状态；
- WebSocket 探针的 AEAD RPC 返回 HTTP 200，并产生 `ws-inner-open`、`ws-inner-close`、`ws-outer-close` 生命周期记录。

## 当前环境状态

- DSH 临时服务和测试浏览器已在验收完成后停止；
- `3443` 和 `3080` 端口已确认不再监听；
- 测试用真实浏览器已结束；
- profile 配置最后确认：

```yaml
gateway:
  port: 3443
  tls: 'off'
  crypto: auto
```

- 测试 token 未写入代码、文档或 Git；
- 本轮改动统一纳入本次 Git 提交；
- 本文件记录了本轮工作树中的源码、测试、文档和构建脚本修改。

## 本轮整理与提交范围

主要修改文件及新增文件：

```text
CHANGELOG.md
PLAN.md
README.md
package.json
src/auth/challenge.ts
src/auth/login.ts
src/auth/ratelimit.ts
src/client/index.ts
src/client/transport.ts
src/index.ts
src/server/proxy.ts
src/server/wsutil.ts
tests/challenge.test.js
tests/index.js
tests/integration.test.js
tests/ratelimit.test.js
scripts/clean.mjs
tests/package.test.js
ACCEPTANCE_STATUS.md
PROJECT.md
AGENTS.md
```

本次 Git 提交包含上述源码、测试、构建脚本和文档的全部工作区改动；未回退或丢弃任何已有修改。

## 本批次验收（2026-08-22）：手机统计行压缩、统计栏还原、同标签刷新踢回与二维码入口禁用

对应变更记录：根目录 `CHANGELOG.md` 顶部 2026-08-22 四个批次。以下为本批次行为事实与覆盖状态：

- `src/client/mobile-adapt.ts`：逐消息 IconActions 时钟行压缩（`compactMessageClock()`/`renderClockLines()`/`restoreClockLines()`，`02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s` → `02:25 · 11s · TTFT2.3s · 34t/s`，保留 ` · ` 分隔符），cache-and-restore 跟随逻辑与 stats bar 一致；`tests/mobile-adapt.test.js` 新增 4 测试。
- 手机底部统计栏「首显紧凑、数据更新后变回完整原文」修复：root 被 React 替换（StatsLine keyed 重渲染）+ 缓存不刷新——`syncStatsRoot` 每次重探测、`setupPhase2` 门控改为「缓存 root 与当前不一致即重绑」、`renderStats` 缓存「当前文本既非原文也非压缩态即新数据」；新增 `replaceStats` helper + 回归测试。
- `src/client/session-state.ts`：`persist()` 非轮换路径始终回写 tab 会话 Ks 字节，修复同标签页刷新被踢回登录页；新增 `tests/transport-refresh.test.js` 两阶段回归。
- 二维码入口暂时禁用：设置页/登录页移除二维码生成与扫码入口（保留手动令牌登录，显示「将要实现」提示），`package.json` 删 `qrcode` 依赖（保留 `qrcode-terminal` 供 CLI）；`tests/login-page.test.js` 断言更新。

验证：`npm test` **303/304**（19 suites，1 skipped，0 failed），`npm run test:protocol` 41/41，`npm run build` 与 `npm run pack:smoke`（96 文件）通过。

## 本批次验收（2026-08-20）：侧边栏 overlay 系列与移动适配收尾

对应变更记录：根目录 `CHANGELOG.md` 2026-08-20「侧边栏抽屉位移修复 F1」「侧边栏 overlay 去位移——对话永久让出侧边栏车道」「侧边栏 overlay 修复——钉住内容列 + 关闭滑动动画」「侧边栏 overlay 效果确认 + 内容不动契约回归锁」「登录失败后自动重拉 login-params」「设置导航图标条去闪烁」批次，以及 2026-08-19「远程手机适配阶段一 v1」「远程手机适配阶段二」与 2026-08-20「HTTP 层威胁模型只读评估」批次。以下为本批次行为事实与覆盖状态：

- 侧边栏抽屉位移 F1：`mobile-adapt.ts` `SIDEBAR_CSS` 展开态首轨 `0px`→`56px`（`grid-template-columns: 56px minmax(0,1fr) 0px !important`，56px = DSH `computeColumns` rail 常量），两态中间轨道逐像素一致 `[56, viewport]`，对话零重排零位移。
- 侧边栏 overlay 修复：`SEL` 新增 `centerCol`/`detailsCol` 锚点，展开态钉 `grid-column: 2/3`（修复 auto-placement 致内容宽度归零「整个消失」），frame `transition: none !important`（修复收起时从最左滑回），四个锚点齐全才注入 fail-safe。
- 侧边栏 overlay 效果确认 + 内容不动契约回归锁：三层诊断（源码 / 10 个锚点与 rc.7 真实 bundle 比对 / lib 构建与 profile 部署逐字节一致）确认功能已实现已部署、无需改源码；`tests/mobile-adapt.test.js` 新增「content-unmoved + dim contract」回归锁（断言 grid 全宽覆盖 `0px minmax(0,1fr) 0px !important`、`sidebarCol` 绝对浮层 z-30、遮罩 `rgba(0,0,0,0.35)` z-25）。
- **⚠️ 已回滚**：「对话永久让出侧边栏车道」让位方案（常驻 `padding-left: min(280px, 84vw)`）经真机验证改炸已回滚，**不作为现行能力**；最终采用方案为 overlay 浮层修复。
- 登录失败后自动重拉 login-params：`src/web/login.js` 非限流登录失败先 `await loadParams()` 重拉一次性挑战再展示错误，429 限流不重拉；仅改浏览器端登录页（`npm run build:login` 重建 `lib/web/login.bundle.js` 通过）。
- 设置导航图标条去闪烁：`syncCssBlocks()` 的 `SETTINGS_NAV_CSS` 由锚点门控改为无条件包含（与 `SETTINGS_PANEL_CSS` 同范式），修复设置 dialog 懒挂载导致首次打开闪「调整前→调整后」。
- 远程手机适配阶段一：新增 `src/client/mobile-adapt.ts` 核心适配层（阶梯缩放 Ladder B：≥800→1.0 / ≥520→0.9 / ≥310→0.8 / <310→0.7 + `mobileAdapt: off|auto|on` 默认 auto + `installMobileAdapt(enabled)` 稳定契约 + 竖屏/窄屏检测 + tests 9 用例）；`src/config.ts` 加字段、`src/client/index.ts` `initMobileAdapt()`、`panel.ts`/`i18n.ts` 加下拉与文案。
- 远程手机适配阶段二：注入层骨架（`SEL` 锚点表、`probe`/`query`/`warnOnce`、`syncCssBlocks`、`setupPhase2`/`teardownPhase2`/`syncPhase2`、body `MutationObserver` 150ms 防抖）+ 微调 1 侧边栏 overlay（浮层化 + 遮罩 + 走官方 toggle）+ 微调 2 设置导航图标条（收窄 52px、`font-size:0` 可访问性取舍）+ 微调 3 底部显示栏精简（`compactStatText` 5 正则映射 + `dataset.dshFull` 缓存 + hover/click 切换）；tests 新增 8 条阶段二用例。
- HTTP 层威胁模型只读评估：产出 `archive/THREAT_MODEL_REMOTE_HTTP.md`（只读评估、不改码）——内容镜像回传校验收益≈0不建议、固定 serverPub 与前向安全冲突慎用、证书指纹核对推荐、HTTPS + 官方 bootstrap 是正统路线；分层风险评级表 + 代码事实索引。
- 真实部署记录（PID 变化）：F1 重新打包（86 文件）→ 覆盖安装 → 重启 `dsh --profile web`（PID 4008 → 36628）；让位方案（回滚前）PID 23832 → 35192；overlay 修复 PID 40252 → 23832；设置导航去闪烁 PID 40252；端口 3443 监听正常，`/api/remote-my-dsh/config` 确认 `mobileAdapt: "auto"`。

验证：`npm test` **253/253**（16 套件）、**252/252**（16 套件）、**251/251**（16 套件）、**250/250**（16 套件）、**242/242**（16 套件，阶段一）逐批通过（阶段一/二 `npm run test:protocol` 35/35）。真机复测（展开前后对话区逐像素一致、zoom 档位与横竖屏、设置导航可访问名等）留用户，见各批次「真机复测待用户」清单。

## 本批次验收（2026-08-21）：开源准备与全仓改名

对应变更记录：根目录 `CHANGELOG.md` 2026-08-21「开源准备」「全仓改名 remote-my-dsh」「修复记住此设备的注册响应判定」「TLS 证书引导、登录页扫码与令牌兼容修复」批次。以下为本批次行为事实与覆盖状态：

- 新增 `LICENSE`（MIT，Copyright © 2026 OneCat2015）、`SECURITY.md`、`.github/workflows/ci.yml`（Node 20/22 矩阵）与 `release.yml`；package.json 补 `license: MIT` + `repository`；卫生核查无凭证/token/日志泄露；`npm publish --dry-run` 通过（95 文件）；npm 裸名 `remote-my-dsh` 官方源空闲。
- 全仓改名 `remote-my-dsh`（包名/插件名/CLI/cookie/sessionStorage 键/IndexedDB 库/设置 API 路由/协议 info 域分离串/logger/CSS 类/死代码兼容位/展示名）；旧会话与「记住此设备」IndexedDB 材料失效一次；已实测部署到本机 DSH web profile（重启 PID 39848、网关 3443 与内层 3080 正常）。
- 修复记住此设备的注册响应判定（内层 `payload.status` 判定设备公钥绑定成功，不再把外层 HTTP 200 误当业务成功）；TLS 证书引导（受控自签 Root CA 下载 + 证书 PEM 导入接口）与登录页扫码、令牌兼容（不 `trim()`、`decodeURIComponent` 保留 `+`）修复。
- GitHub 用户已预建公开空仓库 `OneCat2015/Remote-My-DSH`；本地首推待 `archive/` 决定与提交授权，npm 发布待账号注册。

## 本批次验收（2026-08-21）：记住此设备恢复链与手机布局修复

对应变更记录：根目录 `CHANGELOG.md` 当前批次。以下为本批次行为事实与覆盖状态：

- `src/client/session-state.ts` 与 `src/client/fetch-wrapper.ts`：401/409 只丢弃失效 tab 会话，保留 IndexedDB 设备恢复材料；记住设备重新回到网关根页启动 resume → device-proof refresh 链。
- `src/web/login.js`：仅 register-device 控制帧成功时写入 v3 设备字段；IndexedDB 持久化失败时返回可重试错误，不继续导航伪装成功。
- `src/client/transport.ts` 与 `src/client/index.ts`：transport 暴露 boot readiness；`mobileAdapt:auto` 等待实际恢复状态后启用，修复 fresh tab IndexedDB resume 成功但手机布局未生效的问题；补回 `hasGatewaySession` import，避免 client module 加载回归。
- 同版本 tgz 重新部署时，先移除旧 profile 依赖再安装，确认新 `lib/client/index.js` 与 `lib/client/transport.js` 已进入 web profile；重启 DSH 才会加载新 client bundle。
- 本批次未执行真实手机浏览器现场复测；关闭/重开、布局初始化与刷新行为留用户在重启 DSH 后验证。

验证：`npm test` 294/295（19 suites，1 skipped，0 failed），`npm run build` 通过。

## 本批次验收（2026-08-20）：HTTP 被动中间人加固（四批 + 两轮审查修复）

对应设计文档：根目录 `REMOTE_PASSIVE_MITM_PLAN.md`（四项内容全部实施完成）。以下为本批次行为事实与覆盖状态：
**测试数量（2026-08-20 更新）**：全量 `node --test tests/` 当前工作树 **285/285** 通过（19 套件）；`npm run test:protocol` 40/40、`npm run pack:smoke` 94 文件；逐批数字以 CHANGELOG 为准。

### 第一批 · HTTP 数据面约束（非 loopback + crypto:off 运行时拒绝）

- 新增 `src/server/loopback.ts`：`isLoopbackHost(host)` 纯函数——`127.x`/`::1`/IPv4-mapped `::ffff:127.x`/`localhost` 为真；`::`（双栈通配）/`0.0.0.0`/非回环为假。
- `src/config.ts`：新增 `allowInsecureRemote`（默认 `false`，显式降级开关）；判定不放进 `validateConfig`（config 不感知监听地址），保持在运行时。
- `src/index.ts` 新增 `assertCryptoAllowedForHost(cfg, boundHost)`：`crypto==='off' && tls==='off' && !allowInsecureRemote && !isLoopbackHost(实际绑定 host)` → 抛错并先 `stopGateway()` 关已绑定监听器；挂点覆盖 applyConfig re-enable、hot-reload、启动三条路径；`crypto:auto/on` 任何 host 不触发、loopback + `crypto:off` 开发场景照常。
- 覆盖状态：`tests/loopback.test.js`（8 真/16 假 + `allowInsecureRemote` 默认）+ `tests/integration/insecure-remote.test.js`（crypto:off + 0.0.0.0 启动抛错且无端口残留 / allowInsecureRemote:true 允许 / crypto:auto + 0.0.0.0 允许 / crypto:off + `127.0.0.1` 允许）。

### 第二批 · resume proof 两阶段

- 新增 `src/auth/resume-challenge.ts`：`ResumeChallengeTable` 独立于登录 `ChallengeTable`，一次性 challenge + 32B serverRandom（TTL 60s、tabNonce 绑定、同 session 新 challenge 顶替旧条目、上限 256 最旧逐出）。
- `src/auth/login.ts` `handleResume` 单路径两阶段：先发 challenge（不建 tab session / 不发 conf/cookie），客户端用 main `Ks` 经 `deriveResumeProofKey`（`INFO.resumeProof` 域分离）提交 AEAD proof，明文与 `encodeResumeProofPlain` 逐字节比对，全部通过才消费 challenge、按绑定 serverRandom 派生 `Ks_tab` 创建 tab session。
- 错误三态：`no-session`（无 main / ksBytes null）、`no-challenge`（challenge 不存在/过期/已消费/绑定不符）、`bad-proof`（MAC 或明文不符）；客户端仅 `err.reason === 'no-session'` 才剥离 Ks 降级 refresh，`no-challenge`/`bad-proof`/无 reason 一律 fail-closed 保留恢复材料。
- 覆盖状态：`tests/protocol.test.js` +2、`tests/challenge.test.js` +6、`tests/security.test.js` M3 改写 + 三态/重放不建第二个 session、`tests/transport-refresh.test.js` 两阶段 mock + fail-closed 保留 Ks 用例。

### 第三批 · 设备绑定 R + AEAD 控制层 refresh

- 新增 `src/auth/device-registry.ts`：持久化 `<profile>/remote-refresh-registry.json`（原子替换写 tmp+rename、`chmod 0600`、Windows best-effort；缺失=空表、损坏 fail-loud）；上限 4096 最旧逐出、`prune` 保留 revoked/consumed（跨重启有效）。
- 新增 `src/auth/device-challenge.ts`：`DeviceChallengeTable`（keyed deviceId，一次性 challenge + 服务器临时 ECDH 密钥对，TTL 60s、上限 256）。
- `handleRefresh` 三入口：① legacy 匿名 `{r}`（设备绑定 gate，无绑定 401 `R_NO_DEVICE`）② AEAD 控制层（有 Ks，R 只存在于已认证 `/api/rpc` 帧内、永不进 HTTP body）③ device-proof 两阶段（无 Ks）；成功共享 `completeRefresh`（消费旧 rid + 轮换新 R，`once` 语义保留）。
- `handleRegisterDeviceControl`：设备注册只经已认证 `/api/rpc` 帧，不做匿名 HTTP 注册；未知 deviceId 401 `no-device`、接管不同公钥 401 `bad-proof`、幂等同钥重注册 OK。
- 客户端：`idb.ts` record 升 v3（含设备字段，v2 缺设备不整条清库）；`session-state.ts` 新增 `deviceRefreshHandshake`/`buildAeadRefreshProof`；`login.js` remember 登录用 AEAD 控制帧注册公钥（crypto:off 不带设备写 v2）。
- 覆盖状态：`tests/device-binding.test.js`（新增 5 例：无绑定 R → `R_NO_DEVICE`、注册拦截、device-proof 证明+轮换+重放拒绝、AEAD 控制层 refresh、registry 重建保留消费/撤销）、`tests/device-refresh-client.test.js`（真实 loopback LoginHandler 端到端，断言 R 全程不出现在 HTTP body、响应旋转 R）、`tests/refresh.test.js` 适配。

### 审查修复（服务端 F1–F5 + 客户端 P1–P4）

- 服务端 F1：空 pub pending 槽绕设备绑定门修复（`handleLegacyRRefresh`/`mintRefreshSession` 补查 `!rec.devicePubB64` → 裸 `{r}` 一律 401 `R_NO_DEVICE`）；F2：删除匿名 ② AEAD 控制层 refresh 铸会话能力（`handleAeadRefresh` 整体删除、`CONTROL_PATH_REFRESH` 死代码清除，core.js 保留 refresh-proof 原语为客户端兼容导出）；F3：device challenge 补限流并与 phase two 同 key；F4：register-device 增加 rid 持有证明（`deriveRidProofKey` = `HKDF(rid, info=ridProof)`，rid 永不进请求体）；F5：registry `load` 损坏提示 + `pruneIfFull` 优先逐出未撤销最旧、保留 revoked/consumed。
- 客户端：`login.js` register 帧 nonce 注释修正（实为 c2s seq 0 + seqNonce(0)，删假 `regNonce` 与「独立一次性 nonce」虚假注释）；`tests/integration/login-register-seq.test.js` 新增判别断言（注册帧后重发 seq 0 必须 409 stale，锁定「窗口消费 seq 0」机制）；`session-state.ts` 删除 `maybeUpgradeToV3`/`sendRegisterDeviceControl` 补绑死代码（服务端 `DeviceRegistry` 槽位仅登录 `remember=true` 时刻铸造，v2/crypto:off 旧记录无 deviceId，「v2 无法补绑」是真实限制而非 bug，补绑需服务端新增「为现存 R 铸造 deviceId」控制端点）；refresh 成功后无设备字段记录 persist 保持 v2（不假装 v3）；`core.js` CLIENT-COMPAT 注释更新。
- 全量 `npm test` **285/285**（19 套件）、`npm run test:protocol` 40/40、`npm run build`、`npm run pack:smoke`（94 文件）通过。

### 浏览器手测清单（属手动验收待办，非自动化覆盖）

- 正常登录 / 记住设备后重开浏览器免登录恢复（新 resume proof）；
- 弱网/短暂断线下 resume 遇 `no-challenge`/`bad-proof` 不误删 Ks、不强制重登；
- refresh 成功后旧 R 不再可用、新 R 绑定同一设备；
- `crypto:off` + 非 loopback 启动被拒（`allowInsecureRemote: true` 放行路径另测）。

## 本批次验收（2026-08-18）：会话滑动续期 + tokenLifetime 自动轮换 + bfcache 重连守卫

方案设计见 `archive/REMOTE_SESSION_TOKEN_POLICY_PLAN.md`（该批次已实现）。以下为本批次行为事实与覆盖状态：
**测试数量（2026-08-18 更新）**：全量 `node --test tests/` 当前工作树 **211/211** 通过（15 套件；随代码拆分批次 A/B1/B2 与收尾修复，拆分前基线 187/187；逐批数字以 CHANGELOG 为准）。

### 会话滑动续期

- `session` 默认由 `browser+12h` 改为 `browser+2h`（`src/config.ts` defaultConfig 与 GatewaySchema 两处均已校验）；`parseSessionPolicy` 的 `fixed` 标志从文档性变为生效语义。
- `browser+` 模式滑动续期：`SessionManager.touch(idB64)`（`src/session/manager.ts`）由**数据帧到达驱动**（`acceptFrame` / `handleResume` 内 touch），无心跳帧；浏览器持续连接（数据帧到达）会话一直续命；`touch` 不改变 `rotateAt`（24h 密钥轮换时序不受影响）。
- 断线 ≤2h 重开可 resume 且 2h 倒计时重新计满；断线 >2h 会话被清、服务端密钥刷新，需重新登录（cookie `Max-Age=7200` 与 2h 窗口对齐）。
- `fixed:<dur>` 模式固定到期不滑动（resume / 数据面活动不延长）。
- 覆盖状态：`tests/session.test.js`（resume/数据面活动后 `expiresAt` 延长、fixed 不延长、sweeper 清理不受影响）+ `tests/integration.test.js`；全量 `node --test tests/` 187/187 通过（2026-08-18）。

### tokenLifetime 自动轮换

- 新增配置 `tokenLifetime`：取值同 refresh（`once`/`10m`/`30m`/`1h`/`3h`/`6h`/`12h`/`1d`/`permanent`），默认 `'permanent'`（测试期默认；上架前人工切 `'12h'`，方案 §6 发布清单待办）。
- `once`：任一客户端登录成功（status 200）后服务端立即轮换（新 token 写回 `gateway.yml`、verifier 指纹变化）；响应到达时 token 已轮换。
- 时长档：启动/热重载时 `scheduleTokenRotation()` 起检查定时器，到期 `rotateTokenInternal()` 自动轮换并写回 `gateway.yml`；热重载 dispose 重建。
- 轮换统一语义：**已保持会话与 2h 恢复窗口不受影响**（移除轮换路径 `killAll('token-rotated')`）；R 刷新凭据随 verifier 指纹变化失效（fp 不匹配 → `verifyRefresh` 返回 `rotated`）；旧 token 登录失效；需要立即吊销全部会话时用 `/remote/logout-all` 或 `token/disable`。
- 覆盖状态：`once` 集成测试（登录成功后 verifier 指纹变化、新 token 落盘 `gateway.yml`、旧 token 登录 401、已保持会话保留）、时长档解析（`parseTokenLifetimeExp`）、permanent 默认、轮换后旧会话数据面仍可用 + 旧 token/R 失效；全量 `node --test tests/` 187/187 通过（2026-08-18）。

### bfcache 重连守卫（Chromium 149+）

- 客户端 `src/client/transport.ts`：`pageshow(event.persisted)` / `visibilitychange` 时校验静默断开的死连接并上报（伪 close 1006），触达上层指数退避重连；2h 窗口内无感；不触碰直连回环 / crypto:off 路径（无网关会话不接线）。
- 浏览器手测清单（**属浏览器手测待办，不属于自动化覆盖**，真机验收时执行）：
  - 桌面：切走标签页 5 分钟后切回，工作台连接自动重建、无手动登录；
  - 移动端：切 App 后台 30s+ 后切回，工作台连接自动重建、无手动登录。

## 最终判定规则

只有同时满足以下条件，才能把当前目标标记为“验收通过”：

- [x] 自动化测试 148/148；
- [x] 构建通过；
- [x] DSH rc.6 boot manifest/client.js 接缝通过；
- [x] 真实表单登录并导航到 DSH 首页；
- [x] relay TLS termination → gateway → AEAD RPC 通过；
- [x] 真实运行时 UI 中“远程访问”可见；
- [x] 同一登录会话浏览器侧 `/api/remote-gateway/state` 返回 HTTP 200 和 JSON。

**当前状态：验收通过。** 截至 2026-08-22 收尾：记住设备恢复链、手机布局、手机底部统计栏/统计行压缩与同标签页刷新踢回等修复均已落地，开源准备与全仓改名已完成（源码已提交、GitHub 仓库已建、首推与 npm 发布待授权/待注册）；全量 `npm test` **303/304**（19 套件，1 skipped）通过，`npm run test:protocol` 41/41、`npm run pack:smoke` 通过。
