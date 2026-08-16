# Changelog

本项目的所有显著变更都会记录在此文件中。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。语言为中文（对外文档中文原则）。

## [0.1.0] - 2026-08-16（未发布）

> **未发布**：本项目当前以本地安装为主（`npm pack` + `dsh plugin add`），尚未发布到 npm（发布步骤见 README「发布」一节）。
> 本版本自零开始完整实施 v8 方案（PLAN.md v8）+ v9 加密后端方案（PLAN.md v9 波1/波2 已实施，波3 审查文档进行中），此前**无任何发布历史**，[0.1.0] 为当前唯一版本节。
> 对应提交：`7931954`（v8 波2 五模块）→ `f06a55c`（v8 波3 审查修复 + tls:auto）→ `fcc1cd0`（v8 P0 处置）→ `560ff85`（v8 波4 文档/基准收尾）→ `36909d6`（v9 波1 引擎层）→ `421f67e`（v9 波2 消费方），另含实施前期存量编译修复。
> 测试：119/119 全绿（protocol / engine / config / verifier / challenge / ratelimit / integration / tls）。

### 波1：存量编译修复（实施前期）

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
