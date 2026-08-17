# DSH 远程网关插件（@name/remote-my-dsh）实施计划

> **当前批次审查修正（醒目标注）**：历史章节中的“token 永不上线”仅指登录 proof/网络链路，不代表管理员 token 不落盘。当前实现会将管理员 token 明文写入受限 `gateway.yml`；CLI 与 loopback 设置 API 可读取。默认 `token: auto` 首次物化后复用，只有 rotate 换 token；CLI rotate/disable 依赖 watcher 通常 ≤30s 才影响运行中会话，面板端点可即时执行。
> **当前验收状态（醒目标注）**：自动化测试与构建验收已完成；已在 DSH `0.1.0-rc.6` 真实验证官方 loader 生成的 boot manifest（`__DSH_BOOT__`）及客户端 `/plugins/<id>/client.js` 加载接缝。**浏览器登录尚未宣称完成，IAB 交互仍待继续**；relay 拓扑验收也尚未完成。不应表述为“全部完成”。历史章节中的完成标记保留作为当时记录，以上述当前状态为准。
> 目标 DSH 版本：0.1.0-rc.6（本机已装于 `D:\npm-global\node_modules\@deepseek-ai\dsh`，2026-08 复核版本一致）
> 包名：`@name/remote-my-dsh`（占位个人 scope，发布前可改）
> 实施状态：自动化实现、构建与测试已完成；已在 DSH `0.1.0-rc.6` 真实验证 boot manifest（`__DSH_BOOT__`）与客户端 `/plugins/<id>/client.js` 接缝；不宣称浏览器登录已完成，IAB 交互仍待继续，relay 现场验收待完成。v9 代码波次已实施，本 PLAN 其余章节（v1–v8）为历史决策与 v8 基线记录；v9 现状以本段 + CHANGELOG + README 为准

## v9 修订要点（2026-08，加密后端统一方案——三波全部实施完成）

> **状态（历史实施记录，当前验收以文档顶部醒目标注为准）**：本方案已于 2026-08 会话末尾与用户确认并批准，代码三波已完成；自动化测试/构建完成，且已在 DSH `0.1.0-rc.6` 真实验证 boot manifest（`__DSH_BOOT__`）与客户端 `/plugins/<id>/client.js` 加载接缝；浏览器登录未完成，IAB 交互仍待继续，relay 现场验收待完成。逐项实施结果：
> - ✅ 波1 引擎层（`36909d6`）：noble 依赖 + 双引擎层 + ChaCha 切换 + KDF 档位 + 构建改造，engine.test.js 双引擎一致性（RFC 8439 A.5），测试 116/116。
> - ✅ 波2 消费方（`421f67e`）：删 P0 探测与 fail-loud、登录 KDF 移 Web Worker、token 档位 100k 接线（`effectiveIterations()`）、WEB_FILES/路由更新、面板 300k 文案，测试 119/119 全绿。
> - ✅ 波3（审查 + 文档，`282fd87` + `586074b`）：定向 + 总审查双闭环完成——修复 `effectiveIterations` 判据（`isRandomToken` 形态识别，解决物化 token 后档位回落/毒配置拒启/enable 护栏误杀会话三联动）与远端攻击面 B1/M1-M4（WS 帧长上限与崩溃防护、`/api/rpc` 帧头预鉴权与前缀 deny、resume 限流 + 会话容量上限、Set-Cookie 数组直传）及次要加固；新增 `tests/security.test.js`（9 条），测试 135/135 全绿；文档 README/CHANGELOG/BENCHMARK 收尾。

### 1. 背景

- **真机验证结论（P0，fcc1cd0；v9 已解除）**：v8 期间实测非回环 IP 明文 HTTP（`http://<LAN IP>:3443`）下浏览器按 Secure Contexts 规范禁用 WebCrypto（`crypto.subtle` 不可用），登录握手与数据面均无法工作。**v9 已消除该限制**——noble 引擎任意源可用，明文 LAN HTTP 可直接登录与加密（P0 fail-loud 探测已删）。
- **浏览器 WebCrypto 另缺 ChaCha20-Poly1305 原语**：v6 曾因此否决该算法可配（§11 有行，本方案反转该否决，见 D25）。
- **方案走向**：既有形态为「WebCrypto + 自研薄协议层」；本方案改「已验证第三方库（noble 家族）作为浏览器统一加密引擎」+「服务端 node:crypto 原生」两条轨道（语义一致），并顺带解除 P0 平台限制。

### 2. 方案内容（实施契约，波1/波2 已完成）

1. **浏览器统一加密引擎 = noble 家族**：`@noble/hashes`（PBKDF2 / HKDF / SHA-256）+ `@noble/ciphers`（ChaCha20-Poly1305）+ `@noble/curves`（P-256 ECDH）作为浏览器侧唯一加密实现；登录与数据面全部改走 noble，**移除对 WebCrypto 的运行依赖**。—— ✅ 已实施（`src/protocol/engines/browser-engine.js`，`engine.test.js` 双引擎一致性）
2. **服务端保持 node:crypto 原生**：协议原语（PBKDF2 / ChaCha20-Poly1305 / HKDF / ECDH）由 Node 原生实现提供，不引入 noble（原生实现性能更好、无浏览器限制）。—— ✅ 已实施（`src/protocol/engines/node-engine.js`）
3. **数据面 AEAD：AES-256-GCM → ChaCha20-Poly1305（RFC 8439）**：帧格式同构——帧头 `sessionId + 方向标识 + seq`，没有版本字段；nonce 由 seq 计数器派生，方向子密钥 Ks_c2s / Ks_s2c、padding 语义、明文头白名单不变，仅算法/实现隔离；`PROTOCOL_VERSION = 2` 是实现常量，不是帧头字段。业务 payload 的 `v: 1` 是另一层业务信封版本，不能混淆。—— ✅ 已实施
4. **KDF 分模式降档**：随机 token 模式默认迭代 600k → **100k**（32B 随机值无字典攻击面，noble 纯 JS PBKDF2 下降档明显省时）；自定义口令模式**保持 600k**（离线暴力面不变，强度不降）；口令模式配置硬校验下限 100k → **300k**（防纯 JS 实现下过度降档把口令模式裸奔）。—— ✅ 已实施（`PBKDF2_ITERATIONS_TOKEN=100k` / `DEFAULT=600k` / `MIN=300k`，config `effectiveIterations()` 接线）
5. **删除 P0 fail-loud 探测**：noble 不依赖平台 WebCrypto、任何上下文可用——删除 login.js 模块加载探测、transport.ts 安装前探测与提示条、login.html `#crypto-block` 引导区块；局域网明文 HTTP 可直接登录与使用数据面。—— ✅ 已实施（波2；明文 LAN HTTP 不再依赖 crypto.subtle）
6. **「非导出 CryptoKey」降级（文档明示）**：WebCrypto 的不可导出是平台强制；noble 密钥为 JS 字节（Uint8Array），无平台级非导出约束——威胁模型 §5.3 XSS 行措辞由「可用不可偷」改为「可用且可偷（JS 字节）」；缓解手段保持：严格 CSP + 密钥最小作用域 + sessionStorage 默认存储（D19）+ 引导脚本与数据面分离。—— ✅ 已实施并明示（§5.3 XSS 行措辞已改）
7. **登录 KDF 放 Web Worker**：PBKDF2 长迭代不阻塞主线程 UI（口令 600k 场景尤为重要）。—— ✅ 已实施（`src/web/login-worker.js` + `/remote/login-worker.js`，worker 不可用/超时回退主线程）
8. **构建双 bundle**：客户端模块 bundle（数据面包装 + 设置面板）与登录页 bundle（登录握手逻辑）均经 esbuild 构建（`__ModuleLoader__.load` 格式、外部化 seed 词）；登录页逻辑不再以手写浏览器 JS 分发。—— ✅ 已实施（build-login.mjs / build-worker.mjs / build-client.mjs）
9. **性能预期**（不设硬指标，以 benchmarks/BENCHMARK.md 本机为基线；波3 已复测，见报告 v9 双引擎版）：ChaCha20-Poly1305 无 AES-NI 硬件加速，帧往返 / 大文件分帧吞吐预期与 AES-GCM 同一数量级（v8 基线：1KB 单并发 104.61µs/往返、64MB 分帧 759.10ms / 84.31MB/s）；PBKDF2 纯 JS 实现按迭代档位近似线性估算（随机 token 100k ≈ 600k 的 1/6；口令 600k 与现状相当或略慢）。
10. **验收标准**（自动化实现与测试完成；真实验收待完成）：
    - 帧编解码结构逐字段同构：协议测试夹具中 v2 与 v1 仅算法与 PROTOCOL_VERSION 不同，其余（头字段/方向子密钥/seq/nonce/padding）一致；—— ✅ protocol.test.js
    - 版本隔离：PROTOCOL_VERSION 1 帧以 v2 实现解密必失败（反向同理）；—— ✅ protocol.test.js「v1 帧 v2 拒解」
    - 明文 LAN HTTP 端到端登录 + 数据面全流程可用：不再依赖 crypto.subtle（noble 任意源可用），P0 fail-loud 探测已删；—— ✅ 波2 代码与文档层面达成；真机浏览器验证为波3 建议项（与 §9 兼容清单合并）
    - 档位生效：随机 token 模式默认 100k 登录完成；自定义口令模式 600k 不变；口令模式 `iterations: 300000` 以下配置被拒（网关启动 + CLI `enable` 双路径）；—— ✅ config.test.js +18 档位/下限 + integration 口令闭环
    - Web Worker：600k 口令登录不冻结主线程（UI 保持可交互）；—— ✅ login-worker.js + 主线程回退兜底（真机交互体验为波3 建议项）
    - 双 bundle 经官方加载器（dsh.client 与登录页两条入口）均正常加载执行；—— ✅ esbuild 双 bundle + WEB_FILES 路由
    - 无残留：P0 探测相关代码与文档全部移除，无引用；—— ✅ `grep -rn "crypto.subtle\|secure context" src/` 无运行时代码残留（历史文档保留并加注，见 README/CHANGELOG 扫尾）
    - 全量测试（116 波1 → 119 波2 → 135 波3）全绿。—— ✅ 135/135 全绿

### 3. 实施波次（代码与自动化测试完成；真实浏览器/真实 DSH loader/relay 验收待完成）

- ✅ **波1 引擎层**（`36909d6`，已完成）：引入 noble 依赖；protocol/core.js 算法切换 + PROTOCOL_VERSION 2；KDF 档位实现与硬校验（300k）；登录页 / 客户端 esbuild 双 bundle 构建改造（含登录页 bundle 与 Web Worker）。测试 116/116。
- ✅ **波2 消费方**（`421f67e`，已完成）：login.js / transport.ts / proxy.ts 等消费方切换新引擎；删除 P0 探测与 fail-loud 引导；token 档位 100k / 面板文案 300k；WEB_FILES 与 /remote 路由更新；威胁模型 §5.3 XSS 行已改。测试 116 → 119。
- ✅ **波3 审查与文档**（`282fd87` + `586074b`，已完成）：定向 + 总审查双闭环（修复 `isRandomToken` 判据与 B1/M1-M4 攻击面，见上状态块）；`tests/security.test.js` 新增 9 条；性能基准复测（`benchmarks/BENCHMARK.md` v9 双引擎版）；README P0 平台限制节修订、CHANGELOG 与 PLAN v9 节点级回填。测试 119 → 135。

## v2 修订要点（2026-08）

1. **验证器改为 pepper 加密存储**：原方案存储的"验证器"实为会话密钥本身，数据库泄露即可登录（与决策 D2/D7 自相矛盾）；现为 V = AES-GCM(pepper, k)，pepper 与验证器分离存放，库泄露（无 pepper）不构成登录能力。
2. **登录防重放**：challenge 一次性（校验一次即作废）+ 短 TTL（60s）+ 登录成功后轮换 sessionId（防会话固定）。登录发生在加密层建立之前，proof 在链路上可见，一次性 challenge 是防被动重放的关键。
3. **token 双模式**：默认随机 32B（不依赖 KDF 拉伸），可选自定义口令（必须保持高强度拉伸 + 限流）。
4. **seq 会话级延续**：序号跨 WS 重连延续、方向独立、窗口去重，防旧帧跨连接重放；nonce 由 seq 派生计数器生成，禁止随机 nonce。
5. **HTTP 明文头白名单**：仅 content-type/content-length/transfer-encoding 等框架必需项明文，其余语义头一律进 AEAD 密文体，客户端重建 Response。
6. **会话策略**：默认"浏览器使用期 + 12h 宽限"（可配），可选固定时长模式。
7. **自签证书转正**：默认不装证书、零警告不再是目标；远程无中转服务器的安全访问，`tls: auto` + 可选装根证书（`dsh-remote ca`）是受支持路径。
8. **Windows 防火墙例外**：首启监听局域网口会触发系统防火墙询问，插件打印提示引导放行一次；OS 强制行为，属"零步骤"承诺的例外。
9. **relay 场景验收待定**：本期先交付配置模板与文档，实际验收与否后续决定。

## v3 修订要点（2026-08，DSH 对接与兼容性设计）

1. **对接面核实**：基于本机 rc.6 源码逐条核实 webServer 服务契约、/api 信任围栏、profile 插件安装流与客户端传输层（见 §4.2）。
2. **修正一处事实**：客户端"主通道"实为"上行 HTTP fetch（JSON 信封）+ 下行 WS 事件流（/api/events.mux、/api/events.host）"；原"主通道是 WebSocket"表述不准确。
3. **网关反代必须改写 Host/Origin** 为 `127.0.0.1:<内层端口>`，否则 /api 围栏拒绝（见 §4.2 围栏语义）。
4. **客户端加密插件改走网关侧 index.html 重写注入**（首选），不依赖官方 dsh.client 客户端图谱，收敛兼容面。
5. **CLI 改伴侣二进制**：DSH 命令行无第三方扩展点，`dsh remote` 子命令不可行，改 `dsh-remote`（见 §7）。

## v4 修订要点（2026-08，官方规范核对 + 决策确认）

1. **核对官方插件开发规范**（docs/development.md、adding-a-package、extension-cookbook、client-modules、architecture），符合性结论见 §4.5。
2. **三项决策确认**：① 客户端加密插件 = 网关侧 index.html 重写注入（官方 dsh.client 机制仅备选）② 反代 Host/Origin 改写为回环（远程会话可用设置/凭据）③ 包名用个人 npm scope，不占官方 scope。
3. **插件形态对齐官方规范**：标准 `{ name, inject, apply, Config }` 插件包；角色命名符合官方 `Gateway` 角色定义（"适配进程/网络/RPC/API 边界"）。

## v5 修订要点（2026-08，架构审查修订）

1. **数据面加密取代"全量密文"承诺（D12）**：浏览器原生资源加载（script/link/img/ES module）无法被 JS 包装层拦截，且明文 HTTP 下 Service Worker 不可注册——零证书下全量 AEAD 不可行。静态资产（公开代码）明文走认证反代，/api 与 WS 事件流全 AEAD；SPA 的"后续页面"内容全部经数据面到达，已在加密内。字面"全量密文" = 开 TLS（既有路径）。
2. **会话绑定 = Ks 持有即认证（D13）**：帧头携带 sessionId，数据面每帧必须可解、解不开即拒；cookie 降级为登录引导、不承载身份——被动嗅探者录下明文 cookie 无法劫持数据面；多标签页各自独立会话互不干扰。
3. **relay 场景自加密保持开启（D12）**：D1"TLS 开则让位"限定为"TLS 在网关自身终结时"；relay 拓扑 AEAD 端到端（客户端↔网关）+ TLS 只护客户端↔中转，中转 VM 全程只见密文。
4. **限流改失败退避不硬锁（D14）**：共享出口 IP（relay）下"5 次锁 15 分钟"= 攻击者打错几次锁死全体；改指数退避（1s→2s→4s…，上限可配）。
5. **密钥连续性 TOFU 指纹（D15）**：登录页内嵌服务器身份指纹，首次登录记住、之后不一致即警告拒登——零证书路径下唯一能防"第二次起的主动 MITM"的软件手段（首次无法防，需用户在场比对指纹短码）。
6. **帧填充可配（D16）**：固定块大小抹平长度/时序元数据，默认 off。
7. **补协议规格悬空项**：密钥轮换机制、网关重启语义、token 轮换杀死会话、seq 窗口定义、首屏引导时序、内层 Set-Cookie HttpOnly 边界、密钥分离（kp/Ks）、算法可选（AES-GCM/ChaCha20-Poly1305）、严格 CSP；威胁模型补 XSS/会话劫持/静态资产行。

## v6 修订要点（2026-08，网络安全审查）

1. **ECDHE 前向保密（D17）**：登录时双方各生成一次性 P-256 密钥对，公钥明文交换，`Ks = HKDF(k ‖ ECDH(g^ab), …)`；一次性私钥用完即弃。录流量 + 日后窃取 token/pepper 无法回解历史会话。
2. **TOFU 改签名清单（D15 修正，修 A1 漏洞）**：静态指纹比对无证明力（F 公开可抄进假页）。改为：服务器身份私钥对「资产清单 + 版本号 + 新鲜 nonce」签名，客户端用记住的公钥验签 + SRI 强校验资产；覆盖登录页/引导/应用 JS 全链，防版本回退。第二次起任何脚本篡改可检测；首次仍需比对短码或 TLS。
3. **请求行入密文体（D18，默认开启）**：数据面统一打通用路径（如 POST /api/rpc），真实 method+path+语义头进 AEAD 体；监控/DPI 不见 /api/settings/credentials 这类动作路径。包装层已全量接管请求重建，实现极廉价。
4. **Ks 派生 salt 明文化（修 A2 悬空项）**：每次登录服务端生成随机 salt 随响应明文下发（公开随机无妨），杜绝"同 token 跨会话 Ks 不变 + seq 从 0 重计"导致的 GCM nonce 跨会话复用。
5. **密钥轮换改链式派生**：`Ks' = HKDF(Ks, server_random)`，不再回到 k--轮换后仍是 ECDHE 后代密钥，前向保密不被轮换悄悄破坏。
6. **一致性修正**：§7 relay 示例与 §3 relay 行更正为"网关侧 `tls: off`+`crypto: on`，证书在中转终结"（网关持证书 = 直连公网拓扑，才轮到 crypto 让位）；阶段 1 漏改的"5 次/15 分钟"改为 D14 指数退避；删除 ChaCha20-Poly1305 可配项（浏览器 WebCrypto 无此原语，引入 JS/WASM 库违反原则 5）；"静态资产明文走认证反代"更正为"cookie 授权（公开代码，泄露无损）"。
7. **资源与稳健性加固**：未认证面资源上限（challenge 表上限 + TTL 清扫、并发登录上限、挂起 upgrade 超时 destroy）；MAC 失败断开该连接不杀会话（防注入垃圾帧谋杀会话）；/login 与引导资源 `cache-control: no-store`；seam-probe 加"内层绑定必须回环"断言；Ks 用非导出 CryptoKey + IndexedDB 持久化（XSS 能用不能偷，F5 免重登）；中转场景 knownProxy 缺配时退避退化写入 relay 模板文档。
8. **威胁模型补行**：自定义口令模式离线暴力面（600k 拉伸是缓解不是消除；随机 32B token 无此面）；v6 起补"录流量 + 日后窃取凭据"已被 ECDHE 阻断（v5 之前设计存在此面）。

## v7 修订要点（2026-08，第二轮安全审查）

1. **移除 TOFU 签名清单（D15 改判）**：明文 HTTP 下页面内验签代码自身经同通道加载、可被在路攻击者连同整页一起替换（明文源无 Service Worker、无证书锚点），"第二次起可检测"不可兑现、对真正攻击者零约束力；数据面安全由 k+ECDHE 绑定自护（全程中继亦不可读），页面级 MITM 边界改为诚实声明：要防 = TLS。
2. **Ks 持久化改 sessionStorage 默认（修静默劫持面）**：IndexedDB 属"源"级存储，在路攻击者冒充同源页面可直接**调用**非导出 Ks（非导出只防"偷"不防"用"）——已登录用户刷新一次页面即被静默冒用会话、无需 token、无警告；改 sessionStorage（同标签页 F5 免重登、关标签即失效）+ 可选"记住此设备"（IndexedDB，文档明示剩余风险）。
3. **恢复握手与子会话（新增）**：服务"记住此设备"的多标签共享——Ks_tab = HKDF(Ks, "resume" ‖ tab_nonce ‖ server_random)，子会话独立 sessionId/seq/方向子密钥，随主会话联动失效；录下恢复握手的攻击者无 Ks 不能派生 Ks_tab，不构成冒用面。
4. **`tls: auto` 自签不再让位（仅 `tls: path` 真证书让位）**：未装根证书的自签 TLS 只加密不认证，让位 = 丢掉 token+ECDHE 这个唯一抗主动 MITM 绑定；自签场景双层 AES-GCM（硬件加速）开销可接受。
5. **方向子密钥（关键规格修正）**：Ks_c2s / Ks_s2c = HKDF(Ks, dir) + 计数器 nonce——原规格若两方向共用 Ks 且 nonce=seq 计数器，双方各从 0 计数会产生同 (key, nonce) 的 GCM 复用，属灾难级漏洞。
6. **proof 内客户端 ECDH 公钥为权威**：POST 外层不再携带公钥副本（或仅冗余、不一致即拒），消除传输层置换外层公钥的歧义；challenge 作废时连同服务器一次性 ECDH 私钥一并销毁。
7. **`crypto: off` 认证规格补全**：该模式数据面退化为 HttpOnly + SameSite=Strict 会话 cookie 认证（含 WS upgrade），消除 D8（可关自加密）与 D13（Ks 即认证）在该模式下的矛盾悬空。
8. **规格与加固杂项**：密钥确认帧（登录后服务器立即下发首个 Ks 帧，客户端验证通过前不发业务数据）；轮换帧须在旧 Ks 下验证通过才切换；sessionId ≥128-bit CSPRNG 熵；k‖ss 定长拼接说明；D18 的 WS upgrade 时序（首帧解出真实路径后再升级内层）；PBKDF2 迭代下限硬校验（100k）；安全响应头（nosniff / no-referrer / frame-ancestors）；登录页 JS 外链化（与 CSP 禁内联一致）；no-store 范围明确；`dsh remote ca` 笔误修正。
9. **威胁模型修正**：新增"主动 MITM 全程中继：数据面不可读"行；页面级 MITM（含第二次起）从"⚠️ 可检测"改为"❌ 不防"（原措辞是不可兑现的承诺）；XSS 行补 sessionStorage 窗口收窄。

## v8 修订要点（2026-08，设置入口与"完全跟随 DSH"对接）

1. **设置入口（新增需求）**：DSH 设置界面注册"远程访问"分区（官方 `settings.section` 插槽），外观与 DSH 原生设置页一致；面板含：启用开关、访问地址与二维码、token 查看/轮换/禁用、加密模式（crypto）、TLS、监听端口、会话策略、padding、allowIps、knownProxy、PBKDF2 迭代数。
2. **客户端加载机制反转（v4 决策改判）**：数据面加密包装从"网关 index.html 重写注入"改为**官方 dsh.client 客户端模块机制**（package.json 声明 `dsh.client` + `exports["./client"]` + `__ModuleLoader__.load` 构建格式，esbuild 外部化 react/cordis 等 seed 词）——插件完全跟随 DSH：随 `dsh plugin add` 安装、随 DSH 启动经官方引导图加载、经网关访问时自动包装数据面、本机直连回环时自动不包装（探测网关会话区分两种路径）；删除 index.html 注入方案（少一个注入面）。注：rc.6 官方设置数据通道有 namespace 白名单（`settings-not-exposed`），配置面板**不**借用官方设置读写，走自建 API（下条）。
3. **配置通道**：设置面板 ↔ 插件自建 API（在 webServer 注册 `/api/remote-gateway/*` 路由；本机直连=回环可达，远程经网关=数据面 AEAD 加密保护）↔ `gateway.yml`（与 CLI 共用同一文件）。不依赖官方设置白名单、不依赖未经实测的第三方 Typert Remote 自动挂载。
4. **连接 UI 风格 = DSH 设计系统**：登录页/引导页复制官方设计令牌（`dsh-client-ui-theme/lib/styles/` 的 design-platform.css / base.css / gradient-shadow-text.css，约 330 行）为自有 `tokens.css`；页面骨架照官方启动屏 BootScreen（全屏居中卡片 + wordmark）；明暗主题跟随系统（`body[data-ds-dark-theme]` + `prefers-color-scheme`，与官方机制一致）；文案 zh/en 跟随浏览器语言、中文兜底（与 DSH locale 规则一致）；手机适配（单列居中、max-width 480px、44px 触控目标）。
5. **默认内网场景**：安装 → DSH 设置里启用（生成 token 展示二维码）→ 局域网访问 `http://<本机IP>:3443` → DSH 风格登录页 → 鉴权完毕整个 DSH Web UI 映射过来（反代 + 数据面加密）。
6. **生效语义（v8 用户确认：尽量热生效）**：监听端口 / TLS / crypto / padding 等项支持**热重载**（重建网关监听器，切换失败回滚旧监听；crypto/TLS 切换时杀全部会话防模式混用；token 轮换/禁用立即杀全部活跃会话，验证器指纹监视）；无法热生效的项（如 seam-probe 契约断言）面板提示重启；CLI 与设置面板共用 gateway.yml，CLI 改动下次启动生效（token 类除外）。
7. **新增风险**：官方客户端模块构建格式需自行复刻（esbuild 外部化 seed 词）；dsh.client 加载时序需阶段 0 实测（结论预期：官方引导图先于应用数据面请求加载 client.js，机制确定，见 §4.2 对接事实）；`/plugins/<id>/client.js` 经网关反代可达（静态资产路径，无额外处理）。
8. **产品周期决策（2026-08 用户确认 4 项）**：① 访问凭据 = **单 token 管理员制**（多 token 多人分发列为后续演进，验证器存储结构预留扩展、文档注明）；② 审计日志**轮转**（默认单文件 10MB 上限、超出轮转保留 3 份历史，大小/份数可配）；③ 分发 = **本地安装为主**（`dsh plugin add` 本地产物），文档提供 npm publish 步骤（发布前换真实个人 scope）；④ 阶段 3 **附带简单性能基准**（并发请求吞吐、大文件分帧耗时、PBKDF2 600k 低端设备耗时估算），不设硬指标。

---

## 1. 背景与目标

给 DeepSeek Harness 的 Web UI（`dsh --profile web`）做一个远程访问网关插件，覆盖：内网直连、公司大内网（网络半可信）、家庭 IPv6 外出访问、有中转服务器+域名的公网访问。插件**完全跟随 DSH**：随 DSH 安装、随 DSH 启停、在 DSH 设置界面内提供配置入口；基础配置后默认工作在内网，远程访问时鉴权完毕后将 DSH 的整个 Web UI 映射过来（连接界面与 DSH 视觉风格一致）。

给 DeepSeek Harness 的 Web UI（`dsh --profile web`）做一个远程访问网关插件，覆盖：内网直连、公司大内网（网络半可信）、家庭 IPv6 外出访问、有中转服务器+域名的公网访问。

**硬性设计原则（优先级从高到低）：**

1. **默认开箱即用（默认零步骤）**：装上即用；默认不装证书、不改浏览器设置、不生成密钥。例外：远程无中转服务器的安全访问，允许可选安装根证书（`tls: auto` + `dsh-remote ca` 导出），是用户可接受项而非默认承诺；**零警告不是目标**。
2. **加密至少一层、避免无意义叠加**：自加密是内置一等公民，默认开启；仅当**可验证的** TLS（真证书 `tls: path`）在网关自身终结时让位；`tls: auto` 自签（未装根证书 = 只加密不认证）与 relay 拓扑（TLS 在中转终结）不视为可验证层，自加密保持开启（v7）。
3. **token 认证永远在**：无论哪一层加密，token 挑战-应答认证、限流、会话、审计固定开启。
4. **内层 dsh web 永远绑 127.0.0.1**：网关是唯一对外入口。
5. **零自定义密码学原语**：只用审计过的原语（PBKDF2 / AES-GCM / HKDF），自研的只是"薄协议层"，且必须有完整测试。（v9 修订：引擎实现可用已验证第三方库（WebCrypto 或 noble 家族），自研仍只做薄协议层；算法清单改为 PBKDF2 / ChaCha20-Poly1305 / HKDF（v9 已实施））

**插件的定位**：穿透工具（FRP 等）只解决"通"，本插件解决"安全 + 认证 + 会话 + 审计 + 移动端适配"这最后一公里。

---

## 2. 设计决策记录

| # | 决策 | 理由 |
|---|---|---|
| D1 | 内置自加密层，`crypto: auto` 默认开启；仅 **`tls: path` 真证书在网关自身终结**时让位；`tls: auto` 自签与 relay 拓扑（TLS 在中转终结）下保持开启（v7 收紧） | 公司大内网的真实威胁是被动监控（抓包/DPI/日志），自加密正好防这个；未装根证书的自签 TLS 只加密不认证、relay 的 TLS 不在网关终结——都不构成可验证的加密层，让位即丢掉 token+ECDHE 唯一抗主动 MITM 绑定；自签场景双层 AES-GCM（硬件加速）开销可接受，且该场景罕见 |
| D2 | 登录采用**挑战-应答**，token proof 不上线（**历史措辞“token 永不上线”不表示 token 不落盘；当前管理员 token 明文保存在受限 gateway.yml，见文档顶部醒目标注**）；验证器为 pepper 加密存储的派生密钥（pepper 隔离在配置/系统钥匙串） | 满足"token 不明文传输"；存储泄露（无 pepper）也不构成登录能力 |
| D3 | 自加密在**浏览器 WebCrypto** 里实现，不依赖 App（v9 修订注【已实施】：浏览器实现已切换为 noble 纯 JS 引擎，见 D24；"不依赖 App"结论不变且进一步扩到任意安全上下文） | 电脑网页环境（无 App、不装 CA）也能安全访问；App 降级为可选增强 |
| D4 | 默认不要求安装信任证书（CA）；远程无中转访问场景，可选安装（`tls: auto` + `dsh-remote ca`） | 默认开箱即用；需要真 TLS 且无中转服务器时，自签 + 可选 CA 是可接受路径（2026-08 确认，"零警告"不是目标） |
| D5 | 服务器转发（FRP 等）是**拓扑不是模式**，插件不做转发代码 | 转发对上层透明，只是客户端连到哪里的问题 |
| D6 | 自加密挡被动嗅探/监控，**不承诺**防主动中间人注入；该边界需主动注入的威胁上 TLS | 诚实声明边界，不假装自加密万能 |
| D7 | 验证器 = pepper 加密的派生密钥；服务端持有解密 proof 的能力，但 pepper 与验证器分离存放，存储泄露不足登录 | 纯"比对型"验证器无法支撑挑战-应答（服务器必须能验证 proof）；pepper 隔离实现"泄露不可用"（v2 修正） |
| D8 | 内网可信场景下自加密依然默认开（无感），但允许 `crypto: off` 减负 | 默认安全，用户可显式降级 |
| D9 | token 双模式：默认随机 32B；可选自定义口令（低强度，必须保持高强度 KDF 拉伸 + 限流） | 兼顾安全默认与用户习惯；随机 token 无字典攻击面，不依赖拉伸（v2 新增） |
| D10 | 会话默认"浏览器使用期 + 12h 宽限"，可配固定时长模式 | 兼顾便利与泄露窗口（v2 新增） |
| D11 | Windows 防火墙首启放行提示 | OS 强制行为，插件无法代码绕过；属"零步骤"承诺的例外（v2 新增） |
| D12 | 数据面加密：静态资产（公开代码）经 cookie 授权反代（v6 更正授权语义），/api 与 WS 事件流全 AEAD；relay 拓扑自加密保持开启 | 浏览器原生加载无法被 JS 包装层拦截、明文 HTTP 下 SW 不可注册，零证书下全量 AEAD 不可行（v5 审查修正）；静态资产为公开代码，cookie 授权泄露无损（v6） |
| D13 | 会话绑定 = Ks 持有即认证：帧头带 sessionId，数据面每帧必须可解，解不开即拒；cookie 仅作登录引导 | 明文 cookie 可被被动嗅探者劫持已认证通道；"一 cookie 一会话"导致多标签页互顶（v5 审查修正） |
| D14 | 登录限流改失败退避不硬锁（指数退避，上限可配） | 共享出口 IP（relay）下硬锁 = 攻击者打错几次锁死全体用户（v5 审查修正） |
| D15 | **不做页面级 TOFU/完整性检测**（v7 改判移除；v5 引入、v6 曾改为签名清单） | 明文 HTTP 下页面内验签代码自身经同通道加载，可被在路攻击者连同整页一起替换（明文源无 Service Worker、无证书锚点），任何"第二次起可检测"承诺不可兑现；静态指纹与签名清单均无证明力（签名可原样转发）；数据面安全由 k+ECDHE 绑定自护（全程中继亦不可读），不依赖页面完整性；页面级 MITM 边界诚实声明：要防 = TLS |
| D16 | 帧填充（padding）可配：固定块大小抹平长度/时序元数据，默认 off | 敏感场景带宽换隐私；默认不牺牲带宽（v5 新增） |
| D17 | 登录握手加入一次性 ECDH（P-256）：`Ks = HKDF(k ‖ ECDH(g^ab), salt)`，双方公钥明文交换，私钥用完即弃（v6 新增） | 前向保密：录流量 + 日后窃取 token/pepper/验证器，均无法回解历史会话；WebCrypto 原生原语，仍是薄协议层（v9 修订注【已实施】：原语实现换为浏览器 noble / 网关 node-engine 双引擎，D24） |
| D18 | 请求行入密文体（默认开启）：数据面统一通用路径（POST /api/rpc），真实 method+path+语义头进 AEAD 体（v6 新增） | /api/settings/credentials 这类动作路径本身泄露用户行为，比内容更易被 DPI/策略引擎识别；包装层已全量接管请求重建，实现极廉价 |
| D19 | Ks 浏览器侧默认存 sessionStorage（同标签页 F5 免重登、关标签即失效）；可选"记住此设备"= IndexedDB 持久 Ks + 恢复握手派生子会话密钥（v7 新增） | IndexedDB 属"源"级存储，在路攻击者冒充同源页面可直接**调用**非导出 Ks（非导出只防"偷"不防"用"），已登录用户刷新一次页面即被静默冒用会话且无警告；sessionStorage 把劫持窗口从"持久"缩到"标签页存活期"；"记住此设备"为显式 opt-in，恢复握手用一次性 server_random 派生 Ks_tab，录流量者无 Ks 不能派生、不构成冒用面 |
| D20 | 客户端面（数据面加密包装 + 设置入口）走**官方 dsh.client 客户端模块机制**（package.json `dsh.client` + `exports["./client"]` + `__ModuleLoader__.load` bundle，esbuild 外部化 seed 词）；删除网关 index.html 重写注入（v8 反转 v4 决策） | 设置入口需求使插件必须启用官方客户端模块机制；统一走官方机制后 index.html 注入成为多余注入面；会话探测（sessionStorage 有 Ks）自动区分直连/经网关两种路径，安全性等价（脚本均为登录后加载的公开代码，页面级 MITM 边界不变，见 §5.3）；官方机制升级兼容性列入回归面（§4.4） |
| D21 | 设置面板数据通道 = **自建 API**（webServer 注册 `/api/remote-gateway/*`）+ gateway.yml 存储（与 CLI 共用）；不借用官方设置读写，不依赖第三方 Typert Remote（v8） | rc.6 官方设置数据 API 有 namespace 白名单（`settings-not-exposed`，第三方不可用）；第三方 Typert Remote 自动挂载未经实测；自建 API 安全边界清晰：本机直连=回环可信，远程=数据面 AEAD 保护 |
| D22 | 连接 UI（登录页/设置面板）= **DSH 设计系统**：复制官方设计令牌为自有 tokens.css + BootScreen 骨架 + 明暗主题跟随系统 + zh/en 文案（v8） | 用户要求连接 UI 与 DSH 风格一致；不引用官方构建产物 css（哈希文件名升级失效）；登录页品牌元素用中性字标（不用官方 HARNESS/鲸鱼，v8 用户确认） |
| D23 | 配置生效语义：端口 / TLS / crypto / padding 等支持**热重载**（重建网关监听器、失败回滚、crypto/TLS 切换杀全部会话）；token 轮换/禁用立即杀会话（v8 用户确认"尽量热生效"） | 设置面板改动不必重启 DSH；热重载风险列入 §10（risk 20） |
| D24 | 浏览器加密引擎统一为 **noble 家族**（@noble/hashes + @noble/ciphers + @noble/curves），服务端保持 node:crypto 原生（v9 新增，**已实施**，波1 `36909d6`） | 真机验证：非回环明文 HTTP 下浏览器 WebCrypto 不可用（P0）；noble 家族经独立审计、纯 JS 无原生依赖、任何上下文可用，且补齐 PBKDF2 / ChaCha20-Poly1305 / HKDF / P-256 ECDH 全部所需原语；统一引擎消除"WebCrypto + 第三方库"双轨与两套实现不一致风险；原则 5 修订为"引擎实现可用已验证第三方库"，自研仍只做薄协议层 |
| D25 | 数据面 AEAD **AES-256-GCM → ChaCha20-Poly1305**（RFC 8439），帧格式同构，PROTOCOL_VERSION 1→2（v9 新增，**已实施**，波1 `36909d6`） | v6 否决 ChaCha 的前提 = 浏览器 WebCrypto 无此原语、实现只能引入 JS/WASM 库（违反原则 5）；noble 引入后该前提消失——RFC 8439 标准原语 + 经审计实现 + 服务端 node:crypto 原生支持；帧头/方向子密钥/seq 计数器 nonce/padding 语义全部不变，仅算法与版本号切换，实施成本低 |
| D26 | KDF 分模式迭代档位：**随机 token 默认 100k、自定义口令保持 600k、口令模式配置硬校验下限 300k**（v9 新增，**已实施**，波2 `421f67e` 接线） | 随机 32B token 无字典攻击面、不依赖拉伸，noble 纯 JS PBKDF2 下降档明显省时（600k→100k）；自定义口令模式离线暴力面不变、保持 600k 高强度；硬线 100k→300k 防止纯 JS 实现下用户过度降档把口令模式裸奔 |

---

## 3. 功能场景矩阵

| 场景 | 配置 | 客户端 | 用户操作 |
|---|---|---|---|
| 内网直连 | 默认（crypto on） | 任意浏览器 | 装完即用 |
| 公司大内网（半可信） | 默认（crypto on） | 电脑浏览器 | 装完即用，token 与用户内容全程密文（数据面 AEAD），监控只见密文流（静态资产为公开代码） |
| 家庭 IPv6 在外访问 | 默认（crypto on）；可选 `tls: auto` + 装根证书 | 电脑浏览器或 App | 默认免证书免操作（crypto 保持开，v7：自签未装根证书不让位）；需抗主动 MITM 且无中转服务器时，可选装根证书（一次；装好后 `crypto: auto` 下自加密仍保持开启——网关无法感知各客户端是否已装根证书，需要减层时用户显式切 `crypto: off` 或 `tls: <path>`，v7） |
| 有中转服务器 + 域名 | 网关 `tls: off` + `crypto: on`（v6 更正：证书在中转侧终结，如 nginx/caddy + Let's Encrypt） | 任意浏览器 | 中转侧配真证书零警告；自加密保持开启（AEAD 端到端到家庭网关，中转只见密文；本期验收待定，先交付配置模板与文档） |

配置等价关系（一套代码，四个预设）：

```
gateway:
  profile: lan | intranet | ipv6 | relay   # 可选预设，等价于下面各项组合
  tls: off | auto | <证书路径>              # auto = 自签证书（远程无中转访问，配合 dsh-remote ca）
  crypto: auto | on | off                  # 默认 auto：仅 tls:<path> 真证书在网关终结时让位；tls:auto 自签（未装根证书=未验证）与 relay 拓扑保持开启（v7）
  token: auto | <自定义口令>                # auto = 首启生成 32B 随机值；自定义口令必须保持强度
  session: browser+12h | fixed:8h          # 默认浏览器使用期+12h 宽限；fixed 为固定时长（可配）
  padding: off | 4k | 16k                  # 帧填充抹平长度/时序元数据，默认 off
  allowIps: [...]                          # 可选 IP 白名单
  # token / 限流 / 会话 / WS 拦截 / 审计 —— 固定开启，不设开关
```

---

## 4. 总体架构

### 4.1 双插件架构

```
[浏览器]
  ├─ DSH Web App（React SPA，官方 dsh-web-app，不改一行）
  │    └─ 客户端面（官方 dsh.client 客户端模块，v8）
  │         ├─ 会话探测 + fetch/WS 的 AEAD 包装（经网关时）
  │         └─ 设置面板"远程访问"分区（DSH 设置界面内）
  └─ 登录页（网关自带，DSH 设计令牌风格，手机适配）
        │  （HTTP，明文传输层上跑挑战-应答 + 密钥确认帧）
        ▼
[本机] 网关插件 @name/remote-my-dsh（监听局域网口）
  ├─ /login      登录页 + 挑战-应答 + 验证器校验 + 限流 + 审计
  ├─ 解密代理    解 AEAD 帧 → 转发 → 加密响应（D18 通用路径）
  ├─ WS 拦截     升级请求同样校验会话（防绕过登录直连）
  ├─ TLS 终结    可选（tls: auto/path）
  └─ /api/remote-gateway/*  设置面板自建 API（v8）
        │  （127.0.0.1 明文回环，仅本机可见）
        ▼
[本机] 内层官方 dsh web（永远绑 127.0.0.1，原样不动）
```

### 4.2 已核实的对接事实（rc.6 源码，2026-08 逐条核实）

**插件与 profile 机制**

- DSH 是 Cordis 插件架构；profile = 有序 patch 层组合（bundle patch → profile 自己的 `cordis.patch.yml` → `--patch` 覆盖 → 用户层）。
- 插件安装流：`dsh plugin --profile web add <pkg>`（pnpm 装入 `$DSH_HOME/profiles/web`，默认 `~/.dsh`）；声明 `dsh.bundle.patch` 的包自动加入 bundle 层；普通插件在 profile 的 `cordis.patch.yml` 加一行 `{id, name, config}` 即挂载。
- 命令行：launcher（bin.js）只解析 `--profile/--patch/--dump-config` 与 `web`、`plugin` 子命令，其余参数原样交给树；web profile 的 `--host/--port/--trusted-host` 由 **web-startup 插件**（dsh-web-app/startup）私有 commander 程序解析，**拒绝 `--host 0.0.0.0`**（"would expose remote code execution to the network"）——印证"UI=远程代码执行"，认证层是唯一安全边界。**无第三方 CLI 扩展点**：外来参数直接报错退出。

**webServer 服务（dsh-host-webserver）**

- `register({kind:"exact"|"prefix", path, handler(req,res)})`：exact 表命中优先，否则最长前缀；重复路径抛错。
- `registerUpgrade({path, handler(req,socket,head)})`：upgrade 未命中任何路由直接 `socket.destroy()`——认证必须覆盖 upgrade，且网关必须在反代前拦截。
- `registerFallback(handler)`：单席位 SPA 兜底；`tapIndex(transform)`/`applyIndexTaps(html)`：index.html 变换钩子。
- `host`/`port` getter：port 为**实际绑定端口**（`--port 0` 时由 OS 分配）；纯 `node:http`，无内置 TLS。
- webServer 配置 schema 只允许 `127.0.0.1 | 0.0.0.0`；web profile 默认行：`host: 127.0.0.1`、`port: 3080`。
- 官方 0.0.0.0 绑定路径的真实语义：`resolveLanTrust` 把本机所有非内网 IPv4 写入 `webRuntime.trustedHosts`，/api 围栏直接放行——**官方"LAN 直连 = 匿名信任"**，这正是网关要补的认证缺口。

**/api 信任围栏（client-connection 的 `isTrustedApiRequest`）**

- 判定：Host 必须为回环（localhost/127.0.0.1/[::1]）或在 trustedHosts 中；`sec-fetch-site: cross-site` 拒绝；带 Origin 时 Origin 的 host 必须与 Host 完全一致（防 DNS 重绑定 + 跨站）。
- **推论：网关反代必须把 Host 与 Origin 改写成 `127.0.0.1:<内层端口>` 再转发**，围栏才放行；透传真实 Host/Origin 会被 403。若改用"把公共权威加入 trustedHosts"方案，则 /api 上 15 个特权方法（settings/credentials/agentPreset/host 对话框/llm.discoverModels 等）会保持钉死回环、远程不可用；而 Host 改写方案下这些方法对远程会话可见——**正确**，因为网关本身是认证层（围栏只是防重绑定，不是认证）。
- body 桥接缓冲上限 160MB（与内层一致），SSE 响应分块流式透传。

**客户端传输（dsh-client-connection）**

- 浏览器侧：上行 = `globalThis.fetch` POST JSON 信封 `{type:"client-request", rpcId, method, payload}` 到 `/api/<channel>/<endpoint>`；下行 = WebSocket 事件流 `/api/events.mux`、`/api/events.host`（**仅服务端→客户端**，客户端发消息被 close(1008)）。
- node 侧：在 webServer 注册 `/api` 前缀路由 + 两个 upgrade 路由，全部先过围栏（403 或 `rejectWebSocketUpgrade`）。
- 客户端插件机制（dsh-client-modules，v8 采用并核实）：`dsh.client` 三字段（`platform:"web"`、可选 `inject`[包名边]、可选 `immediately`），强制要求 `exports["./client"]`；node 半合成 `window.__DSH_BOOT__` = `{rev, entries:[{id:包名, url:"/plugins/<id>/client.js?rev=…", rev, inject?, immediately?}]}` 注入 index.html；`/plugins/<id>/client.js` 由 client-modules 的 webServer /plugins 路由服务（`cache-control: no-cache`）；浏览器半 `ClientModuleSystem`：bundle 以 `window.__ModuleLoader__.load({id, factory: (require) => …})` 注册，模块 exports 为 cordis 插件 `{apply(ctx), inject:[服务名]}`；加载先于应用挂载（loader.await + assertEntriesActive 后才渲染 UI）。
- 设置 UI 扩展点（v8 核实）：设置页为纯 slot 组合——`ctx.slots.inject("settings.section", () => ctx.slots.register({name:"settings.section", id, order, label, locale, children}, Component))` 注册设置分区（官方 settings-general/plugins 同机制）；另有 `settings.plugins.tab`（分区内页签）、`settings.general.item`（单行偏好项）等插槽；`dsh-client-schema-form` 为 node 侧 schema 再水合工具（seed 词，客户端 bundle 可 require 复用）；**官方设置数据 API 有 namespace 白名单**（`WEB_SETTINGS_NAMESPACES` 7 个，第三方 namespace 读写被拒 `settings-not-exposed`）——第三方设置数据通道须自建（v8，D21）。
- 设计令牌（v8 核实）：`dsh-client-ui-theme/lib/styles/` 的 design-platform.css（`body` 与 `body[data-ds-dark-theme]` 双主题令牌块）、base.css、gradient-shadow-text.css；主题切换 = `body[data-ds-dark-theme]` 属性 + `document.documentElement.style.colorScheme` + `prefers-color-scheme` 监听；品牌蓝 `--dsw-static-deepseek-500: rgb(65,118,230)`；DSH 无登录页（本地无账号体系），无第三方组件库，组件类名为 CSS Modules 哈希不可复用。

### 4.3 DSH 对接设计

```
[浏览器] ── LAN/公网 ──> [网关 dsh-remote-gateway（同进程，自有 node:http 监听）]
  ① /login 认证（挑战-应答 + 会话）
  ② 其余全部（/、/api/*、/plugins/*、WS upgrade）→ 会话校验 → 反代
     反代时：Host/Origin 改写为 127.0.0.1:<内层端口>（满足 /api 围栏）
     index.html 响应内注入引导脚本（加载 crypto client + window.__DSH_REMOTE__ 配置）
  ③ TLS 终结（tls: auto/path，可选）
        │ 明文回环
        ▼
[内层 dsh web] webServer 绑 127.0.0.1:<port>（默认 3080），原样不动
```

- **插件形态**：普通 Cordis 插件（非 bundle），符合官方插件包规范（§4.5）。安装 = `dsh plugin --profile web add <pkg>`（成功后仍是 plain dependency）+ profile `cordis.patch.yml` 使用 `insert` 挂载：
  ```yaml
  insert:
    - id: '@dsh1/dsh-remote-gateway'
      name: '@dsh1/dsh-remote-gateway'
  ```
  不能使用顶层 `- id: remote-gateway`（会报 `patch entry not found`），也不能把 `id` 写成 `remote-gateway`；rc.6 client-modules 按包名读取 `package.json`，否则 `__DSH_BOOT__` 不会包含客户端。`package.json` 的 `exports` 必须包含 `./package.json`（以及 `./client`），供 rc.6 client-modules 读取 `dsh.client`。`inject: [webServer]`，内层端口**运行时从 `ctx.webServer.port` 读取**（不读配置，兼容 `--port 0`）。
- **网关监听**：自有 node:http 服务器，默认绑定 `::` 双栈（家庭 IPv6 场景必需），`EADDRNOTAVAIL` 时回退 0.0.0.0；默认端口 3443 可配。首启 Windows 防火墙放行提示（D11）。
- **反代要点**（Host/Origin 改写为回环 = 已确认，v4）：
  - Host/Origin 改写（见 4.2）；`sec-fetch-site` 原样透传（同源页面 → same-origin，放行）。
  - body 缓冲上限对齐内层（160MB），SSE 分块流式透传，大文件分帧（§5.2）。
  - WS upgrade：会话校验 → 改写 Host/Origin → 转发 `events.mux|host`；未认证直接 403/destroy。
  - 静态资产（/、/assets、/plugins/*）：**cookie 授权 + 反代**（公开代码、不含用户数据；原生 `<script>` 加载无法携带 Ks 帧，公开代码泄露无损，v6 更正语义）；**数据面**（/api/* 全部端点、events.mux|host 事件流）在 crypto: auto/on 下全部走 AEAD 帧，且统一通用路径（D18，真实 method+path 入密文体）。
- **客户端插件加载（v8 改判：官方 dsh.client 机制，替代 v4 的网关 index.html 重写注入）**：包内同时提供 node 插件面与浏览器客户端面（`exports["./client"]` + package.json `dsh.client` 声明，见 §4.6）。客户端面由官方 client-modules 服务经 `/plugins/<id>/client.js` 提供（内层 webServer /plugins 路由，网关反代该路径即可达），浏览器侧由官方引导图（`window.__DSH_BOOT__`）在应用挂载前加载执行，无需修改 index.html。客户端模块职责：① 探测网关会话（sessionStorage/IndexedDB 中的 Ks）——有则补丁 `window.fetch` 与 `window.WebSocket` 按 `__DSH_REMOTE__` 模式包 AEAD 帧，无（本机直连回环）则保持原样；② 注册"远程访问"设置分区（§4.6）。**包装层必须排除自身 API 路径**（/api/rpc、/api/remote-gateway/*、/remote/*、/login）防自递归。
  - **首屏引导时序（v8 重写）**：① 浏览器访问网关 `/`（无会话）→ 网关 302 /login（DSH 风格登录页，静态资产 cookie 授权）；② 登录成功建立会话（Ks 默认 sessionStorage——v9 起为 JS 字节存 b64 记录，D19；可选"记住此设备"恢复握手）；③ 302 / → 网关反代内层 index.html（官方已注入 `__DSH_BOOT__` 引导图）；④ 官方引导图加载 client.js（在应用数据面请求发生之前，§4.2 已核实时序）→ 探测会话：有 Ks → 包装 fetch/WS（AEAD 帧 + D18 通用路径）；无 → 原样不包装（直连回环路径）；⑤ 设置分区注册（两种路径下均注册）。首屏与引导脚本明文可见，不做页面级完整性检测（D15 v7：要防页面级 MITM = TLS）。
- **CLI**：`dsh-remote` 伴侣二进制（同包 bin 导出）。enable/token/ca 读写 `$DSH_HOME/profiles/web/gateway.yml` 与 pepper 文件；status 读配置 + 审计日志尾部（详见 §7）。
- **控制面（可选）**：网关在 `127.0.0.1:<controlPort>` 暴露只读状态端点供 status 使用；该端点不返回管理员 token。管理员 token 仍可由 CLI 或 loopback 设置 API 按其信任边界读取。

### 4.4 兼容性策略

- **对接面清单**（升级回归的测试面）：① webServer 服务契约（register/registerUpgrade/fallback/tapIndex、host/port）② /api 围栏语义（Host/Origin/sec-fetch-site）③ /api 事件路径与 JSON 信封格式 ④ 客户端模块机制（dsh.client 声明、`__DSH_BOOT__` 引导图格式、`/plugins/<id>/client.js` 路由，v8 取代原"index.html 重写锚点"）⑤ webStartup 端口解析（读 webServer.port）⑥ 插件安装流（dsh plugin add + patch 行）⑦ 设置插槽契约（settings.section 注册、组件 props 四段交集）。
- **启动自检（seam-probe）**：插件启动时对 ①②⑤ 做最小断言（服务存在、方法可调、端口就绪），并断言**内层 webServer 绑定为回环地址**（非回环即 fail-loud，守住“网关是唯一入口”原则，v6）；失败即 fail-loud 输出“与 DSH <版本> 不兼容”明确错误，不静默降级。
- **客户端侧采用官方 dsh.client 机制（v8）**：数据面包装与设置入口经官方引导图加载（随 DSH 生命周期，完全跟随），变化面收敛到 bundle 格式与加载契约（列入对接面清单 ④⑦）；直连回环路径无网关会话时不包装（会话探测，D20）；client 加载失败时 fail-loud（无法包装拒绝静默降级为明文直通，risk 18）。
- **升级流程**：先 `dsh-remote status` 冒烟（seam-probe 结果），再跑四态回归；rc.6 为当前基线。

### 4.5 官方插件规范与符合性（2026-08 核对官方仓库 docs/）

**插件包规范**（docs/cookbook/adding-a-package.md）

- package.json：`type: module`、`main: lib/index.js`、`types: lib/types/index.d.ts`、`exports["."]`、`exports["./client"]` 与 **`exports["./package.json"]`**；`./package.json` 是 rc.6 client-modules 读取 `dsh.client` 所必需；`@deepseek-ai/cordis` 在 peer + devDependencies；`@deepseek-ai/schemastery` 在 dependencies（用 Config 时）；`files` 白名单（lib/index.js、lib/types/**/*.d.ts；带 bin 的包加 lib/bin.js）。
- 源码形态：`src/index.ts` 导出 `{ name, inject, apply, Config }`；构建 tsc → lib/types、tsdown 产出 lib。
- 角色命名用官方表：`Gateway` = "适配进程、网络、RPC 或 API 边界"——本插件命名符合。

**挂载规范**（docs/architecture.md）

- profile 分层组合（bundle 层 → profile `cordis.patch.yml` → 用户层 → `--patch`）；patch 按 id 替换行的 config 或 insert 新行。
- `dsh plugin --profile web add <pkg>` 安装（pnpm 装入 `$DSH_HOME/profiles/web`）；`dsh --profile web --dump-config` 查看组合树。
- 官方示例 `examples/web-cordis/cordis.yml` 与本插件形态一致：改 webserver 行 + insert 自己的行。

**客户端插件规范**（docs/subsystems/client-modules.md；v8 改为采用）

- 官方机制：package.json 声明 `dsh.client`（platform: 'web'，可选 inject/immediately）→ 编入 `window.__DSH_BOOT__` 引导图 → 经 `/plugins/<id>/client.js` 服务 → index 注入。**v8 起采用**（v4 曾决策"网关侧 index.html 重写注入、仅作备选"，因设置入口需求反转）：客户端面（数据面包装 + 设置入口）以官方机制加载，完全跟随 DSH 生命周期；构建用 esbuild 复刻官方 bundle 格式（`__ModuleLoader__.load` 注册 + 外部化 react/cordis 等 seed 词），rc.6 源码已核实：`dsh.client` 三字段（platform/inject/immediately）、`exports["./client"]` 与 **`exports["./package.json"]`** 均为必需（后者供 client-modules 读取 `dsh.client`）、引导图结构 `{rev, entries:[{id, url, rev, inject, immediately}]}`、`/plugins/<id>/client.js` 由 client-modules 的 webServer /plugins 路由服务（`cache-control: no-cache`）。真实 rc.6 验收已确认 boot manifest（`__DSH_BOOT__`）与 `client.js` 接缝；浏览器登录未完成，IAB 交互仍待继续。

**扩展点哲学**（docs/architecture.md、extension-cookbook.md）

- 所有功能挂在文档化的服务与事件上，不修改核心循环；注册用 `ctx.effect` 保证插件卸载时回滚。
- 本插件符合：只读 `webServer` 服务 + 自有监听器；不改任何官方行，仅在 profile 层 insert 自己的行。

**命名与发布**（v8 确认）

- 个人 npm scope（占位 `@name/remote-my-dsh`，发布前换真实 scope），不依赖官方仓库审批；`dsh plugin add` 支持任意包名。
- 包为"双面"包：node 面（`main` → lib/index.js，cordis 插件）+ 浏览器面（`exports["./client"]` → lib/client.js，dsh.client 模块，esbuild 构建）；纯 Host 插件（node 侧）+ 官方客户端模块（v8 起，替代 v4"纯 Host 插件、浏览器侧脚本作为静态资产由网关自身服务、不声明 dsh.client"的形态）。
- **分发（v8 用户确认）**：本地安装为主（`npm pack` 产物 + `dsh plugin --profile web add <tarball>`，或本地目录/file: 依赖），README 提供 npm publish 步骤供需要时发布。

### 4.6 设置入口与配置面板（v8 新增）

**挂载方式**：客户端面（client.js）注册 DSH 设置分区——官方 `settings.section` 插槽（`ctx.slots.inject("settings.section", () => ctx.slots.register({ name:"settings.section", id:"remote-access", order:50, label, locale }, Component))`，与官方 settings-general/settings-plugins 同机制）；组件消费官方设计令牌（§5.4），外观与 DSH 原生设置页一致；文案走 DSH locale（zh/en，中文兜底）。

**面板内容**：
- 启用/停用开关（停用 = 网关不监听 + 拒绝远程访问；配置保留）
- 访问地址（`http://<本机IP>:<port>`，列出本机 IP）+ token 二维码 + token 文本（复制按钮）
- token：轮换 / 禁用（轮换=新 token 重派生验证器、立即杀全部会话；禁用=删除验证器+pepper）
- 配置项：监听端口、加密模式（crypto: auto/on/off）、TLS（off/auto/证书路径）、会话策略（browser+12h / fixed:Nh）、padding、allowIps、knownProxy、PBKDF2 迭代数（自定义口令模式硬校验 ≥100k）
- 状态行：监听地址、加密模式生效值、活跃会话数、最近审计
- 生效提示（v8 热生效）：端口/TLS/crypto/padding 改动提交后触发热重载（重建监听器，失败自动回滚并提示）；crypto/TLS 切换会杀掉全部会话（客户端重新登录）；其余项按项说明
- 登录页品牌：**中性字标 + DSH 同风格**（v8 用户确认）——不用官方 HARNESS 字标/鲸鱼图标，用中性字标（如 "Remote Access"）配 DSH 设计令牌

**数据通道（自建 API，v8 决策）**：插件在 webServer 注册 `/api/remote-gateway/*` 前缀路由（内层 127.0.0.1，回环围栏放行；远程经网关时该路径属数据面，AEAD 加密保护；不经官方设置白名单——rc.6 白名单挡第三方 namespace，也不依赖未经实测的第三方 Typert Remote 自动挂载）：

| 路由 | 方法 | 说明 |
|---|---|---|
| `/api/remote-gateway/state` | GET | 运行状态：监听/加密生效值/会话策略/活跃会话数/最近审计尾部（token 永不出进程的约束不适用于此——本端点返回 token 明文供面板展示与二维码，安全边界=回环或数据面加密，与 CLI `token` 命令同等信任级） |
| `/api/remote-gateway/config` | GET/PUT | 读写 gateway.yml（含校验，拒绝弱迭代配置）；启动期项变化触发**热重载**（重建网关监听器，失败回滚；crypto/TLS 切换杀全部会话），响应含 `{reloaded, needsRestart[]}` |
| `/api/remote-gateway/enable` | POST | 启用：生成 token（或按配置自定义口令）+ 验证器 + pepper，返回地址/二维码数据 |
| `/api/remote-gateway/token/rotate` | POST | 轮换 token（立即杀会话） |
| `/api/remote-gateway/token/disable` | POST | 禁用 token（删除验证器+pepper） |
| `/api/remote-gateway/logout-all` | POST | 杀全部活跃会话 |

**安全边界**：路由挂在内层 webServer（/api 前缀），受 /api 围栏约束（回环/trustedHosts/sec-fetch-site/Origin 一致）；远程访问时经网关数据面加密；本机直连时回环可信。配置写入有 schemastery 校验 + 弱迭代拒绝（与 CLI 一致）。审计事件：config-read/config-write/enable/token-rotate/token-disable/logout-all。

**与 CLI 的关系**：设置面板与 `dsh-remote` CLI 共用同一 gateway.yml 与验证器/pepper 文件；CLI 面向无浏览器/脚本场景，面板面向 DSH 内操作，两者行为一致（同一校验逻辑）。

---

## 5. 自加密协议规格

### 5.1 登录（挑战-应答；proof 不携带 token）

**首启与存储：**

- 首次启动生成 token（默认 32B 随机；可配置为自定义口令）。**管理员 token 会明文物化写入受限 `gateway.yml`，可由 CLI 或 loopback 设置 API 读取；“proof 不上线”不等于 token 不落盘。**
- 服务端存储：`{ salt, V }`，其中 V = AES-GCM-Encrypt(pepper, k)，k = KDF(token, salt)。
- KDF 默认 PBKDF2-SHA256，600_000 次迭代（可配）。随机 token 模式可调低迭代数（无字典攻击面）；**自定义口令模式必须保持高强度拉伸，且配置加载时硬校验迭代数下限（≥100_000，低于即拒绝启动，v7）**——防误配把口令模式裸奔。（v9 修订注【已实施】：迭代档位分模式落地——随机 token 默认 100k、口令模式保持 600k、口令模式硬校验下限提升至 300k；浏览器侧 PBKDF2 改由 noble 实现并在 Web Worker 中执行，见 v9 节与 config.ts `effectiveIterations()`）
- pepper 为服务器侧秘密：独立文件（0600 / Windows NTFS ACL）或系统钥匙串，与验证器**分开存放**。pepper 丢失时现有验证器全部失效，重置 token 即可恢复。
- **不做页面级完整性检测（v5 曾引入 TOFU，v6 曾改签名清单，v7 移除）**：不生成服务器身份密钥，不做资产清单签名、客户端验签、SRI 强校验、指纹短码比对。理由：明文 HTTP 下验签代码自身经同通道加载、可被在路攻击者连同整页一起替换（明文源无 Service Worker、无证书锚点），静态指纹与签名清单对真正在路攻击者均无证明力；数据面安全由 k+ECDHE 绑定自护（全程中继亦不可读），不依赖页面完整性。页面级 MITM 边界 = TLS（见 D15、§5.3）。

**登录流程：**

```
1. 客户端 GET /login            -> 服务器返回登录页 HTML+JS
   页面内嵌 { salt, challenge(32B 随机，一次性), sessionId, 服务器 ECDH 公钥 }（页面本身不含秘密）
2. 客户端：
   k = KDF(token, salt)
   kp = HKDF-SHA256(k, info="dsh-remote-login-proof")   # 密钥分离（v5）：k 永不直接参与 AEAD
   proof = AEAD-Encrypt(key=kp, nonce=随机, plaintext=challenge ‖ 客户端 ECDH 公钥)   # v9 起为 ChaCha20-Poly1305（RFC 8439），原本为 AES-GCM
   POST /login { sessionId, nonce, proof }
   （v7：POST 体外层**不携带**客户端 ECDH 公钥，proof 内公钥为唯一权威——消除"传输层置换外层公钥"的歧义）
3. 服务器：
   用 pepper 解开 V 得到 k，同法派生 kp，解密 proof 并比对 challenge：
   成功 -> 作废该 challenge（连同服务器一次性 ECDH 私钥一并销毁，v7），签发新 sessionId（≥128-bit CSPRNG，v7）+ 会话，
          ss = ECDH(服务器一次性私钥, proof 内的客户端公钥)（v6，D17）
          Ks = HKDF-SHA256(k ‖ ss, info="dsh-remote-session", salt=服务端本次随机生成)
          （k 与 ss 均为 256-bit 定长，‖ 拼接无歧义，v7 注）
          salt 随登录响应明文下发（公开随机无妨，攻击者无 k/ss 拿到也没用），
          双方 ECDH 私钥立即销毁（一次性）
          cookie 仅作引导、不承载数据面身份（D13）
   失败 -> 作废该 challenge（连同一次性 ECDH 私钥，v7），退避计数 + 审计
4. **密钥确认（v7 新增）**：登录成功响应体即服务器首个 Ks_s2c 加密帧（内含新 sessionId 与会话参数）；
   客户端以派生的 Ks 验证通过才视为会话建立，此前不发任何业务数据——防"双方握手结果不一致"的半开会话。
```

- **前向保密（v6，D17）**：Ks 掺入一次性 ECDH 共享秘密 ss，双方私钥用完即弃。攻击者录下全部密文流、日后窃得 token/pepper/验证器，也无法回解任何历史会话（k 单独不够，ss 私钥已销毁）。ECDH 公钥明文交换无泄露风险；proof 内绑定客户端 ECDH 公钥，防握手置换公钥。Ks 客户端侧以 WebCrypto `deriveKey` 生成**非导出 CryptoKey**（XSS 可用不可偷）；存储策略见 D19（下条）。token 只存在于登录表单内存，永不落盘。（v9 修订注【已实施】：Ks/K 为 JS 字节 Uint8Array，不再有 CryptoKey/`deriveKey`——见 v9 节 D26 与 §5.3 XSS 行的降级说明）
- **Ks 唯一性（v6，修悬空项）**：salt 由服务端每次登录随机生成、随响应明文下发——同 token 两次登录必得不同 Ks，杜绝"Ks 不变 + seq 从 0 重计"的 GCM nonce 跨会话复用。

**Ks 客户端存储与"记住此设备"恢复握手（v7，D19）：**

- 默认：Ks（非导出 CryptoKey）存 **sessionStorage**——同标签页 F5 免重登，关标签即清除；劫持窗口从 IndexedDB 的"源级持久"缩到"标签页存活期"。（v9 修订注【已实施】：Ks 为 JS 字节存 b64 记录（record v2），非导出语义随 CryptoKey 一并移除）
- 可选（登录页复选框，显式 opt-in）：**记住此设备**——Ks 存 IndexedDB，浏览器重开仍可恢复会话（12h 宽限内）；文档明示剩余风险：源级持久 Ks 在攻击者可冒充同源页面期间可被直接调用（非导出只防"偷"不防"用"）。
- **恢复握手（v7 新增，服务"记住此设备"下的多标签共享）**：新标签页从 IndexedDB 取持久 Ks 后向网关发起恢复：`Ks_tab = HKDF(Ks, info="dsh-remote-tab" ‖ tab_nonce ‖ server_random)`，子会话获得**独立 sessionId、独立 seq 计数、独立方向子密钥**（同一推导式），并随主会话生命周期联动（登出/超时/token 轮换全部失效）。安全性质：恢复握手在线路上可见，但录下它的攻击者**无 Ks**，无法派生 Ks_tab，不构成冒用面；tab_nonce/server_random 保证各标签页子密钥互异且跨恢复不复用。
- **安全响应头（v7）**：网关对外响应统一附加 `X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`frame-ancestors 'none'`（经 CSP 头）；登录页与引导页 JS 一律外链文件、禁内联（与严格 CSP 一致，`cache-control: no-store` 同样覆盖这些脚本）。

**防重放与固定（v2）：**

- challenge **一次性**：任何一次校验（成功或失败）后立即作废；TTL 60 秒。
- 登录成功后必须**轮换 sessionId**（防会话固定），旧的 sessionId 立即失效。
- 登录发生在加密层建立之前，proof 在链路上可见；一次性 challenge 保证录下的 proof 无法重放。
- 登录失败限流（v5，D14）：按来源指数退避（1s→2s→4s→8s…，上限可配），**不整体锁死**——共享出口 IP（relay 拓扑）下硬锁 = 攻击者打错几次即锁死全体用户；成功登录后退避复位。代理场景下 XFF 只信已知代理，退避键退化为会话维度。全程审计日志（时间/来源/结果）。
- **未认证面资源上限（v6）**：challenge 表设上限 + TTL 过期清扫；并发登录尝试数上限；挂起的 WS upgrade 握手超时（~10s）未完成密钥确认即 destroy--GET /login 匿名可达，防内存/连接耗尽 DoS。
- **登录页与引导资源 `cache-control: no-store`（v6）**：防浏览器/中间缓存出过期 challenge 或陈旧引导脚本。

### 5.2 会话数据面（HTTP 与 WS 全量加密）

- 范围（v5，D12）：本节仅覆盖**数据面**（/api/* 请求与响应、events.mux|host 事件流）；静态资产（应用代码）经 cookie 授权反代（公开代码，泄露无损，v6 更正语义），见文末。
- **请求行入密文体（v6，D18，默认开启）**：客户端包装层把所有数据面请求统一打到**通用路径**（如 POST /api/rpc），真实 method + path + 语义头放进 AEAD 体内，网关解密后还原原始请求转发内层；WS 事件流同理走通用路径。线上只见通用路径与密文长度，DPI/监控看不到 /api/settings/credentials 这类动作路径（动作名比内容更易被策略引擎识别）；包装层本就全量接管请求重建，实现极廉价。**WS upgrade 时序（v7 补）**：D18 下 WS 升级同样打通用路径，网关先完成帧解密（帧头 sessionId 可解 + 首帧解出真实目标路径）**再**对内层发起 upgrade——未认证/不可解的升级请求不触碰内层，直接 403/destroy。
- 每个数据面请求/响应：明文仅保留必需元数据。**明文头白名单**（仅数据面适用；登录流程本身为明文，不适用）：content-type、content-length、transfer-encoding、connection 等 HTTP 框架必需项；其余语义头（content-disposition、etag、cache-control、set-cookie、authorization、自定义头）一律进 AEAD 密文体，客户端包装层解密后重建 Response。
- body 整体为 AES-GCM 帧（v6：算法固定 AES-GCM，**不提供 ChaCha20-Poly1305 选项**--浏览器 WebCrypto 无此原语，引入 JS/WASM 库违反原则 5 “零自定义密码学”）；帧头含 **sessionId + 方向标识**（客户端→服务器、服务器→客户端独立 seq 空间）+ 单调序号 seq + nonce。（v9 修订注【已实施】：AEAD 算法已切换为 ChaCha20-Poly1305（RFC 8439）——帧格式同构，帧头/方向子密钥/seq 计数器 nonce/padding 语义全部不变，仅算法切换 + PROTOCOL_VERSION 1→2；浏览器 noble 实现、服务端 node:crypto 原生，见 v9 节与 core.js）
- **方向子密钥（v7 关键修正）**：`Ks_c2s / Ks_s2c = HKDF(Ks, info="dsh-remote-c2s|s2c")`——两方向**各自独立密钥**，nonce 由本方向计数器派生。若两方向共用 Ks 且 nonce=seq 计数器，双方各从 0 计数，(key, nonce) 对跨方向重复 = GCM 复用灾难；方向子密钥从根上消除该面（轮换 Ks′ 同样再分方向派生）。子会话密钥 Ks_tab 按同一推导式分方向。
- **会话绑定 = Ks 持有即认证（v5，D13）**：网关按帧头 sessionId 查 Ks 解密，任何数据面请求（含 WS upgrade）解不开即 401/断开；cookie 不承载身份——被动嗅探者录下 cookie 无法使用数据面；多标签页各自独立会话（各自登录、各自 Ks，或经恢复握手派生子会话，D19）互不干扰。
- **`crypto: off` 模式认证规格（v7 补全，消除 D8×D13 悬空）**：显式 `crypto: off`（内网可信场景减负）下无 Ks，数据面退化为**会话 cookie 认证**：登录成功签发 HttpOnly + SameSite=Strict + Secure（TLS 时）随机 256-bit cookie，/api 与 WS upgrade 均校验该 cookie，不符合即 401/destroy；cookie 生命周期与会话策略一致（登出/超时/token 轮换全部失效）。该模式明文可被嗅探/冒用，属用户显式降级，文档明示剩余风险（与 D8 语义一致）。
- **MAC 失败语义（v6）**：解密/校验失败断开**该连接**，不终止会话本身（seq 窗口已防跨连接重放，无会话陪葬的必要）--防第三方向受害者连接注入垃圾帧谋杀其会话的 DoS。
- **seq 为会话级状态**：跨 WS 重连延续，服务端窗口去重（防旧帧跨连接重放）；窗口同时容纳 HTTP 多连接并发乱序与重连两种场景。窗口大小 = max(2 × 最大并发请求数, 128)，方向独立。
- **nonce 由 seq 派生计数器生成**（分方向），禁止随机 nonce（防 GCM nonce 复用）。
- **帧填充（v5，D16）**：`padding: off|4k|16k`，默认 off；开启时每帧密文长度向上取整到固定块（尾块填充），抹平长度/时序元数据。
- 大文件/附件：按固定块分帧（每块独立 nonce + 递增 seq），不做整包缓冲；流式/SSE 响应同样按块分帧推送。
- Range / multipart / chunked 由包装层透明重建（解密后按原语义交给应用层）。
- **密钥轮换（v5 补协议，v6 改链式派生）**：Ks 超时（默认 24h，可配）或显式登出后作废；轮换由服务器发起——推送"会话轮换"帧（新 sessionId），新密钥 **Ks′ = HKDF(Ks, server_random)** 链式派生，**不再回到 k**--否则轮换后的流量退回“k 泄露即可解”，ECDHE 前向保密被悄悄破坏（v6）；**轮换帧须在旧 Ks_s2c 下可解且 MAC 通过才执行切换（v7：未验证的轮换指令一律忽略，防注入伪造轮换）**；旧 Ks 保留 5 分钟宽限处理在途帧后从内存清除。token 轮换/禁用（`dsh-remote token`）时网关杀死全部活跃会话。
- **网关重启语义（v5 补）**：Ks 与 seq 窗口仅存内存；进程重启 = 全部会话失效；客户端任何帧被拒 → 引导重新登录（登录页即恢复路径），无磁盘会话状态。
- 会话生命周期：默认"浏览器使用期 + 12h 宽限"（可配固定时长模式）；支持显式登出（客户端丢弃 Ks）。超时/登出后所有帧解密失败即断开。
- **内层 Set-Cookie 边界（v5 补）**：内层 DSH 应用自身的 cookie 经 AEAD 返回后由 JS 重建，无法保持 HttpOnly（JS 无此权限）；内层 cookie 无安全价值时可接受，此语义丢失写入文档。
- **静态资产（v5 D12，v6 更正授权语义）**：应用 JS/CSS/图片（公开代码、无用户数据）经 session cookie **presence gate** 明文反代；在 `crypto:on` 下该 cookie 只控制公开资源获取，不是有效会话认证，数据面仍由 Ks/AEAD 认证。浏览器原生加载无法被 JS 包装层拦截，明文 HTTP 下 Service Worker 不可注册；SPA 全部用户内容经 /api 与事件流（AEAD）到达应用。`crypto:off` 才以会话 cookie 作为数据面身份。

### 5.3 威胁模型与边界

| 威胁 | 自加密 | 说明 |
|---|---|---|
| 被动嗅探/抓包/DPI/日志（用户内容与指令） | ✅ 防 | 核心价值，公司大内网场景；数据面全 AEAD（D12） |
| 会话劫持（窃取明文 cookie） | ✅ 防 | 数据面以 Ks 持有为认证，cookie 不承载身份（D13） |
| 存储泄露（验证器/数据库） | ✅ 防 | 验证器 pepper 加密，无 pepper 不可登录 |
| 登录 proof 重放 | ✅ 防 | challenge 一次性 + 短 TTL |
| 重放/篡改密文 | ✅ 防 | AEAD + 会话级 seq 窗口（跨重连延续） |
| 录流量 + 日后窃取 token/pepper（回解历史会话） | ✅ 防 | ECDHE 前向保密（D17，v6）：Ks 掺入一次性 ECDH 共享秘密，私钥用后即毁；仅有录流量 + 事后拿到的 token 解不开任何历史会话（v5 之前设计存在此面） |
| 自定义口令离线暴力（录下 salt/challenge/proof 离线试猜） | ⚠️ 缓解 | 600k 次拉伸是缓解不是消除；随机 32B token 无此面（默认）；文档明示自定义口令模式的剩余风险（v6） |
| 应用 XSS（v5 新增） | ⚠️ 受限 | Ks 在页面内存中，任何页面脚本可读；DSH 渲染 AI 输出，XSS 面真实——XSS 即全盘失陷（TLS 也救不了，攻击者在线冒用会话）。缓解：严格 CSP + Ks 最小作用域 + 默认 sessionStorage 存储把离线盗取窗口缩到标签页存活期（v7，D19）+ 引导脚本与数据面分离；无法根治，明示此边界。**密钥表示（v9 降级已明示）**：v6 起 Ks 为非导出 CryptoKey（XSS 可用不可偷，离线盗取被阻）；v9 起 Ks/K 为 JS 字节（Uint8Array），无平台级非导出约束——**同源 XSS 可用且可偷**，离线盗取已无平台阻拦（缓解只剩 sessionStorage 窗口 + CSP），此为 v9 换取"任意源可用"的显式取舍 |
| 主动 MITM：全程中继/篡改数据面帧 | ✅ 数据面不可读 | Ks 掺入 k+ECDHE，中继者无 k 无私钥即不可解；篡改帧 MAC 必败（D13/D17）；但**会话内容对该中继者不可读 ≠ 页面可信**（见下行） |
| 页面级主动 MITM（替换登录页/引导/应用 JS，含"第二次起"） | ❌ 不防 | 明文 HTTP 下页面内验签代码可被连同整页替换，任何页面级检测（静态指纹/签名清单）无证明力（v7 改判 D15）；后果限于骗取本次输入的 token + 展示假 UI，数据面凭 Ks 绑定不可被冒用；要防页面级 MITM = TLS |
| "第二次起的"主动 MITM | ❌ 不防 | 同上（v6 曾承诺"TOFU 签名清单可检测"，v7 审查否决：验签代码自身可被替换，承诺不可兑现） |
| 首次主动 MITM | ❌ 不防 | 需要 TLS；`tls: auto/path` 兜底 |
| DoS（掐线/延迟） | ❌ 不防 | 任何传输层都无法防，接受 |
| 元数据泄露（应用代码、长度、时序） | ⚠️ 部分 | 静态资产明文（公开代码）、密文长度与时序可见，**请求路径不可见**（D18 请求行入密文体，v6），用户内容不可见；`padding` 可进一步抹平长度/时序（D16）；字面全量密文 = 开 TLS（D12） |

### 5.4 连接 UI 规格（v8 新增：登录页/设置面板与 DSH 风格一致）

- **设计令牌**：复制官方 `dsh-client-ui-theme/lib/styles/` 的 `design-platform.css`（body 与 `body[data-ds-dark-theme]` 两套 static/alias 令牌块）、`base.css`（`:root` 字体/动效）、`gradient-shadow-text.css`（阴影）为自有 `tokens.css`（约 330 行，无哈希、无版本耦合）——**不引用官方构建产物 css**（文件名含内容哈希，升级即失效；类名为 CSS Modules 哈希不可复用）。关键令牌：品牌蓝 `--dsw-static-deepseek-500: rgb(65,118,230)`、背景 `--dsw-alias-bg-base`、文字 `--dsw-alias-label-primary/secondary/tertiary`、边框 `--dsw-alias-border-l1..l4`、圆角 12px、阴影 `--dsw-shadow-lv1..3`、状态色 `--dsw-alias-state-success/error/warn-primary`。
- **明暗主题**：默认 `matchMedia("(prefers-color-scheme: dark)")` 切换 `document.body` 的 `data-ds-dark-theme` 属性 + `document.documentElement.style.colorScheme`（与官方 ThemePresenter 机制逐字一致）。
- **登录页骨架**：照官方 BootScreen——全屏 grid 居中、卡片（gap 16px）、**中性字标**（如 "Remote Access"，字距 .08em，不用官方 HARNESS/鲸鱼，v8 用户确认）、输入框（底色 `--dsw-specific-login-input`、边框 `--dsw-alias-border-l2`、圆角 12px）、主按钮（`--dsw-alias-button-primary-fill`，≥44px 触控高度）。文案 zh/en 跟随浏览器语言、中文兜底（与 DSH locale 规则一致：`detectBrowserLocale() ?? "zh"`）。手机适配：单列居中、内容 max-width 480px、常规断点（官方无断点媒体查询，窄屏处理在 JS：侧边栏 1024px 收窄）。
- **设置面板组件**：同一套令牌；分区条目与 DSH 原生设置页一致（表单控件风格参照官方 settings 各页：标签行 + 控件 + 描述行）。
- **引导/登录资源**：`cache-control: no-store`；CSP 禁内联（`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'`），JS 一律外链。

---

## 6. 安全设计汇总

- **token**：默认首次启动自动生成 32 字节随机值，仅打印一次（附二维码）；`dsh-remote token` 可查看/轮换/禁用（手机丢失等场景），轮换/禁用时网关杀死全部活跃会话（v5）。可选配置自定义口令，此时必须保持高强度 KDF 拉伸与退避。
- **验证器存储**：V = AES-GCM(pepper, k)，pepper 与验证器分开存放（0600 / NTFS ACL / 系统钥匙串）；不存 token。
- **限流（v5，D14）**：登录失败按来源指数退避（1s→2s→4s…，上限可配），不整体锁死；成功登录后复位；反代场景 `X-Forwarded-For` 只信任已知代理，退避键退化为会话维度。
- **审计**：登录成功/失败、会话建立/登出、异常帧、恢复握手，结构化日志；**不记录 token、proof、密文内容**（v7：v6 的 TOFU 验签审计事件随机制移除）；**轮转策略**（v8）：默认单文件 10MB 上限、超出轮转保留 3 份历史，大小/份数可配。
- **WS 拦截（v5，D13）**：upgrade 必须完成密钥确认（首帧为可解的 Ks 帧，sessionId 在帧头），仅凭 cookie/Origin 不通过即 destroy socket。
- **会话（v5，D13；v7 补存储策略）**：默认"浏览器使用期 + 12h 宽限"（可配固定时长）；登录成功后轮换 sessionId（≥128-bit CSPRNG）；每登录 = 独立会话（独立 Ks，帧头 sessionId 区分，多标签互不干扰）；Ks 仅存内存（服务端）/ sessionStorage（客户端默认，D19），重启全失效、客户端重登录；可选"记住此设备"（IndexedDB 持久 Ks + 恢复握手派生子会话，显式 opt-in、文档明示剩余风险）；token 轮换/禁用杀死全部会话；cookie 仅作引导（HttpOnly/SameSite），不承载数据面身份（`crypto: off` 模式例外：该模式数据面即以会话 cookie 认证，见 §5.2）。
- **密钥分离与前向保密（v5，v6 补 ECDHE，v7 补方向子密钥）**：登录 proof 用 kp = HKDF(k, "login-proof")，会话用 Ks = HKDF(k ‖ ECDH 共享秘密 ss, "session")（D17），k 与 ss 均不单独构成 Ks；ECDH 私钥一次性、用后即毁；数据面分方向派生 Ks_c2s / Ks_s2c（v7，防跨方向 GCM nonce 复用）。算法固定 AES-GCM（不提供 ChaCha 选项：浏览器 WebCrypto 无此原语，引入 JS/WASM 库违反原则 5）。（v9 修订注【已实施】：AEAD 算法已切换为 ChaCha20-Poly1305，见 D25 与 §5.2；此句为 v7 时期决策记录）
- **密钥连续性：不做页面级完整性检测（v5 曾引 TOFU、v6 曾改签名清单，v7 移除，D15）**：明文源无 Service Worker/证书锚点，页面内验签代码可被整页替换，任何页面级检测无证明力；数据面安全由 k+ECDHE 绑定自护；页面级 MITM 边界 = TLS，文档明示。
- **方向子密钥与恢复握手（v7）**：Ks_c2s/Ks_s2c 分方向派生（nonce 计数器随方向，杜绝跨方向 GCM 复用）；"记住此设备"恢复握手 Ks_tab = HKDF(Ks, "tab" ‖ tab_nonce ‖ server_random)，子会话独立 sessionId/seq/方向子密钥、随主会话联动失效（D19）。
- **帧填充（v5，D16）**：`padding: off|4k|16k`，默认 off，抹平长度/时序元数据。
- **未认证面资源上限（v6）**：challenge 表上限 + TTL 清扫、并发登录尝试上限、挂起 WS upgrade 握手超时（~10s）未完成密钥确认即 destroy--GET /login 匿名可达，防内存/连接耗尽 DoS。
- **缓存策略（v6，v7 明确范围）**：/login、引导脚本（/remote/*）响应 `cache-control: no-store`，防缓存出过期 challenge 或陈旧引导脚本。
- **安全响应头与 CSP（v7）**：`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`frame-ancestors 'none'`；引导脚本注入严格 CSP（禁 eval、禁内联脚本、默认 only-same-origin），登录页 JS 外链化，Ks 保持模块作用域最小暴露。
- **请求行入密文体（v6，D18，默认开启）**：数据面统一通用路径（POST /api/rpc），真实 method+path+语义头进 AEAD 体；DPI/监控看不到 /api/settings/credentials 这类动作路径。
- **CSP（v5）**：引导脚本注入严格 CSP（禁 eval、禁内联脚本、默认 only-same-origin），Ks 保持模块作用域最小暴露。
- **可选加固**：`allowIps` 白名单；TLS 开关（`off` / `auto` 自签证书 / `path` 用户证书如 Let's Encrypt）。
- **Windows 防火墙**：首启监听局域网口触发系统防火墙询问，插件打印提示引导用户放行一次（OS 强制行为，属"零步骤"承诺的例外）。
- **边界诚实**：自加密 + token 挡被动监控、会话劫持与越权访问；录流量+日后窃取 token 也无法回解历史会话（ECDHE 前向保密，D17）；主动 MITM 下数据面不可读（中继者无 k 无私钥），但**页面级 MITM（含第二次起）不防也不检测**（v7 改判 D15：页面内检测无证明力，诚实声明优于虚假承诺）；要彻底防主动 MITM 请翻 TLS 开关（自签 + 可选装根证书，或公网真证书）。

---

## 7. CLI 与配置

> **对接事实**：DSH 的 web profile 命令行由 web-startup 插件私有构造（commander），外来未知参数直接报错退出，第三方插件**无法注册 `dsh remote` 子命令**（无扩展点，见 §4.2）。CLI 以插件自带的 `dsh-remote` 伴侣二进制提供（随包安装，全局 bin 或 npx）。

```
dsh-remote enable     # 一键启用：生成 token（或按配置使用自定义口令）、写入 gateway.yml、打印访问地址与二维码
dsh-remote token      # 查看/轮换/禁用 token
dsh-remote status     # 运行状态：监听地址、加密模式、会话策略、最近审计（读配置 + 审计日志尾部）
dsh-remote ca         # (tls: auto) 导出根证书供可选安装（远程无中转访问）
```

- enable/token/ca 直接读写 `$DSH_HOME/profiles/web/gateway.yml` 与 pepper 文件（管理员 token 明文保存在受限 gateway.yml；CLI 不与运行中进程交互，rotate/disable 由 watcher 通常 ≤30s 后杀活跃会话；面板端点在进程内可即时执行）。
- status 读配置 + 审计日志尾部；如需实时状态，网关在 `127.0.0.1:<controlPort>` 暴露只读端点（不返回管理员 token；管理员 token 可由 CLI 或 loopback 设置 API 按信任边界读取）。
- 若上游未来提供命令行扩展点，再把命令迁回 `dsh remote`。

配置示例（公司大内网，零额外步骤）：

```yaml
# <profile>/gateway.yml（示意）
gateway:
  tls: off
  crypto: auto
  token: auto                # 首启生成 32B 随机值
  session: browser+12h
```

家庭 IPv6 远程访问（无中转服务器，需要真 TLS 抗主动 MITM）：

```yaml
gateway:
  tls: auto                  # 自签证书；dsh-remote ca 导出根证书，可选安装一次
  crypto: auto               # v7：tls:auto 自签（未装根证书=未验证）时自加密保持开启；用户装好根证书后 TLS 成为可验证层，可显式切 crypto: off 或 tls: <path>
  token: auto
```

有域名公网场景（relay 拓扑，验收待定，本期先交付模板与文档；v6 更正拓扑分层）：

```yaml
gateway:
  tls: off                # v6 更正：relay 拓扑证书在中转侧（nginx/caddy + Let's Encrypt）终结，网关自身不开 TLS
  crypto: on               # AEAD 端到端（客户端-网关），中转全程只见密文（D12/D1）
  token: auto
  knownProxy: <中转内网IP>  # XFF 只信已知代理，退避才能按真实来源键控（v6；不配则退化为会话维度，见 §10）
```

区分：若网关**自身**持有公网域名与证书（如家庭 IPv6 + 端口映射，无中转），才是 `tls: <证书路径>` + `crypto: auto`（TLS 在网关终结，自加密让位）--两种拓扑不可混淆（v6 更正：原示例把 relay 写成了网关持证书，违反 D1 单层原则）。
---

## 8. 实施阶段与验收

### 阶段 0：接缝验证（已完成；浏览器登录未完成，IAB 交互仍待继续）
- 空壳网关：自有 node:http 监听（双栈 `::` 回退 0.0.0.0）+ /login 路由 + 反代到 `ctx.webServer.port`。
- 实测 Host/Origin 改写反代：起内层 web profile，网关改写 Host/Origin 为 `127.0.0.1:<port>`，确认 /api fetch 与 `events.mux|host` WS 升级均被围栏放行、特权方法对远程会话可见、SSE 流式透传正常。
- 实测 index.html 重写注入锚点：确认前端构建产物中引导脚本的注入位置与加载顺序（**v8：注入面已改为官方 dsh.client 机制，本项改为实测 `/plugins/<id>/client.js` 加载**——见下条）。
- **实测 dsh.client 客户端模块加载（v8 新增）**：esbuild 构建 client bundle（`__ModuleLoader__.load` 包装 + 外部化 seed 词）→ 装进 profile → 确认官方引导图在应用挂载前加载 client.js、`/plugins/<id>/client.js` 经网关反代可达、直连回环与经网关两种路径下模块均执行（探测逻辑区分）。
- 实测安装流：`dsh plugin --profile web add <pkg>` + profile `cordis.patch.yml` 插入行；确认 `dsh-remote` 伴侣二进制可用。
- seam-probe 骨架：启动断言 webServer 服务契约与围栏语义，失败 fail-loud。
- **验收**：能跑通"登录路由 + 认证 + 改写反代到内层"的空壳；client.js 经官方机制加载并执行。

### 阶段 1：认证网关最小闭环（1~2 天）
- `/login` 登录页（手机适配，无外部依赖）+ 挑战-应答（challenge 一次性 + 60s TTL + 成功后轮换 sessionId）+ ECDHE 一次性密钥对（D17，v6）+ pepper 生成与验证器存储 + 限流（D14 指数退避：1s->2s->4s…，上限可配，v6 更正，非硬锁）+ 未认证面资源上限（challenge 表上限/TTL 清扫、并发登录上限、挂起 upgrade 超时 destroy）+ 审计。
- 会话建立（Ks 内存态，默认浏览器使用期 + 12h 宽限，可配固定时长），WS upgrade 密钥确认（首帧可解 + 帧头 sessionId，D13）；登录响应含**密钥确认帧**（v7）。
- 代理转发：网关 → 127.0.0.1 内层 dsh web。
- Windows 防火墙首次放行提示。
- **验收**：手机/电脑浏览器输 token 进 DSH；错误 token 触发指数退避（序列 1s->2s->4s…，成功后复位）；录下的登录 proof 重放必拒；直连 WS 被拒；同 token 两次登录所得 Ks 不同（salt 服务端每次随机，v6）；**配置迭代数 <100k 的自定义口令启动被拒**（v7）。（v9 修订注【已实施】：迭代下限提至 <300k 拒，见 D26）

### 阶段 2：自加密数据面（2~3 天）
- 客户端加密插件：fetch 包装 + WS 帧包装（AEAD + 帧头 sessionId + **方向子密钥 Ks_c2s/Ks_s2c（v7）** + 方向独立 seq + 会话级窗口 + 计数器 nonce + 分帧 + 可选 padding）+ **请求行入密文体（D18：统一通用路径 POST /api/rpc，真实 method+path 进 AEAD 体，v6）**；Ks 为非导出 CryptoKey，默认 sessionStorage，可选"记住此设备"（IndexedDB + 恢复握手派生子会话，D19，v7）。**加载方式：官方 dsh.client 客户端模块（v8），esbuild 构建，会话探测区分直连/经网关路径**。（v9 修订注【已实施】：Ks 为 JS 字节（record v2），AEAD 为 ChaCha20-Poly1305；"非导出 CryptoKey"语义随 v9 移除，见 §5.3 XSS 行）
- 明文头白名单 + 语义头进密文体；流式/SSE/Range/multipart 重建。
- 网关解密代理 + 会话密钥管理 + 登出/超时。
- **设置面板（v8 新增）**：DSH 设置"远程访问"分区（settings.section 插槽 + DSH 设计令牌）+ `/api/remote-gateway/*` 自建 API（state/config/enable/token 轮换与禁用/logout-all）+ gateway.yml 共用。
- **验收**：内网抓包确认登录与数据面流量无 token、无明文内容、无真实请求路径（只见通用路径，D18）；断线重连会话续用且旧帧跨连接重放必拒；MAC 失败仅断开该连接、会话可续用（v6）；设置面板在直连与经网关两种路径下可读写配置、token 轮换立即杀会话、弱迭代配置被拒。

### 阶段 3：TLS 开关与测试收尾（1~2 天）
- `tls: auto` 自签证书（SAN 必须含实际访问用的 IP/主机名，否则浏览器照样告警，v6）+ `dsh-remote ca` 根证书导出；`tls: path` 加载外部证书；**tls:auto 下 crypto 保持开启的验证（v7：双层加密场景功能无回归，原 TOFU 签名清单已移除——D15 改判，明文源下页面级检测无证明力；省下的工作量投入本项）**。
- relay 场景配置模板与文档（实际验收待定）。
- 协议测试套件（见 §9）+ 端到端抓包验证 + 文档（README、场景配置示例）。
- **验收**：四场景矩阵各跑通一遍，自加密/TLS 切换无回归；`dsh-remote ca` 导出的根证书安装后远程访问无警告；**tls:auto 未装根证书时抓包确认数据面仍为 AEAD 密文（v7）**；设置面板与 CLI 对同一配置读写一致、界面风格与 DSH 一致（明暗主题跟随系统）；**端口/TLS/crypto 热重载成功、失败回滚、切换期间会话被正确杀死**（v8）；**简单性能基准**（并发吞吐/大文件分帧/低端设备 PBKDF2 估算）输出到 README（v8，不设硬指标）。

### 阶段 4（本次不做，预留接口）
- 原生 App：复用自加密协议或 TLS + 固定指纹（二维码配对），网关代码不动。
- 任务完成推送、PWA 化。
- 待阶段 3 验收通过后另行评估立项。

---

## 9. 测试计划

- **协议单元测试**：nonce 唯一性/复用检测、seq 重放/乱序/窗口/**跨重连重放**、**跨方向 nonce 不碰撞（Ks_c2s/Ks_s2c 下同 seq 帧加解密互不通用，v7）**、篡改密文必失败、密钥轮换（宽限期内旧帧可解、宽限后全拒；**轮换后 Ks′ 由旧 Ks 链式派生、不再回到 k**，v6；**未验证的轮换帧被忽略**，v7）、登出后旧帧全拒、padding 开关后密文长度对齐固定块、**MAC 失败仅断该连接不杀会话**（v6）。
- **登录测试**：challenge 一次性（重放已用 proof 必拒）、TTL 过期、会话固定（登录后旧 sessionId 失效）、pepper 缺失时验证器不可用且不可离线破解、自定义口令离线暴力（600k 拉伸生效）、验证器不可逆、**同 token 两次登录 Ks 必不同**（salt 服务端随机 + ECDHE 一次性，v6）、**ECDHE 前向保密**（仅有录流量 + 事后窃得 token/pepper 无法解密历史会话，v6）、**密钥确认帧**（登录响应不可解时客户端不发业务数据，v7）、**外层公钥副本缺失/不一致被拒**（proof 内公钥为唯一权威，v7）、**challenge 作废连带服务器一次性 ECDH 私钥销毁**（同 challenge 二次握手必失败，v7）。
- **限流测试（v5）**：退避序列（1s→2s→4s…）、退避上限、成功登录后复位、XFF 伪造（仅信任已知代理）、共享 IP（同源代理）下无整体锁死。
- **会话测试（v5，v6 补，v7 改存储策略）**：多标签页独立会话互不干扰、被动窃取 cookie 无法使用数据面（帧不可解即拒）、WS upgrade 无密钥确认被拒、密钥轮换后在途帧宽限、token 轮换杀死全部会话、网关重启后旧帧全拒且客户端引导重登录、**D18 请求行隐藏**（抓包只见通用路径，重放真实路径明文请求被拒，v6）、**sessionStorage 关标签后 Ks 失效（重开需重登）**、**"记住此设备"恢复握手**（新标签派生 Ks_tab 子会话、主会话登出/超时后子会话全失效、录下恢复握手流量无法派生 Ks_tab，v7）、**非导出 CryptoKey 经存储恢复后仍不可导出**（v7）。（v9 修订注【已实施】：末条随 CryptoKey 移除——v9 起 Ks 为 JS 字节，无"不可导出"可供断言，该用例已由引擎一致性/字节往返用例取代。）
- **crypto: off 回归（v7）**：该模式下会话 cookie（HttpOnly+SameSite=Strict）承载数据面认证；无 cookie 的 /api 与 WS upgrade 请求被 401/destroy；cookie 登出即失效。
- **设置面板与自建 API（v8）**：GET/PUT config 读写 gateway.yml 一致（与 CLI 共用文件）；弱迭代/非法配置写入被拒；token 轮换后全部会话被杀（验证器指纹监视）；enable/disable 正确生成/删除验证器与 pepper；state 端点返回的 token 与 CLI `token` 一致；直连回环与经网关（AEAD）两种路径下 API 均可用；未登录（无 cookie/无帧）请求 `/api/remote-gateway/*` 被拒。
- **端到端**：Wireshark 抓包断言无 token/明文/**无真实请求路径**（D18，v6）；手机浏览器真实操作；WS 直连绕过尝试；登录 proof 重放尝试；注入垃圾帧后连接断开但会话可续用（v6）。
- **兼容**：Chrome / Edge / Safari / 手机浏览器的 WebCrypto（自定义口令模式 PBKDF2 60 万次性能与兼容；ECDH P-256 / deriveKey 非导出密钥 / IndexedDB 结构化克隆 CryptoKey——仅"记住此设备"路径用到，v7 注明）；自签证书 SAN 含访问 IP/主机名时各浏览器无告警（v6）。（v9 修订注【已实施】：浏览器引擎已切 noble 纯 JS（任意安全上下文可用），WebCrypto 兼容面不再相关；新增 compatibility 关注点 = noble 在低端浏览器/环境的 JS 引擎兼容与性能，见 engine.test.js 与 benchmarks/BENCHMARK.md）
- **回归**：自加密 on/off、TLS off/path/auto 五态切换（**tls:auto 下自加密保持开启为预期态**，v7）。

---

## 10. 风险与开放问题

1. **客户端插件接缝未验证**（阶段 0 首要任务）：若 `dsh-client-connection` 不支持干净包装，备选方案是网关侧注入（`tapIndex` 注入的启动脚本接管 fetch/WS）。
2. **主动 MITM 边界**：自加密不防；文档中明确，TLS 开关兜底（自签 + 可选装根证书，或公网真证书）。
3. **DSH RC 版本耦合**：0.1.0-rc.6 为当前基线（2026-08 复核一致），升级时回归测试。
4. **大流量性能**：AEAD 分帧开销与并发，需简单基准（内网场景预期无压力）。
5. **IPv6 直连的不确定性**：动态地址（DDNS）、对方无 IPv6 时不可达——属部署拓扑问题，非插件问题；第三方可信中转（Tailscale Funnel / Cloudflare Quick Tunnel）可作为该场景的替代拓扑。
6. **浏览器端 PBKDF2 性能**：随机 token 模式可调低迭代数（无字典攻击面）；自定义口令模式保持 600k，低端手机约数百毫秒，可接受；迭代数可配。
7. **relay 场景验收待定**：无中转服务器/域名时，本期以配置模板与文档交付，实际验收后续决定。
8. **Windows 防火墙首启弹窗**：OS 强制行为，插件无法代码绕过；以启动提示引导放行一次。
9. **pepper 丢失**：现有验证器全部失效，需重置 token（重新生成即可，无历史会话残留）。
10. **CLI 扩展点缺失**：`dsh remote` 子命令不可行（web-startup 私有 commander 解析，无第三方扩展点），改伴侣二进制 `dsh-remote`；上游若提供扩展点再迁移（v3）。
11. **/api 围栏语义是升级风险面**：网关的 Host/Origin 改写依赖围栏当前实现（回环/trustedHosts/sec-fetch-site/Origin 匹配）；已列入 seam-probe 与升级回归清单（§4.4）。
12. **静态资产明文是接受边界（v5，v6 更正授权语义）**：应用代码可见（公开仓库），经 cookie 授权（公开代码，泄露无损）；请求路径已入密文体（D18）；字面全量密文需开 TLS（D12）。
13. **应用 XSS = 在线冒用会话（v5，v6 缓解，v7 收窄窗口，v9 降级）**：Ks 为非导出 CryptoKey（XSS 可用不可偷，离线盗取被阻），默认 sessionStorage 把离线盗取窗口缩到标签页存活期；DSH 渲染 AI 输出，XSS 面真实。缓解：严格 CSP + Ks 最小作用域 + 引导脚本与数据面分离；无法根治，威胁模型明示（§5.3）。（v9 修订注【已实施】：Ks/K 已为 JS 字节，**可用且不可偷 → 可用且可偷**——离线盗取无平台阻拦，缓解只剩 sessionStorage 窗口 + CSP，见 §5.3 XSS 行。）
14. **页面级 MITM 不防也不检测（v7 改判 D15，v5/v6 的 TOFU 机制已移除）**：明文 HTTP 下页面内验签代码可被连同整页替换，任何页面级检测无证明力；后果限于骗取本次输入的 token 与假 UI，数据面凭 Ks 绑定不可被冒用；彻底防主动 MITM 需 TLS。配套要求：登录页明示"请核对地址"，文档写明剩余风险。
15. **自定义口令离线暴力面（v6）**：录下 {salt, challenge, proof} 可离线验证口令猜测（600k 拉伸是缓解不是消除）；随机 32B token 无此面。默认随机 token，文档明示。
16. **中转场景 knownProxy 缺配（v6）**：未配置时退避退化为会话维度，攻击者可无限换 sessionId 绕过退避；以未认证面并发上限兜底，relay 模板必须写明配置 knownProxy。
17. **"记住此设备"的源级持久 Ks（v7，D19）**：IndexedDB 持久 Ks 在攻击者可冒充同源页面期间可被直接调用（非导出只防"偷"不防"用"）；该选项为显式 opt-in，登录页与文档明示剩余风险；默认 sessionStorage 不受此影响。（v9 修订注【已实施】：Ks 为 JS 字节持久化，防"偷"语义随 CryptoKey 移除——措辞升为"可调用且可偷（JS 字节）"。）
18. **官方客户端模块机制依赖（v8）**：客户端面（数据面包装 + 设置入口）依赖官方 dsh.client 加载机制（引导图格式、`/plugins/<id>/client.js` 路由、bundle 格式）——升级 DSH 时若机制变更需回归；阶段 0 实测建立基线，seam-probe 对 client 加载失败 fail-loud（无法包装时拒绝静默降级为明文直通）。
19. **设置 API 暴露面（v8）**：`/api/remote-gateway/*` 挂内层 webServer（回环/trustedHosts + 围栏），远程经网关时数据面 AEAD 保护；本机直连时回环可信。若用户将内层 host 配置为 0.0.0.0（官方允许），该 API 会暴露到 LAN——seam-probe 已对非回环 fail-loud（§4.4），文档明示"内层必须 127.0.0.1"。
20. **热重载风险（v8）**：端口/TLS/crypto 热切换需重建网关监听器——切换失败必须回滚旧监听（不静默降级）；crypto/TLS 切换杀全部会话（客户端重新登录，属预期）；切换瞬间在途连接断开（可接受，重试即可）；监听器重建与 Windows 防火墙提示联动（切换端口可能再次触发系统询问）。

---

## 11. 否决项记录（讨论中排除的方案）

| 方案 | 否决原因 |
|---|---|
| 无 pepper 的明文验证器（验证器=密钥） | 存储泄露即可登录，与"泄露不可用"承诺矛盾（v2 审查否决） |
| 服务端加密 token、客户端网页解密登录 | 密钥/密文走同一明文通道 = 无效加密；只保护凭据不保护数据；网页代码本身不可信（首次加载问题） |
| 纯 HTTP + 自定义完整协议（重造 TLS） | 有现成 TLS；自加密只需"薄协议层 + 审计原语"，不重造完整协议栈 |
| 强制用户安装信任证书（CA）作为默认路径 | 违背默认开箱即用；改为远程无中转访问场景的可选项 |
| 5 模式矩阵（内网 HTTP/内网自加密/外网 App 自加密/外网自签 TLS/服务器转发） | 收敛为"1 套代码 + tls/crypto 两开关 + 部署拓扑"；转发不是模式 |
| 加密层叠加（TLS + 自加密同时开） | 无安全收益，纯开销；铁律：加密只留一层（relay 拓扑除外——两条不同路径，见 D1/D12） |
| 全量 AEAD（零证书下） | 浏览器原生资源加载（script/link/img/module import）无法被 JS 包装层拦截；明文 HTTP 下 Service Worker 不可注册；字面全量密文只能经 TLS（v5 审查否决，改数据面加密 D12） |
| cookie 作为数据面身份 | 明文 cookie 可被被动嗅探者劫持已认证通道；"一 cookie 一会话"导致多标签页互顶（v5 审查否决，改 Ks 持有即认证 D13） |
| 登录失败硬锁（5 次/15 分钟） | 共享出口 IP（relay）下攻击者打错几次即锁死全体用户（v5 审查否决，改指数退避 D14） |
| 静态指纹比对作为 TOFU 机制 | F 是公开值，可被嗅探并原样嵌入假登录页，比对通过即骗得 token，无证明力（v6 审查否决，改签名清单 D15） |
| ChaCha20-Poly1305 算法可配 | 浏览器 WebCrypto 无此原语，实现只能引入 JS/WASM 库，违反原则 5 “零自定义密码学”（v6 删除；AES-GCM 硬件加速已足够）（**v9 反转：noble 引入后该否决前提消失，AEAD 全面切 ChaCha，见 D25**） |
| 会话密钥仅由 token 派生（无 ECDHE） | 录流量 + 日后窃取 token 即可回解全部历史会话，无前向保密（v6 审查否决，改 D17） |
| TOFU 签名清单（v6 方案整体） | 明文 HTTP 下页面内验签代码自身经同通道加载，可被在路攻击者连同整页一起替换（明文源无 Service Worker、无证书锚点），"第二次起可检测"不可兑现；签名可被原样转发；数据面安全由 k+ECDHE 自护不依赖它（v7 审查否决，D15 改判：不做页面级完整性检测，要防 = TLS） |
| Ks 默认存 IndexedDB | IndexedDB 属"源"级存储，在路攻击者冒充同源页面可直接调用非导出 Ks（非导出只防"偷"不防"用"），已登录用户刷新一次页面即被静默冒用会话且无警告；改默认 sessionStorage + 显式 opt-in 的"记住此设备"（v7 审查否决，D19） |
| `tls: auto` 自签时自加密让位 | 未装根证书的自签 TLS 只加密不认证，不构成可验证的加密层；让位 = 丢掉 token+ECDHE 这个唯一抗主动 MITM 绑定；双层 AES-GCM 有硬件加速、开销可接受且该场景罕见（v7 审查否决，D1 收紧：仅 `tls: path` 真证书让位） |
| 数据面两方向共用 Ks + seq 计数器 nonce | 双方各从 0 计数，(key, nonce) 对跨方向重复 = GCM 复用灾难；改方向子密钥 Ks_c2s/Ks_s2c = HKDF(Ks, dir)（v7 规格修正） |
| 网关侧 index.html 重写注入客户端插件（v4 曾采用） | 设置入口需求使插件必须启用官方 dsh.client 客户端模块机制；统一走官方机制后 index.html 注入成为多余注入面（v8 改判移除，D20）；两种路径（直连/经网关）由会话探测自动区分，安全性等价 |
