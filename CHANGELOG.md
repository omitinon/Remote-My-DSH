# Changelog

本项目的所有显著变更都会记录在此文件中。

### 本批次：登录页防安全键盘（掩码文本框 + 剪贴板粘贴按钮）+ 测试聚合补齐（2026-08-23）｜✅ 已同步

#### Changed

- **`src/web/login.html`**：token 输入框 `type="password"` → `type="text"`（`autocomplete="off"` / `autocapitalize="none"` / `autocorrect="off"`），并新增「粘贴」辅助按钮（`id="paste"`）。根因：手机平台（尤其国产 ROM/浏览器）对密码框强制启用**安全键盘**并禁用剪贴板粘贴，与登录页「粘贴访问令牌」的交互直接冲突。
- **`src/web/style.css`**：`#token` 视觉掩码 `-webkit-text-security: disc`（Chrome/Safari/Edge 生效，Firefox 桌面显示明文——单用户登录页可接受）；粘贴按钮走 `button.secondary` 挤窄样式。
- **`src/web/login.js`**：粘贴按钮在点击手势内用 `navigator.clipboard.readText()` 读取剪贴板并填充输入框；`navigator.clipboard` 不存在（非安全上下文）时移除按钮避免死控件；新增 `pasteToken` / `errClipboard` 中英文案。
- **`tests/login-page.test.js`**：+1 条断言（输入框为 text 非 password、粘贴按钮存在、clipboard 逻辑入 bundle）。
- **`tests/index.js`**：**聚合补齐**——`login-page.test.js`、`integrity.test.js`、`listener.test.js`、`integration/login-register-seq.test.js` 四个文件此前未在聚合入口中引用。Node 24 下 `node --test tests/` 仅执行 `tests/index.js` 聚合集（见该文件头注释），这 4 个文件**从未在 `npm test` 中运行**（login-page 8 条 + 其余 12 条 = 20 条）；补齐后全量 `npm test` 由 325 升至 **345**（21 套件）。
- **`AGENTS.md`**：验证入口测试数 325 → 345（21 套件）。

（来源：用户反馈"设置复杂密码后手机弹安全键盘、无法复制粘贴"——`type="password"` 触发平台安全键盘；聚合缺口为对比 `node --test tests/` 与单文件运行结果不一致时自查发现（此前 login-page 断言对构建产物有效但对全量计数无贡献）。全量 `npm test` 345 条（21 套件：344 通过 0 失败 1 跳过）+ `npm run build` 通过。Git 提交含 `src/web/login.html`、`src/web/style.css`、`src/web/login.js`、`tests/login-page.test.js`、`tests/index.js`、`AGENTS.md`、`CHANGELOG.md`。）

### 本批次：登录验签 noble 回退（仅安全上下文内）+ 非安全上下文明确提示（2026-08-23）｜✅ 已同步

#### Changed

- **`src/protocol/engines/browser-engine.js`**：新增 `ed25519Verify(signature, message, publicKey32)`——基于已有依赖 `@noble/curves/ed25519.js` 的纯 JS Ed25519 验签（与 node WebCrypto 同密钥材料，`tests/engine.test.js` 交叉验证）。
- **`src/web/login.js`**：`verifyLoginParams` 重构——① **非安全上下文（明文 HTTP 非 localhost）**：`crypto.subtle` 缺失时拒绝继续并显示明确提示 `httpsRequired`（原为误导性的 `sigFail`「登录参数校验失败…已中止登录」），保留防页面级 MITM 取 token 的立场；② **安全上下文但浏览器无原生 Ed25519 WebCrypto**（Safari<17 / Firefox<128 等）：`importKey` 抛 `NotSupportedError` 时回退 noble `ed25519Verify`（raw 32B 公钥 = SPKI DER 尾部 32B），修复老浏览器 HTTPS 登录兼容；③ 顺带修正 PEM 清理正则 `\\s` → `\s`。新增 `httpsRequired` 中英文案（zh/en）。
- **`tests/engine.test.js`**：新增 1 条——noble `ed25519Verify` 与 node Ed25519 交叉验证（正确签名/篡改签名/异密钥/篡改消息四态，SPKI 尾部 32B 断言）。

（来源：总审查子代理 P1/P2 结论——"明文 HTTP 非 localhost 登录不可用"确为代码级缺陷：`login.js` Ed25519 验签唯一依赖 `crypto.subtle` 且无纯 JS 回退。用户裁决方案 A：回退仅限 HTTPS 安全上下文内，HTTP 下仍拒绝并给出明确指引。全量 `npm test` 325 条（19 套件：324 通过 0 失败 1 跳过）+ `npm run build` 通过。Git 提交含 `src/protocol/engines/browser-engine.js`、`src/web/login.js`、`tests/engine.test.js`、`AGENTS.md`、`CHANGELOG.md`。）

### 本批次：总审查跟进修复（2026-08-23）｜✅ 已同步

#### Changed

- **`src/web/style.css`**：移动端 `.fingerprint` 静态化块补 `padding-bottom: max(10px, env(safe-area-inset-bottom))`，避免 iPhone 底部 home 指示区贴近信息块。
- **`README.md`**：「浏览器端加密依赖 crypto.subtle」措辞精确化为「登录参数 **Ed25519 验签**依赖浏览器安全上下文的 WebCrypto `crypto.subtle`」（中英四处，与 `src/web/login.js` 实际调用点一致）。
- **`AGENTS.md`**：验证入口测试数 `316/317` → `324`（与实测一致，上批已过期）。
- **`pnpm-workspace.yaml`**：`allowBuilds.esbuild` 模板占位符 `set this to true or false` → `esbuild: true`。

（来源：总审查子代理对 commit `426b661` 的 P2 跟进项（审查结论：CSS 无回归、文档与测试数字属实、无凭据泄露；核心发现「明文 HTTP 非 localhost 登录不可用」为代码级缺陷——`src/web/login.js` Ed25519 验签依赖 `crypto.subtle` 无纯 JS 回退，noble 回退方案另行决策）。全量 `npm test` 324 条（19 套件：323 通过 0 失败 1 跳过）+ `npm run build` 通过。Git 提交含 `src/web/style.css`、`README.md`、`AGENTS.md`、`CHANGELOG.md`、`pnpm-workspace.yaml`。）

### 本批次：移动端登录页指纹块遮挡修复（2026-08-23）｜✅ 已同步

#### Changed

- **`src/web/style.css`**：修复手机窄屏（`@media (max-width: 480px)`）下底部 `position: fixed` 的「连接核对」指纹面板覆盖登录表单（登录按钮被遮挡、无法点击）——手机端改为文档流布局（`.fingerprint { position: static; margin: 12px auto 0; width: min(720px, calc(100% - 24px)); }`），卡片完整可见、页面可滚动。桌面布局不变。
- **已定位（README 收尾已同步，登录页提示留待后续改码）**：手机/非 localhost 走明文 HTTP 时登录页加密路径依赖安全上下文（`crypto.subtle`），登录必失败并显示误导性的「登录参数校验失败」——正确姿势是强制 TLS（`tls: auto` 或真证书）；本次收尾已在 `README.md` 补「零配置上手」与「重要提示」两处中英说明（非 localhost 必须 HTTPS）。

（来源：真机（手机 Safari/Chrome 经局域网 IP）复现——登录页指纹块遮挡登录按钮；修复后真机 HTTPS 登录通过。本次从源码重建 `lib/`（`npm run build`）；全量 `npm test` 324 条（19 套件：323 通过 0 失败 1 跳过）+ `npm run pack:smoke` 通过；`tests/` 未改动。收尾同步：README「零配置上手」「重要提示」中英四处 + AGENTS.md 批次索引；Git 提交含 `src/web/style.css`、`README.md`、`CHANGELOG.md`、`AGENTS.md` 与新增锁文件。）

### 本批次：v0.1.1 发布（2026-08-22）｜⏳ 未同步

#### Changed

- **`package.json`**：版本 `0.1.0` → `0.1.1`；tag `v0.1` 重命名为 `v0.1.0`（老 tag 规范化为三段式）。
- **发布内容**：v0.1.1 聚合 v0.1 之后的 4 个代码提交——登录参数 Ed25519 签名 + TLS 叶证书指纹核对（`d62731d`）、TLS 证书事务化写入与自定义链校验 + 低版本 Node 测试兼容（`6dd6625`、`db604f1`）、设置面板「Token 轮换周期」设置项（`318308c`）——即 GitHub Release 文案「一点安全加固，设置页UI小改」。
- **发布方式**：推送 `v0.1.1` tag 触发 `release.yml`（Trusted Publishing/OIDC）自动 `npm publish --provenance`。

（来源：用户要求发布 v0.1.1 并把老 tag v0.1 改名 v0.1.0。版本号与 tag 变更，不改业务代码。）

### 本批次：examples 模板精简与文档对齐修复（2026-08-22）｜✅ 已同步

#### Changed

- **`examples/gateway-lan.yml`、`examples/gateway-ipv6.yml`、`examples/gateway-relay.yml`**：精简头部注释量（保留安全关键语义——LAN 零步骤的 Secure Context 平台限制、crypto 让位规则、IPv6 自签 SAN/重签与装根证书可选、relay 拓扑区分与 knownProxy 必配），删除冗余的 PLAN.md 章节引用与步骤化说明；修正 `gateway-lan.yml` 迭代数注释旧值 `>= 100000` → `>= 300000`（与 `src/protocol/core.js` `PBKDF2_ITERATIONS_MIN` 一致）；三条模板仍通过项目 `parseConfig` 校验（`gateway-relay.yml` 的 `tls: off + crypto: on + knownProxy` 组合语义不变）。
- **`AGENTS.md`**：`examples/` 目录行描述由「LAN、IPv6、自签 TLS、relay 配置模板、browse picker overlay」改为「3 份场景模板（LAN/IPv6 自签/relay 中转）+ browse picker overlay」，与 README/PROJECT/PLAN 的「三份场景模板」口径统一（自签 TLS 场景即 `gateway-ipv6.yml` 的 `tls: auto`，无独立模板文件）。
- **`PLAN.md`**：§4.6 配置项清单的 PBKDF2 迭代数描述旧值 `>= 100k` → `>= 300k`（与 D26/`core.js` 现行档位一致；PLAN 中其余 100k 均为版本沿革史实，不改）。

（来源：examples 目录完整性审查——缺「自签 TLS」文件实为描述冗余、非缺文件；模板字段校验通过但注释含过时迭代数。纯文档/注释改动，未触碰 `src/`、`lib/` 或测试。收尾：本批次与下方 README 双语化 / CI badge / TLS 事务 / 自定义证书主题化共 5 个批次统一整理同步——README 双语化与 CI badge 已含在工作树 README 改动中；按用户新偏好（2026-08-22，仅当批次改动 README 引用的内容时才同步 README），examples/TLS/自定义证书批次只同步 PROJECT.md 与 AGENTS.md，不同步 README；`README.draft.md` 双语化草稿移入 `archive/`（gitignore 冻结）。）

### 本批次：README 全文中英双语化（2026-08-22）｜✅ 已同步

#### Changed

- **`README.md`**：将此前仅开头简介与「它是什么」两处中英对照的部分双语版补全为全文中英双语——每个小节标题改为「中文 / English」格式（`一、它是什么 / What It Is`、`二、给想用的人 / For Users`、`三、给想了解的人 / For the Curious`、`结语 / Conclusion`）；正文沿用既有「中文正文 + 英文 blockquote 紧跟其后」的对照格式；CLI 与常用配置两张表格在中文表后各附一张 `>` 前缀英文表；快速开始的 bash 代码块注释改为「中文 / English」并新增英文下载链接注释；结语中文原文保留，英文译文放 blockquote。所有中文原文逐字保留，仅新增英文对照，未改动构建、源码或测试。

（来源：用户反馈当前 README 只完成了一部分的双语化，要求补全为完全双语。纯文档改动，由主 Agent 直接完成，不改业务代码。）

### 本批次：README CI badge 固定主分支（2026-08-22）｜✅ 已同步

#### Changed

- **`README.md`**：CI badge 图片与跳转链接显式绑定 GitHub `main` 分支，避免默认 workflow 页面展示其他分支或历史运行状态。

（来源：用户反馈 GitHub README 中 CI 状态显示不正确；仅调整 badge 链接，不修改 workflow 或构建逻辑。）

### 本批次：TLS 证书事务与低版本 Node 测试兼容（2026-08-22）｜✅ 已同步

#### Changed

- **`src/server/selfsigned.ts`、`src/server/tls.ts`**：自签证书的根 CA、叶证书和私钥改用可恢复的临时文件/备份交换事务写入；缓存复用前同时校验证书用途、有效期、根 CA 能签发叶证书、SAN 覆盖当前探测地址及私钥匹配，损坏或不一致时重新生成，避免留下混搭的 TLS 文件。自定义证书导入继续支持非 leaf-first bundle，并补强链路名称连续性、中间 CA 有效期/basicConstraints/keyUsage、叶证书 serverAuth 和 DNS/IP SAN 校验。
- **`src/server/settings-api.ts`、`tests/integration/settings-api.test.js`、`tests/tls.test.js`**：CA 下载纳入设置 API 串行变更队列；下载前统一核验当前三件自签材料，发现缺失/不一致时重建并热重载，响应内容与实际服务叶证书保持同一 CA 链；新增非 auto TLS 拒绝、缺失材料修复、链路排序、用途/有效期/SAN/issuer 连续性和错误私钥回归。
- **`tests/transport.test.js`、`tests/transport-refresh.test.js`**：为 Node 20/22 未提供全局 `CloseEvent` 的测试运行时，在 vm 沙箱加载前提供保留 `code`/`reason`/`wasClean` 的最小 Event 兼容兜底；优先使用原生全局，避免测试基建因 `ReferenceError` 失败。
- **`.github/workflows/ci.yml`**：CI 固定使用 Node 22；由于全量测试直接导入 `.ts` 源文件，Node 20 暂不纳入源码测试质量门；包运行时 `engines >=20` 保持不变。

#### Verification

- `npm test`：最终串行运行 **324 tests / 323 pass / 1 skipped / 0 fail**。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过（97 文件）。

（来源：当前工作树 TLS/自签缓存、Settings API 与 transport 测试差异；以及 GitHub CI 的 CloseEvent 兼容性排查。未修改业务测试语义、`lib/` 或历史 archive 文档。）

### 本批次：自定义证书「选择文件」按钮主题化（2026-08-22）｜✅ 已同步

#### Changed

- **`src/client/panel.ts`**：TLS 导入区的原生 `<input type="file">` 全部替换为主题化文件选择器——新增 `pickedTls` 状态（bundle/cert/key 三槽已选文件名）与 `pickTlsFile(slot)` 回调；三个文件输入（bundle 单行 + cert/key 双列）改为「label.remote-my-dsh-file-picker」结构：透明 input 绝对定位覆盖整个控件（点击任意位置打开选择器、键盘可聚焦），左侧 span 显示已选文件名（未选时显示灰色 hint 文案，复用 `config.tls.bundle`/`certFile`/`keyFile`），右侧 `remote-my-dsh-file-picker-btn` 芯片「选择文件/Choose file」。refs 与 `importTlsCertificate` 读取逻辑不变。
- **`src/client/panel.css`**：删除废弃的 `.remote-my-dsh-file-label` 及其 input 规则；新增 `.remote-my-dsh-file-picker`（胶囊：36px、`--dsw-alias-border-l2` 边框、radius 12px、layer-1 背景，与 `.remote-my-dsh-btn` 同风格）、`:hover` 背景反馈、`:focus-within` 品牌色光环（与 `.remote-my-dsh-input:focus` 同款 box-shadow）、`.remote-my-dsh-file-input`（`position:absolute; inset:0; opacity:0` 覆盖层）、`.remote-my-dsh-file-picker-name`（主色 + 省略号截断）、`-hint`（三级色）、`-btn`（小芯片按钮）样式；移动端 `.remote-my-dsh-tls-file-pair` 单列规则保留。
- **`src/client/i18n.ts`**：zh/en 新增 `config.tls.pickFile`（「选择文件」/「Choose file」）。

#### Verification

- `npm test`：**316/317**（19 suites，1 skipped，0 failed，与改动前基线一致）。
- `npm run build`：通过。
- `npm run pack:smoke`：通过（95 文件）。

（来源：用户反馈设置页自定义证书的「选择文件」按钮使用浏览器原生样式、不符合当前设计风格；纯前端样式修复，由主 Agent 直接完成。）

### 本批次：登录参数完整性与 TLS 叶证书指纹（2026-08-22）｜✅ 已同步

#### Added / Changed

- **登录参数 Ed25519 签名**：`src/server/signing-key.ts` 新增版本化 canonical JSON（固定覆盖 `salt`、`challenge`、`preSessionId`、`serverPub`、`cryptoOff`、`iterations`）和 Ed25519 签名；`GET /remote/login-params` 返回 `sig`、`sigAlg`、`pubId`，`GET /remote/server-signing-key` 提供 SPKI 公钥。签名私钥首次生成后持久化为 profile 下 `signing-key.pem`，采用临时文件 + 原子 rename、`0600` 权限；既有文件权限收紧失败或内容损坏均 fail-loud，不写入日志、文档或测试凭据。
- **客户端兼容策略**：`src/web/login.js` 在提交登录前用 WebCrypto Ed25519 校验完整签名；签名字段缺失或旧网关公钥端点不可用时提示兼容路径并继续旧登录，完整签名存在但格式、`pubId` 或验签无效则阻断。公钥和指纹不缓存、不建立持久信任，也不因变化硬阻断；签名只保护真实登录页参数完整性，页面完整性仍依赖 TLS。
- **TLS 叶证书核对端点**：`GET /remote/server-fingerprint` 返回实际服务叶证书的 SHA-256 指纹、SAN、有效期及 `tls` 状态；证书链不要求 leaf-first，服务端通过私钥公钥匹配识别叶证书后再计算指纹，并按叶证书优先顺序处理导入链。指纹解析或匹配异常不泄露内部错误，记录审计并返回 `503 tls-fingerprint-unavailable`；`tls:off` 明确标记为仅供参考。
- **审查修复与测试**：收紧签名私钥文件权限、保留 Ed25519 公钥身份跨重启稳定性，修复非 leaf-first 证书匹配/导入排序；服务端对指纹异常统一审计并返回 503，客户端对完整性失败阻断、旧网关按兼容策略处理。新增 `tests/integrity.test.js` 验证 canonical 字段任一变更即验签失败、签名身份跨重启稳定和叶证书指纹格式稳定；既有 TLS/refresh/device 回归保持通过。相关文件包括 `src/index.ts`、`src/auth/login.ts`、`src/server/tls.ts`、`src/server/signing-key.ts`、`src/web/login.*` 及受影响测试。

#### Verification

- `npm test`：**316/317**（19 suites，1 skipped，0 failed，与当前工作树基线一致）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过（当前记录 95 文件）。

（来源：`REMOTE_PARAMS_INTEGRITY_PLAN.md` 已批准实现批次；主 Agent 根据当前源码、测试差异和安全审查结果整理。保留本文件其他未同步批次，不改业务源码、测试或 `lib/`。）

### 本批次：设置面板新增「Token 轮换周期」设置项（2026-08-22）｜✅ 已同步

#### Added

- **`src/client/panel.ts`**：新增 `TOKEN_LIFETIME_OPTIONS` 前端常量（与 `REFRESH_OPTIONS` 同构，9 档镜像后端 `REFRESH_POLICIES`：`once`/`10m`/`30m`/`1h`/`3h`/`6h`/`12h`/`1d`/`permanent`）；`formFromConfig`/`configPayloadFromForm` 透传 `tokenLifetime` 字段（此前面板提交靠 `...cfg` 展开原样携带后端值，UI 未暴露）；`validateConfigForm` 增加取值校验（不在 9 档即报错 `tokenLifetime`）；「记住此设备」有效期行下方新增「“访问令牌”轮换周期」设置行（CustomSelect，id `remote-my-dsh-token-lifetime`，结构照抄 refresh 行）。
- **`src/client/i18n.ts`**：zh/en 新增 `config.tokenLifetime`（标签）、`config.tokenLifetimeHint`（说明：时长档按周期自动轮换、once 为登录成功后立即轮换一次、permanent 为不自动轮换；轮换会使已记住设备的免登录恢复失效，但已保持的会话不受影响）、9 档选项文案（复用 refresh 选项文案）与 `config.tokenLifetimeError`。
- 后端零改动：`tokenLifetime` 字段已在 `src/config.ts`（schema/校验/默认 `permanent`）、`src/server/settings-api.ts`（GET state 返回、PUT config 透传校验）、`src/index.ts`（自动轮换定时器 `scheduleTokenRotation` + `rotateTokenInternal`）完整实现，设置 API 本就接受该字段。

#### Verification

- `npm test`：**316/317**（19 suites，1 skipped，0 failed；settings-api 并发 PUT 测试单独重跑 11/11 通过，确认一次全量中的失败为并发时序 flaky，与本批次改动无关）。
- `npm run build`：通过。
- `npm run pack:smoke`：通过（95 文件）。

（来源：用户提出「Token 轮换周期」设置项放在「记住此设备」有效期下方；经讨论确认可选项完全照抄 9 档、默认值保持 `permanent`；由主 Agent 直接完成。）

### 本批次：archive/ 移出 Git 版本控制（2026-08-22）｜✅ 已同步

#### Changed

- **`.gitignore`**：新增 `archive/` 忽略规则。
- **Git 跟踪**：`git rm -r --cached archive/` 将 `archive/` 下全部 23 个文件（旧一次性方案、验收记录、审查记录、bugreport 等）移出 Git 索引，磁盘文件原样保留，仅存在于本地工作区，不再随仓库分发；历史审查/方案文档此前已从根目录移入 `archive/`，提交后仓库不再含任何 archive 内容。`archive/ACCEPTANCE_STATUS.md` 原为文档同步目标之一，同步口径随之改为本地仅存。

（来源：用户要求当前 Git 不包含 archive/ 内文件。）

### 本批次：多轮代码审查修复与最终验收（2026-08-22）｜✅ 已同步

#### Fixed

- **认证与审计**：审计日志不再记录完整 `ridHex`；refresh single-flight 按规范化 challenge/nonce/proof 隔离不同提交，保留相同完整提交的幂等共享；兼容性说明同步修正。
- **客户端**：修复 `4k`/`16k` padding label 到 c2s wire block 的映射；注册 HTTP 200 carrier 读取前记录 s2c 序号消耗；移动适配避免相同文本反复写入并跟随语言切换。
- **反代与 WebSocket**：明文/RPC 错误统一对外返回 `bad gateway`；内层响应中断收敛；`login-params` 限制为 GET；未认证 outer WS 使用 64 KiB 上限，early upgrade head 在 endpoint 构造前拒绝超限，认证后恢复可信大帧上限。
- **会话轮换**：并发 carrier 共享同一 rot frame 且只消费一次 rot 序号，后续业务帧使用新密钥连续编号。
- **登录页**：IndexedDB 失败文案本地化并清理未使用导入。

#### Added

- 新增认证、代理、WebSocket、客户端、移动适配和会话轮换回归测试；新增 `round1-*.md`、`round1-review.md`、`round2-review.md`、`round3-review.md`、`final-review.md` 审查记录。

#### Verification

- `npm test -- --test-concurrency=1`：**316/317**（19 suites，1 skipped，0 failed）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过（96 文件）。
- `git diff --check`：通过。

（来源：用户要求的多轮 Sub Agent 审查、报告复核、低风险修复、补审和最终总审查。）

### 本批次：手机消息底部统计行压缩（2026-08-22）｜✅ 已同步

#### Added

- **`src/client/mobile-adapt.ts`**：新增 Phase-2 微调 4——逐消息 IconActions 时钟行压缩。DSH 每条消息底部操作栏的时钟/统计行是单个 span（`.p-xYUq_timeStart` / `.p-xYUq_timeEnd`，`MessageIconActions` 按 `clock === "start"` 二选一渲染），其 textContent 形如 `02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s`，在手机竖屏下会溢出/折行。新增 `compactMessageClock()`（时间/运行/首 token/吞吐四段映射，`02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s` → `02:25 · 11s · TTFT2.3s · 34t/s`，保留原 ` · ` 分隔符；超一分钟的 `{n}分{ss}秒` → `1m05s`；运行中无 ttft/tps 的 `02:25 · 用时 11秒` → `02:25 · 11s`；纯时钟行、无 run 的散段和未知文案原样保留 fail-safe）与 `renderClockLines()`/`restoreClockLines()`（多实例 live 集扫描，复用 stats 段的 `dataset.dshFull` 原文缓存 + 「当前文本既非缓存原文也非其压缩态即视为新数据」跟随逻辑；no-op 压缩清除缓存，未触碰行不带 bookkeeping）。SEL 表新增 `clockStart`/`clockEnd` 锚点（DSH 升级 hash 变更时单点更新）；`setupPhase2` 探针缺锚点 warn once、`teardownPhase2`/`syncPhase2` 恢复与跟随，模式与 stats bar 压缩完全一致。
- **`tests/mobile-adapt.test.js`**：harness `document.querySelectorAll` 支持 `.p-xYUq_timeStart`/`.p-xYUq_timeEnd` live 集；新增 `registerClock()`/`getClockEls()` helper；新增 4 个测试——`compactMessageClock` 全形态映射（满行/跨分钟/零分钟/小数吞吐/散段/未知文案）、mobile 作用域压缩 + uninstall 恢复、外部 re-render 实时跟随、无统计行在 mobile 作用域不被触碰。

#### Verification

- `npm test`：**303/304**（19 suites，1 skipped，0 failed）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过；`lib/client.js` 已含 `compactMessageClock`/`TTFT`/`p-xYUq_timeStart` 片段。
- `npm run pack:smoke`：通过（96 文件）。

（来源：用户希望手机查看时消息底部统计行与底部统计栏一样压缩显示，避免挤出屏幕外；由主 Agent 直接完成。）

### 本批次：手机底部统计栏数据更新后样式还原修复（2026-08-22）｜✅ 已同步

#### Fixed

- **`src/client/mobile-adapt.ts`**：修复手机竖屏下底部统计栏「首次显示紧凑、数据更新后变回完整原文」的问题，根因是两层叠加——
  1. **root 元素被 React 替换**：DSH 的 `StatsLine`（`dsh-client-ui-conversation` 运行时插件）对每个统计段用 `key={group}` 渲染，数据更新时整个 root div（及内部 span）被整体替换。原实现 `statsRoot` 只在首次挂载时缓存引用、`setupPhase2` 用 `if (!statsRoot)` 门控，替换后 `statsRoot` 指向已脱离 DOM 的旧元素，新 root 无事件绑定也无压缩，显示官方完整文案。
  2. **缓存不刷新**：`renderStats()` 对已缓存元素（`el.dataset.dshFull` 存在）不再更新缓存，即使元素被复用、`textContent` 被 DSH 改写，compacted 文本也冻结在首次的值。
  - 修复：`syncStatsRoot()` 每次渲染都重新探测 `.FJxK0a_root`，发现当前元素与 `statsRoot` 不一致即解绑旧监听、重绑新 root；`setupPhase2` 由 `if (!statsRoot)` 改为 `if (!statsRoot || query(SEL.statsBar) !== statsRoot)` 驱动重新绑定；`renderStats()` 的缓存刷新逻辑改为「当前文本既非缓存原文、也非其压缩态时视为新数据更新缓存」，让压缩值跟随 DSH 实时数字。

#### Added

- **`tests/mobile-adapt.test.js`**：测试 harness 的 `MockMutationObserver` 增加 `take()`/`takeSync()`（microtask 合并触发，`fireBodyObserver` 异步、`fireFrameObserver` 同步），对齐真实 MutationObserver 的合并 + 150ms debounce 行为；新增 `replaceStats()` helper 模拟 DSH 替换 root；新增回归测试「stats bar re-binds and re-compacts when DSH replaces the root element」，在未修复代码上精确复现（新 root 显示完整原文 `12 轮 · 25 步` 而非 `12/25`），修复后转绿。

#### Verification

- `npm test`：**300**（19 suites，1 skipped，0 failed）。
- `npm run test:protocol`：见下方记录。
- `npm run build`：通过（mobile-adapt 单独 esbuild bundle 通过）。

（来源：用户反馈手机适配注入的底部统计栏首次显示紧凑，一旦数据更新就变回原来样式；根因定位 + 修复 + 回归由主 Agent 直接完成。）

### 本批次：记住设备后同标签页刷新被踢回登录页修复（2026-08-22）｜✅ 已同步

#### Fixed

- **`src/client/session-state.ts`**：`SessionState.persist()` 非轮换路径现在始终回写当前 tab 会话的 Ks 字节（`rec.ks = b64(this.ksKey)`）。此前 resume/refresh 恢复链铸造的 tab 会话在内存中持有 Ks_tab，但首次 `commitC2s()`/`acceptS2c()` 触发的 `persist()` 只写 `sessionId`/`seqC2s`/`seqS2cNext`/`remember`，不写 `ks`——该残缺记录被写入 sessionStorage 后，**同标签页刷新**时 `hasGatewaySession()` 判为无会话、`restoreSession()`（strict）判为损坏并 fail-closed 跳 `/login`；而新开标签页因 sessionStorage 为空、走 IndexedDB resume 仍能恢复，故用户看到「新标签页正常、同标签刷新踢回」的差异。修复后 tab 记录与 login.js 写入的完整记录一致（相同 tab 存活期残余风险，PLAN §5.3）。

#### Added

- **`tests/transport-refresh.test.js`**：新增两阶段回归——① 全新 tab 走 IndexedDB resume 恢复后，首次业务 fetch 触发 `persist()`，断言 sessionStorage 记录携带 tab 的 `ks` 字节；② 用该记录模拟同标签页刷新重新引导，断言零网络请求、不跳 `/login`、数据面正常包装。

#### Verification

- `npm test`：**298/299**（19 suites，1 skipped，0 failed）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过。

（来源：用户反馈记住此设备后同标签页刷新被踢回输入令牌页；根因定位 + 修复 + 回归由主 Agent 直接完成。）

### 本批次：二维码入口暂时禁用（2026-08-22）｜✅ 已同步

#### Changed

- **`src/client/panel.ts` / `src/client/panel.css` / `src/client/i18n.ts`**：移除设置页二维码生成、展示和相关布局，仅保留访问地址、令牌复制；二维码登录改为中英文“将要实现”提示。
- **`src/web/login.html` / `src/web/login.js` / `src/web/style.css`**：移除登录页扫码按钮、摄像头扫描状态机、BarcodeDetector/jsQR fallback 及 URL 令牌预填；保留手动输入令牌登录，并显示二维码功能待实现提示。
- **`package.json` / `package-lock.json`**：删除设置页不再使用的 `qrcode` 依赖，保留 CLI 使用的 `qrcode-terminal`。
- **`tests/login-page.test.js`**：删除扫码实现断言，新增二维码入口不存在与待实现文案回归。

（来源：用户要求禁用当前设置页与登录页二维码功能，并将其标记为将要实现。）

### 本批次：TLS 证书引导、登录页扫码与令牌兼容修复（2026-08-21）｜✅ 已同步

#### Changed

- **`src/server/tls.ts` / `src/server/settings-api.ts`**：新增受控自签 Root CA 下载接口；新增证书 bundle 或 cert/key PEM 导入接口，校验证书用途、有效期和密钥匹配后以 0600、临时文件 + 备份交换保存到 profile 专用 TLS 目录，支持 Windows 重复替换、RSA/EC 公钥匹配和非 leaf-first bundle，并通过强制 listener 热重载事务处理失败回滚；不返回私钥、不提供任意路径下载，导入请求拒绝未知字段。
- **`src/client/panel.ts` / `src/client/i18n.ts` / `src/client/panel.css`**：远程访问设置页增加自签 CA 导出、自有证书上传和服务器路径两种配置入口，展示非敏感证书 metadata，并补充中英文安全提示与窄屏样式。
- **`src/web/login.html` / `src/web/login.js` / `src/web/style.css`**：登录页品牌改为 `Remote My DSH`；“记住此设备”说明改为令牌轮换周期内可直接登录；删除 notice 中的后果括号；增加本地摄像头二维码扫描，支持原有纯令牌二维码及当前同源 URL，加入参数请求去重、扫描取消保护和可选本地 Canvas/jsQR fallback，扫码后自动提交登录。
- **令牌兼容修复**：登录提交继续逐字节保留用户输入，不执行 `trim()`；二维码 URL 参数采用手动提取和 `decodeURIComponent`，避免 Base64 令牌中的 `+` 被解析为空格。因此 `93vlRrKP+C+BWB8qpD+04E7LjMf3bB85bFxQqyoBRuw=` 会按原始内容进入 PBKDF2/proof 链路。
- **`tests/login-page.test.js`**：新增品牌、安全文案、摄像头生命周期、扫码来源限制和 Base64 令牌字符保留回归。

#### Verification

- `npm test`：**294/295**（19 suites，1 skipped，0 failed）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过。

（来源：用户要求改善自签 CA/自有证书引导、登录页品牌与扫码体验，以及反馈复制含 `+`、`/`、`=` 的访问令牌后显示错误。）

### 本批次：修复记住此设备的注册响应判定（2026-08-21）｜✅ 已同步

#### Changed

- **`src/web/login.js`**：解析 `/api/rpc` 注册控制帧的 AEAD 响应，依据内层 `payload.status` 判定设备公钥绑定是否成功；不再把外层 HTTP 200 carrier 误当作业务成功，避免未绑定设备字段被写入 v3 IndexedDB。
- **`src/client/idb.ts`**：更新恢复材料注释，明确完整 R 从不落盘，resume 失效后仅保留设备绑定字段供 device-proof refresh。
- **`tests/integration/login-register-seq.test.js`**：补充 HTTP 200 carrier 与内层业务状态/序号契约回归。

（来源：用户反馈“记住此设备”在客户端 HTTP 连接中似乎不生效；根因是注册控制帧错误响应被外层 HTTP 200 掩盖。）

### 本批次：开源准备（2026-08-21）｜✅ 已同步

#### Added / Changed

- **新增文件**：`LICENSE`（MIT，Copyright © 2026 OneCat2015）；`SECURITY.md`（GitHub Security Advisory 上报渠道 + 安全模型摘要：算法公开/密钥保密、非 loopback 强制 AEAD 数据面、内层 webServer 必须回环绑定、R 恢复凭据不进 HTTP body）；`.github/workflows/ci.yml`（Node 20/22 矩阵跑 `npm test` + `test:protocol` + `pack:smoke`）与 `release.yml`（push `v*` tag 自动 `npm publish`，需配置 `secrets.NPM_TOKEN`）。
- **package.json**：补 `license: MIT` 与 `repository`（github.com/OneCat2015/remote-my-dsh.git）。
- **卫生核查**：git 历史无 gateway.yml/pepper/token/tgz/deploy 日志；`examples/` 模板无真实密钥；`npm publish --dry-run` 通过（95 文件，含 LICENSE）；npm 裸名 `remote-my-dsh` 官方源空闲。
- **GitHub**：用户已预建公开空仓库 `OneCat2015/Remote-My-DSH`（描述「一个Deepseek Harness远程插件（AI Coding注意）」），本地代码首推待 archive/ 决定与提交授权。
- **来源**：用户拍板开源方案——平台 GitHub、许可证 MIT、npm 立即发布（账号注册中）、README 中英双语且风格由用户深度定制（待定稿）。

### 本批次：全仓改名 remote-my-dsh（2026-08-21）｜✅ 已同步

#### Changed

- **包名与插件名**：`@dsh1/dsh-remote-gateway` → `remote-my-dsh`（package.json `name`/`bin`、package-lock.json、`src/index.ts` 导出 name、README/PROJECT/PLAN/AGENTS 及各根目录方案文档引用同步）；CLI 伴侣二进制 `dsh-remote` → `remote-my-dsh`（`src/cli/*` 帮助文案、README/examples 命令示例）。
- **运行时名称**：cookie `dsh_remote_session` → `remote_my_dsh_session`（`src/auth/login.ts` 设置与读取）；sessionStorage 键 `dsh_remote_ks` → `remote_my_dsh_ks`、IndexedDB 库名 `dsh-remote` → `remote-my-dsh`（`src/web/login.js`）；设置 API 路由 `/api/remote-gateway/*` → `/api/remote-my-dsh/*`（`src/server/settings-api.ts`、`src/index.ts`、`src/client/panel.ts` 及集成测试）。
- **协议与日志**：协议 info 域分离字符串 `dsh-remote-*` → `remote-my-dsh-*`（`src/protocol/core.js`、engines、协议/引擎测试、PLAN 规格）；logger 名与日志前缀 `remote-gateway` → `remote-my-dsh`；CSS 类名 `dsh-remote-*` → `remote-my-dsh-*`（`src/client/panel.css`、`panel.ts`、`mobile-adapt.ts` 等）；历史死代码兼容位 `__DSH_REMOTE__` → `__REMOTE_MY_DSH__`（`src/client/transport.ts`、PLAN 与移动适配方案）；展示名 `DSH Remote Gateway` → `Remote My DSH`。
- **影响**：键名类运行时名称变更使现有登录会话与「记住此设备」IndexedDB 材料失效一次，重新登录注册即可；DSH 部署需 `dsh plugin --profile web remove remote-my-dsh` 移除旧包名依赖后重新 `add` 新包并重启（README 部署章节已同步，简写警告文案随裸名修正）。
- **未动**：`archive/` 冻结历史文档、`deploy/` 运行日志、`*.tgz` 构建产物；`dsh remote`（DSH 官方 CLI 子命令概念）、`@deepseek-ai/*` 官方依赖、`dsh.client.inject` 与 DSH 自身 API 路径保持原样。

#### Verification

- `npm test`：**294/295**（19 suites, 1 skipped, 0 failed）通过。
- `npm run test:protocol`：**41/41** 通过。
- `npm run pack:smoke`：通过，包名 `remote-my-dsh-0.1.0.tgz`，94 文件。
- **部署**：实测部署到本机 DSH web profile——`dsh plugin --profile web remove @dsh1/dsh-remote-gateway` → `add remote-my-dsh-0.1.0.tgz`，`cordis.patch.yml` 挂载 id/name 更新为 `remote-my-dsh`（patch 已备份 `.bak-rename`），重启 DSH（PID 39848）；网关 3443 与内层 3080 正常监听，client bundle 新名 100 处、旧名 0 残留，设置 API `/api/remote-my-dsh/state` 路由正常；浏览器侧旧会话与「记住此设备」材料按预期失效一次。

（来源：用户要求「把项目所有地方的相关名称都改成 remote-my-dsh」，范围选择「全部改」；包名形态采用用户原话裸名 `remote-my-dsh`，若后续要发布到 npm 官方源并需要 scope 前缀可再调整。）

### 记住此设备恢复链与手机布局修复（2026-08-21）｜✅ 已同步

#### Changed

- **`src/client/session-state.ts` / `src/client/fetch-wrapper.ts`**：数据面会话收到 401/409 时只丢弃失效的 tab 会话，保留 IndexedDB 中的设备恢复材料；记住设备的会话改为回到网关根页重新启动 resume → device-proof refresh 链，避免刷新后直接跳 Token 页。
- **`src/web/login.js`**：只有 register-device 控制帧明确成功时才保存设备绑定字段；记住设备的 IndexedDB 写入失败不再继续伪装登录成功并导航，而是返回可重试错误。
- **`src/client/transport.ts` / `src/client/index.ts`**：新增 transport boot readiness 读取接口；`mobileAdapt:auto` 等待 IndexedDB resume/device-proof refresh 完成后，根据实际恢复出的会话状态决定是否启用手机布局，不再用 fresh tab 中不存在的 sessionStorage 作同步判断。修复入口 import 遗漏，保持设置面板注册路径可加载。
- **部署**：构建并打包后强制移除旧 profile 依赖再重新安装，确认 web profile 的 client bundle 已包含上述恢复与布局修复。

#### Verification

- `npm test`：**294/295**（19 suites, 1 skipped, 0 failed）通过。
- `npm run build`：通过。
- `npm run test:protocol`：**41/41** 通过。
- `npm run pack:smoke`：通过，94 文件。
- 真实手机浏览器现场复测：本批次未执行；依赖用户在重启 DSH 后验证关闭重开、布局初始化和刷新行为。

（来源：用户反馈“记住此设备”关闭网页重开可恢复内容但手机布局未生效、刷新跳 Token，以及随后暴露的 client module `hasGatewaySession is not defined` 启动回归；源码修复、profile 强制重部署与自动化验收由主 Agent 完成。）

### HTTP 被动中间人加固 P0/P1 收口（2026-08-21）｜✅ 已同步

#### Changed

- **`src/auth/login.ts` / `src/auth/device-registry.ts`**：完成恢复凭据安全边界收口。普通裸 `{r}` refresh 永久拒绝，不再单凭 HTTP 明文 R 铸造 session；DeviceRegistry 的旧 rid 消费、轮换和 tombstone 状态采用原子事务语义，旧 R 永久失效，新 R 明确为未消费/未撤销并持久化。
- **登录与 device-proof response envelope**：remember 登录和 device-proof refresh 的 R 不再作为普通 JSON 字段返回，统一仅放入加密 `refreshEnvelope` 密文；`crypto:off + remember` 明确拒绝，不创建 pending 设备/R 记录。未引入 token、proof、私钥、完整 R 或测试凭据到文档。
- **`src/client/session-state.ts` / 客户端恢复链**：恢复逻辑改为仅依赖 resume challenge/proof 或 device-proof；删除/拒绝旧的裸 `{r}`、匿名 AEAD refresh 和 crypto:off R-only 恢复语义，保持失败时 fail-closed，不静默清除仍可能有效的材料。
- **`src/auth/resume-challenge.ts`**：resume challenge 按 challenge 独立保存，保留 session/tab 绑定、一次性消费、TTL 和容量约束；同一 main session 的多 tab 可并发各自完成 resume，重放、错误 tabNonce 和过期 challenge 仍拒绝。
- **`src/server/listener.ts` / `src/config.ts`（listener/config transaction）**：`host` 与 `allowInsecureRemote` 热更新纳入候选 listener 绑定、安全 guard、状态提交和失败 rollback 事务；实际绑定地址用于明文门控，失败时恢复旧 listener/config，显式明文降级仍由 `allowInsecureRemote` 控制。
- **`tests/integration/` 及相关回归测试**：补齐 R 不出普通 HTTP、旧/新 R 重放、device-proof response envelope、并发 refresh、crypto:off remember、allow 热修改、host 重绑、guard rollback、多 tab resume，以及真实非回环 HTTP login + 应用层 AEAD `/api/rpc`、显式明文降级和回归覆盖。HTTP 整体访问目标不变：HTTP 入口仍可用，非 loopback `crypto:auto/on` 走应用层 AEAD，loopback `crypto:off` 保留，非 loopback `crypto:off` 默认拒绝，显式 `allowInsecureRemote` 才允许降级。

#### Verification

- `npm test`：**294/295**（19 suites, 1 skipped, 0 failed）。
- `npm run test:protocol`：**41/41**。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 **94 files**。
- 真实集成目标 **22/22**、完整 integration **53/53** 通过。真实浏览器、实际部署拓扑和抓包验证未在本批次执行，依赖用户后续现场验证；这是未执行事项，不构成本批次失败。

（来源：HTTP 被动中间人加固 P0/P1 收口，源码与自动化验收已由主 Agent 完成；本批次仅更新 `REMOTE_PASSIVE_MITM_PLAN.md` 与本记录。）

### 本批次：并发安全 + 条件终止总审查（P0/P1 修复）｜✅ 已同步

#### Changed

- **`src/session/manager.ts`（P0 · s2c 轮换竞态 + 定时泄漏）**：`sendFrameParts` 在 24h 轮换临界并发 `DIR_S2C` 请求会因两请求都通过 `Date.now() >= rotateAt` 检查而各调一次 `rotate()`——重复 `s2cSeq.take()`/`rotateAt` 更新、重复 `rot` 帧与旧 id `aliases` 覆盖。新增 `rotating: Map<idB64, Promise>` 互斥：并发进入者 `await` 同一 `rotate()`、仅首个送料 `rot` 帧，其余只等完成再发业务帧；`finally` 清理旧/新 id 两键。`fpTimer` 的 `setInterval` 回调 `checkFingerprint` 为 async——此前未 `void`/`catch` 导致异常落 `unhandledRejection`；改为 `void …catch(()=>{})`。`dispose` 新增 `rotating.clear()`。
- **`src/server/listener.ts`（P0 · 热重载重入）**：`rebuild()` 未防止并发重入——并发 PUT `/api/remote-my-dsh/config` 可使 `closeServer(old)`/`bindServer` 时序交错致端口泄漏/半开监听器。新增 `rebuilding` 布尔门：进入即 `throw 'concurrent rebuild in progress'`，全路径 `finally { rebuilding=false }`。
- **审计结论（未改动，仅报告）**：`DeviceRegistry` 的 `fs.writeFileSync+rename` 同步原子替换无并发撕裂；`ChallengeTable`/`ResumeChallengeTable`/`DeviceChallengeTable` 的单线程 + `pendingCreates`/一次性 `verify` 无竞态；`RateLimiter` 的 `state` Map 单线程安全；`RpcProxy.FrameWriter` 的 `queue` 顺序链无竞态；`WsEndpoint`/`AsyncFrameReader` 的单线程事件泵与 `pumping` 互斥正确；`rpc-proxy` 的 `req→out` 与 `res→outer` 流终止均有 `close/destroy/finish` 三重守卫；`client/transport` 的 `bootReady`/`finalFetch`/`GatedWebSocket` 启导门与 `fetch-wrapper`/`ws-wrapper` 的背压/消息顺序链正确。
- **P2 以下仅报告（未修）**：`manager.touch` 的 `Date.now()` 两次读取非原子但语义等价；`login.handleLogin` 的 `inFlight` 并发限 8 语义正确；`client/idb` 的 IndexedDB `get-then-put` 非原子仅为本地单标签持久化、无数据面并发语义。
- **`src/server/rpc-proxy.ts` / `src/server/ws-proxy.ts` / `src/protocol/core.js`（并行效率审查的 P1 已合入本工作区）**：`rpc-proxy` 冗余 `Buffer.concat` 合并、`ws-proxy` 事件队列 `shift()`→头指针 O(1) 均摊、`core.js` `b64/unb64` Node `Buffer` 快路径——与本批次并发审查无冲突、已一并验证。

#### 验证

- `npm run build`、`npm test` **285/285**（19 套件）、`npm run test:protocol` 40/40 通过；`npm run pack:smoke` 94 文件通过（与效率审查的 `bench.mjs` 基准一致：协议/帧/窗口 0 改动）。

（来源：并发/终止总审查 SubAgent。）

### 本批次：算法效率总审查（P1 精炼修复 + 热点评估）｜✅ 已同步

#### Changed

- **`src/protocol/core.js`（P1 · b64/unb64 Node 快路径）**：新增 `Buffer` 原生分支——`b64` 用 `Buffer.from(...).toString('base64')`、`unb64` 用 `Buffer.from(s,'base64')`，`Buffer` 存在时直接走原生（浏览器无 `Buffer` 自动回落 `btoa/atob` 循环）。复杂度 `O(n)` 不变，单次大块（16 MB）`b64` 编码约 113 ms → ~15 ms（~7×）、解码 39 ms → ~10 ms（实测 `benchmarks/BENCHMARK.md` 16 MB 基准 b64/JSON 占比 ~77%，此为数据面最大 CPU 份额）；每次 `encodeFrame/decodeFrame` 的 JSON 内 `body: b64(...)` 与 `rpc-proxy` 转发的 `core.b64(part)` 均受益。安全/格式不变（输出逐字节一致）。
- **`src/server/rpc-proxy.ts`（P1 · 冗余 `Buffer.concat` 消除）**：`handleRpcFrame` 的 header 预鉴权分支 `Buffer.concat(chunks)` 重复两次（`head`/`overflow` 各一次）合并为单次 `prefixBuf = Buffer.concat(chunks)` 后两次 `subarray`。复杂度 `O(n)` → `O(n)` 但拷贝与分配减半，热点为每帧一次的前 21B 读取。
- **`src/server/ws-proxy.ts`（P1 · 事件队列 `shift()` O(n) → O(1)）**：`eventQueue` 的 `Array.shift()`（每事件 `memmove` 全队列，突发 128 帧下 `O(n²)`）改为头指针 `queueHead` + `queueLen()` + 阈值 `queueCompact()`（`head>32 && head*2>len` 时 `splice(0,head)`）。入队仍 `push` O(1)、出队 O(1) 均摊；`stopForBackpressure`/close/message 三清除路径同步重置 `queueHead`；`EVENT_QUEUE_MAX_*`/`PAUSE/RESUME` 语义不变。

#### 验证

- `npm run build`、`npm test` **285/285**（19 套件）、`npm run test:protocol` 40/40、`npm run pack:smoke` 94 文件通过；`node scripts/bench.mjs` 重跑基准正常（协议/帧格式/KDF 域分离/窗口校验 0 改动）。

（来源：效率总审查 Agent，热点路径 `src/protocol`/`src/session`/`src/auth`/`src/server`/`src/client`/`src/web` + `scripts/bench.mjs` 实测。）

### 本批次：可读性与可维护性总审查（P1 小修，优雅化收敛）｜✅ 已同步

#### Changed

- **`src/auth/login.ts`**：收敛 `handleRegisterDeviceControl` 的 ownership 注释，修正 `Kp = HKDF(Ks, ...)` 的易误导表述为 `Kp = HKDF(rid, info=ridProof)`（rid 为 R 前缀 32B device key、永不进请求体），并补“外层 AEAD 帧 + seq 窗口已做认证/重放保护”的说明；校正行内 `Kp` 注释；删除 `CONTROL_PATH_REGISTER_DEVICE` 的多余 re-export（唯一权威在 `protocol/core.js`，其余路径直接 `core.*` 引用）。
- **`src/server/proxy-util.ts`**：更新 `ProxyContext.controlHandler` 注释，明确 F2 后仅剩 `CONTROL_PATH_REGISTER_DEVICE` 一个控制路径（`CONTROL_PATH_REFRESH` 已移除，避免维护者误以为仍有两个）。
- **`src/server/rpc-proxy.ts`**：合并 `sendFramedError` 与 `sendFramedControlError` 的重复实现为单一 `sendFramedError(..., extraHeaders)`，`sendFramedControlError` 薄壳调用（JSON/明文分支由 `content-type` 决定），消除 30+ 行重复 `writeHead/FrameWriter/destroy` 样板。
- **核验**：`npm run build`、`npm test` **285/285**（19 套件）、`npm run test:protocol` 通过，无业务语义与导出面变更。

（来源：可读性总审查 Agent，P1 小修。）

### 本批次：HTTP 被动中间人加固文档统一同步（2026-08-20）｜✅ 已同步

#### Changed

- 将「HTTP 被动中间人加固」四批改造（第一批 HTTP 数据面约束 / 第二批 resume proof / 第三批设备绑定 R + AEAD 控制层 refresh）与两轮审查修复（服务端 F1–F5、客户端 C1/C4/C5 + P1–P4）及计划批次统一同步到各文档，并把对应 CHANGELOG 节标记为 ✅ 已同步：
  - `AGENTS.md`：验证入口「当前全量 233/233，16 套件」更新为 **285/285、19 套件**（`test:protocol` 40/40）；批次索引追加本加固批次；快速结构/文件定位补 `src/server/loopback.ts`、`src/auth/device-registry.ts`、`src/auth/device-challenge.ts`、`src/auth/resume-challenge.ts`。
  - `PROJECT.md`：§8 测试数量更新 285/285（19 套件、`test:protocol` 40/40）；§5.1 配置速查表补 `allowInsecureRemote`；§7 安全边界补本加固设立的边界；§2 文档导航补 `REMOTE_PASSIVE_MITM_PLAN.md`（已实施）。
  - `README.md`：配置参考表补 `allowInsecureRemote`；安全边界「防」表补被动中间人加固（R 设备绑定 / resume 一次性证明 / 非 loopback `crypto:off` 拒绝）；「默认场景」补非 loopback 明文 HTTP + `crypto:off` 的拒绝说明。
  - `archive/ACCEPTANCE_STATUS.md`：测试计数回填 **285/285**（19 套件、`test:protocol` 40/40、`pack:smoke` 94 文件）；追加本加固分批验收说明。
  - `REMOTE_PASSIVE_MITM_PLAN.md`：文首补实施状态标注（§13 规划全部实施完成，四批 + 两轮审查修复，2026-08-20）；§10.1/§12 v2→v3 补绑收敛注释与代码现状核对一致（客户端补绑死代码已删、限制真实存在）。
- CHANGELOG 标记核对：本加固 6 个 ‟⏳ 未同步”节（计划 / 第一 / 第二 / 第三批 + 服务端/客户端审查修复）改为 ✅ 已同步；为「审查修复方案批次 1-4」（来源 `archive/审查修复方案.md`，已提交内容）补缺失的节标题并标 ✅。
- 其余「⏳ 未同步」批次（远程手机适配阶段一/二、侧边栏 overlay 系列、登录失败重拉 login-params、设置导航图标条去闪烁、HTTP 层威胁模型只读评估）不属于本次 HTTP 加固范围，保留 ⏳ 待下次收尾统一同步。

（来源：文档编写 Agent（CodingAgent1），CHANGELOG 统一同步流程。）

### 本批次：审查修复-客户端（REMOTE_PASSIVE_MITM 被动中间人加固总审查 C1/C4/C5 客户端核对收尾）｜✅ 已同步

> 来源：审查修复-客户端（CodingAgent1）。上一任客户端修复 Agent 因用量配额中断，本批次为核对接合、修正误导注释、收敛补绑死代码并收尾。

#### Changed

- **`src/web/login.js`（P1 · C1 nonce 机制注释修正）**：remember 登录的 register-device 控制帧实际用 **c2s seq 0 + seqNonce(0)** 加密（`encodeFrame`/`decodeFrame` 一律由帧头 seq 派生 AEAD nonce，无自定义 nonce 通道）；`rpc-proxy` 的 register 拦截发生在会话帧门（`tryDecryptC2s` + `checkFrame`/`acceptFrame`）之后，seq 0 被窗口**消费**，业务帧从 seq 1 开始（持久化 `seqC2s:1`；s2c 已由 conf 0 + 注册响应 1 推进，`seqS2cNext=2`）。删除此前「独立一次性 nonce (randomBytes(12)) + 不进窗口 + out-of-band 解密」的**虚假注释**——该第 7 参 `regNonce` 传给 `encodeFrame` 被静默忽略（core 只有 6 参），注释撒谎会把维护者带沟里；并删除假 `regNonce` 变量（若 core 未来增加 nonce 参数，假参将突然生效导致服务端解密失配）。AEAD (key, nonce) 对 seq 0 每次会话仅用一次，无复用，功能正确——仅注释修正，不改协议。
- **`tests/integration/login-register-seq.test.js`（P1）**：C1 契约注释同步修正；删除假 `regNonce` 参数；**新增判别性断言**——注册帧后重发 seq 0 必须 409 stale，锁定「窗口消费 seq 0」这一真实机制（假「独立 nonce 不进窗口」模型下该 409 不会发生，能在未来实现偏离时立即失败）。
- **`src/client/session-state.ts`（P3 · C5 v2→v3 补绑收敛删除）**：删除 `maybeUpgradeToV3` + `sendRegisterDeviceControl`（「声称支持但实际永远失败」的死代码）。核对结论：服务端 `DeviceRegistry` 槽位（deviceId）仅登录 `remember=true` 时刻铸造；`handleRegisterDeviceControl` 对未知 deviceId 返回 401 `no-device`、ridProof 须由 registry **当前 ridHex** 派生——v2/crypto:off 旧记录不带 deviceId，客户端无法自造存在槽位的 id；上一版还用 `state.ksKey`（刷新后 Ks）派生 ridProof，与服务端按 ridHex 验证的 Kp 不匹配（必然 `bad-proof`）。无设备字段记录真实可用的恢复路径保持：Ks→resume、device-bound R→legacy `{r}` refresh、其余 C4 拒绝落登录；`refreshHandshake` / `idb.ts` / 计划文档注释同步写明该限制（未来需服务端「为现存 R 铸造 deviceId」控制端点）。
- **`src/client/session-state.ts`（P2 · C4 核对确认）**：核对无 Ks 无设备字段的裸 R 行为——crypto:on 有 Ks 无设备字段记录在 refresh tier 经 `idbRemoveKs` 后内存快照仍持有 ks，走 C4 分支拒绝裸发完整 R（`R_NO_DEVICE` fail-closed）；无 Ks 记录（= crypto:off，login.js 写 `{v:2, sessionId:null, remember, r}`）才允许 legacy `{r}`，符合「仅在明确 crypto:off 时允许」。「无 Ks 不发送完整 R」硬边界成立，无需改。
- **`src/client/session-state.ts` / `src/client/idb.ts` / `src/protocol/core.js`（P4 · 死代码与注释清理）**：refresh 成功后无设备字段记录的 persist 从 `v:3` 改回 `v:2`（v3 承诺 device-proof，无设备字段不配 v3 标签）；`idb.ts` 顶部「restore chain upgrades it to v3 by registering the device」误导注释修正；`core.js` CLIENT-COMPAT（`deriveRefreshProofKey`/`encodeRefreshProofPlain`/`INFO.refreshProof`）注释更新——客户端源码已迁移 device-proof 不再引用，导出仅供已发布 bundle 兼容、勿复活控制层 refresh；`hasGatewaySession`（transport.ts）与 `restoreSession` 版本识别（v1/v2/v3 + sessionId/ks string）对齐核对通过。
- **`REMOTE_PASSIVE_MITM_PLAN.md`（P3/P4）**：§10.1 补绑方案与 §12 升级兼容条目补「实施收敛说明」（2026-08-20 客户端审查修复）。

#### 验证

全量 `npm test`、`npm run test:protocol`、`npm run build`、`npm run pack:smoke` 通过（详见交付消息；`login-register-seq` 新增判别断言通过）。

### 本批次：审查修复-服务端（REMOTE_PASSIVE_MITM 被动中间人加固总审查发现项 F1–F5）｜✅ 已同步

#### Changed

- **`src/auth/login.ts`**：
  - F1（阻塞）：`handleLegacyRRefresh` 与 `mintRefreshSession` 的设备绑定门补查 `!rec.devicePubB64` —— 登录 remember=true 会先注册**空 pub** pending 槽位，此前裸 `{r}` 只查 `revoked`/`consumedAt`，可绕过设备绑定门直接铸会话。现在空 pub 一律 401 `R_NO_DEVICE`，与 device-proof / register 路径一致。
  - F2（阻塞）：**删除匿名明文路由上的 AEAD 控制层 refresh（② 形态）铸会话能力**。`handleAeadRefresh` 整体删除（`Kp_refresh = HKDF(rid, refreshProof)` 的 rid 在 R 前 32 字节明文里，`{deviceId,r,nonce,refreshProof}` 在匿名 POST /remote/refresh 上被录制即可重放铸会话，无 Ks、无设备私钥）。`handleRefresh` 分发改为两入口（legacy `{r}` 与 device-proof 两阶段）；`encodeRefreshProofPlain`/`deriveRefreshProofKey` 服务端不再使用，`core.js` 保留为客户端兼容导出（已发客户端 bundle 迁移前保持编译）。
  - F3（重要）：`handleDeviceChallenge`（device-proof phase one）补限流 —— 按 `device:${deviceId}` key `limiter.check` + 失败记账，与 phase two `handleDeviceProofRefresh` 同 key 同策略（`completeRefresh` 成功 `reset`）。phase two 限流 key 从 `refresh:<ridHex>` 改为 `device:<deviceId>`（同一 deviceId 的 challenge 洪泛同时耗尽 proof 尝试；合法 phase one→phase two 连续成功 reset 不误伤）。
  - F4（重要）：`handleRegisterDeviceControl` 增加**rid 持有证明（方案 a）**——空 pub pending 槽注册必须携带 `ridProof`（AEAD，`Kp_rid = HKDF(rid, info=ridProof)`，明文 = `encodeRidProofPlain`（op=`rid-proof` ‖ version ‖ deviceId），nonce 前 12B 拼接），服务端用 registry 当前 ridHex 派生密钥验证。任意已认证会话无法再绑定任意 deviceId 的空 pending 槽；rid 永不进请求体。登录响应（remember=true）补发 `devicePub:''` 占位字段。
  - `handleDeviceProofRefresh` 删除重复的 `R_NO_DEVICE` 分支（phase one 已 gate 空 pub）。
- **`src/server/rpc-proxy.ts`**：控制面拦截从 `CONTROL_PATH_REFRESH || CONTROL_PATH_REGISTER_DEVICE` 收敛为仅 `CONTROL_PATH_REGISTER_DEVICE`（`CONTROL_PATH_REFRESH` 成为死代码一并删除）；注释说明 ② 已移除。
- **`src/index.ts`**：`buildProxyContext` 的 `controlHandler` 删除 `CONTROL_PATH_REFRESH` 分派（仅保留 register-device）。
- **`src/protocol/core.js` / `core.d.ts`**：删除 `CONTROL_PATH_REFRESH` 常量；`INFO` 新增 `ridProof: 'remote-my-dsh-rid-proof-v1'`；新增导出 `deriveRidProofKey(ikm)`（= HKDF(rid, info=ridProof)）与 `encodeRidProofPlain({op,version,deviceId})`。`refreshProof`/`encodeRefreshProofPlain`/`deriveRefreshProofKey` 保留为**客户端兼容**导出（F2 决策：服务端已不再验证，标注注释说明）。
- **`src/auth/device-registry.ts`**：F5（建议）——`load` 损坏报错补充「fix or remove the file（删除将放弃所有设备绑定）」提示；`pruneIfFull` 改为**优先逐出在用未撤销的最旧条目、保留 revoked/consumed 标记**（撤销/一次性消费状态是「rid 已死」的权威，容量受限时优先保住）。
- **测试**：`tests/device-binding.test.js` 适配 + 新增（register-device 补 ridProof 流程；② 形态改为「不再铸会话」断言；F1 pending 期裸 `{r}` 重放被拒 `R_NO_DEVICE`；F3 phase one 限流；F5 registry 损坏报错 + pruneIfFull 保留 revoked）；`tests/device-refresh-client.test.js` 注册补 ridProof；`tests/protocol.test.js` +3（`deriveRidProofKey` 域分离、`encodeRidProofPlain` 规范明文、refresh-proof 客户端兼容原语）；`tests/integration/refresh.test.js` 登录→AEAD 注册（ridProof）→device 绑定→refresh 全链路 + 匿名 ② 形态不铸会话。

#### Verification

- `npm run build` 通过；`npm test`（含 pretest build）：**285/285**（19 套件）全绿（原 279 + 新增 6）。`npm run test:protocol` 40/40；`npm run pack:smoke`（94 文件）通过。
- 正常登录 / `Ks_tab` / conf / SeqState / 业务帧 / WS / rotation / 已登录设备不强制重登全部保持通过；匿名 `/remote/refresh` 不再接受无设备私钥证明的铸会话形态；legacy `{r}` 对空 pub 返回 `R_NO_DEVICE`；device challenge 有限流；register-device 有 rid 持有证明。

（来源：审查修复-服务端（CodingAgent1）。F2 决策：直接删除服务端 `handleAeadRefresh` 匿名入口 + `CONTROL_PATH_REFRESH` 拦截，保留 `core.js` 的 refresh-proof 原语为客户端兼容导出（禁改 `src/client/*`，已发客户端 bundle 迁移前保持编译）；F4 决策：方案 a（register-device 携带 rid 持有证明，`Kp_rid` 由 rid 派生，rid 永不进请求体）——比 b 更小改动、不破坏已认证会话的正常注册流程，且证明绑定设备 rid 与认证会话两层持有。）


### 本批次：设备绑定 R + AEAD 控制层 refresh（REMOTE_PASSIVE_MITM_PLAN §2.2/§5/§9/§10 + §12 第三批）｜✅ 已同步

#### Changed

- **`src/protocol/core.js`**：`INFO` 新增 `deviceProof: 'remote-my-dsh-device-proof-v1'`、`refreshProof: 'remote-my-dsh-refresh-proof-v1'` 域分隔 HKDF info；新增导出 `deriveDeviceProofKey(ikm)`（= HKDF(ECDH(devicePriv, serverEphemeralPub), info=deviceProof)）、`deriveRefreshProofKey(ikm)`（= HKDF(rid, info=refreshProof)，与数据面 refresh Ks 的 `INFO.refresh` 域分离）、`encodeDeviceProofPlain({op,version,deviceId,challenge,serverEphemeralPublicKey,devicePublicKey})` 与 `encodeRefreshProofPlain({op,version,deviceId,ridHex})`（NUL 拼接规范明文，沿用 `encodeResumeProofPlain` 模式）。另新增控制路径常量 `CONTROL_PATH_REFRESH='/remote/refresh'`、`CONTROL_PATH_REGISTER_DEVICE='/remote/register-device'`。不改任何现有导出、`PROTOCOL_VERSION`、帧格式、SeqState 与 rotation。
- **`src/auth/device-registry.ts`（新增）**：设备 + R 绑定注册表，**持久化**到 `<profile>/remote-refresh-registry.json`（与 `remote-verifier.json`/`remote-pepper.key` 同目录；原子替换写 tmp+rename、`chmod 0600`、Windows best-effort；缺失=空表、损坏 fail-loud）。记录 `{ deviceId, devicePubB64, ridHex, fpHex, expiresAt, revoked, consumedAt, createdAt, lastUsedAt }`；接口 `registerDevice` / `lookupDevice`（revoked/过期视为 null）/ `lookupByRid` / `isRidConsumed`（revoked 或 consumedAt 非空或过期）/ `consumeRid` / `markUsed` / `revokeDevice`。上限 4096 最旧逐出；`prune` 只清「未撤销且已过期」条目而**保留 revoked/consumed**（消费/撤销状态跨重启有效，重放 rid 重启后仍被拒）；构造加载 + 30s sweeper + dispose 落盘。
- **`src/auth/device-challenge.ts`（新增）**：`DeviceChallengeTable` —— 独立于登录/`ResumeChallengeTable` 的一次性 device/refresh challenge（keyed deviceId，32B challenge + **一次性服务器临时 ECDH 密钥对**），`createDeviceChallenge(deviceId)` / `verifyDeviceChallenge(deviceId, challengeB64)`（无条件先消费再校验、TTL 60s、上限 256 最旧逐出）、`startSweeper`。
- **`src/auth/login.ts`**：`LoginHandler` 注入 `devices`/`deviceChallenges`；`handleLogin`（remember=true）生成 `deviceId`（32B hex）并 `devices.registerDevice`（**先不带公钥**，`phase:'login-pending-pub'`），响应携带 `deviceId`；`handleRefresh` 改为三入口：
  - ① legacy 匿名 `{r}`：`verifyRefresh` 通过后强制**设备绑定 gate**——`devices.lookupByRid` 无绑定/revoked → 401 `R_NO_DEVICE`（无设备绑定的旧 R 不再能匿名 mint session）；绑定且未消费才走 `completeRefresh`；
  - ② AEAD 控制层 `{deviceId, r, nonce, refreshProof}`（**有 Ks 时**）：`deriveRefreshProofKey(rid)` 解 proof → 明文 == `encodeRefreshProofPlain`；R 只存在于已认证的 /api/rpc 帧内，永不进 HTTP JSON body；
  - ③ device proof 两阶段（**无 Ks 时**）：`{deviceId}` → `handleDeviceChallenge` 发一次性 challenge + 服务器临时 ECDH 公钥；`{deviceId, challenge, nonce, proof}` → `handleDeviceProofRefresh` 用 `ecdhSecret(entry.priv, devicePub)` → `deriveDeviceProofKey` 验 AEAD proof → 明文 == `encodeDeviceProofPlain`（op=`refresh`、challenge、serverEphemeralPublicKey、devicePublicKey 全绑定）；verifier 指纹变更 → `rotated`。
  - 三条路径成功共享 `completeRefresh`：`consumeRid(旧 rid)` 落盘 + `refresh==='once'` 内存集标记 + 生成新 R + `registerDevice` 同一 deviceId/公钥绑定新 rid + mint 新 main session（conf frame/cookie/`deriveRefreshKey` 与旧 refresh 同形）+ 响应携带**轮换后的新 R**。
  - `handleRegisterDeviceControl(req, body)`（AEAD 控制层设备注册）：未知 deviceId → 401 `no-device`；公钥非 65B → 400；已绑定且**不同**公钥 → 401 `bad-proof`（防设备接管）；未绑定则绑定（幂等同钥重注册 OK）。**公钥只能经已认证的 /api/rpc 帧注册，不做匿名 HTTP 注册**。
- **`src/auth/verifier.ts`**：导出 `refreshExpMs`（供 login.ts 复用解析刷新到期）。R blob 结构（rid/fp/exp/tag）不变。
- **`src/server/proxy-util.ts`**：`ProxyContext` 新增可选 `controlHandler(req, path, body) => Promise<{status,json,setCookie?}>`。
- **`src/server/rpc-proxy.ts`**：`handleRpcFrame` 解帧后、转发内层前拦截 `p.path === CONTROL_PATH_REFRESH || p.path === CONTROL_PATH_REGISTER_DEVICE` → 交 `innerCtx.controlHandler`（无 handler 则 503 `control-handler-unavailable`，**绝不转发内层**）；帧内 `set-cookie` 用数组透传、响应 JSON 封装为 `res` 帧。控制消息永远不进内层 webServer。
- **`src/index.ts`**：实例化 `DeviceRegistry(dir)`/`DeviceChallengeTable` 并注入 `makeLogin`；`buildProxyContext` 注入 `controlHandler`（分派 `CONTROL_PATH_REGISTER_DEVICE`→`handleRegisterDeviceControl`、`CONTROL_PATH_REFRESH`→`handleRefresh`，其余 404）；`ctx.effect` 清理时 `devices.dispose()` + stop sweeper。`/remote/refresh` 明文路由保留（device-proof 阶段一/匿名入口用）。
- **`src/auth/audit.ts`**：`AuditEvent` 新增 `device-register` / `control-reject` / `control-error`。
- **`src/client/idb.ts`**：record 升至 **v3**（`{v:3, sessionId, ks, seqC2s, seqS2cNext, remember, r?, deviceId?, devicePriv?, devicePub?}`）。v2 记录仍可读，且**缺设备字段不整条清库**（REMOTE_PASSIVE_MITM_PLAN §10.1：missing device ≠ corruption；带有效 Ks/R 的 v2/v3 记录不 `idbClear`，仅无可用的 Ks/R 且版本不识别才清）。
- **`src/client/session-state.ts`**：新增 `deviceRefreshHandshake(origFetch, idb)`（无 Ks 设备证明：`{deviceId}` 拿 challenge+serverEphemeralPublicKey → `ecdhSecret(devicePriv, serverEphemeralPub)` → `deriveDeviceProofKey` AEAD 证明 → 提交 `{deviceId, challenge, nonce, proof}` → 从**旧 rid** `deriveRefreshKey` 验 conf、拿轮换后新 R）与 `buildAeadRefreshProof(idb, rBlob)`（有 Ks 时构造 AEAD 控制层 refresh payload，R 在帧内）；`refreshHandshake` 增加可选第三参 `refreshProofPayload`（有则走控制层，无则匿名 body，gated）；`restoreSession` 第三层：v3 有设备字段 → `deviceRefreshHandshake`（持久化**新 R**）；v2 有 Ks+deviceId → AEAD 控制层；否则匿名 refresh；401 `R_NO_DEVICE` → **温和降级**（不 `idbClear`、保留记录、报错引导重新登录补绑）。`SessionState` 增持 `deviceId/devicePriv/devicePub/newR`。
- **`src/web/login.js`**：remember 登录成功后生成设备密钥对（P-256），用**已认证会话的 AEAD 控制帧**（`/api/rpc`，payload `path:CONTROL_PATH_REGISTER_DEVICE`，seq=0）注册公钥（best-effort），并持久化 v3 记录（含 `deviceId/devicePriv/devicePub`）。crypto:off 分支不带设备（无 Ks 无法走 AEAD 注册），仍写 v2 记录。
- **测试**：`tests/device-binding.test.js`（新增，5 用例，服务端单测：无绑定 R → `R_NO_DEVICE`；register-device 控制层未知/接管/幂等；device-proof refresh 证明+轮换+重放拒绝；AEAD 控制层 refresh；registry 重建保留消费/撤销）；`tests/device-refresh-client.test.js`（新增，1 端到端用例：客户端 `deviceRefreshHandshake` 对**真实 loopback LoginHandler** 走完 device 证明→新会话，断言 R 全程不出现在 HTTP body、响应旋转 R、registry 指向新 rid）；`tests/refresh.test.js` 适配（`makeHandler` 注入 `devices`/`deviceChallenges`；`permanent` 用例改为断言「旧 R 失效 + 返回的新 R 可用」——每次 refresh 成功即轮换是新语义）。

#### Verification

- `npm run build` 通过；`npm test`（含 pretest build）：**279/279**（19 套件）全绿（前一批 273 + 新增 6）。
- 正常登录 / `Ks_tab` / conf / SeqState / 业务帧 / WS / rotation / Browser 在线会话 / 旧 R 的 HMAC/exp/fp 校验全部保持通过；设备绑定只拦截「无绑定的匿名 R / 篡改 / 接管 / 重放 / 过期 challenge」。

（来源：第三批 SubAgent（CodingAgent1）因用量配额在收尾阶段中断，主 Agent 按异常处理续作补齐编译缺口（`core.d.ts`/`audit`/`refreshExpMs` import）、客户端设备证明+AEAD 控制层与 v3 记录、`device-binding`/`device-refresh-client` 测试，并修正 registry prune 保留 revoked/consumed 的跨重启语义。）

### 本批次：resume proof 两阶段改造（REMOTE_PASSIVE_MITM_PLAN §2.3/§6/§9 + §12 第二批）｜✅ 已同步

#### Changed

- **`src/protocol/core.js`**：`INFO` 新增 `resumeProof: 'remote-my-dsh-resume-proof-v1'` 域分隔 HKDF info；新增导出 `deriveResumeProofKey(ks)`（= HKDF(ks, info=resumeProof)，从 main `Ks` 派生，与登录 proof key/方向子密钥/`Ks_tab` 域分离）与 `encodeResumeProofPlain({op,version,sessionId,tabNonce,challenge,serverRandom})`（NUL 拼接的规范明文，服务端/客户端/测试三端共用，保证字节级一致比对）。不改任何现有导出、`PROTOCOL_VERSION`、帧格式、SeqState 与 rotation。
- **`src/auth/resume-challenge.ts`（新增）**：`ResumeChallengeTable` —— 独立于登录 `ChallengeTable` 的一次性 resume challenge 表（关键 sessionId b64），`createResumeChallenge(sessionIdB64, tabNonce)` 返回 32B challenge + 32B serverRandom（后者同时作为 proof 绑定随机数与 `Ks_tab` 派生的 server_random，派生字节与旧单轮 resume 完全一致）；`verifyResumeChallenge(sessionIdB64, tabNonce, challengeB64)` 无条件先消费再校验（TTL 60s、tabNonce 绑定、challenge 精确匹配；重放/过期/绑定不符一律读作 `no-challenge`）；`startResumeSweeper` 30s 过期清理；上限 256 条、超限逐最旧。同 session 新建 challenge 会替换旧条目（重放者无法对旧 challenge 重放最新 proof）。
- **`src/auth/login.ts`**：`LoginHandler` 注入 `resumeChallenges`；`handleResume` 重写为**单路径两阶段**（请求体含 `proof` 走阶段二，否则走阶段一）：
  - 阶段一（challenge 申请）：校验 main session 存在且 `ksBytes` 非空（否则 401 `no-session`，**语义保留**）→ 校验 tabNonce 32B → 生成一次性 challenge → 返回 `{ challenge, serverRandom, challengeTtlMs }`；**不创建 tab session、不发 conf、不发 cookie**。
  - 阶段二（proof 提交）：`{sessionId,tabNonce,challenge,nonce,proof}` → challenge 未消费/未过期/绑定一致 → `deriveResumeProofKey(main.ksBytes)` 解 AEAD proof → 明文与 `encodeResumeProofPlain` 规范拼接逐字节比对（op=`resume`、`PROTOCOL_VERSION`、sessionId、tabNonce、challenge、serverRandom）→ 全部通过才消费 challenge、用 challenge 绑定的 serverRandom 派生 `Ks_tab`、创建 tab session、发 conf + cookie（**完全复用原 tab 创建逻辑**）。
  - 错误语义三态可区分：无 main/`ksBytes` null → 401 `no-session`；challenge 不存在/过期/已消费/绑定不符 → 401 `no-challenge`；proof MAC 失败或明文不符 → 401 `bad-proof`。限流沿用 `resume:<sessionId>` key，check 在 session 查找之前（未知 session 洪水仍 429）。
- **`src/index.ts`**：`ResumeChallengeTable` 实例化并 `startResumeSweeper`（登录表互不消耗），`makeLogin` 注入，`ctx.effect` 清理时 stop。路由仍单路径 `POST /remote/resume` → `handleResume`。
- **`src/client/session-state.ts`**：`resumeHandshake` 改为两阶段——① POST `/remote/resume`（无 proof）拿 `challenge`+`serverRandom`；② 用 `idb.ks`（main Ks）`deriveResumeProofKey` → 一次性 nonce（`randomBytes(12)`，随 proof 提交）AEAD 加密 `encodeResumeProofPlain` 明文 → POST 带 `{sessionId,tabNonce,challenge,nonce,proof}` 拿 `tabSessionId/serverRandom/frame` → 现有 `deriveTabKey` + conf 校验（`Ks_tab`/conf/SeqState 不变）。`fetchHandshakeJson` 错误响应把 JSON `error` 字段附着到 `err.reason`；`restoreSession` 的 resume 401 降级条件收紧为**仅 `err.reason === 'no-session'`** 才剥离 Ks 走 R refresh，`no-challenge`/`bad-proof`/无 reason 一律 fail-closed（保留 Ks、不降级、进 /login），网络/超时 fail-closed 不变。
- **测试**：`tests/protocol.test.js` +2（`deriveResumeProofKey` 域分离、`encodeResumeProofPlain` 规范拼接+AEAD 往返）；`tests/challenge.test.js` +6（ResumeChallengeTable 一次性/绑定/替换/与登录表独立/TTL/上限）；`tests/security.test.js` M3 改写为两阶段 happy path + 新增 no-session/no-challenge/bad-proof 三态可区分、challenge 一次性重放不创建第二个 tab session（每场景独立 login 避免共享 backoff）；`tests/transport-refresh.test.js` resume mock 改为两阶段 + 新增 no-challenge/bad-proof/无 reason 均 fail-closed 保留 Ks 用例；`tests/refresh.test.js` LoginHandler 构造补 `resumeChallenges`。

#### Verification

- `npm run build` 通过；`npm test`（含 pretest build）：**273/273**（17 套件）全绿（原 260 + 新增 13）。`npm run test:protocol` 37/37；`npm run pack:smoke`（90 文件）通过。
- 正常登录/`Ks_tab`/conf/SeqState/业务帧/WS/rotation/Browser 在线会话语义不变（`tests/integration/` 全部原样通过）。

（来源：第二批 SubAgent（CodingAgent1，中文契约）实施，计划 REMOTE_PASSIVE_MITM_PLAN §2.3/§6/§9 服务端 + §12「第二批」；接口接合点：单路径 `POST /remote/resume` 按 `proof` 字段分发，字段名 `sessionId`/`tabNonce`/`challenge`/`nonce`/`proof`，proof 明文规范拼接见 `encodeResumeProofPlain`。）

### 本批次：HTTP 数据面约束——非 loopback + crypto:off 运行时拒绝（2026-08-20）｜✅ 已同步

#### Changed

- **新增 `src/server/loopback.ts`**：纯函数 `isLoopbackHost(host)`（不 import 本项目模块，仅 Node 内置）——`127.x`、`::1`、IPv4-mapped `::ffff:127.x`、`localhost`（大小写不敏感）为 true；`::`（双栈通配）、`0.0.0.0`、`''` 及一切非回环地址为 false。
- **`src/config.ts`**：`GatewayConfig` 接口 / `defaultConfig()` / `GatewaySchema` 新增 `allowInsecureRemote: boolean`（`z.boolean().default(false)`，显式降级开关，REMOTE_PASSIVE_MITM_PLAN §2.1）。`validateConfig` **不**做「非 loopback HTTP + crypto:off」拒绝（config 校验不感知监听地址，判定保持运行时）。
- **`src/index.ts`**：新增模块级私有函数 `assertCryptoAllowedForHost(cfg, boundHost)`——当 `crypto==='off' && tls==='off' && !allowInsecureRemote && !isLoopbackHost(实际绑定 host)` 时抛 Error（错误消息含 host 与三选一提示）。挂点在**绑定成功之后、状态提交之前**，用 `listener.currentBound` 的实际 host 判定：`applyConfig` re-enable 分支、hot-reload 分支、启动路径 `listener.start` 之后；任一分支校验失败先 `stopGateway()` 关闭已绑定监听器再抛错（不留半开/明文监听器），上层 settings-api 现有回滚逻辑未改动。
- **判定不触发场景**：`crypto:auto`/`crypto:on` 在任何 host 都不触发（条件首项短路）；`crypto:off` + loopback（默认 `::`、`127.x`、`::1`、`localhost`）照常启动，开发/测试场景不受影响。
- 新增测试：`tests/loopback.test.js`（`isLoopbackHost` 8 真/16 假用例 + `allowInsecureRemote` 默认 false 与 parseConfig 往返）；`tests/integration/insecure-remote.test.js`（crypto:off + 0.0.0.0 启动抛错且端口无残留监听 / allowInsecureRemote:true 允许 / crypto:auto + 0.0.0.0 允许 / crypto:off + 127.0.0.1 允许）。`tests/index.js` 聚合入口注册两文件。

#### Verification

- `npm run build` 通过；`npm test`（含 pretest build）：**260/260**（17 套件）全绿（原 253 + 新增 7）。`test:protocol` 不受影响。
- 既有 `tests/integration/crypto-off.test.js`（loopback host + crypto:off）继续通过，证实开发/loopback 明文会话语义未变。

（来源：第一批 SubAgent（CodingAgent1，中文契约）实施，计划 REMOTE_PASSIVE_MITM_PLAN §2.1/§9 服务端 + §12「第一批」。）

### 本批次：侧边栏抽屉位移修复 F1——展开态首轨取 56px 与收起态同位（2026-08-20）｜✅ 已同步

#### Changed

- **根因（只读研究 SubAgent 定位 + 主 Agent 亲验 rc.7 bundle）**：`dsh-client-ui-layout/lib/client.js` 的 `computeColumns` 原码 `const s = sidebar === 0 ? 56 : clampWidth(sidebar, 264, 420)`，frame 内联 `gridTemplateColumns: "${cols.sidebar}px minmax(0,1fr) ${cols.details}px"` —— 手机收起态（rail）grid 实为 `56px minmax(0,1fr) 0px`，对话盒 = `[56, viewport]`；此前展开态覆盖为 `0px minmax(0,1fr) 0px !important` 使对话盒变 `[0, viewport]`（左缘 -56px、宽 +56px、全文重排）→ 真机「被盖时位移」。
- `src/client/mobile-adapt.ts` `SIDEBAR_CSS`：展开态首轨 `0px` → `56px`（`grid-template-columns: 56px minmax(0, 1fr) 0px !important`），两态中间轨道几何**逐像素一致 `[56, viewport]`** → 对话零重排零位移；抽屉左右位置依旧盖 `[0, 280]`、遮罩 z-25 压暗、centerCol/detailsCol 钉列、`transition:none` 全维持。注释标注 `56px` = DSH `computeColumns` 的 rail 常量（`sidebar===0?56`）单点更新点（与 SEL hash 表同风格：DSH 改常数值需同步此处）。
- `tests/mobile-adapt.test.js`：「content-unmoved + dim contract」CSS 断言同步为 `56px minmax(0,1fr) 0px !important` + 注释。
- 由 CodingAgent1（中文契约）实施，初级审查并入编码 agent；上一被否决的「永久让位」批次已标记 ⚠️ 已回滚（真机改炸），本修复为研究后的正确方向。

#### Verification

- `node --test tests/mobile-adapt.test.js`：20/20；`npm test`（含 pretest build）：**253/253**（16 套件）全绿。
- 重新打包（86 文件）→ 备份旧版 `remote-my-dsh.bak-f1prev-20260820` → 覆盖安装进 profile → 重启 `dsh --profile web`（旧 PID 4008 → 新 PID 36628），端口 3443 监听正常。
- 真机复测待用户：展开前后对话区同一行消息断点逐像素一致、无位移；三个 zoom 档与横竖屏复核。

（来源：只读研究 SubAgent 定位 56px rail 根因 → 主 Agent 亲验 bundle 的 computeColumns 原码 → CodingAgent1 实施 F1 → 主 Agent 打包部署重启。）

### 本批次：HTTP 被动中间人防护增强计划（2026-08-20）｜✅ 已同步

#### Changed

- 新增 `REMOTE_PASSIVE_MITM_PLAN.md`：在保持当前正常登录、`Ks` 派生、AEAD 业务帧、SeqState、session rotation、WebSocket 和在线会话逻辑不变的前提下，规划四项 HTTP 被动中间人防护改造：非 loopback HTTP 强制 `crypto:on`；R 通过现有 AEAD 控制层传输并绑定设备密钥；resume 增加现有 `Ks` 的一次性 challenge/proof；Cookie 不能单独访问数据面或恢复会话。
- 计划明确复用现有 P-256 ECDH、HKDF-SHA256、ChaCha20-Poly1305 和 Node/browser crypto engine，不引入新密码学库、不修改业务帧格式，并保留现有恢复链的 fail-closed 和 401 分支语义。
- 计划补充旧 R 拒绝、refresh 持久化消费/撤销、恢复请求重放测试、Cookie-only 测试和正常会话不可回归验收边界。

（来源：用户确认目标为尽量降低 HTTP 被动中间人获取和重放会话材料的收益，并要求计划不影响当前正常会话逻辑。）


### 本批次：侧边栏 overlay 去位移——对话永久让出侧边栏车道（2026-08-20）｜⚠️ 已回滚（真机改炸）｜✅ 已同步

#### Changed

- `src/client/mobile-adapt.ts` `SIDEBAR_CSS` 新增常驻规则：`html.remote-my-dsh-mobile .pI_x6G_centerCol { padding-left: min(280px, 84vw); box-sizing: border-box; }` —— 对话内容**在收起与展开两种状态下都永久布局在侧边栏车道右侧**（左让位宽度 = 侧边栏抽屉宽度）。背景：真机反馈「展开被盖时对话出现预期外位移」——根因是对话原先按整屏可渲染布局（全窗口居中），左缘延伸到侧边栏底下，开合时"被盖/露出"的部分变化，视觉上像整块位移。让位后开合两种状态对话像素级原位，**彻底无位移、也不被重新罩住**；抽屉填进自己预留的车道，遮罩在展开时压暗对话不变。
- 沿用上批次机制：四个锚点（frame/sidebarCol/centerCol/detailsCol）齐全才注入整块 SIDEBAR_CSS（fail-safe）、`transition: none !important`（无滑动动画）、centerCol 钉 `grid-column: 2`、detailsCol 钉 3、抽屉绝对浮层 + 遮罩 z 层级不变。
- `tests/mobile-adapt.test.js`：CSS 契约用例追加断言「对话让位车道」规则存在且**非限定展开态**（`padding-left: min(280px, 84vw)`、`box-sizing: border-box`，不在 `:not([data-sidebar-collapsed])` 内）；fail-safe 用例补断言缺列锚点时让位规则也不注入。

#### Verification

- `node --test tests/mobile-adapt.test.js`：20/20 通过。
- `npm test`（含 pretest build）：**253/253**（16 套件）全绿。
- 重新打包（86 文件）→ 备份旧版到 `remote-my-dsh.bak-20260820b` → 覆盖安装进 profile → 重启 `dsh --profile web`（旧 PID 23832 → 新 PID 35192），端口 3443 监听正常。
- **已知代价（用户确认的机制，非缺陷）**：手机竖屏下对话左缘永久留出 `min(280px, 84vw)` 车道——收起时左侧可见一条空条带、对话有效宽度变窄；这是「开合无位移」与「对话不被盖」唯一兼容的方案。若觉得收起时空条带太宽，后续可调窄（但需接受对应位移，或接受对话部分被抽屉盖住）。

（来源：用户澄清「要的就是对话原地被盖，但被盖时的位移才是问题——侧边栏占的那部分应让位出来、不参与对话渲染」→ 主 Agent 实现常驻让位。）

### 本批次：侧边栏 overlay 修复——钉住内容列 + 关闭滑动动画（2026-08-20）｜✅ 已同步

#### Changed

- `src/client/mobile-adapt.ts`：
  - `SEL` 新增 `centerCol: '.pI_x6G_centerCol'`、`detailsCol: '.pI_x6G_detailsCol'` 两个锚点。
  - `SIDEBAR_CSS` 修复真机根因（2026-08-20 真机复测）——DSH `dsh-client-ui-layout` 的 frame 三子元素（sidebarCol/centerCol/detailsCol）**无显式 grid-column**，靠 DOM 顺序自动排位；本层把 sidebarCol 改 `position:absolute` 脱离网格流后，centerCol 被自动排进第 1 列（0px）→ 对话内容宽度归零「整个消失」。修复：展开态显式把 centerCol 钉到 `grid-column: 2`（`1fr` 全宽列）、detailsCol 钉到 `grid-column: 3`，侧边栏脱离流也不影响内容位置/宽度。
  - 真机另一现象「收起时内容/侧边栏从屏幕最左滑到正常位置」根因：DSH 官方 frame 用 `transition: grid-template-columns`（慢速缓动）做推开/拉回动画。手机作用域对 frame 加 `transition: none !important`（延续 DSH 自身 `[data-dragging]` / `prefers-reduced-motion` 关动画先例）→ 打开=瞬间浮层+压暗、收起=瞬间收拢，对话全程纹丝不动。
  - fail-safe 加固：`syncCssBlocks` 的 sidebar CSS 块改为**四个锚点（frame/sidebarCol/centerCol/detailsCol）齐全才注入**；`setupPhase2` 同理——任一列锚点缺失则整块跳过 + `warnOnce('sidebarCols')` 且不挂载侧边栏/mask（避免无样式 mask div 混进 grid），回退官方 push 布局。
- `tests/mobile-adapt.test.js`：
  - harness `registerFrame(includeCols=true)` 默认注册三个列锚点（可传 `false` 模拟缺列锚点）。
  - 「content-unmoved + dim contract」用例追加断言：centerCol `grid-column: 2`、detailsCol `grid-column: 3`、frame `transition: none !important`。
  - 新增用例「sidebar overlay CSS is skipped when a column anchor is missing (fail-safe)」：frame 在但列锚点缺失 → overlay CSS 整块跳过、不产生无样式 mask div、`sidebarCols` 警告一次。

#### Verification

- `node --test tests/mobile-adapt.test.js`：20/20 通过。
- `npm test`（含 pretest build）：**253/253**（16 套件）全绿。
- 重新打包（86 文件）→ 备份旧版到 `remote-my-dsh.bak-20260820` → 覆盖安装进 profile → 重启 `dsh --profile web`（旧 PID 40252 → 新 PID 23832），端口 3443 监听正常，`/api/remote-my-dsh/config` 返回 `unauthorized`（无 session 预期）。

（来源：真机复测反馈「打开侧边栏内容消失、收起时内容跟随侧边栏从最左滑到正常位置」→ 只读核对 `dsh-client-ui-layout` bundle 确认 auto-placement + grid 过渡根因 → 主 Agent 修复并部署。）

### 本批次：侧边栏 overlay 效果确认 + 内容不动契约回归锁（2026-08-20）｜✅ 已同步

#### Changed

- **诊断（用户诉求：手机侧边栏展开后对话内容位置/渲染完全不动、被左侧侧边栏压暗在下方）**：三层核对确认**功能已实现且已部署，无需改源码**——
  - 源码：`src/client/mobile-adapt.ts` `SIDEBAR_CSS` 已实现抽屉 overlay——展开态（frame 无 `data-sidebar-collapsed`）grid 覆盖 `0px minmax(0,1fr) 0px !important` 让对话保持全宽不位移；`sidebarCol` 绝对浮层（z-30）；遮罩 `.remote-my-dsh-sidebar-mask`（`rgba(0,0,0,0.35)`，z-25，在侧边栏之下）半透明压暗下方内容；遮罩点击走官方 toggle 关闭。
  - 锚点：`SEL` 表 10 个锚点与本机已装 DSH `0.1.0-rc.7` 真实 bundle（`dsh-client-ui-layout`/`-sidebar`/`-settings-general`/`-conversation` 的 `lib/client.js`）逐项比对**全部匹配**，无需更新锚点表。
  - 部署：`lib/` 当前构建与 profile 部署版（`~/.dsh/profiles/web/node_modules/remote-my-dsh/lib`）三文件（`client.js`/`client/mobile-adapt.js`/`client/index.js`）**逐字节一致**，`client/index.js` 含 `GET /api/remote-my-dsh/config → mobileAdapt → installMobileAdapt` 接线。
  - 结论：真机若仍见"内容被挤到右边"，为运行时因素（浏览器缓存旧注入 bundle / `mobileAdapt:auto` 该次会话不满足（仅远程有网关 session 生效）/ CSS 视口被判宽或横屏致 mobile 类未挂），不属代码缺陷；留用户真机验证清单。
- `tests/mobile-adapt.test.js` 新增用例「sidebar overlay CSS locks the content-unmoved + dim contract」：断言注入样式**文本**必须含 grid 全宽覆盖（`0px minmax(0,1fr) 0px !important`）、`sidebarCol` 绝对浮层、z-index `30`> `25` 层级、遮罩 `rgba(0,0,0,0.35)` 压暗——把"对话内容完全不动 + 半透明压暗"锁成可回归验证的契约（此前仅测试遮罩元素生命周期，grid 覆盖/浮层规则被删也能绿）。

#### Verification

- `node --test tests/mobile-adapt.test.js`：19/19 通过。
- `npm test`：**252/252**（16 套件）全绿。
- 未重新打包/部署：源码未改且部署版与当前构建逐字节一致（diff 验证），无需重启 DSH。

（来源：用户需求确认「手机侧边栏展开希望内容不动 + 左侧浮层压暗在下方」→ 主 Agent 三层诊断 + 回归锁。）

### 本批次：登录失败后自动重拉 login-params（2026-08-20）｜✅ 已同步

#### Changed

- `src/web/login.js` 登录失败重试逻辑：任何**非限流**失败的登录（401 `bad-token` / 网络错误）在展示错误前先 `await loadParams()` 重新拉取 `/remote/login-params`，替换已被消费的一次性挑战（v7：一次登录 POST 无论成败都会消费其 challenge）。修复前失败后 `params` 保持为已失效挑战，下次提交必命中 `no-challenge` 关卡、反复显示「访问令牌错误」，只能靠手动刷新页面恢复；修复后重试自动携带新挑战，令牌本身正确（如从桌面面板复制的当前 token）时即可直接登录成功。
- 429 限流分支**不**重拉：`login.ts` 在挑战消费前判 backoff，限流时挑战仍有效，且需保留倒计时文案。`loadParams()` 自身不抛错；拉取失败时 `loadFailed` 语义不变（下次提交仍会再拉）。

#### Verification

- `npm run build:login` 重建 `lib/web/login.bundle.js`（登录页唯一分发包；`copy-web.mjs` 排除裸 `login.js`）通过，改动已进入产物。
- 仅改浏览器端登录页，不影响服务端认证逻辑与集成测试面。

（来源：主 Agent 诊断「远端手机粘贴本地 token 报访问令牌错误」——审计为 `no-challenge`（一次性挑战 60s TTL 过期/已被消费），token 本身有效；修复失败重试复用失效挑战的陷阱。）

### 本批次：设置导航图标条去闪烁（mobile-adapt 方案 A）（2026-08-20）｜✅ 已同步

#### Changed

- `src/client/mobile-adapt.ts` `syncCssBlocks()`：`SETTINGS_NAV_CSS` 由「按 `.VOzbGW_nav` 锚点探测门控（存在才写入样式表）」改为**无条件包含**，与已修过的 `SETTINGS_PANEL_CSS` 同一范式。理由：设置 dialog 官方为懒挂载 + 关闭即卸载（`dsh-client-ui-settings-general/client.js` 的 `open && <SettingsPanel/>` / `close=setOpen(false)`），门控导致首次打开时样式表里没有图标条规则 → 首帧按官方样式（188px、图标+文字并排）渲染，等 body MutationObserver 防抖 150ms 后才补写 → 每次打开都闪「调整前→调整后」。选择器全带 `html.remote-my-dsh-mobile` 前缀，无条件包含不泄漏到非移动视图；DSH 升级改类名时规则不匹配任何元素 → 官方布局、fail-safe 不变；`warnOnce('settingsNav')` 诊断保留。
- `tests/mobile-adapt.test.js`：「phase-2 CSS blocks are probed」用例断言翻转——nav CSS 由「锚点缺失时跳过 / 出现后注入」改为「从启动起常驻，dialog 打开时无注入空窗」；保留 sidebar CSS 的按锚点门控断言。

#### Verification

- `npm test`：**251/251**（16 套件）通过。
- `npm run build`：通过；重新打包（86 文件）、装入 profile、精确 PID 重启 DSH（新 PID 40252），`GET /api/remote-my-dsh/config` 确认 `mobileAdapt: "auto"`。

（来源：只读研究 Sub Agent 根因报告（懒挂载 + 门控 + 150ms 防抖）→ 方案 A，主 Agent 实施。）

### 本批次：文档整理归档（2026-08-20）｜✅ 已同步

#### Changed

- **归档已完成的方案文档**：根目录 `拆分方案.md`（批次 A/B1/B2 已全部执行完毕并验收）与 `审查修复方案.md`（批次 1-4 已实施并提交 `73eb042`）移入 `archive/`，顶部补「📦 已归档」注记；`拆分方案.md` 的小节编号是 `src/client/*` 与 `src/server/*` 注释的引用锚点（§3/§4），归档后编号不变、引用不破坏。
- **保留未完成方案**：`REMOTE_MOBILE_ADAPT_PLAN.md`（阶段一/二已实现部署，缩放机制困境已暂停，待后续方向）与 `REMOTE_PARAMS_INTEGRITY_PLAN.md`（已拍板、未实施）保留在根目录。
- **更新文档索引**：`AGENTS.md` 快速结构清单移除已归档两行、新增 `REMOTE_PARAMS_INTEGRITY_PLAN.md` 行、修正 `REMOTE_MOBILE_ADAPT_PLAN.md` 状态描述、archive 描述补充「已执行完毕的方案」；`AGENTS.md` 批次索引与 `PROJECT.md` 文档导航、`README.md` 结构拆分指向中的裸文件名统一改为 `archive/` 前缀；`PROJECT.md` 文档导航新增 `REMOTE_PARAMS_INTEGRITY_PLAN.md` 行并修正移动适配状态。

（来源：主 Agent，文档整理。）


### 本批次：审查修复方案批次 1-4——安全边界 + 恢复链 fail-closed + 简洁化（2026-08-19）｜✅ 已同步

#### Changed

- **F-1 回归修复**：`src/client/session-state.ts` `readSession` 拆两个 try，区分「存储访问异常」（`sessionStorage.getItem` 抛错，如隐私模式/策略禁用 → 一律返回 `null` 视同无记录，IndexedDB resume 层保持可达）与「记录内容损坏」（JSON 解析失败/非对象/Array → strict 下才抛 `DSH_CORRUPT_SESSION`），收敛错误构造到 `corruptSessionError()` helper；修复存储被禁环境下 boot 硬失败 → 无限 /login 循环的回归。
- **F-2 错误传播顺序**：`src/client/fetch-wrapper.ts` 流式响应 pull 错误路径先 `controller.error(err)` 再 `void cancelReader()`，避免错误传播被无界上游 cancel 阻塞导致消费者 read() 永不 reject。
- **F-3 连接销毁兜底**：`src/server/rpc-proxy.ts` 413 超限后补 `res.once('close')` 兜底（`!res.writableFinished && !req.destroyed` 时 destroy），客户端 RST 走 close 而非 finish 时超大上传连接仍被关闭。
- **S-1 模板收敛**：`src/server/proxy-util.ts` 新增 `readReqBody(req, {prefix?, limit?, initial?, guardClose?, tooLargeMessage?, destroyOnTooLarge?})`，统一收口 `settings-api.ts readBody` / `rpc-proxy.ts readPrefix` / `readBodyLimited` 三份重复的 settled+cleanup 模板，行为逐字保持（错误消息、destroy、prefix 跨 chunk + overflow、close 守卫、initial 初始超限）；删除旧函数无死代码。
- **S-3/S-4 死代码清理**：`src/client/session-state.ts` `decodeHandshakeConf` 直接返回 `seq`（省中间变量）；`src/client/panel.ts` `validateConfigForm` 去掉 `ok:false` 分支无用的 `iterations` 字段。
- **杂项**：删除根目录 `NUL` 文件（Windows `> NUL` 重定向意外产物）。

#### Verification

- `npm test`：**233/233**（16 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：archive/审查修复方案.md 批次 1-4，3 个 CodingAgent 执行，主 Agent 复核验收。）

### 本批次：安全边界与资源清理修复（2026-08-19）｜✅ 已同步

#### Changed

- `src/server/proxy.ts`：crypto:off 下精确 `/api/rpc` 明确拒绝，避免有效会话 cookie 触发明文回源。
- `src/server/rpc-proxy.ts`：已知会话的请求体首块及后续数据均执行 frame body 上限检查；超限先返回 413，再关闭上传连接，避免客户端等待响应永久挂起。
- `src/client/fetch-wrapper.ts`：流式响应错误路径幂等取消底层 reader，并校验非法 HTTP 状态及禁止带 body 的 204/205/304。
- `src/server/settings-api.ts`：请求体读取处理 aborted/incomplete close 并清理监听器。
- `src/server/listener.ts`：监听器绑定/热重载失败时关闭失败实例，避免资源泄漏。
- 相关安全、传输、设置 API 与热重载测试同步补充回归覆盖。

#### Verification

- `npm test`：232/232 通过。
- `tests/security.test.js`：11/11 通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：总体审查修复批次，主 Agent 复核。）

### 本批次：恢复链 fail-closed 与数据流读取重构（2026-08-19）｜✅ 已同步

#### Changed

- `src/client/session-state.ts`、`src/client/transport.ts`：已识别的 sessionStorage、IndexedDB、resume 握手损坏/网络/非 401 失败统一保持数据面 gate 并跳转登录，避免恢复失败落入明文 passthrough；保留 resume 401→refresh、明确 401 清理和 refresh 既有语义，瞬时启动失败不再无条件删除 remembered record。
- `src/client/frame-io.ts`：`AsyncFrameReader` 改为 chunk queue + 偏移消费，避免未消费缓冲区反复全量复制；保持 u32 BE、跨 chunk、零长度、多帧、截断错误和独立 frame 副本语义。
- `src/server/settings-api.ts`、`src/server/rpc-proxy.ts`：请求体读取增加 settled guard 与 listener cleanup，保持 body limit、overflow、错误文本、`req.destroy()` 和 `/api/rpc` header-first 鉴权边界；`settings-api.ts` 继续直接依赖 `proxy-util.ts` 的安全响应头。
- `src/client/fetch-wrapper.ts`、`src/client/panel.ts`、`src/index.ts`：保留前一批握手/响应流/面板纯逻辑提取与 proxy context 复用改动。
- `tests/transport-refresh.test.js`、`tests/transport.test.js`：新增恢复失败 fail-closed、记录保留、跨 chunk/EOF/截断/reader 异常及响应重建回归覆盖。

#### Verification

- `npm test`：225/225（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发安全修复/客户端重构/服务端健壮性 Agent，主 Agent 复核。）

### 本批次：Browser 在线会话与远程访问面板 UI 优化（2026-08-19）｜✅ 已同步

#### Changed

- `src/config.ts`：session 支持设置页使用的简洁 `数字+s/m/h` 格式，0 值统一按 30 秒兜底；旧 `browser+<dur>` / `fixed:<dur>` 配置继续读取，并统一解析为 Browser 在线策略。
- `src/session/manager.ts`：增加 WS 在线连接计数、父子会话连接继承、幂等 attach/detach 和断线宽限窗口；连接打开时不因 TTL 到期清理，最后一条连接关闭后才开始保留时间倒计时。
- `src/server/ws-proxy.ts`、`src/server/proxy.ts`：加密 WS 与 `crypto:off` WS 隧道均接入连接生命周期，所有关闭、升级失败和背压终止路径释放连接。
- `src/client/panel.ts`：session 设置改为只编辑 `60s` / `30m` / `1h` 形式并提交兼容的 `browser+<dur>`；原生下拉替换为支持键盘、Escape、外部点击和 ARIA 的主题化菜单。
- `src/client/i18n.ts`、`src/client/panel.css`：同步中英文 Browser 在线/断线保留/0 值兜底说明，重做设置页卡片层次、表单响应式布局、输入框和下拉菜单视觉。
- `tests/config.test.js`、`tests/session.test.js`：覆盖新时长格式、单位上限、0→30 秒、旧配置兼容、多连接和父子会话生命周期。
- 活跃文档同步目标为 `README.md`、`PROJECT.md`、`PLAN.md`、`examples/` 与 `AGENTS.md` 批次索引；本批次已统一整理同步，归档历史不改。

#### Verification

- `npm test`：215/215（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：后端会话生命周期与前端面板编码 Agent，主 Agent 复核。）

### 本批次：会话策略与设置页文案对齐（2026-08-19）｜✅ 已同步

#### Changed

- `src/client/i18n.ts`：将 session 设置项改为“会话有效期与续期方式 / Session lifetime & renewal”，明确 `browser+2h` 活动续期、断线两小时内恢复和 `fixed` 固定到期；将 refresh 设置项改为““记住此设备”有效期 / Remembered-device validity”，明确免登录恢复凭据和 `once` 一次成功使用后失效。
- `src/client/panel.ts`：session placeholder 改为 `browser+2h`，并实际显示 session 说明；未改变配置字段、API payload 或后端策略。
- `PLAN.md`：活跃设计说明统一为默认 `browser+2h` 滑动续期和两小时断线恢复窗口，保留归档历史记录不变。
- `tests/config.test.js`：增加默认 session 为 `browser+2h` 的断言，并明确覆盖 2h 解析值。
- `tests/session.test.js`：修正显式 12h 测试时长注释，避免误称为默认值。
- `tests/integration/token-tier.test.js`：非专门时长测试使用 `browser+2h`。

#### Verification

- `npm test`：211/211（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发 UI/测试/文档 Agent，主 Agent 复核。）

### 本批次：客户端去冗余重构（2026-08-18）｜✅ 已同步

#### Changed

- `src/client/fetch-wrapper.ts`：提取请求元数据组装函数，合并 `readRequestMeta()` 的标准输入分支；保留带 body 的 `Request` 特殊重建、body 限制、hop-by-hop 过滤和 401/409 fail-closed 语义。
- `src/client/panel.ts`：合并初始加载与 `refresh()` 的重复请求逻辑，保留卸载取消保护；启用/禁用提示改用刷新后的状态，避免异步旧闭包状态造成反向提示。
- `src/client/transport.ts`：缓存同一安装作用域内的 `injectedConfig()` 结果，不改变配置快照、gate 安装、恢复链和 crypto fail-closed 行为。
- `src/client/ws-wrapper.ts`：抽取严格等价的终止清理辅助函数；close code、reason、事件顺序、raw close 行为以及 MAC、协议、队列和 bfcache 防护保持不变。

#### Verification

- `npm test`：211/211（15 套件）通过。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过。
- `npm run pack:smoke`：通过，打包内容 84 个文件。

（来源：并发重构 Agent，主 Agent 复核；已同步到 README.md、PROJECT.md 与 AGENTS.md。）

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。语言为中文（对外文档中文原则）。

> **统一变更记录入口**：任何主/Sub Agent 改完一批文件后，只在「### 本批次：…」节追加记录（文件路径 + 详细改动 + 来源），不直接改 README 等其他文档；git 提交前由整理 Agent 读本文件未同步节，统一同步到 README.md / PROJECT.md / archive/ACCEPTANCE_STATUS.md / archive/REMOTE_PARITY_PLAN.md / AGENTS.md 批次索引等，再将节标题标记为「✅ 已同步」（未同步为「⏳ 未同步」），同步后内容保留、兼作完整变更史。流程细则见 `AGENTS.md`「任务编排与文档流程」。

## [0.1.0] - 2026-08-16（未发布）

> **未发布**：本项目当前以本地安装为主（`npm pack` + `dsh plugin add`），尚未发布到 npm（发布步骤见 README「发布」一节）。
> 本版本代码与自动化测试已完成；真实浏览器、真实 DSH loader/client.js 加载及 relay 拓扑现场验收待完成。历史章节中的“全部完成”仅为当时记录。
> 对应提交：`7931954`（v8 波2 五模块）→ `f06a55c`（v8 波3 审查修复 + tls:auto）→ `fcc1cd0`（v8 P0 处置）→ `560ff85`（v8 波4 文档/基准收尾）→ `36909d6`（v9 波1 引擎层）→ `421f67e`（v9 波2 消费方）→ `282fd87`（v9 波3 审查修复）→ `586074b`（v9 波3 文档收尾），另含实施前期存量编译修复。
> 测试：138/138 全绿（protocol / engine / config / verifier / challenge / ratelimit / integration / security / tls）。

### 本批次：代码拆分批次 A（archive/拆分方案.md §3）｜✅ 已同步

纯结构搬运、行为零变化；执行前基线 187/187，本批验收 201/201（187 原断言守恒 + 新增 14 个 allowips 单测），收尾聚合补入后全量口径 **211/211**（15 套件，见「代码拆分总审查 + 收尾修复」节）。全量 `npm test` + `npm run pack:smoke` 通过（2026-08-18，主 Agent 统一验收）。

#### A1 `src/client/transport.ts` 五拆（来源：A1 拆分 agent）

- 新增 `src/client/idb.ts`（110 行）：IndexedDB 层 `openIdb` / `idbGet` / `idbClear` / `idbPutRecord` / `idbRemoveKs`，原样搬移。
- 新增 `src/client/session-state.ts`（505 行）：`SessionState` 类 + 三层恢复链（`restoreFromRecord` / `resumeHandshake` / `refreshHandshake` / `restoreSession`）+ `handleRot` / `decodeS2c`（依赖 `SessionState.persist` 随模块搬移）；随搬 `SESSION_KEY` / `KEY_GRACE_MS` / `BOOT_TIMEOUT_MS` 与 `withTimeout` / `readSession` / `toNonNeg` 辅助。
- 新增 `src/client/frame-io.ts`（72 行）：`AsyncFrameReader` / `splitFrames` / `messageByteLength`。
- 新增 `src/client/fetch-wrapper.ts`（341 行）：`wrapFetch` / `rebuildResponse` / `readRequestMeta` / `pickHeaders` / `HOP_BY_HOP` / `isExemptPath` / `MAX_BODY_BYTES`（连同 `RPC_ENDPOINT` / `CARRIER_PATHS` / `genRpcId` / `readBody`）。
- 新增 `src/client/ws-wrapper.ts`（443 行）：`DshWebSocket` / `wrapWebSocket` / `isEventPath` / `liveSockets` 注册表 / `checkDeadSockets`（`liveSockets` 随 WS 包装搬移，`checkDeadSockets` 从本模块导出、transport.ts re-export）。
- 修改 `src/client/transport.ts`（1779 → 412 行）：薄壳保留安装/引导流程（`gatedFetch` / `GatedWebSocket` / `finalize` / bfcache 守卫 / boot）、`hasGatewaySession` / `setPadding` / `injectedConfig` / `logout`；re-export `refreshHandshake` 与 `checkDeadSockets`。
- **导出面实测**：esbuild 打包 transport.ts 后 `module.exports` 含全部 5 个公开符号（`installDataPlaneWrapper` / `hasGatewaySession` / `refreshHandshake` / `checkDeadSockets` / `setPadding`），`src/client/index.ts` import 不受影响；依赖单向无循环（idb ← session-state ← frame-io/fetch-wrapper/ws-wrapper ← transport），相对路径 import，新模块保留 `@ts-nocheck`（无类型改动）。`tests/transport.test.js` / `tests/transport-refresh.test.js` 15/15 通过（断言一字未改）。

#### A2 `src/client/index.ts` 三拆（来源：A2 拆分 agent）

- 新增 `src/client/i18n.ts`（196 行）：zh/en 双语词典（各 77 项，逐字搬运）、`detectBrowserLocale` / `useI18n`。
- 新增 `src/client/panel.ts`（670 行）：`fetchJson` / `postJson` / `putJson` / `splitList` / `formatAuditTs` / `formFromConfig` / `E` 助手 + `RemoteAccessPanel` 组件（含 QR、token 操作、配置表单）。
- 修改 `src/client/index.ts`（973 → 142 行）：薄壳保留 `@ts-nocheck`、**random-uuid-shim 仍为第一个 import**（`tests/randomuuid-shim.test.js` 打包断言通过）、`PLUGIN_ID` / `injectStyles` / `inject` / `apply` 入口（label thunk 原样）。
- 网关常量（API 路径 ×5、`PBKDF2_ITERATIONS_MIN`、`REFRESH_OPTIONS`）随 panel.ts 移入——仅被 panel 内部使用，留在 index.ts 会形成 index↔panel 循环依赖（对方案字面的必要偏离，内容逐字未变）。
- 821 行代码逐字守恒（自动比对验证，唯一差异是 `RemoteAccessPanel` 加 `export` 前缀）；esbuild 以 index.ts 为唯一入口打包无感。

#### A3+A4 allowips 提取 + 集成测试拆分（来源：A3+A4 拆分 agent）

- 新增 `src/server/allowips.ts`（154 行）：从 `src/index.ts` 整体搬入 allowIps 匹配纯函数（`normalizeIp` / `ipv4Bytes` / `ipv6Bytes` / `ipBytes` / `compileAllowIps` / `prefixMatch` / 编译缓存 / `allowIpAllowed` / `AllowEntry`），全部导出；编译缓存为模块级，fail-loud 语义不变（非法 CIDR 仍启动/热重载抛错）。
- 修改 `src/index.ts`（1231 → 1083 行）：删除上述函数改 import，删未使用 `node:net` import；其余逻辑一字未动。
- 新增 `tests/allowips.test.js`（14 用例）：合法/非法 CIDR、IPv4-mapped 归一化、前缀匹配、编译缓存、非法条目抛错；已加入 `tests/index.js` 聚合（全量口径 187 → 201）。
- 新增 `tests/integration/` 目录：`tests/integration.test.js`（1955 行）按 7 个 describe 整段拆分为 login-dataplane / settings-api / token-once / crypto-off / hot-reload / token-tier / refresh 共 7 个 test 文件 + `helpers.js` 公共夹具（fake Cordis ctx、inner webServer、登录/数据面/WS 辅助全部导出）；断言一字未改（与原文逐行 EXACT MATCH 验证），文件级 after 钩子随 login-dataplane。
- 修改 `tests/index.js`（28 → 35 行）：聚合替换为 7 个新文件 import + allowips.test.js；删除 `tests/integration.test.js`。

### 本批次：代码拆分批次 B1（archive/拆分方案.md §4 B1）｜✅ 已同步

`src/server/proxy.ts` 四拆（来源：B1 拆分 agent）；全量 `npm test` 201/201 断言守恒 + `npm run build` + `npm run pack:smoke` 通过（主 Agent 复核）。

- 新增 `src/server/proxy-util.ts`（131 行）：共享常量/类型/工具——`SESSION_COOKIE` / `MAX_BODY_BYTES` / `MAX_FRAME_BODY_BYTES` / `CSP` / `HOP_BY_HOP` / `ProxyContext` / `AuthDecision` / `secureResponseHeaders` / `getCookie` / `passthroughHeaders` / `drainWrite` / `prefixLen`。
- 新增 `src/server/rpc-proxy.ts`（453 行）：AEAD 帧代理——`handleRpcFrame`（仅此导出）/ `FrameWriter` / `streamInnerResponse` / `pipeFrames` / `collectBody` / `sendFramedError` / `rpcOuterHeaders` / `semanticHeaders` / `innerRequestHeaders` / `rejectRpc` / `contentLength` / `readPrefix` / `readBodyLimited`；M1 帧头预鉴权与 `frame-error` 审计逐字搬移。
- 新增 `src/server/ws-proxy.ts`（187 行）：WS 升级机制——`confirmConnectFrame` / `startEventPump`（仅导出两个入口）/ `sendWsEvent` / `sendWsClose` / `innerUpgradeHeaders`；事件队列背压（EVENT_QUEUE_MAX_FRAMES/MAX_BYTES/PAUSE/RESUME、stopForBackpressure）与 `upgrade-reject` 审计逐字搬移。
- 修改 `src/server/proxy.ts`（1050 → 350 行）：薄壳主体——`decideAuth` / `proxyRequest` / `proxyUpgrade` / `proxyToInner` / `tunnelUpgrade` / `rejectUpgrade` / `rewriteHeaders` / `stripGatewayCookie` / `handleInnerResponse` / `passthroughSecurityHeaders` / `pipeBody`；re-export `secureResponseHeaders`。
- 落位说明：`proxyUpgrade` 留在 proxy.ts（其依赖 `tunnelUpgrade` / `rejectUpgrade` / `rewriteHeaders` 同文件，避免 ws-proxy 反向依赖 proxy.ts）；`MAX_FRAME_BODY_BYTES` 等共享常量入 proxy-util 避免 rpc-proxy/ws-proxy 反向依赖。
- 依赖方向 `proxy-util ← {proxy, rpc-proxy, ws-proxy}` 无环；`src/index.ts` 4 个导入符号（`decideAuth` / `proxyRequest` / `proxyUpgrade` / `secureResponseHeaders`）均仍从 `./server/proxy.js` 解析，未改动 index.ts 与任何测试；45 个搬移声明块与 HEAD 逐字比对一致。
- 附注：`scripts/bench.mjs` 注释指向 `src/server/proxy.ts` 的 `STREAM_CHUNK_BYTES`，该常量现居 `rpc-proxy.ts`（bench 自带副本不受影响），随文档批次修正。

### 本批次：代码拆分批次 B2（archive/拆分方案.md §4 B2）｜✅ 已同步

`src/index.ts` 拆 listener + settings-api（来源：B2 拆分 agent）；全量 `npm test` 201/201 断言守恒 + `npm run build` + `npm run pack:smoke` 通过（主 Agent 复核）。

- 新增 `src/server/listener.ts`（219 行）：`GatewayListener` 类——`buildGatewayServer` / `bindServer` / `start(cfg)` / `stop` / `rebuild(nextCfg, nextEnabled, sync)`（同端口热重载先关后绑 + 失败回滚逻辑原样搬移；服务器状态与 state 提交解耦，swap/rollback 经 sync hooks 回调）/ `closeServer` / 绑定状态 getter（`isListening` / `listeningAddress` / `currentBound`）；构造参数 `{ resolveTlsOptions, logger }`，控制面 handler 经 `setHandlers()` 注入（listener 无法闭包捕获 handleRequest/handleUpgrade）；回滚基准由类内 `activeCfg`（上次成功启动/重建的 cfg）维护。
- 新增 `src/server/settings-api.ts`（456 行）：`SettingsApi` 类——`handleApi`（state/config GET、config PUT、enable、token/rotate、token/disable、logout-all 6 端点）/ `stateData` / `handlePutConfig` / `handleEnable` / `handleTokenRotate` / `handleTokenDisable` + http 助手 `writeJson` / `writeLoginResponse` / `readBody` / `serveFile` / `serveRemoteAsset` / `serveLoginPage`；`BODY_LIMIT` / `WEB_FILES` / `WEB_DIR` 随迁（**WEB_DIR 改 `../web`**：构建产物位于 lib/server/，原相对路径是热重载 /login 404 根因，已修复）；共享纯函数 `activeSessionCount` / `auditTailLines(dir, maxLines)` / `accessAddresses` 模块级导出供 index.ts 复用；`RuntimeState` 类型导出。
- 闭包依赖全部显式化为构造参数：任务清单 11 项（stateRef / verifier / sessions / audit / writeVerifier / removeVerifierFiles / syncManagerOpts / scheduleTokenRotation / rotateTokenInternal / refreshControl / saveGatewayConfigFile）全部传参，另补 5 项代码必需依赖（applyConfig、makeLogin、stopGateway、logger、auditDir）；stateRef 扩展为 read/write/listening/listeningAddress。listener 构造参数仅 `{ resolveTlsOptions, logger }`。
- `src/index.ts` 薄壳化（1083 → 669 行，<700 未触发 control-plane 兜底）：apply() 组装——seam-probe、配置引导、运行时组件装配（new GatewayListener + setHandlers + new SettingsApi）、token 轮换工厂与定时器、控制面 `handleRequest` / `handleUpgrade`（readBody/writeJson/writeLoginResponse/serveLoginPage/serveRemoteAsset 改经 settingsApi 助手）、`paramsPullAllowed` 配额、`applyConfig`（rebuild 经 `rebuildListener` 包装注入 sync hooks）、`refreshControl` / `startControl` / `controlStatus`、注册与 dispose。导出面不变（name/inject/apply + default）。
- 行为零变化：热重载回滚、crypto/TLS 切换杀会话、验证器指纹 30s 监视、`127.0.0.1:<controlPort>` 只读状态端点、Windows 防火墙提示、远端 settings API 只读双保险全部原样保留；两个新模块均不反向依赖 index.ts，无循环依赖。
- 验证：三步各全量 `npm test`（基线 201/201 断言守恒）+ `npm run build`（tsc strict 零错误 + esbuild 打包）；`tests/security.test.js` 9/9（M1 头预鉴权 / M2 前缀拒绝 / M3 resume 限流 / m1 login-params 配额）；hot-reload / settings-api describe 全覆盖通过；期间修复：`LoginHandler` 改值 import、`WEB_DIR` 相对路径。

### 本批次：代码拆分总审查 + 收尾修复（2026-08-18）｜✅ 已同步

总审查（高级审查 agent）结论：**通过**——符合拆分原则（纯结构搬运、行为零变化）、公开导出面不变（`transport.ts` 5 符号 esbuild 实测）、39 文件 import 图无环；安全逻辑与 HEAD 逐字一致（M1 帧头预鉴权 / M2 前缀拒绝 / WS 事件背压 / frame-error×2 + upgrade-reject×6 审计守恒 / 热重载回滚 / allowIps fail-loud / crypto fail-closed）。

#### Fixed（来源：总审查 agent / 主 agent）

- `scripts/bench.mjs` 3 处陈旧注释修正：`:39` `STREAM_CHUNK_BYTES` 指向改 `src/server/rpc-proxy.ts`；`:138` bootstrap.js 引用改 `src/client/fetch-wrapper.ts` / `rpc-proxy.ts`；`:371` `pipeFrames` 指向改 `rpc-proxy.ts`。
- `tests/index.js` 聚合补入 `./session.test.js` 与 `./randomuuid-shim.test.js`（原 HEAD 存量遗漏，`npm test` 未覆盖这两组回归；现全量 211/211）。
- `src/server/rpc-proxy.ts` 头注释「per src/web/bootstrap.js」改为「per the archived v7 bootstrap.js contract」（bootstrap.js 已删）；`src/client/transport.ts` 头注释的 v7 bootstrap 渊源说明保留（历史事实）。

> 测试口径：全量 `npm test` **211/211**（15 套件；拆分前 187 + allowips 单测 14 + 聚合补入 10），`npm run build` 通过，`npm run pack:smoke` 通过（84 文件）。



- 明确 token proof 不上线仅指登录网络链路；管理员 token 会明文写入受限 `gateway.yml`，CLI 与 loopback 设置 API 可读取。
- 明确 `token: auto` 首次物化后复用，只有显式 rotate 换 token；CLI rotate/disable 通过文件 watcher 通常 ≤30 秒影响运行中会话，面板端点可即时执行。
- 明确 `PROTOCOL_VERSION=2` 是算法/实现隔离常量，帧头没有版本字段；payload `v:1` 是业务信封版本。
- 明确 `crypto:on` 静态资源 cookie 是 presence gate，不是有效会话认证；node/browser 原语后端分工已在 README 记录。
- **验收状态修正**：自动化构建/测试完成；真实浏览器、真实 DSH loader/client.js 与 relay 现场验收待完成。历史章节中的“全部完成”保留为历史记录，不代表当前真实验收已完成。

### 本批次：远程调试修复 + remote parity 集成覆盖（2026-08-18）｜✅ 已同步

对应提交 `bb98d0e`（fix: remote transport streaming pull and WebSocket gating）；此节为 CHANGELOG 缺失记录的补记——改动已在历史提交中落地，内容依据 `bb98d0e` 实际 diff 与 `AGENTS.md` 批次索引「远程调试修复」「remote parity 集成覆盖」条目；设计/验收背景见 `archive/REMOTE_PARITY_PLAN.md` 与 `archive/REMOTE_DEBUG_STATUS_2026-08-18.md`。

#### Fixed

- **流式响应 header-only `res` 帧拉取修复**（`src/client/transport.ts` `rebuildResponse`）：此前 pull 在仅含头部、无 body 的 `res` 帧处直接返回，而浏览器 ReadableStream 算法在同一 read 请求 pending 期间不保证再次调用 pull——导致所有分块 DSH API 的 `response.json()/text()` 永久挂起；现改为持续拉取直到 body 帧或终结 close 帧。
- **WebSocket 最终构造器门控**（`src/client/transport.ts` `installDataPlaneWrapper`）：会话探测期间打开的 socket 交给最终确定的构造器（`finalWebSocketCtor` 显式引用而非 `globalThis.WebSocket`，避免探测期包装器递归包装 GatedWebSocket）；探测期 socket 不再依赖 send() 触发安装——DSH 启动期只收不发的事件流 socket 此前会永远停在 CONNECTING。
- 回归测试在 `tests/transport.test.js`（header-only 帧消费后 body 字节可见、恢复后事件流 socket 交给加密载体、pending 关闭不构造 native socket）。

#### Added

- **remote parity 集成覆盖**（`tests/integration.test.js`）：raw API 封闭（`/api/rpc` 唯一数据面载体、未认证不透传）、DSH 信封经 AEAD 保持、业务错误结构化透传、HTTP/WS 信任头（XFF 仅信 `knownProxy`）。
- 配套文档与配置：README 远程/本地 UI 一致性、`examples/remote-browse-picker.patch.yml`、`archive/REMOTE_PARITY_PLAN.md` 归档、`REMOTE_DEBUG_STATUS_2026-08-18.md` 建档（后已闭环）、ACCEPTANCE_STATUS 148/148 回填。

（来源：主 agent，提交 `bb98d0e`）

### 本批次：会话滑动续期 + tokenLifetime 自动轮换（2026-08-18）｜✅ 已同步

对应设计文档：`archive/REMOTE_SESSION_TOKEN_POLICY_PLAN.md`；验收回填见 `archive/ACCEPTANCE_STATUS.md`（2026-08-18 文档整理时随该方案一并归档）。

#### Added

- **会话滑动续期**：`session` 默认由 `browser+12h` 改为 `browser+2h`（`src/config.ts` defaultConfig 与 GatewaySchema 两处）；`src/session/manager.ts` 新增 `touch(idB64)`——browser 模式由**数据帧到达驱动**续期（`acceptFrame` / `handleResume` 内 touch，无心跳帧，防空闲标签页定时器节流），浏览器持续连接会话一直续命；断线 ≤2h 重开可 resume 且 2h 倒计时重新计满，断线 >2h 会话被清需重新登录；`fixed:` 固定到期不滑动；`touch` 不改变 `rotateAt`（24h 密钥轮换时序不受影响）。
- **新增配置 `tokenLifetime`**（取值同 refresh：`once`/`10m`/`30m`/`1h`/`3h`/`6h`/`12h`/`1d`/`permanent`），默认 `'permanent'`（测试期默认，**上架前人工切 `'12h'`**，见发布清单）；`permanent` 永久有效仅手动 `token --rotate` 轮换；`once` 任一客户端登录成功后服务端立即轮换；时长档到期自动轮换并写回 `gateway.yml`（`src/index.ts` `rotateTokenInternal()` / `scheduleTokenRotation()`，热重载 dispose 重建）。
- **轮换不再杀已保持会话**：移除 token 轮换路径的 `killAll('token-rotated')`——已保持会话与 2h 恢复窗口不影响；R 刷新凭据随 verifier 指纹变化失效（fp 不匹配 → `verifyRefresh` 返回 `rotated`），旧 token 登录失效；需要立即吊销全部会话时用 `/remote/logout-all` 或 `token/disable`（显式吊销口保留）。
- **客户端 bfcache 重连守卫（Chromium 149+ / WHATWG #12085）**：`src/client/transport.ts` 在 `pageshow(event.persisted)` / `visibilitychange` 时校验并上报静默断开的死连接（伪 close 1006），触达上层指数退避重连；2h 窗口内无感；不动直连回环 / crypto:off 路径。
- **CLI 文案**：`remote-my-dsh token --rotate` 帮助与打印改为"已保持会话与 2 小时恢复窗口保留；R 刷新凭据与旧 token 登录失效"。

#### Changed

- `session` 默认值 `browser+12h` → `browser+2h`；`README.md` / `PROJECT.md` / `PLAN.md` / `examples/gateway-*.yml` 的会话策略、轮换语义与配置默认值描述同步。
- `checkFingerprint`（`src/session/manager.ts`）：指纹变化只审计 `warn`，不再 `killAll('token-rotated')`。

> 测试：本批次回归在 `tests/session.test.js` 与 `tests/integration.test.js`；全量 `npm test` 187/187 通过（2026-08-18，15 个套件，含 `tests/transport.test.js` bfcache 守卫回归 5 例），`npm run pack:smoke` 通过；后续批次数量以 CHANGELOG 为准。



#### Fixed

- `src/config.ts` 适配 schemastery 3.18 API 变更：`nullable` → `required(false)`（修复存量编译错误）。
- 修正 `parseSessionPolicy` 的时间戳/元数据读取偏移（`slice(8)`）。
- `CryptoKey` 类型引用改为 `webcrypto.CryptoKey`（Node 类型命名空间差异导致编译失败）。

### 波2：数据面 / 插件入口 / 客户端模块 / 登录页 / 测试（7931954）

#### Added

- **数据面服务端**：`src/server/proxy.ts` 重写为 v8 帧解密代理——D18 通用路径（`POST /api/rpc`）、WS 首帧密钥确认后再升级、SSE 流式加密分帧、静态资产 cookie 授权门、统一 CSP 响应头；删除 v7 index.html 注入方案。
- **插件入口** `src/index.ts`：网关监听器（`::` 双栈、`EADDRNOTAVAIL` 回退 `0.0.0.0`）、`/login` 与 `/remote/*` 接线、`/api/remote-my-dsh/*` 六端点（state / config / enable / token-rotate / token-disable / logout-all）、热重载（重建监听器 + 失败回滚 + crypto/TLS 切换杀全部会话）、`127.0.0.1:<controlPort>` 只读状态端点、验证器指纹监视（30 秒轮询）、Windows 防火墙首启放行提示。
- **认证与限流模块**：`login.ts`（挑战-应答 / ECDHE / Ks 派生 / 密钥确认帧）、`challenge.ts`（一次性 challenge + 60s TTL）、`verifier.ts`（pepper 加密存储）、`audit.ts`（JSONL 审计，轮转 10MB×3 可配，新增 6 个事件类型）、`ratelimit.ts`（指数退避，上限可配，IPv6 映射规范化）。
- **客户端模块机制**：package.json 声明 `dsh.client` + `exports["./client"]`；`scripts/build-client.mjs` 用 esbuild 构建 `__ModuleLoader__.load` bundle（外部化 react 等 seed 词）；`transport.ts` 数据面包装（会话探测区分直连/经网关、fetch-WS AEAD、D18 通用路径、轮转帧、Ks 非导出、fail-loud）。
- **设置面板**：`settings.section` 插槽 + `/api/remote-my-dsh/*` 自建 API（二维码 / 轮换 / 禁用 / 配置表单 / zh-en 文案）。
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

- **tls:auto 阶段3**：`src/server/selfsigned.ts` 根 CA + 叶证书链（2048-bit RSA）、SAN 自动枚举本机 IPv4/IPv6/localhost/主机名、30 天续期与 SAN 漂移自动重签、`<profile>/tls/` 持久化；`remote-my-dsh ca` 导出根证书（PEM + 平台安装指引）。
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

### v9 波3：审查修复 + 文档收尾（282fd87 + 586074b）

#### Fixed

- **effectiveIterations 判据改形态识别**（`isRandomToken`：`'auto'` 或 b64-32B 形态）：修复随机 token 物化写盘后判据失效的三个联动问题——① disable→enable 循环回落到口令档 600k（现保持 TOKEN 档 100k）；② 手写 `token: auto` + 低迭代配置物化后二次启动被口令下限拒启（毒配置，现豁免）；③ enable 跳过重写护栏比较错值导致每次 disable→enable 重写验证器、30 秒后误杀全部会话（现比较写盘有效档）。
- **B1（blocker）WS 超长帧未捕获异常**：`wsutil.ts` 对 64 位长度场超限直接 throw，外层 socket `data` 事件无 try/catch，远端匿名客户端发一个声称大尺寸的 WS 帧头即可崩溃进程/OOM——现 `onData` 全量捕获并 `close(1009)`，单帧与分片累计长度设上限（与 AEAD 载波上限一致）。
- **M1 `/api/rpc` 匿名内存 DoS**：先读 21B 帧头鉴权（未知会话 401 早退不读 body），再限长读余下密文——不再先全量缓冲（原上限约 213MB）后鉴权。
- **M2 `/api/rpc/*` 前缀明文透传**：`decideAuth` 豁免从 `RPC_PATH + '/'` 收窄为精确 `/api/rpc`，未认证的 `/api/rpc/任意后缀` 一律 401，不再被明文转发到内层 webServer。
- **M3 resume 无限流 + 会话表无上限**：`/remote/resume` 接入共享限流器（按 sessionId 维度）；SessionManager 增加 1024 容量上限，超限最老淘汰（级联清理子会话并审计）。
- **M4 多 Set-Cookie 损坏**：内层响应 `set-cookie` 数组不再 `join(', ')` 成单头，改为数组直传（node `writeHead` 输出多行），AEAD 帧内同样以数组承载；多 cookie 应用经网关不再损坏。
- **次要加固**：`/remote/login-params` 固定窗口限流（60 次/60s/IP）；会话 `kill` 同时清理指向该会话的 aliases 条目（轮换后旧 id 不再被受理）；`allowIps` 改为启动/热重载时编译缓存（不再每请求重编译）；`secureCookie` 按实际协议判定（tls:auto 下 HTTPS 也加 Secure）；`browser-engine.pbkdf2` 改 `async`（同步 throw 落 Promise reject 契约）。
- **注释统一**：proxy/transport 的「v7 /api/ws alias 仍通过」陈旧表述（实际已 deny）、verifier/cli/login/protocol 测试的 AES-GCM/CryptoKey 注释全部改为 v9 ChaCha20-Poly1305 现状。

#### Added

- **tests/security.test.js（9 条）**：超长 WS 帧 → 连接关闭进程存活；声称大 body 的未知会话帧 → 仅凭帧头 401 且内层未被触达；未认证 `/api/rpc/xxx`（crypto:on/off）→ 401 不透传；多 Set-Cookie 明文代理与 AEAD 帧双路径；resume 快乐路径 + 未知会话高频 429；login-params 突发 429。
- **测试 119 → 135**：config +3（isRandomToken 形态 / 毒配置豁免 / 物化档位）、integration +4（disable→enable 档位保持与验证器不重写、毒配置重启不拒启、随机 token 低迭代 PUT 接受）、security +9。

### 文档收尾（586074b）

- README「默认场景」平台限制整段替换为 v9 现状（noble 任意源可用、明文 LAN HTTP 可直接登录与加密、TLS 降为推荐项）；威胁模型 XSS 行改「可用且可偷」；性能节 v9 双引擎复测数据；配置表补 token 档 100k / 口令下限 300k；开发节测试数同步 135。
- PLAN v9 修订要点实施状态回填（三波全部完成）、验收标准修订、历史章节加 v9 修订注。
- `bench.mjs` 重写为双引擎基准，`benchmarks/BENCHMARK.md` 重建（帧往返 1KB node 64.65µs / noble 25.61µs；64MB 分帧 84.3 / 44.6 MB/s；开销占比 b64/JSON ≈75%；PBKDF2 100k noble 90.2ms / webcrypto 13.5ms；ChaCha vs AES-GCM 无回归）。

### 本批次：编排规则与 CHANGELOG 文档流程落地（2026-08-18）｜✅ 已同步

对应 `AGENTS.md`「任务编排与文档流程」；设计来源为用户拍板的协作流程调整（2026-08-18 会话确认）。

#### Changed

- **`AGENTS.md`**：新增「任务编排与文档流程」小节，共七节——任务派发（简短任务主 Agent 直接执行、长/大任务拆散派 Sub Agent；并发 1~5 个推荐 1~3 个；小而相关任务串行或合并；不用 general-purpose-pro；后台派发、不阻塞等待）、派发契约（精炼而详细：改动/禁止修改文件清单、接口签名与存储格式等接合约定、被否决方案；并行 Sub Agent 靠固定契约对齐、预置公共资产）、代码审查（初级审查并入编码 Sub Agent：自审自修自己范围内问题，越界问题回报主 Agent）、异常处理与任务收尾（Sub Agent 崩溃先查残留再派续作只补缺口；**任务结束后询问用户**是否「整理文档并提交 Git」合并操作、是否总审查，用户同意才执行，不自动提交）、协作中断（暂停/压缩指令立即停止派发并总结续接点）、自主度与边界（明确 PLAN 后自主跑完整项目；live 实测留用户；架构决策先通俗讲解再提问确认）、CHANGELOG 文档流程（本小节为用户偏好约定，用户可随时解除）。
- **`AGENTS.md`**：快速结构补充 `CHANGELOG.md` 行；「当前工作区批次索引」追加本批次。
- **`CHANGELOG.md`**：顶部补充"统一变更记录入口 + 「✅ 已同步 / ⏳ 未同步」标记"约定；既有「会话滑动续期」批次节标记为已同步；本批次节为未同步。

（来源：主 agent）

### 本批次：文档整理 + 拆分方案（2026-08-18）｜✅ 已同步

用户指令执行（2026-08-18 会话：「整理文档 然后写一个拆分方案.md」）：把项目文档整理为精炼且详细，落一份代码拆分方案。

#### Changed

- **`PLAN.md`**：标题与顶部状态块修正——旧包名 `@name/remote-my-dsh` → `remote-my-dsh`；过时验收措辞更新（187/187 全量测试 + rc.6 真实验收事实 + 本机已升 rc.7 的环境注记）；v2–v11 共约 121 行修订史压缩为「版本沿革（v1–v11）」导航表；§4.1/§4.5 旧包名清理、§8 阶段 0 状态更新、§10 风险 1/7 补「✅ 已闭环」标注。**正文 §1–§11 一字未动，章节编号保持为代码/测试引用锚点。**
- **`AGENTS.md`**：快速结构文档清单更新（`ACCEPTANCE_STATUS.md` / `REMOTE_PARITY_PLAN.md` 指向 `archive/`，新增 `拆分方案.md` 与 `REMOTE_MOBILE_ADAPT_PLAN.md` 行，archive 描述改全）；关键约束 / 验证入口 / CHANGELOG 同步目标 / 批次索引的路径与测试数量修正（148/148 → 注明工作树 187/187）；批次索引追加本批次。
- **`PROJECT.md`**：文档导航更新（archive 路径、`拆分方案.md`、`archive/README.md` 索引）；§8 测试数量 141 → 187 并指认 `archive/ACCEPTANCE_STATUS.md` 为权威事实来源。
- **`README.md`**：开发节目录结构后补充「`拆分方案.md`」指针。
- **`CHANGELOG.md`**：顶部同步目标路径更新（指向 `archive/ACCEPTANCE_STATUS.md` / `archive/REMOTE_PARITY_PLAN.md`）。

#### Moved

- `REMOTE_AUTH_REFRESH_PLAN.md` / `REMOTE_RANDOMUUID_SHIM_PLAN.md` / `REMOTE_SESSION_TOKEN_POLICY_PLAN.md` → `archive/`（三者均已实施完成，与既有 `REMOTE_PARITY_PLAN.md` 归档先例一致；各文件小节编号仍是代码注释引用锚点，路径移动不破坏引用）。（来源：主 agent）

#### Added

- **`archive/README.md`**：归档索引——逐档案标注对应批次/提交/状态，含 rc.6→rc.7 环境说明与「归档规则（已实施/已闭环入 archive，根目录只留活档）」。
- **`拆分方案.md`**（根目录，新增）：代码拆分与重构方案——背景（5 个上帝文件合计约 6100 行，含现状行数表）、拆分原则（行为零变化、公开导出面不变、依赖方向不变、每批全量验收）、批次 A（transport 5 拆 / client index 3 拆 / allowips 提取 / integration 测试 7 拆）、批次 B（proxy 4 拆 / index 拆 listener+settings-api）、拆分后目标结构、执行顺序与风险。**待用户批准后分批次执行**，执行结果另行记录。（来源：主 agent）

### 本批次：文档二次合并整理（2026-08-18）｜✅ 已同步

用户指令（审读跨文档重复 + 「AGENTS.md 保持独立，缺内容补回，其余按条目合并」）。合并原则：**同一主题只留一份权威全文（README），其余文档压缩为指向**；PLAN 保持不变章节编号与协议定义。

#### Changed

- **`AGENTS.md`**：快速结构恢复为完整独立索引——补回被首轮整理移除的「`archive/ACCEPTANCE_STATUS.md` 当前验收事实」「`archive/REMOTE_PARITY_PLAN.md` 远程与本地 UI 一致性落地计划（已实施，归档）」两行，archive/ 汇总行列出全部归档内容（REMOTE_*_PLAN 一次性方案、REMOTE_DEBUG_STATUS 已闭环、GPT5.6-terra / GPT5.6-Luna / GLM5.3 历史诊断报告）；批次索引测试数量口径改为「最新值以 PROJECT.md §8 与 CHANGELOG 为准」；新增「文档二次合并整理」批次项。
- **`PROJECT.md`**：§3.2「已实现能力」15 条压缩为 6 条分组摘要（详述在 §4/§5/§6）；§5.1 配置全表压缩为「字段+默认值」速查表（语义指向 README「配置参考」权威表）；§6 设置 API 端点清单与 CLI 命令表压缩为一句描述（指向 `src/index.ts` `handleApi` / README「CLI」）；§2 文档导航移除已归档的 `REMOTE_DEBUG_STATUS` 行。
- **`PLAN.md`**：§7 命令代码块压缩为一句命令清单（指向 README「CLI」）；3 份内联 YAML 配置示例压缩为 `examples/` 模板路径（保留 relay 拓扑区分段落）；修正 §7 一处过时语义——CLI `rotate` 由 watcher 感知后「杀活跃会话」改为「只失效旧 token 登录与 R 刷新凭据、不杀会话」（v11 语义，与 README/§4.6 一致）。
- **`archive/ACCEPTANCE_STATUS.md`**：「测试数量待填」占位回填 → 187/187（2026-08-18，以 CHANGELOG 为准）。
- **`archive/README.md`**：补 `REMOTE_DEBUG_STATUS_2026-08-18.md` 表行（✅ 已闭环）。

#### Moved

- `REMOTE_DEBUG_STATUS_2026-08-18.md` → `archive/`：顶部补「✅ 已闭环」归档注记（核心困境 `crypto.randomUUID` 已由 `src/client/random-uuid-shim.ts` 落地 `cace17c`；手机 401 根因=不同入口 origin 隔离 + 旧会话过期，已落地登录页默认勾选记住 + resume 401 跳登录；真机复测留用户）。（来源：主 agent）

（来源：主 agent，用户指令「AGENTS.md 保持独立…其余内容按条目合并整理」）

### 本批次：归档索引精简（2026-08-18）｜✅ 已同步

用户指令（「归档的索引还是删除一下，要让它索引精确、规范完整，归档的就不索引了」）：归档内容不再索引，索引只覆盖根目录活档。

#### Removed

- **`archive/README.md`**：归档索引文件整体删除（此前两批新增）。归档目录自此只按"已实施/已闭环/验收/诊断"四类存放档案，不再维护索引；档案明细见各文件首部与 CHANGELOG 对应批次记录。
- **`AGENTS.md`**：快速结构移除两条显式归档索引行（`archive/ACCEPTANCE_STATUS.md`、`archive/REMOTE_PARITY_PLAN.md`）与归档明细汇总行，收敛为一行「archive/ = 归档冻结，不索引」；批次索引两条记录同步改口径（归档内容不再索引）。

#### Changed

- **`PROJECT.md`**：§2 文档导航移除 `archive/README.md` 索引行，改为「archive/ = 归档冻结，不再索引」一行说明。（来源：主 agent）

（来源：主 agent，用户指令「归档的索引还是删除一下」）

### 本批次：远程手机适配阶段一 v1（2026-08-19）｜✅ 已同步

用户拍板"先做一版"的远程手机竖屏适配先行版（REMOTE_MOBILE_ADAPT_PLAN §3 阶段一）：**阶梯缩放**（显示尺寸跟随真机 CSS 视口，按 `innerWidth` 分档选 zoom）＋ 可配置开关（`mobileAdapt: 'off' | 'auto' | 'on'`，默认 `'auto'`）。

#### Changed

- **`src/config.ts`**：`GatewayConfig` 新增 `mobileAdapt: 'off' | 'auto' | 'on'`（照抄 padding 的 5 步接线：字段 + `defaultConfig()` 默认 `'auto'` + `GatewaySchema` `z.union` 三选一 `.default('auto')` + `validateConfig()` 值域校验，抛错 `gateway: mobileAdapt must be off | auto | on`）。该字段随 `GET /api/remote-my-dsh/config` 全量自动下发，无需改 settings-api。
- **新增 `src/client/mobile-adapt.ts`**：核心适配层。导出稳定契约 `installMobileAdapt(enabled: boolean)`（enabled=true 才启用，false 彻底关闭无副作用），含内部 `uninstall` 清理。竖屏/窄屏检测：`matchMedia('(orientation: portrait)')` 监听 + `resize`（防抖 150ms）/`orientationchange`（立即）监听 + 无 matchMedia 时 `innerWidth < 520` 兜底；启用时 `<html>` 加 `class="remote-my-dsh-mobile"` 并设 `document.documentElement.style.zoom`，退出（横屏/宽屏/disabled）移除类并 `zoom=''`。**阶梯档位（用户拍板 Ladder B）**：`≥800 → 1.0（不缩放）`、`≥520 → 0.9`、`≥310 → 0.8`、`<310 → 0.7`，区间与值 v1 初值可调（实现内注释标明）。注入 `<style>` 复用 `data-plugin`/`data-plugin-css` 模式（`remote-my-dsh/mobile-adapt.css`），CSS 写在同文件顶部字符串常量（阶段二注入层骨架，本版只放最简基础样式，**不实现**阶段二微调：侧边栏 overlay / 设置导航收窄 / 底部显示栏精简）。`typeof document === 'undefined'` 时直接 return（vm 测试/非浏览器安全）。
- **`src/client/index.ts`**：import `installMobileAdapt`（放在 `./random-uuid-shim.js` 之后，不动 shim 首 import 约束）；新增 `initMobileAdapt()` 在模块求值期用被包装的全局 fetch 异步 `GET /api/remote-my-dsh/config`，读 `config.mobileAdapt` 决策：`'on'→enabled=true`、`'auto'→hasGatewaySession()` 为真才 enabled、`'off'/读失败/无 session→不启用`，再调用 `installMobileAdapt(enabled)`。**不依赖**设置面板 `syncConfig`（远程不注册，§2.3 修正 2）、**不依赖** `window.__REMOTE_MY_DSH__`（死代码，§2.3 修正 3）；config 读取失败静默降级不缩放、绝不抛错影响 DSH 启动；`installDataPlaneWrapper()` 调用顺序与 fail-closed 语义不变。
- **`src/client/panel.ts`**：`formFromConfig` 加 `mobileAdapt: config.mobileAdapt || 'auto'`；`configPayloadFromForm` 返回对象加 `mobileAdapt: form.mobileAdapt`；设置面板在 padding 下拉后加 mobileAdapt 下拉（off/auto/on，仿 padding 的 CustomSelect 写法），带 hint 文案。
- **`src/client/i18n.ts`**：zh/en 词典补 `config.mobileAdapt`、`config.mobileAdaptHint`（"手机远程访问时的界面缩放适配"）及 `config.mobileAdapt.off/auto/on`。
- **新增 `tests/mobile-adapt.test.js`**：仿 `tests/transport.test.js` 的 vm harness（esbuild 打包 + node:vm 新 realm 手工 mock 浏览器全局，无 jsdom）。9 条用例：`installMobileAdapt(false)` 无副作用；竖屏窄屏注入 style（data-plugin/data-plugin-css）+ 类 + 阶梯 zoom（360→0.8 / 540→0.9 / 270→0.7 / 1280→不缩放）；档位边界（800→不缩放、520→0.9、310→0.8、309→0.7）；退出竖屏/变宽恢复（类移除、zoom 清空）；orientationchange 立即生效（无防抖）；监听挂载唯一且 uninstall 移除；enabled 后再 false 清理；卸载后重装重新挂监听并生效；无 matchMedia 时 innerWidth 兜底。
- **`tests/index.js`**：聚合列表 `transport.test.js` 后加 `import './mobile-adapt.test.js';`。

#### Verification

- `npm test`：**242/242**（16 套件）通过（基线 233 + 新增 9 用例）。
- `npm run test:protocol`：35/35 通过。
- `npm run build`：通过（lib/client.js 175.7kb，已含 mobile-adapt 接线与中英文案）。
- 阶梯缩放档位阈值与 zoom 值为 v1 初值，真机验证后可调；阶段二微调（侧边栏 overlay / 设置导航收窄 / 底部显示栏精简）未实现，留后续批次。

（来源：Sub Agent，主 Agent 复核。）

### 本批次：远程手机适配阶段二（2026-08-19）｜✅ 已同步

在阶段一缩放层之上实现「优雅注入层骨架 + 三个 UI 微调」（REMOTE_MOBILE_ADAPT_PLAN §3 / §3.1 / §4.1）。阶段一阶梯缩放逻辑与 `installMobileAdapt(enabled)` 稳定接口**零改动**（index.ts 调用方不变）。

#### Changed

- **`src/client/mobile-adapt.ts`**（本批次唯一源码改动）：
  - **注入层骨架**（§3.1 五原则落地）：文件头新增 `SEL` 锚点常量映射表（`sidebarFrame`/`sidebarCol`/`sidebarToggle`/`settingsNav`/`settingsNavCell`/`settingsNavIcon`/`settingsNavActive`/`statsBar`，DSH 升级单点更新）；`probe()`/`query()` 注入前探测；`warnOnce()` 每功能缺失锚点仅警告一次（`[remote-my-dsh] mobile-adapt: ... 未生效（锚点缺失 ...）`）；阶段二 CSS 按探针结果动态组装进 `<style>`（`syncCssBlocks()`，锚点缺失跳过该块、出现后惰性补注入，DSH 类名变化 → 静默回退官方布局 fail-safe）；`setupPhase2()`/`teardownPhase2()`/`syncPhase2()` 挂载编排——mobile 类生效时挂载、失效/卸载时完整清理；body 级 `MutationObserver`（subtree childList+characterData，防抖 150ms）驱动 SPA 后渲染锚点的惰性挂载与文本回退重应用。
  - **微调 1 侧边栏 overlay**：CSS（`SIDEBAR_CSS`，全部 `html.remote-my-dsh-mobile` 作用域）——展开态（frame **无** `data-sidebar-collapsed` 属性）`grid-template-columns: 0px minmax(0,1fr) 0px !important` 让对话全宽；frame 补 `position: relative` 作定位基准；`sidebarCol` 改 `position:absolute; left:0; top:0; bottom:0; width:min(280px,84vw); z-index:30; box-shadow` 浮层化；遮罩 `.remote-my-dsh-sidebar-mask`（absolute inset:0 z-25，插 frame 内部——absolute 脱离 grid 流，盖对话区、在侧边栏之下）。JS 最小化——展开态幂等创建遮罩、`MutationObserver` 观察 frame 的 `data-sidebar-collapsed` 属性（attributes+attributeFilter）驱动显隐、遮罩点击 `querySelector(SEL.sidebarToggle)?.click()` 走官方 toggle（翻转 layout store，不破坏 DSH 状态）；rail 态与桌面宽屏不受影响。
  - **微调 2 设置导航图标条**：纯 CSS（`SETTINGS_NAV_CSS`）——`VOzbGW_nav` 收窄 `width:52px`；`VOzbGW_navCell` `font-size:0` 隐藏直接文本节点（**可访问性取舍**：`font-size:0` 不把文字移出可访问树，BUTTON 可访问名保留，优于 display:none/clip）+ flex 居中图标；`VOzbGW_navCell:hover`（桌面）与 `VOzbGW_active`（触屏选中）恢复 `font-size:14px` + 文字在 icon 右侧展开（nowrap + 圆角背景阴影浮出，不挤压右侧设置项）；svg 显式 width/height=16 不受 font-size 影响。dialog 按需渲染 → CSS 类选择器天然惰性，无 JS 挂载，仅探针决定 CSS 块注入。
  - **微调 3 底部显示栏精简**：JS——导出纯函数 `compactStatText(text)`（5 条正则映射：`10 轮 · 19 步→10/19`、`LLM 9m28s · 工具调用 7.3s→9m28s`、`首 token 平均 2.3s · 94 tok/s→94t/s`、`缓存命中 94%→命中94%`、`输入 624K tok · 输出 49.5K tok→624K/49.5K`；未知形态原样返回）；遍历 `FJxK0a_root` 直接子元素，**`|` 分隔符元素原样不动**只改写数据段（紧凑格式天然 `10/19|9m28s|...` 无空格）；原文缓存于 `el.dataset.dshFull`（外部重渲染文本变化自动重新缓存并重应用，幂等）；交互——`mouseenter/mouseleave`（桌面 hover 临时展开）、整栏 `click` 切换紧凑↔完整（`stopPropagation` 防止冒泡触发详情面板官方行为）；uninstall/类失效恢复原文并清缓存。
  - **`apply()`/`uninstall()` 最小挂钩**：apply 末尾 `syncPhase2()`（类加删驱动微调挂载/清理）、uninstall 加 `teardownPhase2()`；`injectMobileCss()` 改为复用已注入 style 标签并保存引用（`cssTag`）供 CSS 块动态组装。
- **`tests/mobile-adapt.test.js`**（本批次唯一测试改动）：vm harness 扩展 mock 最小 DOM API（`makeEl` 通用元素：dataset/children/listeners/attributes/isConnected/remove、`document.body`、`document.querySelector` 锚点注册表、`MutationObserver` mock、warn 收集）；**新增 8 条阶段二用例**：`compactStatText` 5 条映射 + 分隔符/未知原样；侧边栏遮罩跟随 `data-sidebar-collapsed` 属性（展开创建/收起移除/再展开重建）；重复 install 遮罩幂等 + uninstall 移除；遮罩点击路由官方 toggle；CSS 块探针（锚点缺失跳过、sidebar/nav 出现后惰性补注入）；stats 改写/缓存/click 切换/hover/uninstall 恢复；外部重渲染检测重应用；锚点全缺 warn 一次 + 后出现锚点自动生效（fail-safe）。原 9 条阶段一用例断言语义保持不变。

#### Verification

- `npm test`：**250/250**（16 套件）通过（基线 242 + 新增 8 用例）。
- `npm run build`：通过（lib/client.js 180.1kb，已含阶段二注入层）。
- 浏览器/真机待验证项：遮罩定位上下文（frame `position:relative` 生效前提）、触屏点击 stats 栏与详情面板按钮的冲突（已加 stopPropagation 待实测确认）、设置导航 `font-size:0` 文字隐藏后的可访问名（理论保留，待实测）、stats 重渲染回退链路。

（来源：Sub Agent，主 Agent 复核。）


### 本批次：HTTP 层威胁模型只读评估（2026-08-20）｜✅ 已同步

用户提出「内容加载完镜像回传服务端校验、失败即踢出」以增强 HTTP 安全性的思路。核实代码现状后完成只读威胁建模，产出归档文档（不改码）。

#### Added

- **`archive/THREAT_MODEL_REMOTE_HTTP.md`**（本批次唯一产出，评估类文档）：
  - 结论：**内容镜像回传校验收益≈0、不建议**（回传走明文可被同改、静态资产回传与网关源同源一致、动态内容无基准）；**固定 serverPub 与前向安全冲突，慎用**；**证书指纹核对（自签场景）推荐**；**HTTPS + 官方 bootstrap 是正统路线**。
  - 分层风险评级表 + 推荐路线（HTTPS → 指纹核对 → 官方 bootstrap）。
  - 代码事实索引（控制面明文、clientIp 只看直连对端、serverPub 每次临时 ECDH 密钥、login.html 无 SRI 等，均已核实）。

#### 依据的关键代码事实

- 控制面（`/login`、`/remote/*`、`/remote/login-params`）明文，数据面 `/api/rpc` AEAD（`src/server/proxy.ts:96-99`）。
- `allowIps` 默认 `[]` 全放行（`src/config.ts:81`）；`clientIp` 仅直连对端（`src/index.ts:259-261`）。
- `serverPub` 每次新建临时 ECDH 密钥（`src/auth/challenge.ts:51-56`），本身构成天然篡改检测。
- 登录页 CSP 存在但资产**无 SRI/integrity**（`src/web/login.html`）。

（来源：主 Agent 直接评估，未派发、未改码。）
