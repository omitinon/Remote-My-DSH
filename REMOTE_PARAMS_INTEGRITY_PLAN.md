# 登录参数签名 + 证书指纹核对 实现计划

> 来源：`archive/THREAT_MODEL_REMOTE_HTTP.md` §4 推荐路线第 2、3 项（2026-08-20）。
> 目标：在**不引入新依赖、不改 wire 协议、不破坏现有登录/会话/轮换语义**的前提下，给明文控制面补两层可操作性防护：
> **A. 登录参数签名**（检测/阻断参数篡改与伪服务器）
> **B. TLS 证书指纹核对**（自签/无 CA 场景确认服务器身份）

---

## 0. 定稿决定（2026-08-20 用户拍板）

- **指纹展示方式**：登录页**屏幕底部常驻指纹信息条**（页脚固定显示证书指纹 + SAN + 签名公钥指纹，不打断流程、默认可见，可展开看完整值）。
- **签名密钥来源**：**独立专用登录签名密钥（Ed25519）**——网关首次启动生成、持久化在 profile 目录；所有模式（含纯 HTTP / `crypto:off`）均可用，不依赖 TLS 证书。

## 0. 范围与不做的事

**做：**
- 新增 `GET /remote/server-signing-key`（公钥分发端点） + `GET /remote/server-fingerprint`（TLS 指纹端点）。
- login-params 响应加 `sig` 字段（对响应体做 RSA-SHA256 签名），客户端**强制**校验（`sig` 缺失/非法 → 登录中止并提示）。
- 登录页**屏幕底部常驻指纹信息条**展示「证书指纹 / 登录签名公钥指纹」的带外核对信息。
- `tls:auto` 与 `tls:<path>` 均接入指纹；登录签名公钥**仅 HTTPS 下随登录页分发**。
- `crypto:off` 模式也接入登录参数签名（它是无 AEAD 的兜底模式，最需要这层防护）。
- 全量 `npm test` + `npm run build` + `pack:smoke` 通过。

**不做：**
- **不改 `core.js` / wire 帧格式 / `PROTOCOL_VERSION`**（`sig` 是控制面 JSON 字段，不进 AEAD 帧）。
- **不引入新 npm 依赖**（签名用 `node:crypto` 的 `sign`/`verify` + PEM 私钥，浏览器端用 `crypto.subtle`，与 `noble` 无关）。
- **不做内容镜像回传校验、不做固定 serverPub**（威胁模型评估已判定结构性无效 / 与前向安全冲突，见 `archive/THREAT_MODEL_REMOTE_HTTP.md` §2）。
- 不动 `allowIps` 默认值、不动会话/密钥轮换逻辑。

---

## 1. 方案 A：登录参数签名

### 1.1 威胁模型（这套防护解决什么）

明文 HTTP 下，`GET /remote/login-params` 返回的 `serverPub`、`salt`、`challenge` 都可能被在途对手替换。当前一旦被替换，登录大概率失败（ECIES 公钥不匹配），但**无法区分「参数被改」与「网关故障/断网」**——用户只会一直重试，且无法发现是中间人在动手。加签名后：

- 对手替换任何参数（`serverPub`/`salt`/`challenge`）→ 客户端验签失败 → **明确提示「登录参数校验失败，疑似中间人/网络异常」，中止登录**。
- 对手想伪造一个「能通过客户端校验的 login-params」，必须拥有网关的 **登录签名私钥**（独立 Ed25519 密钥，仅网关持有）→ 没有私钥就无法通过校验。

### 1.2 签名私钥来源（关键设计决策 — 已定稿：独立专用密钥）

**签名密钥使用独立的 Ed25519 登录签名密钥**，由网关首次启动时生成并持久化在 profile 目录（如 `<profile>/signing-key.pem`），**不复用 TLS 证书私钥**。理由：

1. **所有模式可用**：`tls:off`（纯 HTTP）没有 TLS 证书私钥可用；独立密钥让 `crypto:off` 兜底模式也具备签名防护。
2. 私钥只存放在网关侧，客户端只拿到**公钥**（随登录页底部指纹条/独立端点分发），不落盘任何私钥材料。
3. 密钥指纹（`pubId`）随签名公钥一起在登录页底部展示，供用户带外核对。
4. 密钥生成失败 → fail-loud（启动失败），与网关其他关键资产一致。

### 1.3 接口与数据流

```
[网关]                                    [客户端]
  GET /remote/login-params ──────────────▶
  ◀───────── {salt, challenge, preSessionId,
              serverPub, cryptoOff, iterations,
              sig, sigAlg:'rsa-sha256', pubId}   ← 新字段

  GET /remote/server-signing-key（HTTPS 下）────▶
  ◀───────── {publicKeyPem, pubId, fingerprint}
```

- `sig` = 对 **`salt‖challenge‖preSessionId‖serverPub‖cryptoOff‖iterations`**（规范拼接，如 `JSON.stringify` 的确定性字段序，见 §5）的 RSA-SHA256 签名，base64。
- `pubId` = 签名公钥指纹（公钥 SHA-256 前 8 字节 hex），用于让客户端在**多次请求间**检测公钥是否轮换（轮换 → 提示「服务器密钥已更新，请重新核对」）。
- 客户端校验顺序：① 取公钥（首登从独立端点拿；已信任则缓存）→ ② 验 `sig` → ③ 通过才继续登录。

### 1.4 客户端公钥信任模型（首次信任/TOFU）

首次访问时客户端没有公钥，需要**带外建立信任**。两条路径：

- **路径一（TOFU）**：首登展示签名公钥指纹 + 证书指纹，用户通过**另一通道**（扫码 / 局域网直接访问 / 语音）核对一致后「记住」；此后每次登录都验签，公钥不变则静默通过。
- **路径二（HTTPS + 系统 CA）**：HTTPS 下浏览器已校验证书链（指纹核对可省略），签名公钥由 HTTPS 传输保证真实性——此时签名主要防「**登录页 bundle 被换**」（若 bundle 被换，其内置逻辑未必会校验 sig；所以登录页本身的完整性仍依赖 HTTPS，这是评估文档已声明的边界）。

> **诚实边界**：签名**不能**防「整页替换」（中间人把整个登录页换掉，绕过客户端校验逻辑）。它防的是「**在真登录页上，篡改登录参数 / 伪装成假网关让用户重试**」。完整的页面完整性必须靠 HTTPS（见威胁模型评估 §2.5）。

### 1.5 实现清单（方案 A）

| 文件 | 改动 |
|---|---|
| `src/server/settings-api.ts` | `WEB_FILES` 白名单加 `'/remote/server-signing-key'`；新增 `serveSigningKey(res)`、`serveFingerprint(res)`；`serveFile` 复用 |
| `src/server/tls.ts` | 新增 `resolveTlsPublicKey(cfg)`（读/推导公钥 PEM，供分发；签名用独立密钥见 `signing-key.ts`） |
| `src/server/selfsigned.ts` | 生成/续期时**返回公钥**（`keyPem` 已有，`certPem` 已有 → 从 key 推导公钥或从 cert 提取）；供 `resolveTlsPublicKey` 用 |
| **`src/server/signing-key.ts`（新增）** | 网关首次启动生成/加载 Ed25519 登录签名密钥，持久化 `<profile>/signing-key.pem`；导出 `{ publicKeyPem, pubId }`（公钥 SHA-256 前 8 字节 hex）；生成失败 fail-loud |
| `src/auth/login.ts` | `handleLoginParams()` 对响应体加签，返回 `{..., sig, sigAlg, pubId}`；`handleLogin()` 验证 `preSessionId` 与 `serverPub` 归属（现有逻辑已按 entry 校验，此处补签名一致性校验） |
| `src/index.ts` | `/remote/server-signing-key`、`/remote/server-fingerprint` 路由（挂到控制面，走 `settingsApi`） |
| `src/web/login.js` | 拉取公钥 → 校验 `sig` → 失败中止并提示「网络环境异常/疑似中间人」；底部指纹条展示证书指纹 + SAN + `pubId` |
| `src/web/login.html` | 底部指纹条容器 + 文案占位 |
| `src/web/style.css` | 底部指纹条样式（页脚固定，复用现有设计令牌） |
| `tests/` | `tests/integrity.test.js`（新）：签名生成/校验、篡改任一字段验签失败、公钥轮换检测、端点路由 |
| `scripts/build-login.mjs` | （如需在 bundle 内嵌公钥则加 `define` 注入；默认不嵌，走独立端点拉取） |

## 2. 方案 B：TLS 证书指纹核对

### 2.1 机制

- 新增 `GET /remote/server-fingerprint`（**HTTP 明文也可访问**，但指纹本身靠 HTTPS 传输才可信；明文下只能当「参考」）。
- 返回：`{ sha256: 'AA:BB:...'（证书 DER SHA-256，冒号分隔 hex）, certFingerprintAlgorithm:'sha256', sans:[...], notAfter }`。
- 登录页**屏幕底部常驻指纹信息条**（页脚固定显示，不打断流程、默认可见）：证书 SHA-256、SAN 主机名列表、签名公钥指纹（`pubId`）三项；点开可展开看完整值 + 核对说明（扫码 / 与服务器控制台 `remote-my-dsh ca` 输出比对）。
- 用户带外核对一次后「记住此指纹」；此后每次登录比对，指纹变化 → 提示「服务器证书已变更，请确认」，但**不硬性阻断**（证书可能因到期自动续期而变，需用户确认而非误伤）。

### 2.2 指纹来源

- `tls.ts` 的 `resolveTlsOptions` 已能拿到证书 PEM → 用 `crypto.X509Certificate`（Node ≥20 内置）计算 DER SHA-256。**零新依赖**。
- `tls:auto` 续期/轮换后指纹自动变化，客户端按「指纹变更 → 提示重新核对」处理，不视为攻击。

### 2.3 实现清单（方案 B）

| 文件 | 改动 |
|---|---|
| `src/server/tls.ts` | 新增 `certFingerprint(cfg)` → `{ sha256, sans, notAfter }` |
| `src/server/settings-api.ts` | 新增 `serveFingerprint(res)`，接入 `WEB_FILES` 或独立路由 |
| `src/index.ts` | `/remote/server-fingerprint` 路由 |
| `src/web/login.js` | 底部指纹条（证书指纹 + SAN + `pubId`），「记住指纹」写 localStorage；指纹变更提示 |
| `src/web/login.html` / `style.css` | 底部指纹条 UI（页脚固定） |
| `tests/integrity.test.js` | 指纹计算正确性、SAN 提取、变更检测 |

---

## 3. 交互与文案（登录页核对区）

- **屏幕底部常驻指纹条**：页脚固定显示「签名公钥指纹」「证书 SHA-256」「SAN 主机名」三项 + 一句核对说明，默认可见、点开展开完整值；不打断登录主流程。
- 新增文案（`login.js` I18N zh/en）：
  - `fingerprintTitle`：证书指纹 / Server fingerprint
  - `verifyHint`：请在另一设备或服务器控制台核对以下指纹，确认连接的是本网关。 / Verify these fingerprints on another device or the server console...
  - `sigFail`：登录参数校验失败，连接可能被中间人篡改或网络异常，已中止登录。 / Login parameter verification failed...
  - `keyChanged`：服务器签名公钥已更新，请重新核对指纹。 / The server signing key changed...
  - `certChanged`：服务器证书已变更，请确认。 / The server certificate changed...
- **展示条件**：指纹核对区在 **TLS 模式**（`tls:auto` 或 `tls:<path>`）下展示；纯 HTTP（`tls:off`）下签名仍启用但指纹区提示「未启用 TLS」。

## 4. 安全边界与取舍（写进代码注释）

1. **签名不能防整页替换**——只在「真登录页」上防参数篡改与伪网关重试；整页完整性靠 HTTPS（威胁模型评估 §2.5 已声明）。
2. **首信任 = TOFU**——首次公钥/指纹信任靠带外核对，无 CA 场景下的固有取舍；HTTPS + 系统 CA 时以浏览器证书校验为准。
3. **指纹变更 = 提示不阻断**——证书自动续期会变，硬阻断会误伤正常轮换。
4. **签名不落盘私钥**——公钥可公开，私钥仅网关持有（TLS 私钥）。

## 5. 兼容性与测试策略

- **向后兼容**：`sig` 为新增可选字段，老客户端（无验签逻辑）仍可登录；新客户端对**缺 `sig` 的旧网关**——按「不阻断、仅提示」处理（避免新客户端把旧网关锁死）。**新网关对旧客户端**：多返回几个字段，无影响。
- **登录参数签名确定性**：加签的规范拼接固定为 `JSON.stringify` 下列字段序 `['salt','challenge','preSessionId','serverPub','cryptoOff','iterations']`，客户端与服务端同源（`core.js` 或共享常量）实现，避免空白/顺序差异导致误判。
- **测试**：
  - `tests/integrity.test.js`：签名/验签往返；篡改 `serverPub`/`salt`/`challenge`/`iterations` 任一 → 验签失败；公钥轮换 → `pubId` 变化；指纹 SHA-256 与 `openssl` 输出一致性（如有 openssl 则对照，否则用固定向量）；路由 404/200。
  - 全量 `npm test`（基线 242）保持全绿；`npm run build` + `npm run pack:smoke`。
- **验证命令**：`npm test`、`npm run build`、`npm run pack:smoke`、手动 `curl /remote/login-params` 看 `sig` 字段 + `curl /remote/server-fingerprint` 看指纹。

---

## 6. 建议执行顺序

1. **B 先行（独立、风险最小）**：tls.ts 指纹计算 + settings-api/index 端点 + 登录页核对区（先只有指纹）→ 测试。
2. **A 接入**：tls.ts 公钥导出 + login.ts 加签 + login.js 拉公钥验签 + `pubId` 轮换检测 → 测试。
3. **收尾**：核对区统一（指纹 + 公钥指纹）、文案双语、CHANGELOG 记录。

> 派发建议：按文件边界拆 2 个 Sub Agent（B 一个 / A 一个），契约在 §1.5/§2.3 清单，接口接合点（`tls.ts` 新增导出、settings-api 新端点、login.js 校验函数签名）写进双方契约，主 Agent 复核。
