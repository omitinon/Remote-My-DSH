# 登录参数签名 + 服务器指纹核对契约

> 状态：已批准并实施。本文描述当前控制面实现契约；不改变现有数据面业务。
> 来源：`archive/THREAT_MODEL_REMOTE_HTTP.md` §4（2026-08-20）。

## 1. 目标与范围

登录页在不改变既有登录协议的前提下增加两项能力：

1. 对 `GET /remote/login-params` 的新增完整签名字段进行浏览器 WebCrypto Ed25519 验证，检测参数在途篡改。
2. 在登录页底部显示服务器核对信息：证书 SHA-256 指纹、证书 SAN、签名公钥 `pubId`。

本批次实现涉及控制面后端、登录页和回归测试：`src/server/signing-key.ts`、`src/auth/login.ts`、`src/index.ts`、`src/server/tls.ts`、`src/web/login.js`、`src/web/login.html`、`src/web/style.css` 及 `tests/integrity.test.js` 和受影响测试夹具。`lib/` 仅由构建生成，不手工编辑；不改 `core.js`、wire 协议、`package.json` 或数据面业务。

## 2. 不变契约

以下行为必须保持逐字节/语义不变：

- token 不得 `trim()`，输入值原样参与 PBKDF2。
- `/login` POST 的 method、`content-type`、JSON 字段及字段值形状不变：`preSessionId`、`nonce`、`proof`、`remember`。
- 429 处理、`retry-after`/`retryAfterMs` 倒计时和不重拉 challenge 的行为不变。
- 非 429 登录失败后刷新一次性 challenge，再展示原错误的行为不变。
- `crypto:on` 的 ECDH、会话确认帧、记住设备注册及持久化流程不变。
- `crypto:off` 的登录跳转、记住设备拒绝和 fail-closed 语义不变。
- 不修改 wire 帧、`PROTOCOL_VERSION`、会话、刷新令牌或后端认证逻辑。

## 3. 登录参数签名

### 3.1 响应字段

既有字段保持不变：`salt`、`challenge`、`preSessionId`、`serverPub`、`cryptoOff`、`iterations`。新网关可额外返回：

```json
{
  "sig": "base64",
  "sigAlg": "ed25519",
  "pubId": "公钥标识"
}
```

签名公钥由 `GET /remote/server-signing-key` 返回：

```json
{ "sigAlg": "ed25519", "publicKeyPem": "PEM(SPKI DER)", "pubId": "…" }
```

### 3.2 版本化 canonical 编码

签名覆盖 UTF-8 编码的以下版本化 JSON，字段顺序固定，不添加空白或额外字段：

```js
JSON.stringify({
  v: 1,
  salt,
  challenge,
  preSessionId,
  serverPub,
  cryptoOff: cryptoOff === true,
  iterations: Number(iterations),
})
```

该编码是后端 `canonicalLoginParams` 的明确 v1 接合契约。若后端调整编码，必须提升 `v` 并同步更新客户端，不能静默改变现有 v1。

### 3.3 客户端决策

`loadParams()` 先执行既有 `salt`、`challenge`、`preSessionId` 字符串校验，再处理签名：

- `sig`、`sigAlg`、`pubId` 三字段完整时，要求 `sigAlg === "ed25519"`，从公钥 PEM 导入 Ed25519 公钥，以 WebCrypto `crypto.subtle.verify()` 验证 v1 canonical 字节串；签名非法、算法不支持/不匹配、公钥 `pubId` 不匹配，提交前阻断并显示明确错误。
- 三字段任一缺失，视为旧网关：仅提示兼容路径并继续既有登录流程，不阻断。
- 签名字段完整但公钥端点网络失败或返回非成功 HTTP，视为旧网关兼容降级并提示；不得伪造“已验证”。公钥端点成功但响应格式、签名 Base64 或验签失败，属于完整签名无效，必须阻断。
- 不缓存公钥、不写 localStorage/IndexedDB 信任记录、不因 `pubId` 或证书指纹变化硬阻断。

签名只能保护真实登录页上参数完整性，不能防止整页被替换；页面完整性仍依赖 HTTPS/TLS。

## 4. 服务器核对区

页面底部常驻核对区并通过外部 CSS 渲染，异步并行获取：

- `GET /remote/server-fingerprint`
- `GET /remote/server-signing-key`

展示三项：

- 证书 SHA-256 指纹（`sha256`）
- 证书 SAN（`san` 数组）
- 签名公钥 `pubId`

另展示带外核对说明。端点失败只显示“暂不可用”，不影响旧登录路径。`tls:off` 由指纹接口返回的 `tls: "off"` 和 `referenceOnly: true` 标记为“仅供参考”；明文下信息本身不具备传输真实性。指纹变化只展示当前值和说明，不持久化信任、不硬阻断。

## 5. CSP 与 UI 约束

`login.html` 继续使用严格 CSP：`script-src 'self'`、`style-src 'self'`、`connect-src 'self'`、`worker-src 'self'`，不新增 inline script 或 inline style。核对值使用 `textContent` 写入，不能拼接 HTML。

底部核对区必须适配窄屏、安全区和暗色主题，复用现有 DSH design tokens；不引入依赖。

## 6. 兼容性与检查

- 旧网关缺签名字段或签名公钥端点不可用：提示后继续旧登录。
- 新网关签名不完整但存在非法内容：按完整性错误阻断，不降级绕过。
- 修改后进行自审，至少运行前端语法/构建检查；不运行或修改后端测试契约文件。
