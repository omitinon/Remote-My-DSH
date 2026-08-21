# Security Policy / 安全说明

## Reporting a Vulnerability / 报告漏洞

Please report security vulnerabilities privately via the GitHub Security
Advisory channel — do **not** open a public issue with vulnerability details:

<https://github.com/OneCat2015/remote-my-dsh/security/advisories/new>

We'll acknowledge reports within a few days and coordinate a fix and release
before public disclosure.

请通过 GitHub Security Advisory 私密上报漏洞，不要用公开 Issue 描述漏洞细节。
我们会在确认后尽快修复并发布，再公开披露。

## Security model / 安全模型摘要

- 算法公开、密钥保密：所有密码学（AES-GCM / HKDF / ECDH / PBKDF2）都使用公开算法和标准库实现，安全性只依赖 token、pepper、会话密钥等秘密值，因此公开源码不削弱防护。
- 远程访问默认强制加密数据面：`crypto:on` 下 HTTP/WS 数据面使用 AEAD 自加密帧；非 loopback 且 `crypto:off` 时启动即拒绝，显式 `allowInsecureRemote` 才允许明文降级。
- 内层 DSH `webServer` 必须绑定回环地址，否则插件拒绝启动（fail-loud）。
- 管理员 token 仅以明文存在受限权限的 `gateway.yml`（本机管理员可读）；验证器由独立 pepper 文件派生存储。
- 会话密钥 `Ks` 与序号窗口防重放；登录与恢复凭据（R）均为一次性 challenge-response，且 R 绝不进入普通 HTTP 请求体。

## Supported versions / 支持的版本

| Version | Supported |
| ------- | --------- |
| 0.1.x   | ✅ latest |