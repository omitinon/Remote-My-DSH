# Agent 项目索引

## 项目定位

`@dsh1/dsh-remote-gateway` 是 DSH Web UI 的 Node.js/Cordis 远程访问网关插件。核心链路是：DSH `webServer` 接缝 → 网关监听器 → challenge-response 登录 → 会话密钥 → `/api/rpc` AEAD HTTP/WS 反代 → DSH 内层 Web UI。当前对接基线为 DSH `0.1.0-rc.6`，运行时要求 Node.js `>=20`。

## 快速结构

```text
src/index.ts                 插件入口、监听器、设置 API、热重载
src/config.ts                gateway.yml schema、默认值、路径、校验
src/protocol/                协议常量、KDF、ECDH、AEAD、帧、序号窗口
src/auth/                    challenge、登录、验证器、限流、审计
src/session/manager.ts       会话密钥、序号、轮换、容量和失效
src/server/                  seam probe、HTTP/WS 反代、TLS、自签证书
src/client/                  DSH client module、fetch/WS 包装、设置面板
src/web/                     登录页、worker、样式和 DSH 设计令牌
src/cli/                     dsh-remote 命令、配置、二维码和 token 操作
tests/                       单元、协议、TLS、安全、集成和包元数据测试
scripts/                     构建、清理、资源复制和性能基准
examples/                    LAN、IPv6、自签 TLS、relay 配置模板
PROJECT.md                   完整项目说明
README.md                    用户使用说明
PLAN.md                      设计决策和规划记录
ACCEPTANCE_STATUS.md         当前验收事实
```

## 文件定位

| 任务 | 首先阅读 | 关联文件 |
|---|---|---|
| 插件启动、路由、热重载 | `src/index.ts` | `src/config.ts`, `src/server/seam.ts` |
| 协议或密码学 | `src/protocol/core.js` | `src/protocol/core.d.ts`, `src/protocol/engines/*`, `tests/protocol.test.js`, `tests/engine.test.js` |
| 登录、token、challenge | `src/auth/login.ts` | `src/auth/challenge.ts`, `src/auth/verifier.ts`, `tests/challenge.test.js`, `tests/verifier.test.js` |
| 限流与来源识别 | `src/auth/ratelimit.ts` | `src/index.ts`, `tests/ratelimit.test.js` |
| 会话与密钥轮换 | `src/session/manager.ts` | `src/auth/login.ts`, `src/client/transport.ts` |
| HTTP/WS/SSE 反代 | `src/server/proxy.ts` | `src/server/wsutil.ts`, `tests/integration.test.js` |
| TLS/自签证书 | `src/server/tls.ts` | `src/server/selfsigned.ts`, `tests/tls.test.js` |
| 浏览器数据面 | `src/client/transport.ts` | `src/client/index.ts`, `src/web/login.js`, `src/protocol/*` |
| DSH 设置入口 | `src/client/index.ts` | `src/client/panel.css`, `/api/remote-gateway/*` in `src/index.ts` |
| CLI | `src/cli/commands.ts` | `src/cli/config-file.ts`, `src/cli/verifier-ops.ts`, `src/cli/qrcode.ts` |
| 构建和打包 | `package.json` | `scripts/clean.mjs`, `scripts/build-*.mjs`, `scripts/copy-web.mjs` |
| 包元数据契约 | `package.json` | `tests/package.test.js` |

## 关键约束

- 内层 DSH `webServer` 必须绑定 `127.0.0.1`；`src/server/seam.ts` 会 fail-loud 拒绝不满足条件的宿主。
- `crypto:on` 的启动、恢复和客户端包装失败必须 fail-closed，不能静默恢复 native fetch/WebSocket 明文通道。
- `/api/rpc` 是当前唯一数据面载体；不要重新引入未加密的旧 WS 载体或扩大 RPC 路径匹配范围。
- `dsh_remote_session` cookie 不能单独替代加密模式下的 `Ks`；注销必须验证当前 cookie 与 session 的绑定。
- relay 场景只有配置了 `knownProxy` 才能信任 `X-Forwarded-For`；不要把任意 XFF 当作真实来源。
- `lib/` 是生成目录，修改 `src/` 后用构建脚本生成，不直接编辑或提交。
- 包发布依赖 `exports["./package.json"]`、`exports["./client"]` 和 `dsh.client.inject`；改动 package metadata 要运行包元数据测试。
- token、proof、私钥、测试凭据不得写入源码、文档、日志样例或 Git。

## 验证入口

```bash
npm test
npm run test:protocol
npm run pack:smoke
```

修改认证、协议、反代、客户端 transport 或构建元数据时优先执行完整 `npm test`。修改 DSH 接缝或 client module 时，额外查看 `tests/integration.test.js`、`tests/package.test.js` 和 `ACCEPTANCE_STATUS.md`。性能基准由 `node scripts/bench.mjs` 生成，结果只用于观察，不是硬门槛。

## 当前工作区批次索引

当前说明与本次提交覆盖的未提交批次包括：

- 包构建和 DSH client metadata 完善：`package.json`、`scripts/clean.mjs`、`tests/package.test.js`。
- 客户端 fail-closed、启动超时、slots 注入和 WebSocket gate：`src/client/index.ts`、`src/client/transport.ts`。
- 认证/限流加固：`src/auth/challenge.ts`、`src/auth/login.ts`、`src/auth/ratelimit.ts` 及对应测试。
- WS 首帧、upgrade 审计、设置 API 前缀和 LAN HTTP 提示：`src/server/wsutil.ts`、`src/server/proxy.ts`、`src/index.ts`、`tests/integration.test.js`。
- 文档和验收状态：`README.md`、`PLAN.md`、`CHANGELOG.md`、`ACCEPTANCE_STATUS.md`、`PROJECT.md`、`AGENTS.md`。

完整变更背景、配置字段和安全边界见 `PROJECT.md`，不要把本索引当作协议规范。
