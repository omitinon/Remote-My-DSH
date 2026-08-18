# DSH 远程网关当前进度与验收状态

> 更新时间：2026-08-17
>
> 本文件记录本轮真实安装、测试和验收的最新事实。若本文件与历史 `PLAN.md`、`CHANGELOG.md` 中的旧状态描述冲突，以本文件为准。

## 一句话结论

**代码、自动化测试、真实 DSH 加载接缝、relay 数据链路和真实浏览器 UI 验收均已通过。**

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
148 tests
148 pass
0 fail
```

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

## 最终判定规则

只有同时满足以下条件，才能把当前目标标记为“验收通过”：

- [x] 自动化测试 148/148；
- [x] 构建通过；
- [x] DSH rc.6 boot manifest/client.js 接缝通过；
- [x] 真实表单登录并导航到 DSH 首页；
- [x] relay TLS termination → gateway → AEAD RPC 通过；
- [x] 真实运行时 UI 中“远程访问”可见；
- [x] 同一登录会话浏览器侧 `/api/remote-gateway/state` 返回 HTTP 200 和 JSON。

**当前状态：验收通过。**
