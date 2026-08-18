# DSH Remote WebUI 排查记录

> 记录日期：2026-08-18  
> 项目：`@dsh1/dsh-remote-gateway`  目标 DSH：`0.1.0-rc.6`  
> 当前状态：问题仍未闭环。本文件只记录已经完成的工作、当前证据和当前困境。
>
> **状态更新（同日稍晚，归档注记）**：✅ 已闭环。核心困境 `crypto.randomUUID is not a function` 已由 `src/client/random-uuid-shim.ts`（提交 `cace17c`）在应用层补齐——shim 在非 Secure Context 源下恢复 `crypto.randomUUID`，覆盖 DSH client/runtime 依赖树的直接调用点（本文 §4.2 列表），登录页/数据面随即恢复；手机设备 401 根因已定位 = 不同入口 origin 隔离 + 旧会话过期（resume no-session），清站点数据重登即恢复，并已落地「登录页默认勾选记住此设备 + resume 401 自动跳 /login」。真机复测（桌面/移动端断线重连、R 刷新凭据跨 cookie 过期再登录）留给用户 live 实测。本文所记「150 passed」为当时记录（现全量 187/187，以 CHANGELOG 为准）。

## 1. 用户现象

远程访问 DSH WebUI 时，页面无法正常加载工作区、Agent preset、模型插件以及远程访问设置等内容，实际使用上仍然不可用。当前浏览器控制台继续报错：

```text
crypto.randomUUID is not a function
```

此前在本机回环地址的 in-app browser 中曾经看到过工作区、Agent preset、模型和远程访问设置，这只能证明回环环境的一条链路可以工作，不能证明局域网 IP、公网地址、移动浏览器或其他远程 WebView 环境兼容。当前错误说明真实远程浏览器与此前回环验收环境之间仍存在未覆盖的运行时差异。

## 2. 已完成的排查和修复

### 2.1 认证、会话和后端 API

已验证 challenge-response 登录、token 校验、会话密钥建立和 `/api/rpc` 加密数据面可以工作。网关后端真实存在并曾经成功验证过以下逻辑 API：

- `host.describe`
- `workspace.list`
- `agentPreset.list`
- `settings.describe`
- `llm.providers`
- `llm.models`
- `session.list`

因此，“后端完全没有这些 API”目前不是首要结论。远程页面当前仍无法使用，不能仅由这一组回环环境的 API 成功推导出所有远程浏览器请求都已成功。

### 2.2 已定位并修复的流式响应问题

之前发现网关会先发送只有响应头的 `res` 帧，再发送 body 帧。浏览器端的 `ReadableStream.pull()` 处理完 header-only 帧后直接返回，但浏览器不一定会在同一个尚未满足的 `read()` 请求上再次调用 `pull()`，从而使 `response.json()` 或 `response.text()` 永久等待。

已在 `src/client/transport.ts` 的流式响应读取逻辑中修复：遇到没有 body 且尚未 `done` 的 `res` 帧时继续拉取，直到拿到 body 或终止帧。对应回归测试位于 `tests/transport.test.js`，测试名称为：

```text
streaming response consumes the header-only frame before exposing body bytes
```

这是一个真实的客户端传输 bug，已经修复；它不能解释当前新出现的 `crypto.randomUUID` 异常。

### 2.3 客户端和包元数据工作

此前还完成过以下工作，并保留在当前工作树中：

- DSH client module 的 `slots` 注入契约和包元数据完善；
- `exports["./package.json"]`、`exports["./client"]` 和 `dsh.client.inject` 元数据补齐；
- 设置面板注册和网关设置 API 路径处理；
- crypto-on 启动、恢复和客户端包装失败保持 fail-closed，不静默恢复明文 fetch/WebSocket；
- 客户端启动超时、会话恢复和 WebSocket gate 相关处理；
- 认证 challenge 并发容量、限流 TTL/容量/来源识别和注销会话绑定加固；
- WebSocket 首帧和 upgrade 审计相关测试补齐。

这些工作解决了先前的加载接缝、会话恢复和数据面问题，但没有覆盖所有 DSH 官方浏览器 bundle 对 Web Crypto API 的兼容性。

## 3. 构建、测试和部署事实

### 3.1 测试

此前执行过完整测试，记录结果为：

```text
npm test
150 passed
0 failed
```

`npm run pack:smoke` 也通过。需要注意，该脚本使用 `npm pack --dry-run`，只检查打包内容，不等于已经把新的 `.tgz` 安装到了 DSH profile。

### 3.2 构建产物和实际部署

此前执行了构建，并将新的客户端构建产物直接部署到当前 DSH web profile：

```text
C:\Users\猫猫\.dsh\profiles\web\node_modules\@dsh1\dsh-remote-gateway\lib\client.js
```

工作区构建产物与 profile 中已安装文件的 SHA-256 一致：

```text
019337AA791D3CFCFBFF205ADAB3020C9E321F15DAB9F70194B287FB9BC7CAE6
```

因此，当前异常不能简单归因于“修复后的 `client.js` 没有部署”。但由于之前 `pack:smoke` 是 dry-run，本记录不把它描述为“新的 tarball 已通过安装流程部署”；已确认的是构建后的 `lib/client.js` 已直接进入 profile。

### 3.3 当前实例

此前启动并用于验证的实例信息：

```text
PID：15904
内层 DSH WebUI：127.0.0.1:3080
网关：127.0.0.1:3443
日志：C:\Users\猫猫\AppData\Local\Temp\dsh-remote-runtime-20260818-final\stdout.log
```

本阶段没有重启实例、没有杀掉实例、没有轮换令牌，也没有把任何 token、proof、会话密钥、私钥或完整 cookie 写入本文件。

## 4. 当前 `crypto.randomUUID` 证据

### 4.1 网关自己的 RPC ID 已有 fallback

网关源码 `src/client/transport.ts:122-127` 当前逻辑为：

```ts
function genRpcId() {
  const c = globalThis.crypto;
  return c && typeof c.randomUUID === 'function'
    ? c.randomUUID()
    : `r-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}
```

所以，若控制台只显示 `crypto.randomUUID is not a function`，当前证据不支持把网关自己的 `genRpcId()` 直接认定为抛错位置：该函数在 `randomUUID` 缺失时会走 fallback。

### 4.2 DSH 官方依赖中存在没有 fallback 的直接调用

在实际安装目录 `D:\npm-global\node_modules\@deepseek-ai\dsh\node_modules` 中，已搜索到以下 DSH 浏览器/客户端相关 bundle 直接执行 `crypto.randomUUID()`：

| Bundle | 调用位置 | 说明 |
|---|---:|---|
| `@deepseek-ai/dsh-client-connection/lib/client.js` | 242、6184 | 消息 ID 和 RPC ID 生成，直接调用，没有本地 fallback |
| `@deepseek-ai/dsh-client-ui-conversation/lib/client.js` | 63 | 图片消息 ID 生成，直接调用 |
| `@deepseek-ai/dsh-host-apiproxy/lib/types/fetch/client.js` | 144 | `mintRpcId()` 直接调用 |
| `@deepseek-ai/dsh-host-apiproxy/lib/index.js` | 5353 | 同一类 `mintRpcId()` 的打包副本 |
| `@deepseek-ai/dsh-commands/lib/types/index.js` | 205 | 命令实例 token 生成，直接调用 |
| `@deepseek-ai/dsh-commands/lib/index.js` | 233 | 同一类命令实例 token 的打包副本 |
| `@deepseek-ai/dsh-llm/lib/types/message.js` | 36 | LLM 消息 ID 生成，直接调用 |
| `@deepseek-ai/dsh-llm/lib/index.js` | 168 | 同一类消息 ID 的打包副本 |
| `@deepseek-ai/dsh-repeat-tool-reminder/lib/index.js` | 79 | 消息 ID 生成，直接调用 |

这些调用点来自 DSH 安装依赖，不是本仓库的 `src/client/transport.ts`。它们是否真的被当前页面加载、哪个调用点是第一个抛错点，目前还没有真实远程浏览器 stack trace 证明；但它们足以说明“网关 fallback 已存在”并不能覆盖整个 DSH client/runtime 依赖树。

## 5. 最可能的环境差异

`crypto.randomUUID()` 是 Web Crypto API 的方法，通常只在 Secure Context 中可用。浏览器一般会把 `http://localhost` 和部分回环地址视为潜在可信来源，但 `http://<局域网 IP>:3443` 或普通公网 HTTP 通常不具备同样的 Secure Context 能力。较旧的浏览器、移动 WebView 或受限嵌入环境也可能提供 `crypto` 对象，却没有 `randomUUID` 方法，因此最终表现正是：

```text
crypto.randomUUID is not a function
```

这可以解释以下差异：

```text
本机回环 in-app browser：曾经可以加载部分页面和 API
真实远程浏览器/LAN HTTP：页面仍然在初始化阶段失败
```

目前这只是最高置信度的根因候选，不是最终定案。还需排除“某个 DSH bundle 在非浏览器上下文中被错误打包/执行”或“实际首个错误来自另一份同名 bundle”的可能性。

## 6. 当前困境的未闭环点

`crypto.randomUUID is not a function` 的候选根因尚未经真实远程浏览器 stack trace 证实：不知道哪个 DSH bundle 是第一个抛错者、首个异常发生在哪个阶段，也不排除"某个 DSH bundle 在非浏览器上下文中被错误打包/执行"或"实际首个错误来自另一份同名 bundle"的可能性。当前证据足以说明"网关 fallback 已存在"并不能覆盖整个 DSH client/runtime 依赖树，但不足以把候选根因收敛为可修复的确定根因。

