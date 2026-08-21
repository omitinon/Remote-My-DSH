# DSH Remote 与本地 Web UI 一致性落地计划

## 1. 目标

让远程访问的 DSH Web UI 与宿主机本地打开的 DSH Web UI 共享同一套运行时事实：

- 同一个 DSH 进程；
- 同一个 DSH_HOME 和 web profile；
- 同一个启动工作目录和 Workspace Registry；
- 同一套 Agent preset、Host API、文件系统工具、配置和凭据；
- 同一条 DSH /api 数据面，只在网关外层增加登录、会话和 AEAD 传输。

远程端的目录选择交互允许与本地端不同：本地可以使用 Windows 原生选择器，远程端必须使用 DSH 应用内的 browse 选择器。两者最终提交给宿主机的目录路径和 Workspace 数据必须一致。

## 2. 不做的事情

本计划不新增以下能力：

- 不在 remote gateway 中新增任意路径 readFile、readdir 或静态文件下载接口；
- 不把宿主机文件系统直接暴露给远程浏览器；
- 不把 DSH 内层 webServer 改为 0.0.0.0；
- 不为 remote 单独启动第二个 DSH 进程；
- 不允许 remote 浏览器直接调用 Windows 原生文件对话框；
- 不在 crypto:on 下恢复明文 /api 或旧版 WS 数据面。

“完全相同”的定义是：远程和本地使用同一个 Host/API 后端、同一份 Workspace/Session/配置状态；目录选择器属于客户端交互层，可以按访问端位置选择不同实现。

## 3. 当前问题与根因

### 3.1 网关当前只反代 DSH API，不提供通用文件系统 API

网关自己的文件读写范围是 gateway.yml、验证器、pepper、TLS 文件和审计日志。相关代码位于：

- src/config.ts：profileDir()、loadGatewayConfigFile()、saveGatewayConfigFile()；
- src/index.ts：网关设置 API 和网关静态资源；
- src/server/proxy.ts：把请求转发给内层 DSH webServer。

这意味着远程页面是否能看到 DSH 配置、Workspace 和 Host 文件操作，取决于 DSH 自己是否通过 /api/<method> 暴露对应能力，而不是取决于网关是否能直接读取这些文件。

### 3.2 DSH API 的路径和网关数据面是兼容的，但当前测试覆盖不足

DSH rc.6 的 Web API 使用以下形式：

~~~text
POST /api/workspace.list
POST /api/workspace.create
POST /api/host.listDirectory
POST /api/settings.describe
POST /api/credentials.describe
GET/WS /api/events.mux
GET/WS /api/events.host
~~~

加密模式下，网关客户端将真实 API 路径放入 /api/rpc 的 AEAD payload，网关再转发到内层 127.0.0.1:<webServer.port>。当前仓库的集成测试只验证 /api/ping、事件流和网关设置 API，没有验证真实 DSH API 的 Workspace、Host directory、Settings 和 Credentials 方法。

因此需要补充真实 DSH rc.6 API 合约测试，确认问题不是请求路径、响应信封、Host/Origin 信任栅栏或事件流丢帧。

### 3.3 自动目录选择器在 remote 场景下会选错后端

DSH Web profile 当前使用：

~~~yaml
- id: directory-picker
  name: '@deepseek-ai/dsh-host-directory-picker-auto'
~~~

网关要求内层 DSH webServer 绑定 127.0.0.1。在 Windows 上，directory-picker-auto 看到“回环绑定 + win32”后会选择 native 目录选择器。这个判断只发生一次，且不知道当前浏览器是否远程访问。

结果是：

~~~text
本地浏览器 -> Windows 原生目录对话框 -> 可用
远程浏览器 -> 尝试使用宿主机原生目录对话框 -> 不可用或无响应
~~~

DSH rc.6 已提供成对的 browse Host/Client 包。第一版落地应在 remote 使用场景中固定使用 browse，不要让网关通过猜测客户端来源来模拟 per-client picker。

## 4. 目标架构

~~~text
同一个 DSH Web 进程
  ├─ 一个 DSH_HOME
  ├─ 一个 web profile
  ├─ 一个启动工作目录
  ├─ 一个 Workspace Registry
  ├─ 一套 Agent preset / Host API / filesystem tools
  ├─ 本地浏览器
  │    └─ 可使用 browse 或 native picker
  └─ @dsh1/dsh-remote-gateway
       └─ 远程浏览器
            └─ browse picker
~~~

数据面：

~~~text
本地浏览器 / 远程浏览器
  -> DSH Web API: /api/<method>
  -> remote client transport（远程会话时包装）
  -> gateway: /api/rpc
  -> AEAD 解密和序号校验
  -> 127.0.0.1:<inner webServer port>
  -> DSH host ApiProxy / Workspace / Settings / filesystem
~~~

## 5. 实施阶段

### 阶段 0：记录基线，防止把两个 DSH 实例混在一起

在修改前记录以下事实，不记录 token、proof、私钥或完整凭据：

- DSH 版本，必须为 0.1.0-rc.6 或已验证兼容的版本；
- DSH 启动命令和实际工作目录；
- DSH_HOME 的绝对路径；
- web profile 的最终组合树摘要；
- 内层 webServer.host 和端口；
- 网关监听地址、端口、crypto、tls 和 knownProxy；
- 本地 UI 可见的 Workspace 数量和名称；
- 本地 UI 使用的 Agent preset；
- 当前 remote 登录后 /api 请求的 HTTP 状态分布。

检查命令：

~~~powershell
Get-Command dsh
dsh --version
Get-Location
Write-Output $env:DSH_HOME
dsh --profile web --dump-config
~~~

验收要求：本地和 remote 必须对应同一个 DSH 进程 PID、同一个 DSH_HOME 和同一个 profile，而不是两个独立启动的 DSH。

### 阶段 1：统一 DSH 启动上下文

固定一个启动脚本或服务定义，避免通过不同目录、不同环境变量或不同用户启动本地和 remote：

~~~powershell
Set-Location 'E:\<target-workspace>'
$env:DSH_HOME = 'C:\Users\<user>\.dsh'
dsh --profile web
~~~

要求：

1. 只启动一个 dsh --profile web；
2. remote gateway 作为该 DSH 进程内的 Cordis 插件运行；
3. 不为 remote 创建第二个 DSH_HOME、第二个 profile 或第二个工作目录；
4. 内层 DSH webServer 继续绑定 127.0.0.1；
5. 外部访问只进入 gateway 监听器。

如果产品需要“固定 workspace”，应在 DSH 启动工作目录或 Workspace Registry 中明确注册，而不是依赖远程浏览器的当前目录。远程浏览器的 process.cwd() 与宿主机无关。

### 阶段 2：将目录选择器切换为 remote 兼容的 browse 模式

在 DSH web profile 的最终组合中，停用：

~~~yaml
@deepseek-ai/dsh-host-directory-picker-auto
~~~

并挂载成对的：

~~~yaml
@deepseek-ai/dsh-host-directory-picker-browse
@deepseek-ai/dsh-client-ui-directory-picker-browse
~~~

具体 cordis.patch.yml 操作必须使用当前 DSH rc.6 的 profile overlay 语法完成“替换 directory-picker 行”，不能只添加 Client 包或只添加 Host 包。完成后用下面的命令检查最终组合：

~~~powershell
dsh --profile web --dump-config
~~~

最终组合必须满足：

- 不再加载 dsh-host-directory-picker-auto；
- Host 侧存在 dsh-host-directory-picker-browse；
- Client 侧存在 dsh-client-ui-directory-picker-browse；
- dsh-workspace、dsh-host-apiproxy 仍然存在；
- 本地和 remote 都能渲染 Workspace 的“添加目录”流程。

第一版接受本地端也使用 browse。如果以后要求本地使用 native、远程使用 browse，需要 DSH 上游增加客户端能力协商或 per-client picker 选择；不能由当前 gateway 根据 IP 或 Origin 临时切换 Loader 组合。

### 阶段 3：确认 Agent preset 和宿主文件系统能力

需要使用包含文件系统工具的 preset。standard 或 code preset 应包含：

~~~yaml
@deepseek-ai/dsh-tool-fs
@deepseek-ai/dsh-tool-fs-search
@deepseek-ai/dsh-skill-filesystem
~~~

对需要读取和修改工作区的场景，不使用仅包含受限或空文件系统能力的 minimal preset，除非已经明确补齐对应 Host 工具和权限。

检查项：

1. dsh --profile web --dump-config 中存在目标 preset；
2. 本地和 remote 创建 Session 时使用同一个 preset；
3. Agent 的 cwd 指向宿主机目标工作目录；
4. Host 文件系统工具在宿主进程执行，不依赖 remote 浏览器的本地磁盘；
5. Windows ACL、DSH sandbox 和 permission preset 允许访问目标目录。

### 阶段 4：补齐 remote gateway 的真实 DSH API 回归测试

这一步属于本仓库，需要扩展现有 tests/integration.test.js，保留现有 /api/ping 测试并新增真实 API 形状的测试替身或 rc.6 端到端测试。

至少覆盖：

#### HTTP RPC

- workspace.list：请求经 AEAD /api/rpc 转发后返回合法 DSH response envelope；
- workspace.create：远程请求创建宿主机目录记录，返回的 workspace id/path 可被下一次 workspace.list 看到；
- host.listDirectory：只允许访问测试 fixture 根目录及其子目录；
- settings.describe / settings.openDocument：验证配置 API 的 JSON body、响应和错误信封；
- credentials.describe：验证敏感值不会被网关日志记录；
- session.create：验证 cwd 或 workspaceId 从 remote 请求正确抵达内层 DSH；
- 非 2xx 业务错误：保持 DSH 的业务错误结构，不被网关改写成 HTML 或普通文本。

#### 事件流

- events.mux：收到 workspace/session 基线和后续变更；
- events.host：收到 workspace changed、session added、directory picker 相关事件；
- 首帧、分片、长时间流、客户端主动关闭和内层关闭；
- 慢客户端下队列上限和背压仍然有效。

#### 同源和信任栅栏

- 内层收到 Host: 127.0.0.1:<port>；
- Origin 被改写为内层 loopback Origin；
- Sec-Fetch-Site 与 rc.6 内层信任规则兼容；
- relay 场景不能依赖任意 X-Forwarded-For；
- 未认证请求不能触碰内层 Workspace 或 filesystem API。

#### 对比测试

在同一个 DSH 进程中采集本地和 remote 的：

- workspace.list 响应；
- session.list 响应；
- host.describe 响应；
- Agent preset 列表；
- API 事件基线和增量。

对比时忽略请求 id、时间戳、动态 session id 等预期差异，其余业务字段应一致。

### 阶段 5：增加部署诊断信息，但不泄露敏感信息

网关或部署文档应能帮助判断 remote 是否连到了正确的 DSH Host。推荐记录或展示以下非敏感信息：

- DSH profile 名称；
- 内层 webServer 端口；
- 网关监听地址和端口；
- cryptoEnabled、TLS 状态；
- DSH API 请求的逻辑方法名和结果状态；
- workspace/session API 的错误代码；
- 内层 API 是否返回 401、404、409 或 5xx。

禁止记录：

- token、proof、Ks、私钥；
- AEAD 明文 body；
- credentials 的 secret 值；
- 任意完整本地文件内容；
- 带敏感 query 参数的原始 URL。

如果要加 API 诊断日志，建议只记录有限的逻辑方法名白名单，例如 workspace.list、host.describe、session.list，并对路径和错误详情做脱敏。

### 阶段 6：重新构建、安装和重启

完成源码和测试改动后，执行：

~~~powershell
npm test
npm run test:protocol
npm run pack:smoke
npm run build
npm pack
~~~

使用新的 tarball 安装到同一个 DSH web profile：

~~~powershell
dsh plugin --profile web add <new-tarball-path>
~~~

确认 cordis.patch.yml 使用完整包名：

~~~yaml
insert:
  - id: '@dsh1/dsh-remote-gateway'
    name: '@dsh1/dsh-remote-gateway'
~~~

重启 DSH Web 进程后，再检查：

1. client bundle 真实加载；
2. remote gateway listener 真实监听；
3. 远程登录成功；
4. /api/rpc 正常收发；
5. workspace.list 和 session.list 有数据；
6. 添加 workspace 使用 browse 流程；
7. 本地和 remote 看到同一 Workspace。

lib/ 是生成目录，源码修改后必须通过构建生成，不直接编辑或提交生成文件。

## 6. 验收矩阵

| 场景 | 本地浏览器 | 远程浏览器 | 预期 |
|---|---|---|---|
| 空白启动 | 打开 Web UI | 打开 gateway URL | 页面、preset、配置状态一致 |
| 已有 Workspace | 显示已注册目录 | 显示同一目录 | workspace.list 业务字段一致 |
| 添加已有目录 | browse/native 均可 | browse 可用 | 两端最终得到同一 workspace path |
| 新建 Session | 指定 workspace | 指定同一 workspace | Session 进入同一分组 |
| 文件读取 | Host filesystem tool | Host filesystem tool | 实际读取同一宿主目录 |
| 配置读取 | DSH Settings API | DSH Settings API | 返回同一配置版本和字段 |
| 凭据读取 | 仅受 Host 权限控制 | 仅受 Host 权限控制 | 不进入 gateway 日志和浏览器明文 UI |
| Workspace 变更 | 实时事件 | 实时事件 | 两端最终收敛到同一列表 |
| gateway 重启 | 重新登录或恢复 | 重新登录或恢复 | 不回退到明文，不产生第二套 workspace |

必须连续观察至少 60 秒，并覆盖：

- Chrome 桌面端已有会话恢复；
- 移动浏览器新登录和恢复；
- relay/TLS termination；
- 大量 workspace/session 事件；
- 远程目录浏览取消、失败、重试；
- DSH 重启后 Workspace Registry 恢复。

## 7. 发布门槛

只有满足以下条件才认为 remote parity 完成：

- [ ] 本地和 remote 连接同一个 DSH PID、DSH_HOME、profile 和 Workspace Registry；
- [ ] DSH profile 使用 remote 兼容的 browse picker；
- [ ] workspace.list、session.list、host.describe 本地/remote 对比通过；
- [ ] host.listDirectory 能在权限范围内读取宿主机目录；
- [ ] workspace.create 和 session.create 在 remote 创建后本地可见；
- [x] /api/workspace.*、/api/host.*、/api/settings.*、/api/credentials.* 通过 AEAD RPC；
- [x] events.mux 和 events.host 的基线、增量和重连通过；
- [x] 未认证请求不会触碰内层 DSH；
- [x] 没有新增任意文件系统 HTTP 暴露面；
- [x] crypto:on 失败保持 fail-closed；
- [x] npm test、npm run test:protocol、npm run pack:smoke 全部通过；
- [x] 新构建 tarball 已重新安装并重启 DSH 验证。

> 更新于 2026-08-22 收尾：见 CHANGELOG 各批次与 ACCEPTANCE_STATUS.md。上述勾选项对应有记录的集成覆盖/验收事实（AEAD RPC 与 events 基线增量覆盖见 2026-08-18 remote parity 集成测试与 ACCEPTANCE_STATUS；未认证不透传、无任意文件系统暴露面与 crypto fail-closed 为架构/测试已锁定约束；`npm test` 303/304、`test:protocol` 41/41、pack:smoke 通过；改名批次已实测重装 tarball 并重启 DSH 验证）；未勾选项（同一 DSH PID 双浏览器对比、browse picker 实装、host.listDirectory/workspace.create 等真实浏览器远程操作验收）仍待真机双端验收。

## 8. 回滚方案

### DSH profile 回滚

如果 browse picker 影响本地交互，可以恢复 directory-picker-auto，但必须接受 remote 目录选择不可用的已知限制。回滚后仍需保留同一个 DSH 进程、profile 和 Workspace Registry。

### Gateway 回滚

如果新网关包导致 API 或登录异常：

1. 停止 DSH Web 进程；
2. 保留 gateway.yml、验证器、pepper、TLS 和审计文件；
3. 安装上一份已验证 tarball；
4. 恢复完整包名的插件挂载；
5. 重启同一个 DSH profile；
6. 重新验证本地 Web UI 和 remote 登录。

不要通过删除 Workspace 文件、重置 DSH_HOME 或新建第二个 profile 来回滚，因为这些操作会制造状态分叉。

## 9. 后续演进

第一版使用固定 browse picker，优先保证远程可用和本地/远程数据一致。后续如果必须做到“本地 native、远程 browse”同时存在，需要 DSH 上游提供：

1. 客户端能力声明或 picker capability handshake；
2. 每个客户端独立选择 Host/Client picker pair；
3. 不依赖启动时 webServer.host 推断访问者位置；
4. 对 native picker 的远程拒绝和 browse fallback 的集成测试。

在这些上游能力存在之前，不应在 remote gateway 中复制 DSH workspace/filesystem 领域逻辑，也不应通过自定义未加密文件路由绕过 DSH Host API。

