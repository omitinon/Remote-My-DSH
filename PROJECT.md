# DSH 远程网关项目说明

## 1. 项目概览

| 项目 | 内容 |
|---|---|
| 包名 | `@dsh1/dsh-remote-gateway` |
| 当前版本 | `0.1.0` |
| 项目类型 | DSH Web UI 的 Cordis 远程访问网关插件 |
| 运行时 | Node.js `>=20` |
| 语言与构建 | TypeScript、ES Module、TypeScript 编译、esbuild 前端构建 |
| 对接基线 | DeepSeek Harness DSH `0.1.0-rc.6` |
| 默认监听 | `:::3443`，IPv6 不可用时回退到 `0.0.0.0` |
| 配置文件 | `<DSH_HOME>/profiles/web/gateway.yml` |
| 当前状态 | 自动化测试、DSH 加载接缝、真实浏览器登录、设置面板和 relay 数据链路均已在验收记录中通过 |

本项目为 DSH Web UI 增加一层远程访问入口。穿透工具或反向代理只负责网络可达性，网关负责认证、会话、数据面加密、反代、审计、TLS、自签证书和设置面板。项目采用单 token 管理员模型；多 token、多用户权限和更复杂的运维能力暂不属于当前范围。

## 2. 文档导航

- `README.md`：面向使用者的安装、配置、CLI、安全边界、发布和开发说明。
- `PROJECT.md`：本文件，描述项目目标、架构、实现边界、文件职责、运行方式和当前状态。
- `AGENTS.md`：面向 Agent 的精简索引，帮助快速定位代码和选择验证入口。
- `PLAN.md`：设计决策、协议规格、风险和阶段规划的历史与设计记录。
- `ACCEPTANCE_STATUS.md`：最近一次真实安装、自动化测试和浏览器验收的事实记录。
- `CHANGELOG.md`：按版本和实施波次记录变更。
- `benchmarks/BENCHMARK.md`：v9 双引擎协议层性能基准；不作为硬性能指标。

如果历史规划文档与验收记录对当前实现状态有冲突，以源码、`package.json` 和 `ACCEPTANCE_STATUS.md` 为准；协议和安全边界变更应同时检查 `README.md`、`PLAN.md` 与测试。

## 3. 目标与主要能力

### 3.1 目标

项目需要在不修改 DSH 内层 Web 服务网络边界的前提下，提供以下能力：

- 本机、局域网、IPv6 和 relay 中转等场景的统一访问入口。
- 一次性 challenge-response 登录，token 不作为明文登录字段发送。
- 基于 P-256 ECDHE 的会话密钥建立和前向保密。
- `/api` 请求与 WebSocket 事件流的数据面 AEAD 加密，以及统一的 `/api/rpc` 载体路径。
- 可选 TLS：关闭、自动自签证书或用户提供的真实证书。
- 登录失败退避、会话上限、会话轮换、token 轮换、审计和配置热重载。
- DSH 设置页中的“远程访问”设置区与独立 `dsh-remote` CLI 共用 `gateway.yml`。

### 3.2 已实现能力

- 默认随机 32 字节 token；首次启用生成并写入配置，只有显式轮换才更换。
- 验证器由 PBKDF2 派生密钥和 pepper 保护，验证器与 pepper 不以可直接登录的形式合并存储。
- v9 协议使用 ChaCha20-Poly1305，协议版本为 `2`；浏览器使用 noble 纯 JS 引擎，网关使用 Node 原生密码学实现。
- token 模式使用 100,000 次 PBKDF2；自定义口令默认 600,000 次，最低 300,000 次。
- 默认 `crypto: auto` 在没有真实证书于网关侧终结时保持数据面自加密；只有 `tls: <真实证书路径>` 时才允许自动让位。
- 会话默认 `browser+12h`，支持 `fixed:<duration>`；会话密钥按 24 小时链式轮换，并保留短暂旧密钥宽限期。
- `allowIps` 支持 IPv4/IPv6 精确地址和 CIDR；`knownProxy` 控制是否信任 `X-Forwarded-For`。
- 审计日志为 JSONL，默认单文件 10 MiB、保留 3 份历史文件；不记录 token、proof 和密文正文。
- 客户端包装 `fetch` 和 `WebSocket`，将真实 method、路径和语义请求头放入加密 payload；登录恢复和 Web Worker KDF 均有超时/失败关闭逻辑。
- 登录页、设置面板支持中英文和系统明暗主题，使用项目自带的 DSH 设计令牌资源。

## 4. 系统架构

### 4.1 运行时分层

```text
DSH Cordis host
  └─ @dsh1/dsh-remote-gateway
      ├─ seam probe：检查 DSH webServer 合约与 127.0.0.1 绑定
      ├─ gateway listener：/login、/remote/*、/api/rpc、静态资源与反代
      ├─ auth/session：challenge、验证器、限流、会话和审计
      ├─ protocol：PBKDF2、HKDF、ECDH、ChaCha20-Poly1305、帧和序号
      ├─ proxy/server：HTTP、SSE、WebSocket 和内层 DSH 反代
      ├─ settings API：注册到 DSH 内层 webServer 的配置管理接口
      └─ client/web：DSH client module、数据面包装器、登录页和设置面板
```

### 4.2 DSH 对接边界

`src/index.ts` 作为宿主插件入口，声明 `inject: ['webServer']`。启动时 `src/server/seam.ts` 会 fail-loud 检查 DSH `webServer` 是否提供 `register`、`registerUpgrade`、`registerFallback`、`tapIndex`、`host` 和 `port` 等能力，同时要求内层服务绑定 `127.0.0.1`。网关是唯一对外网络入口，避免内层 `/api/remote-gateway/*` 设置 API 暴露到局域网。

客户端部分通过 `package.json` 的 `dsh.client` 元数据和 `exports["./client"]` 接入 DSH 官方 client module 机制。客户端声明 `inject: ['slots']`，在 `settings.section` 插槽注册“远程访问”分区；模块求值阶段即安装数据面 gate，避免 DSH 在 `apply()` 前创建未包装的 WebSocket。

### 4.3 登录与会话流程

1. 浏览器访问 `/login`，网关返回 DSH 风格登录页。
2. 页面请求 `/remote/login-params`，得到 salt、一次性 challenge、pre-session ID、服务端 ECDH 公钥和 KDF 档位。
3. 浏览器本地根据 token 派生 `k`，用 challenge 和客户端 ECDH 公钥构造 proof；token 本身不进入登录请求。
4. 网关一次性消费 challenge，校验 proof，计算 ECDH 共享密钥并派生会话密钥 `Ks`。
5. `crypto:on` 返回 key-confirmation 帧和会话信息；浏览器将会话密钥保存在当前标签页的 `sessionStorage`。可选的“记住此设备”使用 IndexedDB 并通过 resume handshake 派生子会话。
6. 登录成功后进入 DSH 首页。若会话恢复超时或失败，客户端跳转 `/login` 且保持 gate，不恢复成明文网络请求。

### 4.4 数据面流程

- 加密模式下，HTTP 数据请求统一发送到精确路径 `/api/rpc`；真实 method、目标 path、请求头和 body 位于 AEAD payload。
- WebSocket 事件流同样使用 `/api/rpc` 作为外层升级载体，首帧携带真实目标路径；支持分片、ping/pong、SSE/大响应分帧和关闭帧。
- 网关校验 session ID、方向、序号窗口和 AEAD，再将请求转发给 `127.0.0.1:<webServer.port>` 的 DSH 服务；响应重新封装后返回浏览器。
- `crypto:off` 是显式降级模式，数据面使用会话 cookie 作为身份；这不改变 token 登录、限流和审计仍然存在的事实。
- 静态资源可由 cookie presence gate 放行；公开静态资源不承载有效数据面身份，真正的 `/api` 和事件数据仍按配置走认证/加密路径。

## 5. 配置与运行数据

### 5.1 `gateway.yml` 配置

配置文件结构为 `gateway: { ... }`，读写入口是 `src/config.ts` 的 schema 和文件 I/O。主要字段如下：

| 字段 | 默认值 | 作用 |
|---|---:|---|
| `enabled` | `true` | 是否监听并接受远程访问；停用时保留配置 |
| `host` | `'::'` | 监听地址；双栈优先，失败回退 IPv4 |
| `port` | `3443` | 网关端口 |
| `tls` | `'off'` | `off`、`auto` 或证书路径 |
| `crypto` | `'auto'` | `auto`、`on`、`off`；默认保持数据面加密 |
| `token` | `'auto'` | 首次生成随机 token，也可使用自定义口令 |
| `session` | `'browser+12h'` | 浏览器会话宽限或固定时长 |
| `padding` | `'off'` | `off`、`4k`、`16k`，用于隐藏长度信息 |
| `allowIps` | `[]` | 直接对端 IP/CIDR 白名单；空数组表示不限制 |
| `knownProxy` | `[]` | 可信反向代理地址，控制 XFF 信任和限流键 |
| `iterations` | `600000` | 自定义口令模式的 PBKDF2 次数 |
| `controlPort` | `null` | 可选 loopback 状态端口，供 CLI status 优先读取 |
| `audit.maxBytes` | `10485760` | 单个审计文件上限 |
| `audit.keep` | `3` | 历史审计文件数量，范围 1-10 |
| `maxBackoffMs` | `300000` | 登录失败退避上限 |

自定义口令模式要求 `iterations >= 300000`。随机 token 的已物化 Base64 形态仍按随机 token 模式处理，使用 100,000 次 PBKDF2。`crypto: off` 与网关自身终结的真实 `tls:<path>` 组合会被拒绝，以避免用户误以为 TLS 已提供同等数据面认证。

### 5.2 profile 文件

默认 profile 目录为 `~/.dsh/profiles/web`，设置 `DSH_HOME` 后使用 `$DSH_HOME/profiles/web`。运行期间可能出现：

- `gateway.yml`：网关配置，包含管理员 token；必须按管理员凭据保护 profile 目录。
- `verifier` 与 pepper 相关文件：认证验证材料，不能作为普通公开资源分发。
- `tls/`：`tls: auto` 生成的根 CA、叶子证书和私钥。
- `remote-audit.log` 及轮转文件：JSONL 审计记录。

token 可以被 `dsh-remote token` 或 loopback/已认证设置 API 读取，因此“token 不上线”只表示登录 proof 不传明文 token，不表示 token 不会落盘或不会被管理员接口读取。

## 6. HTTP、WebSocket 与管理接口

### 网关监听器

| 路径 | 方法 | 用途 |
|---|---|---|
| `/login` | GET/POST | 返回登录页，提交 challenge-response 登录 |
| `/remote/login-params` | GET | 拉取一次性登录参数；有独立 IP 配额 |
| `/remote/resume` | POST | 通过持久会话恢复标签页子会话 |
| `/remote/logout` | POST | 仅当前 cookie 对应会话可以注销 |
| `/remote/*` | GET | 登录页、bundle、worker、CSS 等资源 |
| `/api/rpc` | POST/WS upgrade | 加密数据面统一载体 |
| 其他资源 | 依认证决策 | 反代内层 DSH Web UI 或重定向到 `/login` |

### DSH 内层设置 API

以下接口注册到 DSH 的内层 `webServer`，客户端通过当前直连或加密数据面访问：

- `GET /api/remote-gateway/state`：状态、监听地址、TLS/crypto、活跃会话、最近审计、访问地址和 token。
- `GET /api/remote-gateway/config`：读取当前配置。
- `PUT /api/remote-gateway/config`：校验并保存非 token 配置，支持热重载或返回重启提示。
- `POST /api/remote-gateway/enable`：启用网关并在需要时物化 token/验证器。
- `POST /api/remote-gateway/token/rotate`：轮换 token，杀死现有会话。
- `POST /api/remote-gateway/token/disable`：删除验证器和密钥材料并停止网关。
- `POST /api/remote-gateway/logout-all`：注销全部活跃会话。

### CLI

`dsh-remote` 由 `src/cli/bin.ts` 暴露，主要命令为：

| 命令 | 用途 |
|---|---|
| `dsh-remote enable` | 初始化/启用配置、生成 token、输出地址和二维码 |
| `dsh-remote token` | 查看当前 token |
| `dsh-remote token --rotate` | 轮换 token 并让现有会话失效 |
| `dsh-remote token --disable` | 删除验证器与 pepper，禁用认证入口 |
| `dsh-remote status` | 读取运行状态或配置视图 |
| `dsh-remote ca` | 导出 `tls: auto` 的根 CA 和安装指引 |
| `dsh-remote help` | 打印帮助 |

## 7. 安全边界

### 默认防护

- 被动抓包、DPI 和日志无法直接读取加密数据面正文。
- challenge 一次性消费，默认 TTL 60 秒，成功和失败都不能重放。
- challenge 表、并发登录、登录参数拉取和失败退避均有容量或频率限制。
- AEAD 保护完整性，session 级序号窗口抵抗重放；会话轮换和验证器指纹变化会终止旧会话。
- relay 未配置 `knownProxy` 时不会盲目信任任意 XFF；不可信来源使用有界的尝试键，避免限流状态无限增长。
- 当前注销请求必须携带当前会话 cookie，不能凭 body 中的其他 session ID 注销他人会话。

### 明确不防护的内容

- 明文 HTTP 下无法防止页面级主动 MITM 替换登录页面或脚本；需要防护时使用真实 TLS，`tls: auto` 还需要用户信任自签根 CA 才能获得浏览器信任。
- 页面 XSS 可以使用当前页面内的会话密钥；默认 sessionStorage 将风险限制在标签页生命周期，“记住此设备”是显式 opt-in 并扩大持久化风险。
- DoS、断网、延迟和内层 DSH 本身的应用漏洞不由网关根治。
- 静态公开资源的路径、密文长度和时序仍可能泄露元数据；`padding` 只能缓解部分长度信息。

## 8. 当前实现状态与本次整理范围

`ACCEPTANCE_STATUS.md` 记录的最新结果为 141 个测试全部通过，并完成 DSH rc.6 client module 加载、真实表单登录、首页设置入口、设置状态 API 和 relay TLS termination → gateway → AEAD RPC 端到端验证。真实临时服务和测试浏览器已关闭，测试凭据未进入仓库。

本次提交会把原工作区全部未提交内容与本文件、`AGENTS.md` 一并纳入版本控制，范围包括：

- 文档状态：更新 `README.md`、`PLAN.md`、`CHANGELOG.md`，新增 `ACCEPTANCE_STATUS.md`，并新增本项目说明和 Agent 索引。
- 包与构建：暴露 `./package.json` 和 DSH client metadata，加入 `clean`、构建前清理、`pretest` 和 `pack:smoke`；新增 `scripts/clean.mjs`。
- DSH 客户端：声明 `slots` 注入契约、在模块求值阶段安装 transport gate、修正设置插槽标签契约，并让启动/恢复失败保持 fail-closed。
- 认证和限流：修复异步 challenge 容量竞态；给限流器增加 TTL、最大条目数和有界淘汰；注销改为校验当前会话 cookie。
- 服务端与 WebSocket：修正设置 API 前缀注册、补充内层 upgrade-reject 审计，处理 HTTP 101 响应同包到达的首个 WebSocket 帧，并更新明文 LAN 的实际提示。
- 回归测试：新增包元数据测试，扩充 challenge 并发、限流淘汰/过期、登录注销和真实 WS 首帧接缝测试，并将新增测试接入 `tests/index.js`。

后续工作重点是 DSH 上游升级后的对接面回归、低端移动设备的真实性能测量，以及多 token/多用户权限等后续演进；它们不影响当前单 token 网关闭环。

## 9. 开发与验证

环境要求：Node.js `>=20`，安装依赖后在仓库根目录执行：

```bash
npm run build             # 清理 lib，编译 TypeScript，复制并打包 web/client/worker 资源
npm test                  # 先构建，再执行全部 Node test 用例
npm run test:protocol     # 仅执行协议和帧相关测试
npm run pack:smoke        # 构建并检查 npm pack 内容
node scripts/bench.mjs    # 重新生成 benchmarks/BENCHMARK.md
```

`lib/` 是构建产物，已被 `.gitignore` 忽略，不应直接修改或提交。修改 `src/protocol/core.js`、客户端传输、认证协议或反代行为时，应至少运行完整 `npm test`；修改 DSH 对接、client metadata 或 WebSocket 时，还应检查 `tests/integration.test.js`、`tests/package.test.js` 与真实 DSH 验收流程。

## 10. 发布与安装

当前以本地产物安装为主：

```bash
npm run build
npm pack
dsh plugin --profile web add <生成的 .tgz 路径>
```

安装后还需要在 DSH web profile 的 `cordis.patch.yml` 中使用完整包名挂载插件，并重启 DSH。发布前应检查 `package.json` 的 `name`、`files: ["lib"]`、`exports` 和 `dsh.client` 元数据；仓库中的 `examples/` 只作配置参考，不随 npm 包发布。
