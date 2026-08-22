# DSH 远程网关项目说明

## 1. 项目概览

| 项目 | 内容 |
|---|---|
| 包名 | `remote-my-dsh` |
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

- `README.md`：面向使用者的导览（定位、快速上手、CLI、常用配置、安全模型、开发命令）；完整配置表、运维细节与升级回归以 PROJECT.md 为权威。
- `PROJECT.md`：本文件，描述项目目标、架构、实现边界、文件职责、运行方式和当前状态。
- `AGENTS.md`：面向 Agent 的精简索引，帮助快速定位代码和选择验证入口。
- `PLAN.md`：设计决策、协议规格、风险和阶段规划（章节编号为代码引用锚点，保持稳定）。
- `CHANGELOG.md`：按版本和实施波次记录变更；未同步批次在收尾时统一同步到各文档。
- `REMOTE_PARAMS_INTEGRITY_PLAN.md`：登录参数 Ed25519 签名 + TLS 叶证书指纹核对契约（已批准并实施）。
- `archive/THREAT_MODEL_REMOTE_HTTP.md`：HTTP 层威胁模型只读评估（2026-08-20，只读评估不改码）——内容镜像回传校验收益≈0不建议、固定 serverPub 与前向安全冲突慎用、证书指纹核对推荐、HTTPS + 官方 bootstrap 是正统路线；含分层风险评级表与代码事实索引（归档冻结，仅作指针）。
- `archive/`：已实施/已闭环的一次性方案（`REMOTE_*_PLAN`，含已归档的 `REMOTE_MOBILE_ADAPT_PLAN.md` 远程手机适配与 `REMOTE_PASSIVE_MITM_PLAN.md` HTTP 被动中间人加固）、已执行完毕的方案（`拆分方案`/`审查修复方案`）、一次性审查记录（`round1-*.md`/`round2-review.md`/`round3-review.md`/`final-review.md`）、验收记录 `ACCEPTANCE_STATUS.md` 与历史诊断报告——归档冻结，不再索引。
- `benchmarks/BENCHMARK.md`：v9 双引擎协议层性能基准；不作为硬性能指标。

如果历史规划文档与验收记录对当前实现状态有冲突，以源码、`package.json` 和 `archive/ACCEPTANCE_STATUS.md` 为准；协议和安全边界变更应同时检查 `README.md`、`PLAN.md` 与测试。

## 3. 目标与主要能力

### 3.1 目标

项目需要在不修改 DSH 内层 Web 服务网络边界的前提下，提供以下能力：

- 本机、局域网、IPv6 和 relay 中转等场景的统一访问入口。
- 一次性 challenge-response 登录，token 不作为明文登录字段发送。
- 基于 P-256 ECDHE 的会话密钥建立和前向保密。
- `/api` 请求与 WebSocket 事件流的数据面 AEAD 加密，以及统一的 `/api/rpc` 载体路径。
- 可选 TLS：关闭、自动自签证书或用户提供的真实证书。
- 登录失败退避、会话上限、会话轮换、token 轮换、审计和配置热重载。
- DSH 设置页中的“远程访问”设置区与独立 `remote-my-dsh` CLI 共用 `gateway.yml`。

### 3.2 已实现能力

- **客户端恢复与维护性**：客户端包装层已完成一次去冗余重构：请求元数据组装、设置面板刷新请求、安装作用域配置缓存和 WebSocket 终止清理逻辑分别集中到对应辅助实现；数据面 401/409 只丢弃失效 tab 会话并保留设备恢复材料，记住设备会重新启动恢复链；`mobileAdapt:auto` 等待 transport boot 完成后按实际恢复状态判定，fresh tab 的 IndexedDB resume 不再漏掉手机布局。保持原有请求重建、取消保护、配置快照、协议/事件顺序和 crypto fail-closed 语义不变。
- **手机竖屏适配（mobile-adapt）**：`src/client/mobile-adapt.ts` 提供 `mobileAdapt: off|auto|on`（默认 `auto`）配置与 `installMobileAdapt(enabled)` 稳定契约——竖屏/窄屏检测下按 CSS 视口阶梯缩放（Ladder B：≥800→1.0 / ≥520→0.9 / ≥310→0.8 / <310→0.7），并注入阶段二微调：侧边栏 overlay（展开时对话保持全宽原位不动、侧边栏绝对浮层 + 半透明遮罩压暗、走官方 toggle）、设置导航图标条收窄（hover/active 展开文字）、底部显示栏与逐消息统计行压缩显示（`dataset.dshFull` 原文缓存、hover/click 切换完整态）。曾尝试的「对话永久让出侧边栏车道」常驻让位方案经真机验证改炸已回滚，现行行为为 overlay 浮层方案。
- **认证**：挑战-应答 + ECDHE 前向保密；默认随机 32B token（可自定义口令），验证器由 PBKDF2 派生密钥 + pepper 加密保护、分离存放；登录 proof 不携带 token（token 明文落盘于受限 `gateway.yml`）。
- **数据面**：`/api` 与 WS 事件流全量 ChaCha20-Poly1305 AEAD（协议版本 2，双引擎：浏览器 noble 纯 JS / 网关 node:crypto 原生，逐字节一致，`tests/engine.test.js` 验证）；真实 method/路径/语义头入密文体，统一 `POST /api/rpc` 载体；客户端包装 `fetch`/`WebSocket`，恢复与 KDF 均 fail-closed。noble 引擎在任意安全上下文可用：非回环的明文 HTTP（如 `http://192.168.1.5:3443`）下登录握手与数据面加密全部工作，不依赖 `crypto.subtle`（v9 起不再需要此前 fail-loud 探测）。
- **会话**：默认 `browser+2h` Browser 在线策略——WebSocket 在线期间会话一直有效（连接数驱动，父子会话共享连接计数），最后一条连接关闭后开始保留倒计时，断线 ≤保留时长可 resume；`session` 支持设置面板的简洁时长 `60s`/`30m`/`1h`（0 值按 30s 兜底），旧 `browser+` / `fixed:` 前缀兼容读取并统一为 Browser 在线语义；会话密钥 24h 链式轮换；token 轮换不杀已保持会话（旧 token 登录与 R 刷新凭据失效，保留显式吊销口）。
- **配置与运行数据**：`crypto: auto` 仅在 `tls: <真实证书路径>` 于网关终结时让位；`allowIps`（IPv4/IPv6 精确地址与 CIDR）与 `knownProxy`（XFF 信任）可配；审计 JSONL 按 10MiB×3 轮转，不记录 token/proof/密文。
- **UI 与运维**：登录页与设置面板使用 DSH 设计令牌（明暗主题、zh/en 中文兜底）；DSH 设置"远程访问"分区与 `remote-my-dsh` CLI 共用 `gateway.yml`，行为一致。
- **安全基线**：登录失败指数退避（上限可配）、会话容量上限（1024 最老淘汰）、静态资产 cookie presence gate、内层 webServer 强制回环绑定（seam-probe fail-loud）；登录参数由 profile 持久化 Ed25519 身份签名，登录页在签名完整且有效时验签，兼容旧网关缺失签名字段的降级路径；登录页可显示 TLS 叶证书 SHA-256 指纹/SAN/签名公钥 ID，指纹异常返回 503，不泄露内部错误；自签 TLS 三件套采用可恢复事务写入，缓存复用会核对链/用途/有效期/SAN/私钥，设置 API CA 下载与证书变更串行化，避免返回与实际监听器不一致的 CA。

完整字段语义见 §5.1；协议细节见 `PLAN.md` §5。

## 4. 系统架构

### 4.1 运行时分层

```text
DSH Cordis host
  └─ remote-my-dsh
      ├─ seam probe：检查 DSH webServer 合约与 127.0.0.1 绑定
      ├─ gateway listener：/login、/remote/*、/api/rpc、静态资源与反代
      ├─ auth/session：challenge、验证器、限流、会话和审计
      ├─ protocol：PBKDF2、HKDF、ECDH、ChaCha20-Poly1305、帧和序号
      ├─ proxy/server：HTTP、SSE、WebSocket 和内层 DSH 反代
      ├─ settings API：注册到 DSH 内层 webServer 的配置管理接口
      └─ client/web：DSH client module、数据面包装器、登录页和设置面板
```

### 4.2 DSH 对接边界

`src/index.ts` 作为宿主插件入口，声明 `inject: ['webServer']`。启动时 `src/server/seam.ts` 会 fail-loud 检查 DSH `webServer` 是否提供 `register`、`registerUpgrade`、`registerFallback`、`tapIndex`、`host` 和 `port` 等能力，同时要求内层服务绑定 `127.0.0.1`。网关是唯一对外网络入口，避免内层 `/api/remote-my-dsh/*` 设置 API 暴露到局域网。

客户端部分通过 `package.json` 的 `dsh.client` 元数据和 `exports["./client"]` 接入 DSH 官方 client module 机制。客户端声明 `inject: ['slots']`，在 `settings.section` 插槽注册“远程访问”分区；模块求值阶段即安装数据面 gate，避免 DSH 在 `apply()` 前创建未包装的 WebSocket。

### 4.3 登录与会话流程

1. 浏览器访问 `/login`，网关返回 DSH 风格登录页。
2. 页面请求 `/remote/login-params`，得到 salt、一次性 challenge、pre-session ID、服务端 ECDH 公钥和 KDF 档位。
3. 浏览器本地根据 token 派生 `k`，用 challenge 和客户端 ECDH 公钥构造 proof；token 本身不进入登录请求。
4. 网关一次性消费 challenge，校验 proof，计算 ECDH 共享密钥并派生会话密钥 `Ks`。
5. `crypto:on` 返回 key-confirmation 帧和会话信息；浏览器将会话密钥保存在当前标签页的 `sessionStorage`。可选的“记住此设备”使用 IndexedDB 并通过 resume handshake 派生子会话；主 session 失效时仅完整 v3 设备绑定记录可继续 device-proof refresh。
6. 登录成功后进入 DSH 首页。若会话恢复超时或失败，客户端跳转 `/login` 且保持 gate，不恢复成明文网络请求；`mobileAdapt:auto` 等待该恢复结果后再决定是否启用手机适配。

### 4.4 数据面流程

- 加密模式下，HTTP 数据请求统一发送到精确路径 `/api/rpc`；真实 method、目标 path、请求头和 body 位于 AEAD payload。
- WebSocket 事件流同样使用 `/api/rpc` 作为外层升级载体，首帧携带真实目标路径；支持分片、ping/pong、SSE/大响应分帧和关闭帧。
- 网关校验 session ID、方向、序号窗口和 AEAD，再将请求转发给 `127.0.0.1:<webServer.port>` 的 DSH 服务；响应重新封装后返回浏览器。
- `crypto:off` 是显式降级模式，数据面使用会话 cookie 作为身份；这不改变 token 登录、限流和审计仍然存在的事实。
- 静态资源可由 cookie presence gate 放行；公开静态资源不承载有效数据面身份，真正的 `/api` 和事件数据仍按配置走认证/加密路径。

协议版本说明：`PROTOCOL_VERSION = 2` 的实际隔离是算法/实现隔离（v2 为 ChaCha20-Poly1305，v1 为历史 AES-GCM 实现），用于拒绝新旧实现互解；**帧头没有版本字段**，21B 帧头仍只有 `sessionId + dir + seq`。业务 payload 内的 `v: 1` 是业务信封版本，不能当作协议版本或帧头版本。

### 4.5 热重载语义

设置面板改动尽量热生效：端口 / TLS / crypto 变更重建网关监听器（失败自动回滚旧监听、不静默降级），**crypto/TLS 切换杀全部会话**（客户端重新登录，属预期）；padding 对后续帧即时生效（不重建监听器，当前活动连接的帧填充不回溯）；会话策略对后续会话即时生效；`allowIps` / `knownProxy` / `iterations` / `audit` / `maxBackoffMs` 无需重建立即生效。CLI 改动写盘、按下次启动生效（token 类除外，见 §6 CLI 生效语义）。

### 4.6 升级与回归

- **基线**：DSH `0.1.0-rc.6`（seam-probe 对对接面做最小断言，不兼容即 fail-loud，见 §4.2）。
- **对接面清单**（升级回归测试面）：① webServer 服务契约（`register`/`registerUpgrade`/`registerFallback`/`tapIndex`/`host`/`port`）② `/api` 围栏语义（Host/Origin/sec-fetch-site 匹配）③ `/api` 事件路径与 JSON 信封格式 ④ 客户端模块机制（`dsh.client` 声明、`__DSH_BOOT__` 引导图、`/plugins/<id>/client.js` 路由）⑤ webStartup 端口解析 ⑥ 插件安装流 ⑦ 设置插槽契约（`settings.section`）。
- **风险 18 残余边界**：`client.js` 模块自身加载失败时网关侧无法感知——官方加载器时序为先于应用挂载，且没有客户端探针回传；升级 DSH 时按上述第④条回归。
- **升级流程建议**：先 `remote-my-dsh status` 冒烟（看 seam-probe 结果）→ 跑四态回归（crypto on/off × tls off/path/auto）→ 端到端抓包验证。
- **恢复凭据升级说明（2026-08-20 加固）**：升级后旧“记住此设备”R 若没有设备绑定，将被服务端拒绝（`R_NO_DEVICE`）；客户端优先用现有 `Ks` 恢复（新 resume proof 与升级兼容），仅当 `Ks` 失效时温和引导重新登录以绑定此设备，不会误删仍有效的恢复材料。已建立的在线会话不受影响。

## 5. 配置与运行数据

### 5.1 `gateway.yml` 配置

配置文件结构为 `gateway: { ... }`，读写入口是 `src/config.ts` 的 schema 和文件 I/O。字段、默认值与语义：

| 字段 | 默认值 | 说明 |
|---|---:|---|
| `enabled` | `true` | 主开关；`false` = 网关不监听、拒绝远程访问，配置保留在盘上 |
| `host` | `'::'` | 监听地址；`::` 双栈（IPv4+IPv6），`EADDRNOTAVAIL` 时回退 `0.0.0.0` |
| `port` | `3443` | 监听端口，1–65535 |
| `tls` | `'off'` | `off` / `auto`（自签，SAN 自动枚举本机地址）/ 证书路径（真证书：PEM bundle，或目录 `cert.pem`+`key.pem`，或 key 文件 + 旁路 `.crt`/`.cert.pem`） |
| `crypto` | `'auto'` | 数据面自加密：`auto` 仅当 `tls:<路径>` 真证书在网关自身终结时让位，`tls:auto` 自签与 relay 拓扑保持开启 |
| `token` | `'auto'` | `auto` = 首启生成 32B 随机值；自定义口令必须保持强度（见下方口令模式） |
| `session` | `'browser+2h'` | Browser 在线策略：WebSocket 在线期间会话一直有效（连接数驱动，父子会话共享计数），最后一条连接关闭后才开始保留倒计时，断线 ≤ 保留时长可 resume 且倒计时重新计满；简洁时长 `60s`/`30m`/`1h`，0 值按 30s 兜底；`d` 仅旧 `browser+1d`/`fixed:1d` 兼容换算为小时；旧 `browser+`/`fixed:` 前缀兼容读取并统一为 Browser 在线语义（不再有固定到期模式） |
| `refresh` | `'12h'` | “记住此设备”免登录恢复凭据有效期：`once` / `10m` / `30m` / `1h` / `3h` / `6h` / `12h` / `1d` / `permanent`；`once` 一次成功使用后失效，过期后需重新输入访问令牌 |
| `tokenLifetime` | `'permanent'` | token 自动轮换周期：`once` = 任一客户端登录成功后服务端立即轮换；时长档到期自动轮换并写回 `gateway.yml`；`permanent` = 永久有效仅手动 `token --rotate` 轮换（当前默认，**上架前人工切 `12h`**）。轮换统一不杀已保持会话，仅旧 token 登录与 R 刷新凭据失效 |
| `padding` | `'off'` | 帧填充：`4k` / `16k`，每帧密文长度取整到固定块，抹平长度/时序元数据 |
| `allowInsecureRemote` | `false` | 显式降级开关：仅当 `tls:off` + `crypto:off` 且绑定地址**非 loopback** 时生效——缺省/`false` 该组合启动失败（拒绝明文远程）、显式 `true` 放行（打 warn 审计）；loopback 开发场景不受影响 |
| `mobileAdapt` | `'auto'` | 手机竖屏适配：`off` 关闭 / `auto`（默认，有网关会话时启用）/ `on` 强制启用——竖屏窄屏下阶梯缩放（≥800→1.0 / ≥520→0.9 / ≥310→0.8 / <310→0.7）并注入侧边栏 overlay、设置导航收窄与统计栏/统计行压缩微调 |
| `allowIps` | `[]` | IP 白名单：精确 IP 或 CIDR（IPv4/IPv6），作用于网关直接对端；空 = 允许所有 |
| `knownProxy` | `[]` | 可信中转代理 IP 列表：XFF 只信已知代理，登录退避/限流按真实来源键控（relay 场景必配） |
| `iterations` | `600000` | PBKDF2-SHA256 迭代数；随机 token 模式实际取 100k 档（`PBKDF2_ITERATIONS_TOKEN`），自定义口令模式取本值（默认 600k），口令模式下限 300000（硬校验） |
| `controlPort` | `null` | `127.0.0.1:<port>` 只读状态端点（供 `remote-my-dsh status` 取实时状态） |
| `audit` | `{maxBytes: 10485760, keep: 3}` | 审计轮转：`maxBytes` 单文件上限、`keep` 保留历史份数（1–10） |
| `maxBackoffMs` | `300000` | 登录失败指数退避上限（ms） |

默认值定义见 `src/config.ts` 的 `defaultConfig()` 与 `GatewaySchema`。`examples/` 提供三份逐字段对齐 PLAN §7 的场景配置模板（内网直连 / 家庭 IPv6 / relay 中转），可直接复制修改。

自定义口令模式要求 `iterations >= 300000`。随机 token 的已物化 Base64 形态仍按随机 token 模式处理，使用 100,000 次 PBKDF2。`crypto: off` 与网关自身终结的真实 `tls:<path>` 组合会被拒绝，以避免用户误以为 TLS 已提供同等数据面认证。注意自定义口令存在离线暴力面（录下 salt/challenge/proof 可离线试猜），600k 拉伸是缓解不是消除——默认随机 token 无此面。

### 5.2 profile 文件

默认 profile 目录为 `~/.dsh/profiles/web`，设置 `DSH_HOME` 后使用 `$DSH_HOME/profiles/web`。运行期间可能出现：

- `gateway.yml`：网关配置，包含管理员 token；必须按管理员凭据保护 profile 目录。
- `verifier` 与 pepper 相关文件：认证验证材料，不能作为普通公开资源分发。
- `tls/`：`tls: auto` 生成的根 CA、叶子证书和私钥（`root-ca.pem` / `server-cert.pem` / `server-key.pem`）。
- `remote-refresh-registry.json`：设备绑定 + R 恢复凭据注册表（4096 上限，revoked/consumed 跨重启保留）。
- `remote-audit.log` 及轮转文件：JSONL 审计记录。

`tls: auto` 自签细节：首次生成 2048-bit RSA 根 CA（10 年）+ 叶子证书对（1 年）；**SAN 自动枚举**本机全部非内网 IPv4/IPv6 接口地址 + `127.0.0.1`/`::1` + `localhost` + 主机名；**换网络自动重签**——叶子到期或 SAN 不再覆盖当前地址时，下次启动/`remote-my-dsh ca` 自动重新生成（30 天续期宽限）。根 CA、叶证书和私钥以临时文件/备份交换方式成组落盘；启动与 CA 下载会校验缓存链路、用途、有效期、SAN 和密钥匹配，发现缺失或混搭即修复并重载监听器。`remote-my-dsh ca` 导出自签根证书 PEM 与平台安装指引（Windows `certmgr.msc` / macOS 钥匙串“始终信任” / Linux `update-ca-certificates`），安装后浏览器零告警。**有固定域名时自签证书不含域名 SAN**，须用 `tls: <证书路径>` 配真证书（如 Let's Encrypt）。

审计：`<profile>/remote-audit.log`（JSONL 结构化），单文件默认 10MB 上限、超出轮转保留 3 份历史（`audit.maxBytes` / `audit.keep` 可配，keep 1–10）。事件：`login-ok` / `login-fail` / `ratelimit` / `session-create` / `session-close` / `rotate`（含 verifier-changed 轮换检测）/ `resume` / `frame-error` / `upgrade-reject` / `config-read` / `config-write` / `enable` / `token-rotate` / `token-disable` / `logout-all`。不记录 token、proof、密文内容。

token 可以被 `remote-my-dsh token` 或 loopback/已认证设置 API 读取，因此“token 不上线”只表示登录 proof 不传明文 token，不表示 token 不会落盘或不会被管理员接口读取。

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

以下接口注册到 DSH 的内层 `webServer`（实现见 `src/index.ts` 的 `handleApi`，设计见 `PLAN.md` §4.6）：`state`（GET 状态）、`config`（GET/PUT，非 token 配置，支持热重载）、`enable`（POST）、`token/rotate`（POST）、`token/disable`（POST）、`logout-all`（POST）。远程访问模式下本组接口只读（远程设置页锁定，见 `archive/REMOTE_AUTH_REFRESH_PLAN.md` §3.1）。

### CLI

`remote-my-dsh` 由 `src/cli/bin.ts` 暴露，命令为 `enable` / `token`（`--rotate` / `--disable`）/ `status` / `ca` / `help`；命令说明见 README「CLI」，实现见 `src/cli/commands.ts`，与设置面板共用 `gateway.yml` 的行为约束见 §5.2。

**生效语义**：CLI 改动落盘、普通配置按下次启动生效。`enable`/`--rotate`/`--disable` 不与运行中的网关进程直接通信：`rotate` 写入新 token/验证器后，运行中网关通常由验证器指纹 watcher 在 ≤30 秒内感知（旧 token 登录与 R 刷新凭据失效，**已保持会话保留**）；`disable` 写 `enabled:false` 并删除验证器/pepper。因此 CLI 的吊销不是严格即时；设置面板的 token rotate/disable 端点在网关进程内执行、即时生效。`status` 优先读取网关在 `127.0.0.1:<controlPort>` 暴露的只读状态端点（管理员 token 不经该端点返回；CLI `token` 与面板 state API 按管理员/loopback 信任边界可读配置中的明文 token）；control 端点不可达时回退为配置视图 + 审计日志尾部。

## 7. 安全边界

### 默认防护

- 被动抓包、DPI 和日志无法直接读取加密数据面正文。
- challenge 一次性消费，默认 TTL 60 秒，成功和失败都不能重放。
- challenge 表、并发登录、登录参数拉取和失败退避均有容量或频率限制。
- AEAD 保护完整性，session 级序号窗口抵抗重放；会话密钥链式轮换不杀会话；验证器指纹变化使旧 R 刷新凭据与旧 token 登录失效（已保持会话保留；需要立即吊销全部会话时用 `/remote/logout-all` 或 `token/disable`）。
- relay 未配置 `knownProxy` 时不会盲目信任任意 XFF；不可信来源使用有界的尝试键，避免限流状态无限增长。
- 被动中间人防护（2026-08-20 加固）：resume 需一次性 challenge + main `Ks` AEAD proof（错误三态 `no-session`/`no-challenge`/`bad-proof`，仅 `no-session` 才允许客户端降级、其余保持 fail-closed 不清恢复材料）；refresh 的 `R` 绑定设备公钥——有 `Ks` 时只走 AEAD 控制层、无 `Ks` 时走设备密钥证明，完整 `R` 永不进 HTTP 明文 body；非 loopback 的 `crypto:off` 明文远程在启动时被拒（唯一例外是显式 `allowInsecureRemote: true`）；refresh 消费/撤销状态经 `<profile>/remote-refresh-registry.json` 持久化，重启后旧 R 重放仍被拒。
- 当前注销请求必须携带当前会话 cookie，不能凭 body 中的其他 session ID 注销他人会话。

### 明确不防护的内容

- 明文 HTTP 下无法防止页面级主动 MITM 替换登录页面或脚本；需要防护时使用真实 TLS，`tls: auto` 还需要用户信任自签根 CA 才能获得浏览器信任。
- 页面 XSS 可以使用当前页面内的会话密钥；默认 sessionStorage 将风险限制在标签页生命周期，“记住此设备”是显式 opt-in 并扩大持久化风险。
- DoS、断网、延迟和内层 DSH 本身的应用漏洞不由网关根治。
- 静态公开资源的路径、密文长度和时序仍可能泄露元数据；`padding` 只能缓解部分长度信息。

## 8. 当前实现状态与本次整理范围

`archive/ACCEPTANCE_STATUS.md` 记录验收事实：真实 DSH rc.6 client module 加载接缝、真实表单登录、首页设置入口、设置状态 API 和 relay TLS termination → gateway → AEAD RPC 端到端均验收通过。自动化测试随批次增长（当前工作树 **324 tests / 323 pass / 1 skipped**，19 套件，2026-08-22 全量跑通；`npm run test:protocol` 41/41），逐批数字见 `CHANGELOG.md`。本节下方为早期批次的整理快照，属历史记录。

本次提交会把原工作区全部未提交内容与本文件、`AGENTS.md` 一并纳入版本控制，范围包括：

- 文档状态：更新 `README.md`、`PLAN.md`、`CHANGELOG.md`，新增 `ACCEPTANCE_STATUS.md`（2026-08-18 整理时归入 `archive/`），并新增本项目说明和 Agent 索引。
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

`lib/` 是构建产物，已被 `.gitignore` 忽略，不应直接修改或提交。修改 `src/protocol/core.js`、客户端传输、认证协议或反代行为时，应至少运行完整 `npm test`；修改 DSH 对接、client metadata 或 WebSocket 时，还应检查 `tests/integration/`、`tests/package.test.js` 与真实 DSH 验收流程。

## 10. 发布与安装

### 10.1 安装与挂载

当前以本地产物安装为主：

```bash
npm run build
npm pack
dsh plugin --profile web add <生成的 .tgz 路径>
```

随后在 DSH web profile 的 `cordis.patch.yml` 中使用完整包名挂载插件，并重启 DSH。挂载细节（rc.6）：`cordis.patch.yml` 必须使用如下 `insert` 结构，且 `id` 与 `name` 都写完整包名 `remote-my-dsh`：

```text
insert:
  - id: 'remote-my-dsh'
    name: 'remote-my-dsh'
```

写成其他名字会报 `patch entry not found` 或导致 `__DSH_BOOT__` 不含客户端模块（rc.6 的 client-modules 按包名读取 `package.json`）；发布包的 `exports` 必须包含 `./package.json`（同时保留 `./client`），供 client-modules 读取 `dsh.client` 声明。

同版本 tgz 重装时 pnpm 可能复用旧缓存而不重新解包：先 `dsh plugin --profile web remove remote-my-dsh`，再用同一 `add` 命令安装新包，并重启 DSH 进程使 client bundle 生效。

首次 `enable` 自动生成 32B 随机 token、验证器与 pepper，并打印访问地址与二维码。默认 `token: auto` 首次物化后把随机 token 写入受限的 `gateway.yml` 并复用；重复 `enable` 不会轮换。token 只在显式 `remote-my-dsh token --rotate`（或面板轮换）、或配置 `tokenLifetime` 触发自动轮换时更换。

### 10.2 远程与本地 UI 一致性

远程访问不会启动第二个 DSH，也不会复制 Workspace 或宿主文件系统：远程与本地共享同一个 `dsh --profile web` 进程、同一个 `DSH_HOME`、同一个启动工作目录和同一个 Workspace Registry；内层 `webServer` 继续绑定 `127.0.0.1`（§4.2）。

远程浏览器不能使用 Windows 原生目录选择器。若需要远程添加 Workspace，按 DSH rc.6 的 profile overlay 语法把最终组合里的 `@deepseek-ai/dsh-host-directory-picker-auto` **替换**为成对的 `@deepseek-ai/dsh-host-directory-picker-browse` + `@deepseek-ai/dsh-client-ui-directory-picker-browse`（不要只加 Client 包或只加 Host 包），改后 `dsh --profile web --dump-config` 确认 auto picker 已消失、browse 的 Host/Client 包、`dsh-workspace` 和 `dsh-host-apiproxy` 均仍在最终组合中。本项目不提供任意路径文件读取接口；Workspace、目录浏览、Settings、Credentials 和 Session 始终通过 DSH 自己的 `/api/<method>`（加密模式下由 `/api/rpc` AEAD 承载）。

需要文件系统能力的 Agent Session 应使用包含 DSH Host 文件工具的 standard 或 code preset，并确认其 cwd、Windows ACL、sandbox 和权限 preset 指向同一个宿主工作目录——远程浏览器的 `process.cwd()` 不代表宿主机目录。

### 10.3 发布检查与渠道

发布前检查 `package.json` 的 `name`、`files: ["lib"]`、`exports` 和 `dsh.client` 元数据；`README.md`/`LICENSE`/`package.json` 自动包含在包内，`examples/` 等仓库内容不随 npm 包发布。name 已是 `remote-my-dsh`（裸名，2026-08-21 全仓改名后定型，MIT LICENSE 随包）——npm 账号注册后直接 `npm publish` → 确认 `files` 白名单 → `npm publish`。

计划（2026-08-21，待执行）：将打包产物上传 GitHub Release，并发布到 npm，届时 README「快速开始」改为直接命令安装。
