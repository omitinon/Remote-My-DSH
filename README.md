# DSH 远程网关（remote-my-dsh）

为 DeepSeek Harness 的 Web UI（`dsh --profile web`）提供远程访问的网关插件：随 DSH 安装、随 DSH 启停、在 DSH 设置界面内提供配置入口。穿透工具（FRP 等）只解决"通"，本插件解决"安全 + 认证 + 会话 + 审计 + 移动端适配"这最后一公里。

覆盖场景：内网直连（零步骤）、公司大内网（半可信）、家庭 IPv6 外出访问、有中转服务器 + 域名的公网访问。

## 特性

- **挑战-应答认证，token proof 不上线**：登录采用一次性 challenge + 短 TTL 的挑战-应答；token 只在登录表单内存中出现，proof 不携带 token，绝不写入网络链路。**但管理员 token 会以明文保存在受限权限的 `gateway.yml` 中**，并可由本机 CLI `remote-my-dsh token` 或受保护的 loopback 设置 API 读取；因此必须保护 profile 目录、文件权限与本机管理员权限。验证器 `V = AES-GCM(pepper, k)` 由独立 pepper 文件加密存储，存储泄露（无 pepper）不构成登录能力。
- **AEAD 数据面自加密 + 路径隐藏（D18）**：`/api` 与 WS 事件流全量 ChaCha20-Poly1305 加密（v9，RFC 8439，帧格式与 v8 AES-GCM 同构）；真实 method + 路径 + 语义头进入密文体，线上只见统一通用路径（`/api/rpc`），DPI/监控看不到 `/api/settings/credentials` 这类动作路径。浏览器侧用 noble（纯 JS）引擎、网关侧用 node:crypto 原生，双引擎字节级一致。
- **恢复链路被动中间人加固（2026-08-20）**：resume 增加一次性 challenge + main `Ks` AEAD proof（错误语义区分 `no-session`/`no-challenge`/`bad-proof`，只有 `no-session` 才允许客户端降级，弱网/重放不会误删 `Ks`）；“记住此设备”的 `R` 绑定设备公钥——无主 `Ks` 时只走设备密钥证明，完整 `R` 永不进 HTTP 明文 body，refresh 成功后旧 `R` 立即轮换、消费/撤销状态持久化（重启后重放仍被拒）；非 loopback 明文远程（`crypto:off` + HTTP）默认拒绝启动，`allowInsecureRemote` 提供显式降级。
- **ECDHE 前向保密**：登录握手含一次性 P-256 密钥交换，会话密钥 `Ks = HKDF(k ‖ ECDH, salt)`；一次性私钥用完即弃。录下全部密文流、日后窃取 token/pepper 也无法回解任何历史会话。
- **会话 / 限流 / 审计 / 轮转**：会话默认"浏览器在线 + 2h 断线保留"——`session` 以简洁时长（`60s`/`30m`/`1h`，0 值按 30s 兜底）配置 Browser 在线策略：**WebSocket 在线期间会话一直有效**（连接数驱动，最后一条连接关闭后才开始保留倒计时），断线 ≤保留时长可 resume；旧 `browser+` / `fixed:` 前缀兼容读取并统一为 Browser 在线语义；token 轮换周期可配 `tokenLifetime`（`once`/时长档自动轮换，默认 `permanent` 仅手动轮换）；登录失败按来源指数退避（1s→2s→4s…，上限可配，不整体锁死）；JSONL 审计日志自动轮转；会话密钥 24h 自动链式轮换；token 轮换不杀已保持会话（旧 token 登录与 R 刷新凭据失效；需立即吊销用 `logout-all`/`token/disable`）。
- **可选 TLS**：`off` / `auto`（自签，`remote-my-dsh ca` 导出根证书可选安装）/ `<证书路径>`（真证书）。
- **设置面板 + CLI**：DSH 设置内"远程访问"分区（DSH 设计系统外观、明暗主题跟随系统、zh/en 文案）与 `remote-my-dsh` 命令行共用同一份 `gateway.yml`，行为一致。
- **DSH 设计令牌 UI**：登录页与设置面板使用 DSH 官方设计令牌（tokens.css），中性字标，手机适配（单列居中、44px 触控目标）。
- **单 token 管理员制**：访问凭据为单一管理令牌（多 token 多人分发列为后续演进）。

## 安装与启用

本地安装为主（分发策略，见"发布"一节）。以 tarball 为例：

```bash
# 1. 构建并打包（产出 <包名>.tgz）
npm run build
npm pack

# 2. 安装到 DSH web profile（pnpm 装入 $DSH_HOME/profiles/web，默认 ~/.dsh/profiles/web）
dsh plugin --profile web add <上一步的 .tgz 路径>
```

若使用相同版本号重新部署已构建的本地 tgz，pnpm 可能复用旧缓存而不重新解包。此时先执行 `dsh plugin --profile web remove remote-my-dsh`，再用同一 `add` 命令安装新包，并重启 DSH 进程使 client bundle 生效。

```bash
# 3. 在 profile 的 cordis.patch.yml 中插入插件行（挂载）
#    <profile>/cordis.patch.yml 追加：
#    insert:
#      - id: 'remote-my-dsh'
#        name: 'remote-my-dsh'
```

注意：`dsh plugin --profile web add <tgz>` 安装成功后，插件仍只是 plain dependency，不会自动挂载。必须在 profile 的 `cordis.patch.yml` 使用上面的 `insert` 结构，将 `id` 与 `name` 都写成完整包名 `remote-my-dsh`；写成其他名字会报 `patch entry not found` 或导致 `__DSH_BOOT__` 不含客户端模块。rc.6 的 client-modules 会按包名读取 `package.json`。

发布包的 `package.json` `exports` 必须包含 `./package.json`（同时保留 `./client`），供 DSH rc.6 的 client-modules 读取 `dsh.client` 声明。

### 远程与本地 UI 一致性

远程访问不会启动第二个 DSH，也不会复制 Workspace 或宿主文件系统。必须让本地 UI 和网关运行在同一个 `dsh --profile web` 进程、同一个 `DSH_HOME`、同一个启动工作目录和同一个 Workspace Registry 上；内层 `webServer` 继续绑定 `127.0.0.1`。

远程浏览器不能使用 Windows 原生目录选择器。若需要远程添加 Workspace，请在同一个 DSH `web` profile 中按 DSH rc.6 的 profile overlay 语法，将最终组合里的
`@deepseek-ai/dsh-host-directory-picker-auto` **替换**为成对的：

```text
@deepseek-ai/dsh-host-directory-picker-browse
@deepseek-ai/dsh-client-ui-directory-picker-browse
```

不要只添加 Client 包或只添加 Host 包。修改后用 `dsh --profile web --dump-config` 确认 auto picker 已消失，browse 的 Host/Client 包、`dsh-workspace` 和 `dsh-host-apiproxy` 均仍在最终组合中。本项目不提供任意路径文件读取接口；Workspace、目录浏览、Settings、Credentials 和 Session 始终通过 DSH 自己的 `/api/<method>`，加密模式下由 `/api/rpc` AEAD 承载。

需要文件系统能力的 Agent Session 应使用包含 DSH Host 文件工具的 standard 或 code preset，并确认其 cwd、Windows ACL、sandbox 和权限 preset 指向同一个宿主工作目录。远程浏览器的 `process.cwd()` 不代表宿主机目录。

也可用本地目录 / file: 依赖方式安装（`dsh plugin add` 支持任意包名）。之后：

```bash
# 4. 启动 DSH（插件 seam-probe 通过后随 DSH 加载）
dsh --profile web

# 5. 启用网关：CLI 或设置面板二选一
remote-my-dsh enable          # 或 DSH 设置 → 远程访问 → 启用
```

首次启用自动生成 32B 随机 token、验证器与 pepper，并打印访问地址与二维码。默认 `token: auto` 在首次物化后会把随机 token 写入受限的 `gateway.yml` 并复用；重复 `enable` 不会轮换。token 只在显式 `remote-my-dsh token --rotate`（或面板轮换）、或配置 `tokenLifetime` 触发自动轮换时更换。管理员可通过 CLI 或 loopback 设置 API 读取该明文 token；请按管理员凭据保护 profile 目录。

> **Windows 防火墙**：首次监听局域网口会触发系统防火墙询问——OS 强制行为，插件无法代码绕过，请放行一次（属"零步骤"承诺的唯一例外）。

## 默认场景（v9 起任意源可用）

- **默认零步骤 = 本机 `http://localhost:3443`**：回环地址登录与数据面加密开箱即用，零安装零配置。
- **局域网 / 远程明文 HTTP 可直接使用（v9 起）**：浏览器加密后端为 noble 纯 JS 引擎（@noble/hashes / @noble/ciphers / @noble/curves），**任何安全上下文都可用**——非回环 IP 明文 HTTP（如 `http://192.168.1.5:3443`，甚至公网明文 HTTP）下登录握手与数据面加密全部工作，不再依赖 `crypto.subtle`（此前 P0 fail-loud 探测已移除）。**注意（2026-08-20 加固）**：非 loopback 的明文远程仅限数据面加密模式（`crypto:on` / `auto`，默认即此）；若显式配 `crypto:off` + 非 loopback host，网关会拒绝启动（唯一例外是显式 `allowInsecureRemote: true` 的降级场景）。
- **TLS 仍是推荐项，但不再是功能前提**：
  - `tls: auto` 自签证书：`remote-my-dsh ca` 导出根证书可选安装（安装后浏览器无告警）；不装根证书则首次访问点一次"继续访问"，加密功能仍然完整可用。
  - 或 `tls: <证书路径>` 使用真证书（如 Let's Encrypt）。
  - TLS 的独立价值：防**页面级主动 MITM**（登录页/引导脚本可被在路攻击者替换，明示边界见"安全边界"）并显著提高强度；**无 TLS 时数据面本身仍为 AEAD 端到端加密**，被动监控/DPI 对用户内容与指令不可见。

## 访问流程

1. 浏览器访问网关地址 → 未认证请求 302 → `/login`（DSH 风格登录页，中性字标，明暗主题跟随系统）。
2. 输入 token → 挑战-应答握手（token 不出网络）→ 密钥确认帧验证通过 → 会话建立（Ks 为 JS 字节，默认存 sessionStorage）。二维码登录入口已暂时禁用（待实现），当前为手动令牌登录。
3. 302 → 反代内层 DSH Web UI：`/api` 与 WS 事件流经数据面 AEAD 加密、真实请求路径不可见；静态资产（公开代码）经 **cookie presence gate** 明文反代。`crypto:on` 时该 cookie 只证明浏览器完成过登录并允许取公开资源，不是有效会话认证；有效数据面认证仍由 Ks/AEAD 完成（`crypto:off` 才以会话 cookie 作为数据面身份）。
4. 可选"**记住此设备**"（登录页显式 opt-in）：Ks 与设备绑定材料持久化到 IndexedDB，浏览器重开先经 resume 握手恢复；主会话失效时仅完整 v3 设备记录可继续 device-proof refresh，多标签经恢复握手派生子会话密钥（独立 sessionId/seq，随主会话失效）。`mobileAdapt:auto` 会等待这条恢复链完成后再决定是否启用手机布局。

> **"记住此设备"剩余风险（risk 17，v9 措辞升级）**：IndexedDB 是"源"级存储——源级持久 Ks 在攻击者可冒充同源页面期间可被直接读取（v9 起 Ks 为 JS 字节，**可用且可偷**，不再有"非导出只防偷"的平台限制）。默认的 sessionStorage 把劫持窗口缩到标签页存活期，不受此影响；此选项为显式 opt-in。

## 手机竖屏适配

远程访问的手机竖屏浏览器默认自动启用移动端适配（`mobileAdapt: auto`），无需额外配置；也可在设置面板或 `gateway.yml` 中切换 `mobileAdapt: off | auto | on`（默认 `auto`，仅在有网关会话时启用）。适配内容包括：

- **阶梯缩放**：按手机 CSS 视口宽度分档缩放显示尺寸（≥800 不缩放 / ≥520 → 0.9 / ≥310 → 0.8 / <310 → 0.7），让桌面布局在窄屏下不溢出。
- **侧边栏 overlay**：展开侧边栏时对话内容保持全宽原位不动，侧边栏以浮层盖在左侧并压暗下方内容，收起时不产生滑动动画——对话内容全程不被挤走或位移。
- **设置导航收窄**：设置页图标条在手机上收窄为纯图标，hover/选中时展开文字。
- **统计栏/统计行压缩**：底部统计栏与消息底部统计行在手机上压缩显示（如 `10 轮 · 19 步` → `10/19`、`02:25 · 用时 11秒 · 首 token 2.3秒 · 34 tok/s` → `02:25 · 11s · TTFT2.3s · 34t/s`），hover 或点击可临时查看完整原文。

## CLI

`remote-my-dsh` 随包安装为伴侣二进制（全局 bin 或 `npx remote-my-dsh`）。DSH 命令行无第三方扩展点（web-startup 私有解析，外来参数直接报错），故 CLI 以独立二进制提供；若上游未来提供扩展点再迁回 `dsh remote`。

| 命令 | 说明 |
|---|---|
| `remote-my-dsh enable` | 一键启用：写入 gateway.yml、生成验证器、打印访问地址与二维码；默认 `token: auto` 首次物化后复用现有随机 token，需显式 `token --rotate` 才轮换 |
| `remote-my-dsh token` | 查看当前 token |
| `remote-my-dsh token --rotate` | 轮换 token（新验证器落盘；已保持会话与 2h 恢复窗口保留，R 刷新凭据与旧 token 登录失效） |
| `remote-my-dsh token --disable` | 禁用 token（删除验证器与 pepper，关闭网关认证入口） |
| `remote-my-dsh status` | 运行状态：监听地址、加密模式、会话策略、最近审计 |
| `remote-my-dsh ca` | 导出自签根证书（tls: auto）：PEM 打印 + 落盘路径 + 安装指引 |
| `remote-my-dsh help` | 显示帮助 |

示例输出：

```
$ remote-my-dsh enable
网关已启用
  访问地址:  http://localhost:3443
  局域网访问: http://192.168.1.5:3443   (防火墙首启会询问，请放行一次)
  访问令牌:  <32B 随机 base64>
  ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄  （二维码）
  令牌仅在首次启用时完整显示；以后可用 `remote-my-dsh token` 查看

$ remote-my-dsh status
  监听:      [::]:3443 (tls: auto)
  加密模式:  crypto: auto → 开启 (仅 tls:path 真证书让位)
  会话策略:  browser+2h (浏览器在线，断开后保留 2h)
  最近审计:
  1755...  login-ok    192.168.1.5
  1755...  session-create 192.168.1.5
```

- **与设置面板共用 `gateway.yml`**：CLI 与设置面板读写同一文件、同一校验逻辑。
- **生效语义**：CLI 改动落盘；普通配置按下次启动生效。CLI `enable`/`--rotate`/`--disable` 不与运行中的网关进程直接通信：`rotate` 写入新 token/验证器后，运行中网关通常由验证器指纹 watcher 在 ≤30 秒内感知（旧 token 登录与 R 刷新凭据失效，**已保持会话保留**）；`disable` 写 `enabled:false` 并删除验证器/pepper。因此 CLI 的吊销不是严格即时。设置面板的 token rotate/disable 端点在网关进程内执行，即时生效。默认 `token: auto` 首次物化后由 `enable` 复用，只有 `--rotate`（或 `tokenLifetime` 自动轮换）换 token。
- `status` 优先读取网关在 `127.0.0.1:<controlPort>` 暴露的只读状态端点。管理员 token 不经该 control 端点返回；CLI `token` 与面板 state API 按管理员/loopback 信任边界可读取配置中的明文 token；control 端点不可达时回退为配置视图 + 审计日志尾部。

## 配置参考

配置位于 `<profile>/gateway.yml`（`<profile>` = `$DSH_HOME/profiles/web`，默认 `~/.dsh/profiles/web`）。完整字段表：

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `enabled` | boolean | `true` | 主开关；`false` = 网关不监听、拒绝远程访问，配置保留在盘上 |
| `host` | string | `'::'` | 监听地址；`::` 双栈（IPv4+IPv6），`EADDRNOTAVAIL` 时回退 `0.0.0.0` |
| `port` | integer 1–65535 | `3443` | 监听端口 |
| `tls` | `off` / `auto` / 证书路径 | `off` | `auto` = 自签（SAN 自动枚举本机地址）；路径 = 真证书（PEM bundle，或目录 `cert.pem`+`key.pem`，或 key 文件 + 旁路 `.crt`/`.cert.pem`） |
| `crypto` | `auto` / `on` / `off` | `auto` | 数据面自加密；`auto` 仅当 `tls:<路径>` 真证书在网关自身终结时让位，`tls:auto` 自签与 relay 拓扑保持开启（v7） |
| `allowInsecureRemote` | boolean | `false` | 显式降级开关：仅当 `tls:off` + `crypto:off` 且绑定地址**非 loopback** 时生效——缺省/`false` 该组合启动失败（拒绝明文远程），显式 `true` 放行（开发/内网 overlay 场景，打 warn 审计）；loopback 开发场景不受影响 |
| `mobileAdapt` | `off` / `auto` / `on` | `auto` | 手机竖屏适配：`off` 关闭 / `auto`（默认，有网关会话时启用）/ `on` 强制启用；竖屏窄屏下阶梯缩放 + 侧边栏 overlay（对话不动）+ 设置导航收窄 + 统计栏/统计行压缩，见「手机竖屏适配」一节 |
| `token` | `auto` / 自定义口令 | `auto` | `auto` = 首启生成 32B 随机值；自定义口令必须保持强度（见下） |
| `session` | 简洁时长 `60s`/`30m`/`1h`；兼容 `browser+<dur>` / `fixed:<dur>` | `browser+2h` | 会话保留策略（Browser 在线）；`<dur>` 仅支持 `s`/`m`/`h`（`d` 仅旧 `browser+1d`/`fixed:1d` 兼容，换算为小时）。**Browser 在线**：WebSocket 在线期间会话一直有效（连接数驱动），最后一条连接关闭后才开始保留倒计时，断线 ≤保留时长重开可 resume 且倒计时重新计满，超时会话被清需重新登录；`0`/`0s`/`0m`/`0h` 统一按 30 秒兜底。旧 `browser+` 与 `fixed:` 前缀均兼容读取并统一为 Browser 在线语义（不再有固定到期模式） |
| `refresh` | `once` / `10m` / `30m` / `1h` / `3h` / `6h` / `12h` / `1d` / `permanent` | `12h` | “记住此设备”的免登录恢复凭据有效期；`once` 在一次成功使用后失效，过期后需重新输入访问令牌 |
| `tokenLifetime` | `once` / `10m` / `30m` / `1h` / `3h` / `6h` / `12h` / `1d` / `permanent` | `permanent` | token 自动轮换周期：`permanent` 永久有效仅手动 `token --rotate` 轮换（当前默认，**上架前人工切 `12h`**，见发布清单）；`once` 任一客户端登录成功后服务端立即轮换；时长档到期自动轮换并写回 `gateway.yml`。轮换统一不杀已保持会话，仅旧 token 登录与 R 刷新凭据失效 |
| `padding` | `off` / `4k` / `16k` | `off` | 帧填充：每帧密文长度取整到固定块，抹平长度/时序元数据 |
| `allowIps` | string[] | `[]` | IP 白名单：精确 IP 或 CIDR（IPv4/IPv6），作用于网关直接对端；空 = 允许所有 |
| `knownProxy` | string[] | `[]` | 可信中转代理 IP 列表：XFF 只信已知代理，登录退避/限流按真实来源键控（relay 必配） |
| `iterations` | integer | `600000` | PBKDF2-SHA256 迭代数（可配）；随机 token 模式实际取 100k 档（`PBKDF2_ITERATIONS_TOKEN`），自定义口令模式取本值（默认 600k），口令模式下限 300000（硬校验） |
| `controlPort` | integer 1–65535 / null | `null` | `127.0.0.1:<port>` 只读状态端点（供 `remote-my-dsh status` 取实时状态） |
| `audit` | object | `{maxBytes: 10485760, keep: 3}` | 审计轮转：`maxBytes` 单文件上限、`keep` 保留历史份数（1–10） |
| `maxBackoffMs` | integer | `300000` | 登录失败指数退避上限（ms） |

**自定义口令模式**：将 `token` 设为自定义口令时，PBKDF2 迭代数必须 ≥ 300000，否则网关启动与 CLI `enable` 一律拒绝（防误配把口令模式裸奔）；随机 32B token 无字典攻击面、不依赖拉伸，v9 起迭代档位降至 100k（`PBKDF2_ITERATIONS_TOKEN`）。注意自定义口令存在离线暴力面（录下 salt/challenge/proof 可离线试猜），600k 拉伸是缓解不是消除——默认随机 token 无此面。

**协议版本说明**：`PROTOCOL_VERSION = 2` 的实际隔离是算法/实现隔离（v2 使用 ChaCha20-Poly1305，v1 为历史 AES-GCM 实现），用于拒绝新旧实现互解；**帧头没有版本字段**，21B 帧头仍只有 `sessionId + dir + seq`。业务 payload 内的 `v: 1` 是业务信封版本，不能当作协议版本或帧头版本。

**场景模板**：仓库 `examples/` 下提供三份逐字段对齐 PLAN §7 的配置模板（内网直连 / 家庭 IPv6 / relay 中转），可直接复制修改。

## 安全边界（诚实声明）

**防（默认配置）：**

| 威胁 | 结论 |
|---|---|
| 被动嗅探/抓包/DPI/日志（用户内容与指令） | 防——数据面全 AEAD |
| 会话劫持（窃取明文 cookie） | 防（`crypto:on`）——静态资源 cookie 只是 presence gate，不承载有效数据面身份；数据面以 Ks/AEAD 持有即认证。`crypto:off` 为显式降级，cookie 即数据面身份 |
| 存储泄露（验证器/数据库） | 防——验证器 pepper 加密，无 pepper 不可登录（D2/D7） |
| 登录 proof 重放 | 防——challenge 一次性 + 60s TTL + 成功即作废（D2） |
| 密文重放/篡改 | 防——AEAD + 会话级 seq 窗口（跨重连延续） |
| 恢复链路重放（录制 resume/refresh 后重放） | 防（2026-08-20 加固）——resume 需一次性 challenge + main `Ks` AEAD proof（错误三态可区分，仅 `no-session` 才降级、其余 fail-closed 不清恢复材料）；refresh 的 `R` 绑定设备公钥（有 `Ks` 走 AEAD 控制层、无 `Ks` 走设备密钥证明，完整 `R` 不进 HTTP 明文 body）；R 消费/撤销随 registry 文件持久化，重启后重放仍被拒；无设备绑定的旧格式 R 一律拒绝（`R_NO_DEVICE`，客户端温和引导重新登录补绑） |
| 录流量 + 日后窃取 token/pepper 回解历史会话 | 防——ECDHE 前向保密（D17） |

**不防（诚实声明）：**

- **页面级主动 MITM（含"第二次起"）**：不防也不检测。明文 HTTP 下页面内任何验签/完整性检测代码可被在路攻击者连同整页一起替换，无证明力（v7 已否决 TOFU 类方案）；后果限于骗取本次输入的 token 与假 UI，数据面凭 Ks 绑定不可被冒用。**要防 = 开 TLS**（`tls: auto/path`）。
- **应用 XSS = 在线冒用会话**：Ks 在页面内存中，页面脚本可读；DSH 渲染 AI 输出，XSS 面真实，无法根治（TLS 也救不了）。**v9 起 Ks 为 JS 字节（Uint8Array），同源 XSS 可用且可偷**（比 v8 的"非导出 CryptoKey 可用不可偷"多一层离线盗取面，属 v9 换取"任意源可用"的明示降级）。缓解：默认 sessionStorage（离线盗取窗口缩到标签页存活期）+ 严格 CSP + Ks 最小作用域 + 引导脚本与数据面分离。
- **DoS（掐线/延迟）**：任何传输层都无法防，接受。网关侧协议层滥用已加固（波3 `282fd87`）：WS 帧长与分片累计上限、`/api/rpc` 帧头预鉴权（未知会话不读 body）、`/remote/resume` 与 `/remote/login-params` 限流、SessionManager 容量上限（1024 最老淘汰）。
- **relay 场景不配 `knownProxy`**：登录退避退化为会话维度，攻击者可无限换 sessionId 绕过退避（risk 16）——relay 模板已强制写明必配。
- **元数据泄露**：静态资产（公开代码）明文可见、密文长度与时序可见；请求路径不可见（D18）；`padding` 可进一步抹平长度/时序；字面"全量密文" = 开 TLS。

## tls: auto 自签说明

- 首次生成 2048-bit RSA 根 CA（10 年）+ 叶子证书对（1 年），存于 `<profile>/tls/`（`root-ca.pem` / `server-cert.pem` / `server-key.pem`）。
- **SAN 自动枚举**本机全部非内网 IPv4/IPv6 接口地址 + `127.0.0.1`/`::1` + `localhost` + 主机名。
- **换网络自动重签**：叶子到期或 SAN 不再覆盖当前地址时，下次启动/`remote-my-dsh ca` 自动重新生成（30 天续期宽限）。
- `remote-my-dsh ca` 导出根证书 PEM 与平台安装指引（Windows `certmgr.msc` / macOS 钥匙串"始终信任" / Linux `update-ca-certificates`）。安装后浏览器零告警，TLS 成为可验证层。
- **有固定域名**：自签证书不含域名 SAN，须用 `tls: <证书路径>` 配真证书（如 Let's Encrypt）。

## 审计与轮转

- **位置**：`<profile>/remote-audit.log`（JSONL 结构化日志）。
- **事件**：`login-ok` / `login-fail` / `ratelimit` / `session-create` / `session-close` / `rotate`（含 verifier-changed 轮换检测）/ `resume` / `frame-error` / `upgrade-reject` / `config-read` / `config-write` / `enable` / `token-rotate` / `token-disable` / `logout-all`。
- **轮转**：默认单文件 10MB 上限，超出轮转保留 3 份历史（`audit.maxBytes` / `audit.keep` 可配，keep 1–10）。
- **不记录**：token、proof、密文内容。

## 升级与回归

- **基线**：DSH `0.1.0-rc.6`（启动时 seam-probe 对对接面做最小断言，不兼容即 fail-loud 报"与 DSH <版本> 不兼容"，不静默降级）。
- **风险 19（内层 webServer 必须绑 127.0.0.1）**：网关是唯一网络入口、`/api` 信任围栏以回环 Host 为前提；若内层 webServer 被配置为 `0.0.0.0`，`/api/remote-my-dsh/*` 设置 API 会直接暴露到局域网。seam-probe 启动断言 `webServer.host === '127.0.0.1'`，不满足即 fail-loud 拒绝启动——文档明示，不要改内层监听地址。
- **对接面清单**（升级回归测试面）：① webServer 服务契约（`register`/`registerUpgrade`/`registerFallback`/`tapIndex`/`host`/`port`）② `/api` 围栏语义（Host/Origin/sec-fetch-site 匹配）③ `/api` 事件路径与 JSON 信封格式 ④ 客户端模块机制（`dsh.client` 声明、`__DSH_BOOT__` 引导图、`/plugins/<id>/client.js` 路由）⑤ webStartup 端口解析 ⑥ 插件安装流 ⑦ 设置插槽契约（`settings.section`）。
- **风险 18 残余边界（客户端模块加载失败网关侧不可感知）**：`client.js` 模块自身加载失败时网关侧无法感知——官方加载器时序为先于应用挂载，且没有客户端探针回传；升级 DSH 时按上面对接面清单第④条回归。
- **升级流程建议**：先 `remote-my-dsh status` 冒烟（看 seam-probe 结果）→ 跑四态回归（crypto on/off × tls off/path/auto）→ 端到端抓包验证。
- **恢复凭据升级说明（2026-08-20 加固）**：升级后旧的“记住此设备”R 若没有设备绑定，将被服务端拒绝（`R_NO_DEVICE`）；客户端优先用现有 `Ks` 恢复（新 resume proof 与升级兼容），仅当 `Ks` 失效时温和引导重新登录以绑定此设备，不会误删仍有效的恢复材料。已建立的在线会话不受影响。
- **热重载**（DSH 设置面板改动，尽量热生效）：端口 / TLS / crypto 改动重建网关监听器（失败自动回滚旧监听、不静默降级）；**crypto/TLS 切换杀全部会话**（客户端重新登录，属预期）；padding 对后续帧即时生效（不重建监听器，当前活动连接的帧填充不回溯）；会话策略对后续会话即时生效；`allowIps` / `knownProxy` / `iterations` / `audit` / `maxBackoffMs` 无需重建立即生效。CLI 改动则下次启动生效（token 类除外，见 CLI 一节）。

## 发布

- **本地安装为主**：`npm pack` tarball + `dsh plugin --profile web add <tgz>`，或本地目录 / file: 依赖。
- **npm publish**（需要时）：`name` 已是 `remote-my-dsh`（裸名，2026-08-21 全仓改名后定型，MIT LICENSE 随包）——npm 账号注册后直接 `npm publish` ① `npm run build` ② 确认 `files` 白名单只含 `lib`（`README.md`/`LICENSE`/`package.json` 自动包含；`examples/` 等仓库内容不随包发布，供仓库内参考）③ `npm publish`。

## 性能基准

v9 加密后端落地后的本机实测（`node scripts/bench.mjs` 一键复现，双引擎对比：node:crypto 原生 / noble 纯 JS；每项 3 次取中位数，不设硬指标）完整报告见 `benchmarks/BENCHMARK.md`。关键数字（本机开发机，AMD Ryzen 7 5700X，不代表低端设备）：

- **帧往返吞吐（数据面协议层，ChaCha20-Poly1305）**：1KB payload 单并发 64.7 µs/往返（node 原生）/ 25.6 µs（noble 纯 JS）；64KB 274.3 µs（node）/ 897.5 µs（noble）——均亚毫秒级，远低于典型局域网 RTT，内网场景无压力。小帧下 noble 纯 JS 反而更快（无 Promise/密钥对象往返开销），大帧下 node 原生快约 3 倍（OpenSSL 硬件加速）。
- **大文件分帧（64KB 块完整路径）**：64MB 全量分帧（1024 块 + b64/JSON）node 原生约 759.1 ms（84.3 MB/s）、noble 纯 JS 约 1433.9 ms（44.6 MB/s）；线缆膨胀率 1.33×（base64 4/3 为主体）。
- **开销占比（16MB 完整管线）**：b64/JSON 固定开销约 75%，AEAD（ChaCha 加解密）仅约 25%——数据面性能对算法选择不敏感。
- **PBKDF2 登录拉伸**：token 档 100k 在 noble 纯 JS（浏览器 worker）约 90 ms、网关 webcrypto 约 14 ms；口令档 600k 约 529 ms（noble）/ 78 ms（网关）。登录 KDF 已移入 Web Worker，主线程不冻结。
- **ChaCha vs AES-GCM 对比（同机历史基线）**：node 原生 1KB 单并发 64.65 µs ↔ v8 AES-GCM 104.61 µs、64MB 分帧 759.09 ms ↔ 759.10 ms——切换到 ChaCha20-Poly1305 无性能回归。

## 开发

```bash
npm run build       # tsc 编译 + 拷贝 web 资源 + 构建客户端/登录页/KDF worker bundle（esbuild）
npm test            # 全部用例：协议 / 双引擎一致性 / 登录 / 限流 / 会话 / 安全加固 / API parity / 端到端
npm run test:protocol   # 仅协议用例
```

目录结构：

```
src/
  index.ts           # Cordis 插件入口：seam-probe、配置引导、网关监听器、热重载、设置 API
  config.ts          # gateway.yml schema（schemastery）与校验、默认值、文件 I/O、KDF 档位接线
  protocol/core.js   # 协议核心：帧格式/PBKDF2/HKDF/ECDH 原语（引擎无关）
  protocol/engines/  # v9 双引擎：node-engine（node:crypto 原生）/ browser-engine（noble 纯 JS）
                         # node:crypto：ChaCha20-Poly1305=OpenSSL 原生，PBKDF2/HKDF/P-256 ECDH=Node 内置 WebCrypto
                         # browser：@noble/ciphers/@noble/hashes/@noble/curves 纯 JS；engine.test.js 验证逐字节一致
  auth/              # 验证器（pepper 加密存储）、challenge、登录处理、限流、审计
  session/manager.ts # 会话：方向子密钥、seq 窗口、24h 轮换、验证器指纹监视
  server/            # TLS/自签、反代与数据面解密、WS 升级拦截、seam-probe
  web/               # 登录页（DSH 设计令牌、明暗主题、zh/en、login.bundle、KDF login-worker）
  client/            # 客户端模块（数据面包装 + 设置面板）
  cli/               # remote-my-dsh 伴侣二进制
tests/               # 协议/引擎/登录/限流/会话/TLS/配置/安全加固（security）/端到端测试
scripts/             # 构建（build-client/build-login/build-worker/copy-web）与性能基准 bench.mjs
examples/            # 场景配置模板（内网直连 / 家庭 IPv6 / relay 中转）
benchmarks/          # 性能基准报告（BENCHMARK.md，v9 双引擎复测）
```

> 代码结构拆分与重构方案见 `archive/拆分方案.md`——`src/client/transport.ts`、`src/index.ts`、`src/server/proxy.ts`、`src/client/index.ts` 与 `tests/integration.test.js` 五个大文件的拆分批次 A/B 已全部执行完毕（2026-08-18，总审查通过、行为零变化，全量 `npm test` 211/211；执行记录见 `CHANGELOG.md`）。客户端去冗余重构随后合并了 `fetch-wrapper.ts` 的请求元数据组装、`panel.ts` 的刷新请求、`transport.ts` 的配置缓存和 `ws-wrapper.ts` 的终止清理辅助逻辑，均保持原有 fail-closed、取消保护、协议与事件语义不变；该批次同样通过全量测试、协议测试、构建和 84 文件打包冒烟验证。
