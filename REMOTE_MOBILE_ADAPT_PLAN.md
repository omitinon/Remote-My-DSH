# REMOTE_MOBILE_ADAPT_PLAN — 远程手机竖屏适配层

> 状态：**方案设计 + 深度研究完成（未实现）**。2026-08-18 用户拍板"先做全局缩放观察效果，再决定要不要深入微调；缩放方式用自适应等比缩放；做成可配置开关"。2026-08-19 对 DSH rc.7 真实 bundle、网关配置下发链路、浏览器实测（390px 竖屏）完成深度研究，本版据此修正设计；实现仍待用户批准。
> 本文档只记录设计事实与困境，不写死后续步骤（用户可随时调整方向）。

## 1. 背景与动机

用户日常通过手机远程操作 DSH，希望竖屏下能显示更多内容、更好操作。核心诉求是**调整 DSH 网页的渲染比例**（如检测到竖屏时按比例缩放）。

## 2. 现状调研结论（2026-08-18 初查 + 2026-08-19 基于 rc.7 真实 bundle 复核与浏览器实测）

### 2.1 渲染架构：原样透传，无渲染干预

- 加密数据面（`/api/rpc` AEAD）解密后，HTML/JS/CSS 由 `src/client/transport.ts:657 rebuildResponse` **原封不动**重建为浏览器 `Response`，交给浏览器引擎渲染。
- 网关 `src/server/proxy.ts` 明文侧对 HTML **原样透传、不改一个字节**，无 inject、无 CSS 注入、无 DOM 改写。
- 结论：远程看到的就是 DSH 官方 UI，和本机 `127.0.0.1:3080` 打开**完全一样**，只是中间多一层加密通道。
- 2026-08-19 复核：本机 DSH 已升级 `0.1.0-rc.7`（`D:\npm-global\node_modules\@deepseek-ai\dsh`），web 前端为 `dsh-web-frontend/dist/`，入口 `index.html`（标准 viewport `width=device-width, initial-scale=1`，`#root` 单挂载点），CSS `index-CSGf6Qzd.css`（67 KB），JS `index-C-1AiF3k.js`（443 KB）。复核结论与原调研一致（见 §2.2）。

### 2.2 DSH 官方 UI 没有移动端适配

- **CSS 无任何宽度断点**：`dsh-web-frontend/dist/assets/index-CSGf6Qzd.css` 只有 `prefers-reduced-motion` 和 `pointer:coarse` 两条媒体查询，**没有 `max-width`/`min-width`**。2026-08-19 复核：全 CSS 仅 `@media(pointer:coarse)`（只让一个轮播箭头按钮 `opacity:1`）和 `@media(prefers-reduced-motion:reduce)`；`dsh-client-ui-theme` 的 `design-platform.css`（19 KB）同样 0 条媒体查询、0 个宽度断点。
- **JS 无窄屏布局逻辑**：无 `matchMedia`（主 bundle 里 `matchMedia` 字符串 0 次出现）、无 orientation 切换、无 mobile 分支；`innerWidth` 只用于弹层定位计算（3 处，均为 tooltip/portal 防溢出视口）。PROJECT.md 里"官方窄屏处理在 JS（侧边栏 1024px 收窄）"的说法**实际不成立**——官方基本没处理。
- **布局是弹性的但只到一定限度**：主容器用 `width:100%`、`min-width:0` 等弹性写法，能随视口收缩；弹层用 `width:min(440px,100%)`（confirmation）/ `min(380px,100%)` 自适应，图片 `max-width:min(100%,1600px)`。但字号、间距、触控目标（36-44px）都是桌面设计。
- **触屏处理近乎为零**：`pointer:coarse` 只改一个箭头按钮，无 hover 区放大、无触控目标放大。
- **viewport 是标准的**：`width=device-width, initial-scale=1`，未锁缩放。
- **2026-08-19 浏览器实测**（本机 DSH，IAB 控制台）：把视口从 1280×720 改成 390×844（iPhone 竖屏），DOM 结构**完全不变**——侧边栏（"新建会话"/"收起侧边栏"/会话树）、顶部 banner 导航、消息区、2 个 textbox（搜索 + 输入）全部保留，无折叠、无重排、无横向滚动容器新增。即"缩小版桌面布局"而非移动布局，且侧边栏依然占位。
- 结论：手机竖屏打开 DSH = 缩小版桌面布局，能用但体验差。官方没有移动布局，唯一的调整手段就是**远程注入缩放 + 布局微调**。

### 2.2a 2026-08-19 补充：设计令牌与弹层结构（阶段二微调的基础）

- 设计令牌：`--dsw-*` 是 alias 变量（颜色/字体/阴影），`--dsl-*` 是布局半径/行高。字号是固定的 14/16/18/20px 系列（`--dsw-font-*`），非响应式。可微调变量包括 `--dsw-font-*`、`--dsl-web-radius`、各 `--dsl-*-radius`。
- `position:fixed` 共 11 处，都是弹层类：`_portal`（z-index 1100）、hovercard（z-100）、modal `_root`（z-1000，flex 居中）、onboarding overlay（z-1100）、banner（z-100）、tooltip bubble（z-100）、toast（z-1100，top:120px left:50%）、mask（z-1000）、backdrop（z-1000）、copy anchor、close 按钮。`zoom` 对这些元素的定位影响是阶段一主要观察项（见 §6）。

### 2.3 网关已有的可复用链路

- **客户端 bundle**（`src/client/`）是网关注入 DSH 宿主 UI 的模块：
  - 模块求值期（`index.ts:78-80`）就调用 `installDataPlaneWrapper()`；注入 CSS 用 `injectStyles()`（`index.ts:47-70`，`<style data-plugin data-plugin-css>` 标签，`dsh-remote-` 前缀防冲突）。
  - `random-uuid-shim.ts` 必须保持第一个 import 约束（`index.ts:31`）。
- **配置下发链路（2026-08-19 复核修正）**：`src/config.ts` 定义字段 → `GET /api/remote-gateway/config` 全量下发 `{ ok, config }` → 客户端 `syncConfig`（`panel.ts:325-334`）消费。
  - **关键修正 1**：该 API 挂在内层 webServer 的 prefix `/api/remote-gateway`（`index.ts:623-629`）。**远程（有网关 session）也可读**——客户端 `fetchJson` 用被 `wrapFetch` 包装的全局 fetch，`/api/remote-gateway/*` 属 `/api/*` 走 AEAD 帧 → 网关 `/api/rpc` 解密 → 内层 settings-api。远程下 PUT/POST 被 `index.ts:428-431` 拒绝（`remote-mutations-disabled`），**GET 始终可达**。
  - **关键修正 2**：方案初稿说"照抄 padding 链路（config → syncConfig 消费）"不准确——`syncConfig` 只在**本地设置面板**（RemoteAccessPanel）里调用，而远程模式（有网关 session）面板不注册（`index.ts:116-117`）。因此 mobile-adapt 需要**在客户端 bundle 里独立发起一次 config 读取**（用被包装的 fetch，模块求值/apply 后异步 GET），而不是依赖设置面板。
  - **关键修正 3**：`window.__DSH_REMOTE__`（transport.ts:66-70 读取）是**历史死代码**——当前代码只在 transport.ts 里读它，全仓库无任何写入点，build-client 也不注入。不能依赖它下发 mobileAdapt。
- **测试模式**：`tests/transport.test.js` / `tests/randomuuid-shim.test.js` 用 esbuild 打包 + `node:vm` 新 realm 手工 mock 浏览器全局（无 jsdom）。`tests/mobile-adapt.test.js` 可仿照。

## 3. 设计方案（分阶段）

### 阶段一：全局自适应等比缩放（本次拍板范围）

在客户端 bundle 注入一段**远程专属**适配层，检测竖屏/窄屏后给 `<html>` 加类 + 应用 `zoom` 等比缩放，退出时恢复。

| 手段 | 作用 | 风险 |
|---|---|---|
| `document.documentElement.style.zoom = innerWidth / DESIGN_WIDTH` | 桌面布局等比缩放填入屏宽，显示更多内容 | 低（CSS 层） |
| 注入媒体查询微调 `--dsl-*` / `--dsw-*` 设计令牌（字号、间距） | 缩放后内容依然可读、按钮可点 | 低，但需摸清 DSH 变量 |
| 可选：侧边栏/弹层竖屏时收窄或悬浮 | 更接近移动体验 | 中，需观察官方 DOM |

**缩放方式（用户拍板：自适应等比缩放）**：
- 设一个目标设计宽度 `DESIGN_WIDTH = 1280`（桌面基准，可配置）。
- 竖屏/窄屏时 `zoom = clamp(innerWidth / DESIGN_WIDTH, 0.5, 1.0)`，让桌面布局等比缩放填满屏宽。
- 不同屏宽自适应，不是固定档位。

**应用时机（2026-08-19 研究补充）**：
- 客户端 bundle 在模块求值期**无法同步拿到配置**（`mobileAdapt` 是异步 GET）。可行方案：
  1. **异步读配置 + 即时应用**：模块求值/apply 后用被包装的 fetch 发 `GET /api/remote-gateway/config`，拿到 `config.mobileAdapt` 后调用 `installMobileAdapt()`。有 session 时读得到；无 session（本机直连）读取可能 401，按 `auto` 语义跳过（本机不缩放）。
  2. 模块求值期先用 `injectedConfig()` 兜底（若未来网关注入 `__DSH_REMOTE__` 则可同步拿到）；当前 `__DSH_REMOTE__` 是死代码，此项仅作兼容位。
- 缩放本身是 CSS 层操作，`<style>` 注入可以模块求值期先做（无副作用），缩放应用等配置到达后执行。

**开关配置（用户拍板：可配置开关）**：
- `gateway.yml` 加 `mobileAdapt: 'off' | 'auto' | 'on'`（默认 `'auto'`）。
  - `'off'`：彻底关闭。
  - `'auto'`（推荐默认）：仅远程访问（有网关 session）时启用。
  - `'on'`：强制启用。
- 照抄 padding 的 5 步链路（`src/config.ts` → config API → 客户端异步读取 → 客户端行为），但**读取方从设置面板改为客户端 bundle 独立读取**（见 §2.3 关键修正 2）。

### 阶段二：局部微调（观察阶段一效果后再定）

- 根据阶段一在真实手机上的观察，确定需要微调的具体组件（侧边栏、输入区、弹层等）。
- 再按用户早期选项"CSS + JS 布局干预"深入，届时以观察结果决定。

## 4. 实现清单（阶段一，待用户批准后执行）

1. **`src/config.ts`**：`GatewayConfig` 加 `mobileAdapt` 字段 + `defaultConfig()` + `GatewaySchema`（union off/auto/on）+ `validateConfig()` 值域校验。此字段会自动随 `GET /api/remote-gateway/config` 下发（§2.3 关键修正 1），无需改 settings-api。
2. **新增 `src/client/mobile-adapt.ts`**：导出 `installMobileAdapt(enabled)`；竖屏检测用 `matchMedia('(orientation: portrait)')` + `resize`/`orientationchange` 监听，`innerWidth < 768` 兜底；注入 `<style>`（复用 `data-plugin` 模式）+ `<html class="dsh-remote-mobile">` + `zoom`；防抖处理 resize。
3. **`src/client/index.ts`**：import `installMobileAdapt`（放在 shim 之后）；**模块求值期/apply 后用被包装的 fetch 异步 `GET /api/remote-gateway/config`**，读到 `config.mobileAdapt` 后调用 `installMobileAdapt(...)`；`auto` 语义 = 有网关 session 才缩放（无 session 时本机直连不缩放）。不依赖设置面板 syncConfig（§2.3 关键修正 2），不依赖 `__DSH_REMOTE__`（§2.3 关键修正 3，仅留作兼容位）。
4. **设置面板**：`formFromConfig` 加 `mobileAdapt`；面板加下拉/开关（off/auto/on）；zh/en 词典补文案。设置面板只在本地（无 session）可见，用于配置开关本身。
5. **新增 `tests/mobile-adapt.test.js`**（仿 transport.test.js 的 vm harness）：off 无副作用、竖屏注入 style+类+正确 zoom、退出竖屏恢复、innerWidth 变化自适应、监听挂载/移除正确。
6. **构建 + 打包**：`npm run build` → `npm test` 全量回归 → 打 tgz 装进 profile → 更新 gateway.yml → 重启 DSH 验证。
7. **文档**：README.md 配置字段表加 mobileAdapt；本文档回填实现结果。

## 5. 边界（不做的事）

- **不**改 DSH 官方 bundle、不注入内层 HTML、不碰协议/加密/反代。
- **不**改 `rebuildResponse` 注入 HTML（会污染内层 DSH，违反安全边界）。
- **不**做阶段二的具体组件深布局干预，除非用户看了阶段一效果后要求。
- 缩放用 CSS `zoom` 而非改 viewport meta（避免锁缩放等副作用）。
- 适配层只对**远程访问**生效，本机 `127.0.0.1` 直连不受影响。

## 6. 风险与观察项

- DSH 官方 DOM 的 `position: fixed` 弹层共 11 处（portal/hovercard/modal/toast/tooltip/mask/backdrop/banner/onboarding/copy anchor/close 按钮，§2.2a）。`zoom` 对 `position: fixed` 的定位影响是**阶段一最主要观察项**：
  - `zoom` 缩放时，`window.innerWidth`/`innerHeight`（未缩放布局视口）与 `getBoundingClientRect()`（缩放后视觉值）不一致。DSH 官方用 `innerWidth` 做弹层防溢出定位（§2.2 的 3 处 innerWidth），在 zoom 下可能定位不准（弹层偏移/溢出）。需在真机验证 toast/hovercard/modal 表现。
  - `position: fixed` 元素在 `zoom < 1` 时可能不再相对视觉视口固定。可考虑把 `zoom` 应用在 `<html>` 而 fixed 元素的行为差异作为观察项；若固定定位明显异常，备选 `transform: scale()`（但会破坏 `position: fixed` 语义，需权衡）或对 fixed 弹层单独恢复（阶段二）。
- 触控目标：DSH 字号 14-20px、按钮 36-44px 是桌面设计。`zoom=0.5` 后触控目标约减半到 18-22px 视觉尺寸，可能难点。这是"缩放"方案的固有代价，真机验证后决定是否阶段二补 `pointer:coarse` 目标放大。
- `zoom` 在少数 WebView 的行为差异——用 `innerWidth` 基准的自适应，绝大多数现代移动浏览器支持良好。
- 阶段一效果是"缩小版桌面布局"，不是"移动原生布局"——预期管理：先看能否接受，再决定阶段二深度。
- 浏览器实测确认：390px 竖屏下 DSH 侧边栏不折叠、控件齐全，正是"缩小版桌面布局"；缩放后可显示更多内容，但需真机确认是否"能看但太小"。
