# REMOTE_MOBILE_ADAPT_PLAN — 远程手机竖屏适配层

> 状态：**阶段一 + 阶段二已实现并部署，缩放机制存在方向性困境、已暂停实现**（2026-08-20）。阶段一（阶梯缩放 + mobileAdapt 开关）与阶段二（侧边栏 overlay / 设置导航图标条 / 统计栏精简）均已实现、`npm test` 全绿、打 tgz 装入 profile 并重启 DSH。真机反馈后两处调整见 §4.2（统计栏点击改为上方展示框、设置页再 zoom 0.8）。真机进一步反馈"zoom 只是整体变小、一屏信息量不变"→ 根因与方向决策见 **§4.3 缩放机制困境**（用户拍板：先试密度缩放，不行再与视口放大结合，始终只改适配视图不动电脑视图；已暂停实现）。2026-08-18 用户拍板"先做全局缩放观察效果，再决定要不要深入微调；缩放方式用自适应等比缩放；做成可配置开关"；2026-08-19 完成深度研究（rc.7 真实 bundle、网关配置下发链路、浏览器实测）与**小步视觉验证（用户拍板缩放 0.8 总体合适）**。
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
- **2026-08-19 浏览器实测**（本机 DSH，IAB 控制台）：
  - **侧边栏随宽度自动收起/展开**（JS 基于窗口宽度判断，非 CSS 断点）：顶层视口 390px 时侧边栏按钮为"打开侧边栏"（收起态），1280px 时"收起侧边栏"（展开态），恢复桌面自动展开。**注意**：初期"390px 下侧边栏不折叠"的观察是错的（改视口后读 snapshot 太快，读到的是改宽前的缓存）——实际 DSH 在窄屏会收起侧边栏，手机竖屏打开时主内容区是全宽的，这是唯一带窄屏响应的部分。
  - 窄屏（390px）下顶部 banner 导航、消息区、输入框（搜索 + 消息）全部保留，布局弹性收缩。即"缩小版桌面布局"，非移动原生布局。
- 结论：手机竖屏打开 DSH = 缩小版桌面布局（侧边栏已自动收起，主内容全宽），能用但体验差（字小、按钮小、内容挤）。官方没有真正的移动布局，调整手段就是**远程注入缩放 + 布局微调**。

### 2.2b 2026-08-19 小步视觉验证（用户拍板缩放 0.8）

- **验证手法**：IAB 浏览器 evaluate 只读无法注入 zoom，改用**本地临时页面（127.0.0.1:3456）+ iframe 嵌入本机 DSH + CSS `transform:scale(z)`** 模拟 mobileAdapt 的 zoom（逻辑视口 = 手机宽/z，等比缩到手机宽显示；等价于 `zoom=z`）。DSH 响应头无 X-Frame-Options，可被 iframe 嵌入；模拟不污染运行中的 DSH。
- **结论（用户拍板）**：对比缩放 0.75 / 0.85 / 0.8 三档，以及 16:9（360×640）/ 18:9（360×720）/ 20:9（360×800）三比例×0.8 后，**缩放 0.8 总体合适**——内容密度与字/按钮可读性的平衡点。
- 0.8 语义：手机宽 360-390px 时逻辑视口 ≈ 450-490px 宽，桌面布局按此渲染后等比缩小显示，一屏信息量明显多于无缩放。
- 待定：正式实现时的缩放公式与 0.8 的关系（固定 0.8 档，还是按 `clamp(innerWidth/DESIGN_WIDTH, 0.5, 1.0)` 且让常见手机宽度落在 0.8 附近——需实现时再定，用户可再拍板）。

### 2.2a 2026-08-19 补充：设计令牌与弹层结构（阶段二微调的基础）

- 设计令牌：`--dsw-*` 是 alias 变量（颜色/字体/阴影），`--dsl-*` 是布局半径/行高。字号是固定的 14/16/18/20px 系列（`--dsw-font-*`），非响应式。可微调变量包括 `--dsw-font-*`、`--dsl-web-radius`、各 `--dsl-*-radius`。
- `position:fixed` 共 11 处，都是弹层类：`_portal`（z-index 1100）、hovercard（z-100）、modal `_root`（z-1000，flex 居中）、onboarding overlay（z-1100）、banner（z-100）、tooltip bubble（z-100）、toast（z-1100，top:120px left:50%）、mask（z-1000）、backdrop（z-1000）、copy anchor、close 按钮。`zoom` 对这些元素的定位影响是阶段一主要观察项（见 §6）。

### 2.3 网关已有的可复用链路

- **客户端 bundle**（`src/client/`）是网关注入 DSH 宿主 UI 的模块：
  - 模块求值期（`index.ts:78-80`）就调用 `installDataPlaneWrapper()`；注入 CSS 用 `injectStyles()`（`index.ts:47-70`，`<style data-plugin data-plugin-css>` 标签，`remote-my-dsh-` 前缀防冲突）。
  - `random-uuid-shim.ts` 必须保持第一个 import 约束（`index.ts:31`）。
- **配置下发链路（2026-08-19 复核修正）**：`src/config.ts` 定义字段 → `GET /api/remote-my-dsh/config` 全量下发 `{ ok, config }` → 客户端 `syncConfig`（`panel.ts:325-334`）消费。
  - **关键修正 1**：该 API 挂在内层 webServer 的 prefix `/api/remote-my-dsh`（`index.ts:623-629`）。**远程（有网关 session）也可读**——客户端 `fetchJson` 用被 `wrapFetch` 包装的全局 fetch，`/api/remote-my-dsh/*` 属 `/api/*` 走 AEAD 帧 → 网关 `/api/rpc` 解密 → 内层 settings-api。远程下 PUT/POST 被 `index.ts:428-431` 拒绝（`remote-mutations-disabled`），**GET 始终可达**。
  - **关键修正 2**：方案初稿说"照抄 padding 链路（config → syncConfig 消费）"不准确——`syncConfig` 只在**本地设置面板**（RemoteAccessPanel）里调用，而远程模式（有网关 session）面板不注册（`index.ts:116-117`）。因此 mobile-adapt 需要**在客户端 bundle 里独立发起一次 config 读取**（用被包装的 fetch，模块求值/apply 后异步 GET），而不是依赖设置面板。
  - **关键修正 3**：`window.__REMOTE_MY_DSH__`（transport.ts:66-70 读取）是**历史死代码**——当前代码只在 transport.ts 里读它，全仓库无任何写入点，build-client 也不注入。不能依赖它下发 mobileAdapt。
- **测试模式**：`tests/transport.test.js` / `tests/randomuuid-shim.test.js` 用 esbuild 打包 + `node:vm` 新 realm 手工 mock 浏览器全局（无 jsdom）。`tests/mobile-adapt.test.js` 可仿照。

## 3. 设计方案（分阶段）

### 阶段一：全局自适应等比缩放（本次拍板范围）

在客户端 bundle 注入一段**远程专属**适配层，检测竖屏/窄屏后给 `<html>` 加类 + 应用 `zoom` 等比缩放，退出时恢复。

| 手段 | 作用 | 风险 |
|---|---|---|
| `document.documentElement.style.zoom = innerWidth / DESIGN_WIDTH` | 桌面布局等比缩放填入屏宽，显示更多内容 | 低（CSS 层） |
| 注入媒体查询微调 `--dsl-*` / `--dsw-*` 设计令牌（字号、间距） | 缩放后内容依然可读、按钮可点 | 低，但需摸清 DSH 变量 |
| 可选：侧边栏/弹层竖屏时收窄或悬浮 | 更接近移动体验 | 中，需观察官方 DOM |

**缩放方式（2026-08-19 三轮迭代后用户拍板：阶梯缩放，按屏幕宽度分档）**：
- 用户核心诉求（2026-08-19 明确）：安卓分密度档位（XHDPI/XXHDPI/XXXHDPI）的本意是让**同一份内容在不同物理分辨率下物理观感大小基本一致**——DPI 只影响"每个 CSS 像素物理多大"，不影响布局挤不挤。真实体验由 **CSS 视口宽度**决定，而非 DPI。
- **阶梯缩放（用户拍板）**：显示尺寸跟随真机设备（CSS 视口 540/360/270 等，异宽），缩放按屏宽分档——屏越窄、内容越密集，zoom 越小，把逻辑布局拉宽塞进更多内容：
  - `XHDPI`（CSS 宽 ~540）→ **0.9**
  - `XXHDPI`（CSS 宽 ~360，用户手机 DPI 440 落此档附近）→ **0.8**（视觉验证拍板的基准档）
  - `XXXHDPI`（CSS 宽 ~270）→ **0.7**
- 不再是初稿的连续公式 `clamp(innerWidth/DESIGN_WIDTH, 0.5, 1.0)`；改为**按 `innerWidth` 区间分档**。档位阈值与各档 zoom 值为 v1 初值，真机验证后可调。
- 视觉验证背景（用户拍板 0.8）：对比 0.75/0.85/0.8 三档 + 16:9/18:9/20:9 三比例后，**0.8 为平衡点**；360-390px 宽手机逻辑视口 ≈ 450-490px。
- **模拟方式修正（2026-08-19）**：面板需按真机 CSS 视口尺寸显示（异宽），缩放按档位；不能把面板画成同宽（失真的"又小又挤"），也不能物理同宽（夸大字号差异）。

**应用时机（2026-08-19 研究补充）**：
- 客户端 bundle 在模块求值期**无法同步拿到配置**（`mobileAdapt` 是异步 GET）。可行方案：
  1. **异步读配置 + 即时应用**：模块求值/apply 后用被包装的 fetch 发 `GET /api/remote-my-dsh/config`，拿到 `config.mobileAdapt` 后调用 `installMobileAdapt()`。有 session 时读得到；无 session（本机直连）读取可能 401，按 `auto` 语义跳过（本机不缩放）。
  2. 模块求值期先用 `injectedConfig()` 兜底（若未来网关注入 `__REMOTE_MY_DSH__` 则可同步拿到）；当前 `__REMOTE_MY_DSH__` 是死代码，此项仅作兼容位。
- 缩放本身是 CSS 层操作，`<style>` 注入可以模块求值期先做（无副作用），缩放应用等配置到达后执行。

**开关配置（用户拍板：可配置开关）**：
- `gateway.yml` 加 `mobileAdapt: 'off' | 'auto' | 'on'`（默认 `'auto'`）。
  - `'off'`：彻底关闭。
  - `'auto'`（推荐默认）：仅远程访问（有网关 session）时启用。
  - `'on'`：强制启用。
- 照抄 padding 的 5 步链路（`src/config.ts` → config API → 客户端异步读取 → 客户端行为），但**读取方从设置面板改为客户端 bundle 独立读取**（见 §2.3 关键修正 2）。

### 阶段二：局部微调（2026-08-19 已收集三个具体诉求，均已确认结构与方案思路）

2026-08-19 用户在真实手机竖屏下观察后提出三个具体微调诉求，均已确认结构可行性（注入 CSS + 最小 JS，与阶段一同一 `html.remote-my-dsh-mobile` 类作用域，且必须遵循 §3.1 优雅注入原则）。

**微调 1：侧边栏 overlay 化（2026-08-19 浏览器实测确认结构，研究完成）**
- 诉求：手机竖屏打开侧边栏，对话被横向挤压到一排只能放两个字。希望侧边栏从"推开对话"（push）改成"浮层叠上"（overlay）：对话保持全宽不位移、侧边栏像抽屉叠上去、盖住对话（**不避让**，用户明确选择）、遮罩点击关闭。
- 根源（Sub Agent 从真实插件源码验证 + 主 Agent 2026-08-19 实测确认）：侧边栏是独立运行时插件（`dsh-client-ui-layout`/`dsh-client-ui-sidebar`/`dsh-client-ui-workspace`，类前缀 `pI_x6G_`/`hHd-Xa_`/`qDHVXG_`）。主布局 `.pI_x6G_frame` 是 grid 三列，`gridTemplateColumns` React 内联样式动态计算。**实测**：390px 视口展开态 = `grid-template-columns: 280px minmax(0px, 1fr) 0px`（对话仅 110px），收起态 `data-sidebar-collapsed="true"` 属性存在、展开态属性消失；`.pI_x6G_sidebarCol` 无内联样式；toggle 按钮 `.hHd-Xa_toggle`，`aria-label` 收起态="打开侧边栏"/展开态="收起侧边栏"。
- 方案（可能）：
  - **对话全宽**：`html.remote-my-dsh-mobile .pI_x6G_frame:not([data-sidebar-collapsed]) { grid-template-columns: 0px minmax(0,1fr) 0px !important; }`（`!important` 覆盖 React 内联样式，恒胜）。
  - **侧边栏变浮层**：`.pI_x6G_sidebarCol` 改 `position:absolute; left:0; top:0; bottom:0; width:min(280px,84vw); z-index:30; box-shadow...`（frame 是 `position:relative` 定位基准）。
  - **遮罩**（JS 创建）：`.remote-my-dsh-sidebar-mask`，`position:absolute; inset:0; z-index:25; background:rgba(0,0,0,.35)`，点击时 `document.querySelector('.hHd-Xa_toggle')?.click()` 走官方 toggle 路径（翻转 layout store，不破坏 DSH 状态）。
  - **生效条件**：`html.remote-my-dsh-mobile` + `:not([data-sidebar-collapsed])`（rail 态 56px 窄栏和桌面宽屏完全不受影响）。
- 关键钩子：frame 上的 `data-sidebar-collapsed` 属性（收起=存在、展开=不存在）是比 hash 类更稳定的锚点。
- 风险：DSH 升级导致 hash 类名变化 → 选择器静默失效、自动回退官方 push 布局（fail-safe，不破坏功能）。缓解：类名收敛到 mobile-adapt 顶部常量映射表单点更新；注入时检测 `.pI_x6G_frame` 不存在则跳过。弹层（z-index 1000+）高于浮层（30），不受影响。

**微调 2：设置页导航收窄成图标条（结构已确认 2026-08-19 浏览器实测）**
- 诉求：设置页（dialog）左侧导航（通用设置/模型/插件/Agent 预设/远程访问）在手机竖屏占太多宽度，右侧设置项被挤得很窄。希望导航收窄成只显示图标，手指放上去/选中才展开完整名字。
- 结构（浏览器实测）：设置是 dialog，容器 `VOzbGW_panel`，左侧导航 `VOzbGW_nav`。**实测补充**：5 个 `VOzbGW_navCell` 都是 **BUTTON**，每个内含 `<svg class="VOzbGW_navIcon" width=16 height=16>` + 文本节点（如"通用设置"），选中加 `VOzbGW_active`。"远程访问"项仅本机直连可见（远程自动隐藏，符合预期）。
- 方案思路（可能）：窄屏下把 `VOzbGW_nav` 收窄成图标条（约 48-56px），`VOzbGW_navCell` 文字标签默认隐藏只留 `VOzbGW_navIcon`、hover/选中展开。图标是 16px SVG（`VOzbGW_navIcon`），文字是直接文本节点（可用 `font-size:0` + 伪元素或隐藏文字节点方式实现；注意不能破坏 BUTTON 的点击区域与可访问性）。与微调 1 同思路（窄屏压缩导航、让位内容）。

**微调 3：底部显示栏精简（结构已确认，方案思路已定）**
- 诉求：会话底部（输入框下方）的统计汇总栏在完整范围显示：
  `10 轮 · 19 步| LLM 9m28s · 工具调用 7.3s| 首 token 平均 2.3s · 94 tok/s| 缓存命中 94%| 输入 624K tok · 输出 49.5K tok`
  手机窄屏下被截断（只显示到"首 token"）。用户希望**精简**为紧凑格式（用户认可映射、**中间不留空格**）：
  `10/19|9m28s|94t/s|命中94%|624K/49.5K`
  并且**手指放上去或点开时显示完整内容**（触屏无 hover，点击切换精简↔完整；桌面 hover 也能展开完整）。
- 结构（浏览器实测 2026-08-19）：这条栏属于一个详情面板（`uV2eYG_root` 整体，`ydkMvW_header` 头部 + `ydkMvW_body` 正文），**汇总栏容器是 `FJxK0a_root`**（可稳定定位）。**实测补充**：`FJxK0a_root` 的直接子元素是**数据段与 `|` 分隔符交替**（`10 轮 · 19 步`、`|`、`LLM 9m28s · 工具调用 7.3s`、`|`、`首 token 平均 2.3s · 94 tok/s`、`|`、`缓存命中 94%`、`|`、`输入 624K tok · 输出 49.5K tok`）——实现时**保留 `|` 分隔符元素不动，只改写数据段文本**，这样紧凑格式恰好是 `10/19|9m28s|94t/s|命中94%|624K/49.5K`（无空格）。在 390px 下从"首 token"处截断（容器溢出截断）。
- 方案思路（可能）：
  - **文案精简需改 DOM 文本 → 必须 JS**（纯 CSS 无法改文案）。默认态遍历 `FJxK0a_root` 子元素按映射改写为紧凑格式；点击/hover 切换恢复完整文本（原始文本可在注入时缓存，或用 data 属性保存）。
  - **紧凑格式映射**（用户已认可）：`10 轮 · 19 步`→`10/19`；`LLM 9m28s · 工具调用 7.3s`→`9m28s`；`首 token 平均 2.3s · 94 tok/s`→`94t/s`；`缓存命中 94%`→`命中94%`；`输入 624K tok · 输出 49.5K tok`→`624K/49.5K`。**分隔用 `|` 且不带空格**。
  - 次要：若文案精简后仍超宽，可叠加 CSS 缩小该容器字号/间距（备选，不优先）。
  - 交互：`click` 切换精简↔完整（触屏）；`mouseenter/leave`（桌面 hover）展开/收起。需确认触屏下"点开"不与 DSH 该面板自身的展开逻辑冲突（该面板已有"详情/关闭详情"按钮，交互归属需实现时验证）。

### 3.1 优雅注入/降级原则（2026-08-19 用户要求：版本更新后尽量适配）

所有阶段二微调共享同一注入层（`mobile-adapt.ts`），必须优雅覆盖/注入、可降级：

1. **注入前探测**：挂载时检查目标锚点（如 `.FJxK0a_root`、`.pI_x6G_frame`）是否存在；不存在则**跳过该功能**并打印一次警告，不影响其他微调。
2. **失效自动回退**：DSH 升级导致 hash 类名变化 → 探测失败 → 该微调静默不生效，DSH 保持官方布局，**功能零破坏**（fail-safe）。
3. **锚点分层**：
   - 第一优先：稳定的 DOM 属性/语义锚点（如 `data-sidebar-collapsed`、`role="dialog"`）——比 hash 类抗升级。
   - 第二优先：hash 类名（`FJxK0a_root`、`pI_x6G_`、`hHd-Xa_`、`qDHVXG_`、`VOzbGW_`、`ydkMvW_`、`uV2eYG_`）——当前版本锚点，升级可能变。
   - 探测失败即回退，不做硬编码假设。
4. **集中管理**：所有 hash 类名收敛到 `mobile-adapt.ts` 顶部**常量映射表**（`SEL = { statsBar: '.FJxK0a_root', frame: '.pI_x6G_frame', ... }`），DSH 升级后**单点更新**。
5. **版本检测**：注入时读 DSH 版本（或检测锚点集合），版本不匹配/锚点缺失时打印一次警告，明确"该适配层未生效"，便于排障。

**其余候选（待用户确认优先级）**：输入区/消息框、顶部 banner 导航、字号整体（`--dsw-font-*`）、弹层内部、触控目标统一放大（44px+）。

## 4. 实现清单（阶段一 v1 先行版，2026-08-19 用户批准"先做一版"派发 Sub Agent 执行）

1. **`src/config.ts`**：`GatewayConfig` 加 `mobileAdapt` 字段 + `defaultConfig()` + `GatewaySchema`（union off/auto/on）+ `validateConfig()` 值域校验。此字段会自动随 `GET /api/remote-my-dsh/config` 下发（§2.3 关键修正 1），无需改 settings-api。
2. **新增 `src/client/mobile-adapt.ts`**：导出 `installMobileAdapt(enabled)`；**阶梯缩放**：竖屏检测 `matchMedia('(orientation: portrait)')` + `resize`/`orientationchange` 监听，`innerWidth < 768` 兜底；按 `innerWidth` 区间选 zoom 档（初值：`≥520→1.0`、`~540 XHDPI→0.9`、`~360 XXHDPI→0.8`、`~270 XXXHDPI→0.7`，区间阈值 v1 初值实现时定并写注释）；注入 `<style>`（复用 `data-plugin` 模式）+ `<html class="remote-my-dsh-mobile">` + `zoom`；防抖处理 resize；退出时恢复。**本文件同时承载阶段二注入层骨架**（§3.1 优雅注入原则 + 三个微调，见 §4.1）。
3. **`src/client/index.ts`**：import `installMobileAdapt`（放在 shim 之后）；**模块求值期/apply 后用被包装的 fetch 异步 `GET /api/remote-my-dsh/config`**，读到 `config.mobileAdapt` 后调用 `installMobileAdapt(...)`；`auto` 语义 = 有网关 session 才缩放（无 session 时本机直连不缩放）。不依赖设置面板 syncConfig（§2.3 关键修正 2），不依赖 `__REMOTE_MY_DSH__`（§2.3 关键修正 3，仅留作兼容位）。
4. **设置面板**：`formFromConfig` 加 `mobileAdapt`；面板加下拉/开关（off/auto/on）；zh/en 词典补文案。设置面板只在本地（无 session）可见，用于配置开关本身。
5. **新增 `tests/mobile-adapt.test.js`**（仿 transport.test.js 的 vm harness）：off 无副作用、竖屏注入 style+类+正确 zoom（阶梯分档各区间断言）、退出竖屏恢复、innerWidth 变化自适应、监听挂载/移除正确。
6. **构建 + 打包**：`npm run build` → `npm test` 全量回归 → 打 tgz 装进 profile → 更新 gateway.yml → 重启 DSH 验证。
7. **文档**：README.md 配置字段表加 mobileAdapt；本文档回填实现结果。

### 4.1 阶段二实现清单（微调已确认需求，方案思路见 §3，待用户批准与真机验证后并入实现）

1. **注入层骨架（`mobile-adapt.ts` 内）**：§3.1 优雅注入原则落地——锚点常量映射表、探测函数、版本检测、失效回退。
2. **微调 1 侧边栏 overlay**：CSS（grid 覆盖 + sidebarCol 绝对定位 + 遮罩样式）+ JS（遮罩创建 + MutationObserver 显隐 + 点击走官方 toggle）。
3. **微调 2 设置页导航收窄**：窄屏下 `VOzbGW_nav` 收窄成图标条，`VOzbGW_navCell` 文字隐藏/hover 展开（具体选择器与 DOM 结构实现时确认）。
4. **微调 3 底部显示栏精简**：JS 遍历 `FJxK0a_root` 子元素改紧凑文本（映射见 §3 微调 3，`|` 无空格），点击/hover 切换完整文本（原始文本缓存或 data 属性）。
5. **验证**：每项在浏览器/真机验证（主 Agent 浏览器实测 + 用户真机）；`npm test` 全量回归。

### 4.2 真机反馈调整（2026-08-20，已实现）

部署后用户真机反馈两处，均已调整实现：

1. **统计栏点击不再还原原文，改浮展示框**：原设计（§3 微调 3）点击/hover 时整栏还原成完整原文。真机反馈"点击会导致展示栏变回原样，期望点击时保持修改后的模样，并在上面以展示框的形式展示原始值"。改为：栏内**永远保持精简**，点击/hover 时在栏上方浮出一个小展示框（tooltip，`position:absolute`，挂在 stats bar 相对定位下）显示完整原文，再点/移开收起。`stopPropagation` 保留（不触发表格面板自身的展开）。
2. **设置页再 zoom 0.8**：真机反馈"设置页可以再 zoom 一下，在已有缩放下再缩放 0.8"。改为：mobile scope 下 `.VOzbGW_panel`（设置 dialog 根）叠加 `zoom: 0.8`（html 0.8 × panel 0.8 ≈ 0.64 实际缩放），设置内容更宽松。

### 4.3 缩放机制困境与决策（2026-08-20，已暂停实现，待后续方向）

**困境（真机反馈）**：部署 zoom 0.8 后，用户观察"当前的缩放让展示框变小了，但并没有更多的展示内容，只是整体变小了"——期望是"展示的范围不变、内容更小，这样才能包含更多内容"。

**根因（浏览器实测确认）**：在手机 viewport（`width=device-width`）下，`html { zoom: 0.8 }` **不改变布局视口宽度**——实测 360px 视口 zoom 0.8 后 `innerWidth` 仍为 360，只是把内容渲染缩小到 80%。因为移动端 viewport meta 把布局视口钳制在设备宽度，zoom 无法扩大一屏能容纳的信息量（与桌面 Chrome 行为不同）。**结论：zoom 方案在"增加一屏信息量"这个目标上无效**。

**方向决策（用户拍板 2026-08-20）**：
- 目标明确为"**内容更小、范围不变、一屏装更多**"，本质是要**放大布局视口**（让 DSH 以为屏幕更宽，桌面布局展开，再等比缩小铺满屏）。
- 用户选择：**先试密度缩放（缩小字号/行高/间距 CSS 变量）**，不行再与视口放大结合；**始终只改适配视图（用条件判断），绝不影响电脑视图**。
- **已暂停实现**：记录困境到文档后停止工作，后续按此方向继续。

**候选实现路线（后续评估用）**：
- 路线 1（密度缩放，用户首选）：不改布局视口，压缩 `--dsw-font-*`/行高/间距。风险小、改动保守；但布局仍是手机窄版（侧边栏收起、弹层受限），信息量增加有限。
- 路线 2（放大布局视口）：改 viewport 逻辑宽度（如 `width=480`），桌面布局在更宽视口渲染，信息量显著增多。代价：DSH 官方用 `innerWidth` 做的弹层定位（§2.2 的 3 处）会随之变化，需额外适配；且**只能通过 JS 动态改 `<meta>` 或注入 CSS 模拟**，需评估对官方行为的影响。
- 路线 3（两者结合）：信息量最大，改动面最大。

## 5. 边界（不做的事）

- **不**改 DSH 官方 bundle、不注入内层 HTML、不碰协议/加密/反代。
- **不**改 `rebuildResponse` 注入 HTML（会污染内层 DSH，违反安全边界）。
- **不**破坏 DSH 官方 UI 功能——所有阶段二微调只改**呈现**（布局/文案/尺寸），交互仍走官方路径（如遮罩点击走官方 toggle、文案切换不破坏 DSH 状态）。
- **不**依赖 DSH 内部 store/私有 API——注入层只操作 DOM 和可观察属性（§3.1）。
- 缩放用 CSS `zoom` 而非改 viewport meta（避免锁缩放等副作用）。
- 适配层只对**远程访问**生效，本机 `127.0.0.1` 直连不受影响。

## 6. 风险与观察项

- DSH 官方 DOM 的 `position: fixed` 弹层共 11 处（portal/hovercard/modal/toast/tooltip/mask/backdrop/banner/onboarding/copy anchor/close 按钮，§2.2a）。`zoom` 对 `position: fixed` 的定位影响是**阶段一最主要观察项**：
  - `zoom` 缩放时，`window.innerWidth`/`innerHeight`（未缩放布局视口）与 `getBoundingClientRect()`（缩放后视觉值）不一致。DSH 官方用 `innerWidth` 做弹层防溢出定位（§2.2 的 3 处 innerWidth），在 zoom 下可能定位不准（弹层偏移/溢出）。需在真机验证 toast/hovercard/modal 表现。
  - `position: fixed` 元素在 `zoom < 1` 时可能不再相对视觉视口固定。可考虑把 `zoom` 应用在 `<html>` 而 fixed 元素的行为差异作为观察项；若固定定位明显异常，备选 `transform: scale()`（但会破坏 `position: fixed` 语义，需权衡）或对 fixed 弹层单独恢复（阶段二）。
- 触控目标：DSH 字号 14-20px、按钮 36-44px 是桌面设计。`zoom=0.5` 后触控目标约减半到 18-22px 视觉尺寸，可能难点。这是"缩放"方案的固有代价，真机验证后决定是否阶段二补 `pointer:coarse` 目标放大。
- `zoom` 在少数 WebView 的行为差异——用 `innerWidth` 基准的自适应，绝大多数现代移动浏览器支持良好。
- 阶段一效果是"缩小版桌面布局"，不是"移动原生布局"——预期管理：先看能否接受，再决定阶段二深度。
- 浏览器实测确认：390px 竖屏下 DSH 侧边栏**自动收起**（JS 基于窗口宽度判断，非 CSS 断点；390px 显示"打开侧边栏"收起态、1280px 显示"收起侧边栏"展开态），主内容区全宽；控件齐全，是"缩小版桌面布局"而非移动原生布局。缩放后可显示更多内容，但需真机确认是否"能看但太小"。
- **阶段二优雅注入的版本升级风险（主要风险）**：DSH 升级 → 运行时插件的 hash 类名（`pI_x6G_`/`hHd-Xa_`/`qDHVXG_`/`VOzbGW_`/`ydkMvW_`/`uV2eYG_`/`FJxK0a_`）全部变化 → 选择器失配 → 微调静默失效、自动回退官方布局（fail-safe，功能零破坏）。缓解：§3.1 优雅注入原则（锚点分层、常量映射表单点更新、注入探测、版本检测告警）。
