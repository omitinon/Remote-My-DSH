# REMOTE_MOBILE_ADAPT_PLAN — 远程手机竖屏适配层

> 状态：**方案设计（未实现）**。2026-08-18 用户拍板"先做全局缩放观察效果，再决定要不要深入微调；缩放方式用自适应等比缩放；做成可配置开关"。
> 本文档只记录设计事实与困境，不写死后续步骤（用户可随时调整方向）。

## 1. 背景与动机

用户日常通过手机远程操作 DSH，希望竖屏下能显示更多内容、更好操作。核心诉求是**调整 DSH 网页的渲染比例**（如检测到竖屏时按比例缩放）。

## 2. 现状调研结论（2026-08-18，基于 rc.7 实际 bundle）

### 2.1 渲染架构：原样透传，无渲染干预

- 加密数据面（`/api/rpc` AEAD）解密后，HTML/JS/CSS 由 `src/client/transport.ts:657 rebuildResponse` **原封不动**重建为浏览器 `Response`，交给浏览器引擎渲染。
- 网关 `src/server/proxy.ts` 明文侧对 HTML **原样透传、不改一个字节**，无 inject、无 CSS 注入、无 DOM 改写。
- 结论：远程看到的就是 DSH 官方 UI，和本机 `127.0.0.1:3080` 打开**完全一样**，只是中间多一层加密通道。

### 2.2 DSH 官方 UI 没有移动端适配

- **CSS 无任何宽度断点**：`dsh-web-frontend/dist/assets/index-CSGf6Qzd.css` 只有 `prefers-reduced-motion` 和 `pointer:coarse` 两条媒体查询，**没有 `max-width`/`min-width`**。
- **JS 无窄屏布局逻辑**：无 `matchMedia` 侧边栏折叠、无 orientation 切换、无 mobile 分支；`innerWidth` 只用于弹层定位计算。PROJECT.md 里"官方窄屏处理在 JS（侧边栏 1024px 收窄）"的说法**实际不成立**——官方基本没处理。
- **布局是弹性的但只到一定限度**：主容器用 `width:100%`、`max-width:min(440px,100%)`、`min-width:0` 等弹性写法，能随视口收缩，但字号、间距、触控目标（44px）都是桌面设计。
- **viewport 是标准的**：`width=device-width, initial-scale=1`，未锁缩放。
- 结论：手机竖屏打开 DSH = 缩小版桌面布局，能用但体验差。官方没有移动布局，唯一的调整手段就是**远程注入缩放 + 布局微调**。

### 2.3 网关已有的可复用链路

- **客户端 bundle**（`src/client/`）是网关注入 DSH 宿主 UI 的模块：
  - 模块求值期（`index.ts:84-86`）就调用 `installDataPlaneWrapper()`，注入 CSS 用 `injectStyles()`（`index.ts:53-70`，`<style data-plugin data-plugin-css>` 标签，`dsh-remote-` 前缀防冲突）。
  - `random-uuid-shim.ts` 必须保持第一个 import 约束（`index.ts:31`）。
- **配置下发链路（padding 先例）**：`src/config.ts` 定义字段 → `GET /api/remote-gateway/config` 全量下发 `state.cfg` → 客户端 `syncConfig`（`index.ts:329-338`）消费。**无需改 API**，新增字段自动随 config 下发、PUT 用 `{...cfg}` spread 保留。
- **测试模式**：`tests/transport.test.js` / `tests/randomuuid-shim.test.js` 用 esbuild 打包 + `node:vm` 新 realm 手工 mock 浏览器全局（无 jsdom）。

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

**开关配置（用户拍板：可配置开关）**：
- `gateway.yml` 加 `mobileAdapt: 'off' | 'auto' | 'on'`（默认 `'auto'`）。
  - `'off'`：彻底关闭。
  - `'auto'`（推荐默认）：仅远程访问（有网关 session）时启用。
  - `'on'`：强制启用。
- 照抄 `padding` 的 5 步链路（`src/config.ts` → config API → `syncConfig` → 客户端行为）。

### 阶段二：局部微调（观察阶段一效果后再定）

- 根据阶段一在真实手机上的观察，确定需要微调的具体组件（侧边栏、输入区、弹层等）。
- 再按用户早期选项"CSS + JS 布局干预"深入，届时以观察结果决定。

## 4. 实现清单（阶段一，待用户批准后执行）

1. **`src/config.ts`**：`GatewayConfig` 加 `mobileAdapt` 字段 + `defaultConfig()` + `GatewaySchema`（union off/auto/on）+ `validateConfig()` 值域校验。
2. **新增 `src/client/mobile-adapt.ts`**：导出 `installMobileAdapt(enabled)`；竖屏检测用 `matchMedia('(orientation: portrait)')` + `resize`/`orientationchange` 监听，`innerWidth < 768` 兜底；注入 `<style>`（复用 `data-plugin` 模式）+ `<html class="dsh-remote-mobile">` + `zoom`；防抖处理 resize。
3. **`src/client/index.ts`**：import `installMobileAdapt`（放在 shim 之后）；`syncConfig` 里调用 `installMobileAdapt(config.mobileAdapt)`；模块求值期用 `injectedConfig()` 兜底激活。
4. **设置面板**：`formFromConfig` 加 `mobileAdapt`；面板加下拉/开关（off/auto/on）；zh/en 词典补文案。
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

- DSH 官方 DOM 若用 `position: fixed` 弹层，`zoom` 可能影响定位——阶段一观察项，记录到文档。
- `zoom` 在少数 WebView 的行为差异——用 `innerWidth` 基准的自适应，绝大多数现代移动浏览器支持良好。
- 阶段一效果是"缩小版桌面布局"，不是"移动原生布局"——预期管理：先看能否接受，再决定阶段二深度。
