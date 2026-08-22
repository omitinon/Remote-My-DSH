# remote-my-dsh 静态代码审查 · Round1 客户端数据面核心

- 日期：2026-08-22 · 基线：main @ 37e8003（工作区干净）· 只读审查，未改动任何项目文件
- 范围：`src/client/` 的 index.ts / transport.ts / fetch-wrapper.ts / ws-wrapper.ts / session-state.ts / idb.ts / frame-io.ts / mobile-adapt.ts（random-uuid-shim.ts 顺带核对）；对照测试：tests/transport.test.js、transport-refresh.test.js、mobile-adapt.test.js、randomuuid-shim.test.js
- 关联核对（非逐行审）：`src/protocol/core.js`（SeqState/encode-decodeFrame/派生域）、`src/session/manager.ts`（rot 与 seq 连续性）、`src/server/settings-api.ts`（/config payload）、`src/config.ts`（padding 值域）、`src/index.ts`（managerOpts.padding）、`src/web/login.js`（sessionStorage v2 / IndexedDB v3 记录形状）

## 概览

整体质量高：三层恢复链的 fail-closed 分支与注释一一对应且有测试锁定；`acceptS2c` 的 check+accept 同步执行避免了并发帧的窗口竞态；服务端 `SessionManager.rotate()` 沿用同一 SeqState（seq 跨轮换单调），客户端 `handleRot` 不重置计数器与之吻合；重复 rot 帧（同 seq 多载体投递）被 dup 判定安全吸收；GatedWebSocket 对 pending 期 close/send 的处理正确；idb 层事务用法正确（oncomplete 在 req.onsuccess 内补挂的时序安全）。未发现 P0。

测试盲区说明：mobile-adapt.test.js 的 mock 元素 `textContent` 是普通属性赋值，MockMutationObserver 仅在测试显式调 `fire*()` 时回调——真实浏览器中「textContent 写入 → childList 变更 → observer 回调」这条边在测试里不存在，因此发现 1 无法被现有测试暴露。

### 统计

| 级别 | 数量 | 编号 |
|---|---|---|
| P0 | 0 | — |
| P1 | 3 | R1-1（渲染自激循环）、R1-2（padding 配置失效）、R1-3（数据面失败一律踢登录，待验证） |
| P2 | 2 | R2-1（导航标签缓存不更新）、R2-2（readSession strict 返回 Error 充当记录） |

---

## R1-1（P1）mobile-adapt 每个同步周期无条件重写 textContent，形成永久 observer 自激循环

- 位置：`src/client/mobile-adapt.ts:459`（renderStats 末尾无条件写）、`:603-608`（renderClockLines else 分支同样无条件写）、`:720-727`（bodyObserver 开着 `childList:true, characterData:true`）、`:691-697`（schedulePhase2Sync）、`:760-770`（syncPhase2）
- 问题：renderStats 对每个统计段执行 `el.textContent = compactStatText(el.dataset.dshFull)`，不比较当前值；renderClockLines 在 `compacted !== cached` 时也无条件写。真实浏览器中 `textContent` setter 按 DOM 规范走 replace-all——即使字符串完全相同也会移除旧文本节点并插入新节点，产生 childList mutation record。
- 实际影响：手机竖屏（mobile scope 激活）且统计栏/时钟行已挂载后，形成闭环：renderStats/renderClockLines 写 DOM → bodyObserver 回调 → schedulePhase2Sync（150ms 防抖）→ syncPhase2 → 再次写 DOM → ……页面存续期间每约 150ms 空转一轮（全文档 querySelectorAll ×2 + N 次文本节点替换），持续占用 CPU/电量——恰发生在本层 targeting 的低性能手机上；同时页面上任何其他 MutationObserver 都会看到无休止的虚假 churn。首次压缩后第二次起写入的都是相同字符串，纯属浪费。
- 建议：两处写入前加值比较（`const next = …; if (el.textContent !== next) el.textContent = next;`）。
- 关键判定：**不会**改变业务逻辑或对外行为——输出恒等，仅消除冗余 DOM 写入与反馈循环。
- 备注：现有测试无法发现此问题（见概览盲区说明）。验证方法：真机/DevTools Performance 录制静置页面，可见每 ~150ms 一轮 MutationObserver→schedulePhase2Sync 任务；或在 console 给 `Element.prototype` 的 textContent setter 打日志观察无用户操作时的持续写入。

## R1-2（P1）normalizePadding 不识别 '4k'/'16k' 字符串，客户端 c2s 帧填充配置从不生效

- 位置：`src/client/transport.ts:60-64`（normalizePadding 只认数字 4096/16384）、`:67-69`（setPadding）、`:310-313`（boot 读注入配置）；调用方 `src/client/panel.ts:341`（`setPadding(config.padding)`）
- 问题：config 值域是 `'off'|'4k'|'16k'` 字符串（`src/config.ts:38-39,113,239-241`），settings-api GET /config 原样返回该 cfg（`settings-api.ts:329-331`），panel 直接把它传给 setPadding。`Number('4k')` 为 NaN → normalizePadding 返回 0（off）。而 boot 期的备选路径 `window.__REMOTE_MY_DSH__` 是死代码（服务端从未注入，grep 全仓只有读取方），所以客户端数据面的 paddingBytes 实际恒为 0。
- 实际影响：padding 配置呈单向失效——服务端 s2c 帧按配置填充（`src/index.ts:204` managerOpts.padding），客户端 c2s 请求帧永远不填充。协议本身兼容（解码端按长度前缀切片，对填充无关，transport.ts:56-57 注释也如此声明），但该配置的存在意义即流量长度掩码（对抗被动观测请求尺寸），现在设置面板显示 4k/16k 已启用而 c2s 方向静默裸奔，属于安全特性静默失效而非纯外观问题。
- 建议：`normalizePadding` 增加 `'4k' → 4096`、`'16k' → 16384` 映射（或 panel 改传 `paddingBytes` 数值）。顺带修正 transport.ts:54-55 注释（面板实际读的是 /api/remote-my-dsh/config，非 state）。
- 关键判定：**会**改变对外行为——修复后 c2s 帧长度分布随配置变化（填充激活）。协议兼容、无需服务端配合，但属于让安全配置真正生效的行为变更，建议 owner 确认后实施。

## R1-3（P1·待验证）wrapFetch 把一切载体失败等同会话死亡：应用主动 abort 或瞬时断网也会 dropTab 并跳 /login

- 位置：`src/client/fetch-wrapper.ts:169-177`（catch：dropTab + location.replace('/login') + rethrow）、`:155` 与 `:88-115`（透传应用提供的 signal）
- 问题：try 块覆盖了从读 meta 到 rebuildResponse 头部读取的全部 await。其中至少两类失败并不意味会话失效：① 应用通过 init.signal/request.signal 主动取消（组件卸载等常规 UI 行为）产生的 AbortError；② 载体连接的瞬时网络中断（手机 wifi↔蜂窝切换、休眠唤醒——正是本项目的主要使用场景），此时服务端会话通常仍存活。两者都会清掉 tab 会话记录并把整页踢去 /login。
- 实际影响：若内层 DSH 应用对数据面请求使用 AbortController，则常规界面操作即可触发登出式跳转；即便没有，移动网络抖动也会造成「人被踢出、需走恢复链回来」。缓解因素：dropTab 只删 sessionStorage，IndexedDB remember 材料保留，v3 设备可经 resume/device-refresh 自动恢复（login 页直登），故表现为可用性回退而非凭据丢失。代码注释表明 fail-loud 是有意取舍（risk 18），但把「认证停止」扩展到「任何网络异常/本地取消」超出了该策略的字面意图，且仓库内未见对 AbortError 的甄别考虑。
- 待验证点与验证方法：内层 DSH bundle 是否向数据面 fetch 传 signal（在内层 dsh-client-ui bundle 中搜 `AbortController`/`signal:` 用法）；真机上请求中途断网/快速切页复现是否跳 /login。若内层确认从不 abort 且可接受抖动踢出，可降级为已知取舍关闭此项。
- 建议：catch 中识别 `err.name === 'AbortError'`（以及信号 aborted）时仅 rethrow，不清会话不跳转；网络类错误是否维持现状由 owner 拍板。
- 关键判定：**会**改变对外行为——abort 场景不再销毁 tab 会话、不再重定向；属行为语义变更，须 owner 裁决，故仅提出不动码。

## R2-1（P2）设置导航标签一次性缓存，语言切换后悬浮 tooltip 显示旧语言

- 位置：`src/client/mobile-adapt.ts:705-713`（syncSettingsLabels 以 `dataset.label === undefined` 为门）
- 问题：label 文案只在首次写入 data-label 后永不更新；DSH 设置导航是真实 DOM 文本，切换界面语言后 span 文本已变，tooltip（`::after content: attr(data-label)`）仍显示首装时语言。
- 实际影响：图标条 hover/选中提示与界面语言不一致；纯展示层小缺陷。
- 建议：去掉 undefined 门，直接以当前 span 文本覆写（display:none 不移除文本，读得到）；或比较后再写。
- 关键判定：**不会**改变业务逻辑或对外行为（展示文案跟随当前 DOM 而已）。

## R2-2（P2）readSession strict 路径返回 Error 对象充当「会话记录」，类型陷阱

- 位置：`src/client/session-state.ts:79`（`return strict ? corruptSessionError() : null;`）、`:87-91`
- 问题：strict 模式下 JSON 解析失败/形状非法时返回一个 Error 实例作为记录值。唯一调用方 restoreSession(:502-512) 靠后续形状检查把它当坏记录抛出，行为正确；但函数契约是「返回解析后的记录对象」，返回异常对象作真值哨兵依赖调用方恰好做形状门控，未来新增调用方极易误用（拿到 truthy 值当记录继续解引用 rec.ks 等）。
- 实际影响：当前无行为缺陷；可维护性陷阱。
- 建议：改为 strict 时直接 throw corruptSessionError()，调用方 try/catch 或维持现状加一行注释说明该哨兵约定。
- 关键判定：**不会**改变业务逻辑或对外行为（现调用链最终抛出的错误与走向不变）。

---

## 核对过并排除的候选（防误报备忘）

- **rot 并发竞态**：两个不同 rot 帧并发处理可能交叉派生错链——服务端 rotateAt 门 + mutex 保证一次轮换只发一帧且轮换间隔 24h，重叠不可能；同帧多载体副本因 acceptS2c 同步先于 handleRot await，第二副本必被判 dup/stale。排除。
- **s2c 窗口 128 的 ahead 丢弃**：需 130+ 并发流式响应且极端乱序才触发，属回放保护的有意设计。排除。
- **persist() 每个 s2c/c2s 帧全量回写 sessionStorage**：每次约几百字节的三次序列化，实测量级可忽略，且是崩溃恢复的有意设计。排除。
- **rebuildResponse MAC/未知帧路径未 cancel 载体 reader**：dshFetch 返回后 rpcRes 即不可达，浏览器 GC 时自动 cancel，仅瞬态。排除。
- **GatedWebSocket addEventListener 不去重/忽略 capture**：与原生 EventTarget 语义有微小偏差，宿主应用无此用法。排除。
- **idb 事务 onabort 未挂导致 promise 悬挂**：全部调用点都在 boot 流程内，被外层 withTimeout(BOOT_TIMEOUT_MS) 兜底。排除。
- **行为契约抽查**：resume 两阶段 no-session/no-challenge/bad-proof 三态与 transport-refresh.test.js 断言一致；v2 无设备字段记录 no-session 后 idbClear（C4 测试）、v3 走 idbRemoveKs 降级刷新；login.js sessionStorage v2（seqC2s=1 起点）/IndexedDB v3 形状与 transport 读取端一致；randomUUID shim 安装顺序有打包级断言。均相符。
