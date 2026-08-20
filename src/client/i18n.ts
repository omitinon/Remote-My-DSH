// @ts-nocheck
// DSH remote gateway — client i18n (bundled dictionaries; zh default fallback,
// same rule as DSH locales).
//
// Extracted from src/client/index.ts (A2 split, 拆分方案.md §3): the zh/en
// dictionaries and the locale helpers moved here verbatim — no string changed,
// no behavior change. Only the client entry (index.ts) and the panel (panel.ts)
// import this module; no cycles.
//
// @ts-nocheck is historical (inherited from the pre-split entry file) — this
// batch does not touch TS strictness or add type annotations (拆分方案.md §7).
import { useCallback, useState } from 'react';

const zh = {
  'state.title': '状态',
  'state.loading': '正在加载网关状态…',
  'state.error': '网关状态加载失败',
  'state.listening': '监听地址',
  'state.crypto': '加密模式',
  'state.sessions': '活跃会话',
  'state.tls': 'TLS',
  'state.audit': '最近审计',
  'audit.empty': '暂无审计记录',
  'crypto.on': '已开启',
  'crypto.off': '已关闭',
  'enable.title': '启用远程访问',
  'enable.desc': '开启后网关开始监听并接受远程连接；停用只停止监听，配置与令牌保留。',
  'enable.on': '启用',
  'enable.off': '停用',
  'enable.onDone': '网关已启用，远程访问可用。',
  'enable.offDone': '网关已停用，监听已停止，配置已保留。',
  'enable.fail': '操作失败，请重试或查看配置错误。',
  'access.title': '访问地址',
  'access.qr': '使用已安装的 DSH 客户端扫描下方二维码，或手动输入访问令牌完成登录。',
  'token.title': '访问令牌',
  'token.copy': '复制',
  'token.copied': '已复制',
  'token.copyFailed': '复制失败，请手动选中令牌文本。',
  'token.rotate': '轮换令牌',
  'token.disable': '禁用令牌',
  'token.rotateConfirm': '轮换后已保持的会话与 2 小时恢复窗口不受影响，无需重新登录；旧令牌登录与旧的刷新凭据将失效。确定轮换令牌吗？',
  'token.disableConfirm': '禁用将删除验证器与密钥材料并停止网关监听。确定禁用令牌吗？',
  'token.rotated': '令牌已轮换：已保持的连接会话保留，2 小时内可免登录恢复；旧令牌登录与旧的刷新凭据已失效。',
  'token.disabled': '令牌已禁用，验证器与密钥材料已删除。',
  'config.title': '配置',
  'config.port': '监听端口',
  'config.crypto': '加密模式',
  'config.crypto.auto': '自动（跟随 TLS）',
  'config.crypto.on': '强制开启',
  'config.crypto.off': '关闭',
  'config.tls': 'TLS',
  'config.tls.off': '关闭',
  'config.tls.auto': '自动（自签证书）',
  'config.tls.path': '自定义证书',
  'config.tls.pathHint': '证书文件路径',
  'config.session': '会话保留时间',
  'config.sessionHint': '只填写时间值，例如 60s、30m 或 1h。Browser 在线时有效；断开后按填写时间保留。保存时使用浏览器活动续期策略。',
  'config.sessionZeroHint': '0、0s、0m 或 0h 会按 30 秒处理，提交时将规范为 30s。',
  'config.sessionError': '请输入数字加单位，例如 60s、30m 或 1h；仅支持 s、m、h。',
  'config.padding': '帧填充',
  'config.padding.off': '关闭',
  'config.padding.4k': '4KB',
  'config.padding.16k': '16KB',
  'config.mobileAdapt': '手机界面缩放',
  'config.mobileAdaptHint': '手机远程访问时的界面缩放适配；auto 仅在远程访问时启用，on 始终启用，off 关闭',
  'config.mobileAdapt.off': '关闭',
  'config.mobileAdapt.auto': '自动（仅远程）',
  'config.mobileAdapt.on': '始终启用',
  'config.refresh': '“记住此设备”有效期',
  'config.refreshHint': '这是记住设备的免登录恢复凭据有效期；once 一次成功使用后失效，过期后需重新输入访问令牌',
  'config.refresh.once': '一次性',
  'config.refresh.10m': '10 分钟',
  'config.refresh.30m': '30 分钟',
  'config.refresh.1h': '1 小时',
  'config.refresh.3h': '3 小时',
  'config.refresh.6h': '6 小时',
  'config.refresh.12h': '12 小时',
  'config.refresh.1d': '1 天',
  'config.refresh.permanent': '永久',
  'config.refreshError': '刷新时间取值无效。',
  'config.remoteLocked': '当前处于远程访问模式，此面板不可用。',
  'config.allowIps': '允许 IP 列表',
  'config.allowIpsHint': '逗号分隔；留空表示允许所有来源',
  'config.knownProxy': '已知反向代理',
  'config.knownProxyHint': '逗号分隔的代理地址，其 X-Forwarded-For 用于限流',
  'config.iterations': 'PBKDF2 迭代数',
  'config.iterationsHint': '自定义口令模式必须 ≥ 300,000',
  'config.save': '保存配置',
  'config.saving': '保存中…',
  'config.saved': '配置已保存。',
  'config.iterationsError': 'PBKDF2 迭代数必须 ≥ 300,000。',
  'config.reloaded': '监听器已热重载（端口 / TLS / 加密 / 填充变更已生效）。',
  'config.reloadFailed': '配置保存失败，已自动回滚到之前的配置。',
  'config.sessionsKilled': '加密或 TLS 模式已切换，所有会话已被终止，需要重新登录。',
  'config.needsRestart': '以下变更需要重启 DSH 才能生效',
  'select.open': '打开选项',
  'select.close': '关闭选项',
  'misc.na': '—',
};

const en = {
  'state.title': 'Status',
  'state.loading': 'Loading gateway status…',
  'state.error': 'Failed to load gateway status',
  'state.listening': 'Listening address',
  'state.crypto': 'Encryption',
  'state.sessions': 'Active sessions',
  'state.tls': 'TLS',
  'state.audit': 'Recent audit',
  'audit.empty': 'No audit entries yet',
  'crypto.on': 'On',
  'crypto.off': 'Off',
  'enable.title': 'Enable remote access',
  'enable.desc': 'Enabling starts the gateway listener and accepts remote connections; disabling only stops the listener and keeps the config and token.',
  'enable.on': 'Enable',
  'enable.off': 'Disable',
  'enable.onDone': 'Gateway enabled, remote access is available.',
  'enable.offDone': 'Gateway disabled, the listener is stopped and the config is kept.',
  'enable.fail': 'Operation failed, please retry or check the config error.',
  'access.title': 'Access addresses',
  'access.qr': 'Scan the QR code below with an installed DSH client, or type the access token to sign in.',
  'token.title': 'Access token',
  'token.copy': 'Copy',
  'token.copied': 'Copied',
  'token.copyFailed': 'Copy failed, please select the token text manually.',
  'token.rotate': 'Rotate token',
  'token.disable': 'Disable token',
  'token.rotateConfirm': 'Rotating keeps connected sessions and the 2-hour recovery window intact — no re-login needed. The old token login and old refresh credentials will no longer work. Rotate now?',
  'token.disableConfirm': 'Disabling deletes the verifier and key material and stops the gateway listener. Disable now?',
  'token.rotated': 'Token rotated: kept sessions survive and stay recoverable within 2 hours without signing in; the old token and old refresh credentials are now invalid.',
  'token.disabled': 'Token disabled, verifier and key material deleted.',
  'config.title': 'Configuration',
  'config.port': 'Listen port',
  'config.crypto': 'Encryption mode',
  'config.crypto.auto': 'Auto (follows TLS)',
  'config.crypto.on': 'Always on',
  'config.crypto.off': 'Off',
  'config.tls': 'TLS',
  'config.tls.off': 'Off',
  'config.tls.auto': 'Auto (self-signed)',
  'config.tls.path': 'Custom certificate',
  'config.tls.pathHint': 'Certificate file path',
  'config.session': 'Session retention',
  'config.sessionHint': 'Enter a duration only, such as 60s, 30m, or 1h. Browser mode is valid while online; after disconnecting, the session is retained for the entered time. Saving uses the browser sliding-session policy.',
  'config.sessionZeroHint': '0, 0s, 0m, or 0h is treated as 30 seconds and submitted as 30s.',
  'config.sessionError': 'Enter a number with s, m, or h, such as 60s, 30m, or 1h.',
  'config.padding': 'Frame padding',
  'config.padding.off': 'Off',
  'config.padding.4k': '4KB',
  'config.padding.16k': '16KB',
  'config.mobileAdapt': 'Mobile scaling',
  'config.mobileAdaptHint': 'UI scaling for mobile remote access; auto enables it only for remote access, on always, off never',
  'config.mobileAdapt.off': 'Off',
  'config.mobileAdapt.auto': 'Auto (remote only)',
  'config.mobileAdapt.on': 'Always on',
  'config.refresh': 'Remembered-device validity',
  'config.refreshHint': 'Validity of the remembered-device credential for login-free recovery; once becomes invalid after one successful use, and an access token is required after expiry',
  'config.refresh.once': 'Once',
  'config.refresh.10m': '10 minutes',
  'config.refresh.30m': '30 minutes',
  'config.refresh.1h': '1 hour',
  'config.refresh.3h': '3 hours',
  'config.refresh.6h': '6 hours',
  'config.refresh.12h': '12 hours',
  'config.refresh.1d': '1 day',
  'config.refresh.permanent': 'Permanent',
  'config.refreshError': 'Invalid refresh TTL value.',
  'config.remoteLocked': 'Unavailable: this panel is disabled in remote access mode.',
  'config.allowIps': 'Allowed IPs',
  'config.allowIpsHint': 'Comma-separated; empty allows all origins',
  'config.knownProxy': 'Known reverse proxies',
  'config.knownProxyHint': 'Comma-separated proxy addresses trusted for X-Forwarded-For rate limiting',
  'config.iterations': 'PBKDF2 iterations',
  'config.iterationsHint': 'Must be ≥ 300,000 in custom-passphrase mode',
  'config.save': 'Save configuration',
  'config.saving': 'Saving…',
  'config.saved': 'Configuration saved.',
  'config.iterationsError': 'PBKDF2 iterations must be ≥ 300,000.',
  'config.reloaded': 'Listener hot-reloaded (port / TLS / encryption / padding changes are live).',
  'config.reloadFailed': 'Configuration save failed and was rolled back.',
  'config.sessionsKilled': 'Encryption or TLS mode changed: all sessions were terminated, sign in again.',
  'config.needsRestart': 'These changes require a DSH restart to take effect',
  'select.open': 'Open options',
  'select.close': 'Close options',
  'misc.na': '—',
};

function detectBrowserLocale() {
  try {
    const langs =
      typeof navigator !== 'undefined' && navigator.languages && navigator.languages.length
        ? navigator.languages
        : typeof navigator !== 'undefined' && navigator.language
          ? [navigator.language]
          : [];
    for (const raw of langs) {
      const code = String(raw).toLowerCase();
      if (code.startsWith('zh')) return 'zh';
      if (code.startsWith('en')) return 'en';
    }
  } catch {
    // ignore
  }
  return 'zh';
}

function useI18n() {
  const [locale] = useState(detectBrowserLocale);
  const dict = locale === 'en' ? en : zh;
  const t = useCallback((key, fallback) => dict[key] ?? en[key] ?? fallback ?? key, [dict]);
  return t;
}

export { detectBrowserLocale, useI18n };
