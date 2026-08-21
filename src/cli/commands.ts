// remote-my-dsh CLI commands (PLAN.md §7). All commands read/write the config and
// verifier files on disk; they never talk to a running gateway process — edits
// take effect on the next gateway start.
import os from 'node:os';
import path from 'node:path';
import { promises as fs } from 'node:fs';
import * as core from '../protocol/core.js';
import { cryptoEnabled, effectiveIterations, isRandomToken, parseSessionPolicy, type GatewayConfig } from '../config.js';
import {
  ensureProfileDir,
  loadConfigOrDefaults,
  profileDir,
  saveGatewayConfigFile,
} from './config-file.js';
import { generateVerifier, removeVerifier } from './verifier-ops.js';
import { printQr } from './qrcode.js';
import { ensureSelfSigned, tlsDir } from '../server/tls.js';

// --- command dispatch ------------------------------------------------------

/** Dispatch a CLI command. Unknown commands print usage and exit(1). */
export async function run(command: string, args: string[]): Promise<void> {
  switch (command) {
    case 'enable':
      return cmdEnable();
    case 'token':
      return cmdToken(args);
    case 'status':
      return cmdStatus();
    case 'ca':
      return cmdCa();
    default:
      printUsage();
      process.exit(1);
  }
}

export function printUsage(): void {
  console.log(`remote-my-dsh — DSH 远程网关 CLI

用法:
  remote-my-dsh enable              一键启用：生成 token、写入 gateway.yml、生成验证器、打印访问地址与二维码
  remote-my-dsh token               查看当前 token
  remote-my-dsh token --rotate      轮换 token（新验证器落盘；已保持会话与 2 小时恢复窗口保留，R 刷新凭据与旧 token 登录失效）
  remote-my-dsh token --disable     禁用 token（删除验证器与 pepper，关闭网关认证入口）
  remote-my-dsh status              运行状态：监听地址、加密模式、会话策略、最近审计
  remote-my-dsh ca                  导出自签根证书（tls: auto）：PEM 打印 + 落盘路径 + 安装说明
  remote-my-dsh help                显示本帮助`);
}

// --- enable ----------------------------------------------------------------

async function cmdEnable(): Promise<void> {
  await ensureProfileDir();
  const cfg = await loadConfigOrDefaults();

  // Pin enabled: true up front (P1-2): after `token --disable` the file has
  // enabled: false, and a start with enabled + token auto would silently
  // auto-generate a fresh token and re-open the gateway (index.ts bootstrap).
  cfg.enabled = true;

  // Effective KDF tier (v9 D25): random-token mode — token 'auto', or an
  // already-materialised 32B base64 random token (isRandomToken) — uses the
  // TOKEN tier (100k); custom passphrase → the configured cfg.iterations.
  // A panel disable (PUT /config) keeps the materialised random token in
  // gateway.yml, so the shape check — not `token === 'auto'` — determines the
  // mode here.
  const iterations = effectiveIterations(cfg);

  let token: string;
  if (!isRandomToken(cfg.token)) {
    // Custom passphrase mode (D9): keep the configured phrase. It must stay
    // strongly stretched — the server refuses to start below the hard floor
    // (v7), and the CLI mirrors that check here.
    if (cfg.iterations < core.PBKDF2_ITERATIONS_MIN) {
      throw new Error(
        `custom passphrase mode requires PBKDF2 iterations >= ${core.PBKDF2_ITERATIONS_MIN} ` +
          `(got ${cfg.iterations}); raise it in gateway.yml or reset token to auto`,
      );
    }
    token = cfg.token;
    // Persist the re-enabled switch even in custom-passphrase mode (the else
    // branch below already saves; without this the disk keeps enabled: false).
    await saveGatewayConfigFile(cfg);
    console.log(`检测到自定义口令模式，沿用已配置口令（迭代数 ${cfg.iterations}）。`);
    console.log('  口令强度请自行保持；服务端启动时也会硬校验迭代数下限。');
  } else if (cfg.token === 'auto') {
    // Random 32B token mode (D9 default) — not yet materialised: generate one.
    token = core.b64(core.randomBytes(32));
    cfg.token = token;
    await saveGatewayConfigFile(cfg);
  } else {
    // Random-token mode with an already-materialised token on disk (a previous
    // enable, or a panel disable that retained it): re-enable with the SAME
    // token — no rotation, and the verifier is written at the TOKEN tier
    // regardless of cfg.iterations.
    token = cfg.token;
    await saveGatewayConfigFile(cfg);
    console.log('检测到已物化的随机 token，沿用现有令牌（TOKEN 档 100k 迭代）。');
    console.log('  如需新令牌，请运行 `remote-my-dsh token --rotate`。');
  }

  await generateVerifier(token, iterations);

  const scheme = cfg.tls !== 'off' ? 'https' : 'http';
  console.log('网关已启用');
  console.log(`  访问地址:  ${scheme}://localhost:${cfg.port}`);
  const addrs = lanAddresses();
  if (addrs.length > 0) {
    console.log(`  局域网访问: ${scheme}://${addrs[0]}:${cfg.port}   (防火墙首启会询问，请放行一次)`);
  } else {
    console.log(`  局域网访问: ${scheme}://<本机IP>:${cfg.port}   (防火墙首启会询问，请放行一次)`);
  }
  console.log(`  访问令牌:  ${token}`);
  printQr(token);
  console.log('  令牌仅在首次启用时完整显示；以后可用 `remote-my-dsh token` 查看');
}

// --- token -----------------------------------------------------------------

async function cmdToken(args: string[]): Promise<void> {
  const rotate = args.includes('--rotate');
  const disable = args.includes('--disable');
  const unknown = args.filter((a) => a !== '--rotate' && a !== '--disable');
  if (unknown.length > 0) throw new Error(`unknown argument: ${unknown[0]}`);
  if (rotate && disable) throw new Error('--rotate and --disable are mutually exclusive');

  const cfg = await loadConfigOrDefaults();

  if (disable) {
    await ensureProfileDir();
    await removeVerifier();
    // Mirror the settings-panel disable semantics (index.ts token/disable):
    // token -> 'auto' AND enabled -> false. Writing only token:'auto' would let
    // the next start's enabled+auto bootstrap generate a fresh token and re-open
    // the gateway (P1-2).
    cfg.token = 'auto';
    cfg.enabled = false;
    await saveGatewayConfigFile(cfg);
    console.log('令牌已禁用 (token: auto, enabled: false)');
    console.log('  验证器与 pepper 文件已删除，网关认证入口已关闭。');
    console.log('  如需重新启用，请运行 `remote-my-dsh enable`。');
    return;
  }

  if (rotate) {
    if (cfg.token === 'auto') {
      throw new Error('网关尚未启用（token 为 auto 占位）。请先运行 `remote-my-dsh enable`');
    }
    await ensureProfileDir();
    const token = core.b64(core.randomBytes(32));
    cfg.token = token;
    await saveGatewayConfigFile(cfg);
    // Rotation always issues a fresh random 32B token → TOKEN tier (100k),
    // regardless of cfg.iterations (same rule as the gateway token/rotate).
    await generateVerifier(token, core.PBKDF2_ITERATIONS_TOKEN);
    console.log('令牌已轮换');
    console.log(`  新令牌:  ${token}`);
    console.log('  已保持会话与 2 小时恢复窗口保留；R 刷新凭据与旧 token 登录将失效。');
    return;
  }

  if (cfg.token === 'auto') {
    throw new Error('网关尚未启用（token 为 auto 占位）。请先运行 `remote-my-dsh enable`');
  }
  console.log(`  访问令牌:  ${cfg.token}`);
  console.log('  登录时输入此令牌（可用 `remote-my-dsh token --rotate` 轮换）。');
}

// --- status ----------------------------------------------------------------

async function cmdStatus(): Promise<void> {
  const cfg = await loadConfigOrDefaults();
  if (cfg.controlPort != null) {
    const viaControl = await tryControlStatus(cfg.controlPort, cfg);
    if (viaControl) return;
  }
  await printStatusFromConfig(cfg);
}

/** Prefer the gateway's live read-only control endpoint (token never leaves the process). */
async function tryControlStatus(port: number, cfg: GatewayConfig): Promise<boolean> {
  try {
    const res = await fetch(`http://127.0.0.1:${port}/status`, {
      signal: AbortSignal.timeout(1500),
    });
    if (!res.ok) return false;
    const data = (await res.json()) as Record<string, unknown>;
    const listening = pick(data, 'listening', 'listen') ?? `${formatHost(cfg.host)}:${cfg.port}`;
    const tls = pick(data, 'tls') ?? cfg.tls;
    const crypto = pick(data, 'crypto') ?? (cryptoEnabled(cfg) ? '开启' : '关闭');
    const session = pick(data, 'session') ?? cfg.session;
    console.log(`  监听:      ${listening} (tls: ${tls})`);
    console.log(
      `  加密模式:  crypto: ${cfg.crypto} → ${crypto}${cfg.crypto === 'auto' ? ' (仅 tls:path 真证书让位)' : ''}`,
    );
    console.log(`  会话策略:  ${session}`);
    const sessions = data.activeSessions ?? data.sessions;
    if (sessions != null) console.log(`  活跃会话:  ${String(sessions)}`);
    return true;
  } catch {
    return false; // control endpoint down → fall back to config + audit tail
  }
}

async function printStatusFromConfig(cfg: GatewayConfig): Promise<void> {
  console.log(`  监听:      ${formatHost(cfg.host)}:${cfg.port} (tls: ${cfg.tls})`);
  const on = cryptoEnabled(cfg);
  console.log(
    `  加密模式:  crypto: ${cfg.crypto} → ${on ? '开启' : '关闭'}${cfg.crypto === 'auto' ? ' (仅 tls:path 真证书让位)' : ''}`,
  );
  console.log(`  会话策略:  ${cfg.session} (${describeSession(cfg.session)})`);
  const audit = await readAuditTail(10);
  if (audit.length === 0) {
    console.log('  最近审计:  （无审计记录）');
  } else {
    console.log('  最近审计:');
    for (const line of audit) console.log(`  ${line}`);
  }
  if (cfg.controlPort != null) {
    console.log('  （controlPort 不可达，以上为配置视图；以网关进程内状态为准）');
  }
}

// --- ca --------------------------------------------------------------------

/**
 * `remote-my-dsh ca` (PLAN.md §7): export the tls:auto root CA for optional
 * installation on the client. Prints the PEM to stdout and the on-disk path,
 * plus install instructions and the §7 note that once installed TLS becomes a
 * verifiable layer and the user may explicitly drop the self-encryption layer
 * (crypto: off). If no pair exists yet, the self-signed pair is generated on
 * the spot (the leaf is what the gateway would serve under tls:auto).
 */
async function cmdCa(): Promise<void> {
  await ensureProfileDir();
  const cfg = await loadConfigOrDefaults();

  const res = ensureSelfSigned(tlsDir());

  console.log('DSH 远程网关 — 自签根证书导出（tls: auto）');
  console.log('');
  console.log(`证书文件: ${res.rootCaPath}`);
  if (res.renewed) {
    console.log('  本次新生成证书；若网关正在运行，需重启/热重载后新证书才对外生效。');
  }
  console.log('');
  console.log(res.rootCaPem.trimEnd());
  console.log('');

  console.log('证书 SAN（浏览器按这些地址匹配，已覆盖本机访问地址）:');
  for (const s of res.sans) console.log(`  ${s}`);
  console.log('');

  if (cfg.tls !== 'auto') {
    console.log(`提示: 当前 gateway.yml 为 tls: ${cfg.tls}，不是 tls: auto。`);
    console.log('  证书已就绪；改为 tls: auto 后网关即以自签 TLS 对外服务。');
    console.log('');
  }

  console.log('安装到"受信任的根证书颁发机构"（一次性、可选，用于消除浏览器告警）:');
  console.log('  Windows: 双击证书文件 -> 安装证书 -> 本地计算机 -> 手动选择存储区 -> "受信任的根证书颁发机构"；');
  console.log('           或 Win+R 运行 certmgr.msc 手动导入。');
  console.log('  macOS:   双击证书 -> 钥匙串访问 -> 系统 -> 证书 -> 信任 -> 选择"始终信任"。');
  console.log('  Linux:   sudo cp <证书文件> /usr/local/share/ca-certificates/remote-my-dsh-ca.crt');
  console.log('           && sudo update-ca-certificates');
  console.log('');
  console.log('安装后 TLS 成为可验证层（浏览器不再告警）；需要减层时再显式配置 crypto: off。');
}

// --- helpers ---------------------------------------------------------------

/** First non-internal IPv4 address, used for the LAN access URL hint. */
function lanAddresses(): string[] {
  const out: string[] = [];
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const entry of ifaces[name] ?? []) {
      if (entry.family === 'IPv4' && !entry.internal) out.push(entry.address);
    }
  }
  return out;
}

function formatHost(host: string): string {
  return host === '::' ? '[::]' : host;
}

function fmtDuration(ms: number): string {
  const h = ms / 3600_000;
  if (Number.isInteger(h)) return `${h}h`;
  const m = ms / 60_000;
  if (Number.isInteger(m)) return `${m}m`;
  const s = ms / 1000;
  if (Number.isInteger(s)) return `${s}s`;
  return `${ms}ms`;
}

/** Human-readable session policy; falls back to the raw string on parse failure
 * so `status` never crashes on a misbehaving config parser. */
function describeSession(session: string): string {
  try {
    const policy = parseSessionPolicy(session);
    return policy.fixed
      ? `固定时长 ${fmtDuration(policy.durationMs)}`
      : `浏览器使用期 + ${fmtDuration(policy.durationMs)} 宽限`;
  } catch {
    return session;
  }
}

function pick(data: Record<string, unknown>, ...keys: string[]): unknown {
  for (const k of keys) if (data[k] !== undefined) return data[k];
  return undefined;
}

/** Last N lines of the JSONL audit log, formatted as `time  event  source`. */
async function readAuditTail(maxLines: number): Promise<string[]> {
  const p = path.join(profileDir(), 'remote-audit.log');
  let text: string;
  try {
    text = await fs.readFile(p, 'utf8');
  } catch {
    return [];
  }
  const lines = text
    .split('\n')
    .filter((l) => l.trim().length > 0)
    .slice(-maxLines);
  return lines.map((line) => {
    try {
      const j = JSON.parse(line) as Record<string, unknown>;
      // Audit records use the `ts` key (src/auth/audit.ts); keep the older
      // spellings as a fallback for pre-v8 log files.
      const time = pick(j, 'ts', 'time', 'timestamp') ?? '';
      const evt = pick(j, 'event', 'type') ?? '';
      const src = pick(j, 'from', 'source', 'ip', 'src') ?? '';
      return `${String(time).padEnd(22)} ${String(evt).padEnd(12)} ${String(src)}`.trimEnd();
    } catch {
      return line; // keep raw line for non-JSON garbage
    }
  });
}
