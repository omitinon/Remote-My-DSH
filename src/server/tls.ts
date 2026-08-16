// TLS stage implementation (PLAN.md §3/§8 stage 3): 'off' -> plain http;
// a cert path -> https with the PEM files loaded. 'auto' ensures the
// self-signed root CA + leaf pair (src/server/selfsigned.ts) exists in the
// profile dir (<profile>/tls, sibling of gateway.yml) and serves it. Failures
// stay fail-loud, matching the original tls:auto contract.
import fs from 'node:fs';
import path from 'node:path';
import { profileDir } from '../config.js';
import type { GatewayConfig } from '../config.js';
import { ensureSelfSigned } from './selfsigned.js';

export type { SelfSignedResult, SanSet } from './selfsigned.js';
export { probeSans, generateSelfSignedTls, ensureSelfSigned } from './selfsigned.js';

export interface TlsResolution {
  https: boolean;
  options?: {
    key: string;
    cert: string;
  };
}

/** Profile tls directory: <profile>/tls (sibling of gateway.yml). */
export function tlsDir(): string {
  return path.join(profileDir(), 'tls');
}

/**
 * Resolve key/cert PEM content from a tls config value.
 * tls:'auto' ensures the self-signed pair exists (generating it on first use
 * or on expiry / SAN drift), then returns it. Function signature is stable —
 * src/index.ts depends on it.
 */
export function resolveTlsOptions(cfg: GatewayConfig): TlsResolution {
  if (cfg.tls === 'off') return { https: false };
  if (cfg.tls === 'auto') {
    const res = ensureSelfSigned(tlsDir());
    return { https: true, options: { key: res.keyPem, cert: res.certPem } };
  }
  const { key, cert } = readKeyCert(cfg.tls);
  return { https: true, options: { key, cert } };
}

/**
 * Resolve key/cert PEM content from a tls config value:
 *  - a directory is expected to contain cert.pem and key.pem;
 *  - a file may be either a combined bundle (cert + key PEM blocks) or a key
 *    file with the cert next to it as <basename>.crt/.cert.pem.
 */
function readKeyCert(p: string): { key: string; cert: string } {
  const st = fs.statSync(p);
  if (st.isDirectory()) {
    const cert = readText(path.join(p, 'cert.pem'));
    const key = readText(path.join(p, 'key.pem'));
    return { key, cert };
  }
  const content = fs.readFileSync(p, 'utf8');
  const keyBlocks = extractPem(content, (h) => h.includes('PRIVATE KEY'));
  const certBlocks = extractPem(content, (h) => h.includes('CERTIFICATE'));
  if (keyBlocks.length > 0 && certBlocks.length > 0) {
    // Combined bundle: a real certificate that terminates at the gateway.
    return { key: keyBlocks.join('\n'), cert: certBlocks.join('\n') };
  }
  // Maybe the path points at a key and the cert sits beside it.
  const dir = path.dirname(p);
  const base = path.basename(p);
  const candidates = [
    path.join(dir, path.basename(base, path.extname(base)) + '.crt'),
    path.join(dir, path.basename(base, path.extname(base)) + '.cert.pem'),
    path.join(dir, 'cert.pem'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      const cert = readText(c);
      return { key: content, cert };
    }
  }
  throw new Error(`gateway: cannot find a PEM certificate for tls: ${p}`);
}

function readText(p: string): string {
  if (!fs.existsSync(p)) {
    throw new Error(`gateway: tls file not found: ${p}`);
  }
  return fs.readFileSync(p, 'utf8');
}

function extractPem(content: string, match: (header: string) => boolean): string[] {
  const out: string[] = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    const header = m[1];
    if (!match(header)) continue;
    const end = content.indexOf(`-----END ${header}-----`, m.index);
    if (end === -1) continue;
    out.push(content.slice(m.index, end + `-----END ${header}-----`.length));
    re.lastIndex = end + `-----END ${header}-----`.length;
  }
  return out;
}
