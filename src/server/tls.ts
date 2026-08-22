// TLS resolution and certificate import helpers.
import fs from 'node:fs';
import path from 'node:path';
import { createHash, createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { profileDir } from '../config.js';
import type { GatewayConfig } from '../config.js';
import { ensureSelfSigned } from './selfsigned.js';
import forge from 'node-forge';

export type { SelfSignedResult, SanSet } from './selfsigned.js';
export { probeSans, generateSelfSignedTls, ensureSelfSigned } from './selfsigned.js';

export interface TlsResolution { https: boolean; options?: { key: string; cert: string } }
export interface ImportedTlsMetadata { subject: string; issuer: string; validFrom: string; validTo: string; san: string[] }

/** Metadata for the leaf certificate actually presented by the gateway. */
export interface ServerFingerprint {
  sha256: string;
  algorithm: 'sha256';
  san: string[];
  notAfter: string;
}

export function tlsDir(): string { return path.join(profileDir(), 'tls'); }
export function customTlsDir(profile: string): string { return path.join(profile, 'tls'); }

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
 * Calculate metadata for the leaf certificate served by the configured TLS
 * mode. This is read-only and never binds or rebuilds a listener. For tls:auto
 * the controlled profile files are used; generation is only attempted when the
 * pair is absent, matching the normal bootstrap location.
 */
export function serverFingerprint(cfg: GatewayConfig): ServerFingerprint | null {
  if (cfg.tls === 'off') return null;
  let keyPem: string;
  let certPem: string;
  if (cfg.tls === 'auto') {
    const dir = tlsDir();
    const certPath = path.join(dir, 'server-cert.pem');
    const keyPath = path.join(dir, 'server-key.pem');
    if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) throw new Error('gateway: tls:auto certificate pair is not available');
    certPem = readText(certPath);
    keyPem = readText(keyPath);
  } else {
    ({ key: keyPem, cert: certPem } = readKeyCert(cfg.tls));
  }
  const certs = extractPem(certPem, (h) => h === 'CERTIFICATE');
  const leafPem = certs.find((pem) => { try { return matchingPublicKey(keyPem, pem); } catch { return false; } });
  if (!leafPem) throw new Error('gateway: TLS certificate does not match its private key');
  return fingerprintCertificate(new X509Certificate(leafPem));
}

/** Pure certificate metadata calculation from a Node X509Certificate. */
export function fingerprintCertificate(cert: X509Certificate): ServerFingerprint {
  const sans: string[] = [];
  for (const item of (cert.subjectAltName ?? '').split(/,\s*/)) {
    const m = item.match(/^DNS:\s*(.+)$/i);
    if (m) sans.push(`dns:${m[1]}`);
    else {
      const ip = item.match(/^(?:IP Address|IP):\s*(.+)$/i);
      if (ip) sans.push(`ip:${ip[1]}`);
    }
  }
  return {
    sha256: createHash('sha256').update(cert.raw).digest('hex').match(/../g)!.join(':').toUpperCase(),
    algorithm: 'sha256',
    san: sans,
    notAfter: new Date(cert.validTo).toISOString(),
  };
}

function readKeyCert(p: string): { key: string; cert: string } {
  const st = fs.statSync(p);
  if (st.isDirectory()) {
    // Imported certificates use the controlled profile filenames; retain the
    // historical cert.pem/key.pem directory contract for tls:path callers.
    const certName = fs.existsSync(path.join(p, 'custom-cert.pem')) ? 'custom-cert.pem' : 'cert.pem';
    const keyName = fs.existsSync(path.join(p, 'custom-key.pem')) ? 'custom-key.pem' : 'key.pem';
    return { cert: readText(path.join(p, certName)), key: readText(path.join(p, keyName)) };
  }
  const content = fs.readFileSync(p, 'utf8');
  const keys = extractPem(content, (h) => h.includes('PRIVATE KEY'));
  const certs = extractPem(content, (h) => h === 'CERTIFICATE');
  if (keys.length && certs.length) return { key: keys.join('\n'), cert: certs.join('\n') };
  const dir = path.dirname(p), base = path.basename(p);
  for (const c of [path.join(dir, path.basename(base, path.extname(base)) + '.crt'), path.join(dir, path.basename(base, path.extname(base)) + '.cert.pem'), path.join(dir, 'cert.pem')]) {
    if (fs.existsSync(c)) return { key: content, cert: readText(c) };
  }
  throw new Error(`gateway: cannot find a PEM certificate for tls: ${p}`);
}
function readText(p: string): string { if (!fs.existsSync(p)) throw new Error(`gateway: tls file not found: ${p}`); return fs.readFileSync(p, 'utf8'); }
export function extractPem(content: string, match: (header: string) => boolean): string[] {
  const out: string[] = [], re = /-----BEGIN ([A-Z0-9 ]+)-----/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    const header = m[1]; if (!match(header)) continue;
    const endMarker = `-----END ${header}-----`, end = content.indexOf(endMarker, m.index);
    if (end < 0) throw new Error(`invalid PEM: missing END ${header}`);
    out.push(content.slice(m.index, end + endMarker.length)); re.lastIndex = end + endMarker.length;
  }
  return out;
}

function field(attrs: forge.pki.CertificateField[], name: string): string {
  return String(attrs.find((a) => a.name === name || a.shortName === name)?.value ?? attrs[0]?.value ?? '');
}

/** Compare distinguished names without relying on forge object identity. */
function sameName(a: forge.pki.CertificateField[], b: forge.pki.CertificateField[]): boolean {
  const normalize = (attrs: forge.pki.CertificateField[]) => attrs.map((x) => [
    String(x.type ?? x.name ?? '').toLowerCase(), String(x.value ?? ''),
  ]).sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y)));
  return JSON.stringify(normalize(a)) === JSON.stringify(normalize(b));
}

/** Compare the canonical DER SubjectPublicKeyInfo representation. This works for
 * RSA, EC and other key types accepted by node:https, unlike RSA n/e comparison. */
function matchingPublicKey(keyPem: string, certPem: string): boolean {
  const key = createPrivateKey(keyPem);
  const keyDer = createPublicKey(key).export({ type: 'spki', format: 'der' });
  const certDer = new X509Certificate(certPem).publicKey.export({ type: 'spki', format: 'der' });
  return keyDer.equals(certDer);
}

/** Strictly parse and validate a user supplied certificate/key pair. */
export function validateTlsImport(certPem?: unknown, keyPem?: unknown, bundlePem?: unknown): { certPem: string; keyPem: string; metadata: ImportedTlsMetadata } {
  if ((certPem !== undefined && keyPem !== undefined) === (bundlePem !== undefined)) throw new Error('provide certPem+keyPem or bundlePem');
  const source = bundlePem !== undefined ? bundlePem : `${certPem}\n${keyPem}`;
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > 256 * 1024) throw new Error('PEM material too large');
  const certs = extractPem(source, (h) => h === 'CERTIFICATE');
  const keys = extractPem(source, (h) => h.includes('PRIVATE KEY'));
  if (certs.length < 1 || keys.length !== 1) throw new Error('exactly one private key and at least one certificate are required');
  let parsed: forge.pki.Certificate[];
  try { parsed = certs.map((pem) => forge.pki.certificateFromPem(pem)); } catch { throw new Error('invalid certificate PEM'); }
  if (/BEGIN ENCRYPTED PRIVATE KEY|Proc-Type:\s*4,ENCRYPTED/i.test(keys[0])) {
    throw new Error('encrypted private keys are not supported');
  }
  try { createPrivateKey(keys[0]); } catch (err) {
    const msg = String((err as Error).message ?? err);
    if (/encrypted|passphrase|password|bad decrypt/i.test(msg)) throw new Error('encrypted private keys are not supported');
    throw new Error('invalid private key PEM');
  }
  const leafIndex = certs.findIndex((pem) => { try { return matchingPublicKey(keys[0], pem); } catch { return false; } });
  if (leafIndex < 0) throw new Error('certificate and private key do not match');
  const leaf = parsed[leafIndex];
  const orderedCerts: forge.pki.Certificate[] = [leaf];
  const remaining = parsed.map((cert, i) => ({ cert, i })).filter(({ i }) => i !== leafIndex);
  const now = Date.now();
  while (true) {
    const child = orderedCerts[orderedCerts.length - 1];
    const next = remaining.find(({ cert }) => {
      try { return cert.verify(child); } catch { return false; }
    });
    if (!next) break;
    const issuer = next.cert;
    if (issuer.subject.hash !== child.issuer.hash && !sameName(issuer.subject.attributes, child.issuer.attributes)) throw new Error('certificate bundle contains an unrelated or incomplete chain');
    if (issuer.validity.notBefore.getTime() > now + 5 * 60_000 || issuer.validity.notAfter.getTime() <= now) throw new Error('certificate is not currently valid');
    const basic = issuer.getExtension('basicConstraints') as { cA?: boolean } | undefined;
    if (basic?.cA !== true) throw new Error('intermediate certificate must be a CA certificate');
    const keyUsage = issuer.getExtension('keyUsage') as { keyCertSign?: boolean } | undefined;
    if (keyUsage && keyUsage.keyCertSign !== true) throw new Error('intermediate certificate cannot sign certificates');
    orderedCerts.push(issuer);
    remaining.splice(remaining.indexOf(next), 1);
  }
  if (remaining.length > 0) throw new Error('certificate bundle contains an unrelated or incomplete chain');
  if (leaf.validity.notBefore.getTime() > now + 5 * 60_000 || leaf.validity.notAfter.getTime() <= now) throw new Error('certificate is not currently valid');
  const basic = leaf.getExtension('basicConstraints') as { cA?: boolean } | undefined;
  if (basic?.cA === true) throw new Error('certificate must not be a CA certificate');
  const usage = leaf.getExtension('extKeyUsage') as { serverAuth?: boolean } | undefined;
  if (usage && usage.serverAuth !== true) throw new Error('certificate is not valid for server authentication');
  const sans: string[] = [];
  const san = leaf.getExtension('subjectAltName') as { altNames?: Array<{ type?: number; value?: string; ip?: string }> } | undefined;
  if (san && !(san.altNames ?? []).some((n) => n.type === 2 || n.type === 7)) throw new Error('certificate SAN must contain a DNS or IP server identity');
  for (const n of san?.altNames ?? []) sans.push(n.type === 7 ? `ip:${n.ip}` : n.type === 2 ? `dns:${n.value}` : '');
  return { certPem: orderedCerts.map((cert) => forge.pki.certificateToPem(cert)).join('') + '\n', keyPem: keys[0] + '\n', metadata: { subject: field(leaf.subject.attributes, 'commonName'), issuer: field(leaf.issuer.attributes, 'commonName'), validFrom: leaf.validity.notBefore.toISOString(), validTo: leaf.validity.notAfter.toISOString(), san: sans.filter(Boolean) } };
}

/** Replace the pair as one recoverable transaction. Windows rename cannot
 * overwrite, so move both old files to backups before installing either new file. */
export function writeCustomTlsFiles(dir: string, certPem: string, keyPem: string): void {
  fs.mkdirSync(dir, { recursive: true });
  const nonce = `${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`;
  const cert = path.join(dir, 'custom-cert.pem'), key = path.join(dir, 'custom-key.pem');
  const certTmp = `${cert}.${nonce}.tmp`, keyTmp = `${key}.${nonce}.tmp`;
  const certBak = `${cert}.${nonce}.bak`, keyBak = `${key}.${nonce}.bak`;
  const moved: Array<[string, string]> = [];
  const installed = new Set<string>();
  try {
    fs.writeFileSync(certTmp, certPem, { mode: 0o600 }); fs.writeFileSync(keyTmp, keyPem, { mode: 0o600 });
    try { fs.chmodSync(certTmp, 0o600); fs.chmodSync(keyTmp, 0o600); } catch { /* best effort */ }
    for (const [target, backup] of [[cert, certBak], [key, keyBak]] as const) {
      if (fs.existsSync(target)) { fs.renameSync(target, backup); moved.push([target, backup]); }
    }
    fs.renameSync(certTmp, cert); installed.add(cert);
    fs.renameSync(keyTmp, key); installed.add(key);
    // Cleanup is not part of the install commit: a transient unlink failure
    // must not roll back an already complete pair.
    for (const [, backup] of moved) { try { fs.rmSync(backup, { force: true }); } catch { /* best effort */ } }
  } catch (err) {
    // Only remove files installed by this transaction.  Each cleanup is
    // independent: a failed unlink must not prevent restoring the other side.
    for (const target of installed) {
      try { fs.rmSync(target, { force: true }); } catch { /* best effort */ }
    }
    for (const [target, backup] of moved.reverse()) {
      try { if (fs.existsSync(backup)) fs.renameSync(backup, target); } catch { /* best effort */ }
    }
    for (const file of [certTmp, keyTmp, certBak, keyBak]) {
      try { fs.rmSync(file, { force: true }); } catch { /* best effort */ }
    }
    throw err;
  }
}
