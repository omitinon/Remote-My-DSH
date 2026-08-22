// Self-signed TLS generation for `tls: auto` (PLAN.md §3/§8 stage 3).
//
// Generates a root CA + leaf certificate pair whose SANs cover the actual
// access IP/host names (v6 acceptance: "SAN 必须含实际访问用的 IP/主机名"),
// persists them under a caller-supplied directory (the gateway uses
// <profile>/tls), and reuses them until the leaf expires or the SAN set no
// longer covers the machine's current addresses (auto-renew).
//
// This module deliberately has NO runtime dependency on src/config.ts so the
// test suite can import it directly under Node's type-stripping (Node does not
// rewrite '.js' specifiers to '.ts'). Every entry point takes the target
// directory explicitly.
//
// File layout (dir is e.g. <profile>/tls):
//   root-ca.pem      self-signed root CA   -> exported by `remote-my-dsh ca`
//   server-cert.pem  leaf cert chained with the root CA (what the HTTPS
//                    listener presents; clients that installed the root CA can
//                    verify the chain)
//   server-key.pem   leaf private key
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import forge from 'node-forge';

/** Result of ensuring / generating the self-signed pair. */
export interface SelfSignedResult {
  /** Directory holding the artifacts. */
  dir: string;
  rootCaPath: string;
  certPath: string;
  keyPath: string;
  /** Root CA PEM — installed by the user; printed by `remote-my-dsh ca`. */
  rootCaPem: string;
  /** Leaf + root chain PEM — what the HTTPS listener presents. */
  certPem: string;
  keyPem: string;
  /** SAN entries baked into the leaf cert, formatted 'ip:..' / 'dns:..'. */
  sans: string[];
  /** true when this call (re)generated the pair; false when reusing cached files. */
  renewed: boolean;
}

/** SAN entries the gateway should cover on every generated certificate. */
export interface SanSet {
  ips: string[];
  dns: string[];
}

export const ROOT_CN = 'DSH Remote My DSH Root CA';
export const LEAF_CN = 'DSH Remote My DSH';
const ORG = 'DSH Remote My DSH';
/** RSA modulus. forge has no pure-JS P-256 generator; RSA 2048 is the audited
 * default and is universally accepted by browsers. */
const KEY_BITS = 2048;
/** Root CA lifetime: 10 years (PLAN.md §8 stage 3). */
const ROOT_VALIDITY_MS = 10 * 365 * 24 * 3600 * 1000;
/** Leaf certificate lifetime: 1 year. */
const LEAF_VALIDITY_MS = 365 * 24 * 3600 * 1000;
/** Regenerate early: a cached leaf is reused only while > 30 days remain. */
const RENEW_GRACE_MS = 30 * 24 * 3600 * 1000;
/** Clock-skew buffer on notBefore. */
const SKEW_BUFFER_MS = 60 * 60 * 1000;

/** Write a small set of related files with recoverable temp/backup semantics. */
export function recoverableWriteFiles(dir: string, files: Record<string, string>): void {
  fs.mkdirSync(dir, { recursive: true });
  const nonce = `${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`;
  const entries = Object.entries(files).map(([name, content]) => ({
    target: path.join(dir, name),
    temp: path.join(dir, `${name}.${nonce}.tmp`),
    backup: path.join(dir, `${name}.${nonce}.bak`),
    content,
  }));
  const moved: typeof entries = [];
  const installed = new Set<typeof entries[number]>();
  try {
    for (const entry of entries) fs.writeFileSync(entry.temp, entry.content, { mode: 0o600 });
    for (const entry of entries) {
      try { fs.chmodSync(entry.temp, 0o600); } catch { /* best effort */ }
      if (fs.existsSync(entry.target)) { fs.renameSync(entry.target, entry.backup); moved.push(entry); }
    }
    for (const entry of entries) { fs.renameSync(entry.temp, entry.target); installed.add(entry); }
    for (const entry of moved) {
      try { fs.rmSync(entry.backup, { force: true }); } catch { /* best effort */ }
    }
  } catch (err) {
    for (const entry of installed) {
      try { fs.rmSync(entry.target, { force: true }); } catch { /* best effort */ }
    }
    for (const entry of moved.reverse()) {
      try { if (fs.existsSync(entry.backup)) fs.renameSync(entry.backup, entry.target); } catch { /* best effort */ }
    }
    for (const entry of entries) {
      for (const file of [entry.temp, entry.backup]) {
        try { fs.rmSync(file, { force: true }); } catch { /* best effort */ }
      }
    }
    throw err;
  }
}

/**
 * Probe the addresses a client may actually use to reach the gateway (v6):
 * every non-internal IPv4/IPv6 interface address + loopback + hostname.
 * Addresses node-forge cannot encode (e.g. IPv4-mapped IPv6, scoped IPv6) are
 * skipped rather than aborting the run.
 */
export function probeSans(): SanSet {
  const ips = new Set<string>(['127.0.0.1', '::1']);
  const dns = new Set<string>(['localhost']);
  const hostname = os.hostname().trim();
  if (hostname.length > 0) dns.add(hostname);

  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const entry of ifaces[name] ?? []) {
      if (entry.internal) continue;
      const addr = entry.family === 'IPv6' ? entry.address.split('%')[0] : entry.address;
      if (!addr) continue;
      if (!ipEncodable(addr)) continue; // unencodable -> skip
      ips.add(addr);
    }
  }
  return { ips: [...ips], dns: [...dns] };
}

/**
 * Ensure the self-signed pair exists in `dir`. Reuses the cached files while
 * the leaf is valid (> 30 days left) AND its SANs still cover the current
 * probe set; otherwise regenerates the pair (leaf + root CA together so the
 * exported root always matches the served leaf).
 */
export function ensureSelfSigned(dir: string): SelfSignedResult {
  const rootCaPath = path.join(dir, 'root-ca.pem');
  const certPath = path.join(dir, 'server-cert.pem');
  const keyPath = path.join(dir, 'server-key.pem');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath) && fs.existsSync(rootCaPath)) {
    try {
      const keyPem = fs.readFileSync(keyPath, 'utf8');
      const certPem = fs.readFileSync(certPath, 'utf8');
      const rootCaPem = fs.readFileSync(rootCaPath, 'utf8');
      const leaf = forge.pki.certificateFromPem(certPem);
      const root = forge.pki.certificateFromPem(rootCaPem);
      const cachedSans = certificateSans(leaf);
      const now = Date.now();
      const leafUsage = leaf.getExtension('extKeyUsage') as { serverAuth?: boolean } | undefined;
      const leafBasic = leaf.getExtension('basicConstraints') as { cA?: boolean } | undefined;
      const rootBasic = root.getExtension('basicConstraints') as { cA?: boolean } | undefined;
      const rootUsage = root.getExtension('keyUsage') as { keyCertSign?: boolean } | undefined;
      const valid = leaf.validity.notBefore.getTime() <= now + SKEW_BUFFER_MS &&
        leaf.validity.notAfter.getTime() > now + RENEW_GRACE_MS &&
        root.validity.notBefore.getTime() <= now + SKEW_BUFFER_MS && root.validity.notAfter.getTime() > now &&
        leafBasic?.cA === false && leafUsage?.serverAuth === true && rootBasic?.cA === true && rootUsage?.keyCertSign === true;
      const key = forge.pki.privateKeyFromPem(keyPem);
      const leafPublic = leaf.publicKey as forge.pki.rsa.PublicKey;
      const keyMatches = key.n.toString(16) === leafPublic.n.toString(16) && key.e.toString(16) === leafPublic.e.toString(16);
      if (valid && keyMatches && root.verify(leaf) && cachedSans.size > 0 && coversProbeSans(cachedSans)) {
        return { dir, rootCaPath, certPath, keyPath, rootCaPem, certPem, keyPem, sans: [...cachedSans], renewed: false };
      }
    } catch { /* damaged or mismatched cache is renewed below */ }
  }

  console.warn(
    'gateway: tls:auto self-signed cert missing / expired / not covering the current access addresses — generating a new pair',
  );
  const res = generateSelfSignedTls(dir);
  console.warn('gateway: tls:auto generated (root CA: %s)', res.rootCaPath);
  return res;
}

/**
 * (Re)generate the root CA + leaf pair and persist the three PEM files.
 * Exposed for `remote-my-dsh ca` and tests; `dir` is explicit so callers can use
 * an arbitrary target directory.
 */
export function generateSelfSignedTls(dir: string): SelfSignedResult {
  const sans = probeSans();

  // Both pairs are generated up front so the exported root always signs the
  // served leaf.
  const caKeys = forge.pki.rsa.generateKeyPair({ bits: KEY_BITS, workers: -1 });
  const leafKeys = forge.pki.rsa.generateKeyPair({ bits: KEY_BITS, workers: -1 });
  const now = Date.now();

  // --- root CA (self-signed, 10 years) ---
  const caCert = forge.pki.createCertificate();
  caCert.publicKey = caKeys.publicKey;
  // Leading 0x01 keeps the serial a positive DER INTEGER regardless of the
  // following random bytes.
  caCert.serialNumber = '01' + forge.util.bytesToHex(forge.random.getBytesSync(7));
  caCert.validity.notBefore = new Date(now - SKEW_BUFFER_MS);
  caCert.validity.notAfter = new Date(now + ROOT_VALIDITY_MS);
  const caSubject: forge.pki.CertificateField[] = [
    { name: 'commonName', value: ROOT_CN },
    { name: 'organizationName', value: ORG },
  ];
  caCert.setSubject(caSubject);
  caCert.setIssuer(caSubject);
  caCert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true },
    { name: 'subjectKeyIdentifier' },
  ]);
  caCert.sign(caKeys.privateKey, forge.md.sha256.create());

  // --- leaf cert (1 year, signed by the root CA) ---
  const leafCert = forge.pki.createCertificate();
  leafCert.publicKey = leafKeys.publicKey;
  leafCert.serialNumber = '01' + forge.util.bytesToHex(forge.random.getBytesSync(7));
  leafCert.validity.notBefore = caCert.validity.notBefore;
  leafCert.validity.notAfter = new Date(now + LEAF_VALIDITY_MS);
  leafCert.setSubject([
    { name: 'commonName', value: LEAF_CN },
    { name: 'organizationName', value: ORG },
  ]);
  leafCert.setIssuer(caCert.subject.attributes);
  leafCert.setExtensions([
    { name: 'basicConstraints', cA: false, critical: true },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true, critical: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectKeyIdentifier' },
    { name: 'authorityKeyIdentifier', keyIdentifier: true },
    {
      name: 'subjectAltName',
      altNames: [
        ...sans.dns.map((value) => ({ type: 2, value })),
        ...sans.ips.map((ip) => ({ type: 7, ip })),
      ],
    },
  ]);
  leafCert.sign(caKeys.privateKey, forge.md.sha256.create());

  const rootCaPem = forge.pki.certificateToPem(caCert);
  const leafPem = forge.pki.certificateToPem(leafCert);
  const keyPem = forge.pki.privateKeyToPem(leafKeys.privateKey);
  // Cert served to clients is the chain (leaf + root) so the listener is
  // self-contained when the client installed the exported root CA.
  const certPem = `${leafPem}${rootCaPem}`;

  recoverableWriteFiles(dir, {
    'root-ca.pem': rootCaPem,
    'server-cert.pem': certPem,
    'server-key.pem': keyPem,
  });


  return {
    dir,
    rootCaPath: path.join(dir, 'root-ca.pem'),
    certPath: path.join(dir, 'server-cert.pem'),
    keyPath: path.join(dir, 'server-key.pem'),
    rootCaPem,
    certPem,
    keyPem,
    sans: formatSans(sans),
    renewed: true,
  };
}

// --- helpers ---------------------------------------------------------------

/** Parse the FIRST certificate block of a (possibly chained) PEM file. */
function readLeafCertificate(certPath: string): forge.pki.Certificate | null {
  try {
    const text = fs.readFileSync(certPath, 'utf8');
    return forge.pki.certificateFromPem(text);
  } catch {
    return null;
  }
}

/**
 * Can node-forge encode this address as an iPAddress SAN? forge >= 1.3 ships
 * util.bytesFromIP (IPv4 -> 4B, IPv6 -> 16B) but its type stubs lack it, so
 * call it defensively; if it is ever absent we do not filter and let the
 * generator fail loud on an unencodable address.
 */
function ipEncodable(addr: string): boolean {
  const f = (forge.util as unknown as { bytesFromIP?: (ip: string) => string | null }).bytesFromIP;
  return f ? f(addr) !== null : true;
}

interface AltName {
  type?: number;
  value?: string;
  ip?: string;
}

/** Extract the leaf's SAN entries as 'dns:<lower>' / 'ip:<lower>'. */
function certificateSans(cert: forge.pki.Certificate): Set<string> {
  const out = new Set<string>();
  const ext = cert.getExtension('subjectAltName') as { altNames?: AltName[] } | undefined;
  for (const n of ext?.altNames ?? []) {
    if (n.type === 2 && n.value) out.add(`dns:${n.value.toLowerCase()}`);
    else if (n.type === 7 && n.ip) out.add(`ip:${n.ip.toLowerCase()}`);
  }
  return out;
}

/** Do the cached SANs still cover everything probeSans() wants today? */
function coversProbeSans(cached: Set<string>): boolean {
  const cur = probeSans();
  return (
    cur.dns.every((d) => cached.has(`dns:${d.toLowerCase()}`)) &&
    cur.ips.every((ip) => cached.has(`ip:${ip.toLowerCase()}`))
  );
}

function formatSans(sans: SanSet): string[] {
  return [...sans.ips.map((ip) => `ip:${ip}`), ...sans.dns.map((d) => `dns:${d}`)];
}
