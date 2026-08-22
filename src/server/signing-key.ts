import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const LOGIN_PARAMS_SIG_ALG = 'ed25519' as const;

export interface LoginParamsForSigning {
  salt: string;
  challenge: string;
  preSessionId: string;
  serverPub: string;
  cryptoOff: boolean;
  iterations: number;
}

/** Versioned, unambiguous representation of the six login-parameter fields. */
export function canonicalLoginParams(params: LoginParamsForSigning): Buffer {
  return Buffer.from(JSON.stringify({
    v: 1,
    salt: params.salt,
    challenge: params.challenge,
    preSessionId: params.preSessionId,
    serverPub: params.serverPub,
    cryptoOff: params.cryptoOff === true,
    iterations: Number(params.iterations),
  }), 'utf8');
}

export interface SigningKey {
  readonly privateKey: crypto.KeyObject;
  readonly publicKey: crypto.KeyObject;
  readonly publicKeySpki: Buffer;
  readonly pubId: string;
  sign(data: Uint8Array): Buffer;
}

function atomicWritePrivateKey(file: string, pem: string): void {
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(8).toString('hex')}`;
  try {
    const fd = fs.openSync(tmp, 'wx', 0o600);
    try {
      fs.writeFileSync(fd, pem, { encoding: 'utf8' });
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    try { fs.chmodSync(tmp, 0o600); } catch { /* best effort */ }
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
    throw new Error(`gateway: unable to persist signing key ${file}: ${(err as Error).message}`);
  }
}

function makeSigningKey(privateKey: crypto.KeyObject): SigningKey {
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('gateway: signing key is not Ed25519');
  }
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeySpki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const pubId = crypto.createHash('sha256').update(publicKeySpki).digest('hex');
  return {
    privateKey,
    publicKey,
    publicKeySpki,
    pubId,
    sign: (data) => crypto.sign(null, Buffer.from(data), privateKey),
  };
}

/** Load the profile key, or create it once. Existing corruption fails loudly. */
export function loadOrCreateSigningKey(profileDir: string): SigningKey {
  const file = path.join(profileDir, 'signing-key.pem');
  try {
    if (fs.existsSync(file)) {
      if (process.platform !== 'win32') {
        try { fs.chmodSync(file, 0o600); } catch (err) {
          throw new Error(`gateway: unable to restrict signing key permissions ${file}: ${(err as Error).message}`);
        }
      }
      const privateKey = crypto.createPrivateKey({ key: fs.readFileSync(file), format: 'pem' });
      return makeSigningKey(privateKey);
    }
    fs.mkdirSync(profileDir, { recursive: true });
    const pair = crypto.generateKeyPairSync('ed25519');
    const pem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    atomicWritePrivateKey(file, pem);
    return makeSigningKey(pair.privateKey);
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('gateway:')) throw err;
    throw new Error(`gateway: unable to load/generate signing key ${file}: ${(err as Error).message}`);
  }
}
