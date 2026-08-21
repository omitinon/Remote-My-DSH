/** Type declarations for the protocol core (src/protocol/core.js). */

export const PROTOCOL_VERSION: number;
export const KEY_LEN: number;
export const SESSION_ID_LEN: number;
export const NONCE_LEN: number;
export const CHALLENGE_TTL_MS: number;
export const PBKDF2_ITERATIONS_DEFAULT: number;
export const PBKDF2_ITERATIONS_MIN: number;
export const PBKDF2_ITERATIONS_TOKEN: number;
export const RPC_PATH: string;
export const SEQ_WINDOW_DEFAULT: number;
export const HEADER_LEN: number;
export const DIR_C2S: number;
export const DIR_S2C: number;
export const CONTROL_PATH_REGISTER_DEVICE: string;
export const INFO: {
  proof: string;
  session: string;
  c2s: string;
  s2c: string;
  tab: string;
  refresh: string;
  rotate: string;
  resumeProof: string;
  deviceProof: string;
  deviceProofResponse: string;
  refreshEnvelope: string;
  refreshProof: string;
  ridProof: string;
};

export class ProtocolError extends Error {
  code: string;
}

export function randomBytes(n: number): Uint8Array;
export function randomSessionId(): Uint8Array;
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean;
export function b64(buf: Uint8Array | ArrayBuffer): string;
export function unb64(s: string): Uint8Array;

export function pbkdf2(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array>;
export function hkdf(
  ikm: Uint8Array,
  info: Uint8Array,
  salt?: Uint8Array | null,
  len?: number,
): Promise<Uint8Array>;
/** AEAD key material is plain 32-byte bytes in the v9 engine model; "import"
 * is a no-op that returns the same bytes (former aesKeyFromBytes). */
export function aeadKeyFromBytes(bytes: Uint8Array): Promise<Uint8Array>;
export function aeadEncrypt(key: Uint8Array, nonce: Uint8Array, data: Uint8Array): Promise<Uint8Array>;
export function aeadDecrypt(key: Uint8Array, nonce: Uint8Array, data: Uint8Array): Promise<Uint8Array>;
export function generateEcdhKeyPair(): Promise<{
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}>;
/** No-op passthrough (engines consume the raw 65B public key directly). */
export function importEcdhPublicKey(raw: Uint8Array): Promise<Uint8Array>;
export function ecdhSecret(privateKey: Uint8Array, peerRaw: Uint8Array): Promise<Uint8Array>;

export function deriveProofKey(k: Uint8Array): Promise<Uint8Array>;
export function deriveResumeProofKey(ks: Uint8Array): Promise<Uint8Array>;
export function encodeResumeProofPlain(args: {
  op: string;
  version: number;
  sessionId: string;
  tabNonce: string;
  challenge: string;
  serverRandom: string;
}): Uint8Array;
export function deriveDeviceProofKey(ikm: Uint8Array): Promise<Uint8Array>;
export function deriveDeviceProofResponseKey(ikm: Uint8Array): Promise<Uint8Array>;
export function deriveRefreshEnvelopeKey(ikm: Uint8Array, salt: Uint8Array): Promise<Uint8Array>;
export function encodeRefreshEnvelopePlain(args: {
  op: string;
  version: number;
  deviceId: string;
  sessionId?: string;
  challenge: string;
  ridHex: string;
  refresh: string;
}): Uint8Array;
export function encodeDeviceProofResponsePlain(args: {
  op: string;
  version: number;
  deviceId: string;
  sessionId?: string;
  challenge: string;
  ridHex: string;
  refresh: string;
}): Uint8Array;
export function decodeRefreshEnvelopePlain(bytes: Uint8Array): {
  op: string;
  version: number;
  deviceId: string;
  sessionId: string;
  challenge: string;
  ridHex: string;
  refresh: string;
};
export function encodeDeviceProofPlain(args: {
  op: string;
  version: number;
  deviceId: string;
  ridHex: string;
  challenge: string;
  serverEphemeralPublicKey: string;
  devicePublicKey: string;
}): Uint8Array;
export function deriveRidProofKey(rid: Uint8Array): Promise<Uint8Array>;
export function encodeRidProofPlain(args: {
  op: string;
  version: number;
  deviceId: string;
}): Uint8Array;
/** CLIENT-COMPAT ONLY (审查修复 F2): the AEAD control-layer refresh was removed
 * from the server; these primitives survive so the shipped client bundle keeps
 * compiling until it migrates to the device-proof flow. */
export function deriveRefreshProofKey(ikm: Uint8Array): Promise<Uint8Array>;
export function encodeRefreshProofPlain(args: {
  op: string;
  version: number;
  deviceId: string;
  ridHex: string;
}): Uint8Array;
export function deriveSessionKey(k: Uint8Array, ss: Uint8Array, salt: Uint8Array): Promise<Uint8Array>;
export function deriveDirectionKeys(ks: Uint8Array): Promise<{ c2s: Uint8Array; s2c: Uint8Array }>;
export function deriveRotatedKey(ks: Uint8Array, serverRandom: Uint8Array): Promise<Uint8Array>;
export function deriveTabKey(
  ks: Uint8Array,
  tabNonce: Uint8Array,
  serverRandom: Uint8Array,
): Promise<Uint8Array>;
export function deriveRefreshKey(rid: Uint8Array, serverRandom: Uint8Array): Promise<Uint8Array>;

export function seqNonce(seq: number): Uint8Array;
export function encodeFrame(
  key: Uint8Array,
  sessionId: Uint8Array,
  dir: number,
  seq: number,
  payload: Uint8Array,
  paddingBytes?: number,
): Promise<Uint8Array>;
export function decodeFrame(
  key: Uint8Array,
  frame: Uint8Array,
): Promise<{ seq: number; dir: number; sessionId: Uint8Array; payload: Uint8Array }>;
export function jsonPayload(obj: unknown): Uint8Array;
export function parsePayload(bytes: Uint8Array): any;

export class SeqState {
  constructor(windowSize?: number);
  next: number;
  size: number;
  take(): number;
  check(seq: number): 'ok' | 'dup' | 'stale' | 'ahead';
  accept(seq: number): void;
}

/** Frame payload types. */
export type Payload =
  | { t: 'req'; v: 1; rpcId: string; method: string; path: string; headers: Record<string, string>; body?: string }
  | { t: 'res'; v: 1; rpcId: string; status: number; headers: Record<string, string>; body?: string }
  | { t: 'evt'; v: 1; data?: string; close?: boolean }
  | { t: 'conf'; v: 1; sessionId: string }
  | { t: 'rot'; v: 1; serverRandom: string; newSessionId: string }
  | { t: 'close'; v: 1 };
