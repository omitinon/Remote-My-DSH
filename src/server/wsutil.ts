// Minimal RFC 6455 WebSocket framing (transport only — no crypto primitives
// live here). Needed because the package has no ws dependency: the gateway is
// both a WS server (outer, client -> gateway) and a WS client (inner, gateway
// -> 127.0.0.1 events.mux). Supports fragmentation reassembly, ping/pong and
// close handshakes on both roles.
import { createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OP_TEXT = 0x1;
const OP_BINARY = 0x2;

/** Cap for a pending (unauthenticated) WS upgrade handshake (PLAN §5.1):
 * a client that does not complete the frame key confirmation within ~10s is
 * destroyed — GET /login is anonymous, this bounds the memory/conn DoS face. */
export const PENDING_UPGRADE_TIMEOUT_MS = 10_000;

/**
 * Cap for a single accepted WS frame body — and for the accumulated body of a
 * fragmented message (B1). The gateway's own largest wire frame is the AEAD
 * RPC carrier (proxy.ts MAX_FRAME_BODY_BYTES = inner webServer 160MB body
 * base64-expanded + frame overhead); anything bigger in a raw outer WS frame
 * is hostile or broken, so the connection is closed instead of buffering
 * until an attacker-sized payload arrives. Kept as an independent constant
 * here to avoid an import cycle (proxy.ts imports this module).
 */
export const MAX_WS_FRAME_BODY_BYTES = Math.ceil((160 * 1024 * 1024 * 4) / 3) + 8192;
/** Outer WS connect/unauthenticated messages are intentionally much smaller than
 * trusted RPC carriers. This bounds declared lengths before authentication. */
export const MAX_WS_CONNECT_BODY_BYTES = 64 * 1024;

/** Message opcodes (exported for the data-plane evt framing in proxy.ts). */
export const WS_OP_TEXT = OP_TEXT;
export const WS_OP_BINARY = OP_BINARY;

export function wsIsUpgrade(req: IncomingMessage): boolean {
  return (
    (req.headers.upgrade ?? '').toString().toLowerCase() === 'websocket' &&
    (req.headers['sec-websocket-version'] ?? '') === '13'
  );
}

/** Server-side accept: write the 101 response onto the raw socket. */
export function acceptWebSocket(req: IncomingMessage, socket: Duplex): void {
  const key = req.headers['sec-websocket-key'];
  if (typeof key !== 'string') {
    socket.destroy();
    return;
  }
  const accept = createHash('sha1').update(key + WS_GUID).digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n` +
      '\r\n',
  );
}

export interface ClientWsHandshake {
  socket: Duplex;
  head: Buffer;
}

/**
 * Client-side upgrade to 127.0.0.1:<port><path>. Resolves once the inner side
 * answered 101; rejects on any HTTP response or connection error.
 */
export function openClientWebSocket(opts: {
  port: number;
  path: string;
  headers?: Record<string, string>;
}): Promise<ClientWsHandshake> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {
      ...(opts.headers ?? {}),
      host: `127.0.0.1:${opts.port}`,
      connection: 'Upgrade',
      upgrade: 'websocket',
      'sec-websocket-key': randomBytes(16).toString('base64'),
      'sec-websocket-version': '13',
    };
    const req = http.request({
      host: '127.0.0.1',
      port: opts.port,
      path: opts.path,
      headers,
    });
    req.on('upgrade', (_res, socket, head) => resolve({ socket, head }));
    req.on('response', (res) => {
      res.resume();
      reject(new Error(`gateway: inner upgrade rejected with ${res.statusCode}`));
    });
    req.on('error', reject);
    req.end();
  });
}

export interface WsMessage {
  data: Buffer;
  /** Original opcode: OP_TEXT or OP_BINARY. */
  opcode: number;
}

/** One WS peer endpoint with incremental frame parsing and outbound framing. */
export class WsEndpoint {
  private socket: Duplex;
  private maskOutgoing: boolean;
  private buffer: Buffer;
  private closed = false;
  private closing = false;
  private sendQueue: Promise<void> = Promise.resolve();
  private fragmented: { opcode: number; chunks: Buffer[]; total: number } | null = null;
  private maxMessageBodyBytes = MAX_WS_FRAME_BODY_BYTES;
  private onMessageCbs: ((msg: WsMessage) => void)[] = [];
  private onCloseCbs: (() => void)[] = [];

  constructor(socket: Duplex, maskOutgoing: boolean, head?: Buffer, opts?: { maxMessageBodyBytes?: number }) {
    if (opts?.maxMessageBodyBytes !== undefined) {
      if (!Number.isSafeInteger(opts.maxMessageBodyBytes) || opts.maxMessageBodyBytes < 0 || opts.maxMessageBodyBytes > MAX_WS_FRAME_BODY_BYTES) {
        throw new RangeError('gateway: invalid WS message size cap');
      }
      this.maxMessageBodyBytes = opts.maxMessageBodyBytes;
    }
    this.socket = socket;
    this.maskOutgoing = maskOutgoing;
    this.buffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
    socket.on('data', (d: Buffer) => this.onData(d));
    socket.on('close', () => this.handleClosed());
    socket.on('error', () => {
      /* surface via close */
    });

    // `http.ClientRequest` exposes bytes received with the 101 response as
    // `head`, and DSH can send the first event in that same packet. Defer the
    // drain by one microtask so callers can attach their message/close
    // listeners immediately after constructing the endpoint.
    if (this.buffer.length > 0) {
      queueMicrotask(() => {
        if (this.closed || this.buffer.length === 0) return;
        const buffered = this.buffer;
        this.buffer = Buffer.alloc(0);
        this.onData(buffered);
      });
    }
  }

  onMessage(cb: (msg: WsMessage) => void): void {
    this.onMessageCbs.push(cb);
  }

  onClose(cb: () => void): void {
    this.onCloseCbs.push(cb);
  }

  sendBinary(data: Uint8Array): Promise<void> {
    return this.sendFrame(OP_BINARY, Buffer.from(data));
  }

  sendText(text: string): Promise<void> {
    return this.sendFrame(OP_TEXT, Buffer.from(text, 'utf8'));
  }

  /**
   * Send a close frame (payload = close code) and tear the socket down.
   * Teardown is graceful: an immediate destroy() can drop buffered writes (the
   * close frame itself and any frames queued right before it), which breaks
   * the close handshake. end() flushes then FINs; the socket is destroyed once
   * the peer acknowledges or after a short grace period.
   */
  close(code = 1000): void {
    if (this.closed || this.closing) return;
    this.closing = true;
    const payload = Buffer.alloc(2);
    payload.writeUInt16BE(code, 0);
    void this.sendFrame(0x8, payload).then(() => {
      if (!this.closed) this.socket.end();
    }).catch(() => this.destroy());
    const timer = setTimeout(() => this.destroy(), 5000);
    if (typeof timer.unref === 'function') timer.unref();
    this.socket.once('close', () => clearTimeout(timer));
  }

  destroy(): void {
    if (this.closed) return;
    this.closed = true;
    this.socket.destroy();
    this.emitCloseCallbacks();
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** Change the message cap after the unauthenticated connect phase. */
  setMessageBodyLimit(maxBodyBytes: number): void {
    if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 0 || maxBodyBytes > MAX_WS_FRAME_BODY_BYTES) {
      throw new RangeError('gateway: invalid WS message size cap');
    }
    this.maxMessageBodyBytes = maxBodyBytes;
  }

  /** Apply transport backpressure to a Node-side peer without dropping data. */
  pauseInput(): void {
    const socket = this.socket as Duplex & { pause?: () => void };
    socket.pause?.();
  }

  resumeInput(): void {
    const socket = this.socket as Duplex & { resume?: () => void };
    socket.resume?.();
  }

  // --- framing -------------------------------------------------------------

  private sendFrame(opcode: number, payload: Buffer): Promise<void> {
    const p = this.sendQueue.then(async () => {
      if (this.closed || this.socket.destroyed) return;
      const accepted = this.socket.write(encodeWsFrame(opcode, payload, this.maskOutgoing));
      if (accepted) return;
      await waitForSocketDrain(this.socket);
    });
    this.sendQueue = p.catch(() => {
      // Keep later teardown writes from inheriting a rejected queue. The
      // individual caller still receives the original rejection.
    });
    return p;
  }

  private onData(d: Buffer): void {
    this.buffer = this.buffer.length > 0 ? Buffer.concat([this.buffer, d]) : Buffer.from(d);
    for (;;) {
      // B1: a hostile frame header (e.g. a 64-bit length field far beyond the
      // cap, or a malformed stream) must never let an exception escape the
      // socket 'data' event — that would crash the whole gateway process.
      // Every parse/parse-follow-up error tears the connection down with a
      // protocol-error close instead.
      let f: ParsedFrame | null;
      try {
        f = tryParseWsFrame(this.buffer, this.maxMessageBodyBytes);
      } catch {
        this.close(1009);
        return;
      }
      if (!f) break;
      this.buffer = Buffer.from(this.buffer.subarray(f.consumed));
      try {
        this.handleFrame(f.fin, f.opcode, f.payload);
      } catch {
        this.close(1009);
        return;
      }
      if (this.closed) break;
    }
  }

  private handleFrame(fin: boolean, opcode: number, payload: Buffer): void {
    if (opcode === 0x8) {
      // Peer asked to close: echo and destroy.
      void this.sendFrame(0x8, payload.length >= 2 ? payload : Buffer.from([0x03, 0xe8]))
        .then(() => this.destroy())
        .catch(() => this.destroy());
      return;
    }
    if (opcode === 0x9) {
      this.sendFrame(0xa, payload); // ping -> pong
      return;
    }
    if (opcode === 0xa) return; // pong
    if (opcode === 0x0) {
      // Continuation frame.
      if (!this.fragmented) {
        this.destroy();
        return;
      }
      // B1: bound the accumulated body of a fragmented message — a peer that
      // declares a huge continuation is trying to force unbounded buffering.
      if (this.fragmented.total + payload.length > this.maxMessageBodyBytes) {
        this.close(1009);
        return;
      }
      this.fragmented.total += payload.length;
      this.fragmented.chunks.push(payload);
      if (fin) {
        const msg = Buffer.concat(this.fragmented.chunks);
        const originalOpcode = this.fragmented.opcode;
        this.fragmented = null;
        this.emitMessage(msg, originalOpcode);
      }
      return;
    }
    if (opcode === OP_TEXT || opcode === OP_BINARY) {
      if (fin) {
        this.emitMessage(payload, opcode);
      } else {
        if (payload.length > this.maxMessageBodyBytes) {
          this.close(1009);
          return;
        }
        this.fragmented = { opcode, chunks: [payload], total: payload.length };
      }
      return;
    }
    // Unknown/unsupported opcode -> protocol error close.
    void this.sendFrame(0x8, Buffer.from([0x03, 0xea]))
      .then(() => this.destroy())
      .catch(() => this.destroy());
  }

  private emitMessage(data: Buffer, opcode: number): void {
    for (const cb of this.onMessageCbs) cb({ data, opcode });
  }

  private handleClosed(): void {
    if (this.closed) return;
    this.closed = true;
    this.emitCloseCallbacks();
  }

  /** Fire onClose callbacks exactly once (guarded by the closed flag). */
  private emitCloseCallbacks(): void {
    for (const cb of this.onCloseCbs) cb();
  }
}

function waitForSocketDrain(socket: Duplex): Promise<void> {
  return new Promise((resolve, reject) => {
    const cleanup = (): void => {
      socket.removeListener('drain', onDrain);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
    };
    const onDrain = (): void => {
      cleanup();
      resolve();
    };
    const onError = (err: Error): void => {
      cleanup();
      reject(err);
    };
    const onClose = (): void => {
      cleanup();
      reject(new Error('WebSocket closed while draining'));
    };
    socket.once('drain', onDrain);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

/**
 * Parse exactly one complete WS message from the front of `bytes` (unmasking
 * the payload). Returns null when more bytes are needed, when the first frame
 * is a control/fragment/continuation frame, or when the buffer is empty.
 * Used by proxy.ts to confirm a connect frame that arrived as upgrade early
 * data (head) before the 101 handshake is answered.
 */
export function tryExtractFirstWsMessage(bytes: Buffer): { data: Buffer; opcode: number; consumed: number } | null {
  if (!bytes || bytes.length === 0) return null;
  let off = 0;
  while (off < bytes.length) {
    const f = tryParseWsFrame(bytes.subarray(off), MAX_WS_CONNECT_BODY_BYTES);
    if (!f) return null; // incomplete frame — keep waiting
    if (f.opcode === 0x8 || f.opcode === 0x0) return null; // close / continuation
    if (f.opcode === 0x9 || f.opcode === 0xa) {
      off += f.consumed;
      continue; // ping/pong — skip, not the connect frame
    }
    if (!f.fin) return null; // fragmented connect frame unsupported
    return { data: f.payload, opcode: f.opcode, consumed: off + f.consumed };
  }
  return null;
}

/**
 * Await the first complete WS message on `endpoint` (used for the crypto:on
 * data-plane first-frame key confirmation). Rejects after `timeoutMs` (pending
 * upgrade DoS cap) or when the peer closes before speaking. The endpoint keeps
 * its listener attached afterwards — callers rely on it being a no-op once
 * settled (proxy.ts re-registers an uplink guard after confirmation).
 */
export function readFirstWsMessage(endpoint: WsEndpoint, timeoutMs: number): Promise<WsMessage> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error('gateway: pending upgrade key confirmation timed out'));
    }, timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    endpoint.onMessage((msg) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(msg);
    });
    endpoint.onClose(() => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error('gateway: connection closed before key confirmation'));
    });
  });
}

interface ParsedFrame {
  fin: boolean;
  opcode: number;
  payload: Buffer;
  consumed: number;
}

/** Try to parse exactly one WS frame from the front of `buf`. */
function tryParseWsFrame(buf: Buffer, maxBodyBytes = MAX_WS_FRAME_BODY_BYTES): ParsedFrame | null {
  if (buf.length < 2) return null;
  const b0 = buf[0];
  const b1 = buf[1];
  const fin = (b0 & 0x80) !== 0;
  const opcode = b0 & 0x0f;
  const masked = (b1 & 0x80) !== 0;
  let len = b1 & 0x7f;
  let offset = 2;
  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    const big = buf.readBigUInt64BE(2);
    // The old hard bound was 0x7fffffff (fitting len into a signed 32-bit int);
    // the real bound is the frame-size cap (B1). Anything above it is thrown
    // and the caller (onData / proxyUpgrade) closes the connection — a remote
    // anonymous client declaring a multi-GB frame must not make the gateway
    // buffer for it nor crash the data handler.
    if (big > BigInt(maxBodyBytes)) {
      throw new Error('gateway: WS frame exceeds the size cap');
    }
    len = Number(big);
    offset = 10;
  }
  if (len > maxBodyBytes) {
    throw new Error('gateway: WS frame exceeds the size cap');
  }
  let maskKey: Buffer | null = null;
  if (masked) {
    if (buf.length < offset + 4) return null;
    maskKey = buf.subarray(offset, offset + 4);
    offset += 4;
  }
  if (buf.length < offset + len) return null;
  const payload = Buffer.from(buf.subarray(offset, offset + len));
  if (masked && maskKey) {
    for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
  }
  return { fin, opcode, payload, consumed: offset + len };
}

function encodeWsFrame(opcode: number, payload: Buffer, mask: boolean): Buffer {
  const len = payload.length;
  let header: Buffer;
  if (len < 126) header = Buffer.alloc(2);
  else if (len < 65536) header = Buffer.alloc(4);
  else header = Buffer.alloc(10);
  header[0] = 0x80 | opcode;
  if (len < 126) {
    header[1] = len;
  } else if (len < 65536) {
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  if (mask) {
    header[1] |= 0x80;
    const maskKey = randomBytes(4);
    const out = Buffer.alloc(len);
    for (let i = 0; i < len; i++) out[i] = payload[i] ^ maskKey[i & 3];
    return Buffer.concat([header, maskKey, out]);
  }
  return Buffer.concat([header, payload]);
}
