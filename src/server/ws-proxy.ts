// WS upgrade machinery for the reverse proxy (PLAN.md §4.2/§4.3) + v8 data
// plane (PLAN.md §5.2 / D18).
//
//  - crypto:off: session cookie is the data-plane identity; valid -> raw tunnel
//    to the inner targetPath, anything else destroys the socket (v7 §5.2).
//  - crypto:on: the upgrade lands on the generic /api/rpc path (v8 carrier; the
//    v7 /api/ws alias is no longer accepted — decideAuth denies it, M2); the
//    first WS message is the AEAD connect frame. The gateway decrypts it
//    (header sessionId must resolve to a live session) and only then opens the
//    inner upgrade to the real decrypted path (v7 WS timing: unauthenticated or
//    undecryptable upgrades never touch the inner server). The event stream is
//    re-encrypted as u32 BE len ‖ AEAD 'evt' frames (downlink-only carrier).
//
// `proxyUpgrade` itself stays in proxy.ts (it dispatches into the two exported
// functions below; its reject/tunnel helpers live there too — ws-proxy.ts must
// not depend back on proxy.ts, 拆分方案.md §4 B1). Only confirmConnectFrame /
// startEventPump are exported, for proxy.ts.
import type { IncomingMessage } from 'node:http';
import * as core from '../protocol/core.js';
import { DIR_C2S, DIR_S2C } from '../protocol/core.js';
import type { Session } from '../session/manager.js';
import { prefixLen, type ProxyContext } from './proxy-util.js';
import {
  openClientWebSocket,
  WsEndpoint,
  WS_OP_TEXT,
} from './wsutil.js';

const EVENT_QUEUE_MAX_FRAMES = 128;
const EVENT_QUEUE_MAX_BYTES = 8 * 1024 * 1024;
const EVENT_QUEUE_PAUSE_FRAMES = 32;
const EVENT_QUEUE_RESUME_FRAMES = 8;

/** Decrypt one connect frame and extract the real inner target path. */
export async function confirmConnectFrame(
  innerCtx: ProxyContext,
  frame: Uint8Array,
): Promise<{ ok: true; session: Session; realPath: string } | { ok: false; reason: string }> {
  const session = innerCtx.sessions.sessionForFrame(frame);
  if (!session) return { ok: false, reason: 'unauthorized' };
  const decoded = await innerCtx.sessions.tryDecryptC2s(session, frame);
  if (!decoded || decoded.dir !== DIR_C2S) return { ok: false, reason: 'authentication failed' };
  const verdict = innerCtx.sessions.checkFrame(session, decoded.seq);
  if (verdict !== 'ok') return { ok: false, reason: 'replay' };
  innerCtx.sessions.acceptFrame(session, decoded.seq);
  // Data-frame-driven sliding renewal: a live WS connection keeps the session
  // alive (REMOTE_SESSION_TOKEN_POLICY_PLAN §3.4; browser mode only).
  innerCtx.sessions.touch(session.idB64);
  let p: Record<string, unknown>;
  try {
    p = core.parsePayload(decoded.payload);
  } catch {
    return { ok: false, reason: 'bad frame' };
  }
  if (!p || p.t !== 'req' || typeof p.path !== 'string' || (p.method !== undefined && p.method !== 'GET')) {
    return { ok: false, reason: 'bad connect frame' };
  }
  return { ok: true, session, realPath: p.path };
}

/** After confirmation, register the outer WS, open the inner upgrade, and pump evt frames down. */
export async function startEventPump(
  innerCtx: ProxyContext,
  outer: WsEndpoint,
  req: IncomingMessage,
  session: Session,
  realPath: string,
): Promise<void> {
  const connectionId = `ws-${Date.now().toString(36)}-${core.b64(core.randomBytes(16))}`;
  const eventQueue: { data: Buffer; opcode: number }[] = [];
  let queueHead = 0;
  let eventQueueBytes = 0;
  const queueLen = () => eventQueue.length - queueHead;
  const queueCompact = () => { if (queueHead > 32 && queueHead * 2 > eventQueue.length) { eventQueue.splice(0, queueHead); queueHead = 0; } };
  let pumping = false;
  let innerEnded = false;
  let stopped = false;
  let attached = false;
  let released = false;
  let innerSocket: import('node:stream').Duplex | null = null;
  let innerEp: WsEndpoint | null = null;

  // Every teardown path converges here. Session ids can rotate while this
  // socket is alive, so use the Session object's current id at release time.
  const releaseConnection = (): void => {
    if (!attached || released) return;
    released = true;
    innerCtx.sessions.detachConnection(session.idB64, connectionId);
  };

  // Install these guards before the inner upgrade: the peer may close while
  // openClientWebSocket is still waiting for the loopback server.
  outer.onClose(() => {
    stopped = true;
    eventQueue.length = 0;
    queueHead = 0;
    eventQueueBytes = 0;
    releaseConnection();
    if (innerEp) innerEp.destroy();
    else innerSocket?.destroy();
  });
  // Downlink-only carrier (matches the host's close(1008) rule), including the
  // short window while the inner upgrade is in flight.
  outer.onMessage(() => {
    if (stopped) return;
    stopped = true;
    eventQueue.length = 0;
    queueHead = 0;
    eventQueueBytes = 0;
    releaseConnection();
    outer.close(1008);
  });

  if (outer.isClosed || stopped) return;
  attached = innerCtx.sessions.attachConnection(session.idB64, connectionId);
  if (!attached) {
    stopped = true;
    outer.close(1008);
    return;
  }

  let inner;
  try {
    inner = await openClientWebSocket({
      port: innerCtx.innerPort,
      path: realPath,
      headers: innerUpgradeHeaders(req, innerCtx.innerPort),
    });
    innerSocket = inner.socket;
    if (stopped || outer.isClosed) {
      inner.socket.destroy();
      releaseConnection();
      return;
    }
  } catch {
    releaseConnection();
    innerCtx.audit?.audit('warn', 'upgrade-reject', { path: realPath, reason: 'inner-upgrade' });
    if (!outer.isClosed) outer.close(1008);
    return;
  }

  innerEp = new WsEndpoint(inner.socket, true, inner.head);

  const stopForBackpressure = (): void => {
    if (stopped) return;
    stopped = true;
    eventQueue.length = 0;
    queueHead = 0;
    eventQueueBytes = 0;
    innerCtx.audit?.audit('warn', 'upgrade-reject', {
      path: realPath,
      reason: 'event-backpressure',
    });
    innerEp?.destroy();
    releaseConnection();
    outer.close(1013);
  };

  const pumpEvents = async (): Promise<void> => {
    if (pumping) return;
    pumping = true;
    try {
      while (!stopped && !outer.isClosed && queueLen() > 0) {
        const msg = eventQueue[queueHead++]!;
        eventQueueBytes -= msg.data.length;
        if (queueLen() <= EVENT_QUEUE_RESUME_FRAMES) innerEp?.resumeInput();
        queueCompact();
        await sendWsEvent(innerCtx, outer, session, msg);
      }
    } finally {
      pumping = false;
      if (innerEnded && queueLen() === 0 && !stopped && !outer.isClosed) {
        stopped = true;
        await sendWsClose(innerCtx, outer, session);
        releaseConnection();
        outer.close(1000);
      } else if (stopped || outer.isClosed) {
        releaseConnection();
      }
    }
  };

  innerEp.onMessage((msg) => {
    if (stopped || outer.isClosed) return;
    const nextBytes = eventQueueBytes + msg.data.length;
    if (queueLen() >= EVENT_QUEUE_MAX_FRAMES || nextBytes > EVENT_QUEUE_MAX_BYTES) {
      stopForBackpressure();
      return;
    }
    eventQueue.push(msg);
    eventQueueBytes = nextBytes;
    if (queueLen() >= EVENT_QUEUE_PAUSE_FRAMES) innerEp?.pauseInput();
    void pumpEvents();
  });
  innerEp.onClose(() => {
    innerEnded = true;
    void pumpEvents();
  });
  // A loopback peer can close between the handshake and listener registration.
  if (innerEp.isClosed) {
    innerEnded = true;
    void pumpEvents();
  }
}

/** Re-encrypt one inner WS message as an 'evt' frame on the outer socket. */
async function sendWsEvent(
  innerCtx: ProxyContext,
  outer: WsEndpoint,
  session: Session,
  msg: { data: Buffer; opcode: number },
): Promise<void> {
  try {
    const payload: Record<string, unknown> =
      msg.opcode === WS_OP_TEXT
        ? { t: 'evt', v: 1, data: core.b64(msg.data), text: true }
        : { t: 'evt', v: 1, data: core.b64(msg.data) };
    const parts = await innerCtx.sessions.sendFrameParts(session, DIR_S2C, payload);
    for (const part of parts) await outer.sendBinary(prefixLen(part));
  } catch {
    // Encryption failure (e.g. session killed mid-stream) — drop this event.
  }
}

/** Tell the client the event stream ended (bootstrap closes on t:'close'). */
async function sendWsClose(innerCtx: ProxyContext, outer: WsEndpoint, session: Session): Promise<void> {
  try {
    const parts = await innerCtx.sessions.sendFrameParts(session, DIR_S2C, { t: 'close', v: 1 });
    for (const part of parts) await outer.sendBinary(prefixLen(part));
  } catch {
    /* outer teardown below still happens */
  }
}

/** Inner WS upgrade headers: Host/Origin rewritten to loopback (fence §4.2),
 * no compression extensions (WsEndpoint does not decompress). */
function innerUpgradeHeaders(req: IncomingMessage, innerPort: number): Record<string, string> {
  const out: Record<string, string> = {
    origin: `http://127.0.0.1:${innerPort}`,
  };
  if (req.headers['sec-fetch-site']) out['sec-fetch-site'] = String(req.headers['sec-fetch-site']);
  return out;
}
