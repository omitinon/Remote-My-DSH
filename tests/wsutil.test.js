import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { MAX_WS_CONNECT_BODY_BYTES, WsEndpoint } from '../lib/server/wsutil.js';
import { proxyUpgrade } from '../lib/server/proxy.js';

class BackpressureSocket extends EventEmitter {
  destroyed = false;
  writes = [];
  blocked = true;

  write(data) {
    this.writes.push(Buffer.from(data));
    return !this.blocked;
  }

  end() {
    this.destroyed = true;
    this.emit('close');
  }

  destroy() {
    this.destroyed = true;
    this.emit('close');
  }

  pause() {}
  resume() {}
}

test('WsEndpoint.sendBinary waits for drain before resolving', async () => {
  const socket = new BackpressureSocket();
  const endpoint = new WsEndpoint(socket, false);
  let settled = false;

  const sent = endpoint.sendBinary(Buffer.from('event'));
  sent.then(() => { settled = true; });
  await Promise.resolve();
  assert.equal(socket.writes.length, 1);
  assert.equal(settled, false);

  socket.blocked = false;
  socket.emit('drain');
  await sent;
  assert.equal(settled, true);
});

test('WsEndpoint close waits for a queued close frame before ending', async () => {
  const socket = new BackpressureSocket();
  const endpoint = new WsEndpoint(socket, false);

  endpoint.close(1000);
  await Promise.resolve();
  assert.equal(socket.writes.length, 1);
  assert.equal(socket.destroyed, false);

  socket.blocked = false;
  socket.emit('drain');
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(socket.destroyed, true);
});

function maskedFrame(fin, opcode, payload, declaredLength = payload.length) {
  const extended = declaredLength < 126 ? 0 : declaredLength < 65536 ? 2 : 8;
  const header = Buffer.alloc(2 + extended);
  header[0] = (fin ? 0x80 : 0) | opcode;
  if (extended === 2) {
    header[1] = 126 | 0x80;
    header.writeUInt16BE(declaredLength, 2);
  } else if (extended === 8) {
    header[1] = 127 | 0x80;
    header.writeBigUInt64BE(BigInt(declaredLength), 2);
  } else {
    header[1] = 0x80 | declaredLength;
  }
  const mask = Buffer.from([1, 2, 3, 4]);
  const body = Buffer.from(payload);
  for (let i = 0; i < body.length; i++) body[i] ^= mask[i & 3];
  return Buffer.concat([header, mask, body]);
}

function closeCode(socket) {
  const frame = socket.writes.find((item) => item[0] === 0x88);
  return frame && frame.readUInt16BE(2);
}

test('proxyUpgrade rejects oversized early head via WS 1009 without buffering it into endpoint', async () => {
  const socket = new BackpressureSocket();
  socket.blocked = false;
  const req = {
    url: '/api/rpc',
    headers: {
      upgrade: 'websocket',
      'sec-websocket-version': '13',
      'sec-websocket-key': Buffer.alloc(16, 7).toString('base64'),
    },
  };
  const sessions = {
    findByCookie: () => undefined,
    attachConnection: () => false,
    detachConnection: () => {},
  };
  const oversizedHead = Buffer.alloc(MAX_WS_CONNECT_BODY_BYTES + 1, 0x5a);
  const started = Date.now();
  await proxyUpgrade({ innerPort: 1, crypto: true, sessions }, req, socket, oversizedHead, '/');
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(Date.now() - started < 1000);
  assert.equal(closeCode(socket), 1009);
  assert.equal(socket.writes.every((item) => item.length < 1024), true);
});

test('outer-sized declared connect frame closes with 1009 before body buffering', async () => {
  const socket = new BackpressureSocket();
  socket.blocked = false;
  const endpoint = new WsEndpoint(socket, false, undefined, { maxMessageBodyBytes: MAX_WS_CONNECT_BODY_BYTES });
  socket.emit('data', maskedFrame(true, 2, Buffer.alloc(0), MAX_WS_CONNECT_BODY_BYTES + 1));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(closeCode(socket), 1009);
});

test('outer fragmented connect message closes with 1009 when accumulated size exceeds cap', async () => {
  const socket = new BackpressureSocket();
  socket.blocked = false;
  const endpoint = new WsEndpoint(socket, false, undefined, { maxMessageBodyBytes: 8 });
  socket.emit('data', maskedFrame(false, 2, Buffer.alloc(8)));
  socket.emit('data', maskedFrame(true, 0, Buffer.alloc(1)));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(closeCode(socket), 1009);
});
