import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { WsEndpoint } from '../lib/server/wsutil.js';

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
