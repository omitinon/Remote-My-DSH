// @ts-nocheck
// Frame-stream primitives for the DSH remote gateway client data plane — u32 BE
// length-prefixed AEAD frame messages (len ‖ frame per message). Extracted
// from src/client/transport.ts in the A1 split (拆分方案.md §3 A1) — verbatim
// move of AsyncFrameReader / splitFrames / messageByteLength, no behavior
// change. No imports: pure structure over Uint8Array/DataView.
//
// Consumed by: fetch-wrapper.ts (AsyncFrameReader for fetch response bodies),
// ws-wrapper.ts (splitFrames / messageByteLength for WS messages).

// ---------------------------------------------------------------------------
// Frame stream reader: consumes u32 BE len ‖ frame messages from a fetch body.
// ---------------------------------------------------------------------------
class AsyncFrameReader {
  constructor(reader) {
    this.reader = reader;
    // Keep received chunks intact and consume them with a head offset. This
    // avoids repeatedly copying the whole unread stream as it grows.
    this.chunks = [];
    this.headOffset = 0;
    this.available = 0;
  }

  append(chunk) {
    if (chunk.length === 0) return;
    this.chunks.push(chunk);
    this.available += chunk.length;
  }

  // Read through the queue without consuming it. The wire header is allowed
  // to straddle any number of input chunks.
  peekUint32BE() {
    let remaining = 4;
    let value = 0;
    let index = 0;
    let offset = this.headOffset;
    while (remaining > 0) {
      const chunk = this.chunks[index++];
      // First chunk resumes from headOffset; the rest are consumed from 0.
      const start = index === 1 ? offset : 0;
      const count = Math.min(remaining, chunk.length - start);
      for (let i = 0; i < count; i++) value = value * 256 + chunk[start + i];
      remaining -= count;
      offset = 0;
    }
    return value;
  }

  consume(count) {
    while (count > 0) {
      const chunk = this.chunks[0];
      const take = Math.min(count, chunk.length - this.headOffset);
      this.headOffset += take;
      this.available -= take;
      count -= take;
      if (this.headOffset === chunk.length) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
  }

  copy(count) {
    const out = new Uint8Array(count);
    let written = 0;
    let index = 0;
    let offset = this.headOffset;
    while (written < count) {
      const chunk = this.chunks[index++];
      // First chunk resumes from headOffset; the rest are consumed from 0.
      const start = index === 1 ? offset : 0;
      const take = Math.min(count - written, chunk.length - start);
      out.set(chunk.subarray(start, start + take), written);
      written += take;
      offset = 0;
    }
    return out;
  }

  async readUntil(count) {
    while (this.available < count) {
      const { done, value } = await this.reader.read();
      if (done) return false;
      this.append(value);
    }
    return true;
  }

  /** Pull the next wire frame, or {done:true} at end of stream. */
  async next() {
    if (!(await this.readUntil(4))) {
      if (this.available > 0) throw new Error('truncated frame stream');
      return { done: true, value: undefined };
    }
    const len = this.peekUint32BE();
    if (!(await this.readUntil(4 + len))) throw new Error('truncated frame stream');
    this.consume(4);
    const frame = this.copy(len);
    this.consume(len);
    return { done: false, value: frame };
  }

  [Symbol.asyncIterator]() {
    return { next: () => this.next() };
  }
}

function messageByteLength(data) {
  if (typeof data === 'string') return data.length * 2;
  if (data && typeof data.byteLength === 'number') return data.byteLength;
  if (data && typeof data.size === 'number') return data.size;
  return 0;
}

/** Split one binary WS message (u32 BE len ‖ frame per frame). */
function* splitFrames(bytes) {
  let off = 0;
  while (off < bytes.length) {
    if (off + 4 > bytes.length) throw new Error('truncated frame wire');
    const len = new DataView(bytes.buffer, bytes.byteOffset + off, 4).getUint32(0, false);
    if (off + 4 + len > bytes.length) throw new Error('truncated frame wire');
    yield bytes.slice(off + 4, off + 4 + len);
    off += 4 + len;
  }
}

export { AsyncFrameReader, splitFrames, messageByteLength };
