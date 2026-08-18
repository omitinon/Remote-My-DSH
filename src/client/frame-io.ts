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
    this.buffer = new Uint8Array(0);
  }

  append(chunk) {
    const out = new Uint8Array(this.buffer.length + chunk.length);
    out.set(this.buffer, 0);
    out.set(chunk, this.buffer.length);
    this.buffer = out;
  }

  /** Pull the next wire frame, or {done:true} at end of stream. */
  async next() {
    while (this.buffer.length < 4) {
      const { done, value } = await this.reader.read();
      if (done) {
        if (this.buffer.length > 0) throw new Error('truncated frame stream');
        return { done: true, value: undefined };
      }
      this.append(value);
    }
    const len = new DataView(this.buffer.buffer, this.buffer.byteOffset, 4).getUint32(0, false);
    while (this.buffer.length < 4 + len) {
      const { done, value } = await this.reader.read();
      if (done) throw new Error('truncated frame stream');
      this.append(value);
    }
    const frame = this.buffer.slice(4, 4 + len);
    this.buffer = this.buffer.slice(4 + len);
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
