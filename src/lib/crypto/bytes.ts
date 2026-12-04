/**
 * Pure-TypeScript byte manipulation, Bitcoin VarInt, and CHIP-2026-06
 * minimal pushdata framing utilities.
 */

export const OP_PUSHDATA1 = 0x4c;
export const OP_PUSHDATA2 = 0x4d;

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid hex string (length ${clean.length})`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

export function reverseBytes(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function utf8ToBytes(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

export function writeUint32LE(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  const dv = new DataView(buf.buffer);
  dv.setUint32(0, value >>> 0, true);
  return buf;
}

export function writeUint64LE(value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) {
    throw new Error(`uint64 out of range: ${value}`);
  }
  const buf = new Uint8Array(8);
  const dv = new DataView(buf.buffer);
  dv.setBigUint64(0, value, true);
  return buf;
}

export function readUint32LE(bytes: Uint8Array, offset: number): number {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + offset, 4);
  return dv.getUint32(0, true);
}

export function readUint64LE(bytes: Uint8Array, offset: number): bigint {
  const dv = new DataView(bytes.buffer, bytes.byteOffset + offset, 8);
  return dv.getBigUint64(0, true);
}

export function varIntLength(n: number): number {
  if (n < 0xfd) return 1;
  if (n <= 0xffff) return 3;
  if (n <= 0xffffffff) return 5;
  return 9;
}

export function encodeVarInt(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`Invalid varint: ${n}`);
  }
  if (n < 0xfd) {
    return Uint8Array.of(n);
  }
  if (n <= 0xffff) {
    return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  }
  if (n <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = 0xfe;
    new DataView(out.buffer).setUint32(1, n >>> 0, true);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = 0xff;
  new DataView(out.buffer).setBigUint64(1, BigInt(n), true);
  return out;
}

export function decodeVarInt(bytes: Uint8Array, offset: number): { value: number; nextOffset: number } {
  if (offset >= bytes.length) {
    throw new Error("Unexpected EOF reading varint");
  }
  const first = bytes[offset];
  if (first < 0xfd) {
    return { value: first, nextOffset: offset + 1 };
  }
  if (first === 0xfd) {
    if (offset + 3 > bytes.length) throw new Error("Truncated 2-byte varint");
    const value = bytes[offset + 1] | (bytes[offset + 2] << 8);
    if (value < 0xfd) throw new Error("Non-minimal varint");
    return { value, nextOffset: offset + 3 };
  }
  if (first === 0xfe) {
    if (offset + 5 > bytes.length) throw new Error("Truncated 4-byte varint");
    const value = readUint32LE(bytes, offset + 1);
    if (value <= 0xffff) throw new Error("Non-minimal varint");
    return { value, nextOffset: offset + 5 };
  }
  if (offset + 9 > bytes.length) throw new Error("Truncated 8-byte varint");
  const big = readUint64LE(bytes, offset + 1);
  if (big <= 0xffffffffn || big > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Varint out of safe range or non-minimal");
  }
  return { value: Number(big), nextOffset: offset + 9 };
}

/**
 * Wire length of CHIP-2026-06 `frame(X)` (and minimal Bitcoin Script push for non-empty data).
 */
export function framedSize(length: number): number {
  if (!Number.isInteger(length) || length < 1 || length > 65535) {
    throw new Error(`Framed component length out of range (1..65535): ${length}`);
  }
  if (length <= 0x4b) return 1 + length;
  if (length <= 0xff) return 2 + length;
  return 3 + length;
}

/**
 * CHIP-2026-06 Section 1.1 minimal pushdata framing:
 * - 1..75 B:    <len:u8> || X
 * - 76..255 B:  0x4c <len:u8> || X
 * - 256..65535: 0x4d <len:le16> || X
 */
export function frameComponent(data: Uint8Array): Uint8Array {
  const len = data.length;
  if (len === 0 || len > 65535) {
    throw new Error(`Framed component length must be 1..65535, got ${len}`);
  }
  if (len <= 0x4b) {
    const out = new Uint8Array(1 + len);
    out[0] = len;
    out.set(data, 1);
    return out;
  }
  if (len <= 0xff) {
    const out = new Uint8Array(2 + len);
    out[0] = OP_PUSHDATA1;
    out[1] = len;
    out.set(data, 2);
    return out;
  }
  const out = new Uint8Array(3 + len);
  out[0] = OP_PUSHDATA2;
  out[1] = len & 0xff;
  out[2] = (len >> 8) & 0xff;
  out.set(data, 3);
  return out;
}

/**
 * Parse one strictly minimally-encoded framed component (CHIP-2026-06 Section 1.1).
 */
export function readFramedComponent(
  buf: Uint8Array,
  offset = 0
): { data: Uint8Array; nextOffset: number } {
  if (offset >= buf.length) {
    throw new Error("Unexpected end of buffer reading framed component");
  }
  const op = buf[offset];
  let pc = offset + 1;
  let len: number;
  if (op >= 1 && op < OP_PUSHDATA1) {
    len = op;
  } else if (op === OP_PUSHDATA1) {
    if (pc >= buf.length) throw new Error("Truncated OP_PUSHDATA1 length");
    len = buf[pc++];
    if (len <= 0x4b) throw new Error("Non-minimal OP_PUSHDATA1 framing");
  } else if (op === OP_PUSHDATA2) {
    if (pc + 2 > buf.length) throw new Error("Truncated OP_PUSHDATA2 length");
    len = buf[pc] | (buf[pc + 1] << 8);
    pc += 2;
    if (len <= 0xff) throw new Error("Non-minimal OP_PUSHDATA2 framing");
  } else {
    throw new Error(`Invalid framing opcode 0x${op.toString(16).padStart(2, "0")}`);
  }
  if (pc + len > buf.length) {
    throw new Error("Truncated framed component payload");
  }
  return {
    data: buf.slice(pc, pc + len),
    nextOffset: pc + len,
  };
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}
