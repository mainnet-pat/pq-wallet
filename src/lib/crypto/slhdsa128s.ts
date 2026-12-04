/**
 * High-performance, zero-allocation pure-TypeScript implementation of
 * NIST FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) for CHIP-2026-06.
 *
 * Consensus parameters (FIPS 205 Table 2, SLH-DSA-SHA2-128s):
 *   n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30
 *   SHA-256 simple instantiation, MSB-first base_2b, pure mode:
 *   M' = 0x00 || len(ctx) || ctx || M
 *
 * Optimizations:
 *   - Precomputes the SHA-256 midstate of `PK.seed || 0x00*48` once per key/sign/verify.
 *   - Specialized single-block SHA-256 compressions for 16-byte inputs (PRF/F: 102 B total)
 *     and 32-byte inputs (H: 118 B total) with zero heap allocations inside inner loops.
 *   - Single-pass WOTS+/XMSS/FORS tree generation computing signatures & roots together.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { concatBytes, equalBytes, randomBytes, utf8ToBytes } from "./bytes";

export const SLHDSA_N = 16;
export const SLHDSA_H = 63;
export const SLHDSA_D = 7;
export const SLHDSA_HP = 9; // h' = H / D
export const SLHDSA_A = 12; // FORS tree height
export const SLHDSA_K = 14; // number of FORS trees
export const SLHDSA_LG_W = 4;
export const SLHDSA_W = 16;
export const SLHDSA_M = 30;
export const SLHDSA_LEN1 = 32;
export const SLHDSA_LEN2 = 3;
export const SLHDSA_LEN = 35;

export const SLHDSA_TYPE_BYTE = 0x08;
export const SLHDSA_PUBKEY_SIZE = 32; // PK.seed || PK.root
export const SLHDSA_PREFIXED_PUBKEY_SIZE = 33; // 0x08 || native pubkey
export const SLHDSA_SECKEY_SIZE = 64; // SK.seed || SK.prf || PK.seed || PK.root
export const SLHDSA_SEED_SIZE = 48; // SK.seed || SK.prf || PK.seed
export const SLHDSA_SIG_SIZE = 7856; // (1 + 14*13 + 63 + 7*35) * 16
export const SLHDSA_SIGCHECK_COST = 32;

const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;
const ADRS_WOTS_PRF = 5;
const ADRS_FORS_PRF = 6;

const KDF_DOMAIN = utf8ToBytes("BCH-SLHDSA-128s-KEYGEN");

const MD_BYTES = 21; // ceil(14 * 12 / 8)
const TREE_BYTES = 7; // ceil(54 / 8)
const TREE_MASK = (1n << 54n) - 1n;
const LEAF_MASK = (1 << SLHDSA_HP) - 1; // 0x1ff

// SHA-256 initial hash values & round constants
const SHA256_IV = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SHA256_K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * Reusable zero-allocation SHA-256 engine with cached `PK.seed || 0x00*48` midstate.
 */
class Sha256Midstate {
  readonly m0: number;
  readonly m1: number;
  readonly m2: number;
  readonly m3: number;
  readonly m4: number;
  readonly m5: number;
  readonly m6: number;
  readonly m7: number;
  private readonly W = new Int32Array(64);
  private readonly state = new Int32Array(8);
  private readonly multiBuf = new Uint8Array(640); // max needed: 22 + 35*16 = 582 B + 9 padding = 591 <= 640

  constructor(pkSeed: Uint8Array) {
    // Compress block 0 = pkSeed[0..15] || 0x00*48
    const W = this.W;
    W[0] = (pkSeed[0] << 24) | (pkSeed[1] << 16) | (pkSeed[2] << 8) | pkSeed[3];
    W[1] = (pkSeed[4] << 24) | (pkSeed[5] << 16) | (pkSeed[6] << 8) | pkSeed[7];
    W[2] = (pkSeed[8] << 24) | (pkSeed[9] << 16) | (pkSeed[10] << 8) | pkSeed[11];
    W[3] = (pkSeed[12] << 24) | (pkSeed[13] << 16) | (pkSeed[14] << 8) | pkSeed[15];
    for (let i = 4; i < 16; i++) W[i] = 0;

    const st = this.state;
    st.set(SHA256_IV);
    this.compressW(st);
    this.m0 = st[0];
    this.m1 = st[1];
    this.m2 = st[2];
    this.m3 = st[3];
    this.m4 = st[4];
    this.m5 = st[5];
    this.m6 = st[6];
    this.m7 = st[7];
  }

  private compressW(st: Int32Array): void {
    const W = this.W;
    const K = SHA256_K;
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15];
      const w2 = W[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }

    let a = st[0];
    let b = st[1];
    let c = st[2];
    let d = st[3];
    let e = st[4];
    let f = st[5];
    let g = st[6];
    let h = st[7];

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;

      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }

    st[0] = (st[0] + a) | 0;
    st[1] = (st[1] + b) | 0;
    st[2] = (st[2] + c) | 0;
    st[3] = (st[3] + d) | 0;
    st[4] = (st[4] + e) | 0;
    st[5] = (st[5] + f) | 0;
    st[6] = (st[6] + g) | 0;
    st[7] = (st[7] + h) | 0;
  }

  /**
   * Hash `PK.seed || 0x00*48 || adrsc[0..21] || in16[inOff..inOff+15]`
   * and write the 16-byte truncated output into `out[outOff..outOff+15]`.
   * Total length = 102 bytes = 816 bits (0x330) -> single block after midstate!
   */
  hash16(
    adrsc: Uint8Array,
    inBuf: Uint8Array,
    inOff: number,
    out: Uint8Array,
    outOff: number
  ): void {
    const W = this.W;
    // Bytes 0..21: adrsc (22 bytes)
    W[0] = (adrsc[0] << 24) | (adrsc[1] << 16) | (adrsc[2] << 8) | adrsc[3];
    W[1] = (adrsc[4] << 24) | (adrsc[5] << 16) | (adrsc[6] << 8) | adrsc[7];
    W[2] = (adrsc[8] << 24) | (adrsc[9] << 16) | (adrsc[10] << 8) | adrsc[11];
    W[3] = (adrsc[12] << 24) | (adrsc[13] << 16) | (adrsc[14] << 8) | adrsc[15];
    W[4] = (adrsc[16] << 24) | (adrsc[17] << 16) | (adrsc[18] << 8) | adrsc[19];
    // Bytes 20..21: adrsc[20..21], bytes 22..23: in[0..1]
    W[5] = (adrsc[20] << 24) | (adrsc[21] << 16) | (inBuf[inOff] << 8) | inBuf[inOff + 1];
    W[6] =
      (inBuf[inOff + 2] << 24) |
      (inBuf[inOff + 3] << 16) |
      (inBuf[inOff + 4] << 8) |
      inBuf[inOff + 5];
    W[7] =
      (inBuf[inOff + 6] << 24) |
      (inBuf[inOff + 7] << 16) |
      (inBuf[inOff + 8] << 8) |
      inBuf[inOff + 9];
    W[8] =
      (inBuf[inOff + 10] << 24) |
      (inBuf[inOff + 11] << 16) |
      (inBuf[inOff + 12] << 8) |
      inBuf[inOff + 13];
    // Bytes 36..37: in[14..15], byte 38: 0x80, byte 39: 0x00
    W[9] = (inBuf[inOff + 14] << 24) | (inBuf[inOff + 15] << 16) | 0x8000;
    W[10] = 0;
    W[11] = 0;
    W[12] = 0;
    W[13] = 0;
    W[14] = 0;
    W[15] = 816; // (64 + 22 + 16) * 8

    const st = this.state;
    st[0] = this.m0;
    st[1] = this.m1;
    st[2] = this.m2;
    st[3] = this.m3;
    st[4] = this.m4;
    st[5] = this.m5;
    st[6] = this.m6;
    st[7] = this.m7;
    this.compressW(st);

    const r0 = st[0];
    const r1 = st[1];
    const r2 = st[2];
    const r3 = st[3];
    out[outOff] = r0 >>> 24;
    out[outOff + 1] = r0 >>> 16;
    out[outOff + 2] = r0 >>> 8;
    out[outOff + 3] = r0;
    out[outOff + 4] = r1 >>> 24;
    out[outOff + 5] = r1 >>> 16;
    out[outOff + 6] = r1 >>> 8;
    out[outOff + 7] = r1;
    out[outOff + 8] = r2 >>> 24;
    out[outOff + 9] = r2 >>> 16;
    out[outOff + 10] = r2 >>> 8;
    out[outOff + 11] = r2;
    out[outOff + 12] = r3 >>> 24;
    out[outOff + 13] = r3 >>> 16;
    out[outOff + 14] = r3 >>> 8;
    out[outOff + 15] = r3;
  }

  /**
   * Hash `PK.seed || 0x00*48 || adrsc[0..21] || left[lOff..lOff+15] || right[rOff..rOff+15]`
   * and write the 16-byte truncated output into `out[outOff..outOff+15]`.
   * Total length = 118 bytes = 944 bits (0x3b0) -> single block after midstate!
   */
  hash32(
    adrsc: Uint8Array,
    left: Uint8Array,
    lOff: number,
    right: Uint8Array,
    rOff: number,
    out: Uint8Array,
    outOff: number
  ): void {
    const W = this.W;
    W[0] = (adrsc[0] << 24) | (adrsc[1] << 16) | (adrsc[2] << 8) | adrsc[3];
    W[1] = (adrsc[4] << 24) | (adrsc[5] << 16) | (adrsc[6] << 8) | adrsc[7];
    W[2] = (adrsc[8] << 24) | (adrsc[9] << 16) | (adrsc[10] << 8) | adrsc[11];
    W[3] = (adrsc[12] << 24) | (adrsc[13] << 16) | (adrsc[14] << 8) | adrsc[15];
    W[4] = (adrsc[16] << 24) | (adrsc[17] << 16) | (adrsc[18] << 8) | adrsc[19];
    W[5] = (adrsc[20] << 24) | (adrsc[21] << 16) | (left[lOff] << 8) | left[lOff + 1];
    W[6] =
      (left[lOff + 2] << 24) |
      (left[lOff + 3] << 16) |
      (left[lOff + 4] << 8) |
      left[lOff + 5];
    W[7] =
      (left[lOff + 6] << 24) |
      (left[lOff + 7] << 16) |
      (left[lOff + 8] << 8) |
      left[lOff + 9];
    W[8] =
      (left[lOff + 10] << 24) |
      (left[lOff + 11] << 16) |
      (left[lOff + 12] << 8) |
      (left[lOff + 13]);
    W[9] =
      (left[lOff + 14] << 24) |
      (left[lOff + 15] << 16) |
      (right[rOff] << 8) |
      right[rOff + 1];
    W[10] =
      (right[rOff + 2] << 24) |
      (right[rOff + 3] << 16) |
      (right[rOff + 4] << 8) |
      right[rOff + 5];
    W[11] =
      (right[rOff + 6] << 24) |
      (right[rOff + 7] << 16) |
      (right[rOff + 8] << 8) |
      right[rOff + 9];
    W[12] =
      (right[rOff + 10] << 24) |
      (right[rOff + 11] << 16) |
      (right[rOff + 12] << 8) |
      right[rOff + 13];
    // Bytes 52..53: right[14..15], byte 54: 0x80, byte 55: 0x00
    W[13] = (right[rOff + 14] << 24) | (right[rOff + 15] << 16) | 0x8000;
    W[14] = 0;
    W[15] = 944; // (64 + 22 + 32) * 8

    const st = this.state;
    st[0] = this.m0;
    st[1] = this.m1;
    st[2] = this.m2;
    st[3] = this.m3;
    st[4] = this.m4;
    st[5] = this.m5;
    st[6] = this.m6;
    st[7] = this.m7;
    this.compressW(st);

    const r0 = st[0];
    const r1 = st[1];
    const r2 = st[2];
    const r3 = st[3];
    out[outOff] = r0 >>> 24;
    out[outOff + 1] = r0 >>> 16;
    out[outOff + 2] = r0 >>> 8;
    out[outOff + 3] = r0;
    out[outOff + 4] = r1 >>> 24;
    out[outOff + 5] = r1 >>> 16;
    out[outOff + 6] = r1 >>> 8;
    out[outOff + 7] = r1;
    out[outOff + 8] = r2 >>> 24;
    out[outOff + 9] = r2 >>> 16;
    out[outOff + 10] = r2 >>> 8;
    out[outOff + 11] = r2;
    out[outOff + 12] = r3 >>> 24;
    out[outOff + 13] = r3 >>> 16;
    out[outOff + 14] = r3 >>> 8;
    out[outOff + 15] = r3;
  }

  /**
   * Hash `PK.seed || 0x00*48 || adrsc[0..21] || payload[0..payloadLen-1]`
   * (used for WOTS_PK: 560 B and FORS_ROOTS: 224 B).
   */
  hashMulti(
    adrsc: Uint8Array,
    payload: Uint8Array,
    payloadLen: number,
    out: Uint8Array,
    outOff: number
  ): void {
    const buf = this.multiBuf;
    const msgAfterMid = 22 + payloadLen;
    buf.set(adrsc, 0);
    buf.set(payload.subarray(0, payloadLen), 22);
    buf[msgAfterMid] = 0x80;

    // Pad to 64-byte boundary leaving 8 bytes for bit length
    const rem = (msgAfterMid + 1) & 63;
    const padZeros = rem <= 56 ? 56 - rem : 120 - rem;
    const lenPos = msgAfterMid + 1 + padZeros;
    buf.fill(0, msgAfterMid + 1, lenPos + 4);

    const totalBits = (64 + msgAfterMid) * 8;
    buf[lenPos + 4] = (totalBits >>> 24) & 0xff;
    buf[lenPos + 5] = (totalBits >>> 16) & 0xff;
    buf[lenPos + 6] = (totalBits >>> 8) & 0xff;
    buf[lenPos + 7] = totalBits & 0xff;
    const paddedLen = lenPos + 8;

    const st = this.state;
    st[0] = this.m0;
    st[1] = this.m1;
    st[2] = this.m2;
    st[3] = this.m3;
    st[4] = this.m4;
    st[5] = this.m5;
    st[6] = this.m6;
    st[7] = this.m7;

    const W = this.W;
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) {
        const j = off + (i << 2);
        W[i] = (buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3];
      }
      this.compressW(st);
    }

    const r0 = st[0];
    const r1 = st[1];
    const r2 = st[2];
    const r3 = st[3];
    out[outOff] = r0 >>> 24;
    out[outOff + 1] = r0 >>> 16;
    out[outOff + 2] = r0 >>> 8;
    out[outOff + 3] = r0;
    out[outOff + 4] = r1 >>> 24;
    out[outOff + 5] = r1 >>> 16;
    out[outOff + 6] = r1 >>> 8;
    out[outOff + 7] = r1;
    out[outOff + 8] = r2 >>> 24;
    out[outOff + 9] = r2 >>> 16;
    out[outOff + 10] = r2 >>> 8;
    out[outOff + 11] = r2;
    out[outOff + 12] = r3 >>> 24;
    out[outOff + 13] = r3 >>> 16;
    out[outOff + 14] = r3 >>> 8;
    out[outOff + 15] = r3;
  }
}

function setBe32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = (val >>> 24) & 0xff;
  buf[off + 1] = (val >>> 16) & 0xff;
  buf[off + 2] = (val >>> 8) & 0xff;
  buf[off + 3] = val & 0xff;
}

function setBe64(buf: Uint8Array, off: number, val: bigint): void {
  const hi = Number((val >> 32n) & 0xffffffffn);
  const lo = Number(val & 0xffffffffn);
  setBe32(buf, off, hi);
  setBe32(buf, off + 4, lo);
}

/**
 * Expand an arbitrary non-empty seed into 48 bytes via BCHN's SHA-256 counter KDF
 * (`"BCH-SLHDSA-128s-KEYGEN" || ctr || seed`) so PK.seed is never zero-padded.
 * Exact 48-byte seeds are returned verbatim for NIST FIPS 205 Algorithm 18 / ACVP compatibility.
 */
export function deriveSeed48(seed: Uint8Array): Uint8Array {
  if (seed.length === 0) {
    throw new Error("SLH-DSA seed must be non-empty");
  }
  if (seed.length === SLHDSA_SEED_SIZE) {
    return seed.slice();
  }
  const b0 = sha256(concatBytes(KDF_DOMAIN, Uint8Array.of(0), seed));
  const b1 = sha256(concatBytes(KDF_DOMAIN, Uint8Array.of(1), seed));
  const out = new Uint8Array(SLHDSA_SEED_SIZE);
  out.set(b0, 0);
  out.set(b1.subarray(0, 16), 32);
  return out;
}

/** FIPS 205 Algorithm 4: MSB-first base_2^b. */
function base2b(x: Uint8Array, b: number, outLen: number): Int32Array {
  const out = new Int32Array(outLen);
  let j = 0;
  let bits = 0;
  let total = 0;
  const mask = (1 << b) - 1;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | x[j++];
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
  }
  return out;
}

function wotsCsum(msg16: Uint8Array, vm: Int32Array): void {
  let csum = 0;
  for (let idx = 0; idx < SLHDSA_N; idx++) {
    const byte = msg16[idx];
    const hi = byte >>> 4;
    const lo = byte & 0x0f;
    vm[idx * 2] = hi;
    vm[idx * 2 + 1] = lo;
    csum += 30 - hi - lo;
  }
  vm[32] = (csum >>> 8) & 0x0f;
  vm[33] = (csum >>> 4) & 0x0f;
  vm[34] = csum & 0x0f;
}

function splitDigest(digest30: Uint8Array): {
  md: Uint8Array;
  idxTree: bigint;
  idxLeaf: number;
} {
  const md = digest30.subarray(0, MD_BYTES);
  let tree = 0n;
  for (let i = 0; i < TREE_BYTES; i++) {
    tree = (tree << 8n) | BigInt(digest30[MD_BYTES + i]);
  }
  const idxTree = tree & TREE_MASK;
  const idxLeaf = ((digest30[28] << 8) | digest30[29]) & LEAF_MASK;
  return { md, idxTree, idxLeaf };
}

function hMsg(
  r: Uint8Array,
  pkSeed: Uint8Array,
  pkRoot: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array
): Uint8Array {
  const prefix = Uint8Array.of(0, ctx.length);
  const inner = sha256(concatBytes(r, pkSeed, pkRoot, prefix, ctx, msg));
  // M = 30 <= 32, so MGF1-SHA-256 needs only counter = 0
  return sha256(concatBytes(r, pkSeed, inner, new Uint8Array(4))).subarray(0, SLHDSA_M);
}

function prfMsg(
  skPrf: Uint8Array,
  optRand: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array
): Uint8Array {
  const payload = concatBytes(optRand, Uint8Array.of(0, ctx.length), ctx, msg);
  return hmac(sha256, skPrf, payload).subarray(0, SLHDSA_N);
}

function wotsPkGenLeaf(
  engine: Sha256Midstate,
  skSeed: Uint8Array,
  adrsc: Uint8Array,
  kp: number,
  partsBuf: Uint8Array,
  curBuf: Uint8Array,
  out: Uint8Array,
  outOff: number
): void {
  setBe32(adrsc, 10, kp);
  for (let c = 0; c < SLHDSA_LEN; c++) {
    adrsc[9] = ADRS_WOTS_PRF;
    setBe32(adrsc, 14, c);
    setBe32(adrsc, 18, 0);
    engine.hash16(adrsc, skSeed, 0, curBuf, 0);

    adrsc[9] = ADRS_WOTS_HASH;
    for (let step = 0; step < SLHDSA_W - 1; step++) {
      setBe32(adrsc, 18, step);
      engine.hash16(adrsc, curBuf, 0, curBuf, 0);
    }
    partsBuf.set(curBuf, c * SLHDSA_N);
  }
  adrsc[9] = ADRS_WOTS_PK;
  adrsc.fill(0, 14, 22);
  engine.hashMulti(adrsc, partsBuf, SLHDSA_LEN * SLHDSA_N, out, outOff);
}

function wotsSignAndPk(
  engine: Sha256Midstate,
  skSeed: Uint8Array,
  adrsc: Uint8Array,
  kp: number,
  msg16: Uint8Array,
  vm: Int32Array,
  partsBuf: Uint8Array,
  curBuf: Uint8Array,
  sigOut: Uint8Array,
  sigOff: number,
  pkOut: Uint8Array,
  pkOff: number
): void {
  wotsCsum(msg16, vm);
  setBe32(adrsc, 10, kp);
  for (let c = 0; c < SLHDSA_LEN; c++) {
    const stepsSig = vm[c];
    adrsc[9] = ADRS_WOTS_PRF;
    setBe32(adrsc, 14, c);
    setBe32(adrsc, 18, 0);
    engine.hash16(adrsc, skSeed, 0, curBuf, 0);

    adrsc[9] = ADRS_WOTS_HASH;
    if (stepsSig === 0) {
      sigOut.set(curBuf, sigOff + c * SLHDSA_N);
    }
    for (let step = 0; step < SLHDSA_W - 1; step++) {
      setBe32(adrsc, 18, step);
      engine.hash16(adrsc, curBuf, 0, curBuf, 0);
      if (step + 1 === stepsSig) {
        sigOut.set(curBuf, sigOff + c * SLHDSA_N);
      }
    }
    partsBuf.set(curBuf, c * SLHDSA_N);
  }
  adrsc[9] = ADRS_WOTS_PK;
  adrsc.fill(0, 14, 22);
  engine.hashMulti(adrsc, partsBuf, SLHDSA_LEN * SLHDSA_N, pkOut, pkOff);
}

function xmssRoot(engine: Sha256Midstate, skSeed: Uint8Array, layer: number, treeAddr: bigint): Uint8Array {
  const adrsc = new Uint8Array(22);
  adrsc[0] = layer;
  setBe64(adrsc, 1, treeAddr);

  const nLeaves = 1 << SLHDSA_HP; // 512
  let nodes = new Uint8Array(nLeaves * SLHDSA_N);
  let nextNodes = new Uint8Array((nLeaves >> 1) * SLHDSA_N);
  const partsBuf = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const curBuf = new Uint8Array(SLHDSA_N);

  for (let leaf = 0; leaf < nLeaves; leaf++) {
    wotsPkGenLeaf(engine, skSeed, adrsc, leaf, partsBuf, curBuf, nodes, leaf * SLHDSA_N);
  }

  adrsc[9] = ADRS_TREE;
  adrsc.fill(0, 10, 22);
  let count = nLeaves;
  for (let height = 1; height <= SLHDSA_HP; height++) {
    const nextCount = count >>> 1;
    setBe32(adrsc, 14, height);
    for (let idx = 0; idx < nextCount; idx++) {
      setBe32(adrsc, 18, idx);
      engine.hash32(
        adrsc,
        nodes,
        (idx * 2) * SLHDSA_N,
        nodes,
        (idx * 2 + 1) * SLHDSA_N,
        nextNodes,
        idx * SLHDSA_N
      );
    }
    const tmp = nodes;
    nodes = nextNodes;
    nextNodes = tmp;
    count = nextCount;
  }

  return nodes.slice(0, SLHDSA_N);
}

function xmssSignAndRoot(
  engine: Sha256Midstate,
  skSeed: Uint8Array,
  layer: number,
  treeAddr: bigint,
  idxLeaf: number,
  msg16: Uint8Array,
  sigOut: Uint8Array,
  sigOff: number,
  rootOut: Uint8Array
): void {
  const adrsc = new Uint8Array(22);
  adrsc[0] = layer;
  setBe64(adrsc, 1, treeAddr);

  const nLeaves = 1 << SLHDSA_HP; // 512
  let nodes = new Uint8Array(nLeaves * SLHDSA_N);
  let nextNodes = new Uint8Array((nLeaves >> 1) * SLHDSA_N);
  const partsBuf = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const curBuf = new Uint8Array(SLHDSA_N);
  const vm = new Int32Array(SLHDSA_LEN);

  for (let leaf = 0; leaf < nLeaves; leaf++) {
    if (leaf === idxLeaf) {
      wotsSignAndPk(
        engine,
        skSeed,
        adrsc,
        leaf,
        msg16,
        vm,
        partsBuf,
        curBuf,
        sigOut,
        sigOff,
        nodes,
        leaf * SLHDSA_N
      );
    } else {
      wotsPkGenLeaf(engine, skSeed, adrsc, leaf, partsBuf, curBuf, nodes, leaf * SLHDSA_N);
    }
  }

  let authOff = sigOff + SLHDSA_LEN * SLHDSA_N;
  adrsc[9] = ADRS_TREE;
  adrsc.fill(0, 10, 22);

  let count = nLeaves;
  for (let level = 0; level < SLHDSA_HP; level++) {
    const siblingIdx = (idxLeaf >>> level) ^ 1;
    sigOut.set(nodes.subarray(siblingIdx * SLHDSA_N, (siblingIdx + 1) * SLHDSA_N), authOff);
    authOff += SLHDSA_N;

    const nextCount = count >>> 1;
    setBe32(adrsc, 14, level + 1);
    for (let idx = 0; idx < nextCount; idx++) {
      setBe32(adrsc, 18, idx);
      engine.hash32(
        adrsc,
        nodes,
        (idx * 2) * SLHDSA_N,
        nodes,
        (idx * 2 + 1) * SLHDSA_N,
        nextNodes,
        idx * SLHDSA_N
      );
    }
    const tmp = nodes;
    nodes = nextNodes;
    nextNodes = tmp;
    count = nextCount;
  }

  rootOut.set(nodes.subarray(0, SLHDSA_N), 0);
}

function xmssPkFromSig(
  engine: Sha256Midstate,
  layer: number,
  treeAddr: bigint,
  idxLeaf: number,
  sigXmss: Uint8Array,
  sigOff: number,
  msg16: Uint8Array,
  outNode: Uint8Array
): void {
  const adrsc = new Uint8Array(22);
  adrsc[0] = layer;
  setBe64(adrsc, 1, treeAddr);
  adrsc[9] = ADRS_WOTS_HASH;
  setBe32(adrsc, 10, idxLeaf);

  const vm = new Int32Array(SLHDSA_LEN);
  wotsCsum(msg16, vm);
  const partsBuf = new Uint8Array(SLHDSA_LEN * SLHDSA_N);
  const curBuf = new Uint8Array(SLHDSA_N);

  let off = sigOff;
  for (let c = 0; c < SLHDSA_LEN; c++) {
    setBe32(adrsc, 14, c);
    curBuf.set(sigXmss.subarray(off, off + SLHDSA_N), 0);
    off += SLHDSA_N;
    const start = vm[c];
    for (let j = start; j < SLHDSA_W - 1; j++) {
      setBe32(adrsc, 18, j);
      engine.hash16(adrsc, curBuf, 0, curBuf, 0);
    }
    partsBuf.set(curBuf, c * SLHDSA_N);
  }

  adrsc[9] = ADRS_WOTS_PK;
  adrsc.fill(0, 14, 22);
  engine.hashMulti(adrsc, partsBuf, SLHDSA_LEN * SLHDSA_N, outNode, 0);

  adrsc[9] = ADRS_TREE;
  adrsc.fill(0, 10, 22);
  for (let k = 0; k < SLHDSA_HP; k++) {
    const authOff = off;
    off += SLHDSA_N;
    setBe32(adrsc, 14, k + 1);
    setBe32(adrsc, 18, idxLeaf >>> (k + 1));
    if (((idxLeaf >>> k) & 1) === 0) {
      engine.hash32(adrsc, outNode, 0, sigXmss, authOff, outNode, 0);
    } else {
      engine.hash32(adrsc, sigXmss, authOff, outNode, 0, outNode, 0);
    }
  }
}

function forsSignAndPk(
  engine: Sha256Midstate,
  skSeed: Uint8Array,
  treeAddr: bigint,
  idxLeaf: number,
  md: Uint8Array,
  sigOut: Uint8Array,
  sigOff: number,
  pkOut: Uint8Array
): void {
  const indices = base2b(md, SLHDSA_A, SLHDSA_K);
  const adrsc = new Uint8Array(22);
  adrsc[0] = 0;
  setBe64(adrsc, 1, treeAddr);
  setBe32(adrsc, 10, idxLeaf);

  const tLeaves = 1 << SLHDSA_A; // 4096
  let nodes = new Uint8Array(tLeaves * SLHDSA_N);
  let nextNodes = new Uint8Array((tLeaves >> 1) * SLHDSA_N);
  const skVal = new Uint8Array(SLHDSA_N);
  const roots = new Uint8Array(SLHDSA_K * SLHDSA_N);

  let outPos = sigOff;
  for (let i = 0; i < SLHDSA_K; i++) {
    const baseIdx = i << SLHDSA_A;
    const target = indices[i];

    for (let j = 0; j < tLeaves; j++) {
      const leafIdx = baseIdx + j;
      adrsc[9] = ADRS_FORS_PRF;
      setBe32(adrsc, 14, 0);
      setBe32(adrsc, 18, leafIdx);
      engine.hash16(adrsc, skSeed, 0, skVal, 0);
      if (j === target) {
        sigOut.set(skVal, outPos);
      }
      adrsc[9] = ADRS_FORS_TREE;
      engine.hash16(adrsc, skVal, 0, nodes, j * SLHDSA_N);
    }
    outPos += SLHDSA_N;

    adrsc[9] = ADRS_FORS_TREE;
    let count = tLeaves;
    for (let level = 0; level < SLHDSA_A; level++) {
      const siblingIdx = (target >>> level) ^ 1;
      sigOut.set(nodes.subarray(siblingIdx * SLHDSA_N, (siblingIdx + 1) * SLHDSA_N), outPos);
      outPos += SLHDSA_N;

      const nextCount = count >>> 1;
      const height = level + 1;
      const levelBase = i << (SLHDSA_A - height);
      setBe32(adrsc, 14, height);
      for (let j = 0; j < nextCount; j++) {
        setBe32(adrsc, 18, levelBase + j);
        engine.hash32(
          adrsc,
          nodes,
          (j * 2) * SLHDSA_N,
          nodes,
          (j * 2 + 1) * SLHDSA_N,
          nextNodes,
          j * SLHDSA_N
        );
      }
      const tmp = nodes;
      nodes = nextNodes;
      nextNodes = tmp;
      count = nextCount;
    }
    roots.set(nodes.subarray(0, SLHDSA_N), i * SLHDSA_N);
  }

  adrsc[9] = ADRS_FORS_ROOTS;
  adrsc.fill(0, 14, 22);
  engine.hashMulti(adrsc, roots, SLHDSA_K * SLHDSA_N, pkOut, 0);
}

function forsPkFromSig(
  engine: Sha256Midstate,
  treeAddr: bigint,
  idxLeaf: number,
  sigFors: Uint8Array,
  sigOff: number,
  md: Uint8Array,
  outPk: Uint8Array
): void {
  const indices = base2b(md, SLHDSA_A, SLHDSA_K);
  const adrsc = new Uint8Array(22);
  adrsc[0] = 0;
  setBe64(adrsc, 1, treeAddr);
  adrsc[9] = ADRS_FORS_TREE;
  setBe32(adrsc, 10, idxLeaf);

  const roots = new Uint8Array(SLHDSA_K * SLHDSA_N);
  const node = new Uint8Array(SLHDSA_N);

  let off = sigOff;
  for (let i = 0; i < SLHDSA_K; i++) {
    const idx = (i << SLHDSA_A) + indices[i];
    setBe32(adrsc, 14, 0);
    setBe32(adrsc, 18, idx);
    engine.hash16(adrsc, sigFors, off, node, 0);
    off += SLHDSA_N;

    for (let j = 0; j < SLHDSA_A; j++) {
      const authOff = off;
      off += SLHDSA_N;
      setBe32(adrsc, 14, j + 1);
      setBe32(adrsc, 18, idx >>> (j + 1));
      if (((indices[i] >>> j) & 1) === 0) {
        engine.hash32(adrsc, node, 0, sigFors, authOff, node, 0);
      } else {
        engine.hash32(adrsc, sigFors, authOff, node, 0, node, 0);
      }
    }
    roots.set(node, i * SLHDSA_N);
  }

  adrsc[9] = ADRS_FORS_ROOTS;
  adrsc.fill(0, 14, 22);
  engine.hashMulti(adrsc, roots, SLHDSA_K * SLHDSA_N, outPk, 0);
}

export interface SlhDsaKeyPair {
  secretKey: Uint8Array; // 64 bytes: SK.seed || SK.prf || PK.seed || PK.root
  publicKey: Uint8Array; // 32 bytes native: PK.seed || PK.root
}

/**
 * Deterministically generate an SLH-DSA-SHA2-128s keypair from `seed`.
 * Exact 48-byte seeds are used directly as SK.seed || SK.prf || PK.seed;
 * any other non-empty length is expanded via BCHN's SHA-256 counter KDF.
 */
export function slhdsaKeygenSeeded(seed: Uint8Array): SlhDsaKeyPair {
  const seed48 = deriveSeed48(seed);
  const skSeed = seed48.subarray(0, SLHDSA_N);
  const skPrf = seed48.subarray(SLHDSA_N, 2 * SLHDSA_N);
  const pkSeed = seed48.subarray(2 * SLHDSA_N, 3 * SLHDSA_N);

  const engine = new Sha256Midstate(pkSeed);
  const pkRoot = xmssRoot(engine, skSeed, SLHDSA_D - 1, 0n);

  const publicKey = new Uint8Array(SLHDSA_PUBKEY_SIZE);
  publicKey.set(pkSeed, 0);
  publicKey.set(pkRoot, SLHDSA_N);

  const secretKey = new Uint8Array(SLHDSA_SECKEY_SIZE);
  secretKey.set(skSeed, 0);
  secretKey.set(skPrf, SLHDSA_N);
  secretKey.set(publicKey, 2 * SLHDSA_N);

  return { secretKey, publicKey };
}

export function slhdsaKeygen(): SlhDsaKeyPair {
  return slhdsaKeygenSeeded(randomBytes(SLHDSA_SEED_SIZE));
}

export function slhdsaPubkeyFromSeckey(secretKey: Uint8Array): Uint8Array {
  if (secretKey.length !== SLHDSA_SECKEY_SIZE) {
    throw new Error(`SLH-DSA secret key must be ${SLHDSA_SECKEY_SIZE} bytes`);
  }
  return secretKey.slice(2 * SLHDSA_N, 4 * SLHDSA_N);
}

export type SlhDsaProgressCallback = (stage: string, fraction: number) => void;

/**
 * Pure FIPS 205 Algorithm 22 (`slh_sign`) over an arbitrary message and context.
 * Pass `addrnd = null` for deterministic signing, or a 16-byte Uint8Array for hedged signing.
 */
export function slhdsaSignMessage(
  secretKey: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array = new Uint8Array(0),
  addrnd: Uint8Array | null = null,
  onProgress?: SlhDsaProgressCallback
): Uint8Array {
  if (secretKey.length !== SLHDSA_SECKEY_SIZE) {
    throw new Error(`seckey must be ${SLHDSA_SECKEY_SIZE} bytes`);
  }
  if (ctx.length > 255) {
    throw new Error("ctx length must be <= 255");
  }
  if (addrnd !== null && addrnd.length !== SLHDSA_N) {
    throw new Error(`addrnd must be null or ${SLHDSA_N} bytes`);
  }

  const skSeed = secretKey.subarray(0, SLHDSA_N);
  const skPrf = secretKey.subarray(SLHDSA_N, 2 * SLHDSA_N);
  const pkSeed = secretKey.subarray(2 * SLHDSA_N, 3 * SLHDSA_N);
  const pkRoot = secretKey.subarray(3 * SLHDSA_N, 4 * SLHDSA_N);

  const optRand = addrnd !== null ? addrnd : pkSeed;
  const r = prfMsg(skPrf, optRand, msg, ctx);
  const digest = hMsg(r, pkSeed, pkRoot, msg, ctx);
  const { md, idxTree, idxLeaf } = splitDigest(digest);

  const sig = new Uint8Array(SLHDSA_SIG_SIZE);
  sig.set(r, 0);

  const engine = new Sha256Midstate(pkSeed);
  onProgress?.("FORS trees (14×4096 leaves)", 0.05);
  const curMsg = new Uint8Array(SLHDSA_N);
  forsSignAndPk(engine, skSeed, idxTree, idxLeaf, md, sig, SLHDSA_N, curMsg);

  const forsLen = SLHDSA_K * (1 + SLHDSA_A) * SLHDSA_N; // 2912
  const xmssLen = (SLHDSA_LEN + SLHDSA_HP) * SLHDSA_N; // 704
  let htOff = SLHDSA_N + forsLen;

  let curTree = idxTree;
  let curLeaf = idxLeaf;
  for (let layer = 0; layer < SLHDSA_D; layer++) {
    onProgress?.(`Hypertree XMSS layer ${layer + 1}/${SLHDSA_D}`, 0.15 + (layer / SLHDSA_D) * 0.85);
    xmssSignAndRoot(engine, skSeed, layer, curTree, curLeaf, curMsg, sig, htOff, curMsg);
    htOff += xmssLen;
    curLeaf = Number(curTree & BigInt(LEAF_MASK));
    curTree >>= BigInt(SLHDSA_HP);
  }
  onProgress?.("SLH-DSA signature complete", 1.0);
  return sig;
}

/**
 * Pure FIPS 205 Algorithm 24 (`slh_verify`) over an arbitrary message and context.
 * `publicKey` is the 32-byte native key (PK.seed || PK.root).
 */
export function slhdsaVerifyMessage(
  publicKey: Uint8Array,
  sig: Uint8Array,
  msg: Uint8Array,
  ctx: Uint8Array = new Uint8Array(0)
): boolean {
  if (
    publicKey.length !== SLHDSA_PUBKEY_SIZE ||
    sig.length !== SLHDSA_SIG_SIZE ||
    ctx.length > 255
  ) {
    return false;
  }

  const pkSeed = publicKey.subarray(0, SLHDSA_N);
  const pkRoot = publicKey.subarray(SLHDSA_N, 2 * SLHDSA_N);
  const r = sig.subarray(0, SLHDSA_N);
  const digest = hMsg(r, pkSeed, pkRoot, msg, ctx);
  const { md, idxTree, idxLeaf } = splitDigest(digest);

  const engine = new Sha256Midstate(pkSeed);
  const node = new Uint8Array(SLHDSA_N);
  forsPkFromSig(engine, idxTree, idxLeaf, sig, SLHDSA_N, md, node);

  const forsLen = SLHDSA_K * (1 + SLHDSA_A) * SLHDSA_N;
  const xmssLen = (SLHDSA_LEN + SLHDSA_HP) * SLHDSA_N;
  let htOff = SLHDSA_N + forsLen;

  let curTree = idxTree;
  let curLeaf = idxLeaf;
  for (let layer = 0; layer < SLHDSA_D; layer++) {
    xmssPkFromSig(engine, layer, curTree, curLeaf, sig, htOff, node, node);
    htOff += xmssLen;
    curLeaf = Number(curTree & BigInt(LEAF_MASK));
    curTree >>= BigInt(SLHDSA_HP);
  }

  return equalBytes(node, pkRoot);
}

/**
 * BCH CHIP-2026-06 signing wrapper: pure FIPS 205 SLH-DSA-SHA2-128s with empty context
 * over a raw 32-byte BCH sighash or OP_CHECKDATASIG digest.
 */
export function slhdsaSign(
  secretKey: Uint8Array,
  digest32: Uint8Array,
  opts: {
    deterministic?: boolean;
    addrnd?: Uint8Array | null;
    onProgress?: SlhDsaProgressCallback;
  } = {}
): Uint8Array {
  if (digest32.length !== 32) {
    throw new Error("digest32 must be 32 bytes");
  }
  let addrnd: Uint8Array | null;
  if (opts.addrnd !== undefined) {
    addrnd = opts.addrnd;
  } else if (opts.deterministic) {
    addrnd = null;
  } else {
    addrnd = randomBytes(SLHDSA_N);
  }
  return slhdsaSignMessage(secretKey, digest32, new Uint8Array(0), addrnd, opts.onProgress);
}

/**
 * BCH CHIP-2026-06 verification wrapper: pure FIPS 205 SLH-DSA-SHA2-128s with empty context
 * over a raw 32-byte digest. `publicKey` is the 32-byte native key.
 */
export function slhdsaVerify(
  publicKey: Uint8Array,
  sig: Uint8Array,
  digest32: Uint8Array
): boolean {
  if (digest32.length !== 32) return false;
  return slhdsaVerifyMessage(publicKey, sig, digest32, new Uint8Array(0));
}
